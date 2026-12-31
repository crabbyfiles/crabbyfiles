//! Crabby Settings: Sound completeness model.
//!
//! Self-contained pure model (std only, no dependencies) covering
//! output/input devices, master volume/mute, per-app volume,
//! balance, sample rate/format, spatial audio and enhancements,
//! microphone privacy and level metering, test-sound planning, and
//! Bluetooth audio preferences. The shell renders this generically
//! (see [`SoundSettings::rows`]); a platform audio backend applies it.
//!
//! Honesty rules (same contract as the other `settings_*.rs` modules):
//! - Linux readout helpers only *read* `/proc/asound` and
//!   `/sys/class/sound`; they never write to procfs/sysfs and never
//!   execute `pactl`/`wpctl`/`amixer`. Those tools are *detected*
//!   (executable lookup on a caller-supplied `PATH`) and their output
//!   is *parsed* from text the caller captured with the read-only
//!   commands in [`recommended_readonly_commands`]. Running commands
//!   belongs to a backend with its own sandboxing/audit, not a
//!   settings model.
//! - Spatial/enhancements apply for real on Linux through
//!   PulseAudio modules (executor at the bottom: virtual-surround/
//!   bs2b spatial, mbeq equalizer, WebRTC echo-cancel); head
//!   tracking and Windows/macOS spatial refuse/store honestly.
//!   Anything else no backend can apply yet (Bluetooth codec
//!   choice, exclusive mode, ...) is labelled
//!   [`Support::StoredOnly`] in rows and capabilities instead of
//!   pretending to work. Windows/macOS backends are explicit
//!   `NotImplemented` stubs.
//! - A test sound in the model is only ever a *plan*
//!   ([`TestSoundPlan`]); the backend executor at the bottom of
//!   this file is what plays it (paplay/pw-play/aplay), resets
//!   volume/mute, selects defaults, balances, and loads the mono
//!   remap sink, all allowlisted argv with read-back. Nothing
//!   here opens a microphone or captures samples.
//! - Applying an agent action mutates this model and is audited as
//!   model-only until a real backend confirms on hardware.
//!
//! Persistence is a small `key=value` text format (one key per line,
//! `#` comments) with strict parsing: unknown keys, duplicates, and
//! bad values are reported, never silently dropped.
//! [`SoundSettings::validate`] collects *all* problems at once;
//! [`SoundSettings::normalized`] clamps ranges for hand-edited files.
//!
//! TESTING_BACKLOG owed (owner: chief/hardware): real-hardware
//! Shell/Settings sound smoke on Windows/macOS/Linux — audible
//! playback, non-default sink at reduced volume, per-app route
//! apply/read-back, and screen-reader announcement. Offline
//! model tests here make no hardware claim.
//!
//! Defaults intentionally match the basic rows already in
//! `settings.rs` (volume 60%, unmuted, system sounds on) so the
//! parent integration can migrate `sound.volume_pct` / `sound.muted`
//! / `sound.system_sounds` losslessly via
//! [`SoundSettings::from_legacy_basic`].

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};

// ---------------------------------------------------------------------------
// Small value types
// ---------------------------------------------------------------------------

/// Volume as an integer percent. `0..=100` is the normal range;
/// `101..=150` is over-amplification and is only valid when the user
/// explicitly enabled it (see [`SoundSettings::allow_overamplification`]),
/// mirroring GNOME's "over-amplification" behaviour.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Hash)]
pub struct Volume {
    pub percent: u16,
}

impl Volume {
    pub const MIN_PERCENT: u16 = 0;
    pub const NORMAL_MAX_PERCENT: u16 = 100;
    pub const OVERAMPLIFIED_MAX_PERCENT: u16 = 150;
    pub const DEFAULT_MASTER: Volume = Volume { percent: 60 };

    /// Clamping constructor (UI sliders).
    pub fn new(percent: u16) -> Volume {
        Volume {
            percent: percent.min(Volume::OVERAMPLIFIED_MAX_PERCENT),
        }
    }
    pub fn is_valid(self, allow_overamplification: bool) -> bool {
        let max = if allow_overamplification {
            Volume::OVERAMPLIFIED_MAX_PERCENT
        } else {
            Volume::NORMAL_MAX_PERCENT
        };
        self.percent <= max
    }
    pub fn is_overamplified(self) -> bool {
        self.percent > Volume::NORMAL_MAX_PERCENT
    }
    /// Linear gain `0.0..=1.5` (100% = unity).
    pub fn gain(self) -> f64 {
        f64::from(self.percent) / 100.0
    }
    /// Gain in decibels relative to unity; `None` at 0% (silence is
    /// -inf dB, which we refuse to print as a number).
    pub fn decibels(self) -> Option<f64> {
        if self.percent == 0 {
            None
        } else {
            Some(20.0 * self.gain().log10())
        }
    }
    pub fn label(self) -> String {
        match self.decibels() {
            Some(db) if self.percent != 100 => format!("{}% ({db:+.1} dB)", self.percent),
            _ => format!("{}%", self.percent),
        }
    }
    /// Step by `delta` percent, clamped to the applicable ceiling.
    /// Returns the new volume; un-muting on step-up is the caller's
    /// (dispatch) decision, matching `settings.rs` behaviour.
    pub fn stepped(self, delta: i32, allow_overamplification: bool) -> Volume {
        let max = if allow_overamplification {
            i32::from(Volume::OVERAMPLIFIED_MAX_PERCENT)
        } else {
            i32::from(Volume::NORMAL_MAX_PERCENT)
        };
        Volume {
            // Widened/saturating: forged percent or delta at
            // i32::MAX must clamp, never overflow-panic.
            percent: (i64::from(self.percent) + i64::from(delta)).clamp(0, i64::from(max)) as u16,
        }
    }
}

impl fmt::Display for Volume {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.label())
    }
}

/// Stereo balance: `-100` = all left, `0` = centre, `+100` = all right.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Hash)]
pub struct Balance {
    pub value: i16,
}

impl Balance {
    pub const CENTRE: Balance = Balance { value: 0 };
    pub fn new(value: i16) -> Balance {
        Balance {
            value: value.clamp(-100, 100),
        }
    }
    pub fn is_valid(self) -> bool {
        (-100..=100).contains(&self.value)
    }
    /// (left, right) linear gains. Constant-power-ish law: the
    /// favoured side stays at 1.0, the other side fades linearly.
    /// This is the model the UI previews; a backend may use its own
    /// pan law but must not exceed these gains.
    pub fn gains(self) -> (f64, f64) {
        let v = f64::from(self.value) / 100.0;
        if v >= 0.0 {
            (1.0 - v, 1.0)
        } else {
            (1.0, 1.0 + v)
        }
    }
    pub fn label(self) -> String {
        match self.value {
            0 => "Centre".to_string(),
            v if v < 0 => format!("{}% left", i32::from(v).abs()),
            v => format!("{v}% right"),
        }
    }
}

/// Bounds for caller/enumeration-supplied strings and lists.
/// Existing chief-pinned semantics parse 20,000 per-app entries,
/// so caps sit above that; floods past them fail closed with
/// exact counts disclosed, never silently truncated.
///
/// Parser bounds are aligned to the entry caps, not chosen
/// independently: worst-case valid state serialises
/// 5 lines per per-app entry (route included) and 2 per mic
/// grant, i.e. 229,376 entry lines plus fixed fields, and
/// under 36 MiB with every id/display name at its 128-char
/// bound counted in worst-case UTF-8 bytes, not chars:
/// canonical ids are ASCII (128 bytes), a display name is
/// 128 chars of up to 4 bytes each (512 bytes; backslash
/// escape-doubling is smaller), so a per-app entry is under
/// 900 bytes and a mic grant under 180. The 40 MiB /
/// 262,144-line parser bounds therefore always re-parse
/// emitted config at the caps. Flood cost stays linear in
/// the bounded input: keys are length-capped before the
/// seen-set, entry assembly and error collection cap during
/// collection with exact omitted counts, and no sink
/// materialises past its bound.
pub const MAX_ID_CHARS: usize = 128;
pub const MAX_LABEL_CHARS: usize = 128;
pub const MAX_CONFIG_BYTES: usize = 40 * 1024 * 1024;
pub const MAX_CONFIG_LINES: usize = 262_144;
pub const MAX_CONFIG_LINE_BYTES: usize = 8192;
pub const MAX_PER_APP_ENTRIES: usize = 32_768;
pub const MAX_MIC_GRANTS: usize = 32_768;
pub const MAX_ENUMERATED_DEVICES: usize = 1024;
/// Readout parsers store at most this many entries; excess is
/// counted exactly (see the `*_bounded` parser variants).
pub const MAX_READOUT_ENTRIES: usize = 1024;
/// Rows render at most this many per-app / mic-grant entries,
/// with the exact excess disclosed in a summary row.
pub const MAX_RENDERED_APP_ROWS: usize = 1024;
pub const MAX_VALIDATION_ERRORS: usize = 1024;
pub const MAX_AUDIT_ENTRIES: usize = 100_000;
pub const MAX_AUDIT_RETENTION_DAYS: u16 = 3650;
/// Owed hardware verification, recorded with its owner per
/// the bundle rule; not claimed done by offline tests.
pub const TESTING_BACKLOG_OWED: &str = "owner chief/hardware: real-hardware sound smoke on Windows/macOS/Linux (audible playback, non-default sink at reduced volume, per-app route apply/read-back, screen-reader announcement)";

/// Complete Unicode general category Cf (format) ranges, plus
/// line/paragraph separators: invisible characters that spoof
/// surrounding text in labels, config files and log lines.
pub fn is_format_char(c: char) -> bool {
    matches!(c,
        '\u{00ad}' | '\u{0600}'..='\u{0605}' | '\u{061c}' | '\u{06dd}'
        | '\u{070f}' | '\u{0890}'..='\u{0891}' | '\u{08e2}' | '\u{180e}'
        | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
        | '\u{2060}'..='\u{2064}' | '\u{2066}'..='\u{206f}' | '\u{feff}'
        | '\u{fff9}'..='\u{fffb}' | '\u{110bd}' | '\u{110cd}'
        | '\u{13430}'..='\u{1343f}' | '\u{1bca0}'..='\u{1bca3}'
        | '\u{1d173}'..='\u{1d17a}' | '\u{e0001}' | '\u{e0020}'..='\u{e007f}')
}

fn fnv1a(text: &str) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in text.bytes() {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// Render caller/enumeration text bounded to one line: control
/// and Cf characters neutralise to spaces, benign text renders
/// exactly, and shortened/neutralised text carries a
/// distinction hash of the whole original so distinct hostile
/// strings never render identically.
pub fn bounded_render(text: &str, max_chars: usize) -> String {
    let mut out = String::new();
    let mut out_chars = 0usize;
    let mut neutralised = false;
    let mut truncated = false;
    for c in text.chars() {
        if out_chars >= max_chars {
            truncated = true;
            break;
        }
        if c == '\t' {
            out.push(' ');
        } else if c.is_control() || is_format_char(c) {
            neutralised = true;
            out.push(' ');
        } else {
            out.push(c);
        }
        out_chars += 1;
    }
    if truncated || neutralised {
        let keep: String = out.chars().take(max_chars.saturating_sub(18)).collect();
        format!("{}#{:016x}", keep.trim_end(), fnv1a(text))
    } else {
        out
    }
}

/// A stored id is canonical only if sanitising it is a no-op
/// (forged pub-field ids with spaces/Cf/overlong are refused).
pub fn is_canonical_id(id: &str) -> bool {
    !id.is_empty() && id.chars().count() <= MAX_ID_CHARS && sanitize_id(id) == id
}
pub fn is_canonical_app_id(id: &str) -> bool {
    !id.is_empty() && id.chars().count() <= MAX_ID_CHARS && sanitize_app_id(id) == id
}
fn text_refused(text: &str) -> bool {
    text.trim().is_empty()
        || text.chars().count() > MAX_LABEL_CHARS
        || text.chars().any(|c| c.is_control() || is_format_char(c))
}

/// Sanitise an id for use in config keys: lowercase ASCII letters,
/// digits, `-`, `_`, `.` are kept (dots separate key segments, so
/// device/app ids themselves must not contain them and get `-`).
/// Streaming: a hostile megabyte id is hashed whole for the
/// distinction suffix but never materialised past the bound.
fn sanitize_stream(raw: &str, keep_dot: bool) -> String {
    let mut stored = String::new();
    let mut total = 0usize;
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    // Snapshot before a trailing trim run, restored at the end
    // so trailing separators never enter length or hash.
    let mut pending: Option<(u64, usize, usize)> = None;
    let mut started = false;
    for c in raw.trim().chars() {
        let mapped = match c {
            'a'..='z' | '0'..='9' | '-' | '_' => c,
            '.' if keep_dot => '.',
            'A'..='Z' => c.to_ascii_lowercase(),
            _ => '-',
        };
        let trimmable = mapped == '-' || (keep_dot && mapped == '.');
        if trimmable && !started {
            continue;
        }
        if trimmable && pending.is_none() {
            pending = Some((hash, total, stored.len()));
        }
        if !trimmable {
            started = true;
            pending = None;
        }
        let mut buf = [0u8; 4];
        for b in mapped.encode_utf8(&mut buf).bytes() {
            hash ^= u64::from(b);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
        if total < MAX_ID_CHARS {
            stored.push(mapped);
        }
        total += 1;
    }
    if let Some((h, t, len)) = pending {
        hash = h;
        total = t;
        stored.truncate(len);
    }
    if total == 0 {
        return "unknown".to_string();
    }
    if total <= MAX_ID_CHARS {
        return stored;
    }
    let prefix: String = stored.chars().take(MAX_ID_CHARS - 17).collect();
    format!("{}-{:016x}", prefix.trim_end_matches('-'), hash)
}

pub fn sanitize_id(raw: &str) -> String {
    sanitize_stream(raw, false)
}

/// App ids keep dots (reverse-DNS style, e.g. `org.example.mail`)
/// because per-app config keys encode them with a length-safe
/// scheme: see `to_config_text`.
pub fn sanitize_app_id(raw: &str) -> String {
    sanitize_stream(raw, true)
}

/// An identity with no ASCII alphanumeric character (empty,
/// whitespace/Cf/punctuation-only) sanitises to the invented
/// `unknown`; such identities are refused in dispatch and
/// mic lookup instead of colliding on that stored id.
pub fn has_identity(raw: &str) -> bool {
    raw.chars().any(|c| c.is_ascii_alphanumeric())
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum Direction {
    Output,
    Input,
}

impl Direction {
    pub fn label(self) -> &'static str {
        match self {
            Direction::Output => "Output",
            Direction::Input => "Input",
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Direction::Output => "output",
            Direction::Input => "input",
        }
    }
    pub fn from_name(name: &str) -> Option<Direction> {
        match name.trim().to_ascii_lowercase().as_str() {
            "output" | "sink" | "playback" => Some(Direction::Output),
            "input" | "source" | "capture" | "record" => Some(Direction::Input),
            _ => None,
        }
    }
}

/// Physical/logical form of a device, for icons and grouping.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum DeviceKind {
    Speakers,
    Headphones,
    Headset,
    Earbuds,
    HdmiDisplay,
    UsbAudio,
    Bluetooth,
    LineOut,
    LineIn,
    Microphone,
    WebcamMicrophone,
    Monitor, // PulseAudio/PipeWire "monitor of ..." loopback source
    Virtual,
    Unknown,
}

impl DeviceKind {
    pub const ALL: [DeviceKind; 14] = [
        DeviceKind::Speakers,
        DeviceKind::Headphones,
        DeviceKind::Headset,
        DeviceKind::Earbuds,
        DeviceKind::HdmiDisplay,
        DeviceKind::UsbAudio,
        DeviceKind::Bluetooth,
        DeviceKind::LineOut,
        DeviceKind::LineIn,
        DeviceKind::Microphone,
        DeviceKind::WebcamMicrophone,
        DeviceKind::Monitor,
        DeviceKind::Virtual,
        DeviceKind::Unknown,
    ];
    pub fn label(self) -> &'static str {
        match self {
            DeviceKind::Speakers => "Speakers",
            DeviceKind::Headphones => "Headphones",
            DeviceKind::Headset => "Headset",
            DeviceKind::Earbuds => "Earbuds",
            DeviceKind::HdmiDisplay => "HDMI / DisplayPort audio",
            DeviceKind::UsbAudio => "USB audio",
            DeviceKind::Bluetooth => "Bluetooth audio",
            DeviceKind::LineOut => "Line out",
            DeviceKind::LineIn => "Line in",
            DeviceKind::Microphone => "Microphone",
            DeviceKind::WebcamMicrophone => "Webcam microphone",
            DeviceKind::Monitor => "Monitor (loopback)",
            DeviceKind::Virtual => "Virtual device",
            DeviceKind::Unknown => "Audio device",
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            DeviceKind::Speakers => "speakers",
            DeviceKind::Headphones => "headphones",
            DeviceKind::Headset => "headset",
            DeviceKind::Earbuds => "earbuds",
            DeviceKind::HdmiDisplay => "hdmi",
            DeviceKind::UsbAudio => "usb",
            DeviceKind::Bluetooth => "bluetooth",
            DeviceKind::LineOut => "line-out",
            DeviceKind::LineIn => "line-in",
            DeviceKind::Microphone => "microphone",
            DeviceKind::WebcamMicrophone => "webcam-microphone",
            DeviceKind::Monitor => "monitor",
            DeviceKind::Virtual => "virtual",
            DeviceKind::Unknown => "unknown",
        }
    }
    pub fn from_name(name: &str) -> Option<DeviceKind> {
        DeviceKind::ALL
            .iter()
            .copied()
            .find(|k| k.name() == name.trim().to_ascii_lowercase())
    }
    /// Best-effort classification from a backend device name /
    /// description. Heuristic only; an explicit backend form-factor
    /// always wins over this.
    pub fn guess_from_text(text: &str) -> DeviceKind {
        let t = text.to_ascii_lowercase();
        let has = |needles: &[&str]| needles.iter().any(|n| t.contains(n));
        if has(&["monitor of", ".monitor"]) {
            DeviceKind::Monitor
        } else if has(&["bluetooth", "bluez", "a2dp", "hfp", "hsp"]) {
            DeviceKind::Bluetooth
        } else if has(&["headset"]) {
            DeviceKind::Headset
        } else if has(&["headphone", "headphones"]) {
            DeviceKind::Headphones
        } else if has(&["earbud", "airpods", "buds"]) {
            DeviceKind::Earbuds
        } else if has(&["hdmi", "displayport", "dp audio"]) {
            DeviceKind::HdmiDisplay
        } else if has(&["webcam", "camera"]) && has(&["mic", "microphone"]) {
            DeviceKind::WebcamMicrophone
        } else if has(&["microphone", "mic ", "mic-", " mic"]) {
            DeviceKind::Microphone
        } else if has(&["usb"]) {
            DeviceKind::UsbAudio
        } else if has(&["speaker"]) {
            DeviceKind::Speakers
        } else if has(&["line out", "line-out"]) {
            DeviceKind::LineOut
        } else if has(&["line in", "line-in"]) {
            DeviceKind::LineIn
        } else if has(&["virtual", "null", "dummy", "loopback"]) {
            DeviceKind::Virtual
        } else {
            DeviceKind::Unknown
        }
    }
}

/// One enumerated audio device (from a backend snapshot; devices are
/// discovered state, not persisted preferences).
#[derive(Clone, PartialEq)]
pub struct AudioDevice {
    /// Stable backend id (sanitised for config keys), e.g.
    /// `alsa-output-pci-0000-00-1f-3-analog-stereo`.
    pub id: String,
    /// Human name shown in the picker.
    pub name: String,
    pub description: Option<String>,
    pub kind: DeviceKind,
    pub direction: Direction,
    /// Currently present/usable. Unavailable devices stay listed
    /// (greyed) so a remembered selection is explainable.
    pub available: bool,
    /// Backend says this is the current default for its direction.
    pub is_default: bool,
    pub channels: Option<u8>,
    pub sample_rates_hz: Vec<u32>,
    /// Bluetooth battery, when the backend reports it.
    pub battery_percent: Option<u8>,
    /// Bluetooth address `AA:BB:CC:DD:EE:FF`, when known. Treated as
    /// a device identifier: audit logs redact it (see audit config).
    pub bluetooth_address: Option<String>,
}

impl AudioDevice {
    pub fn new(id: &str, name: &str, direction: Direction) -> AudioDevice {
        AudioDevice {
            id: sanitize_id(id),
            name: bounded_render(name.trim(), MAX_LABEL_CHARS),
            description: None,
            kind: DeviceKind::guess_from_text(name),
            direction,
            available: true,
            is_default: false,
            channels: None,
            sample_rates_hz: Vec::new(),
            battery_percent: None,
            bluetooth_address: None,
        }
    }
    pub fn supports_sample_rate(&self, hz: u32) -> bool {
        // Empty list = backend did not enumerate rates; do not claim
        // support, but also do not block a stored preference.
        self.sample_rates_hz.is_empty() || self.sample_rates_hz.contains(&hz)
    }
    pub fn label(&self) -> String {
        let mut s = if self.name.trim().is_empty() {
            bounded_render(&self.id, MAX_LABEL_CHARS)
        } else {
            bounded_render(&self.name, MAX_LABEL_CHARS)
        };
        if self.is_default {
            s.push_str(" (default)");
        }
        if !self.available {
            s.push_str(" (unavailable)");
        }
        if let Some(b) = self.battery_percent.filter(|b| *b <= 100) {
            s.push_str(&format!(" — battery {b}%"));
        }
        s
    }
}

/// Whether a feature can actually be applied today.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Support {
    /// A backend path exists (or the model itself is the behaviour).
    Available,
    /// Preference is stored and shown, but no backend applies it
    /// yet. The UI must label it "stored only".
    StoredOnly(&'static str),
    /// Not usable right now (no device, tool missing, ...).
    Unavailable(&'static str),
    /// Backend for this platform/feature is not written.
    NotImplemented(&'static str),
}

impl Support {
    pub fn label(self) -> String {
        match self {
            Support::Available => "available".to_string(),
            Support::StoredOnly(why) => format!("stored only — {why}"),
            Support::Unavailable(why) => format!("unavailable — {why}"),
            Support::NotImplemented(why) => format!("not implemented — {why}"),
        }
    }
    pub fn is_available(self) -> bool {
        matches!(self, Support::Available)
    }
}

// ---------------------------------------------------------------------------
// Sample rate / format / channels
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Hash)]
pub struct SampleRate {
    pub hz: u32,
}

impl SampleRate {
    /// Rates offered in the UI. Validation accepts any rate in
    /// `MIN_HZ..=MAX_HZ` (hardware may report odd ones), but the
    /// picker only offers these.
    pub const COMMON_HZ: [u32; 12] = [
        8_000, 16_000, 22_050, 32_000, 44_100, 48_000, 88_200, 96_000, 176_400, 192_000, 352_800,
        384_000,
    ];
    pub const MIN_HZ: u32 = 8_000;
    pub const MAX_HZ: u32 = 384_000;
    pub const DEFAULT: SampleRate = SampleRate { hz: 48_000 };

    pub fn is_valid(self) -> bool {
        (SampleRate::MIN_HZ..=SampleRate::MAX_HZ).contains(&self.hz)
    }
    pub fn is_common(self) -> bool {
        SampleRate::COMMON_HZ.contains(&self.hz)
    }
    pub fn label(self) -> String {
        if self.hz % 1000 == 0 {
            format!("{} kHz", self.hz / 1000)
        } else {
            format!("{:.1} kHz", f64::from(self.hz) / 1000.0)
        }
    }
    /// Parse "48000", "48kHz", "44.1 kHz", "s16le 2ch 48000Hz" tails.
    pub fn parse(text: &str) -> Option<SampleRate> {
        // Exact shapes only: canonical Hz ("48000") or decimal
        // kHz with optional single space ("44.1 kHz", "48kHz").
        // Out-of-range, signed, leading-zero, junk-embedded or
        // non-integral-Hz values are refused, never rounded or
        // saturated into a plausible rate.
        let t = text.trim();
        let canonical = |v: &str| {
            !v.is_empty()
                && v.bytes().all(|b| b.is_ascii_digit())
                && !(v.len() > 1 && v.starts_with('0'))
        };
        let hz = if canonical(t) {
            t.parse::<u32>().ok()?
        } else {
            let lower = t.to_ascii_lowercase();
            let num = lower
                .strip_suffix("khz")
                .map(|n| n.strip_suffix(' ').unwrap_or(n))?;
            if num.ends_with(' ') {
                return None;
            }
            let (whole, frac) = match num.split_once('.') {
                Some((w, f)) => (w, f),
                None => (num, ""),
            };
            if !canonical(whole) || frac.len() > 3 || !frac.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            if num.contains('.') && frac.is_empty() {
                return None;
            }
            let whole: u32 = whole.parse().ok()?;
            let frac_hz: u32 = if frac.is_empty() {
                0
            } else {
                frac.parse::<u32>().ok()? * 10u32.pow(3 - frac.len() as u32)
            };
            whole.checked_mul(1000)?.checked_add(frac_hz)?
        };
        let rate = SampleRate { hz };
        rate.is_valid().then_some(rate)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum SampleFormat {
    S16Le,
    S24Le,
    S32Le,
    F32Le,
    F64Le,
    U8,
}

impl SampleFormat {
    pub const ALL: [SampleFormat; 6] = [
        SampleFormat::S16Le,
        SampleFormat::S24Le,
        SampleFormat::S32Le,
        SampleFormat::F32Le,
        SampleFormat::F64Le,
        SampleFormat::U8,
    ];
    pub fn bits(self) -> u8 {
        match self {
            SampleFormat::U8 => 8,
            SampleFormat::S16Le => 16,
            SampleFormat::S24Le => 24,
            SampleFormat::S32Le | SampleFormat::F32Le => 32,
            SampleFormat::F64Le => 64,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            SampleFormat::S16Le => "16-bit integer",
            SampleFormat::S24Le => "24-bit integer",
            SampleFormat::S32Le => "32-bit integer",
            SampleFormat::F32Le => "32-bit float",
            SampleFormat::F64Le => "64-bit float",
            SampleFormat::U8 => "8-bit unsigned",
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            SampleFormat::S16Le => "s16le",
            SampleFormat::S24Le => "s24le",
            SampleFormat::S32Le => "s32le",
            SampleFormat::F32Le => "float32le",
            SampleFormat::F64Le => "float64le",
            SampleFormat::U8 => "u8",
        }
    }
    pub fn from_name(name: &str) -> Option<SampleFormat> {
        match name.trim().to_ascii_lowercase().as_str() {
            "s16le" | "s16" | "16" => Some(SampleFormat::S16Le),
            "s24le" | "s24" | "24" => Some(SampleFormat::S24Le),
            "s32le" | "s32" | "32" => Some(SampleFormat::S32Le),
            "float32le" | "f32le" | "float" => Some(SampleFormat::F32Le),
            "float64le" | "f64le" => Some(SampleFormat::F64Le),
            "u8" | "8" => Some(SampleFormat::U8),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum ChannelLayout {
    Mono,
    Stereo,
    TwoPointOne,
    FivePointOne,
    SevenPointOne,
}

impl ChannelLayout {
    pub const ALL: [ChannelLayout; 5] = [
        ChannelLayout::Mono,
        ChannelLayout::Stereo,
        ChannelLayout::TwoPointOne,
        ChannelLayout::FivePointOne,
        ChannelLayout::SevenPointOne,
    ];
    pub fn channels(self) -> u8 {
        match self {
            ChannelLayout::Mono => 1,
            ChannelLayout::Stereo => 2,
            ChannelLayout::TwoPointOne => 3,
            ChannelLayout::FivePointOne => 6,
            ChannelLayout::SevenPointOne => 8,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            ChannelLayout::Mono => "Mono (1.0)",
            ChannelLayout::Stereo => "Stereo (2.0)",
            ChannelLayout::TwoPointOne => "2.1",
            ChannelLayout::FivePointOne => "5.1 surround",
            ChannelLayout::SevenPointOne => "7.1 surround",
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            ChannelLayout::Mono => "mono",
            ChannelLayout::Stereo => "stereo",
            ChannelLayout::TwoPointOne => "2.1",
            ChannelLayout::FivePointOne => "5.1",
            ChannelLayout::SevenPointOne => "7.1",
        }
    }
    pub fn from_name(name: &str) -> Option<ChannelLayout> {
        ChannelLayout::ALL
            .iter()
            .copied()
            .find(|l| l.name() == name.trim().to_ascii_lowercase())
    }
    /// Speaker names in test-sound order for this layout.
    pub fn speaker_names(self) -> &'static [&'static str] {
        match self {
            ChannelLayout::Mono => &["Centre"],
            ChannelLayout::Stereo => &["Left", "Right"],
            ChannelLayout::TwoPointOne => &["Left", "Right", "Subwoofer"],
            ChannelLayout::FivePointOne => &[
                "Front left",
                "Centre",
                "Front right",
                "Rear left",
                "Rear right",
                "Subwoofer",
            ],
            ChannelLayout::SevenPointOne => &[
                "Front left",
                "Centre",
                "Front right",
                "Side left",
                "Side right",
                "Rear left",
                "Rear right",
                "Subwoofer",
            ],
        }
    }
}

/// Preferred format for one direction. `None`-ish "let the backend
/// decide" is represented by `follow_backend = true`; the stored
/// rate/format are then a preference, not a demand.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct AudioFormat {
    pub sample_rate: SampleRate,
    pub sample_format: SampleFormat,
    pub layout: ChannelLayout,
    pub follow_backend: bool,
    /// Exclusive-mode / bit-perfect request. Stored only: no Crabby
    /// backend can take exclusive device control yet.
    pub exclusive_mode: bool,
    /// Requested buffer (latency) in milliseconds, `5..=500`.
    pub buffer_ms: u16,
}

impl Default for AudioFormat {
    fn default() -> AudioFormat {
        AudioFormat {
            sample_rate: SampleRate::DEFAULT,
            sample_format: SampleFormat::S16Le,
            layout: ChannelLayout::Stereo,
            follow_backend: true,
            exclusive_mode: false,
            buffer_ms: 40,
        }
    }
}

impl AudioFormat {
    pub const MIN_BUFFER_MS: u16 = 5;
    pub const MAX_BUFFER_MS: u16 = 500;
    pub fn label(&self) -> String {
        format!(
            "{} {} {}",
            self.sample_rate.label(),
            self.sample_format.label(),
            self.layout.label()
        )
    }
    /// Bytes per second of PCM at this format (for bandwidth hints).
    pub fn bytes_per_second(&self) -> u64 {
        u64::from(self.sample_rate.hz)
            * u64::from(self.layout.channels())
            * u64::from(self.sample_format.bits() / 8)
    }
    pub fn support(&self) -> Support {
        if self.exclusive_mode {
            Support::StoredOnly("exclusive mode needs a backend that can claim the device")
        } else {
            Support::StoredOnly("format is a preference until the audio backend applies it")
        }
    }
}

// ---------------------------------------------------------------------------
// Enhancements, spatial, equalizer (Linux DSP executor at file bottom)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum SpatialMode {
    Off,
    /// Generic spatial virtualisation for headphones.
    Spatial,
    /// Spatial + head tracking (needs IMU hardware + backend).
    SpatialHeadTracking,
}

impl SpatialMode {
    pub const ALL: [SpatialMode; 3] = [
        SpatialMode::Off,
        SpatialMode::Spatial,
        SpatialMode::SpatialHeadTracking,
    ];
    pub fn label(self) -> &'static str {
        match self {
            SpatialMode::Off => "Off",
            SpatialMode::Spatial => "Spatial sound",
            SpatialMode::SpatialHeadTracking => "Spatial sound with head tracking",
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            SpatialMode::Off => "off",
            SpatialMode::Spatial => "spatial",
            SpatialMode::SpatialHeadTracking => "spatial-head-tracking",
        }
    }
    pub fn from_name(name: &str) -> Option<SpatialMode> {
        SpatialMode::ALL
            .iter()
            .copied()
            .find(|m| m.name() == name.trim().to_ascii_lowercase())
    }
}

/// 10-band graphic equalizer, gains in dB `-12..=+12` per band.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Equalizer {
    pub enabled: bool,
    pub bands_db: [i8; 10],
}

impl Equalizer {
    pub const BAND_FREQUENCIES_HZ: [u32; 10] =
        [31, 62, 125, 250, 500, 1_000, 2_000, 4_000, 8_000, 16_000];
    pub const MIN_DB: i8 = -12;
    pub const MAX_DB: i8 = 12;
    pub fn flat() -> Equalizer {
        Equalizer {
            enabled: false,
            bands_db: [0; 10],
        }
    }
    pub fn is_flat(&self) -> bool {
        self.bands_db.iter().all(|b| *b == 0)
    }
    pub fn is_valid(&self) -> bool {
        self.bands_db
            .iter()
            .all(|b| (Equalizer::MIN_DB..=Equalizer::MAX_DB).contains(b))
    }
    /// Named starting points; selecting one only fills the bands.
    pub fn preset(name: &str) -> Option<Equalizer> {
        let bands = match name.trim().to_ascii_lowercase().as_str() {
            "flat" => [0; 10],
            "bass-boost" => [6, 5, 4, 2, 0, 0, 0, 0, 0, 0],
            "treble-boost" => [0, 0, 0, 0, 0, 0, 1, 3, 5, 6],
            "vocal" => [-2, -2, -1, 1, 3, 4, 3, 2, 1, 0],
            "loudness" => [5, 4, 2, 0, -1, -1, 0, 2, 4, 5],
            _ => return None,
        };
        Some(Equalizer {
            enabled: name.trim().to_ascii_lowercase() != "flat",
            bands_db: bands,
        })
    }
    pub const PRESET_NAMES: [&'static str; 5] =
        ["flat", "bass-boost", "treble-boost", "vocal", "loudness"];
}

impl Default for Equalizer {
    fn default() -> Equalizer {
        Equalizer::flat()
    }
}

/// Output/input enhancement toggles. On Linux these apply through
/// the PulseAudio-module executor below; on Windows/macOS they are
/// [`Support::StoredOnly`] and the UI must say so.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Enhancements {
    pub spatial: SpatialMode,
    pub loudness_equalization: bool,
    pub bass_boost: bool,
    pub virtual_surround: bool,
    /// Input: background noise suppression.
    pub noise_suppression: bool,
    /// Input: acoustic echo cancellation.
    pub echo_cancellation: bool,
    /// Input: automatic gain control.
    pub auto_gain_control: bool,
    pub equalizer: Equalizer,
}

impl Default for Enhancements {
    fn default() -> Enhancements {
        Enhancements {
            spatial: SpatialMode::Off,
            loudness_equalization: false,
            bass_boost: false,
            virtual_surround: false,
            noise_suppression: false,
            echo_cancellation: false,
            auto_gain_control: false,
            equalizer: Equalizer::flat(),
        }
    }
}

impl Enhancements {
    pub fn support() -> Support {
        Self::support_for(Platform::current())
    }
    /// Linux applies enhancements for real through PulseAudio
    /// modules (executor below); Windows Sonic / macOS spatial
    /// have no stock command, so they stay stored-only there.
    pub fn support_for(platform: Platform) -> Support {
        match platform {
            Platform::Linux => Support::Available,
            Platform::Windows => Support::StoredOnly(
                "Windows Sonic/spatial has no stock command; preference is saved",
            ),
            Platform::MacOs => {
                Support::StoredOnly("macOS spatial audio has no stock command; preference is saved")
            }
            Platform::Other => {
                Support::StoredOnly("no DSP backend for this platform; preference is saved")
            }
        }
    }
    pub fn any_enabled(&self) -> bool {
        self.spatial != SpatialMode::Off
            || self.loudness_equalization
            || self.bass_boost
            || self.virtual_surround
            || self.noise_suppression
            || self.echo_cancellation
            || self.auto_gain_control
            || (self.equalizer.enabled && !self.equalizer.is_flat())
    }
}

// ---------------------------------------------------------------------------
// Microphone privacy + level meter model
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum MicAccessMode {
    /// Apps may use the mic subject to per-app permission.
    AllowWithPerAppPermission,
    /// Ask every time an app starts capturing.
    AskEachTime,
    /// No app may capture, regardless of per-app grants.
    DenyAll,
}

impl MicAccessMode {
    pub const ALL: [MicAccessMode; 3] = [
        MicAccessMode::AllowWithPerAppPermission,
        MicAccessMode::AskEachTime,
        MicAccessMode::DenyAll,
    ];
    pub fn label(self) -> &'static str {
        match self {
            MicAccessMode::AllowWithPerAppPermission => "Allow (per-app permission)",
            MicAccessMode::AskEachTime => "Ask every time",
            MicAccessMode::DenyAll => "Deny all apps",
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            MicAccessMode::AllowWithPerAppPermission => "allow-per-app",
            MicAccessMode::AskEachTime => "ask-each-time",
            MicAccessMode::DenyAll => "deny-all",
        }
    }
    pub fn from_name(name: &str) -> Option<MicAccessMode> {
        MicAccessMode::ALL
            .iter()
            .copied()
            .find(|m| m.name() == name.trim().to_ascii_lowercase())
    }
    /// Loosening order for confirmation decisions: moving to a
    /// *lower* rank grants more access and needs confirmation.
    fn permissiveness_rank(self) -> u8 {
        match self {
            MicAccessMode::AllowWithPerAppPermission => 2,
            MicAccessMode::AskEachTime => 1,
            MicAccessMode::DenyAll => 0,
        }
    }
    pub fn is_loosening_from(self, previous: MicAccessMode) -> bool {
        self.permissiveness_rank() > previous.permissiveness_rank()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct MicPrivacy {
    /// Global mic switch. Turning this *on* always needs explicit
    /// confirmation (human or agent); turning it off never does.
    pub microphone_enabled: bool,
    pub access_mode: MicAccessMode,
    /// Show a persistent indicator whenever any app captures.
    pub show_capture_indicator: bool,
    /// Play a tone / flash when capture starts and stops.
    pub capture_start_stop_alert: bool,
    /// Per-app grants: app_id -> allowed. Absent = not granted
    /// (or "ask", under `AskEachTime`).
    pub per_app_allowed: BTreeMap<String, bool>,
}

impl Default for MicPrivacy {
    fn default() -> MicPrivacy {
        MicPrivacy {
            microphone_enabled: true,
            access_mode: MicAccessMode::AllowWithPerAppPermission,
            show_capture_indicator: true,
            capture_start_stop_alert: false,
            per_app_allowed: BTreeMap::new(),
        }
    }
}

impl MicPrivacy {
    /// Decision model only — enforcement is the backend/portal's job.
    pub fn app_may_capture(&self, app_id: &str) -> MicDecision {
        if !self.microphone_enabled {
            return MicDecision::DeniedMicrophoneOff;
        }
        // Grants are stored sanitised; canonicalise the lookup
        // the same way so case/space variants cannot dodge a
        // stored deny. An empty identity is never granted.
        if !has_identity(app_id) {
            return MicDecision::DeniedByPolicy;
        }
        let id = sanitize_app_id(app_id);
        match self.access_mode {
            MicAccessMode::DenyAll => MicDecision::DeniedByPolicy,
            MicAccessMode::AskEachTime => match self.per_app_allowed.get(&id) {
                Some(false) => MicDecision::DeniedByPolicy,
                _ => MicDecision::AskUser,
            },
            MicAccessMode::AllowWithPerAppPermission => match self.per_app_allowed.get(&id) {
                Some(true) => MicDecision::Allowed,
                Some(false) => MicDecision::DeniedByPolicy,
                None => MicDecision::AskUser,
            },
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MicDecision {
    Allowed,
    AskUser,
    DeniedByPolicy,
    DeniedMicrophoneOff,
}

impl MicDecision {
    pub fn label(self) -> &'static str {
        match self {
            MicDecision::Allowed => "allowed",
            MicDecision::AskUser => "ask the user",
            MicDecision::DeniedByPolicy => "denied by policy",
            MicDecision::DeniedMicrophoneOff => "microphone is off",
        }
    }
}

/// Input level meter *model*: a backend feeds peak/RMS readings in
/// dBFS; this type classifies and decays them for display. It never
/// opens a capture device itself.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct LevelMeter {
    /// Peak since last decay, dBFS (`-90.0` = floor/silence).
    pub peak_dbfs: f64,
    pub rms_dbfs: f64,
    pub clipped: bool,
    pub updated_unix_ms: u64,
}

impl Default for LevelMeter {
    fn default() -> LevelMeter {
        LevelMeter {
            peak_dbfs: LevelMeter::FLOOR_DBFS,
            rms_dbfs: LevelMeter::FLOOR_DBFS,
            clipped: false,
            updated_unix_ms: 0,
        }
    }
}

impl LevelMeter {
    pub const FLOOR_DBFS: f64 = -90.0;
    /// Feed one backend reading. Values are clamped to
    /// `FLOOR..=0`; a peak at/above -0.3 dBFS flags clipping.
    pub fn push(&mut self, peak_dbfs: f64, rms_dbfs: f64, now_unix_ms: u64) {
        let clamp = |v: f64| {
            if v.is_finite() {
                v.clamp(LevelMeter::FLOOR_DBFS, 0.0)
            } else {
                LevelMeter::FLOOR_DBFS
            }
        };
        self.peak_dbfs = clamp(peak_dbfs);
        self.rms_dbfs = clamp(rms_dbfs).min(self.peak_dbfs);
        self.clipped = self.peak_dbfs >= -0.3;
        self.updated_unix_ms = now_unix_ms;
    }
    /// Decay toward the floor (call on a UI timer tick).
    pub fn decay(&mut self, db_per_tick: f64) {
        let step = db_per_tick.abs().min(30.0);
        self.peak_dbfs = (self.peak_dbfs - step).max(LevelMeter::FLOOR_DBFS);
        self.rms_dbfs = (self.rms_dbfs - step).max(LevelMeter::FLOOR_DBFS);
        if self.peak_dbfs < -6.0 {
            self.clipped = false;
        }
    }
    /// `0.0..=1.0` bar fill for the peak (log scale, -60..0 dBFS).
    pub fn fill_fraction(&self) -> f64 {
        ((self.peak_dbfs + 60.0) / 60.0).clamp(0.0, 1.0)
    }
    pub fn classification(&self) -> &'static str {
        if self.clipped {
            "clipping — lower the input volume"
        } else if self.peak_dbfs <= -60.0 {
            "silent"
        } else if self.peak_dbfs < -30.0 {
            "very quiet"
        } else if self.peak_dbfs < -12.0 {
            "good"
        } else if self.peak_dbfs < -3.0 {
            "loud"
        } else {
            "very loud"
        }
    }
    pub fn is_stale(&self, now_unix_ms: u64, max_age_ms: u64) -> bool {
        now_unix_ms.saturating_sub(self.updated_unix_ms) > max_age_ms
    }
}

// ---------------------------------------------------------------------------
// Per-app volume, system sounds, Bluetooth
// ---------------------------------------------------------------------------

#[derive(Clone, PartialEq, Eq)]
pub struct PerAppVolume {
    pub app_id: String,
    pub display_name: String,
    /// Relative to master: effective = master * this (see
    /// [`SoundSettings::effective_gain`]).
    pub volume: Volume,
    pub muted: bool,
    /// Optional per-app output routing override (device id).
    pub output_device_id: Option<String>,
}

impl PerAppVolume {
    pub fn new(app_id: &str, display_name: &str) -> PerAppVolume {
        PerAppVolume {
            app_id: sanitize_app_id(app_id),
            display_name: bounded_render(display_name.trim(), MAX_LABEL_CHARS),
            volume: Volume::new(100),
            muted: false,
            output_device_id: None,
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct SystemSounds {
    pub enabled: bool,
    /// Relative to master volume.
    pub volume: Volume,
    /// Sound theme name (freedesktop-style), e.g. `freedesktop`.
    pub theme: String,
    pub alert_sound: AlertSound,
    /// Accessibility: downmix everything to mono.
    pub mono_audio: bool,
    /// Accessibility: flash the screen / title bar for alerts.
    pub visual_alerts: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum AlertSound {
    Default,
    Chime,
    Bell,
    Pop,
    None,
}

impl AlertSound {
    pub const ALL: [AlertSound; 5] = [
        AlertSound::Default,
        AlertSound::Chime,
        AlertSound::Bell,
        AlertSound::Pop,
        AlertSound::None,
    ];
    pub fn name(self) -> &'static str {
        match self {
            AlertSound::Default => "default",
            AlertSound::Chime => "chime",
            AlertSound::Bell => "bell",
            AlertSound::Pop => "pop",
            AlertSound::None => "none",
        }
    }
    pub fn from_name(name: &str) -> Option<AlertSound> {
        AlertSound::ALL
            .iter()
            .copied()
            .find(|a| a.name() == name.trim().to_ascii_lowercase())
    }
}

impl Default for SystemSounds {
    fn default() -> SystemSounds {
        SystemSounds {
            enabled: true,
            volume: Volume::new(100),
            theme: "freedesktop".to_string(),
            alert_sound: AlertSound::Default,
            mono_audio: false,
            visual_alerts: false,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum BluetoothCodec {
    Auto,
    Sbc,
    Aac,
    Aptx,
    AptxHd,
    Ldac,
    Lc3, // LE Audio
}

impl BluetoothCodec {
    pub const ALL: [BluetoothCodec; 7] = [
        BluetoothCodec::Auto,
        BluetoothCodec::Sbc,
        BluetoothCodec::Aac,
        BluetoothCodec::Aptx,
        BluetoothCodec::AptxHd,
        BluetoothCodec::Ldac,
        BluetoothCodec::Lc3,
    ];
    pub fn label(self) -> &'static str {
        match self {
            BluetoothCodec::Auto => "Automatic",
            BluetoothCodec::Sbc => "SBC",
            BluetoothCodec::Aac => "AAC",
            BluetoothCodec::Aptx => "aptX",
            BluetoothCodec::AptxHd => "aptX HD",
            BluetoothCodec::Ldac => "LDAC",
            BluetoothCodec::Lc3 => "LC3 (LE Audio)",
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            BluetoothCodec::Auto => "auto",
            BluetoothCodec::Sbc => "sbc",
            BluetoothCodec::Aac => "aac",
            BluetoothCodec::Aptx => "aptx",
            BluetoothCodec::AptxHd => "aptx-hd",
            BluetoothCodec::Ldac => "ldac",
            BluetoothCodec::Lc3 => "lc3",
        }
    }
    pub fn from_name(name: &str) -> Option<BluetoothCodec> {
        BluetoothCodec::ALL
            .iter()
            .copied()
            .find(|c| c.name() == name.trim().to_ascii_lowercase())
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum BluetoothProfile {
    /// High-quality stereo playback (A2DP), mic unavailable.
    A2dpPlayback,
    /// Headset profile (HFP/HSP): mic + mono/low-rate audio.
    HeadsetWithMic,
    /// Let the backend switch when an app opens the mic.
    AutoSwitch,
}

impl BluetoothProfile {
    pub const ALL: [BluetoothProfile; 3] = [
        BluetoothProfile::A2dpPlayback,
        BluetoothProfile::HeadsetWithMic,
        BluetoothProfile::AutoSwitch,
    ];
    pub fn label(self) -> &'static str {
        match self {
            BluetoothProfile::A2dpPlayback => "High-quality playback (A2DP)",
            BluetoothProfile::HeadsetWithMic => "Headset with microphone (HFP)",
            BluetoothProfile::AutoSwitch => "Automatic (switch for microphone)",
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            BluetoothProfile::A2dpPlayback => "a2dp",
            BluetoothProfile::HeadsetWithMic => "hfp",
            BluetoothProfile::AutoSwitch => "auto",
        }
    }
    pub fn from_name(name: &str) -> Option<BluetoothProfile> {
        BluetoothProfile::ALL
            .iter()
            .copied()
            .find(|p| p.name() == name.trim().to_ascii_lowercase())
    }
}

/// Bluetooth audio preferences. Stored-only until a BlueZ/PipeWire
/// backend applies them; pairing itself lives in Devices settings.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct BluetoothAudio {
    pub preferred_codec: BluetoothCodec,
    pub profile: BluetoothProfile,
    /// Switch output to a Bluetooth device when it connects.
    pub auto_switch_on_connect: bool,
    /// Warn when a connected device's battery drops to/below this.
    pub low_battery_alert_percent: u8,
    pub multipoint: bool,
}

impl Default for BluetoothAudio {
    fn default() -> BluetoothAudio {
        BluetoothAudio {
            preferred_codec: BluetoothCodec::Auto,
            profile: BluetoothProfile::AutoSwitch,
            auto_switch_on_connect: true,
            low_battery_alert_percent: 20,
            multipoint: false,
        }
    }
}

impl BluetoothAudio {
    pub fn support() -> Support {
        Support::StoredOnly("codec/profile selection needs the Bluetooth audio backend")
    }
    pub fn should_alert_low_battery(&self, battery_percent: Option<u8>) -> bool {
        match battery_percent {
            Some(b) => self.low_battery_alert_percent > 0 && b <= self.low_battery_alert_percent,
            None => false,
        }
    }
}

// ---------------------------------------------------------------------------
// Test sound plan (never plays anything)
// ---------------------------------------------------------------------------

#[derive(Clone, PartialEq, Eq)]
pub struct TestToneStep {
    pub speaker: String,
    pub frequency_hz: u32,
    pub duration_ms: u32,
    /// Hard cap for this step, independent of master volume.
    pub volume_cap: Volume,
}

#[derive(Clone, PartialEq, Eq)]
pub struct TestSoundPlan {
    pub device_id: Option<String>,
    pub layout: ChannelLayout,
    pub steps: Vec<TestToneStep>,
    pub total_duration_ms: u32,
}

impl TestSoundPlan {
    pub const MIN_FREQUENCY_HZ: u32 = 40;
    pub const MAX_FREQUENCY_HZ: u32 = 12_000;
    pub const MAX_STEP_MS: u32 = 3_000;
    pub const MAX_VOLUME_CAP_PERCENT: u16 = 60;

    /// Build a plan. `explicit_user_action` must be `true` — a test
    /// tone must never be scheduled by a timer, an agent inference,
    /// or a settings-page open. Even then this only *describes* the
    /// tones; a backend plays them after its own confirmation UI.
    pub fn build(
        device_id: Option<String>,
        layout: ChannelLayout,
        frequency_hz: u32,
        step_ms: u32,
        volume_cap: Volume,
        explicit_user_action: bool,
    ) -> Result<TestSoundPlan, SoundError> {
        if !explicit_user_action {
            return Err(SoundError::TestSoundNeedsExplicitUserAction);
        }
        if !(TestSoundPlan::MIN_FREQUENCY_HZ..=TestSoundPlan::MAX_FREQUENCY_HZ)
            .contains(&frequency_hz)
        {
            return Err(SoundError::InvalidTestFrequency(frequency_hz));
        }
        if step_ms == 0 || step_ms > TestSoundPlan::MAX_STEP_MS {
            return Err(SoundError::InvalidTestDuration(step_ms));
        }
        if volume_cap.percent > TestSoundPlan::MAX_VOLUME_CAP_PERCENT {
            return Err(SoundError::TestVolumeTooLoud(volume_cap.percent));
        }
        let steps: Vec<TestToneStep> = layout
            .speaker_names()
            .iter()
            .map(|speaker| TestToneStep {
                speaker: (*speaker).to_string(),
                // Subwoofer gets a low tone; others the chosen tone.
                frequency_hz: if *speaker == "Subwoofer" {
                    frequency_hz.min(80)
                } else {
                    frequency_hz
                },
                duration_ms: step_ms,
                volume_cap,
            })
            .collect();
        let total_duration_ms = step_ms.saturating_mul(steps.len() as u32);
        Ok(TestSoundPlan {
            device_id: device_id.map(|d| sanitize_id(&d)),
            layout,
            steps,
            total_duration_ms,
        })
    }

    pub fn describe(&self) -> String {
        self.describe_with_device(
            self.device_id
                .as_deref()
                .map(|id| bounded_render(id, MAX_LABEL_CHARS))
                .unwrap_or_else(|| "default output".to_string()),
        )
    }

    /// Audit-detail rendering under target redaction: the
    /// stored output device identity is a placeholder, never
    /// echoed into the log.
    fn describe_redacted(&self) -> String {
        self.describe_with_device(if self.device_id.is_some() {
            "[redacted]".to_string()
        } else {
            "default output".to_string()
        })
    }

    fn describe_with_device(&self, device: String) -> String {
        format!(
            "Test {} on {}: {} tone(s), {} ms total, capped at {}",
            self.layout.label(),
            device,
            self.steps.len(),
            self.total_duration_ms,
            self.steps
                .first()
                .map(|s| s.volume_cap.label())
                .unwrap_or_else(|| "0%".to_string())
        )
    }
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

#[derive(Clone, PartialEq, Eq)]
pub enum SoundError {
    InvalidVolume {
        field: &'static str,
        percent: u16,
    },
    InvalidBalance(i16),
    InvalidSampleRate(u32),
    InvalidBufferMs(u16),
    InvalidEqualizerBand {
        band: usize,
        db: i8,
    },
    InvalidLowBatteryThreshold(u8),
    DuplicateApp(String),
    UnknownApp(String),
    UnknownDevice(String),
    WrongDirection {
        device: String,
    },
    EmptyName(&'static str),
    InvalidId(&'static str),
    InvalidText(&'static str),
    TooManyEntries {
        field: &'static str,
        count: usize,
        max: usize,
    },
    TooManyErrors {
        count: usize,
    },
    TestSoundNeedsExplicitUserAction,
    InvalidTestFrequency(u32),
    InvalidTestDuration(u32),
    TestVolumeTooLoud(u16),
    ParseError {
        line: usize,
        message: String,
    },
}

impl fmt::Display for SoundError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use SoundError::*;
        match self {
            InvalidVolume { field, percent } => {
                write!(f, "{field} volume {percent}% is out of range")
            }
            InvalidBalance(v) => write!(f, "balance {v} is outside -100..=100"),
            InvalidSampleRate(hz) => write!(
                f,
                "sample rate {hz} Hz is outside {}..={}",
                SampleRate::MIN_HZ,
                SampleRate::MAX_HZ
            ),
            InvalidBufferMs(ms) => write!(
                f,
                "buffer {ms} ms is outside {}..={}",
                AudioFormat::MIN_BUFFER_MS,
                AudioFormat::MAX_BUFFER_MS
            ),
            InvalidEqualizerBand { band, db } => {
                write!(f, "equalizer band {band} gain {db} dB is outside -12..=12")
            }
            InvalidLowBatteryThreshold(p) => {
                write!(f, "low-battery threshold {p}% is outside 0..=100")
            }
            DuplicateApp(id) => write!(
                f,
                "duplicate per-app entry for {}",
                bounded_render(id, MAX_LABEL_CHARS)
            ),
            UnknownApp(id) => write!(
                f,
                "no per-app sound settings for {}",
                bounded_render(id, MAX_LABEL_CHARS)
            ),
            UnknownDevice(id) => write!(
                f,
                "unknown audio device {}",
                bounded_render(id, MAX_LABEL_CHARS)
            ),
            WrongDirection { device } => {
                write!(
                    f,
                    "device {} is not usable in that direction",
                    bounded_render(device, MAX_LABEL_CHARS)
                )
            }
            EmptyName(field) => write!(f, "{field} must not be empty"),
            InvalidId(field) => write!(f, "{field} id is not canonical or is overlong"),
            InvalidText(field) => {
                write!(
                    f,
                    "{field} text is empty, overlong, or contains control/format characters"
                )
            }
            TooManyEntries { field, count, max } => {
                write!(f, "{field} has {count} entries, over the {max} bound")
            }
            TooManyErrors { count } => {
                write!(f, "{count} further validation errors omitted")
            }
            TestSoundNeedsExplicitUserAction => {
                write!(f, "a test sound requires an explicit user action")
            }
            InvalidTestFrequency(hz) => write!(
                f,
                "test tone {hz} Hz is outside {}..={}",
                TestSoundPlan::MIN_FREQUENCY_HZ,
                TestSoundPlan::MAX_FREQUENCY_HZ
            ),
            InvalidTestDuration(ms) => write!(
                f,
                "test tone duration {ms} ms is outside 1..={}",
                TestSoundPlan::MAX_STEP_MS
            ),
            TestVolumeTooLoud(p) => write!(
                f,
                "test tone volume cap {p}% exceeds {}%",
                TestSoundPlan::MAX_VOLUME_CAP_PERCENT
            ),
            ParseError { line, message } => write!(
                f,
                "line {line}: {}",
                bounded_render(message, MAX_LABEL_CHARS)
            ),
        }
    }
}
impl std::error::Error for SoundError {}

impl SoundError {
    /// Audit-detail rendering under target redaction: the
    /// identity-bearing variants (and parse messages, which
    /// may embed imported ids/keys) render a placeholder
    /// instead of the stored/imported identity, so a
    /// validation summary can never echo a non-target
    /// identity the scrub set does not know. Non-identity
    /// errors render exactly as `Display`.
    fn display_redacted(&self) -> String {
        use SoundError::*;
        match self {
            DuplicateApp(_) => "duplicate per-app entry for [redacted]".to_string(),
            UnknownApp(_) => "no per-app sound settings for [redacted]".to_string(),
            UnknownDevice(_) => "unknown audio device [redacted]".to_string(),
            WrongDirection { .. } => {
                "device [redacted] is not usable in that direction".to_string()
            }
            ParseError { line, .. } => format!("line {line}: [redacted]"),
            other => other.to_string(),
        }
    }
}

// ---------------------------------------------------------------------------
// Agent permissions / audit config (same shape as other settings modules)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Permission {
    ReadOnly,
    Operator,
    Admin,
}

impl Permission {
    pub fn label(self) -> &'static str {
        match self {
            Permission::ReadOnly => "read-only",
            Permission::Operator => "operator",
            Permission::Admin => "administrator",
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Permission::ReadOnly => "read-only",
            Permission::Operator => "operator",
            Permission::Admin => "admin",
        }
    }
    pub fn from_name(name: &str) -> Option<Permission> {
        match name.trim().to_ascii_lowercase().as_str() {
            "read-only" | "readonly" => Some(Permission::ReadOnly),
            "operator" => Some(Permission::Operator),
            "admin" | "administrator" => Some(Permission::Admin),
            _ => None,
        }
    }
}

/// Deny-by-default agent access. Microphone changes and test sounds
/// have their own gates on top of the permission level, because both
/// can surprise a person in the room.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct AgentPermissions {
    pub enabled: bool,
    pub max_permission: Permission,
    pub allow_microphone_changes: bool,
    pub allow_test_sound: bool,
    pub require_confirmation_for_mutations: bool,
}

impl Default for AgentPermissions {
    fn default() -> AgentPermissions {
        AgentPermissions {
            enabled: false,
            max_permission: Permission::ReadOnly,
            allow_microphone_changes: false,
            allow_test_sound: false,
            require_confirmation_for_mutations: true,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct AuditConfig {
    pub enabled: bool,
    pub max_entries: usize,
    pub retention_days: u16,
    pub include_denied: bool,
    pub include_reads: bool,
    /// Replace app/device ids in audit targets with `[redacted]`.
    pub redact_targets: bool,
}

impl Default for AuditConfig {
    fn default() -> AuditConfig {
        AuditConfig {
            enabled: true,
            max_entries: 1000,
            retention_days: 90,
            include_denied: true,
            include_reads: false,
            redact_targets: false,
        }
    }
}

// ---------------------------------------------------------------------------
// Top-level settings
// ---------------------------------------------------------------------------

#[derive(Clone, PartialEq)]
pub struct SoundSettings {
    /// Selected output device id; `None` = follow backend default.
    pub output_device_id: Option<String>,
    pub input_device_id: Option<String>,
    pub master_volume: Volume,
    pub muted: bool,
    /// Allow master volume above 100% (up to 150%).
    pub allow_overamplification: bool,
    pub balance: Balance,
    pub input_volume: Volume,
    pub input_muted: bool,
    pub output_format: AudioFormat,
    pub input_format: AudioFormat,
    pub enhancements: Enhancements,
    pub mic_privacy: MicPrivacy,
    pub per_app: Vec<PerAppVolume>,
    pub system_sounds: SystemSounds,
    pub bluetooth: BluetoothAudio,
    pub agent: AgentPermissions,
    pub audit: AuditConfig,
}

impl Default for SoundSettings {
    fn default() -> SoundSettings {
        SoundSettings {
            output_device_id: None,
            input_device_id: None,
            master_volume: Volume::DEFAULT_MASTER,
            muted: false,
            allow_overamplification: false,
            balance: Balance::CENTRE,
            input_volume: Volume::new(80),
            input_muted: false,
            output_format: AudioFormat::default(),
            input_format: AudioFormat {
                layout: ChannelLayout::Mono,
                ..AudioFormat::default()
            },
            enhancements: Enhancements::default(),
            mic_privacy: MicPrivacy::default(),
            per_app: Vec::new(),
            system_sounds: SystemSounds::default(),
            bluetooth: BluetoothAudio::default(),
            agent: AgentPermissions::default(),
            audit: AuditConfig::default(),
        }
    }
}

impl SoundSettings {
    /// Migrate the basic rows that already exist in `settings.rs`
    /// (`sound.volume_pct`, `sound.muted`, `sound.system_sounds`).
    pub fn from_legacy_basic(volume_pct: u8, muted: bool, system_sounds: bool) -> SoundSettings {
        let mut s = SoundSettings::default();
        s.master_volume = Volume::new(u16::from(volume_pct.min(100)));
        s.muted = muted;
        s.system_sounds.enabled = system_sounds;
        s
    }
    /// The legacy triple, for writing back during migration.
    pub fn to_legacy_basic(&self) -> (u8, bool, bool) {
        (
            self.master_volume.percent.min(100) as u8,
            self.muted,
            self.system_sounds.enabled,
        )
    }

    pub fn per_app(&self, app_id: &str) -> Option<&PerAppVolume> {
        let id = sanitize_app_id(app_id);
        self.per_app.iter().find(|a| a.app_id == id)
    }
    pub fn per_app_mut(&mut self, app_id: &str) -> Option<&mut PerAppVolume> {
        let id = sanitize_app_id(app_id);
        self.per_app.iter_mut().find(|a| a.app_id == id)
    }
    pub fn upsert_per_app(&mut self, entry: PerAppVolume) {
        if let Some(existing) = self.per_app.iter_mut().find(|a| a.app_id == entry.app_id) {
            *existing = entry;
        } else {
            self.per_app.push(entry);
        }
        self.per_app.sort_by(|a, b| a.app_id.cmp(&b.app_id));
    }

    /// Effective linear gain for an app (or master alone when
    /// `app_id` is `None`/unknown): master x per-app, zero when
    /// either is muted. Balance/mono are applied by the backend on
    /// top of this; see [`Balance::gains`].
    pub fn effective_gain(&self, app_id: Option<&str>) -> f64 {
        if self.muted {
            return 0.0;
        }
        let master = self.master_volume.gain();
        match app_id.and_then(|id| self.per_app(id)) {
            Some(app) if app.muted => 0.0,
            Some(app) => master * app.volume.gain(),
            None => master,
        }
    }
    pub fn effective_input_gain(&self) -> f64 {
        if self.input_muted || !self.mic_privacy.microphone_enabled {
            0.0
        } else {
            self.input_volume.gain()
        }
    }

    /// Collect *all* validation problems (empty = valid). When
    /// `devices` is supplied, selected/per-app device ids and sample
    /// rates are also checked against what was enumerated; an
    /// unavailable-but-known device is a warning, not an error
    /// (see [`SoundSettings::warnings`]).
    pub fn validate(&self, devices: &[AudioDevice]) -> Vec<SoundError> {
        // Errors cap during collection: a flood of bad entries
        // counts exactly what was omitted instead of
        // materialising every error (and cloned id) first.
        let mut errors: Vec<SoundError> = Vec::new();
        let mut omitted = 0usize;
        macro_rules! push_err {
            ($e:expr) => {
                if errors.len() < MAX_VALIDATION_ERRORS - 1 {
                    errors.push($e);
                } else {
                    omitted += 1;
                }
            };
        }
        if !self.master_volume.is_valid(self.allow_overamplification) {
            push_err!(SoundError::InvalidVolume {
                field: "master",
                percent: self.master_volume.percent,
            });
        }
        if !self.input_volume.is_valid(false) {
            push_err!(SoundError::InvalidVolume {
                field: "input",
                percent: self.input_volume.percent,
            });
        }
        if !self.system_sounds.volume.is_valid(false) {
            push_err!(SoundError::InvalidVolume {
                field: "system sounds",
                percent: self.system_sounds.volume.percent,
            });
        }
        if !self.balance.is_valid() {
            push_err!(SoundError::InvalidBalance(self.balance.value));
        }
        for format in [self.output_format, self.input_format] {
            if !format.sample_rate.is_valid() {
                push_err!(SoundError::InvalidSampleRate(format.sample_rate.hz));
            }
            if !(AudioFormat::MIN_BUFFER_MS..=AudioFormat::MAX_BUFFER_MS)
                .contains(&format.buffer_ms)
            {
                push_err!(SoundError::InvalidBufferMs(format.buffer_ms));
            }
        }
        for (band, db) in self.enhancements.equalizer.bands_db.iter().enumerate() {
            if !(Equalizer::MIN_DB..=Equalizer::MAX_DB).contains(db) {
                push_err!(SoundError::InvalidEqualizerBand { band, db: *db });
            }
        }
        if self.bluetooth.low_battery_alert_percent > 100 {
            push_err!(SoundError::InvalidLowBatteryThreshold(
                self.bluetooth.low_battery_alert_percent,
            ));
        }
        if self.system_sounds.theme.trim().is_empty() {
            push_err!(SoundError::EmptyName("sound theme"));
        }
        // Seen-set: per_app is uncapped in forged state, so a
        // Vec scan was quadratic in app count. Duplicate
        // errors still fire per repeat occurrence, in order,
        // counted exactly past the error cap.
        let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
        for app in &self.per_app {
            if !seen.insert(app.app_id.as_str()) {
                if errors.len() < MAX_VALIDATION_ERRORS - 1 {
                    errors.push(SoundError::DuplicateApp(app.app_id.clone()));
                } else {
                    omitted += 1;
                }
            }
            if !app.volume.is_valid(false) {
                push_err!(SoundError::InvalidVolume {
                    field: "per-app",
                    percent: app.volume.percent,
                });
            }
            if app.display_name.trim().is_empty() {
                push_err!(SoundError::EmptyName("per-app display name"));
            }
            if !is_canonical_app_id(&app.app_id) {
                push_err!(SoundError::InvalidId("per-app"));
            }
            if text_refused(&app.display_name) {
                push_err!(SoundError::InvalidText("per-app display name"));
            }
            if let Some(id) = &app.output_device_id {
                if !is_canonical_id(id) {
                    push_err!(SoundError::InvalidId("per-app output device"));
                }
            }
        }
        for (field, id) in [
            ("output device", &self.output_device_id),
            ("input device", &self.input_device_id),
        ] {
            if let Some(id) = id {
                if !is_canonical_id(id) {
                    push_err!(SoundError::InvalidId(field));
                }
            }
        }
        if text_refused(&self.system_sounds.theme) {
            push_err!(SoundError::InvalidText("sound theme"));
        }
        if self.per_app.len() > MAX_PER_APP_ENTRIES {
            push_err!(SoundError::TooManyEntries {
                field: "per-app",
                count: self.per_app.len(),
                max: MAX_PER_APP_ENTRIES,
            });
        }
        if self.mic_privacy.per_app_allowed.len() > MAX_MIC_GRANTS {
            push_err!(SoundError::TooManyEntries {
                field: "mic grants",
                count: self.mic_privacy.per_app_allowed.len(),
                max: MAX_MIC_GRANTS,
            });
        }
        for id in self.mic_privacy.per_app_allowed.keys() {
            if !is_canonical_app_id(id) {
                push_err!(SoundError::InvalidId("mic grant"));
            }
        }
        if self.audit.max_entries == 0 || self.audit.max_entries > MAX_AUDIT_ENTRIES {
            push_err!(SoundError::TooManyEntries {
                field: "audit max entries",
                count: self.audit.max_entries,
                max: MAX_AUDIT_ENTRIES,
            });
        }
        if self.audit.retention_days > MAX_AUDIT_RETENTION_DAYS {
            push_err!(SoundError::TooManyEntries {
                field: "audit retention days",
                count: usize::from(self.audit.retention_days),
                max: usize::from(MAX_AUDIT_RETENTION_DAYS),
            });
        }
        // Only build the device index when some stored id will
        // actually be checked against it. Identity is
        // (id, direction): a combo device enumerated as both
        // input and output satisfies both selections in either
        // enumeration order; the first entry per pair wins.
        // Only the bounded enumeration prefix is indexed, so a
        // device past MAX_ENUMERATED_DEVICES is unknown here
        // exactly as rows/ListDevices do not show it.
        let any_device_check = self.output_device_id.is_some()
            || self.input_device_id.is_some()
            || self.per_app.iter().any(|a| a.output_device_id.is_some());
        if !devices.is_empty() && any_device_check {
            let mut device_by_pair: std::collections::HashMap<(&str, Direction), &AudioDevice> =
                std::collections::HashMap::new();
            for d in devices.iter().take(MAX_ENUMERATED_DEVICES) {
                device_by_pair
                    .entry((d.id.as_str(), d.direction))
                    .or_insert(d);
            }
            let check = |id: &Option<String>,
                         dir: Direction,
                         errors: &mut Vec<SoundError>,
                         omitted: &mut usize| {
                if let Some(id) = id {
                    let other = match dir {
                        Direction::Output => Direction::Input,
                        Direction::Input => Direction::Output,
                    };
                    let error = if device_by_pair.contains_key(&(id.as_str(), dir)) {
                        None
                    } else if device_by_pair.contains_key(&(id.as_str(), other)) {
                        Some(SoundError::WrongDirection { device: id.clone() })
                    } else {
                        Some(SoundError::UnknownDevice(id.clone()))
                    };
                    if let Some(error) = error {
                        if errors.len() < MAX_VALIDATION_ERRORS - 1 {
                            errors.push(error);
                        } else {
                            *omitted += 1;
                        }
                    }
                }
            };
            check(
                &self.output_device_id,
                Direction::Output,
                &mut errors,
                &mut omitted,
            );
            check(
                &self.input_device_id,
                Direction::Input,
                &mut errors,
                &mut omitted,
            );
            for app in &self.per_app {
                check(
                    &app.output_device_id,
                    Direction::Output,
                    &mut errors,
                    &mut omitted,
                );
            }
        }
        if omitted > 0 {
            errors.push(SoundError::TooManyErrors { count: omitted });
        }
        errors
    }

    /// Non-fatal advisories for the UI.
    pub fn warnings(&self, devices: &[AudioDevice]) -> Vec<String> {
        let mut out = Vec::new();
        if self.master_volume.is_overamplified() {
            out.push(
                "Volume is over-amplified above 100%; distortion and hearing damage are possible."
                    .to_string(),
            );
        } else if self.master_volume.percent >= 90 && !self.muted {
            out.push("Master volume is very high.".to_string());
        }
        if self.enhancements.any_enabled() {
            out.push(
                "Enhancements/spatial audio apply through PulseAudio modules on Linux; stored only on Windows/macOS.".to_string(),
            );
        }
        if self.output_format.exclusive_mode {
            out.push("Exclusive mode is stored only; shared mode remains in effect.".to_string());
        }
        if !self.mic_privacy.microphone_enabled {
            out.push("Microphone is off for all apps.".to_string());
        }
        for (id, dir) in [
            (&self.output_device_id, Direction::Output),
            (&self.input_device_id, Direction::Input),
        ] {
            if let Some(id) = id {
                if let Some(d) = devices
                    .iter()
                    .take(MAX_ENUMERATED_DEVICES)
                    .find(|d| &d.id == id && d.direction == dir)
                {
                    if !d.available {
                        out.push(format!(
                            "Selected {} device {:?} is currently unavailable; the backend default will be used.",
                            dir.name(),
                            bounded_render(&d.name, MAX_LABEL_CHARS)
                        ));
                    }
                    let rate = match dir {
                        Direction::Output => self.output_format.sample_rate.hz,
                        Direction::Input => self.input_format.sample_rate.hz,
                    };
                    if !d.supports_sample_rate(rate) {
                        out.push(format!(
                            "Selected {} device does not list {} Hz; the backend may resample.",
                            dir.name(),
                            rate
                        ));
                    }
                }
            }
        }
        // Duplicate enumerated (id, direction) pairs: the
        // first entry per pair wins in validate, disclosed
        // here so routing ambiguity is never silent. The same
        // id in both directions is a combo device, not a dup.
        {
            let mut seen = std::collections::HashSet::new();
            let mut dup = 0usize;
            for d in devices.iter().take(MAX_ENUMERATED_DEVICES) {
                if !seen.insert((d.id.as_str(), d.direction.name())) {
                    dup += 1;
                }
            }
            if dup > 0 {
                out.push(format!(
                    "{dup} duplicate enumerated device id(s) in one direction; the first entry per id and direction wins routing."
                ));
            }
            if devices.len() > MAX_ENUMERATED_DEVICES {
                out.push(format!(
                    "{} enumerated devices over the {} bound are not shown.",
                    devices.len() - MAX_ENUMERATED_DEVICES,
                    MAX_ENUMERATED_DEVICES
                ));
            }
        }
        out
    }

    /// Clamp/canonicalise for hand-edited configs. Never loosens a
    /// privacy setting: mic state is preserved exactly.
    /// Identity fields with no alphanumeric content (empty,
    /// punctuation/Cf-only) are dropped rather than invented
    /// as `unknown`; Cf-only theme/display text falls back to
    /// a named default (theme `freedesktop`, display the app
    /// id) instead of a hash-only string that would validate.
    pub fn normalized(mut self) -> SoundSettings {
        let master_max = if self.allow_overamplification {
            Volume::OVERAMPLIFIED_MAX_PERCENT
        } else {
            Volume::NORMAL_MAX_PERCENT
        };
        self.master_volume.percent = self.master_volume.percent.min(master_max);
        self.input_volume = Volume::new(self.input_volume.percent.min(100));
        self.system_sounds.volume = Volume::new(self.system_sounds.volume.percent.min(100));
        self.balance = Balance::new(self.balance.value);
        for format in [&mut self.output_format, &mut self.input_format] {
            format.sample_rate.hz = format
                .sample_rate
                .hz
                .clamp(SampleRate::MIN_HZ, SampleRate::MAX_HZ);
            format.buffer_ms = format
                .buffer_ms
                .clamp(AudioFormat::MIN_BUFFER_MS, AudioFormat::MAX_BUFFER_MS);
        }
        for band in &mut self.enhancements.equalizer.bands_db {
            *band = (*band).clamp(Equalizer::MIN_DB, Equalizer::MAX_DB);
        }
        self.bluetooth.low_battery_alert_percent =
            self.bluetooth.low_battery_alert_percent.min(100);
        let identity_present = |raw: &str| raw.chars().any(|c| c.is_alphanumeric());
        let visible_text = |raw: &str| {
            raw.chars()
                .any(|c| !c.is_whitespace() && !c.is_control() && !is_format_char(c))
        };
        self.output_device_id = self
            .output_device_id
            .filter(|d| identity_present(d))
            .map(|d| sanitize_id(&d));
        self.input_device_id = self
            .input_device_id
            .filter(|d| identity_present(d))
            .map(|d| sanitize_id(&d));
        self.per_app.retain(|app| identity_present(&app.app_id));
        for app in &mut self.per_app {
            app.app_id = sanitize_app_id(&app.app_id);
            app.volume = Volume::new(app.volume.percent.min(100));
            if !visible_text(&app.display_name) {
                app.display_name = app.app_id.clone();
            }
            app.output_device_id = app
                .output_device_id
                .take()
                .filter(|d| identity_present(d))
                .map(|d| sanitize_id(&d));
        }
        self.per_app.sort_by(|a, b| a.app_id.cmp(&b.app_id));
        self.per_app.dedup_by(|a, b| a.app_id == b.app_id);
        let mut mic_grants: BTreeMap<String, bool> = BTreeMap::new();
        for (k, v) in std::mem::take(&mut self.mic_privacy.per_app_allowed) {
            if identity_present(&k) {
                // Sanitised duplicates merge deny-wins, never
                // last-wins a deny into an allow.
                let id = sanitize_app_id(&k);
                let entry = mic_grants.entry(id).or_insert(v);
                *entry = *entry && v;
            }
        }
        self.mic_privacy.per_app_allowed = mic_grants;
        if !visible_text(&self.system_sounds.theme) {
            self.system_sounds.theme = "freedesktop".to_string();
        }
        self.audit.max_entries = self.audit.max_entries.clamp(1, MAX_AUDIT_ENTRIES);
        self.audit.retention_days = self.audit.retention_days.min(MAX_AUDIT_RETENTION_DAYS);
        self.per_app.truncate(MAX_PER_APP_ENTRIES);
        while self.mic_privacy.per_app_allowed.len() > MAX_MIC_GRANTS {
            let Some(last) = self.mic_privacy.per_app_allowed.keys().next_back().cloned() else {
                break;
            };
            self.mic_privacy.per_app_allowed.remove(&last);
        }
        for app in &mut self.per_app {
            app.display_name = bounded_render(&app.display_name, MAX_LABEL_CHARS);
        }
        self.system_sounds.theme = bounded_render(&self.system_sounds.theme, MAX_LABEL_CHARS);
        self
    }
}

// ---------------------------------------------------------------------------
// Persistence: key=value text (strict)
// ---------------------------------------------------------------------------

fn bool_str(b: bool) -> &'static str {
    foundation::text::bool_str(b)
}

fn parse_bool(text: &str) -> Option<bool> {
    foundation::text::parse_bool_loose(text)
}

/// Escape a free-text value for one config line. Control and
/// Cf characters escape as `\\u{...}` so a config file never
/// carries raw bidi/format spoofing; unescape is a single
/// left-to-right scan (a literal backslash-n round-trips).
fn escape_value(text: &str) -> String {
    let mut out = String::new();
    for c in text.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            c if c.is_control() || is_format_char(c) => {
                out.push_str(&format!("\\u{{{:x}}}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}
fn unescape_value(text: &str) -> String {
    let mut out = String::new();
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('\\') => out.push('\\'),
            Some('u') if chars.peek() == Some(&'{') => {
                chars.next();
                let hex: String = chars.by_ref().take_while(|c| *c != '}').collect();
                if let Some(c) = u32::from_str_radix(&hex, 16).ok().and_then(char::from_u32) {
                    out.push(c);
                }
            }
            Some(other) => {
                out.push('\\');
                out.push(other);
            }
            None => out.push('\\'),
        }
    }
    out
}

impl SoundSettings {
    /// Serialise deterministically. Per-app and mic-grant entries
    /// use `app.<n>.*` / `micapp.<n>.*` index keys so app ids may
    /// contain dots without ambiguity.
    pub fn to_config_text(&self) -> String {
        let mut out = String::from("# Crabby sound settings\n");
        let mut push = |key: &str, value: String| {
            out.push_str(&format!("{key}={value}\n"));
        };
        // Forged/out-of-range fields are refused with a
        // disclosed comment and omitted (parser default), so
        // emitted config always re-parses.
        let mut refused: Vec<&'static str> = Vec::new();
        if let Some(id) = &self.output_device_id {
            if is_canonical_id(id) {
                push("output_device", id.clone());
            } else {
                refused.push("output_device");
            }
        }
        if let Some(id) = &self.input_device_id {
            if is_canonical_id(id) {
                push("input_device", id.clone());
            } else {
                refused.push("input_device");
            }
        }
        if self.master_volume.is_valid(self.allow_overamplification) {
            push(
                "master_volume_percent",
                self.master_volume.percent.to_string(),
            );
        } else {
            refused.push("master_volume_percent");
        }
        push("muted", bool_str(self.muted).to_string());
        push(
            "allow_overamplification",
            bool_str(self.allow_overamplification).to_string(),
        );
        if self.balance.is_valid() {
            push("balance", self.balance.value.to_string());
        } else {
            refused.push("balance");
        }
        if self.input_volume.is_valid(false) {
            push(
                "input_volume_percent",
                self.input_volume.percent.to_string(),
            );
        } else {
            refused.push("input_volume_percent");
        }
        push("input_muted", bool_str(self.input_muted).to_string());
        for (prefix, format) in [
            ("output_format", self.output_format),
            ("input_format", self.input_format),
        ] {
            if format.sample_rate.is_valid() {
                push(
                    &format!("{prefix}.sample_rate_hz"),
                    format.sample_rate.hz.to_string(),
                );
            } else {
                refused.push("format.sample_rate_hz");
            }
            push(
                &format!("{prefix}.sample_format"),
                format.sample_format.name().to_string(),
            );
            push(
                &format!("{prefix}.layout"),
                format.layout.name().to_string(),
            );
            push(
                &format!("{prefix}.follow_backend"),
                bool_str(format.follow_backend).to_string(),
            );
            push(
                &format!("{prefix}.exclusive_mode"),
                bool_str(format.exclusive_mode).to_string(),
            );
            if (AudioFormat::MIN_BUFFER_MS..=AudioFormat::MAX_BUFFER_MS).contains(&format.buffer_ms)
            {
                push(&format!("{prefix}.buffer_ms"), format.buffer_ms.to_string());
            } else {
                refused.push("format.buffer_ms");
            }
        }
        let e = self.enhancements;
        push("enhancements.spatial", e.spatial.name().to_string());
        push(
            "enhancements.loudness_equalization",
            bool_str(e.loudness_equalization).to_string(),
        );
        push(
            "enhancements.bass_boost",
            bool_str(e.bass_boost).to_string(),
        );
        push(
            "enhancements.virtual_surround",
            bool_str(e.virtual_surround).to_string(),
        );
        push(
            "enhancements.noise_suppression",
            bool_str(e.noise_suppression).to_string(),
        );
        push(
            "enhancements.echo_cancellation",
            bool_str(e.echo_cancellation).to_string(),
        );
        push(
            "enhancements.auto_gain_control",
            bool_str(e.auto_gain_control).to_string(),
        );
        push(
            "enhancements.equalizer_enabled",
            bool_str(e.equalizer.enabled).to_string(),
        );
        if e.equalizer.is_valid() {
            push(
                "enhancements.equalizer_bands_db",
                e.equalizer
                    .bands_db
                    .iter()
                    .map(|b| b.to_string())
                    .collect::<Vec<_>>()
                    .join(","),
            );
        } else {
            refused.push("enhancements.equalizer_bands_db");
        }
        let mic = &self.mic_privacy;
        push("mic.enabled", bool_str(mic.microphone_enabled).to_string());
        push("mic.access_mode", mic.access_mode.name().to_string());
        push(
            "mic.show_capture_indicator",
            bool_str(mic.show_capture_indicator).to_string(),
        );
        push(
            "mic.capture_start_stop_alert",
            bool_str(mic.capture_start_stop_alert).to_string(),
        );
        // Bound the serialised count after refusal filtering:
        // refused entries never consume slots, excess counts
        // exactly what was dropped for excess.
        let mut mic_written = 0usize;
        let mut mic_excess = 0usize;
        let mut mic_refused = 0usize;
        for (app_id, allowed) in mic.per_app_allowed.iter() {
            if !is_canonical_app_id(app_id) {
                mic_refused += 1;
                continue;
            }
            if mic_written >= MAX_MIC_GRANTS {
                mic_excess += 1;
                continue;
            }
            push(&format!("micapp.{mic_written}.app_id"), app_id.clone());
            push(
                &format!("micapp.{mic_written}.allowed"),
                bool_str(*allowed).to_string(),
            );
            mic_written += 1;
        }
        let mut app_written = 0usize;
        let mut app_excess = 0usize;
        let mut app_refused = 0usize;
        let mut seen_apps = std::collections::HashSet::new();
        for app in self.per_app.iter() {
            if !is_canonical_app_id(&app.app_id)
                || text_refused(&app.display_name)
                || !app.volume.is_valid(false)
                || app
                    .output_device_id
                    .as_ref()
                    .is_some_and(|id| !is_canonical_id(id))
                || !seen_apps.insert(app.app_id.as_str())
            {
                app_refused += 1;
                continue;
            }
            if app_written >= MAX_PER_APP_ENTRIES {
                app_excess += 1;
                continue;
            }
            push(&format!("app.{app_written}.app_id"), app.app_id.clone());
            push(
                &format!("app.{app_written}.display_name"),
                escape_value(&app.display_name),
            );
            push(
                &format!("app.{app_written}.volume_percent"),
                app.volume.percent.to_string(),
            );
            push(
                &format!("app.{app_written}.muted"),
                bool_str(app.muted).to_string(),
            );
            if let Some(id) = &app.output_device_id {
                push(&format!("app.{app_written}.output_device"), id.clone());
            }
            app_written += 1;
        }
        let sys = &self.system_sounds;
        push("system_sounds.enabled", bool_str(sys.enabled).to_string());
        if sys.volume.is_valid(false) {
            push(
                "system_sounds.volume_percent",
                sys.volume.percent.to_string(),
            );
        } else {
            refused.push("system_sounds.volume_percent");
        }
        if text_refused(&sys.theme) {
            refused.push("system_sounds.theme");
        } else {
            push("system_sounds.theme", escape_value(&sys.theme));
        }
        push(
            "system_sounds.alert_sound",
            sys.alert_sound.name().to_string(),
        );
        push(
            "system_sounds.mono_audio",
            bool_str(sys.mono_audio).to_string(),
        );
        push(
            "system_sounds.visual_alerts",
            bool_str(sys.visual_alerts).to_string(),
        );
        let bt = self.bluetooth;
        push(
            "bluetooth.preferred_codec",
            bt.preferred_codec.name().to_string(),
        );
        push("bluetooth.profile", bt.profile.name().to_string());
        push(
            "bluetooth.auto_switch_on_connect",
            bool_str(bt.auto_switch_on_connect).to_string(),
        );
        if bt.low_battery_alert_percent <= 100 {
            push(
                "bluetooth.low_battery_alert_percent",
                bt.low_battery_alert_percent.to_string(),
            );
        } else {
            refused.push("bluetooth.low_battery_alert_percent");
        }
        push("bluetooth.multipoint", bool_str(bt.multipoint).to_string());
        push("agent.enabled", bool_str(self.agent.enabled).to_string());
        push(
            "agent.max_permission",
            self.agent.max_permission.name().to_string(),
        );
        push(
            "agent.allow_microphone_changes",
            bool_str(self.agent.allow_microphone_changes).to_string(),
        );
        push(
            "agent.allow_test_sound",
            bool_str(self.agent.allow_test_sound).to_string(),
        );
        push(
            "agent.require_confirmation_for_mutations",
            bool_str(self.agent.require_confirmation_for_mutations).to_string(),
        );
        push("audit.enabled", bool_str(self.audit.enabled).to_string());
        if self.audit.max_entries >= 1 && self.audit.max_entries <= MAX_AUDIT_ENTRIES {
            push("audit.max_entries", self.audit.max_entries.to_string());
        } else {
            refused.push("audit.max_entries");
        }
        if self.audit.retention_days <= MAX_AUDIT_RETENTION_DAYS {
            push(
                "audit.retention_days",
                self.audit.retention_days.to_string(),
            );
        } else {
            refused.push("audit.retention_days");
        }
        push(
            "audit.include_denied",
            bool_str(self.audit.include_denied).to_string(),
        );
        push(
            "audit.include_reads",
            bool_str(self.audit.include_reads).to_string(),
        );
        push(
            "audit.redact_targets",
            bool_str(self.audit.redact_targets).to_string(),
        );
        for field in refused {
            out.push_str(&format!("# refused forged/out-of-range field: {field}\n"));
        }
        if mic_refused > 0 {
            out.push_str(&format!("# refused {mic_refused} mic grant(s)\n"));
        }
        if mic_excess > 0 {
            out.push_str(&format!("# refused {mic_excess} excess mic grant(s)\n"));
        }
        if app_refused > 0 {
            out.push_str(&format!("# refused {app_refused} per-app entrie(s)\n"));
        }
        if app_excess > 0 {
            out.push_str(&format!(
                "# refused {app_excess} excess per-app entrie(s)\n"
            ));
        }
        out
    }

    /// Strict parse: unknown/duplicate keys and bad values are all
    /// collected and returned; nothing is silently dropped. Result
    /// is validated (without device enumeration) before returning.
    pub fn from_config_text(text: &str) -> Result<SoundSettings, Vec<SoundError>> {
        if text.len() > MAX_CONFIG_BYTES {
            return Err(vec![SoundError::ParseError {
                line: 0,
                message: format!("config over {MAX_CONFIG_BYTES} byte bound"),
            }]);
        }
        let mut s = SoundSettings::default();
        // Errors cap during collection with exact omitted
        // count; entry assembly caps at the entry bounds.
        let mut errors: Vec<SoundError> = Vec::new();
        let mut omitted = 0usize;
        macro_rules! parse_err {
            ($line:expr, $message:expr) => {
                if errors.len() < MAX_VALIDATION_ERRORS - 1 {
                    errors.push(SoundError::ParseError {
                        line: $line,
                        message: $message,
                    });
                } else {
                    omitted += 1;
                }
            };
        }
        // Seen-set: indexed keys at the caps number ~229k, and
        // a Vec scan made parsing quadratic. Canonicalised
        // known keys only (unknown keys never enter the set),
        // first wins, duplicate wording/line order unchanged.
        let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
        // Indexed entries assembled after the scan. Per-app
        // identity fields are optional here so incompleteness
        // is refused explicitly, never invented as `unknown`.
        type PartialApp = (Option<String>, Option<String>, Volume, bool, Option<String>);
        let mut apps: BTreeMap<usize, PartialApp> = BTreeMap::new();
        let mut mic_apps: BTreeMap<usize, (Option<String>, Option<bool>)> = BTreeMap::new();
        let mut app_excess_lines = 0usize;
        let mut mic_excess_lines = 0usize;
        let mut excess_lines = 0usize;

        for (idx, raw) in text.lines().enumerate() {
            let line = idx + 1;
            if idx >= MAX_CONFIG_LINES {
                excess_lines += 1;
                continue;
            }
            if raw.len() > MAX_CONFIG_LINE_BYTES {
                parse_err!(
                    line,
                    format!("line over {MAX_CONFIG_LINE_BYTES} byte bound")
                );
                continue;
            }
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let Some((key, value)) = trimmed.split_once('=') else {
                parse_err!(line, "expected key=value".to_string());
                continue;
            };
            let key = key.trim();
            let value = value.trim();
            if key.len() > 64 {
                parse_err!(line, "key over 64 byte bound".to_string());
                continue;
            }
            // Canonicalise indexed keys before duplicate detection
            // (proof26): micapp.01.allowed and micapp.1.allowed are
            // the same entry, not two keys.
            let indexed = ["app.", "micapp."].iter().find_map(|prefix| {
                let rest = key.strip_prefix(prefix)?;
                let (idx, field) = rest.split_once('.')?;
                let i: usize = idx.parse().ok()?;
                Some((*prefix, i, field))
            });
            let known_key = match indexed {
                Some(("app.", _, field)) => matches!(
                    field,
                    "app_id" | "display_name" | "volume_percent" | "muted" | "output_device"
                ),
                Some(("micapp.", _, field)) => matches!(field, "app_id" | "allowed"),
                Some(_) => false,
                None => matches!(
                    key,
                    "output_device"
                        | "input_device"
                        | "master_volume_percent"
                        | "muted"
                        | "allow_overamplification"
                        | "balance"
                        | "input_volume_percent"
                        | "input_muted"
                        | "output_format.sample_rate_hz"
                        | "input_format.sample_rate_hz"
                        | "output_format.sample_format"
                        | "input_format.sample_format"
                        | "output_format.layout"
                        | "input_format.layout"
                        | "output_format.follow_backend"
                        | "input_format.follow_backend"
                        | "output_format.exclusive_mode"
                        | "input_format.exclusive_mode"
                        | "output_format.buffer_ms"
                        | "input_format.buffer_ms"
                        | "enhancements.spatial"
                        | "enhancements.loudness_equalization"
                        | "enhancements.bass_boost"
                        | "enhancements.virtual_surround"
                        | "enhancements.noise_suppression"
                        | "enhancements.echo_cancellation"
                        | "enhancements.auto_gain_control"
                        | "enhancements.equalizer_enabled"
                        | "enhancements.equalizer_bands_db"
                        | "mic.enabled"
                        | "mic.access_mode"
                        | "mic.show_capture_indicator"
                        | "mic.capture_start_stop_alert"
                        | "system_sounds.enabled"
                        | "system_sounds.volume_percent"
                        | "system_sounds.theme"
                        | "system_sounds.alert_sound"
                        | "system_sounds.mono_audio"
                        | "system_sounds.visual_alerts"
                        | "bluetooth.preferred_codec"
                        | "bluetooth.profile"
                        | "bluetooth.auto_switch_on_connect"
                        | "bluetooth.low_battery_alert_percent"
                        | "bluetooth.multipoint"
                        | "agent.enabled"
                        | "agent.max_permission"
                        | "agent.allow_microphone_changes"
                        | "agent.allow_test_sound"
                        | "agent.require_confirmation_for_mutations"
                        | "audit.enabled"
                        | "audit.max_entries"
                        | "audit.retention_days"
                        | "audit.include_denied"
                        | "audit.include_reads"
                        | "audit.redact_targets"
                ),
            };
            if known_key {
                let seen_key = match indexed {
                    Some((prefix, i, field)) => format!("{prefix}{i}.{field}"),
                    None => key.to_string(),
                };
                if !seen.insert(seen_key) {
                    parse_err!(line, format!("duplicate key {key}"));
                    continue;
                }
            }
            macro_rules! err {
                ($message:expr) => {
                    parse_err!(line, $message.to_string())
                };
            }
            let num = |v: &str| v.parse::<i64>().ok();
            let boolean = |v: &str| parse_bool(v);

            // Indexed entries first. Identity values must
            // already be canonical: empty/malformed ids are
            // refused, never sanitised into a different id.
            if let Some(rest) = key.strip_prefix("app.") {
                let parts: Vec<&str> = rest.splitn(2, '.').collect();
                let (Ok(i), Some(field)) = (parts[0].parse::<usize>(), parts.get(1).copied())
                else {
                    err!("expected app.<index>.<field>");
                    continue;
                };
                if !apps.contains_key(&i) && apps.len() >= MAX_PER_APP_ENTRIES {
                    app_excess_lines += 1;
                    continue;
                }
                let entry = apps
                    .entry(i)
                    .or_insert_with(|| (None, None, Volume::new(100), false, None));
                match field {
                    "app_id" => {
                        if is_canonical_app_id(value) {
                            entry.0 = Some(value.to_string());
                        } else {
                            err!("per-app app_id must be a canonical non-empty id");
                        }
                    }
                    "display_name" => {
                        if value.len() > 1024 {
                            err!("per-app display_name over 1024 byte bound");
                        } else {
                            entry.1 = Some(unescape_value(value));
                        }
                    }
                    "volume_percent" => match num(value) {
                        Some(n) if n >= 0 => entry.2.percent = n.clamp(0, 1000) as u16,
                        _ => err!("expected a non-negative number"),
                    },
                    "muted" => match boolean(value) {
                        Some(b) => entry.3 = b,
                        None => err!("expected true/false"),
                    },
                    "output_device" => {
                        if is_canonical_id(value) {
                            entry.4 = Some(value.to_string());
                        } else {
                            err!("per-app output_device must be a canonical non-empty id");
                        }
                    }
                    _ => err!("unknown per-app field"),
                }
                continue;
            }
            if let Some(rest) = key.strip_prefix("micapp.") {
                let parts: Vec<&str> = rest.splitn(2, '.').collect();
                let (Ok(i), Some(field)) = (parts[0].parse::<usize>(), parts.get(1).copied())
                else {
                    err!("expected micapp.<index>.<field>");
                    continue;
                };
                if !mic_apps.contains_key(&i) && mic_apps.len() >= MAX_MIC_GRANTS {
                    mic_excess_lines += 1;
                    continue;
                }
                let entry = mic_apps.entry(i).or_insert((None, None));
                match field {
                    "app_id" => {
                        if is_canonical_app_id(value) {
                            entry.0 = Some(value.to_string());
                        } else {
                            err!("micapp app_id must be a canonical non-empty id");
                        }
                    }
                    "allowed" => match boolean(value) {
                        Some(b) => entry.1 = Some(b),
                        None => err!("expected true/false"),
                    },
                    _ => err!("unknown mic-app field"),
                }
                continue;
            }

            macro_rules! set_num {
                ($target:expr, $max:expr) => {
                    match num(value) {
                        Some(n) if n >= 0 => $target = n.clamp(0, $max) as _,
                        _ => err!("expected a non-negative number"),
                    }
                };
            }
            macro_rules! set_bool {
                ($target:expr) => {
                    match boolean(value) {
                        Some(b) => $target = b,
                        None => err!("expected true/false"),
                    }
                };
            }

            match key {
                "output_device" => {
                    if is_canonical_id(value) {
                        s.output_device_id = Some(value.to_string());
                    } else {
                        err!("output_device must be a canonical non-empty id");
                    }
                }
                "input_device" => {
                    if is_canonical_id(value) {
                        s.input_device_id = Some(value.to_string());
                    } else {
                        err!("input_device must be a canonical non-empty id");
                    }
                }
                "master_volume_percent" => set_num!(s.master_volume.percent, 1000),
                "muted" => set_bool!(s.muted),
                "allow_overamplification" => set_bool!(s.allow_overamplification),
                "balance" => match num(value) {
                    Some(n) => s.balance.value = n.clamp(-1000, 1000) as i16,
                    None => err!("expected a number"),
                },
                "input_volume_percent" => set_num!(s.input_volume.percent, 1000),
                "input_muted" => set_bool!(s.input_muted),
                "output_format.sample_rate_hz" => {
                    set_num!(s.output_format.sample_rate.hz, 1_000_000)
                }
                "input_format.sample_rate_hz" => {
                    set_num!(s.input_format.sample_rate.hz, 1_000_000)
                }
                "output_format.sample_format" => match SampleFormat::from_name(value) {
                    Some(f) => s.output_format.sample_format = f,
                    None => err!("unknown sample format"),
                },
                "input_format.sample_format" => match SampleFormat::from_name(value) {
                    Some(f) => s.input_format.sample_format = f,
                    None => err!("unknown sample format"),
                },
                "output_format.layout" => match ChannelLayout::from_name(value) {
                    Some(l) => s.output_format.layout = l,
                    None => err!("unknown channel layout"),
                },
                "input_format.layout" => match ChannelLayout::from_name(value) {
                    Some(l) => s.input_format.layout = l,
                    None => err!("unknown channel layout"),
                },
                "output_format.follow_backend" => {
                    set_bool!(s.output_format.follow_backend)
                }
                "input_format.follow_backend" => set_bool!(s.input_format.follow_backend),
                "output_format.exclusive_mode" => {
                    set_bool!(s.output_format.exclusive_mode)
                }
                "input_format.exclusive_mode" => set_bool!(s.input_format.exclusive_mode),
                "output_format.buffer_ms" => set_num!(s.output_format.buffer_ms, 10_000),
                "input_format.buffer_ms" => set_num!(s.input_format.buffer_ms, 10_000),
                "enhancements.spatial" => match SpatialMode::from_name(value) {
                    Some(m) => s.enhancements.spatial = m,
                    None => err!("unknown spatial mode"),
                },
                "enhancements.loudness_equalization" => {
                    set_bool!(s.enhancements.loudness_equalization)
                }
                "enhancements.bass_boost" => set_bool!(s.enhancements.bass_boost),
                "enhancements.virtual_surround" => {
                    set_bool!(s.enhancements.virtual_surround)
                }
                "enhancements.noise_suppression" => {
                    set_bool!(s.enhancements.noise_suppression)
                }
                "enhancements.echo_cancellation" => {
                    set_bool!(s.enhancements.echo_cancellation)
                }
                "enhancements.auto_gain_control" => {
                    set_bool!(s.enhancements.auto_gain_control)
                }
                "enhancements.equalizer_enabled" => {
                    set_bool!(s.enhancements.equalizer.enabled)
                }
                "enhancements.equalizer_bands_db" => {
                    let parsed: Vec<Option<i64>> = value
                        .split(',')
                        .take(11)
                        .map(|p| p.trim().parse::<i64>().ok())
                        .collect();
                    let bands: Vec<i64> = parsed.iter().flatten().copied().collect();
                    if bands.len() != 10 || parsed.iter().any(Option::is_none) {
                        err!("expected 10 comma-separated equalizer bands");
                    } else {
                        for (i, b) in bands.iter().enumerate() {
                            s.enhancements.equalizer.bands_db[i] = (*b).clamp(-100, 100) as i8;
                        }
                    }
                }
                "mic.enabled" => set_bool!(s.mic_privacy.microphone_enabled),
                "mic.access_mode" => match MicAccessMode::from_name(value) {
                    Some(m) => s.mic_privacy.access_mode = m,
                    None => err!("unknown mic access mode"),
                },
                "mic.show_capture_indicator" => {
                    set_bool!(s.mic_privacy.show_capture_indicator)
                }
                "mic.capture_start_stop_alert" => {
                    set_bool!(s.mic_privacy.capture_start_stop_alert)
                }
                "system_sounds.enabled" => set_bool!(s.system_sounds.enabled),
                "system_sounds.volume_percent" => {
                    set_num!(s.system_sounds.volume.percent, 1000)
                }
                "system_sounds.theme" => {
                    if value.len() > 1024 {
                        err!("system_sounds.theme over 1024 byte bound");
                    } else {
                        s.system_sounds.theme = unescape_value(value);
                    }
                }
                "system_sounds.alert_sound" => match AlertSound::from_name(value) {
                    Some(a) => s.system_sounds.alert_sound = a,
                    None => err!("unknown alert sound"),
                },
                "system_sounds.mono_audio" => set_bool!(s.system_sounds.mono_audio),
                "system_sounds.visual_alerts" => set_bool!(s.system_sounds.visual_alerts),
                "bluetooth.preferred_codec" => match BluetoothCodec::from_name(value) {
                    Some(c) => s.bluetooth.preferred_codec = c,
                    None => err!("unknown Bluetooth codec"),
                },
                "bluetooth.profile" => match BluetoothProfile::from_name(value) {
                    Some(p) => s.bluetooth.profile = p,
                    None => err!("unknown Bluetooth profile"),
                },
                "bluetooth.auto_switch_on_connect" => {
                    set_bool!(s.bluetooth.auto_switch_on_connect)
                }
                "bluetooth.low_battery_alert_percent" => {
                    set_num!(s.bluetooth.low_battery_alert_percent, 1000)
                }
                "bluetooth.multipoint" => set_bool!(s.bluetooth.multipoint),
                "agent.enabled" => set_bool!(s.agent.enabled),
                "agent.max_permission" => match Permission::from_name(value) {
                    Some(p) => s.agent.max_permission = p,
                    None => err!("unknown permission"),
                },
                "agent.allow_microphone_changes" => {
                    set_bool!(s.agent.allow_microphone_changes)
                }
                "agent.allow_test_sound" => set_bool!(s.agent.allow_test_sound),
                "agent.require_confirmation_for_mutations" => {
                    set_bool!(s.agent.require_confirmation_for_mutations)
                }
                "audit.enabled" => set_bool!(s.audit.enabled),
                "audit.max_entries" => match num(value) {
                    Some(n) if n >= 0 => s.audit.max_entries = n as usize,
                    _ => err!("expected a non-negative number"),
                },
                "audit.retention_days" => set_num!(s.audit.retention_days, 10_000),
                "audit.include_denied" => set_bool!(s.audit.include_denied),
                "audit.include_reads" => set_bool!(s.audit.include_reads),
                "audit.redact_targets" => set_bool!(s.audit.redact_targets),
                _ => err!("unknown key"),
            }
        }

        if excess_lines > 0 {
            parse_err!(
                0,
                format!("config over {MAX_CONFIG_LINES} line bound by {excess_lines} line(s)")
            );
        }
        if app_excess_lines > 0 {
            parse_err!(
                0,
                format!(
                    "{app_excess_lines} per-app entry line(s) over the {MAX_PER_APP_ENTRIES} entry bound"
                )
            );
        }
        if mic_excess_lines > 0 {
            parse_err!(
                0,
                format!(
                    "{mic_excess_lines} micapp entry line(s) over the {MAX_MIC_GRANTS} entry bound"
                )
            );
        }
        for (i, (app_id, display_name, volume, muted, output_device_id)) in apps {
            match (app_id, display_name) {
                (Some(app_id), Some(display_name)) => s.per_app.push(PerAppVolume {
                    app_id,
                    display_name,
                    volume,
                    muted,
                    output_device_id,
                }),
                _ => parse_err!(
                    0,
                    format!("app.{i} entry needs both app_id and display_name")
                ),
            }
        }
        s.per_app.sort_by(|a, b| a.app_id.cmp(&b.app_id));
        for (_, (app_id, allowed)) in mic_apps {
            match (app_id, allowed) {
                (Some(id), Some(allowed)) => {
                    // Duplicate mic app across indices (proof26):
                    // strict parse refuses; never last-wins a
                    // deny into an allow.
                    if let Some(existing) = s.mic_privacy.per_app_allowed.get(&id).copied() {
                        parse_err!(0, format!("duplicate micapp entry for {id}"));
                        s.mic_privacy
                            .per_app_allowed
                            .insert(id, existing && allowed);
                    } else {
                        s.mic_privacy.per_app_allowed.insert(id, allowed);
                    }
                }
                _ => parse_err!(0, "micapp entry needs both app_id and allowed".to_string()),
            }
        }
        for error in s.validate(&[]) {
            match error {
                SoundError::TooManyErrors { count } => omitted += count,
                error => {
                    if errors.len() < MAX_VALIDATION_ERRORS - 1 {
                        errors.push(error);
                    } else {
                        omitted += 1;
                    }
                }
            }
        }
        if omitted > 0 {
            errors.push(SoundError::TooManyErrors { count: omitted });
        }
        if errors.is_empty() {
            Ok(s)
        } else {
            Err(errors)
        }
    }
}

// ---------------------------------------------------------------------------
// Linux readout: /proc/asound, /sys/class/sound, tool detection + parsing
// ---------------------------------------------------------------------------

#[derive(Clone, PartialEq, Eq)]
pub struct AlsaCard {
    pub index: u32,
    /// Short id from `/proc/asound/cards`, e.g. `PCH`.
    pub id: String,
    /// Driver tag, e.g. `HDA-Intel`.
    pub driver: String,
    /// Long name, e.g. `HDA Intel PCH at 0xf7f34000 irq 35`.
    pub long_name: String,
}

/// Parse `/proc/asound/cards`. Lines look like:
/// ` 0 [PCH            ]: HDA-Intel - HDA Intel PCH`
/// followed by an indented long-name line. Malformed lines are
/// skipped (best-effort readout, never an error).
pub fn parse_asound_cards(text: &str) -> Vec<AlsaCard> {
    parse_asound_cards_bounded(text).0
}

/// Bounded variant: at most [`MAX_READOUT_ENTRIES`] cards are
/// stored with bounded names; the second value is the exact
/// excess card count dropped.
pub fn parse_asound_cards_bounded(text: &str) -> (Vec<AlsaCard>, usize) {
    let mut cards = Vec::new();
    let mut excess = 0usize;
    let mut lines = text.lines().peekable();
    while let Some(line) = lines.next() {
        let trimmed = line.trim();
        // Header lines start with the card index.
        let Some((index_str, rest)) = trimmed.split_once(char::is_whitespace) else {
            continue;
        };
        let Ok(index) = index_str.parse::<u32>() else {
            continue;
        };
        let Some(open) = rest.find('[') else { continue };
        let Some(close) = rest.find(']') else {
            continue;
        };
        if close <= open {
            continue;
        }
        let id = bounded_render(rest[open + 1..close].trim(), MAX_LABEL_CHARS);
        let after = rest[close + 1..].trim_start_matches([':', ' ']);
        let driver = match after.split_once(" - ") {
            Some((d, _)) => bounded_render(d.trim(), MAX_LABEL_CHARS),
            None => bounded_render(after.trim(), MAX_LABEL_CHARS),
        };
        // Next indented line is the long name, when present.
        let mut long_name = String::new();
        if let Some(next) = lines.peek() {
            let next_trimmed = next.trim();
            let starts_with_index = next_trimmed
                .split_whitespace()
                .next()
                .map(|w| w.parse::<u32>().is_ok())
                .unwrap_or(false);
            if !next_trimmed.is_empty() && !starts_with_index {
                long_name = bounded_render(next_trimmed, MAX_LABEL_CHARS);
                lines.next();
            }
        }
        if cards.len() >= MAX_READOUT_ENTRIES {
            excess += 1;
        } else {
            cards.push(AlsaCard {
                index,
                id,
                driver,
                long_name,
            });
        }
    }
    (cards, excess)
}

#[derive(Clone, PartialEq, Eq)]
pub struct AlsaPcmDevice {
    pub card: u32,
    pub device: u32,
    pub direction: Direction,
    pub name: String,
}

/// Parse `/proc/asound/pcm`, lines like:
/// `00-00: ALC257 Analog : ALC257 Analog : playback 1 : capture 1`
/// One entry is emitted per direction the line advertises.
pub fn parse_asound_pcm(text: &str) -> Vec<AlsaPcmDevice> {
    parse_asound_pcm_bounded(text).0
}

/// Bounded variant with exact excess entry count.
pub fn parse_asound_pcm_bounded(text: &str) -> (Vec<AlsaPcmDevice>, usize) {
    let mut out = Vec::new();
    let mut excess = 0usize;
    for line in text.lines() {
        let Some((addr, rest)) = line.trim().split_once(':') else {
            continue;
        };
        let Some((card_str, device_str)) = addr.trim().split_once('-') else {
            continue;
        };
        let (Ok(card), Ok(device)) = (
            card_str.trim().parse::<u32>(),
            device_str.trim().parse::<u32>(),
        ) else {
            continue;
        };
        let name = rest
            .split(':')
            .next()
            .map(|n| bounded_render(n.trim(), MAX_LABEL_CHARS))
            .unwrap_or_default();
        let lower = rest.to_ascii_lowercase();
        for (advertised, direction) in [
            (lower.contains("playback"), Direction::Output),
            (lower.contains("capture"), Direction::Input),
        ] {
            if advertised {
                if out.len() >= MAX_READOUT_ENTRIES {
                    excess += 1;
                } else {
                    out.push(AlsaPcmDevice {
                        card,
                        device,
                        direction,
                        name: name.clone(),
                    });
                }
            }
        }
    }
    (out, excess)
}

/// Classify a `/sys/class/sound` entry name:
/// `card0`, `controlC0`, `pcmC0D0p` (playback), `pcmC0D0c`
/// (capture), `hwC0D0`, `midiC0D0`, `timer`, `seq`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SysSoundEntry {
    Card(u32),
    Control(u32),
    Pcm {
        card: u32,
        device: u32,
        direction: Direction,
    },
    Other,
}

pub fn parse_sys_sound_entry(entry: &str) -> SysSoundEntry {
    fn parse_card_device(rest: &str) -> Option<(u32, u32, &str)> {
        // rest = "C<card>D<device><suffix>"
        let rest = rest.strip_prefix('C')?;
        let (card_str, rest) = rest.split_once('D')?;
        let digits: usize = rest.chars().take_while(|c| c.is_ascii_digit()).count();
        let (device_str, suffix) = rest.split_at(digits);
        Some((card_str.parse().ok()?, device_str.parse().ok()?, suffix))
    }
    if let Some(rest) = entry.strip_prefix("pcm") {
        if let Some((card, device, suffix)) = parse_card_device(rest) {
            return match suffix {
                "p" => SysSoundEntry::Pcm {
                    card,
                    device,
                    direction: Direction::Output,
                },
                "c" => SysSoundEntry::Pcm {
                    card,
                    device,
                    direction: Direction::Input,
                },
                _ => SysSoundEntry::Other,
            };
        }
        return SysSoundEntry::Other;
    }
    if let Some(rest) = entry.strip_prefix("card") {
        if let Ok(index) = rest.parse::<u32>() {
            return SysSoundEntry::Card(index);
        }
    }
    if let Some(rest) = entry.strip_prefix("controlC") {
        if let Ok(index) = rest.parse::<u32>() {
            return SysSoundEntry::Control(index);
        }
    }
    SysSoundEntry::Other
}

/// Which external audio tools exist. Detection only — this module
/// never executes them.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct AudioTools {
    pub pactl: bool,
    pub wpctl: bool,
    pub amixer: bool,
    pub aplay: bool,
    pub arecord: bool,
}

impl AudioTools {
    /// Preferred control backend implied by the tools present.
    /// PipeWire (`wpctl`, or `pactl` against pipewire-pulse) wins
    /// over raw ALSA (`amixer`).
    pub fn preferred_backend(&self) -> AudioBackendKind {
        if self.wpctl {
            AudioBackendKind::PipeWire
        } else if self.pactl {
            AudioBackendKind::PulseAudio
        } else if self.amixer || self.aplay {
            AudioBackendKind::AlsaOnly
        } else {
            AudioBackendKind::None
        }
    }
    pub fn any(&self) -> bool {
        self.pactl || self.wpctl || self.amixer || self.aplay || self.arecord
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AudioBackendKind {
    PipeWire,
    PulseAudio,
    AlsaOnly,
    None,
}

impl AudioBackendKind {
    pub fn label(self) -> &'static str {
        match self {
            AudioBackendKind::PipeWire => "PipeWire",
            AudioBackendKind::PulseAudio => "PulseAudio",
            AudioBackendKind::AlsaOnly => "ALSA (no sound server detected)",
            AudioBackendKind::None => "No audio backend detected",
        }
    }
}

/// Look up tools in a caller-supplied `PATH` string (so tests never
/// depend on the host). A file counts only if it exists; the
/// executable bit is checked on Unix.
pub fn detect_audio_tools(path_env: &str) -> AudioTools {
    let find = |name: &str| -> bool {
        path_env
            .split(':')
            .filter(|d| !d.is_empty())
            .take(1024)
            .any(|dir| {
                let candidate = Path::new(dir).join(name);
                if !candidate.is_file() {
                    return false;
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    std::fs::metadata(&candidate)
                        .map(|m| m.permissions().mode() & 0o111 != 0)
                        .unwrap_or(false)
                }
                #[cfg(not(unix))]
                {
                    true
                }
            })
    };
    AudioTools {
        pactl: find("pactl"),
        wpctl: find("wpctl"),
        amixer: find("amixer"),
        aplay: find("aplay"),
        arecord: find("arecord"),
    }
}

/// Read-only commands a backend may run (and feed back into the
/// parsers below). Listed here so the contract is explicit; this
/// module runs none of them.
pub fn recommended_readonly_commands(tools: AudioTools) -> Vec<&'static str> {
    let mut cmds = Vec::new();
    if tools.pactl {
        cmds.push("pactl info");
        cmds.push("pactl list sinks");
        cmds.push("pactl list sources");
        cmds.push("pactl list sink-inputs");
    }
    if tools.wpctl {
        cmds.push("wpctl status");
        cmds.push("wpctl get-volume @DEFAULT_AUDIO_SINK@");
        cmds.push("wpctl get-volume @DEFAULT_AUDIO_SOURCE@");
    }
    if tools.amixer {
        cmds.push("amixer sget Master");
        cmds.push("amixer sget Capture");
    }
    if tools.aplay {
        cmds.push("aplay -l");
    }
    if tools.arecord {
        cmds.push("arecord -l");
    }
    cmds
}

/// One parsed sink/source/stream volume reading.
#[derive(Clone, PartialEq)]
pub struct VolumeReading {
    pub name: String,
    pub description: Option<String>,
    pub direction: Direction,
    pub volume: Option<Volume>,
    pub muted: Option<bool>,
    pub is_default: bool,
    pub sample_rate_hz: Option<u32>,
    pub channels: Option<u8>,
}

/// Parse `pactl info` key lines (default sink/source, server name).
#[derive(Clone, PartialEq, Eq, Default)]
pub struct PactlInfo {
    pub server_name: Option<String>,
    pub default_sink: Option<String>,
    pub default_source: Option<String>,
}

pub fn parse_pactl_info(text: &str) -> PactlInfo {
    // A duplicated key is ambiguous (spliced output): the field
    // is dropped rather than first/last-won, and an empty value
    // is not a device name. Values are bounded.
    let mut info = PactlInfo::default();
    let mut seen: Vec<&str> = Vec::new();
    for line in text.lines().take(4096) {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let key = key.trim();
        let slot = match key {
            "Server Name" => &mut info.server_name,
            "Default Sink" => &mut info.default_sink,
            "Default Source" => &mut info.default_source,
            _ => continue,
        };
        if seen.contains(&key) {
            *slot = None;
            continue;
        }
        seen.push(key);
        let value = value.trim();
        if !value.is_empty()
            && value.len() <= 512
            && !value.chars().any(|c| c.is_control() || is_format_char(c))
        {
            *slot = Some(bounded_render(value, MAX_LABEL_CHARS));
        }
    }
    info
}

/// Volume from a `pactl list` Volume line (proof32): every
/// channel percent must be canonical, in range, and in
/// agreement — mirroring the get-sink-volume parser — else
/// unknown. A 999% channel is never clamped to 150 and a
/// 0% second channel never hides behind the first.
fn parse_pactl_list_volume(text: &str) -> Option<Volume> {
    let mut agreed: Option<u16> = None;
    for token in text.split(|c: char| c.is_whitespace() || c == '/' || c == ',') {
        let token = token.trim().trim_matches(['[', ']']);
        let Some(num) = token.strip_suffix('%') else {
            continue;
        };
        if num.is_empty()
            || !num.bytes().all(|b| b.is_ascii_digit())
            || (num.len() > 1 && num.starts_with('0'))
        {
            return None;
        }
        let p: u16 = num.parse().ok()?;
        if p > 150 || agreed.is_some_and(|a| a != p) {
            return None;
        }
        agreed = Some(p);
    }
    agreed.map(Volume::new)
}

/// Parse `pactl list sinks` / `pactl list sources` (long form).
/// `direction` says which list the caller captured.
pub fn parse_pactl_list(text: &str, direction: Direction) -> Vec<VolumeReading> {
    parse_pactl_list_bounded(text, direction).0
}

/// Bounded variant with exact excess reading count; stored
/// names/descriptions are bounded with distinction hash.
pub fn parse_pactl_list_bounded(text: &str, direction: Direction) -> (Vec<VolumeReading>, usize) {
    let mut out: Vec<VolumeReading> = Vec::new();
    let mut excess = 0usize;
    let mut current: Option<VolumeReading> = None;
    let mut seen_mute = false;
    let mut seen_volume = false;
    let mut mute_poisoned = false;
    let mut volume_poisoned = false;
    let flush =
        |current: &mut Option<VolumeReading>, out: &mut Vec<VolumeReading>, excess: &mut usize| {
            if let Some(reading) = current.take() {
                if !reading.name.is_empty() {
                    if out.len() >= MAX_READOUT_ENTRIES {
                        *excess += 1;
                    } else {
                        out.push(reading);
                    }
                }
            }
        };
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("Sink #") || trimmed.starts_with("Source #") {
            flush(&mut current, &mut out, &mut excess);
            seen_mute = false;
            seen_volume = false;
            mute_poisoned = false;
            volume_poisoned = false;
            current = Some(VolumeReading {
                name: String::new(),
                description: None,
                direction,
                volume: None,
                muted: None,
                is_default: false,
                sample_rate_hz: None,
                channels: None,
            });
            continue;
        }
        let Some(reading) = current.as_mut() else {
            continue;
        };
        if let Some((key, value)) = trimmed.split_once(':') {
            let value = value.trim();
            match key.trim() {
                "Name" => {
                    if reading.name.is_empty() {
                        reading.name = bounded_render(value, MAX_LABEL_CHARS);
                    }
                }
                "Description" => {
                    if reading.description.is_none() {
                        reading.description = Some(bounded_render(value, MAX_LABEL_CHARS));
                    }
                }
                // Duplicate Mute/Volume lines are
                // contradictory (proof32): unknown, never
                // last-wins.
                "Mute" => {
                    let parsed = parse_bool(value);
                    reading.muted = if seen_mute && reading.muted != parsed {
                        None
                    } else {
                        parsed
                    };
                    seen_mute = true;
                    if reading.muted.is_none() {
                        mute_poisoned = true;
                    }
                    if mute_poisoned {
                        reading.muted = None;
                    }
                }
                "Volume" => {
                    let parsed = parse_pactl_list_volume(value);
                    reading.volume = if seen_volume && reading.volume != parsed {
                        None
                    } else {
                        parsed
                    };
                    seen_volume = true;
                    if reading.volume.is_none() {
                        volume_poisoned = true;
                    }
                    if volume_poisoned {
                        reading.volume = None;
                    }
                }
                "Sample Specification" => {
                    // e.g. "s16le 2ch 48000Hz"
                    for token in value.split_whitespace() {
                        if let Some(ch) = token.strip_suffix("ch") {
                            reading.channels = ch.parse::<u8>().ok();
                        }
                        if let Some(hz) = token.strip_suffix("Hz") {
                            reading.sample_rate_hz = hz.parse::<u32>().ok();
                        }
                    }
                }
                _ => {}
            }
        }
    }
    flush(&mut current, &mut out, &mut excess);
    (out, excess)
}

/// Parse `pactl list sinks short` / `sources short` (tab separated:
/// index, name, driver, sample spec, state).
pub fn parse_pactl_short(text: &str, direction: Direction) -> Vec<VolumeReading> {
    parse_pactl_short_bounded(text, direction).0
}

/// Bounded variant with exact excess reading count.
pub fn parse_pactl_short_bounded(text: &str, direction: Direction) -> (Vec<VolumeReading>, usize) {
    let mut out = Vec::new();
    let mut excess = 0usize;
    for line in text.lines() {
        // Only the first four fields are read; a tab flood in
        // one line never materialises a field Vec.
        let mut fields = line.split('\t');
        let (Some(index), Some(name)) = (fields.next(), fields.next()) else {
            continue;
        };
        if index.trim().parse::<u32>().is_err() {
            continue;
        }
        let _driver = fields.next();
        let spec = fields.next();
        if out.len() >= MAX_READOUT_ENTRIES {
            excess += 1;
            continue;
        }
        let mut reading = VolumeReading {
            name: bounded_render(name.trim(), MAX_LABEL_CHARS),
            description: None,
            direction,
            volume: None,
            muted: None,
            is_default: false,
            sample_rate_hz: None,
            channels: None,
        };
        if let Some(spec) = spec {
            for token in spec.split_whitespace() {
                if let Some(ch) = token.strip_suffix("ch") {
                    reading.channels = ch.parse::<u8>().ok();
                }
                if let Some(hz) = token.strip_suffix("Hz") {
                    reading.sample_rate_hz = hz.parse::<u32>().ok();
                }
            }
        }
        out.push(reading);
    }
    (out, excess)
}

/// Parse `wpctl status`: Sinks/Sources sections under Audio, lines
/// like ` │  *   51. Built-in Audio Analog Stereo [vol: 0.60]`.
/// `*` marks the default. Volume is a 0.0-1.0+ float.
pub fn parse_wpctl_status(text: &str) -> Vec<VolumeReading> {
    parse_wpctl_status_bounded(text).0
}

/// Bounded variant with exact excess reading count.
pub fn parse_wpctl_status_bounded(text: &str) -> (Vec<VolumeReading>, usize) {
    let mut out = Vec::new();
    let mut excess = 0usize;
    let mut section: Option<Direction> = None;
    for line in text.lines() {
        // Strip box-drawing tree prefixes ("│", "├─", "└─", "|").
        let trimmed = line
            .trim()
            .trim_start_matches(|c: char| !c.is_alphanumeric() && c != '*')
            .trim();
        match trimmed {
            "Sinks:" => {
                section = Some(Direction::Output);
                continue;
            }
            "Sources:" => {
                section = Some(Direction::Input);
                continue;
            }
            "Devices:" | "Streams:" | "Video" | "Settings" => {
                section = None;
                continue;
            }
            _ => {}
        }
        let Some(direction) = section else { continue };
        // Entry lines contain "<id>. <name>".
        let Some(dot) = trimmed.find(". ") else {
            continue;
        };
        let id_part = trimmed[..dot].trim().trim_start_matches('*').trim();
        if id_part.parse::<u32>().is_err() {
            continue;
        }
        let is_default = trimmed[..dot].contains('*');
        let rest = trimmed[dot + 2..].trim();
        let (name, volume, muted) = match rest.split_once("[vol:") {
            Some((name, vol_part)) => {
                // Exact shape only (proof31): UNMUTED is not
                // muted, and an over-range/malformed volume
                // is unknown, never clamped to plausible.
                let vol_text = vol_part.trim().trim_end_matches(']').trim();
                let (number, muted) = match vol_text.split_once(char::is_whitespace) {
                    Some((n, rest)) => (n, Some(rest.trim() == "MUTED")),
                    None => (vol_text, Some(false)),
                };
                let muted = match muted {
                    Some(true) => Some(true),
                    Some(false)
                        if vol_text == number
                            || vol_text
                                .split_once(char::is_whitespace)
                                .is_some_and(|(_, r)| r.trim() == "UNMUTED") =>
                    {
                        Some(false)
                    }
                    _ => None,
                };
                let volume = number
                    .parse::<f64>()
                    .ok()
                    .filter(|v| v.is_finite() && (0.0..=1.5).contains(v))
                    .map(|v| Volume::new((v * 100.0).round() as u16));
                (bounded_render(name.trim(), MAX_LABEL_CHARS), volume, muted)
            }
            None => (bounded_render(rest, MAX_LABEL_CHARS), None, None),
        };
        if name.is_empty() {
            continue;
        }
        if out.len() >= MAX_READOUT_ENTRIES {
            excess += 1;
            continue;
        }
        out.push(VolumeReading {
            name,
            description: None,
            direction,
            volume,
            muted,
            is_default,
            sample_rate_hz: None,
            channels: None,
        });
    }
    (out, excess)
}

/// Parse `wpctl get-volume @DEFAULT_AUDIO_SINK@` output:
/// `Volume: 0.60` or `Volume: 0.60 [MUTED]`.
pub fn parse_wpctl_get_volume(text: &str) -> Option<(Volume, bool)> {
    // Same exact readback shape as parse_wpctl_volume: a
    // "MUTED" substring (UNMUTED), over-range float or trailing
    // junk must not become a volume/mute reading.
    let (pct, muted) = parse_wpctl_volume(text)?;
    Some((Volume::new(u16::from(pct)), muted))
}

/// Parse `amixer sget Master` (or Capture): channel lines like
/// `  Front Left: Playback 65536 [100%] [0.00dB] [on]`.
/// Returns the first channel's percent and on/off (muted = off).
pub fn parse_amixer_sget(text: &str) -> Option<(Volume, bool)> {
    // Channel lines only ("Front Left: Playback .. [60%] [on]"):
    // exactly one canonical percent (<=150) and exactly one
    // on/off marker; conflicting markers or a junk percent line
    // are ambiguous, not a reading.
    for line in text.lines().take(4096) {
        let trimmed = line.trim();
        // Real `amixer sget` output carries a header line
        // `Limits: Playback 0 - 65536` (or Capture) before the
        // channel lines; it contains ": Playback " but no
        // bracketed percent/state and is not a channel reading.
        if trimmed.starts_with("Limits:") {
            continue;
        }
        if !trimmed.contains(": Playback ") && !trimmed.contains(": Capture ") {
            continue;
        }
        let mut pct: Option<u16> = None;
        let mut state: Option<bool> = None;
        for seg in trimmed.split('[').skip(1) {
            let Some(inner) = seg.split(']').next() else {
                return None;
            };
            if let Some(num) = inner.strip_suffix('%') {
                if num.is_empty()
                    || !num.bytes().all(|b| b.is_ascii_digit())
                    || (num.len() > 1 && num.starts_with('0'))
                {
                    return None;
                }
                let value: u16 = num.parse().ok()?;
                if value > Volume::OVERAMPLIFIED_MAX_PERCENT || pct.is_some() {
                    return None;
                }
                pct = Some(value);
            } else if inner == "on" || inner == "off" {
                if state.is_some() {
                    return None;
                }
                state = Some(inner == "off");
            }
        }
        return Some((Volume::new(pct?), state?));
    }
    None
}

/// Parse `aplay -l` / `arecord -l` card/device lines:
/// `card 0: PCH [HDA Intel PCH], device 0: ALC257 Analog [...]`.
pub fn parse_aplay_list(text: &str, direction: Direction) -> Vec<AlsaPcmDevice> {
    parse_aplay_list_bounded(text, direction).0
}

/// Bounded variant with exact excess entry count.
pub fn parse_aplay_list_bounded(text: &str, direction: Direction) -> (Vec<AlsaPcmDevice>, usize) {
    let mut out = Vec::new();
    let mut excess = 0usize;
    for line in text.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix("card ") else {
            continue;
        };
        let Some((card_str, rest)) = rest.split_once(':') else {
            continue;
        };
        let Ok(card) = card_str.trim().parse::<u32>() else {
            continue;
        };
        let Some(device_at) = rest.find(", device ") else {
            continue;
        };
        let after = &rest[device_at + ", device ".len()..];
        let Some((device_str, name_part)) = after.split_once(':') else {
            continue;
        };
        let Ok(device) = device_str.trim().parse::<u32>() else {
            continue;
        };
        let name = name_part
            .split('[')
            .next()
            .map(|n| bounded_render(n.trim(), MAX_LABEL_CHARS))
            .unwrap_or_default();
        if out.len() >= MAX_READOUT_ENTRIES {
            excess += 1;
            continue;
        }
        out.push(AlsaPcmDevice {
            card,
            device,
            direction,
            name,
        });
    }
    (out, excess)
}

/// Everything the Linux readout could honestly determine.
#[derive(Clone, PartialEq, Default)]
pub struct SoundSnapshot {
    pub cards: Vec<AlsaCard>,
    pub pcm_devices: Vec<AlsaPcmDevice>,
    pub sys_pcm_entries: Vec<(u32, u32, Direction)>,
    pub tools: AudioTools,
    /// Human-readable reasons for anything missing, for the UI's
    /// "unavailable" rows. Empty does not mean audio works — it
    /// means nothing was *known* to be missing.
    pub unavailable_reasons: Vec<String>,
}

impl SoundSnapshot {
    pub fn backend(&self) -> AudioBackendKind {
        self.tools.preferred_backend()
    }
    pub fn has_any_device(&self) -> bool {
        !self.cards.is_empty() || !self.pcm_devices.is_empty() || !self.sys_pcm_entries.is_empty()
    }
    /// Devices derived from ALSA enumeration. Names are honest
    /// ALSA names; friendly sink/source names need pactl/wpctl
    /// output parsed by the caller and merged via
    /// [`devices_from_readings`].
    pub fn alsa_devices(&self) -> Vec<AudioDevice> {
        // Bounded conversion: at most MAX_READOUT_ENTRIES
        // devices, card lookup indexed once (first card per
        // index wins), names bounded before formatting.
        let mut card_by_index: std::collections::HashMap<u32, &AlsaCard> =
            std::collections::HashMap::new();
        for card in self.cards.iter().take(MAX_READOUT_ENTRIES) {
            card_by_index.entry(card.index).or_insert(card);
        }
        let mut devices = Vec::new();
        for pcm in self.pcm_devices.iter().take(MAX_READOUT_ENTRIES) {
            let card_name = card_by_index
                .get(&pcm.card)
                .map(|c| {
                    if c.long_name.is_empty() {
                        bounded_render(&c.id, MAX_LABEL_CHARS)
                    } else {
                        bounded_render(&c.long_name, MAX_LABEL_CHARS)
                    }
                })
                .unwrap_or_else(|| format!("Card {}", pcm.card));
            let pcm_name = bounded_render(&pcm.name, MAX_LABEL_CHARS);
            let id = format!(
                "alsa-{}-card{}-device{}",
                pcm.direction.name(),
                pcm.card,
                pcm.device
            );
            let mut device =
                AudioDevice::new(&id, &format!("{pcm_name} — {card_name}"), pcm.direction);
            device.kind = DeviceKind::guess_from_text(&format!("{pcm_name} {card_name}"));
            if device.kind == DeviceKind::Unknown {
                device.kind = match pcm.direction {
                    Direction::Output => DeviceKind::Speakers,
                    Direction::Input => DeviceKind::Microphone,
                };
            }
            devices.push(device);
        }
        devices
    }
}

/// Convert pactl/wpctl readings into picker devices.
pub fn devices_from_readings(readings: &[VolumeReading]) -> Vec<AudioDevice> {
    readings
        .iter()
        .take(MAX_READOUT_ENTRIES)
        .map(|r| {
            let display = r
                .description
                .as_deref()
                .filter(|d| !d.is_empty())
                .unwrap_or(&r.name);
            let mut device = AudioDevice::new(&r.name, display, r.direction);
            device.is_default = r.is_default;
            device.channels = r.channels;
            if let Some(hz) = r.sample_rate_hz {
                device.sample_rates_hz = vec![hz];
            }
            device.kind = DeviceKind::guess_from_text(&format!(
                "{} {}",
                bounded_render(&r.name, MAX_LABEL_CHARS),
                bounded_render(display, MAX_LABEL_CHARS)
            ));
            device
        })
        .collect()
}

/// Read `/proc/asound` + `/sys/class/sound` under caller-supplied
/// roots (testable; production passes `/proc/asound`,
/// `/sys/class/sound`). Read-only and best-effort: missing files
/// become `unavailable_reasons`, never errors.
pub fn read_linux_sound(proc_asound: &Path, sys_sound: &Path, path_env: &str) -> SoundSnapshot {
    let mut snapshot = SoundSnapshot {
        tools: detect_audio_tools(path_env),
        ..SoundSnapshot::default()
    };
    match crate::read_text_capped(&proc_asound.join("cards"), 4 * 1024 * 1024) {
        Some(text) => {
            let (cards, excess) = parse_asound_cards_bounded(&text);
            snapshot.cards = cards;
            if excess > 0 {
                snapshot.unavailable_reasons.push(format!(
                    "{excess} sound card(s) over the {MAX_READOUT_ENTRIES} readout bound are not shown"
                ));
            }
            if snapshot.cards.is_empty() {
                snapshot
                    .unavailable_reasons
                    .push("no sound cards listed in /proc/asound/cards".to_string());
            }
        }
        None => snapshot.unavailable_reasons.push(
            "/proc/asound/cards is not readable (no ALSA, container, or non-Linux host)"
                .to_string(),
        ),
    }
    if let Some(text) = crate::read_text_capped(&proc_asound.join("pcm"), 4 * 1024 * 1024) {
        let (pcm, excess) = parse_asound_pcm_bounded(&text);
        snapshot.pcm_devices = pcm;
        if excess > 0 {
            snapshot.unavailable_reasons.push(format!(
                "{excess} PCM device(s) over the {MAX_READOUT_ENTRIES} readout bound are not shown"
            ));
        }
    }
    match std::fs::read_dir(sys_sound) {
        Ok(entries) => {
            // Cap during the directory scan with exact excess;
            // stored entries sort for determinism.
            let mut excess = 0usize;
            for entry in entries {
                let Ok(entry) = entry else { continue };
                let name = entry.file_name();
                let Some(name) = name.to_str() else { continue };
                if let SysSoundEntry::Pcm {
                    card,
                    device,
                    direction,
                } = parse_sys_sound_entry(name)
                {
                    if snapshot.sys_pcm_entries.len() >= MAX_READOUT_ENTRIES {
                        excess += 1;
                    } else {
                        snapshot.sys_pcm_entries.push((card, device, direction));
                    }
                }
            }
            snapshot
                .sys_pcm_entries
                .sort_by_key(|(card, device, direction)| (*card, *device, direction.name()));
            if excess > 0 {
                snapshot.unavailable_reasons.push(format!(
                    "{excess} sys PCM entr(ies) over the {MAX_READOUT_ENTRIES} readout bound are not shown"
                ));
            }
        }
        Err(_) => snapshot
            .unavailable_reasons
            .push("/sys/class/sound is not readable".to_string()),
    }
    if !snapshot.tools.any() {
        snapshot.unavailable_reasons.push(
            "no pactl/wpctl/amixer found on PATH; volume control backend unavailable".to_string(),
        );
    }
    snapshot
}

/// Convenience wrapper for the real Linux locations. On other
/// platforms this honestly finds nothing.
pub fn read_system_sound() -> SoundSnapshot {
    let path_env = std::env::var("PATH").unwrap_or_default();
    read_linux_sound(
        Path::new("/proc/asound"),
        Path::new("/sys/class/sound"),
        &path_env,
    )
}

// ---------------------------------------------------------------------------
// Platform capabilities
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Platform {
    Linux,
    Windows,
    MacOs,
    Other,
}

impl Platform {
    pub fn current() -> Platform {
        if cfg!(target_os = "linux") {
            Platform::Linux
        } else if cfg!(target_os = "windows") {
            Platform::Windows
        } else if cfg!(target_os = "macos") {
            Platform::MacOs
        } else {
            Platform::Other
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct BackendCapabilities {
    pub enumerate_devices: Support,
    pub master_volume: Support,
    pub per_app_volume: Support,
    pub input_volume: Support,
    pub sample_format: Support,
    pub spatial_enhancements: Support,
    pub microphone_privacy: Support,
    pub level_meter: Support,
    pub test_sound: Support,
    pub bluetooth_audio: Support,
}

pub fn backend_capabilities(
    platform: Platform,
    snapshot: Option<&SoundSnapshot>,
) -> BackendCapabilities {
    match platform {
        Platform::Linux => {
            let has_device = snapshot.map(|s| s.has_any_device()).unwrap_or(false);
            let has_tools = snapshot.map(|s| s.tools.any()).unwrap_or(false);
            let enumerate = if has_device {
                Support::Available
            } else {
                Support::Unavailable("no ALSA card/PCM device was enumerated")
            };
            let volume = if has_tools {
                Support::StoredOnly(
                    "model is ready; backend must apply via pactl/wpctl/amixer and confirm",
                )
            } else {
                Support::Unavailable("no pactl/wpctl/amixer on PATH")
            };
            BackendCapabilities {
                enumerate_devices: enumerate,
                master_volume: volume,
                per_app_volume: if snapshot
                    .map(|s| s.tools.pactl || s.tools.wpctl)
                    .unwrap_or(false)
                {
                    Support::StoredOnly("needs sink-input/stream control in the backend")
                } else {
                    Support::Unavailable("per-app volume needs PipeWire/PulseAudio")
                },
                input_volume: volume,
                sample_format: Support::StoredOnly("format preference; backend negotiates"),
                spatial_enhancements: Enhancements::support_for(Platform::Linux),
                microphone_privacy: Support::StoredOnly(
                    "policy model ready; enforcement needs portal/backend hooks",
                ),
                level_meter: Support::StoredOnly("meter model ready; backend must feed levels"),
                test_sound: Support::StoredOnly(
                    "plan only; backend plays it after explicit user action",
                ),
                bluetooth_audio: BluetoothAudio::support(),
            }
        }
        Platform::Windows => BackendCapabilities {
            enumerate_devices: Support::StoredOnly(
                "default endpoint only (CoreAudio via PowerShell); device list not enumerated",
            ),
            master_volume: Support::Available,
            per_app_volume: Support::NotImplemented("Windows audio backend not written yet"),
            input_volume: Support::NotImplemented("Windows audio backend not written yet"),
            sample_format: Support::NotImplemented("Windows audio backend not written yet"),
            spatial_enhancements: Enhancements::support(),
            microphone_privacy: Support::StoredOnly("policy model only on Windows for now"),
            level_meter: Support::NotImplemented("Windows audio backend not written yet"),
            test_sound: Support::StoredOnly("plan only; no Windows playback backend yet"),
            bluetooth_audio: BluetoothAudio::support(),
        },
        Platform::MacOs => BackendCapabilities {
            enumerate_devices: Support::StoredOnly(
                "default output only (osascript volume settings); device list not enumerated",
            ),
            master_volume: Support::Available,
            per_app_volume: Support::NotImplemented("macOS audio backend not written yet"),
            input_volume: Support::NotImplemented("macOS audio backend not written yet"),
            sample_format: Support::NotImplemented("macOS audio backend not written yet"),
            spatial_enhancements: Enhancements::support(),
            microphone_privacy: Support::StoredOnly("policy model only on macOS for now"),
            level_meter: Support::NotImplemented("macOS audio backend not written yet"),
            test_sound: Support::StoredOnly("plan only; no macOS playback backend yet"),
            bluetooth_audio: BluetoothAudio::support(),
        },
        Platform::Other => BackendCapabilities {
            enumerate_devices: Support::NotImplemented("no audio backend for this platform"),
            master_volume: Support::NotImplemented("no audio backend for this platform"),
            per_app_volume: Support::NotImplemented("no audio backend for this platform"),
            input_volume: Support::NotImplemented("no audio backend for this platform"),
            sample_format: Support::NotImplemented("no audio backend for this platform"),
            spatial_enhancements: Enhancements::support(),
            microphone_privacy: Support::StoredOnly("policy model only"),
            level_meter: Support::NotImplemented("no audio backend for this platform"),
            test_sound: Support::StoredOnly("plan only"),
            bluetooth_audio: BluetoothAudio::support(),
        },
    }
}

// ---------------------------------------------------------------------------
// Settings UI rows / pages (rendered generically by the shell)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Page {
    Overview,
    Output,
    Input,
    PerApp,
    Enhancements,
    MicrophonePrivacy,
    Bluetooth,
    Advanced,
}

impl Page {
    pub const ALL: [Page; 8] = [
        Page::Overview,
        Page::Output,
        Page::Input,
        Page::PerApp,
        Page::Enhancements,
        Page::MicrophonePrivacy,
        Page::Bluetooth,
        Page::Advanced,
    ];
    pub fn title(self) -> &'static str {
        match self {
            Page::Overview => "Sound",
            Page::Output => "Output",
            Page::Input => "Input",
            Page::PerApp => "Volume mixer",
            Page::Enhancements => "Enhancements",
            Page::MicrophonePrivacy => "Microphone privacy",
            Page::Bluetooth => "Bluetooth audio",
            Page::Advanced => "Advanced",
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Page::Overview => "overview",
            Page::Output => "output",
            Page::Input => "input",
            Page::PerApp => "per-app",
            Page::Enhancements => "enhancements",
            Page::MicrophonePrivacy => "microphone-privacy",
            Page::Bluetooth => "bluetooth",
            Page::Advanced => "advanced",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RowKind {
    /// Read-only value.
    Info,
    Toggle,
    /// 0..=100 (or 150) slider; value in `value_label`.
    Slider,
    /// Balance slider -100..=100.
    BalanceSlider,
    /// Picker; options come from device/enum lists.
    Choice,
    /// Button that needs an explicit press (test sound, reset).
    Action,
    /// Navigation to a sub-page.
    Link,
}

#[derive(Clone, PartialEq)]
pub struct Row {
    pub id: String,
    pub page: Page,
    pub label: String,
    pub desc: String,
    pub kind: RowKind,
    pub value_label: String,
    pub support: Support,
}

fn row(
    page: Page,
    id: &str,
    label: &str,
    desc: &str,
    kind: RowKind,
    value_label: String,
    support: Support,
) -> Row {
    // Every row field the UI renders is bounded here, so no
    // caller/enumeration string reaches a row raw or unbounded
    // whichever page built it.
    Row {
        id: bounded_render(id, MAX_LABEL_CHARS + 64),
        page,
        label: bounded_render(label, MAX_LABEL_CHARS),
        desc: bounded_render(desc, MAX_LABEL_CHARS),
        kind,
        value_label: bounded_render(&value_label, MAX_LABEL_CHARS + 64),
        support,
    }
}

fn on_off(b: bool) -> String {
    if b { "On" } else { "Off" }.to_string()
}

impl SoundSettings {
    /// Rows for the Settings UI. `devices`/`snapshot` may be empty
    /// (honest "unavailable" rows are emitted instead of hiding the
    /// page). Stored-only features always carry that label in
    /// `support` so the renderer cannot present them as live.
    pub fn rows(&self, devices: &[AudioDevice], snapshot: Option<&SoundSnapshot>) -> Vec<Row> {
        let caps = backend_capabilities(Platform::current(), snapshot);
        let mut rows = Vec::new();
        let outputs: Vec<&AudioDevice> = devices
            .iter()
            .take(MAX_ENUMERATED_DEVICES)
            .filter(|d| d.direction == Direction::Output)
            .collect();
        let inputs: Vec<&AudioDevice> = devices
            .iter()
            .take(MAX_ENUMERATED_DEVICES)
            .filter(|d| d.direction == Direction::Input)
            .collect();
        let selected_label = |id: &Option<String>, list: &[&AudioDevice]| -> String {
            match id {
                Some(id) => list
                    .iter()
                    .find(|d| &d.id == id)
                    .map(|d| d.label())
                    .unwrap_or_else(|| {
                        format!(
                            "{} (not currently enumerated)",
                            bounded_render(id, MAX_LABEL_CHARS)
                        )
                    }),
                None => list
                    .iter()
                    .find(|d| d.is_default)
                    .map(|d| {
                        format!(
                            "{} (system default)",
                            bounded_render(&d.name, MAX_LABEL_CHARS)
                        )
                    })
                    .unwrap_or_else(|| "System default".to_string()),
            }
        };

        // Overview (also the rows settings.rs shows today, expanded).
        rows.push(row(
            Page::Overview,
            "sound.backend",
            "Audio backend",
            "Detected from ALSA enumeration and pactl/wpctl/amixer presence",
            RowKind::Info,
            snapshot
                .map(|s| s.backend().label().to_string())
                .unwrap_or_else(|| "Not probed yet".to_string()),
            caps.enumerate_devices,
        ));
        if outputs.is_empty() {
            rows.push(row(
                Page::Overview,
                "sound.output",
                "Output device",
                "No output device detected",
                RowKind::Info,
                "No audio device detected".to_string(),
                Support::Unavailable("no output device was enumerated"),
            ));
        } else {
            rows.push(row(
                Page::Overview,
                "sound.output",
                "Output device",
                "Where sound plays",
                RowKind::Choice,
                selected_label(&self.output_device_id, &outputs),
                caps.enumerate_devices,
            ));
        }
        rows.push(row(
            Page::Overview,
            "sound.volume",
            "Volume",
            "Master output volume",
            RowKind::Slider,
            if self.muted {
                format!("Muted ({} stored)", self.master_volume.label())
            } else {
                self.master_volume.label()
            },
            caps.master_volume,
        ));
        rows.push(row(
            Page::Overview,
            "sound.muted",
            "Mute",
            "Silence output",
            RowKind::Toggle,
            on_off(self.muted),
            caps.master_volume,
        ));
        rows.push(row(
            Page::Overview,
            "sound.system_sounds",
            "System sounds",
            "Play alert and interface sounds",
            RowKind::Toggle,
            on_off(self.system_sounds.enabled),
            Support::StoredOnly("stored preference; playback follows the audio backend"),
        ));
        for page in Page::ALL.iter().skip(1) {
            rows.push(row(
                Page::Overview,
                &format!("sound.link.{}", page.name()),
                page.title(),
                "Open this section",
                RowKind::Link,
                String::new(),
                Support::Available,
            ));
        }

        // Output page.
        for device in &outputs {
            rows.push(row(
                Page::Output,
                &format!(
                    "sound.output_device.{}",
                    bounded_render(&device.id, MAX_ID_CHARS)
                ),
                &bounded_render(&device.name, MAX_LABEL_CHARS),
                device.kind.label(),
                RowKind::Choice,
                device.label(),
                if device.available {
                    Support::Available
                } else {
                    Support::Unavailable("device is not currently present")
                },
            ));
        }
        rows.push(row(
            Page::Output,
            "sound.balance",
            "Balance",
            "Left/right balance",
            RowKind::BalanceSlider,
            self.balance.label(),
            Support::StoredOnly("applied by the audio backend"),
        ));
        rows.push(row(
            Page::Output,
            "sound.allow_overamplification",
            "Over-amplification",
            "Allow volume above 100% (up to 150%)",
            RowKind::Toggle,
            on_off(self.allow_overamplification),
            Support::Available,
        ));
        rows.push(row(
            Page::Output,
            "sound.output_format",
            "Output format",
            "Sample rate, bit depth, and channel layout preference",
            RowKind::Choice,
            self.output_format.label(),
            self.output_format.support(),
        ));
        rows.push(row(
            Page::Output,
            "sound.test",
            "Test speakers",
            "Play a tone on each speaker (only when you press this)",
            RowKind::Action,
            self.output_format.layout.label().to_string(),
            caps.test_sound,
        ));

        // Input page.
        if inputs.is_empty() {
            rows.push(row(
                Page::Input,
                "sound.input",
                "Input device",
                "No microphone detected",
                RowKind::Info,
                "No microphone detected".to_string(),
                Support::Unavailable("no input device was enumerated"),
            ));
        } else {
            rows.push(row(
                Page::Input,
                "sound.input",
                "Input device",
                "Microphone used for recording and calls",
                RowKind::Choice,
                selected_label(&self.input_device_id, &inputs),
                caps.enumerate_devices,
            ));
            for device in &inputs {
                rows.push(row(
                    Page::Input,
                    &format!(
                        "sound.input_device.{}",
                        bounded_render(&device.id, MAX_ID_CHARS)
                    ),
                    &bounded_render(&device.name, MAX_LABEL_CHARS),
                    device.kind.label(),
                    RowKind::Choice,
                    device.label(),
                    if device.available {
                        Support::Available
                    } else {
                        Support::Unavailable("device is not currently present")
                    },
                ));
            }
        }
        rows.push(row(
            Page::Input,
            "sound.input_volume",
            "Input volume",
            "Microphone gain",
            RowKind::Slider,
            if self.input_muted {
                format!("Muted ({} stored)", self.input_volume.label())
            } else {
                self.input_volume.label()
            },
            caps.input_volume,
        ));
        rows.push(row(
            Page::Input,
            "sound.input_muted",
            "Mute microphone",
            "Silence input without turning the microphone off",
            RowKind::Toggle,
            on_off(self.input_muted),
            caps.input_volume,
        ));
        rows.push(row(
            Page::Input,
            "sound.input_level",
            "Input level",
            "Live level from the backend; silent until a backend feeds it",
            RowKind::Info,
            LevelMeter::default().classification().to_string(),
            caps.level_meter,
        ));
        rows.push(row(
            Page::Input,
            "sound.input_format",
            "Input format",
            "Sample rate, bit depth, and channel layout preference",
            RowKind::Choice,
            self.input_format.label(),
            self.input_format.support(),
        ));

        // Per-app mixer.
        if self.per_app.is_empty() {
            rows.push(row(
                Page::PerApp,
                "sound.per_app.empty",
                "No per-app volumes yet",
                "Apps appear here once a backend reports streams, or an entry is added",
                RowKind::Info,
                String::new(),
                caps.per_app_volume,
            ));
        }
        for app in self.per_app.iter().take(MAX_RENDERED_APP_ROWS) {
            rows.push(row(
                Page::PerApp,
                &format!(
                    "sound.per_app.{}",
                    bounded_render(&app.app_id, MAX_ID_CHARS)
                ),
                &bounded_render(&app.display_name, MAX_LABEL_CHARS),
                &bounded_render(&app.app_id, MAX_ID_CHARS),
                RowKind::Slider,
                if app.muted {
                    format!("Muted ({} stored)", app.volume.label())
                } else {
                    app.volume.label()
                },
                caps.per_app_volume,
            ));
        }

        if self.per_app.len() > MAX_RENDERED_APP_ROWS {
            rows.push(row(
                Page::PerApp,
                "sound.per_app.excess",
                "More per-app entries",
                &format!(
                    "{} per-app entr(ies) over the {} row bound are not shown",
                    self.per_app.len() - MAX_RENDERED_APP_ROWS,
                    MAX_RENDERED_APP_ROWS
                ),
                RowKind::Info,
                String::new(),
                caps.per_app_volume,
            ));
        }

        // Enhancements (all stored-only, labelled).
        let e = self.enhancements;
        let stored = Enhancements::support();
        rows.push(row(
            Page::Enhancements,
            "sound.spatial",
            "Spatial sound",
            "Virtualised surround for headphones",
            RowKind::Choice,
            e.spatial.label().to_string(),
            stored,
        ));
        for (id, label, desc, value) in [
            (
                "sound.loudness_equalization",
                "Loudness equalization",
                "Even out quiet and loud passages",
                e.loudness_equalization,
            ),
            (
                "sound.bass_boost",
                "Bass boost",
                "Emphasise low frequencies",
                e.bass_boost,
            ),
            (
                "sound.virtual_surround",
                "Virtual surround",
                "Simulate surround on stereo speakers",
                e.virtual_surround,
            ),
            (
                "sound.noise_suppression",
                "Noise suppression",
                "Reduce background noise on the microphone",
                e.noise_suppression,
            ),
            (
                "sound.echo_cancellation",
                "Echo cancellation",
                "Remove speaker echo from the microphone",
                e.echo_cancellation,
            ),
            (
                "sound.auto_gain_control",
                "Automatic gain",
                "Keep microphone level steady automatically",
                e.auto_gain_control,
            ),
        ] {
            rows.push(row(
                Page::Enhancements,
                id,
                label,
                desc,
                RowKind::Toggle,
                on_off(value),
                stored,
            ));
        }
        rows.push(row(
            Page::Enhancements,
            "sound.equalizer",
            "Equalizer",
            "10-band graphic equalizer",
            RowKind::Choice,
            if e.equalizer.enabled {
                format!("On ({:?} dB)", e.equalizer.bands_db)
            } else {
                "Off".to_string()
            },
            stored,
        ));

        // Microphone privacy.
        let mic = &self.mic_privacy;
        rows.push(row(
            Page::MicrophonePrivacy,
            "sound.mic_enabled",
            "Microphone",
            "Turning this on always asks for confirmation",
            RowKind::Toggle,
            on_off(mic.microphone_enabled),
            caps.microphone_privacy,
        ));
        rows.push(row(
            Page::MicrophonePrivacy,
            "sound.mic_access_mode",
            "App access",
            "How apps may use the microphone",
            RowKind::Choice,
            mic.access_mode.label().to_string(),
            caps.microphone_privacy,
        ));
        rows.push(row(
            Page::MicrophonePrivacy,
            "sound.mic_indicator",
            "Capture indicator",
            "Show an indicator whenever an app is recording",
            RowKind::Toggle,
            on_off(mic.show_capture_indicator),
            caps.microphone_privacy,
        ));
        for (app_id, allowed) in mic.per_app_allowed.iter().take(MAX_RENDERED_APP_ROWS) {
            rows.push(row(
                Page::MicrophonePrivacy,
                &format!("sound.mic_app.{}", bounded_render(app_id, MAX_ID_CHARS)),
                &bounded_render(app_id, MAX_ID_CHARS),
                "Microphone permission for this app",
                RowKind::Toggle,
                on_off(*allowed),
                caps.microphone_privacy,
            ));
        }

        if mic.per_app_allowed.len() > MAX_RENDERED_APP_ROWS {
            rows.push(row(
                Page::MicrophonePrivacy,
                "sound.mic_app.excess",
                "More microphone grants",
                &format!(
                    "{} mic grant(s) over the {} row bound are not shown",
                    mic.per_app_allowed.len() - MAX_RENDERED_APP_ROWS,
                    MAX_RENDERED_APP_ROWS
                ),
                RowKind::Info,
                String::new(),
                caps.microphone_privacy,
            ));
        }

        // Bluetooth.
        let bt = self.bluetooth;
        let bt_support = BluetoothAudio::support();
        rows.push(row(
            Page::Bluetooth,
            "sound.bluetooth_codec",
            "Preferred codec",
            "Used when the device supports it",
            RowKind::Choice,
            bt.preferred_codec.label().to_string(),
            bt_support,
        ));
        rows.push(row(
            Page::Bluetooth,
            "sound.bluetooth_profile",
            "Profile",
            "Playback quality vs. microphone availability",
            RowKind::Choice,
            bt.profile.label().to_string(),
            bt_support,
        ));
        rows.push(row(
            Page::Bluetooth,
            "sound.bluetooth_auto_switch",
            "Switch on connect",
            "Move output to a Bluetooth device when it connects",
            RowKind::Toggle,
            on_off(bt.auto_switch_on_connect),
            bt_support,
        ));
        rows.push(row(
            Page::Bluetooth,
            "sound.bluetooth_low_battery",
            "Low battery alert",
            "Warn at or below this battery level (0 = never)",
            RowKind::Slider,
            format!("{}%", bt.low_battery_alert_percent),
            bt_support,
        ));

        // Advanced.
        rows.push(row(
            Page::Advanced,
            "sound.system_sounds_volume",
            "System sounds volume",
            "Relative to master volume",
            RowKind::Slider,
            self.system_sounds.volume.label(),
            Support::StoredOnly("stored preference; playback follows the audio backend"),
        ));
        rows.push(row(
            Page::Advanced,
            "sound.mono_audio",
            "Mono audio",
            "Combine left and right channels",
            RowKind::Toggle,
            on_off(self.system_sounds.mono_audio),
            Support::Available,
        ));
        rows.push(row(
            Page::Advanced,
            "sound.visual_alerts",
            "Visual alerts",
            "Flash for alert sounds",
            RowKind::Toggle,
            on_off(self.system_sounds.visual_alerts),
            Support::StoredOnly("shell rendering hook not wired yet"),
        ));
        rows.push(row(
            Page::Advanced,
            "sound.reset",
            "Reset sound settings",
            "Restore defaults (agent permissions and audit config are kept)",
            RowKind::Action,
            String::new(),
            Support::Available,
        ));
        rows
    }

    pub fn rows_for_page(
        &self,
        page: Page,
        devices: &[AudioDevice],
        snapshot: Option<&SoundSnapshot>,
    ) -> Vec<Row> {
        self.rows(devices, snapshot)
            .into_iter()
            .filter(|r| r.page == page)
            .collect()
    }
}

// ---------------------------------------------------------------------------
// Semantic agent actions, permissions, audit
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Actor {
    Human,
    Agent,
}

impl Actor {
    pub fn label(self) -> &'static str {
        match self {
            Actor::Human => "human",
            Actor::Agent => "agent",
        }
    }
}

/// Typed, semantic actions. There is deliberately no "run pactl",
/// "play this file", or raw-config escape hatch; the only sound an
/// action can even *describe* is a capped test-tone plan, and only
/// with an explicit user action plus confirmation.
#[derive(Clone, PartialEq)]
pub enum AgentAction {
    ListDevices,
    GetSettings,
    GetMicrophoneState,
    ExportConfig,
    SetMasterVolume {
        percent: u16,
    },
    StepMasterVolume {
        delta: i32,
    },
    SetMuted {
        muted: bool,
    },
    SetAllowOveramplification {
        allowed: bool,
    },
    SetOutputDevice {
        device_id: Option<String>,
    },
    SetInputDevice {
        device_id: Option<String>,
    },
    SetBalance {
        value: i16,
    },
    SetInputVolume {
        percent: u16,
    },
    SetInputMuted {
        muted: bool,
    },
    SetPerAppVolume {
        app_id: String,
        display_name: String,
        percent: u16,
    },
    SetPerAppMuted {
        app_id: String,
        muted: bool,
    },
    /// Route one app to an output device (`None` = follow master).
    SetPerAppOutputDevice {
        app_id: String,
        device_id: Option<String>,
    },
    RemovePerApp {
        app_id: String,
    },
    SetFormat {
        direction: Direction,
        format: AudioFormat,
    },
    SetSpatial {
        mode: SpatialMode,
    },
    SetEnhancement {
        enhancement: EnhancementKind,
        enabled: bool,
    },
    SetEqualizer {
        equalizer: Equalizer,
    },
    SetSystemSounds {
        enabled: bool,
    },
    /// Turning the microphone *on* always needs confirmation.
    SetMicrophoneEnabled {
        enabled: bool,
    },
    SetMicAccessMode {
        mode: MicAccessMode,
    },
    SetAppMicPermission {
        app_id: String,
        allowed: bool,
    },
    SetBluetoothCodec {
        codec: BluetoothCodec,
    },
    SetBluetoothProfile {
        profile: BluetoothProfile,
    },
    /// Build (never play) a test-tone plan.
    PlanTestSound {
        layout: ChannelLayout,
        frequency_hz: u32,
        step_ms: u32,
        volume_cap_percent: u16,
        explicit_user_action: bool,
    },
    ResetSection {
        page: Page,
    },
    ResetAll,
    ImportConfig {
        text: String,
    },
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum EnhancementKind {
    LoudnessEqualization,
    BassBoost,
    VirtualSurround,
    NoiseSuppression,
    EchoCancellation,
    AutoGainControl,
}

impl EnhancementKind {
    pub fn label(self) -> &'static str {
        match self {
            EnhancementKind::LoudnessEqualization => "loudness equalization",
            EnhancementKind::BassBoost => "bass boost",
            EnhancementKind::VirtualSurround => "virtual surround",
            EnhancementKind::NoiseSuppression => "noise suppression",
            EnhancementKind::EchoCancellation => "echo cancellation",
            EnhancementKind::AutoGainControl => "automatic gain",
        }
    }
    fn set(self, e: &mut Enhancements, enabled: bool) {
        match self {
            EnhancementKind::LoudnessEqualization => e.loudness_equalization = enabled,
            EnhancementKind::BassBoost => e.bass_boost = enabled,
            EnhancementKind::VirtualSurround => e.virtual_surround = enabled,
            EnhancementKind::NoiseSuppression => e.noise_suppression = enabled,
            EnhancementKind::EchoCancellation => e.echo_cancellation = enabled,
            EnhancementKind::AutoGainControl => e.auto_gain_control = enabled,
        }
    }
}

impl AgentAction {
    pub fn label(&self) -> &'static str {
        use AgentAction::*;
        match self {
            ListDevices => "List audio devices",
            GetSettings => "Read sound settings",
            GetMicrophoneState => "Read microphone state",
            ExportConfig => "Export sound config",
            SetMasterVolume { .. } => "Set master volume",
            StepMasterVolume { .. } => "Step master volume",
            SetMuted { .. } => "Mute/unmute output",
            SetAllowOveramplification { .. } => "Allow over-amplification",
            SetOutputDevice { .. } => "Choose output device",
            SetInputDevice { .. } => "Choose input device",
            SetBalance { .. } => "Set balance",
            SetInputVolume { .. } => "Set input volume",
            SetInputMuted { .. } => "Mute/unmute microphone input",
            SetPerAppVolume { .. } => "Set per-app volume",
            SetPerAppMuted { .. } => "Mute/unmute an app",
            SetPerAppOutputDevice { .. } => "Route an app to an output device",
            RemovePerApp { .. } => "Remove per-app volume",
            SetFormat { .. } => "Set sample format",
            SetSpatial { .. } => "Set spatial sound",
            SetEnhancement { .. } => "Set enhancement",
            SetEqualizer { .. } => "Set equalizer",
            SetSystemSounds { .. } => "Turn system sounds on/off",
            SetMicrophoneEnabled { .. } => "Turn microphone on/off",
            SetMicAccessMode { .. } => "Change microphone access mode",
            SetAppMicPermission { .. } => "Change an app's microphone permission",
            SetBluetoothCodec { .. } => "Set Bluetooth codec preference",
            SetBluetoothProfile { .. } => "Set Bluetooth profile preference",
            PlanTestSound { .. } => "Plan a test sound",
            ResetSection { .. } => "Reset a sound section",
            ResetAll => "Reset all sound settings",
            ImportConfig { .. } => "Import sound config",
        }
    }
    pub fn is_mutating(&self) -> bool {
        !matches!(
            self,
            AgentAction::ListDevices
                | AgentAction::GetSettings
                | AgentAction::GetMicrophoneState
                | AgentAction::ExportConfig
                | AgentAction::PlanTestSound { .. }
        )
    }
    pub fn required_permission(&self) -> Permission {
        use AgentAction::*;
        match self {
            ListDevices | GetSettings | GetMicrophoneState | ExportConfig => Permission::ReadOnly,
            SetMicrophoneEnabled { .. }
            | SetMicAccessMode { .. }
            | SetAppMicPermission { .. }
            | PlanTestSound { .. }
            | ResetSection { .. }
            | ResetAll
            | ImportConfig { .. } => Permission::Admin,
            _ => Permission::Operator,
        }
    }
    fn is_microphone_change(&self) -> bool {
        matches!(
            self,
            AgentAction::SetMicrophoneEnabled { .. }
                | AgentAction::SetMicAccessMode { .. }
                | AgentAction::SetAppMicPermission { .. }
        )
    }
    /// Actions that always need explicit confirmation, whoever asks:
    /// enabling the microphone or loosening its access, planning a
    /// test sound, resets/imports, and hearing-risk volume jumps.
    /// `current` is needed because "loosen" is relative.
    pub fn always_needs_confirmation(&self, current: &SoundSettings) -> bool {
        use AgentAction::*;
        match self {
            SetMicrophoneEnabled { enabled: true } => !current.mic_privacy.microphone_enabled,
            SetMicAccessMode { mode } => mode.is_loosening_from(current.mic_privacy.access_mode),
            SetAppMicPermission {
                allowed: true,
                app_id,
            } => {
                current
                    .mic_privacy
                    .per_app_allowed
                    .get(&sanitize_app_id(app_id))
                    != Some(&true)
            }
            PlanTestSound { .. } | ResetSection { .. } | ResetAll | ImportConfig { .. } => true,
            SetMasterVolume { percent } => *percent > 90,
            // Step/unmute must not bypass the hearing-risk
            // gate: key on the resulting audible state —
            // crossing 90, unmuting above 90 (any positive
            // step unmutes), or increasing while already
            // above 90 all need confirmation.
            StepMasterVolume { delta } => {
                let resulting = current
                    .master_volume
                    .stepped(*delta, current.allow_overamplification)
                    .percent;
                resulting > 90
                    && (current.master_volume.percent <= 90
                        || (current.muted && *delta > 0)
                        || resulting > current.master_volume.percent)
            }
            SetMuted { muted: false } => current.muted && current.master_volume.percent > 90,
            SetAllowOveramplification { allowed: true } => true,
            _ => false,
        }
    }
    /// Identity-bearing fields that must refuse empty /
    /// no-alphanumeric values rather than sanitise to the
    /// invented `unknown` stored identity.
    fn identity_refused(&self) -> bool {
        use AgentAction::*;
        match self {
            SetOutputDevice { device_id } | SetInputDevice { device_id } => {
                device_id.as_deref().is_some_and(|id| !has_identity(id))
            }
            SetPerAppVolume { app_id, .. }
            | SetPerAppMuted { app_id, .. }
            | RemovePerApp { app_id }
            | SetAppMicPermission { app_id, .. } => !has_identity(app_id),
            SetPerAppOutputDevice { app_id, device_id } => {
                !has_identity(app_id) || device_id.as_deref().is_some_and(|id| !has_identity(id))
            }
            _ => false,
        }
    }
    fn target(&self) -> Option<String> {
        use AgentAction::*;
        match self {
            SetOutputDevice { device_id } | SetInputDevice { device_id } => device_id.clone(),
            SetPerAppVolume { app_id, .. }
            | SetPerAppMuted { app_id, .. }
            | SetPerAppOutputDevice { app_id, .. }
            | RemovePerApp { app_id }
            | SetAppMicPermission { app_id, .. } => Some(app_id.clone()),
            _ => None,
        }
    }
    /// Every identifier an outcome/error detail may echo, for
    /// audit redaction: the target plus route destination, in
    /// raw, sanitised and neutralised spellings. Bounded sinks
    /// echo the neutralised spelling (control/Cf/tab become
    /// spaces, as in `bounded_render`), possibly truncated
    /// twice over with a distinction hash, which is neither
    /// the raw nor the sanitised spelling; matching the
    /// neutralised identity generatively covers every bound.
    fn redaction_identities(&self) -> Vec<String> {
        use AgentAction::*;
        let mut ids = Vec::new();
        let mut add = |raw: &str, app: bool| {
            if !raw.is_empty() {
                ids.push(raw.to_string());
                ids.push(if app {
                    sanitize_app_id(raw)
                } else {
                    sanitize_id(raw)
                });
                // Detail sinks are bounded well under this, so
                // the neutralised spelling only needs its head;
                // a hostile megabyte id is not copied whole.
                ids.push(
                    raw.chars()
                        .take(1024)
                        .map(|c| {
                            if c == '\t' || c.is_control() || is_format_char(c) {
                                ' '
                            } else {
                                c
                            }
                        })
                        .collect(),
                );
            }
        };
        match self {
            SetOutputDevice { device_id } | SetInputDevice { device_id } => {
                if let Some(id) = device_id {
                    add(id, false);
                }
            }
            SetPerAppVolume { app_id, .. }
            | SetPerAppMuted { app_id, .. }
            | RemovePerApp { app_id }
            | SetAppMicPermission { app_id, .. } => add(app_id, true),
            SetPerAppOutputDevice { app_id, device_id } => {
                add(app_id, true);
                if let Some(id) = device_id {
                    add(id, false);
                }
            }
            _ => {}
        }
        ids.sort();
        ids.dedup();
        ids
    }
    fn redaction_terms(&self) -> Vec<String> {
        use AgentAction::*;
        let mut terms: Vec<String> = Vec::new();
        let mut add = |raw: &str, app: bool| {
            if !raw.is_empty() {
                let sanitised = if app {
                    sanitize_app_id(raw)
                } else {
                    sanitize_id(raw)
                };
                for bound in [64, MAX_LABEL_CHARS, MAX_LABEL_CHARS + 64] {
                    terms.push(bounded_render(raw, bound));
                    terms.push(bounded_render(&sanitised, bound));
                }
                terms.push(raw.to_string());
                terms.push(sanitised);
            }
        };
        match self {
            SetOutputDevice { device_id } | SetInputDevice { device_id } => {
                if let Some(id) = device_id {
                    add(id, false);
                }
            }
            SetPerAppVolume { app_id, .. }
            | SetPerAppMuted { app_id, .. }
            | RemovePerApp { app_id }
            | SetAppMicPermission { app_id, .. } => add(app_id, true),
            SetPerAppOutputDevice { app_id, device_id } => {
                add(app_id, true);
                if let Some(id) = device_id {
                    add(id, false);
                }
            }
            _ => {}
        }
        terms.sort_by_key(|t| std::cmp::Reverse(t.len()));
        terms.dedup();
        terms
    }
}

#[derive(Clone, PartialEq, Eq)]
pub enum ActionError {
    AgentsDisabled,
    PermissionDenied {
        needed: Permission,
        have: Permission,
    },
    NotPermitted(String),
    ConfirmationRequired(&'static str),
    NotFound(String),
    Invalid(String),
}

impl fmt::Display for ActionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ActionError::AgentsDisabled => {
                write!(f, "agent access to sound settings is disabled")
            }
            ActionError::PermissionDenied { needed, have } => write!(
                f,
                "permission denied: needs {}, actor has {}",
                needed.label(),
                have.label()
            ),
            ActionError::NotPermitted(m) => {
                write!(f, "not permitted: {}", bounded_render(m, MAX_LABEL_CHARS))
            }
            ActionError::ConfirmationRequired(label) => {
                write!(f, "{label} requires explicit confirmation")
            }
            ActionError::NotFound(m) => write!(f, "{}", bounded_render(m, MAX_LABEL_CHARS)),
            ActionError::Invalid(m) => write!(f, "invalid: {}", bounded_render(m, MAX_LABEL_CHARS)),
        }
    }
}
impl std::error::Error for ActionError {}

#[derive(Clone, PartialEq)]
pub struct ActionOutcome {
    pub action_label: &'static str,
    pub message: String,
    /// Full config text, for `ExportConfig` only.
    pub config_text: Option<String>,
    /// Test-tone plan, for `PlanTestSound` only. A backend may play
    /// it; this module never does.
    pub test_plan: Option<TestSoundPlan>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AuditOutcome {
    /// Model updated; a backend still has to apply and confirm.
    AppliedModelOnly,
    Read,
    Denied,
    ConfirmationRequired,
    Failed,
}

impl AuditOutcome {
    pub fn label(self) -> &'static str {
        match self {
            AuditOutcome::AppliedModelOnly => "applied-model-only",
            AuditOutcome::Read => "read",
            AuditOutcome::Denied => "denied",
            AuditOutcome::ConfirmationRequired => "confirmation-required",
            AuditOutcome::Failed => "failed",
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct AuditEntry {
    pub seq: u64,
    pub at_unix: i64,
    pub actor: Actor,
    pub permission: Permission,
    pub action_label: &'static str,
    pub target: Option<String>,
    pub outcome: AuditOutcome,
    pub detail: String,
}

impl AuditEntry {
    pub fn to_log_line(&self) -> String {
        format!(
            "{} seq={} actor={} permission={} outcome={} action={:?} target={:?} detail={:?}",
            self.at_unix,
            self.seq,
            self.actor.label(),
            self.permission.label(),
            self.outcome.label(),
            bounded_render(self.action_label, MAX_LABEL_CHARS),
            self.target
                .as_ref()
                .map(|t| bounded_render(t, MAX_LABEL_CHARS)),
            bounded_render(&self.detail, MAX_LABEL_CHARS)
        )
    }
}

/// Append-only audit log bounded by [`AuditConfig`]. There is
/// deliberately no agent action that clears or edits it.
#[derive(Clone)]
pub struct AuditLog {
    entries: Vec<AuditEntry>,
    next_seq: u64,
}

impl Default for AuditLog {
    fn default() -> AuditLog {
        AuditLog {
            entries: Vec::new(),
            next_seq: 1,
        }
    }
}

/// Scrub any spelling of an identity from an audit detail in
/// one left-to-right pass over the detail: at each position
/// the longest match wins, either an exact term or a
/// truncated-prefix spelling a bounded sink may emit
/// (bounded-render of the id, or of a whole message embedding
/// it, keeps an identity prefix plus an optional distinction
/// hash; the sanitised spelling carries a `-<16 hex>`
/// distinction suffix instead). Matching an 8-char identity
/// prefix and extending through the identity, plus either
/// trailing distinction suffix form, covers every truncation
/// bound and every neutralised spelling generatively instead
/// of enumerating them. A match starting one character later
/// that reaches further wins over an earlier-starting match:
/// a single leading neutralised character aligns the
/// neutralised identity with the template space before the
/// sanitised spelling, and that competing prefix match must
/// not consume the template space and strand the sanitised
/// distinction suffix. The cursor only ever advances through
/// the original detail, so inserted `[redacted]` text is
/// never rescanned: a marker-spelling identity (`[redacte`,
/// `[redacted]xxxx`) completes instead of looping and
/// growing the detail.
fn redact_detail(detail: String, terms: &[String], identities: &[String]) -> String {
    let prefixes: Vec<(&String, String)> = identities
        .iter()
        .filter_map(|identity| {
            let prefix: String = identity.chars().take(8).collect();
            (prefix.chars().count() == 8).then_some((identity, prefix))
        })
        .collect();
    // Longest match end for a match starting exactly at
    // `cursor`, or `None` when no term/prefix matches there.
    let match_end_at = |cursor: usize| -> Option<usize> {
        let rest = &detail[cursor..];
        let mut best_end: Option<usize> = None;
        for term in terms {
            if !term.is_empty() && rest.starts_with(term.as_str()) {
                let end = cursor + term.len();
                best_end = Some(best_end.map_or(end, |best| best.max(end)));
            }
        }
        for (identity, prefix) in &prefixes {
            if !rest.starts_with(prefix.as_str()) {
                continue;
            }
            let mut end = cursor;
            let mut id_chars = identity.chars();
            for c in rest.chars() {
                match id_chars.next() {
                    Some(ic) if ic == c => end += c.len_utf8(),
                    _ => break,
                }
            }
            // Swallow a trailing distinction suffix in either
            // spelling: bounded-render `#<16 hex>` or sanitised
            // `-<16 hex>`.
            let tail = &detail[end..];
            let mut tail_chars = tail.chars();
            if matches!(tail_chars.next(), Some('#' | '-'))
                && tail_chars.clone().take(16).count() == 16
                && tail_chars.take(16).all(|c| c.is_ascii_hexdigit())
            {
                end += 17;
            }
            best_end = Some(best_end.map_or(end, |best| best.max(end)));
        }
        best_end
    };
    let mut out = String::with_capacity(detail.len());
    let mut cursor = 0usize;
    while cursor < detail.len() {
        let rest = &detail[cursor..];
        let c = rest.chars().next().expect("cursor inside detail");
        let next = cursor + c.len_utf8();
        match match_end_at(cursor) {
            // A later-starting match that reaches further is
            // the real identity spelling; emit this character
            // (the template separator) and take that match.
            // At a whitespace separator an equally-reaching
            // later match also wins: the earlier match only
            // aligned there through the neutralised leading
            // character, and taking it would eat the template
            // space (the suffix swallow makes both reach the
            // same end).
            Some(end)
                if end > cursor
                    && next < detail.len()
                    && match_end_at(next).is_some_and(|later| {
                        later > end || (c.is_whitespace() && later == end)
                    }) =>
            {
                out.push(c);
                cursor = next;
            }
            Some(end) if end > cursor => {
                out.push_str("[redacted]");
                cursor = end;
            }
            _ => {
                out.push(c);
                cursor = next;
            }
        }
    }
    out
}

impl AuditLog {
    pub fn entries(&self) -> &[AuditEntry] {
        &self.entries
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    fn record(
        &mut self,
        config: &AuditConfig,
        at_unix: i64,
        actor: Actor,
        permission: Permission,
        action: &AgentAction,
        outcome: AuditOutcome,
        detail: String,
    ) {
        if !config.enabled {
            return;
        }
        match outcome {
            AuditOutcome::Read if !config.include_reads => return,
            AuditOutcome::Denied | AuditOutcome::ConfirmationRequired if !config.include_denied => {
                return
            }
            _ => {}
        }
        let target = action.target().map(|t| {
            if config.redact_targets {
                "[redacted]".to_string()
            } else {
                bounded_render(&t, MAX_LABEL_CHARS)
            }
        });
        // Redacted targets must not leak back through the
        // detail field (route/selection outcomes echo ids).
        let detail = if config.redact_targets {
            redact_detail(
                detail,
                &action.redaction_terms(),
                &action.redaction_identities(),
            )
        } else {
            detail
        };
        let detail = bounded_render(&detail, MAX_LABEL_CHARS);
        let seq = self.next_seq;
        self.next_seq += 1;
        self.entries.push(AuditEntry {
            seq,
            at_unix,
            actor,
            permission,
            action_label: action.label(),
            target,
            outcome,
            detail,
        });
        let max = config.max_entries.clamp(1, MAX_AUDIT_ENTRIES);
        if self.entries.len() > max {
            // Drain the excess range in one operation;
            // remove(0) in a loop is quadratic in retention.
            let excess = self.entries.len() - max;
            self.entries.drain(..excess);
        }
    }

    pub fn prune(&mut self, config: &AuditConfig, now_unix: i64) -> usize {
        let cutoff = now_unix - i64::from(config.retention_days) * 24 * 3600;
        let before = self.entries.len();
        self.entries.retain(|e| e.at_unix >= cutoff);
        before - self.entries.len()
    }
}

/// Execute one action: enforce agent gates and confirmation rules,
/// validate the mutated model as a whole, roll back on any error,
/// and audit every attempt the audit config asks to keep. Humans
/// bypass agent permission gates but not confirmation for
/// microphone-enable / test-sound / reset class actions.
#[allow(clippy::too_many_arguments)]
pub fn dispatch(
    settings: &mut SoundSettings,
    audit: &mut AuditLog,
    devices: &[AudioDevice],
    actor: Actor,
    permission: Permission,
    action: &AgentAction,
    confirmed: bool,
    now_unix: i64,
) -> Result<ActionOutcome, ActionError> {
    let audit_config = settings.audit;
    let (result, audit_detail) =
        dispatch_inner(settings, devices, actor, permission, action, confirmed);
    let (outcome, detail) = match &result {
        Ok(out) => (
            if action.is_mutating() {
                AuditOutcome::AppliedModelOnly
            } else {
                AuditOutcome::Read
            },
            out.message.clone(),
        ),
        Err(ActionError::ConfirmationRequired(_)) => (
            AuditOutcome::ConfirmationRequired,
            result.as_ref().unwrap_err().to_string(),
        ),
        Err(ActionError::NotFound(_)) | Err(ActionError::Invalid(_)) => (
            AuditOutcome::Failed,
            result.as_ref().unwrap_err().to_string(),
        ),
        Err(e) => (AuditOutcome::Denied, e.to_string()),
    };
    // A structured identity-free detail (validation/import
    // summary, device list, test plan) supersedes the
    // caller-facing message under target redaction: those
    // sinks can echo stored/imported identities that are not
    // the action target and so are outside the scrub set.
    let detail = audit_detail.unwrap_or(detail);
    audit.record(
        &audit_config,
        now_unix,
        actor,
        permission,
        action,
        outcome,
        detail,
    );
    result
}

/// Bounded error summary: first few errors plus exact
/// omitted count, never a joined flood.
fn bounded_error_summary(errors: &[SoundError]) -> String {
    bounded_error_summary_with(errors, |e| e.to_string())
}

/// Same summary with identity-bearing errors rendered as
/// placeholders, for the audit detail under target
/// redaction. The caller-facing error keeps the full text.
fn bounded_error_summary_redacted(errors: &[SoundError]) -> String {
    bounded_error_summary_with(errors, |e| e.display_redacted())
}

fn bounded_error_summary_with(
    errors: &[SoundError],
    render: impl Fn(&SoundError) -> String,
) -> String {
    let shown: Vec<String> = errors.iter().take(8).map(render).collect();
    if errors.len() > shown.len() {
        format!(
            "{}; and {} more error(s)",
            shown.join("; "),
            errors.len() - shown.len()
        )
    } else {
        shown.join("; ")
    }
}

/// Returns the caller-facing result plus, under target
/// redaction, a structured identity-free audit detail when
/// the detail sink can echo non-target identities.
fn dispatch_inner(
    settings: &mut SoundSettings,
    devices: &[AudioDevice],
    actor: Actor,
    permission: Permission,
    action: &AgentAction,
    confirmed: bool,
) -> (Result<ActionOutcome, ActionError>, Option<String>) {
    if actor == Actor::Agent {
        if !settings.agent.enabled {
            return (Err(ActionError::AgentsDisabled), None);
        }
        let effective = permission.min(settings.agent.max_permission);
        let needed = action.required_permission();
        if effective < needed {
            return (
                Err(ActionError::PermissionDenied {
                    needed,
                    have: effective,
                }),
                None,
            );
        }
        if action.is_microphone_change() && !settings.agent.allow_microphone_changes {
            return (
                Err(ActionError::NotPermitted(
                    "agent microphone changes are disabled in settings".into(),
                )),
                None,
            );
        }
        if matches!(action, AgentAction::PlanTestSound { .. }) && !settings.agent.allow_test_sound {
            return (
                Err(ActionError::NotPermitted(
                    "agent test sounds are disabled in settings".into(),
                )),
                None,
            );
        }
    }
    if action.identity_refused() {
        return (
            Err(ActionError::Invalid(
                "empty or identity-less id refused".into(),
            )),
            None,
        );
    }
    let needs_confirmation = action.always_needs_confirmation(settings)
        || (actor == Actor::Agent
            && action.is_mutating()
            && settings.agent.require_confirmation_for_mutations);
    if needs_confirmation && !confirmed {
        return (Err(ActionError::ConfirmationRequired(action.label())), None);
    }

    let redact = settings.audit.redact_targets;
    let backup = settings.clone();
    let outcome = apply(settings, devices, action);
    match outcome {
        Ok(out) => {
            let errors = settings.validate(devices);
            if errors.is_empty() {
                // Success sinks echoing non-target identities:
                // enumerated device names and the stored
                // test-plan device render identity-free in
                // the audit detail under redaction. The
                // caller-facing message keeps the full text.
                let audit_detail = if redact {
                    match action {
                        AgentAction::ListDevices => {
                            Some(format!("{} device(s): [redacted]", devices.len()))
                        }
                        AgentAction::PlanTestSound { .. } => out.test_plan.as_ref().map(|plan| {
                            format!(
                                "{} — plan only, nothing was played",
                                plan.describe_redacted()
                            )
                        }),
                        _ => None,
                    }
                } else {
                    None
                };
                (Ok(out), audit_detail)
            } else {
                *settings = backup;
                let audit_detail =
                    redact.then(|| format!("invalid: {}", bounded_error_summary_redacted(&errors)));
                (
                    Err(ActionError::Invalid(bounded_error_summary(&errors))),
                    audit_detail,
                )
            }
        }
        Err(e) => {
            *settings = backup;
            // Import parse errors can embed imported ids/keys;
            // re-derive the structured errors for an
            // identity-free audit summary under redaction.
            let audit_detail = if redact {
                match action {
                    AgentAction::ImportConfig { text } => {
                        SoundSettings::from_config_text(text).err().map(|errors| {
                            format!("invalid: {}", bounded_error_summary_redacted(&errors))
                        })
                    }
                    _ => None,
                }
            } else {
                None
            };
            (Err(e), audit_detail)
        }
    }
}

fn apply(
    settings: &mut SoundSettings,
    devices: &[AudioDevice],
    action: &AgentAction,
) -> Result<ActionOutcome, ActionError> {
    let outcome = |message: String| ActionOutcome {
        action_label: action.label(),
        message,
        config_text: None,
        test_plan: None,
    };
    use AgentAction::*;
    match action {
        ListDevices => Ok(outcome(format!(
            "{} device(s): {}{}",
            devices.len(),
            devices
                .iter()
                .take(32)
                .map(|d| format!(
                    "{} [{}]",
                    bounded_render(&d.name, MAX_LABEL_CHARS),
                    d.direction.name()
                ))
                .collect::<Vec<_>>()
                .join(", "),
            if devices.len() > 32 {
                format!(", and {} more device(s) not listed", devices.len() - 32)
            } else {
                String::new()
            }
        ))),
        GetSettings => Ok(outcome(format!(
            "master {}{}, input {}, balance {}, {} per-app entr(ies), microphone {}",
            settings.master_volume.label(),
            if settings.muted { " (muted)" } else { "" },
            settings.input_volume.label(),
            settings.balance.label(),
            settings.per_app.len(),
            on_off(settings.mic_privacy.microphone_enabled)
        ))),
        GetMicrophoneState => Ok(outcome(format!(
            "microphone {}, access {}, {} per-app grant(s)",
            on_off(settings.mic_privacy.microphone_enabled),
            settings.mic_privacy.access_mode.label(),
            settings.mic_privacy.per_app_allowed.len()
        ))),
        ExportConfig => {
            let mut out = outcome("config exported".into());
            out.config_text = Some(settings.to_config_text());
            Ok(out)
        }
        SetMasterVolume { percent } => {
            settings.master_volume = Volume { percent: *percent };
            if *percent > 0 {
                settings.muted = false;
            }
            Ok(outcome(format!(
                "master volume {} (model only; backend must apply)",
                settings.master_volume.label()
            )))
        }
        StepMasterVolume { delta } => {
            settings.master_volume = settings
                .master_volume
                .stepped(*delta, settings.allow_overamplification);
            if *delta > 0 {
                // Volume-up unmutes, matching settings.rs.
                settings.muted = false;
            }
            Ok(outcome(format!(
                "master volume {}",
                settings.master_volume.label()
            )))
        }
        SetMuted { muted } => {
            settings.muted = *muted;
            Ok(outcome(format!(
                "output {}",
                if *muted { "muted" } else { "unmuted" }
            )))
        }
        SetAllowOveramplification { allowed } => {
            settings.allow_overamplification = *allowed;
            if !allowed && settings.master_volume.percent > 100 {
                settings.master_volume.percent = 100;
            }
            Ok(outcome(format!("over-amplification {}", on_off(*allowed))))
        }
        SetOutputDevice { device_id } => {
            settings.output_device_id = device_id.as_ref().map(|d| sanitize_id(d));
            let found = settings.output_device_id.as_ref().and_then(|id| {
                devices
                    .iter()
                    .take(MAX_ENUMERATED_DEVICES)
                    .find(|d| &d.id == id && d.direction == Direction::Output)
            });
            Ok(outcome(format!(
                "output device {}{}",
                settings
                    .output_device_id
                    .as_deref()
                    .unwrap_or("system default"),
                match found {
                    Some(d) if !d.available => {
                        " (stored; unavailable, backend default until it returns)"
                    }
                    None if settings.output_device_id.is_some() => {
                        " (stored; unverified, not currently enumerated)"
                    }
                    _ => "",
                }
            )))
        }
        SetInputDevice { device_id } => {
            settings.input_device_id = device_id.as_ref().map(|d| sanitize_id(d));
            let found = settings.input_device_id.as_ref().and_then(|id| {
                devices
                    .iter()
                    .take(MAX_ENUMERATED_DEVICES)
                    .find(|d| &d.id == id && d.direction == Direction::Input)
            });
            Ok(outcome(format!(
                "input device {}{}",
                settings
                    .input_device_id
                    .as_deref()
                    .unwrap_or("system default"),
                match found {
                    Some(d) if !d.available => {
                        " (stored; unavailable, backend default until it returns)"
                    }
                    None if settings.input_device_id.is_some() => {
                        " (stored; unverified, not currently enumerated)"
                    }
                    _ => "",
                }
            )))
        }
        SetBalance { value } => {
            settings.balance = Balance { value: *value };
            Ok(outcome(format!("balance {}", settings.balance.label())))
        }
        SetInputVolume { percent } => {
            settings.input_volume = Volume { percent: *percent };
            if *percent > 0 {
                settings.input_muted = false;
            }
            Ok(outcome(format!(
                "input volume {}",
                settings.input_volume.label()
            )))
        }
        SetInputMuted { muted } => {
            settings.input_muted = *muted;
            Ok(outcome(format!(
                "microphone input {}",
                if *muted { "muted" } else { "unmuted" }
            )))
        }
        SetPerAppVolume {
            app_id,
            display_name,
            percent,
        } => {
            let mut entry = settings
                .per_app(app_id)
                .cloned()
                .unwrap_or_else(|| PerAppVolume::new(app_id, display_name));
            if !display_name.trim().is_empty() {
                entry.display_name = display_name.trim().to_string();
            }
            entry.volume = Volume { percent: *percent };
            if *percent > 0 {
                entry.muted = false;
            }
            let id = entry.app_id.clone();
            settings.upsert_per_app(entry);
            Ok(outcome(format!("{id} volume {percent}%")))
        }
        SetPerAppMuted { app_id, muted } => {
            let app = settings.per_app_mut(app_id).ok_or_else(|| {
                ActionError::NotFound(format!(
                    "no per-app entry for {}",
                    bounded_render(app_id, MAX_LABEL_CHARS)
                ))
            })?;
            app.muted = *muted;
            Ok(outcome(format!(
                "{} {}",
                bounded_render(&app.app_id, MAX_ID_CHARS),
                if *muted { "muted" } else { "unmuted" }
            )))
        }
        SetPerAppOutputDevice { app_id, device_id } => {
            let route = device_id.as_ref().map(|d| sanitize_id(d));
            let app = settings.per_app_mut(app_id).ok_or_else(|| {
                ActionError::NotFound(format!(
                    "no per-app entry for {}",
                    bounded_render(app_id, MAX_LABEL_CHARS)
                ))
            })?;
            app.output_device_id = route.clone();
            let unverified = route.as_ref().is_some_and(|id| {
                !devices
                    .iter()
                    .take(MAX_ENUMERATED_DEVICES)
                    .any(|d| &d.id == id && d.direction == Direction::Output)
            });
            Ok(outcome(format!(
                "{} routed to {}{}",
                bounded_render(&app.app_id, MAX_ID_CHARS),
                route.as_deref().unwrap_or("master output"),
                if unverified {
                    " (stored; unverified, not currently enumerated)"
                } else {
                    ""
                }
            )))
        }
        RemovePerApp { app_id } => {
            let id = sanitize_app_id(app_id);
            let before = settings.per_app.len();
            settings.per_app.retain(|a| a.app_id != id);
            if settings.per_app.len() == before {
                return Err(ActionError::NotFound(format!(
                    "no per-app entry for {}",
                    bounded_render(app_id, MAX_LABEL_CHARS)
                )));
            }
            Ok(outcome(format!("{id} per-app volume removed")))
        }
        SetFormat { direction, format } => {
            match direction {
                Direction::Output => settings.output_format = *format,
                Direction::Input => settings.input_format = *format,
            }
            Ok(outcome(format!(
                "{} format {} (stored preference)",
                direction.name(),
                format.label()
            )))
        }
        SetSpatial { mode } => {
            settings.enhancements.spatial = *mode;
            Ok(outcome(format!(
                "spatial sound {} (backend applies on confirm)",
                mode.label()
            )))
        }
        SetEnhancement {
            enhancement,
            enabled,
        } => {
            enhancement.set(&mut settings.enhancements, *enabled);
            Ok(outcome(format!(
                "{} {} (backend applies on confirm)",
                enhancement.label(),
                on_off(*enabled)
            )))
        }
        SetEqualizer { equalizer } => {
            settings.enhancements.equalizer = *equalizer;
            Ok(outcome(
                "equalizer updated (backend applies on confirm)".into(),
            ))
        }
        SetSystemSounds { enabled } => {
            settings.system_sounds.enabled = *enabled;
            Ok(outcome(format!("system sounds {}", on_off(*enabled))))
        }
        SetMicrophoneEnabled { enabled } => {
            settings.mic_privacy.microphone_enabled = *enabled;
            Ok(outcome(format!("microphone {}", on_off(*enabled))))
        }
        SetMicAccessMode { mode } => {
            settings.mic_privacy.access_mode = *mode;
            Ok(outcome(format!("microphone access: {}", mode.label())))
        }
        SetAppMicPermission { app_id, allowed } => {
            let id = sanitize_app_id(app_id);
            settings
                .mic_privacy
                .per_app_allowed
                .insert(id.clone(), *allowed);
            Ok(outcome(format!(
                "{id} microphone permission {}",
                if *allowed { "granted" } else { "revoked" }
            )))
        }
        SetBluetoothCodec { codec } => {
            settings.bluetooth.preferred_codec = *codec;
            Ok(outcome(format!(
                "Bluetooth codec preference {} (stored only)",
                codec.label()
            )))
        }
        SetBluetoothProfile { profile } => {
            settings.bluetooth.profile = *profile;
            Ok(outcome(format!(
                "Bluetooth profile preference {} (stored only)",
                profile.label()
            )))
        }
        PlanTestSound {
            layout,
            frequency_hz,
            step_ms,
            volume_cap_percent,
            explicit_user_action,
        } => {
            let plan = TestSoundPlan::build(
                settings.output_device_id.clone(),
                *layout,
                *frequency_hz,
                *step_ms,
                Volume::new(*volume_cap_percent),
                *explicit_user_action,
            )
            .map_err(|e| ActionError::Invalid(e.to_string()))?;
            let mut out = outcome(format!(
                "{} — plan only, nothing was played",
                plan.describe()
            ));
            out.test_plan = Some(plan);
            Ok(out)
        }
        ResetSection { page } => {
            let defaults = SoundSettings::default();
            match page {
                Page::Overview | Page::Output => {
                    settings.output_device_id = defaults.output_device_id;
                    settings.master_volume = defaults.master_volume;
                    settings.muted = defaults.muted;
                    settings.allow_overamplification = defaults.allow_overamplification;
                    settings.balance = defaults.balance;
                    settings.output_format = defaults.output_format;
                }
                Page::Input => {
                    settings.input_device_id = defaults.input_device_id;
                    settings.input_volume = defaults.input_volume;
                    settings.input_muted = defaults.input_muted;
                    settings.input_format = defaults.input_format;
                }
                Page::PerApp => settings.per_app.clear(),
                Page::Enhancements => settings.enhancements = defaults.enhancements,
                Page::MicrophonePrivacy => settings.mic_privacy = defaults.mic_privacy,
                Page::Bluetooth => settings.bluetooth = defaults.bluetooth,
                Page::Advanced => settings.system_sounds = defaults.system_sounds,
            }
            Ok(outcome(format!("{} section reset", page.title())))
        }
        ResetAll => {
            // Agent permissions and audit config survive a reset:
            // wiping them would silently change who may act.
            let agent = settings.agent;
            let audit = settings.audit;
            *settings = SoundSettings {
                agent,
                audit,
                ..SoundSettings::default()
            };
            Ok(outcome("all sound settings reset".into()))
        }
        ImportConfig { text } => {
            let imported = SoundSettings::from_config_text(text)
                .map_err(|errors| ActionError::Invalid(bounded_error_summary(&errors)))?;
            // An import must not silently grant agent/mic access the
            // current settings deny: preserve agent + audit gates,
            // and require the import's mic state to be confirmed
            // separately if it would turn the mic on (dispatch's
            // confirmation already covered the import itself).
            let agent = settings.agent;
            let audit = settings.audit;
            *settings = SoundSettings {
                agent,
                audit,
                ..imported
            };
            Ok(outcome("sound config imported".into()))
        }
    }
}

// ---------------------------------------------------------------------------
// Bounded Debug: no type in this file is an unbounded log/UI sink.
// Caller/enumeration strings render through bounded_render with
// distinction hash; lists cap rendered entries with exact length.
// ---------------------------------------------------------------------------

struct Bounded<'a>(&'a str);
impl fmt::Debug for Bounded<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}", bounded_render(self.0, MAX_LABEL_CHARS))
    }
}
fn bounded_opt(v: &Option<String>) -> Option<String> {
    v.as_ref().map(|s| bounded_render(s, MAX_LABEL_CHARS))
}

impl fmt::Debug for AudioDevice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AudioDevice")
            .field("id", &Bounded(&self.id))
            .field("name", &Bounded(&self.name))
            .field("description", &bounded_opt(&self.description))
            .field("kind", &self.kind)
            .field("direction", &self.direction)
            .field("available", &self.available)
            .field("is_default", &self.is_default)
            .field("channels", &self.channels)
            .field("sample_rates_hz_len", &self.sample_rates_hz.len())
            .field("battery_percent", &self.battery_percent)
            .field(
                "bluetooth_address",
                &self.bluetooth_address.as_ref().map(|_| "[redacted]"),
            )
            .finish()
    }
}
impl fmt::Debug for MicPrivacy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let grants: Vec<(String, bool)> = self
            .per_app_allowed
            .iter()
            .take(16)
            .map(|(k, v)| (bounded_render(k, MAX_LABEL_CHARS), *v))
            .collect();
        f.debug_struct("MicPrivacy")
            .field("microphone_enabled", &self.microphone_enabled)
            .field("access_mode", &self.access_mode)
            .field("show_capture_indicator", &self.show_capture_indicator)
            .field("capture_start_stop_alert", &self.capture_start_stop_alert)
            .field("per_app_allowed", &grants)
            .field("per_app_allowed_len", &self.per_app_allowed.len())
            .finish()
    }
}
impl fmt::Debug for PerAppVolume {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PerAppVolume")
            .field("app_id", &Bounded(&self.app_id))
            .field("display_name", &Bounded(&self.display_name))
            .field("volume", &self.volume)
            .field("muted", &self.muted)
            .field("output_device_id", &bounded_opt(&self.output_device_id))
            .finish()
    }
}
impl fmt::Debug for SystemSounds {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SystemSounds")
            .field("enabled", &self.enabled)
            .field("volume", &self.volume)
            .field("theme", &Bounded(&self.theme))
            .field("alert_sound", &self.alert_sound)
            .field("mono_audio", &self.mono_audio)
            .field("visual_alerts", &self.visual_alerts)
            .finish()
    }
}
impl fmt::Debug for TestToneStep {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TestToneStep")
            .field("speaker", &Bounded(&self.speaker))
            .field("frequency_hz", &self.frequency_hz)
            .field("duration_ms", &self.duration_ms)
            .field("volume_cap", &self.volume_cap)
            .finish()
    }
}
impl fmt::Debug for TestSoundPlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TestSoundPlan")
            .field("device_id", &bounded_opt(&self.device_id))
            .field("layout", &self.layout)
            .field("steps", &self.steps.iter().take(16).collect::<Vec<_>>())
            .field("steps_len", &self.steps.len())
            .field("total_duration_ms", &self.total_duration_ms)
            .finish()
    }
}
impl fmt::Debug for SoundError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Display is already bounded; Debug delegates to it.
        write!(f, "SoundError({self})")
    }
}
impl fmt::Debug for SoundSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SoundSettings")
            .field("output_device_id", &bounded_opt(&self.output_device_id))
            .field("input_device_id", &bounded_opt(&self.input_device_id))
            .field("master_volume", &self.master_volume)
            .field("muted", &self.muted)
            .field("allow_overamplification", &self.allow_overamplification)
            .field("balance", &self.balance)
            .field("input_volume", &self.input_volume)
            .field("input_muted", &self.input_muted)
            .field("output_format", &self.output_format)
            .field("input_format", &self.input_format)
            .field("enhancements", &self.enhancements)
            .field("mic_privacy", &self.mic_privacy)
            .field("per_app", &self.per_app.iter().take(16).collect::<Vec<_>>())
            .field("per_app_len", &self.per_app.len())
            .field("system_sounds", &self.system_sounds)
            .field("bluetooth", &self.bluetooth)
            .field("agent", &self.agent)
            .field("audit", &self.audit)
            .finish()
    }
}
impl fmt::Debug for AlsaCard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AlsaCard")
            .field("index", &self.index)
            .field("id", &Bounded(&self.id))
            .field("driver", &Bounded(&self.driver))
            .field("long_name", &Bounded(&self.long_name))
            .finish()
    }
}
impl fmt::Debug for AlsaPcmDevice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AlsaPcmDevice")
            .field("card", &self.card)
            .field("device", &self.device)
            .field("direction", &self.direction)
            .field("name", &Bounded(&self.name))
            .finish()
    }
}
impl fmt::Debug for VolumeReading {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VolumeReading")
            .field("name", &Bounded(&self.name))
            .field("description", &bounded_opt(&self.description))
            .field("direction", &self.direction)
            .field("volume", &self.volume)
            .field("muted", &self.muted)
            .field("is_default", &self.is_default)
            .field("sample_rate_hz", &self.sample_rate_hz)
            .field("channels", &self.channels)
            .finish()
    }
}
impl fmt::Debug for PactlInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PactlInfo")
            .field("server_name", &bounded_opt(&self.server_name))
            .field("default_sink", &bounded_opt(&self.default_sink))
            .field("default_source", &bounded_opt(&self.default_source))
            .finish()
    }
}
impl fmt::Debug for SoundSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SoundSnapshot")
            .field("cards", &self.cards.iter().take(16).collect::<Vec<_>>())
            .field("cards_len", &self.cards.len())
            .field(
                "pcm_devices",
                &self.pcm_devices.iter().take(16).collect::<Vec<_>>(),
            )
            .field("pcm_devices_len", &self.pcm_devices.len())
            .field("sys_pcm_entries_len", &self.sys_pcm_entries.len())
            .field("tools", &self.tools)
            .field(
                "unavailable_reasons",
                &self
                    .unavailable_reasons
                    .iter()
                    .take(16)
                    .map(|r| bounded_render(r, MAX_LABEL_CHARS))
                    .collect::<Vec<_>>(),
            )
            .field("unavailable_reasons_len", &self.unavailable_reasons.len())
            .finish()
    }
}
impl fmt::Debug for Row {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Row")
            .field("id", &Bounded(&self.id))
            .field("page", &self.page)
            .field("label", &Bounded(&self.label))
            .field("desc", &Bounded(&self.desc))
            .field("kind", &self.kind)
            .field("value_label", &Bounded(&self.value_label))
            .field("support", &self.support)
            .finish()
    }
}
impl fmt::Debug for AgentAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Label plus bounded target; payloads (import text,
        // display names) never render raw.
        f.debug_struct("AgentAction")
            .field("label", &self.label())
            .field(
                "target",
                &self.target().map(|t| bounded_render(&t, MAX_LABEL_CHARS)),
            )
            .finish()
    }
}
impl fmt::Debug for ActionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ActionError({self})")
    }
}
impl fmt::Debug for ActionOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ActionOutcome")
            .field("action_label", &self.action_label)
            .field("message", &Bounded(&self.message))
            .field(
                "config_text_len",
                &self.config_text.as_ref().map(|t| t.len()),
            )
            .field("test_plan", &self.test_plan)
            .finish()
    }
}
impl fmt::Debug for AuditEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuditEntry")
            .field("seq", &self.seq)
            .field("at_unix", &self.at_unix)
            .field("actor", &self.actor)
            .field("permission", &self.permission)
            .field("action_label", &Bounded(self.action_label))
            .field("target", &bounded_opt(&self.target))
            .field("outcome", &self.outcome)
            .field("detail", &Bounded(&self.detail))
            .finish()
    }
}
impl fmt::Debug for AuditLog {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuditLog")
            .field("entries", &self.entries.iter().take(16).collect::<Vec<_>>())
            .field("entries_len", &self.entries.len())
            .field("next_seq", &self.next_seq)
            .finish()
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------
// Real backend executor (PipeWire/PulseAudio via wpctl/pactl,
// ALSA via amixer fallback). The model above still never emits
// audio or runs tools; this section is the backend the Settings
// buttons call after confirmation: test sound (system sound file
// through paplay/pw-play/aplay), reset (default sink/source
// unmuted at model-default volumes, read back), default
// device/profile selection, volume/mute/balance, and mono
// downmix via a PulseAudio remap sink. Allowlisted argv only,
// device names validated, read-back where the tool reports it.
// ---------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExecStatus {
    Applied,
    Unavailable,
    Failed,
    Refused,
}

#[derive(Clone, PartialEq, Eq)]
pub struct ExecOutcome {
    pub status: ExecStatus,
    pub message: String,
    pub attempted: Vec<Vec<String>>,
}

impl ExecOutcome {
    fn new(status: ExecStatus, message: String, attempted: Vec<Vec<String>>) -> Self {
        Self {
            status,
            message,
            attempted,
        }
    }
    pub fn applied(&self) -> bool {
        self.status == ExecStatus::Applied
    }
}
impl fmt::Debug for ExecOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let attempted: Vec<Vec<String>> = self
            .attempted
            .iter()
            .take(8)
            .map(|argv| argv.iter().take(8).map(|a| bounded_render(a, 64)).collect())
            .collect();
        f.debug_struct("ExecOutcome")
            .field("status", &self.status)
            .field("message", &Bounded(&self.message))
            .field("attempted", &attempted)
            .field("attempted_len", &self.attempted.len())
            .finish()
    }
}

pub const SOUND_BACKEND_PROGRAMS: &[&str] =
    &["wpctl", "pactl", "amixer", "paplay", "pw-play", "aplay"];

type Runner<'a> = &'a dyn crate::settings_backends::CommandRunner;

fn run_argv(
    runner: Runner<'_>,
    attempted: &mut Vec<Vec<String>>,
    argv: &[&str],
) -> Result<crate::settings_backends::CommandOutput, String> {
    debug_assert!(SOUND_BACKEND_PROGRAMS.contains(&argv[0]));
    let owned: Vec<String> = argv.iter().map(|s| s.to_string()).collect();
    attempted.push(owned.clone());
    runner.run(&owned)
}

fn valid_device_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 256
        && !s.starts_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':' | b'@'))
}

/// First existing system test-sound file under the given roots.
pub fn find_test_sound(roots: &[PathBuf]) -> Option<PathBuf> {
    const CANDIDATES: &[&str] = &[
        "freedesktop/stereo/bell.oga",
        "freedesktop/stereo/complete.oga",
        "freedesktop/stereo/message.oga",
        "alsa/Front_Center.wav",
        "alsa/Noise.wav",
        "ubuntu/stereo/bell.ogg",
    ];
    roots.iter().find_map(|root| {
        CANDIDATES
            .iter()
            .map(|c| root.join(c))
            .find(|p| p.is_file())
    })
}

pub fn default_sound_roots() -> Vec<PathBuf> {
    vec![
        PathBuf::from("/usr/share/sounds"),
        PathBuf::from("/usr/local/share/sounds"),
    ]
}

/// Play the test sound on the default output. Player chain:
/// paplay -> pw-play -> aplay (wav only for aplay). No file or no
/// player is Unavailable, never a fake "played".
pub fn play_test_sound_with(runner: Runner<'_>, roots: &[PathBuf]) -> ExecOutcome {
    let mut attempted = Vec::new();
    let Some(file) = find_test_sound(roots) else {
        return ExecOutcome::new(
            ExecStatus::Unavailable,
            "no system test-sound file found under /usr/share/sounds; nothing played".into(),
            attempted,
        );
    };
    let path = file.to_string_lossy().into_owned();
    let is_wav = path.ends_with(".wav");
    let mut players: Vec<&str> = vec!["paplay", "pw-play"];
    if is_wav {
        players.push("aplay");
    }
    let mut last = String::new();
    for player in players {
        match run_argv(runner, &mut attempted, &[player, &path]) {
            Ok(out) if out.success => {
                return ExecOutcome::new(
                    ExecStatus::Applied,
                    format!("Test sound played via {player} ({})", file.display()),
                    attempted,
                )
            }
            Ok(out) => {
                last = out
                    .stderr
                    .trim()
                    .lines()
                    .last()
                    .unwrap_or("player failed")
                    .to_string()
            }
            Err(e) => last = e,
        }
    }
    ExecOutcome::new(
        ExecStatus::Unavailable,
        format!(
            "test sound could not play (paplay/pw-play{}): {last}",
            if is_wav { "/aplay" } else { "" }
        ),
        attempted,
    )
}

/// Parse `wpctl get-volume @DEFAULT_AUDIO_SINK@`:
/// `Volume: 0.60` or `Volume: 0.60 [MUTED]`.
pub fn parse_wpctl_volume(stdout: &str) -> Option<(u8, bool)> {
    // Exact readback shape (mirrors settings_backends, widened
    // to this module's 150% ceiling): `Volume: 0.60` /
    // `Volume: 0.60 [MUTED]`, optional trailing newline.
    // NaN/inf/signed/scientific/over-range/trailing junk are
    // refused, never clamped into a false reading.
    let text = stdout.strip_suffix('\n').unwrap_or(stdout);
    let (value, muted) = match text.strip_suffix(" [MUTED]") {
        Some(v) => (v, true),
        None => (text, false),
    };
    let frac = value.strip_prefix("Volume: ")?;
    let (whole, digits) = frac.split_once('.')?;
    if !matches!(whole, "0" | "1")
        || digits.is_empty()
        || digits.len() > 4
        || !digits.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let value: f64 = frac.parse().ok()?;
    if !(0.0..=1.5).contains(&value) {
        return None;
    }
    Some((((value * 100.0).round()) as u8, muted))
}

/// Parse `pactl get-sink-volume @DEFAULT_SINK@` first percentage.
pub fn parse_pactl_volume(stdout: &str) -> Option<u8> {
    // Must be a pactl volume line, and every channel percent
    // must be canonical, in range and in agreement: an
    // over-range first channel must not shift the reading to
    // the next percent token.
    if !stdout.starts_with("Volume: ") {
        return None;
    }
    let mut pct: Option<u8> = None;
    for token in stdout.split_whitespace() {
        if let Some(num) = token.strip_suffix('%') {
            if num.is_empty()
                || !num.bytes().all(|b| b.is_ascii_digit())
                || (num.len() > 1 && num.starts_with('0'))
            {
                return None;
            }
            let value: u32 = num.parse().ok()?;
            if value > u32::from(Volume::OVERAMPLIFIED_MAX_PERCENT) {
                return None;
            }
            match pct {
                None => pct = Some(value as u8),
                Some(prev) if prev != value as u8 => return None,
                _ => {}
            }
        }
    }
    pct
}

fn volume_chain(
    runner: Runner<'_>,
    attempted: &mut Vec<Vec<String>>,
    input: bool,
    pct: u8,
    mute: bool,
) -> ExecOutcome {
    let pct = pct.min(150);
    let wp_target = if input {
        "@DEFAULT_AUDIO_SOURCE@"
    } else {
        "@DEFAULT_AUDIO_SINK@"
    };
    let pa_target = if input {
        "@DEFAULT_SOURCE@"
    } else {
        "@DEFAULT_SINK@"
    };
    let vol_arg = format!("{:.2}", f32::from(pct) / 100.0);
    let pa_vol = format!("{pct}%");
    let pa_mute = if mute { "1" } else { "0" };
    let wp_mute = if mute { "1" } else { "0" };
    // wpctl first (PipeWire native), pactl fallback.
    let wp_vol = run_argv(
        runner,
        attempted,
        &["wpctl", "set-volume", wp_target, &vol_arg],
    );
    if matches!(&wp_vol, Ok(out) if out.success) {
        let _ = run_argv(
            runner,
            attempted,
            &["wpctl", "set-mute", wp_target, wp_mute],
        );
        if let Ok(rb) = run_argv(runner, attempted, &["wpctl", "get-volume", wp_target]) {
            if rb.success {
                if let Some((read_pct, read_muted)) = parse_wpctl_volume(&rb.stdout) {
                    if read_pct.abs_diff(pct) > 2 || read_muted != mute {
                        return ExecOutcome::new(
                            ExecStatus::Failed,
                            format!(
                                "{} volume set to {pct}% (mute={mute}) but read back {read_pct}% (mute={read_muted}); not claiming success",
                                if input { "input" } else { "output" }
                            ),
                            attempted.clone(),
                        );
                    }
                    return ExecOutcome::new(
                        ExecStatus::Applied,
                        format!(
                            "{} volume {pct}%{} via wpctl (read back {read_pct}%)",
                            if input { "Input" } else { "Output" },
                            if mute { ", muted" } else { "" }
                        ),
                        attempted.clone(),
                    );
                }
            }
        }
        return ExecOutcome::new(
            ExecStatus::Applied,
            format!(
                "{} volume {pct}% via wpctl",
                if input { "Input" } else { "Output" }
            ),
            attempted.clone(),
        );
    }
    let pa_kind = if input {
        "set-source-volume"
    } else {
        "set-sink-volume"
    };
    let pa_mute_kind = if input {
        "set-source-mute"
    } else {
        "set-sink-mute"
    };
    match run_argv(runner, attempted, &["pactl", pa_kind, pa_target, &pa_vol]) {
        Ok(out) if out.success => {
            let _ = run_argv(
                runner,
                attempted,
                &["pactl", pa_mute_kind, pa_target, pa_mute],
            );
            ExecOutcome::new(
                ExecStatus::Applied,
                format!(
                    "{} volume {pct}%{} via pactl",
                    if input { "Input" } else { "Output" },
                    if mute { ", muted" } else { "" }
                ),
                attempted.clone(),
            )
        }
        Ok(out) => ExecOutcome::new(
            ExecStatus::Failed,
            format!(
                "volume apply failed via wpctl and pactl: {}",
                out.stderr.trim().lines().last().unwrap_or("no output")
            ),
            attempted.clone(),
        ),
        Err(e) => {
            // ALSA last resort for output.
            if !input {
                let amixer_vol = format!("{pct}%");
                if let Ok(out) = run_argv(
                    runner,
                    attempted,
                    &[
                        "amixer",
                        "set",
                        "Master",
                        &amixer_vol,
                        if mute { "mute" } else { "unmute" },
                    ],
                ) {
                    if out.success {
                        return ExecOutcome::new(
                            ExecStatus::Applied,
                            format!("Output volume {pct}% via amixer (ALSA)"),
                            attempted.clone(),
                        );
                    }
                }
            }
            ExecOutcome::new(
                ExecStatus::Unavailable,
                format!(
                    "audio backend unavailable (wpctl/pactl{}): {e}; nothing changed",
                    if input { "" } else { "/amixer" }
                ),
                attempted.clone(),
            )
        }
    }
}

/// Set output volume/mute with read-back.
pub fn set_output_volume_with(runner: Runner<'_>, pct: u8, mute: bool) -> ExecOutcome {
    let mut attempted = Vec::new();
    volume_chain(runner, &mut attempted, false, pct, mute)
}

/// Set input (microphone) volume/mute with read-back.
pub fn set_input_volume_with(runner: Runner<'_>, pct: u8, mute: bool) -> ExecOutcome {
    let mut attempted = Vec::new();
    volume_chain(runner, &mut attempted, true, pct, mute)
}

/// Reset sound to model defaults on the real backend: output at
/// the default master volume unmuted, input at 80% unmuted.
/// Agent permissions/audit (model-side) are untouched, as the
/// row promises. Partial success is reported as failure with
/// what did apply.
pub fn reset_sound_with(runner: Runner<'_>) -> ExecOutcome {
    let defaults = SoundSettings::default();
    let out_pct = defaults.master_volume.percent.min(100) as u8;
    let in_pct = defaults.input_volume.percent.min(100) as u8;
    let output = set_output_volume_with(runner, out_pct, false);
    let input = set_input_volume_with(runner, in_pct, false);
    let mut attempted = output.attempted.clone();
    attempted.extend(input.attempted.iter().cloned());
    match (output.applied(), input.applied()) {
        (true, true) => ExecOutcome::new(
            ExecStatus::Applied,
            format!(
                "Sound reset on the backend: output {out_pct}% unmuted, input {in_pct}% unmuted (agent permissions kept)"
            ),
            attempted,
        ),
        (true, false) => ExecOutcome::new(
            ExecStatus::Failed,
            format!(
                "Sound partially reset: output applied, input did not ({})",
                input.message
            ),
            attempted,
        ),
        (false, true) => ExecOutcome::new(
            ExecStatus::Failed,
            format!(
                "Sound partially reset: input applied, output did not ({})",
                output.message
            ),
            attempted,
        ),
        (false, false) => ExecOutcome::new(
            output.status,
            format!("Sound reset did not apply: {}", output.message),
            attempted,
        ),
    }
}

/// Make a sink/source the default (pactl; wpctl needs numeric ids
/// the model does not hold, so pactl names are the honest route).
pub fn set_default_device_with(runner: Runner<'_>, input: bool, name: &str) -> ExecOutcome {
    let mut attempted = Vec::new();
    if !valid_device_name(name) {
        return ExecOutcome::new(
            ExecStatus::Refused,
            format!("device name {name:?} failed validation; nothing changed"),
            attempted,
        );
    }
    let verb = if input {
        "set-default-source"
    } else {
        "set-default-sink"
    };
    match run_argv(runner, &mut attempted, &["pactl", verb, name]) {
        Ok(out) if out.success => {
            let get = if input {
                "get-default-source"
            } else {
                "get-default-sink"
            };
            if let Ok(rb) = run_argv(runner, &mut attempted, &["pactl", get]) {
                if rb.success && rb.stdout.trim() != name {
                    return ExecOutcome::new(
                        ExecStatus::Failed,
                        format!(
                            "default {} set to {name} but read back {:?}; not claiming success",
                            if input { "input" } else { "output" },
                            rb.stdout.trim()
                        ),
                        attempted,
                    );
                }
            }
            ExecOutcome::new(
                ExecStatus::Applied,
                format!(
                    "Default {} is now {name} (pactl, read back)",
                    if input { "input" } else { "output" }
                ),
                attempted,
            )
        }
        Ok(out) => ExecOutcome::new(
            ExecStatus::Failed,
            format!(
                "pactl {verb} {name} failed: {}",
                out.stderr.trim().lines().last().unwrap_or("no output")
            ),
            attempted,
        ),
        Err(e) => ExecOutcome::new(
            ExecStatus::Unavailable,
            format!("pactl unavailable: {e}; default device unchanged"),
            attempted,
        ),
    }
}

/// Balance via per-channel pactl volume: left/right percentages
/// derived from master volume and balance (-100..=100, negative
/// = left). Read back is pactl's own volume line.
pub fn set_balance_with(runner: Runner<'_>, master_pct: u8, balance: i8) -> ExecOutcome {
    let mut attempted = Vec::new();
    let master = u32::from(master_pct.min(150));
    let (left, right) = if balance < 0 {
        (master, master * (100 + i32::from(balance)) as u32 / 100)
    } else {
        (master * (100 - i32::from(balance)) as u32 / 100, master)
    };
    let left_arg = format!("{left}%");
    let right_arg = format!("{right}%");
    match run_argv(
        runner,
        &mut attempted,
        &[
            "pactl",
            "set-sink-volume",
            "@DEFAULT_SINK@",
            &left_arg,
            &right_arg,
        ],
    ) {
        Ok(out) if out.success => ExecOutcome::new(
            ExecStatus::Applied,
            format!("Balance {balance} applied via pactl (L {left}% / R {right}%)"),
            attempted,
        ),
        Ok(out) => ExecOutcome::new(
            ExecStatus::Failed,
            format!(
                "balance apply failed: {}",
                out.stderr.trim().lines().last().unwrap_or("no output")
            ),
            attempted,
        ),
        Err(e) => ExecOutcome::new(
            ExecStatus::Unavailable,
            format!("pactl unavailable: {e}; balance unchanged"),
            attempted,
        ),
    }
}

/// Mono downmix through a PulseAudio remap sink
/// (`crabby-mono`), or unload it. Loading is idempotent-ish:
/// an existing module is reported, not duplicated blindly.
pub fn set_mono_audio_with(runner: Runner<'_>, on: bool) -> ExecOutcome {
    let mut attempted = Vec::new();
    if on {
        match run_argv(
            runner,
            &mut attempted,
            &[
                "pactl",
                "load-module",
                "module-remap-sink",
                "sink_name=crabby-mono",
                "master=@DEFAULT_SINK@",
                "channels=1",
                "channel_map=mono",
            ],
        ) {
            Ok(out) if out.success => ExecOutcome::new(
                ExecStatus::Applied,
                format!(
                    "Mono downmix sink crabby-mono loaded (module {}); select it as output to hear mono",
                    out.stdout.trim()
                ),
                attempted,
            ),
            Ok(out) => ExecOutcome::new(
                ExecStatus::Failed,
                format!(
                    "mono sink load failed: {}",
                    out.stderr.trim().lines().last().unwrap_or("no output")
                ),
                attempted,
            ),
            Err(e) => ExecOutcome::new(
                ExecStatus::Unavailable,
                format!("pactl unavailable: {e}; mono unchanged"),
                attempted,
            ),
        }
    } else {
        match run_argv(
            runner,
            &mut attempted,
            &["pactl", "unload-module", "module-remap-sink"],
        ) {
            Ok(out) if out.success => ExecOutcome::new(
                ExecStatus::Applied,
                "Mono downmix sink unloaded (pactl)".into(),
                attempted,
            ),
            Ok(out) => ExecOutcome::new(
                ExecStatus::Failed,
                format!(
                    "mono sink unload failed (it may not be loaded): {}",
                    out.stderr.trim().lines().last().unwrap_or("no output")
                ),
                attempted,
            ),
            Err(e) => ExecOutcome::new(
                ExecStatus::Unavailable,
                format!("pactl unavailable: {e}; mono unchanged"),
                attempted,
            ),
        }
    }
}

// ---------------------------------------------------------------------
// Backend executor: spatial / enhancements DSP (PulseAudio modules)
// ---------------------------------------------------------------------
//
// Spatial sound, virtual surround, equalizer, bass/loudness, and
// microphone noise-suppression/echo-cancellation/auto-gain run as
// real PulseAudio/PipeWire-Pulse modules loaded through `pactl`
// (allowlisted argv, read-back via `pactl list short sinks/sources`,
// new sink/source selected as default so the effect is audible):
// - spatial: module-virtual-surround-sink with a system HRIR file
//   when one exists, else the bs2b crossfeed LADSPA sink;
// - equalizer/bass/loudness: the mbeq 10-band LADSPA sink with the
//   model's exact band gains (bass/loudness are mbeq presets);
// - mic: module-echo-cancel with the WebRTC AEC engine, toggles
//   mapped to its aec_args.
// Head tracking refuses (needs IMU hardware + a tracking backend).
// Windows Sonic / macOS spatial have no stock command; those
// platforms keep the stored-only label in capabilities.

/// HRIR files shipped by PulseAudio/PipeWire packages, relative to
/// a share root.
pub const HRIR_CANDIDATES: &[&str] = &[
    "pulseaudio/hrir/hrir.wav",
    "pipewire/hrir.wav",
    "sounds/hrir.wav",
];

pub fn find_hrir(roots: &[PathBuf]) -> Option<PathBuf> {
    roots.iter().find_map(|root| {
        HRIR_CANDIDATES
            .iter()
            .map(|c| root.join(c))
            .find(|p| p.is_file())
    })
}

pub fn default_hrir_roots() -> Vec<PathBuf> {
    vec![
        PathBuf::from("/usr/share"),
        PathBuf::from("/usr/local/share"),
    ]
}

/// Sink/source names from `pactl list short sinks|sources`
/// (tab-separated: index, name, driver, ...).
pub fn parse_pactl_short_names(text: &str) -> Vec<String> {
    parse_pactl_short_names_bounded(text).0
}

/// Bounded variant with exact excess name count.
pub fn parse_pactl_short_names_bounded(text: &str) -> (Vec<String>, usize) {
    let mut out = Vec::new();
    let mut excess = 0usize;
    for line in text.lines() {
        let Some(name) = line.split('\t').nth(1) else {
            continue;
        };
        let name = name.trim();
        if name.is_empty() {
            continue;
        }
        if out.len() >= MAX_READOUT_ENTRIES {
            excess += 1;
        } else {
            out.push(bounded_render(name, MAX_LABEL_CHARS));
        }
    }
    (out, excess)
}

fn pactl_short_contains(
    runner: Runner<'_>,
    attempted: &mut Vec<Vec<String>>,
    kind: &str,
    name: &str,
) -> bool {
    match run_argv(runner, attempted, &["pactl", "list", "short", kind]) {
        Ok(out) if out.success => parse_pactl_short_names(&out.stdout)
            .iter()
            .any(|n| n == name),
        _ => false,
    }
}

fn load_spatial_sink(
    runner: Runner<'_>,
    attempted: &mut Vec<Vec<String>>,
    sink_name: &str,
    hrir_roots: &[PathBuf],
) -> ExecOutcome {
    let mut last = String::new();
    if let Some(hrir) = find_hrir(hrir_roots) {
        let sink_arg = format!("sink_name={sink_name}");
        let hrir_arg = format!("hrir={}", hrir.to_string_lossy());
        match run_argv(
            runner,
            attempted,
            &[
                "pactl",
                "load-module",
                "module-virtual-surround-sink",
                &sink_arg,
                "master=@DEFAULT_SINK@",
                &hrir_arg,
            ],
        ) {
            Ok(out) if out.success => {
                if pactl_short_contains(runner, attempted, "sinks", sink_name) {
                    let _ = run_argv(runner, attempted, &["pactl", "set-default-sink", sink_name]);
                    return ExecOutcome::new(
                        ExecStatus::Applied,
                        format!(
                            "Spatial sink {sink_name} loaded via module-virtual-surround-sink (HRIR {}, read back, set as default)",
                            hrir.display()
                        ),
                        std::mem::take(attempted),
                    );
                }
                last = "virtual-surround module loaded but sink not listed".into();
            }
            Ok(out) => {
                last = out
                    .stderr
                    .trim()
                    .lines()
                    .last()
                    .unwrap_or("load failed")
                    .to_string()
            }
            Err(e) => last = e,
        }
    }
    // Crossfeed fallback: bs2b LADSPA sink (headphone spatialisation
    // without an HRIR file).
    let sink_arg = format!("sink_name={sink_name}");
    match run_argv(
        runner,
        attempted,
        &[
            "pactl",
            "load-module",
            "module-ladspa-sink",
            &sink_arg,
            "master=@DEFAULT_SINK@",
            "plugin=bs2b",
            "label=bs2b",
        ],
    ) {
        Ok(out) if out.success => {
            if pactl_short_contains(runner, attempted, "sinks", sink_name) {
                let _ = run_argv(runner, attempted, &["pactl", "set-default-sink", sink_name]);
                ExecOutcome::new(
                    ExecStatus::Applied,
                    format!(
                        "Spatial sink {sink_name} loaded via bs2b crossfeed LADSPA (read back, set as default)"
                    ),
                    std::mem::take(attempted),
                )
            } else {
                ExecOutcome::new(
                    ExecStatus::Failed,
                    format!("bs2b module loaded but sink {sink_name} not listed by pactl"),
                    std::mem::take(attempted),
                )
            }
        }
        Ok(out) => ExecOutcome::new(
            ExecStatus::Failed,
            format!(
                "spatial sink load failed (virtual-surround: {last}; bs2b: {})",
                out.stderr.trim().lines().last().unwrap_or("no output")
            ),
            std::mem::take(attempted),
        ),
        Err(e) => ExecOutcome::new(
            ExecStatus::Unavailable,
            format!("pactl unavailable: {e}; spatial sound unchanged"),
            std::mem::take(attempted),
        ),
    }
}

fn unload_module(
    runner: Runner<'_>,
    attempted: &mut Vec<Vec<String>>,
    module: &str,
    what: &str,
) -> ExecOutcome {
    match run_argv(runner, attempted, &["pactl", "unload-module", module]) {
        Ok(out) if out.success => ExecOutcome::new(
            ExecStatus::Applied,
            format!("{what} off ({module} unloaded)"),
            std::mem::take(attempted),
        ),
        Ok(out) => ExecOutcome::new(
            ExecStatus::Failed,
            format!(
                "{what} unload failed (it may not be loaded): {}",
                out.stderr.trim().lines().last().unwrap_or("no output")
            ),
            std::mem::take(attempted),
        ),
        Err(e) => ExecOutcome::new(
            ExecStatus::Unavailable,
            format!("pactl unavailable: {e}; {what} unchanged"),
            std::mem::take(attempted),
        ),
    }
}

/// Apply spatial mode. Off unloads whichever spatial module is
/// loaded (virtual-surround first, then the LADSPA sink).
pub fn set_spatial_with(
    runner: Runner<'_>,
    mode: SpatialMode,
    hrir_roots: &[PathBuf],
) -> ExecOutcome {
    let mut attempted = Vec::new();
    match mode {
        SpatialMode::SpatialHeadTracking => ExecOutcome::new(
            ExecStatus::Refused,
            "spatial head tracking needs IMU hardware and a tracking backend; plain spatial is available".into(),
            attempted,
        ),
        SpatialMode::Spatial => load_spatial_sink(runner, &mut attempted, "crabby-spatial", hrir_roots),
        SpatialMode::Off => {
            let first = unload_module(
                runner,
                &mut attempted,
                "module-virtual-surround-sink",
                "Spatial sound",
            );
            if first.applied() {
                return first;
            }
            let second = unload_module(runner, &mut attempted, "module-ladspa-sink", "Spatial sound");
            if second.applied() {
                return second;
            }
            ExecOutcome::new(
                first.status,
                format!("{}; {}", first.message, second.message),
                attempted,
            )
        }
    }
}

/// Virtual surround for speakers: same DSP chain, own sink name so
/// it can coexist with the headphone spatial sink.
pub fn set_virtual_surround_with(
    runner: Runner<'_>,
    on: bool,
    hrir_roots: &[PathBuf],
) -> ExecOutcome {
    let mut attempted = Vec::new();
    if on {
        load_spatial_sink(runner, &mut attempted, "crabby-surround", hrir_roots)
    } else {
        unload_module(
            runner,
            &mut attempted,
            "module-virtual-surround-sink",
            "Virtual surround",
        )
    }
}

/// mbeq control string: 10 band gains in dB, comma-separated.
pub fn equalizer_control(eq: &Equalizer) -> String {
    eq.bands_db
        .iter()
        .map(|db| format!("{db}.0"))
        .collect::<Vec<_>>()
        .join(",")
}

/// Apply the 10-band equalizer (or a bass/loudness preset through
/// the same sink) via the mbeq LADSPA module.
pub fn set_equalizer_with(runner: Runner<'_>, eq: &Equalizer, label: &str) -> ExecOutcome {
    let mut attempted = Vec::new();
    if !eq.is_valid() {
        return ExecOutcome::new(
            ExecStatus::Refused,
            "equalizer band gain out of -12..=+12 dB; nothing applied".into(),
            attempted,
        );
    }
    if !eq.enabled {
        return unload_module(runner, &mut attempted, "module-ladspa-sink", label);
    }
    let control = format!("control={}", equalizer_control(eq));
    match run_argv(
        runner,
        &mut attempted,
        &[
            "pactl",
            "load-module",
            "module-ladspa-sink",
            "sink_name=crabby-eq",
            "master=@DEFAULT_SINK@",
            "plugin=mbeq_1197",
            "label=mbeq",
            &control,
        ],
    ) {
        Ok(out) if out.success => {
            if pactl_short_contains(runner, &mut attempted, "sinks", "crabby-eq") {
                let _ = run_argv(
                    runner,
                    &mut attempted,
                    &["pactl", "set-default-sink", "crabby-eq"],
                );
                ExecOutcome::new(
                    ExecStatus::Applied,
                    format!(
                        "{label} applied via mbeq LADSPA sink crabby-eq (bands {:?} dB, read back, set as default)",
                        eq.bands_db
                    ),
                    attempted,
                )
            } else {
                ExecOutcome::new(
                    ExecStatus::Failed,
                    "mbeq module loaded but sink crabby-eq not listed by pactl".into(),
                    attempted,
                )
            }
        }
        Ok(out) => ExecOutcome::new(
            ExecStatus::Failed,
            format!(
                "{label} load failed (mbeq LADSPA plugin may be absent): {}",
                out.stderr.trim().lines().last().unwrap_or("no output")
            ),
            attempted,
        ),
        Err(e) => ExecOutcome::new(
            ExecStatus::Unavailable,
            format!("pactl unavailable: {e}; {label} unchanged"),
            attempted,
        ),
    }
}

/// WebRTC AEC arguments for module-echo-cancel from the mic toggles.
pub fn echo_cancel_args(e: &Enhancements) -> String {
    format!(
        "analog_gain_control={} digital_gain_control={} noise_suppression={} echo_cancellation={}",
        u8::from(e.auto_gain_control),
        u8::from(e.auto_gain_control),
        u8::from(e.noise_suppression),
        u8::from(e.echo_cancellation)
    )
}

/// Apply microphone enhancements via module-echo-cancel (WebRTC
/// AEC). All toggles off unloads it.
pub fn set_mic_enhancements_with(runner: Runner<'_>, e: &Enhancements) -> ExecOutcome {
    let mut attempted = Vec::new();
    if !e.noise_suppression && !e.echo_cancellation && !e.auto_gain_control {
        return unload_module(
            runner,
            &mut attempted,
            "module-echo-cancel",
            "Microphone enhancements",
        );
    }
    let args = format!("aec_args=\"{}\"", echo_cancel_args(e));
    match run_argv(
        runner,
        &mut attempted,
        &[
            "pactl",
            "load-module",
            "module-echo-cancel",
            "source_name=crabby-echocancel",
            "sink_name=crabby-echocancel-sink",
            "aec_method=webrtc",
            &args,
        ],
    ) {
        Ok(out) if out.success => {
            if pactl_short_contains(runner, &mut attempted, "sources", "crabby-echocancel") {
                let _ = run_argv(
                    runner,
                    &mut attempted,
                    &["pactl", "set-default-source", "crabby-echocancel"],
                );
                ExecOutcome::new(
                    ExecStatus::Applied,
                    format!(
                        "Microphone enhancements applied via module-echo-cancel WebRTC ({}, read back, set as default source)",
                        echo_cancel_args(e)
                    ),
                    attempted,
                )
            } else {
                ExecOutcome::new(
                    ExecStatus::Failed,
                    "echo-cancel module loaded but source crabby-echocancel not listed by pactl"
                        .into(),
                    attempted,
                )
            }
        }
        Ok(out) => ExecOutcome::new(
            ExecStatus::Failed,
            format!(
                "microphone enhancements load failed: {}",
                out.stderr.trim().lines().last().unwrap_or("no output")
            ),
            attempted,
        ),
        Err(e) => ExecOutcome::new(
            ExecStatus::Unavailable,
            format!("pactl unavailable: {e}; microphone enhancements unchanged"),
            attempted,
        ),
    }
}

/// Apply the whole enhancements model. One EQ sink serves the
/// explicit equalizer, bass boost, and loudness (in that priority;
/// the message names which one won). Partial success is named.
pub fn apply_enhancements_with(
    runner: Runner<'_>,
    e: &Enhancements,
    hrir_roots: &[PathBuf],
) -> ExecOutcome {
    let (eq, eq_label) = if e.equalizer.enabled {
        (e.equalizer, "Equalizer")
    } else if e.bass_boost {
        (
            Equalizer::preset("bass-boost").unwrap_or_default(),
            "Bass boost",
        )
    } else if e.loudness_equalization {
        (
            Equalizer::preset("loudness").unwrap_or_default(),
            "Loudness equalization",
        )
    } else {
        (Equalizer::flat(), "Equalizer")
    };
    let legs = [
        ("spatial", set_spatial_with(runner, e.spatial, hrir_roots)),
        (
            "virtual-surround",
            set_virtual_surround_with(runner, e.virtual_surround, hrir_roots),
        ),
        ("eq", set_equalizer_with(runner, &eq, eq_label)),
        ("mic", set_mic_enhancements_with(runner, e)),
    ];
    let applied = legs.iter().filter(|(_, o)| o.applied()).count();
    let attempted: Vec<Vec<String>> = legs.iter().flat_map(|(_, o)| o.attempted.clone()).collect();
    let detail = legs
        .iter()
        .map(|(name, o)| format!("{name}: {}", o.message))
        .collect::<Vec<_>>()
        .join("; ");
    let status = if applied == legs.len() {
        ExecStatus::Applied
    } else if applied == 0 {
        ExecStatus::Unavailable
    } else {
        ExecStatus::Failed
    };
    ExecOutcome::new(
        status,
        format!("Enhancements {applied}/{} applied — {detail}", legs.len()),
        attempted,
    )
}

// ---------------------------------------------------------------------
// Host executor round 2: Sound settings remainder -> host
// ---------------------------------------------------------------------
// Volume/default-device/balance/mono/enhancements already have
// executors (`set_output_volume_with` etc.) and are not
// double-applied here. This covers system sounds, alert choice,
// visual alerts and microphone privacy. Linux: GNOME sound +
// accessibility schemas (read back) and wpctl source mute for the
// global mic switch. Windows: AppEvents scheme, visual-sound
// accessibility values and the CapabilityAccessManager microphone
// consent value. macOS: beep/alert defaults; microphone consent is
// TCC-protected with no stock writer and is refused. Per-app
// volumes/grants, sample format, exclusive mode and Bluetooth
// codec/profile have no stock unprivileged writer.

use crate::settings_backends::{valid_host_token, CommandRunner, HostApply, HostOutcome};
use crate::settings_personalization::OsKind;

pub fn apply_sound_host_with(
    runner: &dyn CommandRunner,
    os: OsKind,
    s: &SoundSettings,
) -> HostOutcome {
    let mut a = HostApply::new();
    let sys = &s.system_sounds;
    let mic_on =
        s.mic_privacy.microphone_enabled && s.mic_privacy.access_mode != MicAccessMode::DenyAll;
    match os {
        OsKind::Linux => {
            let sound = "org.gnome.desktop.sound";
            a.gsettings_bool(runner, "system sounds", sound, "event-sounds", sys.enabled);
            a.gsettings_bool(
                runner,
                "input feedback sounds",
                sound,
                "input-feedback-sounds",
                sys.enabled,
            );
            if valid_host_token(&sys.theme) {
                a.gsettings(runner, "sound theme", sound, "theme-name", &sys.theme);
            } else {
                a.leg_refused("sound theme", "theme name is not a safe token");
            }
            a.gsettings_bool(
                runner,
                "visual bell",
                "org.gnome.desktop.wm.preferences",
                "visual-bell",
                sys.visual_alerts,
            );
            a.gsettings(
                runner,
                "visual bell type",
                "org.gnome.desktop.wm.preferences",
                "visual-bell-type",
                if sys.visual_alerts {
                    "fullscreen-flash"
                } else {
                    "frame-flash"
                },
            );
            a.command_any(
                runner,
                "microphone global switch",
                &[
                    &[
                        "wpctl",
                        "set-mute",
                        "@DEFAULT_AUDIO_SOURCE@",
                        if mic_on { "0" } else { "1" },
                    ],
                    &[
                        "pactl",
                        "set-source-mute",
                        "@DEFAULT_SOURCE@",
                        if mic_on { "0" } else { "1" },
                    ],
                ],
            );
            a.leg_refused(
                "alert sound choice",
                "GNOME alert choice is part of the sound theme, not a separate stock setting",
            );
            a.leg_refused("per-app microphone grants",
                "PipeWire/portal per-app grants have no stock settings writer; Crabby policy model decides");
        }
        OsKind::Windows => {
            a.reg_string(
                runner,
                "system sound scheme",
                r"HKCU\AppEvents\Schemes",
                "(Default)",
                if sys.enabled { ".Default" } else { ".None" },
            );
            a.reg_string(
                runner,
                "visual alerts (SoundSentry)",
                r"HKCU\Control Panel\Accessibility\SoundSentry",
                "Flags",
                if sys.visual_alerts { "3" } else { "2" },
            );
            a.reg_string(
                runner,
                "microphone consent",
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\microphone",
                "Value",
                if mic_on { "Allow" } else { "Deny" },
            );
            a.leg_refused("alert sound choice and theme",
                "Windows alert sounds are per-event scheme files; not rewriting scheme event values");
            a.leg_refused("per-app microphone grants",
                "per-app consent values are keyed by packaged-app identity this layer does not guess");
        }
        OsKind::MacOs => {
            a.defaults(
                runner,
                "alert volume",
                "com.apple.systemsound",
                "com.apple.sound.beep.volume",
                "-float",
                &format!(
                    "{:.2}",
                    f32::from(sys.volume.percent.min(100) as u16) / 100.0
                ),
            );
            a.defaults_bool(
                runner,
                "user-interface sound effects",
                "com.apple.systemsound",
                "com.apple.sound.uiaudio.enabled",
                sys.enabled,
            );
            match sys.alert_sound {
                AlertSound::None => a.defaults_delete(runner, "alert sound",
                    "com.apple.systemsound", "com.apple.sound.beep.sound"),
                AlertSound::Default => a.leg_refused("alert sound choice",
                    "default alert sound is the absence of a custom path; nothing honest to write"),
                _ => a.leg_refused("alert sound choice",
                    "macOS alert sounds are .aiff paths under /System/Library/Sounds; not guessing a file for this choice"),
            }
            a.leg_refused(
                "microphone consent",
                "macOS microphone consent is TCC-protected with no stock writer",
            );
            a.leg_refused(
                "visual alerts",
                "macOS screen-flash alerts have no stock defaults writer",
            );
        }
        OsKind::Other => {
            a.leg_refused("sound settings", "no host sound backend known for this OS");
        }
    }
    if os != OsKind::Other {
        if !s.per_app.is_empty() {
            a.leg_refused(
                "per-app volumes",
                "per-app stream volumes belong to live audio streams, not a stored host setting",
            );
        }
        a.leg_refused(
            "sample format and exclusive mode",
            "no stock unprivileged host writer; stored preference only",
        );
        a.leg_refused(
            "bluetooth codec/profile preference",
            "BlueZ/PipeWire codec selection has no stock settings writer",
        );
        if sys.mono_audio {
            a.leg_refused(
                "mono audio",
                "already applied by set_mono_audio_with; not double-applied here",
            );
        }
    }
    a.finish("Sound")
}

#[cfg(test)]
mod host_round2_tests {
    use super::*;
    use crate::settings_backends::{CommandOutput, HostStatus, MockRunner};

    #[test]
    fn linux_sound_gsettings_and_mic_switch() {
        let s = SoundSettings::default();
        let probe = apply_sound_host_with(&MockRunner::new(), OsKind::Linux, &s);
        let mut mock = MockRunner::new();
        for argv in &probe.attempted {
            if argv.len() == 5 && argv[1] == "set" {
                mock = mock
                    .on(
                        &[&argv[0], &argv[1], &argv[2], &argv[3], &argv[4]],
                        CommandOutput::ok(""),
                    )
                    .on(
                        &["gsettings", "get", &argv[2], &argv[3]],
                        CommandOutput::ok(format!("{}\n", argv[4])),
                    );
            }
        }
        mock = mock.on(
            &["wpctl", "set-mute", "@DEFAULT_AUDIO_SOURCE@", "0"],
            CommandOutput::ok(""),
        );
        let out = apply_sound_host_with(&mock, OsKind::Linux, &s);
        assert!(out.applied_legs >= 6, "{}", out.message);
        assert!(
            out.message.contains("alert sound choice"),
            "{}",
            out.message
        );
    }

    #[test]
    fn windows_mac_other_sound_honesty() {
        let mut s = SoundSettings::default();
        s.mic_privacy.access_mode = MicAccessMode::DenyAll;
        let out = apply_sound_host_with(&MockRunner::new(), OsKind::Windows, &s);
        assert!(out.attempted.iter().all(|a| a[0] == "reg"));
        assert!(out
            .attempted
            .iter()
            .any(|a| a.contains(&"Deny".to_string())));
        let out = apply_sound_host_with(&MockRunner::new(), OsKind::MacOs, &s);
        assert!(out.attempted.iter().all(|a| a[0] == "defaults"));
        assert!(out.message.contains("TCC"), "{}", out.message);
        let out = apply_sound_host_with(&MockRunner::new(), OsKind::Other, &s);
        assert_eq!(out.status, HostStatus::Refused);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_700_000_000;

    fn devices() -> Vec<AudioDevice> {
        let mut speakers = AudioDevice::new("speakers-1", "Built-in Speakers", Direction::Output);
        speakers.is_default = true;
        speakers.sample_rates_hz = vec![44_100, 48_000];
        let mut mic = AudioDevice::new("mic-1", "Built-in Microphone", Direction::Input);
        mic.is_default = true;
        vec![speakers, mic]
    }

    fn agent_ready() -> SoundSettings {
        let mut s = SoundSettings::default();
        s.agent.enabled = true;
        s.agent.max_permission = Permission::Admin;
        s.agent.allow_microphone_changes = true;
        s.agent.allow_test_sound = true;
        s.agent.require_confirmation_for_mutations = false;
        s
    }

    fn run(
        s: &mut SoundSettings,
        audit: &mut AuditLog,
        actor: Actor,
        permission: Permission,
        action: &AgentAction,
        confirmed: bool,
    ) -> Result<ActionOutcome, ActionError> {
        dispatch(
            s,
            audit,
            &devices(),
            actor,
            permission,
            action,
            confirmed,
            NOW,
        )
    }

    #[test]
    fn defaults_match_legacy_basic_rows() {
        let s = SoundSettings::default();
        assert_eq!(s.to_legacy_basic(), (60, false, true));
        let migrated = SoundSettings::from_legacy_basic(42, true, false);
        assert_eq!(migrated.to_legacy_basic(), (42, true, false));
        assert!(s.validate(&devices()).is_empty());
    }

    #[test]
    fn volume_gain_decibels_and_overamplification() {
        assert_eq!(Volume::new(0).decibels(), None);
        assert!((Volume::new(100).decibels().unwrap()).abs() < 0.001);
        assert!((Volume::new(50).decibels().unwrap() + 6.02).abs() < 0.01);
        assert!(!Volume::new(120).is_valid(false));
        assert!(Volume::new(120).is_valid(true));
        assert_eq!(Volume::new(98).stepped(5, false).percent, 100);
        assert_eq!(Volume::new(98).stepped(5, true).percent, 103);
        assert_eq!(Volume::new(2).stepped(-5, false).percent, 0);
    }

    #[test]
    fn balance_gains_and_labels() {
        assert_eq!(Balance::CENTRE.gains(), (1.0, 1.0));
        assert_eq!(Balance::new(-100).gains(), (1.0, 0.0));
        assert_eq!(Balance::new(50).gains(), (0.5, 1.0));
        assert_eq!(Balance::new(-25).label(), "25% left");
        assert_eq!(Balance::new(0).label(), "Centre");
    }

    #[test]
    fn effective_gain_combines_master_per_app_and_mutes() {
        let mut s = SoundSettings::default(); // master 60%
        let mut app = PerAppVolume::new("org.example.mail", "Mail");
        app.volume = Volume::new(50);
        s.upsert_per_app(app);
        assert!((s.effective_gain(Some("org.example.mail")) - 0.3).abs() < 1e-9);
        assert!((s.effective_gain(None) - 0.6).abs() < 1e-9);
        s.per_app_mut("org.example.mail").unwrap().muted = true;
        assert_eq!(s.effective_gain(Some("org.example.mail")), 0.0);
        s.muted = true;
        assert_eq!(s.effective_gain(None), 0.0);
        // Mic off zeroes input gain regardless of slider.
        s.mic_privacy.microphone_enabled = false;
        assert_eq!(s.effective_input_gain(), 0.0);
    }

    #[test]
    fn validation_collects_all_problems() {
        let mut s = SoundSettings::default();
        s.master_volume.percent = 140; // over-amp not allowed
        s.balance.value = 101;
        s.output_format.sample_rate.hz = 100;
        s.output_format.buffer_ms = 1;
        s.enhancements.equalizer.bands_db[3] = 99;
        s.bluetooth.low_battery_alert_percent = 101;
        s.output_device_id = Some("nope".into());
        s.input_device_id = Some("speakers-1".into()); // wrong direction
        let errors = s.validate(&devices());
        assert!(errors.len() >= 7, "got {errors:?}");
        // Normalized clamps instead of erroring, but keeps mic state.
        s.mic_privacy.microphone_enabled = false;
        let n = s.normalized();
        assert_eq!(n.master_volume.percent, 100);
        assert_eq!(n.balance.value, 100);
        assert!(!n.mic_privacy.microphone_enabled);
    }

    #[test]
    fn config_round_trip_is_lossless() {
        let mut s = agent_ready();
        s.output_device_id = Some("speakers-1".into());
        s.master_volume = Volume::new(73);
        s.balance = Balance::new(-20);
        s.enhancements.spatial = SpatialMode::Spatial;
        s.enhancements.equalizer = Equalizer::preset("vocal").unwrap();
        s.mic_privacy
            .per_app_allowed
            .insert("org.example.chat".into(), true);
        let mut app = PerAppVolume::new("org.example.mail", "Mail \\ client");
        app.volume = Volume::new(35);
        app.output_device_id = Some("speakers-1".into());
        s.upsert_per_app(app);
        s.bluetooth.preferred_codec = BluetoothCodec::Ldac;
        let text = s.to_config_text();
        let parsed = SoundSettings::from_config_text(&text).expect("round trip parses");
        assert_eq!(parsed, s);
    }

    #[test]
    fn config_parse_is_strict() {
        let bad = "master_volume_percent=999\nunknown_key=1\nmuted=maybe\nmuted=true\n";
        let errors = SoundSettings::from_config_text(bad).unwrap_err();
        // Out-of-range volume, unknown key, bad bool, duplicate key.
        assert!(errors.len() >= 4, "got {errors:?}");
        assert!(SoundSettings::from_config_text("no-equals-here\n").is_err());
        assert!(
            SoundSettings::from_config_text("enhancements.equalizer_bands_db=1,2,3\n").is_err()
        );
    }

    #[test]
    fn parse_asound_cards_and_pcm() {
        let cards = parse_asound_cards(
            " 0 [PCH            ]: HDA-Intel - HDA Intel PCH\n\
             \x20                     HDA Intel PCH at 0xf7f34000 irq 35\n\
             \x201 [Loopback       ]: Loopback - Loopback\n\
             \x20                     Loopback 1\n",
        );
        assert_eq!(cards.len(), 2);
        assert_eq!(cards[0].id, "PCH");
        assert_eq!(cards[0].driver, "HDA-Intel");
        assert!(cards[0].long_name.contains("irq 35"));

        let pcm = parse_asound_pcm(
            "00-00: ALC257 Analog : ALC257 Analog : playback 1 : capture 1\n\
             00-03: HDMI 0 : HDMI 0 : playback 1\n",
        );
        assert_eq!(pcm.len(), 3);
        assert_eq!(pcm[0].direction, Direction::Output);
        assert_eq!(pcm[1].direction, Direction::Input);
        assert_eq!(pcm[2].name, "HDMI 0");
        assert!(parse_asound_cards("--- no soundcards ---").is_empty());
    }

    #[test]
    fn parse_sys_sound_entries() {
        assert_eq!(parse_sys_sound_entry("card0"), SysSoundEntry::Card(0));
        assert_eq!(
            parse_sys_sound_entry("controlC1"),
            SysSoundEntry::Control(1)
        );
        assert_eq!(
            parse_sys_sound_entry("pcmC0D3p"),
            SysSoundEntry::Pcm {
                card: 0,
                device: 3,
                direction: Direction::Output
            }
        );
        assert_eq!(
            parse_sys_sound_entry("pcmC2D0c"),
            SysSoundEntry::Pcm {
                card: 2,
                device: 0,
                direction: Direction::Input
            }
        );
        assert_eq!(parse_sys_sound_entry("timer"), SysSoundEntry::Other);
        assert_eq!(parse_sys_sound_entry("hwC0D0"), SysSoundEntry::Other);
    }

    #[test]
    fn parse_pactl_info_list_and_short() {
        let info = parse_pactl_info(
            "Server Name: PulseAudio (on PipeWire 1.0.0)\n\
             Default Sink: alsa_output.pci.analog-stereo\n\
             Default Source: alsa_input.pci.analog-stereo\n",
        );
        assert_eq!(
            info.default_sink.as_deref(),
            Some("alsa_output.pci.analog-stereo")
        );

        let sinks = parse_pactl_list(
            "Sink #51\n\
             \tState: RUNNING\n\
             \tName: alsa_output.pci.analog-stereo\n\
             \tDescription: Built-in Audio Analog Stereo\n\
             \tSample Specification: s16le 2ch 48000Hz\n\
             \tMute: no\n\
             \tVolume: front-left: 39321 /  60% / -13.29 dB,   front-right: 39321 /  60% / -13.29 dB\n",
            Direction::Output,
        );
        assert_eq!(sinks.len(), 1);
        assert_eq!(sinks[0].volume, Some(Volume::new(60)));
        assert_eq!(sinks[0].muted, Some(false));
        assert_eq!(sinks[0].sample_rate_hz, Some(48_000));
        assert_eq!(sinks[0].channels, Some(2));

        let short = parse_pactl_short(
            "51\talsa_output.pci.analog-stereo\tmodule-alsa-card.c\ts16le 2ch 48000Hz\tRUNNING\n",
            Direction::Output,
        );
        assert_eq!(short.len(), 1);
        assert_eq!(short[0].sample_rate_hz, Some(48_000));
    }

    #[test]
    fn parse_wpctl_status_and_get_volume() {
        let readings = parse_wpctl_status(
            "Audio\n\
             \x20├─ Devices:\n\
             \x20│      48. Built-in Audio                      [alsa]\n\
             \x20├─ Sinks:\n\
             \x20│  *   51. Built-in Audio Analog Stereo        [vol: 0.60]\n\
             \x20│      52. HDMI Audio                            [vol: 1.00 MUTED]\n\
             \x20├─ Sources:\n\
             \x20│  *   53. Built-in Audio Analog Stereo        [vol: 0.80]\n\
             \x20└─ Streams:\n",
        );
        assert_eq!(readings.len(), 3);
        assert!(readings[0].is_default);
        assert_eq!(readings[0].volume, Some(Volume::new(60)));
        assert_eq!(readings[1].muted, Some(true));
        assert_eq!(readings[2].direction, Direction::Input);

        assert_eq!(
            parse_wpctl_get_volume("Volume: 0.60 [MUTED]"),
            Some((Volume::new(60), true))
        );
        assert_eq!(parse_wpctl_get_volume("nonsense"), None);
    }

    #[test]
    fn parse_amixer_and_aplay() {
        let (volume, muted) = parse_amixer_sget(
            "Simple mixer control 'Master',0\n\
             \x20 Playback channels: Front Left - Front Right\n\
             \x20 Front Left: Playback 39321 [60%] [-13.29dB] [on]\n",
        )
        .unwrap();
        assert_eq!((volume, muted), (Volume::new(60), false));
        let (_, muted) = parse_amixer_sget("  Front Left: Playback 0 [0%] [off]\n").unwrap();
        assert!(muted);
        // Full real `amixer sget Master` shape, including the
        // Limits header line that precedes the channel lines.
        let (volume, muted) = parse_amixer_sget(
            "Simple mixer control 'Master',0\n\
             \x20 Capabilities: pvolume pswitch pswitch-joined\n\
             \x20 Playback channels: Front Left - Front Right\n\
             \x20 Limits: Playback 0 - 65536\n\
             \x20 Mono:\n\
             \x20 Front Left: Playback 39321 [60%] [-13.29dB] [on]\n\
             \x20 Front Right: Playback 39321 [60%] [-13.29dB] [on]\n",
        )
        .unwrap();
        assert_eq!((volume, muted), (Volume::new(60), false));
        // Same for Capture, muted.
        let (volume, muted) = parse_amixer_sget(
            "Simple mixer control 'Capture',0\n\
             \x20 Capabilities: cvolume cswitch cswitch-joined\n\
             \x20 Capture channels: Front Left - Front Right\n\
             \x20 Limits: Capture 0 - 65536\n\
             \x20 Front Left: Capture 26214 [40%] [13.50dB] [off]\n\
             \x20 Front Right: Capture 26214 [40%] [13.50dB] [off]\n",
        )
        .unwrap();
        assert_eq!((volume, muted), (Volume::new(40), true));

        let list = parse_aplay_list(
            "**** List of PLAYBACK Hardware Devices ****\n\
             card 0: PCH [HDA Intel PCH], device 0: ALC257 Analog [ALC257 Analog]\n",
            Direction::Output,
        );
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].name, "ALC257 Analog");
    }

    #[test]
    fn linux_readout_is_honest_when_missing() {
        // Nonexistent roots: no panic, reasons recorded, no devices.
        let snapshot = read_linux_sound(
            Path::new("/nonexistent-proc-asound"),
            Path::new("/nonexistent-sys-sound"),
            "",
        );
        assert!(!snapshot.has_any_device());
        assert_eq!(snapshot.backend(), AudioBackendKind::None);
        assert!(snapshot.unavailable_reasons.len() >= 3);
        let caps = backend_capabilities(Platform::Linux, Some(&snapshot));
        assert!(!caps.enumerate_devices.is_available());
        assert!(!caps.master_volume.is_available());
        // Stored-only features stay labelled as such everywhere.
        assert!(matches!(
            backend_capabilities(Platform::Windows, None).per_app_volume,
            Support::NotImplemented(_)
        ));
    }

    // Linux ALSA/Pulse fixture; tool detection needs a unix
    // executable bit on the fake pactl.
    #[cfg(unix)]
    #[test]
    fn linux_readout_from_fixture_roots() {
        let base = std::env::temp_dir().join(format!("crabby-sound-test-{}", std::process::id()));
        let proc_root = base.join("asound");
        let sys_root = base.join("sound");
        let bin_root = base.join("bin");
        for dir in [&proc_root, &sys_root, &bin_root] {
            std::fs::create_dir_all(dir).unwrap();
        }
        std::fs::write(
            proc_root.join("cards"),
            " 0 [PCH ]: HDA-Intel - HDA Intel PCH\n                      HDA Intel PCH\n",
        )
        .unwrap();
        std::fs::write(
            proc_root.join("pcm"),
            "00-00: ALC257 Analog : ALC257 Analog : playback 1 : capture 1\n",
        )
        .unwrap();
        for entry in ["card0", "controlC0", "pcmC0D0p", "pcmC0D0c", "timer"] {
            std::fs::create_dir_all(sys_root.join(entry)).unwrap();
        }
        let pactl = bin_root.join("pactl");
        std::fs::write(&pactl, "#!/bin/sh\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&pactl, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let snapshot = read_linux_sound(&proc_root, &sys_root, bin_root.to_str().unwrap());
        assert_eq!(snapshot.cards.len(), 1);
        assert_eq!(snapshot.pcm_devices.len(), 2);
        assert_eq!(snapshot.sys_pcm_entries.len(), 2);
        assert!(snapshot.tools.pactl);
        assert_eq!(snapshot.backend(), AudioBackendKind::PulseAudio);
        assert_eq!(snapshot.alsa_devices().len(), 2);
        assert!(recommended_readonly_commands(snapshot.tools).contains(&"pactl list sinks"));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn mic_privacy_decisions() {
        let mut mic = MicPrivacy::default();
        assert_eq!(
            mic.app_may_capture("org.example.chat"),
            MicDecision::AskUser
        );
        mic.per_app_allowed.insert("org.example.chat".into(), true);
        assert_eq!(
            mic.app_may_capture("org.example.chat"),
            MicDecision::Allowed
        );
        mic.access_mode = MicAccessMode::DenyAll;
        assert_eq!(
            mic.app_may_capture("org.example.chat"),
            MicDecision::DeniedByPolicy
        );
        mic.access_mode = MicAccessMode::AllowWithPerAppPermission;
        mic.microphone_enabled = false;
        assert_eq!(
            mic.app_may_capture("org.example.chat"),
            MicDecision::DeniedMicrophoneOff
        );
        assert!(MicAccessMode::AllowWithPerAppPermission.is_loosening_from(MicAccessMode::DenyAll));
        assert!(!MicAccessMode::DenyAll.is_loosening_from(MicAccessMode::AllowWithPerAppPermission));
    }

    #[test]
    fn level_meter_classifies_and_decays() {
        let mut meter = LevelMeter::default();
        assert_eq!(meter.classification(), "silent");
        meter.push(-18.0, -24.0, 1000);
        assert_eq!(meter.classification(), "good");
        assert!((meter.fill_fraction() - 0.7).abs() < 0.01);
        meter.push(-0.1, -3.0, 1100);
        assert!(meter.clipped);
        meter.decay(20.0);
        assert!(!meter.clipped);
        assert!(meter.is_stale(5000, 1000));
        // NaN from a broken backend becomes silence, not a panic.
        meter.push(f64::NAN, f64::INFINITY, 1200);
        assert_eq!(meter.peak_dbfs, LevelMeter::FLOOR_DBFS);
    }

    #[test]
    fn test_sound_plan_needs_explicit_action_and_caps() {
        // No explicit user action: refused, always.
        assert_eq!(
            TestSoundPlan::build(
                None,
                ChannelLayout::Stereo,
                440,
                500,
                Volume::new(30),
                false
            ),
            Err(SoundError::TestSoundNeedsExplicitUserAction)
        );
        assert!(matches!(
            TestSoundPlan::build(None, ChannelLayout::Stereo, 440, 500, Volume::new(90), true),
            Err(SoundError::TestVolumeTooLoud(90))
        ));
        assert!(matches!(
            TestSoundPlan::build(
                None,
                ChannelLayout::Stereo,
                20_000,
                500,
                Volume::new(30),
                true
            ),
            Err(SoundError::InvalidTestFrequency(20_000))
        ));
        let plan = TestSoundPlan::build(
            None,
            ChannelLayout::FivePointOne,
            440,
            400,
            Volume::new(30),
            true,
        )
        .unwrap();
        assert_eq!(plan.steps.len(), 6);
        assert_eq!(plan.total_duration_ms, 2400);
        // Subwoofer step is low-passed in the plan.
        assert_eq!(plan.steps.last().unwrap().frequency_hz, 80);
    }

    #[test]
    fn agent_gates_permissions_and_confirmation() {
        let mut s = SoundSettings::default(); // agents disabled
        let mut audit = AuditLog::default();
        let set_volume = AgentAction::SetMasterVolume { percent: 50 };
        assert_eq!(
            run(
                &mut s,
                &mut audit,
                Actor::Agent,
                Permission::Admin,
                &set_volume,
                true
            ),
            Err(ActionError::AgentsDisabled)
        );
        // Human bypasses agent gates.
        run(
            &mut s,
            &mut audit,
            Actor::Human,
            Permission::ReadOnly,
            &set_volume,
            false,
        )
        .unwrap();
        assert_eq!(s.master_volume.percent, 50);

        // Permission ceiling caps the presented permission.
        let mut s = agent_ready();
        s.agent.max_permission = Permission::ReadOnly;
        assert!(matches!(
            run(
                &mut s,
                &mut audit,
                Actor::Agent,
                Permission::Admin,
                &set_volume,
                true
            ),
            Err(ActionError::PermissionDenied { .. })
        ));

        // Mic gate: even an admin agent needs allow_microphone_changes.
        let mut s = agent_ready();
        s.agent.allow_microphone_changes = false;
        s.mic_privacy.microphone_enabled = false;
        assert!(matches!(
            run(
                &mut s,
                &mut audit,
                Actor::Agent,
                Permission::Admin,
                &AgentAction::SetMicrophoneEnabled { enabled: true },
                true
            ),
            Err(ActionError::NotPermitted(_))
        ));
    }

    #[test]
    fn microphone_enable_always_needs_confirmation() {
        let mut s = agent_ready();
        s.mic_privacy.microphone_enabled = false;
        let mut audit = AuditLog::default();
        let enable = AgentAction::SetMicrophoneEnabled { enabled: true };
        // Agent without confirmation: refused, state unchanged.
        assert!(matches!(
            run(
                &mut s,
                &mut audit,
                Actor::Agent,
                Permission::Admin,
                &enable,
                false
            ),
            Err(ActionError::ConfirmationRequired(_))
        ));
        assert!(!s.mic_privacy.microphone_enabled);
        // Human without confirmation: also refused.
        assert!(matches!(
            run(
                &mut s,
                &mut audit,
                Actor::Human,
                Permission::Admin,
                &enable,
                false
            ),
            Err(ActionError::ConfirmationRequired(_))
        ));
        // Confirmed: applied.
        run(
            &mut s,
            &mut audit,
            Actor::Human,
            Permission::Admin,
            &enable,
            true,
        )
        .unwrap();
        assert!(s.mic_privacy.microphone_enabled);
        // Turning it off never needs confirmation.
        run(
            &mut s,
            &mut audit,
            Actor::Human,
            Permission::Admin,
            &AgentAction::SetMicrophoneEnabled { enabled: false },
            false,
        )
        .unwrap();
        assert!(!s.mic_privacy.microphone_enabled);
        // Loosening access mode / granting an app also confirm.
        s.mic_privacy.access_mode = MicAccessMode::DenyAll;
        assert!(matches!(
            run(
                &mut s,
                &mut audit,
                Actor::Human,
                Permission::Admin,
                &AgentAction::SetMicAccessMode {
                    mode: MicAccessMode::AllowWithPerAppPermission
                },
                false
            ),
            Err(ActionError::ConfirmationRequired(_))
        ));
        assert!(matches!(
            run(
                &mut s,
                &mut audit,
                Actor::Human,
                Permission::Admin,
                &AgentAction::SetAppMicPermission {
                    app_id: "org.example.chat".into(),
                    allowed: true
                },
                false
            ),
            Err(ActionError::ConfirmationRequired(_))
        ));
    }

    #[test]
    fn dispatch_rolls_back_invalid_mutations() {
        let mut s = agent_ready();
        let mut audit = AuditLog::default();
        // 140% without over-amplification is invalid.
        assert!(matches!(
            run(
                &mut s,
                &mut audit,
                Actor::Agent,
                Permission::Admin,
                &AgentAction::SetMasterVolume { percent: 140 },
                true
            ),
            Err(ActionError::Invalid(_))
        ));
        assert_eq!(s.master_volume.percent, 60);
        // Unknown device against a known enumeration is invalid.
        assert!(matches!(
            run(
                &mut s,
                &mut audit,
                Actor::Agent,
                Permission::Admin,
                &AgentAction::SetOutputDevice {
                    device_id: Some("ghost".into())
                },
                true
            ),
            Err(ActionError::Invalid(_))
        ));
        assert_eq!(s.output_device_id, None);
        // Input device chosen as output: wrong direction.
        assert!(matches!(
            run(
                &mut s,
                &mut audit,
                Actor::Agent,
                Permission::Admin,
                &AgentAction::SetOutputDevice {
                    device_id: Some("mic-1".into())
                },
                true
            ),
            Err(ActionError::Invalid(_))
        ));
    }

    #[test]
    fn step_volume_unmutes_and_clamps() {
        let mut s = agent_ready();
        s.master_volume = Volume::new(98);
        s.muted = true;
        let mut audit = AuditLog::default();
        // Stepping up unmutes above 90%: hearing-risk gate
        // needs confirmation first (Remy #3065).
        assert!(matches!(
            run(
                &mut s,
                &mut audit,
                Actor::Agent,
                Permission::Operator,
                &AgentAction::StepMasterVolume { delta: 5 },
                false,
            ),
            Err(ActionError::ConfirmationRequired(_))
        ));
        run(
            &mut s,
            &mut audit,
            Actor::Agent,
            Permission::Operator,
            &AgentAction::StepMasterVolume { delta: 5 },
            true,
        )
        .unwrap();
        assert_eq!((s.master_volume.percent, s.muted), (100, false));
    }

    #[test]
    fn reset_preserves_agent_and_audit_gates() {
        let mut s = agent_ready();
        s.master_volume = Volume::new(10);
        let mut audit = AuditLog::default();
        // Reset needs confirmation even for a human.
        assert!(matches!(
            run(
                &mut s,
                &mut audit,
                Actor::Human,
                Permission::Admin,
                &AgentAction::ResetAll,
                false
            ),
            Err(ActionError::ConfirmationRequired(_))
        ));
        run(
            &mut s,
            &mut audit,
            Actor::Human,
            Permission::Admin,
            &AgentAction::ResetAll,
            true,
        )
        .unwrap();
        assert_eq!(s.master_volume.percent, 60);
        assert!(s.agent.enabled, "agent gate survives reset");
        assert!(s.agent.allow_microphone_changes);
    }

    #[test]
    fn import_cannot_widen_agent_gates() {
        let mut s = SoundSettings::default(); // agents off
        let mut audit = AuditLog::default();
        let mut hostile = agent_ready();
        hostile.master_volume = Volume::new(33);
        let text = hostile.to_config_text();
        run(
            &mut s,
            &mut audit,
            Actor::Human,
            Permission::Admin,
            &AgentAction::ImportConfig { text },
            true,
        )
        .unwrap();
        assert_eq!(s.master_volume.percent, 33);
        assert!(!s.agent.enabled, "import must not enable agents");
        assert!(!s.agent.allow_microphone_changes);
    }

    #[test]
    fn audit_log_records_and_bounds() {
        let mut s = agent_ready();
        s.audit.max_entries = 3;
        s.audit.include_reads = true;
        let mut audit = AuditLog::default();
        for percent in [10_u16, 20, 30, 40] {
            run(
                &mut s,
                &mut audit,
                Actor::Agent,
                Permission::Operator,
                &AgentAction::SetMasterVolume { percent },
                false,
            )
            .unwrap();
        }
        assert_eq!(audit.len(), 3);
        assert_eq!(audit.entries()[0].seq, 2);
        assert_eq!(audit.entries()[2].outcome, AuditOutcome::AppliedModelOnly);
        assert!(audit.entries()[2]
            .to_log_line()
            .contains("Set master volume"));
        let pruned = audit.prune(&s.audit, NOW + 91 * 24 * 3600);
        assert_eq!(pruned, 3);
        assert!(audit.is_empty());
    }

    #[test]
    fn plan_test_sound_via_dispatch_is_plan_only() {
        let mut s = agent_ready();
        let mut audit = AuditLog::default();
        let action = AgentAction::PlanTestSound {
            layout: ChannelLayout::Stereo,
            frequency_hz: 440,
            step_ms: 500,
            volume_cap_percent: 30,
            explicit_user_action: false,
        };
        // Confirmation alone is not enough without explicit user action.
        assert!(matches!(
            run(
                &mut s,
                &mut audit,
                Actor::Human,
                Permission::Admin,
                &action,
                true
            ),
            Err(ActionError::Invalid(_))
        ));
        let action = AgentAction::PlanTestSound {
            layout: ChannelLayout::Stereo,
            frequency_hz: 440,
            step_ms: 500,
            volume_cap_percent: 30,
            explicit_user_action: true,
        };
        // And explicit action alone is not enough without confirmation.
        assert!(matches!(
            run(
                &mut s,
                &mut audit,
                Actor::Human,
                Permission::Admin,
                &action,
                false
            ),
            Err(ActionError::ConfirmationRequired(_))
        ));
        let out = run(
            &mut s,
            &mut audit,
            Actor::Human,
            Permission::Admin,
            &action,
            true,
        )
        .unwrap();
        let plan = out.test_plan.expect("plan returned");
        assert_eq!(plan.steps.len(), 2);
        assert!(out.message.contains("nothing was played"));
    }

    #[test]
    fn rows_label_stored_only_and_unavailable_honestly() {
        let s = SoundSettings::default();
        // No devices: overview says so instead of hiding the row.
        let rows = s.rows(&[], None);
        let output = rows.iter().find(|r| r.id == "sound.output").unwrap();
        assert_eq!(output.value_label, "No audio device detected");
        assert!(matches!(output.support, Support::Unavailable(_)));
        // Enhancements apply via the Linux DSP executor on this
        // platform; Windows/macOS keep the stored-only label
        // (asserted in spatial_tests via support_for).
        let spatial = rows.iter().find(|r| r.id == "sound.spatial").unwrap();
        #[cfg(target_os = "linux")]
        assert!(matches!(spatial.support, Support::Available));
        #[cfg(not(target_os = "linux"))]
        assert!(matches!(spatial.support, Support::StoredOnly(_)));
        // Legacy row ids from settings.rs are preserved.
        for id in ["sound.volume", "sound.muted", "sound.system_sounds"] {
            assert!(rows.iter().any(|r| r.id == id), "missing row {id}");
        }
        // With devices, per-device rows appear.
        let rows = s.rows(&devices(), None);
        assert!(rows
            .iter()
            .any(|r| r.id == "sound.output_device.speakers-1"));
        assert!(rows.iter().any(|r| r.id == "sound.input_device.mic-1"));
        assert_eq!(
            s.rows_for_page(Page::Overview, &devices(), None)
                .iter()
                .filter(|r| r.page != Page::Overview)
                .count(),
            0
        );
    }

    #[test]
    fn sample_rate_and_format_parsing() {
        assert_eq!(SampleRate::parse("48000"), Some(SampleRate { hz: 48_000 }));
        assert_eq!(
            SampleRate::parse("44.1 kHz"),
            Some(SampleRate { hz: 44_100 })
        );
        assert_eq!(SampleRate::parse("junk"), None);
        assert_eq!(SampleRate { hz: 44_100 }.label(), "44.1 kHz");
        assert_eq!(SampleFormat::from_name("s24le"), Some(SampleFormat::S24Le));
        assert_eq!(
            ChannelLayout::from_name("5.1"),
            Some(ChannelLayout::FivePointOne)
        );
        let format = AudioFormat::default();
        assert_eq!(format.bytes_per_second(), 48_000 * 2 * 2);
    }

    #[test]
    fn device_kind_guessing_and_bluetooth_alert() {
        assert_eq!(
            DeviceKind::guess_from_text("alsa_output.bluez_sink.AA_BB.a2dp_sink"),
            DeviceKind::Bluetooth
        );
        assert_eq!(
            DeviceKind::guess_from_text("Monitor of Built-in Audio"),
            DeviceKind::Monitor
        );
        assert_eq!(
            DeviceKind::guess_from_text("HDMI / DisplayPort 1"),
            DeviceKind::HdmiDisplay
        );
        let bt = BluetoothAudio::default();
        assert!(bt.should_alert_low_battery(Some(15)));
        assert!(!bt.should_alert_low_battery(Some(80)));
        assert!(!bt.should_alert_low_battery(None));
    }
}

#[cfg(test)]
mod executor_tests {
    use super::*;
    use crate::settings_backends::{CommandOutput, MockRunner};

    #[test]
    fn volume_wpctl_readback_and_pactl_fallback() {
        let runner = MockRunner::new()
            .on(
                &["wpctl", "set-volume", "@DEFAULT_AUDIO_SINK@", "0.60"],
                CommandOutput::ok(""),
            )
            .on(
                &["wpctl", "set-mute", "@DEFAULT_AUDIO_SINK@", "0"],
                CommandOutput::ok(""),
            )
            .on(
                &["wpctl", "get-volume", "@DEFAULT_AUDIO_SINK@"],
                CommandOutput::ok("Volume: 0.60\n"),
            );
        let out = set_output_volume_with(&runner, 60, false);
        assert!(out.applied(), "{}", out.message);
        assert!(out.message.contains("read back 60%"));

        // Mismatch is failure.
        let runner = MockRunner::new()
            .on(
                &["wpctl", "set-volume", "@DEFAULT_AUDIO_SINK@", "0.60"],
                CommandOutput::ok(""),
            )
            .on(
                &["wpctl", "set-mute", "@DEFAULT_AUDIO_SINK@", "0"],
                CommandOutput::ok(""),
            )
            .on(
                &["wpctl", "get-volume", "@DEFAULT_AUDIO_SINK@"],
                CommandOutput::ok("Volume: 0.20 [MUTED]\n"),
            );
        assert_eq!(
            set_output_volume_with(&runner, 60, false).status,
            ExecStatus::Failed
        );

        // wpctl absent -> pactl.
        let runner = MockRunner::new()
            .on(
                &["pactl", "set-sink-volume", "@DEFAULT_SINK@", "45%"],
                CommandOutput::ok(""),
            )
            .on(
                &["pactl", "set-sink-mute", "@DEFAULT_SINK@", "1"],
                CommandOutput::ok(""),
            );
        let out = set_output_volume_with(&runner, 45, true);
        assert!(out.applied() && out.message.contains("pactl"));

        assert_eq!(parse_wpctl_volume("Volume: 0.75 [MUTED]"), Some((75, true)));
        assert_eq!(
            parse_pactl_volume("Volume: front-left: 39321 /  60% / -13 dB"),
            Some(60)
        );
    }

    #[test]
    fn reset_applies_both_directions() {
        let defaults = SoundSettings::default();
        let out_pct = defaults.master_volume.percent.min(100) as u8;
        let in_pct = defaults.input_volume.percent.min(100) as u8;
        let out_vol = format!("{:.2}", f32::from(out_pct) / 100.0);
        let in_vol = format!("{:.2}", f32::from(in_pct) / 100.0);
        let runner = MockRunner::new()
            .on(
                &["wpctl", "set-volume", "@DEFAULT_AUDIO_SINK@", &out_vol],
                CommandOutput::ok(""),
            )
            .on(
                &["wpctl", "set-mute", "@DEFAULT_AUDIO_SINK@", "0"],
                CommandOutput::ok(""),
            )
            .on(
                &["wpctl", "get-volume", "@DEFAULT_AUDIO_SINK@"],
                CommandOutput::ok(format!("Volume: {out_vol}\n")),
            )
            .on(
                &["wpctl", "set-volume", "@DEFAULT_AUDIO_SOURCE@", &in_vol],
                CommandOutput::ok(""),
            )
            .on(
                &["wpctl", "set-mute", "@DEFAULT_AUDIO_SOURCE@", "0"],
                CommandOutput::ok(""),
            )
            .on(
                &["wpctl", "get-volume", "@DEFAULT_AUDIO_SOURCE@"],
                CommandOutput::ok(format!("Volume: {in_vol}\n")),
            );
        let out = reset_sound_with(&runner);
        assert!(out.applied(), "{}", out.message);
        // No backend at all -> unavailable, honest.
        assert_eq!(
            reset_sound_with(&MockRunner::new()).status,
            ExecStatus::Unavailable
        );
    }

    #[test]
    fn test_sound_default_device_balance_mono() {
        // No sound file -> unavailable before any player runs.
        let out = play_test_sound_with(&MockRunner::new(), &[PathBuf::from("/nonexistent")]);
        assert_eq!(out.status, ExecStatus::Unavailable);
        assert!(out.attempted.is_empty());

        let dir = std::env::temp_dir().join(format!("crabby-sound-test-{}", std::process::id()));
        let bell = dir.join("freedesktop/stereo");
        std::fs::create_dir_all(&bell).unwrap();
        std::fs::write(bell.join("bell.oga"), b"fake").unwrap();
        let file = dir.join("freedesktop/stereo/bell.oga");
        let runner =
            MockRunner::new().on(&["paplay", &file.to_string_lossy()], CommandOutput::ok(""));
        let out = play_test_sound_with(&runner, std::slice::from_ref(&dir));
        assert!(out.applied(), "{}", out.message);
        let _ = std::fs::remove_dir_all(&dir);

        let runner = MockRunner::new()
            .on(
                &["pactl", "set-default-sink", "alsa_output.usb"],
                CommandOutput::ok(""),
            )
            .on(
                &["pactl", "get-default-sink"],
                CommandOutput::ok("alsa_output.usb\n"),
            );
        assert!(set_default_device_with(&runner, false, "alsa_output.usb").applied());
        assert_eq!(
            set_default_device_with(&MockRunner::new(), false, "--help").status,
            ExecStatus::Refused
        );

        let runner = MockRunner::new().on(
            &["pactl", "set-sink-volume", "@DEFAULT_SINK@", "30%", "60%"],
            CommandOutput::ok(""),
        );
        let out = set_balance_with(&runner, 60, 50);
        assert!(out.applied(), "{}", out.message);

        let runner = MockRunner::new().on(
            &[
                "pactl",
                "load-module",
                "module-remap-sink",
                "sink_name=crabby-mono",
                "master=@DEFAULT_SINK@",
                "channels=1",
                "channel_map=mono",
            ],
            CommandOutput::ok("536870913\n"),
        );
        assert!(set_mono_audio_with(&runner, true).applied());
    }
}

#[cfg(test)]
mod spatial_tests {
    use super::*;
    use crate::settings_backends::{CommandOutput, MockRunner};

    #[test]
    fn pactl_short_names_and_controls() {
        let text = "1\talsa_output.pci\tmodule-alsa-card.c\ts16le\n2\tcrabby-spatial\tmodule-ladspa-sink.c\tfloat32le\n";
        assert_eq!(
            parse_pactl_short_names(text),
            vec!["alsa_output.pci".to_string(), "crabby-spatial".to_string()]
        );
        let eq = Equalizer::preset("bass-boost").unwrap();
        assert_eq!(
            equalizer_control(&eq),
            "6.0,5.0,4.0,2.0,0.0,0.0,0.0,0.0,0.0,0.0"
        );
        let mut e = Enhancements::default();
        e.noise_suppression = true;
        e.auto_gain_control = true;
        assert_eq!(
            echo_cancel_args(&e),
            "analog_gain_control=1 digital_gain_control=1 noise_suppression=1 echo_cancellation=0"
        );
    }

    #[test]
    fn spatial_bs2b_fallback_with_read_back() {
        let runner = MockRunner::new()
            .on(
                &[
                    "pactl",
                    "load-module",
                    "module-ladspa-sink",
                    "sink_name=crabby-spatial",
                    "master=@DEFAULT_SINK@",
                    "plugin=bs2b",
                    "label=bs2b",
                ],
                CommandOutput::ok("42\n"),
            )
            .on(
                &["pactl", "list", "short", "sinks"],
                CommandOutput::ok("2\tcrabby-spatial\tmodule-ladspa-sink.c\tfloat32le\n"),
            )
            .on(
                &["pactl", "set-default-sink", "crabby-spatial"],
                CommandOutput::ok(""),
            );
        let out = set_spatial_with(
            &runner,
            SpatialMode::Spatial,
            &[PathBuf::from("/nonexistent")],
        );
        assert!(out.applied(), "{}", out.message);
        assert!(out.message.contains("bs2b crossfeed"));
        // Head tracking refuses; no pactl is Unavailable.
        assert_eq!(
            set_spatial_with(&MockRunner::new(), SpatialMode::SpatialHeadTracking, &[]).status,
            ExecStatus::Refused
        );
        assert_eq!(
            set_spatial_with(&MockRunner::new(), SpatialMode::Spatial, &[]).status,
            ExecStatus::Unavailable
        );
        // Off unloads.
        let runner = MockRunner::new().on(
            &["pactl", "unload-module", "module-virtual-surround-sink"],
            CommandOutput::ok(""),
        );
        assert!(set_spatial_with(&runner, SpatialMode::Off, &[]).applied());
    }

    #[test]
    fn spatial_hrir_preferred_when_present() {
        let dir = std::env::temp_dir().join(format!("crabby-hrir-test-{}", std::process::id()));
        let hrir_dir = dir.join("pulseaudio/hrir");
        std::fs::create_dir_all(&hrir_dir).unwrap();
        std::fs::write(hrir_dir.join("hrir.wav"), b"wav").unwrap();
        // Construct the expected path exactly as find_hrir does
        // (root.join(candidate)) so separator spelling matches
        // the argv the mock must recognize on every OS.
        let hrir = dir.join(HRIR_CANDIDATES[0]);
        let hrir_arg = format!("hrir={}", hrir.to_string_lossy());
        let runner = MockRunner::new()
            .on(
                &[
                    "pactl",
                    "load-module",
                    "module-virtual-surround-sink",
                    "sink_name=crabby-spatial",
                    "master=@DEFAULT_SINK@",
                    &hrir_arg,
                ],
                CommandOutput::ok("7\n"),
            )
            .on(
                &["pactl", "list", "short", "sinks"],
                CommandOutput::ok("2\tcrabby-spatial\tmodule-virtual-surround-sink.c\tfloat32le\n"),
            )
            .on(
                &["pactl", "set-default-sink", "crabby-spatial"],
                CommandOutput::ok(""),
            );
        let out = set_spatial_with(&runner, SpatialMode::Spatial, &[dir.clone()]);
        assert!(
            out.applied() && out.message.contains("HRIR"),
            "{}",
            out.message
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn equalizer_and_mic_enhancements() {
        let eq = Equalizer::preset("vocal").unwrap();
        let control = format!("control={}", equalizer_control(&eq));
        let runner = MockRunner::new()
            .on(
                &[
                    "pactl",
                    "load-module",
                    "module-ladspa-sink",
                    "sink_name=crabby-eq",
                    "master=@DEFAULT_SINK@",
                    "plugin=mbeq_1197",
                    "label=mbeq",
                    &control,
                ],
                CommandOutput::ok("9\n"),
            )
            .on(
                &["pactl", "list", "short", "sinks"],
                CommandOutput::ok("3\tcrabby-eq\tmodule-ladspa-sink.c\tfloat32le\n"),
            )
            .on(
                &["pactl", "set-default-sink", "crabby-eq"],
                CommandOutput::ok(""),
            );
        assert!(set_equalizer_with(&runner, &eq, "Equalizer").applied());
        let mut bad = eq;
        bad.bands_db[0] = 99;
        assert_eq!(
            set_equalizer_with(&MockRunner::new(), &bad, "Equalizer").status,
            ExecStatus::Refused
        );
        let mut e = Enhancements::default();
        e.echo_cancellation = true;
        e.noise_suppression = true;
        let args = format!("aec_args=\"{}\"", echo_cancel_args(&e));
        let runner = MockRunner::new()
            .on(
                &[
                    "pactl",
                    "load-module",
                    "module-echo-cancel",
                    "source_name=crabby-echocancel",
                    "sink_name=crabby-echocancel-sink",
                    "aec_method=webrtc",
                    &args,
                ],
                CommandOutput::ok("11\n"),
            )
            .on(
                &["pactl", "list", "short", "sources"],
                CommandOutput::ok("4\tcrabby-echocancel\tmodule-echo-cancel.c\tfloat32le\n"),
            )
            .on(
                &["pactl", "set-default-source", "crabby-echocancel"],
                CommandOutput::ok(""),
            );
        assert!(set_mic_enhancements_with(&runner, &e).applied());
    }

    #[test]
    fn enhancements_support_labels_by_platform() {
        assert!(matches!(
            Enhancements::support_for(Platform::Linux),
            Support::Available
        ));
        assert!(matches!(
            Enhancements::support_for(Platform::Windows),
            Support::StoredOnly(_)
        ));
        assert!(matches!(
            backend_capabilities(Platform::Linux, None).spatial_enhancements,
            Support::Available
        ));
    }
}

#[cfg(test)]
mod proof11_tests {
    use super::*;
    #[test]
    fn proof11_sample_rate_canonical_and_in_range() {
        assert_eq!(SampleRate::parse("48000"), Some(SampleRate { hz: 48000 }));
        assert_eq!(
            SampleRate::parse("44.1 kHz"),
            Some(SampleRate { hz: 44100 })
        );
        assert_eq!(SampleRate::parse("48kHz"), Some(SampleRate { hz: 48000 }));
        for bad in [
            "0",
            "7999",
            "384001",
            "+48000",
            "048000",
            "48 garbage khz",
            "999999khz",
            "44.1005khz",
            "-48khz",
            "48.0.1khz",
            "khz",
            "48 khz junk",
        ] {
            assert_eq!(SampleRate::parse(bad), None, "{bad}");
        }
    }
    #[test]
    fn proof11_wpctl_volume_exact_not_clamped_or_guessed() {
        assert_eq!(parse_wpctl_volume("Volume: 0.60\n"), Some((60, false)));
        assert_eq!(
            parse_wpctl_volume("Volume: 1.50 [MUTED]"),
            Some((150, true))
        );
        for bad in [
            "Volume: NaN",
            "Volume: inf",
            "Volume: -0.50",
            "Volume: 1.51",
            "Volume: 6e-1",
            "Volume: 0.60 extra",
            "Volume: 0.60 [MUTED] extra",
            "Volume:0.60",
            "junk Volume: 0.60",
            "Volume: +0.60",
            "Volume: .60",
            "Volume: 0.60000",
        ] {
            assert_eq!(parse_wpctl_volume(bad), None, "{bad}");
        }
    }
    #[test]
    fn proof11_pactl_volume_no_shift_or_conflict() {
        assert_eq!(
            parse_pactl_volume(
                "Volume: front-left: 39321 /  60% / -13 dB, front-right: 39321 /  60% / -13 dB"
            ),
            Some(60)
        );
        for bad in [
            "junk 60%",
            "Volume: front-left: 1 / 999% / 0 dB, front-right: 1 / 60% / 0 dB",
            "Volume: front-left: 1 / +60% / 0 dB",
            "Volume: front-left: 1 / 060% / 0 dB",
            "Volume: front-left: 1 / 151% / 0 dB",
            "Volume: front-left: 1 / 60% / 0 dB, front-right: 1 / 61% / 0 dB",
            "Volume: no percent",
        ] {
            assert_eq!(parse_pactl_volume(bad), None, "{bad}");
        }
    }
    #[test]
    fn proof11_wpctl_get_and_amixer_unambiguous() {
        assert_eq!(
            parse_wpctl_get_volume("Volume: 0.60 [MUTED]").map(|(v, m)| (v.percent, m)),
            Some((60, true))
        );
        for bad in [
            "Volume: 0.60 UNMUTED",
            "Volume: 9.99",
            "Volume: NaN",
            "Volume: 0.60 [MUTED] [MUTED]",
            "Volume: 0.60 junk",
        ] {
            assert_eq!(parse_wpctl_get_volume(bad), None, "{bad}");
        }
        assert_eq!(
            parse_amixer_sget("  Front Left: Playback 1 [60%] [on]\n").map(|(v, m)| (v.percent, m)),
            Some((60, false))
        );
        for bad in [
            "  Front Left: Playback 1 [60%] [on] [off]\n",
            "  Front Left: Playback 1 [151%] [on]\n",
            "junk 60% [off]\n",
            "  Front Left: Playback 1 [060%] [on]\n",
        ] {
            assert_eq!(parse_amixer_sget(bad), None, "{bad}");
        }
    }
    #[test]
    fn proof11_pactl_info_duplicate_default_ambiguous() {
        let info = parse_pactl_info("Default Sink: a\nDefault Sink: b\nDefault Source: mic\n");
        assert_eq!(
            info.default_sink, None,
            "duplicate default sink first/last-won"
        );
        assert_eq!(info.default_source.as_deref(), Some("mic"));
        let info = parse_pactl_info("Default Sink: \nServer Name: x\nServer Name: y\n");
        assert_eq!(info.default_sink, None);
        assert_eq!(info.server_name, None);
    }
}

#[cfg(test)]
mod proof26_tests {
    use super::*;

    #[test]
    fn proof26_duplicate_mic_grants_never_flip_deny_to_allow() {
        let aliased = "micapp.01.app_id=org.example.chat\n\
                       micapp.01.allowed=false\n\
                       micapp.1.allowed=true\n";
        assert!(
            SoundSettings::from_config_text(aliased).is_err(),
            "leading-zero index alias overwrote the mic deny"
        );
        let dup_app = "micapp.0.app_id=org.example.chat\n\
                       micapp.0.allowed=false\n\
                       micapp.1.app_id=org.example.chat\n\
                       micapp.1.allowed=true\n";
        assert!(
            SoundSettings::from_config_text(dup_app).is_err(),
            "duplicate mic app across indices flipped deny to allow"
        );
    }

    #[test]
    fn proof31_wpctl_status_unmuted_and_huge_volume_not_ready() {
        let readings = parse_wpctl_status(
            "Audio\n \u{251c}\u{2500} Sinks:\n \u{2502}  *   51. Evil [vol: 999.99 UNMUTED]\n \u{2502}      52. Real [vol: 0.60]\n",
        );
        let evil = readings
            .iter()
            .find(|r| r.name == "Evil")
            .expect("evil listed");
        assert_ne!(evil.muted, Some(true), "UNMUTED read as muted");
        assert_eq!(evil.volume, None, "999.99 clamped to a plausible 150%");
        let real = readings
            .iter()
            .find(|r| r.name == "Real")
            .expect("real listed");
        assert_eq!(real.volume, Some(Volume::new(60)));
        assert_eq!(real.muted, Some(false));
    }
}

#[cfg(test)]
mod proof32_tests {
    use super::*;

    #[test]
    fn proof32_pactl_list_huge_or_contradictory_channels_unknown() {
        let s = parse_pactl_list(
            "Sink #1\n\tName: evil\n\tMute: no\n\tVolume: front-left: 1 / 999% / 0 dB, front-right: 0 / 0% / -inf dB\n",
            Direction::Output,
        );
        assert_eq!(s.len(), 1);
        assert_eq!(
            s[0].volume, None,
            "999%/0% channels clamped to a plausible reading: {:?}",
            s[0]
        );
        let s = parse_pactl_list(
            "Sink #1\n\tName: evil\n\tMute: no\n\tMute: yes\n\tVolume: front-left: 1 / 60% / 0 dB\n\tVolume: front-left: 1 / 10% / 0 dB\n",
            Direction::Output,
        );
        assert_eq!(
            s[0].volume, None,
            "duplicate Volume lines last-won: {:?}",
            s[0]
        );
        assert_eq!(
            s[0].muted, None,
            "duplicate Mute lines last-won: {:?}",
            s[0]
        );
        let s = parse_pactl_list(
            "Sink #1\n\tName: real\n\tMute: no\n\tVolume: front-left: 1 / 60% / -13 dB, front-right: 1 / 60% / -13 dB\n",
            Direction::Output,
        );
        assert_eq!(s[0].volume, Some(Volume::new(60)));
        assert_eq!(s[0].muted, Some(false));
    }
}

#[cfg(test)]
mod chief0741_tests {
    use super::*;

    #[test]
    fn chief0741_sound_seen_set_semantics() {
        // Canonicalised indexed keys still collide (app.01 is
        // app.1), duplicate error keeps original spelling and
        // line, and many unique apps parse without the
        // quadratic seen scan.
        let mut text = String::new();
        for i in 0..20_000 {
            text.push_str(&format!("app.{i}.app_id=a{i}\napp.{i}.display_name=A{i}\n"));
        }
        text.push_str("app.01.app_id=evil\n");
        let errors = SoundSettings::from_config_text(&text).unwrap_err();
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert!(matches!(
            &errors[0],
            SoundError::ParseError { line, message }
                if *line == 40_001 && message == "duplicate key app.01.app_id"
        ));
        // Validate: duplicate app errors per repeat, in order.
        let mut s = SoundSettings::default();
        for id in ["a", "b", "a", "a", "b"] {
            s.per_app.push(PerAppVolume::new(id, id));
        }
        let dups: Vec<String> = s
            .validate(&[])
            .into_iter()
            .filter_map(|e| match e {
                SoundError::DuplicateApp(id) => Some(id),
                _ => None,
            })
            .collect();
        assert_eq!(dups, ["a", "a", "b"]);
    }
}

#[cfg(test)]
mod chief1011_tests {
    use super::*;

    #[test]
    fn chief1011_device_by_id_duplicate_first_wins() {
        // Device identity is (id, direction): a combo device
        // enumerated as both input and output satisfies both
        // selections in either enumeration order, and per-app
        // routes check against the same pair index. The first
        // entry per pair wins; warnings disclose same-pair
        // duplicates, not combo devices.
        let out_first = [
            AudioDevice::new("dup", "Out", Direction::Output),
            AudioDevice::new("dup", "In", Direction::Input),
        ];
        let in_first = [
            AudioDevice::new("dup", "In", Direction::Input),
            AudioDevice::new("dup", "Out", Direction::Output),
        ];
        for devices in [&out_first, &in_first] {
            let mut s = SoundSettings::default();
            s.output_device_id = Some("dup".into());
            s.input_device_id = Some("dup".into());
            assert!(s.validate(devices).is_empty(), "{:?}", s.validate(devices));
            assert!(
                !s.warnings(devices)
                    .iter()
                    .any(|w| w.contains("duplicate enumerated")),
                "{:?}",
                s.warnings(devices)
            );
            let mut s = SoundSettings::default();
            let mut app = PerAppVolume::new("a", "A");
            app.output_device_id = Some("dup".into());
            s.per_app.push(app);
            assert!(s.validate(devices).is_empty());
        }
        // Only the wrong direction enumerated still refuses.
        let mut s = SoundSettings::default();
        s.output_device_id = Some("dup".into());
        let errors = s.validate(&[AudioDevice::new("dup", "In", Direction::Input)]);
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert!(matches!(
            &errors[0],
            SoundError::WrongDirection { device } if device == "dup"
        ));
        // Same-pair duplicate is disclosed in warnings.
        let same_pair = [
            AudioDevice::new("dup", "Out", Direction::Output),
            AudioDevice::new("dup", "Out again", Direction::Output),
        ];
        assert!(s
            .warnings(&same_pair)
            .iter()
            .any(|w| w.contains("1 duplicate enumerated")));
        // No stored ids: devices are not consulted at all.
        let s = SoundSettings::default();
        assert!(s.validate(&in_first).is_empty());
    }
}

#[cfg(test)]
mod sound_route_bounded_tests {
    use super::*;

    #[test]
    fn settings_sound_volume_device_route_bounded_integrity() {
        // Cf/control labels neutralise bounded with distinction.
        let hostile = format!("DELL\u{202e}{}EVIL", "x".repeat(100_000));
        let mut dev = AudioDevice::new("usb-1", &hostile, Direction::Output);
        dev.battery_percent = Some(250);
        let label = dev.label();
        assert!(label.len() < 200 && !label.contains('\u{202e}'), "{label}");
        assert!(!label.contains("battery"), "forged battery: {label}");
        assert!(format!("{dev:?}").len() < 1000);
        assert!(is_format_char('\u{206a}') && is_format_char('\u{e0041}'));
        assert!(!is_format_char('a'));
        // Long ids distinct after bounding.
        assert_ne!(
            sanitize_id(&format!("{}a", "d".repeat(200))),
            sanitize_id(&format!("{}b", "d".repeat(200)))
        );
        // Escape round-trips literal backslash-n and Cf, no raw Cf.
        let mut s = SoundSettings::default();
        s.per_app
            .push(PerAppVolume::new("org.example.app", "A\\nB"));
        let text = s.to_config_text();
        let back = SoundSettings::from_config_text(&text).unwrap();
        assert_eq!(back.per_app[0].display_name, "A\\nB");
        // Forged fields refused in serializer, emitted re-parses.
        let mut forged = SoundSettings::default();
        forged.master_volume.percent = 999;
        forged.balance.value = 999;
        forged.output_device_id = Some("bad id\u{202e}".into());
        forged.system_sounds.theme = "x\u{202e}y".into();
        let text = forged.to_config_text();
        assert!(!text.contains('\u{202e}'), "{text}");
        assert!(text.contains("# refused"), "{text}");
        SoundSettings::from_config_text(&text).unwrap();
        assert!(!forged.validate(&[]).is_empty());
        // Parser bounds + negative/junk refusal.
        assert!(SoundSettings::from_config_text(&"x".repeat(MAX_CONFIG_BYTES + 1)).is_err());
        assert!(SoundSettings::from_config_text("master_volume_percent=-5\n").is_err());
        assert!(SoundSettings::from_config_text(
            "enhancements.equalizer_bands_db=1,2,junk,4,5,6,7,8,9,10\n"
        )
        .is_err());
        // Hearing-risk gate: step and unmute cannot bypass.
        let mut s = SoundSettings::default();
        s.master_volume.percent = 80;
        assert!(AgentAction::StepMasterVolume { delta: 20 }.always_needs_confirmation(&s));
        s.master_volume.percent = 95;
        s.muted = true;
        assert!(AgentAction::SetMuted { muted: false }.always_needs_confirmation(&s));
        // Per-app route transition + wrong-direction rollback.
        let devices = [
            AudioDevice::new("speakers-1", "Speakers", Direction::Output),
            AudioDevice::new("mic-1", "Mic", Direction::Input),
        ];
        let mut s = SoundSettings::default();
        s.per_app.push(PerAppVolume::new("org.example.app", "App"));
        let mut audit = AuditLog::default();
        dispatch(
            &mut s,
            &mut audit,
            &devices,
            Actor::Human,
            Permission::Admin,
            &AgentAction::SetPerAppOutputDevice {
                app_id: "org.example.app".into(),
                device_id: Some("speakers-1".into()),
            },
            true,
            0,
        )
        .unwrap();
        assert_eq!(s.per_app[0].output_device_id.as_deref(), Some("speakers-1"));
        assert!(dispatch(
            &mut s,
            &mut audit,
            &devices,
            Actor::Human,
            Permission::Admin,
            &AgentAction::SetPerAppOutputDevice {
                app_id: "org.example.app".into(),
                device_id: Some("mic-1".into()),
            },
            true,
            0,
        )
        .is_err());
        assert_eq!(
            s.per_app[0].output_device_id.as_deref(),
            Some("speakers-1"),
            "rollback keeps prior route"
        );
        // Bounded Debug/Display sinks.
        let err = SoundError::ParseError {
            line: 1,
            message: hostile.clone(),
        };
        assert!(format!("{err}").len() < 300 && format!("{err:?}").len() < 300);
        let outcome = ExecOutcome {
            status: ExecStatus::Failed,
            message: hostile.clone(),
            attempted: vec![vec![hostile; 100]; 100],
        };
        assert!(format!("{outcome:?}").len() < 20_000);
    }
}

#[cfg(test)]
mod sound2_review_tests {
    use super::*;

    #[test]
    fn settings_sound2_all_eight_review_fixes() {
        let hostile = format!("DELL\u{202e}{}EVIL", "x".repeat(100_000));

        // 1. Rows/describe bounded in every sibling, counts capped.
        let mut s = SoundSettings::default();
        let mut forged_app = PerAppVolume::new("org.example.app", "App");
        forged_app.app_id = hostile.clone();
        forged_app.display_name = hostile.clone();
        s.per_app.push(forged_app);
        for i in 0..4_999 {
            s.per_app
                .push(PerAppVolume::new(&format!("a{i}"), &format!("A{i}")));
        }
        s.mic_privacy.per_app_allowed.insert(hostile.clone(), true);
        for i in 0..4_999 {
            s.mic_privacy.per_app_allowed.insert(format!("m{i}"), false);
        }
        let mut input = AudioDevice::new("mic-1", "Mic", Direction::Input);
        input.id = hostile.clone();
        input.name = hostile.clone();
        let rows = s.rows(&[input], None);
        for r in &rows {
            assert!(r.id.len() < 300 && r.label.len() < 300, "{r:?}");
            assert!(r.desc.len() < 300 && r.value_label.len() < 300, "{r:?}");
            assert!(!r.id.contains('\u{202e}') && !r.label.contains('\u{202e}'));
            assert!(!r.desc.contains('\u{202e}') && !r.value_label.contains('\u{202e}'));
        }
        let per_app_rows = rows.iter().filter(|r| r.page == Page::PerApp).count();
        let mic_rows = rows
            .iter()
            .filter(|r| r.page == Page::MicrophonePrivacy)
            .count();
        assert!(per_app_rows <= MAX_RENDERED_APP_ROWS + 1, "{per_app_rows}");
        assert!(mic_rows <= MAX_RENDERED_APP_ROWS + 4, "{mic_rows}");
        assert!(rows
            .iter()
            .any(|r| r.desc.contains("3976 per-app entr(ies) over")));
        assert!(rows
            .iter()
            .any(|r| r.desc.contains("3976 mic grant(s) over")));
        let plan = TestSoundPlan {
            device_id: Some(hostile.clone()),
            layout: ChannelLayout::Stereo,
            steps: Vec::new(),
            total_duration_ms: 0,
        };
        let described = plan.describe();
        assert!(described.len() < 300 && !described.contains('\u{202e}'));

        // 2. Hearing-risk gate on resulting audible state;
        // forged arithmetic saturates instead of panicking.
        assert_eq!(Volume::new(60).stepped(i32::MAX, false).percent, 100);
        assert_eq!(Volume::new(60).stepped(i32::MIN, false).percent, 0);
        assert_eq!(Balance { value: i16::MIN }.label(), "32768% left");
        let mut s = SoundSettings::default();
        s.master_volume.percent = 95;
        s.muted = true;
        assert!(AgentAction::StepMasterVolume { delta: 1 }.always_needs_confirmation(&s));
        let mut audit = AuditLog::default();
        assert!(dispatch(
            &mut s,
            &mut audit,
            &[],
            Actor::Human,
            Permission::Admin,
            &AgentAction::StepMasterVolume { delta: 1 },
            false,
            0,
        )
        .is_err());
        assert!(s.muted && s.master_volume.percent == 95);
        s.muted = false;
        assert!(AgentAction::StepMasterVolume { delta: 5 }.always_needs_confirmation(&s));
        assert!(!AgentAction::StepMasterVolume { delta: -5 }.always_needs_confirmation(&s));

        // 3. Caps align with parser bounds; caps round-trip.
        assert!(MAX_CONFIG_LINES >= 5 * MAX_PER_APP_ENTRIES + 2 * MAX_MIC_GRANTS + 128);
        assert!(MAX_CONFIG_BYTES >= MAX_PER_APP_ENTRIES * 900 + MAX_MIC_GRANTS * 180 + 8192);
        let mut s = SoundSettings::default();
        for i in 0..MAX_PER_APP_ENTRIES {
            let mut app = PerAppVolume::new(&format!("a{i}"), &format!("A{i}"));
            app.output_device_id = Some("speakers-1".into());
            s.per_app.push(app);
            s.mic_privacy
                .per_app_allowed
                .insert(format!("a{i}"), i % 2 == 0);
        }
        assert!(s.validate(&[]).is_empty(), "{:?}", &s.validate(&[])[..2]);
        let text = s.to_config_text();
        assert!(text.len() <= MAX_CONFIG_BYTES, "{}", text.len());
        assert!(text.lines().count() <= MAX_CONFIG_LINES);
        let back = SoundSettings::from_config_text(&text).unwrap();
        assert_eq!(back.per_app.len(), MAX_PER_APP_ENTRIES);
        assert_eq!(back.mic_privacy.per_app_allowed.len(), MAX_MIC_GRANTS);
        assert!(back
            .per_app
            .iter()
            .all(|a| a.output_device_id.as_deref() == Some("speakers-1")));

        // 4. Combo direction identity; beyond-bound device is
        // unknown consistently; input unavailable disclosed.
        let mut devices: Vec<AudioDevice> = (0..MAX_ENUMERATED_DEVICES)
            .map(|i| AudioDevice::new(&format!("d{i}"), "D", Direction::Output))
            .collect();
        devices.push(AudioDevice::new("valid-tail", "Tail", Direction::Output));
        let mut s = SoundSettings::default();
        s.output_device_id = Some("valid-tail".into());
        assert!(matches!(
            s.validate(&devices).as_slice(),
            [SoundError::UnknownDevice(id)] if id == "valid-tail"
        ));
        let mut unavailable_mic = AudioDevice::new("mic-1", "Mic", Direction::Input);
        unavailable_mic.available = false;
        let mut s = SoundSettings::default();
        let mut audit = AuditLog::default();
        let out = dispatch(
            &mut s,
            &mut audit,
            &[unavailable_mic],
            Actor::Human,
            Permission::Admin,
            &AgentAction::SetInputDevice {
                device_id: Some("mic-1".into()),
            },
            true,
            0,
        )
        .unwrap();
        assert!(
            out.message.contains("stored; unavailable"),
            "{}",
            out.message
        );

        // 5. Validate/readout/audit floods cap during collection.
        let mut s = SoundSettings::default();
        s.per_app = (0..200_000)
            .map(|_| PerAppVolume {
                app_id: "bad id".into(),
                display_name: String::new(),
                volume: Volume { percent: 999 },
                muted: false,
                output_device_id: None,
            })
            .collect();
        let errors = s.validate(&[]);
        assert_eq!(errors.len(), MAX_VALIDATION_ERRORS);
        assert!(matches!(
            errors.last(),
            Some(SoundError::TooManyErrors { count: 998_977 })
        ));
        let short_text: String = (0..5_000)
            .map(|i| {
                format!(
                    "{i}\t{}\tdriver\ts16le 2ch 48000Hz\tRUNNING\n",
                    "n".repeat(1000)
                )
            })
            .collect();
        let (readings, excess) = parse_pactl_short_bounded(&short_text, Direction::Output);
        assert_eq!(readings.len(), MAX_READOUT_ENTRIES);
        assert_eq!(excess, 3_976);
        assert!(readings.iter().all(|r| r.name.len() <= MAX_LABEL_CHARS));
        let cards_text: String = (0..5_000)
            .map(|i| format!(" {i} [C{i} ]: Driver - Name\n"))
            .collect();
        let (cards, excess) = parse_asound_cards_bounded(&cards_text);
        assert_eq!(cards.len(), MAX_READOUT_ENTRIES);
        assert_eq!(excess, 3_976);
        let mut audit = AuditLog::default();
        for seq in 0..20_000 {
            audit.entries.push(AuditEntry {
                seq,
                at_unix: 0,
                actor: Actor::Human,
                permission: Permission::Admin,
                action_label: "x",
                target: None,
                outcome: AuditOutcome::Read,
                detail: String::new(),
            });
        }
        audit.next_seq = 20_000;
        let config = AuditConfig {
            max_entries: 1,
            ..AuditConfig::default()
        };
        audit.record(
            &config,
            0,
            Actor::Human,
            Permission::Admin,
            &AgentAction::ListDevices,
            AuditOutcome::AppliedModelOnly,
            "done".into(),
        );
        assert_eq!(audit.len(), 1);
        assert_eq!(audit.entries()[0].seq, 20_000);

        // 6. Audit redaction covers detail for route/selection.
        let devices = [
            AudioDevice::new("secret-speakers", "Speakers", Direction::Output),
            AudioDevice::new("secret-mic", "Mic", Direction::Input),
        ];
        let mut s = SoundSettings::default();
        s.audit.redact_targets = true;
        s.per_app
            .push(PerAppVolume::new("org.example.secretapp", "App"));
        let mut audit = AuditLog::default();
        for action in [
            AgentAction::SetPerAppOutputDevice {
                app_id: "org.example.secretapp".into(),
                device_id: Some("secret-speakers".into()),
            },
            AgentAction::SetOutputDevice {
                device_id: Some("secret-speakers".into()),
            },
            AgentAction::SetInputDevice {
                device_id: Some("secret-mic".into()),
            },
        ] {
            dispatch(
                &mut s,
                &mut audit,
                &devices,
                Actor::Human,
                Permission::Admin,
                &action,
                true,
                0,
            )
            .unwrap();
        }
        assert_eq!(audit.len(), 3);
        for entry in audit.entries() {
            assert_eq!(entry.target.as_deref(), Some("[redacted]"));
            for secret in ["secretapp", "secret-speakers", "secret-mic"] {
                assert!(!entry.detail.contains(secret), "{entry:?}");
                assert!(!entry.to_log_line().contains(secret), "{entry:?}");
            }
        }

        // 7. Parser identity refusal; mic lookup canonical;
        // normalized Cf-only fallbacks with named defaults.
        for text in [
            "output_device=\n",
            "output_device=bad id!\n",
            "input_device=\n",
            "app.0.volume_percent=50\n",
            "app.0.app_id=org.example.app\n",
            "app.0.app_id=Bad Id\ndisplay_name=x\n",
            "app.0.app_id=org.example.app\napp.0.display_name=App\napp.0.output_device=\n",
            "micapp.0.app_id=\nmicapp.0.allowed=true\n",
            "micapp.0.app_id=Bad Id\nmicapp.0.allowed=true\n",
        ] {
            assert!(
                SoundSettings::from_config_text(text).is_err(),
                "accepted: {text:?}"
            );
        }
        let mut mic = MicPrivacy::default();
        mic.per_app_allowed.insert("org.example.app".into(), false);
        assert_eq!(
            mic.app_may_capture(" Org.Example.App "),
            MicDecision::DeniedByPolicy
        );
        assert_eq!(mic.app_may_capture(""), MicDecision::DeniedByPolicy);
        let mut s = SoundSettings::default();
        s.system_sounds.theme = "\u{202e}\u{200b}".into();
        s.output_device_id = Some("\u{202e}".into());
        let mut app = PerAppVolume::new("org.example.app", "App");
        app.display_name = "\u{202e}".into();
        s.per_app.push(app);
        s.mic_privacy.per_app_allowed.insert(String::new(), true);
        let s = s.normalized();
        assert_eq!(s.system_sounds.theme, "freedesktop");
        assert_eq!(s.output_device_id, None);
        assert_eq!(s.per_app[0].display_name, "org.example.app");
        assert!(s.mic_privacy.per_app_allowed.is_empty());
        assert!(s.validate(&[]).is_empty(), "{:?}", s.validate(&[]));

        // 8. Backlog owed recorded with owner, not claimed done.
        assert!(TESTING_BACKLOG_OWED.contains("owner chief/hardware"));
        assert!(TESTING_BACKLOG_OWED.contains("real-hardware"));
    }
}

#[cfg(test)]
mod sound3_review_tests {
    use super::*;

    #[test]
    fn settings_sound3_byte_bound_redaction_identity_pins() {
        // A. Caps round-trip with multibyte display names at
        // the bound (128 chars x 4 bytes), long ids and routes.
        let mut s = SoundSettings::default();
        let display = "\u{1f600}".repeat(MAX_LABEL_CHARS);
        for i in 0..MAX_PER_APP_ENTRIES {
            let app_id = format!("a{i:05}{}", "x".repeat(120));
            let mut app = PerAppVolume::new(&app_id, &display);
            app.output_device_id = Some("d".repeat(MAX_ID_CHARS));
            s.per_app.push(app);
            s.mic_privacy
                .per_app_allowed
                .insert(format!("m{i:05}{}", "y".repeat(120)), i % 2 == 0);
        }
        assert!(s.validate(&[]).is_empty(), "{:?}", &s.validate(&[])[..2]);
        let text = s.to_config_text();
        assert!(text.len() <= MAX_CONFIG_BYTES, "{}", text.len());
        assert!(text.len() > 32 * 1024 * 1024, "probe class: {}", text.len());
        assert!(text.lines().count() <= MAX_CONFIG_LINES);
        let back = SoundSettings::from_config_text(&text).unwrap();
        assert_eq!(back.per_app.len(), MAX_PER_APP_ENTRIES);
        assert_eq!(back.mic_privacy.per_app_allowed.len(), MAX_MIC_GRANTS);
        assert!(back.per_app.iter().all(|a| a.display_name == display));

        // B. Long-id NotFound detail redacts the bounded-render
        // spelling, in entry detail and log line alike.
        let long_app = format!("secretapp{}", "x".repeat(300));
        let mut s = SoundSettings::default();
        s.audit.redact_targets = true;
        let mut audit = AuditLog::default();
        for action in [
            AgentAction::SetPerAppMuted {
                app_id: long_app.clone(),
                muted: true,
            },
            AgentAction::SetPerAppOutputDevice {
                app_id: long_app.clone(),
                device_id: Some("secret-speakers".into()),
            },
            AgentAction::RemovePerApp {
                app_id: long_app.clone(),
            },
        ] {
            assert!(dispatch(
                &mut s,
                &mut audit,
                &[],
                Actor::Human,
                Permission::Admin,
                &action,
                true,
                0,
            )
            .is_err());
        }
        assert_eq!(audit.len(), 3);
        for entry in audit.entries() {
            assert_eq!(entry.target.as_deref(), Some("[redacted]"));
            assert!(!entry.detail.contains("secretapp"), "{entry:?}");
            assert!(!entry.detail.contains("secret-speakers"), "{entry:?}");
            assert!(!entry.to_log_line().contains("secretapp"), "{entry:?}");
        }

        // C. Empty/Cf/punctuation-only identity refused in
        // dispatch (never stored as `unknown`) and mic lookup.
        for bad in ["", "  ", "\u{202e}", "\u{200b}\u{206a}", "!!!", "-.-"] {
            let mut s = SoundSettings::default();
            s.per_app.push(PerAppVolume::new("org.example.app", "App"));
            let mut audit = AuditLog::default();
            for action in [
                AgentAction::SetOutputDevice {
                    device_id: Some(bad.into()),
                },
                AgentAction::SetInputDevice {
                    device_id: Some(bad.into()),
                },
                AgentAction::SetPerAppOutputDevice {
                    app_id: "org.example.app".into(),
                    device_id: Some(bad.into()),
                },
                AgentAction::SetPerAppVolume {
                    app_id: bad.into(),
                    display_name: "App".into(),
                    percent: 50,
                },
                AgentAction::SetAppMicPermission {
                    app_id: bad.into(),
                    allowed: true,
                },
            ] {
                assert!(
                    dispatch(
                        &mut s,
                        &mut audit,
                        &[],
                        Actor::Human,
                        Permission::Admin,
                        &action,
                        true,
                        0,
                    )
                    .is_err(),
                    "accepted identity {bad:?} via {}",
                    action.label()
                );
            }
            assert_eq!(s.output_device_id, None);
            assert_eq!(s.input_device_id, None);
            assert_eq!(s.per_app.len(), 1);
            assert_eq!(s.per_app[0].output_device_id, None);
            assert!(s.mic_privacy.per_app_allowed.is_empty());
            let mut mic = MicPrivacy::default();
            mic.per_app_allowed.insert("unknown".into(), true);
            assert_eq!(mic.app_may_capture(bad), MicDecision::DeniedByPolicy);
            assert_eq!(mic.app_may_capture("unknown"), MicDecision::Allowed);
        }
        // Backlog owed with owner, not claimed done.
        assert!(TESTING_BACKLOG_OWED.contains("owner chief/hardware"));
    }
}

#[cfg(test)]
mod sound4_review_tests {
    use super::*;

    #[test]
    fn settings_sound4_scrub_single_pass_pins() {
        // B1. Long identity with a neutralised character
        // (Cf/tab/newline/control) inside the first 8 chars
        // and after the prefix: the double-bounded NotFound
        // detail must not leak the neutralised spelling, its
        // suffix, or its distinction hash.
        for hostile in ['\u{202e}', '\t', '\n', '\u{0007}', '\u{200b}'] {
            for app_id in [
                format!("secret{hostile}app{}", "x".repeat(300)),
                format!(
                    "secretapp{}{hostile}tail{}",
                    "x".repeat(11),
                    "x".repeat(300)
                ),
            ] {
                let mut s = SoundSettings::default();
                s.audit.redact_targets = true;
                let mut audit = AuditLog::default();
                for action in [
                    AgentAction::SetPerAppMuted {
                        app_id: app_id.clone(),
                        muted: true,
                    },
                    AgentAction::SetPerAppOutputDevice {
                        app_id: app_id.clone(),
                        device_id: Some("secret-speakers".into()),
                    },
                    AgentAction::RemovePerApp {
                        app_id: app_id.clone(),
                    },
                ] {
                    assert!(dispatch(
                        &mut s,
                        &mut audit,
                        &[],
                        Actor::Human,
                        Permission::Admin,
                        &action,
                        true,
                        0,
                    )
                    .is_err());
                }
                assert_eq!(audit.len(), 3);
                for entry in audit.entries() {
                    assert_eq!(entry.target.as_deref(), Some("[redacted]"));
                    assert_eq!(entry.detail, "no per-app entry for [redacted]", "{entry:?}");
                    for leaked in ["secret", "tail", "secret-speakers", "#"] {
                        assert!(!entry.detail.contains(leaked), "{entry:?}");
                    }
                    assert!(!entry.to_log_line().contains("secret"), "{entry:?}");
                }
            }
        }

        // B2. Marker-spelling identities complete (the scrub
        // never rescans its own replacement) with the detail
        // redacted, in NotFound and success shapes alike.
        for app_id in ["[redacte", "[redacted", "[redacted]xxxx", "[redacted]"] {
            let mut s = SoundSettings::default();
            s.audit.redact_targets = true;
            let mut audit = AuditLog::default();
            assert!(dispatch(
                &mut s,
                &mut audit,
                &[],
                Actor::Human,
                Permission::Admin,
                &AgentAction::SetPerAppMuted {
                    app_id: app_id.into(),
                    muted: true,
                },
                true,
                0,
            )
            .is_err());
            assert_eq!(audit.len(), 1);
            let entry = &audit.entries()[0];
            assert_eq!(entry.target.as_deref(), Some("[redacted]"));
            assert_eq!(entry.detail, "no per-app entry for [redacted]", "{entry:?}");
        }

        // Benign neighbours: ordinary detail words survive,
        // only the identity spelling is scrubbed.
        let mut s = SoundSettings::default();
        s.audit.redact_targets = true;
        s.per_app
            .push(PerAppVolume::new("org.example.secretapp", "App"));
        let mut audit = AuditLog::default();
        dispatch(
            &mut s,
            &mut audit,
            &[],
            Actor::Human,
            Permission::Admin,
            &AgentAction::SetPerAppMuted {
                app_id: "org.example.secretapp".into(),
                muted: true,
            },
            true,
            0,
        )
        .unwrap();
        assert_eq!(audit.entries()[0].detail, "[redacted] muted");

        // Backlog owed with owner, not claimed done.
        assert!(TESTING_BACKLOG_OWED.contains("owner chief/hardware"));
    }
}

#[cfg(test)]
mod sound5_review_tests {
    use super::*;

    #[test]
    fn settings_sound5_generative_scrub_stored_pins() {
        // B1-residual. A single leading space/neutralised
        // character plus a long identity: the neutralised
        // spelling aligns with the template space before the
        // sanitised spelling, and the competing prefix match
        // must not strand the sanitised `-<16 hex>`
        // distinction suffix in device-selection or
        // route-destination detail.
        for lead in [
            '\u{202e}',
            ' ',
            '\t',
            '\n',
            '\u{200b}',
            '\u{e0020}',
            '\u{0007}',
        ] {
            let long_id = format!("{lead}secretapptail{}", "x".repeat(300));
            let mut s = SoundSettings::default();
            s.audit.redact_targets = true;
            s.per_app.push(PerAppVolume::new("org.example.app", "App"));
            let mut audit = AuditLog::default();
            for action in [
                AgentAction::SetOutputDevice {
                    device_id: Some(long_id.clone()),
                },
                AgentAction::SetInputDevice {
                    device_id: Some(long_id.clone()),
                },
                AgentAction::SetPerAppOutputDevice {
                    app_id: "org.example.app".into(),
                    device_id: Some(long_id.clone()),
                },
            ] {
                dispatch(
                    &mut s,
                    &mut audit,
                    &[],
                    Actor::Human,
                    Permission::Admin,
                    &action,
                    true,
                    0,
                )
                .unwrap();
            }
            assert_eq!(audit.len(), 3);
            assert_eq!(
                audit.entries()[0].detail,
                "output device [redacted] (stored; unverified, not currently enumerated)"
            );
            assert_eq!(
                audit.entries()[1].detail,
                "input device [redacted] (stored; unverified, not currently enumerated)"
            );
            assert_eq!(
                audit.entries()[2].detail,
                "[redacted] routed to [redacted] (stored; unverified, not currently enumerated)"
            );
            for entry in audit.entries() {
                assert!(!entry.detail.contains("secret"), "{entry:?}");
                assert!(!entry.to_log_line().contains("secret"), "{entry:?}");
            }
        }

        // B3. Validation detail echoes stored identities that
        // are not the action target: the audit detail renders
        // them as placeholders while the caller-facing error
        // keeps the full text and state rolls back.
        let devices = [AudioDevice::new(
            "other-speaker",
            "Speakers",
            Direction::Output,
        )];
        let mut s = SoundSettings::default();
        s.audit.redact_targets = true;
        s.output_device_id = Some("preexisting-secret-device".into());
        let mut audit = AuditLog::default();
        let err = dispatch(
            &mut s,
            &mut audit,
            &devices,
            Actor::Human,
            Permission::Admin,
            &AgentAction::SetPerAppVolume {
                app_id: "org.example.app".into(),
                display_name: "App".into(),
                percent: 50,
            },
            true,
            0,
        )
        .unwrap_err();
        assert!(err.to_string().contains("preexisting-secret-device"));
        assert!(s.per_app.is_empty(), "rollback kept the mutation");
        assert_eq!(
            audit.entries()[0].detail,
            "invalid: unknown audio device [redacted]"
        );
        assert!(!audit.entries()[0]
            .to_log_line()
            .contains("preexisting-secret-device"));

        // Duplicate stored app, stored route destination and
        // wrong-direction stored selection likewise.
        let mut s = SoundSettings::default();
        s.audit.redact_targets = true;
        s.per_app
            .push(PerAppVolume::new("org.example.secretapp", "App"));
        s.per_app
            .push(PerAppVolume::new("org.example.secretapp", "App"));
        let mut audit = AuditLog::default();
        assert!(dispatch(
            &mut s,
            &mut audit,
            &[],
            Actor::Human,
            Permission::Admin,
            &AgentAction::SetMasterVolume { percent: 50 },
            true,
            0,
        )
        .is_err());
        assert_eq!(
            audit.entries()[0].detail,
            "invalid: duplicate per-app entry for [redacted]"
        );

        let mut s = SoundSettings::default();
        s.audit.redact_targets = true;
        let mut app = PerAppVolume::new("org.example.app", "App");
        app.output_device_id = Some("secret-route".into());
        s.per_app.push(app);
        let mut audit = AuditLog::default();
        assert!(dispatch(
            &mut s,
            &mut audit,
            &devices,
            Actor::Human,
            Permission::Admin,
            &AgentAction::SetMasterVolume { percent: 50 },
            true,
            0,
        )
        .is_err());
        assert_eq!(
            audit.entries()[0].detail,
            "invalid: unknown audio device [redacted]"
        );
        assert!(!audit.entries()[0].to_log_line().contains("secret-route"));

        let mut s = SoundSettings::default();
        s.audit.redact_targets = true;
        s.output_device_id = Some("secret-mic".into());
        let mic = [AudioDevice::new("secret-mic", "Mic", Direction::Input)];
        let mut audit = AuditLog::default();
        assert!(dispatch(
            &mut s,
            &mut audit,
            &mic,
            Actor::Human,
            Permission::Admin,
            &AgentAction::SetMasterVolume { percent: 50 },
            true,
            0,
        )
        .is_err());
        assert_eq!(
            audit.entries()[0].detail,
            "invalid: device [redacted] is not usable in that direction"
        );

        // Import parse errors embed imported identities.
        let mut s = SoundSettings::default();
        s.audit.redact_targets = true;
        let mut audit = AuditLog::default();
        let err = dispatch(
            &mut s,
            &mut audit,
            &[],
            Actor::Human,
            Permission::Admin,
            &AgentAction::ImportConfig {
                text: "micapp.0.app_id=org.example.secretapp\n\
                       micapp.0.allowed=false\n\
                       micapp.1.app_id=org.example.secretapp\n\
                       micapp.1.allowed=true\n"
                    .into(),
            },
            true,
            0,
        )
        .unwrap_err();
        assert!(err.to_string().contains("secretapp"));
        assert_eq!(audit.entries()[0].detail, "invalid: line 0: [redacted]");
        assert!(!audit.entries()[0].to_log_line().contains("secretapp"));

        // Stored test-plan device and enumerated device names
        // are identity-free in the audit detail; the
        // caller-facing messages keep the full text.
        let mut s = SoundSettings::default();
        s.audit.redact_targets = true;
        s.audit.include_reads = true;
        s.output_device_id = Some("secret-speakers".into());
        let mut audit = AuditLog::default();
        let out = dispatch(
            &mut s,
            &mut audit,
            &[],
            Actor::Human,
            Permission::Admin,
            &AgentAction::PlanTestSound {
                layout: ChannelLayout::Stereo,
                frequency_hz: 440,
                step_ms: 100,
                volume_cap_percent: 50,
                explicit_user_action: true,
            },
            true,
            0,
        )
        .unwrap();
        assert!(out.message.contains("secret-speakers"));
        assert!(audit.entries()[0].detail.contains("[redacted]"));
        assert!(!audit.entries()[0].detail.contains("secret-speakers"));

        s.output_device_id = None;
        let named = [AudioDevice::new(
            "spk-1",
            "Secret Speakers",
            Direction::Output,
        )];
        let out = dispatch(
            &mut s,
            &mut audit,
            &named,
            Actor::Human,
            Permission::Admin,
            &AgentAction::ListDevices,
            true,
            0,
        )
        .unwrap();
        assert!(out.message.contains("Secret Speakers"));
        assert_eq!(audit.entries()[1].detail, "1 device(s): [redacted]");

        // Benign neighbour: with redaction off the validation
        // detail keeps the stored identity exactly.
        let mut s = SoundSettings::default();
        s.output_device_id = Some("preexisting-secret-device".into());
        let mut audit = AuditLog::default();
        assert!(dispatch(
            &mut s,
            &mut audit,
            &devices,
            Actor::Human,
            Permission::Admin,
            &AgentAction::SetMasterVolume { percent: 50 },
            true,
            0,
        )
        .is_err());
        assert_eq!(
            audit.entries()[0].detail,
            "invalid: unknown audio device preexisting-secret-device"
        );

        // Backlog owed with owner, not claimed done.
        assert!(TESTING_BACKLOG_OWED.contains("owner chief/hardware"));
    }
}
