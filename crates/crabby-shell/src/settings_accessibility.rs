//! Accessibility settings model for Crabby Shell (pure `std`, no deps).
//!
//! This is a *model*, not a backend: it describes what the user asked
//! for across vision, hearing, mobility, and agent access, validates
//! a hand-edited / imported configuration as a whole (collecting every
//! problem instead of failing on the first), and provides the WCAG 2.x
//! contrast maths the settings UI needs to refuse illegible custom
//! colour pairs before they are applied. Applying these settings
//! (compositor magnifier, speech synthesis, input filtering, caption
//! rendering) belongs to the platform layer; nothing here touches the
//! OS, the filesystem, or the clock — callers pass `now_unix` in.
//!
//! Honesty rule, mirroring `settings.rs`: a field existing here does
//! not claim a backend applies it yet. Rows carry a [`Capability`]
//! saying whether a value is host-applied, shell-applied, or stored
//! only, and transitions report the backend still owed instead of
//! claiming the system changed.
//!
//! Security invariants for agent access (an AI/agent acting through
//! accessibility APIs on the user's behalf):
//! * Agent access is off by default and requires the audit log.
//!   An `Allow` the audit config would not log is never granted:
//!   it downgrades to `Ask`, so nothing runs silently unlogged.
//! * High/critical-risk actions can never be silently `Allow`ed; they
//!   are capped at `Ask` even if a stale config says otherwise.
//! * An agent can never change its own permissions: that action is
//!   always denied to agents and a grant for it is a config error.
//! * Screen text / dictation content is redacted from audit entries
//!   by default, and allowing an agent to read it requires redaction.
//!
//! Testing backlog owed: real-hardware / real-OS accessibility
//! smoke (screen reader, magnifier, captions, sticky/filter/mouse
//! keys, voice control) on Windows/macOS/Linux, owner
//! chief/hardware; see [`TESTING_BACKLOG_OWED`]. Offline model
//! tests only here; no host claim is made.

use std::fmt;

// ---------------------------------------------------------------------
// WCAG contrast helper
// ---------------------------------------------------------------------

/// An sRGB colour. The only colour type the model needs; themes in
/// `crates/ui` have their own, and conversion is three field copies.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub struct Rgb {
    pub r: u8,
    pub g: u8,
    pub b: u8,
}

impl Rgb {
    pub const BLACK: Rgb = Rgb { r: 0, g: 0, b: 0 };
    pub const WHITE: Rgb = Rgb {
        r: 255,
        g: 255,
        b: 255,
    };

    pub const fn new(r: u8, g: u8, b: u8) -> Self {
        Self { r, g, b }
    }

    /// Parse `#rgb`, `rgb`, `#rrggbb`, or `rrggbb` (case-insensitive).
    pub fn parse_hex(text: &str) -> Option<Rgb> {
        // Length judged before trimming so a padding flood is
        // refused from the byte length, not scanned.
        if text.len() > 7 + 128 {
            return None;
        }
        let t = text.trim();
        let hex = t.strip_prefix('#').unwrap_or(t);
        let digit = |c: u8| -> Option<u8> {
            match c {
                b'0'..=b'9' => Some(c - b'0'),
                b'a'..=b'f' => Some(c - b'a' + 10),
                b'A'..=b'F' => Some(c - b'A' + 10),
                _ => None,
            }
        };
        let bytes = hex.as_bytes();
        match bytes.len() {
            3 => Some(Rgb::new(
                digit(bytes[0])? * 17,
                digit(bytes[1])? * 17,
                digit(bytes[2])? * 17,
            )),
            6 => {
                let pair = |i: usize| Some(digit(bytes[i])? * 16 + digit(bytes[i + 1])?);
                Some(Rgb::new(pair(0)?, pair(2)?, pair(4)?))
            }
            _ => None,
        }
    }

    pub fn to_hex(self) -> String {
        format!("#{:02x}{:02x}{:02x}", self.r, self.g, self.b)
    }

    /// WCAG 2.x relative luminance in `0.0..=1.0`:
    /// linearise each sRGB channel, then weight 0.2126/0.7152/0.0722.
    pub fn relative_luminance(self) -> f32 {
        fn linear(channel: u8) -> f32 {
            let c = channel as f32 / 255.0;
            if c <= 0.04045 {
                c / 12.92
            } else {
                ((c + 0.055) / 1.055).powf(2.4)
            }
        }
        0.2126 * linear(self.r) + 0.7152 * linear(self.g) + 0.0722 * linear(self.b)
    }

    /// WCAG contrast ratio in `1.0..=21.0`. Symmetric in its operands.
    pub fn contrast_ratio(self, other: Rgb) -> f32 {
        let (a, b) = (self.relative_luminance(), other.relative_luminance());
        let (lighter, darker) = if a >= b { (a, b) } else { (b, a) };
        (lighter + 0.05) / (darker + 0.05)
    }

    pub fn meets(self, other: Rgb, level: WcagLevel, usage: TextUsage) -> bool {
        self.contrast_ratio(other) >= level.minimum_ratio(usage)
    }
}

impl fmt::Display for Rgb {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum WcagLevel {
    Aa,
    Aaa,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TextUsage {
    /// Body text.
    Normal,
    /// At least 18pt, or 14pt bold (see [`is_large_text`]).
    Large,
    /// Focus rings, control boundaries, icons (WCAG 1.4.11, AA only;
    /// AAA defines no stricter non-text ratio, so it reuses 3:1).
    NonText,
}

impl WcagLevel {
    pub fn minimum_ratio(self, usage: TextUsage) -> f32 {
        match (self, usage) {
            (WcagLevel::Aa, TextUsage::Normal) => 4.5,
            (WcagLevel::Aa, TextUsage::Large) => 3.0,
            (WcagLevel::Aa, TextUsage::NonText) => 3.0,
            (WcagLevel::Aaa, TextUsage::Normal) => 7.0,
            (WcagLevel::Aaa, TextUsage::Large) => 4.5,
            (WcagLevel::Aaa, TextUsage::NonText) => 3.0,
        }
    }
}

/// WCAG "large scale" text: 18pt regular or 14pt bold and up.
pub fn is_large_text(size_pt: f32, bold: bool) -> bool {
    size_pt >= 18.0 || (bold && size_pt >= 14.0)
}

/// Highest conformance a foreground/background pair reaches for a
/// usage, or `None` if it does not even clear AA.
pub fn contrast_rating(foreground: Rgb, background: Rgb, usage: TextUsage) -> Option<WcagLevel> {
    let ratio = foreground.contrast_ratio(background);
    if ratio >= WcagLevel::Aaa.minimum_ratio(usage) {
        Some(WcagLevel::Aaa)
    } else if ratio >= WcagLevel::Aa.minimum_ratio(usage) {
        Some(WcagLevel::Aa)
    } else {
        None
    }
}

// ---------------------------------------------------------------------
// Validation plumbing
// ---------------------------------------------------------------------

/// One configuration problem. `field` is the dotted config path the
/// integrator should highlight; `code` is stable for tests/i18n keys.
#[derive(Clone, PartialEq, Eq)]
pub struct ValidationError {
    pub field: &'static str,
    pub code: &'static str,
    pub message: String,
}

impl fmt::Display for ValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.field, self.message)
    }
}

impl std::error::Error for ValidationError {}

/// A configuration that is legal but probably not what the user meant
/// (feedback loops, double inversion, ...). Warnings never block save.
pub type ValidationWarning = ValidationError;

/// Hostile-input caps. Config text, grant lists, and echoed strings
/// are attacker-controlled on import paths, so every collection and
/// every error report is bounded before it is built.
pub const MAX_CONFIG_BYTES: usize = 64 * 1024;
pub const MAX_CONFIG_LINES: usize = 1024;
pub const MAX_CONFIG_LINE_BYTES: usize = 1024;
pub const MAX_VALIDATION_ERRORS: usize = 64;
/// One grant per agent action at most; duplicates are invalid anyway.
pub const MAX_GRANTS: usize = AgentAction::ALL.len();
pub const MAX_VOICE_ID_CHARS: usize = 64;
pub const MAX_WAKE_PHRASE_CHARS: usize = 64;
pub const MAX_LANGUAGE_TAG_BYTES: usize = 35;
pub const MAX_AUDIT_DETAIL_CHARS: usize = 160;

/// Owed verification, named in every bundle report: real-hardware
/// accessibility smoke on Windows/macOS/Linux (screen reader,
/// magnifier, captions, sticky/filter/mouse keys, voice control,
/// visual/flash alerts). Owner: chief/hardware. Not claimed done.
pub const TESTING_BACKLOG_OWED: &str =
    "real-hardware accessibility smoke on Windows/macOS/Linux; owner chief/hardware";

/// Bound a hostile string before echoing it in an error, summary, or
/// audit detail: at most 32 chars verbatim, plus its true length so
/// distinct inputs stay distinguishable without unbounded output.
pub fn bounded_echo(text: &str) -> String {
    // Judged from a bounded prefix only: whether a 33rd char
    // exists, never a whole-flood char count. The byte length
    // is O(1) and keeps distinct floods distinguishable.
    let mut chars = text.chars();
    let mut head = String::new();
    for c in chars.by_ref().take(32) {
        if c.is_control() || is_invisible_char(c) {
            head.push_str(&format!("\\u{{{:04x}}}", c as u32));
        } else {
            head.push(c);
        }
    }
    if chars.next().is_none() {
        head
    } else {
        format!("{head}...(>32 chars, {} bytes)", text.len())
    }
}

/// Char count for a label, judged only to `cap + 1` so a flood
/// string is never scanned to its end for a summary/debug line.
fn bounded_char_count(text: &str, cap: usize) -> String {
    let n = text.chars().take(cap + 1).count();
    if n > cap {
        format!(">{cap}")
    } else {
        n.to_string()
    }
}

/// Unicode general category Cf (format) characters, by range: bidi
/// controls/isolates, zero-width joiners/spaces, word joiner, soft
/// hyphen, tag characters, and the script-specific format marks.
/// These are invisible or reorder surrounding text, so they have no
/// place in a voice id or wake phrase that is stored, displayed, and
/// audited. Category ranges, not a spelling list.
pub fn is_format_char(c: char) -> bool {
    matches!(c,
        '\u{00ad}'
        | '\u{0600}'..='\u{0605}'
        | '\u{061c}'
        | '\u{06dd}'
        | '\u{070f}'
        | '\u{0890}'..='\u{0891}'
        | '\u{08e2}'
        | '\u{180e}'
        | '\u{200b}'..='\u{200f}'
        | '\u{202a}'..='\u{202e}'
        | '\u{2060}'..='\u{2064}'
        | '\u{2066}'..='\u{206f}'
        | '\u{feff}'
        | '\u{fff9}'..='\u{fffb}'
        | '\u{110bd}'
        | '\u{110cd}'
        | '\u{13430}'..='\u{1343f}'
        | '\u{1bca0}'..='\u{1bca3}'
        | '\u{1d173}'..='\u{1d182}'
        | '\u{e0001}'
        | '\u{e0020}'..='\u{e007f}'
    )
}

/// The whole invisible / default-ignorable class, judged alike
/// wherever it sits: Cf format/bidi characters, variation
/// selectors, tag characters, Hangul and other alphanumeric
/// fillers (U+115F, U+1160, U+3164, U+FFA0), Braille blank,
/// Khmer inherent aq/aa, combining grapheme joiner, the
/// unassigned Specials U+FFF0..=U+FFF8, the whole
/// U+E0000..=U+E0FFF tag/variation block including unassigned
/// ranges, and the Zl/Zp separators. Several of these are
/// alphanumeric, so an alphanumeric check alone would treat an
/// invisible-only voice id or wake phrase as a real identity.
pub fn is_invisible_char(c: char) -> bool {
    is_format_char(c)
        || matches!(c,
            '\u{034f}'
            | '\u{115f}'..='\u{1160}'
            | '\u{17b4}'..='\u{17b5}'
            | '\u{180b}'..='\u{180d}'
            | '\u{2028}'..='\u{2029}'
            | '\u{2065}'
            | '\u{2800}'
            | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}'
            | '\u{ffa0}'
            | '\u{fff0}'..='\u{fff8}'
            | '\u{e0000}'..='\u{e0fff}'
        )
}

/// Characters that must never appear in stored single-line text
/// fields (voice id, wake phrase): Cc controls and the whole
/// invisible/default-ignorable class above.
fn has_forbidden_text_char(text: &str) -> bool {
    text.chars().any(|c| c.is_control() || is_invisible_char(c))
}

/// A stored identity/phrase is real only if some visible
/// alphanumeric material remains: punctuation-only,
/// whitespace-only, combining-only, and invisible-only spellings
/// are not a voice or a spoken wake phrase. Benign combining
/// accents on a base letter stand exact.
fn has_visible_alphanumeric(text: &str) -> bool {
    text.chars()
        .any(|c| c.is_alphanumeric() && !is_invisible_char(c))
}

/// Char count judged only up to `cap + 1`: validity never needs
/// to scan a hostile flood to its end.
fn char_count_over(text: &str, cap: usize) -> bool {
    text.chars().take(cap + 1).count() > cap
}

/// Bounded ASCII-lowercase for enum parsing: the trimmed length
/// is judged before any allocation, so a flood value is refused
/// without being copied.
fn bounded_lower(text: &str, max_len: usize) -> Option<String> {
    // Total length judged before trimming: a whitespace flood
    // either side of a valid spelling is refused from the O(1)
    // byte length, never scanned end to end. Ordinary padding
    // (up to 64 bytes a side) still parses exact.
    if text.len() > max_len + 128 {
        return None;
    }
    let t = text.trim();
    if t.len() > max_len {
        return None;
    }
    Some(t.to_ascii_lowercase())
}

/// Bound a string for `Debug` output the same way summaries bound
/// it, so a forged struct cannot produce unbounded log output.
fn debug_bounded(text: &str) -> String {
    bounded_echo(text)
}

/// Whether a stored identity/phrase is invalid, judged from a
/// bounded prefix: over-cap is refused before any forbidden /
/// padding / visible-material scan, so a flood identity costs
/// cap+1 chars of work however long it is.
fn identity_invalid(text: &str, cap: usize) -> bool {
    if char_count_over(text, cap) {
        return true;
    }
    // At most `cap` chars remain; scanning them is bounded.
    has_forbidden_text_char(text)
        || (!text.is_empty() && (text.trim() != text || !has_visible_alphanumeric(text)))
}

/// Whether a required identity is missing, without trimming a
/// flood: an over-cap spelling is invalid (reported as such),
/// not additionally scanned for whitespace-only material.
fn identity_missing(text: &str, cap: usize) -> bool {
    text.is_empty() || (!char_count_over(text, cap) && text.trim().is_empty())
}

/// Repair a stored identity/phrase from a bounded raw prefix:
/// control/invisible material is dropped, at most `cap` chars
/// are kept, and a result with no visible alphanumeric
/// material (punctuation/combining/invisible-only, or material
/// buried past the bounded prefix behind a flood) repairs to
/// empty rather than surviving as a spelling validate()
/// refuses. Benign combining-accent and internal-space twins
/// stand exact.
fn repair_identity(text: &str, cap: usize) -> String {
    let mut out = String::new();
    let mut kept = 0usize;
    for c in text.chars().take(cap * 4) {
        if c.is_control() || is_invisible_char(c) {
            continue;
        }
        out.push(c);
        kept += 1;
        if kept >= cap {
            break;
        }
    }
    let out = out.trim().to_string();
    if has_visible_alphanumeric(&out) {
        out
    } else {
        String::new()
    }
}

/// Repair a language tag without trimming/cloning a flood:
/// total length judged first, ordinary padding still repairs.
fn repair_language(text: &str) -> String {
    if text.len() > MAX_LANGUAGE_TAG_BYTES + 128 {
        return "en".into();
    }
    let t = text.trim();
    if is_language_tag(t) {
        t.to_string()
    } else {
        "en".into()
    }
}

fn err(
    errors: &mut Vec<ValidationError>,
    field: &'static str,
    code: &'static str,
    message: String,
) {
    if errors.len() >= MAX_VALIDATION_ERRORS {
        return;
    }
    errors.push(ValidationError {
        field,
        code,
        message,
    });
}

fn check_range(
    errors: &mut Vec<ValidationError>,
    field: &'static str,
    value: i64,
    min: i64,
    max: i64,
) {
    if value < min || value > max {
        err(
            errors,
            field,
            "out_of_range",
            format!("must be between {min} and {max}, got {value}"),
        );
    }
}

/// Validate a raw numeric field against its validated type: range
/// AND step grid, exactly as config parse enforces. Without this,
/// `validate()` accepted off-step values that `serialize()` then
/// wrote and strict `parse()` refused, so the model's own config
/// was not always reparseable.
fn check_validated(
    errors: &mut Vec<ValidationError>,
    field: &'static str,
    value: i64,
    valid: bool,
    min: i64,
    max: i64,
    step: i64,
) {
    if !valid {
        err(
            errors,
            field,
            if value < min || value > max {
                "out_of_range"
            } else {
                "invalid_step"
            },
            format!("must be between {min} and {max} in steps of {step}, got {value}"),
        );
    }
}

/// Loose BCP-47 shape check: 2-3 letter primary subtag, then optional
/// `-` separated alphanumeric subtags of 2-8 chars (`en`, `en-US`,
/// `zh-Hant-TW`). Full registry validation is out of scope for std.
fn is_language_tag(tag: &str) -> bool {
    if tag.len() > MAX_LANGUAGE_TAG_BYTES {
        return false;
    }
    let mut parts = tag.split('-');
    let Some(primary) = parts.next() else {
        return false;
    };
    if !(2..=3).contains(&primary.len()) || !primary.bytes().all(|b| b.is_ascii_alphabetic()) {
        return false;
    }
    parts.all(|p| (2..=8).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_alphanumeric()))
}

fn check_language(errors: &mut Vec<ValidationError>, field: &'static str, tag: &str) {
    if !is_language_tag(tag) {
        err(
            errors,
            field,
            "invalid_language",
            format!(
                "language tag ({} bytes) is not a tag like \"en\" or \"en-US\"",
                tag.len()
            ),
        );
    }
}

fn check_contrast(
    errors: &mut Vec<ValidationError>,
    field: &'static str,
    foreground: Rgb,
    background: Rgb,
    minimum: f32,
    what: &str,
) {
    let ratio = foreground.contrast_ratio(background);
    if ratio < minimum {
        err(
            errors,
            field,
            "insufficient_contrast",
            format!(
                "{what} {foreground} on {background} is {ratio:.2}:1, below the {minimum:.1}:1 minimum"
            ),
        );
    }
}

// ---------------------------------------------------------------------
// Vision: contrast, text size, magnifier, narrator, colour filters
// ---------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum ContrastMode {
    #[default]
    Off,
    /// Built-in high-contrast palette; custom colours are ignored.
    High,
    /// User-picked foreground/background/link colours (validated).
    Custom,
}

impl ContrastMode {
    pub fn as_str(self) -> &'static str {
        match self {
            ContrastMode::Off => "off",
            ContrastMode::High => "high",
            ContrastMode::Custom => "custom",
        }
    }
    pub fn parse(text: &str) -> Option<Self> {
        match bounded_lower(text, 6).as_deref() {
            Some("off") => Some(Self::Off),
            Some("high") => Some(Self::High),
            Some("custom") => Some(Self::Custom),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum MagnifierMode {
    #[default]
    FullScreen,
    Lens,
    Docked,
}

impl MagnifierMode {
    pub fn as_str(self) -> &'static str {
        match self {
            MagnifierMode::FullScreen => "full_screen",
            MagnifierMode::Lens => "lens",
            MagnifierMode::Docked => "docked",
        }
    }
    pub fn parse(text: &str) -> Option<Self> {
        match bounded_lower(text, 11).as_deref() {
            Some("full_screen" | "fullscreen") => Some(Self::FullScreen),
            Some("lens") => Some(Self::Lens),
            Some("docked") => Some(Self::Docked),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct MagnifierSettings {
    pub enabled: bool,
    /// 100 (=1x, no magnification) to 1600 (=16x), in 25-point steps.
    pub zoom_pct: u16,
    pub mode: MagnifierMode,
    /// Lens/docked viewport size as a percentage of the screen.
    pub lens_width_pct: u8,
    pub lens_height_pct: u8,
    pub follow_keyboard_focus: bool,
    pub follow_text_caret: bool,
    pub follow_mouse: bool,
    /// Smooth (bilinear) scaling instead of nearest-neighbour pixels.
    pub smooth_edges: bool,
}

impl Default for MagnifierSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            zoom_pct: 200,
            mode: MagnifierMode::FullScreen,
            lens_width_pct: 40,
            lens_height_pct: 30,
            follow_keyboard_focus: true,
            follow_text_caret: true,
            follow_mouse: true,
            smooth_edges: true,
        }
    }
}

impl MagnifierSettings {
    pub fn zoom_factor(&self) -> f32 {
        self.zoom_pct as f32 / 100.0
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum NarratorVerbosity {
    Low,
    #[default]
    Normal,
    High,
}

impl NarratorVerbosity {
    pub fn as_str(self) -> &'static str {
        match self {
            NarratorVerbosity::Low => "low",
            NarratorVerbosity::Normal => "normal",
            NarratorVerbosity::High => "high",
        }
    }
    pub fn parse(text: &str) -> Option<Self> {
        match bounded_lower(text, 6).as_deref() {
            Some("low") => Some(Self::Low),
            Some("normal") => Some(Self::Normal),
            Some("high") => Some(Self::High),
            _ => None,
        }
    }
}

/// Screen-reader ("narrator") preferences. The speech engine and the
/// AT-SPI/UIA bridges live elsewhere; this is only the user config.
#[derive(Clone, PartialEq, Eq)]
pub struct NarratorSettings {
    pub enabled: bool,
    pub start_at_sign_in: bool,
    /// Engine voice identifier; must be non-empty when enabled.
    pub voice_id: String,
    pub rate_wpm: u16,
    pub pitch_pct: u16,
    pub volume_pct: u8,
    pub verbosity: NarratorVerbosity,
    pub announce_punctuation: bool,
    pub read_hovered_text: bool,
    pub highlight_caret: bool,
}

impl Default for NarratorSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            start_at_sign_in: false,
            voice_id: "default".into(),
            rate_wpm: 180,
            pitch_pct: 100,
            volume_pct: 80,
            verbosity: NarratorVerbosity::Normal,
            announce_punctuation: false,
            read_hovered_text: false,
            highlight_caret: true,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum ColorFilterKind {
    #[default]
    Grayscale,
    Inverted,
    Protanopia,
    Deuteranopia,
    Tritanopia,
    Achromatopsia,
}

impl ColorFilterKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ColorFilterKind::Grayscale => "grayscale",
            ColorFilterKind::Inverted => "inverted",
            ColorFilterKind::Protanopia => "protanopia",
            ColorFilterKind::Deuteranopia => "deuteranopia",
            ColorFilterKind::Tritanopia => "tritanopia",
            ColorFilterKind::Achromatopsia => "achromatopsia",
        }
    }
    pub fn parse(text: &str) -> Option<Self> {
        match bounded_lower(text, 14).as_deref() {
            Some("grayscale" | "greyscale") => Some(Self::Grayscale),
            Some("inverted" | "invert") => Some(Self::Inverted),
            Some("protanopia") => Some(Self::Protanopia),
            Some("deuteranopia") => Some(Self::Deuteranopia),
            Some("tritanopia") => Some(Self::Tritanopia),
            Some("achromatopsia") => Some(Self::Achromatopsia),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ColorFilterSettings {
    pub enabled: bool,
    pub kind: ColorFilterKind,
    /// Blend strength; an enabled filter at 0% would be a silent no-op.
    pub intensity_pct: u8,
}

impl Default for ColorFilterSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            kind: ColorFilterKind::Grayscale,
            intensity_pct: 100,
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct VisionSettings {
    pub contrast_mode: ContrastMode,
    pub custom_foreground: Rgb,
    pub custom_background: Rgb,
    pub custom_link: Rgb,
    /// 80..=225 in 5-point steps (100 = system default size).
    pub text_scale_pct: u16,
    pub bold_text: bool,
    /// Line/letter spacing scale, 100..=200.
    pub text_spacing_pct: u16,
    pub cursor_size_px: u16,
    /// Keyboard focus ring thickness, 1..=8 px.
    pub focus_indicator_px: u8,
    pub reduce_motion: bool,
    pub reduce_transparency: bool,
    pub magnifier: MagnifierSettings,
    pub narrator: NarratorSettings,
    pub color_filter: ColorFilterSettings,
}

impl Default for VisionSettings {
    fn default() -> Self {
        Self {
            contrast_mode: ContrastMode::Off,
            custom_foreground: Rgb::BLACK,
            custom_background: Rgb::WHITE,
            // ~8.6:1 on white: custom defaults must pass their own rules.
            custom_link: Rgb::new(0x06, 0x45, 0xad),
            text_scale_pct: 100,
            bold_text: false,
            text_spacing_pct: 100,
            cursor_size_px: 24,
            focus_indicator_px: 2,
            reduce_motion: false,
            reduce_transparency: false,
            magnifier: MagnifierSettings::default(),
            narrator: NarratorSettings::default(),
            color_filter: ColorFilterSettings::default(),
        }
    }
}

// ---------------------------------------------------------------------
// Hearing: captions, mono audio, visual alerts
// ---------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum CaptionPosition {
    Top,
    #[default]
    Bottom,
}

impl CaptionPosition {
    pub fn as_str(self) -> &'static str {
        match self {
            CaptionPosition::Top => "top",
            CaptionPosition::Bottom => "bottom",
        }
    }
    pub fn parse(text: &str) -> Option<Self> {
        match bounded_lower(text, 6).as_deref() {
            Some("top") => Some(Self::Top),
            Some("bottom") => Some(Self::Bottom),
            _ => None,
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct CaptionSettings {
    pub enabled: bool,
    /// Generate captions for audio that ships without them.
    pub live_captions: bool,
    pub language: String,
    pub font_scale_pct: u16,
    pub foreground: Rgb,
    pub background: Rgb,
    pub background_opacity_pct: u8,
    pub position: CaptionPosition,
    pub show_speaker_labels: bool,
    pub filter_profanity: bool,
}

impl Default for CaptionSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            live_captions: false,
            language: "en".into(),
            font_scale_pct: 100,
            foreground: Rgb::WHITE,
            background: Rgb::BLACK,
            background_opacity_pct: 85,
            position: CaptionPosition::Bottom,
            show_speaker_labels: true,
            filter_profanity: false,
        }
    }
}

#[derive(Clone, PartialEq, Eq, Default)]
pub struct HearingSettings {
    pub captions: CaptionSettings,
    /// Down-mix stereo to mono so nothing is lost on one side.
    pub mono_audio: bool,
    /// -100 (full left) ..= 100 (full right). Meaningless under mono.
    pub audio_balance_pct: i16,
    /// Show a banner/icon for sounds (alerts, notifications).
    pub visual_alerts: bool,
    /// Also flash the screen border. Off by default: photosensitivity.
    pub flash_for_alerts: bool,
}

// ---------------------------------------------------------------------
// Mobility: sticky/filter/mouse keys, voice control, dwell click
// ---------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct StickyKeysSettings {
    pub enabled: bool,
    /// Double-press a modifier to lock it until pressed again.
    pub lock_modifier_on_double_press: bool,
    pub beep_on_modifier: bool,
    /// Five Shift presses toggles sticky keys (the classic shortcut).
    pub shortcut_enabled: bool,
}

impl Default for StickyKeysSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            lock_modifier_on_double_press: true,
            beep_on_modifier: false,
            shortcut_enabled: true,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct FilterKeysSettings {
    pub enabled: bool,
    /// Hold a key this long before it registers (slow keys); 0 = off.
    pub slow_keys_delay_ms: u32,
    /// Ignore a repeat of the same key within this window; 0 = off.
    pub bounce_keys_delay_ms: u32,
    /// Delay before a held key starts repeating; 0 = system default.
    pub repeat_delay_ms: u32,
    /// Repeats per second once repeating; 0 = no auto-repeat.
    pub repeat_rate_per_sec: u16,
}

impl Default for FilterKeysSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            slow_keys_delay_ms: 0,
            bounce_keys_delay_ms: 0,
            repeat_delay_ms: 0,
            repeat_rate_per_sec: 0,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct MouseKeysSettings {
    pub enabled: bool,
    pub max_speed_px_per_sec: u32,
    /// Time to accelerate from rest to max speed.
    pub acceleration_ms: u32,
    /// Hold Ctrl to speed up / Shift to slow down while moving.
    pub ctrl_shift_adjusts_speed: bool,
}

impl Default for MouseKeysSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            max_speed_px_per_sec: 600,
            acceleration_ms: 1000,
            ctrl_shift_adjusts_speed: true,
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct VoiceControlSettings {
    pub enabled: bool,
    pub language: String,
    pub require_wake_phrase: bool,
    pub wake_phrase: String,
    /// Permit spoken commands that delete/send/shut down at all.
    pub allow_destructive_commands: bool,
    /// ...and require a spoken/visual confirmation for each one.
    pub confirm_destructive_commands: bool,
    pub show_command_overlay: bool,
}

impl VoiceControlSettings {
    /// Destructive commands are live only while voice control is
    /// on. A pre-armed `allow_destructive_commands` flag with the
    /// feature off is inert; switching the feature on is the
    /// transition that arms them, so gates judge this combined
    /// state, not the flag alone.
    fn destructive_commands_live(&self) -> bool {
        self.enabled && self.allow_destructive_commands
    }
}

impl Default for VoiceControlSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            language: "en".into(),
            require_wake_phrase: false,
            wake_phrase: String::new(),
            allow_destructive_commands: false,
            confirm_destructive_commands: true,
            show_command_overlay: true,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct DwellClickSettings {
    pub enabled: bool,
    /// Hover this long over a target to click it.
    pub dwell_time_ms: u32,
    /// Pointer may drift this far during the dwell without resetting.
    pub movement_tolerance_px: u16,
}

impl Default for DwellClickSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            dwell_time_ms: 1000,
            movement_tolerance_px: 8,
        }
    }
}

#[derive(Clone, PartialEq, Eq, Default)]
pub struct MobilitySettings {
    pub sticky_keys: StickyKeysSettings,
    pub filter_keys: FilterKeysSettings,
    pub mouse_keys: MouseKeysSettings,
    pub voice_control: VoiceControlSettings,
    pub on_screen_keyboard: bool,
    pub dwell_click: DwellClickSettings,
}

// ---------------------------------------------------------------------
// Agent access: actions, permissions, audit
// ---------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug, PartialOrd, Ord)]
pub enum RiskLevel {
    Low,
    Medium,
    High,
    Critical,
}

/// Things an agent may ask to do through accessibility APIs.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum AgentAction {
    ReadAccessibilityTree,
    ReadScreenText,
    AnnounceMessage,
    ChangeAccessibilitySetting,
    ToggleNarrator,
    ToggleMagnifier,
    ControlPointer,
    SendKeyboardInput,
    DictateText,
    RunVoiceCommand,
    ExportAuditLog,
    /// Never grantable to an agent (see module invariants).
    ChangeAgentPermissions,
}

impl AgentAction {
    pub const ALL: [AgentAction; 12] = [
        AgentAction::ReadAccessibilityTree,
        AgentAction::ReadScreenText,
        AgentAction::AnnounceMessage,
        AgentAction::ChangeAccessibilitySetting,
        AgentAction::ToggleNarrator,
        AgentAction::ToggleMagnifier,
        AgentAction::ControlPointer,
        AgentAction::SendKeyboardInput,
        AgentAction::DictateText,
        AgentAction::RunVoiceCommand,
        AgentAction::ExportAuditLog,
        AgentAction::ChangeAgentPermissions,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            AgentAction::ReadAccessibilityTree => "read_accessibility_tree",
            AgentAction::ReadScreenText => "read_screen_text",
            AgentAction::AnnounceMessage => "announce_message",
            AgentAction::ChangeAccessibilitySetting => "change_accessibility_setting",
            AgentAction::ToggleNarrator => "toggle_narrator",
            AgentAction::ToggleMagnifier => "toggle_magnifier",
            AgentAction::ControlPointer => "control_pointer",
            AgentAction::SendKeyboardInput => "send_keyboard_input",
            AgentAction::DictateText => "dictate_text",
            AgentAction::RunVoiceCommand => "run_voice_command",
            AgentAction::ExportAuditLog => "export_audit_log",
            AgentAction::ChangeAgentPermissions => "change_agent_permissions",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        let text = bounded_lower(text, 32)?;
        Self::ALL.iter().copied().find(|a| a.as_str() == text)
    }

    pub fn risk(self) -> RiskLevel {
        match self {
            AgentAction::ReadAccessibilityTree | AgentAction::AnnounceMessage => RiskLevel::Low,
            AgentAction::ReadScreenText
            | AgentAction::ChangeAccessibilitySetting
            | AgentAction::ToggleNarrator
            | AgentAction::ToggleMagnifier
            | AgentAction::DictateText => RiskLevel::Medium,
            AgentAction::ControlPointer
            | AgentAction::SendKeyboardInput
            | AgentAction::RunVoiceCommand
            | AgentAction::ExportAuditLog => RiskLevel::High,
            AgentAction::ChangeAgentPermissions => RiskLevel::Critical,
        }
    }

    /// Carries user content (screen text, dictation) that must not
    /// land in audit logs or leave the device unredacted.
    pub fn is_sensitive_content(self) -> bool {
        matches!(self, AgentAction::ReadScreenText | AgentAction::DictateText)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Permission {
    Deny,
    #[default]
    Ask,
    Allow,
}

impl Permission {
    pub fn as_str(self) -> &'static str {
        match self {
            Permission::Deny => "deny",
            Permission::Ask => "ask",
            Permission::Allow => "allow",
        }
    }
    pub fn parse(text: &str) -> Option<Self> {
        match bounded_lower(text, 5).as_deref() {
            Some("deny") => Some(Self::Deny),
            Some("ask") => Some(Self::Ask),
            Some("allow") => Some(Self::Allow),
            _ => None,
        }
    }
    /// Higher = more restrictive. Used to resolve duplicate grants in
    /// favour of safety during [`AccessibilitySettings::normalized`].
    fn restrictiveness(self) -> u8 {
        match self {
            Permission::Allow => 0,
            Permission::Ask => 1,
            Permission::Deny => 2,
        }
    }
    fn most_restrictive(self, other: Permission) -> Permission {
        if self.restrictiveness() >= other.restrictiveness() {
            self
        } else {
            other
        }
    }
}

/// The most permissive decision an action may ever receive from a
/// stored grant/default, regardless of what a config file claims.
/// The user can still approve a single high-risk action at an `Ask`
/// prompt; they just cannot pre-approve it silently forever.
pub fn permission_cap(action: AgentAction) -> Permission {
    match action.risk() {
        RiskLevel::Low | RiskLevel::Medium => Permission::Allow,
        RiskLevel::High => Permission::Ask,
        RiskLevel::Critical => Permission::Deny,
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct AgentGrant {
    pub action: AgentAction,
    pub permission: Permission,
    /// Unix seconds; `None` = until the user revokes it.
    pub expires_at_unix: Option<u64>,
}

impl AgentGrant {
    pub fn new(action: AgentAction, permission: Permission) -> Self {
        Self {
            action,
            permission,
            expires_at_unix: None,
        }
    }
    pub fn is_expired(&self, now_unix: u64) -> bool {
        matches!(self.expires_at_unix, Some(expiry) if expiry <= now_unix)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct AuditConfig {
    pub enabled: bool,
    pub log_allowed: bool,
    pub log_denied: bool,
    pub log_asks: bool,
    pub log_setting_changes: bool,
    /// Replace screen-text/dictation payloads with a placeholder.
    pub redact_sensitive_content: bool,
    pub retention_days: u16,
    pub max_entries: u32,
}

impl Default for AuditConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            log_allowed: true,
            log_denied: true,
            log_asks: true,
            log_setting_changes: true,
            redact_sensitive_content: true,
            retention_days: 90,
            max_entries: 10_000,
        }
    }
}

impl AuditConfig {
    /// Should an agent decision be written to the audit log?
    pub fn should_log(&self, action: AgentAction, decision: Permission) -> bool {
        if !self.enabled {
            return false;
        }
        if action == AgentAction::ChangeAccessibilitySetting && self.log_setting_changes {
            return true;
        }
        match decision {
            Permission::Allow => self.log_allowed,
            Permission::Ask => self.log_asks,
            Permission::Deny => self.log_denied,
        }
    }
}

/// One audit record. `detail` is caller-supplied context (e.g. the
/// setting name); use [`AuditEntry::redacted_detail`] before writing
/// it anywhere persistent.
#[derive(Clone, PartialEq, Eq)]
pub struct AuditEntry {
    pub timestamp_unix: u64,
    pub action: AgentAction,
    pub decision: Permission,
    pub detail: String,
}

impl AuditEntry {
    pub fn redacted_detail(&self, config: &AuditConfig) -> &str {
        if config.redact_sensitive_content && self.action.is_sensitive_content() {
            "[redacted]"
        } else {
            &self.detail
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct AgentAccessSettings {
    pub enabled: bool,
    /// Applied to actions with no explicit grant (still capped).
    pub default_permission: Permission,
    pub grants: Vec<AgentGrant>,
    /// Act while the user is not actively interacting with the shell.
    pub allow_background_actions: bool,
    /// An approved `Ask` session lapses after this many minutes.
    pub session_timeout_minutes: u16,
    pub audit: AuditConfig,
}

impl Default for AgentAccessSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            default_permission: Permission::Ask,
            grants: Vec::new(),
            allow_background_actions: false,
            session_timeout_minutes: 30,
            audit: AuditConfig::default(),
        }
    }
}

impl AgentAccessSettings {
    /// Effective decision for an action right now. Disabled access and
    /// critical actions always deny; expired grants fall back to the
    /// default; every result is clamped by [`permission_cap`]. An
    /// `Allow` the audit config would not record (see
    /// [`AuditConfig::should_log`]) downgrades to `Ask` instead of
    /// executing with no audit entry.
    pub fn decision(&self, action: AgentAction, now_unix: u64) -> Permission {
        if !self.enabled || action == AgentAction::ChangeAgentPermissions {
            return Permission::Deny;
        }
        // Enforcement point fails closed on the audit /
        // redaction invariants validate() reports
        // (proof18): forged structs must not allow agent
        // action with no audit log, or sensitive-content
        // Allow without redaction.
        if !self.audit.enabled {
            return Permission::Deny;
        }
        // An audit log configured to retain nothing is the
        // silent unlogged Allow proof27 banned, through a
        // sibling field (proof28): retention/max-entries
        // outside the ranges validate() accepts deny here.
        if !(1..=365).contains(&self.audit.retention_days)
            || !(100..=1_000_000).contains(&self.audit.max_entries)
        {
            return Permission::Deny;
        }
        // A forged grant list past one-per-action, or a session
        // timeout outside the validated grid, is a config
        // validate() refuses; enforcement denies rather than
        // scanning an unbounded list for a permissive entry.
        if self.grants.len() > MAX_GRANTS
            || !SessionTimeoutMin::is_valid_value(self.session_timeout_minutes as i64)
        {
            return Permission::Deny;
        }
        // The background/timeout combination validate() refuses
        // (background sessions capped at 120 minutes) denies at
        // enforcement too: a forged struct must not allow what
        // validation rejects, whatever grant it carries.
        if self.allow_background_actions && self.session_timeout_minutes > 120 {
            return Permission::Deny;
        }
        let requested = self
            .grants
            .iter()
            .filter(|g| g.action == action && !g.is_expired(now_unix))
            .map(|g| g.permission)
            // Duplicates should not exist (validation rejects them),
            // but if they do, the most restrictive one wins.
            .reduce(Permission::most_restrictive)
            .unwrap_or(self.default_permission);
        let decided = requested.most_restrictive(permission_cap(action));
        if decided == Permission::Allow && !self.audit.should_log(action, Permission::Allow) {
            // Audit on but this Allow would leave no entry
            // (log_allowed off, and for a setting change
            // log_setting_changes off too): never grant a
            // silent, unlogged Allow. Downgrade to Ask, like
            // the redaction guard below, so the user approves
            // the single action in the moment. A setting
            // change with log_setting_changes on is logged by
            // should_log, so its Allow stands; that flag never
            // covers non-setting actions.
            return Permission::Ask;
        }
        if action.is_sensitive_content()
            && !self.audit.redact_sensitive_content
            && decided == Permission::Allow
        {
            return Permission::Ask;
        }
        decided
    }
}

// ---------------------------------------------------------------------
// Whole-configuration model
// ---------------------------------------------------------------------

#[derive(Clone, PartialEq, Eq, Default)]
pub struct AccessibilitySettings {
    pub vision: VisionSettings,
    pub hearing: HearingSettings,
    pub mobility: MobilitySettings,
    pub agent: AgentAccessSettings,
}

impl AccessibilitySettings {
    /// Sensible starting point for a low-vision user. Presets only
    /// touch their own section and never enable agent access.
    pub fn low_vision_preset() -> Self {
        let mut s = Self::default();
        s.vision.contrast_mode = ContrastMode::High;
        s.vision.text_scale_pct = 150;
        s.vision.bold_text = true;
        s.vision.cursor_size_px = 48;
        s.vision.focus_indicator_px = 4;
        s.vision.magnifier.enabled = true;
        s
    }

    pub fn hearing_preset() -> Self {
        let mut s = Self::default();
        s.hearing.captions.enabled = true;
        s.hearing.captions.live_captions = true;
        s.hearing.mono_audio = true;
        s.hearing.visual_alerts = true;
        s
    }

    pub fn mobility_preset() -> Self {
        let mut s = Self::default();
        s.mobility.sticky_keys.enabled = true;
        s.mobility.mouse_keys.enabled = true;
        s.mobility.on_screen_keyboard = true;
        s
    }

    /// Names of currently enabled features, for a settings summary row
    /// or an agent-facing capability listing.
    pub fn enabled_features(&self) -> Vec<&'static str> {
        let mut out = Vec::new();
        let v = &self.vision;
        if v.contrast_mode != ContrastMode::Off {
            out.push("contrast");
        }
        if v.text_scale_pct != 100 {
            out.push("text_size");
        }
        if v.magnifier.enabled {
            out.push("magnifier");
        }
        if v.narrator.enabled {
            out.push("narrator");
        }
        if v.color_filter.enabled {
            out.push("color_filter");
        }
        if v.reduce_motion {
            out.push("reduce_motion");
        }
        let h = &self.hearing;
        if h.captions.enabled {
            out.push("captions");
        }
        if h.mono_audio {
            out.push("mono_audio");
        }
        if h.visual_alerts {
            out.push("visual_alerts");
        }
        let m = &self.mobility;
        if m.sticky_keys.enabled {
            out.push("sticky_keys");
        }
        if m.filter_keys.enabled {
            out.push("filter_keys");
        }
        if m.mouse_keys.enabled {
            out.push("mouse_keys");
        }
        if m.voice_control.enabled {
            out.push("voice_control");
        }
        if m.on_screen_keyboard {
            out.push("on_screen_keyboard");
        }
        if m.dwell_click.enabled {
            out.push("dwell_click");
        }
        if self.agent.enabled {
            out.push("agent_access");
        }
        out
    }

    /// Validate without a clock (grant expiry is not checked).
    pub fn validate(&self) -> Result<(), Vec<ValidationError>> {
        self.validate_inner(None)
    }

    /// Validate as of `now_unix`, including grant expiry.
    pub fn validate_at(&self, now_unix: u64) -> Result<(), Vec<ValidationError>> {
        self.validate_inner(Some(now_unix))
    }

    fn validate_inner(&self, now_unix: Option<u64>) -> Result<(), Vec<ValidationError>> {
        let mut errors = Vec::new();
        self.validate_vision(&mut errors);
        self.validate_hearing(&mut errors);
        self.validate_mobility(&mut errors);
        self.validate_agent(&mut errors, now_unix);
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }

    fn validate_vision(&self, errors: &mut Vec<ValidationError>) {
        let v = &self.vision;
        match v.contrast_mode {
            ContrastMode::Custom => {
                // Custom pairs must at least clear WCAG AA for text,
                // links included: the whole point is legibility.
                check_contrast(
                    errors,
                    "accessibility.vision.custom_foreground",
                    v.custom_foreground,
                    v.custom_background,
                    WcagLevel::Aa.minimum_ratio(TextUsage::Normal),
                    "custom text",
                );
                check_contrast(
                    errors,
                    "accessibility.vision.custom_link",
                    v.custom_link,
                    v.custom_background,
                    WcagLevel::Aa.minimum_ratio(TextUsage::Normal),
                    "custom link",
                );
            }
            ContrastMode::High => {
                // The built-in palette is fixed, but if a config also
                // carries custom colours they will be one toggle away
                // from use, so hold them to the AAA bar "high" implies.
                check_contrast(
                    errors,
                    "accessibility.vision.custom_foreground",
                    v.custom_foreground,
                    v.custom_background,
                    WcagLevel::Aaa.minimum_ratio(TextUsage::Normal),
                    "high-contrast text",
                );
            }
            ContrastMode::Off => {}
        }
        check_validated(
            errors,
            "accessibility.vision.text_scale_pct",
            v.text_scale_pct as i64,
            TextScalePct::is_valid_value(v.text_scale_pct as i64),
            TextScalePct::MIN,
            TextScalePct::MAX,
            TextScalePct::STEP,
        );
        check_validated(
            errors,
            "accessibility.vision.text_spacing_pct",
            v.text_spacing_pct as i64,
            TextSpacingPct::is_valid_value(v.text_spacing_pct as i64),
            TextSpacingPct::MIN,
            TextSpacingPct::MAX,
            TextSpacingPct::STEP,
        );
        check_validated(
            errors,
            "accessibility.vision.cursor_size_px",
            v.cursor_size_px as i64,
            CursorSizePx::is_valid_value(v.cursor_size_px as i64),
            CursorSizePx::MIN,
            CursorSizePx::MAX,
            CursorSizePx::STEP,
        );
        check_validated(
            errors,
            "accessibility.vision.focus_indicator_px",
            v.focus_indicator_px as i64,
            FocusIndicatorPx::is_valid_value(v.focus_indicator_px as i64),
            FocusIndicatorPx::MIN,
            FocusIndicatorPx::MAX,
            FocusIndicatorPx::STEP,
        );

        let mag = &v.magnifier;
        check_validated(
            errors,
            "accessibility.vision.magnifier.zoom_pct",
            mag.zoom_pct as i64,
            MagnifierZoomPct::is_valid_value(mag.zoom_pct as i64),
            MagnifierZoomPct::MIN,
            MagnifierZoomPct::MAX,
            MagnifierZoomPct::STEP,
        );
        if mag.enabled && mag.zoom_pct <= 100 {
            err(
                errors,
                "accessibility.vision.magnifier.zoom_pct",
                "no_op",
                "magnifier is enabled but zoom is 100% (no magnification)".into(),
            );
        }
        // Lens size is serialized in every mode, so it is
        // validated in every mode; otherwise a fullscreen config
        // could carry an off-step lens that reparse refuses.
        check_validated(
            errors,
            "accessibility.vision.magnifier.lens_width_pct",
            mag.lens_width_pct as i64,
            LensPct::is_valid_value(mag.lens_width_pct as i64),
            LensPct::MIN,
            LensPct::MAX,
            LensPct::STEP,
        );
        check_validated(
            errors,
            "accessibility.vision.magnifier.lens_height_pct",
            mag.lens_height_pct as i64,
            LensPct::is_valid_value(mag.lens_height_pct as i64),
            LensPct::MIN,
            LensPct::MAX,
            LensPct::STEP,
        );

        let n = &v.narrator;
        if n.enabled && identity_missing(&n.voice_id, MAX_VOICE_ID_CHARS) {
            err(
                errors,
                "accessibility.vision.narrator.voice_id",
                "required",
                "narrator is enabled but no voice is selected".into(),
            );
        }
        if identity_invalid(&n.voice_id, MAX_VOICE_ID_CHARS) {
            err(
                errors,
                "accessibility.vision.narrator.voice_id",
                "invalid_voice",
                "voice id must be at most 64 characters, unpadded, with visible alphanumeric material and no control or invisible/format characters"
                    .into(),
            );
        }
        check_validated(
            errors,
            "accessibility.vision.narrator.rate_wpm",
            n.rate_wpm as i64,
            NarratorRateWpm::is_valid_value(n.rate_wpm as i64),
            NarratorRateWpm::MIN,
            NarratorRateWpm::MAX,
            NarratorRateWpm::STEP,
        );
        check_validated(
            errors,
            "accessibility.vision.narrator.pitch_pct",
            n.pitch_pct as i64,
            NarratorPitchPct::is_valid_value(n.pitch_pct as i64),
            NarratorPitchPct::MIN,
            NarratorPitchPct::MAX,
            NarratorPitchPct::STEP,
        );
        check_validated(
            errors,
            "accessibility.vision.narrator.volume_pct",
            n.volume_pct as i64,
            VolumePct::is_valid_value(n.volume_pct as i64),
            VolumePct::MIN,
            VolumePct::MAX,
            VolumePct::STEP,
        );
        if n.enabled && n.volume_pct == 0 {
            err(
                errors,
                "accessibility.vision.narrator.volume_pct",
                "no_op",
                "narrator is enabled but its volume is 0".into(),
            );
        }

        let filter = &v.color_filter;
        check_validated(
            errors,
            "accessibility.vision.color_filter.intensity_pct",
            filter.intensity_pct as i64,
            ColorFilterIntensityPct::is_valid_value(filter.intensity_pct as i64),
            ColorFilterIntensityPct::MIN,
            ColorFilterIntensityPct::MAX,
            ColorFilterIntensityPct::STEP,
        );
        if filter.enabled && filter.intensity_pct == 0 {
            err(
                errors,
                "accessibility.vision.color_filter.intensity_pct",
                "no_op",
                "colour filter is enabled but its intensity is 0%".into(),
            );
        }
    }

    fn validate_hearing(&self, errors: &mut Vec<ValidationError>) {
        let h = &self.hearing;
        let c = &h.captions;
        // Language is serialized whether captions are on or off,
        // so it is validated unconditionally; an invalid tag stored
        // while off would make the model's own config unreparseable.
        check_language(
            errors,
            "accessibility.hearing.captions.language",
            &c.language,
        );
        if c.enabled || c.live_captions {
            check_contrast(
                errors,
                "accessibility.hearing.captions.foreground",
                c.foreground,
                c.background,
                WcagLevel::Aa.minimum_ratio(TextUsage::Normal),
                "caption text",
            );
        }
        if c.live_captions && !c.enabled {
            err(
                errors,
                "accessibility.hearing.captions.live_captions",
                "requires_captions",
                "live captions require captions to be enabled".into(),
            );
        }
        check_validated(
            errors,
            "accessibility.hearing.captions.font_scale_pct",
            c.font_scale_pct as i64,
            CaptionFontScalePct::is_valid_value(c.font_scale_pct as i64),
            CaptionFontScalePct::MIN,
            CaptionFontScalePct::MAX,
            CaptionFontScalePct::STEP,
        );
        check_validated(
            errors,
            "accessibility.hearing.captions.background_opacity_pct",
            c.background_opacity_pct as i64,
            CaptionOpacityPct::is_valid_value(c.background_opacity_pct as i64),
            CaptionOpacityPct::MIN,
            CaptionOpacityPct::MAX,
            CaptionOpacityPct::STEP,
        );
        check_validated(
            errors,
            "accessibility.hearing.audio_balance_pct",
            h.audio_balance_pct as i64,
            AudioBalancePct::is_valid_value(h.audio_balance_pct as i64),
            AudioBalancePct::MIN,
            AudioBalancePct::MAX,
            AudioBalancePct::STEP,
        );
        if h.mono_audio && h.audio_balance_pct != 0 {
            err(
                errors,
                "accessibility.hearing.audio_balance_pct",
                "conflicts_with_mono",
                "audio balance has no effect while mono audio is on; set it to 0".into(),
            );
        }
        if h.flash_for_alerts && !h.visual_alerts {
            err(
                errors,
                "accessibility.hearing.flash_for_alerts",
                "requires_visual_alerts",
                "flashing for alerts requires visual alerts to be enabled".into(),
            );
        }
    }

    fn validate_mobility(&self, errors: &mut Vec<ValidationError>) {
        let m = &self.mobility;

        let f = &m.filter_keys;
        check_validated(
            errors,
            "accessibility.mobility.filter_keys.slow_keys_delay_ms",
            f.slow_keys_delay_ms as i64,
            FilterDelayMs::is_valid_value(f.slow_keys_delay_ms as i64),
            FilterDelayMs::MIN,
            FilterDelayMs::MAX,
            FilterDelayMs::STEP,
        );
        check_validated(
            errors,
            "accessibility.mobility.filter_keys.bounce_keys_delay_ms",
            f.bounce_keys_delay_ms as i64,
            FilterDelayMs::is_valid_value(f.bounce_keys_delay_ms as i64),
            FilterDelayMs::MIN,
            FilterDelayMs::MAX,
            FilterDelayMs::STEP,
        );
        check_validated(
            errors,
            "accessibility.mobility.filter_keys.repeat_delay_ms",
            f.repeat_delay_ms as i64,
            FilterDelayMs::is_valid_value(f.repeat_delay_ms as i64),
            FilterDelayMs::MIN,
            FilterDelayMs::MAX,
            FilterDelayMs::STEP,
        );
        check_validated(
            errors,
            "accessibility.mobility.filter_keys.repeat_rate_per_sec",
            f.repeat_rate_per_sec as i64,
            RepeatRatePerSec::is_valid_value(f.repeat_rate_per_sec as i64),
            RepeatRatePerSec::MIN,
            RepeatRatePerSec::MAX,
            RepeatRatePerSec::STEP,
        );
        if f.enabled
            && f.slow_keys_delay_ms == 0
            && f.bounce_keys_delay_ms == 0
            && f.repeat_delay_ms == 0
            && f.repeat_rate_per_sec == 0
        {
            err(
                errors,
                "accessibility.mobility.filter_keys",
                "no_op",
                "filter keys are enabled but every delay/rate is 0".into(),
            );
        }

        let mouse = &m.mouse_keys;
        check_validated(
            errors,
            "accessibility.mobility.mouse_keys.max_speed_px_per_sec",
            mouse.max_speed_px_per_sec as i64,
            MouseKeysSpeedPxPerSec::is_valid_value(mouse.max_speed_px_per_sec as i64),
            MouseKeysSpeedPxPerSec::MIN,
            MouseKeysSpeedPxPerSec::MAX,
            MouseKeysSpeedPxPerSec::STEP,
        );
        check_validated(
            errors,
            "accessibility.mobility.mouse_keys.acceleration_ms",
            mouse.acceleration_ms as i64,
            MouseKeysAccelMs::is_valid_value(mouse.acceleration_ms as i64),
            MouseKeysAccelMs::MIN,
            MouseKeysAccelMs::MAX,
            MouseKeysAccelMs::STEP,
        );

        let voice = &m.voice_control;
        // Language and the destructive-confirmation invariant hold
        // whether voice control is on or off: both are serialized
        // unconditionally, and a stored allow-without-confirm must
        // not become live by toggling the feature on later.
        check_language(
            errors,
            "accessibility.mobility.voice_control.language",
            &voice.language,
        );
        if voice.enabled
            && voice.require_wake_phrase
            && identity_missing(&voice.wake_phrase, MAX_WAKE_PHRASE_CHARS)
        {
            err(
                errors,
                "accessibility.mobility.voice_control.wake_phrase",
                "required",
                "a wake phrase is required but none is set".into(),
            );
        }
        if voice.allow_destructive_commands && !voice.confirm_destructive_commands {
            err(
                errors,
                "accessibility.mobility.voice_control.confirm_destructive_commands",
                "confirmation_required",
                "destructive voice commands must require confirmation".into(),
            );
        }
        if identity_invalid(&voice.wake_phrase, MAX_WAKE_PHRASE_CHARS) {
            err(
                errors,
                "accessibility.mobility.voice_control.wake_phrase",
                "invalid_wake_phrase",
                "wake phrase must be at most 64 characters, unpadded, with visible alphanumeric material and no control or invisible/format characters"
                    .into(),
            );
        }

        let dwell = &m.dwell_click;
        check_validated(
            errors,
            "accessibility.mobility.dwell_click.dwell_time_ms",
            dwell.dwell_time_ms as i64,
            DwellTimeMs::is_valid_value(dwell.dwell_time_ms as i64),
            DwellTimeMs::MIN,
            DwellTimeMs::MAX,
            DwellTimeMs::STEP,
        );
        check_validated(
            errors,
            "accessibility.mobility.dwell_click.movement_tolerance_px",
            dwell.movement_tolerance_px as i64,
            DwellTolerancePx::is_valid_value(dwell.movement_tolerance_px as i64),
            DwellTolerancePx::MIN,
            DwellTolerancePx::MAX,
            DwellTolerancePx::STEP,
        );
    }

    fn validate_agent(&self, errors: &mut Vec<ValidationError>, now_unix: Option<u64>) {
        let agent = &self.agent;
        let audit = &agent.audit;

        check_validated(
            errors,
            "accessibility.agent.session_timeout_minutes",
            agent.session_timeout_minutes as i64,
            SessionTimeoutMin::is_valid_value(agent.session_timeout_minutes as i64),
            SessionTimeoutMin::MIN,
            SessionTimeoutMin::MAX,
            SessionTimeoutMin::STEP,
        );
        // Retention/max-entries are serialized whether the audit
        // log is on or off, so they validate unconditionally.
        check_validated(
            errors,
            "accessibility.agent.audit.retention_days",
            audit.retention_days as i64,
            AuditRetentionDays::is_valid_value(audit.retention_days as i64),
            AuditRetentionDays::MIN,
            AuditRetentionDays::MAX,
            AuditRetentionDays::STEP,
        );
        check_range(
            errors,
            "accessibility.agent.audit.max_entries",
            audit.max_entries as i64,
            100,
            1_000_000,
        );
        if agent.enabled && !audit.enabled {
            err(
                errors,
                "accessibility.agent.audit.enabled",
                "audit_required",
                "agent access requires the audit log to be enabled".into(),
            );
        }
        if agent.enabled && agent.allow_background_actions && agent.session_timeout_minutes > 120 {
            err(
                errors,
                "accessibility.agent.session_timeout_minutes",
                "background_session_too_long",
                "background agent sessions may last at most 120 minutes".into(),
            );
        }
        if agent.default_permission == Permission::Allow && !audit.redact_sensitive_content {
            err(
                errors,
                "accessibility.agent.audit.redact_sensitive_content",
                "redaction_required",
                "a default-allow agent policy requires audit redaction of screen text and dictation"
                    .into(),
            );
        }

        if agent.grants.len() > MAX_GRANTS {
            err(
                errors,
                "accessibility.agent.grants",
                "too_many_grants",
                format!("at most {MAX_GRANTS} grants (one per agent action)"),
            );
        }
        let mut seen: Vec<AgentAction> = Vec::new();
        // An over-cap list already fails validation above; the
        // per-grant loop never scans a forged flood to add
        // duplicate/cap errors validation cannot use.
        let grants_to_check: &[AgentGrant] = if agent.grants.len() > MAX_GRANTS {
            &[]
        } else {
            &agent.grants
        };
        for grant in grants_to_check {
            if seen.contains(&grant.action) {
                if errors.len() < MAX_VALIDATION_ERRORS {
                    err(
                        errors,
                        "accessibility.agent.grants",
                        "duplicate_grant",
                        format!("duplicate grant for {}", grant.action.as_str()),
                    );
                }
            } else {
                // Only distinct actions are recorded (at most
                // MAX_GRANTS), so duplicate judgement stays
                // bounded however long a forged grant list is.
                seen.push(grant.action);
            }

            if grant.action == AgentAction::ChangeAgentPermissions {
                err(
                    errors,
                    "accessibility.agent.grants",
                    "ungrantable_action",
                    "an agent can never be granted permission to change agent permissions".into(),
                );
                continue;
            }
            if grant.permission == Permission::Allow
                && permission_cap(grant.action) != Permission::Allow
            {
                err(
                    errors,
                    "accessibility.agent.grants",
                    "allow_exceeds_cap",
                    format!(
                        "{} is {:?} risk and cannot be pre-allowed; use \"ask\"",
                        grant.action.as_str(),
                        grant.action.risk()
                    ),
                );
            }
            if grant.permission == Permission::Allow
                && grant.action.is_sensitive_content()
                && !audit.redact_sensitive_content
            {
                err(
                    errors,
                    "accessibility.agent.audit.redact_sensitive_content",
                    "redaction_required",
                    format!(
                        "allowing {} requires audit redaction of sensitive content",
                        grant.action.as_str()
                    ),
                );
            }
            if let (Some(now), Some(expiry)) = (now_unix, grant.expires_at_unix) {
                if expiry <= now {
                    err(
                        errors,
                        "accessibility.agent.grants",
                        "grant_expired",
                        format!("grant for {} expired at {expiry}", grant.action.as_str()),
                    );
                }
            }
        }
    }

    /// Legal-but-suspicious combinations. Never blocks saving.
    pub fn warnings(&self) -> Vec<ValidationWarning> {
        let mut warnings = Vec::new();
        let v = &self.vision;
        if v.narrator.enabled && self.mobility.voice_control.enabled {
            err(
                &mut warnings,
                "accessibility.mobility.voice_control",
                "audio_feedback_loop",
                "narrator speech may be picked up by voice control; consider a wake phrase or push-to-talk".into(),
            );
        }
        if v.contrast_mode == ContrastMode::High
            && v.color_filter.enabled
            && v.color_filter.kind == ColorFilterKind::Inverted
        {
            err(
                &mut warnings,
                "accessibility.vision.color_filter",
                "double_inversion",
                "high contrast plus an inverted colour filter may cancel out".into(),
            );
        }
        if self.hearing.captions.enabled && self.hearing.captions.background_opacity_pct < 50 {
            err(
                &mut warnings,
                "accessibility.hearing.captions.background_opacity_pct",
                "caption_background_too_transparent",
                "caption contrast was checked against the caption background; under 50% opacity the video behind it can make text illegible".into(),
            );
        }
        if self.hearing.flash_for_alerts {
            err(
                &mut warnings,
                "accessibility.hearing.flash_for_alerts",
                "photosensitivity",
                "screen flashing can affect photosensitive users; keep flashes brief and infrequent".into(),
            );
        }
        if v.magnifier.enabled
            && !v.magnifier.follow_keyboard_focus
            && !v.magnifier.follow_text_caret
            && !v.magnifier.follow_mouse
        {
            err(
                &mut warnings,
                "accessibility.vision.magnifier",
                "magnifier_follows_nothing",
                "magnifier follows neither focus, caret, nor mouse; the view will not track activity".into(),
            );
        }
        warnings
    }

    /// Clamp/trim a config into range instead of rejecting it, for
    /// import paths that prefer repair over refusal. Security rules
    /// are applied in the restrictive direction: duplicate grants
    /// collapse to the most restrictive, over-cap `Allow`s become
    /// `Ask`, ungrantable grants are dropped, and agent access forces
    /// the audit log on. The result still should be `validate()`d;
    /// e.g. a custom colour pair cannot be repaired by clamping.
    pub fn normalized(mut self) -> Self {
        // Snap to the validated step grid (nearest, endpoints
        // kept), not just into range: a clamped-but-off-step value
        // would fail validate() and strict config reparse.
        fn snap(value: i64, min: i64, max: i64, step: i64) -> i64 {
            let clamped = value.clamp(min, max);
            if clamped == min || clamped == max {
                return clamped;
            }
            let snapped = ((clamped + step / 2).div_euclid(step)) * step;
            snapped.clamp(min, max)
        }
        let v = &mut self.vision;
        v.text_scale_pct = snap(v.text_scale_pct as i64, 80, 225, 5) as u16;
        v.text_spacing_pct = snap(v.text_spacing_pct as i64, 100, 200, 5) as u16;
        v.cursor_size_px = snap(v.cursor_size_px as i64, 16, 128, 4) as u16;
        v.focus_indicator_px = v.focus_indicator_px.clamp(1, 8);
        v.magnifier.zoom_pct = snap(v.magnifier.zoom_pct as i64, 100, 1600, 25) as u16;
        v.magnifier.lens_width_pct = snap(v.magnifier.lens_width_pct as i64, 10, 90, 5) as u8;
        v.magnifier.lens_height_pct = snap(v.magnifier.lens_height_pct as i64, 10, 90, 5) as u8;
        v.narrator.voice_id = repair_identity(&v.narrator.voice_id, MAX_VOICE_ID_CHARS);
        if v.narrator.voice_id.is_empty() {
            // Documented default: a refused-identity spelling
            // (punctuation/combining/invisible-only) repairs to
            // the default voice, so normalized output validates
            // and round-trips for every such spelling.
            v.narrator.voice_id = "default".into();
        }
        v.narrator.rate_wpm = snap(v.narrator.rate_wpm as i64, 80, 450, 10) as u16;
        v.narrator.pitch_pct = snap(v.narrator.pitch_pct as i64, 50, 200, 5) as u16;
        v.narrator.volume_pct = snap(v.narrator.volume_pct as i64, 0, 100, 5) as u8;
        v.color_filter.intensity_pct = snap(v.color_filter.intensity_pct as i64, 0, 100, 5) as u8;

        let h = &mut self.hearing;
        h.captions.language = repair_language(&h.captions.language);
        h.captions.font_scale_pct = snap(h.captions.font_scale_pct as i64, 75, 300, 25) as u16;
        h.captions.background_opacity_pct =
            snap(h.captions.background_opacity_pct as i64, 0, 100, 5) as u8;
        h.audio_balance_pct = snap(h.audio_balance_pct as i64, -100, 100, 5) as i16;
        if h.mono_audio {
            h.audio_balance_pct = 0;
        }
        if h.captions.live_captions {
            h.captions.enabled = true;
        }
        if h.flash_for_alerts {
            h.visual_alerts = true;
        }

        let m = &mut self.mobility;
        m.filter_keys.slow_keys_delay_ms =
            snap(m.filter_keys.slow_keys_delay_ms as i64, 0, 2000, 50) as u32;
        m.filter_keys.bounce_keys_delay_ms =
            snap(m.filter_keys.bounce_keys_delay_ms as i64, 0, 2000, 50) as u32;
        m.filter_keys.repeat_delay_ms =
            snap(m.filter_keys.repeat_delay_ms as i64, 0, 2000, 50) as u32;
        m.filter_keys.repeat_rate_per_sec = m.filter_keys.repeat_rate_per_sec.min(30);
        m.mouse_keys.max_speed_px_per_sec =
            snap(m.mouse_keys.max_speed_px_per_sec as i64, 10, 5000, 50) as u32;
        m.mouse_keys.acceleration_ms =
            snap(m.mouse_keys.acceleration_ms as i64, 0, 5000, 100) as u32;
        m.voice_control.language = repair_language(&m.voice_control.language);
        m.voice_control.wake_phrase =
            repair_identity(&m.voice_control.wake_phrase, MAX_WAKE_PHRASE_CHARS);
        if m.voice_control.enabled
            && m.voice_control.require_wake_phrase
            && m.voice_control.wake_phrase.is_empty()
        {
            // Keep the requirement live with a documented
            // default phrase rather than clearing it (which
            // would make voice commands easier to trigger) or
            // leaving a required-but-empty phrase validate()
            // refuses.
            m.voice_control.wake_phrase = "hey crabby".into();
        }
        if m.voice_control.allow_destructive_commands {
            m.voice_control.confirm_destructive_commands = true;
        }
        m.dwell_click.dwell_time_ms =
            snap(m.dwell_click.dwell_time_ms as i64, 200, 5000, 100) as u32;
        m.dwell_click.movement_tolerance_px = m.dwell_click.movement_tolerance_px.min(64);

        let agent = &mut self.agent;
        agent.session_timeout_minutes =
            snap(agent.session_timeout_minutes as i64, 1, 480, 5) as u16;
        if agent.allow_background_actions && agent.session_timeout_minutes > 120 {
            // Repair the combination validate() refuses in the
            // restrictive direction: background sessions cap
            // at 120 minutes.
            agent.session_timeout_minutes = 120;
        }
        if agent.enabled {
            agent.audit.enabled = true;
        }
        agent.audit.retention_days = snap(agent.audit.retention_days as i64, 1, 365, 5) as u16;
        agent.audit.max_entries = agent.audit.max_entries.clamp(100, 1_000_000);
        let mut grants: Vec<AgentGrant> = Vec::new();
        // An over-cap forged list repairs by dropping grants
        // whole, never by scanning a flood for a permissive
        // entry or collapsing duplicates end to end.
        if agent.grants.len() > MAX_GRANTS {
            agent.grants.clear();
        }
        for mut grant in agent.grants.drain(..) {
            if grant.action == AgentAction::ChangeAgentPermissions {
                continue;
            }
            grant.permission = grant
                .permission
                .most_restrictive(permission_cap(grant.action));
            match grants.iter_mut().find(|g| g.action == grant.action) {
                Some(existing) => {
                    existing.permission = existing.permission.most_restrictive(grant.permission);
                    existing.expires_at_unix =
                        match (existing.expires_at_unix, grant.expires_at_unix) {
                            (Some(a), Some(b)) => Some(a.min(b)),
                            (Some(a), None) => Some(a),
                            (None, b) => b,
                        };
                }
                None => grants.push(grant),
            }
        }
        grants.truncate(MAX_GRANTS);
        agent.grants = grants;
        self
    }
}

// ---------------------------------------------------------------------
// Bounded/redacted Debug for string-bearing types
// ---------------------------------------------------------------------
//
// Derived Debug was unbounded and leaked the wake phrase: a forged
// struct with a 100k-char wake phrase Debug-formatted to 100k+
// chars including the phrase, despite `summary()` never including
// it. These impls bound every string and redact the wake phrase
// to its length, like the audit summary does.

impl fmt::Debug for ValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ValidationError")
            .field("field", &self.field)
            .field("code", &self.code)
            .field("message", &debug_bounded(&self.message))
            .finish()
    }
}

impl fmt::Debug for NarratorSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NarratorSettings")
            .field("enabled", &self.enabled)
            .field("start_at_sign_in", &self.start_at_sign_in)
            .field("voice_id", &debug_bounded(&self.voice_id))
            .field("rate_wpm", &self.rate_wpm)
            .field("pitch_pct", &self.pitch_pct)
            .field("volume_pct", &self.volume_pct)
            .field("verbosity", &self.verbosity)
            .field("announce_punctuation", &self.announce_punctuation)
            .field("read_hovered_text", &self.read_hovered_text)
            .field("highlight_caret", &self.highlight_caret)
            .finish()
    }
}

impl fmt::Debug for VisionSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VisionSettings")
            .field("contrast_mode", &self.contrast_mode)
            .field("custom_foreground", &self.custom_foreground)
            .field("custom_background", &self.custom_background)
            .field("custom_link", &self.custom_link)
            .field("text_scale_pct", &self.text_scale_pct)
            .field("bold_text", &self.bold_text)
            .field("text_spacing_pct", &self.text_spacing_pct)
            .field("cursor_size_px", &self.cursor_size_px)
            .field("focus_indicator_px", &self.focus_indicator_px)
            .field("reduce_motion", &self.reduce_motion)
            .field("reduce_transparency", &self.reduce_transparency)
            .field("magnifier", &self.magnifier)
            .field("narrator", &self.narrator)
            .field("color_filter", &self.color_filter)
            .finish()
    }
}

impl fmt::Debug for CaptionSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CaptionSettings")
            .field("enabled", &self.enabled)
            .field("live_captions", &self.live_captions)
            .field("language", &debug_bounded(&self.language))
            .field("font_scale_pct", &self.font_scale_pct)
            .field("foreground", &self.foreground)
            .field("background", &self.background)
            .field("background_opacity_pct", &self.background_opacity_pct)
            .field("position", &self.position)
            .field("show_speaker_labels", &self.show_speaker_labels)
            .field("filter_profanity", &self.filter_profanity)
            .finish()
    }
}

impl fmt::Debug for HearingSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HearingSettings")
            .field("captions", &self.captions)
            .field("mono_audio", &self.mono_audio)
            .field("audio_balance_pct", &self.audio_balance_pct)
            .field("visual_alerts", &self.visual_alerts)
            .field("flash_for_alerts", &self.flash_for_alerts)
            .finish()
    }
}

impl fmt::Debug for VoiceControlSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VoiceControlSettings")
            .field("enabled", &self.enabled)
            .field("language", &debug_bounded(&self.language))
            .field("require_wake_phrase", &self.require_wake_phrase)
            .field(
                "wake_phrase",
                &format!(
                    "<redacted: {} chars>",
                    bounded_char_count(&self.wake_phrase, MAX_WAKE_PHRASE_CHARS)
                ),
            )
            .field(
                "allow_destructive_commands",
                &self.allow_destructive_commands,
            )
            .field(
                "confirm_destructive_commands",
                &self.confirm_destructive_commands,
            )
            .field("show_command_overlay", &self.show_command_overlay)
            .finish()
    }
}

impl fmt::Debug for MobilitySettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MobilitySettings")
            .field("sticky_keys", &self.sticky_keys)
            .field("filter_keys", &self.filter_keys)
            .field("mouse_keys", &self.mouse_keys)
            .field("voice_control", &self.voice_control)
            .field("on_screen_keyboard", &self.on_screen_keyboard)
            .field("dwell_click", &self.dwell_click)
            .finish()
    }
}

impl fmt::Debug for AuditEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuditEntry")
            .field("timestamp_unix", &self.timestamp_unix)
            .field("action", &self.action)
            .field("decision", &self.decision)
            .field("detail", &debug_bounded(&self.detail))
            .finish()
    }
}

impl fmt::Debug for AgentAccessSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Grant count, not the list: a forged struct may carry an
        // unbounded grants vec, and Debug must stay bounded.
        f.debug_struct("AgentAccessSettings")
            .field("enabled", &self.enabled)
            .field("default_permission", &self.default_permission)
            .field("grants_len", &self.grants.len())
            .field("allow_background_actions", &self.allow_background_actions)
            .field("session_timeout_minutes", &self.session_timeout_minutes)
            .field("audit", &self.audit)
            .finish()
    }
}

impl fmt::Debug for AccessibilitySettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccessibilitySettings")
            .field("vision", &self.vision)
            .field("hearing", &self.hearing)
            .field("mobility", &self.mobility)
            .field("agent", &self.agent)
            .finish()
    }
}

// ---------------------------------------------------------------------
// Validated numeric values
// ---------------------------------------------------------------------
//
// Raw numeric fields stay for compatibility with existing consumers,
// but every write path (GUI stepper, config import, agent verb) goes
// through these types: construction refuses out-of-range or off-step
// values instead of clamping them into a different setting than the
// one requested, and text parsing refuses floats, exponents, signs
// where unsigned, non-ASCII digits, and overflowing literals.

macro_rules! validated_number {
    ($name:ident, $min:expr, $max:expr, $step:expr, $signed:expr) => {
        #[derive(Clone, Copy, PartialEq, Eq, Debug, Hash, PartialOrd, Ord)]
        pub struct $name(i64);
        impl $name {
            pub const MIN: i64 = $min;
            pub const MAX: i64 = $max;
            pub const STEP: i64 = $step;
            pub fn try_new(value: i64) -> Option<Self> {
                // On the step grid (multiples of STEP), or exactly
                // an endpoint: some ranges start off-grid (mouse
                // keys speed 10..=5000 in 50s, session timeout
                // 1..=480 in 5s) and their endpoints stay valid.
                if (Self::MIN..=Self::MAX).contains(&value)
                    && (value % Self::STEP == 0 || value == Self::MIN || value == Self::MAX)
                {
                    Some(Self(value))
                } else {
                    None
                }
            }
            pub fn is_valid_value(value: i64) -> bool {
                Self::try_new(value).is_some()
            }
            /// Strict decimal parse: optional surrounding whitespace,
            /// ASCII digits only (a leading `-` only for signed
            /// types), at most 10 digits, no `+`, `.`, or exponent.
            pub fn parse(text: &str) -> Option<Self> {
                // Length judged before trimming: a padding
                // flood refuses from the byte length.
                if text.len() > 11 + 128 {
                    return None;
                }
                let t = text.trim();
                if t.is_empty() || t.len() > 11 {
                    return None;
                }
                let digits = if $signed {
                    t.strip_prefix('-').unwrap_or(t)
                } else {
                    t
                };
                if digits.is_empty()
                    || digits.len() > 10
                    || !digits.bytes().all(|b| b.is_ascii_digit())
                {
                    return None;
                }
                Self::try_new(t.parse::<i64>().ok()?)
            }
            pub fn get(self) -> i64 {
                self.0
            }
            pub fn step_up(self) -> Self {
                let next = (self.0.div_euclid(Self::STEP) + 1) * Self::STEP;
                Self(next.min(Self::MAX))
            }
            pub fn step_down(self) -> Self {
                let next = (self.0 - 1).div_euclid(Self::STEP) * Self::STEP;
                Self(next.max(Self::MIN))
            }
            /// Fraction of the range, for stepper bars.
            pub fn frac(self) -> f32 {
                (self.0 - Self::MIN) as f32 / (Self::MAX - Self::MIN) as f32
            }
        }
        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}", self.0)
            }
        }
    };
}

validated_number!(TextScalePct, 80, 225, 5, false);
validated_number!(TextSpacingPct, 100, 200, 5, false);
validated_number!(CursorSizePx, 16, 128, 4, false);
validated_number!(FocusIndicatorPx, 1, 8, 1, false);
validated_number!(MagnifierZoomPct, 100, 1600, 25, false);
validated_number!(LensPct, 10, 90, 5, false);
validated_number!(NarratorRateWpm, 80, 450, 10, false);
validated_number!(NarratorPitchPct, 50, 200, 5, false);
validated_number!(VolumePct, 0, 100, 5, false);
validated_number!(ColorFilterIntensityPct, 0, 100, 5, false);
validated_number!(CaptionFontScalePct, 75, 300, 25, false);
validated_number!(CaptionOpacityPct, 0, 100, 5, false);
validated_number!(AudioBalancePct, -100, 100, 5, true);
validated_number!(FilterDelayMs, 0, 2000, 50, false);
validated_number!(RepeatRatePerSec, 0, 30, 1, false);
validated_number!(MouseKeysSpeedPxPerSec, 10, 5000, 50, false);
validated_number!(MouseKeysAccelMs, 0, 5000, 100, false);
validated_number!(DwellTimeMs, 200, 5000, 100, false);
validated_number!(DwellTolerancePx, 0, 64, 1, false);
validated_number!(SessionTimeoutMin, 1, 480, 5, false);
validated_number!(AuditRetentionDays, 1, 365, 5, false);

// ---------------------------------------------------------------------
// Transitions: the only write path
// ---------------------------------------------------------------------

/// Who is asking for a change. Agent actors can never change agent
/// permissions, whatever the stored grants say.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Actor {
    User,
    Agent,
    System,
}

/// One validated change to the whole model. Applying a transition
/// mutates a candidate, validates the whole candidate, and commits
/// only if valid: a refused transition never leaves a half-applied
/// setting behind, and a no-op enable (magnifier at 100%, narrator
/// at volume 0) is refused by validation rather than stored.
#[derive(Clone, PartialEq, Eq)]
pub enum Transition {
    SetTextScale(TextScalePct),
    SetTextSpacing(TextSpacingPct),
    SetCursorSize(CursorSizePx),
    SetFocusIndicator(FocusIndicatorPx),
    SetBoldText(bool),
    SetReduceMotion(bool),
    SetReduceTransparency(bool),
    SetContrastMode(ContrastMode),
    SetCustomColors {
        foreground: Rgb,
        background: Rgb,
        link: Rgb,
    },
    SetMagnifierEnabled(bool),
    SetMagnifierZoom(MagnifierZoomPct),
    SetMagnifierMode(MagnifierMode),
    SetMagnifierLens {
        width: LensPct,
        height: LensPct,
    },
    SetMagnifierFollow {
        keyboard_focus: bool,
        text_caret: bool,
        mouse: bool,
    },
    SetMagnifierSmoothEdges(bool),
    SetNarratorEnabled(bool),
    SetNarratorVoice(String),
    SetNarratorRate(NarratorRateWpm),
    SetNarratorPitch(NarratorPitchPct),
    SetNarratorVolume(VolumePct),
    SetNarratorVerbosity(NarratorVerbosity),
    SetNarratorStartAtSignIn(bool),
    SetColorFilterEnabled(bool),
    SetColorFilterKind(ColorFilterKind),
    SetColorFilterIntensity(ColorFilterIntensityPct),
    SetCaptionsEnabled(bool),
    /// Enabling live captions also enables captions (documented
    /// coupling; validation requires the pair).
    SetLiveCaptions(bool),
    SetCaptionLanguage(String),
    SetCaptionFontScale(CaptionFontScalePct),
    SetCaptionColors {
        foreground: Rgb,
        background: Rgb,
    },
    SetCaptionOpacity(CaptionOpacityPct),
    SetCaptionPosition(CaptionPosition),
    /// Enabling mono zeroes the balance (documented coupling).
    SetMonoAudio(bool),
    SetAudioBalance(AudioBalancePct),
    SetVisualAlerts(bool),
    /// Enabling flash also enables visual alerts; confirmation
    /// required (photosensitivity).
    SetFlashForAlerts(bool),
    SetStickyKeysEnabled(bool),
    SetFilterKeysEnabled(bool),
    SetSlowKeysDelay(FilterDelayMs),
    SetBounceKeysDelay(FilterDelayMs),
    SetRepeatDelay(FilterDelayMs),
    SetRepeatRate(RepeatRatePerSec),
    SetMouseKeysEnabled(bool),
    SetMouseKeysSpeed(MouseKeysSpeedPxPerSec),
    SetMouseKeysAccel(MouseKeysAccelMs),
    SetVoiceControlEnabled(bool),
    SetVoiceLanguage(String),
    SetWakePhrase(String),
    /// Confirmation required; confirmation of each destructive
    /// command stays mandatory while this is on.
    SetAllowDestructiveVoiceCommands(bool),
    SetOnScreenKeyboard(bool),
    SetDwellClickEnabled(bool),
    SetDwellTime(DwellTimeMs),
    SetDwellTolerance(DwellTolerancePx),
    /// Confirmation required. Never available to agent actors.
    SetAgentAccessEnabled(bool),
    SetAgentDefaultPermission(Permission),
    UpsertAgentGrant(AgentGrant),
    RemoveAgentGrant(AgentAction),
    SetAgentBackgroundActions(bool),
    SetAgentSessionTimeout(SessionTimeoutMin),
    SetAuditRetention(AuditRetentionDays),
    /// Section presets; never touch agent access.
    ApplyLowVisionPreset,
    ApplyHearingPreset,
    ApplyMobilityPreset,
}

impl fmt::Debug for Transition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Bounded and wake-phrase-free, via the audit summary.
        write!(f, "Transition({})", self.summary())
    }
}

impl Transition {
    pub fn id(&self) -> &'static str {
        match self {
            Transition::SetTextScale(_) => "accessibility.vision.text_scale",
            Transition::SetTextSpacing(_) => "accessibility.vision.text_spacing",
            Transition::SetCursorSize(_) => "accessibility.vision.cursor_size",
            Transition::SetFocusIndicator(_) => "accessibility.vision.focus_indicator",
            Transition::SetBoldText(_) => "accessibility.vision.bold_text",
            Transition::SetReduceMotion(_) => "accessibility.vision.reduce_motion",
            Transition::SetReduceTransparency(_) => "accessibility.vision.reduce_transparency",
            Transition::SetContrastMode(_) => "accessibility.vision.contrast_mode",
            Transition::SetCustomColors { .. } => "accessibility.vision.custom_colors",
            Transition::SetMagnifierEnabled(_) => "accessibility.vision.magnifier.enabled",
            Transition::SetMagnifierZoom(_) => "accessibility.vision.magnifier.zoom",
            Transition::SetMagnifierMode(_) => "accessibility.vision.magnifier.mode",
            Transition::SetMagnifierLens { .. } => "accessibility.vision.magnifier.lens",
            Transition::SetMagnifierFollow { .. } => "accessibility.vision.magnifier.follow",
            Transition::SetMagnifierSmoothEdges(_) => "accessibility.vision.magnifier.smooth",
            Transition::SetNarratorEnabled(_) => "accessibility.vision.narrator.enabled",
            Transition::SetNarratorVoice(_) => "accessibility.vision.narrator.voice",
            Transition::SetNarratorRate(_) => "accessibility.vision.narrator.rate",
            Transition::SetNarratorPitch(_) => "accessibility.vision.narrator.pitch",
            Transition::SetNarratorVolume(_) => "accessibility.vision.narrator.volume",
            Transition::SetNarratorVerbosity(_) => "accessibility.vision.narrator.verbosity",
            Transition::SetNarratorStartAtSignIn(_) => "accessibility.vision.narrator.sign_in",
            Transition::SetColorFilterEnabled(_) => "accessibility.vision.color_filter.enabled",
            Transition::SetColorFilterKind(_) => "accessibility.vision.color_filter.kind",
            Transition::SetColorFilterIntensity(_) => "accessibility.vision.color_filter.intensity",
            Transition::SetCaptionsEnabled(_) => "accessibility.hearing.captions.enabled",
            Transition::SetLiveCaptions(_) => "accessibility.hearing.captions.live",
            Transition::SetCaptionLanguage(_) => "accessibility.hearing.captions.language",
            Transition::SetCaptionFontScale(_) => "accessibility.hearing.captions.font_scale",
            Transition::SetCaptionColors { .. } => "accessibility.hearing.captions.colors",
            Transition::SetCaptionOpacity(_) => "accessibility.hearing.captions.opacity",
            Transition::SetCaptionPosition(_) => "accessibility.hearing.captions.position",
            Transition::SetMonoAudio(_) => "accessibility.hearing.mono_audio",
            Transition::SetAudioBalance(_) => "accessibility.hearing.audio_balance",
            Transition::SetVisualAlerts(_) => "accessibility.hearing.visual_alerts",
            Transition::SetFlashForAlerts(_) => "accessibility.hearing.flash_for_alerts",
            Transition::SetStickyKeysEnabled(_) => "accessibility.mobility.sticky_keys",
            Transition::SetFilterKeysEnabled(_) => "accessibility.mobility.filter_keys.enabled",
            Transition::SetSlowKeysDelay(_) => "accessibility.mobility.filter_keys.slow_delay",
            Transition::SetBounceKeysDelay(_) => "accessibility.mobility.filter_keys.bounce_delay",
            Transition::SetRepeatDelay(_) => "accessibility.mobility.filter_keys.repeat_delay",
            Transition::SetRepeatRate(_) => "accessibility.mobility.filter_keys.repeat_rate",
            Transition::SetMouseKeysEnabled(_) => "accessibility.mobility.mouse_keys.enabled",
            Transition::SetMouseKeysSpeed(_) => "accessibility.mobility.mouse_keys.speed",
            Transition::SetMouseKeysAccel(_) => "accessibility.mobility.mouse_keys.acceleration",
            Transition::SetVoiceControlEnabled(_) => "accessibility.mobility.voice.enabled",
            Transition::SetVoiceLanguage(_) => "accessibility.mobility.voice.language",
            Transition::SetWakePhrase(_) => "accessibility.mobility.voice.wake_phrase",
            Transition::SetAllowDestructiveVoiceCommands(_) => {
                "accessibility.mobility.voice.destructive"
            }
            Transition::SetOnScreenKeyboard(_) => "accessibility.mobility.on_screen_keyboard",
            Transition::SetDwellClickEnabled(_) => "accessibility.mobility.dwell.enabled",
            Transition::SetDwellTime(_) => "accessibility.mobility.dwell.time",
            Transition::SetDwellTolerance(_) => "accessibility.mobility.dwell.tolerance",
            Transition::SetAgentAccessEnabled(_) => "accessibility.agent.enabled",
            Transition::SetAgentDefaultPermission(_) => "accessibility.agent.default_permission",
            Transition::UpsertAgentGrant(_) => "accessibility.agent.grant.upsert",
            Transition::RemoveAgentGrant(_) => "accessibility.agent.grant.remove",
            Transition::SetAgentBackgroundActions(_) => "accessibility.agent.background",
            Transition::SetAgentSessionTimeout(_) => "accessibility.agent.session_timeout",
            Transition::SetAuditRetention(_) => "accessibility.agent.audit.retention",
            Transition::ApplyLowVisionPreset => "accessibility.preset.low_vision",
            Transition::ApplyHearingPreset => "accessibility.preset.hearing",
            Transition::ApplyMobilityPreset => "accessibility.preset.mobility",
        }
    }

    /// Sensitive writes need an explicit confirmation even from the
    /// user: granting agent access, allowing destructive voice
    /// commands, screen flashing, and pre-allowing an agent action.
    pub fn requires_confirmation(&self) -> bool {
        match self {
            Transition::SetAgentAccessEnabled(true)
            | Transition::SetAllowDestructiveVoiceCommands(true)
            | Transition::SetFlashForAlerts(true) => true,
            Transition::UpsertAgentGrant(g) => g.permission == Permission::Allow,
            Transition::SetAgentDefaultPermission(Permission::Allow) => true,
            _ => false,
        }
    }

    /// Transitions that change agent permissions themselves.
    pub fn is_agent_permission_change(&self) -> bool {
        matches!(
            self,
            Transition::SetAgentAccessEnabled(_)
                | Transition::SetAgentDefaultPermission(_)
                | Transition::UpsertAgentGrant(_)
                | Transition::RemoveAgentGrant(_)
                | Transition::SetAgentBackgroundActions(_)
                | Transition::SetAgentSessionTimeout(_)
                | Transition::SetAuditRetention(_)
        )
    }

    /// Backend that must still act before the system changes, if
    /// any. `None` means the shell itself applies the stored value
    /// where it renders; it never means a host change happened.
    pub fn backend_needed(&self) -> Option<&'static str> {
        match self {
            Transition::SetTextScale(_)
            | Transition::SetCursorSize(_)
            | Transition::SetReduceMotion(_)
            | Transition::SetReduceTransparency(_)
            | Transition::SetContrastMode(_)
            | Transition::SetMagnifierEnabled(_)
            | Transition::SetMagnifierZoom(_)
            | Transition::SetNarratorEnabled(_)
            | Transition::SetStickyKeysEnabled(_)
            | Transition::SetFilterKeysEnabled(_)
            | Transition::SetMouseKeysEnabled(_)
            | Transition::SetOnScreenKeyboard(_)
            | Transition::SetVisualAlerts(_)
            | Transition::SetFlashForAlerts(_) => {
                Some("host accessibility settings (apply_accessibility_with)")
            }
            Transition::SetMonoAudio(_) | Transition::SetAudioBalance(_) => {
                Some("sound settings audio routing")
            }
            // Presets touch host legs (magnifier/text-scale/cursor,
            // captions/visual alerts/mono, sticky/mouse keys and
            // the on-screen keyboard), so they always need a
            // backend; reporting None would claim the shell alone
            // applied them.
            Transition::ApplyLowVisionPreset
            | Transition::ApplyHearingPreset
            | Transition::ApplyMobilityPreset => {
                Some("host accessibility settings (apply_accessibility_with)")
            }
            _ => None,
        }
    }

    /// Audit-safe summary: bounded, and wake-phrase content is
    /// never included.
    pub fn summary(&self) -> String {
        let s = match self {
            Transition::SetTextScale(v) => format!("text_scale={v}%"),
            Transition::SetMagnifierZoom(v) => format!("magnifier_zoom={v}%"),
            Transition::SetNarratorVoice(v) => format!("narrator_voice={:?}", bounded_echo(v)),
            Transition::SetWakePhrase(v) => {
                format!(
                    "wake_phrase set ({} chars)",
                    bounded_char_count(v, MAX_WAKE_PHRASE_CHARS)
                )
            }
            Transition::SetCaptionLanguage(v) | Transition::SetVoiceLanguage(v) => {
                format!("language={:?}", bounded_echo(v))
            }
            Transition::UpsertAgentGrant(g) => {
                format!("grant {}={}", g.action.as_str(), g.permission.as_str())
            }
            Transition::RemoveAgentGrant(a) => format!("grant removed {}", a.as_str()),
            other => other.id().to_string(),
        };
        s.chars().take(MAX_AUDIT_DETAIL_CHARS).collect()
    }

    fn apply_to(&self, s: &mut AccessibilitySettings) {
        match self {
            Transition::SetTextScale(v) => s.vision.text_scale_pct = v.get() as u16,
            Transition::SetTextSpacing(v) => s.vision.text_spacing_pct = v.get() as u16,
            Transition::SetCursorSize(v) => s.vision.cursor_size_px = v.get() as u16,
            Transition::SetFocusIndicator(v) => s.vision.focus_indicator_px = v.get() as u8,
            Transition::SetBoldText(on) => s.vision.bold_text = *on,
            Transition::SetReduceMotion(on) => s.vision.reduce_motion = *on,
            Transition::SetReduceTransparency(on) => s.vision.reduce_transparency = *on,
            Transition::SetContrastMode(m) => s.vision.contrast_mode = *m,
            Transition::SetCustomColors {
                foreground,
                background,
                link,
            } => {
                s.vision.custom_foreground = *foreground;
                s.vision.custom_background = *background;
                s.vision.custom_link = *link;
            }
            Transition::SetMagnifierEnabled(on) => s.vision.magnifier.enabled = *on,
            Transition::SetMagnifierZoom(v) => s.vision.magnifier.zoom_pct = v.get() as u16,
            Transition::SetMagnifierMode(m) => s.vision.magnifier.mode = *m,
            Transition::SetMagnifierLens { width, height } => {
                s.vision.magnifier.lens_width_pct = width.get() as u8;
                s.vision.magnifier.lens_height_pct = height.get() as u8;
            }
            Transition::SetMagnifierFollow {
                keyboard_focus,
                text_caret,
                mouse,
            } => {
                s.vision.magnifier.follow_keyboard_focus = *keyboard_focus;
                s.vision.magnifier.follow_text_caret = *text_caret;
                s.vision.magnifier.follow_mouse = *mouse;
            }
            Transition::SetMagnifierSmoothEdges(on) => s.vision.magnifier.smooth_edges = *on,
            Transition::SetNarratorEnabled(on) => s.vision.narrator.enabled = *on,
            Transition::SetNarratorVoice(v) => s.vision.narrator.voice_id = v.clone(),
            Transition::SetNarratorRate(v) => s.vision.narrator.rate_wpm = v.get() as u16,
            Transition::SetNarratorPitch(v) => s.vision.narrator.pitch_pct = v.get() as u16,
            Transition::SetNarratorVolume(v) => s.vision.narrator.volume_pct = v.get() as u8,
            Transition::SetNarratorVerbosity(v) => s.vision.narrator.verbosity = *v,
            Transition::SetNarratorStartAtSignIn(on) => s.vision.narrator.start_at_sign_in = *on,
            Transition::SetColorFilterEnabled(on) => s.vision.color_filter.enabled = *on,
            Transition::SetColorFilterKind(k) => s.vision.color_filter.kind = *k,
            Transition::SetColorFilterIntensity(v) => {
                s.vision.color_filter.intensity_pct = v.get() as u8
            }
            Transition::SetCaptionsEnabled(on) => {
                s.hearing.captions.enabled = *on;
                if !on {
                    s.hearing.captions.live_captions = false;
                }
            }
            Transition::SetLiveCaptions(on) => {
                s.hearing.captions.live_captions = *on;
                if *on {
                    s.hearing.captions.enabled = true;
                }
            }
            Transition::SetCaptionLanguage(v) => s.hearing.captions.language = v.clone(),
            Transition::SetCaptionFontScale(v) => {
                s.hearing.captions.font_scale_pct = v.get() as u16
            }
            Transition::SetCaptionColors {
                foreground,
                background,
            } => {
                s.hearing.captions.foreground = *foreground;
                s.hearing.captions.background = *background;
            }
            Transition::SetCaptionOpacity(v) => {
                s.hearing.captions.background_opacity_pct = v.get() as u8
            }
            Transition::SetCaptionPosition(p) => s.hearing.captions.position = *p,
            Transition::SetMonoAudio(on) => {
                s.hearing.mono_audio = *on;
                if *on {
                    s.hearing.audio_balance_pct = 0;
                }
            }
            Transition::SetAudioBalance(v) => s.hearing.audio_balance_pct = v.get() as i16,
            Transition::SetVisualAlerts(on) => {
                s.hearing.visual_alerts = *on;
                if !on {
                    s.hearing.flash_for_alerts = false;
                }
            }
            Transition::SetFlashForAlerts(on) => {
                s.hearing.flash_for_alerts = *on;
                if *on {
                    s.hearing.visual_alerts = true;
                }
            }
            Transition::SetStickyKeysEnabled(on) => s.mobility.sticky_keys.enabled = *on,
            Transition::SetFilterKeysEnabled(on) => s.mobility.filter_keys.enabled = *on,
            Transition::SetSlowKeysDelay(v) => {
                s.mobility.filter_keys.slow_keys_delay_ms = v.get() as u32
            }
            Transition::SetBounceKeysDelay(v) => {
                s.mobility.filter_keys.bounce_keys_delay_ms = v.get() as u32
            }
            Transition::SetRepeatDelay(v) => {
                s.mobility.filter_keys.repeat_delay_ms = v.get() as u32
            }
            Transition::SetRepeatRate(v) => {
                s.mobility.filter_keys.repeat_rate_per_sec = v.get() as u16
            }
            Transition::SetMouseKeysEnabled(on) => s.mobility.mouse_keys.enabled = *on,
            Transition::SetMouseKeysSpeed(v) => {
                s.mobility.mouse_keys.max_speed_px_per_sec = v.get() as u32
            }
            Transition::SetMouseKeysAccel(v) => {
                s.mobility.mouse_keys.acceleration_ms = v.get() as u32
            }
            Transition::SetVoiceControlEnabled(on) => s.mobility.voice_control.enabled = *on,
            Transition::SetVoiceLanguage(v) => s.mobility.voice_control.language = v.clone(),
            Transition::SetWakePhrase(v) => s.mobility.voice_control.wake_phrase = v.clone(),
            Transition::SetAllowDestructiveVoiceCommands(on) => {
                s.mobility.voice_control.allow_destructive_commands = *on;
                if *on {
                    s.mobility.voice_control.confirm_destructive_commands = true;
                }
            }
            Transition::SetOnScreenKeyboard(on) => s.mobility.on_screen_keyboard = *on,
            Transition::SetDwellClickEnabled(on) => s.mobility.dwell_click.enabled = *on,
            Transition::SetDwellTime(v) => s.mobility.dwell_click.dwell_time_ms = v.get() as u32,
            Transition::SetDwellTolerance(v) => {
                s.mobility.dwell_click.movement_tolerance_px = v.get() as u16
            }
            Transition::SetAgentAccessEnabled(on) => {
                s.agent.enabled = *on;
                if *on {
                    // Agent access requires the audit log; enabling
                    // access turns it on rather than storing an
                    // invalid pair.
                    s.agent.audit.enabled = true;
                }
            }
            Transition::SetAgentDefaultPermission(p) => s.agent.default_permission = *p,
            Transition::UpsertAgentGrant(g) => {
                s.agent.grants.retain(|x| x.action != g.action);
                s.agent.grants.push(*g);
            }
            Transition::RemoveAgentGrant(a) => s.agent.grants.retain(|x| x.action != *a),
            Transition::SetAgentBackgroundActions(on) => s.agent.allow_background_actions = *on,
            Transition::SetAgentSessionTimeout(v) => {
                s.agent.session_timeout_minutes = v.get() as u16
            }
            Transition::SetAuditRetention(v) => s.agent.audit.retention_days = v.get() as u16,
            Transition::ApplyLowVisionPreset => {
                let preset = AccessibilitySettings::low_vision_preset();
                s.vision = preset.vision;
            }
            Transition::ApplyHearingPreset => {
                let preset = AccessibilitySettings::hearing_preset();
                s.hearing = preset.hearing;
            }
            Transition::ApplyMobilityPreset => {
                let preset = AccessibilitySettings::mobility_preset();
                s.mobility = preset.mobility;
            }
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum TransitionOutcome {
    /// Stored and valid. `backend_needed` names what must still
    /// act before the host changes; never report that as applied.
    Applied {
        backend_needed: Option<&'static str>,
    },
    NeedsConfirmation,
    Denied {
        reason: &'static str,
    },
    Invalid {
        errors: Vec<ValidationError>,
    },
}

impl TransitionOutcome {
    pub fn mutated(&self) -> bool {
        matches!(self, TransitionOutcome::Applied { .. })
    }
    pub fn label(&self) -> String {
        match self {
            TransitionOutcome::Applied { backend_needed } => match backend_needed {
                Some(b) => format!("stored; needs backend: {b}"),
                None => "stored; shell applies where it renders".into(),
            },
            TransitionOutcome::NeedsConfirmation => "needs confirmation".into(),
            TransitionOutcome::Denied { reason } => format!("denied: {reason}"),
            TransitionOutcome::Invalid { errors } => {
                // Bounded however the outcome was forged: at most
                // a few errors, each message echo-bounded.
                let shown: Vec<String> = errors
                    .iter()
                    .take(4)
                    .map(|e| format!("{}: {}", e.field, bounded_echo(&e.message)))
                    .collect();
                let mut label = format!("invalid: {}", shown.join("; "));
                if errors.len() > shown.len() {
                    label.push_str(&format!("; and {} more", errors.len() - shown.len()));
                }
                label.chars().take(512).collect()
            }
        }
    }
}

impl AccessibilitySettings {
    // Post-transition scalar state, judged from the transition
    // and the current scalars alone. The transition entry points
    // must never clone a forged struct (millions of grants, a
    // flood-length voice id) just to learn whether a toggle
    // flips or a gate trips: every gate below is decided before
    // any candidate exists, and the candidate clone that follows
    // is bounded by `over_cap_refusal`. Preset arms read the
    // preset itself, so preset definitions stay the one source.
    fn magnifier_enabled_after(&self, transition: &Transition) -> bool {
        match transition {
            Transition::SetMagnifierEnabled(on) => *on,
            Transition::ApplyLowVisionPreset => {
                AccessibilitySettings::low_vision_preset()
                    .vision
                    .magnifier
                    .enabled
            }
            _ => self.vision.magnifier.enabled,
        }
    }

    fn narrator_enabled_after(&self, transition: &Transition) -> bool {
        match transition {
            Transition::SetNarratorEnabled(on) => *on,
            Transition::ApplyLowVisionPreset => {
                AccessibilitySettings::low_vision_preset()
                    .vision
                    .narrator
                    .enabled
            }
            _ => self.vision.narrator.enabled,
        }
    }

    fn flash_after(&self, transition: &Transition) -> bool {
        match transition {
            Transition::SetFlashForAlerts(on) => *on,
            // Turning visual alerts off clears flash (the same
            // coupling apply_to performs).
            Transition::SetVisualAlerts(false) => false,
            Transition::ApplyHearingPreset => {
                AccessibilitySettings::hearing_preset()
                    .hearing
                    .flash_for_alerts
            }
            _ => self.hearing.flash_for_alerts,
        }
    }

    fn agent_enabled_after(&self, transition: &Transition) -> bool {
        match transition {
            Transition::SetAgentAccessEnabled(on) => *on,
            _ => self.agent.enabled,
        }
    }

    fn default_permission_after(&self, transition: &Transition) -> Permission {
        match transition {
            Transition::SetAgentDefaultPermission(p) => *p,
            _ => self.agent.default_permission,
        }
    }

    fn voice_enabled_after(&self, transition: &Transition) -> bool {
        match transition {
            Transition::SetVoiceControlEnabled(on) => *on,
            Transition::ApplyMobilityPreset => {
                AccessibilitySettings::mobility_preset()
                    .mobility
                    .voice_control
                    .enabled
            }
            _ => self.mobility.voice_control.enabled,
        }
    }

    fn allow_destructive_after(&self, transition: &Transition) -> bool {
        match transition {
            Transition::SetAllowDestructiveVoiceCommands(on) => *on,
            Transition::ApplyMobilityPreset => {
                AccessibilitySettings::mobility_preset()
                    .mobility
                    .voice_control
                    .allow_destructive_commands
            }
            _ => self.mobility.voice_control.allow_destructive_commands,
        }
    }

    /// Wake-phrase / destructive-voice changes an agent may never
    /// make, directly or by composition, judged without a
    /// candidate: the dedicated transitions, a mobility preset
    /// clearing a set wake phrase or a set allow flag, and
    /// enabling voice control over a pre-armed allow flag.
    fn agent_forbidden(&self, transition: &Transition) -> bool {
        transition.is_agent_permission_change()
            || matches!(
                transition,
                Transition::SetWakePhrase(_) | Transition::SetAllowDestructiveVoiceCommands(_)
            )
            || (matches!(transition, Transition::ApplyMobilityPreset)
                && !self.mobility.voice_control.wake_phrase.is_empty())
            || self.allow_destructive_after(transition)
                != self.mobility.voice_control.allow_destructive_commands
            || ((self.voice_enabled_after(transition) && self.allow_destructive_after(transition))
                && !self.mobility.voice_control.destructive_commands_live())
    }

    /// Over-cap heap material that would survive into the
    /// candidate, plus over-cap transition payloads, refused
    /// from lengths/caps before any clone. A flooded field the
    /// transition itself overwrites (dedicated setter or section
    /// preset) does not refuse: `bounded_candidate` clones
    /// around it and the repair still applies. Everything else
    /// over cap — grants past one-per-action, identity/phrase
    /// past 64 chars, language past 35 bytes — is exactly what
    /// candidate validation would refuse, reported with the
    /// same field/code/message, without copying the flood.
    fn over_cap_refusal(&self, transition: &Transition) -> Vec<ValidationError> {
        let mut errors = Vec::new();
        if self.agent.grants.len() > MAX_GRANTS {
            err(
                &mut errors,
                "accessibility.agent.grants",
                "too_many_grants",
                format!("at most {MAX_GRANTS} grants (one per agent action)"),
            );
        }
        let voice_overwritten = matches!(
            transition,
            Transition::SetNarratorVoice(_) | Transition::ApplyLowVisionPreset
        );
        if !voice_overwritten && char_count_over(&self.vision.narrator.voice_id, MAX_VOICE_ID_CHARS)
        {
            err(
                &mut errors,
                "accessibility.vision.narrator.voice_id",
                "invalid_voice",
                "voice id must be at most 64 characters, unpadded, with visible alphanumeric material and no control or invisible/format characters"
                    .into(),
            );
        }
        let caption_language_overwritten = matches!(
            transition,
            Transition::SetCaptionLanguage(_) | Transition::ApplyHearingPreset
        );
        if !caption_language_overwritten
            && self.hearing.captions.language.len() > MAX_LANGUAGE_TAG_BYTES
        {
            check_language(
                &mut errors,
                "accessibility.hearing.captions.language",
                &self.hearing.captions.language,
            );
        }
        let voice_language_overwritten = matches!(
            transition,
            Transition::SetVoiceLanguage(_) | Transition::ApplyMobilityPreset
        );
        if !voice_language_overwritten
            && self.mobility.voice_control.language.len() > MAX_LANGUAGE_TAG_BYTES
        {
            check_language(
                &mut errors,
                "accessibility.mobility.voice_control.language",
                &self.mobility.voice_control.language,
            );
        }
        let wake_overwritten = matches!(
            transition,
            Transition::SetWakePhrase(_) | Transition::ApplyMobilityPreset
        );
        if !wake_overwritten
            && char_count_over(
                &self.mobility.voice_control.wake_phrase,
                MAX_WAKE_PHRASE_CHARS,
            )
        {
            err(
                &mut errors,
                "accessibility.mobility.voice_control.wake_phrase",
                "invalid_wake_phrase",
                "wake phrase must be at most 64 characters, unpadded, with visible alphanumeric material and no control or invisible/format characters"
                    .into(),
            );
        }
        // Payloads are cloned by apply_to, so an over-cap payload
        // refuses here too, from its bounded prefix / byte length.
        match transition {
            Transition::SetNarratorVoice(v) if char_count_over(v, MAX_VOICE_ID_CHARS) => {
                err(
                    &mut errors,
                    "accessibility.vision.narrator.voice_id",
                    "invalid_voice",
                    "voice id must be at most 64 characters, unpadded, with visible alphanumeric material and no control or invisible/format characters"
                        .into(),
                );
            }
            Transition::SetWakePhrase(v) if char_count_over(v, MAX_WAKE_PHRASE_CHARS) => {
                err(
                    &mut errors,
                    "accessibility.mobility.voice_control.wake_phrase",
                    "invalid_wake_phrase",
                    "wake phrase must be at most 64 characters, unpadded, with visible alphanumeric material and no control or invisible/format characters"
                        .into(),
                );
            }
            Transition::SetCaptionLanguage(v) if v.len() > MAX_LANGUAGE_TAG_BYTES => {
                check_language(&mut errors, "accessibility.hearing.captions.language", v);
            }
            Transition::SetVoiceLanguage(v) if v.len() > MAX_LANGUAGE_TAG_BYTES => {
                check_language(
                    &mut errors,
                    "accessibility.mobility.voice_control.language",
                    v,
                );
            }
            _ => {}
        }
        errors
    }

    /// Clone a candidate whose heap material is bounded by
    /// construction. Callers run `over_cap_refusal` first, so
    /// surviving grants/strings are within cap; a flooded field
    /// the transition overwrites is taken out before the clone
    /// and restored after, so the flood is never copied and a
    /// refused candidate leaves `self` byte-identical.
    fn bounded_candidate(&mut self, transition: &Transition) -> AccessibilitySettings {
        let voice = if matches!(
            transition,
            Transition::SetNarratorVoice(_) | Transition::ApplyLowVisionPreset
        ) && char_count_over(&self.vision.narrator.voice_id, MAX_VOICE_ID_CHARS)
        {
            Some(std::mem::take(&mut self.vision.narrator.voice_id))
        } else {
            None
        };
        let caption_language = if matches!(
            transition,
            Transition::SetCaptionLanguage(_) | Transition::ApplyHearingPreset
        ) && self.hearing.captions.language.len() > MAX_LANGUAGE_TAG_BYTES
        {
            Some(std::mem::take(&mut self.hearing.captions.language))
        } else {
            None
        };
        let voice_language = if matches!(
            transition,
            Transition::SetVoiceLanguage(_) | Transition::ApplyMobilityPreset
        ) && self.mobility.voice_control.language.len()
            > MAX_LANGUAGE_TAG_BYTES
        {
            Some(std::mem::take(&mut self.mobility.voice_control.language))
        } else {
            None
        };
        let wake = if matches!(
            transition,
            Transition::SetWakePhrase(_) | Transition::ApplyMobilityPreset
        ) && char_count_over(
            &self.mobility.voice_control.wake_phrase,
            MAX_WAKE_PHRASE_CHARS,
        ) {
            Some(std::mem::take(&mut self.mobility.voice_control.wake_phrase))
        } else {
            None
        };
        let candidate = self.clone();
        if let Some(v) = voice {
            self.vision.narrator.voice_id = v;
        }
        if let Some(v) = caption_language {
            self.hearing.captions.language = v;
        }
        if let Some(v) = voice_language {
            self.mobility.voice_control.language = v;
        }
        if let Some(v) = wake {
            self.mobility.voice_control.wake_phrase = v;
        }
        candidate
    }

    /// Apply one transition atomically for `actor`. Denied,
    /// unconfirmed, and invalid transitions never mutate.
    pub fn apply_transition(
        &mut self,
        transition: &Transition,
        actor: Actor,
        confirmed: bool,
    ) -> TransitionOutcome {
        if actor == Actor::Agent && transition.is_agent_permission_change() {
            return TransitionOutcome::Denied {
                reason: "an agent can never change agent permissions",
            };
        }
        // Wake-phrase and destructive-voice changes are never an
        // agent's to make, directly or by composition (a preset
        // replacing the mobility section would otherwise clear or
        // set them under a generic setting-change grant). Making
        // destructive commands live counts too: enabling voice
        // control over a pre-armed allow flag arms them even
        // though the flag itself does not change. Judged from
        // scalars, before any candidate clone.
        if actor == Actor::Agent && self.agent_forbidden(transition) {
            return TransitionOutcome::Denied {
                reason: "an agent can never change the wake phrase or destructive voice commands",
            };
        }
        // Confirmation gates apply to the resulting state, not
        // only to the named transition: a preset or composition
        // that newly enables flash, agent access, destructive
        // voice commands, or a default-Allow policy needs the
        // same confirmation as the dedicated transition.
        let newly_sensitive = (self.flash_after(transition) && !self.hearing.flash_for_alerts)
            || (self.agent_enabled_after(transition) && !self.agent.enabled)
            || (self.allow_destructive_after(transition)
                && !self.mobility.voice_control.allow_destructive_commands)
            // Pre-armed while off, live once enabled: switching
            // voice control on needs the same confirmation as
            // setting the allow flag itself.
            || ((self.voice_enabled_after(transition)
                && self.allow_destructive_after(transition))
                && !self.mobility.voice_control.destructive_commands_live())
            || (self.default_permission_after(transition) == Permission::Allow
                && self.agent.default_permission != Permission::Allow);
        if (transition.requires_confirmation() || newly_sensitive) && !confirmed {
            return TransitionOutcome::NeedsConfirmation;
        }
        // Refuse over-cap heap material from lengths/caps before
        // cloning: a forged struct (millions of grants, a
        // flood-length voice id) or a flood payload is Invalid
        // without the candidate copy validation would refuse
        // anyway. The clone that follows is bounded.
        let refusal = self.over_cap_refusal(transition);
        if !refusal.is_empty() {
            return TransitionOutcome::Invalid { errors: refusal };
        }
        let mut candidate = self.bounded_candidate(transition);
        transition.apply_to(&mut candidate);
        match candidate.validate() {
            Ok(()) => {
                *self = candidate;
                TransitionOutcome::Applied {
                    backend_needed: transition.backend_needed(),
                }
            }
            Err(errors) => TransitionOutcome::Invalid { errors },
        }
    }

    /// Agent verb: deny-by-default through the stored agent-access
    /// policy. Narrator/magnifier toggles use their dedicated
    /// actions; every other setting change uses
    /// `ChangeAccessibilitySetting`. `Ask` needs `confirmed`;
    /// agent-permission changes are always denied. Every attempt
    /// the audit config records is appended to `audit`, bounded by
    /// the configured retention cap.
    pub fn apply_agent_transition(
        &mut self,
        audit: &mut Vec<AuditEntry>,
        transition: &Transition,
        confirmed: bool,
        now_unix: u64,
    ) -> TransitionOutcome {
        let action = match transition {
            _ if transition.is_agent_permission_change() => AgentAction::ChangeAgentPermissions,
            Transition::SetNarratorEnabled(_) => AgentAction::ToggleNarrator,
            Transition::SetMagnifierEnabled(_) => AgentAction::ToggleMagnifier,
            _ => AgentAction::ChangeAccessibilitySetting,
        };
        // Gate by every constituent dedicated action, not only the
        // transition's headline: a preset that enables the
        // magnifier (or toggles the narrator) must satisfy the
        // dedicated ToggleMagnifier/ToggleNarrator grant as well
        // as the generic setting-change grant, so a dedicated
        // Deny cannot be bypassed by composition. Wake-phrase and
        // destructive-voice changes are denied to agents outright
        // (see apply_transition). All judged from scalars: no
        // candidate clone of a forged struct is built here, and
        // apply_transition below refuses over-cap material
        // before its own bounded clone.
        let mut required = vec![action];
        if self.magnifier_enabled_after(transition) != self.vision.magnifier.enabled
            && !required.contains(&AgentAction::ToggleMagnifier)
        {
            required.push(AgentAction::ToggleMagnifier);
        }
        if self.narrator_enabled_after(transition) != self.vision.narrator.enabled
            && !required.contains(&AgentAction::ToggleNarrator)
        {
            required.push(AgentAction::ToggleNarrator);
        }
        let agent_forbidden = self.agent_forbidden(transition);
        let decision = if agent_forbidden {
            Permission::Deny
        } else {
            required
                .iter()
                .map(|a| self.agent.decision(*a, now_unix))
                .fold(Permission::Allow, Permission::most_restrictive)
        };
        let outcome = match decision {
            Permission::Deny => TransitionOutcome::Denied {
                reason: "agent access policy denies this change",
            },
            Permission::Ask if !confirmed => TransitionOutcome::NeedsConfirmation,
            _ => self.apply_transition(transition, Actor::Agent, confirmed),
        };
        // An unconfirmed sensitive change is an Ask in the audit
        // trail even when policy said Allow; logging Allow would
        // claim the change was approved and applied.
        let logged_decision = if outcome == TransitionOutcome::NeedsConfirmation {
            Permission::Ask
        } else {
            decision
        };
        if self.agent.audit.should_log(action, logged_decision) {
            audit.push(AuditEntry {
                timestamp_unix: now_unix,
                action,
                decision: logged_decision,
                detail: format!("{} -> {}", transition.summary(), outcome.label())
                    .chars()
                    .take(MAX_AUDIT_DETAIL_CHARS)
                    .collect(),
            });
            let max = (self.agent.audit.max_entries as usize).clamp(1, 1_000_000);
            if audit.len() > max {
                // Amortised eviction: drain to half the cap so
                // repeated agent transitions do not shift the
                // whole log on every call.
                let keep = (max / 2).max(1);
                let excess = audit.len() - keep;
                audit.drain(..excess);
            }
        }
        outcome
    }
}

// ---------------------------------------------------------------------
// Config serialize / parse (key = value, bounded, strict)
// ---------------------------------------------------------------------

fn escape_config_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() || is_invisible_char(c) => {
                // Supplementary-plane invisibles have no 4-digit
                // escape the parser accepts; they are invalid in
                // stored text anyway, so serialize a replacement
                // rather than an unreparseable escape.
                if (c as u32) <= 0xffff {
                    out.push_str(&format!("\\u{:04x}", c as u32))
                } else {
                    out.push('\u{fffd}')
                }
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn unescape_config_string(s: &str) -> Option<String> {
    let inner = s.strip_prefix('"')?.strip_suffix('"')?;
    if inner.len() > 256 * 4 {
        return None;
    }
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            if c.is_control() || is_invisible_char(c) {
                return None;
            }
            out.push(c);
            continue;
        }
        match chars.next()? {
            '"' => out.push('"'),
            '\\' => out.push('\\'),
            'n' => out.push('\n'),
            'r' => out.push('\r'),
            't' => out.push('\t'),
            'u' => {
                let hex: String = chars.by_ref().take(4).collect();
                if hex.len() != 4 {
                    return None;
                }
                let code = u32::from_str_radix(&hex, 16).ok()?;
                let decoded = char::from_u32(code)?;
                if decoded.is_control() || is_invisible_char(decoded) {
                    return None;
                }
                out.push(decoded);
            }
            _ => return None,
        }
    }
    Some(out)
}

fn is_secret_config_key(key: &str) -> bool {
    // Judged on the folded key (separators/invisibles dropped,
    // fullwidth folded) so a secret-looking name cannot hide
    // behind spelling; values are never echoed either way.
    let k = canonical_config_key(key);
    [
        "password",
        "passwd",
        "secret",
        "psk",
        "privatekey",
        "token",
        "credential",
    ]
    .iter()
    .any(|needle| k.contains(needle))
}

impl AccessibilitySettings {
    /// Deterministic serialization of the whole model, grants
    /// included. No secret field exists, so none is written; the
    /// wake phrase is a user preference, stored as written.
    ///
    /// Callers should `validate()` first. As a bound on forged
    /// structs, string fields are truncated to their caps and
    /// grants are deduplicated (most restrictive wins) and capped
    /// at one per action, so output stays within the config caps
    /// even when the in-memory model does not. Truncation only
    /// ever affects values `validate()` would have refused.
    pub fn serialize(&self) -> String {
        let v = &self.vision;
        let h = &self.hearing;
        let m = &self.mobility;
        let a = &self.agent;
        let mut lines: Vec<String> = Vec::new();
        macro_rules! kv {
            ($k:expr, $val:expr) => {
                lines.push(format!("{} = {}", $k, $val))
            };
        }
        kv!("vision.contrast_mode", v.contrast_mode.as_str());
        kv!("vision.custom_foreground", v.custom_foreground.to_hex());
        kv!("vision.custom_background", v.custom_background.to_hex());
        kv!("vision.custom_link", v.custom_link.to_hex());
        kv!("vision.text_scale_pct", v.text_scale_pct);
        kv!("vision.bold_text", v.bold_text);
        kv!("vision.text_spacing_pct", v.text_spacing_pct);
        kv!("vision.cursor_size_px", v.cursor_size_px);
        kv!("vision.focus_indicator_px", v.focus_indicator_px);
        kv!("vision.reduce_motion", v.reduce_motion);
        kv!("vision.reduce_transparency", v.reduce_transparency);
        kv!("vision.magnifier.enabled", v.magnifier.enabled);
        kv!("vision.magnifier.zoom_pct", v.magnifier.zoom_pct);
        kv!("vision.magnifier.mode", v.magnifier.mode.as_str());
        kv!(
            "vision.magnifier.lens_width_pct",
            v.magnifier.lens_width_pct
        );
        kv!(
            "vision.magnifier.lens_height_pct",
            v.magnifier.lens_height_pct
        );
        kv!(
            "vision.magnifier.follow_keyboard_focus",
            v.magnifier.follow_keyboard_focus
        );
        kv!(
            "vision.magnifier.follow_text_caret",
            v.magnifier.follow_text_caret
        );
        kv!("vision.magnifier.follow_mouse", v.magnifier.follow_mouse);
        kv!("vision.magnifier.smooth_edges", v.magnifier.smooth_edges);
        kv!("vision.narrator.enabled", v.narrator.enabled);
        kv!(
            "vision.narrator.start_at_sign_in",
            v.narrator.start_at_sign_in
        );
        kv!(
            "vision.narrator.voice_id",
            escape_config_string(
                &v.narrator
                    .voice_id
                    .chars()
                    .take(MAX_VOICE_ID_CHARS)
                    .collect::<String>()
            )
        );
        kv!("vision.narrator.rate_wpm", v.narrator.rate_wpm);
        kv!("vision.narrator.pitch_pct", v.narrator.pitch_pct);
        kv!("vision.narrator.volume_pct", v.narrator.volume_pct);
        kv!("vision.narrator.verbosity", v.narrator.verbosity.as_str());
        kv!(
            "vision.narrator.announce_punctuation",
            v.narrator.announce_punctuation
        );
        kv!(
            "vision.narrator.read_hovered_text",
            v.narrator.read_hovered_text
        );
        kv!(
            "vision.narrator.highlight_caret",
            v.narrator.highlight_caret
        );
        kv!("vision.color_filter.enabled", v.color_filter.enabled);
        kv!("vision.color_filter.kind", v.color_filter.kind.as_str());
        kv!(
            "vision.color_filter.intensity_pct",
            v.color_filter.intensity_pct
        );
        kv!("hearing.captions.enabled", h.captions.enabled);
        kv!("hearing.captions.live_captions", h.captions.live_captions);
        kv!(
            "hearing.captions.language",
            escape_config_string(
                &h.captions
                    .language
                    .chars()
                    .take(MAX_LANGUAGE_TAG_BYTES)
                    .collect::<String>()
            )
        );
        kv!("hearing.captions.font_scale_pct", h.captions.font_scale_pct);
        kv!(
            "hearing.captions.foreground",
            h.captions.foreground.to_hex()
        );
        kv!(
            "hearing.captions.background",
            h.captions.background.to_hex()
        );
        kv!(
            "hearing.captions.background_opacity_pct",
            h.captions.background_opacity_pct
        );
        kv!("hearing.captions.position", h.captions.position.as_str());
        kv!(
            "hearing.captions.show_speaker_labels",
            h.captions.show_speaker_labels
        );
        kv!(
            "hearing.captions.filter_profanity",
            h.captions.filter_profanity
        );
        kv!("hearing.mono_audio", h.mono_audio);
        kv!("hearing.audio_balance_pct", h.audio_balance_pct);
        kv!("hearing.visual_alerts", h.visual_alerts);
        kv!("hearing.flash_for_alerts", h.flash_for_alerts);
        kv!("mobility.sticky_keys.enabled", m.sticky_keys.enabled);
        kv!(
            "mobility.sticky_keys.lock_modifier_on_double_press",
            m.sticky_keys.lock_modifier_on_double_press
        );
        kv!(
            "mobility.sticky_keys.beep_on_modifier",
            m.sticky_keys.beep_on_modifier
        );
        kv!(
            "mobility.sticky_keys.shortcut_enabled",
            m.sticky_keys.shortcut_enabled
        );
        kv!("mobility.filter_keys.enabled", m.filter_keys.enabled);
        kv!(
            "mobility.filter_keys.slow_keys_delay_ms",
            m.filter_keys.slow_keys_delay_ms
        );
        kv!(
            "mobility.filter_keys.bounce_keys_delay_ms",
            m.filter_keys.bounce_keys_delay_ms
        );
        kv!(
            "mobility.filter_keys.repeat_delay_ms",
            m.filter_keys.repeat_delay_ms
        );
        kv!(
            "mobility.filter_keys.repeat_rate_per_sec",
            m.filter_keys.repeat_rate_per_sec
        );
        kv!("mobility.mouse_keys.enabled", m.mouse_keys.enabled);
        kv!(
            "mobility.mouse_keys.max_speed_px_per_sec",
            m.mouse_keys.max_speed_px_per_sec
        );
        kv!(
            "mobility.mouse_keys.acceleration_ms",
            m.mouse_keys.acceleration_ms
        );
        kv!(
            "mobility.mouse_keys.ctrl_shift_adjusts_speed",
            m.mouse_keys.ctrl_shift_adjusts_speed
        );
        kv!("mobility.voice_control.enabled", m.voice_control.enabled);
        kv!(
            "mobility.voice_control.language",
            escape_config_string(
                &m.voice_control
                    .language
                    .chars()
                    .take(MAX_LANGUAGE_TAG_BYTES)
                    .collect::<String>()
            )
        );
        kv!(
            "mobility.voice_control.require_wake_phrase",
            m.voice_control.require_wake_phrase
        );
        kv!(
            "mobility.voice_control.wake_phrase",
            escape_config_string(
                &m.voice_control
                    .wake_phrase
                    .chars()
                    .take(MAX_WAKE_PHRASE_CHARS)
                    .collect::<String>()
            )
        );
        kv!(
            "mobility.voice_control.allow_destructive_commands",
            m.voice_control.allow_destructive_commands
        );
        kv!(
            "mobility.voice_control.confirm_destructive_commands",
            m.voice_control.confirm_destructive_commands
        );
        kv!(
            "mobility.voice_control.show_command_overlay",
            m.voice_control.show_command_overlay
        );
        kv!("mobility.on_screen_keyboard", m.on_screen_keyboard);
        kv!("mobility.dwell_click.enabled", m.dwell_click.enabled);
        kv!(
            "mobility.dwell_click.dwell_time_ms",
            m.dwell_click.dwell_time_ms
        );
        kv!(
            "mobility.dwell_click.movement_tolerance_px",
            m.dwell_click.movement_tolerance_px
        );
        kv!("agent.enabled", a.enabled);
        kv!("agent.default_permission", a.default_permission.as_str());
        kv!("agent.allow_background_actions", a.allow_background_actions);
        kv!("agent.session_timeout_minutes", a.session_timeout_minutes);
        kv!("agent.audit.enabled", a.audit.enabled);
        kv!("agent.audit.log_allowed", a.audit.log_allowed);
        kv!("agent.audit.log_denied", a.audit.log_denied);
        kv!("agent.audit.log_asks", a.audit.log_asks);
        kv!(
            "agent.audit.log_setting_changes",
            a.audit.log_setting_changes
        );
        kv!(
            "agent.audit.redact_sensitive_content",
            a.audit.redact_sensitive_content
        );
        kv!("agent.audit.retention_days", a.audit.retention_days);
        kv!("agent.audit.max_entries", a.audit.max_entries);
        // One line per action, most restrictive duplicate wins,
        // capped at MAX_GRANTS: a forged grants vec cannot make
        // serialization unbounded or emit duplicate keys.
        let mut grants: Vec<AgentGrant> = Vec::new();
        // An over-cap forged list serializes no grants rather
        // than scanning a flood to deduplicate it.
        let grants_to_write: &[AgentGrant] = if a.grants.len() > MAX_GRANTS {
            &[]
        } else {
            &a.grants
        };
        for g in grants_to_write {
            match grants.iter_mut().find(|x| x.action == g.action) {
                Some(existing) => {
                    existing.permission = existing.permission.most_restrictive(g.permission);
                    existing.expires_at_unix = match (existing.expires_at_unix, g.expires_at_unix) {
                        (Some(x), Some(y)) => Some(x.min(y)),
                        (Some(x), None) => Some(x),
                        (None, y) => y,
                    };
                }
                None => grants.push(*g),
            }
        }
        grants.sort_by_key(|g| g.action.as_str());
        grants.truncate(MAX_GRANTS);
        for g in &grants {
            match g.expires_at_unix {
                Some(expiry) => kv!(
                    format!("agent.grant.{}", g.action.as_str()),
                    format!("{}@{expiry}", g.permission.as_str())
                ),
                None => kv!(
                    format!("agent.grant.{}", g.action.as_str()),
                    g.permission.as_str()
                ),
            }
        }
        lines.join("\n") + "\n"
    }

    /// Strict parse: bounded size/lines/line length, unknown and
    /// secret-looking keys refused, duplicates refused, every value
    /// validated, whole model validated at the end. Errors are
    /// collected (bounded) and never echo a value: an unknown or
    /// malformed line may carry a secret, and no finite list of
    /// secret-looking key names can tell, so errors name the key
    /// and lengths only.
    ///
    /// Contract: parsing a config file is importing the user's own
    /// stored preferences, not an agent write. It can therefore
    /// carry agent-access enable, a default-Allow policy, flash,
    /// or destructive voice commands that the transition layer
    /// would gate behind confirmation. Callers importing a config
    /// from anywhere other than the user's own settings store must
    /// confirm those enables with the user before applying the
    /// parsed model.
    pub fn parse(text: &str) -> Result<Self, Vec<ValidationError>> {
        let (settings, errors) = Self::parse_lenient(text);
        if errors.is_empty() {
            Ok(settings)
        } else {
            Err(errors)
        }
    }

    /// Lenient parse for import: valid lines apply, invalid lines
    /// are reported and skipped, never clamped into a guess.
    /// Callers must check the errors: when any are present the
    /// returned model is a partial import, and grants that
    /// validation refused (ungrantable or over-cap) are dropped
    /// or downgraded in the restrictive direction rather than
    /// handed back live.
    pub fn parse_lenient(text: &str) -> (Self, Vec<ValidationError>) {
        let mut errors: Vec<ValidationError> = Vec::new();
        let mut s = Self::default();
        if text.len() > MAX_CONFIG_BYTES {
            err(
                &mut errors,
                "accessibility.config",
                "config_too_large",
                format!("config exceeds {MAX_CONFIG_BYTES} bytes"),
            );
            return (s, errors);
        }
        let mut seen: Vec<String> = Vec::new();
        for (index, raw) in text.lines().enumerate() {
            if index >= MAX_CONFIG_LINES {
                err(
                    &mut errors,
                    "accessibility.config",
                    "too_many_lines",
                    format!("config exceeds {MAX_CONFIG_LINES} lines"),
                );
                break;
            }
            if raw.len() > MAX_CONFIG_LINE_BYTES {
                err(
                    &mut errors,
                    "accessibility.config",
                    "line_too_long",
                    format!("line {} exceeds {MAX_CONFIG_LINE_BYTES} bytes", index + 1),
                );
                continue;
            }
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((key, value)) = line.split_once('=') else {
                err(
                    &mut errors,
                    "accessibility.config",
                    "malformed_line",
                    format!(
                        "line {} is not key = value ({} chars, content not echoed)",
                        index + 1,
                        line.chars().count()
                    ),
                );
                continue;
            };
            let key = key.trim();
            let value = value.trim();
            if is_secret_config_key(key) {
                err(
                    &mut errors,
                    "accessibility.config",
                    "secret_key_refused",
                    format!(
                        "secret-looking key refused: {:?} (value not echoed)",
                        bounded_echo(key)
                    ),
                );
                continue;
            }
            // Duplicate detection on the canonical key: grant keys
            // canonicalise through AgentAction::parse (which is
            // case-insensitive), and every other key lowercases, so
            // `agent.grant.read_screen_text = deny` followed by
            // `agent.grant.READ_SCREEN_TEXT = allow` is a duplicate,
            // not an overwrite of a Deny with an Allow.
            let canonical = canonical_config_key(key);
            if seen.iter().any(|k| k == &canonical) {
                err(
                    &mut errors,
                    "accessibility.config",
                    "duplicate_key",
                    format!("duplicate key: {:?}", bounded_echo(&canonical)),
                );
                continue;
            }
            seen.push(canonical);
            if !apply_config_value(&mut s, key, value) {
                err(
                    &mut errors,
                    "accessibility.config",
                    "invalid_value",
                    format!(
                        "invalid or unknown setting {:?} (value of {} chars not echoed)",
                        bounded_echo(key),
                        value.chars().count()
                    ),
                );
            }
        }
        if let Err(validation) = s.validate() {
            for e in validation {
                err(&mut errors, e.field, e.code, e.message);
            }
        }
        if !errors.is_empty() {
            // A caller that ignores the errors must not hold live
            // grants validation refused: drop the ungrantable
            // action and downgrade over-cap Allows to Ask.
            // Restrictive direction on any error, generatively:
            // a refused line may have been a non-canonical,
            // overlong, or equals-less spelling of a deny /
            // disable line whose permissive exact twin applied,
            // so no silent Allow, destructive voice command, or
            // screen flash survives a partial import.
            s.agent
                .grants
                .retain(|g| g.action != AgentAction::ChangeAgentPermissions);
            for g in &mut s.agent.grants {
                g.permission = g
                    .permission
                    .most_restrictive(permission_cap(g.action))
                    .most_restrictive(Permission::Ask);
            }
            s.agent.grants.truncate(MAX_GRANTS);
            if s.agent.default_permission == Permission::Allow {
                s.agent.default_permission = Permission::Ask;
            }
            s.mobility.voice_control.allow_destructive_commands = false;
            s.hearing.flash_for_alerts = false;
            // The refused background policy must not stay live
            // for a caller ignoring errors: background actions
            // clear and the session timeout clamps to the
            // background cap on any partial import.
            s.agent.allow_background_actions = false;
            if s.agent.session_timeout_minutes > 120 {
                s.agent.session_timeout_minutes = 120;
            }
        }
        (s, errors)
    }
}

/// Canonical form of a config key for duplicate detection,
/// judged generatively over spelling: case, key separators
/// (`.`, `_`, `-`, `/`, space), combining marks, and the whole
/// invisible class are dropped, fullwidth ASCII folds to ASCII,
/// and any other alphanumeric character is a wildcard position.
/// A restrictive line spelled `agent-grant-read-screen-text`,
/// with combining/invisible material, or in fullwidth therefore
/// collides with the exact `agent.grant.read_screen_text` line
/// instead of being skipped while a permissive twin stands.
/// Benign keys differing only by separator spelling collide too;
/// that is the disclosed fail-closed boundary.
fn canonical_config_key(key: &str) -> String {
    let mut out = String::with_capacity(key.len().min(128));
    for c in key.chars() {
        let c = match c {
            '\u{ff01}'..='\u{ff5e}' => char::from_u32(c as u32 - 0xfee0).unwrap_or(c),
            _ => c,
        };
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
        } else if c.is_alphanumeric() && !is_invisible_char(c) {
            out.push('*');
        }
        // Separators, combining marks, invisibles, and symbols
        // are dropped key material.
    }
    out
}

/// Strict unsigned decimal, matching the validated numeric types:
/// ASCII digits only, no sign, no exponent, bounded length. Rust's
/// integer parser accepts a leading `+`, which the validated types
/// refuse, so it is not used directly on config text.
fn parse_strict_unsigned(value: &str, max_digits: usize) -> Option<u64> {
    if value.is_empty() || value.len() > max_digits || !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    value.parse::<u64>().ok()
}

fn parse_config_bool(value: &str) -> Option<bool> {
    match value {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

/// Apply one config key. Returns false for unknown keys and for
/// values the validated types refuse; the caller reports it.
fn apply_config_value(s: &mut AccessibilitySettings, key: &str, value: &str) -> bool {
    macro_rules! set_bool {
        ($slot:expr) => {
            match parse_config_bool(value) {
                Some(v) => {
                    $slot = v;
                    true
                }
                None => false,
            }
        };
    }
    macro_rules! set_num {
        ($ty:ty, $slot:expr) => {
            match <$ty>::parse(value) {
                Some(v) => {
                    $slot = v.get() as _;
                    true
                }
                None => false,
            }
        };
    }
    let v = &mut s.vision;
    let h = &mut s.hearing;
    let m = &mut s.mobility;
    let a = &mut s.agent;
    match key {
        "vision.contrast_mode" => match ContrastMode::parse(value) {
            Some(x) => {
                v.contrast_mode = x;
                true
            }
            None => false,
        },
        "vision.custom_foreground" => match Rgb::parse_hex(value) {
            Some(x) => {
                v.custom_foreground = x;
                true
            }
            None => false,
        },
        "vision.custom_background" => match Rgb::parse_hex(value) {
            Some(x) => {
                v.custom_background = x;
                true
            }
            None => false,
        },
        "vision.custom_link" => match Rgb::parse_hex(value) {
            Some(x) => {
                v.custom_link = x;
                true
            }
            None => false,
        },
        "vision.text_scale_pct" => set_num!(TextScalePct, v.text_scale_pct),
        "vision.bold_text" => set_bool!(v.bold_text),
        "vision.text_spacing_pct" => set_num!(TextSpacingPct, v.text_spacing_pct),
        "vision.cursor_size_px" => set_num!(CursorSizePx, v.cursor_size_px),
        "vision.focus_indicator_px" => set_num!(FocusIndicatorPx, v.focus_indicator_px),
        "vision.reduce_motion" => set_bool!(v.reduce_motion),
        "vision.reduce_transparency" => set_bool!(v.reduce_transparency),
        "vision.magnifier.enabled" => set_bool!(v.magnifier.enabled),
        "vision.magnifier.zoom_pct" => set_num!(MagnifierZoomPct, v.magnifier.zoom_pct),
        "vision.magnifier.mode" => match MagnifierMode::parse(value) {
            Some(x) => {
                v.magnifier.mode = x;
                true
            }
            None => false,
        },
        "vision.magnifier.lens_width_pct" => set_num!(LensPct, v.magnifier.lens_width_pct),
        "vision.magnifier.lens_height_pct" => set_num!(LensPct, v.magnifier.lens_height_pct),
        "vision.magnifier.follow_keyboard_focus" => {
            set_bool!(v.magnifier.follow_keyboard_focus)
        }
        "vision.magnifier.follow_text_caret" => set_bool!(v.magnifier.follow_text_caret),
        "vision.magnifier.follow_mouse" => set_bool!(v.magnifier.follow_mouse),
        "vision.magnifier.smooth_edges" => set_bool!(v.magnifier.smooth_edges),
        "vision.narrator.enabled" => set_bool!(v.narrator.enabled),
        "vision.narrator.start_at_sign_in" => set_bool!(v.narrator.start_at_sign_in),
        "vision.narrator.voice_id" => match unescape_config_string(value) {
            Some(x)
                if !char_count_over(&x, MAX_VOICE_ID_CHARS)
                    && !has_forbidden_text_char(&x)
                    && (x.is_empty() || (x.trim() == x && has_visible_alphanumeric(&x))) =>
            {
                v.narrator.voice_id = x;
                true
            }
            _ => false,
        },
        "vision.narrator.rate_wpm" => set_num!(NarratorRateWpm, v.narrator.rate_wpm),
        "vision.narrator.pitch_pct" => set_num!(NarratorPitchPct, v.narrator.pitch_pct),
        "vision.narrator.volume_pct" => set_num!(VolumePct, v.narrator.volume_pct),
        "vision.narrator.verbosity" => match NarratorVerbosity::parse(value) {
            Some(x) => {
                v.narrator.verbosity = x;
                true
            }
            None => false,
        },
        "vision.narrator.announce_punctuation" => set_bool!(v.narrator.announce_punctuation),
        "vision.narrator.read_hovered_text" => set_bool!(v.narrator.read_hovered_text),
        "vision.narrator.highlight_caret" => set_bool!(v.narrator.highlight_caret),
        "vision.color_filter.enabled" => set_bool!(v.color_filter.enabled),
        "vision.color_filter.kind" => match ColorFilterKind::parse(value) {
            Some(x) => {
                v.color_filter.kind = x;
                true
            }
            None => false,
        },
        "vision.color_filter.intensity_pct" => {
            set_num!(ColorFilterIntensityPct, v.color_filter.intensity_pct)
        }
        "hearing.captions.enabled" => set_bool!(h.captions.enabled),
        "hearing.captions.live_captions" => set_bool!(h.captions.live_captions),
        "hearing.captions.language" => match unescape_config_string(value) {
            Some(x) if is_language_tag(&x) => {
                h.captions.language = x;
                true
            }
            _ => false,
        },
        "hearing.captions.font_scale_pct" => {
            set_num!(CaptionFontScalePct, h.captions.font_scale_pct)
        }
        "hearing.captions.foreground" => match Rgb::parse_hex(value) {
            Some(x) => {
                h.captions.foreground = x;
                true
            }
            None => false,
        },
        "hearing.captions.background" => match Rgb::parse_hex(value) {
            Some(x) => {
                h.captions.background = x;
                true
            }
            None => false,
        },
        "hearing.captions.background_opacity_pct" => {
            set_num!(CaptionOpacityPct, h.captions.background_opacity_pct)
        }
        "hearing.captions.position" => match CaptionPosition::parse(value) {
            Some(x) => {
                h.captions.position = x;
                true
            }
            None => false,
        },
        "hearing.captions.show_speaker_labels" => set_bool!(h.captions.show_speaker_labels),
        "hearing.captions.filter_profanity" => set_bool!(h.captions.filter_profanity),
        "hearing.mono_audio" => set_bool!(h.mono_audio),
        "hearing.audio_balance_pct" => set_num!(AudioBalancePct, h.audio_balance_pct),
        "hearing.visual_alerts" => set_bool!(h.visual_alerts),
        "hearing.flash_for_alerts" => set_bool!(h.flash_for_alerts),
        "mobility.sticky_keys.enabled" => set_bool!(m.sticky_keys.enabled),
        "mobility.sticky_keys.lock_modifier_on_double_press" => {
            set_bool!(m.sticky_keys.lock_modifier_on_double_press)
        }
        "mobility.sticky_keys.beep_on_modifier" => set_bool!(m.sticky_keys.beep_on_modifier),
        "mobility.sticky_keys.shortcut_enabled" => set_bool!(m.sticky_keys.shortcut_enabled),
        "mobility.filter_keys.enabled" => set_bool!(m.filter_keys.enabled),
        "mobility.filter_keys.slow_keys_delay_ms" => {
            set_num!(FilterDelayMs, m.filter_keys.slow_keys_delay_ms)
        }
        "mobility.filter_keys.bounce_keys_delay_ms" => {
            set_num!(FilterDelayMs, m.filter_keys.bounce_keys_delay_ms)
        }
        "mobility.filter_keys.repeat_delay_ms" => {
            set_num!(FilterDelayMs, m.filter_keys.repeat_delay_ms)
        }
        "mobility.filter_keys.repeat_rate_per_sec" => {
            set_num!(RepeatRatePerSec, m.filter_keys.repeat_rate_per_sec)
        }
        "mobility.mouse_keys.enabled" => set_bool!(m.mouse_keys.enabled),
        "mobility.mouse_keys.max_speed_px_per_sec" => {
            set_num!(MouseKeysSpeedPxPerSec, m.mouse_keys.max_speed_px_per_sec)
        }
        "mobility.mouse_keys.acceleration_ms" => {
            set_num!(MouseKeysAccelMs, m.mouse_keys.acceleration_ms)
        }
        "mobility.mouse_keys.ctrl_shift_adjusts_speed" => {
            set_bool!(m.mouse_keys.ctrl_shift_adjusts_speed)
        }
        "mobility.voice_control.enabled" => set_bool!(m.voice_control.enabled),
        "mobility.voice_control.language" => match unescape_config_string(value) {
            Some(x) if is_language_tag(&x) => {
                m.voice_control.language = x;
                true
            }
            _ => false,
        },
        "mobility.voice_control.require_wake_phrase" => {
            set_bool!(m.voice_control.require_wake_phrase)
        }
        "mobility.voice_control.wake_phrase" => match unescape_config_string(value) {
            Some(x)
                if !char_count_over(&x, MAX_WAKE_PHRASE_CHARS)
                    && !has_forbidden_text_char(&x)
                    && (x.is_empty() || (x.trim() == x && has_visible_alphanumeric(&x))) =>
            {
                m.voice_control.wake_phrase = x;
                true
            }
            _ => false,
        },
        "mobility.voice_control.allow_destructive_commands" => {
            set_bool!(m.voice_control.allow_destructive_commands)
        }
        "mobility.voice_control.confirm_destructive_commands" => {
            set_bool!(m.voice_control.confirm_destructive_commands)
        }
        "mobility.voice_control.show_command_overlay" => {
            set_bool!(m.voice_control.show_command_overlay)
        }
        "mobility.on_screen_keyboard" => set_bool!(m.on_screen_keyboard),
        "mobility.dwell_click.enabled" => set_bool!(m.dwell_click.enabled),
        "mobility.dwell_click.dwell_time_ms" => set_num!(DwellTimeMs, m.dwell_click.dwell_time_ms),
        "mobility.dwell_click.movement_tolerance_px" => {
            set_num!(DwellTolerancePx, m.dwell_click.movement_tolerance_px)
        }
        "agent.enabled" => set_bool!(a.enabled),
        "agent.default_permission" => match Permission::parse(value) {
            Some(x) => {
                a.default_permission = x;
                true
            }
            None => false,
        },
        "agent.allow_background_actions" => set_bool!(a.allow_background_actions),
        "agent.session_timeout_minutes" => {
            set_num!(SessionTimeoutMin, a.session_timeout_minutes)
        }
        "agent.audit.enabled" => set_bool!(a.audit.enabled),
        "agent.audit.log_allowed" => set_bool!(a.audit.log_allowed),
        "agent.audit.log_denied" => set_bool!(a.audit.log_denied),
        "agent.audit.log_asks" => set_bool!(a.audit.log_asks),
        "agent.audit.log_setting_changes" => set_bool!(a.audit.log_setting_changes),
        "agent.audit.redact_sensitive_content" => set_bool!(a.audit.redact_sensitive_content),
        "agent.audit.retention_days" => set_num!(AuditRetentionDays, a.audit.retention_days),
        "agent.audit.max_entries" => match parse_strict_unsigned(value, 7) {
            Some(x) if (100..=1_000_000).contains(&x) => {
                a.audit.max_entries = x as u32;
                true
            }
            _ => false,
        },
        _ => {
            if let Some(action_name) = key.strip_prefix("agent.grant.") {
                let Some(action) = AgentAction::parse(action_name) else {
                    return false;
                };
                let (perm_text, expiry) = match value.split_once('@') {
                    Some((p, e)) => match parse_strict_unsigned(e, 20) {
                        Some(x) => (p, Some(x)),
                        None => return false,
                    },
                    None => (value, None),
                };
                let Some(permission) = Permission::parse(perm_text) else {
                    return false;
                };
                if a.grants.len() >= MAX_GRANTS {
                    return false;
                }
                // Never overwrite an existing grant for the same
                // action: duplicate detection canonicalises keys
                // before this point, and this is the backstop so a
                // second grant line can never replace a Deny with
                // an Allow.
                if a.grants.iter().any(|g| g.action == action) {
                    return false;
                }
                a.grants.push(AgentGrant {
                    action,
                    permission,
                    expires_at_unix: expiry,
                });
                true
            } else {
                false
            }
        }
    }
}

// ---------------------------------------------------------------------
// Rows: the GUI page model, values from the actual settings
// ---------------------------------------------------------------------

/// How real a row's effect is today, rendered in its description so
/// a stored preference is never presented as a live host state.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Capability {
    /// Applied to the host by `apply_accessibility_with` on confirm.
    HostBackend,
    /// Applied by the Crabby shell where it renders.
    ShellApplied,
    /// Validated and stored; no consumer applies it yet.
    StoredOnly,
}

impl Capability {
    pub fn label(self) -> &'static str {
        match self {
            Capability::HostBackend => "applies to the host on confirm",
            Capability::ShellApplied => "applied by the Crabby shell",
            Capability::StoredOnly => "stored preference; not applied yet",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Section {
    Vision,
    Hearing,
    Mobility,
    AgentAccess,
}

impl Section {
    pub const ALL: [Section; 4] = [
        Section::Vision,
        Section::Hearing,
        Section::Mobility,
        Section::AgentAccess,
    ];
    pub fn title(self) -> &'static str {
        match self {
            Section::Vision => "Vision",
            Section::Hearing => "Hearing",
            Section::Mobility => "Mobility",
            Section::AgentAccess => "Agent access",
        }
    }
}

#[derive(Clone, PartialEq, Debug)]
pub enum RowKind {
    Info(String),
    Toggle {
        on: bool,
        locked: bool,
    },
    Choice {
        options: Vec<String>,
        selected: usize,
    },
    Stepper {
        label: String,
        frac: f32,
    },
}

#[derive(Clone, PartialEq, Debug)]
pub struct Row {
    pub id: &'static str,
    pub label: &'static str,
    pub desc: String,
    pub kind: RowKind,
    pub capability: Capability,
}

fn make_row(
    id: &'static str,
    label: &'static str,
    desc: &str,
    kind: RowKind,
    capability: Capability,
) -> Row {
    Row {
        id,
        label,
        desc: format!("{desc} ({})", capability.label()),
        kind,
        capability,
    }
}

fn toggle_row(
    id: &'static str,
    label: &'static str,
    desc: &str,
    on: bool,
    capability: Capability,
) -> Row {
    make_row(
        id,
        label,
        desc,
        RowKind::Toggle { on, locked: false },
        capability,
    )
}

fn stepper_row(
    id: &'static str,
    label: &'static str,
    desc: &str,
    value_label: String,
    frac: f32,
    capability: Capability,
) -> Row {
    make_row(
        id,
        label,
        desc,
        RowKind::Stepper {
            label: value_label,
            frac: frac.clamp(0.0, 1.0),
        },
        capability,
    )
}

fn choice_row(
    id: &'static str,
    label: &'static str,
    desc: &str,
    options: &[&str],
    selected: &str,
    capability: Capability,
) -> Row {
    make_row(
        id,
        label,
        desc,
        RowKind::Choice {
            options: options.iter().map(|o| o.to_string()).collect(),
            selected: options.iter().position(|o| *o == selected).unwrap_or(0),
        },
        capability,
    )
}

fn frac_of(value: i64, min: i64, max: i64) -> f32 {
    if max <= min {
        0.0
    } else {
        ((value - min) as f32 / (max - min) as f32).clamp(0.0, 1.0)
    }
}

/// Rows for one section, read from `s` (never from defaults), so
/// the page shows the user's actual stored values.
pub fn rows(section: Section, s: &AccessibilitySettings) -> Vec<Row> {
    use Capability::{HostBackend, ShellApplied, StoredOnly};
    let v = &s.vision;
    let h = &s.hearing;
    let m = &s.mobility;
    match section {
        Section::Vision => vec![
            choice_row(
                "vision.contrast_mode",
                "Contrast",
                "Off, built-in high contrast, or custom colours checked against WCAG AA",
                &["off", "high", "custom"],
                v.contrast_mode.as_str(),
                HostBackend,
            ),
            stepper_row(
                "vision.text_scale_pct",
                "Text scale",
                "System text size, 80-225% in 5% steps",
                format!("{}%", v.text_scale_pct),
                frac_of(
                    v.text_scale_pct as i64,
                    TextScalePct::MIN,
                    TextScalePct::MAX,
                ),
                HostBackend,
            ),
            toggle_row(
                "vision.bold_text",
                "Bold text",
                "Heavier text weight",
                v.bold_text,
                ShellApplied,
            ),
            stepper_row(
                "vision.text_spacing_pct",
                "Text spacing",
                "Line and letter spacing scale",
                format!("{}%", v.text_spacing_pct),
                frac_of(
                    v.text_spacing_pct as i64,
                    TextSpacingPct::MIN,
                    TextSpacingPct::MAX,
                ),
                ShellApplied,
            ),
            stepper_row(
                "vision.cursor_size_px",
                "Cursor size",
                "Pointer size in pixels",
                format!("{} px", v.cursor_size_px),
                frac_of(
                    v.cursor_size_px as i64,
                    CursorSizePx::MIN,
                    CursorSizePx::MAX,
                ),
                HostBackend,
            ),
            stepper_row(
                "vision.focus_indicator_px",
                "Focus indicator",
                "Keyboard focus ring thickness",
                format!("{} px", v.focus_indicator_px),
                frac_of(
                    v.focus_indicator_px as i64,
                    FocusIndicatorPx::MIN,
                    FocusIndicatorPx::MAX,
                ),
                ShellApplied,
            ),
            toggle_row(
                "vision.reduce_motion",
                "Reduce motion",
                "Minimise animation",
                v.reduce_motion,
                HostBackend,
            ),
            toggle_row(
                "vision.reduce_transparency",
                "Reduce transparency",
                "Opaque surfaces instead of glass",
                v.reduce_transparency,
                HostBackend,
            ),
            toggle_row(
                "vision.magnifier.enabled",
                "Magnifier",
                "Screen magnification; zoom must exceed 100% while on",
                v.magnifier.enabled,
                HostBackend,
            ),
            stepper_row(
                "vision.magnifier.zoom_pct",
                "Magnifier zoom",
                "100-1600% in 25% steps",
                format!("{}%", v.magnifier.zoom_pct),
                frac_of(
                    v.magnifier.zoom_pct as i64,
                    MagnifierZoomPct::MIN,
                    MagnifierZoomPct::MAX,
                ),
                HostBackend,
            ),
            choice_row(
                "vision.magnifier.mode",
                "Magnifier mode",
                "Full screen, lens, or docked",
                &["full_screen", "lens", "docked"],
                v.magnifier.mode.as_str(),
                StoredOnly,
            ),
            toggle_row(
                "vision.narrator.enabled",
                "Narrator",
                "Screen reader; needs a voice and volume above 0 while on",
                v.narrator.enabled,
                HostBackend,
            ),
            stepper_row(
                "vision.narrator.rate_wpm",
                "Narrator rate",
                "Speaking rate in words per minute",
                format!("{}", v.narrator.rate_wpm),
                frac_of(
                    v.narrator.rate_wpm as i64,
                    NarratorRateWpm::MIN,
                    NarratorRateWpm::MAX,
                ),
                StoredOnly,
            ),
            stepper_row(
                "vision.narrator.pitch_pct",
                "Narrator pitch",
                "Voice pitch scale",
                format!("{}%", v.narrator.pitch_pct),
                frac_of(
                    v.narrator.pitch_pct as i64,
                    NarratorPitchPct::MIN,
                    NarratorPitchPct::MAX,
                ),
                StoredOnly,
            ),
            stepper_row(
                "vision.narrator.volume_pct",
                "Narrator volume",
                "Speech volume",
                format!("{}%", v.narrator.volume_pct),
                frac_of(v.narrator.volume_pct as i64, VolumePct::MIN, VolumePct::MAX),
                StoredOnly,
            ),
            choice_row(
                "vision.narrator.verbosity",
                "Narrator verbosity",
                "How much context is announced",
                &["low", "normal", "high"],
                v.narrator.verbosity.as_str(),
                StoredOnly,
            ),
            toggle_row(
                "vision.color_filter.enabled",
                "Color filter",
                "Colour-vision filter; intensity must exceed 0% while on",
                v.color_filter.enabled,
                ShellApplied,
            ),
            choice_row(
                "vision.color_filter.kind",
                "Color filter kind",
                "Filter simulation applied by the shell",
                &[
                    "grayscale",
                    "inverted",
                    "protanopia",
                    "deuteranopia",
                    "tritanopia",
                    "achromatopsia",
                ],
                v.color_filter.kind.as_str(),
                ShellApplied,
            ),
            stepper_row(
                "vision.color_filter.intensity_pct",
                "Color filter intensity",
                "Blend strength",
                format!("{}%", v.color_filter.intensity_pct),
                frac_of(
                    v.color_filter.intensity_pct as i64,
                    ColorFilterIntensityPct::MIN,
                    ColorFilterIntensityPct::MAX,
                ),
                ShellApplied,
            ),
        ],
        Section::Hearing => vec![
            toggle_row(
                "hearing.captions.enabled",
                "Captions",
                "Caption text rendered by the shell",
                h.captions.enabled,
                ShellApplied,
            ),
            toggle_row(
                "hearing.live_captions",
                "Live captions",
                "Generate captions for audio without them; also turns captions on",
                h.captions.live_captions,
                StoredOnly,
            ),
            stepper_row(
                "hearing.captions.font_scale_pct",
                "Caption text size",
                "Caption font scale",
                format!("{}%", h.captions.font_scale_pct),
                frac_of(
                    h.captions.font_scale_pct as i64,
                    CaptionFontScalePct::MIN,
                    CaptionFontScalePct::MAX,
                ),
                ShellApplied,
            ),
            stepper_row(
                "hearing.captions.background_opacity_pct",
                "Caption background",
                "Caption background opacity",
                format!("{}%", h.captions.background_opacity_pct),
                frac_of(
                    h.captions.background_opacity_pct as i64,
                    CaptionOpacityPct::MIN,
                    CaptionOpacityPct::MAX,
                ),
                ShellApplied,
            ),
            choice_row(
                "hearing.captions.position",
                "Caption position",
                "Top or bottom of the screen",
                &["top", "bottom"],
                h.captions.position.as_str(),
                ShellApplied,
            ),
            toggle_row(
                "hearing.mono_audio",
                "Mono audio",
                "Down-mix stereo to mono; zeroes the balance",
                h.mono_audio,
                StoredOnly,
            ),
            stepper_row(
                "hearing.audio_balance_pct",
                "Audio balance",
                "-100% full left to 100% full right; no effect under mono",
                format!("{}%", h.audio_balance_pct),
                frac_of(
                    h.audio_balance_pct as i64,
                    AudioBalancePct::MIN,
                    AudioBalancePct::MAX,
                ),
                StoredOnly,
            ),
            toggle_row(
                "hearing.visual_alerts",
                "Visual alerts",
                "Banner or icon for sounds",
                h.visual_alerts,
                HostBackend,
            ),
            toggle_row(
                "hearing.flash_for_alerts",
                "Flash for alerts",
                "Flash the screen border; asks first (photosensitivity)",
                h.flash_for_alerts,
                HostBackend,
            ),
        ],
        Section::Mobility => vec![
            toggle_row(
                "mobility.sticky_keys",
                "Sticky keys",
                "Press modifiers one at a time",
                m.sticky_keys.enabled,
                HostBackend,
            ),
            toggle_row(
                "mobility.filter_keys.enabled",
                "Filter keys",
                "Ignore brief or repeated key presses; needs a delay or rate above 0",
                m.filter_keys.enabled,
                HostBackend,
            ),
            stepper_row(
                "mobility.filter_keys.slow_keys_delay_ms",
                "Slow keys delay",
                "Hold a key this long before it registers; 0 is off",
                format!("{} ms", m.filter_keys.slow_keys_delay_ms),
                frac_of(
                    m.filter_keys.slow_keys_delay_ms as i64,
                    FilterDelayMs::MIN,
                    FilterDelayMs::MAX,
                ),
                StoredOnly,
            ),
            stepper_row(
                "mobility.filter_keys.bounce_keys_delay_ms",
                "Bounce keys delay",
                "Ignore a repeat of the same key within this window; 0 is off",
                format!("{} ms", m.filter_keys.bounce_keys_delay_ms),
                frac_of(
                    m.filter_keys.bounce_keys_delay_ms as i64,
                    FilterDelayMs::MIN,
                    FilterDelayMs::MAX,
                ),
                StoredOnly,
            ),
            stepper_row(
                "mobility.filter_keys.repeat_delay_ms",
                "Repeat delay",
                "Delay before a held key repeats; 0 is the system default",
                format!("{} ms", m.filter_keys.repeat_delay_ms),
                frac_of(
                    m.filter_keys.repeat_delay_ms as i64,
                    FilterDelayMs::MIN,
                    FilterDelayMs::MAX,
                ),
                StoredOnly,
            ),
            stepper_row(
                "mobility.filter_keys.repeat_rate_per_sec",
                "Repeat rate",
                "Repeats per second once repeating; 0 is no auto-repeat",
                format!("{}/s", m.filter_keys.repeat_rate_per_sec),
                frac_of(
                    m.filter_keys.repeat_rate_per_sec as i64,
                    RepeatRatePerSec::MIN,
                    RepeatRatePerSec::MAX,
                ),
                StoredOnly,
            ),
            toggle_row(
                "mobility.mouse_keys.enabled",
                "Mouse keys",
                "Move the pointer from the keyboard",
                m.mouse_keys.enabled,
                HostBackend,
            ),
            stepper_row(
                "mobility.mouse_keys.max_speed_px_per_sec",
                "Mouse keys speed",
                "Maximum pointer speed in pixels per second",
                format!("{}", m.mouse_keys.max_speed_px_per_sec),
                frac_of(
                    m.mouse_keys.max_speed_px_per_sec as i64,
                    MouseKeysSpeedPxPerSec::MIN,
                    MouseKeysSpeedPxPerSec::MAX,
                ),
                StoredOnly,
            ),
            stepper_row(
                "mobility.mouse_keys.acceleration_ms",
                "Mouse keys acceleration",
                "Time to reach maximum speed",
                format!("{} ms", m.mouse_keys.acceleration_ms),
                frac_of(
                    m.mouse_keys.acceleration_ms as i64,
                    MouseKeysAccelMs::MIN,
                    MouseKeysAccelMs::MAX,
                ),
                StoredOnly,
            ),
            toggle_row(
                "mobility.voice_control.enabled",
                "Voice control",
                "Spoken commands; destructive commands always confirm",
                m.voice_control.enabled,
                StoredOnly,
            ),
            toggle_row(
                "mobility.on_screen_keyboard",
                "On-screen keyboard",
                "Touch keyboard",
                m.on_screen_keyboard,
                HostBackend,
            ),
            toggle_row(
                "mobility.dwell_click.enabled",
                "Dwell click",
                "Hover to click",
                m.dwell_click.enabled,
                ShellApplied,
            ),
            stepper_row(
                "mobility.dwell_click.dwell_time_ms",
                "Dwell time",
                "Hover this long over a target to click it",
                format!("{} ms", m.dwell_click.dwell_time_ms),
                frac_of(
                    m.dwell_click.dwell_time_ms as i64,
                    DwellTimeMs::MIN,
                    DwellTimeMs::MAX,
                ),
                ShellApplied,
            ),
            stepper_row(
                "mobility.dwell_click.movement_tolerance_px",
                "Dwell tolerance",
                "Pointer drift allowed during a dwell",
                format!("{} px", m.dwell_click.movement_tolerance_px),
                frac_of(
                    m.dwell_click.movement_tolerance_px as i64,
                    DwellTolerancePx::MIN,
                    DwellTolerancePx::MAX,
                ),
                ShellApplied,
            ),
        ],
        Section::AgentAccess => vec![
            toggle_row(
                "agent.enabled",
                "Agent access",
                "Let an agent act through accessibility APIs; asks first, audit log required",
                s.agent.enabled,
                ShellApplied,
            ),
            choice_row(
                "agent.default_permission",
                "Agent default permission",
                "For actions with no explicit grant; high-risk actions still ask",
                &["deny", "ask", "allow"],
                s.agent.default_permission.as_str(),
                ShellApplied,
            ),
            toggle_row(
                "agent.allow_background_actions",
                "Background agent actions",
                "Act while the user is not interacting; session capped at 120 minutes",
                s.agent.allow_background_actions,
                ShellApplied,
            ),
            stepper_row(
                "agent.session_timeout_minutes",
                "Agent session timeout",
                "An approved session lapses after this long",
                format!("{} min", s.agent.session_timeout_minutes),
                frac_of(
                    s.agent.session_timeout_minutes as i64,
                    SessionTimeoutMin::MIN,
                    SessionTimeoutMin::MAX,
                ),
                ShellApplied,
            ),
            stepper_row(
                "agent.audit.retention_days",
                "Audit retention",
                "How long agent audit entries are kept",
                format!("{} days", s.agent.audit.retention_days),
                frac_of(
                    s.agent.audit.retention_days as i64,
                    AuditRetentionDays::MIN,
                    AuditRetentionDays::MAX,
                ),
                ShellApplied,
            ),
            make_row(
                "agent.grants",
                "Agent grants",
                "Per-action grants; an agent can never change these",
                RowKind::Info(format!("{} grant(s)", s.agent.grants.len())),
                ShellApplied,
            ),
        ],
    }
}

// ---------------------------------------------------------------------
// Scope digests: bounded change / grant planning (counts only)
// ---------------------------------------------------------------------

/// Length-gated string-change judgement: strings compare
/// only when both fit `cap` bytes; an overlong side counts
/// as changed without being scanned or hashed, so forged
/// voice ids / wake phrases cost O(1) to judge.
fn scope_str_changed(a: &str, b: &str, cap: usize) -> bool {
    if a.len() > cap || b.len() > cap {
        return true;
    }
    a != b
}

fn scope_bump(count: &mut usize, changed: bool) {
    if changed {
        *count = count.saturating_add(1);
    }
}

/// Counts-only digest of what differs between two
/// accessibility configurations, for apply planning.
/// Never carries voice ids, language tags, or wake phrases:
/// per-section changed-field counts plus bounded grant
/// add/remove/modify counts. Grant identity is the action
/// enum (no strings); only the first
/// [`MAX_SCOPE_GRANT_SCAN`] grants per side are judged.
pub const MAX_SCOPE_GRANT_SCAN: usize = 64;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AccessibilityChangeDigest {
    pub vision_changed: usize,
    pub hearing_changed: usize,
    pub mobility_changed: usize,
    pub agent_changed: usize,
    pub grants_added: usize,
    pub grants_removed: usize,
    pub grants_modified: usize,
    pub duplicate_grants: usize,
    pub total_changed: usize,
    pub any_changed: bool,
    pub scan_truncated: bool,
}

impl AccessibilitySettings {
    /// Bounded change digest from `self` (current) to
    /// `other` (proposed). Deterministic section order;
    /// duplicate grants resolve to the most restrictive
    /// permission, matching enforcement.
    pub fn change_digest(&self, other: &AccessibilitySettings) -> AccessibilityChangeDigest {
        let mut d = AccessibilityChangeDigest::default();
        let (a, b) = (&self.vision, &other.vision);
        for changed in [
            a.contrast_mode != b.contrast_mode,
            a.custom_foreground != b.custom_foreground,
            a.custom_background != b.custom_background,
            a.custom_link != b.custom_link,
            a.text_scale_pct != b.text_scale_pct,
            a.bold_text != b.bold_text,
            a.text_spacing_pct != b.text_spacing_pct,
            a.cursor_size_px != b.cursor_size_px,
            a.focus_indicator_px != b.focus_indicator_px,
            a.reduce_motion != b.reduce_motion,
            a.reduce_transparency != b.reduce_transparency,
            a.magnifier != b.magnifier,
            a.color_filter != b.color_filter,
            a.narrator.enabled != b.narrator.enabled,
            a.narrator.start_at_sign_in != b.narrator.start_at_sign_in,
            scope_str_changed(
                &a.narrator.voice_id,
                &b.narrator.voice_id,
                MAX_VOICE_ID_CHARS,
            ),
            a.narrator.rate_wpm != b.narrator.rate_wpm,
            a.narrator.pitch_pct != b.narrator.pitch_pct,
            a.narrator.volume_pct != b.narrator.volume_pct,
            a.narrator.verbosity != b.narrator.verbosity,
            a.narrator.announce_punctuation != b.narrator.announce_punctuation,
            a.narrator.read_hovered_text != b.narrator.read_hovered_text,
            a.narrator.highlight_caret != b.narrator.highlight_caret,
        ] {
            scope_bump(&mut d.vision_changed, changed);
        }
        let (a, b) = (&self.hearing, &other.hearing);
        for changed in [
            a.mono_audio != b.mono_audio,
            a.audio_balance_pct != b.audio_balance_pct,
            a.visual_alerts != b.visual_alerts,
            a.flash_for_alerts != b.flash_for_alerts,
            a.captions.enabled != b.captions.enabled,
            a.captions.live_captions != b.captions.live_captions,
            scope_str_changed(
                &a.captions.language,
                &b.captions.language,
                MAX_LANGUAGE_TAG_BYTES,
            ),
            a.captions.font_scale_pct != b.captions.font_scale_pct,
            a.captions.foreground != b.captions.foreground,
            a.captions.background != b.captions.background,
            a.captions.background_opacity_pct != b.captions.background_opacity_pct,
            a.captions.position != b.captions.position,
            a.captions.show_speaker_labels != b.captions.show_speaker_labels,
            a.captions.filter_profanity != b.captions.filter_profanity,
        ] {
            scope_bump(&mut d.hearing_changed, changed);
        }
        let (a, b) = (&self.mobility, &other.mobility);
        for changed in [
            a.sticky_keys != b.sticky_keys,
            a.filter_keys != b.filter_keys,
            a.mouse_keys != b.mouse_keys,
            a.on_screen_keyboard != b.on_screen_keyboard,
            a.dwell_click != b.dwell_click,
            a.voice_control.enabled != b.voice_control.enabled,
            scope_str_changed(
                &a.voice_control.language,
                &b.voice_control.language,
                MAX_LANGUAGE_TAG_BYTES,
            ),
            a.voice_control.require_wake_phrase != b.voice_control.require_wake_phrase,
            scope_str_changed(
                &a.voice_control.wake_phrase,
                &b.voice_control.wake_phrase,
                MAX_WAKE_PHRASE_CHARS,
            ),
            a.voice_control.allow_destructive_commands
                != b.voice_control.allow_destructive_commands,
            a.voice_control.confirm_destructive_commands
                != b.voice_control.confirm_destructive_commands,
            a.voice_control.show_command_overlay != b.voice_control.show_command_overlay,
        ] {
            scope_bump(&mut d.mobility_changed, changed);
        }
        let (a, b) = (&self.agent, &other.agent);
        for changed in [
            a.enabled != b.enabled,
            a.default_permission != b.default_permission,
            a.allow_background_actions != b.allow_background_actions,
            a.session_timeout_minutes != b.session_timeout_minutes,
            a.audit != b.audit,
        ] {
            scope_bump(&mut d.agent_changed, changed);
        }
        d.scan_truncated =
            a.grants.len() > MAX_SCOPE_GRANT_SCAN || b.grants.len() > MAX_SCOPE_GRANT_SCAN;
        // Grant identity by action; duplicates keep the most
        // restrictive permission and are counted.
        let judged = |grants: &[AgentGrant], duplicates: &mut usize| {
            let mut by_action: [Option<AgentGrant>; AgentAction::ALL.len()] =
                [None; AgentAction::ALL.len()];
            for grant in grants.iter().take(MAX_SCOPE_GRANT_SCAN) {
                let idx = AgentAction::ALL
                    .iter()
                    .position(|action| *action == grant.action)
                    .unwrap_or(usize::MAX);
                if idx == usize::MAX {
                    continue;
                }
                match by_action[idx] {
                    None => by_action[idx] = Some(*grant),
                    Some(old) => {
                        *duplicates = duplicates.saturating_add(1);
                        if grant.permission.restrictiveness() > old.permission.restrictiveness() {
                            by_action[idx] = Some(*grant);
                        }
                    }
                }
            }
            by_action
        };
        let mine = judged(&a.grants, &mut d.duplicate_grants);
        let theirs = judged(&b.grants, &mut d.duplicate_grants);
        for idx in 0..AgentAction::ALL.len() {
            match (mine[idx], theirs[idx]) {
                (None, Some(_)) => d.grants_added = d.grants_added.saturating_add(1),
                (Some(_), None) => d.grants_removed = d.grants_removed.saturating_add(1),
                (Some(old), Some(new)) => {
                    if old.permission != new.permission
                        || old.expires_at_unix != new.expires_at_unix
                    {
                        d.grants_modified = d.grants_modified.saturating_add(1);
                    }
                }
                (None, None) => {}
            }
        }
        d.total_changed = d
            .vision_changed
            .saturating_add(d.hearing_changed)
            .saturating_add(d.mobility_changed)
            .saturating_add(d.agent_changed)
            .saturating_add(d.grants_added)
            .saturating_add(d.grants_removed)
            .saturating_add(d.grants_modified);
        d.any_changed = d.total_changed > 0;
        d
    }

    /// Counts-only digest of the agent-grant posture as of
    /// `now_unix`: permission and risk tallies, expiry,
    /// duplicates, and grants that exceed their
    /// [`permission_cap`]. Scans at most
    /// [`MAX_SCOPE_GRANT_SCAN`] grants; no action names or
    /// user content are carried.
    pub fn agent_grant_digest(&self, now_unix: u64) -> AgentGrantDigest {
        let a = &self.agent;
        let mut d = AgentGrantDigest {
            agent_enabled: a.enabled,
            background_actions_allowed: a.allow_background_actions,
            audit_enabled: a.audit.enabled,
            audit_redacts_sensitive: a.audit.redact_sensitive_content,
            grants_total: a.grants.len(),
            scan_truncated: a.grants.len() > MAX_SCOPE_GRANT_SCAN,
            over_grant_cap: a.grants.len() > MAX_GRANTS,
            ..AgentGrantDigest::default()
        };
        let mut seen = [false; AgentAction::ALL.len()];
        for grant in a.grants.iter().take(MAX_SCOPE_GRANT_SCAN) {
            match grant.permission {
                Permission::Allow => d.allow_grants = d.allow_grants.saturating_add(1),
                Permission::Ask => d.ask_grants = d.ask_grants.saturating_add(1),
                Permission::Deny => d.deny_grants = d.deny_grants.saturating_add(1),
            }
            match grant.action.risk() {
                RiskLevel::Low => d.low_risk_grants = d.low_risk_grants.saturating_add(1),
                RiskLevel::Medium => d.medium_risk_grants = d.medium_risk_grants.saturating_add(1),
                RiskLevel::High => d.high_risk_grants = d.high_risk_grants.saturating_add(1),
                RiskLevel::Critical => {
                    d.critical_risk_grants = d.critical_risk_grants.saturating_add(1)
                }
            }
            if grant.is_expired(now_unix) {
                d.expired_grants = d.expired_grants.saturating_add(1);
            } else if grant.expires_at_unix.is_some() {
                d.expiring_grants = d.expiring_grants.saturating_add(1);
            } else {
                d.permanent_grants = d.permanent_grants.saturating_add(1);
            }
            if grant.permission.restrictiveness() < permission_cap(grant.action).restrictiveness() {
                d.over_cap_grants = d.over_cap_grants.saturating_add(1);
            }
            if grant.action.is_sensitive_content() && grant.permission == Permission::Allow {
                d.sensitive_allow_grants = d.sensitive_allow_grants.saturating_add(1);
            }
            if let Some(idx) = AgentAction::ALL
                .iter()
                .position(|action| *action == grant.action)
            {
                if seen[idx] {
                    d.duplicate_grants = d.duplicate_grants.saturating_add(1);
                } else {
                    seen[idx] = true;
                    d.distinct_actions = d.distinct_actions.saturating_add(1);
                }
            }
        }
        d
    }
}

/// See [`AccessibilitySettings::agent_grant_digest`].
/// Counts and bools only.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AgentGrantDigest {
    pub agent_enabled: bool,
    pub background_actions_allowed: bool,
    pub audit_enabled: bool,
    pub audit_redacts_sensitive: bool,
    pub grants_total: usize,
    pub distinct_actions: usize,
    pub allow_grants: usize,
    pub ask_grants: usize,
    pub deny_grants: usize,
    pub low_risk_grants: usize,
    pub medium_risk_grants: usize,
    pub high_risk_grants: usize,
    pub critical_risk_grants: usize,
    pub expired_grants: usize,
    pub expiring_grants: usize,
    pub permanent_grants: usize,
    pub duplicate_grants: usize,
    pub over_cap_grants: usize,
    pub sensitive_allow_grants: usize,
    pub over_grant_cap: bool,
    pub scan_truncated: bool,
}

#[cfg(test)]
mod scope_digest_tests {
    use super::*;

    #[test]
    fn change_digest_identical_is_quiet_and_counts_sections() {
        let a = AccessibilitySettings::default();
        assert!(!a.change_digest(&a.clone()).any_changed);
        let mut b = a.clone();
        b.vision.bold_text = true;
        b.hearing.mono_audio = true;
        b.mobility.on_screen_keyboard = true;
        b.agent.enabled = true;
        let d = a.change_digest(&b);
        assert_eq!(d.vision_changed, 1);
        assert_eq!(d.hearing_changed, 1);
        assert_eq!(d.mobility_changed, 1);
        assert_eq!(d.agent_changed, 1);
        assert_eq!(d.total_changed, 4);
    }

    #[test]
    fn change_digest_grant_add_remove_modify_duplicate() {
        let mut a = AccessibilitySettings::default();
        a.agent.grants = vec![
            AgentGrant::new(AgentAction::ToggleMagnifier, Permission::Allow),
            AgentGrant::new(AgentAction::ToggleNarrator, Permission::Ask),
        ];
        let mut b = a.clone();
        b.agent.grants = vec![
            AgentGrant::new(AgentAction::ToggleMagnifier, Permission::Deny),
            AgentGrant::new(AgentAction::ToggleMagnifier, Permission::Allow),
            AgentGrant::new(AgentAction::AnnounceMessage, Permission::Allow),
        ];
        let d = a.change_digest(&b);
        assert_eq!(d.grants_added, 1);
        assert_eq!(d.grants_removed, 1);
        assert_eq!(d.grants_modified, 1);
        assert_eq!(d.duplicate_grants, 1);
    }

    #[test]
    fn change_digest_forged_overlong_strings_not_compared() {
        let mut a = AccessibilitySettings::default();
        let huge = "w".repeat(1_000_000);
        a.mobility.voice_control.wake_phrase = huge.clone();
        a.vision.narrator.voice_id = huge;
        let b = a.clone();
        let d = a.change_digest(&b);
        // Overlong on both sides: conservatively changed,
        // never scanned for equality.
        assert_eq!(d.mobility_changed, 1);
        assert_eq!(d.vision_changed, 1);
        let mut c = AccessibilitySettings::default();
        c.hearing.captions.language = "\u{1f600}".repeat(1_000);
        assert!(
            AccessibilitySettings::default()
                .change_digest(&c)
                .any_changed
        );
    }

    #[test]
    fn grant_digest_counts_risk_expiry_duplicates_and_caps() {
        let mut s = AccessibilitySettings::default();
        let d = s.agent_grant_digest(1_000);
        assert_eq!(d.grants_total, 0);
        assert!(!d.agent_enabled);
        s.agent.enabled = true;
        s.agent.grants = vec![
            AgentGrant::new(AgentAction::ReadScreenText, Permission::Allow),
            AgentGrant {
                action: AgentAction::ControlPointer,
                permission: Permission::Allow,
                expires_at_unix: Some(500),
            },
            AgentGrant {
                action: AgentAction::AnnounceMessage,
                permission: Permission::Ask,
                expires_at_unix: Some(2_000),
            },
            AgentGrant::new(AgentAction::AnnounceMessage, Permission::Deny),
            AgentGrant::new(AgentAction::ChangeAgentPermissions, Permission::Allow),
        ];
        let d = s.agent_grant_digest(1_000);
        assert_eq!(d.grants_total, 5);
        assert_eq!(d.distinct_actions, 4);
        assert_eq!(d.allow_grants, 3);
        assert_eq!(d.duplicate_grants, 1);
        assert_eq!(d.expired_grants, 1);
        assert_eq!(d.expiring_grants, 1);
        assert_eq!(d.permanent_grants, 3);
        // ControlPointer Allow exceeds its Ask cap and
        // ChangeAgentPermissions Allow exceeds its Deny cap.
        assert_eq!(d.over_cap_grants, 2);
        assert_eq!(d.sensitive_allow_grants, 1);
        assert_eq!(d.critical_risk_grants, 1);
        assert!(!d.over_grant_cap);
    }

    #[test]
    fn grant_digest_truncates_forged_flood() {
        let mut s = AccessibilitySettings::default();
        s.agent.grants = (0..10_000)
            .map(|_| AgentGrant::new(AgentAction::AnnounceMessage, Permission::Allow))
            .collect();
        let d = s.agent_grant_digest(0);
        assert!(d.scan_truncated);
        assert!(d.over_grant_cap);
        assert_eq!(d.allow_grants, MAX_SCOPE_GRANT_SCAN);
        assert_eq!(d.duplicate_grants, MAX_SCOPE_GRANT_SCAN - 1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn codes(result: Result<(), Vec<ValidationError>>) -> Vec<&'static str> {
        result.unwrap_err().iter().map(|e| e.code).collect()
    }

    #[test]
    fn defaults_and_presets_are_valid() {
        assert!(AccessibilitySettings::default().validate().is_ok());
        assert!(AccessibilitySettings::low_vision_preset()
            .validate()
            .is_ok());
        assert!(AccessibilitySettings::hearing_preset().validate().is_ok());
        assert!(AccessibilitySettings::mobility_preset().validate().is_ok());
        assert!(AccessibilitySettings::default().warnings().is_empty());
        assert!(AccessibilitySettings::default()
            .enabled_features()
            .is_empty());
    }

    #[test]
    fn wcag_contrast_known_values() {
        assert!((Rgb::BLACK.contrast_ratio(Rgb::WHITE) - 21.0).abs() < 0.01);
        assert!((Rgb::WHITE.contrast_ratio(Rgb::WHITE) - 1.0).abs() < 0.001);
        // Symmetry.
        let grey = Rgb::parse_hex("#767676").unwrap();
        assert!((grey.contrast_ratio(Rgb::WHITE) - Rgb::WHITE.contrast_ratio(grey)).abs() < 1e-6);
        // #767676 is the classic lightest grey passing AA on white;
        // one step lighter, #777777, fails.
        assert!(grey.meets(Rgb::WHITE, WcagLevel::Aa, TextUsage::Normal));
        assert!(!Rgb::parse_hex("#777777").unwrap().meets(
            Rgb::WHITE,
            WcagLevel::Aa,
            TextUsage::Normal
        ));
        assert_eq!(
            contrast_rating(Rgb::BLACK, Rgb::WHITE, TextUsage::Normal),
            Some(WcagLevel::Aaa)
        );
        assert_eq!(
            contrast_rating(grey, Rgb::WHITE, TextUsage::Normal),
            Some(WcagLevel::Aa)
        );
        assert_eq!(
            contrast_rating(Rgb::WHITE, Rgb::WHITE, TextUsage::Normal),
            None
        );
        assert!(is_large_text(18.0, false));
        assert!(is_large_text(14.0, true));
        assert!(!is_large_text(14.0, false));
    }

    #[test]
    fn hex_parsing() {
        assert_eq!(Rgb::parse_hex("#0f8"), Some(Rgb::new(0, 255, 136)));
        assert_eq!(Rgb::parse_hex("0645AD"), Some(Rgb::new(6, 69, 173)));
        assert_eq!(Rgb::parse_hex("#12345"), None);
        assert_eq!(Rgb::parse_hex("#gggggg"), None);
        assert_eq!(Rgb::parse_hex(""), None);
        assert_eq!(Rgb::new(6, 69, 173).to_hex(), "#0645ad");
    }

    #[test]
    fn custom_contrast_must_clear_aa_and_high_must_clear_aaa() {
        let mut s = AccessibilitySettings::default();
        s.vision.contrast_mode = ContrastMode::Custom;
        s.vision.custom_foreground = Rgb::parse_hex("#777777").unwrap();
        assert!(codes(s.validate()).contains(&"insufficient_contrast"));

        // #767676 passes AA (custom) but not AAA (high).
        s.vision.custom_foreground = Rgb::parse_hex("#767676").unwrap();
        assert!(s.validate().is_ok());
        s.vision.contrast_mode = ContrastMode::High;
        assert!(codes(s.validate()).contains(&"insufficient_contrast"));
    }

    #[test]
    fn vision_ranges_and_no_ops() {
        let mut s = AccessibilitySettings::default();
        s.vision.text_scale_pct = 103;
        s.vision.magnifier.enabled = true;
        s.vision.magnifier.zoom_pct = 100;
        s.vision.narrator.enabled = true;
        s.vision.narrator.voice_id = "  ".into();
        s.vision.narrator.volume_pct = 0;
        s.vision.color_filter.enabled = true;
        s.vision.color_filter.intensity_pct = 0;
        let found = codes(s.validate());
        assert!(found.contains(&"invalid_step"));
        assert_eq!(found.iter().filter(|c| **c == "no_op").count(), 3);
        assert!(found.contains(&"required"));
    }

    #[test]
    fn hearing_rules() {
        let mut s = AccessibilitySettings::hearing_preset();
        s.hearing.audio_balance_pct = 40; // mono is on in the preset
        s.hearing.captions.language = "english!".into();
        s.hearing.captions.foreground = Rgb::parse_hex("#777777").unwrap();
        s.hearing.captions.background = Rgb::WHITE;
        let found = codes(s.validate());
        assert!(found.contains(&"conflicts_with_mono"));
        assert!(found.contains(&"invalid_language"));
        assert!(found.contains(&"insufficient_contrast"));
        assert!(is_language_tag("en"));
        assert!(is_language_tag("zh-Hant-TW"));
        assert!(!is_language_tag("e"));
        assert!(!is_language_tag("en-"));
    }

    #[test]
    fn mobility_rules() {
        let mut s = AccessibilitySettings::default();
        s.mobility.filter_keys.enabled = true; // all zeros: no-op
        s.mobility.voice_control.enabled = true;
        s.mobility.voice_control.require_wake_phrase = true;
        s.mobility.voice_control.allow_destructive_commands = true;
        s.mobility.voice_control.confirm_destructive_commands = false;
        let found = codes(s.validate());
        assert!(found.contains(&"no_op"));
        assert!(found.contains(&"required"));
        assert!(found.contains(&"confirmation_required"));
    }

    #[test]
    fn agent_requires_audit_and_caps_allow() {
        let mut s = AccessibilitySettings::default();
        s.agent.enabled = true;
        s.agent.audit.enabled = false;
        s.agent.grants = vec![
            AgentGrant::new(AgentAction::ControlPointer, Permission::Allow),
            AgentGrant::new(AgentAction::ChangeAgentPermissions, Permission::Ask),
            AgentGrant::new(AgentAction::ReadScreenText, Permission::Allow),
            AgentGrant::new(AgentAction::ReadScreenText, Permission::Deny),
        ];
        let found = codes(s.validate());
        assert!(found.contains(&"audit_required"));
        assert!(found.contains(&"allow_exceeds_cap"));
        assert!(found.contains(&"ungrantable_action"));
        assert!(found.contains(&"duplicate_grant"));
    }

    #[test]
    fn sensitive_allow_requires_redaction() {
        let mut s = AccessibilitySettings::default();
        s.agent.enabled = true;
        s.agent.audit.redact_sensitive_content = false;
        s.agent
            .grants
            .push(AgentGrant::new(AgentAction::DictateText, Permission::Allow));
        assert!(codes(s.validate()).contains(&"redaction_required"));
    }

    #[test]
    fn decision_logic() {
        let mut agent = AgentAccessSettings::default();
        // Disabled: everything denied, even low-risk reads.
        assert_eq!(
            agent.decision(AgentAction::ReadAccessibilityTree, 100),
            Permission::Deny
        );
        agent.enabled = true;
        agent.default_permission = Permission::Allow;
        // Default-allow is still capped for high/critical risk.
        assert_eq!(
            agent.decision(AgentAction::ReadAccessibilityTree, 100),
            Permission::Allow
        );
        assert_eq!(
            agent.decision(AgentAction::ControlPointer, 100),
            Permission::Ask
        );
        assert_eq!(
            agent.decision(AgentAction::ChangeAgentPermissions, 100),
            Permission::Deny
        );
        // An explicit deny beats the permissive default.
        agent.grants.push(AgentGrant::new(
            AgentAction::ReadScreenText,
            Permission::Deny,
        ));
        assert_eq!(
            agent.decision(AgentAction::ReadScreenText, 100),
            Permission::Deny
        );
        // An expired grant falls back to the default.
        agent.grants.push(AgentGrant {
            action: AgentAction::ToggleMagnifier,
            permission: Permission::Deny,
            expires_at_unix: Some(50),
        });
        assert_eq!(
            agent.decision(AgentAction::ToggleMagnifier, 100),
            Permission::Allow
        );
    }

    #[test]
    fn expired_grants_fail_validation_at_a_clock() {
        let mut s = AccessibilitySettings::default();
        s.agent.enabled = true;
        s.agent.grants.push(AgentGrant {
            action: AgentAction::AnnounceMessage,
            permission: Permission::Allow,
            expires_at_unix: Some(50),
        });
        assert!(s.validate().is_ok(), "no clock, no expiry check");
        assert!(codes(s.validate_at(100)).contains(&"grant_expired"));
        assert!(s.validate_at(10).is_ok());
    }

    #[test]
    fn audit_logging_and_redaction() {
        let audit = AuditConfig::default();
        assert!(audit.should_log(AgentAction::ControlPointer, Permission::Ask));
        assert!(audit.should_log(AgentAction::ChangeAccessibilitySetting, Permission::Deny));
        let off = AuditConfig {
            enabled: false,
            ..audit
        };
        assert!(!off.should_log(AgentAction::ControlPointer, Permission::Allow));

        let entry = AuditEntry {
            timestamp_unix: 1,
            action: AgentAction::ReadScreenText,
            decision: Permission::Allow,
            detail: "user's private document".into(),
        };
        assert_eq!(entry.redacted_detail(&audit), "[redacted]");
        let unredacted = AuditConfig {
            redact_sensitive_content: false,
            ..audit
        };
        assert_eq!(
            entry.redacted_detail(&unredacted),
            "user's private document"
        );
    }

    #[test]
    fn normalized_repairs_in_the_safe_direction() {
        let mut s = AccessibilitySettings::default();
        s.vision.text_scale_pct = 999;
        s.hearing.mono_audio = true;
        s.hearing.audio_balance_pct = -80;
        s.agent.enabled = true;
        s.agent.audit.enabled = false;
        s.agent.grants = vec![
            AgentGrant::new(AgentAction::ControlPointer, Permission::Allow),
            AgentGrant::new(AgentAction::ReadScreenText, Permission::Allow),
            AgentGrant::new(AgentAction::ReadScreenText, Permission::Deny),
            AgentGrant::new(AgentAction::ChangeAgentPermissions, Permission::Allow),
        ];
        let s = s.normalized();
        assert_eq!(s.vision.text_scale_pct, 225);
        assert_eq!(s.hearing.audio_balance_pct, 0);
        assert!(s.agent.audit.enabled);
        assert_eq!(s.agent.grants.len(), 2);
        assert_eq!(
            s.agent.decision(AgentAction::ControlPointer, 0),
            Permission::Ask
        );
        assert_eq!(
            s.agent.decision(AgentAction::ReadScreenText, 0),
            Permission::Deny,
            "duplicate grants collapse to the most restrictive"
        );
        assert!(s.validate().is_ok());
    }

    #[test]
    fn warnings_flag_feedback_loop_and_double_inversion() {
        let mut s = AccessibilitySettings::default();
        s.vision.narrator.enabled = true;
        s.mobility.voice_control.enabled = true;
        s.vision.contrast_mode = ContrastMode::High;
        s.vision.color_filter.enabled = true;
        s.vision.color_filter.kind = ColorFilterKind::Inverted;
        let found: Vec<_> = s.warnings().iter().map(|w| w.code).collect();
        assert!(found.contains(&"audio_feedback_loop"));
        assert!(found.contains(&"double_inversion"));
        // Warnings do not make the config invalid.
        assert!(s.validate().is_ok());
    }

    #[test]
    fn enum_string_round_trips() {
        for mode in [ContrastMode::Off, ContrastMode::High, ContrastMode::Custom] {
            assert_eq!(ContrastMode::parse(mode.as_str()), Some(mode));
        }
        for kind in [
            ColorFilterKind::Grayscale,
            ColorFilterKind::Inverted,
            ColorFilterKind::Protanopia,
            ColorFilterKind::Deuteranopia,
            ColorFilterKind::Tritanopia,
            ColorFilterKind::Achromatopsia,
        ] {
            assert_eq!(ColorFilterKind::parse(kind.as_str()), Some(kind));
        }
        for action in AgentAction::ALL {
            assert_eq!(AgentAction::parse(action.as_str()), Some(action));
        }
        for permission in [Permission::Deny, Permission::Ask, Permission::Allow] {
            assert_eq!(Permission::parse(permission.as_str()), Some(permission));
        }
        assert_eq!(MagnifierMode::parse("lens"), Some(MagnifierMode::Lens));
        assert_eq!(
            NarratorVerbosity::parse("high"),
            Some(NarratorVerbosity::High)
        );
        assert_eq!(CaptionPosition::parse("top"), Some(CaptionPosition::Top));
        assert_eq!(Permission::parse("sometimes"), None);
    }

    #[test]
    fn enabled_features_summarises_sections() {
        let mut s = AccessibilitySettings::low_vision_preset();
        s.hearing.captions.enabled = true;
        s.mobility.sticky_keys.enabled = true;
        let features = s.enabled_features();
        for expected in [
            "contrast",
            "text_size",
            "magnifier",
            "captions",
            "sticky_keys",
        ] {
            assert!(features.contains(&expected), "missing {expected}");
        }
        assert!(!features.contains(&"agent_access"));
    }
}

// ---------------------------------------------------------------------
// Backend executor: apply accessibility settings to the host
// ---------------------------------------------------------------------
//
// Linux: GNOME a11y/interface/wm gsettings with read-back.
// Windows: the HKCU values that are documented and user-scoped
// (text scale, cursor base size, transparency, sticky-keys flags);
// narrator/magnifier/captions have no stock command and are refused
// by name. macOS: com.apple.universalaccess defaults where a real
// key exists; TCC-protected features are refused, never scripted
// around. Crabby's own chrome (contrast palette, captions, dwell
// click) is painted/applied by the shell regardless.

use crate::settings_backends::{CommandRunner, HostApply, HostOutcome};
use crate::settings_personalization::OsKind;

pub fn apply_accessibility_with(
    runner: &dyn CommandRunner,
    os: OsKind,
    s: &AccessibilitySettings,
) -> HostOutcome {
    let mut a = HostApply::new();
    let v = &s.vision;
    let h = &s.hearing;
    let m = &s.mobility;
    match os {
        OsKind::Linux => {
            let apps = "org.gnome.desktop.a11y.applications";
            a.gsettings_bool(
                runner,
                "screen magnifier",
                apps,
                "screen-magnifier-enabled",
                v.magnifier.enabled,
            );
            a.gsettings_bool(
                runner,
                "screen reader",
                apps,
                "screen-reader-enabled",
                v.narrator.enabled,
            );
            a.gsettings_bool(
                runner,
                "on-screen keyboard",
                apps,
                "screen-keyboard-enabled",
                m.on_screen_keyboard,
            );
            let iface = "org.gnome.desktop.interface";
            // Host legs receive validated-range values even from
            // a forged struct; validate() refusal is not a
            // licence to send an unbounded value to the host.
            a.gsettings(
                runner,
                "text scaling",
                iface,
                "text-scaling-factor",
                &format!("{:.2}", f64::from(v.text_scale_pct.clamp(80, 225)) / 100.0),
            );
            a.gsettings(
                runner,
                "cursor size",
                iface,
                "cursor-size",
                &v.cursor_size_px.clamp(16, 128).to_string(),
            );
            a.gsettings_bool(
                runner,
                "animations",
                iface,
                "enable-animations",
                !v.reduce_motion,
            );
            a.gsettings_bool(
                runner,
                "high contrast",
                "org.gnome.desktop.a11y.interface",
                "high-contrast",
                v.contrast_mode == ContrastMode::High,
            );
            if v.contrast_mode == ContrastMode::Custom {
                a.leg_refused(
                    "custom contrast colours",
                    "GNOME high-contrast is a fixed theme; custom palette stays Crabby chrome",
                );
            }
            a.gsettings(
                runner,
                "magnifier zoom",
                "org.gnome.desktop.a11y.magnifier",
                "mag-factor",
                &format!(
                    "{:.2}",
                    f64::from(v.magnifier.zoom_pct.clamp(100, 1600)) / 100.0
                ),
            );
            let kb = "org.gnome.desktop.a11y.keyboard";
            a.gsettings_bool(
                runner,
                "sticky keys",
                kb,
                "stickykeys-enable",
                m.sticky_keys.enabled,
            );
            a.gsettings_bool(
                runner,
                "slow keys",
                kb,
                "slowkeys-enable",
                m.filter_keys.enabled && m.filter_keys.slow_keys_delay_ms > 0,
            );
            a.gsettings_bool(
                runner,
                "bounce keys",
                kb,
                "bouncekeys-enable",
                m.filter_keys.enabled && m.filter_keys.bounce_keys_delay_ms > 0,
            );
            a.gsettings_bool(
                runner,
                "mouse keys",
                kb,
                "mousekeys-enable",
                m.mouse_keys.enabled,
            );
            a.gsettings_bool(
                runner,
                "visual bell",
                "org.gnome.desktop.wm.preferences",
                "visual-bell",
                h.visual_alerts,
            );
            if h.visual_alerts {
                a.gsettings(
                    runner,
                    "visual bell type",
                    "org.gnome.desktop.wm.preferences",
                    "visual-bell-type",
                    if h.flash_for_alerts {
                        "fullscreen-flash"
                    } else {
                        "frame-flash"
                    },
                );
            }
            a.leg_refused(
                "captions",
                "no stock GNOME caption setting; Crabby renders captions itself",
            );
            a.leg_refused(
                "colour filter",
                "GNOME colour filters need a compositor shader; Crabby applies its own",
            );
            a.leg_refused(
                "mono audio / balance",
                "audio routing belongs to Sound settings, not duplicated here",
            );
            a.leg_refused(
                "voice control / dwell click",
                "no stock host setting; Crabby shell applies them",
            );
        }
        OsKind::Windows => {
            a.reg_dword(
                runner,
                "text scale",
                r"HKCU\Software\Microsoft\Accessibility",
                "TextScaleFactor",
                u32::from(v.text_scale_pct.clamp(80, 225)),
            );
            a.reg_dword(
                runner,
                "cursor base size",
                r"HKCU\Control Panel\Cursors",
                "CursorBaseSize",
                u32::from(v.cursor_size_px.clamp(16, 128)),
            );
            a.reg_dword(
                runner,
                "transparency effects",
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",
                "EnableTransparency",
                u32::from(!v.reduce_transparency),
            );
            // StickyKeys Flags: 510 = on (with shortcut), 506 = off.
            a.reg_string(
                runner,
                "sticky keys",
                r"HKCU\Control Panel\Accessibility\StickyKeys",
                "Flags",
                if m.sticky_keys.enabled { "510" } else { "506" },
            );
            a.leg_refused(
                "narrator",
                "no stock command; Narrator is configured in Windows Settings",
            );
            a.leg_refused(
                "magnifier",
                "no stock command; Magnifier is configured in Windows Settings",
            );
            a.leg_refused(
                "high contrast",
                "Windows high contrast is a theme file switch; Crabby does not rewrite themes",
            );
            a.leg_refused(
                "captions / colour filter / mono audio",
                "no stock unprivileged command; Crabby applies its own where it renders",
            );
            a.leg_refused(
                "filter/mouse keys",
                "Flags bitfields are undocumented; not rewritten blind",
            );
        }
        OsKind::MacOs => {
            let ua = "com.apple.universalaccess";
            a.defaults_bool(runner, "reduce motion", ua, "reduceMotion", v.reduce_motion);
            a.defaults_bool(
                runner,
                "reduce transparency",
                ua,
                "reduceTransparency",
                v.reduce_transparency,
            );
            a.defaults_bool(
                runner,
                "increase contrast",
                ua,
                "increaseContrast",
                v.contrast_mode == ContrastMode::High,
            );
            if v.contrast_mode == ContrastMode::Custom {
                a.leg_refused(
                    "custom contrast colours",
                    "macOS contrast is a fixed palette; custom colours stay Crabby chrome",
                );
            }
            a.defaults(
                runner,
                "cursor size",
                ua,
                "mouseDriverCursorSize",
                "-float",
                &format!(
                    "{:.2}",
                    (f64::from(v.cursor_size_px.clamp(16, 128)) / 32.0).clamp(1.0, 4.0)
                ),
            );
            a.defaults_bool(
                runner,
                "sticky keys",
                ua,
                "stickyKey",
                m.sticky_keys.enabled,
            );
            a.defaults_bool(
                runner,
                "slow keys",
                ua,
                "slowKey",
                m.filter_keys.enabled && m.filter_keys.slow_keys_delay_ms > 0,
            );
            a.defaults_bool(
                runner,
                "mouse keys",
                ua,
                "mouseDriver",
                m.mouse_keys.enabled,
            );
            a.leg_refused(
                "voice-over / narrator",
                "VoiceOver is TCC/System-Settings controlled; not scripted around",
            );
            a.leg_refused(
                "magnifier zoom",
                "macOS zoom is protected accessibility state; not rewritten",
            );
            a.leg_refused(
                "captions / colour filter / mono audio",
                "no verifiable defaults key; Crabby applies its own where it renders",
            );
            a.leg_refused(
                "text scaling",
                "macOS has no global text-scale defaults key; per-app only",
            );
        }
        OsKind::Other => {
            a.leg_refused(
                "accessibility settings",
                "no host accessibility backend known for this OS",
            );
        }
    }
    a.finish("Accessibility")
}

#[cfg(test)]
mod executor_tests {
    use super::*;
    use crate::settings_backends::{CommandOutput, HostStatus, MockRunner};

    #[test]
    fn linux_a11y_legs_apply_and_refuse_honestly() {
        let mut s = AccessibilitySettings::default();
        s.vision.text_scale_pct = 125;
        s.mobility.sticky_keys.enabled = true;
        let probe = apply_accessibility_with(&MockRunner::new(), OsKind::Linux, &s);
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
        let out = apply_accessibility_with(&mock, OsKind::Linux, &s);
        assert_eq!(out.status, HostStatus::Partial, "{}", out.message);
        assert!(out.applied_legs >= 12, "{}", out.message);
        assert!(out.message.contains("captions"), "{}", out.message);
        // The 125% text scale really went out as 1.25.
        assert!(out
            .attempted
            .iter()
            .any(|a| a.contains(&"1.25".to_string())));
    }

    #[test]
    fn windows_and_mac_a11y() {
        let s = AccessibilitySettings::default();
        let out = apply_accessibility_with(&MockRunner::new(), OsKind::Windows, &s);
        assert!(out.attempted.iter().all(|a| a[0] == "reg"));
        assert!(out.message.contains("narrator"), "{}", out.message);
        let mock = MockRunner::new().on(
            &[
                "reg",
                "add",
                r"HKCU\Software\Microsoft\Accessibility",
                "/v",
                "TextScaleFactor",
                "/t",
                "REG_DWORD",
                "/d",
                &s.vision.text_scale_pct.to_string(),
                "/f",
            ],
            CommandOutput::ok(""),
        );
        let out = apply_accessibility_with(&mock, OsKind::Windows, &s);
        assert_eq!(out.applied_legs, 1, "{}", out.message);

        let out = apply_accessibility_with(&MockRunner::new(), OsKind::MacOs, &s);
        assert!(out.attempted.iter().all(|a| a[0] == "defaults"));
        assert!(out.message.contains("voice-over"), "{}", out.message);

        let out = apply_accessibility_with(&MockRunner::new(), OsKind::Other, &s);
        assert_eq!(out.status, HostStatus::Refused);
        assert!(out.attempted.is_empty());
    }
}

#[cfg(test)]
mod proof18_tests {
    use super::*;

    #[test]
    fn proof18_decision_fails_closed_without_audit_or_redaction() {
        let mut agent = AgentAccessSettings {
            enabled: true,
            default_permission: Permission::Allow,
            ..Default::default()
        };
        agent.audit.enabled = false;
        assert_eq!(
            agent.decision(AgentAction::ReadScreenText, 100),
            Permission::Deny,
            "agent allowed with audit off"
        );
        agent.audit.enabled = true;
        agent.audit.redact_sensitive_content = false;
        assert_ne!(
            agent.decision(AgentAction::ReadScreenText, 100),
            Permission::Allow,
            "sensitive read allowed without redaction"
        );
    }
}

#[cfg(test)]
mod proof27_tests {
    use super::*;

    #[test]
    fn proof27_unlogged_allow_is_never_granted() {
        // Audit on but allowed actions not logged: an Allow
        // would execute with no audit entry at all.
        let mut agent = AgentAccessSettings {
            enabled: true,
            default_permission: Permission::Allow,
            ..Default::default()
        };
        agent.audit.log_allowed = false;
        agent.audit.log_setting_changes = false;
        for action in AgentAction::ALL {
            assert_ne!(
                agent.decision(action, 100),
                Permission::Allow,
                "{action:?} allowed with log_allowed=false"
            );
        }
        // Even with setting-change logging on, non-setting
        // actions must not slip through unlogged.
        agent.audit.log_setting_changes = true;
        assert_ne!(
            agent.decision(AgentAction::ToggleMagnifier, 100),
            Permission::Allow,
            "non-setting action allowed unlogged"
        );
    }
}

#[cfg(test)]
mod proof28_tests {
    use super::*;

    #[test]
    fn proof28_decision_denies_when_audit_cannot_retain_entries() {
        // Proof27: an Allow the audit log would not record
        // downgrades. An audit config that retains nothing
        // (zero entries / zero retention) is the same silent
        // Allow through a sibling field.
        let mut agent = AgentAccessSettings {
            enabled: true,
            default_permission: Permission::Allow,
            ..Default::default()
        };
        assert_eq!(
            agent.decision(AgentAction::ToggleMagnifier, 100),
            Permission::Allow
        );
        agent.audit.max_entries = 0;
        assert_ne!(
            agent.decision(AgentAction::ToggleMagnifier, 100),
            Permission::Allow,
            "allowed with max_entries=0 audit"
        );
        agent.audit.max_entries = 10_000;
        agent.audit.retention_days = 0;
        assert_ne!(
            agent.decision(AgentAction::ToggleMagnifier, 100),
            Permission::Allow,
            "allowed with retention_days=0 audit"
        );
    }
}

#[cfg(test)]
mod transition_tests {
    use super::*;

    #[test]
    fn validated_numbers_refuse_hostile_text() {
        assert_eq!(TextScalePct::parse("150"), TextScalePct::try_new(150));
        assert_eq!(TextScalePct::parse(" 150 "), TextScalePct::try_new(150));
        for bad in [
            "103",
            "75",
            "230",
            "-100",
            "+100",
            "100.0",
            "1e2",
            "0x64",
            "",
            "abc",
            "99999999999999999999",
            "١٥٠",
            "15 0",
            "150%",
            "--150",
        ] {
            assert_eq!(TextScalePct::parse(bad), None, "{bad:?} must refuse");
        }
        assert_eq!(MagnifierZoomPct::parse("210"), None, "off-step zoom");
        assert_eq!(AudioBalancePct::parse("-40"), AudioBalancePct::try_new(-40));
        assert_eq!(AudioBalancePct::parse("-105"), None);
        assert_eq!(TextScalePct::try_new(225).unwrap().step_up().get(), 225);
        assert_eq!(TextScalePct::try_new(80).unwrap().step_down().get(), 80);
        assert_eq!(
            MagnifierZoomPct::try_new(1600).unwrap().step_up().get(),
            1600
        );
    }

    #[test]
    fn transitions_apply_atomically_and_refuse_no_ops() {
        let mut s = AccessibilitySettings::default();
        let out = s.apply_transition(
            &Transition::SetTextScale(TextScalePct::try_new(150).unwrap()),
            Actor::User,
            false,
        );
        assert!(out.mutated(), "{}", out.label());
        assert_eq!(s.vision.text_scale_pct, 150);
        assert!(out.label().contains("needs backend"), "{}", out.label());

        // Magnifier at 100% is a no-op enable: refused, no mutation.
        let mut s = AccessibilitySettings::default();
        s.vision.magnifier.zoom_pct = 100;
        let before = s.clone();
        let out = s.apply_transition(&Transition::SetMagnifierEnabled(true), Actor::User, false);
        assert!(!out.mutated());
        assert_eq!(s, before);

        // Custom colours below AA are refused as a whole.
        let mut s = AccessibilitySettings::default();
        s.vision.contrast_mode = ContrastMode::Custom;
        let out = s.apply_transition(
            &Transition::SetCustomColors {
                foreground: Rgb::parse_hex("#777777").unwrap(),
                background: Rgb::WHITE,
                link: Rgb::parse_hex("#0645ad").unwrap(),
            },
            Actor::User,
            false,
        );
        assert!(!out.mutated());
        assert_eq!(s.vision.custom_foreground, Rgb::BLACK);
    }

    #[test]
    fn transition_couplings_are_documented_and_consistent() {
        let mut s = AccessibilitySettings::hearing_preset();
        s.hearing.mono_audio = false;
        s.hearing.audio_balance_pct = 40;
        assert!(s
            .apply_transition(&Transition::SetMonoAudio(true), Actor::User, false)
            .mutated());
        assert_eq!(s.hearing.audio_balance_pct, 0);
        // Non-zero balance under mono is invalid, not clamped.
        let out = s.apply_transition(
            &Transition::SetAudioBalance(AudioBalancePct::try_new(20).unwrap()),
            Actor::User,
            false,
        );
        assert!(!out.mutated());
        assert_eq!(s.hearing.audio_balance_pct, 0);

        let mut s = AccessibilitySettings::default();
        assert!(s
            .apply_transition(&Transition::SetLiveCaptions(true), Actor::User, false)
            .mutated());
        assert!(s.hearing.captions.enabled && s.hearing.captions.live_captions);
        assert!(s
            .apply_transition(&Transition::SetCaptionsEnabled(false), Actor::User, false)
            .mutated());
        assert!(!s.hearing.captions.live_captions);
    }

    #[test]
    fn sensitive_transitions_need_confirmation() {
        let mut s = AccessibilitySettings::default();
        for t in [
            Transition::SetAgentAccessEnabled(true),
            Transition::SetFlashForAlerts(true),
            Transition::SetAllowDestructiveVoiceCommands(true),
            Transition::UpsertAgentGrant(AgentGrant::new(
                AgentAction::ReadAccessibilityTree,
                Permission::Allow,
            )),
            Transition::SetAgentDefaultPermission(Permission::Allow),
        ] {
            let out = s.apply_transition(&t, Actor::User, false);
            assert_eq!(out, TransitionOutcome::NeedsConfirmation, "{}", t.id());
        }
        assert!(!s.agent.enabled && !s.hearing.flash_for_alerts);
        // Confirmed flash also enables visual alerts.
        assert!(s
            .apply_transition(&Transition::SetFlashForAlerts(true), Actor::User, true)
            .mutated());
        assert!(s.hearing.visual_alerts && s.hearing.flash_for_alerts);
        // Confirmed agent enable forces the audit log on.
        s.agent.audit.enabled = false;
        assert!(s
            .apply_transition(&Transition::SetAgentAccessEnabled(true), Actor::User, true)
            .mutated());
        assert!(s.agent.enabled && s.agent.audit.enabled);
    }

    #[test]
    fn agent_verbs_are_deny_by_default_and_audited() {
        let mut s = AccessibilitySettings::default();
        let mut audit = Vec::new();
        // Agent access off: denied, nothing mutates.
        let out = s.apply_agent_transition(
            &mut audit,
            &Transition::SetTextScale(TextScalePct::try_new(150).unwrap()),
            true,
            100,
        );
        assert!(!out.mutated());
        assert_eq!(s.vision.text_scale_pct, 100);

        // Ask policy: unconfirmed needs confirmation, confirmed applies.
        s.agent.enabled = true;
        let out = s.apply_agent_transition(
            &mut audit,
            &Transition::SetTextScale(TextScalePct::try_new(150).unwrap()),
            false,
            101,
        );
        assert_eq!(out, TransitionOutcome::NeedsConfirmation);
        let out = s.apply_agent_transition(
            &mut audit,
            &Transition::SetTextScale(TextScalePct::try_new(150).unwrap()),
            true,
            102,
        );
        assert!(out.mutated(), "{}", out.label());
        assert_eq!(s.vision.text_scale_pct, 150);
        assert!(!audit.is_empty(), "attempts are audited");
        assert!(audit
            .iter()
            .all(|e| e.detail.chars().count() <= MAX_AUDIT_DETAIL_CHARS));

        // An agent can never change agent permissions, even confirmed.
        let out = s.apply_agent_transition(
            &mut audit,
            &Transition::UpsertAgentGrant(AgentGrant::new(
                AgentAction::ControlPointer,
                Permission::Allow,
            )),
            true,
            103,
        );
        assert!(!out.mutated());
        assert!(s.agent.grants.is_empty());
        let out = s.apply_transition(
            &Transition::SetAgentAccessEnabled(false),
            Actor::Agent,
            true,
        );
        assert!(!out.mutated());
        assert!(s.agent.enabled);
    }

    #[test]
    fn config_round_trips_the_whole_model() {
        let mut s = AccessibilitySettings::low_vision_preset();
        s.hearing = AccessibilitySettings::hearing_preset().hearing;
        s.mobility = AccessibilitySettings::mobility_preset().mobility;
        s.mobility.voice_control.wake_phrase = "hey \"crabby\" \\ now".into();
        s.agent.enabled = true;
        s.agent.grants = vec![
            AgentGrant::new(AgentAction::ReadAccessibilityTree, Permission::Allow),
            AgentGrant {
                action: AgentAction::ToggleMagnifier,
                permission: Permission::Ask,
                expires_at_unix: Some(1_900_000_000),
            },
        ];
        let text = s.serialize();
        let parsed = AccessibilitySettings::parse(&text).expect("round trip");
        assert_eq!(parsed, s);
        assert_eq!(parsed.serialize(), text, "serialization is deterministic");
    }

    #[test]
    fn config_parse_bounds_hostile_input() {
        // Oversized, unknown, duplicate, secret-looking, off-step,
        // and over-long lines are refused with bounded echoes.
        let huge = "x".repeat(MAX_CONFIG_BYTES + 1);
        let (_, errors) = AccessibilitySettings::parse_lenient(&huge);
        assert!(errors.iter().any(|e| e.code == "config_too_large"));

        let long_value = "a".repeat(5000);
        let text = format!(
            "vision.text_scale_pct = 103\nvision.text_scale_pct = 150\n\
             narrator.password = hunter2\nunknown.key = {long_value}\n\
             vision.cursor_size_px = notanumber\n"
        );
        let (s, errors) = AccessibilitySettings::parse_lenient(&text);
        let codes: Vec<&str> = errors.iter().map(|e| e.code).collect();
        assert!(codes.contains(&"invalid_value"), "{codes:?}");
        assert!(codes.contains(&"duplicate_key"), "{codes:?}");
        assert!(codes.contains(&"secret_key_refused"), "{codes:?}");
        assert_eq!(
            s.vision.text_scale_pct, 100,
            "off-step value not clamped in"
        );
        for e in &errors {
            assert!(e.message.len() < 300, "bounded echo: {}", e.message);
            assert!(!e.message.contains("hunter2"));
        }
        assert!(AccessibilitySettings::parse(&text).is_err());

        // Error collection itself is capped.
        let many: String = (0..5000).map(|i| format!("bad.key.{i} = x\n")).collect();
        let (_, errors) = AccessibilitySettings::parse_lenient(&many);
        assert!(errors.len() <= MAX_VALIDATION_ERRORS);
    }

    #[test]
    fn grants_and_strings_are_bounded() {
        let mut s = AccessibilitySettings::default();
        s.agent.grants = (0..100)
            .map(|_| AgentGrant::new(AgentAction::ReadAccessibilityTree, Permission::Ask))
            .collect();
        let codes: Vec<&str> = s.validate().unwrap_err().iter().map(|e| e.code).collect();
        assert!(codes.contains(&"too_many_grants"), "{codes:?}");
        assert!(s.clone().normalized().agent.grants.len() <= MAX_GRANTS);

        // Char-count bounds, not byte-count: 64 multibyte chars pass,
        // 65 fail, and the error never echoes the whole string.
        let mut s = AccessibilitySettings::default();
        s.vision.narrator.voice_id = "é".repeat(64);
        assert!(s.validate().is_ok());
        s.vision.narrator.voice_id = "é".repeat(65);
        assert!(s.validate().is_err());
        s.hearing.captions.enabled = true;
        s.hearing.captions.language = "x".repeat(500);
        let errors = s.validate().unwrap_err();
        assert!(errors.iter().all(|e| e.message.len() < 300));
    }

    #[test]
    fn rows_show_actual_values_with_honest_capability() {
        let mut s = AccessibilitySettings::default();
        s.vision.text_scale_pct = 175;
        s.vision.magnifier.enabled = true;
        let vision = rows(Section::Vision, &s);
        let scale = vision
            .iter()
            .find(|r| r.id == "vision.text_scale_pct")
            .unwrap();
        assert!(matches!(&scale.kind, RowKind::Stepper { label, .. } if label == "175%"));
        assert_eq!(scale.capability, Capability::HostBackend);
        let mono = rows(Section::Hearing, &s)
            .into_iter()
            .find(|r| r.id == "hearing.mono_audio")
            .unwrap();
        assert_eq!(mono.capability, Capability::StoredOnly);
        assert!(mono.desc.contains("not applied yet"));
        // Every section renders, ids are unique across the page.
        let mut ids: Vec<&str> = Vec::new();
        for section in Section::ALL {
            for row in rows(section, &s) {
                assert!(!ids.contains(&row.id), "duplicate row id {}", row.id);
                ids.push(row.id);
            }
        }
        assert!(ids.len() >= 40, "whole surface, got {}", ids.len());
    }

    #[test]
    fn validate_agrees_with_parse_on_step_grid_and_language() {
        // Off-step values validate() once accepted, serialized,
        // and strict parse then refused (cross-review probes).
        let off_step: Vec<fn(&mut AccessibilitySettings)> = vec![
            |s| s.vision.text_spacing_pct = 103,
            |s| s.vision.cursor_size_px = 17,
            |s| s.vision.magnifier.lens_width_pct = 11,
            |s| s.vision.magnifier.lens_height_pct = 11,
            |s| s.vision.narrator.rate_wpm = 81,
            |s| s.vision.narrator.pitch_pct = 101,
            |s| s.vision.narrator.volume_pct = 82,
            |s| s.vision.color_filter.intensity_pct = 82,
            |s| s.hearing.captions.font_scale_pct = 80,
            |s| s.hearing.captions.background_opacity_pct = 82,
            |s| s.hearing.audio_balance_pct = 3,
            |s| s.mobility.filter_keys.slow_keys_delay_ms = 25,
            |s| s.mobility.mouse_keys.max_speed_px_per_sec = 625,
            |s| s.mobility.mouse_keys.acceleration_ms = 150,
            |s| s.mobility.dwell_click.dwell_time_ms = 250,
            |s| s.agent.session_timeout_minutes = 31,
            |s| s.agent.audit.retention_days = 91,
        ];
        for mutate in off_step {
            let mut s = AccessibilitySettings::default();
            // Fullscreen is the default magnifier mode: lens size
            // must validate there too, since it is serialized.
            assert_eq!(s.vision.magnifier.mode, MagnifierMode::FullScreen);
            mutate(&mut s);
            assert!(s.validate().is_err(), "off-step value must refuse");
        }
        // Language tags validate while the feature is off.
        let mut s = AccessibilitySettings::default();
        s.hearing.captions.language = "not a tag!".into();
        assert!(s.validate().is_err());
        let mut s = AccessibilitySettings::default();
        s.mobility.voice_control.language = "x".repeat(5000);
        assert!(s.validate().is_err());

        // Benign twins: on-step values and valid tags with the
        // feature off validate and round-trip exactly.
        let mut s = AccessibilitySettings::default();
        s.vision.text_spacing_pct = 105;
        s.vision.cursor_size_px = 20;
        s.vision.magnifier.lens_width_pct = 15;
        s.vision.narrator.rate_wpm = 190;
        s.hearing.captions.font_scale_pct = 125;
        s.hearing.captions.language = "en-US".into();
        s.mobility.voice_control.language = "zh-Hant-TW".into();
        s.agent.session_timeout_minutes = 35;
        s.agent.audit.retention_days = 95;
        assert!(s.validate().is_ok(), "{:?}", s.validate().err());
        let parsed = AccessibilitySettings::parse(&s.serialize()).expect("round trip");
        assert_eq!(parsed, s);

        // normalized() snaps onto the grid instead of leaving an
        // off-step value validate() would refuse.
        let mut s = AccessibilitySettings::default();
        s.vision.text_spacing_pct = 103;
        s.agent.audit.retention_days = 91;
        let s = s.normalized();
        assert!(s.validate().is_ok(), "{:?}", s.validate().err());
        assert!(AccessibilitySettings::parse(&s.serialize()).is_ok());
    }

    #[test]
    fn duplicate_grants_canonicalise_and_numbers_are_strict() {
        // Case-variant duplicate must not overwrite a Deny with an
        // Allow (cross-review probe).
        let text = "agent.enabled = true\n                    agent.grant.read_screen_text = deny\n                    agent.grant.READ_SCREEN_TEXT = allow\n";
        let (s, errors) = AccessibilitySettings::parse_lenient(text);
        assert!(
            errors.iter().any(|e| e.code == "duplicate_key"),
            "{errors:?}"
        );
        assert_eq!(s.agent.grants.len(), 1);
        assert_eq!(s.agent.grants[0].permission, Permission::Deny);
        assert_eq!(
            s.agent.decision(AgentAction::ReadScreenText, 0),
            Permission::Deny
        );
        assert!(AccessibilitySettings::parse(text).is_err());

        // Benign twin: a single grant parses and decides.
        let text = "agent.enabled = true\nagent.grant.read_screen_text = allow\n";
        let s = AccessibilitySettings::parse(text).expect("single grant");
        assert_eq!(
            s.agent.decision(AgentAction::ReadScreenText, 0),
            Permission::Allow
        );

        // Signed/plus numeric forms the validated types refuse.
        for bad in [
            "agent.grant.read_screen_text = allow@+9999999999\n",
            "agent.audit.max_entries = +0100\n",
            "agent.audit.max_entries = +100\n",
        ] {
            assert!(
                AccessibilitySettings::parse(bad).is_err(),
                "{bad:?} must refuse"
            );
        }
        // Benign twins: plain decimal expiry and max_entries.
        assert!(
            AccessibilitySettings::parse("agent.grant.read_screen_text = allow@9999999999\n")
                .is_ok()
        );
        assert!(AccessibilitySettings::parse("agent.audit.max_entries = 100\n").is_ok());
    }

    #[test]
    fn config_errors_never_echo_values() {
        let secret = "s3cr3t-value-do-not-echo";
        let text = format!(
            "api_key = {secret}\nbearer = {secret}\nprivate = {secret}\n             session_cookie = {secret}\notp_code = {secret}\n             vision.text_scale_pct = {secret}\n{secret}\n"
        );
        let (_, errors) = AccessibilitySettings::parse_lenient(&text);
        assert!(!errors.is_empty());
        for e in &errors {
            assert!(
                !e.message.contains(secret),
                "error echoes a value: {}",
                e.message
            );
            assert!(e.message.len() < 300, "bounded: {}", e.message);
        }
        // Benign twin: the key is still named so the user can fix it.
        assert!(
            errors
                .iter()
                .any(|e| e.message.contains("vision.text_scale_pct")),
            "{errors:?}"
        );
    }

    #[test]
    fn format_and_bidi_characters_are_refused_and_debug_is_bounded() {
        for bad in [
            '\u{202e}', '\u{2066}', '\u{200b}', '\u{feff}', '\u{200f}', '\u{2060}', '\u{00ad}',
            '\u{061c}',
        ] {
            let mut s = AccessibilitySettings::default();
            s.vision.narrator.voice_id = format!("voice{bad}evil");
            assert!(s.validate().is_err(), "voice id with {bad:?} must refuse");
            let mut s = AccessibilitySettings::default();
            s.mobility.voice_control.wake_phrase = format!("hey{bad}crabby");
            assert!(
                s.validate().is_err(),
                "wake phrase with {bad:?} must refuse"
            );
        }
        // Raw bidi in config text refuses too.
        let text = "mobility.voice_control.wake_phrase = \"hey\u{202e}crabby\"\n";
        assert!(AccessibilitySettings::parse(text).is_err());

        // Benign twins stand exact and round-trip.
        let mut s = AccessibilitySettings::default();
        s.vision.narrator.voice_id = "en-US-voice".into();
        s.mobility.voice_control.wake_phrase = "hey crabby".into();
        assert!(s.validate().is_ok());
        assert_eq!(
            AccessibilitySettings::parse(&s.serialize()).expect("round trip"),
            s
        );

        // Debug is bounded and never carries the wake phrase.
        let phrase = "x".repeat(10_000);
        let dbg = format!("{:?}", Transition::SetWakePhrase(phrase.clone()));
        assert!(dbg.len() < 200, "transition debug: {} chars", dbg.len());
        assert!(!dbg.contains(&phrase));
        let mut s = AccessibilitySettings::default();
        s.mobility.voice_control.wake_phrase = "y".repeat(100_000);
        let dbg = format!("{s:?}");
        assert!(dbg.len() < 3000, "settings debug: {} chars", dbg.len());
        assert!(!dbg.contains(&"y".repeat(100)));
        assert!(dbg.contains("<redacted: >64 chars>"), "{dbg}");
    }

    #[test]
    fn agent_verbs_cannot_bypass_dedicated_denies_by_composition() {
        let mut s = AccessibilitySettings::default();
        s.agent.enabled = true;
        s.agent.grants = vec![
            AgentGrant::new(AgentAction::ToggleMagnifier, Permission::Deny),
            AgentGrant::new(AgentAction::ChangeAccessibilitySetting, Permission::Allow),
        ];
        let mut audit = Vec::new();
        // The low-vision preset enables the magnifier: the
        // dedicated Deny must win over the generic Allow.
        let out =
            s.apply_agent_transition(&mut audit, &Transition::ApplyLowVisionPreset, true, 100);
        assert!(!out.mutated(), "{}", out.label());
        assert!(!s.vision.magnifier.enabled);
        assert!(
            Transition::ApplyLowVisionPreset.backend_needed().is_some(),
            "preset touches host legs"
        );
        assert!(Transition::ApplyHearingPreset.backend_needed().is_some());
        assert!(Transition::ApplyMobilityPreset.backend_needed().is_some());

        // Destructive voice commands and the wake phrase are not
        // an agent's to change under a generic Allow.
        let out = s.apply_agent_transition(
            &mut audit,
            &Transition::SetAllowDestructiveVoiceCommands(true),
            true,
            101,
        );
        assert!(!out.mutated());
        assert!(!s.mobility.voice_control.allow_destructive_commands);
        let out = s.apply_agent_transition(
            &mut audit,
            &Transition::SetWakePhrase("agent phrase".into()),
            true,
            102,
        );
        assert!(!out.mutated());
        assert!(s.mobility.voice_control.wake_phrase.is_empty());

        // Benign twins: with the dedicated grant allowed the
        // preset applies, and the user can set wake/destructive.
        s.agent.grants[0].permission = Permission::Allow;
        let out =
            s.apply_agent_transition(&mut audit, &Transition::ApplyLowVisionPreset, true, 103);
        assert!(out.mutated(), "{}", out.label());
        assert!(s.vision.magnifier.enabled);
        assert!(s
            .apply_transition(
                &Transition::SetWakePhrase("hey crabby".into()),
                Actor::User,
                false,
            )
            .mutated());
        assert!(s
            .apply_transition(
                &Transition::SetAllowDestructiveVoiceCommands(true),
                Actor::User,
                true,
            )
            .mutated());
        // A mobility preset would clear the wake phrase: denied
        // to the agent by composition, allowed for the user.
        let out = s.apply_agent_transition(&mut audit, &Transition::ApplyMobilityPreset, true, 104);
        assert!(!out.mutated());
        assert_eq!(s.mobility.voice_control.wake_phrase, "hey crabby");
    }

    #[test]
    fn prearmed_destructive_voice_goes_live_only_through_the_gate() {
        // Reachable valid state: voice control off, destructive
        // commands pre-allowed (confirmed earlier, while off),
        // confirmation on, wake phrase set. Switching voice
        // control on is what makes destructive commands live.
        let prearmed = || {
            let mut s = AccessibilitySettings::default();
            s.agent.enabled = true;
            s.agent.grants = vec![AgentGrant::new(
                AgentAction::ChangeAccessibilitySetting,
                Permission::Allow,
            )];
            s.mobility.voice_control.allow_destructive_commands = true;
            s.mobility.voice_control.confirm_destructive_commands = true;
            s.mobility.voice_control.wake_phrase = "hey crabby".into();
            assert!(s.validate().is_ok());
            s
        };

        // An agent under a generic Allow cannot arm them, even
        // confirmed, through either entry point.
        let mut s = prearmed();
        let mut audit = Vec::new();
        let out = s.apply_agent_transition(
            &mut audit,
            &Transition::SetVoiceControlEnabled(true),
            true,
            100,
        );
        assert!(!out.mutated(), "{}", out.label());
        assert!(!s.mobility.voice_control.enabled);
        let out = s.apply_transition(
            &Transition::SetVoiceControlEnabled(true),
            Actor::Agent,
            true,
        );
        assert!(!out.mutated(), "{}", out.label());
        assert!(!s.mobility.voice_control.enabled);

        // The user needs confirmation to arm them, and the
        // confirmed transition applies.
        let out = s.apply_transition(
            &Transition::SetVoiceControlEnabled(true),
            Actor::User,
            false,
        );
        assert_eq!(out, TransitionOutcome::NeedsConfirmation);
        assert!(!s.mobility.voice_control.enabled);
        let out = s.apply_transition(&Transition::SetVoiceControlEnabled(true), Actor::User, true);
        assert!(out.mutated(), "{}", out.label());
        assert!(s.mobility.voice_control.destructive_commands_live());

        // Disabling voice control is never gated, for the user
        // or for an agent under a generic Allow.
        let out = s.apply_transition(
            &Transition::SetVoiceControlEnabled(false),
            Actor::User,
            false,
        );
        assert!(out.mutated(), "{}", out.label());
        assert!(s
            .apply_transition(&Transition::SetVoiceControlEnabled(true), Actor::User, true)
            .mutated());
        let out = s.apply_agent_transition(
            &mut audit,
            &Transition::SetVoiceControlEnabled(false),
            false,
            101,
        );
        assert!(out.mutated(), "{}", out.label());
        assert!(!s.mobility.voice_control.enabled);

        // Benign twin: with destructive commands off, an agent
        // enabling voice control still applies under a generic
        // Allow, and the user needs no confirmation.
        let mut s = prearmed();
        s.mobility.voice_control.allow_destructive_commands = false;
        let out = s.apply_agent_transition(
            &mut audit,
            &Transition::SetVoiceControlEnabled(true),
            false,
            102,
        );
        assert!(out.mutated(), "{}", out.label());
        assert!(s.mobility.voice_control.enabled);
        assert!(s
            .apply_transition(
                &Transition::SetVoiceControlEnabled(false),
                Actor::User,
                false,
            )
            .mutated());
        assert!(s
            .apply_transition(
                &Transition::SetVoiceControlEnabled(true),
                Actor::User,
                false
            )
            .mutated());
    }

    #[test]
    fn presets_never_touch_agent_access() {
        let mut s = AccessibilitySettings::default();
        s.agent.enabled = true;
        for t in [
            Transition::ApplyLowVisionPreset,
            Transition::ApplyHearingPreset,
            Transition::ApplyMobilityPreset,
        ] {
            assert!(s.apply_transition(&t, Actor::User, false).mutated());
        }
        assert!(s.agent.enabled);
        assert!(s.validate().is_ok());
    }

    #[test]
    fn settings_accessibility_invisible_identity_folded_keys_bounded_sinks_pins() {
        // Invisible/default-ignorable class judged alike: fillers
        // that are alphanumeric, variation selectors, tag block,
        // unassigned Specials, Braille blank.
        for bad in [
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{2800}',
            '\u{034f}',
            '\u{17b4}',
            '\u{180b}',
            '\u{2065}',
            '\u{fe0f}',
            '\u{fff0}',
            '\u{fff8}',
            '\u{e0001}',
            '\u{e0020}',
            '\u{e01ef}',
            '\u{e0fff}',
        ] {
            assert!(is_invisible_char(bad), "{bad:?}");
            let mut s = AccessibilitySettings::default();
            s.vision.narrator.enabled = true;
            s.vision.narrator.voice_id = bad.to_string();
            assert!(s.validate().is_err(), "invisible-only voice {bad:?}");
            let mut s = AccessibilitySettings::default();
            s.mobility.voice_control.enabled = true;
            s.mobility.voice_control.require_wake_phrase = true;
            s.mobility.voice_control.wake_phrase = format!("hey{bad}crabby");
            assert!(s.validate().is_err(), "wake with {bad:?}");
            // Bounded echo never renders the invisible raw.
            assert!(!bounded_echo(&bad.to_string()).contains(bad));
        }
        // Punctuation/combining-only identities refuse; benign
        // combining accent and internal-space twins stand exact.
        for bad in ["---", "   ", "\u{0301}\u{0301}", " voice", "voice "] {
            let mut s = AccessibilitySettings::default();
            s.vision.narrator.voice_id = bad.into();
            assert!(s.validate().is_err(), "voice {bad:?}");
        }
        let mut s = AccessibilitySettings::default();
        s.vision.narrator.voice_id = "cafe\u{0301}-voice".into();
        s.mobility.voice_control.wake_phrase = "hey crabby".into();
        assert!(s.validate().is_ok());
        assert_eq!(
            AccessibilitySettings::parse(&s.serialize()).expect("round trip"),
            s
        );

        // Folded config keys: a restrictive line in separator,
        // case, combining, invisible, or fullwidth spelling
        // collides with its exact permissive twin, and a partial
        // import never keeps a silent Allow / destructive /
        // flash enable.
        for deny in [
            "agent-grant-read-screen-text = deny",
            "AGENT.GRANT.READ_SCREEN_TEXT = deny",
            "agent.grant.read\u{0301}_screen_text = deny",
            "agent.grant.read\u{200b}_screen_text = deny",
            "ａｇｅｎｔ．ｇｒａｎｔ．ｒｅａｄ＿ｓｃｒｅｅｎ＿ｔｅｘｔ = deny",
            "agent grant read screen text deny",
        ] {
            let text =
                format!("agent.enabled = true\nagent.grant.read_screen_text = allow\n{deny}\n");
            let (s, errors) = AccessibilitySettings::parse_lenient(&text);
            assert!(!errors.is_empty(), "{deny}");
            assert_ne!(
                s.agent.decision(AgentAction::ReadScreenText, 100),
                Permission::Allow,
                "partial import kept Allow past {deny}"
            );
        }
        // Benign exact config still applies and round-trips.
        let text = "agent.enabled = true\nagent.grant.read_screen_text = allow\n";
        let s = AccessibilitySettings::parse(text).expect("exact config");
        assert_eq!(
            s.agent.decision(AgentAction::ReadScreenText, 100),
            Permission::Allow
        );

        // Bounded sinks: forged grant flood denies in decision,
        // validates with capped errors, enum floods refuse.
        let mut s = AccessibilitySettings::default();
        s.agent.enabled = true;
        s.agent.default_permission = Permission::Allow;
        s.agent.grants = (0..100_000)
            .map(|_| AgentGrant::new(AgentAction::ReadScreenText, Permission::Allow))
            .collect();
        assert_eq!(
            s.agent.decision(AgentAction::ReadScreenText, 100),
            Permission::Deny
        );
        assert!(s.validate().unwrap_err().len() <= MAX_VALIDATION_ERRORS);
        assert!(Permission::parse(&"allow".repeat(100_000)).is_none());
        assert!(AgentAction::parse(&"x".repeat(100_000)).is_none());
        assert_eq!(Permission::parse(" Allow "), Some(Permission::Allow));

        // Outcome label bounded for forged errors.
        let outcome = TransitionOutcome::Invalid {
            errors: (0..10_000)
                .map(|_| ValidationError {
                    field: "x",
                    code: "y",
                    message: "z".repeat(10_000),
                })
                .collect(),
        };
        assert!(outcome.label().len() <= 512);

        // Executor clamps forged numerics to validated ranges.
        let mut s = AccessibilitySettings::default();
        s.vision.text_scale_pct = u16::MAX;
        s.vision.cursor_size_px = u16::MAX;
        s.vision.magnifier.zoom_pct = u16::MAX;
        let out = apply_accessibility_with(
            &crate::settings_backends::MockRunner::new(),
            crate::settings_personalization::OsKind::Linux,
            &s,
        );
        let flat: Vec<&String> = out.attempted.iter().flatten().collect();
        assert!(flat.iter().any(|a| *a == "2.25"), "{flat:?}");
        assert!(flat.iter().any(|a| *a == "128"), "{flat:?}");
        assert!(flat.iter().any(|a| *a == "16.00"), "{flat:?}");
        assert!(TESTING_BACKLOG_OWED.contains("chief/hardware"));
    }
    #[test]
    fn settings_accessibility2_enforcement_normalized_floods_benign_pins() {
        // Enforcement agrees with validate() on the background /
        // timeout combination, benign background-at-120 exact.
        let mut s = AccessibilitySettings::default();
        s.agent.enabled = true;
        s.agent.allow_background_actions = true;
        s.agent.session_timeout_minutes = 480;
        s.agent.grants = vec![AgentGrant::new(
            AgentAction::ReadScreenText,
            Permission::Allow,
        )];
        assert!(s.validate().is_err());
        assert_eq!(
            s.agent.decision(AgentAction::ReadScreenText, 100),
            Permission::Deny
        );
        let repaired = s.clone().normalized();
        assert_eq!(repaired.agent.session_timeout_minutes, 120);
        assert_eq!(
            repaired.agent.decision(AgentAction::ReadScreenText, 100),
            Permission::Allow
        );
        let mut benign = s.clone();
        benign.agent.session_timeout_minutes = 120;
        assert!(benign.validate().is_ok());
        assert_eq!(
            benign.agent.decision(AgentAction::ReadScreenText, 100),
            Permission::Allow
        );

        // Partial import: the refused background policy does not
        // stay live for a caller ignoring errors.
        let text = "agent.enabled = true\nagent.allow_background_actions = true\nagent.session_timeout_minutes = 480\nagent.grant.read_screen_text = allow\nunknown.key = 1\n";
        let (partial, errors) = AccessibilitySettings::parse_lenient(text);
        assert!(!errors.is_empty());
        assert!(!partial.agent.allow_background_actions);
        assert!(partial.agent.session_timeout_minutes <= 120);
        assert_ne!(
            partial.agent.decision(AgentAction::ReadScreenText, 100),
            Permission::Allow
        );

        // Normalized repairs every refused-identity spelling to
        // a validating, round-tripping model; benign twins exact.
        for bad in ["---", "\u{301}\u{301}", "\u{200b}\u{115f}", "   ", "..."] {
            let mut s = AccessibilitySettings::default();
            s.vision.narrator.enabled = true;
            s.vision.narrator.voice_id = bad.into();
            s.mobility.voice_control.enabled = true;
            s.mobility.voice_control.require_wake_phrase = true;
            s.mobility.voice_control.wake_phrase = bad.into();
            let n = s.normalized();
            assert_eq!(n.vision.narrator.voice_id, "default", "{bad:?}");
            assert_eq!(n.mobility.voice_control.wake_phrase, "hey crabby");
            assert!(n.validate().is_ok(), "{bad:?}: {:?}", n.validate());
            assert!(AccessibilitySettings::parse(&n.serialize()).is_ok());
        }
        let mut s = AccessibilitySettings::default();
        s.vision.narrator.voice_id = "cafe\u{301}".into();
        s.mobility.voice_control.wake_phrase = "hey crabby".into();
        let n = s.normalized();
        assert_eq!(n.vision.narrator.voice_id, "cafe\u{301}");
        assert_eq!(n.mobility.voice_control.wake_phrase, "hey crabby");

        // Flood sinks judge from bounded prefixes / byte length:
        // padding floods refuse, benign padded twins parse exact.
        let flood = " ".repeat(1_000_000);
        assert_eq!(Permission::parse(&format!("{flood}allow{flood}")), None);
        assert_eq!(Permission::parse(" Allow "), Some(Permission::Allow));
        assert_eq!(Rgb::parse_hex(&format!("{flood}#fff{flood}")), None);
        assert_eq!(Rgb::parse_hex(" #fff "), Some(Rgb::WHITE));
        assert_eq!(TextScalePct::parse(&format!("{flood}100{flood}")), None);
        assert_eq!(TextScalePct::parse(" 100 "), TextScalePct::try_new(100));
        assert!(bounded_echo(&"z".repeat(1_000_000)).len() < 80);
        assert_eq!(bounded_echo("voice"), "voice");

        // Flood identities / grants: validate, normalized, and
        // serialize stay bounded and fail closed / repair safe.
        let mut s = AccessibilitySettings::default();
        s.vision.narrator.enabled = true;
        s.vision.narrator.voice_id = " ".repeat(1_000_000);
        s.mobility.voice_control.wake_phrase = "\u{200b}".repeat(1_000_000) + "voice";
        s.agent.grants = (0..100_000)
            .map(|_| AgentGrant::new(AgentAction::ReadScreenText, Permission::Allow))
            .collect();
        let errors = s.validate().unwrap_err();
        assert!(errors.len() <= MAX_VALIDATION_ERRORS);
        assert!(errors.iter().any(|e| e.code == "too_many_grants"));
        assert!(!s.serialize().contains("agent.grant."));
        let n = s.normalized();
        assert_eq!(n.vision.narrator.voice_id, "default");
        assert_eq!(n.mobility.voice_control.wake_phrase, "");
        assert!(n.agent.grants.is_empty());
        assert!(n.validate().is_ok(), "{:?}", n.validate());
        let outcome = TransitionOutcome::Invalid {
            errors: vec![ValidationError {
                field: "x",
                code: "y",
                message: "z".repeat(1_000_000),
            }],
        };
        assert!(outcome.label().len() <= 512);
        assert!(TESTING_BACKLOG_OWED.contains("chief/hardware"));
    }

    #[test]
    fn settings_accessibility4_refuse_before_clone_benign_pins() {
        // Forged struct: grant flood plus flood-length strings in
        // every heap field. Both transition entry points refuse
        // from lengths/caps before cloning, never mutate, and
        // stay fast however large the forged material is.
        let forged = || {
            let mut s = AccessibilitySettings::default();
            s.agent.enabled = true;
            s.agent.grants = (0..1_000_000)
                .map(|_| {
                    AgentGrant::new(AgentAction::ChangeAccessibilitySetting, Permission::Allow)
                })
                .collect();
            s.vision.narrator.voice_id = "v".repeat(5_000_000);
            s.hearing.captions.language = "l".repeat(1_000_000);
            s.mobility.voice_control.language = "l".repeat(1_000_000);
            s.mobility.voice_control.wake_phrase = "w".repeat(5_000_000);
            s
        };
        let start = std::time::Instant::now();
        let mut s = forged();
        let out = s.apply_transition(&Transition::SetBoldText(true), Actor::User, true);
        match &out {
            TransitionOutcome::Invalid { errors } => {
                let codes: Vec<&str> = errors.iter().map(|e| e.code).collect();
                assert!(codes.contains(&"too_many_grants"), "{codes:?}");
                assert!(codes.contains(&"invalid_voice"), "{codes:?}");
                assert!(codes.contains(&"invalid_language"), "{codes:?}");
                assert!(codes.contains(&"invalid_wake_phrase"), "{codes:?}");
            }
            other => panic!(
                "forged apply_transition must refuse Invalid: {}",
                other.label()
            ),
        }
        assert!(!s.vision.bold_text);
        assert_eq!(s.agent.grants.len(), 1_000_000);
        assert_eq!(s.vision.narrator.voice_id.len(), 5_000_000);

        // Agent entry point: over-cap grants deny at decision,
        // no candidate clone, audit detail bounded.
        let mut audit = Vec::new();
        let out = s.apply_agent_transition(&mut audit, &Transition::SetBoldText(true), true, 100);
        assert!(!out.mutated(), "{}", out.label());
        assert!(!s.vision.bold_text);
        assert!(audit
            .iter()
            .all(|e| e.detail.chars().count() <= MAX_AUDIT_DETAIL_CHARS));

        // Agent wake/destructive composition on the forged
        // struct still denies (not Invalid), judged from
        // scalars: mobility preset would clear the wake flood.
        let out = s.apply_transition(&Transition::ApplyMobilityPreset, Actor::Agent, true);
        assert!(
            matches!(out, TransitionOutcome::Denied { .. }),
            "{}",
            out.label()
        );
        assert_eq!(s.mobility.voice_control.wake_phrase.len(), 5_000_000);

        // Flood payloads refuse Invalid before the payload clone,
        // on a benign struct, without mutating it.
        let mut benign = AccessibilitySettings::default();
        for t in [
            Transition::SetNarratorVoice("v".repeat(5_000_000)),
            Transition::SetWakePhrase("w".repeat(5_000_000)),
            Transition::SetCaptionLanguage("l".repeat(1_000_000)),
            Transition::SetVoiceLanguage("l".repeat(1_000_000)),
        ] {
            let out = benign.apply_transition(&t, Actor::User, true);
            assert!(
                matches!(out, TransitionOutcome::Invalid { .. }),
                "{}",
                out.label()
            );
        }
        assert_eq!(benign, AccessibilitySettings::default());
        assert!(
            start.elapsed() < std::time::Duration::from_secs(5),
            "refuse-before-clone flood pins took {:?}",
            start.elapsed()
        );

        // Repair twins: a transition overwriting the flooded
        // field still applies exact, cloning around the flood;
        // the surviving fields are byte-identical afterwards.
        let mut s = AccessibilitySettings::default();
        s.vision.narrator.voice_id = "v".repeat(5_000_000);
        let out = s.apply_transition(
            &Transition::SetNarratorVoice("cafe\u{301}".into()),
            Actor::User,
            true,
        );
        assert!(out.mutated(), "{}", out.label());
        assert_eq!(s.vision.narrator.voice_id, "cafe\u{301}");
        let mut s = AccessibilitySettings::default();
        s.mobility.voice_control.wake_phrase = "w".repeat(5_000_000);
        s.mobility.voice_control.language = "l".repeat(1_000_000);
        let out = s.apply_transition(&Transition::ApplyMobilityPreset, Actor::User, true);
        assert!(out.mutated(), "{}", out.label());
        assert!(s.mobility.voice_control.wake_phrase.is_empty());
        assert_eq!(s.mobility.voice_control.language, "en");
        assert!(s.validate().is_ok(), "{:?}", s.validate());

        // Benign twins apply exact through both entry points,
        // dedicated-toggle composition included.
        let mut s = AccessibilitySettings::default();
        s.agent.enabled = true;
        s.agent.grants = vec![
            AgentGrant::new(AgentAction::ChangeAccessibilitySetting, Permission::Allow),
            AgentGrant::new(AgentAction::ToggleMagnifier, Permission::Allow),
            AgentGrant::new(AgentAction::ToggleNarrator, Permission::Allow),
        ];
        let mut audit = Vec::new();
        let out =
            s.apply_agent_transition(&mut audit, &Transition::ApplyLowVisionPreset, true, 101);
        assert!(out.mutated(), "{}", out.label());
        assert!(s.vision.magnifier.enabled);
        let out = s.apply_transition(&Transition::SetBoldText(true), Actor::User, true);
        assert!(out.mutated(), "{}", out.label());
        assert!(s.vision.bold_text);
        assert!(s.validate().is_ok(), "{:?}", s.validate());
        assert!(TESTING_BACKLOG_OWED.contains("chief/hardware"));
    }
}
