//! Personalization settings model for Crabby Shell (pure `std`, no deps).
//!
//! This is a *model*, not a backend: theme/accent/wallpaper/Start/taskbar/
//! font/cursor/lock-screen/color-filter choices, per-app theme overrides,
//! theme JSON import/export, and the semantic agent API (get/set/reset/
//! undo with permissions + audit) over them. It validates a hand-edited
//! or imported configuration as a whole, collecting every problem
//! instead of failing on the first, and carries the WCAG 2.x contrast
//! maths the UI needs to warn about an illegible accent before applying
//! it. Applying it is the executor at the bottom of this file
//! ([`apply_personalization_with`]): host theme/accent/wallpaper/
//! cursor/font through stock unprivileged tools with read-back,
//! honest refusal where the host has no such command (macOS
//! cursor/font, Glass/System host mapping). Start/taskbar layout
//! remains Crabby chrome. [`wallpaper_apply_plan`] still describes
//! the mechanism per OS.
//!
//! Honesty rules, mirroring `settings.rs`:
//! * A field existing here does not claim a backend applies it yet.
//!   Rows say "stored" / "model only" until the integrator wires them.
//! * The only real-system readout is [`detect_environment`]: environment
//!   variables plus, on Linux, the GTK/KDE preference files when they
//!   exist. Anything it cannot determine is `Unknown`, never guessed.
//! * The Settings panel is theme-aware: `draw_panel`/`draw_settings`
//!   in `main.rs` take every fill and text colour from the active
//!   Light/Dark/Glass palette (screenshot-verified per category),
//!   and this module's rows render through `settings_registry`.
//!   [`effective_palette`] remains the token source for previews.
//!
//! This file compiles and tests standalone:
//! `rustc --test -D warnings settings_personalization.rs`.
//!
//! Testing backlog owed: real-hardware / real-OS personalization
//! smoke (theme, accent, wallpaper, lock screen) on
//! Windows/macOS/Linux, owner chief/hardware; see
//! [`TESTING_BACKLOG_OWED`]. Offline model tests only here; the
//! current look is preserved and no new visual rollout is claimed.

use std::fmt;

// ---------------------------------------------------------------------
// Colour + WCAG contrast helper
// ---------------------------------------------------------------------

/// An sRGB colour. The only colour type the model needs; `crates/ui`
/// has its own, and conversion is three field copies.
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
    /// Anything else (named colours, `rgb(...)`, alpha forms, 4/8-digit
    /// hex) is rejected: one canonical spelling keeps config diffs and
    /// agent actions unambiguous.
    pub fn parse_hex(text: &str) -> Option<Rgb> {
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

    /// WCAG 2.x relative luminance in `0.0..=1.0`: linearise each sRGB
    /// channel, then weight 0.2126/0.7152/0.0722.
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

    /// Black or white, whichever reads better on top of `self` (the
    /// accent-fill label colour). One of the two always clears 4.5:1:
    /// the worst case is a mid-luminance fill at ~4.58:1.
    pub fn best_text_on(self) -> Rgb {
        if self.contrast_ratio(Rgb::BLACK) >= self.contrast_ratio(Rgb::WHITE) {
            Rgb::BLACK
        } else {
            Rgb::WHITE
        }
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
    /// At least 18pt, or 14pt bold.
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

impl fmt::Debug for ValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ValidationError")
            .field("field", &self.field)
            .field("code", &self.code)
            .field("message", &bounded_echo(&self.message))
            .finish()
    }
}

impl fmt::Display for ValidationError {
    // Display is bounded by construction at error creation; forged
    // messages are still echoed bounded here.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.field, bounded_echo(&self.message))
    }
}

impl std::error::Error for ValidationError {}

/// A configuration that is legal but probably not what the user meant
/// (low-contrast accent, animations + reduce-motion, ...). Warnings
/// never block save; the UI shows them next to the row.
pub type ValidationWarning = ValidationError;

/// Hostile-input caps: imported config, forged structs, agent
/// payloads, environment strings, and echoed text are bounded
/// before allocation, cloning, or scanning.
pub const MAX_VALIDATION_ERRORS: usize = 64;
pub const MAX_AUDIT_ENTRIES: usize = 512;
pub const MAX_CONFIG_PAIRS: usize = 4096;
/// Longest config-key spelling judged by folded identity. Dropped
/// separators/invisibles do not count toward identity, but the
/// total spelling is bounded so identity judgement never scans a
/// dropped-character flood end to end: a longer key is ignored
/// (unknown and inert, no restrictive downgrade), however it is
/// spelled. Flooded spellings within this bound fold exactly.
pub const MAX_CONFIG_KEY_BYTES: usize = 32 * 1024;
pub const MAX_NAME_BYTES: usize = 64;
pub const MAX_LABEL_BYTES: usize = 64;
pub const MAX_APP_ID_BYTES: usize = 128;

/// Owed verification, named in every bundle report: real-hardware
/// personalization smoke on Windows/macOS/Linux (theme, accent,
/// wallpaper, lock screen). Owner: chief/hardware. Not claimed done.
pub const TESTING_BACKLOG_OWED: &str =
    "real-hardware personalization smoke on Windows/macOS/Linux; owner chief/hardware";

/// Unicode Cf format characters by range (bidi, zero-width, tags).
pub fn is_format_char(c: char) -> bool {
    matches!(c,
        '\u{00ad}' | '\u{0600}'..='\u{0605}' | '\u{061c}' | '\u{06dd}'
        | '\u{070f}' | '\u{0890}'..='\u{0891}' | '\u{08e2}' | '\u{180e}'
        | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}'
        | '\u{2060}'..='\u{2064}' | '\u{2066}'..='\u{206f}' | '\u{feff}'
        | '\u{fff9}'..='\u{fffb}' | '\u{110bd}' | '\u{110cd}'
        | '\u{13430}'..='\u{1343f}' | '\u{1bca0}'..='\u{1bca3}'
        | '\u{1d173}'..='\u{1d182}' | '\u{e0001}'
        | '\u{e0020}'..='\u{e007f}')
}

/// Whole invisible/default-ignorable class, including alphanumeric
/// fillers and unassigned tag/variation ranges.
pub fn is_invisible_char(c: char) -> bool {
    is_format_char(c)
        || matches!(c,
        '\u{034f}' | '\u{115f}'..='\u{1160}' | '\u{17b4}'..='\u{17b5}'
        | '\u{180b}'..='\u{180d}' | '\u{2028}'..='\u{2029}' | '\u{2065}'
        | '\u{2800}' | '\u{3164}' | '\u{fe00}'..='\u{fe0f}' | '\u{ffa0}'
        | '\u{fff0}'..='\u{fff8}' | '\u{e0000}'..='\u{e0fff}')
}

fn has_forbidden_text_char(text: &str) -> bool {
    text.chars().any(|c| c.is_control() || is_invisible_char(c))
}
fn has_visible_alphanumeric(text: &str) -> bool {
    text.chars()
        .any(|c| c.is_alphanumeric() && !is_invisible_char(c))
}
fn is_combining_mark(c: char) -> bool {
    // Broad mark blocks; only used to refuse combining-only names,
    // while a mark on a visible base remains benign.
    matches!(c, '\u{0300}'..='\u{036f}' | '\u{0483}'..='\u{0489}'
        | '\u{0591}'..='\u{05bd}' | '\u{0610}'..='\u{061a}'
        | '\u{064b}'..='\u{065f}' | '\u{0670}' | '\u{06d6}'..='\u{06dc}'
        | '\u{0e31}' | '\u{0e34}'..='\u{0e3a}' | '\u{0e47}'..='\u{0e4e}'
        | '\u{1ab0}'..='\u{1aff}' | '\u{1dc0}'..='\u{1dff}'
        | '\u{20d0}'..='\u{20ff}' | '\u{fe20}'..='\u{fe2f}')
}

/// Bounded, neutralised echo judged from a prefix and byte length.
pub fn bounded_echo(text: &str) -> String {
    let mut head = String::new();
    let mut truncated = false;
    for (i, c) in text.chars().take(49).enumerate() {
        if i >= 48 {
            truncated = true;
            break;
        }
        if c.is_control() || is_invisible_char(c) {
            head.push_str(&format!("\\u{{{:04x}}}", c as u32));
        } else {
            head.push(c);
        }
    }
    if truncated {
        format!("{head}...({} bytes)", text.len())
    } else {
        head
    }
}
fn bounded_text(text: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for c in text.chars().take(max_chars) {
        if c.is_control() || is_invisible_char(c) {
            out.push('\u{fffd}');
        } else {
            out.push(c);
        }
    }
    out
}
fn bounded_lower(text: &str, max_len: usize) -> Option<String> {
    if text.len() > max_len + 128 {
        return None;
    }
    let t = text.trim();
    if t.len() > max_len {
        return None;
    }
    Some(t.to_ascii_lowercase())
}
fn enum_parse<T: Copy>(text: &str, all: &[T], name: impl Fn(T) -> &'static str) -> Option<T> {
    let max = all.iter().map(|v| name(*v).len()).max().unwrap_or(0);
    let lower = bounded_lower(text, max)?;
    all.iter().copied().find(|v| name(*v) == lower)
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

const MAX_PATH_LEN: usize = 1024;
const IMAGE_EXTENSIONS: [&str; 7] = ["png", "jpg", "jpeg", "webp", "bmp", "avif", "gif"];
const ICON_EXTENSIONS: [&str; 5] = ["png", "svg", "ico", "icns", "webp"];

/// Pure (no filesystem access) validation of a user/agent-supplied
/// image path. Rules, all deliberate:
/// * absolute (`/…`, `C:\…`) or `~/…` only — a relative
///   path would mean different files depending on the shell's CWD;
/// * no UNC/network prefix (`//host/…`, `\\host\…`), no `..`
///   component, no URL scheme, no control characters — an
///   agent must not be able to point the wallpaper at a network fetch
///   or walk out of a folder the user picked;
/// * extension must be an image type the shell can plausibly decode.
/// Existence is *not* checked here (a removable drive may be absent at
/// validation time); use [`probe_path`] for an honest existence readout.
pub fn validate_image_path(
    errors: &mut Vec<ValidationError>,
    field: &'static str,
    path: &str,
    icon: bool,
) {
    if path.len() > MAX_PATH_LEN {
        err(
            errors,
            field,
            "path_too_long",
            format!("path is {} bytes, max {MAX_PATH_LEN}", path.len()),
        );
        return;
    }
    let p = path;
    if p.trim().is_empty() {
        err(errors, field, "empty_path", "path is empty".into());
        return;
    }
    if p.trim() != p {
        err(
            errors,
            field,
            "padded_path",
            "path must not be padded".into(),
        );
        return;
    }
    if has_forbidden_text_char(p) {
        err(
            errors,
            field,
            "control_characters",
            "path contains control or invisible characters".into(),
        );
        return;
    }
    let lower = p.to_ascii_lowercase();
    if lower.contains("://") || lower.starts_with("data:") {
        err(
            errors,
            field,
            "url_not_allowed",
            "URLs are not allowed; pick a local file".into(),
        );
        return;
    }
    // UNC/network paths (`//host/share`, `\\host\share`, and the
    // mixed-slash spellings) are not local files: accepting one
    // would let a wallpaper/icon point at a network fetch.
    if p.starts_with("//") || p.starts_with("\\\\") || p.starts_with("/\\") || p.starts_with("\\/")
    {
        err(
            errors,
            field,
            "network_path",
            "network (UNC) paths are not allowed; pick a local file".into(),
        );
        return;
    }
    let windows_abs = p.len() >= 3
        && p.as_bytes()[0].is_ascii_alphabetic()
        && p.as_bytes()[1] == b':'
        && (p.as_bytes()[2] == b'\\' || p.as_bytes()[2] == b'/');
    let absolute = p.starts_with('/') || p.starts_with("~/") || windows_abs;
    if !absolute {
        err(
            errors,
            field,
            "relative_path",
            "path must be absolute or start with ~/".into(),
        );
    }
    if p.split(['/', '\\']).any(|part| part == "..") {
        err(
            errors,
            field,
            "parent_traversal",
            "path must not contain .. components".into(),
        );
    }
    let ext = p
        .rsplit('.')
        .next()
        .filter(|e| !e.contains(['/', '\\']))
        .unwrap_or("")
        .to_ascii_lowercase();
    let allowed: &[&str] = if icon {
        &ICON_EXTENSIONS
    } else {
        &IMAGE_EXTENSIONS
    };
    if !allowed.contains(&ext.as_str()) {
        err(
            errors,
            field,
            "bad_extension",
            format!(
                "extension .{} is not one of {}",
                bounded_echo(&ext),
                allowed.join(", ")
            ),
        );
    }
}

/// Folder variant (slideshow source): same path rules, no extension.
pub fn validate_folder_path(errors: &mut Vec<ValidationError>, field: &'static str, path: &str) {
    // An empty folder (or bare "~") is not a slideshow source
    // (proof26): probing "/.crabby-probe.png" made it validate.
    if path.len() > MAX_PATH_LEN {
        err(
            errors,
            field,
            "path_too_long",
            format!("folder path is {} bytes, max {MAX_PATH_LEN}", path.len()),
        );
        return;
    }
    let folder = path.trim().trim_end_matches(['/', '\\']);
    if folder.is_empty() || folder == "~" {
        err(errors, field, "empty_path", "folder path is empty".into());
        return;
    }
    // Reuse the image checks by probing with a dummy image suffix,
    // then drop only the extension error this probe added — never
    // a pre-existing error from an earlier field (proof26).
    let probe = format!("{folder}/.crabby-probe.png");
    let before = errors.len();
    validate_image_path(errors, field, &probe, false);
    let kept: Vec<ValidationError> = errors
        .drain(before..)
        .filter(|e| e.code != "bad_extension")
        .collect();
    errors.extend(kept);
}

/// Honest existence readout (the only filesystem touch in validation
/// land, and it is opt-in): `Some(true/false)` when metadata could be
/// read, `None` when the path cannot even be stat'ed (permission,
/// dangling symlink target on an unmounted share, ...). Expands `~/`.
pub fn probe_path(path: &str) -> Option<bool> {
    if path.len() > MAX_PATH_LEN || path.trim() != path || has_forbidden_text_char(path) {
        return None;
    }
    let expanded = expand_home(path);
    match std::fs::metadata(&expanded) {
        Ok(_) => Some(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(false),
        Err(_) => None,
    }
}

fn expand_home(path: &str) -> String {
    if let Some(rest) = path.strip_prefix("~/") {
        if let Ok(home) = std::env::var("HOME") {
            if !home.is_empty() && home.len() <= MAX_PATH_LEN && !has_forbidden_text_char(&home) {
                return format!("{}/{rest}", home.trim_end_matches('/'));
            }
        }
    }
    path.to_string()
}

/// App ids (pins, per-app overrides): desktop-entry / bundle-id shape —
/// ASCII letters, digits, `.`, `-`, `_`; no leading/trailing dot, no
/// `..`, max 128 chars. This is what stops a pin from smuggling a
/// path or a shell command into the taskbar model.
pub fn is_valid_app_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_APP_ID_BYTES
        && id.trim() == id
        && has_visible_alphanumeric(id)
        && !id.starts_with('.')
        && !id.ends_with('.')
        && !id.contains("..")
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

fn check_app_id(errors: &mut Vec<ValidationError>, field: &'static str, id: &str) {
    if !is_valid_app_id(id) {
        err(
            errors,
            field,
            "invalid_app_id",
            format!(
                "{:?} is not an app id like \"org.example.App\"",
                bounded_echo(id)
            ),
        );
    }
}

/// Display names that end up in config/UI (font family, cursor theme):
/// printable, bounded, no path separators or control characters.
fn check_display_name(
    errors: &mut Vec<ValidationError>,
    field: &'static str,
    name: &str,
    max_len: usize,
) {
    if name.len() > max_len {
        err(
            errors,
            field,
            "name_too_long",
            format!("name is {} bytes, max {max_len}", name.len()),
        );
    } else if name.trim().is_empty()
        || !has_visible_alphanumeric(name)
        || name
            .chars()
            .all(|c| is_combining_mark(c) || c.is_whitespace())
    {
        err(
            errors,
            field,
            "empty_name",
            "name has no visible alphanumeric material".into(),
        );
    } else if name.trim() != name
        || name
            .chars()
            .any(|c| c.is_control() || is_invisible_char(c) || c == '/' || c == '\\')
    {
        err(
            errors,
            field,
            "invalid_name",
            "name must be unpadded and contain no control/invisible characters or path separators"
                .into(),
        );
    }
}

// ---------------------------------------------------------------------
// Theme + accent
// ---------------------------------------------------------------------

/// What the user picked. `System` follows the OS/desktop preference
/// when one can be detected, and falls back to Glass (the shell's
/// signature look) when it cannot — never to a guess dressed as fact.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum ThemeMode {
    Light,
    Dark,
    System,
    #[default]
    Glass,
}

impl ThemeMode {
    pub const ALL: [ThemeMode; 4] = [
        ThemeMode::Light,
        ThemeMode::Dark,
        ThemeMode::System,
        ThemeMode::Glass,
    ];
    pub fn as_str(self) -> &'static str {
        match self {
            ThemeMode::Light => "light",
            ThemeMode::Dark => "dark",
            ThemeMode::System => "system",
            ThemeMode::Glass => "glass",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            ThemeMode::Light => "Light",
            ThemeMode::Dark => "Dark",
            ThemeMode::System => "System",
            ThemeMode::Glass => "Glass",
        }
    }
    pub fn parse(text: &str) -> Option<Self> {
        match bounded_lower(text, 32).as_deref() {
            Some("light") => Some(Self::Light),
            Some("dark") => Some(Self::Dark),
            Some("system") | Some("auto") => Some(Self::System),
            Some("glass") => Some(Self::Glass),
            _ => None,
        }
    }
    /// The concrete theme to render. `system` is the detected OS
    /// preference (`None` = unknown, see [`detect_environment`]).
    pub fn resolve(self, system: Option<SystemPreference>) -> ResolvedTheme {
        match self {
            ThemeMode::Light => ResolvedTheme::Light,
            ThemeMode::Dark => ResolvedTheme::Dark,
            ThemeMode::Glass => ResolvedTheme::Glass,
            ThemeMode::System => match system {
                Some(SystemPreference::Light) => ResolvedTheme::Light,
                Some(SystemPreference::Dark) => ResolvedTheme::Dark,
                None => ResolvedTheme::Glass,
            },
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SystemPreference {
    Light,
    Dark,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ResolvedTheme {
    Light,
    Dark,
    Glass,
}

impl ResolvedTheme {
    pub fn as_str(self) -> &'static str {
        match self {
            ResolvedTheme::Light => "light",
            ResolvedTheme::Dark => "dark",
            ResolvedTheme::Glass => "glass",
        }
    }
    pub fn is_dark_surface(self) -> bool {
        matches!(self, ResolvedTheme::Dark | ResolvedTheme::Glass)
    }
}

/// Design tokens for a resolved theme, mirroring `crates/ui`'s
/// `Theme::light/dark/glass` values at time of writing so the shell
/// integrator can paint the Settings panel (and any other chrome)
/// from the *selected* theme instead of hardcoded glass colours.
/// Glass `surface`/`content` here are the effective composited
/// colours (the dialog-surface tokens), because contrast maths needs
/// opaque colours; the renderer still paints translucency itself.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Palette {
    pub background: Rgb,
    pub surface: Rgb,
    pub content: Rgb,
    pub border: Rgb,
    pub text: Rgb,
    pub text_muted: Rgb,
    pub accent: Rgb,
    pub accent_text: Rgb,
}

pub fn effective_palette(theme: ResolvedTheme, accent: Rgb) -> Palette {
    let hex = |v: u32| Rgb::new((v >> 16) as u8, (v >> 8) as u8, v as u8);
    let mut p = match theme {
        ResolvedTheme::Light => Palette {
            background: hex(0xf3f3f3),
            surface: hex(0xf9f9f9),
            content: hex(0xffffff),
            border: hex(0xe2e2e2),
            text: hex(0x1b1b1b),
            text_muted: hex(0x545454),
            accent,
            accent_text: accent.best_text_on(),
        },
        ResolvedTheme::Dark => Palette {
            background: hex(0x202020),
            surface: hex(0x2b2b2b),
            content: hex(0x272727),
            border: hex(0x3d3d3d),
            text: hex(0xffffff),
            text_muted: hex(0xc8c8c8),
            accent,
            accent_text: accent.best_text_on(),
        },
        ResolvedTheme::Glass => Palette {
            background: hex(0x122238),
            surface: hex(0x1a3252),
            content: hex(0x162c47),
            border: hex(0x3d5a80),
            text: hex(0xffffff),
            text_muted: hex(0xd4d4d4),
            accent,
            accent_text: accent.best_text_on(),
        },
    };
    p.accent = accent;
    p.accent_text = accent.best_text_on();
    p
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AccentPreset {
    Orange,
    Blue,
    Green,
    Purple,
    Teal,
    Pink,
    Red,
    Yellow,
}

impl AccentPreset {
    pub const ALL: [AccentPreset; 8] = [
        AccentPreset::Orange,
        AccentPreset::Blue,
        AccentPreset::Green,
        AccentPreset::Purple,
        AccentPreset::Teal,
        AccentPreset::Pink,
        AccentPreset::Red,
        AccentPreset::Yellow,
    ];
    pub fn as_str(self) -> &'static str {
        match self {
            AccentPreset::Orange => "orange",
            AccentPreset::Blue => "blue",
            AccentPreset::Green => "green",
            AccentPreset::Purple => "purple",
            AccentPreset::Teal => "teal",
            AccentPreset::Pink => "pink",
            AccentPreset::Red => "red",
            AccentPreset::Yellow => "yellow",
        }
    }
    pub fn parse(text: &str) -> Option<Self> {
        enum_parse(text, &AccentPreset::ALL, |p| p.as_str())
    }
    /// The first four match the shell's existing `accent_color` table
    /// in `main.rs` exactly, so existing configs keep their colour.
    pub fn color(self) -> Rgb {
        match self {
            AccentPreset::Orange => Rgb::new(0xf0, 0x64, 0x23),
            AccentPreset::Blue => Rgb::new(0x2f, 0x7d, 0xf6),
            AccentPreset::Green => Rgb::new(0x1f, 0xa8, 0x6b),
            AccentPreset::Purple => Rgb::new(0x8b, 0x5c, 0xf6),
            AccentPreset::Teal => Rgb::new(0x0e, 0xa5, 0xa4),
            AccentPreset::Pink => Rgb::new(0xec, 0x48, 0x99),
            AccentPreset::Red => Rgb::new(0xdc, 0x26, 0x26),
            AccentPreset::Yellow => Rgb::new(0xea, 0xb3, 0x08),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Accent {
    Preset(AccentPreset),
    Custom(Rgb),
}

impl Default for Accent {
    fn default() -> Self {
        Accent::Preset(AccentPreset::Orange)
    }
}

impl Accent {
    pub fn color(self) -> Rgb {
        match self {
            Accent::Preset(p) => p.color(),
            Accent::Custom(c) => c,
        }
    }
    /// Config spelling: preset name, or `#rrggbb` for custom.
    pub fn as_config_str(self) -> String {
        match self {
            Accent::Preset(p) => p.as_str().to_string(),
            Accent::Custom(c) => c.to_hex(),
        }
    }
    pub fn parse_config(text: &str) -> Option<Accent> {
        if let Some(p) = AccentPreset::parse(text) {
            return Some(Accent::Preset(p));
        }
        Rgb::parse_hex(text).map(Accent::Custom)
    }
}

/// Contrast verdict for an accent against a resolved theme: the
/// numbers the Settings row shows, and validation warns from.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct AccentContrast {
    pub ratio_vs_background: f32,
    pub ratio_vs_surface: f32,
    /// Label colour to draw on an accent fill, and its ratio.
    pub text_on_accent: Rgb,
    pub ratio_text_on_accent: f32,
    /// Accent clears WCAG 1.4.11 non-text 3:1 against both surfaces
    /// (focus rings, selected pills, toggle fills stay visible).
    pub passes_non_text: bool,
    /// Label on accent fill clears AA normal-text 4.5:1.
    pub passes_label_aa: bool,
}

pub fn accent_contrast(accent: Rgb, theme: ResolvedTheme) -> AccentContrast {
    let palette = effective_palette(theme, accent);
    let vs_bg = accent.contrast_ratio(palette.background);
    let vs_surface = accent.contrast_ratio(palette.surface);
    let text = accent.best_text_on();
    let label = accent.contrast_ratio(text);
    AccentContrast {
        ratio_vs_background: vs_bg,
        ratio_vs_surface: vs_surface,
        text_on_accent: text,
        ratio_text_on_accent: label,
        passes_non_text: vs_bg >= 3.0 && vs_surface >= 3.0,
        passes_label_aa: label >= 4.5,
    }
}

// ---------------------------------------------------------------------
// Wallpaper + lock screen
// ---------------------------------------------------------------------

/// Built-in gradient wallpapers. The first four are the shell's
/// existing `WALLPAPERS` names in `settings.rs`, unchanged.
pub const BUILTIN_WALLPAPERS: [&str; 6] =
    ["deep-sea", "sunset", "forest", "mono", "dawn", "midnight"];

#[derive(Clone, PartialEq, Eq)]
pub enum WallpaperSource {
    Builtin(String),
    SolidColor(Rgb),
    Picture(String),
    Slideshow { folder: String },
}

impl Default for WallpaperSource {
    fn default() -> Self {
        WallpaperSource::Builtin("deep-sea".into())
    }
}

impl WallpaperSource {
    pub fn kind_str(&self) -> &'static str {
        match self {
            WallpaperSource::Builtin(_) => "builtin",
            WallpaperSource::SolidColor(_) => "solid",
            WallpaperSource::Picture(_) => "picture",
            WallpaperSource::Slideshow { .. } => "slideshow",
        }
    }
    pub fn describe(&self) -> String {
        match self {
            WallpaperSource::Builtin(name) => format!("Built-in: {}", bounded_echo(name)),
            WallpaperSource::SolidColor(c) => format!("Solid colour {c}"),
            WallpaperSource::Picture(p) => format!("Picture: {}", bounded_echo(p)),
            WallpaperSource::Slideshow { folder } => format!("Slideshow: {}", bounded_echo(folder)),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum WallpaperFit {
    /// Scale to cover, crop the overflow (Windows "Fill").
    #[default]
    Fill,
    /// Scale to fit entirely, letterbox with the background colour.
    Fit,
    Stretch,
    Tile,
    Center,
    /// One image spanned across all displays.
    Span,
}

impl WallpaperFit {
    pub const ALL: [WallpaperFit; 6] = [
        WallpaperFit::Fill,
        WallpaperFit::Fit,
        WallpaperFit::Stretch,
        WallpaperFit::Tile,
        WallpaperFit::Center,
        WallpaperFit::Span,
    ];
    pub fn as_str(self) -> &'static str {
        match self {
            WallpaperFit::Fill => "fill",
            WallpaperFit::Fit => "fit",
            WallpaperFit::Stretch => "stretch",
            WallpaperFit::Tile => "tile",
            WallpaperFit::Center => "center",
            WallpaperFit::Span => "span",
        }
    }
    pub fn parse(text: &str) -> Option<Self> {
        enum_parse(text, &WallpaperFit::ALL, |f| f.as_str())
    }
}

/// Destination rectangle (x, y, w, h) for drawing an image of
/// `img_w`×`img_h` into a `screen_w`×`screen_h` display under `fit`.
/// Pure geometry for the renderer; `Tile` returns one tile at the
/// origin (the renderer repeats it), `Span` is `Fill` over the
/// combined display area the caller passes in. Zero sizes yield a
/// zero rect instead of dividing by zero.
pub fn wallpaper_dest_rect(
    fit: WallpaperFit,
    img_w: u32,
    img_h: u32,
    screen_w: u32,
    screen_h: u32,
) -> (i32, i32, u32, u32) {
    if img_w == 0 || img_h == 0 || screen_w == 0 || screen_h == 0 {
        return (0, 0, 0, 0);
    }
    let (iw, ih, sw, sh) = (img_w as f64, img_h as f64, screen_w as f64, screen_h as f64);
    match fit {
        WallpaperFit::Stretch => (0, 0, screen_w, screen_h),
        WallpaperFit::Tile => (0, 0, img_w, img_h),
        WallpaperFit::Center => (
            ((sw - iw) / 2.0).round() as i32,
            ((sh - ih) / 2.0).round() as i32,
            img_w,
            img_h,
        ),
        WallpaperFit::Fill | WallpaperFit::Span | WallpaperFit::Fit => {
            let scale = if fit == WallpaperFit::Fit {
                (sw / iw).min(sh / ih)
            } else {
                (sw / iw).max(sh / ih)
            };
            let (w, h) = ((iw * scale).round(), (ih * scale).round());
            (
                ((sw - w) / 2.0).round() as i32,
                ((sh - h) / 2.0).round() as i32,
                w.max(1.0) as u32,
                h.max(1.0) as u32,
            )
        }
    }
}

pub const SLIDESHOW_MIN_SECS: u32 = 30;
pub const SLIDESHOW_MAX_SECS: u32 = 86_400;

#[derive(Clone, PartialEq, Eq)]
pub struct WallpaperSettings {
    pub source: WallpaperSource,
    pub fit: WallpaperFit,
    /// Seconds per slide when the source is a slideshow.
    pub slideshow_interval_secs: u32,
    pub slideshow_shuffle: bool,
    /// Letterbox / solid fallback colour behind Fit/Center images.
    pub background_color: Rgb,
}

impl Default for WallpaperSettings {
    fn default() -> Self {
        Self {
            source: WallpaperSource::default(),
            fit: WallpaperFit::Fill,
            slideshow_interval_secs: 1800,
            slideshow_shuffle: false,
            background_color: Rgb::new(0x12, 0x22, 0x38),
        }
    }
}

impl WallpaperSettings {
    fn validate(&self, errors: &mut Vec<ValidationError>) {
        match &self.source {
            WallpaperSource::Builtin(name) => {
                if !BUILTIN_WALLPAPERS.contains(&name.as_str()) {
                    err(
                        errors,
                        "personalization.wallpaper",
                        "unknown_builtin_wallpaper",
                        format!(
                            "{:?} is not a built-in wallpaper ({})",
                            bounded_echo(name),
                            BUILTIN_WALLPAPERS.join(", ")
                        ),
                    );
                }
            }
            WallpaperSource::SolidColor(_) => {}
            WallpaperSource::Picture(path) => {
                validate_image_path(errors, "personalization.wallpaper.path", path, false)
            }
            WallpaperSource::Slideshow { folder } => {
                validate_folder_path(errors, "personalization.wallpaper.folder", folder)
            }
        }
        check_range(
            errors,
            "personalization.wallpaper.slideshow_interval_secs",
            self.slideshow_interval_secs as i64,
            SLIDESHOW_MIN_SECS as i64,
            SLIDESHOW_MAX_SECS as i64,
        );
    }

    /// Which slide is showing after `elapsed_secs`, for a folder with
    /// `slide_count` images. Sequential mode is exact; shuffle mode is
    /// a deterministic xorshift walk seeded by `seed` (same seed +
    /// elapsed ⇒ same slide, so tests and multi-monitor sync agree),
    /// never repeating the previous slide when there is a choice.
    pub fn slide_index(&self, slide_count: usize, elapsed_secs: u64, seed: u64) -> Option<usize> {
        if slide_count == 0 {
            return None;
        }
        let step = elapsed_secs / u64::from(self.slideshow_interval_secs.max(1));
        if !self.slideshow_shuffle || slide_count == 1 {
            return Some((step % slide_count as u64) as usize);
        }
        let mut state = seed ^ 0x9e37_79b9_7f4a_7c15;
        let mut current = 0usize;
        for _ in 0..=step.min(1_000_000) {
            // xorshift64*
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
            let next = (state.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 32) as usize % slide_count;
            current = if next == current && slide_count > 1 {
                (next + 1) % slide_count
            } else {
                next
            };
        }
        Some(current)
    }
}

#[derive(Clone, PartialEq, Eq, Default)]
pub enum LockBackground {
    #[default]
    SameAsDesktop,
    Builtin(String),
    SolidColor(Rgb),
    Picture(String),
}

impl LockBackground {
    pub fn kind_str(&self) -> &'static str {
        match self {
            LockBackground::SameAsDesktop => "same_as_desktop",
            LockBackground::Builtin(_) => "builtin",
            LockBackground::SolidColor(_) => "solid",
            LockBackground::Picture(_) => "picture",
        }
    }
    pub fn describe(&self) -> String {
        match self {
            LockBackground::SameAsDesktop => "Same as desktop".into(),
            LockBackground::Builtin(name) => format!("Built-in: {}", bounded_echo(name)),
            LockBackground::SolidColor(c) => format!("Solid colour {c}"),
            LockBackground::Picture(p) => format!("Picture: {}", bounded_echo(p)),
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct LockScreenSettings {
    pub background: LockBackground,
    pub show_clock: bool,
    pub show_date: bool,
    /// Notification previews on the lock screen (content itself is a
    /// privacy setting; this is only whether the area exists).
    pub show_notifications: bool,
    /// Backdrop blur/dim over the background, percent.
    pub blur_pct: u8,
    pub dim_pct: u8,
}

impl Default for LockScreenSettings {
    fn default() -> Self {
        Self {
            background: LockBackground::SameAsDesktop,
            show_clock: true,
            show_date: true,
            show_notifications: false,
            blur_pct: 40,
            dim_pct: 25,
        }
    }
}

impl LockScreenSettings {
    fn validate(&self, errors: &mut Vec<ValidationError>) {
        match &self.background {
            LockBackground::Builtin(name) => {
                if !BUILTIN_WALLPAPERS.contains(&name.as_str()) {
                    err(
                        errors,
                        "personalization.lock_screen.background",
                        "unknown_builtin_wallpaper",
                        format!("{:?} is not a built-in wallpaper", bounded_echo(name)),
                    );
                }
            }
            LockBackground::Picture(path) => {
                validate_image_path(errors, "personalization.lock_screen.path", path, false)
            }
            LockBackground::SameAsDesktop | LockBackground::SolidColor(_) => {}
        }
        check_range(
            errors,
            "personalization.lock_screen.blur_pct",
            self.blur_pct as i64,
            0,
            100,
        );
        check_range(
            errors,
            "personalization.lock_screen.dim_pct",
            self.dim_pct as i64,
            0,
            100,
        );
    }
}

// ---------------------------------------------------------------------
// Start menu + taskbar/dock
// ---------------------------------------------------------------------

/// Start/launcher layout family. `Windows` = centred pinned grid +
/// recommended (Win11-like), `Linux` = full-screen app grid with
/// categories (GNOME/KDE-like), `Crabby` = the shell's own crab-first
/// launcher. Names describe layout lineage, not branding assets.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum StartMenuStyle {
    Windows,
    Linux,
    #[default]
    Crabby,
}

impl StartMenuStyle {
    pub const ALL: [StartMenuStyle; 3] = [
        StartMenuStyle::Windows,
        StartMenuStyle::Linux,
        StartMenuStyle::Crabby,
    ];
    pub fn as_str(self) -> &'static str {
        match self {
            StartMenuStyle::Windows => "windows",
            StartMenuStyle::Linux => "linux",
            StartMenuStyle::Crabby => "crabby",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            StartMenuStyle::Windows => "Windows",
            StartMenuStyle::Linux => "Linux",
            StartMenuStyle::Crabby => "Crabby",
        }
    }
    pub fn parse(text: &str) -> Option<Self> {
        enum_parse(text, &StartMenuStyle::ALL, |s| s.as_str())
    }
}

/// The glyph on the Start button itself.
#[derive(Clone, PartialEq, Eq, Default)]
pub enum StartIcon {
    /// Follows the style (window panes / grid dots / crab).
    #[default]
    StyleDefault,
    /// Always the Crabby crab, whatever the layout style.
    Crab,
    Custom(String),
}

impl StartIcon {
    pub fn kind_str(&self) -> &'static str {
        match self {
            StartIcon::StyleDefault => "style_default",
            StartIcon::Crab => "crab",
            StartIcon::Custom(_) => "custom",
        }
    }
    pub fn describe(&self) -> String {
        match self {
            StartIcon::StyleDefault => "Style default".into(),
            StartIcon::Crab => "Crabby crab".into(),
            StartIcon::Custom(p) => format!("Custom: {}", bounded_echo(p)),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum StartLayout {
    #[default]
    PinnedFirst,
    AllAppsFirst,
    Compact,
}

impl StartLayout {
    pub fn as_str(self) -> &'static str {
        match self {
            StartLayout::PinnedFirst => "pinned_first",
            StartLayout::AllAppsFirst => "all_apps_first",
            StartLayout::Compact => "compact",
        }
    }
    pub fn parse(text: &str) -> Option<Self> {
        match bounded_lower(text, 32).as_deref() {
            Some("pinned_first") => Some(Self::PinnedFirst),
            Some("all_apps_first") => Some(Self::AllAppsFirst),
            Some("compact") => Some(Self::Compact),
            _ => None,
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct StartMenuSettings {
    pub style: StartMenuStyle,
    pub icon: StartIcon,
    pub layout: StartLayout,
    pub show_recent_apps: bool,
    pub show_recommended_files: bool,
}

impl Default for StartMenuSettings {
    fn default() -> Self {
        Self {
            style: StartMenuStyle::Crabby,
            icon: StartIcon::StyleDefault,
            layout: StartLayout::PinnedFirst,
            show_recent_apps: true,
            show_recommended_files: false,
        }
    }
}

impl StartMenuSettings {
    fn validate(&self, errors: &mut Vec<ValidationError>) {
        if let StartIcon::Custom(path) = &self.icon {
            validate_image_path(errors, "personalization.start.icon_path", path, true);
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum TaskbarPosition {
    #[default]
    Bottom,
    Top,
    Left,
    Right,
}

impl TaskbarPosition {
    pub const ALL: [TaskbarPosition; 4] = [
        TaskbarPosition::Bottom,
        TaskbarPosition::Top,
        TaskbarPosition::Left,
        TaskbarPosition::Right,
    ];
    pub fn as_str(self) -> &'static str {
        match self {
            TaskbarPosition::Bottom => "bottom",
            TaskbarPosition::Top => "top",
            TaskbarPosition::Left => "left",
            TaskbarPosition::Right => "right",
        }
    }
    pub fn parse(text: &str) -> Option<Self> {
        enum_parse(text, &TaskbarPosition::ALL, |p| p.as_str())
    }
    pub fn is_vertical(self) -> bool {
        matches!(self, TaskbarPosition::Left | TaskbarPosition::Right)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum TaskbarAlignment {
    #[default]
    Left,
    Center,
}

impl TaskbarAlignment {
    pub fn as_str(self) -> &'static str {
        match self {
            TaskbarAlignment::Left => "left",
            TaskbarAlignment::Center => "center",
        }
    }
    pub fn parse(text: &str) -> Option<Self> {
        match bounded_lower(text, 32).as_deref() {
            Some("left") | Some("start") => Some(Self::Left),
            Some("center") | Some("centre") => Some(Self::Center),
            _ => None,
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct PinnedApp {
    pub app_id: String,
    pub label: String,
}

pub const MAX_PINS: usize = 32;

#[derive(Clone, PartialEq, Eq)]
pub struct TaskbarSettings {
    pub position: TaskbarPosition,
    pub alignment: TaskbarAlignment,
    pub auto_hide: bool,
    /// Pointer dwell at the screen edge before the bar reappears.
    pub auto_hide_delay_ms: u32,
    /// Bar thickness in px (height when horizontal, width when vertical).
    pub thickness_px: u16,
    pub show_labels: bool,
    /// Combine windows of one app into a single button.
    pub combine_buttons: bool,
    pub show_clock: bool,
    pub pins: Vec<PinnedApp>,
}

impl Default for TaskbarSettings {
    fn default() -> Self {
        Self {
            position: TaskbarPosition::Bottom,
            alignment: TaskbarAlignment::Left,
            auto_hide: false,
            auto_hide_delay_ms: 300,
            thickness_px: 48,
            show_labels: false,
            combine_buttons: true,
            show_clock: true,
            pins: Vec::new(),
        }
    }
}

impl TaskbarSettings {
    /// Pin `app_id`; re-pinning an existing app updates its label and
    /// keeps its position. Returns false when the pin cap is reached.
    pub fn pin(&mut self, app_id: &str, label: &str) -> bool {
        if !is_valid_app_id(app_id)
            || label.len() > MAX_LABEL_BYTES
            || label.trim() != label
            || !has_visible_alphanumeric(label)
            || has_forbidden_text_char(label)
            || self.pins.len() > MAX_PINS
        {
            return false;
        }
        if let Some(existing) = self.pins.iter_mut().find(|p| p.app_id == app_id) {
            existing.label = label.to_string();
            return true;
        }
        if self.pins.len() >= MAX_PINS {
            return false;
        }
        self.pins.push(PinnedApp {
            app_id: app_id.to_string(),
            label: label.to_string(),
        });
        true
    }
    pub fn unpin(&mut self, app_id: &str) -> bool {
        if app_id.len() > MAX_APP_ID_BYTES || self.pins.len() > MAX_PINS {
            return false;
        }
        let before = self.pins.len();
        self.pins.retain(|p| p.app_id != app_id);
        self.pins.len() != before
    }
    /// Move a pin to `new_index` (clamped). False if not pinned.
    pub fn move_pin(&mut self, app_id: &str, new_index: usize) -> bool {
        if app_id.len() > MAX_APP_ID_BYTES || self.pins.len() > MAX_PINS {
            return false;
        }
        let Some(from) = self.pins.iter().position(|p| p.app_id == app_id) else {
            return false;
        };
        let pin = self.pins.remove(from);
        let to = new_index.min(self.pins.len());
        self.pins.insert(to, pin);
        true
    }

    fn validate(&self, errors: &mut Vec<ValidationError>) {
        check_range(
            errors,
            "personalization.taskbar.auto_hide_delay_ms",
            self.auto_hide_delay_ms as i64,
            0,
            5000,
        );
        check_range(
            errors,
            "personalization.taskbar.thickness_px",
            self.thickness_px as i64,
            32,
            96,
        );
        if self.pins.len() > MAX_PINS {
            err(
                errors,
                "personalization.taskbar.pins",
                "too_many_pins",
                format!("{} pins, max {MAX_PINS}", self.pins.len()),
            );
        }
        if self.pins.len() > MAX_PINS {
            return;
        }
        let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
        for pin in &self.pins {
            check_app_id(errors, "personalization.taskbar.pins", &pin.app_id);
            // Duplicate identity is judged only over bounded
            // material: an over-cap id is already refused by
            // length alone and is never hashed whole.
            if pin.app_id.len() <= MAX_APP_ID_BYTES && !seen.insert(pin.app_id.as_str()) {
                err(
                    errors,
                    "personalization.taskbar.pins",
                    "duplicate_pin",
                    format!("{} is pinned twice", bounded_echo(&pin.app_id)),
                );
            }
            // Pin labels are display text, not names the platform
            // resolves: backslashes/quotes are fine, controls are not.
            if pin.label.len() > MAX_LABEL_BYTES
                || pin.label.trim() != pin.label
                || !has_visible_alphanumeric(&pin.label)
                || has_forbidden_text_char(&pin.label)
            {
                err(
                    errors,
                    "personalization.taskbar.pins.label",
                    "invalid_label",
                    "pin label must be 1-64 visible unpadded characters".into(),
                );
            }
        }
    }
}

// ---------------------------------------------------------------------
// Fonts, cursor, colour filters, effects
// ---------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum FontWeight {
    Light,
    #[default]
    Regular,
    Medium,
    Bold,
}

impl FontWeight {
    pub fn as_str(self) -> &'static str {
        match self {
            FontWeight::Light => "light",
            FontWeight::Regular => "regular",
            FontWeight::Medium => "medium",
            FontWeight::Bold => "bold",
        }
    }
    pub fn parse(text: &str) -> Option<Self> {
        match bounded_lower(text, 32).as_deref() {
            Some("light") => Some(Self::Light),
            Some("regular") | Some("normal") => Some(Self::Regular),
            Some("medium") => Some(Self::Medium),
            Some("bold") => Some(Self::Bold),
            _ => None,
        }
    }
    pub fn numeric(self) -> u16 {
        match self {
            FontWeight::Light => 300,
            FontWeight::Regular => 400,
            FontWeight::Medium => 500,
            FontWeight::Bold => 700,
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct FontSettings {
    pub family: String,
    pub monospace_family: String,
    /// Base UI size in tenths of a point (105 = 10.5pt), so the model
    /// stays `Eq` and config round-trips exactly.
    pub size_pt_x10: u16,
    pub weight: FontWeight,
    /// Text-only scaling (accessibility text size mirrors this).
    pub text_scale_pct: u16,
    /// Whole-UI scaling (chrome, icons, spacing).
    pub ui_scale_pct: u16,
}

impl Default for FontSettings {
    fn default() -> Self {
        Self {
            family: "Inter".into(),
            monospace_family: "JetBrains Mono".into(),
            size_pt_x10: 110,
            weight: FontWeight::Regular,
            text_scale_pct: 100,
            ui_scale_pct: 100,
        }
    }
}

impl FontSettings {
    pub fn size_pt(&self) -> f32 {
        self.size_pt_x10 as f32 / 10.0
    }
    /// Effective body-text size after text scaling, in points.
    pub fn effective_size_pt(&self) -> f32 {
        self.size_pt() * self.text_scale_pct as f32 / 100.0
    }
    fn validate(&self, errors: &mut Vec<ValidationError>) {
        check_display_name(errors, "personalization.font.family", &self.family, 64);
        check_display_name(
            errors,
            "personalization.font.monospace_family",
            &self.monospace_family,
            64,
        );
        check_range(
            errors,
            "personalization.font.size_pt_x10",
            self.size_pt_x10 as i64,
            80,
            240,
        );
        check_range(
            errors,
            "personalization.font.text_scale_pct",
            self.text_scale_pct as i64,
            80,
            200,
        );
        check_range(
            errors,
            "personalization.font.ui_scale_pct",
            self.ui_scale_pct as i64,
            80,
            200,
        );
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct CursorSettings {
    /// Theme name as the platform knows it ("default", "Adwaita",
    /// "breeze_cursors", a Windows scheme name, ...). Existence is a
    /// backend concern; the model only bounds the name's shape.
    pub theme: String,
    pub size_px: u16,
    /// Optional tint for themes that support recolouring.
    pub color: Option<Rgb>,
}

impl Default for CursorSettings {
    fn default() -> Self {
        Self {
            theme: "default".into(),
            size_px: 24,
            color: None,
        }
    }
}

/// Cursor sizes platforms actually ship, in px.
pub const CURSOR_SIZES: [u16; 7] = [16, 24, 32, 40, 48, 64, 96];

impl CursorSettings {
    /// Nearest shipped size (ties round up, so "large cursor" never
    /// silently shrinks).
    pub fn snapped_size_px(&self) -> u16 {
        CURSOR_SIZES
            .iter()
            .copied()
            .min_by_key(|s| (i32::from(*s) - i32::from(self.size_px)).abs())
            .unwrap_or(24)
    }
    fn validate(&self, errors: &mut Vec<ValidationError>) {
        check_display_name(errors, "personalization.cursor.theme", &self.theme, 64);
        check_range(
            errors,
            "personalization.cursor.size_px",
            self.size_px as i64,
            16,
            96,
        );
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum ColorFilterKind {
    #[default]
    None,
    Grayscale,
    Inverted,
    /// Red-blind (protanopia) correction matrix.
    Protanopia,
    /// Green-blind (deuteranopia) correction matrix.
    Deuteranopia,
    /// Blue-blind (tritanopia) correction matrix.
    Tritanopia,
    /// Warm night filter (blue-light reduction).
    Warm,
}

impl ColorFilterKind {
    pub const ALL: [ColorFilterKind; 7] = [
        ColorFilterKind::None,
        ColorFilterKind::Grayscale,
        ColorFilterKind::Inverted,
        ColorFilterKind::Protanopia,
        ColorFilterKind::Deuteranopia,
        ColorFilterKind::Tritanopia,
        ColorFilterKind::Warm,
    ];
    pub fn as_str(self) -> &'static str {
        match self {
            ColorFilterKind::None => "none",
            ColorFilterKind::Grayscale => "grayscale",
            ColorFilterKind::Inverted => "inverted",
            ColorFilterKind::Protanopia => "protanopia",
            ColorFilterKind::Deuteranopia => "deuteranopia",
            ColorFilterKind::Tritanopia => "tritanopia",
            ColorFilterKind::Warm => "warm",
        }
    }
    pub fn parse(text: &str) -> Option<Self> {
        enum_parse(text, &ColorFilterKind::ALL, |k| k.as_str())
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ColorFilterSettings {
    pub kind: ColorFilterKind,
    /// Blend strength, percent. 0 with a kind set is a warning, not
    /// an error: it is how a UI slider passes through "off".
    pub intensity_pct: u8,
}

impl Default for ColorFilterSettings {
    fn default() -> Self {
        Self {
            kind: ColorFilterKind::None,
            intensity_pct: 100,
        }
    }
}

impl ColorFilterSettings {
    /// Apply the filter to one colour at the configured intensity.
    /// This is the CPU reference the compositor shader must match;
    /// the colour-vision matrices are the widely used simulation
    /// approximations (Machado-style, severity 1.0), labelled as
    /// simulation, not a medical correction claim.
    pub fn apply_to(self, color: Rgb) -> Rgb {
        if self.kind == ColorFilterKind::None || self.intensity_pct == 0 {
            return color;
        }
        let (r, g, b) = (
            color.r as f32 / 255.0,
            color.g as f32 / 255.0,
            color.b as f32 / 255.0,
        );
        let (fr, fg, fb) = match self.kind {
            ColorFilterKind::None => (r, g, b),
            ColorFilterKind::Grayscale => {
                let y = 0.2126 * r + 0.7152 * g + 0.0722 * b;
                (y, y, y)
            }
            ColorFilterKind::Inverted => (1.0 - r, 1.0 - g, 1.0 - b),
            ColorFilterKind::Protanopia => (
                0.567 * r + 0.433 * g,
                0.558 * r + 0.442 * g,
                0.242 * g + 0.758 * b,
            ),
            ColorFilterKind::Deuteranopia => (
                0.625 * r + 0.375 * g,
                0.700 * r + 0.300 * g,
                0.300 * g + 0.700 * b,
            ),
            ColorFilterKind::Tritanopia => (
                0.950 * r + 0.050 * g,
                0.433 * g + 0.567 * b,
                0.475 * g + 0.525 * b,
            ),
            ColorFilterKind::Warm => (r, g * 0.88, b * 0.62),
        };
        let t = self.intensity_pct as f32 / 100.0;
        let mix = |orig: f32, filtered: f32| {
            ((orig + (filtered - orig) * t).clamp(0.0, 1.0) * 255.0).round() as u8
        };
        Rgb::new(mix(r, fr), mix(g, fg), mix(b, fb))
    }
    fn validate(&self, errors: &mut Vec<ValidationError>) {
        check_range(
            errors,
            "personalization.color_filter.intensity_pct",
            self.intensity_pct as i64,
            0,
            100,
        );
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct EffectsSettings {
    pub transparency: bool,
    /// Chrome opacity when transparency is on, percent. Floored at
    /// 40 by validation: below that text over a busy wallpaper stops
    /// being readable no matter what the palette says.
    pub opacity_pct: u8,
    pub blur: bool,
    pub animations: bool,
    pub reduce_motion: bool,
}

impl Default for EffectsSettings {
    fn default() -> Self {
        Self {
            transparency: true,
            opacity_pct: 92,
            blur: true,
            animations: true,
            reduce_motion: false,
        }
    }
}

impl EffectsSettings {
    /// Animations actually run: reduce-motion always wins.
    pub fn effective_animations(&self) -> bool {
        self.animations && !self.reduce_motion
    }
    /// Opacity actually painted: transparency off means fully opaque.
    pub fn effective_opacity_pct(&self) -> u8 {
        if self.transparency {
            self.opacity_pct
        } else {
            100
        }
    }
    fn validate(&self, errors: &mut Vec<ValidationError>) {
        check_range(
            errors,
            "personalization.effects.opacity_pct",
            self.opacity_pct as i64,
            40,
            100,
        );
    }
}

/// Per-app override: `None` fields inherit the global setting.
#[derive(Clone, PartialEq, Eq)]
pub struct AppThemeOverride {
    pub app_id: String,
    pub theme: Option<ThemeMode>,
    pub accent: Option<Accent>,
}

pub const MAX_APP_OVERRIDES: usize = 64;

// ---------------------------------------------------------------------
// Aggregate
// ---------------------------------------------------------------------

#[derive(Clone, PartialEq, Eq, Default)]
pub struct PersonalizationSettings {
    pub theme: ThemeMode,
    pub accent: Accent,
    pub wallpaper: WallpaperSettings,
    pub start: StartMenuSettings,
    pub taskbar: TaskbarSettings,
    pub font: FontSettings,
    pub cursor: CursorSettings,
    pub lock_screen: LockScreenSettings,
    pub color_filter: ColorFilterSettings,
    pub effects: EffectsSettings,
    pub app_overrides: Vec<AppThemeOverride>,
}

/// A resettable slice of the settings (agent `ResetSection` + the
/// Settings page's per-section "Restore defaults").
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Section {
    ThemeAndAccent,
    Wallpaper,
    StartAndTaskbar,
    FontAndCursor,
    LockScreen,
    ColorAndEffects,
    AppOverrides,
    All,
}

impl Section {
    pub fn as_str(self) -> &'static str {
        match self {
            Section::ThemeAndAccent => "theme_and_accent",
            Section::Wallpaper => "wallpaper",
            Section::StartAndTaskbar => "start_and_taskbar",
            Section::FontAndCursor => "font_and_cursor",
            Section::LockScreen => "lock_screen",
            Section::ColorAndEffects => "color_and_effects",
            Section::AppOverrides => "app_overrides",
            Section::All => "all",
        }
    }
    pub fn parse(text: &str) -> Option<Self> {
        match bounded_lower(text, 32).as_deref() {
            Some("theme_and_accent") | Some("theme") => Some(Self::ThemeAndAccent),
            Some("wallpaper") => Some(Self::Wallpaper),
            Some("start_and_taskbar") | Some("layout") => Some(Self::StartAndTaskbar),
            Some("font_and_cursor") => Some(Self::FontAndCursor),
            Some("lock_screen") => Some(Self::LockScreen),
            Some("color_and_effects") => Some(Self::ColorAndEffects),
            Some("app_overrides") => Some(Self::AppOverrides),
            Some("all") => Some(Self::All),
            _ => None,
        }
    }
}

impl PersonalizationSettings {
    pub fn reset_section(&mut self, section: Section) {
        let d = PersonalizationSettings::default();
        match section {
            Section::ThemeAndAccent => {
                self.theme = d.theme;
                self.accent = d.accent;
            }
            Section::Wallpaper => self.wallpaper = d.wallpaper,
            Section::StartAndTaskbar => {
                self.start = d.start;
                self.taskbar = d.taskbar;
            }
            Section::FontAndCursor => {
                self.font = d.font;
                self.cursor = d.cursor;
            }
            Section::LockScreen => self.lock_screen = d.lock_screen,
            Section::ColorAndEffects => {
                self.color_filter = d.color_filter;
                self.effects = d.effects;
            }
            Section::AppOverrides => self.app_overrides.clear(),
            Section::All => *self = d,
        }
    }

    /// Effective (theme, accent) for one app: override wins per-field,
    /// everything else inherits the global choice.
    pub fn effective_for_app(&self, app_id: &str) -> (ThemeMode, Accent) {
        match self
            .app_overrides
            .iter()
            .take(MAX_APP_OVERRIDES)
            .find(|o| o.app_id == app_id)
        {
            Some(o) => (
                o.theme.unwrap_or(self.theme),
                o.accent.unwrap_or(self.accent),
            ),
            None => (self.theme, self.accent),
        }
    }

    pub fn set_app_override(
        &mut self,
        app_id: &str,
        theme: Option<ThemeMode>,
        accent: Option<Accent>,
    ) -> bool {
        if !is_valid_app_id(app_id) || self.app_overrides.len() > MAX_APP_OVERRIDES {
            return false;
        }
        if theme.is_none() && accent.is_none() {
            return self.remove_app_override(app_id);
        }
        if let Some(existing) = self.app_overrides.iter_mut().find(|o| o.app_id == app_id) {
            existing.theme = theme;
            existing.accent = accent;
            return true;
        }
        if self.app_overrides.len() >= MAX_APP_OVERRIDES {
            return false;
        }
        self.app_overrides.push(AppThemeOverride {
            app_id: app_id.to_string(),
            theme,
            accent,
        });
        true
    }

    pub fn remove_app_override(&mut self, app_id: &str) -> bool {
        if app_id.len() > MAX_APP_ID_BYTES || self.app_overrides.len() > MAX_APP_OVERRIDES {
            return false;
        }
        let before = self.app_overrides.len();
        self.app_overrides.retain(|o| o.app_id != app_id);
        self.app_overrides.len() != before
    }

    /// Every hard problem, collected. Empty vec = legal.
    pub fn validate(&self) -> Vec<ValidationError> {
        let mut errors = Vec::new();
        self.wallpaper.validate(&mut errors);
        self.start.validate(&mut errors);
        self.taskbar.validate(&mut errors);
        self.font.validate(&mut errors);
        self.cursor.validate(&mut errors);
        self.lock_screen.validate(&mut errors);
        self.color_filter.validate(&mut errors);
        self.effects.validate(&mut errors);
        if self.app_overrides.len() > MAX_APP_OVERRIDES {
            err(
                &mut errors,
                "personalization.app_overrides",
                "too_many_overrides",
                format!(
                    "{} overrides, max {MAX_APP_OVERRIDES}",
                    self.app_overrides.len()
                ),
            );
        }
        if self.app_overrides.len() > MAX_APP_OVERRIDES {
            return errors;
        }
        let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
        for o in &self.app_overrides {
            check_app_id(&mut errors, "personalization.app_overrides", &o.app_id);
            // As pins above: over-cap ids are refused by length
            // alone, never hashed whole for duplicate identity.
            if o.app_id.len() <= MAX_APP_ID_BYTES && !seen.insert(o.app_id.as_str()) {
                err(
                    &mut errors,
                    "personalization.app_overrides",
                    "duplicate_override",
                    format!("{} has two overrides", bounded_echo(&o.app_id)),
                );
            }
            if o.theme.is_none() && o.accent.is_none() {
                err(
                    &mut errors,
                    "personalization.app_overrides",
                    "empty_override",
                    format!("override for {} changes nothing", bounded_echo(&o.app_id)),
                );
            }
        }
        errors
    }

    /// Legal-but-probably-unintended combinations. `system` is the
    /// detected OS preference, used to judge the accent against the
    /// theme that will actually render.
    pub fn warnings(&self, system: Option<SystemPreference>) -> Vec<ValidationWarning> {
        let mut out = Vec::new();
        let resolved = self.theme.resolve(system);
        let report = accent_contrast(self.accent.color(), resolved);
        if !report.passes_non_text {
            err(
                &mut out,
                "personalization.accent",
                "low_accent_contrast",
                format!(
                    "accent {} is {:.2}:1 on the {} background and {:.2}:1 on its surface; \
                     WCAG non-text minimum is 3.0:1, so focus rings and selected pills may vanish",
                    self.accent.color(),
                    report.ratio_vs_background,
                    resolved.as_str(),
                    report.ratio_vs_surface
                ),
            );
        }
        if self.effects.animations && self.effects.reduce_motion {
            err(
                &mut out,
                "personalization.effects.animations",
                "motion_conflict",
                "animations are on but reduce-motion wins; animations will not run".into(),
            );
        }
        if self.effects.blur && !self.effects.transparency {
            err(
                &mut out,
                "personalization.effects.blur",
                "blur_without_transparency",
                "blur has no visible effect while transparency is off".into(),
            );
        }
        if self.color_filter.kind != ColorFilterKind::None && self.color_filter.intensity_pct == 0 {
            err(
                &mut out,
                "personalization.color_filter.intensity_pct",
                "filter_at_zero_intensity",
                "a colour filter is selected at 0% intensity, so nothing changes".into(),
            );
        }
        if self.taskbar.auto_hide
            && self.taskbar.position.is_vertical()
            && self.taskbar.alignment == TaskbarAlignment::Center
        {
            err(
                &mut out,
                "personalization.taskbar.alignment",
                "centered_vertical_bar",
                "centre alignment on a vertical auto-hiding bar can make the reveal target hard to hit".into(),
            );
        }
        out
    }
}

// ---------------------------------------------------------------------
// Real readout: environment / desktop detection (honest, read-only)
// ---------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum OsKind {
    Linux,
    Windows,
    MacOs,
    Other,
}

impl OsKind {
    pub fn current() -> OsKind {
        if cfg!(target_os = "windows") {
            OsKind::Windows
        } else if cfg!(target_os = "macos") {
            OsKind::MacOs
        } else if cfg!(target_os = "linux") {
            OsKind::Linux
        } else {
            OsKind::Other
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            OsKind::Linux => "linux",
            OsKind::Windows => "windows",
            OsKind::MacOs => "macos",
            OsKind::Other => "other",
        }
    }
}

/// What the surrounding desktop actually reports. Every field is
/// optional/`Unknown`-able: absence is reported, never filled in.
#[derive(Clone, PartialEq, Eq)]
pub struct EnvironmentSnapshot {
    pub os: OsKind,
    /// `XDG_CURRENT_DESKTOP` / `DESKTOP_SESSION`, verbatim.
    pub desktop: Option<String>,
    /// "wayland" / "x11" / `XDG_SESSION_TYPE` verbatim.
    pub session_type: Option<String>,
    pub system_preference: Option<SystemPreference>,
    /// Where the preference came from, for the row description:
    /// e.g. "GTK settings.ini", "KDE kdeglobals", "COLORFGBG hint",
    /// or why it is unknown.
    pub preference_source: String,
    pub gtk_theme: Option<String>,
    /// `XCURSOR_THEME` / `XCURSOR_SIZE`, when the session exports them.
    pub cursor_theme_env: Option<String>,
    pub cursor_size_env: Option<u16>,
}

/// `gtk-application-prefer-dark-theme` from a GTK settings.ini body.
pub fn parse_gtk_prefer_dark(settings_ini: &str) -> Option<SystemPreference> {
    if settings_ini.len() > 1024 * 1024 {
        return None;
    }
    for line in settings_ini.lines().take(4096) {
        if line.len() > 4096 {
            continue;
        }
        let line = line.trim();
        if line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some((key, value)) = line.split_once('=') {
            if key.trim() == "gtk-application-prefer-dark-theme" {
                return match bounded_lower(value, 8).as_deref() {
                    Some("true") | Some("1") => Some(SystemPreference::Dark),
                    Some("false") | Some("0") => Some(SystemPreference::Light),
                    _ => None,
                };
            }
        }
    }
    None
}

/// KDE `ColorScheme=` name from kdeglobals: `…Dark…` reads as a dark
/// preference, anything else that names a scheme reads as light.
pub fn parse_kde_color_scheme(kdeglobals: &str) -> Option<SystemPreference> {
    if kdeglobals.len() > 1024 * 1024 {
        return None;
    }
    for line in kdeglobals.lines().take(4096) {
        if line.len() > 4096 {
            continue;
        }
        let line = line.trim();
        if let Some((key, value)) = line.split_once('=') {
            if key.trim() == "ColorScheme" {
                let value = value.trim();
                if value.is_empty() {
                    return None;
                }
                let lower = bounded_lower(value, 128).unwrap_or_default();
                return Some(if lower.contains("dark") {
                    SystemPreference::Dark
                } else {
                    SystemPreference::Light
                });
            }
        }
    }
    None
}

/// `COLORFGBG` is `fg;bg` with ANSI colour numbers: a dark background
/// index (0–6, 8) hints a dark terminal theme, a light one (7, 9–15)
/// hints light. A hint only — terminals are not the desktop.
pub fn parse_colorfgbg(value: &str) -> Option<SystemPreference> {
    if value.len() > 64 {
        return None;
    }
    let bg: u8 = value.rsplit(';').next()?.trim().parse().ok()?;
    match bg {
        0..=6 | 8 => Some(SystemPreference::Dark),
        7 | 9..=15 => Some(SystemPreference::Light),
        _ => None,
    }
}

fn env_nonempty(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .filter(|v| v.len() <= 1024 && !v.trim().is_empty())
        .map(|v| bounded_text(v.trim(), 1024))
        .filter(|v| has_visible_alphanumeric(v))
}

/// Read the real environment. Linux: env vars, then
/// `~/.config/gtk-3.0/settings.ini`, then `~/.config/kdeglobals`,
/// then the `COLORFGBG` hint. Windows/macOS: this pure model does
/// not read the registry / `NSAppearance` (that is platform-layer
/// code with its own review), so the preference is honestly
/// `Unknown` there until the integrator supplies it.
pub fn detect_environment() -> EnvironmentSnapshot {
    let os = OsKind::current();
    let desktop = env_nonempty("XDG_CURRENT_DESKTOP").or_else(|| env_nonempty("DESKTOP_SESSION"));
    let session_type = env_nonempty("XDG_SESSION_TYPE").or_else(|| {
        if env_nonempty("WAYLAND_DISPLAY").is_some() {
            Some("wayland".into())
        } else if env_nonempty("DISPLAY").is_some() {
            Some("x11".into())
        } else {
            None
        }
    });
    let (system_preference, preference_source) = detect_system_preference(os);
    EnvironmentSnapshot {
        os,
        desktop,
        session_type,
        system_preference,
        preference_source,
        gtk_theme: env_nonempty("GTK_THEME"),
        cursor_theme_env: env_nonempty("XCURSOR_THEME"),
        cursor_size_env: env_nonempty("XCURSOR_SIZE").and_then(|v| v.trim().parse().ok()),
    }
}

fn detect_system_preference(os: OsKind) -> (Option<SystemPreference>, String) {
    match os {
        OsKind::Linux => {
            if let Some(home) = env_nonempty("HOME") {
                let gtk = format!("{}/.config/gtk-3.0/settings.ini", home.trim_end_matches('/'));
                if let Some(text) =
                    crate::read_text_capped(std::path::Path::new(&gtk), 1024 * 1024)
                {
                    if let Some(p) = parse_gtk_prefer_dark(&text) {
                        return (Some(p), "GTK settings.ini".into());
                    }
                }
                let kde = format!("{}/.config/kdeglobals", home.trim_end_matches('/'));
                if let Some(text) =
                    crate::read_text_capped(std::path::Path::new(&kde), 1024 * 1024)
                {
                    if let Some(p) = parse_kde_color_scheme(&text) {
                        return (Some(p), "KDE kdeglobals".into());
                    }
                }
            }
            if let Some(p) = env_nonempty("COLORFGBG").and_then(|v| parse_colorfgbg(&v)) {
                return (Some(p), "COLORFGBG terminal hint".into());
            }
            (
                None,
                "unknown: no GTK/KDE preference file or terminal hint found".into(),
            )
        }
        OsKind::Windows => (
            None,
            "unknown: registry AppsUseLightTheme is platform-layer readout, not probed by this model".into(),
        ),
        OsKind::MacOs => (
            None,
            "unknown: NSAppearance is platform-layer readout, not probed by this model".into(),
        ),
        OsKind::Other => (None, "unknown: unsupported OS for preference readout".into()),
    }
}

// ---------------------------------------------------------------------
// Honest apply plans (mechanism description; executor below runs it)
// ---------------------------------------------------------------------

/// What a platform backend would have to do to make a setting real.
/// `applied` is always `false` from this module: it describes the
/// mechanism and the honest status line for the UI, and the shell
/// integrator flips it only when a backend confirms.
#[derive(Clone, PartialEq, Eq)]
pub struct ApplyPlan {
    pub applied: bool,
    pub mechanism: String,
    pub status_line: String,
}

/// Per-OS wallpaper mechanism. Crabby's own compositor/shell surface
/// can always paint built-in gradients and solid colours itself;
/// picture/slideshow wallpapers and *other* desktops' wallpapers are
/// backend work, and the plan says so instead of pretending.
pub fn wallpaper_apply_plan(
    os: OsKind,
    desktop: Option<&str>,
    source: &WallpaperSource,
) -> ApplyPlan {
    let crabby_paints = matches!(
        source,
        WallpaperSource::Builtin(_) | WallpaperSource::SolidColor(_)
    );
    let mechanism = match os {
        OsKind::Linux => {
            let de = bounded_lower(desktop.unwrap_or(""), 128).unwrap_or_default();
            if de.contains("gnome") || de.contains("unity") || de.contains("budgie") {
                "gsettings set org.gnome.desktop.background picture-uri[-dark] (GNOME-family), \
                 or Crabby paints its own desktop surface"
                    .into()
            } else if de.contains("kde") || de.contains("plasma") {
                "Plasma wallpaper plugin via D-Bus evaluateScript, or Crabby paints its own desktop surface".into()
            } else if de.contains("sway") || de.contains("hyprland") || de.contains("wlroots") {
                "wlr-layer-shell background surface (swaybg-style) owned by Crabby Shell".into()
            } else {
                "Crabby Shell paints its own desktop surface; no known desktop wallpaper API detected".into()
            }
        }
        OsKind::Windows => {
            "SystemParametersInfoW(SPI_SETDESKWALLPAPER) + HKCU\\Control Panel\\Desktop WallpaperStyle/TileWallpaper".into()
        }
        OsKind::MacOs => "NSWorkspace.setDesktopImageURL for each NSScreen".into(),
        OsKind::Other => "no wallpaper backend known for this OS".into(),
    };
    ApplyPlan {
        applied: false,
        mechanism,
        status_line: if crabby_paints {
            "Stored; Crabby Shell paints built-in/solid wallpapers itself, backend confirmation pending".into()
        } else {
            "Stored only; picture/slideshow wallpaper is not applied by this model".into()
        },
    }
}

/// Cursor theme/size mechanism per OS (same honesty contract).
pub fn cursor_apply_plan(os: OsKind, cursor: &CursorSettings) -> ApplyPlan {
    let mechanism = match os {
        OsKind::Linux => format!(
            "XCURSOR_THEME={} XCURSOR_SIZE={} for new sessions; running compositor needs its own cursor reload",
            bounded_echo(&cursor.theme),
            cursor.snapped_size_px()
        ),
        OsKind::Windows => "HKCU\\Control Panel\\Cursors scheme + SystemParametersInfoW(SPI_SETCURSORS)".into(),
        OsKind::MacOs => "no public cursor-theme API; size via accessibility cursor scaling only".into(),
        OsKind::Other => "no cursor backend known for this OS".into(),
    };
    ApplyPlan {
        applied: false,
        mechanism,
        status_line: "Stored only; cursor theme/size is not applied by this model".into(),
    }
}

fn bounded_field(text: &str, max_bytes: usize) -> String {
    let mut out = String::new();
    for c in text.chars() {
        let c = if c.is_control() || is_invisible_char(c) {
            '\u{fffd}'
        } else {
            c
        };
        if out.len() + c.len_utf8() > max_bytes {
            break;
        }
        out.push(c);
    }
    out
}
fn escape_pin_label(label: &str) -> String {
    bounded_field(label, MAX_LABEL_BYTES)
        .replace('%', "%25")
        .replace(';', "%3B")
        .replace('=', "%3D")
}
fn unescape_pin_label(label: &str) -> Option<String> {
    if label.len() > MAX_LABEL_BYTES * 3 {
        return None;
    }
    let mut out = String::new();
    let bytes = label.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            match &label[i + 1..i + 3] {
                "25" => {
                    out.push('%');
                    i += 3;
                    continue;
                }
                "3B" | "3b" => {
                    out.push(';');
                    i += 3;
                    continue;
                }
                "3D" | "3d" => {
                    out.push('=');
                    i += 3;
                    continue;
                }
                _ => {}
            }
        }
        let c = label[i..].chars().next()?;
        out.push(c);
        i += c.len_utf8();
        if out.len() > MAX_LABEL_BYTES {
            return None;
        }
    }
    Some(out)
}
fn canonical_config_key(key: &str) -> Option<&'static str> {
    // Identity is judged from folded material only: dropped
    // separators/invisibles never count toward identity, so a
    // separator-flooded restrictive key still folds to itself and
    // an unknown key stays unknown. Work is bounded by byte
    // length first (see MAX_CONFIG_KEY_BYTES): a spelling beyond
    // any plausible flooded key is ignored without scanning it,
    // inert rather than restrictive. The fold also stops once
    // material exceeds every known key.
    if key.len() > MAX_CONFIG_KEY_BYTES {
        return None;
    }
    let fold = |text: &str| -> String {
        let mut out = String::new();
        for c in text.chars() {
            let c = if ('\u{ff01}'..='\u{ff5e}').contains(&c) {
                char::from_u32(c as u32 - 0xfee0).unwrap_or(c)
            } else {
                c
            };
            if c.is_ascii_alphanumeric() {
                out.push(c.to_ascii_lowercase());
            } else if c.is_alphanumeric() && !is_invisible_char(c) {
                out.push('*');
            }
            if out.len() > 128 {
                break;
            }
        }
        out
    };
    let folded = fold(key);
    match folded.as_str() {
        "personalizationtheme" => Some("personalization.theme"),
        "personalizationaccent" => Some("personalization.accent"),
        "personalizationwallpaper" => Some("personalization.wallpaper"),
        "personalizationwallpaperfit" => Some("personalization.wallpaper.fit"),
        "personalizationwallpaperslideshowintervalsecs" => {
            Some("personalization.wallpaper.slideshow_interval_secs")
        }
        "personalizationwallpaperslideshowshuffle" => {
            Some("personalization.wallpaper.slideshow_shuffle")
        }
        "personalizationwallpaperbackgroundcolor" => {
            Some("personalization.wallpaper.background_color")
        }
        "personalizationstartstyle" => Some("personalization.start.style"),
        "personalizationstarticon" => Some("personalization.start.icon"),
        "personalizationstartlayout" => Some("personalization.start.layout"),
        "personalizationstartshowrecentapps" => Some("personalization.start.show_recent_apps"),
        "personalizationstartshowrecommendedfiles" => {
            Some("personalization.start.show_recommended_files")
        }
        "personalizationtaskbarposition" => Some("personalization.taskbar.position"),
        "personalizationtaskbaralignment" => Some("personalization.taskbar.alignment"),
        "personalizationtaskbarautohide" => Some("personalization.taskbar.auto_hide"),
        "personalizationtaskbarautohidedelayms" => {
            Some("personalization.taskbar.auto_hide_delay_ms")
        }
        "personalizationtaskbarthicknesspx" => Some("personalization.taskbar.thickness_px"),
        "personalizationtaskbarshowlabels" => Some("personalization.taskbar.show_labels"),
        "personalizationtaskbarcombinebuttons" => Some("personalization.taskbar.combine_buttons"),
        "personalizationtaskbarshowclock" => Some("personalization.taskbar.show_clock"),
        "personalizationtaskbarpins" => Some("personalization.taskbar.pins"),
        "personalizationfontfamily" => Some("personalization.font.family"),
        "personalizationfontmonospacefamily" => Some("personalization.font.monospace_family"),
        "personalizationfontsizeptx10" => Some("personalization.font.size_pt_x10"),
        "personalizationfontweight" => Some("personalization.font.weight"),
        "personalizationfonttextscalepct" => Some("personalization.font.text_scale_pct"),
        "personalizationfontuiscalepct" => Some("personalization.font.ui_scale_pct"),
        "personalizationcursortheme" => Some("personalization.cursor.theme"),
        "personalizationcursorsizepx" => Some("personalization.cursor.size_px"),
        "personalizationcursorcolor" => Some("personalization.cursor.color"),
        "personalizationlockscreenbackground" => Some("personalization.lock_screen.background"),
        "personalizationlockscreenshowclock" => Some("personalization.lock_screen.show_clock"),
        "personalizationlockscreenshowdate" => Some("personalization.lock_screen.show_date"),
        "personalizationlockscreenshownotifications" => {
            Some("personalization.lock_screen.show_notifications")
        }
        "personalizationlockscreenblurpct" => Some("personalization.lock_screen.blur_pct"),
        "personalizationlockscreendimpct" => Some("personalization.lock_screen.dim_pct"),
        "personalizationcolorfilterkind" => Some("personalization.color_filter.kind"),
        "personalizationcolorfilterintensitypct" => {
            Some("personalization.color_filter.intensity_pct")
        }
        "personalizationeffectstransparency" => Some("personalization.effects.transparency"),
        "personalizationeffectsopacitypct" => Some("personalization.effects.opacity_pct"),
        "personalizationeffectsblur" => Some("personalization.effects.blur"),
        "personalizationeffectsanimations" => Some("personalization.effects.animations"),
        "personalizationeffectsreducemotion" => Some("personalization.effects.reduce_motion"),
        "personalizationappoverrides" => Some("personalization.app_overrides"),
        _ => None,
    }
}

// ---------------------------------------------------------------------
// Persistence key mapping (for the settings.toml integrator)
// ---------------------------------------------------------------------

impl PersonalizationSettings {
    /// Flat `personalization.*` key/value pairs matching the existing
    /// `settings.rs` naming (`personalization.theme/accent/wallpaper`
    /// keep their current spellings for the values they already
    /// support). Pins/overrides are `;`-joined `app_id=label` /
    /// `app_id:theme:accent` lists — the integrator may prefer JSON
    /// export for those; both spellings are documented.
    pub fn to_key_values(&self) -> Vec<(&'static str, String)> {
        let wallpaper = match &self.wallpaper.source {
            WallpaperSource::Builtin(name) => bounded_field(name, MAX_NAME_BYTES),
            WallpaperSource::SolidColor(c) => format!("solid:{}", c.to_hex()),
            WallpaperSource::Picture(p) => format!("picture:{}", bounded_field(p, MAX_PATH_LEN)),
            WallpaperSource::Slideshow { folder } => {
                format!("slideshow:{}", bounded_field(folder, MAX_PATH_LEN))
            }
        };
        let lock = match &self.lock_screen.background {
            LockBackground::SameAsDesktop => "same_as_desktop".to_string(),
            LockBackground::Builtin(name) => bounded_field(name, MAX_NAME_BYTES),
            LockBackground::SolidColor(c) => format!("solid:{}", c.to_hex()),
            LockBackground::Picture(p) => format!("picture:{}", bounded_field(p, MAX_PATH_LEN)),
        };
        let start_icon = match &self.start.icon {
            StartIcon::StyleDefault => "style_default".to_string(),
            StartIcon::Crab => "crab".to_string(),
            StartIcon::Custom(p) => format!("custom:{}", bounded_field(p, MAX_PATH_LEN)),
        };
        vec![
            ("personalization.theme", self.theme.as_str().into()),
            ("personalization.accent", self.accent.as_config_str()),
            ("personalization.wallpaper", wallpaper),
            (
                "personalization.wallpaper.fit",
                self.wallpaper.fit.as_str().into(),
            ),
            (
                "personalization.wallpaper.slideshow_interval_secs",
                self.wallpaper.slideshow_interval_secs.to_string(),
            ),
            (
                "personalization.wallpaper.slideshow_shuffle",
                self.wallpaper.slideshow_shuffle.to_string(),
            ),
            (
                "personalization.wallpaper.background_color",
                self.wallpaper.background_color.to_hex(),
            ),
            (
                "personalization.start.style",
                self.start.style.as_str().into(),
            ),
            ("personalization.start.icon", start_icon),
            (
                "personalization.start.layout",
                self.start.layout.as_str().into(),
            ),
            (
                "personalization.start.show_recent_apps",
                self.start.show_recent_apps.to_string(),
            ),
            (
                "personalization.start.show_recommended_files",
                self.start.show_recommended_files.to_string(),
            ),
            (
                "personalization.taskbar.position",
                self.taskbar.position.as_str().into(),
            ),
            (
                "personalization.taskbar.alignment",
                self.taskbar.alignment.as_str().into(),
            ),
            (
                "personalization.taskbar.auto_hide",
                self.taskbar.auto_hide.to_string(),
            ),
            (
                "personalization.taskbar.auto_hide_delay_ms",
                self.taskbar.auto_hide_delay_ms.to_string(),
            ),
            (
                "personalization.taskbar.thickness_px",
                self.taskbar.thickness_px.to_string(),
            ),
            (
                "personalization.taskbar.show_labels",
                self.taskbar.show_labels.to_string(),
            ),
            (
                "personalization.taskbar.combine_buttons",
                self.taskbar.combine_buttons.to_string(),
            ),
            (
                "personalization.taskbar.show_clock",
                self.taskbar.show_clock.to_string(),
            ),
            (
                "personalization.taskbar.pins",
                self.taskbar
                    .pins
                    .iter()
                    .take(MAX_PINS + 1)
                    .map(|p| {
                        format!(
                            "{}={}",
                            bounded_field(&p.app_id, MAX_APP_ID_BYTES),
                            escape_pin_label(&p.label)
                        )
                    })
                    .collect::<Vec<_>>()
                    .join(";"),
            ),
            (
                "personalization.font.family",
                bounded_field(&self.font.family, MAX_NAME_BYTES),
            ),
            (
                "personalization.font.monospace_family",
                bounded_field(&self.font.monospace_family, MAX_NAME_BYTES),
            ),
            (
                "personalization.font.size_pt_x10",
                self.font.size_pt_x10.to_string(),
            ),
            (
                "personalization.font.weight",
                self.font.weight.as_str().into(),
            ),
            (
                "personalization.font.text_scale_pct",
                self.font.text_scale_pct.to_string(),
            ),
            (
                "personalization.font.ui_scale_pct",
                self.font.ui_scale_pct.to_string(),
            ),
            (
                "personalization.cursor.theme",
                bounded_field(&self.cursor.theme, MAX_NAME_BYTES),
            ),
            (
                "personalization.cursor.size_px",
                self.cursor.size_px.to_string(),
            ),
            (
                "personalization.cursor.color",
                self.cursor.color.map(|c| c.to_hex()).unwrap_or_default(),
            ),
            ("personalization.lock_screen.background", lock),
            (
                "personalization.lock_screen.show_clock",
                self.lock_screen.show_clock.to_string(),
            ),
            (
                "personalization.lock_screen.show_date",
                self.lock_screen.show_date.to_string(),
            ),
            (
                "personalization.lock_screen.show_notifications",
                self.lock_screen.show_notifications.to_string(),
            ),
            (
                "personalization.lock_screen.blur_pct",
                self.lock_screen.blur_pct.to_string(),
            ),
            (
                "personalization.lock_screen.dim_pct",
                self.lock_screen.dim_pct.to_string(),
            ),
            (
                "personalization.color_filter.kind",
                self.color_filter.kind.as_str().into(),
            ),
            (
                "personalization.color_filter.intensity_pct",
                self.color_filter.intensity_pct.to_string(),
            ),
            (
                "personalization.effects.transparency",
                self.effects.transparency.to_string(),
            ),
            (
                "personalization.effects.opacity_pct",
                self.effects.opacity_pct.to_string(),
            ),
            (
                "personalization.effects.blur",
                self.effects.blur.to_string(),
            ),
            (
                "personalization.effects.animations",
                self.effects.animations.to_string(),
            ),
            (
                "personalization.effects.reduce_motion",
                self.effects.reduce_motion.to_string(),
            ),
            (
                "personalization.app_overrides",
                self.app_overrides
                    .iter()
                    .take(MAX_APP_OVERRIDES + 1)
                    .map(|o| {
                        format!(
                            "{}:{}:{}",
                            bounded_field(&o.app_id, MAX_APP_ID_BYTES),
                            o.theme.map(|t| t.as_str()).unwrap_or(""),
                            o.accent.map(|a| a.as_config_str()).unwrap_or_default()
                        )
                    })
                    .collect::<Vec<_>>()
                    .join(";"),
            ),
        ]
    }

    /// Inverse of [`Self::to_key_values`]: unknown keys are ignored,
    /// unparsable values fall back to defaults (the `settings.rs`
    /// load contract: a hand-edited file can never break startup).
    /// The result is *not* validated here; call [`Self::validate`].
    pub fn from_key_values<'a>(pairs: impl IntoIterator<Item = (&'a str, &'a str)>) -> Self {
        let mut s = PersonalizationSettings::default();
        // Duplicate keys: first value wins (proof30), so an
        // appended duplicate cannot expose lock-screen
        // notifications / recent apps or disable reduce-motion.
        // Seen-set: pairs are caller-supplied and unknown
        // keys are inserted too (quadratic Vec scan).
        let mut seen_keys: std::collections::HashSet<&'static str> =
            std::collections::HashSet::new();
        let mut restrictive_problem = false;
        for (key, value) in pairs.into_iter().take(MAX_CONFIG_PAIRS) {
            let Some(key) = canonical_config_key(key) else {
                // Unknown keys are inert at any length; only a
                // recognised restrictive key with a bad value
                // fails closed below.
                continue;
            };
            if !seen_keys.insert(key) {
                continue;
            }
            if value.len() > 64 * 1024 {
                if matches!(
                    key,
                    "personalization.lock_screen.show_notifications"
                        | "personalization.start.show_recent_apps"
                        | "personalization.start.show_recommended_files"
                        | "personalization.effects.animations"
                        | "personalization.effects.reduce_motion"
                ) {
                    restrictive_problem = true;
                }
                continue;
            }
            let v = value.trim();
            if matches!(
                key,
                "personalization.lock_screen.show_notifications"
                    | "personalization.start.show_recent_apps"
                    | "personalization.start.show_recommended_files"
                    | "personalization.effects.animations"
                    | "personalization.effects.reduce_motion"
            ) && foundation::text::parse_bool_loose(v).is_none()
            {
                restrictive_problem = true;
            }
            match key {
                "personalization.theme" => {
                    if let Some(t) = ThemeMode::parse(v) {
                        s.theme = t;
                    }
                }
                "personalization.accent" => {
                    if let Some(a) = Accent::parse_config(v) {
                        s.accent = a;
                    }
                }
                "personalization.wallpaper" => {
                    s.wallpaper.source = parse_wallpaper_value(v).unwrap_or_default();
                }
                "personalization.wallpaper.fit" => {
                    if let Some(f) = WallpaperFit::parse(v) {
                        s.wallpaper.fit = f;
                    }
                }
                "personalization.wallpaper.slideshow_interval_secs" => {
                    if let Ok(n) = v.parse() {
                        s.wallpaper.slideshow_interval_secs = n;
                    }
                }
                "personalization.wallpaper.slideshow_shuffle" => {
                    s.wallpaper.slideshow_shuffle = parse_bool(v, s.wallpaper.slideshow_shuffle)
                }
                "personalization.wallpaper.background_color" => {
                    if let Some(c) = Rgb::parse_hex(v) {
                        s.wallpaper.background_color = c;
                    }
                }
                "personalization.start.style" => {
                    if let Some(st) = StartMenuStyle::parse(v) {
                        s.start.style = st;
                    }
                }
                "personalization.start.icon" => {
                    s.start.icon = if v == "crab" {
                        StartIcon::Crab
                    } else if let Some(p) = v.strip_prefix("custom:") {
                        StartIcon::Custom(bounded_field(p, MAX_PATH_LEN))
                    } else {
                        StartIcon::StyleDefault
                    };
                }
                "personalization.start.layout" => {
                    if let Some(l) = StartLayout::parse(v) {
                        s.start.layout = l;
                    }
                }
                "personalization.start.show_recent_apps" => {
                    s.start.show_recent_apps = parse_bool(v, s.start.show_recent_apps)
                }
                "personalization.start.show_recommended_files" => {
                    s.start.show_recommended_files = parse_bool(v, s.start.show_recommended_files)
                }
                "personalization.taskbar.position" => {
                    if let Some(p) = TaskbarPosition::parse(v) {
                        s.taskbar.position = p;
                    }
                }
                "personalization.taskbar.alignment" => {
                    if let Some(a) = TaskbarAlignment::parse(v) {
                        s.taskbar.alignment = a;
                    }
                }
                "personalization.taskbar.auto_hide" => {
                    s.taskbar.auto_hide = parse_bool(v, s.taskbar.auto_hide)
                }
                "personalization.taskbar.auto_hide_delay_ms" => {
                    if let Ok(n) = v.parse() {
                        s.taskbar.auto_hide_delay_ms = n;
                    }
                }
                "personalization.taskbar.thickness_px" => {
                    if let Ok(n) = v.parse() {
                        s.taskbar.thickness_px = n;
                    }
                }
                "personalization.taskbar.show_labels" => {
                    s.taskbar.show_labels = parse_bool(v, s.taskbar.show_labels)
                }
                "personalization.taskbar.combine_buttons" => {
                    s.taskbar.combine_buttons = parse_bool(v, s.taskbar.combine_buttons)
                }
                "personalization.taskbar.show_clock" => {
                    s.taskbar.show_clock = parse_bool(v, s.taskbar.show_clock)
                }
                "personalization.taskbar.pins" => {
                    // Duplicate pin identities: first wins
                    // (proof30); validate() flags twins, so the
                    // parser must not manufacture them.
                    let mut pins: Vec<PinnedApp> = Vec::new();
                    let mut seen_pins: std::collections::HashSet<String> =
                        std::collections::HashSet::new();
                    for e in v.split(';') {
                        if pins.len() > MAX_PINS {
                            break;
                        }
                        if e.trim().is_empty() {
                            continue;
                        }
                        if let Some((id, label)) = e.split_once('=') {
                            let id = id.trim();
                            let Some(label) = unescape_pin_label(label.trim()) else {
                                continue;
                            };
                            if id.len() <= MAX_APP_ID_BYTES && seen_pins.insert(id.to_string()) {
                                pins.push(PinnedApp {
                                    app_id: id.to_string(),
                                    label,
                                });
                            }
                        }
                    }
                    s.taskbar.pins = pins;
                }
                "personalization.font.family" if !v.is_empty() && v.len() <= MAX_NAME_BYTES => {
                    s.font.family = v.to_string()
                }
                "personalization.font.monospace_family"
                    if !v.is_empty() && v.len() <= MAX_NAME_BYTES =>
                {
                    s.font.monospace_family = v.to_string()
                }
                "personalization.font.size_pt_x10" => {
                    if let Ok(n) = v.parse() {
                        s.font.size_pt_x10 = n;
                    }
                }
                "personalization.font.weight" => {
                    if let Some(w) = FontWeight::parse(v) {
                        s.font.weight = w;
                    }
                }
                "personalization.font.text_scale_pct" => {
                    if let Ok(n) = v.parse() {
                        s.font.text_scale_pct = n;
                    }
                }
                "personalization.font.ui_scale_pct" => {
                    if let Ok(n) = v.parse() {
                        s.font.ui_scale_pct = n;
                    }
                }
                "personalization.cursor.theme" if !v.is_empty() && v.len() <= MAX_NAME_BYTES => {
                    s.cursor.theme = v.to_string()
                }
                "personalization.cursor.size_px" => {
                    if let Ok(n) = v.parse() {
                        s.cursor.size_px = n;
                    }
                }
                "personalization.cursor.color" => s.cursor.color = Rgb::parse_hex(v),
                "personalization.lock_screen.background" => {
                    s.lock_screen.background = parse_lock_value(v);
                }
                "personalization.lock_screen.show_clock" => {
                    s.lock_screen.show_clock = parse_bool(v, s.lock_screen.show_clock)
                }
                "personalization.lock_screen.show_date" => {
                    s.lock_screen.show_date = parse_bool(v, s.lock_screen.show_date)
                }
                "personalization.lock_screen.show_notifications" => {
                    s.lock_screen.show_notifications =
                        parse_bool(v, s.lock_screen.show_notifications)
                }
                "personalization.lock_screen.blur_pct" => {
                    if let Ok(n) = v.parse() {
                        s.lock_screen.blur_pct = n;
                    }
                }
                "personalization.lock_screen.dim_pct" => {
                    if let Ok(n) = v.parse() {
                        s.lock_screen.dim_pct = n;
                    }
                }
                "personalization.color_filter.kind" => {
                    if let Some(k) = ColorFilterKind::parse(v) {
                        s.color_filter.kind = k;
                    }
                }
                "personalization.color_filter.intensity_pct" => {
                    if let Ok(n) = v.parse() {
                        s.color_filter.intensity_pct = n;
                    }
                }
                "personalization.effects.transparency" => {
                    s.effects.transparency = parse_bool(v, s.effects.transparency)
                }
                "personalization.effects.opacity_pct" => {
                    if let Ok(n) = v.parse() {
                        s.effects.opacity_pct = n;
                    }
                }
                "personalization.effects.blur" => s.effects.blur = parse_bool(v, s.effects.blur),
                "personalization.effects.animations" => {
                    s.effects.animations = parse_bool(v, s.effects.animations)
                }
                "personalization.effects.reduce_motion" => {
                    s.effects.reduce_motion = parse_bool(v, s.effects.reduce_motion)
                }
                "personalization.app_overrides" => {
                    // Duplicate override identities: first wins
                    // (proof30), like pins above.
                    let mut overrides: Vec<AppThemeOverride> = Vec::new();
                    let mut seen_overrides: std::collections::HashSet<String> =
                        std::collections::HashSet::new();
                    for e in v.split(';') {
                        if overrides.len() > MAX_APP_OVERRIDES {
                            break;
                        }
                        if e.trim().is_empty() {
                            continue;
                        }
                        let mut parts = e.splitn(3, ':');
                        let Some(app_id) = parts.next().map(|p| p.trim()) else {
                            continue;
                        };
                        if app_id.len() > MAX_APP_ID_BYTES {
                            continue;
                        }
                        let theme = parts.next().and_then(ThemeMode::parse);
                        let accent = parts.next().and_then(Accent::parse_config);
                        if seen_overrides.insert(app_id.to_string()) {
                            overrides.push(AppThemeOverride {
                                app_id: app_id.to_string(),
                                theme,
                                accent,
                            });
                        }
                    }
                    s.app_overrides = overrides;
                }
                _ => {}
            }
        }
        if restrictive_problem {
            s.lock_screen.show_notifications = false;
            s.start.show_recent_apps = false;
            s.start.show_recommended_files = false;
            s.effects.animations = false;
            s.effects.reduce_motion = true;
        }
        s
    }
}

fn parse_bool(value: &str, fallback: bool) -> bool {
    foundation::text::parse_bool_loose(value).unwrap_or(fallback)
}

fn parse_wallpaper_value(v: &str) -> Option<WallpaperSource> {
    if let Some(hex) = v.strip_prefix("solid:") {
        return Rgb::parse_hex(hex).map(WallpaperSource::SolidColor);
    }
    if let Some(path) = v.strip_prefix("picture:") {
        return (path.len() <= MAX_PATH_LEN).then(|| WallpaperSource::Picture(path.to_string()));
    }
    if let Some(folder) = v.strip_prefix("slideshow:") {
        return (folder.len() <= MAX_PATH_LEN).then(|| WallpaperSource::Slideshow {
            folder: folder.to_string(),
        });
    }
    if BUILTIN_WALLPAPERS.contains(&v) {
        return Some(WallpaperSource::Builtin(v.to_string()));
    }
    None
}

fn parse_lock_value(v: &str) -> LockBackground {
    if let Some(hex) = v.strip_prefix("solid:") {
        if let Some(c) = Rgb::parse_hex(hex) {
            return LockBackground::SolidColor(c);
        }
    }
    if let Some(path) = v.strip_prefix("picture:") {
        if path.len() <= MAX_PATH_LEN {
            return LockBackground::Picture(path.to_string());
        }
    }
    if BUILTIN_WALLPAPERS.contains(&v) {
        return LockBackground::Builtin(v.to_string());
    }
    LockBackground::SameAsDesktop
}

// ---------------------------------------------------------------------
// Settings rows (the model the shell renders)
// ---------------------------------------------------------------------

#[derive(Clone, PartialEq)]
pub enum RowKind {
    Info(String),
    Toggle {
        on: bool,
    },
    Choice {
        options: Vec<String>,
        selected: usize,
    },
    /// Percent/px stepper; `frac` drives the mini bar.
    Stepper {
        label: String,
        frac: f32,
    },
    /// Colour swatch row: current colour + its contrast verdict.
    Swatch {
        color: Rgb,
        detail: String,
    },
}

#[derive(Clone, PartialEq)]
pub struct Row {
    pub id: &'static str,
    pub label: String,
    pub desc: String,
    pub kind: RowKind,
}

fn info(id: &'static str, label: &str, desc: String, value: String) -> Row {
    Row {
        id,
        label: label.into(),
        desc,
        kind: RowKind::Info(value),
    }
}
fn toggle(id: &'static str, label: &str, desc: &str, on: bool) -> Row {
    Row {
        id,
        label: label.into(),
        desc: desc.into(),
        kind: RowKind::Toggle { on },
    }
}
fn choice(
    id: &'static str,
    label: &str,
    desc: String,
    options: Vec<String>,
    selected: usize,
) -> Row {
    Row {
        id,
        label: label.into(),
        desc,
        kind: RowKind::Choice { options, selected },
    }
}
fn stepper(id: &'static str, label: &str, desc: &str, value_label: String, frac: f32) -> Row {
    Row {
        id,
        label: label.into(),
        desc: desc.into(),
        kind: RowKind::Stepper {
            label: value_label,
            frac: frac.clamp(0.0, 1.0),
        },
    }
}

/// The Personalization page rows, in display order. Descriptions are
/// honest about application: theme/accent paint shell chrome today
/// (Settings panel itself pending — see module docs), the rest are
/// stored preferences until their backends land.
pub fn rows(s: &PersonalizationSettings, env: &EnvironmentSnapshot) -> Vec<Row> {
    let resolved = s.theme.resolve(env.system_preference);
    let report = accent_contrast(s.accent.color(), resolved);
    let theme_selected = ThemeMode::ALL
        .iter()
        .position(|t| *t == s.theme)
        .unwrap_or(3);
    let accent_options: Vec<String> = AccentPreset::ALL
        .iter()
        .map(|p| {
            let name = p.as_str();
            let mut c = name.chars();
            match c.next() {
                Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
                None => String::new(),
            }
        })
        .collect();
    let accent_selected = match s.accent {
        Accent::Preset(p) => AccentPreset::ALL.iter().position(|x| *x == p).unwrap_or(0),
        Accent::Custom(_) => usize::MAX, // no preset selected; swatch row shows the colour
    };
    let system_desc = match (s.theme, env.system_preference) {
        (ThemeMode::System, Some(p)) => format!(
            "Following the system ({:?}, via {}); applies to shell chrome, Settings panel theming pending",
            p, bounded_echo(&env.preference_source)
        ),
        (ThemeMode::System, None) => format!(
            "System preference {}; falling back to Glass",
            bounded_echo(&env.preference_source)
        ),
        _ => "Applies to shell chrome; Settings panel theming pending".into(),
    };
    vec![
        choice(
            "personalization.theme",
            "Theme",
            system_desc,
            ThemeMode::ALL
                .iter()
                .map(|t| t.label().to_string())
                .collect(),
            theme_selected,
        ),
        choice(
            "personalization.accent",
            "Accent colour",
            format!(
                "Applies to shell highlights; {:.2}:1 on the {} background{}",
                report.ratio_vs_background,
                resolved.as_str(),
                if report.passes_non_text {
                    ""
                } else {
                    " (below the 3:1 visibility minimum)"
                }
            ),
            accent_options,
            accent_selected.min(AccentPreset::ALL.len() - 1),
        ),
        Row {
            id: "personalization.accent.custom",
            label: "Custom accent".into(),
            desc: "Any #rrggbb colour; label text picks black/white for contrast".into(),
            kind: RowKind::Swatch {
                color: s.accent.color(),
                detail: format!(
                    "{} · text on accent {} at {:.2}:1",
                    s.accent.color(),
                    report.text_on_accent,
                    report.ratio_text_on_accent
                ),
            },
        },
        choice(
            "personalization.wallpaper",
            "Wallpaper",
            format!(
                "{}; picture/solid/slideshow sources apply through the personalization backend",
                wallpaper_apply_plan(env.os, env.desktop.as_deref(), &s.wallpaper.source)
                    .status_line
            ),
            // The four names the core row offers (dispatch target);
            // dawn/midnight stay model-only built-ins.
            ["deep-sea", "sunset", "forest", "mono"]
                .iter()
                .map(|n| n.to_string())
                .collect(),
            match &s.wallpaper.source {
                WallpaperSource::Builtin(name) => ["deep-sea", "sunset", "forest", "mono"]
                    .iter()
                    .position(|n| n == name)
                    .unwrap_or(0),
                _ => 0,
            },
        ),
        choice(
            "personalization.wallpaper.fit",
            "Wallpaper fit",
            "How a picture fills the screen (stored)".into(),
            WallpaperFit::ALL
                .iter()
                .map(|f| f.as_str().to_string())
                .collect(),
            WallpaperFit::ALL
                .iter()
                .position(|f| *f == s.wallpaper.fit)
                .unwrap_or(0),
        ),
        stepper(
            "personalization.wallpaper.slideshow_interval_secs",
            "Slideshow interval",
            "Seconds per slide when a slideshow folder is chosen (stored)",
            format!("{} min", s.wallpaper.slideshow_interval_secs / 60),
            s.wallpaper.slideshow_interval_secs as f32 / SLIDESHOW_MAX_SECS as f32,
        ),
        choice(
            "personalization.start.style",
            "Start menu style",
            "Layout family for the launcher (stored; shell layout pending)".into(),
            StartMenuStyle::ALL
                .iter()
                .map(|st| st.label().to_string())
                .collect(),
            StartMenuStyle::ALL
                .iter()
                .position(|st| *st == s.start.style)
                .unwrap_or(2),
        ),
        info(
            "personalization.start.icon",
            "Start button icon",
            "Crabby crab, style default, or a custom image (stored)".into(),
            s.start.icon.describe(),
        ),
        choice(
            "personalization.taskbar.position",
            "Taskbar position",
            "Edge the taskbar/dock sits on (stored; shell layout pending)".into(),
            TaskbarPosition::ALL
                .iter()
                .map(|p| p.as_str().to_string())
                .collect(),
            TaskbarPosition::ALL
                .iter()
                .position(|p| *p == s.taskbar.position)
                .unwrap_or(0),
        ),
        choice(
            "personalization.taskbar.alignment",
            "Taskbar alignment",
            "Pinned/running apps from the start edge or centred (stored)".into(),
            vec!["Left".into(), "Center".into()],
            match s.taskbar.alignment {
                TaskbarAlignment::Left => 0,
                TaskbarAlignment::Center => 1,
            },
        ),
        toggle(
            "personalization.taskbar.auto_hide",
            "Auto-hide taskbar",
            "Stored; shell layout pending",
            s.taskbar.auto_hide,
        ),
        info(
            "personalization.taskbar.pins",
            "Pinned apps",
            "Apps pinned to the taskbar, in order".into(),
            if s.taskbar.pins.is_empty() {
                "None pinned".into()
            } else {
                s.taskbar
                    .pins
                    .iter()
                    .take(MAX_PINS)
                    .map(|p| bounded_echo(&p.label))
                    .collect::<Vec<_>>()
                    .join(", ")
            },
        ),
        info(
            "personalization.font.family",
            "Font",
            "UI font family (stored; text engine wiring pending)".into(),
            format!("{} {:.1}pt", bounded_echo(&s.font.family), s.font.size_pt()),
        ),
        stepper(
            "personalization.font.text_scale_pct",
            "Text size",
            "Text-only scaling (stored)",
            format!("{}%", s.font.text_scale_pct),
            s.font.text_scale_pct as f32 / 200.0,
        ),
        stepper(
            "personalization.font.ui_scale_pct",
            "UI scale",
            "Whole-interface scaling (stored)".into(),
            format!("{}%", s.font.ui_scale_pct),
            s.font.ui_scale_pct as f32 / 200.0,
        ),
        info(
            "personalization.cursor",
            "Cursor",
            cursor_apply_plan(env.os, &s.cursor).status_line,
            format!(
                "{} · {}px",
                bounded_echo(&s.cursor.theme),
                s.cursor.snapped_size_px()
            ),
        ),
        info(
            "personalization.lock_screen.background",
            "Lock screen background",
            "Stored; lock screen wiring pending".into(),
            s.lock_screen.background.describe(),
        ),
        toggle(
            "personalization.lock_screen.show_notifications",
            "Lock screen notifications",
            "Show the notification area on the lock screen (stored)",
            s.lock_screen.show_notifications,
        ),
        choice(
            "personalization.color_filter.kind",
            "Colour filter",
            "Display colour filter (stored; compositor shader pending)".into(),
            ColorFilterKind::ALL
                .iter()
                .map(|k| k.as_str().to_string())
                .collect(),
            ColorFilterKind::ALL
                .iter()
                .position(|k| *k == s.color_filter.kind)
                .unwrap_or(0),
        ),
        toggle(
            "personalization.effects.transparency",
            "Transparency",
            "Translucent chrome over the wallpaper (stored)",
            s.effects.transparency,
        ),
        stepper(
            "personalization.effects.opacity_pct",
            "Chrome opacity",
            "Opacity when transparency is on (stored)",
            format!("{}%", s.effects.effective_opacity_pct()),
            s.effects.effective_opacity_pct() as f32 / 100.0,
        ),
        toggle(
            "personalization.effects.animations",
            "Animations",
            "Window and shell animations (stored)",
            s.effects.animations,
        ),
        toggle(
            "personalization.effects.reduce_motion",
            "Reduce motion",
            "Overrides Animations when on (stored)",
            s.effects.reduce_motion,
        ),
        info(
            "personalization.app_overrides",
            "Per-app themes",
            "Apps with their own theme/accent override".into(),
            if s.app_overrides.is_empty() {
                "None".into()
            } else {
                format!("{} app(s)", s.app_overrides.len())
            },
        ),
        info(
            "personalization.environment",
            "Detected desktop",
            format!(
                "Preference source: {}",
                bounded_echo(&env.preference_source)
            ),
            format!(
                "{} · {} · {}",
                env.os.as_str(),
                bounded_echo(env.desktop.as_deref().unwrap_or("desktop unknown")),
                bounded_echo(env.session_type.as_deref().unwrap_or("session unknown"))
            ),
        ),
    ]
}

// ---------------------------------------------------------------------
// Theme JSON import/export (hand-rolled, pure std, size/depth capped)
// ---------------------------------------------------------------------

pub const THEME_JSON_SCHEMA: u32 = 1;
const MAX_JSON_BYTES: usize = 256 * 1024;
const MAX_JSON_DEPTH: usize = 32;

fn json_escape(text: &str, out: &mut String) {
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Export the full personalization model as a theme file. The format
/// is the contract in `docs/SETTINGS_PERSONALIZATION.md`: schema-
/// versioned, every field spelled out, colours as `#rrggbb`.
pub fn export_theme_json(s: &PersonalizationSettings) -> String {
    let mut o = String::new();
    let esc = |o: &mut String, v: &str| json_escape(&bounded_field(v, MAX_PATH_LEN), o);
    o.push_str("{\n");
    o.push_str(&format!(
        "  \"schema\": {THEME_JSON_SCHEMA},\n  \"kind\": \"crabby-personalization-theme\",\n"
    ));
    o.push_str("  \"theme\": ");
    esc(&mut o, s.theme.as_str());
    o.push_str(",\n  \"accent\": ");
    esc(&mut o, &s.accent.as_config_str());
    // Wallpaper
    o.push_str(",\n  \"wallpaper\": {\"kind\": ");
    esc(&mut o, s.wallpaper.source.kind_str());
    match &s.wallpaper.source {
        WallpaperSource::Builtin(name) => {
            o.push_str(", \"name\": ");
            esc(&mut o, name);
        }
        WallpaperSource::SolidColor(c) => {
            o.push_str(", \"color\": ");
            esc(&mut o, &c.to_hex());
        }
        WallpaperSource::Picture(p) => {
            o.push_str(", \"path\": ");
            esc(&mut o, p);
        }
        WallpaperSource::Slideshow { folder } => {
            o.push_str(", \"folder\": ");
            esc(&mut o, folder);
        }
    }
    o.push_str(&format!(
        ", \"fit\": \"{}\", \"slideshow_interval_secs\": {}, \"slideshow_shuffle\": {}, \"background_color\": \"{}\"}},\n",
        s.wallpaper.fit.as_str(),
        s.wallpaper.slideshow_interval_secs,
        s.wallpaper.slideshow_shuffle,
        s.wallpaper.background_color.to_hex()
    ));
    // Start
    o.push_str(&format!(
        "  \"start\": {{\"style\": \"{}\", \"layout\": \"{}\", \"show_recent_apps\": {}, \"show_recommended_files\": {}, \"icon\": {{\"kind\": \"{}\"",
        s.start.style.as_str(),
        s.start.layout.as_str(),
        s.start.show_recent_apps,
        s.start.show_recommended_files,
        s.start.icon.kind_str()
    ));
    if let StartIcon::Custom(p) = &s.start.icon {
        o.push_str(", \"path\": ");
        esc(&mut o, p);
    }
    o.push_str("}},\n");
    // Taskbar
    o.push_str(&format!(
        "  \"taskbar\": {{\"position\": \"{}\", \"alignment\": \"{}\", \"auto_hide\": {}, \"auto_hide_delay_ms\": {}, \"thickness_px\": {}, \"show_labels\": {}, \"combine_buttons\": {}, \"show_clock\": {}, \"pins\": [",
        s.taskbar.position.as_str(),
        s.taskbar.alignment.as_str(),
        s.taskbar.auto_hide,
        s.taskbar.auto_hide_delay_ms,
        s.taskbar.thickness_px,
        s.taskbar.show_labels,
        s.taskbar.combine_buttons,
        s.taskbar.show_clock
    ));
    for (i, pin) in s.taskbar.pins.iter().take(MAX_PINS + 1).enumerate() {
        if i > 0 {
            o.push_str(", ");
        }
        o.push_str("{\"app_id\": ");
        esc(&mut o, &pin.app_id);
        o.push_str(", \"label\": ");
        esc(&mut o, &pin.label);
        o.push('}');
    }
    o.push_str("]},\n");
    // Font + cursor
    o.push_str("  \"font\": {\"family\": ");
    esc(&mut o, &s.font.family);
    o.push_str(", \"monospace_family\": ");
    esc(&mut o, &s.font.monospace_family);
    o.push_str(&format!(
        ", \"size_pt_x10\": {}, \"weight\": \"{}\", \"text_scale_pct\": {}, \"ui_scale_pct\": {}}},\n",
        s.font.size_pt_x10,
        s.font.weight.as_str(),
        s.font.text_scale_pct,
        s.font.ui_scale_pct
    ));
    o.push_str("  \"cursor\": {\"theme\": ");
    esc(&mut o, &s.cursor.theme);
    o.push_str(&format!(", \"size_px\": {}", s.cursor.size_px));
    if let Some(c) = s.cursor.color {
        o.push_str(&format!(", \"color\": \"{}\"", c.to_hex()));
    }
    o.push_str("},\n");
    // Lock screen
    o.push_str("  \"lock_screen\": {\"background\": {\"kind\": ");
    esc(&mut o, s.lock_screen.background.kind_str());
    match &s.lock_screen.background {
        LockBackground::Builtin(name) => {
            o.push_str(", \"name\": ");
            esc(&mut o, name);
        }
        LockBackground::SolidColor(c) => {
            o.push_str(", \"color\": ");
            esc(&mut o, &c.to_hex());
        }
        LockBackground::Picture(p) => {
            o.push_str(", \"path\": ");
            esc(&mut o, p);
        }
        LockBackground::SameAsDesktop => {}
    }
    o.push_str(&format!(
        "}}, \"show_clock\": {}, \"show_date\": {}, \"show_notifications\": {}, \"blur_pct\": {}, \"dim_pct\": {}}},\n",
        s.lock_screen.show_clock,
        s.lock_screen.show_date,
        s.lock_screen.show_notifications,
        s.lock_screen.blur_pct,
        s.lock_screen.dim_pct
    ));
    o.push_str(&format!(
        "  \"color_filter\": {{\"kind\": \"{}\", \"intensity_pct\": {}}},\n",
        s.color_filter.kind.as_str(),
        s.color_filter.intensity_pct
    ));
    o.push_str(&format!(
        "  \"effects\": {{\"transparency\": {}, \"opacity_pct\": {}, \"blur\": {}, \"animations\": {}, \"reduce_motion\": {}}},\n",
        s.effects.transparency,
        s.effects.opacity_pct,
        s.effects.blur,
        s.effects.animations,
        s.effects.reduce_motion
    ));
    o.push_str("  \"app_overrides\": [");
    for (i, ov) in s
        .app_overrides
        .iter()
        .take(MAX_APP_OVERRIDES + 1)
        .enumerate()
    {
        if i > 0 {
            o.push_str(", ");
        }
        o.push_str("{\"app_id\": ");
        esc(&mut o, &ov.app_id);
        if let Some(t) = ov.theme {
            o.push_str(&format!(", \"theme\": \"{}\"", t.as_str()));
        }
        if let Some(a) = ov.accent {
            o.push_str(", \"accent\": ");
            esc(&mut o, &a.as_config_str());
        }
        o.push('}');
    }
    o.push_str("]\n}\n");
    o
}

#[derive(Clone, PartialEq)]
enum Json {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

impl Json {
    fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Obj(pairs) => pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
    fn as_str(&self) -> Option<&str> {
        match self {
            Json::Str(s) => Some(s),
            _ => None,
        }
    }
    fn as_bool(&self) -> Option<bool> {
        match self {
            Json::Bool(b) => Some(*b),
            _ => None,
        }
    }
    fn as_i64(&self) -> Option<i64> {
        match self {
            Json::Num(n) if n.fract() == 0.0 && *n >= -9.0e15 && *n <= 9.0e15 => Some(*n as i64),
            _ => None,
        }
    }
    fn as_arr(&self) -> Option<&[Json]> {
        match self {
            Json::Arr(a) => Some(a),
            _ => None,
        }
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    nodes: usize,
}

impl<'a> JsonParser<'a> {
    fn parse(text: &'a str) -> Result<Json, String> {
        if text.len() > MAX_JSON_BYTES {
            return Err(format!(
                "theme file is {} bytes, max {MAX_JSON_BYTES}",
                text.len()
            ));
        }
        let mut p = JsonParser {
            bytes: text.as_bytes(),
            pos: 0,
            nodes: 0,
        };
        let value = p.value(0)?;
        p.ws();
        if p.pos != p.bytes.len() {
            return Err(format!("trailing data at byte {}", p.pos));
        }
        Ok(value)
    }
    fn ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\n' | b'\r')
        {
            self.pos += 1;
        }
    }
    fn peek(&mut self) -> Result<u8, String> {
        self.ws();
        self.bytes
            .get(self.pos)
            .copied()
            .ok_or_else(|| "unexpected end of JSON".to_string())
    }
    fn expect(&mut self, byte: u8) -> Result<(), String> {
        if self.peek()? == byte {
            self.pos += 1;
            Ok(())
        } else {
            Err(format!("expected {:?} at byte {}", byte as char, self.pos))
        }
    }
    fn literal(&mut self, word: &str, value: Json) -> Result<Json, String> {
        if self.bytes[self.pos..].starts_with(word.as_bytes()) {
            self.pos += word.len();
            Ok(value)
        } else {
            Err(format!("invalid literal at byte {}", self.pos))
        }
    }
    fn value(&mut self, depth: usize) -> Result<Json, String> {
        self.nodes += 1;
        if self.nodes > 4096 {
            return Err("theme file has too many JSON values".into());
        }
        if depth > MAX_JSON_DEPTH {
            return Err(format!("JSON nested deeper than {MAX_JSON_DEPTH}"));
        }
        match self.peek()? {
            b'{' => {
                self.pos += 1;
                let mut pairs = Vec::new();
                let mut seen_keys: std::collections::HashSet<String> =
                    std::collections::HashSet::new();
                if self.peek()? == b'}' {
                    self.pos += 1;
                    return Ok(Json::Obj(pairs));
                }
                loop {
                    let key = match self.value(depth + 1)? {
                        Json::Str(s) if s.len() <= 256 => s,
                        _ => {
                            return Err(format!("object key must be a string at byte {}", self.pos))
                        }
                    };
                    if !seen_keys.insert(key.clone()) {
                        return Err("duplicate JSON object key".into());
                    }
                    self.expect(b':')?;
                    let val = self.value(depth + 1)?;
                    pairs.push((key, val));
                    match self.peek()? {
                        b',' => self.pos += 1,
                        b'}' => {
                            self.pos += 1;
                            return Ok(Json::Obj(pairs));
                        }
                        c => {
                            return Err(format!(
                                "expected , or }} at byte {}, got {:?}",
                                self.pos, c as char
                            ))
                        }
                    }
                }
            }
            b'[' => {
                self.pos += 1;
                let mut items = Vec::new();
                if self.peek()? == b']' {
                    self.pos += 1;
                    return Ok(Json::Arr(items));
                }
                loop {
                    items.push(self.value(depth + 1)?);
                    match self.peek()? {
                        b',' => self.pos += 1,
                        b']' => {
                            self.pos += 1;
                            return Ok(Json::Arr(items));
                        }
                        c => {
                            return Err(format!(
                                "expected , or ] at byte {}, got {:?}",
                                self.pos, c as char
                            ))
                        }
                    }
                }
            }
            b'"' => Ok(Json::Str(self.string()?)),
            b't' => self.literal("true", Json::Bool(true)),
            b'f' => self.literal("false", Json::Bool(false)),
            b'n' => self.literal("null", Json::Null),
            b'-' | b'0'..=b'9' => self.number(),
            c => Err(format!("unexpected {:?} at byte {}", c as char, self.pos)),
        }
    }
    fn number(&mut self) -> Result<Json, String> {
        let start = self.pos;
        while self.pos < self.bytes.len()
            && matches!(
                self.bytes[self.pos],
                b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9'
            )
        {
            self.pos += 1;
        }
        std::str::from_utf8(&self.bytes[start..self.pos])
            .ok()
            .and_then(|t| t.parse::<f64>().ok())
            .filter(|n| n.is_finite())
            .map(Json::Num)
            .ok_or_else(|| format!("invalid number at byte {start}"))
    }
    fn hex4(&mut self) -> Result<u32, String> {
        let mut value = 0u32;
        for _ in 0..4 {
            let c = *self
                .bytes
                .get(self.pos)
                .ok_or_else(|| "truncated \\u escape".to_string())?;
            self.pos += 1;
            let digit = match c {
                b'0'..=b'9' => c - b'0',
                b'a'..=b'f' => c - b'a' + 10,
                b'A'..=b'F' => c - b'A' + 10,
                _ => return Err("invalid \\u escape".into()),
            };
            value = value * 16 + u32::from(digit);
        }
        Ok(value)
    }
    fn string(&mut self) -> Result<String, String> {
        self.expect(b'"')?;
        let mut out = String::new();
        loop {
            let byte = *self
                .bytes
                .get(self.pos)
                .ok_or_else(|| "unterminated string".to_string())?;
            self.pos += 1;
            match byte {
                b'"' => return Ok(out),
                b'\\' => {
                    let esc = *self
                        .bytes
                        .get(self.pos)
                        .ok_or_else(|| "unterminated escape".to_string())?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let first = self.hex4()?;
                            if (0xd800..0xdc00).contains(&first)
                                && self.bytes[self.pos..].starts_with(b"\\u")
                            {
                                self.pos += 2;
                                let second = self.hex4()?;
                                if (0xdc00..0xe000).contains(&second) {
                                    let cp =
                                        0x1_0000 + ((first - 0xd800) << 10) + (second - 0xdc00);
                                    out.push(char::from_u32(cp).unwrap_or('\u{fffd}'));
                                    continue;
                                }
                                out.push('\u{fffd}');
                                out.push(char::from_u32(second).unwrap_or('\u{fffd}'));
                            } else {
                                out.push(char::from_u32(first).unwrap_or('\u{fffd}'));
                            }
                        }
                        _ => return Err(format!("invalid escape at byte {}", self.pos)),
                    }
                }
                _ => {
                    // Decode only the one UTF-8 char starting at
                    // byte (width from the leading byte).
                    // Validating the whole remaining input per
                    // char made parsing quadratic in string
                    // length despite the size cap.
                    let start = self.pos - 1;
                    let width = match self.bytes[start] {
                        0x00..=0x7f => 1,
                        0xc0..=0xdf => 2,
                        0xe0..=0xef => 3,
                        _ => 4,
                    };
                    let end = (start + width).min(self.bytes.len());
                    let text = std::str::from_utf8(&self.bytes[start..end])
                        .map_err(|_| format!("invalid UTF-8 at byte {start}"))?;
                    let c = text.chars().next().ok_or("unterminated string")?;
                    if (c as u32) < 0x20 {
                        return Err(format!("control character in string at byte {start}"));
                    }
                    out.push(c);
                    self.pos = start + c.len_utf8();
                }
            }
        }
    }
}

fn json_err(message: String) -> Vec<ValidationError> {
    vec![ValidationError {
        field: "personalization.theme_json",
        code: "invalid_theme_json",
        message,
    }]
}

/// Import a theme file produced by [`export_theme_json`] (or written
/// by hand to the same schema). Missing fields fall back to defaults;
/// unknown fields are ignored for forward compatibility; a newer
/// schema version, wrong types, or a model that fails
/// [`PersonalizationSettings::validate`] are rejected as a whole —
/// import never half-applies.
pub fn import_theme_json(text: &str) -> Result<PersonalizationSettings, Vec<ValidationError>> {
    let root = JsonParser::parse(text).map_err(json_err)?;
    if !matches!(root, Json::Obj(_)) {
        return Err(json_err("theme file must be a JSON object".into()));
    }
    if let Some(schema) = root.get("schema") {
        match schema.as_i64() {
            Some(n) if n >= 1 && n <= i64::from(THEME_JSON_SCHEMA) => {}
            Some(n) => {
                return Err(json_err(format!(
                    "theme schema {n} is newer than supported {THEME_JSON_SCHEMA}"
                )))
            }
            None => return Err(json_err("\"schema\" must be an integer".into())),
        }
    }
    let mut s = PersonalizationSettings::default();
    let mut problems: Vec<ValidationError> = Vec::new();
    let mut bad = |field: &'static str, what: &str| {
        if problems.len() >= MAX_VALIDATION_ERRORS {
            return;
        }
        problems.push(ValidationError {
            field,
            code: "invalid_theme_json",
            message: format!("{what} has the wrong type or an unknown value"),
        });
    };
    // One present-known-section type judgement: a section that is
    // present but not an object (string/number/null/array/bool)
    // refuses like a wrong-typed field, instead of silently
    // importing permissive defaults for that section.
    for (key, field) in [
        ("wallpaper", "personalization.wallpaper"),
        ("start", "personalization.start"),
        ("taskbar", "personalization.taskbar"),
        ("font", "personalization.font"),
        ("cursor", "personalization.cursor"),
        ("lock_screen", "personalization.lock_screen"),
        ("color_filter", "personalization.color_filter"),
        ("effects", "personalization.effects"),
    ] {
        if let Some(v) = root.get(key) {
            if !matches!(v, Json::Obj(_)) {
                bad(field, "section");
            }
        }
    }
    if let Some(v) = root.get("theme") {
        match v.as_str().and_then(ThemeMode::parse) {
            Some(t) => s.theme = t,
            None => bad("personalization.theme", "\"theme\""),
        }
    }
    if let Some(v) = root.get("accent") {
        match v.as_str().and_then(Accent::parse_config) {
            Some(a) => s.accent = a,
            None => bad(
                "personalization.accent",
                "\"accent\" (preset name or #rrggbb)",
            ),
        }
    }
    if let Some(w) = root.get("wallpaper") {
        match w.get("kind").and_then(Json::as_str) {
            Some("builtin") => match w.get("name").and_then(Json::as_str) {
                Some(name) => s.wallpaper.source = WallpaperSource::Builtin(name.into()),
                None => bad("personalization.wallpaper", "\"wallpaper.name\""),
            },
            Some("solid") => match w
                .get("color")
                .and_then(Json::as_str)
                .and_then(Rgb::parse_hex)
            {
                Some(c) => s.wallpaper.source = WallpaperSource::SolidColor(c),
                None => bad("personalization.wallpaper", "\"wallpaper.color\" (#rrggbb)"),
            },
            Some("picture") => match w.get("path").and_then(Json::as_str) {
                Some(p) => s.wallpaper.source = WallpaperSource::Picture(p.into()),
                None => bad("personalization.wallpaper", "\"wallpaper.path\""),
            },
            Some("slideshow") => match w.get("folder").and_then(Json::as_str) {
                Some(f) => s.wallpaper.source = WallpaperSource::Slideshow { folder: f.into() },
                None => bad("personalization.wallpaper", "\"wallpaper.folder\""),
            },
            _ => bad("personalization.wallpaper", "\"wallpaper.kind\""),
        }
        if let Some(v) = w.get("fit") {
            match v.as_str().and_then(WallpaperFit::parse) {
                Some(f) => s.wallpaper.fit = f,
                None => bad("personalization.wallpaper.fit", "\"wallpaper.fit\""),
            }
        }
        if let Some(v) = w.get("slideshow_interval_secs") {
            match v.as_i64() {
                Some(n) => {
                    s.wallpaper.slideshow_interval_secs = n.clamp(0, i64::from(u32::MAX)) as u32
                }
                None => bad(
                    "personalization.wallpaper.slideshow_interval_secs",
                    "interval",
                ),
            }
        }
        if let Some(v) = w.get("slideshow_shuffle") {
            match v.as_bool() {
                Some(b) => s.wallpaper.slideshow_shuffle = b,
                None => bad("personalization.wallpaper.slideshow_shuffle", "shuffle"),
            }
        }
        if let Some(v) = w.get("background_color") {
            match v.as_str().and_then(Rgb::parse_hex) {
                Some(c) => s.wallpaper.background_color = c,
                None => bad(
                    "personalization.wallpaper.background_color",
                    "background colour",
                ),
            }
        }
    }
    if let Some(st) = root.get("start") {
        if let Some(v) = st.get("style") {
            match v.as_str().and_then(StartMenuStyle::parse) {
                Some(x) => s.start.style = x,
                None => bad("personalization.start.style", "\"start.style\""),
            }
        }
        if let Some(v) = st.get("layout") {
            match v.as_str().and_then(StartLayout::parse) {
                Some(x) => s.start.layout = x,
                None => bad("personalization.start.layout", "\"start.layout\""),
            }
        }
        for (key, slot, field) in [
            (
                "show_recent_apps",
                &mut s.start.show_recent_apps,
                "personalization.start.show_recent_apps",
            ),
            (
                "show_recommended_files",
                &mut s.start.show_recommended_files,
                "personalization.start.show_recommended_files",
            ),
        ] {
            if let Some(v) = st.get(key) {
                match v.as_bool() {
                    Some(b) => *slot = b,
                    None => bad(field, "restrictive boolean"),
                }
            }
        }
        if let Some(icon) = st.get("icon") {
            match icon.get("kind").and_then(Json::as_str) {
                Some("style_default") => s.start.icon = StartIcon::StyleDefault,
                Some("crab") => s.start.icon = StartIcon::Crab,
                Some("custom") => match icon.get("path").and_then(Json::as_str) {
                    Some(p) => s.start.icon = StartIcon::Custom(p.into()),
                    None => bad("personalization.start.icon_path", "\"start.icon.path\""),
                },
                _ => bad("personalization.start.icon", "\"start.icon.kind\""),
            }
        }
    }
    if let Some(tb) = root.get("taskbar") {
        if let Some(v) = tb.get("position") {
            match v.as_str().and_then(TaskbarPosition::parse) {
                Some(p) => s.taskbar.position = p,
                None => bad("personalization.taskbar.position", "\"taskbar.position\""),
            }
        }
        if let Some(v) = tb.get("alignment") {
            match v.as_str().and_then(TaskbarAlignment::parse) {
                Some(a) => s.taskbar.alignment = a,
                None => bad("personalization.taskbar.alignment", "\"taskbar.alignment\""),
            }
        }
        for (key, slot) in [
            ("auto_hide", &mut s.taskbar.auto_hide),
            ("show_labels", &mut s.taskbar.show_labels),
            ("combine_buttons", &mut s.taskbar.combine_buttons),
            ("show_clock", &mut s.taskbar.show_clock),
        ] {
            if let Some(v) = tb.get(key) {
                match v.as_bool() {
                    Some(b) => *slot = b,
                    None => bad("personalization.taskbar", "boolean"),
                }
            }
        }
        if let Some(v) = tb.get("auto_hide_delay_ms") {
            match v.as_i64() {
                Some(n) => s.taskbar.auto_hide_delay_ms = n.clamp(0, i64::from(u32::MAX)) as u32,
                None => bad(
                    "personalization.taskbar.auto_hide_delay_ms",
                    "auto-hide delay",
                ),
            }
        }
        if let Some(v) = tb.get("thickness_px") {
            match v.as_i64() {
                Some(n) => s.taskbar.thickness_px = n.clamp(0, i64::from(u16::MAX)) as u16,
                None => bad("personalization.taskbar.thickness_px", "thickness"),
            }
        }
        if let Some(pins) = tb.get("pins") {
            match pins.as_arr() {
                Some(items) => {
                    s.taskbar.pins.clear();
                    if items.len() > MAX_PINS {
                        bad("personalization.taskbar.pins", "pin list over cap");
                    }
                    for item in items.iter().take(MAX_PINS + 1) {
                        match (
                            item.get("app_id").and_then(Json::as_str),
                            item.get("label").and_then(Json::as_str),
                        ) {
                            (Some(id), Some(label))
                                if id.len() <= MAX_APP_ID_BYTES
                                    && label.len() <= MAX_LABEL_BYTES =>
                            {
                                s.taskbar.pins.push(PinnedApp {
                                    app_id: id.into(),
                                    label: label.into(),
                                })
                            }
                            _ => bad("personalization.taskbar.pins", "pin entry"),
                        }
                    }
                }
                None => bad("personalization.taskbar.pins", "\"taskbar.pins\""),
            }
        }
    }
    if let Some(f) = root.get("font") {
        if let Some(v) = f.get("family") {
            match v.as_str() {
                Some(family) => s.font.family = family.into(),
                None => bad("personalization.font.family", "font family"),
            }
        }
        if let Some(v) = f.get("monospace_family") {
            match v.as_str() {
                Some(family) => s.font.monospace_family = family.into(),
                None => bad("personalization.font.monospace_family", "monospace family"),
            }
        }
        if let Some(v) = f.get("size_pt_x10") {
            match v.as_i64() {
                Some(n) => s.font.size_pt_x10 = n.clamp(0, i64::from(u16::MAX)) as u16,
                None => bad("personalization.font.size_pt_x10", "font size"),
            }
        }
        if let Some(v) = f.get("weight") {
            match v.as_str().and_then(FontWeight::parse) {
                Some(w) => s.font.weight = w,
                None => bad("personalization.font.weight", "\"font.weight\""),
            }
        }
        if let Some(v) = f.get("text_scale_pct") {
            match v.as_i64() {
                Some(n) => s.font.text_scale_pct = n.clamp(0, i64::from(u16::MAX)) as u16,
                None => bad("personalization.font.text_scale_pct", "text scale"),
            }
        }
        if let Some(v) = f.get("ui_scale_pct") {
            match v.as_i64() {
                Some(n) => s.font.ui_scale_pct = n.clamp(0, i64::from(u16::MAX)) as u16,
                None => bad("personalization.font.ui_scale_pct", "UI scale"),
            }
        }
    }
    if let Some(c) = root.get("cursor") {
        if let Some(v) = c.get("theme") {
            match v.as_str() {
                Some(theme) => s.cursor.theme = theme.into(),
                None => bad("personalization.cursor.theme", "cursor theme"),
            }
        }
        if let Some(v) = c.get("size_px") {
            match v.as_i64() {
                Some(n) => s.cursor.size_px = n.clamp(0, i64::from(u16::MAX)) as u16,
                None => bad("personalization.cursor.size_px", "cursor size"),
            }
        }
        if let Some(v) = c.get("color") {
            match v.as_str().and_then(Rgb::parse_hex) {
                Some(col) => s.cursor.color = Some(col),
                None => bad("personalization.cursor.color", "\"cursor.color\""),
            }
        }
    }
    if let Some(l) = root.get("lock_screen") {
        if let Some(bg) = l.get("background") {
            match bg.get("kind").and_then(Json::as_str) {
                Some("same_as_desktop") => s.lock_screen.background = LockBackground::SameAsDesktop,
                Some("builtin") => match bg.get("name").and_then(Json::as_str) {
                    Some(n) => s.lock_screen.background = LockBackground::Builtin(n.into()),
                    None => bad(
                        "personalization.lock_screen.background",
                        "lock background name",
                    ),
                },
                Some("solid") => {
                    match bg
                        .get("color")
                        .and_then(Json::as_str)
                        .and_then(Rgb::parse_hex)
                    {
                        Some(c) => s.lock_screen.background = LockBackground::SolidColor(c),
                        None => bad("personalization.lock_screen.background", "lock colour"),
                    }
                }
                Some("picture") => match bg.get("path").and_then(Json::as_str) {
                    Some(p) => s.lock_screen.background = LockBackground::Picture(p.into()),
                    None => bad("personalization.lock_screen.path", "lock picture path"),
                },
                _ => bad(
                    "personalization.lock_screen.background",
                    "\"lock_screen.background.kind\"",
                ),
            }
        }
        for (key, slot) in [
            ("show_clock", &mut s.lock_screen.show_clock),
            ("show_date", &mut s.lock_screen.show_date),
            ("show_notifications", &mut s.lock_screen.show_notifications),
        ] {
            if let Some(v) = l.get(key) {
                match v.as_bool() {
                    Some(b) => *slot = b,
                    None => bad(
                        "personalization.lock_screen.show_notifications",
                        "restrictive boolean",
                    ),
                }
            }
        }
        if let Some(v) = l.get("blur_pct") {
            match v.as_i64() {
                Some(n) => s.lock_screen.blur_pct = n.clamp(0, 255) as u8,
                None => bad("personalization.lock_screen.blur_pct", "lock blur"),
            }
        }
        if let Some(v) = l.get("dim_pct") {
            match v.as_i64() {
                Some(n) => s.lock_screen.dim_pct = n.clamp(0, 255) as u8,
                None => bad("personalization.lock_screen.dim_pct", "lock dim"),
            }
        }
    }
    if let Some(cf) = root.get("color_filter") {
        if let Some(v) = cf.get("kind") {
            match v.as_str().and_then(ColorFilterKind::parse) {
                Some(k) => s.color_filter.kind = k,
                None => bad("personalization.color_filter.kind", "\"color_filter.kind\""),
            }
        }
        if let Some(v) = cf.get("intensity_pct") {
            match v.as_i64() {
                Some(n) => s.color_filter.intensity_pct = n.clamp(0, 255) as u8,
                None => bad(
                    "personalization.color_filter.intensity_pct",
                    "filter intensity",
                ),
            }
        }
    }
    if let Some(e) = root.get("effects") {
        for (key, slot) in [
            ("transparency", &mut s.effects.transparency),
            ("blur", &mut s.effects.blur),
            ("animations", &mut s.effects.animations),
            ("reduce_motion", &mut s.effects.reduce_motion),
        ] {
            if let Some(v) = e.get(key) {
                match v.as_bool() {
                    Some(b) => *slot = b,
                    None => bad("personalization.effects", "restrictive boolean"),
                }
            }
        }
        if let Some(v) = e.get("opacity_pct") {
            match v.as_i64() {
                Some(n) => s.effects.opacity_pct = n.clamp(0, 255) as u8,
                None => bad("personalization.effects.opacity_pct", "opacity"),
            }
        }
    }
    if let Some(overrides) = root.get("app_overrides") {
        match overrides.as_arr() {
            Some(items) => {
                s.app_overrides.clear();
                for item in items {
                    let Some(app_id) = item.get("app_id").and_then(Json::as_str) else {
                        bad("personalization.app_overrides", "override entry");
                        continue;
                    };
                    let theme = match item.get("theme") {
                        Some(v) => match v.as_str().and_then(ThemeMode::parse) {
                            Some(t) => Some(t),
                            None => {
                                bad("personalization.app_overrides", "override theme");
                                None
                            }
                        },
                        None => None,
                    };
                    let accent = match item.get("accent") {
                        Some(v) => match v.as_str().and_then(Accent::parse_config) {
                            Some(a) => Some(a),
                            None => {
                                bad("personalization.app_overrides", "override accent");
                                None
                            }
                        },
                        None => None,
                    };
                    if app_id.len() > MAX_APP_ID_BYTES {
                        bad("personalization.app_overrides", "override app id over cap");
                        continue;
                    }
                    s.app_overrides.push(AppThemeOverride {
                        app_id: app_id.into(),
                        theme,
                        accent,
                    });
                }
            }
            None => bad("personalization.app_overrides", "\"app_overrides\""),
        }
    }
    problems.extend(s.validate());
    if problems.is_empty() {
        Ok(s)
    } else {
        Err(problems)
    }
}

// ---------------------------------------------------------------------
// Semantic agent actions, permissions, audit, undo
// ---------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AgentPermission {
    ReadPersonalization,
    /// Theme, accent, colour filter, effects, per-app overrides.
    ModifyAppearance,
    /// Wallpaper + lock-screen background.
    ModifyWallpaper,
    /// Start style/icon, taskbar position/alignment/pins.
    ModifyLayout,
    /// Fonts, scaling, cursor.
    ModifyTextAndCursor,
    /// Import a whole theme file (export only needs Read).
    ImportTheme,
    /// Reset a section / everything. Separate on purpose: undo
    /// covers one change, reset can discard a lot of user setup.
    ResetPersonalization,
}

impl AgentPermission {
    pub fn label(self) -> &'static str {
        match self {
            AgentPermission::ReadPersonalization => "read personalization settings",
            AgentPermission::ModifyAppearance => "change theme/accent/effects",
            AgentPermission::ModifyWallpaper => "change wallpaper/lock-screen background",
            AgentPermission::ModifyLayout => "change Start/taskbar layout and pins",
            AgentPermission::ModifyTextAndCursor => "change fonts, scaling, and cursor",
            AgentPermission::ImportTheme => "import a theme file",
            AgentPermission::ResetPersonalization => "reset personalization settings",
        }
    }
}

/// Typed, semantic actions an agent may request. Each maps to one
/// user-visible change; there is deliberately no "write config key",
/// "run shell command", or "set wallpaper from URL" escape hatch.
/// Paths are validated by the same rules as the UI (local, absolute,
/// image extension, no traversal).
#[derive(Clone, PartialEq, Eq)]
pub enum PersonalizationAction {
    SetTheme {
        theme: ThemeMode,
    },
    SetAccentPreset {
        preset: AccentPreset,
    },
    /// `#rrggbb` (or `#rgb`); parsed + contrast-warned, never raw.
    SetAccentCustom {
        hex: String,
    },
    SetWallpaperBuiltin {
        name: String,
    },
    SetWallpaperSolid {
        hex: String,
    },
    SetWallpaperPicture {
        path: String,
        fit: Option<WallpaperFit>,
    },
    SetWallpaperSlideshow {
        folder: String,
        interval_secs: u32,
        shuffle: bool,
    },
    SetWallpaperFit {
        fit: WallpaperFit,
    },
    SetStartStyle {
        style: StartMenuStyle,
    },
    SetStartIcon {
        icon: StartIcon,
    },
    SetTaskbarPosition {
        position: TaskbarPosition,
    },
    SetTaskbarAlignment {
        alignment: TaskbarAlignment,
    },
    SetTaskbarAutoHide {
        auto_hide: bool,
    },
    PinApp {
        app_id: String,
        label: String,
    },
    UnpinApp {
        app_id: String,
    },
    MovePin {
        app_id: String,
        new_index: usize,
    },
    SetFont {
        family: String,
        size_pt_x10: u16,
    },
    SetTextScale {
        pct: u16,
    },
    SetUiScale {
        pct: u16,
    },
    SetCursor {
        theme: String,
        size_px: u16,
    },
    SetLockBackground {
        background: LockBackground,
    },
    SetColorFilter {
        kind: ColorFilterKind,
        intensity_pct: u8,
    },
    SetTransparency {
        transparency: bool,
        opacity_pct: u8,
    },
    SetReduceMotion {
        reduce_motion: bool,
    },
    SetAnimations {
        animations: bool,
    },
    SetAppOverride {
        app_id: String,
        theme: Option<ThemeMode>,
        accent: Option<Accent>,
    },
    RemoveAppOverride {
        app_id: String,
    },
    ImportThemeJson {
        json: String,
    },
    ResetSection {
        section: Section,
    },
}

impl PersonalizationAction {
    pub fn required_permission(&self) -> AgentPermission {
        use PersonalizationAction::*;
        match self {
            SetTheme { .. }
            | SetAccentPreset { .. }
            | SetAccentCustom { .. }
            | SetColorFilter { .. }
            | SetTransparency { .. }
            | SetReduceMotion { .. }
            | SetAnimations { .. }
            | SetAppOverride { .. }
            | RemoveAppOverride { .. } => AgentPermission::ModifyAppearance,
            SetWallpaperBuiltin { .. }
            | SetWallpaperSolid { .. }
            | SetWallpaperPicture { .. }
            | SetWallpaperSlideshow { .. }
            | SetWallpaperFit { .. }
            | SetLockBackground { .. } => AgentPermission::ModifyWallpaper,
            SetStartStyle { .. }
            | SetStartIcon { .. }
            | SetTaskbarPosition { .. }
            | SetTaskbarAlignment { .. }
            | SetTaskbarAutoHide { .. }
            | PinApp { .. }
            | UnpinApp { .. }
            | MovePin { .. } => AgentPermission::ModifyLayout,
            SetFont { .. } | SetTextScale { .. } | SetUiScale { .. } | SetCursor { .. } => {
                AgentPermission::ModifyTextAndCursor
            }
            ImportThemeJson { .. } => AgentPermission::ImportTheme,
            ResetSection { .. } => AgentPermission::ResetPersonalization,
        }
    }

    /// Changes a UI should confirm before an agent applies them:
    /// bulk replacement, and anything pointing at a user file.
    pub fn requires_confirmation(&self) -> bool {
        use PersonalizationAction::*;
        matches!(
            self,
            ImportThemeJson { .. }
                | ResetSection { .. }
                | SetWallpaperPicture { .. }
                | SetWallpaperSlideshow { .. }
                | SetStartIcon {
                    icon: StartIcon::Custom(_)
                }
                | SetLockBackground {
                    background: LockBackground::Picture(_)
                }
        )
    }

    pub fn describe(&self) -> String {
        use PersonalizationAction::*;
        match self {
            SetTheme { theme } => format!("Set theme: {}", theme.label()),
            SetAccentPreset { preset } => format!("Set accent: {}", preset.as_str()),
            SetAccentCustom { hex } => format!("Set custom accent: {}", bounded_echo(hex)),
            SetWallpaperBuiltin { name } => {
                format!("Set wallpaper: built-in {}", bounded_echo(name))
            }
            SetWallpaperSolid { hex } => format!("Set wallpaper: solid {}", bounded_echo(hex)),
            SetWallpaperPicture { path, .. } => {
                format!("Set wallpaper picture: {}", bounded_echo(path))
            }
            SetWallpaperSlideshow {
                folder,
                interval_secs,
                ..
            } => {
                format!(
                    "Set wallpaper slideshow: {} every {interval_secs}s",
                    bounded_echo(folder)
                )
            }
            SetWallpaperFit { fit } => format!("Set wallpaper fit: {}", fit.as_str()),
            SetStartStyle { style } => format!("Set Start menu style: {}", style.label()),
            SetStartIcon { icon } => format!("Set Start icon: {}", icon.describe()),
            SetTaskbarPosition { position } => {
                format!("Set taskbar position: {}", position.as_str())
            }
            SetTaskbarAlignment { alignment } => {
                format!("Set taskbar alignment: {}", alignment.as_str())
            }
            SetTaskbarAutoHide { auto_hide } => {
                format!(
                    "Set taskbar auto-hide: {}",
                    if *auto_hide { "on" } else { "off" }
                )
            }
            PinApp { app_id, .. } => format!("Pin {} to the taskbar", bounded_echo(app_id)),
            UnpinApp { app_id } => format!("Unpin {} from the taskbar", bounded_echo(app_id)),
            MovePin { app_id, new_index } => {
                format!("Move pin {} to position {new_index}", bounded_echo(app_id))
            }
            SetFont {
                family,
                size_pt_x10,
            } => {
                format!(
                    "Set font: {} {:.1}pt",
                    bounded_echo(family),
                    *size_pt_x10 as f32 / 10.0
                )
            }
            SetTextScale { pct } => format!("Set text scale: {pct}%"),
            SetUiScale { pct } => format!("Set UI scale: {pct}%"),
            SetCursor { theme, size_px } => {
                format!("Set cursor: {} {size_px}px", bounded_echo(theme))
            }
            SetLockBackground { background } => {
                format!("Set lock screen background: {}", background.describe())
            }
            SetColorFilter {
                kind,
                intensity_pct,
            } => {
                format!("Set colour filter: {} at {intensity_pct}%", kind.as_str())
            }
            SetTransparency {
                transparency,
                opacity_pct,
            } => format!(
                "Set transparency: {} (opacity {opacity_pct}%)",
                if *transparency { "on" } else { "off" }
            ),
            SetReduceMotion { reduce_motion } => format!(
                "Set reduce motion: {}",
                if *reduce_motion { "on" } else { "off" }
            ),
            SetAnimations { animations } => {
                format!("Set animations: {}", if *animations { "on" } else { "off" })
            }
            SetAppOverride { app_id, .. } => {
                format!("Set per-app theme override: {}", bounded_echo(app_id))
            }
            RemoveAppOverride { app_id } => {
                format!("Remove per-app theme override: {}", bounded_echo(app_id))
            }
            ImportThemeJson { .. } => "Import theme file".into(),
            ResetSection { section } => {
                format!("Reset personalization section: {}", section.as_str())
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AuditOutcome {
    /// Model updated; a backend still has to apply it for real.
    ModelOnly,
    /// Read-only access (get/export); nothing changed.
    ReadOnly,
    /// Rejected (permission or validation); nothing changed.
    Rejected,
    /// The previous change was undone.
    Undone,
}

/// One audit-log entry. The caller supplies the timestamp and actor
/// so this module stays pure and deterministic in tests. Imported
/// theme JSON and file contents are never copied into the log —
/// only the action description (which names paths the user picked).
#[derive(Clone, PartialEq, Eq)]
pub struct AuditEntry {
    pub timestamp_unix: u64,
    pub actor: String,
    pub action: String,
    pub permission: AgentPermission,
    pub outcome: AuditOutcome,
    pub detail: Option<String>,
}

impl fmt::Debug for AuditEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuditEntry")
            .field("timestamp_unix", &self.timestamp_unix)
            .field("actor", &bounded_echo(&self.actor))
            .field("action", &bounded_echo(&self.action))
            .field("permission", &self.permission)
            .field("outcome", &self.outcome)
            .field("detail", &self.detail.as_deref().map(bounded_echo))
            .finish()
    }
}
impl AuditEntry {
    pub fn to_log_line(&self) -> String {
        format!(
            "{} actor={} permission={:?} outcome={:?} action={:?}{}",
            self.timestamp_unix,
            bounded_echo(&self.actor),
            self.permission,
            self.outcome,
            bounded_echo(&self.action),
            match &self.detail {
                Some(d) => format!(" detail={:?}", bounded_echo(d)),
                None => String::new(),
            }
        )
    }
}

#[derive(Clone, PartialEq, Eq)]
pub enum AgentError {
    PermissionDenied(AgentPermission),
    Validation(Vec<ValidationError>),
    UnknownKey(String),
    NothingToUndo,
    /// Pin/override cap reached, or the named pin/override is absent.
    NotApplied(String),
}

impl fmt::Debug for AgentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AgentError::PermissionDenied(p) => f.debug_tuple("PermissionDenied").field(p).finish(),
            AgentError::Validation(errors) => f
                .debug_struct("Validation")
                .field(
                    "errors",
                    &errors
                        .iter()
                        .take(MAX_VALIDATION_ERRORS)
                        .collect::<Vec<_>>(),
                )
                .field("total", &errors.len())
                .finish(),
            AgentError::UnknownKey(k) => {
                f.debug_tuple("UnknownKey").field(&bounded_echo(k)).finish()
            }
            AgentError::NothingToUndo => write!(f, "NothingToUndo"),
            AgentError::NotApplied(w) => {
                f.debug_tuple("NotApplied").field(&bounded_echo(w)).finish()
            }
        }
    }
}
impl fmt::Display for AgentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AgentError::PermissionDenied(p) => write!(f, "missing permission: {}", p.label()),
            AgentError::Validation(errors) => {
                write!(f, "invalid personalization: ")?;
                for (i, e) in errors.iter().take(MAX_VALIDATION_ERRORS).enumerate() {
                    if i > 0 {
                        write!(f, "; ")?;
                    }
                    write!(f, "{e}")?;
                }
                Ok(())
            }
            AgentError::UnknownKey(k) => {
                write!(f, "unknown personalization key: {}", bounded_echo(k))
            }
            AgentError::NothingToUndo => write!(f, "nothing to undo"),
            AgentError::NotApplied(why) => write!(f, "not applied: {}", bounded_echo(why)),
        }
    }
}

impl std::error::Error for AgentError {}

/// Keys an agent may read with [`PersonalizationStore::agent_get`].
pub const AGENT_GET_KEYS: [&str; 16] = [
    "theme",
    "accent",
    "wallpaper",
    "wallpaper.fit",
    "start.style",
    "start.icon",
    "taskbar.position",
    "taskbar.alignment",
    "taskbar.auto_hide",
    "taskbar.pins",
    "font",
    "cursor",
    "lock_screen.background",
    "color_filter",
    "effects",
    "app_overrides",
];

fn granted_has(granted: &[AgentPermission], permission: AgentPermission) -> bool {
    granted.iter().take(64).any(|p| *p == permission)
}
struct UndoSlot {
    previous: PersonalizationSettings,
    /// Undoing requires the same permission the change required, so
    /// a read-only agent cannot revert the user's own change.
    permission: AgentPermission,
    description: String,
}

/// Settings + audit log + single-step undo. The shell owns one of
/// these; user interactions and agent actions both go through it so
/// the audit trail and undo cover everything, whoever acted.
pub struct PersonalizationStore {
    pub settings: PersonalizationSettings,
    pub audit: Vec<AuditEntry>,
    undo: Option<UndoSlot>,
}

impl Default for PersonalizationStore {
    fn default() -> Self {
        Self::new(PersonalizationSettings::default())
    }
}

impl PersonalizationStore {
    pub fn new(settings: PersonalizationSettings) -> Self {
        Self {
            settings,
            audit: Vec::new(),
            undo: None,
        }
    }

    pub fn can_undo(&self) -> bool {
        self.undo.is_some()
    }

    fn record(
        &mut self,
        actor: &str,
        timestamp_unix: u64,
        action: String,
        permission: AgentPermission,
        outcome: AuditOutcome,
        detail: Option<String>,
    ) -> AuditEntry {
        let entry = AuditEntry {
            timestamp_unix,
            actor: bounded_echo(actor),
            action: bounded_echo(&action),
            permission,
            outcome,
            detail: detail.as_deref().map(bounded_echo),
        };
        if self.audit.len() > MAX_AUDIT_ENTRIES * 2 {
            self.audit.clear();
        } else if self.audit.len() >= MAX_AUDIT_ENTRIES {
            let keep = MAX_AUDIT_ENTRIES / 2;
            self.audit.drain(..self.audit.len() - keep);
        }
        self.audit.push(entry.clone());
        entry
    }

    /// Read one value by key. Requires Read; the read itself is
    /// audited (who looked at the user's setup, when).
    pub fn agent_get(
        &mut self,
        key: &str,
        granted: &[AgentPermission],
        actor: &str,
        timestamp_unix: u64,
    ) -> Result<String, AgentError> {
        if !granted_has(granted, AgentPermission::ReadPersonalization) {
            self.record(
                actor,
                timestamp_unix,
                format!("Get {}", bounded_echo(key)),
                AgentPermission::ReadPersonalization,
                AuditOutcome::Rejected,
                Some("permission denied".into()),
            );
            return Err(AgentError::PermissionDenied(
                AgentPermission::ReadPersonalization,
            ));
        }
        let s = &self.settings;
        let value = match key {
            "theme" => s.theme.as_str().to_string(),
            "accent" => s.accent.as_config_str(),
            "wallpaper" => s.wallpaper.source.describe(),
            "wallpaper.fit" => s.wallpaper.fit.as_str().to_string(),
            "start.style" => s.start.style.as_str().to_string(),
            "start.icon" => s.start.icon.describe(),
            "taskbar.position" => s.taskbar.position.as_str().to_string(),
            "taskbar.alignment" => s.taskbar.alignment.as_str().to_string(),
            "taskbar.auto_hide" => s.taskbar.auto_hide.to_string(),
            "taskbar.pins" => bounded_app_id_join(
                s.taskbar.pins.iter().map(|p| p.app_id.as_str()),
                MAX_PINS,
                s.taskbar.pins.len(),
            ),
            "font" => format!("{} {:.1}pt", bounded_echo(&s.font.family), s.font.size_pt()),
            "cursor" => format!(
                "{} {}px",
                bounded_echo(&s.cursor.theme),
                s.cursor.snapped_size_px()
            ),
            "lock_screen.background" => s.lock_screen.background.describe(),
            "color_filter" => format!(
                "{} {}%",
                s.color_filter.kind.as_str(),
                s.color_filter.intensity_pct
            ),
            "effects" => format!(
                "transparency={} opacity={}% animations={} reduce_motion={}",
                s.effects.transparency,
                s.effects.effective_opacity_pct(),
                s.effects.effective_animations(),
                s.effects.reduce_motion
            ),
            "app_overrides" => bounded_app_id_join(
                s.app_overrides.iter().map(|o| o.app_id.as_str()),
                MAX_APP_OVERRIDES,
                s.app_overrides.len(),
            ),
            _ => {
                self.record(
                    actor,
                    timestamp_unix,
                    format!("Get {}", bounded_echo(key)),
                    AgentPermission::ReadPersonalization,
                    AuditOutcome::Rejected,
                    Some("unknown key".into()),
                );
                return Err(AgentError::UnknownKey(bounded_echo(key)));
            }
        };
        self.record(
            actor,
            timestamp_unix,
            format!("Get {}", bounded_echo(key)),
            AgentPermission::ReadPersonalization,
            AuditOutcome::ReadOnly,
            None,
        );
        Ok(value)
    }

    /// Export the theme JSON. Requires Read; audited as a read.
    pub fn agent_export(
        &mut self,
        granted: &[AgentPermission],
        actor: &str,
        timestamp_unix: u64,
    ) -> Result<String, AgentError> {
        if !granted_has(granted, AgentPermission::ReadPersonalization) {
            self.record(
                actor,
                timestamp_unix,
                "Export theme file".into(),
                AgentPermission::ReadPersonalization,
                AuditOutcome::Rejected,
                Some("permission denied".into()),
            );
            return Err(AgentError::PermissionDenied(
                AgentPermission::ReadPersonalization,
            ));
        }
        self.record(
            actor,
            timestamp_unix,
            "Export theme file".into(),
            AgentPermission::ReadPersonalization,
            AuditOutcome::ReadOnly,
            None,
        );
        Ok(export_theme_json(&self.settings))
    }

    /// Apply one agent action: check permission, mutate a copy,
    /// validate the result, and only then commit (saving the prior
    /// state as the single undo step). Denials and validation
    /// failures are audited as Rejected and change nothing.
    pub fn apply_agent(
        &mut self,
        action: &PersonalizationAction,
        granted: &[AgentPermission],
        actor: &str,
        timestamp_unix: u64,
    ) -> Result<AuditEntry, AgentError> {
        let permission = action.required_permission();
        if !granted_has(granted, permission) {
            self.record(
                actor,
                timestamp_unix,
                action.describe(),
                permission,
                AuditOutcome::Rejected,
                Some("permission denied".into()),
            );
            return Err(AgentError::PermissionDenied(permission));
        }
        let repair = matches!(
            action,
            PersonalizationAction::ImportThemeJson { .. }
                | PersonalizationAction::ResetSection { .. }
        );
        if action_over_cap(action) || (settings_over_cap(&self.settings) && !repair) {
            let e = AgentError::Validation(vec![ValidationError {
                field: "personalization",
                code: "over_cap",
                message: "personalization material exceeds bounded caps".into(),
            }]);
            self.record(
                actor,
                timestamp_unix,
                action.describe(),
                permission,
                AuditOutcome::Rejected,
                Some(e.to_string()),
            );
            return Err(e);
        }
        let mut next = if settings_over_cap(&self.settings) {
            let mut bounded = PersonalizationSettings::default();
            std::mem::swap(&mut bounded, &mut self.settings);
            sanitize_over_cap(&mut bounded);
            let candidate = bounded.clone();
            std::mem::swap(&mut bounded, &mut self.settings);
            candidate
        } else {
            self.settings.clone()
        };
        if let Err(e) = mutate(&mut next, action) {
            self.record(
                actor,
                timestamp_unix,
                action.describe(),
                permission,
                AuditOutcome::Rejected,
                Some(e.to_string()),
            );
            return Err(e);
        }
        let errors = next.validate();
        if !errors.is_empty() {
            let e = AgentError::Validation(errors);
            self.record(
                actor,
                timestamp_unix,
                action.describe(),
                permission,
                AuditOutcome::Rejected,
                Some(e.to_string()),
            );
            return Err(e);
        }
        let previous = std::mem::replace(&mut self.settings, next);
        self.undo = Some(UndoSlot {
            previous,
            permission,
            description: action.describe(),
        });
        Ok(self.record(
            actor,
            timestamp_unix,
            action.describe(),
            permission,
            AuditOutcome::ModelOnly,
            Some("model updated; platform backend must apply and confirm".into()),
        ))
    }

    /// Undo the last committed change (whoever made it through this
    /// store). Single-step by design: undoing clears the slot, there
    /// is no redo, and a second undo is `NothingToUndo`. Requires
    /// the permission the original change required.
    pub fn undo_last(
        &mut self,
        granted: &[AgentPermission],
        actor: &str,
        timestamp_unix: u64,
    ) -> Result<AuditEntry, AgentError> {
        let Some(slot) = &self.undo else {
            return Err(AgentError::NothingToUndo);
        };
        let (permission, description) = (slot.permission, slot.description.clone());
        if !granted_has(granted, permission) {
            self.record(
                actor,
                timestamp_unix,
                format!("Undo: {description}"),
                permission,
                AuditOutcome::Rejected,
                Some("permission denied".into()),
            );
            return Err(AgentError::PermissionDenied(permission));
        }
        let slot = self.undo.take().expect("checked above");
        self.settings = slot.previous;
        Ok(self.record(
            actor,
            timestamp_unix,
            format!("Undo: {description}"),
            permission,
            AuditOutcome::Undone,
            None,
        ))
    }
}

/// One bounded join judgement for agent reads: at most cap+1 ids,
/// each bounded to the app-id cap, so a forged flood list or id
/// cannot expand the returned string. Benign in-cap ids are exact.
fn bounded_app_id_join<'a>(ids: impl Iterator<Item = &'a str>, cap: usize, total: usize) -> String {
    let mut out = ids
        .take(cap + 1)
        .map(|id| bounded_field(id, MAX_APP_ID_BYTES))
        .collect::<Vec<_>>()
        .join(",");
    if total > cap + 1 {
        out.push_str(",...");
    }
    out
}
fn settings_over_cap(s: &PersonalizationSettings) -> bool {
    let source_over = |source: &WallpaperSource| match source {
        WallpaperSource::Builtin(n) => n.len() > MAX_NAME_BYTES,
        WallpaperSource::Picture(p) => p.len() > MAX_PATH_LEN,
        WallpaperSource::Slideshow { folder } => folder.len() > MAX_PATH_LEN,
        WallpaperSource::SolidColor(_) => false,
    };
    let lock_over = match &s.lock_screen.background {
        LockBackground::Builtin(n) => n.len() > MAX_NAME_BYTES,
        LockBackground::Picture(p) => p.len() > MAX_PATH_LEN,
        _ => false,
    };
    let icon_over = matches!(&s.start.icon, StartIcon::Custom(p) if p.len() > MAX_PATH_LEN);
    s.taskbar.pins.len() > MAX_PINS
        || s.app_overrides.len() > MAX_APP_OVERRIDES
        || source_over(&s.wallpaper.source)
        || lock_over
        || icon_over
        || s.font.family.len() > MAX_NAME_BYTES
        || s.font.monospace_family.len() > MAX_NAME_BYTES
        || s.cursor.theme.len() > MAX_NAME_BYTES
        || s.taskbar
            .pins
            .iter()
            .take(MAX_PINS)
            .any(|p| p.app_id.len() > MAX_APP_ID_BYTES || p.label.len() > MAX_LABEL_BYTES)
        || s.app_overrides
            .iter()
            .take(MAX_APP_OVERRIDES)
            .any(|o| o.app_id.len() > MAX_APP_ID_BYTES)
}
fn action_over_cap(action: &PersonalizationAction) -> bool {
    use PersonalizationAction::*;
    match action {
        SetAccentCustom { hex } | SetWallpaperSolid { hex } => hex.len() > 135,
        SetWallpaperBuiltin { name } => name.len() > MAX_NAME_BYTES,
        SetWallpaperPicture { path, .. } => path.len() > MAX_PATH_LEN,
        SetWallpaperSlideshow { folder, .. } => folder.len() > MAX_PATH_LEN,
        SetStartIcon { icon } => matches!(icon, StartIcon::Custom(p) if p.len() > MAX_PATH_LEN),
        PinApp { app_id, label } => {
            app_id.len() > MAX_APP_ID_BYTES || label.len() > MAX_LABEL_BYTES
        }
        UnpinApp { app_id }
        | MovePin { app_id, .. }
        | SetAppOverride { app_id, .. }
        | RemoveAppOverride { app_id } => app_id.len() > MAX_APP_ID_BYTES,
        SetFont { family, .. } => family.len() > MAX_NAME_BYTES,
        SetCursor { theme, .. } => theme.len() > MAX_NAME_BYTES,
        SetLockBackground { background } => match background {
            LockBackground::Builtin(n) => n.len() > MAX_NAME_BYTES,
            LockBackground::Picture(p) => p.len() > MAX_PATH_LEN,
            _ => false,
        },
        ImportThemeJson { json } => json.len() > MAX_JSON_BYTES,
        _ => false,
    }
}
fn sanitize_over_cap(s: &mut PersonalizationSettings) {
    s.taskbar.pins.truncate(MAX_PINS);
    s.app_overrides.truncate(MAX_APP_OVERRIDES);
    for pin in &mut s.taskbar.pins {
        pin.app_id = bounded_field(&pin.app_id, MAX_APP_ID_BYTES);
        pin.label = bounded_field(&pin.label, MAX_LABEL_BYTES);
    }
    for o in &mut s.app_overrides {
        o.app_id = bounded_field(&o.app_id, MAX_APP_ID_BYTES);
    }
    s.font.family = bounded_field(&s.font.family, MAX_NAME_BYTES);
    s.font.monospace_family = bounded_field(&s.font.monospace_family, MAX_NAME_BYTES);
    s.cursor.theme = bounded_field(&s.cursor.theme, MAX_NAME_BYTES);
    match &mut s.wallpaper.source {
        WallpaperSource::Builtin(n) => *n = bounded_field(n, MAX_NAME_BYTES),
        WallpaperSource::Picture(p) => *p = bounded_field(p, MAX_PATH_LEN),
        WallpaperSource::Slideshow { folder } => *folder = bounded_field(folder, MAX_PATH_LEN),
        WallpaperSource::SolidColor(_) => {}
    }
    match &mut s.lock_screen.background {
        LockBackground::Builtin(n) => *n = bounded_field(n, MAX_NAME_BYTES),
        LockBackground::Picture(p) => *p = bounded_field(p, MAX_PATH_LEN),
        _ => {}
    }
    if let StartIcon::Custom(p) = &mut s.start.icon {
        *p = bounded_field(p, MAX_PATH_LEN);
    }
}

fn mutate(
    s: &mut PersonalizationSettings,
    action: &PersonalizationAction,
) -> Result<(), AgentError> {
    use PersonalizationAction::*;
    let bad_hex = |field: &'static str, hex: &str| {
        AgentError::Validation(vec![ValidationError {
            field,
            code: "invalid_hex_color",
            message: format!("{:?} is not a #rgb or #rrggbb colour", bounded_echo(hex)),
        }])
    };
    match action {
        SetTheme { theme } => s.theme = *theme,
        SetAccentPreset { preset } => s.accent = Accent::Preset(*preset),
        SetAccentCustom { hex } => {
            s.accent = Accent::Custom(
                Rgb::parse_hex(hex).ok_or_else(|| bad_hex("personalization.accent", hex))?,
            )
        }
        SetWallpaperBuiltin { name } => s.wallpaper.source = WallpaperSource::Builtin(name.clone()),
        SetWallpaperSolid { hex } => {
            s.wallpaper.source = WallpaperSource::SolidColor(
                Rgb::parse_hex(hex).ok_or_else(|| bad_hex("personalization.wallpaper", hex))?,
            )
        }
        SetWallpaperPicture { path, fit } => {
            s.wallpaper.source = WallpaperSource::Picture(path.clone());
            if let Some(f) = fit {
                s.wallpaper.fit = *f;
            }
        }
        SetWallpaperSlideshow {
            folder,
            interval_secs,
            shuffle,
        } => {
            s.wallpaper.source = WallpaperSource::Slideshow {
                folder: folder.clone(),
            };
            s.wallpaper.slideshow_interval_secs = *interval_secs;
            s.wallpaper.slideshow_shuffle = *shuffle;
        }
        SetWallpaperFit { fit } => s.wallpaper.fit = *fit,
        SetStartStyle { style } => s.start.style = *style,
        SetStartIcon { icon } => s.start.icon = icon.clone(),
        SetTaskbarPosition { position } => s.taskbar.position = *position,
        SetTaskbarAlignment { alignment } => s.taskbar.alignment = *alignment,
        SetTaskbarAutoHide { auto_hide } => s.taskbar.auto_hide = *auto_hide,
        PinApp { app_id, label } => {
            if !s.taskbar.pin(app_id, label) {
                return Err(AgentError::NotApplied(format!(
                    "pin limit of {MAX_PINS} reached"
                )));
            }
        }
        UnpinApp { app_id } => {
            if !s.taskbar.unpin(app_id) {
                return Err(AgentError::NotApplied(format!(
                    "{} is not pinned",
                    bounded_echo(app_id)
                )));
            }
        }
        MovePin { app_id, new_index } => {
            if !s.taskbar.move_pin(app_id, *new_index) {
                return Err(AgentError::NotApplied(format!(
                    "{} is not pinned",
                    bounded_echo(app_id)
                )));
            }
        }
        SetFont {
            family,
            size_pt_x10,
        } => {
            s.font.family = family.clone();
            s.font.size_pt_x10 = *size_pt_x10;
        }
        SetTextScale { pct } => s.font.text_scale_pct = *pct,
        SetUiScale { pct } => s.font.ui_scale_pct = *pct,
        SetCursor { theme, size_px } => {
            s.cursor.theme = theme.clone();
            s.cursor.size_px = *size_px;
        }
        SetLockBackground { background } => s.lock_screen.background = background.clone(),
        SetColorFilter {
            kind,
            intensity_pct,
        } => {
            s.color_filter.kind = *kind;
            s.color_filter.intensity_pct = *intensity_pct;
        }
        SetTransparency {
            transparency,
            opacity_pct,
        } => {
            s.effects.transparency = *transparency;
            s.effects.opacity_pct = *opacity_pct;
        }
        SetReduceMotion { reduce_motion } => s.effects.reduce_motion = *reduce_motion,
        SetAnimations { animations } => s.effects.animations = *animations,
        SetAppOverride {
            app_id,
            theme,
            accent,
        } => {
            if !s.set_app_override(app_id, *theme, *accent) {
                return Err(AgentError::NotApplied(format!(
                    "per-app override limit of {MAX_APP_OVERRIDES} reached"
                )));
            }
        }
        RemoveAppOverride { app_id } => {
            if !s.remove_app_override(app_id) {
                return Err(AgentError::NotApplied(format!(
                    "{} has no theme override",
                    bounded_echo(app_id)
                )));
            }
        }
        ImportThemeJson { json } => {
            *s = import_theme_json(json).map_err(AgentError::Validation)?;
        }
        ResetSection { section } => s.reset_section(*section),
    }
    Ok(())
}

// ---------------------------------------------------------------------
// Backend executor: personalization apply (real, allowlisted argv)
// ---------------------------------------------------------------------
//
// The model above stores choices; this section applies them to the
// host desktop through stock unprivileged tools only, mirroring the
// network/power/sound executors: argv arrays (never a shell), values
// validated before they enter an argv, read-back verification where
// the tool reports state, and honest Unavailable/Refused outcomes
// instead of a fake "applied". Crabby's own Light/Dark/Glass chrome
// is painted by the shell itself; what runs here is the *host*
// desktop (GNOME/KDE/sway/Hyprland/feh on Linux, HKCU registry +
// rundll32 refresh on Windows, `defaults`/`osascript` on macOS).
// Glass has no host equivalent: it maps to the host dark preference
// and the message says so. System leaves the host preference alone.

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

pub const PERSONALIZATION_BACKEND_PROGRAMS: &[&str] = &[
    "gsettings",
    "plasma-apply-wallpaperimage",
    "plasma-apply-colorscheme",
    "kwriteconfig6",
    "kwriteconfig5",
    "swaymsg",
    "hyprctl",
    "feh",
    "nitrogen",
    "reg",
    "rundll32",
    "defaults",
    "osascript",
];

type Runner<'a> = &'a dyn crate::settings_backends::CommandRunner;

fn run_argv(
    runner: Runner<'_>,
    attempted: &mut Vec<Vec<String>>,
    argv: &[&str],
) -> Result<crate::settings_backends::CommandOutput, String> {
    debug_assert!(PERSONALIZATION_BACKEND_PROGRAMS.contains(&argv[0]));
    let owned: Vec<String> = argv
        .iter()
        .map(|s| bounded_field(s, MAX_PATH_LEN))
        .collect();
    attempted.push(owned);
    runner.run(attempted.last().expect("just pushed"))
}

fn last_line(text: &str) -> String {
    if text.len() > 64 * 1024 {
        return bounded_echo(&text[text.len() - 4096..]);
    }
    bounded_echo(&foundation::text::last_line_or_no_output(text))
}

/// A path safe to hand to a desktop tool: absolute, bounded, no
/// control characters or quote/backslash (the last two would break
/// the fixed AppleScript template on macOS; argv tools do not need
/// them either, and refusing beats escaping guesswork).
fn valid_apply_path(path: &str) -> bool {
    if path.len() > MAX_PATH_LEN || path.trim() != path || has_forbidden_text_char(path) {
        return false;
    }
    if path.starts_with("//")
        || path.starts_with(r"\\")
        || path.starts_with(r"/\")
        || path.starts_with(r"\/")
    {
        return false;
    }
    let windows_abs = path.len() >= 3
        && path.as_bytes()[0].is_ascii_alphabetic()
        && path.as_bytes()[1] == b':'
        && matches!(path.as_bytes()[2], b'\\' | b'/');
    (path.starts_with('/') || windows_abs)
        && !path
            .chars()
            .any(|c| c == '"' || (c == '\\' && path.starts_with('/')))
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME_BYTES
        && name.trim() == name
        && has_visible_alphanumeric(name)
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b' ' | b'+'))
}

/// `file://` URI with percent-encoding for everything outside the
/// unreserved set plus `/` (GNOME picture-uri wants a URI, and a
/// raw space/`#` in a filename would silently point elsewhere).
pub fn file_uri(path: &str) -> String {
    let mut out = String::from("file://");
    for b in path.bytes().take(MAX_PATH_LEN) {
        if b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// GNOME `accent-color` is a named enum, not a hex value: map to
/// the nearest named accent and report the substitution honestly.
pub fn gnome_accent_name(color: Rgb) -> &'static str {
    const NAMED: &[(&str, Rgb)] = &[
        ("blue", Rgb::new(0x35, 0x84, 0xe4)),
        ("teal", Rgb::new(0x21, 0x90, 0xa4)),
        ("green", Rgb::new(0x3a, 0x94, 0x4a)),
        ("yellow", Rgb::new(0xc8, 0x88, 0x00)),
        ("orange", Rgb::new(0xed, 0x5b, 0x00)),
        ("red", Rgb::new(0xe6, 0x2d, 0x42)),
        ("pink", Rgb::new(0xd5, 0x61, 0x99)),
        ("purple", Rgb::new(0x91, 0x41, 0xac)),
        ("slate", Rgb::new(0x6f, 0x83, 0x96)),
    ];
    NAMED
        .iter()
        .min_by_key(|(_, c)| {
            let d = |a: u8, b: u8| (i32::from(a) - i32::from(b)).pow(2);
            d(color.r, c.r) + d(color.g, c.g) + d(color.b, c.b)
        })
        .map(|(n, _)| *n)
        .unwrap_or("blue")
}

/// macOS `AppleAccentColor` integer for the nearest system accent
/// (-1 graphite, 0 red, 1 orange, 2 yellow, 3 green, 4 blue,
/// 5 purple, 6 pink).
pub fn macos_accent_code(color: Rgb) -> i32 {
    const NAMED: &[(i32, Rgb)] = &[
        (-1, Rgb::new(0x8e, 0x8e, 0x93)),
        (0, Rgb::new(0xff, 0x3b, 0x30)),
        (1, Rgb::new(0xff, 0x95, 0x00)),
        (2, Rgb::new(0xff, 0xcc, 0x00)),
        (3, Rgb::new(0x28, 0xcd, 0x41)),
        (4, Rgb::new(0x00, 0x7a, 0xff)),
        (5, Rgb::new(0xaf, 0x52, 0xde)),
        (6, Rgb::new(0xff, 0x2d, 0x55)),
    ];
    NAMED
        .iter()
        .min_by_key(|(_, c)| {
            let d = |a: u8, b: u8| (i32::from(a) - i32::from(b)).pow(2);
            d(color.r, c.r) + d(color.g, c.g) + d(color.b, c.b)
        })
        .map(|(n, _)| *n)
        .unwrap_or(4)
}

/// Windows `AccentColor` DWORD is ABGR with an opaque alpha byte.
pub fn windows_accent_dword(color: Rgb) -> u32 {
    0xFF00_0000 | (u32::from(color.b) << 16) | (u32::from(color.g) << 8) | u32::from(color.r)
}

fn gsettings_set(
    runner: Runner<'_>,
    attempted: &mut Vec<Vec<String>>,
    schema: &str,
    key: &str,
    value: &str,
) -> Result<(), String> {
    match run_argv(runner, attempted, &["gsettings", "set", schema, key, value]) {
        Ok(out) if out.success => Ok(()),
        Ok(out) => Err(last_line(&out.stderr)),
        Err(e) => Err(e),
    }
}

fn gsettings_get(
    runner: Runner<'_>,
    attempted: &mut Vec<Vec<String>>,
    schema: &str,
    key: &str,
) -> Option<String> {
    match run_argv(runner, attempted, &["gsettings", "get", schema, key]) {
        Ok(out) if out.success => {
            (out.stdout.len() <= 4096).then(|| out.stdout.trim().trim_matches('\'').to_string())
        }
        _ => None,
    }
}

/// Apply the host light/dark preference. Glass maps to host dark
/// (Crabby paints Glass itself); System is a deliberate no-op
/// success only in the sense that nothing was asked of the host.
pub fn apply_theme_with(runner: Runner<'_>, os: OsKind, theme: ThemeMode) -> ExecOutcome {
    let mut attempted = Vec::new();
    let dark = match theme {
        ThemeMode::Dark | ThemeMode::Glass => true,
        ThemeMode::Light => false,
        ThemeMode::System => {
            return ExecOutcome::new(
                ExecStatus::Applied,
                "Theme follows the system; host preference left unchanged".into(),
                attempted,
            )
        }
    };
    let note = if theme == ThemeMode::Glass {
        " (Glass is Crabby chrome; host set to dark)"
    } else {
        ""
    };
    match os {
        OsKind::Linux => {
            let scheme = if dark { "prefer-dark" } else { "prefer-light" };
            // KDE first when its tool answers, else GNOME-family.
            let kde_scheme = if dark { "BreezeDark" } else { "BreezeLight" };
            if let Ok(out) = run_argv(
                runner,
                &mut attempted,
                &["plasma-apply-colorscheme", kde_scheme],
            ) {
                if out.success {
                    return ExecOutcome::new(
                        ExecStatus::Applied,
                        format!(
                            "Host theme set to {kde_scheme} via plasma-apply-colorscheme{note}"
                        ),
                        attempted,
                    );
                }
            }
            match gsettings_set(
                runner,
                &mut attempted,
                "org.gnome.desktop.interface",
                "color-scheme",
                scheme,
            ) {
                Ok(()) => {
                    let back = gsettings_get(
                        runner,
                        &mut attempted,
                        "org.gnome.desktop.interface",
                        "color-scheme",
                    );
                    if back.as_deref() == Some(scheme) {
                        ExecOutcome::new(
                            ExecStatus::Applied,
                            format!("Host theme set to {scheme} via gsettings (read back){note}"),
                            attempted,
                        )
                    } else {
                        ExecOutcome::new(
                            ExecStatus::Failed,
                            format!(
                                "gsettings color-scheme read-back mismatch: wanted {scheme}, got {}",
                                back.as_deref().unwrap_or("no answer")
                            ),
                            attempted,
                        )
                    }
                }
                Err(e) => ExecOutcome::new(
                    ExecStatus::Unavailable,
                    format!(
                        "no KDE/GNOME theme backend answered ({}); host theme unchanged",
                        bounded_echo(&e)
                    ),
                    attempted,
                ),
            }
        }
        OsKind::Windows => {
            let value = if dark { "0" } else { "1" };
            for name in ["AppsUseLightTheme", "SystemUsesLightTheme"] {
                match run_argv(
                    runner,
                    &mut attempted,
                    &[
                        "reg",
                        "add",
                        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",
                        "/v",
                        name,
                        "/t",
                        "REG_DWORD",
                        "/d",
                        value,
                        "/f",
                    ],
                ) {
                    Ok(out) if out.success => {}
                    Ok(out) => {
                        return ExecOutcome::new(
                            ExecStatus::Failed,
                            format!("reg add {name} failed: {}", last_line(&out.stderr)),
                            attempted,
                        )
                    }
                    Err(e) => {
                        return ExecOutcome::new(
                            ExecStatus::Unavailable,
                            format!(
                                "reg unavailable: {}; host theme unchanged",
                                bounded_echo(&e)
                            ),
                            attempted,
                        )
                    }
                }
            }
            ExecOutcome::new(
                ExecStatus::Applied,
                format!(
                    "Windows {} theme written to HKCU Personalize{note}",
                    if dark { "dark" } else { "light" }
                ),
                attempted,
            )
        }
        OsKind::MacOs => {
            let argv: Vec<&str> = if dark {
                vec![
                    "defaults",
                    "write",
                    "-g",
                    "AppleInterfaceStyle",
                    "-string",
                    "Dark",
                ]
            } else {
                vec!["defaults", "delete", "-g", "AppleInterfaceStyle"]
            };
            match run_argv(runner, &mut attempted, &argv) {
                Ok(out) if out.success || !dark => ExecOutcome::new(
                    ExecStatus::Applied,
                    format!(
                        "macOS {} appearance written via defaults{note}",
                        if dark { "dark" } else { "light" }
                    ),
                    attempted,
                ),
                Ok(out) => ExecOutcome::new(
                    ExecStatus::Failed,
                    format!("defaults failed: {}", last_line(&out.stderr)),
                    attempted,
                ),
                Err(e) => ExecOutcome::new(
                    ExecStatus::Unavailable,
                    format!(
                        "defaults unavailable: {}; host theme unchanged",
                        bounded_echo(&e)
                    ),
                    attempted,
                ),
            }
        }
        OsKind::Other => ExecOutcome::new(
            ExecStatus::Refused,
            "no host theme backend known for this OS; Crabby chrome still follows the setting"
                .into(),
            attempted,
        ),
    }
}

/// Apply the accent colour to the host desktop (nearest named
/// accent where the host only offers named accents).
pub fn apply_accent_with(runner: Runner<'_>, os: OsKind, accent: Accent) -> ExecOutcome {
    let mut attempted = Vec::new();
    let color = accent.color();
    match os {
        OsKind::Linux => {
            let name = gnome_accent_name(color);
            match gsettings_set(
                runner,
                &mut attempted,
                "org.gnome.desktop.interface",
                "accent-color",
                name,
            ) {
                Ok(()) => {
                    let back = gsettings_get(
                        runner,
                        &mut attempted,
                        "org.gnome.desktop.interface",
                        "accent-color",
                    );
                    if back.as_deref() == Some(name) {
                        ExecOutcome::new(
                            ExecStatus::Applied,
                            format!(
                                "Host accent set to GNOME {name} (nearest to {color}, read back)"
                            ),
                            attempted,
                        )
                    } else {
                        ExecOutcome::new(
                            ExecStatus::Failed,
                            format!(
                                "gsettings accent-color read-back mismatch: wanted {name}, got {}",
                                back.as_deref().unwrap_or("no answer")
                            ),
                            attempted,
                        )
                    }
                }
                Err(e) => ExecOutcome::new(
                    ExecStatus::Unavailable,
                    format!(
                        "gsettings accent-color unavailable ({}); host accent unchanged",
                        bounded_echo(&e)
                    ),
                    attempted,
                ),
            }
        }
        OsKind::Windows => {
            let dword = windows_accent_dword(color).to_string();
            match run_argv(
                runner,
                &mut attempted,
                &[
                    "reg",
                    "add",
                    r"HKCU\Software\Microsoft\Windows\DWM",
                    "/v",
                    "AccentColor",
                    "/t",
                    "REG_DWORD",
                    "/d",
                    &dword,
                    "/f",
                ],
            ) {
                Ok(out) if out.success => ExecOutcome::new(
                    ExecStatus::Applied,
                    format!("Windows accent {color} written to HKCU DWM AccentColor"),
                    attempted,
                ),
                Ok(out) => ExecOutcome::new(
                    ExecStatus::Failed,
                    format!("reg add AccentColor failed: {}", last_line(&out.stderr)),
                    attempted,
                ),
                Err(e) => ExecOutcome::new(
                    ExecStatus::Unavailable,
                    format!(
                        "reg unavailable: {}; host accent unchanged",
                        bounded_echo(&e)
                    ),
                    attempted,
                ),
            }
        }
        OsKind::MacOs => {
            let code = macos_accent_code(color).to_string();
            match run_argv(
                runner,
                &mut attempted,
                &["defaults", "write", "-g", "AppleAccentColor", "-int", &code],
            ) {
                Ok(out) if out.success => ExecOutcome::new(
                    ExecStatus::Applied,
                    format!("macOS accent set via defaults AppleAccentColor={code} (nearest to {color})"),
                    attempted,
                ),
                Ok(out) => ExecOutcome::new(
                    ExecStatus::Failed,
                    format!("defaults failed: {}", last_line(&out.stderr)),
                    attempted,
                ),
                Err(e) => ExecOutcome::new(
                    ExecStatus::Unavailable,
                    format!("defaults unavailable: {}; host accent unchanged", bounded_echo(&e)),
                    attempted,
                ),
            }
        }
        OsKind::Other => ExecOutcome::new(
            ExecStatus::Refused,
            "no host accent backend known for this OS".into(),
            attempted,
        ),
    }
}

fn gnome_picture_options(fit: WallpaperFit) -> &'static str {
    match fit {
        WallpaperFit::Fill | WallpaperFit::Span => "zoom",
        WallpaperFit::Fit => "scaled",
        WallpaperFit::Stretch => "stretched",
        WallpaperFit::Tile => "wallpaper",
        WallpaperFit::Center => "centered",
    }
}

fn windows_wallpaper_style(fit: WallpaperFit) -> (&'static str, &'static str) {
    // (WallpaperStyle, TileWallpaper)
    match fit {
        WallpaperFit::Fill => ("10", "0"),
        WallpaperFit::Fit => ("6", "0"),
        WallpaperFit::Stretch => ("2", "0"),
        WallpaperFit::Tile => ("0", "1"),
        WallpaperFit::Center => ("0", "0"),
        WallpaperFit::Span => ("22", "0"),
    }
}

/// Apply a wallpaper to the host desktop. Built-in gradients are
/// Crabby-painted (Applied with that exact meaning); picture and
/// solid sources go to the host tool for the detected desktop,
/// with fallbacks; slideshow applies its first sorted image and
/// says the rotation itself stays with Crabby.
pub fn apply_wallpaper_with(
    runner: Runner<'_>,
    os: OsKind,
    desktop: Option<&str>,
    wallpaper: &WallpaperSettings,
) -> ExecOutcome {
    let mut attempted = Vec::new();
    let (path, slideshow_note) = match &wallpaper.source {
        WallpaperSource::Builtin(name) => {
            if !BUILTIN_WALLPAPERS.contains(&name.as_str()) {
                return ExecOutcome::new(
                    ExecStatus::Refused,
                    format!(
                        "unknown built-in wallpaper {}; nothing applied",
                        bounded_echo(name)
                    ),
                    attempted,
                );
            }
            return ExecOutcome::new(
                ExecStatus::Applied,
                format!(
                    "Built-in wallpaper {} is painted by Crabby Shell itself",
                    bounded_echo(name)
                ),
                attempted,
            );
        }
        WallpaperSource::SolidColor(color) => {
            return apply_solid_wallpaper(runner, os, *color, attempted)
        }
        WallpaperSource::Picture(p) => (p.clone(), ""),
        WallpaperSource::Slideshow { folder } => {
            if !valid_apply_path(folder) {
                return ExecOutcome::new(
                    ExecStatus::Refused,
                    "slideshow folder is not a safe absolute path; nothing applied".into(),
                    attempted,
                );
            }
            let mut images: Vec<String> = std::fs::read_dir(folder)
                .map(|entries| {
                    entries
                        .take(4096)
                        .filter_map(|e| e.ok())
                        .map(|e| e.path())
                        .filter(|p| p.as_os_str().len() <= MAX_PATH_LEN)
                        .filter(|p| {
                            p.extension()
                                .and_then(|x| x.to_str())
                                .map(|x| {
                                    matches!(
                                        x.to_ascii_lowercase().as_str(),
                                        "png" | "jpg" | "jpeg" | "webp" | "bmp"
                                    )
                                })
                                .unwrap_or(false)
                        })
                        .map(|p| p.to_string_lossy().into_owned())
                        .collect()
                })
                .unwrap_or_default();
            images.sort();
            match images.into_iter().next() {
                Some(first) => (
                    first,
                    " (first slideshow image; rotation stays with Crabby)",
                ),
                None => {
                    return ExecOutcome::new(
                        ExecStatus::Unavailable,
                        format!(
                            "no images found in slideshow folder {}; nothing applied",
                            bounded_echo(folder)
                        ),
                        attempted,
                    )
                }
            }
        }
    };
    if !valid_apply_path(&path) {
        return ExecOutcome::new(
            ExecStatus::Refused,
            "wallpaper path is not a safe absolute path; nothing applied".into(),
            attempted,
        );
    }
    if !std::path::Path::new(&path).is_file() {
        return ExecOutcome::new(
            ExecStatus::Unavailable,
            format!(
                "wallpaper file {} does not exist; nothing applied",
                bounded_echo(&path)
            ),
            attempted,
        );
    }
    match os {
        OsKind::Linux => {
            let de = bounded_lower(desktop.unwrap_or(""), 128).unwrap_or_default();
            let uri = file_uri(&path);
            // Ordered by detected desktop, each falling through on
            // absence/failure so a misdetected session still lands.
            let chain: Vec<(&str, Vec<String>)>;
            let gnome = (
                "gsettings",
                vec![
                    "gsettings".into(),
                    "set".into(),
                    "org.gnome.desktop.background".into(),
                    "picture-uri".into(),
                    uri.clone(),
                ],
            );
            let kde = (
                "plasma-apply-wallpaperimage",
                vec!["plasma-apply-wallpaperimage".into(), path.clone()],
            );
            let sway_mode = match wallpaper.fit {
                WallpaperFit::Fill | WallpaperFit::Span => "fill",
                WallpaperFit::Fit => "fit",
                WallpaperFit::Stretch => "stretch",
                WallpaperFit::Tile => "tile",
                WallpaperFit::Center => "center",
            };
            let sway = (
                "swaymsg",
                vec![
                    "swaymsg".into(),
                    "output".into(),
                    "*".into(),
                    "bg".into(),
                    path.clone(),
                    sway_mode.into(),
                ],
            );
            let feh_flag = match wallpaper.fit {
                WallpaperFit::Fill | WallpaperFit::Span => "--bg-fill",
                WallpaperFit::Fit => "--bg-max",
                WallpaperFit::Stretch => "--bg-scale",
                WallpaperFit::Tile => "--bg-tile",
                WallpaperFit::Center => "--bg-center",
            };
            let feh = ("feh", vec!["feh".into(), feh_flag.into(), path.clone()]);
            if de.contains("kde") || de.contains("plasma") {
                chain = vec![kde, gnome, feh];
            } else if de.contains("sway") || de.contains("wlroots") {
                chain = vec![sway, feh, gnome];
            } else if de.contains("hyprland") {
                chain = vec![
                    (
                        "hyprctl",
                        vec![
                            "hyprctl".into(),
                            "hyprpaper".into(),
                            "wallpaper".into(),
                            format!(",{path}"),
                        ],
                    ),
                    feh,
                    gnome,
                ];
            } else {
                chain = vec![gnome, kde, sway, feh];
            }
            let mut last = String::new();
            for (tool, argv) in chain {
                let refs: Vec<&str> = argv.iter().map(|s| s.as_str()).collect();
                match run_argv(runner, &mut attempted, &refs) {
                    Ok(out) if out.success => {
                        if tool == "gsettings" {
                            // Dark variant + fit + read-back.
                            let _ = gsettings_set(
                                runner,
                                &mut attempted,
                                "org.gnome.desktop.background",
                                "picture-uri-dark",
                                &uri,
                            );
                            let _ = gsettings_set(
                                runner,
                                &mut attempted,
                                "org.gnome.desktop.background",
                                "picture-options",
                                gnome_picture_options(wallpaper.fit),
                            );
                            let back = gsettings_get(
                                runner,
                                &mut attempted,
                                "org.gnome.desktop.background",
                                "picture-uri",
                            );
                            if back.as_deref() != Some(uri.as_str()) {
                                return ExecOutcome::new(
                                    ExecStatus::Failed,
                                    format!(
                                        "gsettings picture-uri read-back mismatch: wanted {uri}, got {}",
                                        back.as_deref().unwrap_or("no answer")
                                    ),
                                    attempted,
                                );
                            }
                        }
                        return ExecOutcome::new(
                            ExecStatus::Applied,
                            format!(
                                "Wallpaper applied via {tool}: {}{slideshow_note}",
                                bounded_echo(&path)
                            ),
                            attempted,
                        );
                    }
                    Ok(out) => last = last_line(&out.stderr),
                    Err(e) => last = e,
                }
            }
            ExecOutcome::new(
                ExecStatus::Unavailable,
                format!(
                    "no wallpaper backend answered ({}); host wallpaper unchanged",
                    bounded_echo(&last)
                ),
                attempted,
            )
        }
        OsKind::Windows => {
            let (style, tile) = windows_wallpaper_style(wallpaper.fit);
            for (name, value) in [
                ("Wallpaper", path.as_str()),
                ("WallpaperStyle", style),
                ("TileWallpaper", tile),
            ] {
                match run_argv(
                    runner,
                    &mut attempted,
                    &[
                        "reg",
                        "add",
                        r"HKCU\Control Panel\Desktop",
                        "/v",
                        name,
                        "/t",
                        "REG_SZ",
                        "/d",
                        value,
                        "/f",
                    ],
                ) {
                    Ok(out) if out.success => {}
                    Ok(out) => {
                        return ExecOutcome::new(
                            ExecStatus::Failed,
                            format!("reg add {name} failed: {}", last_line(&out.stderr)),
                            attempted,
                        )
                    }
                    Err(e) => {
                        return ExecOutcome::new(
                            ExecStatus::Unavailable,
                            format!(
                                "reg unavailable: {}; host wallpaper unchanged",
                                bounded_echo(&e)
                            ),
                            attempted,
                        )
                    }
                }
            }
            // Refresh the desktop so the change shows without sign-out.
            let _ = run_argv(
                runner,
                &mut attempted,
                &["rundll32", "user32.dll,UpdatePerUserSystemParameters"],
            );
            ExecOutcome::new(
                ExecStatus::Applied,
                format!(
                    "Windows wallpaper written to HKCU Desktop and refreshed: {}{slideshow_note}",
                    bounded_echo(&path)
                ),
                attempted,
            )
        }
        OsKind::MacOs => {
            // Fixed template; path validated quote/backslash-free.
            let script = format!(
                "tell application \"System Events\" to tell every desktop to set picture to \"{path}\""
            );
            match run_argv(runner, &mut attempted, &["osascript", "-e", &script]) {
                Ok(out) if out.success => ExecOutcome::new(
                    ExecStatus::Applied,
                    format!(
                        "macOS wallpaper set on every desktop via osascript: {}{slideshow_note}",
                        bounded_echo(&path)
                    ),
                    attempted,
                ),
                Ok(out) => ExecOutcome::new(
                    ExecStatus::Failed,
                    format!("osascript failed: {}", last_line(&out.stderr)),
                    attempted,
                ),
                Err(e) => ExecOutcome::new(
                    ExecStatus::Unavailable,
                    format!(
                        "osascript unavailable: {}; host wallpaper unchanged",
                        bounded_echo(&e)
                    ),
                    attempted,
                ),
            }
        }
        OsKind::Other => ExecOutcome::new(
            ExecStatus::Refused,
            "no host wallpaper backend known for this OS".into(),
            attempted,
        ),
    }
}

fn apply_solid_wallpaper(
    runner: Runner<'_>,
    os: OsKind,
    color: Rgb,
    mut attempted: Vec<Vec<String>>,
) -> ExecOutcome {
    match os {
        OsKind::Linux => {
            let hex = color.to_hex();
            let set = gsettings_set(
                runner,
                &mut attempted,
                "org.gnome.desktop.background",
                "primary-color",
                &hex,
            )
            .and_then(|()| {
                gsettings_set(
                    runner,
                    &mut attempted,
                    "org.gnome.desktop.background",
                    "picture-options",
                    "none",
                )
            });
            match set {
                Ok(()) => ExecOutcome::new(
                    ExecStatus::Applied,
                    format!("Solid wallpaper {hex} applied via gsettings"),
                    attempted,
                ),
                Err(e) => ExecOutcome::new(
                    ExecStatus::Unavailable,
                    format!(
                        "gsettings unavailable ({e}); Crabby still paints the solid colour itself"
                    ),
                    attempted,
                ),
            }
        }
        OsKind::Windows => {
            // Desktop BackgroundColor is "R G B" under HKCU\Control Panel\Colors.
            let value = format!("{} {} {}", color.r, color.g, color.b);
            match run_argv(
                runner,
                &mut attempted,
                &[
                    "reg",
                    "add",
                    r"HKCU\Control Panel\Colors",
                    "/v",
                    "Background",
                    "/t",
                    "REG_SZ",
                    "/d",
                    &value,
                    "/f",
                ],
            ) {
                Ok(out) if out.success => ExecOutcome::new(
                    ExecStatus::Applied,
                    format!("Windows desktop background colour set to {value} (shows where no picture covers it)"),
                    attempted,
                ),
                Ok(out) => ExecOutcome::new(
                    ExecStatus::Failed,
                    format!("reg add Background failed: {}", last_line(&out.stderr)),
                    attempted,
                ),
                Err(e) => ExecOutcome::new(
                    ExecStatus::Unavailable,
                    format!("reg unavailable: {}; host background unchanged", bounded_echo(&e)),
                    attempted,
                ),
            }
        }
        OsKind::MacOs => ExecOutcome::new(
            ExecStatus::Refused,
            "macOS has no stock solid-colour desktop command; Crabby paints it on its own surface"
                .into(),
            attempted,
        ),
        OsKind::Other => ExecOutcome::new(
            ExecStatus::Refused,
            "no host wallpaper backend known for this OS".into(),
            attempted,
        ),
    }
}

/// Apply cursor theme/size (Linux gsettings + KDE config; Windows
/// base size; macOS refuses — no public cursor-theme API).
pub fn apply_cursor_with(runner: Runner<'_>, os: OsKind, cursor: &CursorSettings) -> ExecOutcome {
    let mut attempted = Vec::new();
    if !valid_name(&cursor.theme) {
        return ExecOutcome::new(
            ExecStatus::Refused,
            "cursor theme name has an unsafe shape; nothing applied".into(),
            attempted,
        );
    }
    let size = cursor.snapped_size_px().to_string();
    match os {
        OsKind::Linux => {
            let gnome = gsettings_set(
                runner,
                &mut attempted,
                "org.gnome.desktop.interface",
                "cursor-theme",
                &cursor.theme,
            )
            .and_then(|()| {
                gsettings_set(
                    runner,
                    &mut attempted,
                    "org.gnome.desktop.interface",
                    "cursor-size",
                    &size,
                )
            });
            match gnome {
                Ok(()) => ExecOutcome::new(
                    ExecStatus::Applied,
                    format!(
                        "Cursor {} at {}px applied via gsettings (new sessions; running apps may keep the old cursor)",
                        cursor.theme, size
                    ),
                    attempted,
                ),
                Err(e) => {
                    // KDE fallback: kcminputrc Mouse cursorTheme/cursorSize.
                    for tool in ["kwriteconfig6", "kwriteconfig5"] {
                        let theme_argv = [
                            tool,
                            "--file",
                            "kcminputrc",
                            "--group",
                            "Mouse",
                            "--key",
                            "cursorTheme",
                            cursor.theme.as_str(),
                        ];
                        if let Ok(out) = run_argv(runner, &mut attempted, &theme_argv) {
                            if out.success {
                                let _ = run_argv(
                                    runner,
                                    &mut attempted,
                                    &[
                                        tool,
                                        "--file",
                                        "kcminputrc",
                                        "--group",
                                        "Mouse",
                                        "--key",
                                        "cursorSize",
                                        &size,
                                    ],
                                );
                                return ExecOutcome::new(
                                    ExecStatus::Applied,
                                    format!(
                                        "Cursor {} at {}px written to kcminputrc via {tool} (applies on next login)",
                                        cursor.theme, size
                                    ),
                                    attempted,
                                );
                            }
                        }
                    }
                    ExecOutcome::new(
                        ExecStatus::Unavailable,
                        format!("no cursor backend answered ({}); host cursor unchanged", bounded_echo(&e)),
                        attempted,
                    )
                }
            }
        }
        OsKind::Windows => match run_argv(
            runner,
            &mut attempted,
            &[
                "reg",
                "add",
                r"HKCU\Control Panel\Cursors",
                "/v",
                "CursorBaseSize",
                "/t",
                "REG_DWORD",
                "/d",
                &size,
                "/f",
            ],
        ) {
            Ok(out) if out.success => ExecOutcome::new(
                ExecStatus::Applied,
                format!("Windows cursor base size set to {size}px (theme scheme left to Windows)"),
                attempted,
            ),
            Ok(out) => ExecOutcome::new(
                ExecStatus::Failed,
                format!("reg add CursorBaseSize failed: {}", last_line(&out.stderr)),
                attempted,
            ),
            Err(e) => ExecOutcome::new(
                ExecStatus::Unavailable,
                format!(
                    "reg unavailable: {}; host cursor unchanged",
                    bounded_echo(&e)
                ),
                attempted,
            ),
        },
        OsKind::MacOs => ExecOutcome::new(
            ExecStatus::Refused,
            "macOS has no public cursor theme/size command; setting stored for Crabby surfaces"
                .into(),
            attempted,
        ),
        OsKind::Other => ExecOutcome::new(
            ExecStatus::Refused,
            "no host cursor backend known for this OS".into(),
            attempted,
        ),
    }
}

/// Apply font family/size + text scaling (GNOME gsettings; other
/// hosts refuse honestly rather than writing unverifiable keys).
pub fn apply_font_with(runner: Runner<'_>, os: OsKind, font: &FontSettings) -> ExecOutcome {
    let mut attempted = Vec::new();
    if !valid_name(&font.family)
        || !valid_name(&font.monospace_family)
        || !(80..=240).contains(&font.size_pt_x10)
        || !(80..=200).contains(&font.text_scale_pct)
    {
        return ExecOutcome::new(
            ExecStatus::Refused,
            "font family name has an unsafe shape; nothing applied".into(),
            attempted,
        );
    }
    match os {
        OsKind::Linux => {
            let size = font.size_pt();
            let ui_font = format!("{} {}", font.family, trim_float(size));
            let mono_font = format!("{} {}", font.monospace_family, trim_float(size));
            let scale = trim_float(f32::from(font.text_scale_pct) / 100.0);
            let result = gsettings_set(
                runner,
                &mut attempted,
                "org.gnome.desktop.interface",
                "font-name",
                &ui_font,
            )
            .and_then(|()| {
                gsettings_set(
                    runner,
                    &mut attempted,
                    "org.gnome.desktop.interface",
                    "monospace-font-name",
                    &mono_font,
                )
            })
            .and_then(|()| {
                gsettings_set(
                    runner,
                    &mut attempted,
                    "org.gnome.desktop.interface",
                    "text-scaling-factor",
                    &scale,
                )
            });
            match result {
                Ok(()) => ExecOutcome::new(
                    ExecStatus::Applied,
                    format!("Host font {ui_font}, mono {mono_font}, text scale {scale} applied via gsettings"),
                    attempted,
                ),
                Err(e) => ExecOutcome::new(
                    ExecStatus::Unavailable,
                    format!("gsettings font keys unavailable ({}); host font unchanged", bounded_echo(&e)),
                    attempted,
                ),
            }
        }
        OsKind::Windows | OsKind::MacOs | OsKind::Other => ExecOutcome::new(
            ExecStatus::Refused,
            "no stock host font command on this OS; Crabby chrome uses the setting itself".into(),
            attempted,
        ),
    }
}

fn trim_float(v: f32) -> String {
    let s = format!("{v:.2}");
    s.trim_end_matches('0').trim_end_matches('.').to_string()
}

/// Apply the whole personalization model: theme, accent,
/// wallpaper, cursor, font. Partial success is reported as such
/// (Failed only when nothing applied; the message names each leg).
pub fn apply_personalization_with(
    runner: Runner<'_>,
    os: OsKind,
    desktop: Option<&str>,
    settings: &PersonalizationSettings,
) -> ExecOutcome {
    let legs = [
        ("theme", apply_theme_with(runner, os, settings.theme)),
        ("accent", apply_accent_with(runner, os, settings.accent)),
        (
            "wallpaper",
            apply_wallpaper_with(runner, os, desktop, &settings.wallpaper),
        ),
        ("cursor", apply_cursor_with(runner, os, &settings.cursor)),
        ("font", apply_font_with(runner, os, &settings.font)),
    ];
    let applied = legs.iter().filter(|(_, o)| o.applied()).count();
    let mut attempted: Vec<Vec<String>> = Vec::new();
    let mut details: Vec<String> = Vec::new();
    for (name, outcome) in legs {
        details.push(format!("{name}: {}", bounded_echo(&outcome.message)));
        attempted.extend(outcome.attempted);
    }
    let detail = details.join("; ");
    let status = if applied == 5 {
        ExecStatus::Applied
    } else if applied == 0 {
        ExecStatus::Unavailable
    } else {
        ExecStatus::Failed
    };
    ExecOutcome::new(
        status,
        format!("Personalization {applied}/{} applied — {detail}", 5),
        attempted,
    )
}

// Bounded Debug for every string/list-bearing public type: a forged
// struct must not produce unbounded log output.
impl fmt::Debug for WallpaperSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "WallpaperSource({})", bounded_echo(&self.describe()))
    }
}
impl fmt::Debug for LockBackground {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "LockBackground({})", bounded_echo(&self.describe()))
    }
}
impl fmt::Debug for StartIcon {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "StartIcon({})", bounded_echo(&self.describe()))
    }
}
impl fmt::Debug for WallpaperSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WallpaperSettings")
            .field("source", &self.source)
            .field("fit", &self.fit)
            .field("slideshow_interval_secs", &self.slideshow_interval_secs)
            .field("slideshow_shuffle", &self.slideshow_shuffle)
            .field("background_color", &self.background_color)
            .finish()
    }
}
impl fmt::Debug for LockScreenSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LockScreenSettings")
            .field("background", &self.background)
            .field("show_clock", &self.show_clock)
            .field("show_date", &self.show_date)
            .field("show_notifications", &self.show_notifications)
            .field("blur_pct", &self.blur_pct)
            .field("dim_pct", &self.dim_pct)
            .finish()
    }
}
impl fmt::Debug for StartMenuSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StartMenuSettings")
            .field("style", &self.style)
            .field("icon", &self.icon)
            .field("layout", &self.layout)
            .field("show_recent_apps", &self.show_recent_apps)
            .field("show_recommended_files", &self.show_recommended_files)
            .finish()
    }
}
impl fmt::Debug for PinnedApp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PinnedApp")
            .field("app_id", &bounded_echo(&self.app_id))
            .field("label", &bounded_echo(&self.label))
            .finish()
    }
}
impl fmt::Debug for TaskbarSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TaskbarSettings")
            .field("position", &self.position)
            .field("alignment", &self.alignment)
            .field("auto_hide", &self.auto_hide)
            .field("pins", &self.pins.iter().take(16).collect::<Vec<_>>())
            .field("pins_total", &self.pins.len())
            .finish_non_exhaustive()
    }
}
impl fmt::Debug for FontSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FontSettings")
            .field("family", &bounded_echo(&self.family))
            .field("monospace_family", &bounded_echo(&self.monospace_family))
            .field("size_pt_x10", &self.size_pt_x10)
            .field("weight", &self.weight)
            .field("text_scale_pct", &self.text_scale_pct)
            .field("ui_scale_pct", &self.ui_scale_pct)
            .finish()
    }
}
impl fmt::Debug for CursorSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CursorSettings")
            .field("theme", &bounded_echo(&self.theme))
            .field("size_px", &self.size_px)
            .field("color", &self.color)
            .finish()
    }
}
impl fmt::Debug for AppThemeOverride {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppThemeOverride")
            .field("app_id", &bounded_echo(&self.app_id))
            .field("theme", &self.theme)
            .field("accent", &self.accent)
            .finish()
    }
}
impl fmt::Debug for PersonalizationSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PersonalizationSettings")
            .field("theme", &self.theme)
            .field("accent", &self.accent)
            .field("wallpaper", &self.wallpaper)
            .field("start", &self.start)
            .field("taskbar", &self.taskbar)
            .field("font", &self.font)
            .field("cursor", &self.cursor)
            .field("lock_screen", &self.lock_screen)
            .field("color_filter", &self.color_filter)
            .field("effects", &self.effects)
            .field(
                "app_overrides",
                &self.app_overrides.iter().take(16).collect::<Vec<_>>(),
            )
            .field("app_overrides_total", &self.app_overrides.len())
            .finish()
    }
}
impl fmt::Debug for EnvironmentSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EnvironmentSnapshot")
            .field("os", &self.os)
            .field("desktop", &self.desktop.as_deref().map(bounded_echo))
            .field(
                "session_type",
                &self.session_type.as_deref().map(bounded_echo),
            )
            .field("system_preference", &self.system_preference)
            .field("preference_source", &bounded_echo(&self.preference_source))
            .field("gtk_theme", &self.gtk_theme.as_deref().map(bounded_echo))
            .field(
                "cursor_theme_env",
                &self.cursor_theme_env.as_deref().map(bounded_echo),
            )
            .field("cursor_size_env", &self.cursor_size_env)
            .finish()
    }
}
impl fmt::Debug for ApplyPlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApplyPlan")
            .field("applied", &self.applied)
            .field("mechanism", &bounded_echo(&self.mechanism))
            .field("status_line", &bounded_echo(&self.status_line))
            .finish()
    }
}
impl fmt::Debug for RowKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RowKind::Info(v) => f.debug_tuple("Info").field(&bounded_echo(v)).finish(),
            RowKind::Toggle { on } => f.debug_struct("Toggle").field("on", on).finish(),
            RowKind::Choice { options, selected } => f
                .debug_struct("Choice")
                .field(
                    "options",
                    &options
                        .iter()
                        .take(16)
                        .map(|o| bounded_echo(o))
                        .collect::<Vec<_>>(),
                )
                .field("options_total", &options.len())
                .field("selected", selected)
                .finish(),
            RowKind::Stepper { label, frac } => f
                .debug_struct("Stepper")
                .field("label", &bounded_echo(label))
                .field("frac", frac)
                .finish(),
            RowKind::Swatch { color, detail } => f
                .debug_struct("Swatch")
                .field("color", color)
                .field("detail", &bounded_echo(detail))
                .finish(),
        }
    }
}
impl fmt::Debug for Row {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Row")
            .field("id", &self.id)
            .field("label", &bounded_echo(&self.label))
            .field("desc", &bounded_echo(&self.desc))
            .field("kind", &self.kind)
            .finish()
    }
}
impl fmt::Debug for PersonalizationAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "PersonalizationAction({})",
            bounded_echo(&self.describe())
        )
    }
}
impl fmt::Debug for ExecOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExecOutcome")
            .field("status", &self.status)
            .field("message", &bounded_echo(&self.message))
            .field(
                "attempted",
                &self
                    .attempted
                    .iter()
                    .take(16)
                    .map(|argv| {
                        argv.iter()
                            .take(16)
                            .map(|a| bounded_echo(a))
                            .collect::<Vec<_>>()
                    })
                    .collect::<Vec<_>>(),
            )
            .field("attempted_total", &self.attempted.len())
            .finish()
    }
}

// ---------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------

// ---------------------------------------------------------------------
// Host executor round 2: Personalization extras -> host
// ---------------------------------------------------------------------
// `apply_personalization_with` already covers theme/accent/
// wallpaper/cursor/font. This covers the rest of the page: effects
// (transparency/animations/reduce-motion), Start recent/recommended,
// taskbar alignment/auto-hide/labels/clock, lock-screen clock/
// notifications, and color filters. Linux: GNOME interface /
// shell / screensaver schemas (read back). Windows: HKCU
// Personalize/Explorer Advanced values Explorer reads. macOS:
// defaults for transparency/motion; Start/taskbar/lock extras are
// Crabby-shell surfaces there and are refused. Opacity/blur
// percentages, Start layout/icon, taskbar thickness/pins and
// per-app theme overrides have no host equivalent anywhere.

use crate::settings_backends::{CommandRunner, HostApply, HostOutcome};

pub fn apply_personalization_extras_host_with(
    runner: &dyn CommandRunner,
    os: OsKind,
    s: &PersonalizationSettings,
) -> HostOutcome {
    let mut a = HostApply::new();
    let fx = &s.effects;
    match os {
        OsKind::Linux => {
            let iface = "org.gnome.desktop.interface";
            a.gsettings_bool(
                runner,
                "animations",
                iface,
                "enable-animations",
                fx.animations && !fx.reduce_motion,
            );
            a.gsettings_bool(
                runner,
                "transparency (GNOME shell)",
                "org.gnome.shell",
                "disable-transparency",
                !fx.transparency,
            );
            a.gsettings_bool(
                runner,
                "clock in top bar",
                iface,
                "clock-show-weekday",
                s.taskbar.show_clock,
            );
            a.gsettings_bool(
                runner,
                "recent files in shell search",
                "org.gnome.desktop.privacy",
                "remember-recent-files",
                s.start.show_recent_apps || s.start.show_recommended_files,
            );
            a.gsettings_bool(
                runner,
                "lock-screen notifications",
                "org.gnome.desktop.notifications",
                "show-in-lock-screen",
                s.lock_screen.show_notifications,
            );
            a.gsettings_bool(
                runner,
                "lock-screen clock date",
                iface,
                "clock-show-date",
                s.lock_screen.show_date,
            );
            a.leg_refused(
                "taskbar position/alignment/auto-hide/labels",
                "GNOME has no taskbar; Crabby shell owns its bar geometry",
            );
            a.leg_refused("color filter",
                "GNOME color filters are a magnifier/compositor feature with no stock setting; Crabby compositor applies it");
        }
        OsKind::Windows => {
            let personalize = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize";
            a.reg_dword(
                runner,
                "transparency effects",
                personalize,
                "EnableTransparency",
                u32::from(fx.transparency),
            );
            let advanced = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced";
            a.reg_dword(
                runner,
                "taskbar alignment",
                advanced,
                "TaskbarAl",
                match s.taskbar.alignment {
                    TaskbarAlignment::Left => 0,
                    TaskbarAlignment::Center => 1,
                },
            );
            a.reg_dword(
                runner,
                "taskbar labels",
                advanced,
                "TaskbarGlomLevel",
                if s.taskbar.combine_buttons { 0 } else { 2 },
            );
            a.reg_dword(
                runner,
                "recent apps in Start",
                advanced,
                "Start_TrackProgs",
                u32::from(s.start.show_recent_apps),
            );
            a.reg_dword(
                runner,
                "recommended files in Start",
                advanced,
                "Start_IrisRecommendations",
                u32::from(s.start.show_recommended_files),
            );
            a.reg_dword(
                runner,
                "recent documents in Start",
                advanced,
                "Start_TrackDocs",
                u32::from(s.start.show_recommended_files),
            );
            a.leg_refused("animations/reduce motion",
                "Windows animation flags live in the binary UserPreferencesMask; not rewriting an undocumented binary blob");
            // Color filtering: documented Accessibility values.
            let filter = r"HKCU\Software\Microsoft\ColorFiltering";
            a.reg_dword(
                runner,
                "color filter active",
                filter,
                "Active",
                u32::from(s.color_filter.kind != ColorFilterKind::None),
            );
            if s.color_filter.kind != ColorFilterKind::None {
                a.reg_dword(
                    runner,
                    "color filter type",
                    filter,
                    "FilterType",
                    match s.color_filter.kind {
                        ColorFilterKind::Grayscale => 0,
                        ColorFilterKind::Inverted => 1,
                        ColorFilterKind::Protanopia => 3,
                        ColorFilterKind::Deuteranopia => 4,
                        ColorFilterKind::Tritanopia => 5,
                        ColorFilterKind::Warm | ColorFilterKind::None => 0,
                    },
                );
                if s.color_filter.kind == ColorFilterKind::Warm {
                    a.leg_refused("warm color filter",
                        "Windows color filtering has no warm/blue-light type; Night Light is a Display setting");
                }
            }
            a.leg_refused(
                "taskbar position and auto-hide",
                "stored in the binary StuckRects3 value; not rewriting an undocumented binary blob",
            );
            a.leg_refused("lock-screen clock/notifications",
                "Windows lock-screen content has no documented stock command; Crabby lock screen applies its own");
        }
        OsKind::MacOs => {
            a.defaults_bool(
                runner,
                "reduce transparency",
                "com.apple.universalaccess",
                "reduceTransparency",
                !fx.transparency,
            );
            a.defaults_bool(
                runner,
                "reduce motion",
                "com.apple.universalaccess",
                "reduceMotion",
                fx.reduce_motion || !fx.animations,
            );
            a.defaults_bool(
                runner,
                "dock auto-hide",
                "com.apple.dock",
                "autohide",
                s.taskbar.auto_hide,
            );
            a.defaults(
                runner,
                "dock position",
                "com.apple.dock",
                "orientation",
                "-string",
                match s.taskbar.position {
                    TaskbarPosition::Bottom => "bottom",
                    TaskbarPosition::Left => "left",
                    TaskbarPosition::Right => "right",
                    TaskbarPosition::Top => "bottom",
                },
            );
            if s.taskbar.position == TaskbarPosition::Top {
                a.leg_refused(
                    "dock at top",
                    "macOS Dock cannot sit at the top; bottom applied instead",
                );
            }
            a.defaults_bool(
                runner,
                "recent apps in Dock",
                "com.apple.dock",
                "show-recents",
                s.start.show_recent_apps,
            );
            a.leg_refused(
                "color filter",
                "macOS color filters have no stock defaults writer; Crabby compositor applies it",
            );
            a.leg_refused(
                "lock-screen clock/notifications",
                "no stock macOS command; Crabby lock screen applies its own",
            );
        }
        OsKind::Other => {
            a.leg_refused(
                "personalization extras",
                "no host personalization backend known for this OS",
            );
        }
    }
    if os != OsKind::Other {
        a.leg_refused("opacity and blur percentages",
            "host transparency is a boolean everywhere; exact chrome opacity/blur is Crabby-shell rendering");
        a.leg_refused(
            "start layout/icon and taskbar thickness/pins",
            "Crabby-shell surfaces with no host equivalent",
        );
        if !s.app_overrides.is_empty() {
            a.leg_refused(
                "per-app theme overrides",
                "no host per-app theme setting; Crabby shell applies overrides to its own windows",
            );
        }
    }
    a.finish("Personalization extras")
}

#[cfg(test)]
mod host_round2_tests {
    use super::*;
    use crate::settings_backends::{CommandOutput, HostStatus, MockRunner};

    #[test]
    fn linux_extras_gsettings_and_windows_registry() {
        let s = PersonalizationSettings::default();
        let probe = apply_personalization_extras_host_with(&MockRunner::new(), OsKind::Linux, &s);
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
        let out = apply_personalization_extras_host_with(&mock, OsKind::Linux, &s);
        assert!(out.applied_legs >= 6, "{}", out.message);
        assert!(out.message.contains("taskbar position"), "{}", out.message);

        let mut s = PersonalizationSettings::default();
        s.color_filter.kind = ColorFilterKind::Deuteranopia;
        let out = apply_personalization_extras_host_with(&MockRunner::new(), OsKind::Windows, &s);
        assert!(out.attempted.iter().all(|a| a[0] == "reg"));
        assert!(out
            .attempted
            .iter()
            .any(|a| a.contains(&"FilterType".to_string())));
        assert!(out.message.contains("StuckRects3"), "{}", out.message);
    }

    #[test]
    fn mac_and_other_extras_honesty() {
        let mut s = PersonalizationSettings::default();
        s.taskbar.position = TaskbarPosition::Top;
        let out = apply_personalization_extras_host_with(&MockRunner::new(), OsKind::MacOs, &s);
        assert!(out.attempted.iter().all(|a| a[0] == "defaults"));
        assert!(out.message.contains("dock at top"), "{}", out.message);
        let out = apply_personalization_extras_host_with(&MockRunner::new(), OsKind::Other, &s);
        assert_eq!(out.status, HostStatus::Refused);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env_stub(preference: Option<SystemPreference>) -> EnvironmentSnapshot {
        EnvironmentSnapshot {
            os: OsKind::Linux,
            desktop: Some("GNOME".into()),
            session_type: Some("wayland".into()),
            system_preference: preference,
            preference_source: "test stub".into(),
            gtk_theme: None,
            cursor_theme_env: None,
            cursor_size_env: None,
        }
    }

    #[test]
    fn defaults_are_valid_and_match_existing_shell() {
        let s = PersonalizationSettings::default();
        assert!(s.validate().is_empty(), "{:?}", s.validate());
        // Existing settings.rs defaults: glass / orange / deep-sea.
        assert_eq!(s.theme, ThemeMode::Glass);
        assert_eq!(s.accent, Accent::Preset(AccentPreset::Orange));
        assert_eq!(
            s.wallpaper.source,
            WallpaperSource::Builtin("deep-sea".into())
        );
        assert_eq!(AccentPreset::Orange.color(), Rgb::new(0xf0, 0x64, 0x23));
        assert_eq!(AccentPreset::Blue.color(), Rgb::new(0x2f, 0x7d, 0xf6));
    }

    #[test]
    fn hex_parsing_is_strict() {
        assert_eq!(Rgb::parse_hex("#f06423"), Some(Rgb::new(0xf0, 0x64, 0x23)));
        assert_eq!(Rgb::parse_hex("F06423"), Some(Rgb::new(0xf0, 0x64, 0x23)));
        assert_eq!(Rgb::parse_hex("#abc"), Some(Rgb::new(0xaa, 0xbb, 0xcc)));
        for bad in [
            "",
            "#abcd",
            "#aabbccdd",
            "orange",
            "rgb(1,2,3)",
            "#gggggg",
            "#12",
        ] {
            assert_eq!(Rgb::parse_hex(bad), None, "{bad}");
        }
        assert_eq!(Rgb::new(0xf0, 0x64, 0x23).to_hex(), "#f06423");
    }

    #[test]
    fn wcag_contrast_maths() {
        assert!((Rgb::BLACK.contrast_ratio(Rgb::WHITE) - 21.0).abs() < 0.01);
        assert!((Rgb::WHITE.contrast_ratio(Rgb::WHITE) - 1.0).abs() < 0.001);
        // Symmetry.
        let a = Rgb::new(0x2f, 0x7d, 0xf6);
        assert!((a.contrast_ratio(Rgb::WHITE) - Rgb::WHITE.contrast_ratio(a)).abs() < 0.001);
        assert_eq!(
            contrast_rating(Rgb::BLACK, Rgb::WHITE, TextUsage::Normal),
            Some(WcagLevel::Aaa)
        );
        assert_eq!(
            contrast_rating(Rgb::new(0x77, 0x77, 0x77), Rgb::WHITE, TextUsage::Normal),
            None
        );
        // Best label colour always clears AA on any fill.
        for preset in AccentPreset::ALL {
            let c = preset.color();
            assert!(c.contrast_ratio(c.best_text_on()) >= 4.5, "{preset:?}");
        }
        for v in [0u8, 64, 128, 192, 255] {
            let grey = Rgb::new(v, v, v);
            assert!(grey.contrast_ratio(grey.best_text_on()) >= 4.5, "grey {v}");
        }
    }

    #[test]
    fn accent_contrast_against_each_theme() {
        // Crab orange is visible on glass/dark, weaker on light.
        let glass = accent_contrast(AccentPreset::Orange.color(), ResolvedTheme::Glass);
        assert!(glass.passes_non_text, "{glass:?}");
        assert!(glass.passes_label_aa);
        let light = accent_contrast(AccentPreset::Yellow.color(), ResolvedTheme::Light);
        assert!(
            !light.passes_non_text,
            "yellow on light must warn: {light:?}"
        );
        // Palette text itself is AA on its own background everywhere:
        // this is the contract the Settings-panel fix must preserve.
        for theme in [
            ResolvedTheme::Light,
            ResolvedTheme::Dark,
            ResolvedTheme::Glass,
        ] {
            let p = effective_palette(theme, AccentPreset::Orange.color());
            assert!(
                p.text.contrast_ratio(p.background) >= 4.5,
                "{theme:?} text on background"
            );
            assert!(
                p.text_muted.contrast_ratio(p.surface) >= 4.5,
                "{theme:?} muted on surface"
            );
        }
    }

    #[test]
    fn theme_resolution_and_system_fallback() {
        assert_eq!(ThemeMode::Light.resolve(None), ResolvedTheme::Light);
        assert_eq!(
            ThemeMode::System.resolve(Some(SystemPreference::Dark)),
            ResolvedTheme::Dark
        );
        assert_eq!(
            ThemeMode::System.resolve(Some(SystemPreference::Light)),
            ResolvedTheme::Light
        );
        // Unknown system preference falls back to Glass, documented.
        assert_eq!(ThemeMode::System.resolve(None), ResolvedTheme::Glass);
        assert_eq!(ThemeMode::parse("auto"), Some(ThemeMode::System));
        assert_eq!(ThemeMode::parse("neon"), None);
    }

    #[test]
    fn wallpaper_path_validation() {
        let check = |path: &str| {
            let mut errors = Vec::new();
            validate_image_path(&mut errors, "f", path, false);
            errors
        };
        assert!(check("/home/u/Pictures/wall.png").is_empty());
        assert!(check("~/Pictures/wall.JPG").is_empty());
        assert!(check("C:\\Users\\u\\wall.webp").is_empty());
        assert_eq!(check("Pictures/wall.png")[0].code, "relative_path");
        assert_eq!(check("/home/u/../etc/wall.png")[0].code, "parent_traversal");
        assert_eq!(
            check("https://example.com/wall.png")[0].code,
            "url_not_allowed"
        );
        assert_eq!(check("/home/u/wall.exe")[0].code, "bad_extension");
        assert_eq!(check("")[0].code, "empty_path");
        assert_eq!(check("/home/u/wa\u{7}ll.png")[0].code, "control_characters");
        // Icons additionally allow svg/ico, wallpaper does not.
        let mut errors = Vec::new();
        validate_image_path(&mut errors, "f", "/home/u/crab.svg", true);
        assert!(errors.is_empty());
        assert_eq!(check("/home/u/crab.svg")[0].code, "bad_extension");
        // Folder validation: no extension demanded, traversal refused.
        let mut errors = Vec::new();
        validate_folder_path(&mut errors, "f", "~/Pictures/Wallpapers");
        assert!(errors.is_empty(), "{errors:?}");
        let mut errors = Vec::new();
        validate_folder_path(&mut errors, "f", "/home/u/../etc");
        assert_eq!(errors[0].code, "parent_traversal");
    }

    #[test]
    fn wallpaper_geometry() {
        // Fill: 800x600 into 1920x1080 crops vertically.
        let (x, y, w, h) = wallpaper_dest_rect(WallpaperFit::Fill, 800, 600, 1920, 1080);
        assert_eq!((x, w), (0, 1920));
        assert!(h > 1080 && y < 0);
        // Fit: letterboxed, fully visible.
        let (x, y, w, h) = wallpaper_dest_rect(WallpaperFit::Fit, 800, 600, 1920, 1080);
        assert_eq!((y, h), (0, 1080));
        assert!(w < 1920 && x > 0);
        assert_eq!(
            wallpaper_dest_rect(WallpaperFit::Stretch, 800, 600, 1920, 1080),
            (0, 0, 1920, 1080)
        );
        assert_eq!(
            wallpaper_dest_rect(WallpaperFit::Center, 800, 600, 1920, 1080),
            (560, 240, 800, 600)
        );
        assert_eq!(
            wallpaper_dest_rect(WallpaperFit::Tile, 800, 600, 1920, 1080),
            (0, 0, 800, 600)
        );
        assert_eq!(
            wallpaper_dest_rect(WallpaperFit::Fill, 0, 600, 1920, 1080),
            (0, 0, 0, 0)
        );
    }

    #[test]
    fn slideshow_index_sequential_and_shuffle() {
        let mut w = WallpaperSettings {
            slideshow_interval_secs: 60,
            ..Default::default()
        };
        assert_eq!(w.slide_index(0, 0, 1), None);
        assert_eq!(w.slide_index(3, 0, 1), Some(0));
        assert_eq!(w.slide_index(3, 61, 1), Some(1));
        assert_eq!(w.slide_index(3, 180, 1), Some(0));
        w.slideshow_shuffle = true;
        // Deterministic for a seed, in range, no immediate repeats.
        let mut previous = None;
        for step in 0..20u64 {
            let idx = w.slide_index(5, step * 60, 42).unwrap();
            assert!(idx < 5);
            assert_eq!(idx, w.slide_index(5, step * 60, 42).unwrap());
            assert_ne!(Some(idx), previous);
            previous = Some(idx);
        }
    }

    #[test]
    fn validation_collects_every_problem() {
        let mut s = PersonalizationSettings::default();
        s.wallpaper.source = WallpaperSource::Picture("relative.bmp.exe".into());
        s.wallpaper.slideshow_interval_secs = 5;
        s.font.size_pt_x10 = 500;
        s.cursor.size_px = 8;
        s.effects.opacity_pct = 10;
        s.taskbar.pins = vec![
            PinnedApp {
                app_id: "bad id!".into(),
                label: "X".into(),
            },
            PinnedApp {
                app_id: "org.example.App".into(),
                label: "A".into(),
            },
            PinnedApp {
                app_id: "org.example.App".into(),
                label: "A2".into(),
            },
        ];
        s.app_overrides = vec![AppThemeOverride {
            app_id: "org.example.App".into(),
            theme: None,
            accent: None,
        }];
        let errors = s.validate();
        let codes: Vec<&str> = errors.iter().map(|e| e.code).collect();
        for expected in [
            "relative_path",
            "bad_extension",
            "out_of_range",
            "invalid_app_id",
            "duplicate_pin",
            "empty_override",
        ] {
            assert!(codes.contains(&expected), "missing {expected} in {codes:?}");
        }
        assert!(errors.len() >= 8, "{errors:?}");
    }

    #[test]
    fn warnings_are_not_errors() {
        let mut s = PersonalizationSettings::default();
        s.theme = ThemeMode::Light;
        s.accent = Accent::Preset(AccentPreset::Yellow);
        s.effects.reduce_motion = true; // animations still on
        s.effects.transparency = false; // blur still on
        s.color_filter = ColorFilterSettings {
            kind: ColorFilterKind::Grayscale,
            intensity_pct: 0,
        };
        assert!(s.validate().is_empty());
        let codes: Vec<&str> = s.warnings(None).iter().map(|w| w.code).collect();
        for expected in [
            "low_accent_contrast",
            "motion_conflict",
            "blur_without_transparency",
            "filter_at_zero_intensity",
        ] {
            assert!(codes.contains(&expected), "missing {expected} in {codes:?}");
        }
        // Reduce-motion wins; transparency off means opaque.
        assert!(!s.effects.effective_animations());
        assert_eq!(s.effects.effective_opacity_pct(), 100);
    }

    #[test]
    fn pins_and_overrides_behaviour() {
        let mut s = PersonalizationSettings::default();
        assert!(s.taskbar.pin("org.example.Files", "Files"));
        assert!(s.taskbar.pin("org.example.Terminal", "Terminal"));
        // Re-pin updates label, keeps position.
        assert!(s.taskbar.pin("org.example.Files", "CrabbyFiles"));
        assert_eq!(s.taskbar.pins.len(), 2);
        assert_eq!(s.taskbar.pins[0].label, "CrabbyFiles");
        assert!(s.taskbar.move_pin("org.example.Terminal", 0));
        assert_eq!(s.taskbar.pins[0].app_id, "org.example.Terminal");
        assert!(!s.taskbar.move_pin("org.example.Missing", 0));
        assert!(s.taskbar.unpin("org.example.Files"));
        assert!(!s.taskbar.unpin("org.example.Files"));

        assert!(s.set_app_override("org.example.Terminal", Some(ThemeMode::Dark), None));
        let (theme, accent) = s.effective_for_app("org.example.Terminal");
        assert_eq!(theme, ThemeMode::Dark);
        assert_eq!(accent, s.accent); // inherits
        let (theme, _) = s.effective_for_app("org.example.Other");
        assert_eq!(theme, ThemeMode::Glass);
        // Clearing both fields removes the override.
        assert!(s.set_app_override("org.example.Terminal", None, None));
        assert!(s.app_overrides.is_empty());
        assert!(s.validate().is_empty());
    }

    #[test]
    fn color_filter_reference_maths() {
        let grey = ColorFilterSettings {
            kind: ColorFilterKind::Grayscale,
            intensity_pct: 100,
        };
        let out = grey.apply_to(Rgb::new(255, 0, 0));
        assert_eq!(out.r, out.g);
        assert_eq!(out.g, out.b);
        let inverted = ColorFilterSettings {
            kind: ColorFilterKind::Inverted,
            intensity_pct: 100,
        };
        assert_eq!(inverted.apply_to(Rgb::BLACK), Rgb::WHITE);
        let half = ColorFilterSettings {
            kind: ColorFilterKind::Inverted,
            intensity_pct: 50,
        };
        assert_eq!(half.apply_to(Rgb::BLACK), Rgb::new(128, 128, 128));
        let off = ColorFilterSettings::default();
        assert_eq!(off.apply_to(Rgb::new(1, 2, 3)), Rgb::new(1, 2, 3));
        let warm = ColorFilterSettings {
            kind: ColorFilterKind::Warm,
            intensity_pct: 100,
        };
        let warmed = warm.apply_to(Rgb::WHITE);
        assert_eq!(warmed.r, 255);
        assert!(warmed.b < warmed.g && warmed.g < 255);
    }

    #[test]
    fn cursor_and_font_helpers() {
        let cursor = CursorSettings {
            size_px: 30,
            ..Default::default()
        };
        assert_eq!(cursor.snapped_size_px(), 32);
        let font = FontSettings {
            size_pt_x10: 110,
            text_scale_pct: 130,
            ..Default::default()
        };
        assert!((font.effective_size_pt() - 14.3).abs() < 0.01);
    }

    #[test]
    fn environment_parsers() {
        assert_eq!(
            parse_gtk_prefer_dark("[Settings]\ngtk-application-prefer-dark-theme=true\n"),
            Some(SystemPreference::Dark)
        );
        assert_eq!(
            parse_gtk_prefer_dark("# gtk-application-prefer-dark-theme=true\ngtk-theme-name=X\n"),
            None
        );
        assert_eq!(
            parse_kde_color_scheme("[General]\nColorScheme=BreezeDark\n"),
            Some(SystemPreference::Dark)
        );
        assert_eq!(
            parse_kde_color_scheme("ColorScheme=BreezeLight\n"),
            Some(SystemPreference::Light)
        );
        assert_eq!(parse_colorfgbg("15;0"), Some(SystemPreference::Dark));
        assert_eq!(parse_colorfgbg("0;15"), Some(SystemPreference::Light));
        assert_eq!(parse_colorfgbg("nonsense"), None);
        // Real detection never panics and labels its source.
        let env = detect_environment();
        assert!(!env.preference_source.is_empty());
    }

    #[test]
    fn apply_plans_are_honest_stubs() {
        for os in [OsKind::Linux, OsKind::Windows, OsKind::MacOs, OsKind::Other] {
            let plan = wallpaper_apply_plan(
                os,
                Some("GNOME"),
                &WallpaperSource::Picture("/home/u/w.png".into()),
            );
            assert!(!plan.applied, "{os:?} must not claim applied");
            assert!(
                plan.status_line.contains("not applied"),
                "{os:?}: {}",
                plan.status_line
            );
            assert!(!plan.mechanism.is_empty());
        }
        let gnome = wallpaper_apply_plan(OsKind::Linux, Some("GNOME"), &WallpaperSource::default());
        assert!(gnome.mechanism.contains("gsettings"));
        let sway = wallpaper_apply_plan(OsKind::Linux, Some("sway"), &WallpaperSource::default());
        assert!(sway.mechanism.contains("layer-shell"));
        let cursor = cursor_apply_plan(OsKind::Linux, &CursorSettings::default());
        assert!(!cursor.applied && cursor.mechanism.contains("XCURSOR_THEME"));
    }

    #[test]
    fn key_values_round_trip() {
        let mut s = PersonalizationSettings::default();
        s.theme = ThemeMode::System;
        s.accent = Accent::Custom(Rgb::new(0x12, 0x34, 0x56));
        s.wallpaper.source = WallpaperSource::Slideshow {
            folder: "~/Pictures/Walls".into(),
        };
        s.start.style = StartMenuStyle::Windows;
        s.start.icon = StartIcon::Custom("~/icons/crab.png".into());
        s.taskbar.position = TaskbarPosition::Left;
        s.taskbar.pin("org.example.Files", "Files");
        s.set_app_override(
            "org.example.Terminal",
            Some(ThemeMode::Dark),
            Some(Accent::Preset(AccentPreset::Teal)),
        );
        let pairs = s.to_key_values();
        let back =
            PersonalizationSettings::from_key_values(pairs.iter().map(|(k, v)| (*k, v.as_str())));
        assert_eq!(back, s);
        // Existing settings.rs spellings survive untouched.
        let legacy = PersonalizationSettings::from_key_values([
            ("personalization.theme", "dark"),
            ("personalization.accent", "blue"),
            ("personalization.wallpaper", "sunset"),
            ("personalization.theme", "neon"), // later junk: parse fails, keeps dark? no:
        ]);
        // from_key_values applies in order; unparsable values are skipped.
        assert_eq!(legacy.theme, ThemeMode::Dark);
        assert_eq!(legacy.accent, Accent::Preset(AccentPreset::Blue));
        assert_eq!(
            legacy.wallpaper.source,
            WallpaperSource::Builtin("sunset".into())
        );
    }

    #[test]
    fn theme_json_round_trip() {
        let mut s = PersonalizationSettings::default();
        s.theme = ThemeMode::Light;
        s.accent = Accent::Custom(Rgb::new(0x0e, 0xa5, 0xa4));
        s.wallpaper.source = WallpaperSource::Picture("~/Pictures/\"quoted\" wall.png".into());
        s.start.style = StartMenuStyle::Linux;
        s.start.icon = StartIcon::Crab;
        s.taskbar.alignment = TaskbarAlignment::Center;
        s.taskbar.pin("org.example.Files", "Files \\ Crabby");
        s.font.family = "Noto Sans".into();
        s.lock_screen.background = LockBackground::SolidColor(Rgb::new(0x10, 0x10, 0x18));
        s.color_filter = ColorFilterSettings {
            kind: ColorFilterKind::Deuteranopia,
            intensity_pct: 80,
        };
        s.set_app_override("org.example.Terminal", Some(ThemeMode::Dark), None);
        assert!(s.validate().is_empty(), "{:?}", s.validate());
        let json = export_theme_json(&s);
        let back = import_theme_json(&json).expect("round trip");
        assert_eq!(back, s);
        // Defaults round-trip too.
        let d = PersonalizationSettings::default();
        assert_eq!(import_theme_json(&export_theme_json(&d)).unwrap(), d);
    }

    #[test]
    fn theme_json_import_rejects_bad_files_wholesale() {
        assert!(import_theme_json("not json").is_err());
        assert!(import_theme_json("[1,2]").is_err());
        assert!(import_theme_json("{\"schema\": 99}").is_err());
        assert!(import_theme_json("{\"theme\": \"neon\"}").is_err());
        assert!(import_theme_json("{\"accent\": \"#zzzzzz\"}").is_err());
        assert!(import_theme_json(
            "{\"wallpaper\": {\"kind\": \"picture\", \"path\": \"https://x/y.png\"}}"
        )
        .is_err());
        assert!(import_theme_json("{\"font\": {\"size_pt_x10\": 9999}}").is_err());
        // Unknown fields ignored; missing fields default.
        let s = import_theme_json(
            "{\"schema\": 1, \"future_field\": {\"x\": [1,2,3]}, \"theme\": \"dark\"}",
        )
        .unwrap();
        assert_eq!(s.theme, ThemeMode::Dark);
        assert_eq!(s.accent, Accent::default());
        // Depth + size caps.
        let deep = format!("{{\"a\": {}1{}}}", "[".repeat(64), "]".repeat(64));
        assert!(import_theme_json(&deep).is_err());
        let big = format!("{{\"theme\": \"{}\"}}", "x".repeat(MAX_JSON_BYTES));
        assert!(import_theme_json(&big).is_err());
        // Long unknown-field string just under the cap parses
        // (linear decode; was quadratic per char).
        let long = format!("{{\"future\": \"{}\"}}", "a".repeat(200 * 1024));
        assert!(import_theme_json(&long).is_ok());
        // Unicode escapes incl. surrogate pairs.
        let s =
            import_theme_json("{\"font\": {\"family\": \"Noto \\u00e9 \\ud83e\\udd80\"}}").unwrap();
        assert_eq!(s.font.family, "Noto é 🦀");
    }

    #[test]
    fn rows_cover_the_page_and_stay_honest() {
        let s = PersonalizationSettings::default();
        let page = rows(&s, &env_stub(Some(SystemPreference::Dark)));
        assert!(page.len() >= 20, "only {} rows", page.len());
        let ids: Vec<&str> = page.iter().map(|r| r.id).collect();
        for expected in [
            "personalization.theme",
            "personalization.accent",
            "personalization.wallpaper",
            "personalization.start.style",
            "personalization.taskbar.position",
            "personalization.font.family",
            "personalization.cursor",
            "personalization.lock_screen.background",
            "personalization.color_filter.kind",
            "personalization.effects.transparency",
            "personalization.effects.reduce_motion",
            "personalization.app_overrides",
            "personalization.environment",
        ] {
            assert!(ids.contains(&expected), "missing row {expected}");
        }
        // No row claims a backend applied something it did not.
        for row in &page {
            assert!(
                !row.desc.to_ascii_lowercase().contains("applied now"),
                "row {} overclaims: {}",
                row.id,
                row.desc
            );
        }
        let theme_row = &page[0];
        assert!(theme_row.desc.contains("Settings panel theming pending"));
        // System theme row reports the detected preference + source.
        let mut sys = PersonalizationSettings::default();
        sys.theme = ThemeMode::System;
        let page = rows(&sys, &env_stub(Some(SystemPreference::Dark)));
        assert!(page[0].desc.contains("Following the system"));
        let page = rows(&sys, &env_stub(None));
        assert!(page[0].desc.contains("falling back to Glass"));
    }

    #[test]
    fn agent_get_set_reset_undo_with_permissions_and_audit() {
        let mut store = PersonalizationStore::default();
        let read = [AgentPermission::ReadPersonalization];
        let appearance = [AgentPermission::ModifyAppearance];

        // Get requires Read, and is audited.
        assert_eq!(
            store.agent_get("theme", &appearance, "agent", 1),
            Err(AgentError::PermissionDenied(
                AgentPermission::ReadPersonalization
            ))
        );
        assert_eq!(
            store.agent_get("theme", &read, "agent", 2).unwrap(),
            "glass"
        );
        assert!(matches!(
            store.agent_get("nope", &read, "agent", 3),
            Err(AgentError::UnknownKey(_))
        ));
        for key in AGENT_GET_KEYS {
            assert!(store.agent_get(key, &read, "agent", 4).is_ok(), "key {key}");
        }

        // Set without permission: denied, audited, nothing changes.
        let before = store.settings.clone();
        let action = PersonalizationAction::SetTheme {
            theme: ThemeMode::Light,
        };
        assert_eq!(
            store.apply_agent(&action, &read, "agent", 5),
            Err(AgentError::PermissionDenied(
                AgentPermission::ModifyAppearance
            ))
        );
        assert_eq!(store.settings, before);
        assert_eq!(store.audit.last().unwrap().outcome, AuditOutcome::Rejected);

        // Set with permission commits + arms undo.
        let entry = store.apply_agent(&action, &appearance, "agent", 6).unwrap();
        assert_eq!(entry.outcome, AuditOutcome::ModelOnly);
        assert_eq!(store.settings.theme, ThemeMode::Light);
        assert!(store.can_undo());

        // Undo needs the original permission.
        assert!(store.undo_last(&read, "agent", 7).is_err());
        assert_eq!(store.settings.theme, ThemeMode::Light);
        let entry = store.undo_last(&appearance, "agent", 8).unwrap();
        assert_eq!(entry.outcome, AuditOutcome::Undone);
        assert_eq!(store.settings.theme, ThemeMode::Glass);
        // Single-step: second undo has nothing to do.
        assert_eq!(
            store.undo_last(&appearance, "agent", 9),
            Err(AgentError::NothingToUndo)
        );

        // Reset needs its own permission; section reset is surgical.
        store
            .apply_agent(
                &PersonalizationAction::SetAccentPreset {
                    preset: AccentPreset::Pink,
                },
                &appearance,
                "agent",
                10,
            )
            .unwrap();
        store.settings.taskbar.pin("org.example.Files", "Files");
        let reset = PersonalizationAction::ResetSection {
            section: Section::ThemeAndAccent,
        };
        assert!(reset.requires_confirmation());
        assert!(store.apply_agent(&reset, &appearance, "agent", 11).is_err());
        store
            .apply_agent(
                &reset,
                &[AgentPermission::ResetPersonalization],
                "agent",
                12,
            )
            .unwrap();
        assert_eq!(store.settings.accent, Accent::default());
        assert_eq!(
            store.settings.taskbar.pins.len(),
            1,
            "pins survive a theme reset"
        );
        // Audit log lines are single-line and carry actor/outcome.
        assert!(store.audit.iter().all(|e| !e.to_log_line().contains('\n')));
    }

    #[test]
    fn agent_validation_and_import_paths() {
        let mut store = PersonalizationStore::default();
        let wallpaper = [AgentPermission::ModifyWallpaper];
        // URL wallpaper refused; model untouched.
        let before = store.settings.clone();
        let err = store
            .apply_agent(
                &PersonalizationAction::SetWallpaperPicture {
                    path: "https://example.com/w.png".into(),
                    fit: None,
                },
                &wallpaper,
                "agent",
                1,
            )
            .unwrap_err();
        assert!(matches!(err, AgentError::Validation(_)));
        assert_eq!(store.settings, before);
        // Bad hex refused.
        assert!(store
            .apply_agent(
                &PersonalizationAction::SetAccentCustom {
                    hex: "red-ish".into()
                },
                &[AgentPermission::ModifyAppearance],
                "agent",
                2,
            )
            .is_err());
        // Import needs ImportTheme, not ModifyAppearance.
        let json = export_theme_json(&PersonalizationSettings {
            theme: ThemeMode::Dark,
            ..Default::default()
        });
        let import = PersonalizationAction::ImportThemeJson { json };
        assert!(import.requires_confirmation());
        assert!(store
            .apply_agent(&import, &[AgentPermission::ModifyAppearance], "agent", 3)
            .is_err());
        store
            .apply_agent(&import, &[AgentPermission::ImportTheme], "agent", 4)
            .unwrap();
        assert_eq!(store.settings.theme, ThemeMode::Dark);
        // Export needs Read.
        assert!(store.agent_export(&wallpaper, "agent", 5).is_err());
        assert!(store
            .agent_export(&[AgentPermission::ReadPersonalization], "agent", 6)
            .unwrap()
            .contains("\"crabby-personalization-theme\""));
        // Unpin of a non-pin is a clean NotApplied, not a panic.
        assert!(matches!(
            store.apply_agent(
                &PersonalizationAction::UnpinApp {
                    app_id: "org.example.Nope".into()
                },
                &[AgentPermission::ModifyLayout],
                "agent",
                7,
            ),
            Err(AgentError::NotApplied(_))
        ));
    }

    #[test]
    fn section_reset_all_restores_defaults() {
        let mut s = PersonalizationSettings::default();
        s.theme = ThemeMode::Light;
        s.taskbar.pin("org.example.Files", "Files");
        s.set_app_override("org.example.Files", Some(ThemeMode::Dark), None);
        s.reset_section(Section::All);
        assert_eq!(s, PersonalizationSettings::default());
        assert_eq!(Section::parse("layout"), Some(Section::StartAndTaskbar));
    }
}

#[cfg(test)]
mod exec_tests {
    use super::*;
    use crate::settings_backends::{CommandOutput, MockRunner};

    #[test]
    fn file_uri_encodes_and_accent_maps() {
        assert_eq!(
            file_uri("/home/a/My Pic #1.png"),
            "file:///home/a/My%20Pic%20%231.png"
        );
        assert_eq!(gnome_accent_name(Rgb::new(0x2f, 0x7d, 0xf6)), "blue");
        assert_eq!(gnome_accent_name(Rgb::new(0xf0, 0x64, 0x23)), "orange");
        assert_eq!(macos_accent_code(Rgb::new(0x00, 0x7a, 0xff)), 4);
        assert_eq!(
            windows_accent_dword(Rgb::new(0x11, 0x22, 0x33)),
            0xFF33_2211
        );
    }

    #[test]
    fn theme_gnome_read_back_and_mismatch() {
        let runner = MockRunner::new()
            .on(
                &[
                    "gsettings",
                    "set",
                    "org.gnome.desktop.interface",
                    "color-scheme",
                    "prefer-dark",
                ],
                CommandOutput::ok(""),
            )
            .on(
                &[
                    "gsettings",
                    "get",
                    "org.gnome.desktop.interface",
                    "color-scheme",
                ],
                CommandOutput::ok("'prefer-dark'\n"),
            );
        let out = apply_theme_with(&runner, OsKind::Linux, ThemeMode::Dark);
        assert!(out.applied(), "{}", out.message);
        // Glass maps to host dark and says so.
        let out = apply_theme_with(&runner, OsKind::Linux, ThemeMode::Glass);
        assert!(out.applied() && out.message.contains("Glass is Crabby chrome"));
        // System never touches the host.
        let out = apply_theme_with(&MockRunner::new(), OsKind::Linux, ThemeMode::System);
        assert!(out.applied() && out.attempted.is_empty());
        // Read-back mismatch is Failed, not applied.
        let bad = MockRunner::new()
            .on(
                &[
                    "gsettings",
                    "set",
                    "org.gnome.desktop.interface",
                    "color-scheme",
                    "prefer-light",
                ],
                CommandOutput::ok(""),
            )
            .on(
                &[
                    "gsettings",
                    "get",
                    "org.gnome.desktop.interface",
                    "color-scheme",
                ],
                CommandOutput::ok("'prefer-dark'\n"),
            );
        assert_eq!(
            apply_theme_with(&bad, OsKind::Linux, ThemeMode::Light).status,
            ExecStatus::Failed
        );
        // No backend at all: Unavailable.
        assert_eq!(
            apply_theme_with(&MockRunner::new(), OsKind::Linux, ThemeMode::Dark).status,
            ExecStatus::Unavailable
        );
    }

    #[test]
    fn theme_windows_macos_argv() {
        let runner = MockRunner::new()
            .on(
                &[
                    "reg",
                    "add",
                    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",
                    "/v",
                    "AppsUseLightTheme",
                    "/t",
                    "REG_DWORD",
                    "/d",
                    "0",
                    "/f",
                ],
                CommandOutput::ok(""),
            )
            .on(
                &[
                    "reg",
                    "add",
                    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",
                    "/v",
                    "SystemUsesLightTheme",
                    "/t",
                    "REG_DWORD",
                    "/d",
                    "0",
                    "/f",
                ],
                CommandOutput::ok(""),
            );
        assert!(apply_theme_with(&runner, OsKind::Windows, ThemeMode::Dark).applied());
        let mac = MockRunner::new().on(
            &[
                "defaults",
                "write",
                "-g",
                "AppleInterfaceStyle",
                "-string",
                "Dark",
            ],
            CommandOutput::ok(""),
        );
        assert!(apply_theme_with(&mac, OsKind::MacOs, ThemeMode::Dark).applied());
        assert_eq!(
            apply_theme_with(&MockRunner::new(), OsKind::Other, ThemeMode::Dark).status,
            ExecStatus::Refused
        );
    }

    #[test]
    fn wallpaper_picture_gnome_and_refusals() {
        let dir = std::env::temp_dir().join(format!("crabby-pers-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let img = dir.join("wall pic.png");
        std::fs::write(&img, b"png").unwrap();
        let path = img.to_string_lossy().into_owned();
        let uri = file_uri(&path);
        let runner = MockRunner::new()
            .on(
                &[
                    "gsettings",
                    "set",
                    "org.gnome.desktop.background",
                    "picture-uri",
                    &uri,
                ],
                CommandOutput::ok(""),
            )
            .on(
                &[
                    "gsettings",
                    "set",
                    "org.gnome.desktop.background",
                    "picture-uri-dark",
                    &uri,
                ],
                CommandOutput::ok(""),
            )
            .on(
                &[
                    "gsettings",
                    "set",
                    "org.gnome.desktop.background",
                    "picture-options",
                    "zoom",
                ],
                CommandOutput::ok(""),
            )
            .on(
                &[
                    "gsettings",
                    "get",
                    "org.gnome.desktop.background",
                    "picture-uri",
                ],
                CommandOutput::ok(format!("'{uri}'\n")),
            );
        let mut wp = WallpaperSettings::default();
        wp.source = WallpaperSource::Picture(path.clone());
        let out = apply_wallpaper_with(&runner, OsKind::Linux, Some("GNOME"), &wp);
        assert!(out.applied(), "{}", out.message);
        // Missing file / unsafe path never reach a tool.
        wp.source = WallpaperSource::Picture("/nope/missing.png".into());
        assert_eq!(
            apply_wallpaper_with(&MockRunner::new(), OsKind::Linux, None, &wp).status,
            ExecStatus::Unavailable
        );
        wp.source = WallpaperSource::Picture("relative.png".into());
        assert_eq!(
            apply_wallpaper_with(&MockRunner::new(), OsKind::Linux, None, &wp).status,
            ExecStatus::Refused
        );
        // Built-in is Crabby-painted; solid goes to gsettings.
        wp.source = WallpaperSource::Builtin("deep-sea".into());
        let out = apply_wallpaper_with(&MockRunner::new(), OsKind::Linux, None, &wp);
        assert!(out.applied() && out.attempted.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn accent_cursor_font_and_whole_apply() {
        let runner = MockRunner::new()
            .on(
                &[
                    "gsettings",
                    "set",
                    "org.gnome.desktop.interface",
                    "accent-color",
                    "orange",
                ],
                CommandOutput::ok(""),
            )
            .on(
                &[
                    "gsettings",
                    "get",
                    "org.gnome.desktop.interface",
                    "accent-color",
                ],
                CommandOutput::ok("'orange'\n"),
            )
            .on(
                &[
                    "gsettings",
                    "set",
                    "org.gnome.desktop.interface",
                    "cursor-theme",
                    "Adwaita",
                ],
                CommandOutput::ok(""),
            )
            .on(
                &[
                    "gsettings",
                    "set",
                    "org.gnome.desktop.interface",
                    "cursor-size",
                    "32",
                ],
                CommandOutput::ok(""),
            )
            .on(
                &[
                    "gsettings",
                    "set",
                    "org.gnome.desktop.interface",
                    "font-name",
                    "Inter 11",
                ],
                CommandOutput::ok(""),
            )
            .on(
                &[
                    "gsettings",
                    "set",
                    "org.gnome.desktop.interface",
                    "monospace-font-name",
                    "JetBrains Mono 11",
                ],
                CommandOutput::ok(""),
            )
            .on(
                &[
                    "gsettings",
                    "set",
                    "org.gnome.desktop.interface",
                    "text-scaling-factor",
                    "1",
                ],
                CommandOutput::ok(""),
            );
        assert!(apply_accent_with(&runner, OsKind::Linux, Accent::default()).applied());
        let mut cursor = CursorSettings::default();
        cursor.theme = "Adwaita".into();
        cursor.size_px = 32;
        assert!(apply_cursor_with(&runner, OsKind::Linux, &cursor).applied());
        assert!(apply_font_with(&runner, OsKind::Linux, &FontSettings::default()).applied());
        // Crafted names refuse before any argv.
        cursor.theme = "--help".into();
        assert_eq!(
            apply_cursor_with(&MockRunner::new(), OsKind::Linux, &cursor).status,
            ExecStatus::Refused
        );
        assert_eq!(
            apply_cursor_with(
                &MockRunner::new(),
                OsKind::MacOs,
                &CursorSettings::default()
            )
            .status,
            ExecStatus::Refused
        );
        // Whole-model apply reports partial honestly.
        let out = apply_personalization_with(
            &MockRunner::new(),
            OsKind::Linux,
            Some("GNOME"),
            &PersonalizationSettings::default(),
        );
        assert_eq!(out.status, ExecStatus::Failed);
        assert!(out.message.contains("1/5 applied"), "{}", out.message);
    }
}
#[cfg(test)]
mod proof13_tests {
    use super::*;

    #[test]
    fn proof13_wallpaper_unc_network_path_is_not_a_local_file() {
        for path in [
            "//evil.example/share/wall.png",
            r"\\evil.example\share\wall.png",
        ] {
            let mut errors = Vec::new();
            validate_image_path(&mut errors, "wallpaper", path, false);
            assert!(!errors.is_empty(), "UNC/network path accepted: {path}");
        }
    }
}

#[cfg(test)]
mod proof26_tests {
    use super::*;

    #[test]
    fn proof26_folder_validation_keeps_prior_errors_and_rejects_empty() {
        let mut errors = vec![ValidationError {
            field: "wallpaper",
            code: "bad_extension",
            message: "earlier field".into(),
        }];
        validate_folder_path(&mut errors, "slideshow_folder", "~/Pictures/Wallpapers");
        assert_eq!(
            errors.len(),
            1,
            "folder validation erased a pre-existing bad_extension error"
        );
        assert_eq!(errors[0].field, "wallpaper");
        for empty in ["", "~", "   "] {
            let mut errors = Vec::new();
            validate_folder_path(&mut errors, "slideshow_folder", empty);
            assert!(
                !errors.is_empty(),
                "empty folder {empty:?} validated as a slideshow source"
            );
        }
    }
    #[test]
    fn proof30_duplicate_lock_and_start_privacy_first_wins() {
        let s = PersonalizationSettings::from_key_values([
            ("personalization.lock_screen.show_notifications", "false"),
            ("personalization.lock_screen.show_notifications", "true"),
            ("personalization.start.show_recent_apps", "false"),
            ("personalization.start.show_recent_apps", "true"),
            ("personalization.start.show_recommended_files", "false"),
            ("personalization.start.show_recommended_files", "true"),
        ]);
        assert!(
            !s.lock_screen.show_notifications,
            "duplicate exposed notifications on lock screen"
        );
        assert!(!s.start.show_recent_apps, "duplicate exposed recent apps");
        assert!(
            !s.start.show_recommended_files,
            "duplicate exposed recommended files"
        );
    }

    #[test]
    fn proof30_duplicate_reduce_motion_first_wins() {
        let s = PersonalizationSettings::from_key_values([
            ("personalization.effects.reduce_motion", "true"),
            ("personalization.effects.reduce_motion", "false"),
            ("personalization.effects.animations", "false"),
            ("personalization.effects.animations", "true"),
        ]);
        assert!(s.effects.reduce_motion, "duplicate disabled reduce-motion");
        assert!(!s.effects.animations, "duplicate re-enabled animations");
    }

    #[test]
    fn proof30_duplicate_pin_identity_first_wins() {
        let s = PersonalizationSettings::from_key_values([(
            "personalization.taskbar.pins",
            "org.example.App=First;org.example.App=Second;org.example.Other=Other",
        )]);
        assert_eq!(
            s.taskbar.pins.len(),
            2,
            "duplicate pin identity kept: {:?}",
            s.taskbar.pins
        );
        assert_eq!(s.taskbar.pins[0].label, "First", "duplicate pin relabelled");
    }

    #[test]
    fn proof30_duplicate_app_override_identity_first_wins() {
        let s = PersonalizationSettings::from_key_values([(
            "personalization.app_overrides",
            "org.example.App:dark:;org.example.App:light:",
        )]);
        assert_eq!(
            s.app_overrides.len(),
            1,
            "duplicate override identity kept: {:?}",
            s.app_overrides
        );
        assert_eq!(s.app_overrides[0].theme, Some(ThemeMode::Dark));
    }
}

#[cfg(test)]
mod chief1111_tests {
    use super::*;

    #[test]
    fn chief1111_validate_duplicate_pins_and_overrides_past_cap() {
        let mut s = PersonalizationSettings::default();
        s.taskbar.pins = (0..5000)
            .map(|i| PinnedApp {
                app_id: format!("app{}", i % 10),
                label: "App".into(),
            })
            .collect();
        s.app_overrides = (0..5000)
            .map(|i| AppThemeOverride {
                app_id: format!("app{}", i % 10),
                theme: Some(ThemeMode::Dark),
                accent: None,
            })
            .collect();
        let errors = s.validate();
        // Bounded judgement: over-cap lists refuse from the cap
        // without scanning or reporting every forged duplicate.
        assert!(errors.len() <= MAX_VALIDATION_ERRORS);
        assert!(errors.iter().any(|e| e.code == "too_many_pins"));
        assert!(errors.iter().any(|e| e.code == "too_many_overrides"));
    }
}

#[cfg(test)]
mod personalization_bounded_tests {
    use super::*;

    #[test]
    fn settings_personalization_invisible_identity_config_audit_floods_benign_pins() {
        // Invisible/punctuation/combining-only identities refuse;
        // benign combining-accent and internal-space twins stand.
        for bad in ["\u{115f}", "\u{3164}", "---", "\u{0301}", " Inter"] {
            let mut s = PersonalizationSettings::default();
            s.font.family = bad.into();
            assert!(!s.validate().is_empty(), "font {bad:?} validated");
        }
        let mut s = PersonalizationSettings::default();
        s.font.family = "Cafe\u{0301} Sans".into();
        s.taskbar.pin("org.example.Files", "Files; Home=Main");
        assert!(s.validate().is_empty(), "{:?}", s.validate());
        let pairs = s.to_key_values();
        let back =
            PersonalizationSettings::from_key_values(pairs.iter().map(|(k, v)| (*k, v.as_str())));
        assert_eq!(back, s, "delimiter label must round-trip exact");

        // Folded config keys collide first-wins; invalid restrictive
        // values fail closed for privacy/motion.
        let folded = PersonalizationSettings::from_key_values([
            ("personalization-lock-screen-show-notifications", "false"),
            ("personalization.lock_screen.show_notifications", "true"),
            ("personalization.effects.reduce_motion", "junk"),
        ]);
        assert!(!folded.lock_screen.show_notifications);
        assert!(folded.effects.reduce_motion);
        assert!(!folded.effects.animations);
        assert!(!folded.start.show_recent_apps);

        // Flood parses/validation/Debug/rows/export stay bounded.
        let flood = "x".repeat(200_000);
        assert!(ThemeMode::parse(&flood).is_none());
        assert!(Rgb::parse_hex(&flood).is_none());
        let mut forged = PersonalizationSettings::default();
        forged.font.family = flood.clone();
        forged.taskbar.pins = (0..5000)
            .map(|i| PinnedApp {
                app_id: format!("app{i}"),
                label: flood.clone(),
            })
            .collect();
        forged.app_overrides = (0..5000)
            .map(|i| AppThemeOverride {
                app_id: format!("app{i}"),
                theme: Some(ThemeMode::Dark),
                accent: None,
            })
            .collect();
        assert!(forged.validate().len() <= MAX_VALIDATION_ERRORS);
        assert!(format!("{forged:?}").len() < 8192);
        let env = EnvironmentSnapshot {
            os: OsKind::Linux,
            desktop: Some(flood.clone()),
            session_type: Some(flood.clone()),
            system_preference: None,
            preference_source: flood.clone(),
            gtk_theme: None,
            cursor_theme_env: None,
            cursor_size_env: None,
        };
        assert!(rows(&forged, &env).iter().all(|r| r.desc.len() < 1024));
        assert!(export_theme_json(&forged).len() < 64 * 1024);
        assert!(
            import_theme_json("{\"theme\":\"dark\",\"theme\":\"light\"}").is_err(),
            "duplicate JSON keys must refuse"
        );

        // Agent transition refuses over-cap current/payload before
        // clone; reset repair still applies; audit stays bounded.
        let mut store = PersonalizationStore::new(forged);
        let action = PersonalizationAction::SetTheme {
            theme: ThemeMode::Light,
        };
        assert!(store
            .apply_agent(&action, &[AgentPermission::ModifyAppearance], &flood, 1,)
            .is_err());
        assert!(store.audit.last().unwrap().actor.len() < 256);
        assert!(store
            .apply_agent(
                &PersonalizationAction::ResetSection {
                    section: Section::All
                },
                &[AgentPermission::ResetPersonalization],
                "agent",
                2,
            )
            .is_ok());
        assert_eq!(store.settings, PersonalizationSettings::default());
        assert!(TESTING_BACKLOG_OWED.contains("chief/hardware"));
    }
}

#[cfg(test)]
mod personalization2_tests {
    use super::*;

    #[test]
    fn settings_personalization2_cap_floods_wrongtyped_benign_pins() {
        // One cap judgement: the 64th override resolves, and a
        // flooded 64th is over cap before any agent clone.
        let mut s = PersonalizationSettings::default();
        s.app_overrides = (0..MAX_APP_OVERRIDES - 1)
            .map(|i| AppThemeOverride {
                app_id: format!("org.example.App{i}"),
                theme: Some(ThemeMode::Light),
                accent: None,
            })
            .collect();
        s.app_overrides.push(AppThemeOverride {
            app_id: "org.example.Target".into(),
            theme: Some(ThemeMode::Dark),
            accent: Some(Accent::Preset(AccentPreset::Teal)),
        });
        assert_eq!(s.app_overrides.len(), MAX_APP_OVERRIDES);
        assert_eq!(
            s.effective_for_app("org.example.Target"),
            (ThemeMode::Dark, Accent::Preset(AccentPreset::Teal))
        );
        assert!(!settings_over_cap(&s));
        s.app_overrides[MAX_APP_OVERRIDES - 1].app_id = "x".repeat(1_000_000);
        assert!(settings_over_cap(&s), "flooded 64th override not over cap");
        let mut store = PersonalizationStore::new(s);
        assert!(store
            .apply_agent(
                &PersonalizationAction::SetTheme {
                    theme: ThemeMode::Light
                },
                &[AgentPermission::ModifyAppearance],
                "agent",
                1,
            )
            .is_err());

        // Bounded get/remove sinks; benign twins exact.
        let flood = "x".repeat(5000);
        let mut forged = PersonalizationSettings::default();
        forged.taskbar.pins = (0..2000)
            .map(|_| PinnedApp {
                app_id: flood.clone(),
                label: "App".into(),
            })
            .collect();
        forged.app_overrides = (0..2000)
            .map(|_| AppThemeOverride {
                app_id: flood.clone(),
                theme: Some(ThemeMode::Dark),
                accent: None,
            })
            .collect();
        let mut store = PersonalizationStore::new(forged);
        let read = [AgentPermission::ReadPersonalization];
        for key in ["taskbar.pins", "app_overrides"] {
            let value = store.agent_get(key, &read, "agent", 2).unwrap();
            assert!(
                value.len() < 16 * 1024,
                "{key} get unbounded: {}",
                value.len()
            );
        }
        assert!(!store.settings.taskbar.unpin("org.example.Files"));
        assert_eq!(store.settings.taskbar.pins.len(), 2000);
        assert!(!store.settings.remove_app_override("org.example.Files"));
        assert_eq!(store.settings.app_overrides.len(), 2000);

        let mut benign = PersonalizationSettings::default();
        benign.taskbar.pin("org.example.Files", "Files");
        benign.set_app_override("org.example.Files", Some(ThemeMode::Dark), None);
        let mut store = PersonalizationStore::new(benign);
        assert_eq!(
            store.agent_get("taskbar.pins", &read, "agent", 3).unwrap(),
            "org.example.Files"
        );
        assert_eq!(
            store.agent_get("app_overrides", &read, "agent", 4).unwrap(),
            "org.example.Files"
        );
        assert!(store.settings.taskbar.unpin("org.example.Files"));
        assert!(store.settings.remove_app_override("org.example.Files"));

        // Wrong-typed restrictive JSON booleans refuse like the
        // config path; exact-boolean twins apply.
        for json in [
            "{\"start\":{\"show_recent_apps\":\"false\"}}",
            "{\"start\":{\"show_recent_apps\":0}}",
            "{\"start\":{\"show_recommended_files\":null}}",
            "{\"lock_screen\":{\"show_notifications\":\"false\"}}",
            "{\"effects\":{\"animations\":0}}",
            "{\"effects\":{\"reduce_motion\":\"true\"}}",
            "{\"effects\":{\"reduce_motion\":null}}",
        ] {
            assert!(
                import_theme_json(json).is_err(),
                "wrong-typed {json} imported"
            );
        }
        let exact = import_theme_json(
            "{\"start\":{\"show_recent_apps\":false,\"show_recommended_files\":true},\
             \"lock_screen\":{\"show_notifications\":true},\
             \"effects\":{\"animations\":false,\"reduce_motion\":true}}",
        )
        .unwrap();
        assert!(!exact.start.show_recent_apps);
        assert!(exact.start.show_recommended_files);
        assert!(exact.lock_screen.show_notifications);
        assert!(!exact.effects.animations);
        assert!(exact.effects.reduce_motion);

        // Config identity ignores dropped material and total
        // length: unknown long/flooded keys are inert, a
        // separator/invisible-flooded restrictive key applies,
        // and its exact twin agrees.
        let unknown_long = format!("unknown{}", "x".repeat(10_000));
        let unknown_flooded = format!("{}unknown", "-".repeat(5000));
        for key in [&unknown_long, &unknown_flooded] {
            let s = PersonalizationSettings::from_key_values([(key.as_str(), "false")]);
            assert_eq!(
                s,
                PersonalizationSettings::default(),
                "unknown key not inert"
            );
        }
        let flooded_key = format!(
            "personalization{}start{}show_recent_apps",
            "-".repeat(5000),
            "\u{200b}".repeat(5000)
        );
        let flooded = PersonalizationSettings::from_key_values([(flooded_key.as_str(), "false")]);
        assert!(!flooded.start.show_recent_apps);
        assert!(flooded.effects.animations, "flooded key blanket-downgraded");
        assert!(!flooded.effects.reduce_motion);
        let exact = PersonalizationSettings::from_key_values([(
            "personalization.start.show_recent_apps",
            "false",
        )]);
        assert_eq!(flooded, exact);
        assert!(TESTING_BACKLOG_OWED.contains("chief/hardware"));
    }
}

#[cfg(test)]
mod personalization3_tests {
    use super::*;

    #[test]
    fn settings_personalization3_bounded_wrongtyped_benign_pins() {
        // Config-key identity work is bounded by byte length:
        // dropped-character floods at several magnitudes are
        // ignored without scanning, unknown and inert with no
        // restrictive downgrade.
        for flood in [
            "-".repeat(100_000),
            "-".repeat(2_000_000),
            "\u{200b}".repeat(1_000_000),
            format!("{}unknown", "_".repeat(500_000)),
        ] {
            let s = PersonalizationSettings::from_key_values([(flood.as_str(), "false")]);
            assert_eq!(
                s,
                PersonalizationSettings::default(),
                "dropped flood not inert"
            );
        }
        // A flooded restrictive spelling within the bound still
        // folds to itself and applies exactly like its exact
        // twin, with no blanket downgrade.
        let flooded_key = format!(
            "{}personalization.start.show_recent_apps",
            "-".repeat(20_000)
        );
        assert!(flooded_key.len() <= MAX_CONFIG_KEY_BYTES);
        let flooded = PersonalizationSettings::from_key_values([(flooded_key.as_str(), "false")]);
        let exact = PersonalizationSettings::from_key_values([(
            "personalization.start.show_recent_apps",
            "false",
        )]);
        assert_eq!(flooded, exact);
        assert!(flooded.effects.animations);
        assert!(!flooded.effects.reduce_motion);
        // Disclosed boundary: a spelling beyond the bound is
        // ignored whole (inert, no downgrade), prefix, middle,
        // or suffix flood alike.
        for key in [
            format!(
                "{}personalization.start.show_recent_apps",
                "-".repeat(100_000)
            ),
            format!(
                "personalization{}start.show_recent_apps",
                "\u{200b}".repeat(100_000)
            ),
            format!(
                "personalization.start.show_recent_apps{}",
                "-".repeat(100_000)
            ),
        ] {
            let s = PersonalizationSettings::from_key_values([(key.as_str(), "false")]);
            assert_eq!(
                s,
                PersonalizationSettings::default(),
                "over-bound key not inert"
            );
        }

        // Validate judges duplicate identity only over bounded
        // material: at-cap multi-MB pin/override ids are refused
        // by length alone, never hashed whole, and identical
        // over-cap ids earn no duplicate error.
        let huge = "x".repeat(1_000_000);
        let mut forged = PersonalizationSettings::default();
        forged.taskbar.pins = (0..MAX_PINS)
            .map(|_| PinnedApp {
                app_id: huge.clone(),
                label: "App".into(),
            })
            .collect();
        forged.app_overrides = (0..MAX_APP_OVERRIDES)
            .map(|_| AppThemeOverride {
                app_id: huge.clone(),
                theme: Some(ThemeMode::Dark),
                accent: None,
            })
            .collect();
        let errors = forged.validate();
        assert!(errors.len() <= MAX_VALIDATION_ERRORS);
        assert!(errors.iter().any(|e| e.code == "invalid_app_id"));
        assert!(
            !errors
                .iter()
                .any(|e| e.code == "duplicate_pin" || e.code == "duplicate_override"),
            "over-cap ids hashed for duplicates"
        );
        // Benign duplicate twins are still flagged.
        let mut benign = PersonalizationSettings::default();
        benign.taskbar.pins = vec![
            PinnedApp {
                app_id: "org.example.Files".into(),
                label: "Files".into(),
            },
            PinnedApp {
                app_id: "org.example.Files".into(),
                label: "Files again".into(),
            },
        ];
        benign.app_overrides = vec![
            AppThemeOverride {
                app_id: "org.example.Files".into(),
                theme: Some(ThemeMode::Dark),
                accent: None,
            },
            AppThemeOverride {
                app_id: "org.example.Files".into(),
                theme: Some(ThemeMode::Light),
                accent: None,
            },
        ];
        let errors = benign.validate();
        assert!(errors.iter().any(|e| e.code == "duplicate_pin"));
        assert!(errors.iter().any(|e| e.code == "duplicate_override"));

        // Present known JSON sections/fields of the wrong type
        // refuse instead of importing permissive defaults.
        for section in [
            "wallpaper",
            "start",
            "taskbar",
            "font",
            "cursor",
            "lock_screen",
            "color_filter",
            "effects",
        ] {
            for value in ["\"x\"", "0", "null", "[]", "true"] {
                let json = format!("{{\"{section}\":{value}}}");
                assert!(
                    import_theme_json(&json).is_err(),
                    "wrong-typed section {json} imported"
                );
            }
        }
        for json in [
            "{\"start\":{\"icon\":\"crab\"}}",
            "{\"lock_screen\":{\"background\":0}}",
            "{\"taskbar\":{\"auto_hide_delay_ms\":null}}",
            "{\"taskbar\":{\"thickness_px\":\"48\"}}",
            "{\"font\":{\"family\":0}}",
            "{\"font\":{\"monospace_family\":null}}",
            "{\"font\":{\"size_pt_x10\":\"120\"}}",
            "{\"font\":{\"text_scale_pct\":[]}}",
            "{\"font\":{\"ui_scale_pct\":true}}",
            "{\"cursor\":{\"theme\":0}}",
            "{\"cursor\":{\"size_px\":\"24\"}}",
            "{\"lock_screen\":{\"blur_pct\":\"10\"}}",
            "{\"lock_screen\":{\"dim_pct\":null}}",
            "{\"color_filter\":{\"intensity_pct\":\"50\"}}",
            "{\"effects\":{\"opacity_pct\":null}}",
        ] {
            assert!(
                import_theme_json(json).is_err(),
                "wrong-typed field {json} imported"
            );
        }
        // Exact-typed section/field twins apply.
        let exact = import_theme_json(
            "{\"start\":{\"show_recent_apps\":false},\
             \"taskbar\":{\"auto_hide_delay_ms\":250,\"thickness_px\":48},\
             \"font\":{\"family\":\"Noto Sans\",\"size_pt_x10\":120,\
             \"text_scale_pct\":110,\"ui_scale_pct\":100},\
             \"cursor\":{\"theme\":\"crab\",\"size_px\":24},\
             \"lock_screen\":{\"blur_pct\":10,\"dim_pct\":20,\
             \"show_notifications\":false},\
             \"color_filter\":{\"intensity_pct\":50},\
             \"effects\":{\"opacity_pct\":90,\"animations\":false,\
             \"reduce_motion\":true}}",
        )
        .unwrap();
        assert!(!exact.start.show_recent_apps);
        assert_eq!(exact.taskbar.auto_hide_delay_ms, 250);
        assert_eq!(exact.taskbar.thickness_px, 48);
        assert_eq!(exact.font.family, "Noto Sans");
        assert_eq!(exact.font.size_pt_x10, 120);
        assert_eq!(exact.cursor.theme, "crab");
        assert_eq!(exact.cursor.size_px, 24);
        assert_eq!(exact.lock_screen.blur_pct, 10);
        assert_eq!(exact.lock_screen.dim_pct, 20);
        assert!(!exact.lock_screen.show_notifications);
        assert_eq!(exact.color_filter.intensity_pct, 50);
        assert_eq!(exact.effects.opacity_pct, 90);
        assert!(!exact.effects.animations);
        assert!(exact.effects.reduce_motion);
        assert!(TESTING_BACKLOG_OWED.contains("chief/hardware"));
    }
}
