//! Input settings model: mouse/pointer, touchpad, keyboard, pen and
//! touch, plus the permissions/audit policy for agent-driven input.
//!
//! Pure `std`, no dependencies, and deliberately not wired into
//! `lib.rs` yet: this file is the model the shell renders and the
//! compositor/input backend will apply. Until that backend lands,
//! every value here is a *stored preference* (same honesty rule as
//! `settings.rs`); the pure helpers (`apply_motion`, `map_pressure`,
//! `authorize`, ...) define the exact semantics a backend must
//! implement, so they are unit-tested here rather than re-derived
//! per platform.
//!
//! Persistence is a flat `dotted.key=value` text form
//! ([`InputSettings::to_config_text`] /
//! [`InputSettings::from_config_text`]) that maps 1:1 onto the
//! foundation Config TOML subset (`input.pointer.speed_pct` etc.)
//! when the parent integration lands. Parsing never fails: unknown
//! keys and invalid values are collected as warnings and the
//! previous/default value is kept, so a hand-edited or corrupt file
//! can never put input in a broken state. [`InputSettings::validate`]
//! reports semantic problems (conflicting shortcuts, agent enabled
//! without audit, ...) and [`InputSettings::sanitized`] clamps and
//! de-duplicates into a state that always validates clean except
//! for genuinely contradictory choices it cannot guess at (those
//! are dropped, e.g. later duplicate shortcuts).
//!
//! Testing backlog owed (not claimed done): real-hardware input
//! smoke on Windows/macOS/Linux (keyboard layout/repeat and
//! shortcuts, mouse speed/buttons/scroll, touchpad tap/gestures/
//! palm rejection, pen/touch where present, screen-reader
//! announcement), owner chief/hardware; see
//! [`TESTING_BACKLOG_OWED`]. Offline model tests only here.

use std::fmt;

// ---------------------------------------------------------------------
// Small shared helpers
// ---------------------------------------------------------------------

fn clamp_u16(v: u16, lo: u16, hi: u16) -> u16 {
    v.max(lo).min(hi)
}

pub const MAX_SHORTCUTS: usize = 128;
/// Bounded prefix every shortcut sink judges: `conflicts`,
/// `find_shortcut`, `validate` and sanitizing scan at most this
/// many entries (and consider at most
/// [`MAX_SHORTCUT_CONSIDERED`] enabled ones), so a forged list
/// of any length costs bounded work and every sink agrees on
/// the same judged prefix. Entries past the prefix are not
/// judged and never fire; disabled filler inside the prefix
/// cannot shield a conflict or a binding behind it.
pub const MAX_SHORTCUT_SCAN: usize = 8192;
/// Enabled shortcuts considered inside [`MAX_SHORTCUT_SCAN`].
/// Invalid enabled filler consumes this cap (fail-closed: a
/// valid binding behind 1024+ invalid enabled entries does
/// not fire in `find_shortcut`/`conflicts`, while sanitizing
/// keeps it and `validate` flags the invalid entries).
pub const MAX_SHORTCUT_CONSIDERED: usize = 1024;
pub const MAX_APPS: usize = 128;
pub const MAX_BLOCKED_CHORDS: usize = 128;
pub const MAX_CONFIG_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_CONFIG_JUDGED_LINES: usize = 32_768;
pub const MAX_CONFIG_LINE_BYTES: usize = 64 * 1024;
pub const MAX_WARNINGS: usize = 128;
pub const MAX_VALIDATION_ERRORS: usize = 128;
pub const TESTING_BACKLOG_OWED: &str = "owner chief/hardware: real-hardware input smoke on Windows/macOS/Linux (keyboard layout/repeat and shortcuts, mouse speed/buttons/scroll, touchpad tap/gestures/palm rejection, pen/touch where present, screen-reader announcement)";

/// Complete Unicode format (Cf) class plus separators, matching
/// Display/Sound/Power: format characters never render raw.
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
/// Whole default-ignorable class including unassigned ranges,
/// blank/filler, noncharacters and controls: one shared
/// judgement for identity, labels, audit and rendering.
pub fn is_invisible_char(c: char) -> bool {
    let cp = c as u32;
    c.is_control()
        || is_format_char(c)
        || (0xfdd0..=0xfdef).contains(&cp)
        || cp & 0xfffe == 0xfffe
        || matches!(c,
            '\u{034f}' | '\u{115f}' | '\u{1160}' | '\u{17b4}' | '\u{17b5}'
            | '\u{180b}'..='\u{180f}' | '\u{2060}'..='\u{206f}'
            | '\u{2800}' | '\u{3164}'
            | '\u{ffa0}' | '\u{fff0}'..='\u{fffc}' | '\u{fe00}'..='\u{fe0f}'
            | '\u{e0000}'..='\u{e0fff}')
}
fn fnv1a_bounded(prefix: &str, total_len: usize, tail: &str) -> u64 {
    let mut hash = 0xcbf29ce484222325u64;
    for b in prefix
        .bytes()
        .chain(total_len.to_le_bytes())
        .chain(tail.bytes())
    {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}
/// Bounded neutralised rendering; only head and a bounded tail
/// are scanned. Middle-only differences can collide (display
/// text, not an identity key).
pub fn bounded_render(text: &str, max_chars: usize) -> String {
    let mut out = String::new();
    let mut changed = false;
    let mut n = 0usize;
    for c in text.chars().take(max_chars.saturating_add(1)) {
        if n >= max_chars {
            changed = true;
            break;
        }
        n += 1;
        if c == '\t' || (c.is_whitespace() && c != ' ') || is_invisible_char(c) {
            changed = true;
            out.push(' ');
        } else {
            out.push(c);
        }
    }
    if changed {
        if max_chars < 18 {
            return out.chars().take(max_chars).collect();
        }
        let keep: String = out.chars().take(max_chars.saturating_sub(18)).collect();
        let tail: String = text
            .chars()
            .rev()
            .take(64)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        format!(
            "{}#{:016x}",
            keep.trim_end(),
            fnv1a_bounded(&out, text.len(), &tail)
        )
    } else {
        out
    }
}
fn debug_list<T: fmt::Debug>(f: &mut fmt::Formatter<'_>, items: &[T]) -> fmt::Result {
    write!(f, "[")?;
    for (i, item) in items.iter().take(4).enumerate() {
        if i > 0 {
            write!(f, ", ")?;
        }
        write!(f, "{item:?}")?;
    }
    if items.len() > 4 {
        write!(f, ", ... {} total", items.len())?;
    }
    write!(f, "]")
}
fn canonical_bool(s: &str) -> Option<bool> {
    match s {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}
fn canonical_int(s: &str) -> Option<i64> {
    if s.is_empty()
        || s.len() > 19
        || !s.bytes().all(|b| b.is_ascii_digit())
        || (s.len() > 1 && s.starts_with('0'))
    {
        return None;
    }
    s.parse().ok()
}

/// Identifiers must carry alphanumeric identity and survive the
/// flat config format: length judged first, no leading/trailing
/// dot or dash, no `..`, no punctuation-only spellings.
fn valid_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes().any(|b| b.is_ascii_alphanumeric())
        && !s.starts_with(['.', '-'])
        && !s.ends_with('.')
        && !s.contains("..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
}
fn valid_action(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric())
        && !s.ends_with([':', '.', '-'])
        && !s.contains("::")
        && !s.contains("..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
}
/// One canonical identity judgement for every sink: ASCII
/// lowercase form. Case variants are the same identity in
/// parse, judged/sanitized, validate, authorize and audit;
/// non-ASCII/confusable spellings fail closed (no identity).
fn canonical_id(raw: &str) -> Option<String> {
    if raw.is_empty() || raw.len() > 64 || !raw.is_ascii() {
        return None;
    }
    let v = raw.to_ascii_lowercase();
    if valid_id(&v) {
        Some(v)
    } else {
        None
    }
}
fn is_canonical_id(s: &str) -> bool {
    canonical_id(s).as_deref() == Some(s)
}
fn canonical_action(raw: &str) -> Option<String> {
    if raw.is_empty() || raw.len() > 128 || !raw.is_ascii() {
        return None;
    }
    let v = raw.to_ascii_lowercase();
    if valid_action(&v) {
        Some(v)
    } else {
        None
    }
}
/// Lock keys (CapsLock/NumLock/ScrollLock/AltGraph) have no
/// config spelling and fail closed as unknown keys; they are
/// not bindable until a backend policy names them.
fn valid_chord_key(key: &str) -> bool {
    key.len() <= 16 && normalize_key(key).as_deref() == Some(key)
}

macro_rules! string_enum {
    ($name:ident, $(($variant:ident, $text:expr)),+ $(,)?) => {
        impl $name {
            pub fn as_str(self) -> &'static str {
                match self { $( $name::$variant => $text ),+ }
            }
            pub fn from_str(s: &str) -> Option<Self> {
                if s.len() > 32 { return None; }
                match s.trim().to_ascii_lowercase().as_str() {
                    $( $text => Some($name::$variant) ),+,
                    _ => None,
                }
            }
        }
        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.as_str())
            }
        }
    };
}

// ---------------------------------------------------------------------
// Pointer (mouse)
// ---------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrimaryButton {
    Left,
    Right,
}
string_enum!(PrimaryButton, (Left, "left"), (Right, "right"));

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccelProfile {
    /// 1:1 motion (scaled only by `speed_pct`); what gamers ask for.
    Flat,
    /// Bounded acceleration up to 2x past the threshold.
    Adaptive,
    /// Bounded acceleration up to `accel_factor_pct` past threshold.
    Custom,
}
string_enum!(
    AccelProfile,
    (Flat, "flat"),
    (Adaptive, "adaptive"),
    (Custom, "custom")
);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PointerSettings {
    /// 25..=300 (100 = device default).
    pub speed_pct: u16,
    pub accel_profile: AccelProfile,
    /// Motion magnitude (px per event) where acceleration starts.
    pub accel_threshold_px: u16,
    /// Custom profile ceiling, 100..=400 (200 = up to 2x).
    pub accel_factor_pct: u16,
    /// Invert scroll direction ("content follows finger").
    pub natural_scroll: bool,
    /// Lines per wheel notch, 1..=20.
    pub scroll_lines: u8,
    /// 25..=300.
    pub scroll_speed_pct: u16,
    pub horizontal_scroll: bool,
    pub primary_button: PrimaryButton,
    /// 200..=1000.
    pub double_click_ms: u16,
    /// Left+right together act as middle click.
    pub middle_click_emulation: bool,
}

impl Default for PointerSettings {
    fn default() -> Self {
        Self {
            speed_pct: 100,
            accel_profile: AccelProfile::Adaptive,
            accel_threshold_px: 8,
            accel_factor_pct: 200,
            natural_scroll: false,
            scroll_lines: 3,
            scroll_speed_pct: 100,
            horizontal_scroll: true,
            primary_button: PrimaryButton::Left,
            double_click_ms: 400,
            middle_click_emulation: false,
        }
    }
}

impl PointerSettings {
    /// Scale one raw motion delta. Acceleration is bounded and
    /// smooth: at the threshold the multiplier is 1, and it
    /// approaches the profile ceiling asymptotically, so fast
    /// flicks never jump discontinuously.
    pub fn apply_motion(&self, dx: f32, dy: f32) -> (f32, f32) {
        if !dx.is_finite() || !dy.is_finite() {
            return (0.0, 0.0);
        }
        let speed = clamp_u16(self.speed_pct, 25, 300) as f32 / 100.0;
        let mag = dx.hypot(dy);
        let threshold = self.accel_threshold_px.max(1) as f32;
        let ceiling = match self.accel_profile {
            AccelProfile::Flat => 1.0,
            AccelProfile::Adaptive => 2.0,
            AccelProfile::Custom => clamp_u16(self.accel_factor_pct, 100, 400) as f32 / 100.0,
        };
        let accel = if ceiling <= 1.0 || mag <= threshold {
            1.0
        } else {
            // (mag-threshold)/mag == over/(1+over), overflow-safe.
            1.0 + (ceiling - 1.0) * ((mag - threshold) / mag)
        };
        (
            (dx * speed * accel).clamp(-f32::MAX, f32::MAX),
            (dy * speed * accel).clamp(-f32::MAX, f32::MAX),
        )
    }

    /// Wheel notches -> lines to scroll. Positive notches mean
    /// "wheel away from user" (conventionally scroll up, hence the
    /// negative line count); natural scrolling flips the sign.
    /// Horizontal scrolling returns 0 when disabled.
    pub fn scroll_delta(&self, notches: f32, horizontal: bool) -> f32 {
        if !notches.is_finite() {
            return 0.0;
        }
        if horizontal && !self.horizontal_scroll {
            return 0.0;
        }
        let lines = notches
            * self.scroll_lines.clamp(1, 20) as f32
            * (clamp_u16(self.scroll_speed_pct, 25, 300) as f32 / 100.0);
        let lines = lines.clamp(-f32::MAX, f32::MAX);
        if self.natural_scroll {
            lines
        } else {
            -lines
        }
    }

    pub fn is_double_click(&self, elapsed_ms: u32, distance_px: f32) -> bool {
        elapsed_ms <= clamp_u16(self.double_click_ms, 200, 1000) as u32
            && distance_px.is_finite()
            && (0.0..=8.0).contains(&distance_px)
    }
}

// ---------------------------------------------------------------------
// Touchpad + gestures
// ---------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GestureAction {
    None,
    ShowOverview,
    ShowDesktop,
    OpenLauncher,
    ToggleNotifications,
    SwitchWorkspaceNext,
    SwitchWorkspacePrev,
    SwitchWindowNext,
    SwitchWindowPrev,
    Back,
    Forward,
}
string_enum!(
    GestureAction,
    (None, "none"),
    (ShowOverview, "show-overview"),
    (ShowDesktop, "show-desktop"),
    (OpenLauncher, "open-launcher"),
    (ToggleNotifications, "toggle-notifications"),
    (SwitchWorkspaceNext, "switch-workspace-next"),
    (SwitchWorkspacePrev, "switch-workspace-prev"),
    (SwitchWindowNext, "switch-window-next"),
    (SwitchWindowPrev, "switch-window-prev"),
    (Back, "back"),
    (Forward, "forward")
);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Gesture {
    Swipe3Up,
    Swipe3Down,
    Swipe3Left,
    Swipe3Right,
    Swipe4Up,
    Swipe4Down,
    Swipe4Left,
    Swipe4Right,
    PinchIn,
    PinchOut,
}
string_enum!(
    Gesture,
    (Swipe3Up, "swipe3-up"),
    (Swipe3Down, "swipe3-down"),
    (Swipe3Left, "swipe3-left"),
    (Swipe3Right, "swipe3-right"),
    (Swipe4Up, "swipe4-up"),
    (Swipe4Down, "swipe4-down"),
    (Swipe4Left, "swipe4-left"),
    (Swipe4Right, "swipe4-right"),
    (PinchIn, "pinch-in"),
    (PinchOut, "pinch-out")
);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClickMethod {
    /// Bottom corners are left/right buttons.
    ButtonAreas,
    /// 1/2/3 fingers = left/right/middle click.
    ClickFinger,
}
string_enum!(
    ClickMethod,
    (ButtonAreas, "button-areas"),
    (ClickFinger, "click-finger")
);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TouchpadSettings {
    pub enabled: bool,
    pub tap_to_click: bool,
    pub tap_and_drag: bool,
    pub drag_lock: bool,
    pub two_finger_scroll: bool,
    pub edge_scroll: bool,
    pub natural_scroll: bool,
    pub disable_while_typing: bool,
    pub palm_rejection: bool,
    /// 25..=300.
    pub sensitivity_pct: u16,
    pub click_method: ClickMethod,
    pub swipe3_up: GestureAction,
    pub swipe3_down: GestureAction,
    pub swipe3_left: GestureAction,
    pub swipe3_right: GestureAction,
    pub swipe4_up: GestureAction,
    pub swipe4_down: GestureAction,
    pub swipe4_left: GestureAction,
    pub swipe4_right: GestureAction,
    pub pinch_in: GestureAction,
    pub pinch_out: GestureAction,
}

impl Default for TouchpadSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            tap_to_click: true,
            tap_and_drag: true,
            drag_lock: false,
            two_finger_scroll: true,
            edge_scroll: false,
            natural_scroll: true,
            disable_while_typing: true,
            palm_rejection: true,
            sensitivity_pct: 100,
            click_method: ClickMethod::ClickFinger,
            swipe3_up: GestureAction::ShowOverview,
            swipe3_down: GestureAction::ShowDesktop,
            swipe3_left: GestureAction::SwitchWorkspacePrev,
            swipe3_right: GestureAction::SwitchWorkspaceNext,
            swipe4_up: GestureAction::OpenLauncher,
            swipe4_down: GestureAction::ToggleNotifications,
            swipe4_left: GestureAction::SwitchWindowPrev,
            swipe4_right: GestureAction::SwitchWindowNext,
            pinch_in: GestureAction::None,
            pinch_out: GestureAction::None,
        }
    }
}

impl TouchpadSettings {
    pub fn gesture_action(&self, gesture: Gesture) -> GestureAction {
        if !self.enabled {
            return GestureAction::None;
        }
        match gesture {
            Gesture::Swipe3Up => self.swipe3_up,
            Gesture::Swipe3Down => self.swipe3_down,
            Gesture::Swipe3Left => self.swipe3_left,
            Gesture::Swipe3Right => self.swipe3_right,
            Gesture::Swipe4Up => self.swipe4_up,
            Gesture::Swipe4Down => self.swipe4_down,
            Gesture::Swipe4Left => self.swipe4_left,
            Gesture::Swipe4Right => self.swipe4_right,
            Gesture::PinchIn => self.pinch_in,
            Gesture::PinchOut => self.pinch_out,
        }
    }

    pub fn set_gesture(&mut self, gesture: Gesture, action: GestureAction) {
        match gesture {
            Gesture::Swipe3Up => self.swipe3_up = action,
            Gesture::Swipe3Down => self.swipe3_down = action,
            Gesture::Swipe3Left => self.swipe3_left = action,
            Gesture::Swipe3Right => self.swipe3_right = action,
            Gesture::Swipe4Up => self.swipe4_up = action,
            Gesture::Swipe4Down => self.swipe4_down = action,
            Gesture::Swipe4Left => self.swipe4_left = action,
            Gesture::Swipe4Right => self.swipe4_right = action,
            Gesture::PinchIn => self.pinch_in = action,
            Gesture::PinchOut => self.pinch_out = action,
        }
    }

    /// Classify a completed multi-finger swipe. `dx`/`dy` are total
    /// travel in px (screen coords: +y is down). Travel below
    /// `min_distance_px`, or a finger count other than 3/4, is not
    /// a gesture. The dominant axis wins; diagonals are not a
    /// separate gesture.
    pub fn classify_swipe(fingers: u8, dx: f32, dy: f32, min_distance_px: f32) -> Option<Gesture> {
        // Non-finite travel/threshold is no gesture: NaN comparisons
        // are all false, which used to fall through to Swipe*Up.
        if !dx.is_finite() || !dy.is_finite() || !min_distance_px.is_finite() {
            return None;
        }
        if min_distance_px < 0.0 || dx.hypot(dy) < min_distance_px.max(1.0) {
            return None;
        }
        let horizontal = dx.abs() >= dy.abs();
        match (fingers, horizontal, dx > 0.0, dy > 0.0) {
            (3, true, true, _) => Some(Gesture::Swipe3Right),
            (3, true, false, _) => Some(Gesture::Swipe3Left),
            (3, false, _, true) => Some(Gesture::Swipe3Down),
            (3, false, _, false) => Some(Gesture::Swipe3Up),
            (4, true, true, _) => Some(Gesture::Swipe4Right),
            (4, true, false, _) => Some(Gesture::Swipe4Left),
            (4, false, _, true) => Some(Gesture::Swipe4Down),
            (4, false, _, false) => Some(Gesture::Swipe4Up),
            _ => None,
        }
    }

    /// Pinch scale relative to gesture start (1.0 = unchanged).
    /// A dead zone around 1.0 avoids firing on jitter.
    pub fn classify_pinch(scale: f32) -> Option<Gesture> {
        if !scale.is_finite() || scale <= 0.0 {
            return None;
        }
        if scale >= 1.15 {
            Some(Gesture::PinchOut)
        } else if scale <= 0.85 {
            Some(Gesture::PinchIn)
        } else {
            None
        }
    }
}

// ---------------------------------------------------------------------
// Keyboard + shortcuts
// ---------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Modifiers {
    pub ctrl: bool,
    pub alt: bool,
    pub shift: bool,
    pub super_key: bool,
}

impl Modifiers {
    pub fn any(self) -> bool {
        self.ctrl || self.alt || self.shift || self.super_key
    }
}

/// One key chord, e.g. `Ctrl+Shift+T`. The key is stored normalized:
/// single characters upper-cased, named keys title-cased from a
/// fixed vocabulary (`Delete`, `Space`, `F5`, `Left`, ...), so
/// equality is meaningful for conflict detection.
#[derive(Clone)]
pub struct KeyChord {
    pub modifiers: Modifiers,
    pub key: String,
}

const NAMED_KEYS: &[&str] = &[
    "space",
    "enter",
    "escape",
    "tab",
    "backspace",
    "delete",
    "insert",
    "home",
    "end",
    "pageup",
    "pagedown",
    "left",
    "right",
    "up",
    "down",
    "printscreen",
    "pause",
    "menu",
    "minus",
    "equal",
    "comma",
    "period",
    "slash",
    "backslash",
    "semicolon",
    "pipe",
    "leftbracket",
    "rightbracket",
    "grave",
    "quote",
    "plus",
];

/// Canonical key identity. Punctuation and shifted symbols map
/// to one named/digit spelling (`-`/`_` is Minus, `!` is `1`,
/// `;`/`:` is Semicolon, `|` is Pipe), so delimiter keys
/// survive the `;`/`|` config lists and aliases cannot bypass
/// blocked/reserved checks. Single-char keys are ASCII
/// letters/digits only: fullwidth, Greek/Cyrillic twins, PUA,
/// unassigned, combining marks and the replacement char fail
/// closed instead of becoming distinct blank/tofu identities.
fn normalize_key(raw: &str) -> Option<String> {
    // Length judged before any scan: a forged huge key (or a
    // whitespace flood around one) costs O(1) to refuse.
    if raw.len() > 16 {
        return None;
    }
    let k = raw.trim();
    if k.is_empty() || !k.is_ascii() {
        return None;
    }
    let lower = k.to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix('f') {
        if !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()) {
            return match rest.parse::<u8>() {
                Ok(n) if (1..=24).contains(&n) && rest == n.to_string() => Some(format!("F{n}")),
                _ => None,
            };
        }
    }
    if NAMED_KEYS.contains(&lower.as_str()) {
        let pretty = match lower.as_str() {
            "pageup" => "PageUp",
            "pagedown" => "PageDown",
            "printscreen" => "PrintScreen",
            "leftbracket" => "LeftBracket",
            "rightbracket" => "RightBracket",
            _ => {
                let mut c = lower.chars();
                return Some(match c.next() {
                    Some(first) => first.to_ascii_uppercase().to_string() + c.as_str(),
                    None => return None,
                });
            }
        };
        return Some(pretty.to_string());
    }
    let mut chars = k.chars();
    match (chars.next(), chars.next()) {
        (Some(c), None) => match c {
            'a'..='z' | 'A'..='Z' => Some(c.to_ascii_uppercase().to_string()),
            '0'..='9' => Some(c.to_string()),
            '-' | '_' => Some("Minus".into()),
            '=' => Some("Equal".into()),
            ',' | '<' => Some("Comma".into()),
            '.' | '>' => Some("Period".into()),
            '/' | '?' => Some("Slash".into()),
            '\\' => Some("Backslash".into()),
            ';' | ':' => Some("Semicolon".into()),
            '|' => Some("Pipe".into()),
            '[' | '{' => Some("LeftBracket".into()),
            ']' | '}' => Some("RightBracket".into()),
            '`' | '~' => Some("Grave".into()),
            '\'' | '"' => Some("Quote".into()),
            '!' => Some("1".into()),
            '@' => Some("2".into()),
            '#' => Some("3".into()),
            '$' => Some("4".into()),
            '%' => Some("5".into()),
            '^' => Some("6".into()),
            '&' => Some("7".into()),
            '*' => Some("8".into()),
            '(' => Some("9".into()),
            ')' => Some("0".into()),
            _ => None,
        },
        _ => None,
    }
}
impl KeyChord {
    fn canonical_key(&self) -> String {
        // Plus is the shifted Equal key: one identity, so
        // Ctrl+Plus and Ctrl+Shift+Equal agree in every sink
        // (the raw `+` spelling cannot appear in a chord text,
        // where it is the separator). An invalid key -- however
        // huge -- canonicalises to one bounded sentinel, never
        // a clone of itself, so equality/hash/reserved/plain
        // judgement on forged state costs bounded work; sinks
        // that must distinguish invalid keys judge
        // `valid_chord_key` first and refuse them outright.
        match normalize_key(&self.key).as_deref() {
            Some("Plus") => "Equal".to_string(),
            Some(k) => k.to_string(),
            None => "\u{0}invalid".to_string(),
        }
    }
}
impl KeyChord {
    fn canonical_modifiers(&self) -> Modifiers {
        let mut m = self.modifiers;
        if matches!(normalize_key(&self.key).as_deref(), Some("Pipe" | "Plus")) {
            m.shift = true;
        }
        m
    }
}
impl PartialEq for KeyChord {
    fn eq(&self, other: &Self) -> bool {
        self.canonical_modifiers() == other.canonical_modifiers()
            && self.canonical_key() == other.canonical_key()
    }
}
impl Eq for KeyChord {}
impl std::hash::Hash for KeyChord {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.canonical_modifiers().hash(state);
        self.canonical_key().hash(state);
    }
}

impl KeyChord {
    pub fn parse(text: &str) -> Option<KeyChord> {
        if text.len() > 128 {
            return None;
        }
        let mut modifiers = Modifiers::default();
        let mut key = None;
        for part in text.split('+') {
            match part.trim().to_ascii_lowercase().as_str() {
                "ctrl" | "control" if key.is_none() && !modifiers.ctrl => modifiers.ctrl = true,
                "alt" if key.is_none() && !modifiers.alt => modifiers.alt = true,
                "shift" if key.is_none() && !modifiers.shift => modifiers.shift = true,
                "super" | "meta" | "win" | "cmd" | "command"
                    if key.is_none() && !modifiers.super_key =>
                {
                    modifiers.super_key = true
                }
                "" => return None,
                other => {
                    if key.is_some() {
                        return None; // two non-modifier keys
                    }
                    // Shifted symbols imply Shift: Ctrl+! is
                    // Ctrl+Shift+1, Ctrl+| is Ctrl+Shift+Pipe.
                    if matches!(
                        other,
                        "!" | "@"
                            | "#"
                            | "$"
                            | "%"
                            | "^"
                            | "&"
                            | "*"
                            | "("
                            | ")"
                            | "_"
                            | "{"
                            | "}"
                            | "|"
                            | ":"
                            | "\""
                            | "<"
                            | ">"
                            | "?"
                            | "~"
                            | "pipe"
                            | "plus"
                    ) {
                        modifiers.shift = true;
                    }
                    key = normalize_key(other);
                    key.as_ref()?;
                }
            }
        }
        Some(KeyChord {
            modifiers,
            key: key?,
        })
    }

    /// Chords the shell/OS owns; user and agent shortcuts may not
    /// claim them. Compared after normalization.
    pub fn is_reserved(&self) -> bool {
        let m = self.modifiers;
        let key = self.canonical_key();
        (m.ctrl && m.alt && key == "Delete")
            || (m.super_key && key == "L") // lock screen
            || (m.ctrl && m.alt && key == "Backspace") // kill session
    }
}

/// Keys that may be claimed by an unmodified (or shift-only)
/// global shortcut. Everything else -- letters, digits,
/// punctuation however spelled (`-` or `Minus`, `;` or
/// `Semicolon`), and typing/editing/navigation keys (`Space`,
/// `Enter`, `Tab`, `Backspace`, `Delete`, arrows, ...) -- is
/// judged by category, not spelling length: claiming it plain
/// would steal ordinary typing from every app.
fn is_plain_bindable_key(canonical: &str) -> bool {
    if matches!(canonical, "PrintScreen" | "Pause" | "Menu") {
        return true;
    }
    match canonical.strip_prefix('F') {
        Some(rest) => rest
            .parse::<u8>()
            .is_ok_and(|n| (1..=24).contains(&n) && rest == n.to_string()),
        None => false,
    }
}
impl KeyChord {
    /// Plain typing chord: no Ctrl/Alt/Super (Shift alone still
    /// types, e.g. Shift+Minus, Shift+Space) on a key that is
    /// not plain-bindable. One judgement for parse, judged/
    /// sanitized, validate and shortcut lookup alike.
    fn is_plain_typing(&self) -> bool {
        let m = self.canonical_modifiers();
        !m.ctrl && !m.alt && !m.super_key && !is_plain_bindable_key(&self.canonical_key())
    }
}

impl fmt::Display for KeyChord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let m = self.modifiers;
        let mut parts: Vec<&str> = Vec::new();
        if m.ctrl {
            parts.push("Ctrl");
        }
        if m.alt {
            parts.push("Alt");
        }
        if m.shift {
            parts.push("Shift");
        }
        if m.super_key {
            parts.push("Super");
        }
        if parts.is_empty() {
            write!(f, "{}", bounded_render(&self.key, 32))
        } else {
            write!(f, "{}+{}", parts.join("+"), bounded_render(&self.key, 32))
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct Shortcut {
    pub id: String,
    pub chord: KeyChord,
    /// Shell action name, e.g. `open-launcher`, `launch:firefox`.
    pub action: String,
    pub enabled: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CapsLockBehavior {
    Caps,
    Ctrl,
    Escape,
    Disabled,
}
string_enum!(
    CapsLockBehavior,
    (Caps, "caps"),
    (Ctrl, "ctrl"),
    (Escape, "escape"),
    (Disabled, "disabled")
);

#[derive(Clone, PartialEq, Eq)]
pub struct KeyboardSettings {
    /// XKB layout name, e.g. `us`, `de`, `us-intl`.
    pub layout: String,
    pub variant: String,
    pub repeat_enabled: bool,
    /// Hold time before repeating starts, 100..=2000 ms.
    pub repeat_delay_ms: u16,
    /// Interval between repeats, 10..=500 ms.
    pub repeat_interval_ms: u16,
    pub caps_lock: CapsLockBehavior,
    pub num_lock_on_start: bool,
    pub shortcuts: Vec<Shortcut>,
}

impl Default for KeyboardSettings {
    fn default() -> Self {
        let shortcut = |id: &str, chord: &str, action: &str| Shortcut {
            id: id.to_string(),
            chord: KeyChord::parse(chord).expect("built-in chord"),
            action: action.to_string(),
            enabled: true,
        };
        Self {
            layout: "us".to_string(),
            variant: String::new(),
            repeat_enabled: true,
            repeat_delay_ms: 400,
            repeat_interval_ms: 33,
            caps_lock: CapsLockBehavior::Caps,
            num_lock_on_start: true,
            shortcuts: vec![
                shortcut("launcher", "Super+Space", "open-launcher"),
                shortcut("terminal", "Ctrl+Alt+T", "launch:terminal"),
                shortcut("files", "Super+E", "launch:files"),
                shortcut("screenshot", "PrintScreen", "screenshot"),
                shortcut("overview", "Super+Tab", "show-overview"),
            ],
        }
    }
}

impl KeyboardSettings {
    /// Repeats emitted after holding a key for `held_ms` (the
    /// initial press is not counted).
    pub fn repeat_count(&self, held_ms: u32) -> u32 {
        if !self.repeat_enabled {
            return 0;
        }
        let delay = clamp_u16(self.repeat_delay_ms, 100, 2000) as u32;
        let interval = clamp_u16(self.repeat_interval_ms, 10, 500) as u32;
        if held_ms < delay {
            0
        } else {
            1 + (held_ms - delay) / interval
        }
    }

    pub fn repeat_rate_hz(&self) -> f32 {
        1000.0 / clamp_u16(self.repeat_interval_ms, 10, 500) as f32
    }

    /// The one bounded considered set every shortcut sink
    /// judges: enabled entries inside the first
    /// [`MAX_SHORTCUT_SCAN`] entries, at most
    /// [`MAX_SHORTCUT_CONSIDERED`] of them. The scan itself is
    /// capped, so disabled filler of any length costs bounded
    /// work, and filler inside the prefix cannot shield a
    /// binding or conflict behind it.
    fn considered_shortcut_indices(&self) -> Vec<usize> {
        let mut considered: Vec<usize> = Vec::new();
        for (i, s) in self.shortcuts.iter().take(MAX_SHORTCUT_SCAN).enumerate() {
            if !s.enabled {
                continue;
            }
            if considered.len() >= MAX_SHORTCUT_CONSIDERED {
                break;
            }
            considered.push(i);
        }
        considered
    }

    pub fn find_shortcut(&self, chord: &KeyChord) -> Option<&Shortcut> {
        // Forged plain-typing/reserved/invalid bindings never
        // fire, even if they bypassed parse/sanitized. Same
        // considered set as conflicts(): a valid binding behind
        // disabled filler inside the scan prefix still fires.
        self.considered_shortcut_indices()
            .into_iter()
            .map(|i| &self.shortcuts[i])
            .find(|s| {
                valid_chord_key(&s.chord.key)
                    && !s.chord.is_reserved()
                    && !s.chord.is_plain_typing()
                    && &s.chord == chord
            })
    }

    /// Pairs of enabled shortcuts claiming the same chord.
    pub fn conflicts(&self) -> Vec<(&Shortcut, &Shortcut)> {
        // Group the considered set by canonical chord and
        // generate pairs in (first, second) index order stopping
        // at the pair cap: disabled filler inside the scan
        // prefix cannot shield a real conflict, a same-chord
        // flood cannot force quadratic pair generation, and the
        // capped scan does bounded work on a forged list of any
        // length (validate() inherits the same bound). Chord
        // validity is judged before any clone/hash/group work,
        // so a forged huge invalid key costs O(1) per entry,
        // not its size; invalid entries claim no chord and
        // form no conflict (validate() reports them invalid).
        let considered = self.considered_shortcut_indices();
        let mut by_chord: std::collections::HashMap<KeyChord, Vec<usize>> =
            std::collections::HashMap::new();
        for &i in &considered {
            if !valid_chord_key(&self.shortcuts[i].chord.key) {
                continue;
            }
            by_chord
                .entry(self.shortcuts[i].chord.clone())
                .or_default()
                .push(i);
        }
        let mut pairs: Vec<(usize, usize)> = Vec::new();
        'outer: for &i in &considered {
            let s = &self.shortcuts[i];
            if !valid_chord_key(&s.chord.key) {
                continue;
            }
            let Some(idxs) = by_chord.get(&s.chord) else {
                continue;
            };
            for &j in &idxs[idxs.partition_point(|&j| j <= i)..] {
                if pairs.len() >= MAX_SHORTCUT_CONSIDERED {
                    break 'outer;
                }
                pairs.push((i, j));
            }
        }
        pairs
            .into_iter()
            .map(|(i, j)| (&self.shortcuts[i], &self.shortcuts[j]))
            .collect()
    }
}

// ---------------------------------------------------------------------
// Pen
// ---------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PressureCurve {
    Linear,
    /// Light touch registers more (exponent < 1).
    Soft,
    /// Needs a heavier hand (exponent > 1).
    Firm,
    Custom,
}
string_enum!(
    PressureCurve,
    (Linear, "linear"),
    (Soft, "soft"),
    (Firm, "firm"),
    (Custom, "custom")
);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PenButtonAction {
    None,
    RightClick,
    MiddleClick,
    Eraser,
    Pan,
    ShowMenu,
}
string_enum!(
    PenButtonAction,
    (None, "none"),
    (RightClick, "right-click"),
    (MiddleClick, "middle-click"),
    (Eraser, "eraser"),
    (Pan, "pan"),
    (ShowMenu, "show-menu")
);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PenSettings {
    pub enabled: bool,
    pub curve: PressureCurve,
    /// Custom exponent x100, 25..=400 (100 = linear).
    pub custom_exponent_pct: u16,
    /// Raw pressure below this reads as no contact, 0..=50.
    pub min_pressure_pct: u8,
    /// Raw pressure at/above this saturates, 50..=100.
    pub max_pressure_pct: u8,
    /// 0 = raw, 95 = very smooth (exponential moving average).
    pub smoothing_pct: u8,
    pub tilt_enabled: bool,
    pub barrel_button: PenButtonAction,
    pub eraser: PenButtonAction,
    pub palm_rejection: bool,
    /// Relative (mouse-like) instead of absolute positioning.
    pub relative_mode: bool,
}

impl Default for PenSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            curve: PressureCurve::Linear,
            custom_exponent_pct: 100,
            min_pressure_pct: 2,
            max_pressure_pct: 100,
            smoothing_pct: 20,
            tilt_enabled: true,
            barrel_button: PenButtonAction::RightClick,
            eraser: PenButtonAction::Eraser,
            palm_rejection: true,
            relative_mode: false,
        }
    }
}

impl PenSettings {
    fn exponent(&self) -> f32 {
        match self.curve {
            PressureCurve::Linear => 1.0,
            PressureCurve::Soft => 0.6,
            PressureCurve::Firm => 1.8,
            PressureCurve::Custom => clamp_u16(self.custom_exponent_pct, 25, 400) as f32 / 100.0,
        }
    }

    /// Raw device pressure 0.0..=1.0 -> application pressure.
    /// Below `min_pressure_pct` is no contact (0), at/above
    /// `max_pressure_pct` saturates (1); between them the range is
    /// renormalized and the curve applied.
    pub fn map_pressure(&self, raw: f32) -> f32 {
        if !self.enabled || !raw.is_finite() {
            return 0.0;
        }
        let raw = raw.clamp(0.0, 1.0);
        let lo = self.min_pressure_pct.min(50) as f32 / 100.0;
        let hi = (self.max_pressure_pct.clamp(50, 100) as f32 / 100.0).max(lo + 0.01);
        if raw <= lo {
            return 0.0;
        }
        if raw >= hi {
            return 1.0;
        }
        let normalized = (raw - lo) / (hi - lo);
        normalized.powf(self.exponent()).clamp(0.0, 1.0)
    }

    /// One smoothing step toward the mapped pressure.
    pub fn smooth_pressure(&self, previous: f32, raw: f32) -> f32 {
        let target = self.map_pressure(raw);
        let alpha = 1.0 - (self.smoothing_pct.min(95) as f32 / 100.0);
        if !previous.is_finite() {
            return target;
        }
        (previous + alpha * (target - previous)).clamp(0.0, 1.0)
    }
}

// ---------------------------------------------------------------------
// Touch
// ---------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TouchPress {
    Tap,
    LongPress,
    Drag,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TouchSettings {
    pub enabled: bool,
    /// Visual ripple on touch.
    pub feedback: bool,
    /// 250..=2000 ms.
    pub long_press_ms: u16,
    /// Max gap between taps of a double-tap, 150..=1000 ms.
    pub double_tap_ms: u16,
    /// Movement beyond this is a drag, not a tap, 4..=64 px.
    pub tap_radius_px: u16,
    pub edge_gestures: bool,
    pub palm_rejection: bool,
    pub multi_touch: bool,
    /// 25..=300.
    pub scroll_speed_pct: u16,
}

impl Default for TouchSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            feedback: true,
            long_press_ms: 500,
            double_tap_ms: 300,
            tap_radius_px: 12,
            edge_gestures: true,
            palm_rejection: true,
            multi_touch: true,
            scroll_speed_pct: 100,
        }
    }
}

impl TouchSettings {
    pub fn classify_press(&self, duration_ms: u32, movement_px: f32) -> TouchPress {
        if !movement_px.is_finite()
            || movement_px < 0.0
            || movement_px > clamp_u16(self.tap_radius_px, 4, 64) as f32
        {
            TouchPress::Drag
        } else if duration_ms >= clamp_u16(self.long_press_ms, 250, 2000) as u32 {
            TouchPress::LongPress
        } else {
            TouchPress::Tap
        }
    }

    pub fn is_double_tap(&self, gap_ms: u32, distance_px: f32) -> bool {
        self.enabled
            && gap_ms <= clamp_u16(self.double_tap_ms, 150, 1000) as u32
            && distance_px.is_finite()
            && distance_px >= 0.0
            && distance_px <= clamp_u16(self.tap_radius_px, 4, 64) as f32 * 2.0
    }
}

// ---------------------------------------------------------------------
// Agent input: actions, permissions, audit
// ---------------------------------------------------------------------

/// What an agent (automation/AI) is asking to inject. Grouped by
/// risk: moving the pointer is benign, typing and shortcuts can
/// run commands, changing settings can weaken the policy itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AgentAction {
    MovePointer,
    Click,
    Drag,
    Scroll,
    TypeText,
    KeyChord,
    Gesture,
    PenInput,
    TouchInput,
    ChangeSettings,
}
string_enum!(
    AgentAction,
    (MovePointer, "move-pointer"),
    (Click, "click"),
    (Drag, "drag"),
    (Scroll, "scroll"),
    (TypeText, "type-text"),
    (KeyChord, "key-chord"),
    (Gesture, "gesture"),
    (PenInput, "pen-input"),
    (TouchInput, "touch-input"),
    (ChangeSettings, "change-settings")
);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Permission {
    Deny,
    Ask,
    Allow,
}
string_enum!(Permission, (Deny, "deny"), (Ask, "ask"), (Allow, "allow"));

#[derive(Clone, PartialEq, Eq)]
pub struct AgentSettings {
    /// Master switch. Default off: no agent input until the user
    /// opts in.
    pub enabled: bool,
    pub pointer: Permission,
    pub click: Permission,
    pub scroll: Permission,
    pub typing: Permission,
    pub shortcuts: Permission,
    pub gestures: Permission,
    pub pen_touch: Permission,
    /// Default deny: an agent must not weaken its own policy.
    pub change_settings: Permission,
    /// Sensitive requests (password fields, payment, deletion...)
    /// always need confirmation, even when the class is allowed.
    pub confirm_sensitive: bool,
    /// 1..=6000; a runaway agent hits this and is denied.
    pub max_actions_per_minute: u16,
    /// After this, permission degrades to Ask (re-authenticate).
    /// 60..=86400.
    pub session_timeout_secs: u32,
    /// Required when `enabled`: no audit, no agent input.
    pub audit_enabled: bool,
    /// 1..=365.
    pub audit_retention_days: u16,
    /// Typed text is never written to the audit log verbatim.
    /// The backend must always record with the sanitized policy
    /// value (sanitized forces this on when agent input is
    /// enabled, and `authorize` denies while it is off); an
    /// explicit `redact_text=false` record call is the caller's
    /// own choice, never a policy the model endorses.
    pub audit_redact_text: bool,
    pub audit_max_entries: usize,
    /// If non-empty, agent input is limited to these apps.
    /// Empty means unrestricted by allow list (blocked_apps
    /// still applies); canonical lowercase ids.
    pub allowed_apps: Vec<String>,
    pub blocked_apps: Vec<String>,
    /// Chords an agent may never send, on top of reserved chords.
    pub blocked_chords: Vec<KeyChord>,
}

impl Default for AgentSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            pointer: Permission::Ask,
            click: Permission::Ask,
            scroll: Permission::Ask,
            typing: Permission::Ask,
            shortcuts: Permission::Ask,
            gestures: Permission::Ask,
            pen_touch: Permission::Ask,
            change_settings: Permission::Deny,
            confirm_sensitive: true,
            max_actions_per_minute: 600,
            session_timeout_secs: 3600,
            audit_enabled: true,
            audit_retention_days: 30,
            audit_redact_text: true,
            audit_max_entries: 10_000,
            allowed_apps: Vec::new(),
            blocked_apps: Vec::new(),
            blocked_chords: Vec::new(),
        }
    }
}

impl AgentSettings {
    pub fn permission_for(&self, action: AgentAction) -> Permission {
        match action {
            AgentAction::MovePointer => self.pointer,
            AgentAction::Click | AgentAction::Drag => self.click,
            AgentAction::Scroll => self.scroll,
            AgentAction::TypeText => self.typing,
            AgentAction::KeyChord => self.shortcuts,
            AgentAction::Gesture => self.gestures,
            AgentAction::PenInput | AgentAction::TouchInput => self.pen_touch,
            AgentAction::ChangeSettings => self.change_settings,
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct AgentRequest {
    pub action: AgentAction,
    /// Target app id, when known.
    pub app: Option<String>,
    /// For `KeyChord` actions.
    pub chord: Option<KeyChord>,
    /// Password/payment/destructive context.
    pub sensitive: bool,
    pub actions_in_last_minute: u32,
    pub session_age_secs: u32,
}

impl AgentRequest {
    pub fn new(action: AgentAction) -> Self {
        Self {
            action,
            app: None,
            chord: None,
            sensitive: false,
            actions_in_last_minute: 0,
            session_age_secs: 0,
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct Authorization {
    pub decision: Permission,
    pub reason: String,
}

impl AgentSettings {
    /// Decide one request. Fail-closed order: master switch, audit
    /// requirement, rate limit, app allow/block lists, blocked and
    /// reserved chords, then the per-class permission, degraded to
    /// Ask by session age and sensitive context. Deny is never
    /// upgraded; Allow can only degrade to Ask, never the reverse.
    pub fn authorize(&self, req: &AgentRequest) -> Authorization {
        let deny = |reason: &str| Authorization {
            decision: Permission::Deny,
            reason: reason.to_string(),
        };
        if !self.enabled {
            return deny("agent input is disabled");
        }
        if !self.audit_enabled {
            return deny("audit logging is off; agent input requires it");
        }
        if !self.audit_redact_text {
            return deny("audit redaction is off; agent input requires it");
        }
        // Forged policy caps clamp at both ends; over-cap or
        // invalid policy lists deny rather than being scanned
        // or ignored. Empty allowed_apps means unrestricted
        // (blocked_apps still applies) -- deliberate, loud here.
        if self.allowed_apps.len() > MAX_APPS
            || self.blocked_apps.len() > MAX_APPS
            || self.blocked_chords.len() > MAX_BLOCKED_CHORDS
            || self
                .allowed_apps
                .iter()
                .chain(self.blocked_apps.iter())
                .any(|a| canonical_id(a).is_none())
            || self.blocked_chords.iter().any(|c| !valid_chord_key(&c.key))
        {
            return deny("agent policy lists are invalid or over cap");
        }
        let rate_cap = u32::from(clamp_u16(self.max_actions_per_minute, 1, 6000));
        if req.actions_in_last_minute >= rate_cap {
            return deny("agent action rate limit reached");
        }
        match &req.app {
            Some(app) => {
                let Some(app) = canonical_id(app) else {
                    return deny("target app identity is invalid");
                };
                if self
                    .blocked_apps
                    .iter()
                    .any(|a| canonical_id(a).as_deref() == Some(app.as_str()))
                {
                    return deny("target app is blocked for agent input");
                }
                if !self.allowed_apps.is_empty()
                    && !self
                        .allowed_apps
                        .iter()
                        .any(|a| canonical_id(a).as_deref() == Some(app.as_str()))
                {
                    return deny("target app is not on the agent allow list");
                }
            }
            None if !self.allowed_apps.is_empty() || !self.blocked_apps.is_empty() => {
                return deny("target app is unknown; app allow/block lists cannot be checked");
            }
            None => {}
        }
        if req.action == AgentAction::KeyChord && req.chord.is_none() {
            return deny("chord is unknown; reserved/blocked chords cannot be checked");
        }
        if let Some(chord) = &req.chord {
            if !valid_chord_key(&chord.key) {
                return deny("chord identity is invalid");
            }
            if chord.is_reserved() {
                return deny("chord is reserved by the system");
            }
            if self.blocked_chords.iter().any(|c| c == chord) {
                return deny("chord is blocked for agent input");
            }
        }
        // A chord payload needs the shortcuts permission
        // whatever label the request carries.
        let mut base = self.permission_for(req.action);
        if req.chord.is_some() {
            base = match (base, self.shortcuts) {
                (Permission::Deny, _) | (_, Permission::Deny) => Permission::Deny,
                (Permission::Ask, _) | (_, Permission::Ask) => Permission::Ask,
                _ => Permission::Allow,
            };
        }
        if base == Permission::Deny {
            return deny("action class is denied by policy");
        }
        if req.session_age_secs > self.session_timeout_secs.clamp(60, 86_400) {
            return Authorization {
                decision: Permission::Ask,
                reason: "agent session expired; confirm to continue".to_string(),
            };
        }
        if req.sensitive && self.confirm_sensitive {
            return Authorization {
                decision: Permission::Ask,
                reason: "sensitive context requires confirmation".to_string(),
            };
        }
        Authorization {
            decision: base,
            reason: match base {
                Permission::Allow => "allowed by policy".to_string(),
                Permission::Ask => "policy requires confirmation".to_string(),
                Permission::Deny => "denied by policy".to_string(),
            },
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct AuditEntry {
    pub timestamp_unix: i64,
    pub action: AgentAction,
    pub app: String,
    pub decision: Permission,
    pub reason: String,
    /// Redacted per policy; never raw typed text when redaction on.
    pub detail: String,
}

/// Bounded, retention-pruned audit trail. In-memory model; the
/// backend persists entries append-only. Eviction advances a
/// head offset (amortised compaction), never front-drains per
/// record.
#[derive(Clone, Default, Eq)]
pub struct AuditLog {
    entries: Vec<AuditEntry>,
    head: usize,
    pub max_entries: usize,
}
impl PartialEq for AuditLog {
    fn eq(&self, other: &Self) -> bool {
        self.entries() == other.entries() && self.max_entries == other.max_entries
    }
}

/// Case-insensitive (ASCII) scrub of an identity spelling from
/// already-bounded text, re-bounded afterwards so replacement
/// can never expand the stored field past its cap.
fn scrub_identity(text: &str, app: Option<&str>, max_chars: usize) -> String {
    let rendered = bounded_render(text, max_chars);
    let Some(app) = app.filter(|a| !a.is_empty() && a.len() <= 64) else {
        return rendered;
    };
    let hay = rendered.to_ascii_lowercase();
    let needle = app.to_ascii_lowercase();
    if !hay.contains(&needle) {
        return rendered;
    }
    let mut out = String::new();
    let mut rest = rendered.as_str();
    let mut rest_lower = hay.as_str();
    while let Some(pos) = rest_lower.find(&needle) {
        out.push_str(&rest[..pos]);
        out.push_str("[redacted]");
        rest = &rest[pos + needle.len()..];
        rest_lower = &rest_lower[pos + needle.len()..];
        if out.len() > max_chars * 2 {
            break;
        }
    }
    out.push_str(rest);
    bounded_render(&out, max_chars)
}

impl AuditLog {
    pub fn new(max_entries: usize) -> Self {
        Self {
            entries: Vec::new(),
            head: 0,
            max_entries: max_entries.clamp(1, 1_000_000),
        }
    }

    pub fn entries(&self) -> &[AuditEntry] {
        &self.entries[self.head.min(self.entries.len())..]
    }

    /// Record one authorization. When `redact_text` is set the
    /// detail is replaced by its length whatever action label
    /// the request carries, and the app identity is redacted
    /// in entry/reason/detail alike (canonical variants too).
    pub fn record(
        &mut self,
        timestamp_unix: i64,
        req: &AgentRequest,
        auth: &Authorization,
        detail: &str,
        redact_text: bool,
    ) {
        let detail = if redact_text {
            let n = detail.chars().take(1_000_001).count();
            if n > 1_000_000 {
                "[redacted 1000000+ chars]".to_string()
            } else {
                format!("[redacted {n} chars]")
            }
        } else {
            scrub_identity(detail, req.app.as_deref(), 256)
        };
        self.entries.push(AuditEntry {
            timestamp_unix,
            action: req.action,
            app: match &req.app {
                Some(_) if redact_text => "[redacted]".to_string(),
                Some(a) => bounded_render(a, 64),
                None => String::new(),
            },
            decision: auth.decision,
            reason: scrub_identity(&auth.reason, req.app.as_deref(), 128),
            detail,
        });
        let max = self.max_entries.clamp(1, 1_000_000);
        let live = self.entries.len() - self.head;
        if live > max {
            self.head += live - max;
            // Amortised compaction: drain the dead prefix only
            // once it is both large and at least half the vec.
            if self.head >= 1024 && self.head * 2 >= self.entries.len() {
                self.entries.drain(..self.head);
                self.head = 0;
            }
        }
    }

    /// Drop entries older than the retention window. Returns how
    /// many were removed.
    pub fn prune(&mut self, now_unix: i64, retention_days: u16) -> usize {
        let cutoff = now_unix.saturating_sub(i64::from(retention_days.clamp(1, 365)) * 86_400);
        if self.head > 0 {
            self.entries.drain(..self.head);
            self.head = 0;
        }
        let before = self.entries.len();
        self.entries.retain(|e| e.timestamp_unix >= cutoff);
        before - self.entries.len()
    }
}

// Bounded Debug: forged strings/lists never render whole.
impl fmt::Debug for KeyChord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyChord")
            .field("modifiers", &self.modifiers)
            .field("key", &bounded_render(&self.key, 32))
            .finish()
    }
}
impl fmt::Debug for Shortcut {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Shortcut")
            .field("id", &bounded_render(&self.id, 64))
            .field("chord", &self.chord)
            .field("action", &bounded_render(&self.action, 128))
            .field("enabled", &self.enabled)
            .finish()
    }
}
impl fmt::Debug for KeyboardSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "KeyboardSettings {{ layout: {:?}, variant: {:?}, repeat_enabled: {:?}, repeat_delay_ms: {:?}, repeat_interval_ms: {:?}, caps_lock: {:?}, num_lock_on_start: {:?}, shortcuts: ",
            bounded_render(&self.layout,64), bounded_render(&self.variant,64), self.repeat_enabled,
            self.repeat_delay_ms, self.repeat_interval_ms, self.caps_lock, self.num_lock_on_start)?;
        debug_list(f, &self.shortcuts)?;
        write!(f, " }}")
    }
}
impl fmt::Debug for AgentSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AgentSettings {{ enabled: {:?}, pointer: {:?}, click: {:?}, scroll: {:?}, typing: {:?}, shortcuts: {:?}, gestures: {:?}, pen_touch: {:?}, change_settings: {:?}, confirm_sensitive: {:?}, max_actions_per_minute: {:?}, session_timeout_secs: {:?}, audit_enabled: {:?}, audit_retention_days: {:?}, audit_redact_text: {:?}, audit_max_entries: {:?}, allowed_apps: ",
            self.enabled,self.pointer,self.click,self.scroll,self.typing,self.shortcuts,self.gestures,
            self.pen_touch,self.change_settings,self.confirm_sensitive,self.max_actions_per_minute,
            self.session_timeout_secs,self.audit_enabled,self.audit_retention_days,self.audit_redact_text,
            self.audit_max_entries)?;
        // App identities are audit-sensitive: counts only.
        write!(
            f,
            "[{} total], blocked_apps: [{} total], blocked_chords: ",
            self.allowed_apps.len(),
            self.blocked_apps.len()
        )?;
        debug_list(f, &self.blocked_chords)?;
        write!(f, " }}")
    }
}
impl fmt::Debug for AgentRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AgentRequest")
            .field("action", &self.action)
            .field("app", &self.app.as_deref().map(|a| bounded_render(a, 64)))
            .field("chord", &self.chord)
            .field("sensitive", &self.sensitive)
            .field("actions_in_last_minute", &self.actions_in_last_minute)
            .field("session_age_secs", &self.session_age_secs)
            .finish()
    }
}
impl fmt::Debug for Authorization {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Authorization")
            .field("decision", &self.decision)
            .field("reason", &bounded_render(&self.reason, 128))
            .finish()
    }
}
impl fmt::Debug for AuditEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuditEntry")
            .field("timestamp_unix", &self.timestamp_unix)
            .field("action", &self.action)
            .field("app", &bounded_render(&self.app, 64))
            .field("decision", &self.decision)
            .field("reason", &bounded_render(&self.reason, 128))
            .field("detail", &"[redacted]")
            .finish()
    }
}
impl fmt::Debug for AuditLog {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "AuditLog {{ entries: [{} total], max_entries: {:?} }}",
            self.entries.len(),
            self.max_entries
        )
    }
}
impl fmt::Debug for InputError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InputError")
            .field("field", &bounded_render(&self.field, 64))
            .field("message", &bounded_render(&self.message, 256))
            .finish()
    }
}
impl fmt::Debug for InputSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InputSettings")
            .field("pointer", &self.pointer)
            .field("touchpad", &self.touchpad)
            .field("keyboard", &self.keyboard)
            .field("pen", &self.pen)
            .field("touch", &self.touch)
            .field("agent", &self.agent)
            .finish()
    }
}

// ---------------------------------------------------------------------
// Top-level settings: validation, sanitizing, config text
// ---------------------------------------------------------------------

/// Every agent policy key. A config key that canonicalises to
/// one of these by case or separator spelling is still an
/// agent restriction/guard/permission/audit key: dropping it
/// with a warning while agent input stays enabled would fail
/// open, so it fails closed instead (see `from_config_text`).
const AGENT_KEYS: &[&str] = &[
    "agent.enabled",
    "agent.pointer",
    "agent.click",
    "agent.scroll",
    "agent.typing",
    "agent.shortcuts",
    "agent.gestures",
    "agent.pen_touch",
    "agent.change_settings",
    "agent.confirm_sensitive",
    "agent.max_actions_per_minute",
    "agent.session_timeout_secs",
    "agent.audit_enabled",
    "agent.audit_retention_days",
    "agent.audit_redact_text",
    "agent.audit_max_entries",
    "agent.allowed_apps",
    "agent.blocked_apps",
    "agent.blocked_chords",
];
/// Canonical config-key identity: ASCII/fullwidth letters and
/// digits only, lowercased, every separator (`._-/ ` and kin)
/// dropped. `AGENT.BLOCKED_APPS`, `agent .blocked_apps` and
/// `agent.blocked-apps` are the same key by this judgement;
/// exact spelling is still required to apply a value. A
/// non-ASCII alphanumeric (confusable twin) is a wildcard
/// position, so a lookalike spelling of an agent key still
/// matches and fails closed instead of slipping past a finite
/// confusable list; combining marks and invisible/format
/// material are dropped wherever they sit, including the
/// alphanumeric invisible fillers (U+115F, U+1160, U+3164,
/// U+FFA0), which are dropped material, never a wildcard
/// position or glued longer-key material.
/// Whole Unicode combining-mark class (general category
/// M: Mn, Mc and Me), not only the Latin/Greek/Cyrillic
/// diacritic blocks: an alphabetic mark from any script
/// (Hebrew points, Arabic vowel signs, Indic signs, Thai
/// marks, variation selectors, ...) is dropped separator
/// material in a canonical key exactly like U+0301, so no
/// mark spelling flips the agent-key judgement.
fn is_combining_mark(c: char) -> bool {
    matches!(
        c as u32,
        0x0300..=0x036f | 0x0483..=0x0489 | 0x0591..=0x05bd | 0x05bf
            | 0x05c1..=0x05c2 | 0x05c4..=0x05c5 | 0x05c7 | 0x0610..=0x061a
            | 0x064b..=0x065f | 0x0670 | 0x06d6..=0x06dc | 0x06df..=0x06e4
            | 0x06e7..=0x06e8 | 0x06ea..=0x06ed | 0x0711 | 0x0730..=0x074a
            | 0x07a6..=0x07b0 | 0x07eb..=0x07f3 | 0x07fd | 0x0816..=0x0819
            | 0x081b..=0x0823 | 0x0825..=0x0827 | 0x0829..=0x082d | 0x0859..=0x085b
            | 0x0898..=0x089f | 0x08ca..=0x08e1 | 0x08e3..=0x0903 | 0x093a..=0x093c
            | 0x093e..=0x094f | 0x0951..=0x0957 | 0x0962..=0x0963 | 0x0981..=0x0983
            | 0x09bc | 0x09be..=0x09c4 | 0x09c7..=0x09c8 | 0x09cb..=0x09cd
            | 0x09d7 | 0x09e2..=0x09e3 | 0x09fe | 0x0a01..=0x0a03
            | 0x0a3c | 0x0a3e..=0x0a42 | 0x0a47..=0x0a48 | 0x0a4b..=0x0a4d
            | 0x0a51 | 0x0a70..=0x0a71 | 0x0a75 | 0x0a81..=0x0a83
            | 0x0abc | 0x0abe..=0x0ac5 | 0x0ac7..=0x0ac9 | 0x0acb..=0x0acd
            | 0x0ae2..=0x0ae3 | 0x0afa..=0x0aff | 0x0b01..=0x0b03 | 0x0b3c
            | 0x0b3e..=0x0b44 | 0x0b47..=0x0b48 | 0x0b4b..=0x0b4d | 0x0b55..=0x0b57
            | 0x0b62..=0x0b63 | 0x0b82 | 0x0bbe..=0x0bc2 | 0x0bc6..=0x0bc8
            | 0x0bca..=0x0bcd | 0x0bd7 | 0x0c00..=0x0c04 | 0x0c3c
            | 0x0c3e..=0x0c44 | 0x0c46..=0x0c48 | 0x0c4a..=0x0c4d | 0x0c55..=0x0c56
            | 0x0c62..=0x0c63 | 0x0c81..=0x0c83 | 0x0cbc | 0x0cbe..=0x0cc4
            | 0x0cc6..=0x0cc8 | 0x0cca..=0x0ccd | 0x0cd5..=0x0cd6 | 0x0ce2..=0x0ce3
            | 0x0cf3 | 0x0d00..=0x0d03 | 0x0d3b..=0x0d3c | 0x0d3e..=0x0d44
            | 0x0d46..=0x0d48 | 0x0d4a..=0x0d4d | 0x0d57 | 0x0d62..=0x0d63
            | 0x0d81..=0x0d83 | 0x0dca | 0x0dcf..=0x0dd4 | 0x0dd6
            | 0x0dd8..=0x0ddf | 0x0df2..=0x0df3 | 0x0e31 | 0x0e34..=0x0e3a
            | 0x0e47..=0x0e4e | 0x0eb1 | 0x0eb4..=0x0ebc | 0x0ec8..=0x0ece
            | 0x0f18..=0x0f19 | 0x0f35 | 0x0f37 | 0x0f39
            | 0x0f3e..=0x0f3f | 0x0f71..=0x0f84 | 0x0f86..=0x0f87 | 0x0f8d..=0x0f97
            | 0x0f99..=0x0fbc | 0x0fc6 | 0x102b..=0x103e | 0x1056..=0x1059
            | 0x105e..=0x1060 | 0x1062..=0x1064 | 0x1067..=0x106d | 0x1071..=0x1074
            | 0x1082..=0x108d | 0x108f | 0x109a..=0x109d | 0x135d..=0x135f
            | 0x1712..=0x1715 | 0x1732..=0x1734 | 0x1752..=0x1753 | 0x1772..=0x1773
            | 0x17b4..=0x17d3 | 0x17dd | 0x180b..=0x180d | 0x180f
            | 0x1885..=0x1886 | 0x18a9 | 0x1920..=0x192b | 0x1930..=0x193b
            | 0x1a17..=0x1a1b | 0x1a55..=0x1a5e | 0x1a60..=0x1a7c | 0x1a7f
            | 0x1ab0..=0x1aff | 0x1b00..=0x1b04 | 0x1b34..=0x1b44 | 0x1b6b..=0x1b73
            | 0x1b80..=0x1b82 | 0x1ba1..=0x1bad | 0x1be6..=0x1bf3 | 0x1c24..=0x1c37
            | 0x1cd0..=0x1cd2 | 0x1cd4..=0x1ce8 | 0x1ced | 0x1cf4
            | 0x1cf7..=0x1cf9 | 0x1dc0..=0x1dff | 0x20d0..=0x20ff | 0x2cef..=0x2cf1
            | 0x2d7f | 0x2de0..=0x2dff | 0x302a..=0x302f | 0x3099..=0x309a
            | 0xa66f..=0xa672 | 0xa674..=0xa67d | 0xa69e..=0xa69f | 0xa6f0..=0xa6f1
            | 0xa802 | 0xa806 | 0xa80b | 0xa823..=0xa827
            | 0xa82c | 0xa880..=0xa881 | 0xa8b4..=0xa8c5 | 0xa8e0..=0xa8f1
            | 0xa8ff | 0xa926..=0xa92d | 0xa947..=0xa953 | 0xa980..=0xa983
            | 0xa9b3..=0xa9c0 | 0xa9e5 | 0xaa29..=0xaa36 | 0xaa43
            | 0xaa4c..=0xaa4d | 0xaa7b..=0xaa7d | 0xaab0 | 0xaab2..=0xaab4
            | 0xaab7..=0xaab8 | 0xaabe..=0xaabf | 0xaac1 | 0xaaeb..=0xaaef
            | 0xaaf5..=0xaaf6 | 0xabe3..=0xabea | 0xabec..=0xabed | 0xfb1e
            | 0xfe00..=0xfe0f | 0xfe20..=0xfe2f | 0x101fd | 0x102e0
            | 0x10376..=0x1037a | 0x10a01..=0x10a03 | 0x10a05..=0x10a06 | 0x10a0c..=0x10a0f
            | 0x10a38..=0x10a3a | 0x10a3f | 0x10ae5..=0x10ae6 | 0x10d24..=0x10d27
            | 0x10eab..=0x10eac | 0x10efd..=0x10eff | 0x10f46..=0x10f50 | 0x10f82..=0x10f85
            | 0x11000..=0x11002 | 0x11038..=0x11046 | 0x11070 | 0x11073..=0x11074
            | 0x1107f..=0x11082 | 0x110b0..=0x110ba | 0x110c2 | 0x11100..=0x11102
            | 0x11127..=0x11134 | 0x11145..=0x11146 | 0x11173 | 0x11180..=0x11182
            | 0x111b3..=0x111c0 | 0x111c9..=0x111cc | 0x111ce..=0x111cf | 0x1122c..=0x11237
            | 0x1123e | 0x11241 | 0x112df..=0x112ea | 0x11300..=0x11303
            | 0x1133b..=0x1133c | 0x1133e..=0x11344 | 0x11347..=0x11348 | 0x1134b..=0x1134d
            | 0x11357 | 0x11362..=0x11363 | 0x11366..=0x1136c | 0x11370..=0x11374
            | 0x11435..=0x11446 | 0x1145e | 0x114b0..=0x114c3 | 0x115af..=0x115b5
            | 0x115b8..=0x115c0 | 0x115dc..=0x115dd | 0x11630..=0x11640 | 0x116ab..=0x116b7
            | 0x1171d..=0x1172b | 0x1182c..=0x1183a | 0x11930..=0x11935 | 0x11937..=0x11938
            | 0x1193b..=0x1193e | 0x11940 | 0x11942..=0x11943 | 0x119d1..=0x119d7
            | 0x119da..=0x119e0 | 0x119e4 | 0x11a01..=0x11a0a | 0x11a33..=0x11a39
            | 0x11a3b..=0x11a3e | 0x11a47 | 0x11a51..=0x11a5b | 0x11a8a..=0x11a99
            | 0x11c2f..=0x11c36 | 0x11c38..=0x11c3f | 0x11c92..=0x11ca7 | 0x11ca9..=0x11cb6
            | 0x11d31..=0x11d36 | 0x11d3a | 0x11d3c..=0x11d3d | 0x11d3f..=0x11d45
            | 0x11d47 | 0x11d8a..=0x11d8e | 0x11d90..=0x11d91 | 0x11d93..=0x11d97
            | 0x11ef3..=0x11ef6 | 0x11f00..=0x11f01 | 0x11f03 | 0x11f34..=0x11f3a
            | 0x11f3e..=0x11f42 | 0x13440 | 0x13447..=0x13455 | 0x16af0..=0x16af4
            | 0x16b30..=0x16b36 | 0x16f4f | 0x16f51..=0x16f87 | 0x16f8f..=0x16f92
            | 0x16fe4 | 0x16ff0..=0x16ff1 | 0x1bc9d..=0x1bc9e | 0x1cf00..=0x1cf2d
            | 0x1cf30..=0x1cf46 | 0x1d165..=0x1d169 | 0x1d16d..=0x1d172 | 0x1d17b..=0x1d182
            | 0x1d185..=0x1d18b | 0x1d1aa..=0x1d1ad | 0x1d242..=0x1d244 | 0x1da00..=0x1da36
            | 0x1da3b..=0x1da6c | 0x1da75 | 0x1da84 | 0x1da9b..=0x1da9f
            | 0x1daa1..=0x1daaf | 0x1e000..=0x1e006 | 0x1e008..=0x1e018 | 0x1e01b..=0x1e021
            | 0x1e023..=0x1e024 | 0x1e026..=0x1e02a | 0x1e08f | 0x1e130..=0x1e136
            | 0x1e2ae | 0x1e2ec..=0x1e2ef | 0x1e4ec..=0x1e4ef | 0x1e8d0..=0x1e8d6
            | 0x1e944..=0x1e94a | 0xe0100..=0xe01ef
    )
}
/// One canonical key character: outer `None` is a separator,
/// combining mark or invisible/format character (dropped),
/// inner `None` is a confusable wildcard position. The
/// invisible judgement comes before the alphanumeric
/// wildcard arm, so an alphanumeric invisible filler is
/// dropped exactly like every other invisible character.
fn canonical_key_char(c: char) -> Option<Option<char>> {
    if is_combining_mark(c) || is_invisible_char(c) {
        return None;
    }
    match c {
        '\u{ff21}'..='\u{ff3a}' => Some(char::from_u32(c as u32 - 0xff21 + u32::from(b'a'))),
        '\u{ff41}'..='\u{ff5a}' => Some(char::from_u32(c as u32 - 0xff41 + u32::from(b'a'))),
        '\u{ff10}'..='\u{ff19}' => Some(char::from_u32(c as u32 - 0xff10 + u32::from(b'0'))),
        _ if c.is_ascii_alphanumeric() => Some(Some(c.to_ascii_lowercase())),
        _ if c.is_alphanumeric() => Some(None), // confusable wildcard
        _ => None,
    }
}
fn canonical_config_key(raw: &str) -> Option<Vec<Option<char>>> {
    let mut out: Vec<Option<char>> = Vec::new();
    for c in raw.chars() {
        if let Some(mapped) = canonical_key_char(c) {
            out.push(mapped);
            if out.len() > 32 {
                return None; // longer than any agent key
            }
        }
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}
fn agent_key_canonical(key: &str) -> impl Iterator<Item = char> + '_ {
    key.chars().filter(|c| c.is_ascii_alphanumeric())
}
/// The exact agent key a canonical form equals, if any.
fn match_agent_key(canon: &[Option<char>]) -> Option<&'static str> {
    AGENT_KEYS
        .iter()
        .find(|k| {
            agent_key_canonical(k).count() == canon.len()
                && canon
                    .iter()
                    .zip(agent_key_canonical(k))
                    .all(|(got, want)| got.is_none_or(|g| g == want))
        })
        .copied()
}
/// Whether a canonical form is still a prefix of some agent
/// key (wildcards match any position).
fn is_agent_key_prefix(canon: &[Option<char>]) -> bool {
    AGENT_KEYS.iter().any(|k| {
        agent_key_canonical(k).count() >= canon.len()
            && canon
                .iter()
                .zip(agent_key_canonical(k))
                .all(|(got, want)| got.is_none_or(|g| g == want))
    })
}
/// The exact agent key `raw` canonicalises to, if any.
fn canonical_agent_key(raw: &str) -> Option<&'static str> {
    match_agent_key(&canonical_config_key(raw)?)
}
/// Agent key named at the start of a raw config line by
/// canonical prefix judgement: separators spelled with spaces
/// or tabs (`agent . blocked_apps bank`, `agent blocked_apps`,
/// `agent typing deny`) split the key across tokens, so the
/// canonical form is built token by token until it equals an
/// agent key at a boundary (end of line, whitespace, or a
/// value delimiter such as `=`/`:`), however the separators
/// are spelled. A combining-mark or invisible/format run
/// after an exact key is such a boundary, never glue to the
/// value (`agent.blocked_apps` + combining mark + `bank`
/// and `agent.blocked_apps` + U+3164 + `bank` fail closed
/// exactly like the space/equals spellings), and whatever
/// follows that run -- value directly, a key separator plus
/// value (`agent.blocked_apps` + combining mark + `_bank`),
/// or a value delimiter -- is on the value side and cannot
/// flip the judgement back to a longer unknown key.
/// Invisible material is dropped wherever it sits, so the
/// alphanumeric invisible fillers judge exactly like every
/// other invisible character on either side of a separator.
/// A key separator glued to more key material, with no
/// preceding combining/invisible run, is a longer unknown
/// key, not a match:
/// once that first separator establishes the glued longer
/// key, the whole dropped run after it -- further key
/// separators, combining marks and invisible/format
/// characters, in any count or mixture
/// (`agent.blocked_apps__extra`, `agent.blocked_apps_.extra`,
/// `agent.blocked_apps_` + combining mark + `_extra`,
/// `agent.blocked_apps_` + zero-width space + `extra`) --
/// is dropped key material, so separator count or spelling
/// never flips the judgement; alphanumeric material after
/// that run spells the longer unknown key, while whitespace,
/// a value delimiter or end of line after it is the boundary
/// and fails closed (`agent.blocked_apps__ bank`,
/// `agent.blocked_apps_=bank`). Dropped material before the
/// first separator (combining or invisible run) is the
/// boundary instead, never glue. The budget counts
/// canonical characters only:
/// dropped separators, combining marks and invisible chars
/// never consume it, so a separator flood of any length --
/// before the key, between its letters, or between key and
/// value, equals-less, equals or overlong line alike --
/// cannot flip the judgement. Scanning stops once the
/// canonical form is no longer a prefix of any agent key
/// (at most the longest agent key in canonical chars); total
/// work stays bounded by the config byte cap, since the line
/// is already in memory and each line is judged once.
/// Dropped key material after a first key separator: further
/// key separators, combining marks and invisible/format
/// characters (whitespace is a boundary, never dropped glue,
/// even where a control character is also invisible).
fn is_dropped_key_material(c: char) -> bool {
    matches!(c, '.' | '_' | '-' | '/')
        || is_combining_mark(c)
        || (is_invisible_char(c) && !c.is_whitespace())
}
fn line_prefix_agent_key(line: &str) -> Option<&'static str> {
    let mut canon: Vec<Option<char>> = Vec::new();
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        let Some(mapped) = canonical_key_char(c) else {
            continue; // separator/combining/invisible: key may continue
        };
        canon.push(mapped);
        if let Some(exact) = match_agent_key(&canon) {
            // Boundary judgement on what follows the key.
            let mut look = chars.clone();
            let mut dropped_run = false;
            loop {
                match look.next() {
                    None => return Some(exact),
                    // Combining and invisible/format material
                    // alike, including the alphanumeric
                    // invisible fillers: dropped wherever it
                    // sits, never glued key material. This arm
                    // precedes the alphanumeric arm so a filler
                    // cannot read as a longer unknown key.
                    Some(n) if is_combining_mark(n) || is_invisible_char(n) => {
                        dropped_run = true;
                    }
                    Some(n) if n.is_whitespace() => return Some(exact),
                    // A dropped run between key and value is a
                    // boundary like every other dropped
                    // separator run, not glue: the value that
                    // follows it cannot flip the judgement.
                    // Glued key material with no separator
                    // (`blocked_appsx`) spells a longer unknown
                    // key, not a boundary.
                    Some(n) if n.is_alphanumeric() => {
                        if dropped_run {
                            return Some(exact);
                        }
                        break;
                    }
                    Some(n) if matches!(n, '.' | '_' | '-' | '/') => {
                        // A dropped run before this separator
                        // already established the boundary: the
                        // separator and whatever follows it are
                        // on the value side, so they cannot
                        // re-glue the value to the key as a
                        // longer unknown key.
                        if dropped_run {
                            return Some(exact);
                        }
                        // Key separator: glued to more key
                        // material it spells a longer unknown
                        // key; trailing, it is a boundary. Skip
                        // the whole dropped run after it (further
                        // separators, combining marks,
                        // invisible/format characters) so its
                        // count or spelling never flips the
                        // judgement: alphanumeric material after
                        // the run is the longer key, anything
                        // else (whitespace, value delimiter, end
                        // of line) is the boundary.
                        let mut glued = false;
                        for m in look.by_ref() {
                            if is_dropped_key_material(m) {
                                continue;
                            }
                            glued = m.is_alphanumeric();
                            break;
                        }
                        if glued {
                            break;
                        }
                        return Some(exact);
                    }
                    // Value delimiter (`=`, `:`, `;`, fullwidth
                    // equals, quotes, ...): boundary.
                    Some(_) => return Some(exact),
                }
            }
            // Longer unknown key: keep scanning only while it
            // could still reach a longer agent key (it cannot
            // past a full match, so this exits via prefix).
        }
        if !is_agent_key_prefix(&canon) {
            return None;
        }
    }
    None
}
/// Agent key named by a raw config line, exact or canonical:
/// the canonical-budget prefix judgement above, or the text
/// before the first `=` canonicalised whole, so an overlong,
/// equals-less or separator-flooded restriction line still
/// fails closed. Comment lines name no key.
fn line_agent_key(raw: &str) -> Option<&'static str> {
    let line = raw.trim_start();
    if line.starts_with('#') {
        return None;
    }
    if let Some(exact) = line_prefix_agent_key(line) {
        return Some(exact);
    }
    let (key, _) = line.split_once('=')?;
    canonical_agent_key(key.trim())
}

fn normalize_id(raw: &str) -> Option<String> {
    if raw.len() > 64 {
        return None;
    }
    canonical_id(raw.trim())
}
fn judged_shortcuts(items: &[Shortcut]) -> Vec<Shortcut> {
    let mut out: Vec<Shortcut> = Vec::new();
    let mut ids = std::collections::HashSet::new();
    let mut chords = std::collections::HashSet::new();
    // Bounded scan prefix, same judgement as the other
    // shortcut sinks: filler inside it never shields a valid
    // tail, entries past it are not judged.
    for s in items.iter().take(MAX_SHORTCUT_SCAN) {
        if out.len() >= MAX_SHORTCUTS {
            break;
        }
        let (Some(id), Some(action)) = (canonical_id(&s.id), canonical_action(&s.action)) else {
            continue;
        };
        if !valid_chord_key(&s.chord.key)
            || (s.enabled && (s.chord.is_reserved() || s.chord.is_plain_typing()))
            || ids.contains(&id)
            || (s.enabled && chords.contains(&s.chord))
        {
            continue;
        }
        ids.insert(id.clone());
        if s.enabled {
            chords.insert(s.chord.clone());
        }
        out.push(Shortcut {
            id,
            chord: s.chord.clone(),
            action,
            enabled: s.enabled,
        });
    }
    out
}
fn judged_apps(
    items: &[String],
    exclude: Option<&std::collections::HashSet<String>>,
) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for a in items.iter().take(MAX_SHORTCUT_SCAN) {
        if out.len() >= MAX_APPS {
            break;
        }
        let Some(a) = canonical_id(a) else { continue };
        if seen.contains(&a) || exclude.is_some_and(|e| e.contains(&a)) {
            continue;
        }
        seen.insert(a.clone());
        out.push(a);
    }
    out
}
fn judged_chords(items: &[KeyChord]) -> Vec<KeyChord> {
    let mut out: Vec<KeyChord> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for c in items.iter().take(MAX_SHORTCUT_SCAN) {
        if out.len() >= MAX_BLOCKED_CHORDS {
            break;
        }
        if !valid_chord_key(&c.key) || seen.contains(c) {
            continue;
        }
        seen.insert(c.clone());
        out.push(c.clone());
    }
    out
}

/// Parsed list plus whether entries were dropped (invalid or
/// over cap). A partial restriction list must warn and fail
/// closed, never silently fail open.
struct ParsedList<T> {
    items: Vec<T>,
    partial: bool,
}
fn parse_shortcuts_value(value: &str) -> Option<ParsedList<Shortcut>> {
    if value.is_empty() {
        return Some(ParsedList {
            items: Vec::new(),
            partial: false,
        });
    }
    // Incremental judgement with running sets; an already-seen
    // or invalid id is skipped before its chord is judged.
    let mut out: Vec<Shortcut> = Vec::new();
    let mut ids = std::collections::HashSet::new();
    let mut chords = std::collections::HashSet::new();
    let mut partial = false;
    for item in value.split(';') {
        let mut parts = item.split('|');
        let (Some(id), Some(chord), Some(action), Some(enabled), None) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) else {
            partial = true;
            continue;
        };
        let (Some(id), Some(action)) = (canonical_id(id), canonical_action(action)) else {
            partial = true;
            continue;
        };
        if ids.contains(&id) {
            continue; // duplicate: first wins, no re-judgement
        }
        let (Some(chord), Some(enabled)) = (KeyChord::parse(chord), canonical_bool(enabled)) else {
            partial = true;
            continue;
        };
        if (enabled && (chord.is_reserved() || chord.is_plain_typing()))
            || (enabled && chords.contains(&chord))
        {
            partial = true;
            continue;
        }
        if out.len() >= MAX_SHORTCUTS {
            partial = true;
            continue;
        }
        ids.insert(id.clone());
        if enabled {
            chords.insert(chord.clone());
        }
        out.push(Shortcut {
            id,
            chord,
            action,
            enabled,
        });
    }
    if out.is_empty() && partial {
        None
    } else {
        Some(ParsedList {
            items: out,
            partial,
        })
    }
}
fn parse_apps_value(value: &str) -> Option<ParsedList<String>> {
    if value.is_empty() {
        return Some(ParsedList {
            items: Vec::new(),
            partial: false,
        });
    }
    let mut out: Vec<String> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut partial = false;
    for item in value.split(',') {
        let Some(app) = canonical_id(item) else {
            partial = true;
            continue;
        };
        if seen.contains(&app) {
            continue;
        }
        if out.len() >= MAX_APPS {
            partial = true;
            continue;
        }
        seen.insert(app.clone());
        out.push(app);
    }
    if out.is_empty() && partial {
        None
    } else {
        Some(ParsedList {
            items: out,
            partial,
        })
    }
}
fn parse_chords_value(value: &str) -> Option<ParsedList<KeyChord>> {
    if value.is_empty() {
        return Some(ParsedList {
            items: Vec::new(),
            partial: false,
        });
    }
    let mut out: Vec<KeyChord> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut partial = false;
    for item in value.split(';') {
        let Some(chord) = KeyChord::parse(item) else {
            partial = true;
            continue;
        };
        if seen.contains(&chord) {
            continue;
        }
        if out.len() >= MAX_BLOCKED_CHORDS {
            partial = true;
            continue;
        }
        seen.insert(chord.clone());
        out.push(chord);
    }
    if out.is_empty() && partial {
        None
    } else {
        Some(ParsedList {
            items: out,
            partial,
        })
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct InputError {
    pub field: String,
    pub message: String,
}

impl fmt::Display for InputError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}: {}",
            bounded_render(&self.field, 64),
            bounded_render(&self.message, 256)
        )
    }
}

#[derive(Clone, Default, PartialEq, Eq)]
pub struct InputSettings {
    pub pointer: PointerSettings,
    pub touchpad: TouchpadSettings,
    pub keyboard: KeyboardSettings,
    pub pen: PenSettings,
    pub touch: TouchSettings,
    pub agent: AgentSettings,
}

impl InputSettings {
    /// Semantic checks that clamping alone cannot fix. Range
    /// problems are reported here too (so a settings UI can show
    /// them), even though `sanitized`/helpers clamp defensively.
    pub fn validate(&self) -> Vec<InputError> {
        let mut errors: Vec<InputError> = Vec::new();
        let mut omitted = 0usize;
        let mut err = |field: &str, message: String| {
            if errors.len() < MAX_VALIDATION_ERRORS {
                errors.push(InputError {
                    field: bounded_render(field, 64),
                    message: bounded_render(&message, 256),
                });
            } else {
                omitted += 1;
            }
        };
        let range = |err: &mut dyn FnMut(&str, String), field: &str, v: u32, lo: u32, hi: u32| {
            if v < lo || v > hi {
                err(field, format!("{v} is outside {lo}..={hi}"));
            }
        };

        range(
            &mut err,
            "pointer.speed_pct",
            self.pointer.speed_pct as u32,
            25,
            300,
        );
        range(
            &mut err,
            "pointer.accel_factor_pct",
            self.pointer.accel_factor_pct as u32,
            100,
            400,
        );
        range(
            &mut err,
            "pointer.scroll_lines",
            self.pointer.scroll_lines as u32,
            1,
            20,
        );
        range(
            &mut err,
            "pointer.scroll_speed_pct",
            self.pointer.scroll_speed_pct as u32,
            25,
            300,
        );
        range(
            &mut err,
            "pointer.double_click_ms",
            self.pointer.double_click_ms as u32,
            200,
            1000,
        );
        range(
            &mut err,
            "touchpad.sensitivity_pct",
            self.touchpad.sensitivity_pct as u32,
            25,
            300,
        );
        if self.touchpad.edge_scroll && self.touchpad.two_finger_scroll {
            err(
                "touchpad.edge_scroll",
                "edge scrolling and two-finger scrolling conflict; pick one".to_string(),
            );
        }

        if !is_canonical_id(&self.keyboard.layout) {
            err(
                "keyboard.layout",
                format!(
                    "{:?} is not a valid layout name",
                    bounded_render(&self.keyboard.layout, 64)
                ),
            );
        }
        if !self.keyboard.variant.is_empty() && !is_canonical_id(&self.keyboard.variant) {
            err(
                "keyboard.variant",
                format!(
                    "{:?} is not a valid variant name",
                    bounded_render(&self.keyboard.variant, 64)
                ),
            );
        }
        range(
            &mut err,
            "keyboard.repeat_delay_ms",
            self.keyboard.repeat_delay_ms as u32,
            100,
            2000,
        );
        range(
            &mut err,
            "keyboard.repeat_interval_ms",
            self.keyboard.repeat_interval_ms as u32,
            10,
            500,
        );
        for s in self.keyboard.shortcuts.iter().take(MAX_SHORTCUT_SCAN) {
            if !is_canonical_id(&s.id) {
                err(
                    "keyboard.shortcuts",
                    format!("shortcut id {:?} is invalid", bounded_render(&s.id, 64)),
                );
            }
            if canonical_action(&s.action).as_deref() != Some(s.action.as_str())
                || !valid_chord_key(&s.chord.key)
            {
                err(
                    "keyboard.shortcuts",
                    format!(
                        "shortcut {:?} has an invalid action",
                        bounded_render(&s.id, 64)
                    ),
                );
            }
            if s.enabled && s.chord.is_reserved() {
                err(
                    "keyboard.shortcuts",
                    format!(
                        "shortcut {:?} claims reserved chord {}",
                        bounded_render(&s.id, 64),
                        s.chord
                    ),
                );
            }
            if s.enabled && s.chord.is_plain_typing() {
                err(
                    "keyboard.shortcuts",
                    format!(
                        "shortcut {:?} binds plain key {} with no modifier",
                        bounded_render(&s.id, 64),
                        s.chord
                    ),
                );
            }
        }
        for (a, b) in self.keyboard.conflicts() {
            err(
                "keyboard.shortcuts",
                format!(
                    "shortcuts {:?} and {:?} both claim {}",
                    bounded_render(&a.id, 64),
                    bounded_render(&b.id, 64),
                    a.chord
                ),
            );
        }
        let mut ids: std::collections::HashSet<String> = std::collections::HashSet::new();
        for s in self.keyboard.shortcuts.iter().take(MAX_SHORTCUT_SCAN) {
            // Duplicate judgement never clones an overlong id:
            // canonical ids are bounded by construction, short
            // invalid ids keep exact duplicate detection, and a
            // huge invalid id is already reported invalid above
            // without its size entering the set.
            let judged = match canonical_id(&s.id) {
                Some(id) => Some(id),
                None if s.id.len() <= 64 => Some(s.id.clone()),
                None => None,
            };
            if let Some(id) = judged {
                if !ids.insert(id) {
                    err(
                        "keyboard.shortcuts",
                        format!("duplicate shortcut id {:?}", bounded_render(&s.id, 64)),
                    );
                }
            }
        }

        range(
            &mut err,
            "pen.custom_exponent_pct",
            self.pen.custom_exponent_pct as u32,
            25,
            400,
        );
        range(
            &mut err,
            "pen.min_pressure_pct",
            self.pen.min_pressure_pct as u32,
            0,
            50,
        );
        range(
            &mut err,
            "pen.max_pressure_pct",
            self.pen.max_pressure_pct as u32,
            50,
            100,
        );
        if self.pen.min_pressure_pct >= self.pen.max_pressure_pct {
            err(
                "pen.min_pressure_pct",
                "minimum pressure must be below maximum pressure".to_string(),
            );
        }
        range(
            &mut err,
            "pen.smoothing_pct",
            self.pen.smoothing_pct as u32,
            0,
            95,
        );

        range(
            &mut err,
            "touch.long_press_ms",
            self.touch.long_press_ms as u32,
            250,
            2000,
        );
        range(
            &mut err,
            "touch.double_tap_ms",
            self.touch.double_tap_ms as u32,
            150,
            1000,
        );
        range(
            &mut err,
            "touch.tap_radius_px",
            self.touch.tap_radius_px as u32,
            4,
            64,
        );
        range(
            &mut err,
            "touch.scroll_speed_pct",
            self.touch.scroll_speed_pct as u32,
            25,
            300,
        );
        if self.touch.double_tap_ms >= self.touch.long_press_ms {
            err(
                "touch.double_tap_ms",
                "double-tap window must be shorter than long-press time".to_string(),
            );
        }

        if self.agent.enabled && !self.agent.audit_enabled {
            err(
                "agent.audit_enabled",
                "agent input requires audit logging".to_string(),
            );
        }
        if self.agent.enabled && !self.agent.audit_redact_text {
            err(
                "agent.audit_redact_text",
                "agent input requires audit redaction".to_string(),
            );
        }
        range(
            &mut err,
            "agent.max_actions_per_minute",
            self.agent.max_actions_per_minute as u32,
            1,
            6000,
        );
        range(
            &mut err,
            "agent.session_timeout_secs",
            self.agent.session_timeout_secs,
            60,
            86_400,
        );
        range(
            &mut err,
            "agent.audit_retention_days",
            self.agent.audit_retention_days as u32,
            1,
            365,
        );
        for app in self
            .agent
            .allowed_apps
            .iter()
            .take(1024)
            .chain(self.agent.blocked_apps.iter().take(1024))
        {
            if !is_canonical_id(app) {
                err(
                    "agent.apps",
                    format!("app id {:?} is invalid", bounded_render(app, 64)),
                );
            }
        }
        if self.keyboard.shortcuts.len() > MAX_SHORTCUTS {
            err(
                "keyboard.shortcuts",
                format!(
                    "{} shortcuts exceeds {MAX_SHORTCUTS}",
                    self.keyboard.shortcuts.len()
                ),
            );
        }
        if self.agent.allowed_apps.len() > MAX_APPS || self.agent.blocked_apps.len() > MAX_APPS {
            err("agent.apps", "app list exceeds cap".to_string());
        }
        if self.agent.blocked_chords.len() > MAX_BLOCKED_CHORDS {
            err(
                "agent.blocked_chords",
                format!(
                    "{} blocked chords exceeds {MAX_BLOCKED_CHORDS}",
                    self.agent.blocked_chords.len()
                ),
            );
        }
        for c in self.agent.blocked_chords.iter().take(1024) {
            if !valid_chord_key(&c.key) {
                err(
                    "agent.blocked_chords",
                    "blocked chord identity is invalid".to_string(),
                );
            }
        }
        let blocked_set: std::collections::HashSet<String> = self
            .agent
            .blocked_apps
            .iter()
            .take(1024)
            .filter_map(|a| canonical_id(a))
            .collect();
        for app in self.agent.allowed_apps.iter().take(1024) {
            if canonical_id(app).is_some_and(|a| blocked_set.contains(&a)) {
                err(
                    "agent.apps",
                    format!(
                        "app {:?} is both allowed and blocked",
                        bounded_render(app, 64)
                    ),
                );
            }
        }
        if omitted > 0 {
            errors.push(InputError {
                field: "validation".into(),
                message: format!("{omitted} further errors omitted"),
            });
        }
        errors
    }

    pub fn is_valid(&self) -> bool {
        self.validate().is_empty()
    }

    /// Judged, capped clone: invalid/duplicate filler inside
    /// the bounded scan prefix never shields a valid tail,
    /// entries past the prefix are not judged, and forged
    /// lists are never cloned whole. Result always validates
    /// clean.
    pub fn sanitized_clone(&self) -> Self {
        let mut out = InputSettings {
            pointer: self.pointer.clone(),
            touchpad: self.touchpad.clone(),
            keyboard: KeyboardSettings {
                layout: normalize_id(&self.keyboard.layout).unwrap_or_else(|| "us".into()),
                variant: normalize_id(&self.keyboard.variant).unwrap_or_default(),
                repeat_enabled: self.keyboard.repeat_enabled,
                repeat_delay_ms: clamp_u16(self.keyboard.repeat_delay_ms, 100, 2000),
                repeat_interval_ms: clamp_u16(self.keyboard.repeat_interval_ms, 10, 500),
                caps_lock: self.keyboard.caps_lock,
                num_lock_on_start: self.keyboard.num_lock_on_start,
                shortcuts: judged_shortcuts(&self.keyboard.shortcuts),
            },
            pen: self.pen.clone(),
            touch: self.touch.clone(),
            agent: AgentSettings {
                enabled: self.agent.enabled,
                pointer: self.agent.pointer,
                click: self.agent.click,
                scroll: self.agent.scroll,
                typing: self.agent.typing,
                shortcuts: self.agent.shortcuts,
                gestures: self.agent.gestures,
                pen_touch: self.agent.pen_touch,
                change_settings: self.agent.change_settings,
                confirm_sensitive: self.agent.confirm_sensitive,
                max_actions_per_minute: self.agent.max_actions_per_minute,
                session_timeout_secs: self.agent.session_timeout_secs,
                audit_enabled: self.agent.audit_enabled,
                audit_retention_days: self.agent.audit_retention_days,
                audit_redact_text: self.agent.audit_redact_text,
                audit_max_entries: self.agent.audit_max_entries,
                allowed_apps: Vec::new(),
                blocked_apps: judged_apps(&self.agent.blocked_apps, None),
                blocked_chords: judged_chords(&self.agent.blocked_chords),
            },
        };
        let blocked: std::collections::HashSet<String> =
            out.agent.blocked_apps.iter().cloned().collect();
        out.agent.allowed_apps = judged_apps(&self.agent.allowed_apps, Some(&blocked));
        out.pointer.speed_pct = clamp_u16(out.pointer.speed_pct, 25, 300);
        out.pointer.accel_threshold_px = clamp_u16(out.pointer.accel_threshold_px, 1, 64);
        out.pointer.accel_factor_pct = clamp_u16(out.pointer.accel_factor_pct, 100, 400);
        out.pointer.scroll_lines = out.pointer.scroll_lines.clamp(1, 20);
        out.pointer.scroll_speed_pct = clamp_u16(out.pointer.scroll_speed_pct, 25, 300);
        out.pointer.double_click_ms = clamp_u16(out.pointer.double_click_ms, 200, 1000);
        out.touchpad.sensitivity_pct = clamp_u16(out.touchpad.sensitivity_pct, 25, 300);
        if out.touchpad.edge_scroll && out.touchpad.two_finger_scroll {
            out.touchpad.edge_scroll = false;
        }
        if out.touchpad.drag_lock {
            out.touchpad.tap_and_drag = true;
        }
        out.pen.custom_exponent_pct = clamp_u16(out.pen.custom_exponent_pct, 25, 400);
        out.pen.min_pressure_pct = out.pen.min_pressure_pct.min(50);
        out.pen.max_pressure_pct = out.pen.max_pressure_pct.clamp(50, 100);
        if out.pen.min_pressure_pct >= out.pen.max_pressure_pct {
            out.pen.min_pressure_pct = out.pen.max_pressure_pct.saturating_sub(10);
        }
        out.pen.smoothing_pct = out.pen.smoothing_pct.min(95);
        out.touch.long_press_ms = clamp_u16(out.touch.long_press_ms, 250, 2000);
        out.touch.double_tap_ms = clamp_u16(out.touch.double_tap_ms, 150, 1000);
        if out.touch.double_tap_ms >= out.touch.long_press_ms {
            out.touch.double_tap_ms = out.touch.long_press_ms.saturating_sub(50).max(150);
            if out.touch.double_tap_ms >= out.touch.long_press_ms {
                out.touch.long_press_ms = out.touch.double_tap_ms + 50;
            }
        }
        out.touch.tap_radius_px = clamp_u16(out.touch.tap_radius_px, 4, 64);
        out.touch.scroll_speed_pct = clamp_u16(out.touch.scroll_speed_pct, 25, 300);
        if out.agent.enabled {
            out.agent.audit_enabled = true;
            out.agent.audit_redact_text = true;
        }
        out.agent.max_actions_per_minute = clamp_u16(out.agent.max_actions_per_minute, 1, 6000);
        out.agent.session_timeout_secs = out.agent.session_timeout_secs.clamp(60, 86_400);
        out.agent.audit_retention_days = clamp_u16(out.agent.audit_retention_days, 1, 365);
        out.agent.audit_max_entries = out.agent.audit_max_entries.clamp(1, 1_000_000);
        out
    }

    pub fn sanitized(self) -> Self {
        self.sanitized_clone()
    }

    // ----- flat config text -----

    pub fn to_config_text(&self) -> String {
        // Serialize the judged state so output always reparses.
        let owned = self.sanitized_clone();
        let p = &owned.pointer;
        let t = &owned.touchpad;
        let k = &owned.keyboard;
        let pen = &owned.pen;
        let touch = &owned.touch;
        let a = &owned.agent;
        let shortcuts = k
            .shortcuts
            .iter()
            .map(|s| format!("{}|{}|{}|{}", s.id, s.chord, s.action, s.enabled))
            .collect::<Vec<_>>()
            .join(";");
        let blocked_chords = a
            .blocked_chords
            .iter()
            .map(|c| c.to_string())
            .collect::<Vec<_>>()
            .join(";");
        format!(
            "# Crabby input settings (stored preferences)\n\
             pointer.speed_pct={}\n\
             pointer.accel_profile={}\n\
             pointer.accel_threshold_px={}\n\
             pointer.accel_factor_pct={}\n\
             pointer.natural_scroll={}\n\
             pointer.scroll_lines={}\n\
             pointer.scroll_speed_pct={}\n\
             pointer.horizontal_scroll={}\n\
             pointer.primary_button={}\n\
             pointer.double_click_ms={}\n\
             pointer.middle_click_emulation={}\n\
             touchpad.enabled={}\n\
             touchpad.tap_to_click={}\n\
             touchpad.tap_and_drag={}\n\
             touchpad.drag_lock={}\n\
             touchpad.two_finger_scroll={}\n\
             touchpad.edge_scroll={}\n\
             touchpad.natural_scroll={}\n\
             touchpad.disable_while_typing={}\n\
             touchpad.palm_rejection={}\n\
             touchpad.sensitivity_pct={}\n\
             touchpad.click_method={}\n\
             touchpad.swipe3_up={}\n\
             touchpad.swipe3_down={}\n\
             touchpad.swipe3_left={}\n\
             touchpad.swipe3_right={}\n\
             touchpad.swipe4_up={}\n\
             touchpad.swipe4_down={}\n\
             touchpad.swipe4_left={}\n\
             touchpad.swipe4_right={}\n\
             touchpad.pinch_in={}\n\
             touchpad.pinch_out={}\n\
             keyboard.layout={}\n\
             keyboard.variant={}\n\
             keyboard.repeat_enabled={}\n\
             keyboard.repeat_delay_ms={}\n\
             keyboard.repeat_interval_ms={}\n\
             keyboard.caps_lock={}\n\
             keyboard.num_lock_on_start={}\n\
             keyboard.shortcuts={shortcuts}\n\
             pen.enabled={}\n\
             pen.curve={}\n\
             pen.custom_exponent_pct={}\n\
             pen.min_pressure_pct={}\n\
             pen.max_pressure_pct={}\n\
             pen.smoothing_pct={}\n\
             pen.tilt_enabled={}\n\
             pen.barrel_button={}\n\
             pen.eraser={}\n\
             pen.palm_rejection={}\n\
             pen.relative_mode={}\n\
             touch.enabled={}\n\
             touch.feedback={}\n\
             touch.long_press_ms={}\n\
             touch.double_tap_ms={}\n\
             touch.tap_radius_px={}\n\
             touch.edge_gestures={}\n\
             touch.palm_rejection={}\n\
             touch.multi_touch={}\n\
             touch.scroll_speed_pct={}\n\
             agent.enabled={}\n\
             agent.pointer={}\n\
             agent.click={}\n\
             agent.scroll={}\n\
             agent.typing={}\n\
             agent.shortcuts={}\n\
             agent.gestures={}\n\
             agent.pen_touch={}\n\
             agent.change_settings={}\n\
             agent.confirm_sensitive={}\n\
             agent.max_actions_per_minute={}\n\
             agent.session_timeout_secs={}\n\
             agent.audit_enabled={}\n\
             agent.audit_retention_days={}\n\
             agent.audit_redact_text={}\n\
             agent.audit_max_entries={}\n\
             agent.allowed_apps={}\n\
             agent.blocked_apps={}\n\
             agent.blocked_chords={blocked_chords}\n",
            p.speed_pct,
            p.accel_profile,
            p.accel_threshold_px,
            p.accel_factor_pct,
            p.natural_scroll,
            p.scroll_lines,
            p.scroll_speed_pct,
            p.horizontal_scroll,
            p.primary_button,
            p.double_click_ms,
            p.middle_click_emulation,
            t.enabled,
            t.tap_to_click,
            t.tap_and_drag,
            t.drag_lock,
            t.two_finger_scroll,
            t.edge_scroll,
            t.natural_scroll,
            t.disable_while_typing,
            t.palm_rejection,
            t.sensitivity_pct,
            t.click_method,
            t.swipe3_up,
            t.swipe3_down,
            t.swipe3_left,
            t.swipe3_right,
            t.swipe4_up,
            t.swipe4_down,
            t.swipe4_left,
            t.swipe4_right,
            t.pinch_in,
            t.pinch_out,
            k.layout,
            k.variant,
            k.repeat_enabled,
            k.repeat_delay_ms,
            k.repeat_interval_ms,
            k.caps_lock,
            k.num_lock_on_start,
            pen.enabled,
            pen.curve,
            pen.custom_exponent_pct,
            pen.min_pressure_pct,
            pen.max_pressure_pct,
            pen.smoothing_pct,
            pen.tilt_enabled,
            pen.barrel_button,
            pen.eraser,
            pen.palm_rejection,
            pen.relative_mode,
            touch.enabled,
            touch.feedback,
            touch.long_press_ms,
            touch.double_tap_ms,
            touch.tap_radius_px,
            touch.edge_gestures,
            touch.palm_rejection,
            touch.multi_touch,
            touch.scroll_speed_pct,
            a.enabled,
            a.pointer,
            a.click,
            a.scroll,
            a.typing,
            a.shortcuts,
            a.gestures,
            a.pen_touch,
            a.change_settings,
            a.confirm_sensitive,
            a.max_actions_per_minute,
            a.session_timeout_secs,
            a.audit_enabled,
            a.audit_retention_days,
            a.audit_redact_text,
            a.audit_max_entries,
            a.allowed_apps.join(","),
            a.blocked_apps.join(","),
        )
    }

    /// Parse flat config text over the defaults. Bounded bytes/
    /// judged lines/warnings; junk, unknown, duplicate and
    /// invalid lines never consume the judged budget or reserve
    /// a key. First *valid* value wins (an appended duplicate
    /// cannot loosen agent policy); a lone out-of-range numeric
    /// is a clamped fallback a later valid value replaces,
    /// except agent guard numerics whose applied fallback
    /// reserves the key. Truncation, partial restriction lists
    /// and unreplaced invalid restriction values warn and fail
    /// closed (agent disabled), never silently fail open. A
    /// non-canonical spelling of an agent key (case/separator
    /// variant, separators spelled with spaces/tabs or flooded
    /// to any length, overlong or equals-less line) likewise
    /// fails closed rather than warn-and-continue enabled:
    /// the judgement budget counts canonical characters only,
    /// so dropped separators never flip it; benign unknown
    /// keys only warn. Duplicate list entries resolve
    /// as in `sanitized` (block wins over allow, first
    /// shortcut wins); a duplicate restriction that would
    /// tighten policy is likewise ignored first-valid-wins
    /// with a warning -- write the strict value first.
    pub fn from_config_text(text: &str) -> (Self, Vec<String>) {
        const GUARD_KEYS: &[&str] = &[
            "agent.max_actions_per_minute",
            "agent.session_timeout_secs",
            "agent.audit_retention_days",
            "agent.audit_max_entries",
        ];
        const RESTRICTION_KEYS: &[&str] = &[
            "agent.allowed_apps",
            "agent.blocked_apps",
            "agent.blocked_chords",
        ];
        let mut s = InputSettings::default();
        let mut warnings: Vec<String> = Vec::new();
        let mut omitted = 0usize;
        macro_rules! warn {
            ($msg:expr) => {
                if warnings.len() < MAX_WARNINGS {
                    warnings.push(bounded_render(&$msg, 256));
                } else {
                    omitted += 1;
                }
            };
        }
        let mut fail_closed = false;
        let text = if text.len() > MAX_CONFIG_BYTES {
            fail_closed = true;
            warn!("config over byte cap truncated; agent input disabled".to_string());
            let mut end = MAX_CONFIG_BYTES;
            while end > 0 && !text.is_char_boundary(end) {
                end -= 1;
            }
            match text[..end].rfind('\n') {
                Some(i) => &text[..=i],
                None => "",
            }
        } else {
            text
        };
        let mut seen_valid = std::collections::HashSet::new();
        let mut seen_fallback = std::collections::HashSet::new();
        let mut pending_invalid: std::collections::HashSet<&str> = std::collections::HashSet::new();
        let mut judged = 0usize;
        let mut duplicates = 0usize;
        for (idx, raw) in text.lines().enumerate() {
            if raw.len() > MAX_CONFIG_LINE_BYTES {
                if line_agent_key(raw).is_some() {
                    fail_closed = true;
                }
                warn!(format!("line {}: overlong line ignored", idx + 1));
                continue;
            }
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((key, value)) = line.split_once('=') else {
                if line_agent_key(line).is_some() {
                    fail_closed = true;
                }
                warn!(format!("line {}: expected key=value", idx + 1));
                continue;
            };
            let (key, value) = (key.trim(), value.trim());
            // Non-canonical agent key: fail closed, never apply
            // and never warn-and-continue with agent enabled.
            // The prefix judgement catches separator spellings
            // split across tokens before a later `=`
            // (`agent blocked_apps bank=1`) alike.
            if !AGENT_KEYS.contains(&key) {
                if let Some(exact) = canonical_agent_key(key).or_else(|| line_agent_key(line)) {
                    fail_closed = true;
                    warn!(format!(
                        "line {}: non-canonical agent key {}; agent input disabled",
                        idx + 1,
                        bounded_render(exact, 64)
                    ));
                    continue;
                }
            }
            // List keys parse once, here, with partial detection.
            if matches!(
                key,
                "keyboard.shortcuts"
                    | "agent.allowed_apps"
                    | "agent.blocked_apps"
                    | "agent.blocked_chords"
            ) {
                if seen_valid.contains(key) {
                    duplicates += 1;
                    warn!(format!(
                        "line {}: duplicate key {}; first value kept",
                        idx + 1,
                        bounded_render(key, 64)
                    ));
                    continue;
                }
                if judged >= MAX_CONFIG_JUDGED_LINES {
                    fail_closed = true;
                    warn!("judged line cap reached; agent input disabled".to_string());
                    break;
                }
                judged += 1;
                let partial = match key {
                    "keyboard.shortcuts" => parse_shortcuts_value(value).map(|v| {
                        s.keyboard.shortcuts = v.items;
                        v.partial
                    }),
                    "agent.allowed_apps" => parse_apps_value(value).map(|v| {
                        s.agent.allowed_apps = v.items;
                        v.partial
                    }),
                    "agent.blocked_apps" => parse_apps_value(value).map(|v| {
                        s.agent.blocked_apps = v.items;
                        v.partial
                    }),
                    _ => parse_chords_value(value).map(|v| {
                        s.agent.blocked_chords = v.items;
                        v.partial
                    }),
                };
                match partial {
                    Some(partial) => {
                        seen_valid.insert(key);
                        pending_invalid.remove(key);
                        if partial {
                            if RESTRICTION_KEYS.contains(&key) {
                                fail_closed = true;
                            }
                            warn!(format!(
                                "line {}: partial list for {}; dropped entries, agent input disabled",
                                idx + 1,
                                bounded_render(key, 64)
                            ));
                        }
                    }
                    None => {
                        pending_invalid.insert(key);
                        warn!(format!(
                            "line {}: ignored {}={}",
                            idx + 1,
                            bounded_render(key, 64),
                            bounded_render(value, 64)
                        ));
                    }
                }
                continue;
            }
            let judgement = config_value_judgement(key, value);
            match judgement {
                Judgement::Unknown | Judgement::Invalid => {
                    if RESTRICTION_KEYS.contains(&key) && !seen_valid.contains(key) {
                        pending_invalid.insert(key);
                    }
                    warn!(format!(
                        "line {}: ignored {}={}",
                        idx + 1,
                        bounded_render(key, 64),
                        bounded_render(value, 64)
                    ));
                }
                Judgement::Valid | Judgement::Fallback => {
                    let fallback = judgement == Judgement::Fallback;
                    if seen_valid.contains(key) || (fallback && seen_fallback.contains(key)) {
                        duplicates += 1;
                        warn!(format!(
                            "line {}: duplicate key {}; first value kept",
                            idx + 1,
                            bounded_render(key, 64)
                        ));
                        continue;
                    }
                    if judged >= MAX_CONFIG_JUDGED_LINES {
                        fail_closed = true;
                        warn!("judged line cap reached; agent input disabled".to_string());
                        break;
                    }
                    judged += 1;
                    if s.apply_config_value(key, value) {
                        pending_invalid.remove(key);
                        if fallback && !GUARD_KEYS.contains(&key) {
                            seen_fallback.insert(key);
                        } else {
                            // Applied guard fallback reserves its key.
                            seen_valid.insert(key);
                            seen_fallback.remove(key);
                        }
                    }
                }
            }
        }
        if !pending_invalid.is_empty() {
            fail_closed = true;
            warn!("invalid restriction value not replaced; agent input disabled".to_string());
        }
        if fail_closed {
            s.agent.enabled = false;
        }
        if omitted > 0 {
            warnings.push(format!(
                "{omitted} further warnings omitted ({duplicates} duplicate keys ignored)"
            ));
        }
        (s.sanitized(), warnings)
    }

    /// Apply one `key=value` pair; false = unknown key or invalid
    /// value (caller warns, previous value kept).
    fn apply_config_value(&mut self, key: &str, value: &str) -> bool {
        macro_rules! set_bool {
            ($field:expr) => {
                match canonical_bool(value) {
                    Some(v) => {
                        $field = v;
                        true
                    }
                    None => false,
                }
            };
        }
        macro_rules! set_int {
            ($field:expr, $ty:ty) => {
                match canonical_int(value) {
                    Some(v) => {
                        let cap = (<$ty>::MAX as u64).min(i64::MAX as u64) as i64;
                        $field = v.min(cap) as $ty;
                        true
                    }
                    _ => false,
                }
            };
        }
        macro_rules! set_enum {
            ($field:expr, $ty:ty) => {
                match <$ty>::from_str(value).filter(|v| v.as_str() == value) {
                    Some(v) => {
                        $field = v;
                        true
                    }
                    None => false,
                }
            };
        }
        match key {
            "pointer.speed_pct" => set_int!(self.pointer.speed_pct, u16),
            "pointer.accel_profile" => set_enum!(self.pointer.accel_profile, AccelProfile),
            "pointer.accel_threshold_px" => set_int!(self.pointer.accel_threshold_px, u16),
            "pointer.accel_factor_pct" => set_int!(self.pointer.accel_factor_pct, u16),
            "pointer.natural_scroll" => set_bool!(self.pointer.natural_scroll),
            "pointer.scroll_lines" => set_int!(self.pointer.scroll_lines, u8),
            "pointer.scroll_speed_pct" => set_int!(self.pointer.scroll_speed_pct, u16),
            "pointer.horizontal_scroll" => set_bool!(self.pointer.horizontal_scroll),
            "pointer.primary_button" => set_enum!(self.pointer.primary_button, PrimaryButton),
            "pointer.double_click_ms" => set_int!(self.pointer.double_click_ms, u16),
            "pointer.middle_click_emulation" => {
                set_bool!(self.pointer.middle_click_emulation)
            }
            "touchpad.enabled" => set_bool!(self.touchpad.enabled),
            "touchpad.tap_to_click" => set_bool!(self.touchpad.tap_to_click),
            "touchpad.tap_and_drag" => set_bool!(self.touchpad.tap_and_drag),
            "touchpad.drag_lock" => set_bool!(self.touchpad.drag_lock),
            "touchpad.two_finger_scroll" => set_bool!(self.touchpad.two_finger_scroll),
            "touchpad.edge_scroll" => set_bool!(self.touchpad.edge_scroll),
            "touchpad.natural_scroll" => set_bool!(self.touchpad.natural_scroll),
            "touchpad.disable_while_typing" => {
                set_bool!(self.touchpad.disable_while_typing)
            }
            "touchpad.palm_rejection" => set_bool!(self.touchpad.palm_rejection),
            "touchpad.sensitivity_pct" => set_int!(self.touchpad.sensitivity_pct, u16),
            "touchpad.click_method" => set_enum!(self.touchpad.click_method, ClickMethod),
            "touchpad.swipe3_up" => set_enum!(self.touchpad.swipe3_up, GestureAction),
            "touchpad.swipe3_down" => set_enum!(self.touchpad.swipe3_down, GestureAction),
            "touchpad.swipe3_left" => set_enum!(self.touchpad.swipe3_left, GestureAction),
            "touchpad.swipe3_right" => set_enum!(self.touchpad.swipe3_right, GestureAction),
            "touchpad.swipe4_up" => set_enum!(self.touchpad.swipe4_up, GestureAction),
            "touchpad.swipe4_down" => set_enum!(self.touchpad.swipe4_down, GestureAction),
            "touchpad.swipe4_left" => set_enum!(self.touchpad.swipe4_left, GestureAction),
            "touchpad.swipe4_right" => set_enum!(self.touchpad.swipe4_right, GestureAction),
            "touchpad.pinch_in" => set_enum!(self.touchpad.pinch_in, GestureAction),
            "touchpad.pinch_out" => set_enum!(self.touchpad.pinch_out, GestureAction),
            "keyboard.layout" => match normalize_id(value) {
                Some(v) => {
                    self.keyboard.layout = v;
                    true
                }
                _ => false,
            },
            "keyboard.variant" => {
                if value.is_empty() {
                    self.keyboard.variant.clear();
                    true
                } else {
                    match normalize_id(value) {
                        Some(v) => {
                            self.keyboard.variant = v;
                            true
                        }
                        _ => false,
                    }
                }
            }
            "keyboard.repeat_enabled" => set_bool!(self.keyboard.repeat_enabled),
            "keyboard.repeat_delay_ms" => set_int!(self.keyboard.repeat_delay_ms, u16),
            "keyboard.repeat_interval_ms" => set_int!(self.keyboard.repeat_interval_ms, u16),
            "keyboard.caps_lock" => set_enum!(self.keyboard.caps_lock, CapsLockBehavior),
            "keyboard.num_lock_on_start" => set_bool!(self.keyboard.num_lock_on_start),
            "keyboard.shortcuts" => match parse_shortcuts_value(value) {
                Some(v) => {
                    self.keyboard.shortcuts = v.items;
                    true
                }
                None => false,
            },
            "pen.enabled" => set_bool!(self.pen.enabled),
            "pen.curve" => set_enum!(self.pen.curve, PressureCurve),
            "pen.custom_exponent_pct" => set_int!(self.pen.custom_exponent_pct, u16),
            "pen.min_pressure_pct" => set_int!(self.pen.min_pressure_pct, u8),
            "pen.max_pressure_pct" => set_int!(self.pen.max_pressure_pct, u8),
            "pen.smoothing_pct" => set_int!(self.pen.smoothing_pct, u8),
            "pen.tilt_enabled" => set_bool!(self.pen.tilt_enabled),
            "pen.barrel_button" => set_enum!(self.pen.barrel_button, PenButtonAction),
            "pen.eraser" => set_enum!(self.pen.eraser, PenButtonAction),
            "pen.palm_rejection" => set_bool!(self.pen.palm_rejection),
            "pen.relative_mode" => set_bool!(self.pen.relative_mode),
            "touch.enabled" => set_bool!(self.touch.enabled),
            "touch.feedback" => set_bool!(self.touch.feedback),
            "touch.long_press_ms" => set_int!(self.touch.long_press_ms, u16),
            "touch.double_tap_ms" => set_int!(self.touch.double_tap_ms, u16),
            "touch.tap_radius_px" => set_int!(self.touch.tap_radius_px, u16),
            "touch.edge_gestures" => set_bool!(self.touch.edge_gestures),
            "touch.palm_rejection" => set_bool!(self.touch.palm_rejection),
            "touch.multi_touch" => set_bool!(self.touch.multi_touch),
            "touch.scroll_speed_pct" => set_int!(self.touch.scroll_speed_pct, u16),
            "agent.enabled" => set_bool!(self.agent.enabled),
            "agent.pointer" => set_enum!(self.agent.pointer, Permission),
            "agent.click" => set_enum!(self.agent.click, Permission),
            "agent.scroll" => set_enum!(self.agent.scroll, Permission),
            "agent.typing" => set_enum!(self.agent.typing, Permission),
            "agent.shortcuts" => set_enum!(self.agent.shortcuts, Permission),
            "agent.gestures" => set_enum!(self.agent.gestures, Permission),
            "agent.pen_touch" => set_enum!(self.agent.pen_touch, Permission),
            "agent.change_settings" => set_enum!(self.agent.change_settings, Permission),
            "agent.confirm_sensitive" => set_bool!(self.agent.confirm_sensitive),
            "agent.max_actions_per_minute" => {
                set_int!(self.agent.max_actions_per_minute, u16)
            }
            "agent.session_timeout_secs" => set_int!(self.agent.session_timeout_secs, u32),
            "agent.audit_enabled" => set_bool!(self.agent.audit_enabled),
            "agent.audit_retention_days" => set_int!(self.agent.audit_retention_days, u16),
            "agent.audit_redact_text" => set_bool!(self.agent.audit_redact_text),
            "agent.audit_max_entries" => set_int!(self.agent.audit_max_entries, usize),
            "agent.allowed_apps" => match parse_apps_value(value) {
                Some(v) => {
                    self.agent.allowed_apps = v.items;
                    true
                }
                None => false,
            },
            "agent.blocked_apps" => match parse_apps_value(value) {
                Some(v) => {
                    self.agent.blocked_apps = v.items;
                    true
                }
                None => false,
            },
            "agent.blocked_chords" => match parse_chords_value(value) {
                Some(v) => {
                    self.agent.blocked_chords = v.items;
                    true
                }
                None => false,
            },
            _ => false,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Judgement {
    Valid,
    Fallback,
    Invalid,
    Unknown,
}
fn config_value_judgement(key: &str, value: &str) -> Judgement {
    const BOOL_KEYS: &[&str] = &[
        "pointer.natural_scroll",
        "pointer.horizontal_scroll",
        "pointer.middle_click_emulation",
        "touchpad.enabled",
        "touchpad.tap_to_click",
        "touchpad.tap_and_drag",
        "touchpad.drag_lock",
        "touchpad.two_finger_scroll",
        "touchpad.edge_scroll",
        "touchpad.natural_scroll",
        "touchpad.disable_while_typing",
        "touchpad.palm_rejection",
        "keyboard.repeat_enabled",
        "keyboard.num_lock_on_start",
        "pen.enabled",
        "pen.tilt_enabled",
        "pen.palm_rejection",
        "pen.relative_mode",
        "touch.enabled",
        "touch.feedback",
        "touch.edge_gestures",
        "touch.palm_rejection",
        "touch.multi_touch",
        "agent.enabled",
        "agent.confirm_sensitive",
        "agent.audit_enabled",
        "agent.audit_redact_text",
    ];
    if BOOL_KEYS.contains(&key) {
        return if canonical_bool(value).is_some() {
            Judgement::Valid
        } else {
            Judgement::Invalid
        };
    }
    let int_range: Option<(i64, i64)> = match key {
        "pointer.speed_pct"
        | "pointer.scroll_speed_pct"
        | "touchpad.sensitivity_pct"
        | "touch.scroll_speed_pct" => Some((25, 300)),
        "pointer.accel_threshold_px" => Some((1, 64)),
        "pointer.accel_factor_pct" | "pen.custom_exponent_pct" => Some((100, 400)),
        "pointer.scroll_lines" => Some((1, 20)),
        "pointer.double_click_ms" => Some((200, 1000)),
        "keyboard.repeat_delay_ms" => Some((100, 2000)),
        "keyboard.repeat_interval_ms" => Some((10, 500)),
        "pen.min_pressure_pct" => Some((0, 50)),
        "pen.max_pressure_pct" => Some((50, 100)),
        "pen.smoothing_pct" => Some((0, 95)),
        "touch.long_press_ms" => Some((250, 2000)),
        "touch.double_tap_ms" => Some((150, 1000)),
        "touch.tap_radius_px" => Some((4, 64)),
        "agent.max_actions_per_minute" => Some((1, 6000)),
        "agent.session_timeout_secs" => Some((60, 86400)),
        "agent.audit_retention_days" => Some((1, 365)),
        "agent.audit_max_entries" => Some((1, 1_000_000)),
        _ => None,
    };
    if let Some((lo, hi)) = int_range {
        // pen custom exponent range is 25..=400, handled below.
        let (lo, hi) = if key == "pen.custom_exponent_pct" {
            (25, 400)
        } else {
            (lo, hi)
        };
        return match canonical_int(value) {
            Some(v) if (lo..=hi).contains(&v) => Judgement::Valid,
            Some(_) => Judgement::Fallback,
            None => Judgement::Invalid,
        };
    }
    let enum_ok = match key {
        "pointer.accel_profile" => {
            AccelProfile::from_str(value).is_some_and(|v| v.as_str() == value)
        }
        "pointer.primary_button" => {
            PrimaryButton::from_str(value).is_some_and(|v| v.as_str() == value)
        }
        "touchpad.click_method" => {
            ClickMethod::from_str(value).is_some_and(|v| v.as_str() == value)
        }
        "touchpad.swipe3_up"
        | "touchpad.swipe3_down"
        | "touchpad.swipe3_left"
        | "touchpad.swipe3_right"
        | "touchpad.swipe4_up"
        | "touchpad.swipe4_down"
        | "touchpad.swipe4_left"
        | "touchpad.swipe4_right"
        | "touchpad.pinch_in"
        | "touchpad.pinch_out" => {
            GestureAction::from_str(value).is_some_and(|v| v.as_str() == value)
        }
        "keyboard.caps_lock" => {
            CapsLockBehavior::from_str(value).is_some_and(|v| v.as_str() == value)
        }
        "pen.curve" => PressureCurve::from_str(value).is_some_and(|v| v.as_str() == value),
        "pen.barrel_button" | "pen.eraser" => {
            PenButtonAction::from_str(value).is_some_and(|v| v.as_str() == value)
        }
        "agent.pointer"
        | "agent.click"
        | "agent.scroll"
        | "agent.typing"
        | "agent.shortcuts"
        | "agent.gestures"
        | "agent.pen_touch"
        | "agent.change_settings" => {
            Permission::from_str(value).is_some_and(|v| v.as_str() == value)
        }
        _ => {
            return match key {
                "keyboard.layout" => {
                    if normalize_id(value).is_some() {
                        Judgement::Valid
                    } else {
                        Judgement::Invalid
                    }
                }
                "keyboard.variant" => {
                    if value.is_empty() || normalize_id(value).is_some() {
                        Judgement::Valid
                    } else {
                        Judgement::Invalid
                    }
                }
                "keyboard.shortcuts" => {
                    if parse_shortcuts_value(value).is_some() {
                        Judgement::Valid
                    } else {
                        Judgement::Invalid
                    }
                }
                "agent.allowed_apps" | "agent.blocked_apps" => {
                    if parse_apps_value(value).is_some() {
                        Judgement::Valid
                    } else {
                        Judgement::Invalid
                    }
                }
                "agent.blocked_chords" => {
                    if parse_chords_value(value).is_some() {
                        Judgement::Valid
                    } else {
                        Judgement::Invalid
                    }
                }
                _ => Judgement::Unknown,
            }
        }
    };
    if enum_ok {
        Judgement::Valid
    } else {
        Judgement::Invalid
    }
}

// ---------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------

// ---------------------------------------------------------------------
// Scope digests: bounded change / exposure planning (counts only)
// ---------------------------------------------------------------------

/// String-change judgement with the length gate first: two
/// strings are compared only when both fit `cap` bytes. An
/// overlong side is reported changed without scanning or
/// hashing it, so a forged megabyte value costs O(1) and a
/// planner conservatively reapplies rather than claiming
/// equality it did not prove.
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

/// Counts-only digest of what differs between two input
/// configurations, for apply planning / change summaries.
/// Never carries ids, layout names, actions, or app names:
/// only per-section changed-field counts plus bounded
/// shortcut add/remove/modify counts. Shortcut identity is
/// judged on ids of at most 64 bytes inside the first
/// [`MAX_SHORTCUT_SCAN`] entries of each side (first
/// occurrence wins on duplicates); overlong ids are counted
/// as unjudged, never compared.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InputChangeDigest {
    pub pointer_changed: usize,
    pub touchpad_changed: usize,
    pub keyboard_changed: usize,
    pub pen_changed: usize,
    pub touch_changed: usize,
    pub agent_changed: usize,
    pub shortcuts_added: usize,
    pub shortcuts_removed: usize,
    pub shortcuts_modified: usize,
    pub shortcuts_unjudged: usize,
    pub agent_apps_added: usize,
    pub agent_apps_removed: usize,
    pub total_changed: usize,
    pub any_changed: bool,
    pub scan_truncated: bool,
}

impl InputSettings {
    /// Bounded change digest from `self` (current) to `other`
    /// (proposed). Deterministic: sections in declaration
    /// order, shortcut identity by first occurrence.
    pub fn change_digest(&self, other: &InputSettings) -> InputChangeDigest {
        let mut d = InputChangeDigest::default();
        let (a, b) = (&self.pointer, &other.pointer);
        for changed in [
            a.speed_pct != b.speed_pct,
            a.accel_profile != b.accel_profile,
            a.accel_threshold_px != b.accel_threshold_px,
            a.accel_factor_pct != b.accel_factor_pct,
            a.natural_scroll != b.natural_scroll,
            a.scroll_lines != b.scroll_lines,
            a.scroll_speed_pct != b.scroll_speed_pct,
            a.horizontal_scroll != b.horizontal_scroll,
            a.primary_button != b.primary_button,
            a.double_click_ms != b.double_click_ms,
            a.middle_click_emulation != b.middle_click_emulation,
        ] {
            scope_bump(&mut d.pointer_changed, changed);
        }
        let (a, b) = (&self.touchpad, &other.touchpad);
        for changed in [
            a.enabled != b.enabled,
            a.tap_to_click != b.tap_to_click,
            a.tap_and_drag != b.tap_and_drag,
            a.drag_lock != b.drag_lock,
            a.two_finger_scroll != b.two_finger_scroll,
            a.edge_scroll != b.edge_scroll,
            a.natural_scroll != b.natural_scroll,
            a.disable_while_typing != b.disable_while_typing,
            a.palm_rejection != b.palm_rejection,
            a.sensitivity_pct != b.sensitivity_pct,
            a.click_method != b.click_method,
            a.swipe3_up != b.swipe3_up,
            a.swipe3_down != b.swipe3_down,
            a.swipe3_left != b.swipe3_left,
            a.swipe3_right != b.swipe3_right,
            a.swipe4_up != b.swipe4_up,
            a.swipe4_down != b.swipe4_down,
            a.swipe4_left != b.swipe4_left,
            a.swipe4_right != b.swipe4_right,
            a.pinch_in != b.pinch_in,
            a.pinch_out != b.pinch_out,
        ] {
            scope_bump(&mut d.touchpad_changed, changed);
        }
        let (a, b) = (&self.keyboard, &other.keyboard);
        for changed in [
            scope_str_changed(&a.layout, &b.layout, 64),
            scope_str_changed(&a.variant, &b.variant, 64),
            a.repeat_enabled != b.repeat_enabled,
            a.repeat_delay_ms != b.repeat_delay_ms,
            a.repeat_interval_ms != b.repeat_interval_ms,
            a.caps_lock != b.caps_lock,
            a.num_lock_on_start != b.num_lock_on_start,
        ] {
            scope_bump(&mut d.keyboard_changed, changed);
        }
        let (a, b) = (&self.pen, &other.pen);
        for changed in [
            a.enabled != b.enabled,
            a.curve != b.curve,
            a.custom_exponent_pct != b.custom_exponent_pct,
            a.min_pressure_pct != b.min_pressure_pct,
            a.max_pressure_pct != b.max_pressure_pct,
            a.smoothing_pct != b.smoothing_pct,
            a.tilt_enabled != b.tilt_enabled,
            a.barrel_button != b.barrel_button,
            a.eraser != b.eraser,
            a.palm_rejection != b.palm_rejection,
            a.relative_mode != b.relative_mode,
        ] {
            scope_bump(&mut d.pen_changed, changed);
        }
        let (a, b) = (&self.touch, &other.touch);
        for changed in [
            a.enabled != b.enabled,
            a.feedback != b.feedback,
            a.long_press_ms != b.long_press_ms,
            a.double_tap_ms != b.double_tap_ms,
            a.tap_radius_px != b.tap_radius_px,
            a.edge_gestures != b.edge_gestures,
            a.palm_rejection != b.palm_rejection,
            a.multi_touch != b.multi_touch,
            a.scroll_speed_pct != b.scroll_speed_pct,
        ] {
            scope_bump(&mut d.touch_changed, changed);
        }
        let (a, b) = (&self.agent, &other.agent);
        for changed in [
            a.enabled != b.enabled,
            a.pointer != b.pointer,
            a.click != b.click,
            a.scroll != b.scroll,
            a.typing != b.typing,
            a.shortcuts != b.shortcuts,
            a.gestures != b.gestures,
            a.pen_touch != b.pen_touch,
            a.change_settings != b.change_settings,
            a.confirm_sensitive != b.confirm_sensitive,
            a.max_actions_per_minute != b.max_actions_per_minute,
            a.session_timeout_secs != b.session_timeout_secs,
            a.audit_enabled != b.audit_enabled,
            a.audit_retention_days != b.audit_retention_days,
            a.audit_redact_text != b.audit_redact_text,
            a.audit_max_entries != b.audit_max_entries,
        ] {
            scope_bump(&mut d.agent_changed, changed);
        }
        // Shortcut identity: length-gate every id before it
        // enters a set or comparison; scan is capped first.
        d.scan_truncated = self.keyboard.shortcuts.len() > MAX_SHORTCUT_SCAN
            || other.keyboard.shortcuts.len() > MAX_SHORTCUT_SCAN
            || self.agent.allowed_apps.len() > MAX_APPS
            || other.agent.allowed_apps.len() > MAX_APPS
            || self.agent.blocked_apps.len() > MAX_APPS
            || other.agent.blocked_apps.len() > MAX_APPS;
        let mut mine: std::collections::HashMap<&str, &Shortcut> = std::collections::HashMap::new();
        for s in self.keyboard.shortcuts.iter().take(MAX_SHORTCUT_SCAN) {
            if s.id.len() > 64 {
                d.shortcuts_unjudged = d.shortcuts_unjudged.saturating_add(1);
            } else {
                mine.entry(s.id.as_str()).or_insert(s);
            }
        }
        let mut theirs: std::collections::HashMap<&str, &Shortcut> =
            std::collections::HashMap::new();
        for s in other.keyboard.shortcuts.iter().take(MAX_SHORTCUT_SCAN) {
            if s.id.len() > 64 {
                d.shortcuts_unjudged = d.shortcuts_unjudged.saturating_add(1);
            } else {
                theirs.entry(s.id.as_str()).or_insert(s);
            }
        }
        for (id, s) in &theirs {
            match mine.get(id) {
                None => d.shortcuts_added = d.shortcuts_added.saturating_add(1),
                Some(old) => {
                    if old.enabled != s.enabled
                        || old.chord != s.chord
                        || scope_str_changed(&old.action, &s.action, 128)
                    {
                        d.shortcuts_modified = d.shortcuts_modified.saturating_add(1);
                    }
                }
            }
        }
        for id in mine.keys() {
            if !theirs.contains_key(id) {
                d.shortcuts_removed = d.shortcuts_removed.saturating_add(1);
            }
        }
        // Agent app lists: case-insensitive identity judged
        // only for ids inside the 64-byte gate.
        let app_set = |apps: &[String]| {
            let mut set = std::collections::HashSet::new();
            for app in apps.iter().take(MAX_APPS) {
                if app.len() <= 64 {
                    set.insert(app.to_ascii_lowercase());
                }
            }
            set
        };
        let (old_allowed, new_allowed) = (
            app_set(&self.agent.allowed_apps),
            app_set(&other.agent.allowed_apps),
        );
        let (old_blocked, new_blocked) = (
            app_set(&self.agent.blocked_apps),
            app_set(&other.agent.blocked_apps),
        );
        d.agent_apps_added = new_allowed
            .difference(&old_allowed)
            .count()
            .saturating_add(new_blocked.difference(&old_blocked).count());
        d.agent_apps_removed = old_allowed
            .difference(&new_allowed)
            .count()
            .saturating_add(old_blocked.difference(&new_blocked).count());
        d.total_changed = d
            .pointer_changed
            .saturating_add(d.touchpad_changed)
            .saturating_add(d.keyboard_changed)
            .saturating_add(d.pen_changed)
            .saturating_add(d.touch_changed)
            .saturating_add(d.agent_changed)
            .saturating_add(d.shortcuts_added)
            .saturating_add(d.shortcuts_removed)
            .saturating_add(d.shortcuts_modified)
            .saturating_add(d.agent_apps_added)
            .saturating_add(d.agent_apps_removed);
        d.any_changed = d.total_changed > 0;
        d
    }

    /// Counts-only exposure digest of the agent-input policy:
    /// how permissive the stored policy is, without naming
    /// any app or chord. App identity is judged
    /// case-insensitively only inside the 64-byte gate and
    /// the [`MAX_APPS`] scan cap; overlong entries are
    /// counted, never compared or hashed.
    pub fn agent_exposure_digest(&self) -> AgentInputExposureDigest {
        let a = &self.agent;
        let mut d = AgentInputExposureDigest {
            agent_enabled: a.enabled,
            audit_enabled: a.audit_enabled,
            audit_redacts_text: a.audit_redact_text,
            confirm_sensitive: a.confirm_sensitive,
            scan_truncated: a.allowed_apps.len() > MAX_APPS
                || a.blocked_apps.len() > MAX_APPS
                || a.blocked_chords.len() > MAX_BLOCKED_CHORDS,
            ..AgentInputExposureDigest::default()
        };
        for permission in [
            a.pointer,
            a.click,
            a.scroll,
            a.typing,
            a.shortcuts,
            a.gestures,
            a.pen_touch,
            a.change_settings,
        ] {
            match permission {
                Permission::Allow => d.allow_classes = d.allow_classes.saturating_add(1),
                Permission::Ask => d.ask_classes = d.ask_classes.saturating_add(1),
                Permission::Deny => d.deny_classes = d.deny_classes.saturating_add(1),
            }
        }
        d.change_settings_allowed = a.change_settings == Permission::Allow;
        let judged = |apps: &[String],
                      valid: &mut usize,
                      overlong: &mut usize,
                      duplicates: &mut usize|
         -> std::collections::HashSet<String> {
            let mut set = std::collections::HashSet::new();
            for app in apps.iter().take(MAX_APPS) {
                if app.len() > 64 {
                    *overlong = overlong.saturating_add(1);
                } else if set.insert(app.to_ascii_lowercase()) {
                    *valid = valid.saturating_add(1);
                } else {
                    *duplicates = duplicates.saturating_add(1);
                }
            }
            set
        };
        let allowed = judged(
            &a.allowed_apps,
            &mut d.allowed_apps,
            &mut d.overlong_apps,
            &mut d.duplicate_apps,
        );
        let blocked = judged(
            &a.blocked_apps,
            &mut d.blocked_apps,
            &mut d.overlong_apps,
            &mut d.duplicate_apps,
        );
        d.apps_in_both_lists = allowed.intersection(&blocked).count();
        d.allow_list_restricts = d.allowed_apps > 0;
        // Blocked chords: canonical equality is bounded by
        // construction (normalize_key length-gates first).
        let mut chords: Vec<&KeyChord> = Vec::new();
        for chord in a.blocked_chords.iter().take(MAX_BLOCKED_CHORDS) {
            if !valid_chord_key(&chord.key) {
                d.invalid_blocked_chords = d.invalid_blocked_chords.saturating_add(1);
            } else if chords.contains(&chord) {
                d.duplicate_blocked_chords = d.duplicate_blocked_chords.saturating_add(1);
            } else {
                chords.push(chord);
                d.blocked_chords = d.blocked_chords.saturating_add(1);
            }
        }
        d
    }
}

/// See [`InputSettings::agent_exposure_digest`]. Counts and
/// bools only; no app ids or chord spellings.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AgentInputExposureDigest {
    pub agent_enabled: bool,
    pub allow_classes: usize,
    pub ask_classes: usize,
    pub deny_classes: usize,
    pub change_settings_allowed: bool,
    pub confirm_sensitive: bool,
    pub audit_enabled: bool,
    pub audit_redacts_text: bool,
    pub allowed_apps: usize,
    pub blocked_apps: usize,
    pub apps_in_both_lists: usize,
    pub duplicate_apps: usize,
    pub overlong_apps: usize,
    pub allow_list_restricts: bool,
    pub blocked_chords: usize,
    pub duplicate_blocked_chords: usize,
    pub invalid_blocked_chords: usize,
    pub scan_truncated: bool,
}

#[cfg(test)]
mod scope_digest_tests {
    use super::*;

    #[test]
    fn change_digest_identical_is_quiet_and_counts_sections() {
        let a = InputSettings::default();
        let d = a.change_digest(&a.clone());
        assert!(!d.any_changed);
        assert_eq!(d.total_changed, 0);
        let mut b = a.clone();
        b.pointer.speed_pct = 150;
        b.touchpad.enabled = false;
        b.keyboard.layout = "de".into();
        b.agent.enabled = true;
        let d = a.change_digest(&b);
        assert_eq!(d.pointer_changed, 1);
        assert_eq!(d.touchpad_changed, 1);
        assert_eq!(d.keyboard_changed, 1);
        assert_eq!(d.agent_changed, 1);
        assert_eq!(d.total_changed, 4);
        assert!(d.any_changed);
    }

    #[test]
    fn change_digest_shortcut_add_remove_modify_duplicate() {
        let a = InputSettings::default();
        let mut b = a.clone();
        b.keyboard.shortcuts.retain(|s| s.id != "files");
        b.keyboard.shortcuts[0].enabled = false;
        let extra = Shortcut {
            id: "extra".into(),
            chord: KeyChord::parse("Ctrl+Alt+E").expect("chord"),
            action: "launch:extra".into(),
            enabled: true,
        };
        b.keyboard.shortcuts.push(extra.clone());
        b.keyboard.shortcuts.push(extra);
        let d = a.change_digest(&b);
        assert_eq!(d.shortcuts_added, 1);
        assert_eq!(d.shortcuts_removed, 1);
        assert_eq!(d.shortcuts_modified, 1);
    }

    #[test]
    fn change_digest_forged_overlong_never_compared() {
        let mut a = InputSettings::default();
        let mut b = a.clone();
        let huge = "x".repeat(1_000_000);
        a.keyboard.layout = huge.clone();
        b.keyboard.layout = huge;
        a.keyboard.shortcuts.push(Shortcut {
            id: "y".repeat(100_000),
            chord: KeyChord::parse("Ctrl+Alt+Y").expect("chord"),
            action: "launch:y".into(),
            enabled: true,
        });
        let d = a.change_digest(&b);
        // Overlong layout is conservatively changed; the
        // overlong shortcut id is unjudged, not added/removed.
        assert_eq!(d.keyboard_changed, 1);
        assert_eq!(d.shortcuts_unjudged, 1);
        assert_eq!(d.shortcuts_removed, 0);
        // Multibyte empty-ish values stay safe.
        b.keyboard.variant = "\u{1f600}".repeat(100);
        assert!(a.change_digest(&b).any_changed);
    }

    #[test]
    fn exposure_digest_counts_permissions_apps_and_chords() {
        let mut s = InputSettings::default();
        let d = s.agent_exposure_digest();
        assert!(!d.agent_enabled);
        assert_eq!(d.allow_classes + d.ask_classes + d.deny_classes, 8);
        assert_eq!(d.deny_classes, 1);
        s.agent.allowed_apps = vec!["Files".into(), "files".into(), "bank".into()];
        s.agent.blocked_apps = vec!["BANK".into(), "z".repeat(10_000)];
        s.agent.blocked_chords = vec![
            KeyChord::parse("Ctrl+Alt+T").expect("chord"),
            KeyChord::parse("Ctrl+Alt+T").expect("chord"),
            KeyChord {
                modifiers: Modifiers::default(),
                key: "q".repeat(100_000),
            },
        ];
        let d = s.agent_exposure_digest();
        assert_eq!(d.allowed_apps, 2);
        assert_eq!(d.blocked_apps, 1);
        assert_eq!(d.duplicate_apps, 1);
        assert_eq!(d.overlong_apps, 1);
        assert_eq!(d.apps_in_both_lists, 1);
        assert!(d.allow_list_restricts);
        assert_eq!(d.blocked_chords, 1);
        assert_eq!(d.duplicate_blocked_chords, 1);
        assert_eq!(d.invalid_blocked_chords, 1);
        assert!(!format!("{d:?}").contains("bank"));
    }

    #[test]
    fn exposure_digest_empty_and_truncated() {
        let mut s = InputSettings::default();
        s.agent.allowed_apps = (0..MAX_APPS + 5).map(|i| format!("app{i}")).collect();
        let d = s.agent_exposure_digest();
        assert!(d.scan_truncated);
        assert_eq!(d.allowed_apps, MAX_APPS);
        s.agent.allowed_apps.clear();
        let d = s.agent_exposure_digest();
        assert_eq!(d.allowed_apps, 0);
        assert!(!d.allow_list_restricts);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn approx(a: f32, b: f32) -> bool {
        (a - b).abs() < 0.01
    }

    #[test]
    fn defaults_are_valid_and_agent_is_off() {
        let s = InputSettings::default();
        assert!(s.is_valid(), "{:?}", s.validate());
        assert!(!s.agent.enabled);
        assert_eq!(s.agent.change_settings, Permission::Deny);
        assert!(s.agent.audit_enabled && s.agent.audit_redact_text);
        assert_eq!(
            s.agent
                .authorize(&AgentRequest::new(AgentAction::Click))
                .decision,
            Permission::Deny
        );
    }

    #[test]
    fn pointer_speed_accel_and_scroll() {
        let mut p = PointerSettings {
            accel_profile: AccelProfile::Flat,
            speed_pct: 200,
            ..Default::default()
        };
        assert_eq!(p.apply_motion(3.0, -4.0), (6.0, -8.0));

        p.accel_profile = AccelProfile::Adaptive;
        p.speed_pct = 100;
        // Slow motion: no acceleration. Fast: bounded, >1x, <2x.
        assert_eq!(p.apply_motion(4.0, 0.0), (4.0, 0.0));
        let (fast, _) = p.apply_motion(80.0, 0.0);
        assert!(fast > 80.0 && fast < 160.0, "fast={fast}");
        let (faster, _) = p.apply_motion(800.0, 0.0);
        assert!(faster / 800.0 > fast / 80.0 && faster < 1600.0);

        // Scroll: wheel-up notch scrolls up (negative lines),
        // natural flips it, horizontal can be disabled.
        assert!(approx(p.scroll_delta(1.0, false), -3.0));
        p.natural_scroll = true;
        assert!(approx(p.scroll_delta(1.0, false), 3.0));
        p.horizontal_scroll = false;
        assert_eq!(p.scroll_delta(1.0, true), 0.0);

        assert!(p.is_double_click(300, 4.0));
        assert!(!p.is_double_click(900, 4.0));
        assert!(!p.is_double_click(300, 40.0));
    }

    #[test]
    fn touchpad_gestures_classify_and_map() {
        let mut t = TouchpadSettings::default();
        assert_eq!(
            TouchpadSettings::classify_swipe(3, 2.0, -60.0, 30.0),
            Some(Gesture::Swipe3Up)
        );
        assert_eq!(
            TouchpadSettings::classify_swipe(4, 70.0, 10.0, 30.0),
            Some(Gesture::Swipe4Right)
        );
        assert_eq!(TouchpadSettings::classify_swipe(3, 5.0, 5.0, 30.0), None);
        assert_eq!(TouchpadSettings::classify_swipe(2, 90.0, 0.0, 30.0), None);
        assert_eq!(
            TouchpadSettings::classify_pinch(1.4),
            Some(Gesture::PinchOut)
        );
        assert_eq!(TouchpadSettings::classify_pinch(1.05), None);

        assert_eq!(
            t.gesture_action(Gesture::Swipe3Up),
            GestureAction::ShowOverview
        );
        t.set_gesture(Gesture::PinchOut, GestureAction::ShowDesktop);
        assert_eq!(
            t.gesture_action(Gesture::PinchOut),
            GestureAction::ShowDesktop
        );
        t.enabled = false;
        assert_eq!(t.gesture_action(Gesture::Swipe3Up), GestureAction::None);
    }

    #[test]
    fn keyboard_chords_repeat_and_conflicts() {
        let chord = KeyChord::parse("shift+ctrl+t").unwrap();
        assert_eq!(chord.to_string(), "Ctrl+Shift+T");
        assert_eq!(chord, KeyChord::parse("Ctrl+Shift+T").unwrap());
        assert_eq!(
            KeyChord::parse("super+space").unwrap().to_string(),
            "Super+Space"
        );
        assert_eq!(KeyChord::parse("F5").unwrap().to_string(), "F5");
        assert!(KeyChord::parse("Ctrl+").is_none());
        assert!(KeyChord::parse("Ctrl+A+B").is_none());
        assert!(KeyChord::parse("F99").is_none());
        assert!(KeyChord::parse("Ctrl+Alt+Delete").unwrap().is_reserved());

        let mut k = KeyboardSettings::default();
        assert_eq!(k.repeat_count(399), 0);
        assert_eq!(k.repeat_count(400), 1);
        assert_eq!(k.repeat_count(400 + 33 * 10), 11);
        k.repeat_enabled = false;
        assert_eq!(k.repeat_count(10_000), 0);
        k.repeat_enabled = true;

        assert!(k
            .find_shortcut(&KeyChord::parse("Ctrl+Alt+T").unwrap())
            .is_some());
        k.shortcuts.push(Shortcut {
            id: "dupe".into(),
            chord: KeyChord::parse("ctrl+alt+t").unwrap(),
            action: "launch:other".into(),
            enabled: true,
        });
        assert_eq!(k.conflicts().len(), 1);
        // Sanitizing drops the later conflicting shortcut.
        let s = InputSettings {
            keyboard: k,
            ..Default::default()
        }
        .sanitized();
        assert!(s.is_valid(), "{:?}", s.validate());
        assert_eq!(s.keyboard.conflicts().len(), 0);
    }

    #[test]
    fn pen_pressure_curves_and_smoothing() {
        let mut pen = PenSettings {
            min_pressure_pct: 10,
            max_pressure_pct: 90,
            smoothing_pct: 0,
            ..Default::default()
        };
        assert_eq!(pen.map_pressure(0.05), 0.0);
        assert_eq!(pen.map_pressure(0.95), 1.0);
        assert!(approx(pen.map_pressure(0.5), 0.5)); // linear midpoint
        pen.curve = PressureCurve::Soft;
        assert!(pen.map_pressure(0.5) > 0.6);
        pen.curve = PressureCurve::Firm;
        assert!(pen.map_pressure(0.5) < 0.35);
        pen.curve = PressureCurve::Custom;
        pen.custom_exponent_pct = 100;
        assert!(approx(pen.map_pressure(0.5), 0.5));
        assert_eq!(pen.map_pressure(f32::NAN), 0.0);
        pen.enabled = false;
        assert_eq!(pen.map_pressure(0.5), 0.0);
        pen.enabled = true;
        pen.curve = PressureCurve::Linear;
        pen.smoothing_pct = 50;
        assert!(approx(pen.smooth_pressure(0.0, 0.5), 0.25));
    }

    #[test]
    fn touch_classification() {
        let t = TouchSettings::default();
        assert_eq!(t.classify_press(100, 2.0), TouchPress::Tap);
        assert_eq!(t.classify_press(600, 2.0), TouchPress::LongPress);
        assert_eq!(t.classify_press(100, 40.0), TouchPress::Drag);
        assert!(t.is_double_tap(250, 10.0));
        assert!(!t.is_double_tap(450, 10.0));
        assert!(!t.is_double_tap(250, 60.0));
    }

    #[test]
    fn agent_authorization_policy() {
        let mut a = AgentSettings {
            enabled: true,
            pointer: Permission::Allow,
            typing: Permission::Allow,
            shortcuts: Permission::Allow,
            ..Default::default()
        };
        let req = |action| AgentRequest::new(action);
        assert_eq!(
            a.authorize(&req(AgentAction::MovePointer)).decision,
            Permission::Allow
        );
        // Ask by default, deny for settings changes.
        assert_eq!(
            a.authorize(&req(AgentAction::Click)).decision,
            Permission::Ask
        );
        assert_eq!(
            a.authorize(&req(AgentAction::ChangeSettings)).decision,
            Permission::Deny
        );
        // Sensitive context degrades Allow to Ask.
        let mut sensitive = req(AgentAction::TypeText);
        sensitive.sensitive = true;
        assert_eq!(a.authorize(&sensitive).decision, Permission::Ask);
        // Expired session degrades to Ask.
        let mut old = req(AgentAction::MovePointer);
        old.session_age_secs = a.session_timeout_secs + 1;
        assert_eq!(a.authorize(&old).decision, Permission::Ask);
        // Rate limit denies outright.
        let mut burst = req(AgentAction::MovePointer);
        burst.actions_in_last_minute = a.max_actions_per_minute as u32;
        assert_eq!(a.authorize(&burst).decision, Permission::Deny);
        // Reserved and blocked chords deny even when shortcuts allow.
        let mut chord_req = req(AgentAction::KeyChord);
        chord_req.chord = KeyChord::parse("Ctrl+Alt+Delete");
        assert_eq!(a.authorize(&chord_req).decision, Permission::Deny);
        a.blocked_chords = vec![KeyChord::parse("Ctrl+Shift+Q").unwrap()];
        chord_req.chord = KeyChord::parse("ctrl+shift+q");
        assert_eq!(a.authorize(&chord_req).decision, Permission::Deny);
        // App allow/block lists.
        a.allowed_apps = vec!["crabbyfiles".into()];
        a.blocked_apps = vec!["bank".into()];
        let mut app_req = req(AgentAction::MovePointer);
        app_req.app = Some("firefox".into());
        assert_eq!(a.authorize(&app_req).decision, Permission::Deny);
        app_req.app = Some("crabbyfiles".into());
        assert_eq!(a.authorize(&app_req).decision, Permission::Allow);
        app_req.app = Some("bank".into());
        assert_eq!(a.authorize(&app_req).decision, Permission::Deny);
        // No audit, no agent input.
        a.audit_enabled = false;
        assert_eq!(
            a.authorize(&req(AgentAction::MovePointer)).decision,
            Permission::Deny
        );
    }

    #[test]
    fn audit_log_redacts_caps_and_prunes() {
        let a = AgentSettings {
            enabled: true,
            typing: Permission::Allow,
            ..Default::default()
        };
        let mut log = AuditLog::new(3);
        let req = AgentRequest::new(AgentAction::TypeText);
        let auth = a.authorize(&req);
        log.record(1_000_000, &req, &auth, "hunter2", true);
        assert_eq!(log.entries()[0].detail, "[redacted 7 chars]");
        log.record(1_000_000, &req, &auth, "visible", false);
        assert_eq!(log.entries()[1].detail, "visible");
        for i in 0..5 {
            log.record(1_000_000 + i, &req, &auth, "x", true);
        }
        assert_eq!(log.entries().len(), 3);
        // 30-day retention drops the old entries.
        let removed = log.prune(1_000_000 + 31 * 86_400, 30);
        assert_eq!(removed, 3);
        assert!(log.entries().is_empty());
    }

    #[test]
    fn config_round_trip() {
        let mut s = InputSettings::default();
        s.pointer.speed_pct = 140;
        s.pointer.primary_button = PrimaryButton::Right;
        s.touchpad.swipe3_up = GestureAction::OpenLauncher;
        s.keyboard.layout = "de".into();
        s.keyboard.caps_lock = CapsLockBehavior::Escape;
        s.pen.curve = PressureCurve::Soft;
        s.touch.long_press_ms = 650;
        s.agent.enabled = true;
        s.agent.typing = Permission::Allow;
        s.agent.allowed_apps = vec!["crabbyfiles".into(), "firefox".into()];
        s.agent.blocked_chords = vec![KeyChord::parse("Ctrl+Shift+Q").unwrap()];
        let text = s.to_config_text();
        let (back, warnings) = InputSettings::from_config_text(&text);
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(back, s.sanitized());
        assert!(back.is_valid());
    }

    #[test]
    fn corrupt_config_warns_and_falls_back() {
        let (s, warnings) = InputSettings::from_config_text(
            "pointer.speed_pct=99999\n\
             pointer.accel_profile=warp\n\
             bogus.key=1\n\
             not a setting\n\
             keyboard.layout=US\n\
             agent.enabled=true\n\
             agent.audit_enabled=false\n",
        );
        assert_eq!(warnings.len(), 3, "{warnings:?}");
        assert_eq!(s.pointer.speed_pct, 300); // clamped, not rejected
        assert_eq!(s.pointer.accel_profile, AccelProfile::Adaptive);
        assert_eq!(s.keyboard.layout, "us"); // normalized
                                             // Agent enabled forces audit back on (fail closed).
        assert!(s.agent.enabled && s.agent.audit_enabled);
        assert!(s.is_valid(), "{:?}", s.validate());
    }

    #[test]
    fn validation_reports_semantic_problems() {
        let mut s = InputSettings::default();
        s.pointer.speed_pct = 900;
        s.touchpad.edge_scroll = true; // conflicts with two-finger
        s.pen.min_pressure_pct = 60;
        s.pen.max_pressure_pct = 55;
        s.touch.double_tap_ms = 900; // >= long_press 500
        s.agent.enabled = true;
        s.agent.audit_enabled = false;
        s.agent.allowed_apps = vec!["bank".into()];
        s.agent.blocked_apps = vec!["bank".into()];
        s.keyboard.shortcuts.push(Shortcut {
            id: "bad".into(),
            chord: KeyChord::parse("Q").unwrap(), // plain key, no modifier
            action: "quit".into(),
            enabled: true,
        });
        let fields: Vec<String> = s.validate().iter().map(|e| e.field.clone()).collect();
        for expected in [
            "pointer.speed_pct",
            "touchpad.edge_scroll",
            "pen.min_pressure_pct",
            "touch.double_tap_ms",
            "agent.audit_enabled",
            "agent.apps",
            "keyboard.shortcuts",
        ] {
            assert!(
                fields.iter().any(|f| f == expected),
                "missing {expected}: {fields:?}"
            );
        }
        // Sanitized version always validates clean.
        let fixed = s.sanitized();
        assert!(fixed.is_valid(), "{:?}", fixed.validate());
        assert!(fixed.agent.audit_enabled);
        assert!(fixed.agent.allowed_apps.is_empty());
        assert!(fixed.keyboard.shortcuts.iter().all(|sc| sc.id != "bad"));
    }
}

// ---------------------------------------------------------------------
// Backend executor: apply input settings to the host (real argv)
// ---------------------------------------------------------------------
//
// Linux legs go through GNOME `gsettings` (peripherals schemas,
// read back) plus `setxkbmap` for the XKB layout; Windows through
// the HKCU Mouse/Keyboard registry values Explorer actually reads;
// macOS through `defaults`. Pen/touch and driver-specific touchpad
// tuning have no stock unprivileged host command, so those legs are
// refused with the reason (the Crabby compositor applies them
// itself) instead of being faked.

use crate::settings_backends::{valid_host_token, CommandRunner, HostApply, HostOutcome};
use crate::settings_personalization::OsKind;

/// Pointer speed percent (100 = default) as a GNOME `-1.0..=1.0`
/// speed / macOS scaling factor base.
pub fn gnome_pointer_speed(speed_pct: u16) -> f64 {
    ((f64::from(speed_pct) - 100.0) / 100.0).clamp(-1.0, 1.0)
}

pub fn apply_input_with(runner: &dyn CommandRunner, os: OsKind, s: &InputSettings) -> HostOutcome {
    let raw_layout_ok = normalize_id(&s.keyboard.layout).is_some()
        && (s.keyboard.variant.is_empty() || normalize_id(&s.keyboard.variant).is_some());
    let owned = s.sanitized_clone();
    let s = &owned;
    let mut a = HostApply::new();
    let p = &s.pointer;
    let t = &s.touchpad;
    let k = &s.keyboard;
    match os {
        OsKind::Linux => {
            let mouse = "org.gnome.desktop.peripherals.mouse";
            a.gsettings(
                runner,
                "pointer speed",
                mouse,
                "speed",
                &format!("{:.2}", gnome_pointer_speed(p.speed_pct)),
            );
            a.gsettings(
                runner,
                "pointer accel profile",
                mouse,
                "accel-profile",
                match p.accel_profile {
                    AccelProfile::Flat => "flat",
                    AccelProfile::Adaptive | AccelProfile::Custom => "adaptive",
                },
            );
            if p.accel_profile == AccelProfile::Custom {
                a.leg_refused("custom accel ceiling",
                    "GNOME has no custom ceiling; adaptive profile applied, ceiling stays Crabby-only");
            }
            a.gsettings_bool(
                runner,
                "natural scroll",
                mouse,
                "natural-scroll",
                p.natural_scroll,
            );
            a.gsettings_bool(
                runner,
                "left-handed",
                mouse,
                "left-handed",
                p.primary_button == PrimaryButton::Right,
            );
            a.gsettings(
                runner,
                "double-click time",
                mouse,
                "double-click",
                &p.double_click_ms.to_string(),
            );
            a.gsettings_bool(
                runner,
                "middle-click emulation",
                mouse,
                "middle-click-emulation",
                p.middle_click_emulation,
            );
            let pad = "org.gnome.desktop.peripherals.touchpad";
            a.gsettings(
                runner,
                "touchpad enabled",
                pad,
                "send-events",
                if t.enabled { "enabled" } else { "disabled" },
            );
            a.gsettings_bool(runner, "tap to click", pad, "tap-to-click", t.tap_to_click);
            a.gsettings_bool(runner, "tap and drag", pad, "tap-and-drag", t.tap_and_drag);
            a.gsettings_bool(runner, "drag lock", pad, "tap-and-drag-lock", t.drag_lock);
            a.gsettings_bool(
                runner,
                "two-finger scroll",
                pad,
                "two-finger-scrolling-enabled",
                t.two_finger_scroll,
            );
            a.gsettings_bool(
                runner,
                "edge scroll",
                pad,
                "edge-scrolling-enabled",
                t.edge_scroll,
            );
            a.gsettings_bool(
                runner,
                "touchpad natural scroll",
                pad,
                "natural-scroll",
                t.natural_scroll,
            );
            a.gsettings_bool(
                runner,
                "disable while typing",
                pad,
                "disable-while-typing",
                t.disable_while_typing,
            );
            a.gsettings(
                runner,
                "touchpad speed",
                pad,
                "speed",
                &format!("{:.2}", gnome_pointer_speed(t.sensitivity_pct)),
            );
            a.gsettings(
                runner,
                "touchpad click method",
                pad,
                "click-method",
                match t.click_method {
                    ClickMethod::ButtonAreas => "areas",
                    ClickMethod::ClickFinger => "fingers",
                },
            );
            a.leg_refused(
                "touchpad gestures",
                "GNOME exposes no stock gesture-action setting; Crabby compositor applies them",
            );
            let kb = "org.gnome.desktop.peripherals.keyboard";
            a.gsettings_bool(runner, "key repeat", kb, "repeat", k.repeat_enabled);
            a.gsettings(
                runner,
                "repeat delay",
                kb,
                "delay",
                &k.repeat_delay_ms.to_string(),
            );
            a.gsettings(
                runner,
                "repeat interval",
                kb,
                "repeat-interval",
                &k.repeat_interval_ms.to_string(),
            );
            a.gsettings_bool(
                runner,
                "num lock state",
                kb,
                "numlock-state",
                k.num_lock_on_start,
            );
            // Layout via setxkbmap (X11/XWayland) + caps remap via
            // GNOME xkb-options (Wayland session).
            if raw_layout_ok
                && valid_host_token(&k.layout)
                && (k.variant.is_empty() || valid_host_token(&k.variant))
            {
                if k.variant.is_empty() {
                    a.command(runner, "keyboard layout", &["setxkbmap", &k.layout]);
                } else {
                    a.command(
                        runner,
                        "keyboard layout",
                        &["setxkbmap", &k.layout, "-variant", &k.variant],
                    );
                }
            } else {
                a.leg_refused("keyboard layout", "layout/variant is not a safe XKB token");
            }
            a.gsettings(
                runner,
                "caps lock behavior",
                "org.gnome.desktop.input-sources",
                "xkb-options",
                match k.caps_lock {
                    CapsLockBehavior::Caps => "[]",
                    CapsLockBehavior::Ctrl => "['caps:ctrl_modifier']",
                    CapsLockBehavior::Escape => "['caps:escape']",
                    CapsLockBehavior::Disabled => "['caps:none']",
                },
            );
        }
        OsKind::Windows => {
            let mouse = r"HKCU\Control Panel\Mouse";
            a.reg_string(
                runner,
                "swap mouse buttons",
                mouse,
                "SwapMouseButtons",
                if p.primary_button == PrimaryButton::Right {
                    "1"
                } else {
                    "0"
                },
            );
            a.reg_string(
                runner,
                "double-click speed",
                mouse,
                "DoubleClickSpeed",
                &p.double_click_ms.to_string(),
            );
            a.reg_string(
                runner,
                "wheel scroll lines",
                mouse,
                "WheelScrollLines",
                &p.scroll_lines.to_string(),
            );
            // Enhance pointer precision: MouseSpeed 0 = flat, 1 =
            // adaptive with the classic thresholds.
            let (speed, t1, t2) = match p.accel_profile {
                AccelProfile::Flat => ("0", "0", "0"),
                AccelProfile::Adaptive | AccelProfile::Custom => ("1", "6", "10"),
            };
            a.reg_string(runner, "pointer accel", mouse, "MouseSpeed", speed);
            a.reg_string(
                runner,
                "pointer accel threshold 1",
                mouse,
                "MouseThreshold1",
                t1,
            );
            a.reg_string(
                runner,
                "pointer accel threshold 2",
                mouse,
                "MouseThreshold2",
                t2,
            );
            if p.accel_profile == AccelProfile::Custom {
                a.leg_refused(
                    "custom accel ceiling",
                    "Windows has no custom ceiling value; adaptive thresholds applied",
                );
            }
            a.leg_refused(
                "pointer speed percent",
                "Windows pointer speed is a binary MouseSensitivity curve Crabby does not rewrite",
            );
            a.leg_refused("natural scroll",
                "Windows scroll direction is per-device (FlipFlopWheel, admin/driver); not rewritten");
            let kb = r"HKCU\Control Panel\Keyboard";
            // KeyboardDelay 0..=3 (~250ms steps), KeyboardSpeed 0..=31.
            let delay = ((u32::from(k.repeat_delay_ms).saturating_sub(250)) / 250).min(3);
            let speed = (31u32)
                .saturating_sub(u32::from(k.repeat_interval_ms) / 16)
                .min(31);
            a.reg_string(
                runner,
                "keyboard delay",
                kb,
                "KeyboardDelay",
                &delay.to_string(),
            );
            a.reg_string(
                runner,
                "keyboard speed",
                kb,
                "KeyboardSpeed",
                &speed.to_string(),
            );
            a.leg_refused(
                "touchpad settings",
                "Windows precision-touchpad values are driver/OEM specific; not rewritten",
            );
            a.leg_refused(
                "keyboard layout",
                "Windows layout switching needs the language profile APIs, no stock command",
            );
        }
        OsKind::MacOs => {
            let g = "NSGlobalDomain";
            a.defaults(
                runner,
                "mouse scaling",
                g,
                "com.apple.mouse.scaling",
                "-float",
                &format!("{:.2}", (f64::from(p.speed_pct) / 100.0).clamp(0.0, 3.0)),
            );
            a.defaults_bool(
                runner,
                "natural scroll",
                g,
                "com.apple.swipescrolldirection",
                p.natural_scroll,
            );
            a.defaults(
                runner,
                "double-click threshold",
                g,
                "com.apple.mouse.doubleClickThreshold",
                "-float",
                &format!("{:.2}", f64::from(p.double_click_ms) / 1000.0),
            );
            a.defaults(
                runner,
                "trackpad scaling",
                g,
                "com.apple.trackpad.scaling",
                "-float",
                &format!(
                    "{:.2}",
                    (f64::from(t.sensitivity_pct) / 100.0).clamp(0.0, 3.0)
                ),
            );
            a.defaults_bool(
                runner,
                "tap to click",
                "com.apple.AppleMultitouchTrackpad",
                "Clicking",
                t.tap_to_click,
            );
            a.defaults_bool(
                runner,
                "two-finger scroll",
                "com.apple.AppleMultitouchTrackpad",
                "TrackpadScroll",
                t.two_finger_scroll,
            );
            // InitialKeyRepeat/KeyRepeat are in 15ms units.
            a.defaults(
                runner,
                "initial key repeat",
                g,
                "InitialKeyRepeat",
                "-int",
                &(u32::from(k.repeat_delay_ms) / 15).max(1).to_string(),
            );
            a.defaults(
                runner,
                "key repeat",
                g,
                "KeyRepeat",
                "-int",
                &(u32::from(k.repeat_interval_ms) / 15).max(1).to_string(),
            );
            a.leg_refused(
                "primary button",
                "macOS primary-button swap has no defaults key Crabby can verify",
            );
            a.leg_refused(
                "keyboard layout",
                "macOS input-source selection is a plist of source dicts; not rewritten",
            );
            a.leg_refused(
                "touchpad gestures",
                "macOS gesture actions live in protected trackpad plists; not rewritten",
            );
        }
        OsKind::Other => {
            a.leg_refused("input settings", "no host input backend known for this OS");
        }
    }
    if os != OsKind::Other {
        a.leg_refused(
            "pen settings",
            "no stock unprivileged host pen setting; Crabby compositor applies them",
        );
        a.leg_refused(
            "touch settings",
            "no stock unprivileged host touch setting; Crabby compositor applies them",
        );
    }
    a.finish("Input")
}

#[cfg(test)]
mod executor_tests {
    use super::*;
    use crate::settings_backends::{CommandOutput, HostStatus, MockRunner};

    fn gsettings_mock(pairs: &[(&str, &str, &str)]) -> MockRunner {
        // (schema, key, value) -> set ok + get returns value
        let mut m = MockRunner::new();
        for (schema, key, value) in pairs {
            m = m
                .on(
                    &["gsettings", "set", schema, key, value],
                    CommandOutput::ok(""),
                )
                .on(
                    &["gsettings", "get", schema, key],
                    CommandOutput::ok(format!("{value}\n")),
                );
        }
        m
    }

    #[test]
    fn linux_input_applies_gsettings_legs_with_read_back() {
        let s = InputSettings::default();
        // Build the mock from the argv the executor actually tries:
        // first pass with an empty mock records every set attempt.
        let probe = apply_input_with(&MockRunner::new(), OsKind::Linux, &s);
        let mut pairs: Vec<(String, String, String)> = Vec::new();
        for argv in &probe.attempted {
            if argv.len() == 5 && argv[0] == "gsettings" && argv[1] == "set" {
                pairs.push((argv[2].clone(), argv[3].clone(), argv[4].clone()));
            }
        }
        assert!(pairs.len() >= 15, "expected many gsettings legs: {pairs:?}");
        let refs: Vec<(&str, &str, &str)> = pairs
            .iter()
            .map(|(a, b, c)| (a.as_str(), b.as_str(), c.as_str()))
            .collect();
        let mock = gsettings_mock(&refs).on(
            &["setxkbmap", s.keyboard.layout.as_str()],
            CommandOutput::ok(""),
        );
        let out = apply_input_with(&mock, OsKind::Linux, &s);
        // Everything except the honestly-refused gesture/pen/touch
        // legs applied.
        assert_eq!(out.status, HostStatus::Partial, "{}", out.message);
        assert!(out.applied_legs >= 16, "{}", out.message);
        assert!(out.message.contains("pen settings"), "{}", out.message);
    }

    #[test]
    fn windows_and_mac_input_legs_and_refusals() {
        let s = InputSettings::default();
        let out = apply_input_with(&MockRunner::new(), OsKind::Windows, &s);
        assert_eq!(out.status, HostStatus::Unavailable, "{}", out.message);
        assert!(out.attempted.iter().all(|a| a[0] == "reg"));
        assert!(out.message.contains("touchpad settings"), "{}", out.message);

        let mock = MockRunner::new().on(
            &[
                "reg",
                "add",
                r"HKCU\Control Panel\Mouse",
                "/v",
                "SwapMouseButtons",
                "/t",
                "REG_SZ",
                "/d",
                "0",
                "/f",
            ],
            CommandOutput::ok(""),
        );
        let out = apply_input_with(&mock, OsKind::Windows, &s);
        assert_eq!(out.status, HostStatus::Partial, "{}", out.message);
        assert_eq!(out.applied_legs, 1);

        let out = apply_input_with(&MockRunner::new(), OsKind::MacOs, &s);
        assert!(out.attempted.iter().all(|a| a[0] == "defaults"));
        assert!(out.message.contains("keyboard layout"), "{}", out.message);

        let out = apply_input_with(&MockRunner::new(), OsKind::Other, &s);
        assert_eq!(out.status, HostStatus::Refused);
        assert!(out.attempted.is_empty());
    }

    #[test]
    fn unsafe_layout_token_is_refused_not_spawned() {
        let mut s = InputSettings::default();
        s.keyboard.layout = "us; rm -rf".into();
        let out = apply_input_with(&MockRunner::new(), OsKind::Linux, &s);
        assert!(
            out.message.contains("not a safe XKB token"),
            "{}",
            out.message
        );
        assert!(out.attempted.iter().all(|a| a[0] != "setxkbmap"));
    }
}
#[cfg(test)]
mod proof13_tests {
    use super::*;

    #[test]
    fn proof13_classify_swipe_non_finite_travel_is_no_gesture() {
        assert_eq!(
            TouchpadSettings::classify_swipe(3, f32::NAN, f32::NAN, 30.0),
            None
        );
        assert_eq!(
            TouchpadSettings::classify_swipe(3, f32::INFINITY, 0.0, 30.0),
            None
        );
        assert_eq!(
            TouchpadSettings::classify_swipe(3, 60.0, 0.0, f32::NAN),
            None
        );
    }
}

#[cfg(test)]
mod proof26_tests {
    use super::*;

    #[test]
    fn proof26_unknown_target_app_bypasses_no_list() {
        let mut a = AgentSettings {
            enabled: true,
            typing: Permission::Allow,
            ..Default::default()
        };
        a.allowed_apps = vec!["crabbyfiles".into()];
        assert_eq!(
            a.authorize(&AgentRequest::new(AgentAction::TypeText))
                .decision,
            Permission::Deny,
            "unknown app allowed despite a non-empty allowlist"
        );
        a.allowed_apps.clear();
        a.blocked_apps = vec!["bank".into()];
        assert_eq!(
            a.authorize(&AgentRequest::new(AgentAction::TypeText))
                .decision,
            Permission::Deny,
            "unknown app allowed despite a non-empty blocklist"
        );
        // A named, allowed app still works.
        a.blocked_apps.clear();
        a.allowed_apps = vec!["crabbyfiles".into()];
        let mut req = AgentRequest::new(AgentAction::TypeText);
        req.app = Some("crabbyfiles".into());
        assert_eq!(a.authorize(&req).decision, Permission::Allow);
    }
}

#[cfg(test)]
mod proof29_tests {
    use super::*;

    #[test]
    fn proof29_duplicate_agent_keys_cannot_loosen() {
        let (s, warnings) = InputSettings::from_config_text(
            "agent.enabled=false\nagent.enabled=true\n\
             agent.typing=deny\nagent.typing=allow\n\
             agent.click=deny\nagent.click=allow\n\
             agent.change_settings=deny\nagent.change_settings=allow\n",
        );
        assert!(!warnings.is_empty(), "duplicate keys produced no warning");
        assert!(!s.agent.enabled, "duplicate enabled agent input");
        assert_eq!(s.agent.typing, Permission::Deny);
        assert_eq!(s.agent.click, Permission::Deny);
        assert_eq!(s.agent.change_settings, Permission::Deny);
    }

    #[test]
    fn proof29_duplicate_guard_keys_cannot_weaken() {
        let (s, _) = InputSettings::from_config_text(
            "agent.confirm_sensitive=true\nagent.confirm_sensitive=false\n\
             agent.audit_enabled=true\nagent.audit_enabled=false\n\
             agent.audit_redact_text=true\nagent.audit_redact_text=false\n\
             agent.max_actions_per_minute=1\nagent.max_actions_per_minute=6000\n\
             agent.session_timeout_secs=60\nagent.session_timeout_secs=86400\n\
             agent.audit_retention_days=30\nagent.audit_retention_days=365\n",
        );
        assert!(s.agent.confirm_sensitive, "duplicate dropped confirmation");
        assert!(s.agent.audit_enabled, "duplicate disabled audit");
        assert!(s.agent.audit_redact_text, "duplicate disabled redaction");
        assert_eq!(s.agent.max_actions_per_minute, 1);
        assert_eq!(s.agent.session_timeout_secs, 60);
        assert_eq!(s.agent.audit_retention_days, 30);
    }

    #[test]
    fn proof29_duplicate_list_keys_cannot_clear_restrictions() {
        let (s, _) = InputSettings::from_config_text(
            "agent.allowed_apps=crabbyfiles\nagent.allowed_apps=\n\
             agent.blocked_apps=bank\nagent.blocked_apps=\n\
             agent.blocked_chords=Ctrl+Shift+Q\nagent.blocked_chords=\n\
             keyboard.shortcuts=\n\
             keyboard.shortcuts=evil|Ctrl+Shift+E|launch:evil|true\n",
        );
        assert_eq!(
            s.agent.allowed_apps,
            vec!["crabbyfiles".to_string()],
            "duplicate cleared the allowlist"
        );
        assert_eq!(
            s.agent.blocked_apps,
            vec!["bank".to_string()],
            "duplicate cleared the blocklist"
        );
        assert_eq!(s.agent.blocked_chords.len(), 1);
        assert!(
            s.keyboard.shortcuts.iter().all(|sc| sc.id != "evil"),
            "duplicate installed a shortcut"
        );
    }

    #[test]
    fn proof29_unknown_chord_cannot_bypass_chord_checks() {
        // A KeyChord request carrying no chord cannot be checked
        // against reserved/blocked chords (proof26 unknown-app
        // rule applied to chords).
        let mut a = AgentSettings {
            enabled: true,
            shortcuts: Permission::Allow,
            ..Default::default()
        };
        a.blocked_chords = vec![KeyChord::parse("Ctrl+Shift+Q").unwrap()];
        assert_eq!(
            a.authorize(&AgentRequest::new(AgentAction::KeyChord))
                .decision,
            Permission::Deny,
            "chordless KeyChord request was allowed"
        );
        // A named, unblocked chord still works.
        let mut req = AgentRequest::new(AgentAction::KeyChord);
        req.chord = KeyChord::parse("Ctrl+Shift+T");
        assert_eq!(a.authorize(&req).decision, Permission::Allow);
    }
}

#[cfg(test)]
mod chief0641_tests {
    use super::*;

    #[test]
    fn chief0641_parse_many_unknown_keys_first_wins() {
        let mut text = String::new();
        for i in 0..20_000 {
            text.push_str(&format!("unknown.k{i}=1\n"));
        }
        text.push_str("agent.enabled=true\nagent.enabled=false\n");
        let (s, warnings) = InputSettings::from_config_text(&text);
        assert!(s.agent.enabled);
        assert!(warnings.iter().any(|w| w.contains("duplicate key")));
    }
}

#[cfg(test)]
mod chief1111_tests {
    use super::*;

    fn shortcut(id: &str, chord: &str, enabled: bool) -> Shortcut {
        Shortcut {
            id: id.into(),
            chord: KeyChord::parse(chord).unwrap(),
            action: "act".into(),
            enabled,
        }
    }

    #[test]
    fn chief1111_conflicts_pair_order_and_disabled() {
        let mut k = KeyboardSettings::default();
        k.shortcuts = vec![
            shortcut("a", "Ctrl+Alt+A", true),
            shortcut("b", "Ctrl+Alt+B", true),
            shortcut("c", "Ctrl+Alt+A", true),
            shortcut("d", "Ctrl+Alt+B", true),
            shortcut("e", "Ctrl+Alt+A", true),
            shortcut("f", "Ctrl+Alt+A", false),
        ];
        let pairs: Vec<(&str, &str)> = k
            .conflicts()
            .iter()
            .map(|(a, b)| (a.id.as_str(), b.id.as_str()))
            .collect();
        assert_eq!(pairs, [("a", "c"), ("a", "e"), ("b", "d"), ("c", "e")]);
        // Distinct chords at scale: no pairs.
        k.shortcuts = (0..2000)
            .map(|i| {
                shortcut(
                    &format!("s{i}"),
                    &format!("Ctrl+Alt+F{}", i % 12 + 1),
                    i < 12,
                )
            })
            .collect();
        assert!(k.conflicts().is_empty());
    }
}

#[cfg(test)]
mod settings_input_bounded_pins {
    use super::*;
    #[test]
    fn settings_input_bounded_cf_identity_caps_pins() {
        assert!(TESTING_BACKLOG_OWED.contains("owner chief/hardware"));
        // Judge-before-reserve + first-valid-wins duplicate agreement.
        let (s, _) = InputSettings::from_config_text(
            "pointer.speed_pct=junk\npointer.speed_pct=140\npointer.speed_pct=200\n\
             agent.typing=bogus\nagent.typing=deny\nagent.typing=allow\n\
             pointer.scroll_lines=999\npointer.scroll_lines=5\n",
        );
        assert_eq!(s.pointer.speed_pct, 140);
        assert_eq!(s.agent.typing, Permission::Deny);
        assert_eq!(s.pointer.scroll_lines, 5);
        // Lone out-of-range numeric clamps; canonical spellings only.
        let (s, _) = InputSettings::from_config_text(
            "pointer.speed_pct=99999\npointer.natural_scroll=yes\ntouchpad.click_method=Fingers\n",
        );
        assert_eq!(s.pointer.speed_pct, 300);
        assert!(!s.pointer.natural_scroll);
        assert_eq!(s.touchpad.click_method, ClickMethod::ClickFinger);
        // Invalid filler never shields valid list tails; caps judged.
        let mut text = String::from("agent.blocked_apps=");
        for i in 0..300 {
            text.push_str(&format!("...{i},"));
        }
        text.push_str("bank\nkeyboard.shortcuts=");
        for i in 0..300 {
            text.push_str(&format!("...{i}|Ctrl+Alt+T|launch:x|true;"));
        }
        text.push_str("mine|Ctrl+Shift+M|launch:mine|true\n");
        let (s, _) = InputSettings::from_config_text(&text);
        assert_eq!(s.agent.blocked_apps, ["bank"]);
        assert!(s.keyboard.shortcuts.iter().any(|x| x.id == "mine"));
        // Duplicate overlap: block wins in parse and sanitized alike.
        let (s, _) = InputSettings::from_config_text(
            "agent.allowed_apps=bank,files\nagent.blocked_apps=bank\n",
        );
        assert_eq!(s.agent.allowed_apps, ["files"]);
        // Identity refusal + invisible class across sinks.
        for bad in [
            "",
            "...",
            "-",
            ".hidden",
            "a..b",
            "\u{202e}",
            "\u{fff0}",
            "\u{e0000}",
        ] {
            assert!(!valid_id(bad), "{bad:?}");
            assert!(is_invisible_char('\u{fff0}'));
        }
        assert!(KeyChord::parse("Ctrl+\u{202e}").is_none());
        assert!(KeyChord::parse("Ctrl+Ctrl+T").is_none());
        assert!(KeyChord::parse("T+Ctrl").is_none());
        // Bounded Debug/render/audit, redaction of app identity.
        let mut forged = InputSettings::default();
        forged.keyboard.layout = "x".repeat(100_000);
        forged.agent.allowed_apps = vec!["secretapp".into(); 5000];
        assert!(format!("{forged:?}").len() < 4096);
        assert!(!format!("{forged:?}").contains("secretapp"));
        let mut log = AuditLog::new(10);
        let mut req = AgentRequest::new(AgentAction::Click);
        req.app = Some("secretapp".into());
        let auth = Authorization {
            decision: Permission::Ask,
            reason: "r".repeat(100_000),
        };
        log.record(0, &req, &auth, "clicked secretapp", true);
        assert!(!log.entries()[0].detail.contains("secretapp"));
        assert!(format!("{:?}", log.entries()[0]).len() < 1024);
        // Finite helpers + serializer reparses forged state.
        let p = PointerSettings::default();
        assert_eq!(p.apply_motion(f32::NAN, 1.0), (0.0, 0.0));
        assert_eq!(p.scroll_delta(f32::INFINITY, false), 0.0);
        assert_eq!(
            TouchSettings::default().classify_press(10, f32::NAN),
            TouchPress::Drag
        );
        let text = forged.to_config_text();
        let (back, warnings) = InputSettings::from_config_text(&text);
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(back, forged.sanitized_clone());
        // Warnings bounded under unknown flood, valid tail judged.
        let mut flood = String::new();
        for i in 0..50_000 {
            flood.push_str(&format!("unknown.k{i}=1\n"));
        }
        flood.push_str("pointer.speed_pct=140\n");
        let (s, warnings) = InputSettings::from_config_text(&flood);
        assert_eq!(s.pointer.speed_pct, 140);
        assert!(warnings.len() <= MAX_WARNINGS + 1);
    }
}

#[cfg(test)]
mod settings_input2_pins {
    use super::*;
    #[test]
    fn settings_input2_canonical_delimiter_restrictive_authorize_audit_overflow_flood_benign_pins()
    {
        assert!(TESTING_BACKLOG_OWED.contains("owner chief/hardware"));
        // 1. Canonical app identity across sinks; benign exact.
        let mut a = AgentSettings {
            enabled: true,
            pointer: Permission::Allow,
            ..Default::default()
        };
        a.blocked_apps = vec!["bank".into()];
        for app in ["bank", "Bank", "BANK"] {
            let mut r = AgentRequest::new(AgentAction::MovePointer);
            r.app = Some(app.into());
            assert_eq!(a.authorize(&r).decision, Permission::Deny, "{app}");
        }
        let mut forged = InputSettings::default();
        forged.agent.allowed_apps = vec!["Bank".into()];
        forged.agent.blocked_apps = vec!["bank".into()];
        assert!(forged.validate().iter().any(|e| e.field == "agent.apps"));
        let clean = forged.sanitized_clone();
        assert_eq!(clean.agent.blocked_apps, ["bank"]);
        assert!(clean.agent.allowed_apps.is_empty());
        assert!(clean.is_valid());
        // Chord aliases canonical; confusable/blank identities fail closed.
        assert_eq!(KeyChord::parse("Ctrl+Minus"), KeyChord::parse("Ctrl+-"));
        assert_eq!(KeyChord::parse("Ctrl+Shift+1"), KeyChord::parse("Ctrl+!"));
        assert!(KeyChord::parse("Super+\u{ff2c}").is_none());
        for bad in [
            "\u{0391}", "\u{0410}", "\u{ff21}", "\u{e000}", "\u{0378}", "\u{0301}", "\u{fffd}",
        ] {
            assert!(KeyChord::parse(&format!("Ctrl+{bad}")).is_none(), "{bad:?}");
        }
        a.blocked_apps.clear();
        a.blocked_chords = vec![KeyChord::parse("Ctrl+Minus").unwrap()];
        let mut r = AgentRequest::new(AgentAction::KeyChord);
        r.chord = KeyChord::parse("Ctrl+-");
        a.shortcuts = Permission::Allow;
        assert_eq!(a.authorize(&r).decision, Permission::Deny);
        // 2. Delimiter keys named, round-trip exact; Ctrl+, benign.
        for text in ["Ctrl+Semicolon", "Ctrl+Shift+Pipe", "Ctrl+Comma"] {
            let chord = KeyChord::parse(text).unwrap();
            assert_eq!(chord.to_string(), text);
            assert_eq!(KeyChord::parse(&chord.to_string()), Some(chord));
        }
        assert_eq!(KeyChord::parse("Ctrl+;"), KeyChord::parse("Ctrl+Semicolon"));
        assert_eq!(KeyChord::parse("Ctrl+|"), KeyChord::parse("Ctrl+Pipe"));
        let mut s = InputSettings::default();
        s.keyboard.shortcuts = vec![Shortcut {
            id: "semi".into(),
            chord: KeyChord::parse("Ctrl+;").unwrap(),
            action: "act".into(),
            enabled: true,
        }];
        s.agent.blocked_chords = vec![KeyChord::parse("Ctrl+|").unwrap()];
        let (back, warnings) = InputSettings::from_config_text(&s.to_config_text());
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(back, s.sanitized_clone());
        // 3a. Guard fallback reserves; strict-first and non-guard replace benign.
        let (s, _) = InputSettings::from_config_text(
            "agent.max_actions_per_minute=0\nagent.max_actions_per_minute=6000\n\
             agent.session_timeout_secs=0\nagent.session_timeout_secs=86400\n\
             agent.audit_retention_days=9999\nagent.audit_retention_days=30\n\
             pointer.scroll_lines=999\npointer.scroll_lines=5\n",
        );
        assert_eq!(s.agent.max_actions_per_minute, 1);
        assert_eq!(s.agent.session_timeout_secs, 60);
        assert_eq!(s.agent.audit_retention_days, 365);
        assert_eq!(s.pointer.scroll_lines, 5);
        // 3b/c. Truncation and partial restriction lists warn + fail closed.
        let mut big = String::from("agent.enabled=true\n");
        while big.len() <= MAX_CONFIG_BYTES {
            big.push_str("# filler filler filler\n");
        }
        big.push_str("agent.blocked_apps=bank\n");
        let (s, warnings) = InputSettings::from_config_text(&big);
        assert!(!s.agent.enabled && !warnings.is_empty());
        let mut partial = String::from("agent.enabled=true\nagent.blocked_apps=");
        for i in 0..128 {
            partial.push_str(&format!("app{i},"));
        }
        partial.push_str("bank\n");
        let (s, warnings) = InputSettings::from_config_text(&partial);
        assert!(!s.agent.enabled && warnings.iter().any(|w| w.contains("partial")));
        let (s, warnings) =
            InputSettings::from_config_text("agent.enabled=true\nagent.blocked_apps=...,bank\n");
        assert!(!s.agent.enabled && !warnings.is_empty());
        assert_eq!(s.agent.blocked_apps, ["bank"]);
        let (s, warnings) = InputSettings::from_config_text(
            "agent.enabled=true\nagent.blocked_chords=Ctrl+Q;notachord\n",
        );
        assert!(!s.agent.enabled && !warnings.is_empty());
        // Invalid restriction replaced by valid later: benign, stays enabled.
        let (s, _) = InputSettings::from_config_text(
            "agent.blocked_apps=...\nagent.blocked_apps=bank\nagent.enabled=true\n",
        );
        assert!(s.agent.enabled);
        assert_eq!(s.agent.blocked_apps, ["bank"]);
        // 4. Authorize clamps caps, denies invalid/over-cap lists, chord label.
        let mut a = AgentSettings {
            enabled: true,
            pointer: Permission::Allow,
            click: Permission::Allow,
            typing: Permission::Allow,
            shortcuts: Permission::Deny,
            max_actions_per_minute: u16::MAX,
            session_timeout_secs: u32::MAX,
            ..Default::default()
        };
        let mut r = AgentRequest::new(AgentAction::MovePointer);
        r.actions_in_last_minute = 6000;
        assert_eq!(a.authorize(&r).decision, Permission::Deny);
        r.actions_in_last_minute = 0;
        r.session_age_secs = 86_401;
        assert_eq!(a.authorize(&r).decision, Permission::Ask);
        r.session_age_secs = 0;
        for action in [
            AgentAction::MovePointer,
            AgentAction::Click,
            AgentAction::TypeText,
        ] {
            let mut r = AgentRequest::new(action);
            r.chord = KeyChord::parse("Ctrl+T");
            assert_eq!(a.authorize(&r).decision, Permission::Deny, "{action:?}");
        }
        a.allowed_apps = vec!["app".into(); MAX_APPS + 1];
        assert_eq!(
            a.authorize(&AgentRequest::new(AgentAction::MovePointer))
                .decision,
            Permission::Deny
        );
        a.allowed_apps = vec!["...".into()];
        assert_eq!(
            a.authorize(&AgentRequest::new(AgentAction::MovePointer))
                .decision,
            Permission::Deny
        );
        // 5. Audit: label-independent redaction, bounded, identity scrubbed.
        let mut log = AuditLog::new(100_000);
        let mut r = AgentRequest::new(AgentAction::Click);
        r.app = Some("secretapp".into());
        let auth = Authorization {
            decision: Permission::Ask,
            reason: "for SECRETAPP and secretapp".into(),
        };
        log.record(0, &r, &auth, "typed hunter2 secretapp", true);
        let e = &log.entries()[0];
        assert!(!e.detail.contains("hunter2") && !e.app.contains("secretapp"));
        assert!(!e.reason.to_ascii_lowercase().contains("secretapp"));
        let mut r = AgentRequest::new(AgentAction::Click);
        r.app = Some("a".into());
        log.record(0, &r, &auth, &"a".repeat(256), false);
        assert!(log.entries()[1].detail.chars().count() <= 256);
        assert!(bounded_render(&"x".repeat(100), 4).chars().count() <= 4);
        // Sanitized forces redaction when agent enabled.
        let mut s = InputSettings::default();
        s.agent.enabled = true;
        s.agent.audit_redact_text = false;
        assert!(s
            .validate()
            .iter()
            .any(|e| e.field == "agent.audit_redact_text"));
        assert!(s.sanitized_clone().agent.audit_redact_text);
        // Eviction amortised shape: cap held, newest kept.
        let mut log = AuditLog::new(100);
        for i in 0..10_000 {
            log.record(i, &AgentRequest::new(AgentAction::Click), &auth, "x", true);
        }
        assert_eq!(log.entries().len(), 100);
        assert_eq!(log.entries()[0].timestamp_unix, 9_900);
        // 6. Overflow-safe finite numerics; negative distances refused.
        let p = PointerSettings::default();
        let (x, y) = p.apply_motion(2e38, 0.0);
        assert!(x.is_finite() && y.is_finite());
        assert!(p.scroll_delta(3e38, false).is_finite());
        assert_eq!(TouchpadSettings::classify_swipe(3, 1e38, 0.0, 3e38), None);
        assert!(!p.is_double_click(10, -100.0));
        assert!(!TouchSettings::default().is_double_tap(10, -100.0));
        assert_eq!(
            TouchSettings::default().classify_press(10, -100.0),
            TouchPress::Drag
        );
        assert_eq!(TouchpadSettings::classify_pinch(-5.0), None);
        assert_eq!(
            TouchpadSettings::classify_pinch(0.5),
            Some(Gesture::PinchIn)
        );
        // 7. Floods: conflict behind disabled filler; pair cap; validate cap.
        let mut k = KeyboardSettings::default();
        k.shortcuts = (0..1024)
            .map(|i| Shortcut {
                id: format!("d{i}"),
                chord: KeyChord::parse("Ctrl+Alt+D").unwrap(),
                action: "act".into(),
                enabled: false,
            })
            .collect();
        k.shortcuts.push(Shortcut {
            id: "x".into(),
            chord: KeyChord::parse("Ctrl+Alt+X").unwrap(),
            action: "act".into(),
            enabled: true,
        });
        k.shortcuts.push(Shortcut {
            id: "y".into(),
            chord: KeyChord::parse("Ctrl+Alt+X").unwrap(),
            action: "act".into(),
            enabled: true,
        });
        assert_eq!(k.conflicts().len(), 1);
        k.shortcuts = (0..1024)
            .map(|i| Shortcut {
                id: format!("s{i}"),
                chord: KeyChord::parse("Ctrl+Alt+S").unwrap(),
                action: "act".into(),
                enabled: true,
            })
            .collect();
        assert_eq!(k.conflicts().len(), 1024);
        let mut s = InputSettings::default();
        s.agent.allowed_apps = vec!["...".into(); 100_000];
        assert!(s.validate().len() <= MAX_VALIDATION_ERRORS + 1);
        // Repeated long shortcut lines: duplicate id skipped, tail judged.
        let long = "x".repeat(60_000);
        let text = format!("keyboard.shortcuts=a|Ctrl+Alt+A|act|true;a|Ctrl+Alt+{long}|act|true;b|Ctrl+Alt+B|act|true\n");
        let (s, _) = InputSettings::from_config_text(&text);
        assert_eq!(s.keyboard.shortcuts.len(), 2);
    }
}

#[cfg(test)]
mod settings_input3_pins {
    use super::*;
    #[test]
    fn settings_input3_canonical_plain_chord_conflicts_benign_pins() {
        assert!(TESTING_BACKLOG_OWED.contains("owner chief/hardware"));
        // 1. Non-canonical agent keys fail closed; exact twins
        // apply, benign unknown keys only warn.
        for key in [
            "AGENT.BLOCKED_APPS",
            "agent.BLOCKED_APPS",
            "agent .blocked_apps",
            "agent.blocked-apps",
            "agent/blocked/apps",
            "agent_blocked_apps",
            "agentblockedapps",
            "Agent.Max_Actions_Per_Minute",
            "agent.TYPING",
            "agent.audit-redact-text",
            "agent . allowed_apps",
            "\u{ff21}gent.blocked_apps",
            "\u{0430}gent.blocked_apps",
            "a\u{0301}gent.blocked_apps",
            "agent.blocked\u{200b}_apps",
        ] {
            let text = format!("agent.enabled=true\nagent.pointer=allow\n{key}=bank\n");
            let (s, warnings) = InputSettings::from_config_text(&text);
            assert!(!s.agent.enabled, "{key} stayed enabled");
            assert!(!warnings.is_empty(), "{key}");
            let mut r = AgentRequest::new(AgentAction::MovePointer);
            r.app = Some("bank".into());
            assert_eq!(s.agent.authorize(&r).decision, Permission::Deny, "{key}");
        }
        // Overlong and equals-less restriction lines fail closed.
        let mut text = String::from("agent.enabled=true\nAGENT.BLOCKED_APPS=");
        text.push_str(&"x".repeat(MAX_CONFIG_LINE_BYTES));
        text.push('\n');
        let (s, _) = InputSettings::from_config_text(&text);
        assert!(!s.agent.enabled, "overlong canonical agent key");
        let (s, _) =
            InputSettings::from_config_text("agent.enabled=true\nagent.blocked_apps bank\n");
        assert!(!s.agent.enabled, "equals-less restriction");
        // Exact-spelling twin denies bank, stays enabled; benign
        // unknown keys (incl. non-agent case variants and an
        // agent-prefixed unknown) warn without disabling.
        let (s, _) = InputSettings::from_config_text(
            "agent.enabled=true\nagent.pointer=allow\nagent.blocked_apps=bank\n\
             agent.banana=1\npointer.SPEED_PCT=200\nunknown.key=1\n\
             # AGENT.BLOCKED_APPS=bank\n",
        );
        assert!(s.agent.enabled);
        assert_eq!(s.agent.blocked_apps, ["bank"]);
        let mut r = AgentRequest::new(AgentAction::MovePointer);
        r.app = Some("Bank".into());
        assert_eq!(s.agent.authorize(&r).decision, Permission::Deny);
        r.app = Some("files".into());
        assert_eq!(s.agent.authorize(&r).decision, Permission::Allow);

        // 2. Plain typing/punctuation chords refused by category
        // in parse, judged/sanitized, validate and lookup;
        // plain-bindable keys still bind, modified twins bind.
        for key in [
            "Space",
            "Enter",
            "Tab",
            "Backspace",
            "Delete",
            "Minus",
            "Semicolon",
            "A",
            "1",
            "Escape",
            "Left",
            "Home",
            "Insert",
            "Comma",
            "Pipe",
            "Plus",
            "Shift+Space",
            "Shift+Minus",
            "Shift+A",
            "Shift+1",
        ] {
            let text = format!("keyboard.shortcuts=x|{key}|act|true\n");
            let (s, warnings) = InputSettings::from_config_text(&text);
            // Sole invalid entry: value ignored with a warning
            // (defaults kept); the plain binding is never kept.
            assert!(!warnings.is_empty(), "parse plain {key}");
            assert!(
                s.keyboard.shortcuts.iter().all(|sc| sc.id != "x"),
                "parse kept plain {key}"
            );
            let mut forged = InputSettings::default();
            forged.keyboard.shortcuts = vec![Shortcut {
                id: "x".into(),
                chord: KeyChord::parse(key).unwrap(),
                action: "act".into(),
                enabled: true,
            }];
            assert!(
                forged
                    .validate()
                    .iter()
                    .any(|e| e.message.contains("plain key")),
                "validate plain {key}"
            );
            assert!(
                forged.sanitized_clone().keyboard.shortcuts.is_empty(),
                "sanitized plain {key}"
            );
            assert!(
                forged
                    .keyboard
                    .find_shortcut(&KeyChord::parse(key).unwrap())
                    .is_none(),
                "lookup plain {key}"
            );
        }
        for key in [
            "F1",
            "F12",
            "F24",
            "PrintScreen",
            "Pause",
            "Menu",
            "Ctrl+Space",
            "Ctrl+Minus",
            "Super+Tab",
        ] {
            let text = format!("keyboard.shortcuts=x|{key}|act|true\n");
            let (s, warnings) = InputSettings::from_config_text(&text);
            assert_eq!(s.keyboard.shortcuts.len(), 1, "bindable {key}");
            assert!(warnings.is_empty(), "{key}: {warnings:?}");
            assert!(s.is_valid(), "{key}: {:?}", s.validate());
        }
        // Disabled plain shortcut is stored, not fired (benign).
        let (s, _) = InputSettings::from_config_text("keyboard.shortcuts=x|Space|act|false\n");
        assert_eq!(s.keyboard.shortcuts.len(), 1);
        assert!(s
            .keyboard
            .find_shortcut(&KeyChord::parse("Space").unwrap())
            .is_none());
        // Plus spelling: Ctrl+Plus is Ctrl+Shift+Equal, round-trips.
        assert_eq!(
            KeyChord::parse("Ctrl+Plus"),
            KeyChord::parse("Ctrl+Shift+Equal")
        );
        let chord = KeyChord::parse("Ctrl+Plus").unwrap();
        assert_eq!(KeyChord::parse(&chord.to_string()), Some(chord));

        // 3. Conflicts/validate bounded on a forged flood, with
        // the conflict-behind-disabled-filler and pair-cap twins.
        let mut k = KeyboardSettings::default();
        k.shortcuts = (0..200_000)
            .map(|i| Shortcut {
                id: format!("s{i}"),
                chord: KeyChord {
                    modifiers: Modifiers {
                        ctrl: true,
                        ..Default::default()
                    },
                    key: format!("Bad{i}"),
                },
                action: "act".into(),
                enabled: true,
            })
            .collect();
        assert!(k.conflicts().is_empty());
        let mut s = InputSettings::default();
        s.keyboard = k;
        assert!(s.validate().len() <= MAX_VALIDATION_ERRORS + 1);
        let mut k = KeyboardSettings::default();
        k.shortcuts = (0..1024)
            .map(|i| Shortcut {
                id: format!("d{i}"),
                chord: KeyChord::parse("Ctrl+Alt+D").unwrap(),
                action: "act".into(),
                enabled: false,
            })
            .collect();
        for id in ["x", "y"] {
            k.shortcuts.push(Shortcut {
                id: id.into(),
                chord: KeyChord::parse("Ctrl+Alt+X").unwrap(),
                action: "act".into(),
                enabled: true,
            });
        }
        assert_eq!(k.conflicts().len(), 1);
        k.shortcuts = (0..1024)
            .map(|i| Shortcut {
                id: format!("s{i}"),
                chord: KeyChord::parse("Ctrl+Alt+S").unwrap(),
                action: "act".into(),
                enabled: true,
            })
            .collect();
        assert_eq!(k.conflicts().len(), 1024);
    }
}

#[cfg(test)]
mod settings_input4_pins {
    use super::*;
    #[test]
    fn settings_input4_equals_less_canonical_bounded_sinks_benign_pins() {
        assert!(TESTING_BACKLOG_OWED.contains("owner chief/hardware"));
        // 1. Spaced/tab equals-less agent restriction, guard and
        // permission lines fail closed exactly like their equals
        // twins, however the separators are spelled.
        for line in [
            "agent . blocked_apps bank",
            "agent blocked_apps bank",
            "agent . blocked_apps",
            "agent blocked_apps",
            "agent\t.\tblocked_apps\tbank",
            "agent\tblocked_apps\tbank",
            "agent . max_actions_per_minute 1",
            "agent max_actions_per_minute 1",
            "agent typing deny",
            "agent . typing deny",
            "agent . allowed_apps bank",
            "agent blocked_chords Ctrl+A",
            "AGENT . BLOCKED_APPS bank",
            "agent . blocked - apps bank",
            "agent blocked_apps: bank",
            "agent.blocked_apps:bank",
            "agent blocked_apps bank=1",
            "agent . blocked_apps bank=1",
            "\u{ff21}gent . blocked_apps bank",
            "\u{0430}gent blocked_apps bank",
        ] {
            let text = format!("agent.enabled=true\nagent.pointer=allow\n{line}\n");
            let (s, warnings) = InputSettings::from_config_text(&text);
            assert!(!s.agent.enabled, "{line} stayed enabled");
            assert!(!warnings.is_empty(), "{line}");
            let mut r = AgentRequest::new(AgentAction::MovePointer);
            r.app = Some("bank".into());
            assert_eq!(s.agent.authorize(&r).decision, Permission::Deny, "{line}");
        }
        // Overlong spaced equals-less spelling fails closed too.
        let mut text = String::from("agent.enabled=true\nagent . blocked_apps ");
        text.push_str(&"x".repeat(MAX_CONFIG_LINE_BYTES));
        text.push('\n');
        let (s, _) = InputSettings::from_config_text(&text);
        assert!(!s.agent.enabled, "overlong spaced equals-less");
        // Exact-spelling twin denies bank, stays enabled; benign
        // unknown keys (equals-less, longer glued spellings, a
        // value naming an agent key) warn without disabling.
        let (s, _) = InputSettings::from_config_text(
            "agent.enabled=true\nagent.pointer=allow\nagent.blocked_apps=bank\n",
        );
        assert!(s.agent.enabled);
        let mut r = AgentRequest::new(AgentAction::MovePointer);
        r.app = Some("bank".into());
        assert_eq!(s.agent.authorize(&r).decision, Permission::Deny);
        for line in [
            "agent banana split",
            "agent . banana",
            "agent.blocked_apps_extra bank",
            "agent.blocked_apps_extra=bank",
            "agent.blocked_appsx bank",
            "note=agent.blocked_apps bank",
            "unknown key value",
        ] {
            let text = format!("agent.enabled=true\nagent.pointer=allow\n{line}\n");
            let (s, warnings) = InputSettings::from_config_text(&text);
            assert!(s.agent.enabled, "benign {line} disabled agent");
            assert!(!warnings.is_empty(), "benign {line}");
            let mut r = AgentRequest::new(AgentAction::MovePointer);
            r.app = Some("files".into());
            assert_eq!(s.agent.authorize(&r).decision, Permission::Allow, "{line}");
        }
        let (s, _) =
            InputSettings::from_config_text("agent.enabled=true\n# agent . blocked_apps bank\n");
        assert!(s.agent.enabled, "comment names no key");

        // 2. Bounded sinks agree on one judged prefix: the scan
        // itself is capped (disabled flood of any length costs
        // bounded work), filler inside the prefix shields
        // neither a binding nor a conflict, and entries past
        // the prefix are judged by no sink.
        let filler = |n: usize| -> Vec<Shortcut> {
            (0..n)
                .map(|i| Shortcut {
                    id: format!("d{i}"),
                    chord: KeyChord::parse("Ctrl+Alt+D").unwrap(),
                    action: "act".into(),
                    enabled: false,
                })
                .collect()
        };
        let enabled = |id: &str, chord: &str| Shortcut {
            id: id.into(),
            chord: KeyChord::parse(chord).unwrap(),
            action: "act".into(),
            enabled: true,
        };
        for n in [1024, 4096] {
            let mut k = KeyboardSettings::default();
            k.shortcuts = filler(n);
            k.shortcuts.push(enabled("x", "Ctrl+T"));
            assert_eq!(
                k.find_shortcut(&KeyChord::parse("Ctrl+T").unwrap())
                    .map(|s| s.id.as_str()),
                Some("x"),
                "find behind {n} disabled"
            );
            k.shortcuts.push(enabled("y", "Ctrl+T"));
            assert_eq!(k.conflicts().len(), 1, "conflict behind {n} disabled");
        }
        // Disabled flood: bounded scan, no conflicts, no firing,
        // validate stays within its error cap.
        let mut k = KeyboardSettings::default();
        k.shortcuts = filler(200_000);
        assert!(k.conflicts().is_empty());
        assert!(k
            .find_shortcut(&KeyChord::parse("Ctrl+Alt+D").unwrap())
            .is_none());
        let mut s = InputSettings::default();
        s.keyboard = k;
        assert!(s.validate().len() <= MAX_VALIDATION_ERRORS + 1);
        // Past the scan prefix every sink agrees: not judged.
        let mut k = KeyboardSettings::default();
        k.shortcuts = filler(MAX_SHORTCUT_SCAN);
        k.shortcuts.push(enabled("x", "Ctrl+T"));
        k.shortcuts.push(enabled("y", "Ctrl+T"));
        assert!(k.conflicts().is_empty(), "conflict past scan prefix");
        assert!(
            k.find_shortcut(&KeyChord::parse("Ctrl+T").unwrap())
                .is_none(),
            "find past scan prefix"
        );
        // Enabled considered cap likewise agrees across sinks.
        let mut k = KeyboardSettings::default();
        k.shortcuts = (0..MAX_SHORTCUT_CONSIDERED)
            .map(|i| Shortcut {
                id: format!("s{i}"),
                chord: KeyChord {
                    modifiers: Modifiers {
                        ctrl: true,
                        ..Default::default()
                    },
                    key: format!("Bad{i}"),
                },
                action: "act".into(),
                enabled: true,
            })
            .collect();
        k.shortcuts.push(enabled("x", "Ctrl+T"));
        assert!(
            k.find_shortcut(&KeyChord::parse("Ctrl+T").unwrap())
                .is_none(),
            "find past considered cap"
        );
        assert!(k.conflicts().is_empty());
        // Validate judges the same prefix: a plain binding
        // behind disabled filler inside it is reported.
        let mut s = InputSettings::default();
        s.keyboard.shortcuts = filler(2048);
        s.keyboard.shortcuts.push(enabled("x", "Space"));
        assert!(
            s.validate().iter().any(|e| e.message.contains("plain key")),
            "validate plain behind disabled filler"
        );
        // Sanitizing judges the same prefix: a valid tail behind
        // invalid filler inside it is kept, past it is not.
        let invalid = |n: usize| -> Vec<Shortcut> {
            (0..n)
                .map(|i| Shortcut {
                    id: format!("i{i}"),
                    chord: KeyChord {
                        modifiers: Modifiers {
                            ctrl: true,
                            ..Default::default()
                        },
                        key: format!("Bad{i}"),
                    },
                    action: "act".into(),
                    enabled: true,
                })
                .collect()
        };
        let mut s = InputSettings::default();
        s.keyboard.shortcuts = invalid(4096);
        s.keyboard.shortcuts.push(enabled("x", "Ctrl+T"));
        assert_eq!(s.sanitized_clone().keyboard.shortcuts.len(), 1);
        assert_eq!(s.sanitized_clone().keyboard.shortcuts[0].id, "x");
        s.keyboard.shortcuts = invalid(MAX_SHORTCUT_SCAN);
        s.keyboard.shortcuts.push(enabled("x", "Ctrl+T"));
        assert!(s.sanitized_clone().keyboard.shortcuts.is_empty());
    }
}

#[cfg(test)]
mod settings_input5_pins {
    use super::*;
    #[test]
    fn settings_input5_canonical_budget_validity_sinks_benign_pins() {
        assert!(TESTING_BACKLOG_OWED.contains("owner chief/hardware"));
        // 1. Separator-flood equals-less agent lines fail closed
        // exactly like their equals twins: the judgement budget
        // counts canonical characters only, so dropped
        // separators/combining/invisible chars of any length --
        // before the key, between its letters, or between key
        // and value -- never flip it.
        let floods: Vec<String> = [" ", ".", "\t", "\u{200b}", "\u{0301}", "-"]
            .iter()
            .map(|sep| sep.repeat(5000))
            .collect();
        for flood in &floods {
            for line in [
                format!("agent{flood}blocked_apps bank"),
                format!("agent{flood}blocked_apps=bank"),
                format!("{flood}agent blocked_apps bank"),
                format!("{flood}agent blocked_apps=bank"),
                format!("a{flood}gent blocked_apps bank"),
                format!("agent blocked{flood}apps bank"),
                format!("agent{flood}max_actions_per_minute 1"),
                format!("agent{flood}typing deny"),
                format!("agent{flood}blocked_apps"),
            ] {
                let text = format!("agent.enabled=true\nagent.pointer=allow\n{line}\n");
                let (s, warnings) = InputSettings::from_config_text(&text);
                assert!(!s.agent.enabled, "flood line stayed enabled: {line:.40}");
                assert!(!warnings.is_empty(), "flood line: {line:.40}");
                let mut r = AgentRequest::new(AgentAction::MovePointer);
                r.app = Some("bank".into());
                assert_eq!(
                    s.agent.authorize(&r).decision,
                    Permission::Deny,
                    "flood line: {line:.40}"
                );
            }
        }
        // Flood between every letter, and the overlong flood
        // spellings (line past the byte cap), equals-less and
        // equals alike.
        let spaced = "agent"
            .chars()
            .map(|c| c.to_string())
            .collect::<Vec<_>>()
            .join(&" ".repeat(1000));
        let overlong = " ".repeat(MAX_CONFIG_LINE_BYTES + 5000);
        for line in [
            format!("{spaced} blocked_apps bank"),
            format!("agent{overlong}blocked_apps bank"),
            format!("agent{overlong}blocked_apps=bank"),
            format!("agent{}blocked_apps bank", ".".repeat(70_000)),
        ] {
            let text = format!("agent.enabled=true\nagent.pointer=allow\n{line}\n");
            let (s, _) = InputSettings::from_config_text(&text);
            assert!(!s.agent.enabled, "overlong/spaced flood stayed enabled");
            let mut r = AgentRequest::new(AgentAction::MovePointer);
            r.app = Some("bank".into());
            assert_eq!(s.agent.authorize(&r).decision, Permission::Deny);
        }
        // Benign unknown-key floods only warn, never disable;
        // exact-spelling twin denies bank and stays enabled.
        for flood in &floods {
            for line in [
                format!("agent{flood}banana split"),
                format!("agent{flood}banana=1"),
                format!("banana{flood}split"),
                format!("agent{flood}blocked_apps_extra bank"),
                format!("# agent{flood}blocked_apps bank"),
            ] {
                let text = format!("agent.enabled=true\nagent.pointer=allow\n{line}\n");
                let (s, _) = InputSettings::from_config_text(&text);
                assert!(s.agent.enabled, "benign flood disabled agent: {line:.40}");
                let mut r = AgentRequest::new(AgentAction::MovePointer);
                r.app = Some("files".into());
                assert_eq!(
                    s.agent.authorize(&r).decision,
                    Permission::Allow,
                    "benign flood: {line:.40}"
                );
            }
        }
        let (s, _) = InputSettings::from_config_text(
            "agent.enabled=true\nagent.pointer=allow\nagent.blocked_apps=bank\n",
        );
        assert!(s.agent.enabled);
        let mut r = AgentRequest::new(AgentAction::MovePointer);
        r.app = Some("bank".into());
        assert_eq!(s.agent.authorize(&r).decision, Permission::Deny);

        // 2. Bounded sinks judge chord validity before any
        // clone/hash/group work and never clone an overlong id:
        // entry size, not only entry count, is bounded.
        let huge = "x".repeat(100_000);
        let ctrl = Modifiers {
            ctrl: true,
            ..Default::default()
        };
        // Invalid canonical form is one bounded sentinel:
        // distinct huge invalid keys share it (fail-closed
        // identity collapse), never equal a valid key.
        let a = KeyChord {
            modifiers: ctrl,
            key: format!("{huge}a"),
        };
        let b = KeyChord {
            modifiers: ctrl,
            key: format!("{huge}b"),
        };
        assert_eq!(a, b);
        assert_ne!(a, KeyChord::parse("Ctrl+T").unwrap());
        let mut set = std::collections::HashSet::new();
        set.insert(a.clone());
        set.insert(b.clone());
        assert_eq!(set.len(), 1);
        assert!(!a.is_reserved());
        // 1024 huge invalid enabled keys: no conflicts (invalid
        // claims no chord), validate capped, nothing fires,
        // sanitizing drops them; a valid conflict twin inside
        // the considered cap is still reported.
        let huge_shortcuts = |n: usize| -> Vec<Shortcut> {
            (0..n)
                .map(|i| Shortcut {
                    id: format!("h{i}"),
                    chord: KeyChord {
                        modifiers: ctrl,
                        key: format!("{huge}{i}"),
                    },
                    action: "act".into(),
                    enabled: true,
                })
                .collect()
        };
        let enabled = |id: &str, chord: &str| Shortcut {
            id: id.into(),
            chord: KeyChord::parse(chord).unwrap(),
            action: "act".into(),
            enabled: true,
        };
        let mut k = KeyboardSettings::default();
        k.shortcuts = huge_shortcuts(MAX_SHORTCUT_CONSIDERED);
        assert!(k.conflicts().is_empty(), "huge invalid keys conflict");
        assert!(k
            .find_shortcut(&KeyChord::parse("Ctrl+T").unwrap())
            .is_none());
        let mut s = InputSettings::default();
        s.keyboard = k.clone();
        assert!(s.validate().len() <= MAX_VALIDATION_ERRORS + 1);
        assert!(s.sanitized_clone().keyboard.shortcuts.is_empty());
        k.shortcuts = huge_shortcuts(MAX_SHORTCUT_CONSIDERED - 2);
        k.shortcuts.push(enabled("x", "Ctrl+T"));
        k.shortcuts.push(enabled("y", "Ctrl+T"));
        assert_eq!(k.conflicts().len(), 1, "valid conflict twin reported");
        assert_eq!(
            k.find_shortcut(&KeyChord::parse("Ctrl+T").unwrap())
                .map(|s| s.id.as_str()),
            Some("x")
        );
        // Huge invalid ids: duplicate judgement clones none of
        // them; distinct and repeated huge ids alike are
        // reported invalid, never duplicate, errors capped.
        // Duplicate valid and short-invalid id twins still flag.
        let mut s = InputSettings::default();
        s.keyboard.shortcuts = (0..MAX_SHORTCUT_CONSIDERED)
            .map(|i| Shortcut {
                id: format!("{huge}{i}"),
                chord: KeyChord::parse("Ctrl+T").unwrap(),
                action: "act".into(),
                enabled: false,
            })
            .collect();
        let errors = s.validate();
        assert!(errors.len() <= MAX_VALIDATION_ERRORS + 1);
        assert!(
            !errors.iter().any(|e| e.message.contains("duplicate")),
            "huge distinct ids flagged duplicate"
        );
        s.keyboard.shortcuts = vec![
            Shortcut {
                id: huge.clone(),
                chord: KeyChord::parse("Ctrl+T").unwrap(),
                action: "act".into(),
                enabled: false,
            },
            Shortcut {
                id: huge.clone(),
                chord: KeyChord::parse("Ctrl+T").unwrap(),
                action: "act".into(),
                enabled: false,
            },
        ];
        let errors = s.validate();
        assert!(errors.iter().any(|e| e.message.contains("invalid")));
        assert!(
            !errors.iter().any(|e| e.message.contains("duplicate")),
            "huge repeated id cloned into duplicate set"
        );
        for id in ["dup", "!!"] {
            s.keyboard.shortcuts = vec![enabled(id, "Ctrl+T"), enabled(id, "Ctrl+U")];
            assert!(
                s.validate()
                    .iter()
                    .any(|e| e.message.contains("duplicate shortcut id")),
                "duplicate twin {id} not flagged"
            );
        }
        // Authorize sinks refuse huge chord identity on both
        // sides without scanning it.
        let mut agent = AgentSettings::default();
        agent.enabled = true;
        agent.shortcuts = Permission::Allow;
        let mut r = AgentRequest::new(AgentAction::KeyChord);
        r.chord = Some(a.clone());
        assert_eq!(agent.authorize(&r).decision, Permission::Deny);
        agent.blocked_chords = vec![a];
        r.chord = Some(KeyChord::parse("Ctrl+T").unwrap());
        assert_eq!(agent.authorize(&r).decision, Permission::Deny);
    }
}

#[cfg(test)]
mod settings_input6_pins {
    use super::*;
    #[test]
    fn settings_input6_combining_boundary_benign_twins_pins() {
        assert!(TESTING_BACKLOG_OWED.contains("owner chief/hardware"));
        let disabled = |line: &str| {
            let text = format!("agent.enabled=true\nagent.pointer=allow\n{line}\n");
            let (s, warnings) = InputSettings::from_config_text(&text);
            assert!(!s.agent.enabled, "line stayed enabled: {line:.60}");
            assert!(!warnings.is_empty(), "line: {line:.60}");
            let mut r = AgentRequest::new(AgentAction::MovePointer);
            r.app = Some("bank".into());
            assert_eq!(
                s.agent.authorize(&r).decision,
                Permission::Deny,
                "line: {line:.60}"
            );
        };
        let enabled = |line: &str| {
            let text = format!("agent.enabled=true\nagent.pointer=allow\n{line}\n");
            let (s, _) = InputSettings::from_config_text(&text);
            assert!(s.agent.enabled, "benign line disabled agent: {line:.60}");
            let mut r = AgentRequest::new(AgentAction::MovePointer);
            r.app = Some("files".into());
            assert_eq!(
                s.agent.authorize(&r).decision,
                Permission::Allow,
                "benign line: {line:.60}"
            );
        };
        // Combining-only run after an exact agent key is a
        // boundary, not glue to the value: single mark and
        // flood, equals-less, equals, later-equals and
        // overlong spellings all fail closed, for the named
        // combining ranges and alphabetic-mark neighbours
        // from other scripts alike.
        let marks = [
            '\u{0301}',
            '\u{20d0}',
            '\u{fe20}',
            '\u{1ab0}',
            '\u{0483}',
            '\u{05b0}',
            '\u{064b}',
            '\u{093c}',
            '\u{0e31}',
            '\u{17c6}',
            '\u{2de0}',
            '\u{3099}',
            '\u{a674}',
            '\u{fb1e}',
            '\u{fe0f}',
            '\u{11300}',
            '\u{e0100}',
        ];
        for m in marks {
            for line in [
                format!("agent.blocked_apps{m}bank"),
                format!("agent.typing{m}deny"),
                format!("agent.max_actions_per_minute{m}1"),
                format!("agent.blocked_apps{m}bank=1"),
                format!("agent.blocked_apps{m}=bank"),
                format!("agent.blocked_apps{m} bank"),
                format!("agent.blocked_apps{m}"),
                format!("agent.blocked{m}apps bank"),
                format!("agent{m}blocked_apps bank"),
                format!("agent.blocked_apps{}bank", m.to_string().repeat(5000)),
                format!("agent.blocked_apps{}bank=1", m.to_string().repeat(5000)),
                format!(
                    "agent.blocked_apps{}bank",
                    m.to_string().repeat(MAX_CONFIG_LINE_BYTES)
                ),
                format!(
                    "agent.blocked_apps{}=bank",
                    m.to_string().repeat(MAX_CONFIG_LINE_BYTES)
                ),
            ] {
                disabled(&line);
            }
            // A combining run before a key separator is the
            // same boundary (input7): separator plus value
            // after the run fails closed, never a longer
            // unknown key.
            for line in [
                format!("agent.blocked_apps{m}_extra bank"),
                format!("agent.blocked_apps{m}.extra bank"),
            ] {
                disabled(&line);
            }
            // Benign longer-key twins with combining decoration
            // after the separator stay enabled: a key separator
            // glued directly to more key material is a longer
            // unknown key, not a boundary.
            for line in [
                format!("agent.blocked_apps_{m}extra bank"),
                format!("agent.blocked_apps.{m}extra bank"),
                format!("agent.banana{m}split"),
                format!("# agent.blocked_apps{m}bank"),
            ] {
                enabled(&line);
            }
        }
        // After-key/before-value position for every flood
        // class: a whitespace, invisible, combining or
        // delimiter flood between key and value fails closed
        // equals-less and later-equals alike (equals form
        // below). A key-separator flood is the glued
        // longer-key judgement instead (input8): the first
        // separator establishes it and the dropped run after
        // it never flips it, so separator count alone cannot
        // turn the longer unknown key (`_bank`) hostile.
        for sep in [
            " ", ".", "\t", "\u{200b}", "\u{0301}", "-", "/", "_", ":", ";",
        ] {
            let flood = sep.repeat(5000);
            for line in [
                format!("agent.blocked_apps{flood}bank"),
                format!("agent.blocked_apps{flood}bank=1"),
            ] {
                if matches!(sep, "." | "-" | "/" | "_") {
                    enabled(&line);
                } else {
                    disabled(&line);
                }
            }
            // Whitespace before `=` trims to the exact key and
            // applies (benign exact twin); every other flood
            // class before `=` is a non-canonical spelling and
            // fails closed.
            let line = format!("agent.blocked_apps{flood}=bank");
            if sep == " " || sep == "\t" {
                enabled(&line);
            } else {
                disabled(&line);
            }
        }
        // Benign single-separator longer-key twins stay
        // enabled, and the exact-spelling twin applies,
        // denies bank and stays enabled.
        for line in [
            "agent.blocked_apps_extra bank",
            "agent.blocked_apps_extra=bank",
            "agent.blocked_apps.extra bank",
            "agent.blocked_apps.extra=bank",
            "agent.blocked_apps-extra bank",
            "agent.blocked_apps/extra bank",
            "agent.blocked_appsx bank",
        ] {
            enabled(line);
        }
        let (s, _) = InputSettings::from_config_text(
            "agent.enabled=true\nagent.pointer=allow\nagent.blocked_apps=bank\n",
        );
        assert!(s.agent.enabled);
        let mut r = AgentRequest::new(AgentAction::MovePointer);
        r.app = Some("bank".into());
        assert_eq!(s.agent.authorize(&r).decision, Permission::Deny);
        r.app = Some("files".into());
        assert_eq!(s.agent.authorize(&r).decision, Permission::Allow);
    }
}

#[cfg(test)]
mod settings_input7_pins {
    use super::*;
    #[test]
    fn settings_input7_combining_separator_boundary_benign_twins_pins() {
        assert!(TESTING_BACKLOG_OWED.contains("owner chief/hardware"));
        let disabled = |line: &str| {
            let text = format!("agent.enabled=true\nagent.pointer=allow\n{line}\n");
            let (s, warnings) = InputSettings::from_config_text(&text);
            assert!(!s.agent.enabled, "line stayed enabled: {line:.60}");
            assert!(!warnings.is_empty(), "line: {line:.60}");
            let mut r = AgentRequest::new(AgentAction::MovePointer);
            r.app = Some("bank".into());
            assert_eq!(
                s.agent.authorize(&r).decision,
                Permission::Deny,
                "line: {line:.60}"
            );
        };
        let enabled = |line: &str| {
            let text = format!("agent.enabled=true\nagent.pointer=allow\n{line}\n");
            let (s, _) = InputSettings::from_config_text(&text);
            assert!(s.agent.enabled, "benign line disabled agent: {line:.60}");
            let mut r = AgentRequest::new(AgentAction::MovePointer);
            r.app = Some("files".into());
            assert_eq!(
                s.agent.authorize(&r).decision,
                Permission::Allow,
                "benign line: {line:.60}"
            );
        };
        // Once a combining-only run after an exact agent key
        // establishes the boundary, whatever follows it is on
        // the value side: a single key separator plus value
        // cannot flip the judgement back to a longer unknown
        // key. All four separators, single mark and flood,
        // equals-less, later-equals and overlong spellings,
        // across combining ranges and agent keys alike.
        let comb = '\u{0301}';
        for m in [comb, '\u{20d0}', '\u{fe20}', '\u{1ab0}', '\u{05b0}'] {
            for sep in ['.', '_', '-', '/'] {
                for line in [
                    format!("agent.blocked_apps{m}{sep}bank"),
                    format!("agent.blocked_apps{m}{sep}bank=1"),
                    format!("agent.blocked_apps{m}{sep}{m}bank"),
                    format!("agent.typing{m}{sep}deny"),
                    format!("agent.max_actions_per_minute{m}{sep}1"),
                    format!("agent.blocked_apps{}{sep}bank", m.to_string().repeat(5000)),
                    format!(
                        "agent.blocked_apps{}{sep}bank=1",
                        m.to_string().repeat(5000)
                    ),
                    format!(
                        "agent.blocked_apps{}{sep}bank",
                        m.to_string().repeat(MAX_CONFIG_LINE_BYTES)
                    ),
                    // Separator flood after the run is value
                    // side too, never re-glued key material.
                    format!("agent.blocked_apps{m}{}bank", sep.to_string().repeat(5000)),
                ] {
                    disabled(&line);
                }
            }
        }
        // Benign twins stay enabled: a single separator glued
        // directly to more key material with no preceding
        // combining run, the same with a combining mark after
        // the separator, unknown keys and glued spellings.
        for sep in ['.', '_', '-', '/'] {
            for line in [
                format!("agent.blocked_apps{sep}extra bank"),
                format!("agent.blocked_apps{sep}extra=bank"),
                format!("agent.blocked_apps{sep}{comb}extra bank"),
                format!(
                    "agent.blocked_apps{sep}{}extra bank",
                    comb.to_string().repeat(5000)
                ),
            ] {
                enabled(&line);
            }
        }
        for line in [
            "agent.blocked_appsx bank",
            "agent.banana split",
            "agent.banana_split bank",
        ] {
            enabled(line);
        }
        // Exact-spelling twin applies, denies bank and stays
        // enabled; the space twin of the repro fails closed.
        let (s, _) = InputSettings::from_config_text(
            "agent.enabled=true\nagent.pointer=allow\nagent.blocked_apps=bank\n",
        );
        assert!(s.agent.enabled);
        let mut r = AgentRequest::new(AgentAction::MovePointer);
        r.app = Some("bank".into());
        assert_eq!(s.agent.authorize(&r).decision, Permission::Deny);
        r.app = Some("files".into());
        assert_eq!(s.agent.authorize(&r).decision, Permission::Allow);
        disabled("agent.blocked_apps _bank");
    }
}

#[cfg(test)]
mod settings_input8_pins {
    use super::*;
    #[test]
    fn settings_input8_dropped_run_benign_hostile_pins() {
        assert!(TESTING_BACKLOG_OWED.contains("owner chief/hardware"));
        let disabled = |line: &str| {
            let text = format!("agent.enabled=true\nagent.pointer=allow\n{line}\n");
            let (s, warnings) = InputSettings::from_config_text(&text);
            assert!(!s.agent.enabled, "line stayed enabled: {line:.60}");
            assert!(!warnings.is_empty(), "line: {line:.60}");
            let mut r = AgentRequest::new(AgentAction::MovePointer);
            r.app = Some("bank".into());
            assert_eq!(
                s.agent.authorize(&r).decision,
                Permission::Deny,
                "line: {line:.60}"
            );
        };
        let enabled = |line: &str| {
            let text = format!("agent.enabled=true\nagent.pointer=allow\n{line}\n");
            let (s, _) = InputSettings::from_config_text(&text);
            assert!(s.agent.enabled, "benign line disabled agent: {line:.60}");
            let mut r = AgentRequest::new(AgentAction::MovePointer);
            r.app = Some("files".into());
            assert_eq!(
                s.agent.authorize(&r).decision,
                Permission::Allow,
                "benign line: {line:.60}"
            );
        };
        // Benign longer keys spelled with more than one
        // dropped separator stay enabled: canonical identity
        // drops every separator, so double/mixed separators
        // spell the same longer unknown key as the single
        // separator twin, equals-less and equals alike.
        for sep in ['.', '_', '-', '/'] {
            for next in ['.', '_', '-', '/'] {
                for line in [
                    format!("agent.blocked_apps{sep}{next}extra bank"),
                    format!("agent.blocked_apps{sep}{next}extra=bank"),
                    format!("agent.blocked_apps{sep}{next}{sep}extra bank"),
                ] {
                    enabled(&line);
                }
            }
        }
        // Other dropped material after the first separator is
        // dropped key material too: combining marks,
        // invisible/format characters and mixtures with
        // further separators never flip the longer-key
        // judgement, single, flood and overlong alike.
        let dropped = [
            '\u{0301}',
            '\u{20d0}',
            '\u{fe20}',
            '\u{1ab0}',
            '\u{05b0}',
            '\u{200b}',
            '\u{feff}',
            '\u{00ad}',
            '\u{2060}',
            '\u{180e}',
            '\u{034f}',
            '\u{fe0f}',
            '\u{e0020}',
            '\u{061c}',
            '\u{202a}',
            '\u{17b4}',
            '\u{2800}',
        ];
        for sep in ['.', '_', '-', '/'] {
            for d in dropped {
                for line in [
                    format!("agent.blocked_apps{sep}{d}extra bank"),
                    format!("agent.blocked_apps{sep}{d}{sep}extra bank"),
                    format!("agent.blocked_apps{sep}{sep}{d}extra=bank"),
                ] {
                    enabled(&line);
                }
            }
            for line in [
                format!(
                    "agent.blocked_apps{sep}{}extra bank",
                    sep.to_string().repeat(5000)
                ),
                format!(
                    "agent.blocked_apps{sep}{}extra bank",
                    "\u{200b}".repeat(5000)
                ),
                format!(
                    "agent.blocked_apps{sep}{}extra bank",
                    format!("{sep}\u{0301}\u{200b}").repeat(2000)
                ),
                format!(
                    "agent.blocked_apps{sep}{}extra bank",
                    sep.to_string().repeat(MAX_CONFIG_LINE_BYTES)
                ),
                // Separator count alone never turns the glued
                // longer unknown key hostile.
                format!("agent.blocked_apps{sep}{sep}bank"),
                format!("agent.blocked_apps{}bank", sep.to_string().repeat(5000)),
            ] {
                enabled(&line);
            }
        }
        // Hostile twins keep failing closed. Dropped material
        // before the first separator is the boundary, never
        // glue, combining and invisible alike.
        for d in ['\u{0301}', '\u{200b}', '\u{feff}', '\u{00ad}', '\u{2060}'] {
            for sep in ['.', '_', '-', '/'] {
                for line in [
                    format!("agent.blocked_apps{d}{sep}bank"),
                    format!("agent.blocked_apps{d}{sep}extra bank"),
                    format!("agent.blocked_apps{}{sep}bank", d.to_string().repeat(5000)),
                ] {
                    disabled(&line);
                }
            }
        }
        // Whitespace, a value delimiter or end of line after
        // the dropped run is the boundary: separator-then-
        // delimiter spellings fail closed however the run is
        // spelled, and symbols after the run are not dropped
        // key material.
        for line in [
            "agent.blocked_apps_=bank".to_string(),
            "agent.blocked_apps__=bank".to_string(),
            "agent.blocked_apps_:bank".to_string(),
            "agent.blocked_apps__;bank".to_string(),
            "agent.blocked_apps_ bank".to_string(),
            "agent.blocked_apps__ bank".to_string(),
            "agent.blocked_apps_\tbank".to_string(),
            "agent.blocked_apps_\u{00a0}extra bank".to_string(),
            "agent.blocked_apps_\u{200b}=bank".to_string(),
            "agent.blocked_apps_\u{0301}_=bank".to_string(),
            "agent.blocked_apps__".to_string(),
            "agent.blocked_apps_\u{200b}".to_string(),
            "agent.blocked_apps_\u{1f600}extra bank".to_string(),
            "agent.blocked_apps_#extra bank".to_string(),
            format!("agent.blocked_apps{}=bank", "_".repeat(5000)),
            format!("agent.blocked_apps{} bank", "_".repeat(5000)),
            format!(
                "agent.blocked_apps{}=bank",
                "_".repeat(MAX_CONFIG_LINE_BYTES)
            ),
        ] {
            disabled(&line);
        }
        // Exact-spelling twin applies, denies bank and stays
        // enabled; glued and unknown twins stay enabled.
        let (s, _) = InputSettings::from_config_text(
            "agent.enabled=true\nagent.pointer=allow\nagent.blocked_apps=bank\n",
        );
        assert!(s.agent.enabled);
        let mut r = AgentRequest::new(AgentAction::MovePointer);
        r.app = Some("bank".into());
        assert_eq!(s.agent.authorize(&r).decision, Permission::Deny);
        r.app = Some("files".into());
        assert_eq!(s.agent.authorize(&r).decision, Permission::Allow);
        for line in [
            "agent.blocked_appsx bank",
            "agent.banana split",
            "agent.blocked_apps_extra bank",
        ] {
            enabled(line);
        }
    }
}

#[cfg(test)]
mod settings_input9_pins {
    use super::*;
    #[test]
    fn settings_input9_invisible_dropped_boundary_benign_twin_pins() {
        assert!(TESTING_BACKLOG_OWED.contains("owner chief/hardware"));
        let disabled = |line: &str| {
            let text = format!("agent.enabled=true\nagent.pointer=allow\n{line}\n");
            let (s, warnings) = InputSettings::from_config_text(&text);
            assert!(!s.agent.enabled, "line stayed enabled: {line:.60}");
            assert!(!warnings.is_empty(), "line: {line:.60}");
            let mut r = AgentRequest::new(AgentAction::MovePointer);
            r.app = Some("bank".into());
            assert_eq!(
                s.agent.authorize(&r).decision,
                Permission::Deny,
                "line: {line:.60}"
            );
        };
        let enabled = |line: &str| {
            let text = format!("agent.enabled=true\nagent.pointer=allow\n{line}\n");
            let (s, _) = InputSettings::from_config_text(&text);
            assert!(s.agent.enabled, "benign line disabled agent: {line:.60}");
            let mut r = AgentRequest::new(AgentAction::MovePointer);
            r.app = Some("files".into());
            assert_eq!(
                s.agent.authorize(&r).decision,
                Permission::Allow,
                "benign line: {line:.60}"
            );
        };
        // The four alphanumeric invisible fillers are dropped
        // material wherever they sit, exactly like every other
        // invisible/combining character: never a confusable
        // wildcard position and never glued longer-key
        // material after an exact agent key.
        let fillers = ['\u{115f}', '\u{1160}', '\u{3164}', '\u{ffa0}'];
        for f in fillers {
            assert!(is_invisible_char(f), "filler U+{:04X}", f as u32);
            assert!(f.is_alphanumeric(), "filler U+{:04X}", f as u32);
            assert_eq!(canonical_key_char(f), None, "filler U+{:04X}", f as u32);
            for line in [
                format!("agent.blocked_apps{f}bank"),
                format!("agent.blocked_apps{f}=bank"),
                format!("agent.blocked_apps{f}bank=bank"),
                format!("agent.blocked_apps{f}bank=1"),
                format!("agent.blocked_apps{f} bank"),
                format!("agent.blocked_apps{f}:bank"),
                format!("agent.blocked_apps{f};bank"),
                format!("agent.blocked_apps{f}"),
                format!("agent.typing{f}deny"),
                format!("agent.typing{f}=deny"),
                format!("agent.max_actions_per_minute{f}1"),
                format!("agent.max_actions_per_minute{f}=1"),
                // Inside and before the key alike: dropped, so
                // the canonical key still names the restriction
                // and the non-canonical spelling fails closed.
                format!("a{f}gent.blocked_apps bank"),
                format!("agent{f}blocked_apps bank"),
                format!("agent.blocked{f}apps bank"),
                format!("agent.blocked{f}apps=bank"),
                format!("{f}agent.blocked_apps bank"),
                format!("{f}agent.blocked_apps=bank"),
                // Mixed dropped runs establish the same
                // boundary, in either order.
                format!("agent.blocked_apps{f}\u{0301}bank"),
                format!("agent.blocked_apps\u{0301}{f}_bank"),
                format!("agent.blocked_apps{f}\u{200b}bank"),
                format!("agent.blocked_apps\u{200b}{f}_bank"),
                format!("agent.blocked_apps{f}{f}bank"),
                // Single filler, flood and overlong spellings
                // judge alike.
                format!("agent.blocked_apps{}bank", f.to_string().repeat(5000)),
                format!("agent.blocked_apps{}_bank", f.to_string().repeat(5000)),
                format!("agent.blocked_apps{}=bank", f.to_string().repeat(5000)),
                format!(
                    "agent.blocked_apps{}_bank",
                    f.to_string().repeat(MAX_CONFIG_LINE_BYTES)
                ),
                format!(
                    "agent.blocked_apps{}bank",
                    f.to_string().repeat(MAX_CONFIG_LINE_BYTES)
                ),
            ] {
                disabled(&line);
            }
            // Whatever follows the invisible run is on the
            // value side: a key separator plus value cannot
            // re-glue it as a longer unknown key.
            for sep in ['.', '_', '-', '/'] {
                for line in [
                    format!("agent.blocked_apps{f}{sep}bank"),
                    format!("agent.blocked_apps{f}{sep}extra bank"),
                    format!("agent.blocked_apps{f}{sep}bank=1"),
                    format!("agent.typing{f}{sep}deny"),
                    format!("agent.max_actions_per_minute{f}{sep}1"),
                ] {
                    disabled(&line);
                }
                // Benign twin: the same filler after a first
                // separator is dropped key material in the
                // longer unknown key and stays enabled, single,
                // mixed, flood and equals forms alike. Which
                // side of the separator it sits on never flips
                // the judgement by itself.
                for line in [
                    format!("agent.blocked_apps{sep}{f}extra bank"),
                    format!("agent.blocked_apps{sep}{f}extra=bank"),
                    format!("agent.blocked_apps{sep}{f}{sep}extra bank"),
                    format!("agent.blocked_apps{sep}\u{0301}{f}extra bank"),
                    format!(
                        "agent.blocked_apps{sep}{}extra bank",
                        f.to_string().repeat(5000)
                    ),
                ] {
                    enabled(&line);
                }
            }
            // Separator plus filler with no alphanumeric key
            // material after the dropped run is still the
            // boundary and fails closed.
            for line in [
                format!("agent.blocked_apps_{f}=bank"),
                format!("agent.blocked_apps_{f} bank"),
                format!("agent.blocked_apps_{f}"),
            ] {
                disabled(&line);
            }
            for line in [
                format!("agent.banana{f}split"),
                format!("agent.banana{f}=split"),
                format!("# agent.blocked_apps{f}bank"),
                format!("agent.blocked_appsx{f} bank"),
                format!(
                    "agent.blocked_apps_{}extra bank",
                    f.to_string().repeat(MAX_CONFIG_LINE_BYTES)
                ),
            ] {
                enabled(&line);
            }
        }
        // The non-alphanumeric invisible/combining twins judge
        // exactly the same in the hostile positions.
        for d in ['\u{2800}', '\u{200b}', '\u{0301}'] {
            for line in [
                format!("agent.blocked_apps{d}bank"),
                format!("agent.blocked_apps{d}_bank"),
                format!("agent.blocked_apps{d}=bank"),
                format!("agent.blocked_apps{d}bank=bank"),
            ] {
                disabled(&line);
            }
            enabled(&format!("agent.blocked_apps_{d}extra bank"));
        }
        // Exact-spelling twin applies, denies bank and stays
        // enabled; glued and unknown twins stay enabled.
        let (s, _) = InputSettings::from_config_text(
            "agent.enabled=true\nagent.pointer=allow\nagent.blocked_apps=bank\n",
        );
        assert!(s.agent.enabled);
        let mut r = AgentRequest::new(AgentAction::MovePointer);
        r.app = Some("bank".into());
        assert_eq!(s.agent.authorize(&r).decision, Permission::Deny);
        r.app = Some("files".into());
        assert_eq!(s.agent.authorize(&r).decision, Permission::Allow);
        for line in [
            "agent.blocked_appsx bank",
            "agent.banana split",
            "agent.blocked_apps_extra bank",
        ] {
            enabled(line);
        }
    }
}
