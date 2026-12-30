//! Density/scale settings for suite apps: the shared
//! `ui::UiScaleSettings` model plus loading it from the shared
//! Crabby settings file, so every suite app honours the same
//! Density / UI scale / Text size the user picked in Explorer
//! or Shell Settings (one file, `CRABBY_SETTINGS_FILE` or
//! `~/.config/crabby/settings.toml`).
//!
//! Keys (written by both Explorer and Shell Settings):
//! `appearance.density`, `appearance.ui_scale_pct`,
//! `appearance.text_scale_pct`; legacy shell keys
//! `display.scale_pct` / `accessibility.text_scale_pct` are
//! honoured as fallbacks. QA env overrides:
//! `CRABBY_UI_DENSITY=compact|comfortable|spacious`,
//! `CRABBY_UI_SCALE=<pct>`, `CRABBY_TEXT_SCALE=<pct>`.

use foundation::Config;
use ui::{Density, UiScaleSettings};

pub use ui::density::{
    DensityMetrics, BASE_FONT_SIZE, TEXT_SCALE_MAX, TEXT_SCALE_MIN, TEXT_SCALE_STEP, UI_SCALE_MAX,
    UI_SCALE_MIN, UI_SCALE_STEP,
};

/// Canonical decimal percent for QA env overrides: no sign,
/// no leading zeros, no padding/format characters.
fn parse_env_pct(v: &str) -> Option<i64> {
    // Percent values are at most 4 digits before clamping;
    // refuse longer input in O(1) instead of scanning it.
    if v.len() > 4
        || v.is_empty()
        || !v.bytes().all(|b| b.is_ascii_digit())
        || (v.len() > 1 && v.starts_with('0'))
    {
        return None;
    }
    v.parse().ok()
}

/// Parse settings from config text (pure; unit-tested).
pub fn from_config(cfg: &Config) -> UiScaleSettings {
    // A present-but-malformed primary key blocks the legacy
    // fallback (proof156): it is the current setting gone
    // wrong (defaults), not an absent key a stale legacy value
    // may resurrect over.
    // Length-bound before Density::from_id, which trims +
    // lowercases a copy of the whole value.
    let density_id = |v: Option<&str>| {
        v.filter(|v| v.len() <= 32)
            .and_then(Density::from_id)
            .unwrap_or_default()
    };
    let density = if cfg.contains("appearance.density") {
        density_id(cfg.get_string("appearance.density"))
    } else {
        density_id(cfg.get_string("personalization.density"))
    };
    let ui = if cfg.contains("appearance.ui_scale_pct") {
        cfg.get_int("appearance.ui_scale_pct").unwrap_or(100)
    } else {
        cfg.get_int("display.scale_pct").unwrap_or(100)
    };
    let text = if cfg.contains("appearance.text_scale_pct") {
        cfg.get_int("appearance.text_scale_pct").unwrap_or(100)
    } else {
        cfg.get_int("accessibility.text_scale_pct").unwrap_or(100)
    };
    UiScaleSettings::new(density, ui, text)
}

/// Byte cap for shared-settings config text, matching
/// the capped file read: the `*_from_config_str` entry
/// points must not parse (and allocate for) unbounded
/// text a direct caller hands them. Oversized text is
/// ignored whole, never parsed partially.
pub(crate) const MAX_CONFIG_BYTES: usize = 256 * 1024;

pub fn from_config_str(text: &str) -> UiScaleSettings {
    if text.len() > MAX_CONFIG_BYTES {
        return UiScaleSettings::default();
    }
    Config::parse(text)
        .map(|c| from_config(&c))
        .unwrap_or_default()
}

fn clean_absolute_path(p: &str) -> Option<std::path::PathBuf> {
    // Length first: PathBuf::from copied the whole env
    // string before the cap was checked.
    if p.len() > 4096 || p.is_empty() {
        return None;
    }
    // Absolute, clean paths only: a relative path makes every
    // suite app read whatever settings.toml the cwd happens
    // to contain. Doubled separators of either kind are
    // UNC/network forms (\\evil\\share, mixed /\\) whose
    // open can block on the network; `:` outside a drive
    // prefix is an ADS/device alias, as are trailing
    // dot/space segments and DOS device names.
    let bytes = p.as_bytes();
    let drive_prefix = bytes.len() >= 2 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic();
    let device = |seg: &str| {
        let stem = seg.split('.').next().unwrap_or(seg);
        stem.len() <= 4
            && (stem.eq_ignore_ascii_case("con")
                || stem.eq_ignore_ascii_case("prn")
                || stem.eq_ignore_ascii_case("aux")
                || stem.eq_ignore_ascii_case("nul")
                || (stem.len() == 4
                    // Byte-wise: a 4-byte stem need not be
                    // ASCII (`éé`), so &stem[..3] can split a
                    // char and panic on a legitimate path.
                    && (stem.as_bytes()[..3].eq_ignore_ascii_case(b"com")
                        || stem.as_bytes()[..3].eq_ignore_ascii_case(b"lpt"))
                    && stem.as_bytes()[3].is_ascii_digit()))
    };
    let bad_segment = p.split(['/', '\\']).any(|seg| {
        seg == "." || seg == ".." || seg.ends_with('.') || seg.ends_with(' ') || device(seg)
    });
    if p != "/"
        && !p.ends_with('/')
        && !p.ends_with('\\')
        && !p.contains("//")
        && !p.contains("\\\\")
        && !p.contains("/\\")
        && !p.contains("\\/")
        && !p.chars().any(crate::chrome::is_spoof_char)
        && !bad_segment
        && !p
            .char_indices()
            .any(|(i, c)| c == ':' && !(drive_prefix && i == 1))
    {
        let path = std::path::PathBuf::from(p);
        path.is_absolute().then_some(path)
    } else {
        None
    }
}

/// Shared settings file path (same rule as shell Settings).
pub fn shared_settings_path() -> std::path::PathBuf {
    if let Ok(p) = std::env::var("CRABBY_SETTINGS_FILE") {
        if let Some(path) = clean_absolute_path(&p) {
            return path;
        }
    }
    // HOME gets the same rule as the override (proof61): a
    // relative/empty/bidi HOME used to produce a cwd-dependent
    // path. The fail-closed fallback is an absolute path that
    // does not exist in practice, so apps use defaults.
    if let Ok(home) = std::env::var("HOME") {
        if let Some(home) = clean_absolute_path(&home) {
            return home.join(".config/crabby/settings.toml");
        }
    }
    if cfg!(windows) {
        std::path::PathBuf::from("C:\\.config\\crabby\\settings.toml")
    } else {
        std::path::PathBuf::from("/.config/crabby/settings.toml")
    }
}

/// Read the shared settings file, capped: an oversized or
/// non-terminating planted file (symlink to /dev/zero) must
/// not hang/OOM every suite app at startup, and an oversized
/// file is ignored whole rather than parsed partially.
/// Missing/unreadable/non-UTF-8 -> empty (defaults).
pub(crate) fn read_shared_settings_text() -> String {
    use std::io::Read;
    const MAX_SETTINGS_BYTES: u64 = MAX_CONFIG_BYTES as u64;
    let path = shared_settings_path();
    // Regular files only: File::open on a planted FIFO
    // blocks before the capped read ever runs, and a device
    // symlink (/dev/zero) is not a settings file.
    match std::fs::metadata(&path) {
        Ok(md) if md.is_file() => {}
        _ => return String::new(),
    }
    let Ok(file) = std::fs::File::open(&path) else {
        return String::new();
    };
    let mut buf = Vec::new();
    if file
        .take(MAX_SETTINGS_BYTES + 1)
        .read_to_end(&mut buf)
        .is_err()
        || buf.len() as u64 > MAX_SETTINGS_BYTES
    {
        return String::new();
    }
    String::from_utf8(buf).unwrap_or_default()
}

/// Load the user's density/scale/text settings, with QA env
/// overrides applied last. Missing/corrupt file -> defaults.
pub fn load_shared() -> UiScaleSettings {
    let mut s = from_config_str(&read_shared_settings_text());
    if let Ok(v) = std::env::var("CRABBY_UI_DENSITY") {
        if let Some(d) = (v.len() <= 32).then(|| Density::from_id(&v)).flatten() {
            s.density = d;
        }
    }
    if let Ok(v) = std::env::var("CRABBY_UI_SCALE") {
        if let Some(pct) = parse_env_pct(&v) {
            s = s.with_ui_scale_pct(pct);
        }
    }
    if let Ok(v) = std::env::var("CRABBY_TEXT_SCALE") {
        if let Some(pct) = parse_env_pct(&v) {
            s = s.with_text_scale_pct(pct);
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_keys_and_legacy_fallbacks_parse() {
        let s = from_config_str(
            "[appearance]\ndensity = \"spacious\"\nui_scale_pct = 125\ntext_scale_pct = 150\n",
        );
        assert_eq!(s.density, Density::Spacious);
        assert_eq!((s.ui_scale_pct, s.text_scale_pct), (125, 150));
        // Legacy shell-only file still drives suite apps.
        let s =
            from_config_str("[display]\nscale_pct = 150\n[accessibility]\ntext_scale_pct = 115\n");
        assert_eq!((s.ui_scale_pct, s.text_scale_pct), (150, 115));
        // Corrupt / out-of-range never breaks layout.
        let s = from_config_str("[appearance]\ndensity = \"huge\"\nui_scale_pct = 9999\n");
        assert_eq!(s.density, Density::Comfortable);
        assert_eq!(s.ui_scale_pct, 200);
        assert_eq!(from_config_str("not toml {{{"), UiScaleSettings::default());
    }
}

// ---------- UiDensity: the full slider set (shell Settings) ----------
//
// Superset of `UiScaleSettings`: in addition to UI scale + text
// size, the shell exposes padding, icon, corner-radius, taskbar
// and sidebar sliders. Suite chrome reads the process-global
// current value (`set_current` on settings change / startup), so
// shared buttons/chips/tabs/title bars rescale live without every
// call site threading settings through. Defaults are the
// increased-padding Comfortable geometry (16px button side
// padding, 36px controls/tabs, 24px chips, 56px title bar).

use std::sync::RwLock;

/// User density/scale sliders (`density.*` tokens, percent):
/// `ui_scale_pct` = `density.ui-scale`, `text_scale_pct` =
/// `density.text-scale`, `padding_pct` = `density.padding`,
/// `icon_scale_pct` = `density.icon-scale`, `radius_pct` =
/// `density.radius`, `taskbar_pct` = `density.taskbar`,
/// `sidebar_pct` = `density.sidebar`. Fields are raw slider
/// positions; always read through `clamped()`/the accessors.
/// (Settings-file keys keep their `appearance.*_pct` spelling;
/// see module docs.)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UiDensity {
    pub ui_scale_pct: u16,
    pub text_scale_pct: u16,
    pub padding_pct: u16,
    pub icon_scale_pct: u16,
    pub radius_pct: u16,
    pub taskbar_pct: u16,
    pub sidebar_pct: u16,
}

impl Default for UiDensity {
    fn default() -> Self {
        Self {
            ui_scale_pct: 100,
            text_scale_pct: 100,
            padding_pct: 100,
            icon_scale_pct: 100,
            radius_pct: 100,
            taskbar_pct: 100,
            sidebar_pct: 100,
        }
    }
}

impl UiDensity {
    pub fn clamped(self) -> Self {
        let snap =
            |v: u16, lo: u16, hi: u16, step: u16| ui::density::snap_pct(v as i64, lo, hi, step);
        Self {
            ui_scale_pct: snap(self.ui_scale_pct, 75, 200, 5),
            text_scale_pct: snap(self.text_scale_pct, 80, 225, 5),
            padding_pct: snap(self.padding_pct, 60, 160, 5),
            icon_scale_pct: snap(self.icon_scale_pct, 75, 200, 5),
            radius_pct: snap(self.radius_pct, 0, 200, 10),
            taskbar_pct: snap(self.taskbar_pct, 75, 150, 5),
            sidebar_pct: snap(self.sidebar_pct, 75, 150, 5),
        }
    }
    pub fn ui(self) -> f32 {
        // Accessors read the clamped slider values, never the
        // raw public fields (hand-edited/hostile values).
        self.clamped().ui_scale_pct as f32 / 100.0
    }
    /// Text multiplier: display/UI scale and text slider compose.
    pub fn text(self) -> f32 {
        let d = self.clamped();
        d.ui_scale_pct as f32 / 100.0 * d.text_scale_pct as f32 / 100.0
    }
    pub fn preset(name: &str) -> Option<Self> {
        let d = Self::default();
        Some(match name {
            "compact" => Self {
                ui_scale_pct: 90,
                padding_pct: 75,
                icon_scale_pct: 90,
                radius_pct: 90,
                taskbar_pct: 90,
                sidebar_pct: 90,
                ..d
            },
            "default" | "comfortable" => d,
            "spacious" => Self {
                text_scale_pct: 110,
                padding_pct: 125,
                icon_scale_pct: 110,
                radius_pct: 110,
                taskbar_pct: 110,
                sidebar_pct: 110,
                ..d
            },
            "large" => Self {
                ui_scale_pct: 125,
                text_scale_pct: 125,
                padding_pct: 125,
                icon_scale_pct: 125,
                taskbar_pct: 125,
                sidebar_pct: 110,
                ..d
            },
            _ => return None,
        })
    }
    pub fn preset_name(self) -> &'static str {
        for name in ["compact", "default", "spacious", "large"] {
            if Self::preset(name) == Some(self.clamped()) {
                return name;
            }
        }
        "custom"
    }
    /// The Explorer density preset this corresponds to.
    pub fn density_preset(self) -> Density {
        match self.preset_name() {
            "compact" => Density::Compact,
            "spacious" | "large" => Density::Spacious,
            _ if self.clamped().padding_pct <= 80 => Density::Compact,
            _ if self.clamped().padding_pct >= 120 => Density::Spacious,
            _ => Density::Comfortable,
        }
    }
    pub fn to_scale_settings(self) -> UiScaleSettings {
        let d = self.clamped();
        UiScaleSettings::new(
            self.density_preset(),
            d.ui_scale_pct as i64,
            d.text_scale_pct as i64,
        )
    }
    pub fn metrics(self) -> Metrics {
        Metrics::from_density(self.clamped())
    }
}

/// Derived geometry tokens for suite chrome (logical px),
/// computed from [`UiDensity`] by [`Metrics::from_density`];
/// this struct is the single owner the `chrome::space` /
/// `chrome::radius` accessors read. Token mapping:
/// `space_xs`/`space_sm`/`space_md`/`space_lg`/`space_xl` =
/// `space.xs`/`space.sm`/`space.md`/`space.lg`/`space.xl`;
/// `radius_sm`/`radius_md`/`radius_lg`/`radius_xl` =
/// `radius.sm`/`radius.md`/`radius.lg`/`radius.xl`
/// (`pill_radius()` = `radius.pill`); the remaining fields are
/// `density.*` component geometry (`button_pad_x/y`,
/// `control_h`, `chip_h`, `tab_h`, `row_h`, `settings_row_h`,
/// `card_gap`, `title_h`, `status_h`, `taskbar_h`, `sidebar_w`,
/// `card_pad`, `icon`, `icon_lg`, `icon_tile`). At default
/// (100%) density the `space_*`/`radius_*` values equal the
/// nominal `os::RADIUS_*` steps; under any slider they scale
/// and the nominal constants do not.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Metrics {
    pub button_pad_x: f32,
    pub button_pad_y: f32,
    pub control_h: f32,
    pub chip_h: f32,
    pub tab_h: f32,
    pub row_h: f32,
    pub settings_row_h: f32,
    pub card_gap: f32,
    pub title_h: f32,
    pub status_h: f32,
    pub taskbar_h: f32,
    pub sidebar_w: f32,
    pub card_pad: f32,
    pub space_xs: f32,
    pub space_sm: f32,
    pub space_md: f32,
    pub space_lg: f32,
    pub space_xl: f32,
    pub radius_sm: f32,
    pub radius_md: f32,
    pub radius_lg: f32,
    pub radius_xl: f32,
    pub icon: f32,
    pub icon_lg: f32,
    pub icon_tile: f32,
}

impl Metrics {
    /// Fully-rounded chip/pill radius (half the chip height).
    pub fn pill_radius(&self) -> f32 {
        // Forged Metrics (pub fields): never mint a
        // NaN/inf/negative radius.
        if self.chip_h.is_finite() && self.chip_h > 0.0 {
            (self.chip_h / 2.0).min(100_000.0)
        } else {
            0.0
        }
    }
    pub fn from_density(d: UiDensity) -> Self {
        // Clamp here too, not only in UiDensity::metrics: this
        // is public and raw fields produced 655x geometry.
        let d = d.clamped();
        let ui = d.ui();
        let pad = ui * d.padding_pct as f32 / 100.0;
        let icon = ui * d.icon_scale_pct as f32 / 100.0;
        let rad = ui * d.radius_pct as f32 / 100.0;
        let font = 14.0 * d.text();
        Self {
            button_pad_x: 16.0 * pad,
            button_pad_y: 8.0 * pad,
            control_h: (36.0 * ui).max(font * 1.9),
            chip_h: (26.0 * ui).max(font * 1.7),
            tab_h: (38.0 * ui).max(font * 1.9),
            row_h: (40.0 * ui).max(font * 1.9),
            settings_row_h: (64.0 * ui).max(font * 3.2),
            card_gap: 10.0 * pad,
            title_h: (48.0 * ui).max(font * 2.4),
            status_h: (28.0 * ui).max(font * 1.8),
            taskbar_h: 56.0 * ui * d.taskbar_pct as f32 / 100.0,
            sidebar_w: 232.0 * ui * d.sidebar_pct as f32 / 100.0,
            card_pad: 18.0 * pad,
            space_xs: 4.0 * pad,
            space_sm: 8.0 * pad,
            space_md: 12.0 * pad,
            space_lg: 16.0 * pad,
            space_xl: 24.0 * pad,
            // WinUI corner scale: controls 4-6, cards 8,
            // dialogs 12. The old 6/10/14/18 read as bubbly
            // web cards, not an OS.
            radius_sm: 4.0 * rad,
            radius_md: 6.0 * rad,
            radius_lg: 8.0 * rad,
            radius_xl: 12.0 * rad,
            icon: 20.0 * icon,
            icon_lg: 28.0 * icon,
            icon_tile: 44.0 * icon,
        }
    }
}

fn global() -> &'static RwLock<UiDensity> {
    static CURRENT: RwLock<UiDensity> = RwLock::new(UiDensity {
        ui_scale_pct: 100,
        text_scale_pct: 100,
        padding_pct: 100,
        icon_scale_pct: 100,
        radius_pct: 100,
        taskbar_pct: 100,
        sidebar_pct: 100,
    });
    &CURRENT
}

/// Process-global current density (suite chrome reads this).
/// First read lazily loads the shared settings file, so every
/// suite app honours the sliders without startup wiring.
static LOADED: std::sync::Once = std::sync::Once::new();
pub fn current() -> UiDensity {
    LOADED.call_once(|| {
        load_and_publish();
    });
    *global().read().unwrap_or_else(|e| e.into_inner())
}
/// Serializes tests that mutate the process-global density:
/// parallel test threads otherwise reset each other's preset
/// mid-assertion (the Nix flake build caught exactly that in
/// the chrome chip-width test).
#[cfg(test)]
pub(crate) static TEST_DENSITY_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

pub fn set_current(d: UiDensity) {
    // Explicit set wins over the lazy file load.
    LOADED.call_once(|| {});
    if let Ok(mut g) = global().write() {
        *g = d.clamped();
    }
}
pub fn metrics() -> Metrics {
    current().metrics()
}

/// `radius.*` token-plus-offset helper: resolve a nominal
/// corner radius to a density-scaled token, preserving its
/// offset from the band base. App corner radii sit above the
/// shared WinUI scale (sm/md/lg/xl = 4/6/8/12 at 100%
/// density), so a nominal radius resolves as the nearest
/// shared token at or below it plus its offset, with the
/// offset scaled by the same factor as the token.
/// Pixel-identical at default density; honours the
/// radius/UI-scale sliders instead of freezing literals.
/// Square (0) and sub-4 detail radii stay literal at call
/// sites — they are geometry, not corner tokens.
pub fn radius_token(nominal: f32) -> f32 {
    radius_token_with(metrics(), nominal)
}

/// [`radius_token`] against explicit [`Metrics`] (see its
/// docs for the band/offset semantics).
pub fn radius_token_with(m: Metrics, nominal: f32) -> f32 {
    if !nominal.is_finite() || nominal <= 0.0 {
        return 0.0;
    }
    let (token, base) = if nominal >= 12.0 {
        (m.radius_xl, 12.0)
    } else if nominal >= 8.0 {
        (m.radius_lg, 8.0)
    } else if nominal >= 6.0 {
        (m.radius_md, 6.0)
    } else {
        (m.radius_sm, 4.0)
    };
    // Forged Metrics (pub fields): fail closed on a
    // non-finite/negative/astronomical radius token.
    if !token.is_finite() || !(0.0..=100_000.0).contains(&token) {
        return 0.0;
    }
    let resolved = token + (nominal - base) * (token / base);
    // Finite-but-astronomical nominals resolved to
    // astronomical geometry; cap like the Hits registry.
    if resolved.is_finite() && (0.0..=1_000_000.0).contains(&resolved) {
        resolved
    } else {
        0.0
    }
}

/// Slider seed from `appearance.density_preset`, else the
/// Explorer `appearance.density` preset.
fn preset_seed(cfg: &Config, density: Density) -> UiDensity {
    cfg.get_string("appearance.density_preset")
        .filter(|v| v.len() <= 32)
        .and_then(UiDensity::preset)
        .unwrap_or_else(|| match density {
            Density::Compact => UiDensity::preset("compact").unwrap_or_default(),
            Density::Spacious => UiDensity::preset("spacious").unwrap_or_default(),
            Density::Comfortable => UiDensity::default(),
        })
}

/// Load the full slider set from the shared settings file and
/// publish it as current. Call once at suite-app startup.
pub fn load_and_publish() -> UiDensity {
    let text = read_shared_settings_text();
    let cfg = Config::parse(&text).unwrap_or_default();
    // Clamp before the cast: `65686 as u16` wraps to 150 and
    // `-65436 as u16` to 100, silently aliasing hostile config
    // values into plausible slider positions. clamped() then
    // snaps the clamped value to each slider's real range.
    let get = |k: &str, fallback: u16| {
        cfg.get_int(k)
            .map(|v| v.clamp(0, 1000) as u16)
            .unwrap_or(fallback)
    };
    // One snapshot: ui/text/density come from the same cfg
    // as the sliders (load_shared re-read the file, so a
    // swapped file mixed generations), with the same env
    // overrides load_shared applies.
    let mut base = from_config(&cfg);
    if let Ok(v) = std::env::var("CRABBY_UI_DENSITY") {
        if let Some(d) = (v.len() <= 32).then(|| Density::from_id(&v)).flatten() {
            base.density = d;
        }
    }
    if let Ok(v) = std::env::var("CRABBY_UI_SCALE") {
        if let Some(pct) = parse_env_pct(&v) {
            base = base.with_ui_scale_pct(pct);
        }
    }
    if let Ok(v) = std::env::var("CRABBY_TEXT_SCALE") {
        if let Some(pct) = parse_env_pct(&v) {
            base = base.with_text_scale_pct(pct);
        }
    }
    // Seed absent sliders from the density preset: Explorer
    // writes appearance.density (+ density_preset) without
    // slider keys, and those apps used to get 100/comfortable
    // chrome regardless. Present slider keys win.
    let seed = preset_seed(&cfg, base.density);
    let mut d = UiDensity {
        ui_scale_pct: base.ui_scale_pct,
        text_scale_pct: base.text_scale_pct,
        padding_pct: get("appearance.padding_pct", seed.padding_pct),
        icon_scale_pct: get("appearance.icon_scale_pct", seed.icon_scale_pct),
        radius_pct: get("appearance.radius_pct", seed.radius_pct),
        taskbar_pct: get("appearance.taskbar_pct", seed.taskbar_pct),
        sidebar_pct: get("appearance.sidebar_pct", seed.sidebar_pct),
    }
    .clamped();
    if let Ok(v) = std::env::var("CRABBY_UI_PADDING") {
        if let Some(pct) = parse_env_pct(&v) {
            d.padding_pct = pct.clamp(0, 1000) as u16;
            d = d.clamped();
        }
    }
    if let Ok(mut g) = global().write() {
        *g = d;
    }
    d
}

#[cfg(test)]
mod density_tests {
    use super::*;

    #[test]
    fn proof2211_clean_path_unc_and_aliases() {
        assert_eq!(clean_absolute_path(r"\\evil\share\settings.toml"), None);
        assert_eq!(clean_absolute_path("/home/u/settings.toml."), None);
        assert_eq!(clean_absolute_path("/home/u/settings.toml:x"), None);
        assert_eq!(clean_absolute_path("/home/u/NUL"), None);
        // Device names stay refused with an extension.
        assert_eq!(clean_absolute_path("/home/u/NUL.txt"), None);
        assert_eq!(clean_absolute_path("/home/u/COM1.txt"), None);
        assert_eq!(clean_absolute_path("/home/u/lpt9.toml"), None);
        // Multibyte 4-byte stems are legitimate path
        // segments, not device names, and must not panic
        // on a non-char-boundary slice.
        assert!(clean_absolute_path("/home/éé/settings.toml").is_some());
        assert!(clean_absolute_path("/home/éab/settings.toml").is_some());
        assert!(clean_absolute_path("/home/abé/settings.toml").is_some());
        assert!(clean_absolute_path("/home/u/éé.txt").is_some());
        assert!(clean_absolute_path("/home/u/.config/crabby/settings.toml").is_some());
        assert_eq!(clean_absolute_path(&"/".repeat(5000)), None);
        // Forged metrics pill radius fails closed.
        let mut m = UiDensity::default().metrics();
        m.chip_h = f32::NAN;
        assert_eq!(m.pill_radius(), 0.0);
        m.chip_h = -10.0;
        assert_eq!(m.pill_radius(), 0.0);
        // Explorer density-only file seeds compact sliders.
        let cfg = Config::parse("[appearance]\ndensity = \"compact\"\n").unwrap();
        let seed = preset_seed(&cfg, from_config(&cfg).density);
        assert_eq!(seed.padding_pct, 75);
        assert_eq!(seed.density_preset(), Density::Compact);
        let cfg = Config::parse("[appearance]\ndensity_preset = \"large\"\n").unwrap();
        assert_eq!(preset_seed(&cfg, Density::Comfortable).padding_pct, 125);
    }

    #[test]
    fn presets_clamp_and_metrics() {
        let _guard = TEST_DENSITY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(UiDensity::default().preset_name(), "default");
        assert_eq!(
            UiDensity::preset("compact").unwrap().preset_name(),
            "compact"
        );
        assert_eq!(UiDensity::preset("custom"), None);
        let mut d = UiDensity::default();
        d.padding_pct = 130;
        assert_eq!(d.preset_name(), "custom");
        assert_eq!(d.density_preset(), Density::Spacious);
        let m = UiDensity::default().metrics();
        assert_eq!(
            (m.button_pad_x, m.control_h, m.chip_h, m.title_h),
            (16.0, 36.0, 26.0, 48.0)
        );
        let big = UiDensity::preset("large").unwrap().metrics();
        assert!(big.button_pad_x > m.button_pad_x && big.row_h > m.row_h);
        // Radius slider can square corners; text slider grows rows.
        let sq = UiDensity {
            radius_pct: 0,
            ..Default::default()
        }
        .metrics();
        assert_eq!(sq.radius_md, 0.0);
        let tx = UiDensity {
            text_scale_pct: 225,
            ..Default::default()
        }
        .metrics();
        assert!(tx.row_h >= 14.0 * 2.25 * 1.9);
        // (Global current is process-wide; parallel tests may
        // also set it, so only smoke the setter here.)
        set_current(UiDensity::default());
    }

    #[test]
    fn radius_token_offset_preserves_nominal_and_scales() {
        let at = |radius_pct: u16| {
            UiDensity {
                radius_pct,
                ..Default::default()
            }
            .metrics()
        };
        // Default density: pixel-identical to the literals
        // (ported from the identical per-app copies).
        for nominal in [4.0, 8.0, 10.0, 12.0, 16.0, 18.0, 22.0, 26.0] {
            assert_eq!(radius_token_with(at(100), nominal), nominal);
        }
        // Radius slider scales token and offset together.
        assert_eq!(radius_token_with(at(200), 16.0), 32.0);
        assert_eq!(radius_token_with(at(50), 16.0), 8.0);
        assert_eq!(radius_token_with(at(0), 16.0), 0.0);
        assert_eq!(radius_token_with(at(100), f32::NAN), 0.0);
        // Band boundaries and just below each band resolve
        // through the lower band with the offset preserved.
        for nominal in [3.5, 4.0, 5.5, 6.0, 7.5, 8.0, 11.5, 12.0] {
            assert_eq!(radius_token_with(at(100), nominal), nominal);
            assert_eq!(radius_token_with(at(200), nominal), nominal * 2.0);
            assert_eq!(radius_token_with(at(50), nominal), nominal / 2.0);
        }
        // Sub-4 nominals take the sm band with a negative
        // offset, exactly as the per-app copies did (call
        // sites still keep such detail radii literal).
        for nominal in [1.0, 2.0] {
            assert_eq!(radius_token_with(at(100), nominal), nominal);
            assert_eq!(radius_token_with(at(200), nominal), nominal * 2.0);
            assert_eq!(radius_token_with(at(50), nominal), nominal / 2.0);
            assert_eq!(radius_token_with(at(0), nominal), 0.0);
        }
        // Non-finite / zero / negative are square.
        for nominal in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY, 0.0, -4.0] {
            assert_eq!(radius_token_with(at(100), nominal), 0.0);
        }
        // The current-metrics wrapper reads the global density.
        let _guard = TEST_DENSITY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        set_current(UiDensity::default());
        assert_eq!(radius_token(16.0), 16.0);
        set_current(UiDensity {
            radius_pct: 200,
            ..Default::default()
        });
        assert_eq!(radius_token(16.0), 32.0);
        set_current(UiDensity::default());
    }

    #[test]
    fn proof42_config_cast_and_relative_settings_path() {
        let _guard = TEST_DENSITY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // padding 65686 = 65536+150 must clamp to the 160 ceiling,
        // not wrap through `as u16` to 150; radius -65436 wraps
        // to 100 today, must clamp to the 0 floor.
        let dir = std::env::temp_dir().join(format!("crabby-proof42-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("settings.toml");
        std::fs::write(
            &file,
            "[appearance]\npadding_pct = 65686\nradius_pct = -65436\n",
        )
        .unwrap();
        let old_file = std::env::var_os("CRABBY_SETTINGS_FILE");
        let old_home = std::env::var_os("HOME");
        std::env::set_var("CRABBY_SETTINGS_FILE", &file);
        for k in [
            "CRABBY_UI_DENSITY",
            "CRABBY_UI_SCALE",
            "CRABBY_TEXT_SCALE",
            "CRABBY_UI_PADDING",
        ] {
            std::env::remove_var(k);
        }
        let d = load_and_publish();
        assert_eq!(d.padding_pct, 160, "padding wrap");
        assert_eq!(d.radius_pct, 0, "radius wrap");
        // A relative settings path is cwd-dependent: refuse it and
        // fall back to the HOME-derived absolute path.
        std::env::set_var("CRABBY_SETTINGS_FILE", "relative/settings.toml");
        std::env::set_var("HOME", &dir);
        assert_eq!(
            shared_settings_path(),
            dir.join(".config/crabby/settings.toml")
        );
        match old_file {
            Some(v) => std::env::set_var("CRABBY_SETTINGS_FILE", v),
            None => std::env::remove_var("CRABBY_SETTINGS_FILE"),
        }
        match old_home {
            Some(v) => std::env::set_var("HOME", v),
            None => std::env::remove_var("HOME"),
        }
        set_current(UiDensity::default());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn proof61_density_accessors_use_clamped_values() {
        // Public fields can hold hand-edited/hostile values.
        // metrics() clamped, but Metrics::from_density, ui(),
        // text() and density_preset() read the raw fields, so
        // the same value produced slider-ceiling geometry in
        // one path and 655x geometry in another.
        let huge = UiDensity {
            ui_scale_pct: u16::MAX,
            text_scale_pct: u16::MAX,
            padding_pct: u16::MAX,
            icon_scale_pct: u16::MAX,
            radius_pct: u16::MAX,
            taskbar_pct: u16::MAX,
            sidebar_pct: u16::MAX,
        };
        assert_eq!(Metrics::from_density(huge), huge.metrics());
        assert_eq!(huge.ui(), 2.0);
        assert_eq!(huge.text(), 4.5);
        let zero = UiDensity {
            ui_scale_pct: 0,
            ..Default::default()
        };
        assert_eq!(zero.ui(), 0.75);
        // Padding snaps to the slider grid before the preset
        // thresholds: 82 snaps to 80 (compact), 118 to 120
        // (spacious); raw comparison said comfortable for both.
        assert_eq!(
            UiDensity {
                padding_pct: 82,
                ..Default::default()
            }
            .density_preset(),
            Density::Compact
        );
        assert_eq!(
            UiDensity {
                padding_pct: 118,
                ..Default::default()
            }
            .density_preset(),
            Density::Spacious
        );
    }

    #[test]
    fn proof61_settings_home_and_oversized_file_fail_closed() {
        let _guard = TEST_DENSITY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let old_file = std::env::var_os("CRABBY_SETTINGS_FILE");
        let old_home = std::env::var_os("HOME");
        let old_overrides: Vec<_> = [
            "CRABBY_UI_DENSITY",
            "CRABBY_UI_SCALE",
            "CRABBY_TEXT_SCALE",
            "CRABBY_UI_PADDING",
        ]
        .iter()
        .map(|k| (*k, std::env::var_os(k)))
        .collect();
        for (k, _) in &old_overrides {
            std::env::remove_var(k);
        }
        // proof42 rejected a relative CRABBY_SETTINGS_FILE, but
        // a relative/empty/bidi HOME still produced a
        // cwd-dependent settings path every suite app reads.
        std::env::remove_var("CRABBY_SETTINGS_FILE");
        for home in ["relative/home", "", "/tmp/\u{202e}home"] {
            std::env::set_var("HOME", home);
            let path = shared_settings_path();
            assert!(path.is_absolute(), "HOME={home:?} gave {path:?}");
            assert!(
                !path.to_string_lossy().contains('\u{202e}'),
                "HOME={home:?} gave {path:?}"
            );
        }
        // An oversized settings file is ignored whole, not
        // read unbounded (a planted /dev/zero-style file would
        // hang/OOM every suite app at startup) and not parsed
        // partially as if the head were the whole file.
        let dir = std::env::temp_dir().join(format!("crabby-proof61-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("settings.toml");
        let mut text = String::from("[appearance]\nui_scale_pct = 150\n");
        while text.len() < 300_000 {
            text.push_str("# padding padding padding padding\n");
        }
        std::fs::write(&file, text).unwrap();
        std::env::set_var("CRABBY_SETTINGS_FILE", &file);
        assert_eq!(load_shared().ui_scale_pct, 100);
        match old_file {
            Some(v) => std::env::set_var("CRABBY_SETTINGS_FILE", v),
            None => std::env::remove_var("CRABBY_SETTINGS_FILE"),
        }
        match old_home {
            Some(v) => std::env::set_var("HOME", v),
            None => std::env::remove_var("HOME"),
        }
        for (k, v) in old_overrides {
            match v {
                Some(v) => std::env::set_var(k, v),
                None => std::env::remove_var(k),
            }
        }
        set_current(UiDensity::default());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn proof74_settings_path_rejects_traversal_and_isolates() {
        // A settings path that traverses (../, ./) or hides
        // behind bidi isolates/separators is not the canonical
        // file every suite app agreed to read.
        for p in [
            "/tmp/../etc/settings.toml",
            "/tmp/./settings.toml",
            "/tmp/\u{2066}home/settings.toml",
            "/tmp/\u{2028}home/settings.toml",
            "//tmp/settings.toml",
        ] {
            assert_eq!(clean_absolute_path(p), None, "{p:?}");
        }
        assert!(clean_absolute_path("/home/me/.config/crabby/settings.toml").is_some());
        let long = format!("/tmp/{}", "x".repeat(10_000));
        assert_eq!(clean_absolute_path(&long), None);
    }

    #[test]
    fn proof94_settings_path_root_trailing_and_extended_format() {
        for p in [
            "/",
            "/home/me/",
            "/tmp/\u{180b}home/settings.toml",
            "/tmp/\u{e0100}home/settings.toml",
            "/tmp/\u{3164}home/settings.toml",
        ] {
            assert_eq!(clean_absolute_path(p), None, "{p:?}");
        }
        assert!(clean_absolute_path("/home/me/.config/crabby/settings.toml").is_some());
    }
}

#[cfg(test)]
mod proof156_tests {
    use super::*;

    #[test]
    fn proof156_primary_key_present_blocks_legacy_fallback() {
        // A present-but-malformed primary key is the user's
        // current setting gone wrong: defaults, not a stale
        // legacy value resurrecting as if chosen.
        let s = from_config_str(
            "[appearance]\ndensity = 123\nui_scale_pct = \"125\"\ntext_scale_pct = true\n[personalization]\ndensity = \"compact\"\n[display]\nscale_pct = 150\n[accessibility]\ntext_scale_pct = 115\n",
        );
        assert_eq!(s.density, Density::Comfortable);
        assert_eq!((s.ui_scale_pct, s.text_scale_pct), (100, 100));
        // Absent primary still honours legacy (existing pin).
        let s = from_config_str(
            "[personalization]\ndensity = \"compact\"\n[display]\nscale_pct = 150\n",
        );
        assert_eq!(s.density, Density::Compact);
        assert_eq!(s.ui_scale_pct, 150);
    }
}

#[cfg(test)]
mod hostile_config_tests {
    use super::*;

    #[test]
    fn oversized_config_text_ignored_whole() {
        let mut text = String::from("[appearance]\nui_scale_pct = 150\n");
        while text.len() <= MAX_CONFIG_BYTES {
            text.push_str("# padding padding padding\n");
        }
        assert_eq!(from_config_str(&text).ui_scale_pct, 100);
        // Astronomical nominal radius fails closed.
        let m = UiDensity::default().metrics();
        assert_eq!(radius_token_with(m, 1e30), 0.0);
        assert_eq!(radius_token_with(m, 16.0), 16.0);
    }
}
