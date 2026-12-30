//! Shared app palette (`color.*` tokens in the shared naming
//! standard): the navy / crab-orange / paper surfaces with a
//! deep-teal secondary accent that Media and PDF each carried as
//! a per-app copy (`MediaPalette` / `PdfPalette`), extracted
//! verbatim so every suite app draws from one token set.
//!
//! Coral stays primary: `accent` / `accent_ink` / `on_accent`
//! come from [`crate::chrome::palette`], and `teal` is always
//! blended with that palette's `info` token, never a per-app
//! fork. Glass rule (suite-wide): only chrome is translucent;
//! the content surface stays opaque-enough to read on.
//!
//! Consumers must draw from these tokens, never hardcode hex:
//! that is what lets one design-system change lift every app.
//!
//! WARNING, opposite meanings: `AppPalette::accent_ink` /
//! `Pal::accent_ink` is `color.accent.ink` (accent as text on
//! resting surfaces), while `OsTokens::accent_ink` is a legacy
//! alias of `OsTokens::on_accent` (ink ON the accent fill).
//! Map by token name (`color.accent.ink` vs
//! `color.accent.on-accent`), never by the Rust field name
//! alone across those types.
//!
//! Apps whose surface is built on the shared chrome helpers
//! (`chrome::Pal` / `Btn` / `Hits`, e.g. Clipboard) take
//! [`app_pal`] instead: the same tokens bridged into `Pal`
//! (see [`chrome::Pal::from_app_palette`]), high contrast and
//! reduced transparency honoured. One owner, no fork, no
//! dual palette.

use foundation::{Color, Config};
use ui::ThemeKind;
#[cfg(test)]
use ui::{ContrastMode, Preference};

use crate::a11y::SuiteA11y;
use crate::chrome::{self, Pal};

// Brand anchors for the surface derivations below. Private
// to the crate: apps read the resolved `color.*` tokens, not
// the anchors. `NAVY` is the single navy owner for the whole
// crate — `chrome::NAVY` (re-exported at the crate root) and
// the Terminal glyph ink in `icons` alias this value, so the
// brand navy cannot split into per-module copies again (it
// had: chrome/icons carried a dead 0x10243e while the live
// AppPalette surfaces derived from this 0x122a45).
pub(crate) const NAVY: Color = Color::rgb(0x12, 0x2a, 0x45);
const NAVY_DEEP: Color = Color::rgb(0x0d, 0x1f, 0x36);
const PAPER: Color = Color::rgb(0xf7, 0xf2, 0xe9);
const PAPER_CARD: Color = Color::rgb(0xff, 0xfd, 0xf8);
/// Deep teal secondary accent, always blended with the suite
/// palette's `info` token (never a per-app palette).
const TEAL_DEEP: Color = Color::rgb(0x0b, 0x5e, 0x63);
const TEAL_BRIGHT: Color = Color::rgb(0x2d, 0xc4, 0xb6);

/// The user's accent choice (`appearance.accent` in the shared
/// Crabby settings file): the three accent families every suite
/// app's command pill cycles. Coral is the brand default.
///
/// The persisted spelling is not one grammar: Explorer and the
/// installer write a canonical hex colour (`#EA580C` coral,
/// `#0F766E` teal, `#0067C0` blue), shell Settings writes the
/// legacy `personalization.accent` names (`orange` / `blue` /
/// `green` / `purple`), and apps name the families directly
/// (`coral` / `teal` / `navy`). [`AccentChoice::from_setting`]
/// accepts all three so one loader picks the choice up however
/// it was written; a custom hex classifies by hue into the
/// nearest family (the exact colour stays Explorer/Paint's
/// business — suite apps draw the family tokens, which are
/// contrast-checked per theme).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AccentChoice {
    #[default]
    Coral,
    Teal,
    Navy,
}

impl AccentChoice {
    /// Exact family name (`coral` / `teal` / `navy`), the
    /// spelling app QA env overrides use. No trim/case repair:
    /// a near-miss is refused, never guessed.
    pub fn from_name(value: &str) -> Option<Self> {
        match value {
            "coral" => Some(Self::Coral),
            "teal" => Some(Self::Teal),
            "navy" => Some(Self::Navy),
            _ => None,
        }
    }

    /// Canonical family name, inverse of [`Self::from_name`].
    pub fn name(self) -> &'static str {
        match self {
            Self::Coral => "coral",
            Self::Teal => "teal",
            Self::Navy => "navy",
        }
    }

    /// Next family in command-pill cycle order.
    pub fn next(self) -> Self {
        match self {
            Self::Coral => Self::Teal,
            Self::Teal => Self::Navy,
            Self::Navy => Self::Coral,
        }
    }

    /// Resolve one persisted `appearance.accent` value: exact
    /// family name, legacy shell name, or an opaque hex colour
    /// classified by hue. Anything else (including a
    /// translucent hex — alpha is refused, not made opaque)
    /// returns `None` so the caller falls back to coral.
    pub fn from_setting(value: &str) -> Option<Self> {
        if let Some(choice) = Self::from_name(value) {
            return Some(choice);
        }
        match value {
            // Legacy shell `personalization.accent` ids, mapped
            // to the family each hue belongs to.
            "orange" => return Some(Self::Coral),
            "green" => return Some(Self::Teal),
            "blue" | "purple" => return Some(Self::Navy),
            _ => {}
        }
        // Canonical hex is at most "#RRGGBBAA" (9 bytes).
        // Longer input (whitespace-padded or otherwise) is
        // not a spelling any writer emits; refuse it in O(1)
        // instead of letting from_hex trim/scan it into
        // acceptance.
        if value.len() > 9 {
            return None;
        }
        let color = Color::from_hex(value)?;
        // from_hex trims ASCII whitespace: a padded spelling
        // is a near-miss, refused like from_name near-misses.
        if value.trim_matches(|c: char| c.is_ascii_whitespace()) != value {
            return None;
        }
        (color.a == 255).then(|| Self::from_color(color))
    }

    /// Classify an opaque colour into its accent family by
    /// hue: warm hues (rose/orange/amber) are coral, green
    /// through cyan is teal, blue through violet is navy.
    /// Near-grey colours have no hue to classify and read as
    /// the neutral navy family.
    pub fn from_color(color: Color) -> Self {
        let (r, g, b) = (color.r as i32, color.g as i32, color.b as i32);
        let max = r.max(g).max(b);
        let min = r.min(g).min(b);
        let delta = max - min;
        if delta < 24 {
            return Self::Navy;
        }
        // Hue in degrees, integer-only.
        let hue = if max == r {
            (60 * (g - b)).rem_euclid(360 * delta) / delta
        } else if max == g {
            120 + 60 * (b - r) / delta
        } else {
            240 + 60 * (r - g) / delta
        };
        match hue {
            70..190 => Self::Teal,
            190..320 => Self::Navy,
            _ => Self::Coral,
        }
    }

    /// `(fill, ink)` accent tokens for this family from a
    /// resolved [`AppPalette`]: coral is the palette accent
    /// pair, teal is the secondary accent, navy fills with the
    /// sidebar surface and inks with the palette ink (the
    /// sidebar colour itself would vanish on the navy rail).
    pub fn tokens(self, app: &AppPalette) -> (Color, Color) {
        match self {
            Self::Coral => (app.accent, app.accent_ink),
            Self::Teal => (app.teal, app.teal),
            Self::Navy => (app.sidebar, app.ink),
        }
    }
}

/// Accent from a parsed shared-settings config. A present but
/// malformed `appearance.accent` blocks the legacy
/// `personalization.accent` fallback (it is the current
/// setting gone wrong, not an absent key a stale legacy value
/// may resurrect over — same rule as density loading).
pub fn accent_from_config(cfg: &Config) -> AccentChoice {
    if cfg.contains("appearance.accent") {
        cfg.get_string("appearance.accent")
            .and_then(AccentChoice::from_setting)
            .unwrap_or_default()
    } else {
        cfg.get_string("personalization.accent")
            .and_then(AccentChoice::from_setting)
            .unwrap_or_default()
    }
}

/// Accent from shared-settings config text (pure; unit-tested).
/// Unparseable text yields the coral default.
pub fn accent_from_config_str(text: &str) -> AccentChoice {
    if text.len() > crate::density::MAX_CONFIG_BYTES {
        return AccentChoice::default();
    }
    Config::parse(text)
        .map(|c| accent_from_config(&c))
        .unwrap_or_default()
}

/// Resolve the accent from an optional QA env value plus
/// config text: a valid `CRABBY_ACCENT` wins, an invalid one
/// is ignored (density-loader rule; per-app env overrides stay
/// strict in the apps themselves).
fn resolve_accent(env: Option<&str>, config_text: &str) -> AccentChoice {
    // Env grammar is family names only (documented
    // coral|teal|navy); hex/legacy spellings belong to the
    // config file, not the QA override.
    env.and_then(AccentChoice::from_name)
        .unwrap_or_else(|| accent_from_config_str(config_text))
}

/// Load the user's accent choice from the shared Crabby
/// settings file (same capped read density/a11y load from, so
/// a planted oversized file cannot hang startup), with the
/// `CRABBY_ACCENT=coral|teal|navy` QA override applied last.
/// Missing/corrupt file -> coral. Apps call this once at
/// startup in place of a hard-coded coral default; a per-app
/// `CRABBY_<APP>_ACCENT` override, when set, still wins over
/// the returned value.
pub fn load_shared_accent() -> AccentChoice {
    resolve_accent(
        std::env::var("CRABBY_ACCENT").ok().as_deref(),
        &crate::density::read_shared_settings_text(),
    )
}

/// App surface/ink tokens for one theme. Field names are the
/// Rust spelling of the `color.*` token names in each doc line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AppPalette {
    /// `color.surface.bg-top` — window background gradient, top.
    pub bg_top: Color,
    /// `color.surface.bg-bottom` — window background gradient, bottom.
    pub bg_bottom: Color,
    /// `color.surface.chrome` — title/transport chrome, top.
    /// Dark navy-teal in every theme; text on it is white.
    pub chrome: Color,
    /// `color.surface.chrome-bottom` — chrome gradient, bottom.
    pub chrome_bottom: Color,
    /// `color.surface.sidebar` — navigation sidebar surface.
    pub sidebar: Color,
    /// `color.surface.content` — main reading/content surface.
    pub content: Color,
    /// `color.surface.card` — card fill on the content surface.
    pub card: Color,
    /// `color.text.ink` — primary text on `content` / `card`.
    pub ink: Color,
    /// `color.text.muted` — secondary text on `content` / `card`.
    pub muted: Color,
    /// `color.stroke.line` — hairline dividers and card borders.
    pub line: Color,
    /// `color.accent.primary` — primary-action fill (from
    /// [`crate::chrome::palette`]; `on_accent` text on it is AA).
    pub accent: Color,
    /// `color.accent.ink` — accent as text/icon ink on resting
    /// surfaces (from [`crate::chrome::palette`]). NOT
    /// `OsTokens::accent_ink` (legacy alias of `on_accent`;
    /// opposite meaning).
    pub accent_ink: Color,
    /// `color.accent.on-accent` — text/icon ink on `accent`.
    pub on_accent: Color,
    /// `color.accent.teal` — secondary teal accent, blended
    /// with the suite palette's `info` token.
    pub teal: Color,
    /// `color.accent.teal-soft` — translucent teal wash for
    /// selected/hover rows.
    pub teal_soft: Color,
    /// `color.shadow` — floating-surface shadow colour (from
    /// [`crate::chrome::palette`]).
    pub shadow: Color,
}

/// Resolve the `color.*` app tokens for `kind`. Values are the
/// exact former Media palette; `accent` / `accent_ink` /
/// `on_accent` / `shadow` (and the `info` half of `teal`) are
/// derived from [`crate::chrome::palette`] so the suite design
/// system stays the single owner of those tokens.
pub fn app_palette(kind: ThemeKind) -> AppPalette {
    let pal = chrome::palette(kind);
    match kind {
        ThemeKind::Light => AppPalette {
            bg_top: PAPER,
            bg_bottom: PAPER.lerp(TEAL_DEEP, 0.06),
            chrome: NAVY_DEEP.lerp(TEAL_DEEP, 0.22),
            chrome_bottom: NAVY.lerp(TEAL_DEEP, 0.30),
            sidebar: NAVY.lerp(TEAL_DEEP, 0.26),
            content: PAPER_CARD,
            card: Color::WHITE,
            ink: Color::rgb(0x1c, 0x2b, 0x3a),
            muted: Color::rgb(0x4f, 0x5f, 0x6d),
            line: Color::rgb(0xdf, 0xd6, 0xc4),
            accent: pal.accent,
            accent_ink: pal.accent_ink,
            on_accent: pal.on_accent,
            teal: pal.info.lerp(TEAL_DEEP, 0.25),
            teal_soft: pal.info.with_alpha(30),
            shadow: pal.shadow,
        },
        ThemeKind::Dark => AppPalette {
            bg_top: Color::rgb(0x0b, 0x1d, 0x29),
            bg_bottom: Color::rgb(0x07, 0x14, 0x20),
            chrome: Color::rgb(0x08, 0x18, 0x24),
            chrome_bottom: Color::rgb(0x0c, 0x24, 0x31),
            sidebar: Color::rgb(0x0d, 0x23, 0x30),
            content: Color::rgb(0x10, 0x26, 0x33),
            card: Color::WHITE.with_alpha(16),
            ink: Color::WHITE,
            muted: Color::rgb(0xb4, 0xc9, 0xd6),
            line: Color::WHITE.with_alpha(36),
            accent: pal.accent,
            accent_ink: pal.accent_ink,
            on_accent: pal.on_accent,
            teal: TEAL_BRIGHT.lerp(pal.info, 0.30),
            teal_soft: TEAL_BRIGHT.with_alpha(34),
            shadow: pal.shadow,
        },
        ThemeKind::Glass => AppPalette {
            bg_top: Color::rgb(0x0e, 0x33, 0x42),
            bg_bottom: Color::rgb(0x05, 0x12, 0x1c),
            chrome: Color::rgb(0x07, 0x20, 0x2c).with_alpha(205),
            chrome_bottom: Color::rgb(0x0a, 0x2b, 0x38).with_alpha(205),
            sidebar: Color::rgb(0x0a, 0x2a, 0x38).with_alpha(175),
            content: Color::rgb(0x0d, 0x24, 0x31).with_alpha(228),
            card: Color::WHITE.with_alpha(22),
            ink: Color::WHITE,
            muted: Color::rgb(0xc2, 0xd8, 0xde),
            line: Color::WHITE.with_alpha(44),
            accent: pal.accent,
            accent_ink: pal.accent_ink,
            on_accent: pal.on_accent,
            teal: TEAL_BRIGHT.lerp(pal.info, 0.22),
            teal_soft: TEAL_BRIGHT.with_alpha(42),
            shadow: pal.shadow,
        },
    }
}

/// [`app_palette`] with the user's [`AccentChoice`] applied
/// to the accent roles only (`accent` / `accent_ink` /
/// `on_accent`); every other token — surfaces, ink, teal
/// secondary, shadow — is the plain palette verbatim, and
/// semantic status inks are never the accent's to move.
/// Coral is the identity. `on_accent` is whichever of
/// white/black reads AA on the fill (white on the deep
/// light-theme teal and the navy sidebar, black on the
/// bright dark/glass teal; test-enforced per theme).
pub fn app_palette_with_accent(kind: ThemeKind, accent: AccentChoice) -> AppPalette {
    let mut app = app_palette(kind);
    if accent != AccentChoice::Coral {
        let (fill, ink) = accent.tokens(&app);
        app.accent = fill;
        app.accent_ink = ink;
        let solid = fill.blend_over(app.bg_bottom.with_alpha(255));
        app.on_accent = if Color::WHITE.contrast_ratio(solid) >= Color::BLACK.contrast_ratio(solid)
        {
            Color::WHITE
        } else {
            Color::BLACK
        };
    }
    app
}

/// The unified teal-glass palette as a [`Pal`] for `kind`,
/// accessibility settings applied — the drop-in replacement
/// for `a11y.palette(kind)` in a `Pal`-based app surface:
///
/// ```ignore
/// let pal = crabby_suite_ui::app_pal(&app.a11y, app.kind);
/// // draw_background / draw_titlebar / search_bar / button /
/// // card / chip / draw_statusbar all take &pal unchanged;
/// // teal is pal.info, the teal selection wash pal.selected.
/// ```
///
/// High contrast is preserved exactly: when an HC theme is
/// active (explicit, or resolved from the system) the AAA
/// token set from [`SuiteA11y::palette`] is returned
/// untouched, never tinted over. Reduced transparency in
/// Glass opaque-ifies the bridged palette over its
/// background (every token but `shadow`, mirroring
/// `SuiteA11y::palette`), so the teal-glass surfaces stay,
/// just solid. Otherwise this is
/// `Pal::from_app_palette(&app_palette(kind), &chrome::palette(kind))`.
pub fn app_pal(a11y: &SuiteA11y, kind: ThemeKind) -> Pal {
    app_pal_with_accent(a11y, kind, AccentChoice::Coral)
}

/// [`app_pal`] with the user's [`AccentChoice`] applied to
/// the accent roles (`accent` / `accent_top` / `accent_ink` /
/// `on_accent` / `focus`) — the pickup path for `Pal`-based
/// apps, replacing each app's local accent-token fork. High
/// contrast is preserved exactly as in [`app_pal`]: the AAA
/// token set is returned untouched, never tinted by the
/// accent. Coral is the identity ([`app_pal`] verbatim).
pub fn app_pal_with_accent(a11y: &SuiteA11y, kind: ThemeKind, accent: AccentChoice) -> Pal {
    // Branch on RESOLVED accessibility state, not raw
    // settings: system high contrast under
    // ContrastMode::System was discarded when reduced
    // transparency was On, and system reduced transparency
    // under Preference::System lost the teal/accent bridge.
    if a11y.high_contrast_resolved().is_some() {
        return a11y.palette(kind);
    }
    let base = chrome::palette(kind);
    if kind == ThemeKind::Glass && a11y.transparency_reduced_resolved() {
        return opaque_pal(accented_pal(kind, &base, accent));
    }
    accented_pal(kind, &base, accent)
}

/// Bridge the accent-applied app palette into `Pal`, moving
/// the pressed-step and focus roles with the accent (the
/// bridge alone would leave them coral under a teal/navy
/// accent).
fn accented_pal(kind: ThemeKind, base: &Pal, accent: AccentChoice) -> Pal {
    let app = app_palette_with_accent(kind, accent);
    let mut pal = Pal::from_app_palette(&app, base);
    if accent != AccentChoice::Coral {
        pal.accent_top = app.accent.lerp(Color::BLACK, 0.12);
        pal.focus = app.accent_ink;
    }
    pal
}

/// Composite every token but `shadow` over the palette's own
/// background, fully opaque (reduced transparency).
fn opaque_pal(mut pal: Pal) -> Pal {
    let bg = pal.bg_bottom.with_alpha(255);
    for c in [
        &mut pal.chrome,
        &mut pal.chrome_top,
        &mut pal.chrome_bottom,
        &mut pal.sidebar,
        &mut pal.sidebar_top,
        &mut pal.sidebar_bottom,
        &mut pal.bg,
        &mut pal.bg_top,
        &mut pal.bg_bottom,
        &mut pal.card,
        &mut pal.card_top,
        &mut pal.card_sel,
        &mut pal.paper,
        &mut pal.ink,
        &mut pal.muted,
        &mut pal.faint,
        &mut pal.border,
        &mut pal.border_strong,
        &mut pal.chip,
        &mut pal.field,
        &mut pal.key,
        &mut pal.key_op,
        &mut pal.chrome_track,
        &mut pal.hover,
        &mut pal.pressed,
        &mut pal.accent,
        &mut pal.accent_top,
        &mut pal.accent_soft,
        &mut pal.on_accent,
        &mut pal.accent_ink,
        &mut pal.focus,
        &mut pal.divider,
        &mut pal.disabled_ink,
        &mut pal.info,
        &mut pal.on_chrome,
        &mut pal.on_chrome_muted,
        &mut pal.good,
        &mut pal.warn,
        &mut pal.danger,
        &mut pal.surface0,
        &mut pal.surface1,
        &mut pal.surface2,
        &mut pal.surface3,
        &mut pal.selected,
        &mut pal.stroke_strong,
        &mut pal.acrylic,
    ] {
        *c = c.blend_over(bg).with_alpha(255);
    }
    pal
}

/// Move `accent` until it reads as text (AA, 4.5:1) on
/// `surface`: darken toward black on light surfaces, lighten
/// toward white on dark ones, in bounded 8% lerp steps (at
/// most 48, so the loop always terminates; a surface whose
/// AA band is unreachable from the accent returns the
/// closest step reached). Alpha is dropped — the result is
/// the opaque ink colour. An accent that already meets AA
/// on `surface` is returned unchanged (opaque).
///
/// Single shared owner replacing the byte-identical local
/// `ink_on` copies eight suite apps carried in their
/// `theme.rs` (Archive, Calculator, Clipboard, Clock,
/// Paint, Shell, Terminal, Text Editor; 68 call sites).
/// The Paint/Text Editor `deepen_for_white(accent)` helpers
/// are exactly `ink_on(accent, Color::WHITE)` — on white
/// the step direction is toward black and the AA check is
/// the same ratio — so no second helper is promoted.
/// Equivalence with the per-app copies is pinned by
/// `ink_on_matches_legacy_per_app_copies` in this module.
pub fn ink_on(accent: Color, surface: Color) -> Color {
    let mut c = Color::rgb(accent.r, accent.g, accent.b);
    let toward = if surface.contrast_ratio(Color::BLACK) > surface.contrast_ratio(Color::WHITE) {
        Color::BLACK
    } else {
        Color::WHITE
    };
    for _ in 0..48 {
        if c.contrast_ratio(surface) >= 4.5 {
            break;
        }
        c = c.lerp(toward, 0.08);
    }
    c
}

#[cfg(test)]
mod tests {
    use super::*;

    const KINDS: [ThemeKind; 3] = [ThemeKind::Light, ThemeKind::Dark, ThemeKind::Glass];

    /// WCAG contrast ratio between two opaque colors.
    fn contrast_ratio(a: Color, b: Color) -> f32 {
        let (la, lb) = (a.relative_luminance(), b.relative_luminance());
        let (hi, lo) = if la >= lb { (la, lb) } else { (lb, la) };
        (hi + 0.05) / (lo + 0.05)
    }

    /// Composite a possibly-translucent surface over the window
    /// background, as drawn (Glass content/chrome over bg).
    fn over_bg(p: &AppPalette, surface: Color) -> Color {
        if surface.a == 255 {
            surface
        } else {
            surface.blend_over(p.bg_bottom)
        }
    }

    #[test]
    fn all_themes_are_distinct() {
        let pals: Vec<AppPalette> = KINDS.iter().map(|k| app_palette(*k)).collect();
        for (i, a) in pals.iter().enumerate() {
            for b in &pals[i + 1..] {
                assert_ne!(a, b);
                assert_ne!(a.bg_top, b.bg_top);
                assert_ne!(a.chrome, b.chrome);
                assert_ne!(a.content, b.content);
                // `ink` is white in both Dark and Glass by design.
            }
        }
    }

    #[test]
    fn accent_tokens_derive_from_chrome_palette() {
        for kind in KINDS {
            let p = app_palette(kind);
            let pal = chrome::palette(kind);
            assert_eq!(p.accent, pal.accent, "{kind:?} accent");
            assert_eq!(p.accent_ink, pal.accent_ink, "{kind:?} accent_ink");
            assert_eq!(p.on_accent, pal.on_accent, "{kind:?} on_accent");
            assert_eq!(p.shadow, pal.shadow, "{kind:?} shadow");
        }
    }

    #[test]
    fn ink_teal_and_accent_meet_contrast_on_surfaces() {
        // Thresholds carried over from the former per-app
        // Media/PDF palette contrast tests.
        for kind in KINDS {
            let p = app_palette(kind);
            let content = over_bg(&p, p.content);
            assert!(
                contrast_ratio(p.ink, content) >= 7.0,
                "ink vs content {kind:?} {}",
                contrast_ratio(p.ink, content)
            );
            assert!(
                contrast_ratio(p.muted, content) >= 4.5,
                "muted vs content {kind:?} {}",
                contrast_ratio(p.muted, content)
            );
            assert!(
                contrast_ratio(p.teal, content) >= 3.0,
                "teal vs content {kind:?} {}",
                contrast_ratio(p.teal, content)
            );
            assert!(
                contrast_ratio(p.accent_ink, content) >= 3.0,
                "accent_ink vs content {kind:?} {}",
                contrast_ratio(p.accent_ink, content)
            );
            assert!(
                contrast_ratio(p.on_accent, p.accent) >= 4.5,
                "on_accent vs accent {kind:?} {}",
                contrast_ratio(p.on_accent, p.accent)
            );
            // Chrome is dark navy-teal in every theme, so chrome
            // text is white (Light `ink` is for paper content,
            // never drawn on chrome).
            let chrome = over_bg(&p, p.chrome_bottom);
            assert!(
                contrast_ratio(Color::WHITE, chrome) >= 7.0,
                "white vs chrome {kind:?} {}",
                contrast_ratio(Color::WHITE, chrome)
            );
            if kind != ThemeKind::Light {
                // Dark/Glass ink and accents also read on chrome.
                assert!(
                    contrast_ratio(p.ink, chrome) >= 7.0,
                    "ink vs chrome {kind:?} {}",
                    contrast_ratio(p.ink, chrome)
                );
                assert!(
                    contrast_ratio(p.teal, chrome) >= 3.0,
                    "teal vs chrome {kind:?} {}",
                    contrast_ratio(p.teal, chrome)
                );
                assert!(
                    contrast_ratio(p.accent_ink, chrome) >= 3.0,
                    "accent_ink vs chrome {kind:?} {}",
                    contrast_ratio(p.accent_ink, chrome)
                );
            }
        }
    }

    #[test]
    fn glass_chrome_is_translucent_and_light_content_opaque() {
        let glass = app_palette(ThemeKind::Glass);
        assert!(
            glass.chrome.a < 255,
            "glass chrome alpha {}",
            glass.chrome.a
        );
        assert!(
            glass.chrome_bottom.a < 255,
            "glass chrome_bottom alpha {}",
            glass.chrome_bottom.a
        );
        assert!(
            glass.sidebar.a < 255,
            "glass sidebar alpha {}",
            glass.sidebar.a
        );
        // Glass rule: content stays opaque-enough to read on.
        assert!(
            glass.content.a >= 200,
            "glass content alpha {}",
            glass.content.a
        );

        let light = app_palette(ThemeKind::Light);
        assert_eq!(light.content.a, 255, "light content must be opaque");
        assert_eq!(light.card.a, 255, "light card must be opaque");
        assert_eq!(light.chrome.a, 255, "light chrome must be opaque");

        let dark = app_palette(ThemeKind::Dark);
        assert_eq!(dark.content.a, 255, "dark content must be opaque");
    }

    // ----- Pal bridge (Clipboard surface contract) -----

    fn bridged(kind: ThemeKind) -> Pal {
        Pal::from_app_palette(&app_palette(kind), &chrome::palette(kind))
    }

    #[test]
    fn bridge_maps_app_tokens_verbatim_all_themes() {
        for kind in KINDS {
            let app = app_palette(kind);
            let base = chrome::palette(kind);
            let pal = bridged(kind);
            // AppPalette tokens, verbatim.
            assert_eq!(pal.chrome, app.chrome, "{kind:?} chrome");
            assert_eq!(pal.chrome_top, app.chrome, "{kind:?} chrome_top");
            assert_eq!(pal.chrome_bottom, app.chrome_bottom, "{kind:?}");
            assert_eq!(pal.sidebar, app.sidebar, "{kind:?} sidebar");
            assert_eq!(pal.bg, app.bg_top, "{kind:?} bg");
            assert_eq!(pal.bg_top, app.bg_top, "{kind:?} bg_top");
            assert_eq!(pal.bg_bottom, app.bg_bottom, "{kind:?} bg_bottom");
            assert_eq!(pal.card, app.card, "{kind:?} card");
            assert_eq!(pal.card_top, app.card, "{kind:?} card_top");
            assert_eq!(pal.ink, app.ink, "{kind:?} ink");
            assert_eq!(pal.muted, app.muted, "{kind:?} muted");
            assert_eq!(pal.border, app.line, "{kind:?} border=line");
            assert_eq!(pal.accent, app.accent, "{kind:?} accent");
            assert_eq!(pal.accent_ink, app.accent_ink, "{kind:?}");
            assert_eq!(pal.on_accent, app.on_accent, "{kind:?}");
            assert_eq!(pal.shadow, app.shadow, "{kind:?} shadow");
            assert_eq!(pal.info, app.teal, "{kind:?} info=teal");
            assert_eq!(pal.selected, app.teal_soft, "{kind:?} selected");
            assert_eq!(pal.accent_soft, app.teal_soft, "{kind:?}");
            assert_eq!(pal.card_sel, app.teal_soft, "{kind:?} card_sel");
            assert_eq!(pal.field, app.card, "{kind:?} field=card");
            assert_eq!(pal.key, app.card, "{kind:?} key=card");
            // key_op/chrome_track split: operator keys get the
            // opaque teal surface, the theme-switcher track
            // keeps the white chrome wash — never one token
            // for both contexts again.
            assert_eq!(
                pal.key_op,
                app.teal_soft.blend_over(pal.paper),
                "{kind:?} key_op=teal over content"
            );
            assert_eq!(pal.key_op.a, 255, "{kind:?} key_op opaque");
            assert_eq!(
                pal.chrome_track,
                Color::WHITE.with_alpha(20),
                "{kind:?} chrome_track wash"
            );
            assert_ne!(pal.key_op, pal.chrome_track, "{kind:?} split");
            assert_eq!(pal.surface0, app.bg_top, "{kind:?} surface0");
            assert_eq!(pal.surface1, app.sidebar, "{kind:?} surface1");
            assert_eq!(pal.surface2, app.content, "{kind:?} surface2");
            assert_eq!(pal.on_chrome, Color::WHITE, "{kind:?} on_chrome");
            // Paper is content composited opaque (Glass rule).
            assert_eq!(pal.paper.a, 255, "{kind:?} paper opaque");
            assert_eq!(
                pal.paper,
                app.content.blend_over(app.bg_bottom.with_alpha(255)),
                "{kind:?} paper=content over bg"
            );
            // Semantic inks with no app token come from base.
            assert_eq!(pal.accent_top, base.accent_top, "{kind:?}");
            assert_eq!(pal.good, base.good, "{kind:?} good");
            assert_eq!(pal.warn, base.warn, "{kind:?} warn");
            assert_eq!(pal.danger, base.danger, "{kind:?} danger");
            assert_eq!(pal.disabled_ink, base.disabled_ink, "{kind:?}");
            // Not the neutral palette: chrome is the app chrome
            // (dark navy-teal even in Light).
            assert_ne!(pal.chrome, base.chrome, "{kind:?} not neutral");
            assert_ne!(pal.bg, base.bg, "{kind:?} bg not neutral");
        }
        // Glass translucency survives the bridge.
        let glass = bridged(ThemeKind::Glass);
        assert!(glass.chrome.a < 255, "glass chrome translucent");
        assert!(glass.sidebar.a < 255, "glass sidebar translucent");
    }

    #[test]
    fn bridge_text_tokens_meet_contrast_all_themes() {
        for kind in KINDS {
            let pal = bridged(kind);
            let bg = pal.bg_bottom.with_alpha(255);
            let content = pal.paper;
            let card = pal.card.blend_over(content);
            // Content-context surfaces every text ink can sit
            // on (buttons, chips, fields, selected/hover rows).
            let surfaces = [
                ("bg", pal.bg_top.blend_over(bg)),
                ("content", content),
                ("card", card),
                ("hover", pal.hover.blend_over(content)),
                ("chip", pal.chip.blend_over(content)),
                ("accent_soft", pal.accent_soft.blend_over(content)),
                ("field", pal.field.blend_over(content)),
                ("pressed", pal.pressed.blend_over(content)),
                ("key_op", pal.key_op.blend_over(content)),
            ];
            for (ink_name, ink) in [
                ("ink", pal.ink),
                ("muted", pal.muted),
                ("faint", pal.faint),
                ("accent_ink", pal.accent_ink),
                ("info/teal", pal.info),
                ("good", pal.good),
                ("warn", pal.warn),
                ("danger", pal.danger),
            ] {
                for (bg_name, surface) in surfaces {
                    assert!(
                        contrast_ratio(ink, surface) >= 4.5,
                        "{kind:?} {ink_name} on {bg_name} = {:.2} < 4.5",
                        contrast_ratio(ink, surface)
                    );
                }
            }
            // Danger button: danger ink on its own soft fill.
            let danger_soft = pal.danger.with_alpha(20).blend_over(content);
            assert!(
                contrast_ratio(pal.danger, danger_soft) >= 4.5,
                "{kind:?} danger on danger_soft = {:.2}",
                contrast_ratio(pal.danger, danger_soft)
            );
            // Chrome-context: title/status/sidebar text, the
            // theme-switcher track (chrome_track over chrome)
            // and its active segment (surface3 over the track).
            let chrome = pal.chrome_bottom.blend_over(bg);
            let sidebar = pal.sidebar.blend_over(bg);
            let track = pal.chrome_track.blend_over(chrome);
            let active = pal.surface3.blend_over(track);
            for (bg_name, surface) in [("chrome", chrome), ("sidebar", sidebar), ("track", track)] {
                for (ink_name, ink) in [
                    ("on_chrome", pal.on_chrome),
                    ("on_chrome_muted", pal.on_chrome_muted),
                ] {
                    assert!(
                        contrast_ratio(ink, surface) >= 4.5,
                        "{kind:?} {ink_name} on {bg_name} = {:.2} < 4.5",
                        contrast_ratio(ink, surface)
                    );
                }
            }
            assert!(
                contrast_ratio(pal.on_chrome, active) >= 4.5,
                "{kind:?} on_chrome on active segment = {:.2}",
                contrast_ratio(pal.on_chrome, active)
            );
            // Primary-action label on both accent fill steps.
            for fill in [pal.accent, pal.accent_top] {
                assert!(
                    contrast_ratio(pal.on_accent, fill) >= 4.5,
                    "{kind:?} on_accent on accent = {:.2}",
                    contrast_ratio(pal.on_accent, fill)
                );
            }
            // Focus ring reads on content and chrome alike
            // (non-text, 3:1) — the Light navy-chrome case.
            for (bg_name, surface) in [("content", content), ("chrome", chrome)] {
                assert!(
                    contrast_ratio(pal.focus, surface) >= 3.0,
                    "{kind:?} focus on {bg_name} = {:.2} < 3",
                    contrast_ratio(pal.focus, surface)
                );
            }
        }
    }

    #[test]
    fn app_pal_plain_is_the_bridge() {
        let a11y = SuiteA11y::default();
        for kind in KINDS {
            assert_eq!(app_pal(&a11y, kind), bridged(kind), "{kind:?}");
        }
    }

    #[test]
    fn app_pal_preserves_high_contrast_verbatim() {
        use ui::{AccessibilitySettings, HighContrastTheme, SystemPreferences};
        let settings = AccessibilitySettings {
            contrast: ContrastMode::Theme(HighContrastTheme::NightSky),
            ..Default::default()
        };
        let a11y = SuiteA11y::new(settings, SystemPreferences::default());
        for kind in KINDS {
            let pal = app_pal(&a11y, kind);
            assert_eq!(pal, a11y.palette(kind), "{kind:?} HC untouched");
            assert_ne!(pal, bridged(kind), "{kind:?} HC not tinted");
            assert_eq!(pal.chrome.a, 255, "{kind:?} HC opaque");
            assert!(
                contrast_ratio(pal.ink, pal.paper) >= 7.0,
                "{kind:?} HC ink AAA"
            );
        }
    }

    #[test]
    fn app_pal_reduced_transparency_opaque_ifies_glass_bridge() {
        use ui::{AccessibilitySettings, SystemPreferences};
        let settings = AccessibilitySettings {
            reduced_transparency: Preference::On,
            ..Default::default()
        };
        let a11y = SuiteA11y::new(settings, SystemPreferences::default());
        let pal = app_pal(&a11y, ThemeKind::Glass);
        // Teal-glass surfaces retained, just solid.
        assert_eq!(pal.bg_top, app_palette(ThemeKind::Glass).bg_top);
        assert_eq!(pal.info, app_palette(ThemeKind::Glass).teal);
        for c in [
            pal.chrome,
            pal.chrome_bottom,
            pal.sidebar,
            pal.bg,
            pal.card,
            pal.card_sel,
            pal.paper,
            pal.border,
            pal.chip,
            pal.field,
            pal.key,
            pal.key_op,
            pal.chrome_track,
            pal.hover,
            pal.pressed,
            pal.accent_soft,
            pal.divider,
            pal.selected,
            pal.surface3,
            pal.acrylic,
        ] {
            assert_eq!(c.a, 255, "reduced-transparency token translucent");
        }
        assert!(
            contrast_ratio(pal.on_chrome, pal.chrome) >= 4.5,
            "on_chrome on opaque chrome"
        );
        assert!(
            contrast_ratio(pal.ink, pal.paper) >= 4.5,
            "ink on opaque paper"
        );
        // Light/Dark have no translucency to reduce: bridge as-is.
        assert_eq!(app_pal(&a11y, ThemeKind::Light), bridged(ThemeKind::Light));
    }

    // ----- appearance.accent loader -----

    #[test]
    fn accent_names_cycle_and_refuse_near_misses() {
        for (name, choice) in [
            ("coral", AccentChoice::Coral),
            ("teal", AccentChoice::Teal),
            ("navy", AccentChoice::Navy),
        ] {
            assert_eq!(AccentChoice::from_name(name), Some(choice));
            assert_eq!(choice.name(), name);
        }
        assert_eq!(AccentChoice::Coral.next(), AccentChoice::Teal);
        assert_eq!(AccentChoice::Teal.next(), AccentChoice::Navy);
        assert_eq!(AccentChoice::Navy.next(), AccentChoice::Coral);
        assert_eq!(AccentChoice::default(), AccentChoice::Coral);
        for bad in ["Coral", " coral", "coral ", "amber", ""] {
            assert_eq!(AccentChoice::from_name(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn accent_setting_accepts_names_legacy_and_persisted_hex() {
        // Family names and legacy shell ids.
        assert_eq!(AccentChoice::from_setting("teal"), Some(AccentChoice::Teal));
        assert_eq!(
            AccentChoice::from_setting("orange"),
            Some(AccentChoice::Coral)
        );
        assert_eq!(
            AccentChoice::from_setting("green"),
            Some(AccentChoice::Teal)
        );
        assert_eq!(AccentChoice::from_setting("blue"), Some(AccentChoice::Navy));
        assert_eq!(
            AccentChoice::from_setting("purple"),
            Some(AccentChoice::Navy)
        );
        // The exact hexes Explorer/installer persist.
        for (hex, choice) in [
            ("#EA580C", AccentChoice::Coral), // orange default
            ("#E11D48", AccentChoice::Coral), // rose
            ("#D97706", AccentChoice::Coral), // amber
            ("#0F766E", AccentChoice::Teal),
            ("#16A34A", AccentChoice::Teal),  // green
            ("#0067C0", AccentChoice::Navy),  // blue
            ("#7C3AED", AccentChoice::Navy),  // violet
            ("#475569", AccentChoice::Navy),  // slate
            ("#808080", AccentChoice::Navy),  // grey: no hue
            ("#e85d26", AccentChoice::Coral), // installer coral
        ] {
            assert_eq!(AccentChoice::from_setting(hex), Some(choice), "{hex}");
        }
        // Malformed / translucent values refuse, never repair.
        for bad in ["junk", "#12345", "#EA580C80", "#EA58", "teal-ish"] {
            assert_eq!(AccentChoice::from_setting(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn accent_config_precedence_and_malformed_blocks_legacy() {
        let both = "[appearance]\naccent = \"#0F766E\"\n[personalization]\naccent = \"orange\"\n";
        assert_eq!(accent_from_config_str(both), AccentChoice::Teal);
        // Legacy-only file still drives suite apps.
        let legacy = "[personalization]\naccent = \"blue\"\n";
        assert_eq!(accent_from_config_str(legacy), AccentChoice::Navy);
        // Present-but-malformed canonical blocks the legacy
        // fallback instead of resurrecting it.
        let malformed = "[appearance]\naccent = \"junk\"\n[personalization]\naccent = \"blue\"\n";
        assert_eq!(accent_from_config_str(malformed), AccentChoice::Coral);
        // Non-string canonical also blocks.
        let wrong_type = "[appearance]\naccent = 42\n[personalization]\naccent = \"blue\"\n";
        assert_eq!(accent_from_config_str(wrong_type), AccentChoice::Coral);
        assert_eq!(accent_from_config_str(""), AccentChoice::Coral);
        assert_eq!(accent_from_config_str("not toml {{{"), AccentChoice::Coral);
        // QA env wins when valid, ignored when not.
        assert_eq!(resolve_accent(Some("navy"), both), AccentChoice::Navy);
        assert_eq!(resolve_accent(Some("junk"), both), AccentChoice::Teal);
        assert_eq!(resolve_accent(None, both), AccentChoice::Teal);
    }

    #[test]
    fn accent_applied_tokens_meet_contrast_all_themes() {
        for kind in KINDS {
            let plain = app_palette(kind);
            assert_eq!(
                app_palette_with_accent(kind, AccentChoice::Coral),
                plain,
                "{kind:?} coral identity"
            );
            for accent in [AccentChoice::Teal, AccentChoice::Navy] {
                let app = app_palette_with_accent(kind, accent);
                let (fill, ink) = accent.tokens(&plain);
                assert_eq!(app.accent, fill, "{kind:?} {accent:?} fill");
                assert_eq!(app.accent_ink, ink, "{kind:?} {accent:?} ink");
                // Non-accent tokens verbatim.
                assert_eq!(app.content, plain.content, "{kind:?} content");
                assert_eq!(app.ink, plain.ink, "{kind:?} ink token");
                assert_eq!(app.teal, plain.teal, "{kind:?} teal token");
                assert!(
                    contrast_ratio(app.on_accent, app.accent.blend_over(plain.bg_bottom)) >= 4.5,
                    "{kind:?} {accent:?} on_accent = {:.2}",
                    contrast_ratio(app.on_accent, app.accent.blend_over(plain.bg_bottom))
                );
                let content = over_bg(&plain, plain.content);
                assert!(
                    contrast_ratio(app.accent_ink, content) >= 3.0,
                    "{kind:?} {accent:?} accent_ink on content = {:.2}",
                    contrast_ratio(app.accent_ink, content)
                );
            }
            // Navy ink is palette ink, never the rail colour.
            let navy = app_palette_with_accent(kind, AccentChoice::Navy);
            assert_eq!(navy.accent, plain.sidebar, "{kind:?} navy fill");
            assert_eq!(navy.accent_ink, plain.ink, "{kind:?} navy ink");
            assert_ne!(navy.accent_ink, plain.sidebar, "{kind:?} navy ink");
        }
    }

    #[test]
    fn app_pal_with_accent_moves_roles_and_preserves_hc() {
        let a11y = SuiteA11y::default();
        for kind in KINDS {
            assert_eq!(
                app_pal_with_accent(&a11y, kind, AccentChoice::Coral),
                app_pal(&a11y, kind),
                "{kind:?} coral identity"
            );
            let app = app_palette(kind);
            let teal = app_pal_with_accent(&a11y, kind, AccentChoice::Teal);
            assert_eq!(teal.accent, app.teal, "{kind:?} teal fill");
            assert_eq!(teal.accent_ink, app.teal, "{kind:?} teal ink");
            assert_eq!(teal.focus, app.teal, "{kind:?} teal focus");
            assert_eq!(
                teal.on_accent,
                app_palette_with_accent(kind, AccentChoice::Teal).on_accent,
                "{kind:?} on_accent"
            );
            assert!(
                contrast_ratio(teal.on_accent, teal.accent.blend_over(app.bg_bottom)) >= 4.5,
                "{kind:?} on_accent on teal = {:.2}",
                contrast_ratio(teal.on_accent, teal.accent.blend_over(app.bg_bottom))
            );
            assert!(
                contrast_ratio(teal.on_accent, teal.accent_top) >= 4.5,
                "{kind:?} on_accent on accent_top = {:.2}",
                contrast_ratio(teal.on_accent, teal.accent_top)
            );
            // Semantic inks survive every accent.
            let navy = app_pal_with_accent(&a11y, kind, AccentChoice::Navy);
            assert_eq!(teal.good, navy.good, "{kind:?} good");
            assert_eq!(teal.warn, navy.warn, "{kind:?} warn");
            assert_eq!(teal.danger, navy.danger, "{kind:?} danger");
        }
        // High contrast untouched by any accent.
        use ui::{AccessibilitySettings, HighContrastTheme, SystemPreferences};
        let settings = AccessibilitySettings {
            contrast: ContrastMode::Theme(HighContrastTheme::NightSky),
            ..Default::default()
        };
        let hc = SuiteA11y::new(settings, SystemPreferences::default());
        for kind in KINDS {
            for accent in [AccentChoice::Teal, AccentChoice::Navy] {
                assert_eq!(
                    app_pal_with_accent(&hc, kind, accent),
                    hc.palette(kind),
                    "{kind:?} {accent:?} HC untouched"
                );
            }
        }
    }

    #[test]
    fn ink_on_matches_legacy_per_app_copies() {
        // The exact body the eight per-app `theme.rs` copies
        // carried (byte-identical across Archive, Calculator,
        // Clipboard, Clock, Paint, Shell, Terminal, Text
        // Editor), kept here as the equivalence oracle: the
        // shared helper must return the identical colour for
        // every accent/surface pair, so migrating the 68
        // call sites is a no-visual-change dedup.
        fn legacy_ink_on(accent: Color, surface: Color) -> Color {
            let mut c = Color::rgb(accent.r, accent.g, accent.b);
            let toward =
                if surface.contrast_ratio(Color::BLACK) > surface.contrast_ratio(Color::WHITE) {
                    Color::BLACK
                } else {
                    Color::WHITE
                };
            for _ in 0..48 {
                if c.contrast_ratio(surface) >= 4.5 {
                    break;
                }
                c = c.lerp(toward, 0.08);
            }
            c
        }
        // Paint/Text Editor `deepen_for_white`, verbatim.
        fn legacy_deepen_for_white(accent: Color) -> Color {
            let mut c = Color::rgb(accent.r, accent.g, accent.b);
            for _ in 0..48 {
                if Color::WHITE.contrast_ratio(c) >= 4.5 {
                    break;
                }
                c = c.lerp(Color::BLACK, 0.08);
            }
            c
        }
        let accents = [
            Color::rgb(0xea, 0x58, 0x0c), // crab coral
            Color::rgb(0x0f, 0x76, 0x6e), // teal family
            Color::rgb(0x12, 0x2a, 0x45), // navy anchor
            Color::rgb(0xff, 0xe0, 0x66), // pale yellow
            Color::WHITE,
            Color::BLACK,
            Color::rgb(0x80, 0x80, 0x80),
            Color::rgb(0xd9, 0x26, 0x26),
            Color::rgb(0x00, 0x67, 0xc0),
            Color::rgb(0x2d, 0xc4, 0xb6),
            Color::rgb(0xf7, 0xf2, 0xe9).with_alpha(90),
        ];
        let surfaces = [
            Color::WHITE,
            Color::BLACK,
            Color::rgb(0xf7, 0xf2, 0xe9), // paper
            Color::rgb(0x12, 0x2a, 0x45), // navy chrome
            Color::rgb(0x0d, 0x1f, 0x36), // navy deep
            Color::rgb(0x80, 0x80, 0x80),
            Color::rgb(0x0b, 0x5e, 0x63), // teal deep
            Color::rgb(0xea, 0x58, 0x0c),
        ];
        for accent in accents {
            // deepen_for_white is ink_on on white, exactly.
            assert_eq!(
                ink_on(accent, Color::WHITE),
                legacy_deepen_for_white(accent),
                "deepen {accent:?}"
            );
            for surface in surfaces {
                let got = ink_on(accent, surface);
                assert_eq!(
                    got,
                    legacy_ink_on(accent, surface),
                    "ink_on({accent:?}, {surface:?})"
                );
                assert_eq!(got.a, 255, "opaque ink {accent:?} on {surface:?}");
            }
        }
        // Already-AA accent is returned unchanged (opaque);
        // a stepped result meets AA where the band is
        // reachable (white and navy surfaces here).
        assert_eq!(
            ink_on(Color::BLACK, Color::WHITE),
            Color::BLACK,
            "identity when already AA"
        );
        for surface in [Color::WHITE, Color::rgb(0x12, 0x2a, 0x45)] {
            let ink = ink_on(Color::rgb(0xff, 0xe0, 0x66), surface);
            assert!(
                ink.contrast_ratio(surface) >= 4.5,
                "AA on {surface:?}: {:.2}",
                ink.contrast_ratio(surface)
            );
        }
        // Crate-root re-export is the same function.
        assert_eq!(
            crate::ink_on(Color::rgb(0xea, 0x58, 0x0c), Color::WHITE),
            ink_on(Color::rgb(0xea, 0x58, 0x0c), Color::WHITE)
        );
    }

    #[test]
    fn proof2211_app_pal_resolved_system_a11y() {
        use ui::{AccessibilitySettings, SystemPreferences};
        // System HC + explicit reduced transparency: HC wins
        // verbatim (was discarded for the opaque bridge).
        let settings = AccessibilitySettings {
            reduced_transparency: Preference::On,
            ..Default::default()
        };
        let system = SystemPreferences {
            high_contrast: true,
            ..Default::default()
        };
        let a11y = SuiteA11y::new(settings, system);
        assert_eq!(
            app_pal(&a11y, ThemeKind::Glass),
            a11y.palette(ThemeKind::Glass)
        );
        // System reduced transparency: opaque bridge keeps
        // teal info (was neutral resolved palette).
        let a11y = SuiteA11y::new(
            AccessibilitySettings::default(),
            SystemPreferences {
                reduced_transparency: true,
                ..Default::default()
            },
        );
        let pal = app_pal(&a11y, ThemeKind::Glass);
        assert_eq!(pal.info, app_palette(ThemeKind::Glass).teal);
        assert_eq!(pal.bg.a, 255);
        // Env accent grammar is family names only.
        assert_eq!(resolve_accent(Some("#0F766E"), ""), AccentChoice::Coral);
        assert_eq!(resolve_accent(Some("teal"), ""), AccentChoice::Teal);
    }

    #[test]
    fn proof2211_accent_setting_refuses_padded_hex() {
        // Canonical persisted hex only: whitespace padding
        // (however long) is not a spelling any writer emits,
        // and must not be trimmed/scanned into acceptance.
        assert_eq!(
            AccentChoice::from_setting("#EA580C"),
            Some(AccentChoice::Coral)
        );
        assert_eq!(AccentChoice::from_setting(" #EA580C "), None);
        assert_eq!(
            AccentChoice::from_setting(&format!("{}#EA580C", " ".repeat(100_000))),
            None
        );
        assert_eq!(AccentChoice::from_setting(&"x".repeat(100_000)), None);
    }
}

#[cfg(test)]
mod hostile_palette_tests {
    use super::*;

    #[test]
    fn oversized_accent_config_ignored_whole() {
        let mut text = String::from("[appearance]\naccent = \"teal\"\n");
        while text.len() <= crate::density::MAX_CONFIG_BYTES {
            text.push_str("# padding padding padding\n");
        }
        assert_eq!(accent_from_config_str(&text), AccentChoice::Coral);
        assert_eq!(
            accent_from_config_str("[appearance]\naccent = \"teal\"\n"),
            AccentChoice::Teal
        );
    }
}
