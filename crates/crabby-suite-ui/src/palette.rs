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

use foundation::Color;
use ui::{ContrastMode, Preference, ThemeKind};

use crate::a11y::SuiteA11y;
use crate::chrome::{self, Pal};

// Brand anchors for the surface derivations below. Private:
// apps read the resolved `color.*` tokens, not the anchors.
const NAVY: Color = Color::rgb(0x12, 0x2a, 0x45);
const NAVY_DEEP: Color = Color::rgb(0x0d, 0x1f, 0x36);
const PAPER: Color = Color::rgb(0xf7, 0xf2, 0xe9);
const PAPER_CARD: Color = Color::rgb(0xff, 0xfd, 0xf8);
/// Deep teal secondary accent, always blended with the suite
/// palette's `info` token (never a per-app palette).
const TEAL_DEEP: Color = Color::rgb(0x0b, 0x5e, 0x63);
const TEAL_BRIGHT: Color = Color::rgb(0x2d, 0xc4, 0xb6);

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
    /// `color.elevation.shadow` — floating-surface shadow colour (from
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
    let resolved = a11y.palette(kind);
    let base = chrome::palette(kind);
    if resolved == base {
        // No accessibility override in play.
        return Pal::from_app_palette(&app_palette(kind), &base);
    }
    let settings = a11y.settings();
    if kind == ThemeKind::Glass
        && matches!(settings.reduced_transparency, Preference::On)
        && !matches!(settings.contrast, ContrastMode::Theme(_))
    {
        return opaque_pal(Pal::from_app_palette(&app_palette(kind), &base));
    }
    // High contrast (or a system-resolved override this
    // bridge cannot see): the a11y token set wins verbatim.
    resolved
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
            // theme-switcher track (key_op over chrome) and
            // its active segment (surface3 over the track).
            let chrome = pal.chrome_bottom.blend_over(bg);
            let sidebar = pal.sidebar.blend_over(bg);
            let track = pal.key_op.blend_over(chrome);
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
}
