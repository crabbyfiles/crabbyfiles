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

use foundation::Color;
use ui::ThemeKind;

use crate::chrome;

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
    /// surfaces (from [`crate::chrome::palette`]).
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
}
