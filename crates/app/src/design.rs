//! Files design system: the distinct Crabby look for the flagship
//! file manager, derived from the shared [`Theme`] so every user
//! customization (accent colour, density, radius, font scale,
//! high contrast) flows through instead of being hard-coded here.
//!
//! Direction (Roshan, 2026-12-26, distinct-format reference):
//! deep navy sidebar, warm cream canvas in Light, coral accent
//! used sparingly (active pill, tab underline, primary marks),
//! a floating command pill for navigation/address/search,
//! rounded cards, and a *small* crab mark (20px, never a tile).
//! Dark keeps the navy identity instead of neutral charcoal;
//! Glass is translucent navy over a deep-sea gradient.
//!
//! Geometry is deliberately untouched: hit rects, tab strip,
//! toolbar fields, sidebar rows and listing geometry stay exactly
//! where the tested layout puts them. This module only supplies
//! colours/radii/marks, so the overhaul cannot drift draw and
//! hit-testing apart.

use foundation::{Color, Point, Rect};
use render::Painter;
use ui::{Theme, ThemeKind};

/// Small crab mark size. The old oversized logo tile is gone;
/// 20px matches native titlebar/sidebar icon scale.
pub(crate) const LOGO_PX: f32 = 20.0;
/// Window corner radius the whole frame is clipped to, so the
/// background can never paint square corners inside a rounded
/// host window.
pub(crate) const WINDOW_RADIUS: f32 = 14.0;

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct FilesDesign {
    pub kind: ThemeKind,
    /// Warm cream (Light) / deep navy-charcoal (Dark) / sea (Glass).
    pub canvas: Color,
    pub canvas_bottom: Color,
    /// Floating command-pill fill + hairline.
    pub command: Color,
    pub command_border: Color,
    /// Address/search field fill inside the command pill.
    pub field: Color,
    /// Listing/preview card fill.
    pub card: Color,
    pub card_border: Color,
    /// Navy sidebar gradient + ink that stays AA on it.
    pub sidebar_top: Color,
    pub sidebar_bottom: Color,
    pub sidebar_ink: Color,
    pub sidebar_muted: Color,
    pub sidebar_hover: Color,
    /// Active sidebar pill: the user's accent, deepened until
    /// white text on it clears WCAG AA for any chosen colour.
    pub sidebar_active: Color,
    pub sidebar_active_ink: Color,
    /// Coral/accent for sparing marks (underline, dots, focus).
    pub accent: Color,
    pub radius_card: f32,
    pub radius_pill: f32,
    pub radius_row: f32,
}

fn hex(v: u32) -> Color {
    Color::from_argb_u32(0xff00_0000 | v)
}

/// Deepen `accent` toward black until white text on it is AA.
/// Any user colour works: pale yellows become a readable amber,
/// saturated hues keep their identity.
fn active_pill(accent: Color) -> Color {
    let mut c = Color::rgb(accent.r, accent.g, accent.b);
    for _ in 0..40 {
        if Color::WHITE.contrast_ratio(c) >= 4.5 {
            break;
        }
        c = c.lerp(Color::BLACK, 0.08);
    }
    c
}

impl FilesDesign {
    /// Cached derivation: draw code asks per row/cell/button, and
    /// the active-pill contrast search must not rerun per element
    /// per frame. Keyed on everything the tokens derive from
    /// (kind, accent, radii); a settings change misses and
    /// recomputes exactly once.
    pub(crate) fn from_theme(t: &Theme) -> Self {
        use std::cell::Cell;
        thread_local! {
            static CACHE: Cell<Option<(u64, FilesDesign)>> = const { Cell::new(None) };
        }
        let key = ((t.kind as u64) << 56)
            | ((t.accent.r as u64) << 40)
            | ((t.accent.g as u64) << 32)
            | ((t.accent.b as u64) << 24)
            | ((t.radius_lg.to_bits() as u64 & 0xfff) << 12)
            | (t.radius_md.to_bits() as u64 & 0xfff);
        if let Some((k, d)) = CACHE.with(|c| c.get()) {
            if k == key {
                return d;
            }
        }
        let d = Self::derive(t);
        CACHE.with(|c| c.set(Some((key, d))));
        d
    }

    fn derive(t: &Theme) -> Self {
        // Radius follows the density metrics the user picked,
        // clamped to the modern range (never square, never blob).
        let radius_card = (t.radius_lg + 6.0).clamp(10.0, 20.0);
        let radius_row = (t.radius_md + 4.0).clamp(8.0, 14.0);
        let accent = t.accent;
        match t.kind {
            ThemeKind::Light => Self {
                kind: t.kind,
                // Warm cream, faintly tinted by the chosen accent
                // so a violet accent does not sit on orange paper.
                canvas: hex(0xfaf6ef).lerp(accent, 0.03),
                canvas_bottom: hex(0xf5efe4).lerp(accent, 0.04),
                command: Color::WHITE,
                command_border: hex(0xe8e0d2),
                field: hex(0xfaf6ef).lerp(accent, 0.03),
                card: Color::WHITE,
                card_border: hex(0xe9e2d4),
                sidebar_top: hex(0x0d2650),
                sidebar_bottom: hex(0x071633),
                sidebar_ink: hex(0xf4f7ff),
                sidebar_muted: hex(0xa9bcd9),
                sidebar_hover: Color::WHITE.with_alpha(26),
                sidebar_active: active_pill(accent),
                sidebar_active_ink: Color::WHITE,
                accent,
                radius_card,
                radius_pill: 18.0,
                radius_row,
            },
            ThemeKind::Dark => Self {
                kind: t.kind,
                canvas: hex(0x0b1526),
                canvas_bottom: hex(0x081020),
                command: hex(0x14233d),
                command_border: hex(0x24365a),
                field: hex(0x1b2e4f),
                card: hex(0x101e35),
                card_border: hex(0x22345a),
                sidebar_top: hex(0x0a1e42),
                sidebar_bottom: hex(0x050f24),
                sidebar_ink: hex(0xf4f7ff),
                sidebar_muted: hex(0xa9bcd9),
                sidebar_hover: Color::WHITE.with_alpha(28),
                sidebar_active: active_pill(accent),
                sidebar_active_ink: Color::WHITE,
                accent,
                radius_card,
                radius_pill: 18.0,
                radius_row,
            },
            ThemeKind::Glass => Self {
                kind: t.kind,
                canvas: hex(0x10263f),
                canvas_bottom: hex(0x081426),
                command: Color::rgb(0x1a, 0x34, 0x58).with_alpha(190),
                command_border: Color::WHITE.with_alpha(56),
                field: Color::WHITE.with_alpha(30),
                card: Color::rgb(0x16, 0x2c, 0x47).with_alpha(215),
                card_border: Color::WHITE.with_alpha(48),
                sidebar_top: Color::rgb(0x0d, 0x26, 0x50).with_alpha(205),
                sidebar_bottom: Color::rgb(0x07, 0x16, 0x33).with_alpha(225),
                sidebar_ink: hex(0xf4f7ff),
                sidebar_muted: hex(0xb9cbe6),
                sidebar_hover: Color::WHITE.with_alpha(34),
                sidebar_active: active_pill(accent),
                sidebar_active_ink: Color::WHITE,
                accent,
                radius_card: radius_card.max(14.0),
                radius_pill: 18.0,
                radius_row,
            },
        }
    }

    pub(crate) fn is_light(&self) -> bool {
        self.kind == ThemeKind::Light
    }
}

/// The small crab mark: coral body, eye stalks, claws, legs.
/// Drawn vectorially at any size; designed for [`LOGO_PX`].
/// `ink` is the body colour (accent), eyes stay paper-white.
pub(crate) fn draw_crab_mark(p: &mut Painter, r: Rect, ink: Color) {
    let (x, y, w, h) = (r.left(), r.top(), r.width(), r.height());
    let cx = x + w / 2.0;
    // Legs: three short strokes each side, under the body.
    for i in 0..3 {
        let t = i as f32;
        let ly = y + h * (0.58 + t * 0.13);
        p.line(
            Point::new(cx - w * 0.28, ly),
            Point::new(x + w * 0.04, ly + h * 0.10),
            (w * 0.07).max(1.2),
            ink,
        );
        p.line(
            Point::new(cx + w * 0.28, ly),
            Point::new(x + w * 0.96, ly + h * 0.10),
            (w * 0.07).max(1.2),
            ink,
        );
    }
    // Claws.
    p.circle(Point::new(x + w * 0.14, y + h * 0.30), w * 0.15, ink);
    p.circle(Point::new(x + w * 0.86, y + h * 0.30), w * 0.15, ink);
    p.circle(
        Point::new(x + w * 0.20, y + h * 0.24),
        w * 0.07,
        Color::WHITE.with_alpha(0),
    );
    // Body: wide rounded shell.
    p.rounded_rect(
        Rect::new(x + w * 0.18, y + h * 0.34, w * 0.64, h * 0.46),
        w * 0.24,
        ink,
    );
    // Eye stalks + eyes.
    for dx in [-0.13f32, 0.13] {
        p.line(
            Point::new(cx + w * dx, y + h * 0.38),
            Point::new(cx + w * dx, y + h * 0.20),
            (w * 0.06).max(1.1),
            ink,
        );
        p.circle(
            Point::new(cx + w * dx, y + h * 0.17),
            w * 0.085,
            Color::WHITE,
        );
        p.circle(
            Point::new(cx + w * dx, y + h * 0.17),
            w * 0.04,
            hex(0x14233d),
        );
    }
}

/// Nearby share dialog tokens: surfaces/ink/teal resolve through
/// the shared `app_palette` single owner (same tokens Media, PDF,
/// Tasks, Store, Shell draw from — no per-dialog palette copy),
/// while the primary-action pill derives AA from the user's own
/// accent exactly like the sidebar active pill. High contrast
/// wins verbatim: every token then comes from the theme itself.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct NearbyDesign {
    pub surface_top: Color,
    pub surface_bottom: Color,
    pub card: Color,
    pub ink: Color,
    pub muted: Color,
    pub line: Color,
    /// Navy header band (chrome tokens) + ink that is AA on it.
    pub header_top: Color,
    pub header_bottom: Color,
    pub header_ink: Color,
    pub header_muted: Color,
    /// Selected device row: teal wash + teal edge.
    pub selected: Color,
    pub selected_edge: Color,
    pub hover: Color,
    /// Primary action (Send / Accept): user accent deepened to AA.
    pub action: Color,
    pub action_ink: Color,
    pub danger: Color,
    pub danger_ink: Color,
    pub shadow: Color,
    pub radius_card: f32,
    pub radius_row: f32,
}

impl NearbyDesign {
    /// Cached like [`FilesDesign::from_theme`]: the AA accent
    /// search and palette resolve run once per (theme, accent,
    /// contrast) change, never per row/frame.
    pub(crate) fn from_theme(t: &Theme, high_contrast: bool) -> Self {
        use std::cell::Cell;
        thread_local! {
            static CACHE: Cell<Option<(u64, NearbyDesign)>> = const { Cell::new(None) };
        }
        let key = ((t.kind as u64) << 56)
            | ((high_contrast as u64) << 55)
            | ((t.accent.r as u64) << 40)
            | ((t.accent.g as u64) << 32)
            | ((t.accent.b as u64) << 24)
            | ((t.radius_lg.to_bits() as u64 & 0xfff) << 12)
            | (t.radius_md.to_bits() as u64 & 0xfff);
        if let Some((k, d)) = CACHE.with(|c| c.get()) {
            if k == key {
                return d;
            }
        }
        let d = Self::derive(t, high_contrast);
        CACHE.with(|c| c.set(Some((key, d))));
        d
    }

    fn derive(t: &Theme, high_contrast: bool) -> Self {
        let radius_card = (t.radius_lg + 6.0).clamp(10.0, 20.0);
        let radius_row = (t.radius_md + 4.0).clamp(8.0, 14.0);
        if high_contrast {
            // Accessibility palette verbatim — no tinting over it.
            return Self {
                surface_top: t.background,
                surface_bottom: t.background,
                card: t.surface,
                ink: t.text,
                muted: t.text_muted,
                line: t.border,
                header_top: t.surface,
                header_bottom: t.surface,
                header_ink: t.text,
                header_muted: t.text_muted,
                selected: t.surface_selected,
                selected_edge: t.focus_ring,
                hover: t.surface_hover,
                action: t.accent,
                action_ink: t.accent_text,
                danger: t.danger,
                danger_ink: t.danger_text,
                shadow: t.shadow,
                radius_card,
                radius_row,
            };
        }
        let pal = crabby_suite_ui::app_palette(t.kind);
        Self {
            surface_top: pal.content,
            surface_bottom: pal.bg_bottom,
            card: pal.card,
            ink: pal.ink,
            muted: pal.muted,
            line: pal.line,
            header_top: pal.chrome,
            header_bottom: pal.chrome_bottom,
            header_ink: Color::WHITE,
            header_muted: hex(0xa9bcd9),
            selected: pal.teal_soft,
            selected_edge: pal.teal,
            hover: pal.teal_soft,
            action: active_pill(t.accent),
            action_ink: Color::WHITE,
            danger: t.danger,
            danger_ink: t.danger_text,
            shadow: pal.shadow,
            radius_card,
            radius_row,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn themes() -> Vec<Theme> {
        let mut out = vec![Theme::light(), Theme::dark(), Theme::glass()];
        for base in [Theme::light(), Theme::dark(), Theme::glass()] {
            for accent in [
                Color::rgb(0xea, 0x58, 0x0c),
                Color::rgb(0xf5, 0x9e, 0x0b),
                Color::rgb(0xff, 0xff, 0x00),
                Color::rgb(0x7c, 0x3a, 0xed),
                Color::rgb(0x0f, 0x76, 0x6e),
                Color::WHITE,
            ] {
                out.push(base.with_accent(accent));
            }
        }
        out
    }

    #[test]
    fn sidebar_ink_is_aa_on_navy_for_every_accent() {
        for t in themes() {
            let d = FilesDesign::from_theme(&t);
            for bg in [d.sidebar_top, d.sidebar_bottom] {
                let eff = bg.blend_over(d.canvas);
                assert!(
                    d.sidebar_ink.contrast_ratio(eff) >= 4.5,
                    "{:?} ink on navy",
                    d.kind
                );
                assert!(
                    d.sidebar_muted.contrast_ratio(eff) >= 4.5,
                    "{:?} muted on navy = {:.2}",
                    d.kind,
                    d.sidebar_muted.contrast_ratio(eff)
                );
            }
            // Active pill: white text AA whatever accent was picked.
            assert!(
                d.sidebar_active_ink.contrast_ratio(d.sidebar_active) >= 4.5,
                "{:?} active pill",
                d.kind
            );
        }
    }

    #[test]
    fn light_is_cream_and_navy_dark_keeps_navy_identity() {
        let l = FilesDesign::from_theme(&Theme::light());
        assert!(l.canvas.r > 0xf0 && l.canvas.b < l.canvas.r, "warm cream");
        assert!(l.sidebar_top.b > l.sidebar_top.r, "navy sidebar");
        let d = FilesDesign::from_theme(&Theme::dark());
        assert!(d.canvas.b > d.canvas.r, "dark canvas is navy, not grey");
        let g = FilesDesign::from_theme(&Theme::glass());
        assert!(
            g.command.a < 255 && g.sidebar_top.a < 255,
            "glass translucent"
        );
    }

    #[test]
    fn logo_is_small_and_radii_are_modern() {
        assert!(LOGO_PX <= 20.0);
        for t in themes() {
            let d = FilesDesign::from_theme(&t);
            assert!((10.0..=20.0).contains(&d.radius_card));
            assert!((8.0..=14.0).contains(&d.radius_row));
            assert_eq!(d.radius_pill, 18.0);
        }
        assert_eq!(WINDOW_RADIUS, 14.0);
    }

    #[test]
    fn accent_choice_recolors_active_pill() {
        let orange =
            FilesDesign::from_theme(&Theme::light().with_accent(Color::rgb(0xea, 0x58, 0x0c)));
        let violet =
            FilesDesign::from_theme(&Theme::light().with_accent(Color::rgb(0x7c, 0x3a, 0xed)));
        assert_ne!(orange.sidebar_active, violet.sidebar_active);
        assert!(orange.sidebar_active.r > orange.sidebar_active.b);
        assert!(violet.sidebar_active.b > violet.sidebar_active.r);
    }

    #[test]
    fn nearby_tokens_come_from_shared_app_palette() {
        for t in [Theme::light(), Theme::dark(), Theme::glass()] {
            let d = NearbyDesign::from_theme(&t, false);
            let pal = crabby_suite_ui::app_palette(t.kind);
            assert_eq!(d.surface_top, pal.content);
            assert_eq!(d.header_top, pal.chrome);
            assert_eq!(d.selected_edge, pal.teal);
            assert_eq!(d.ink, pal.ink);
            // Header ink + action ink AA for every accent.
            assert!(
                d.header_ink
                    .contrast_ratio(d.header_top.blend_over(d.surface_top))
                    >= 4.5
            );
            assert!(d.action_ink.contrast_ratio(d.action) >= 4.5);
        }
        // Pale accent still yields an AA action pill.
        let pale = NearbyDesign::from_theme(&Theme::light().with_accent(Color::WHITE), false);
        assert!(pale.action_ink.contrast_ratio(pale.action) >= 4.5);
    }

    #[test]
    fn nearby_high_contrast_wins_verbatim() {
        let t = Theme::dark();
        let d = NearbyDesign::from_theme(&t, true);
        assert_eq!(d.surface_top, t.background);
        assert_eq!(d.ink, t.text);
        assert_eq!(d.action, t.accent);
        assert_eq!(d.selected_edge, t.focus_ring);
    }
}
