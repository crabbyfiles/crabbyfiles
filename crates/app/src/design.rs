//! Files design: consumes the shared unified theme engine
//! (`crabby_suite_ui::theme`) — no hardcoded look here. Default
//! Auto = B Soft Light / A Sleek Dark / D Glass, native-first,
//! clean not clumsy (Roshan 2026-12-26). Geometry untouched:
//! hit rects stay where tested layout puts them; this module
//! only supplies resolved tokens.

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
    pub accent_text: Color,
    pub ink: Color,
    pub muted: Color,
    pub selected: Color,
    pub selected_edge: Color,
    pub focus: Color,
    pub radius_card: f32,
    pub radius_pill: f32,
    pub radius_row: f32,
    pub border_width: f32,
    pub resolved: crabby_suite_ui::theme::ResolvedTheme,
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
        Self::from_theme_id(t, "auto", false, false, false, false)
    }

    /// Resolve through the shared theme engine. Env
    /// `CRABBY_THEME_ID`/`CRABBY_DENSITY` override for live
    /// switching/screenshots; settings id otherwise.
    /// `accent_customized`: only an explicitly chosen accent
    /// overrides the theme's own accent identity. The default
    /// accent (#EA580C) must not flatten Sleek teal / Swiss red /
    /// Brutalist coral into one orange (Remy review #1522).
    /// `compact`: the user's real density setting, not env-only.
    pub(crate) fn from_theme_id(
        t: &Theme,
        theme_id: &str,
        high_contrast: bool,
        reduce_motion: bool,
        accent_customized: bool,
        compact: bool,
    ) -> Self {
        use crabby_suite_ui::theme::{resolve, ThemeDensity, ThemeId};
        // Env read once per process, not per design() call.
        use std::sync::OnceLock;
        static ENV: OnceLock<(Option<ThemeId>, Option<ThemeDensity>)> = OnceLock::new();
        let (env_id, env_density) = *ENV.get_or_init(|| {
            (
                std::env::var("CRABBY_THEME_ID")
                    .ok()
                    .and_then(|v| ThemeId::from_id(&v)),
                std::env::var("CRABBY_DENSITY")
                    .ok()
                    .and_then(|v| ThemeDensity::from_id(&v)),
            )
        });
        let id = env_id.unwrap_or_else(|| ThemeId::from_id(theme_id).unwrap_or(ThemeId::Auto));
        let density = env_density.unwrap_or(if compact {
            ThemeDensity::Compact
        } else {
            ThemeDensity::Comfortable
        });
        // Cached resolve: draw asks per element; key covers
        // theme/mode/density/accent/a11y. Perf: one resolve per
        // appearance change, never per row/frame.
        use std::cell::Cell;
        thread_local! {
            static CACHE: Cell<Option<(u64, crabby_suite_ui::theme::ResolvedTheme)>> =
                const { Cell::new(None) };
        }
        let key = ((id as u64) << 56)
            | ((t.kind as u64) << 52)
            | ((density as u64) << 50)
            | ((high_contrast as u64) << 49)
            | ((reduce_motion as u64) << 48)
            | ((accent_customized as u64) << 47)
            | if accent_customized {
                ((t.accent.r as u64) << 32) | ((t.accent.g as u64) << 16) | t.accent.b as u64
            } else {
                0
            };
        let r = match CACHE.with(|c| c.get()) {
            Some((k, r)) if k == key => r,
            _ => {
                let r = resolve(
                    id,
                    t.kind,
                    density,
                    accent_customized.then_some(t.accent),
                    high_contrast,
                    reduce_motion,
                );
                CACHE.with(|c| c.set(Some((key, r))));
                r
            }
        };
        Self {
            kind: t.kind,
            canvas: r.canvas,
            canvas_bottom: r.canvas_bottom,
            command: r.command,
            command_border: r.command_border,
            field: r.field,
            card: r.card,
            card_border: r.card_border,
            sidebar_top: r.sidebar_top,
            sidebar_bottom: r.sidebar_bottom,
            sidebar_ink: r.sidebar_ink,
            sidebar_muted: r.sidebar_muted,
            sidebar_hover: r.sidebar_hover,
            sidebar_active: r.active,
            sidebar_active_ink: r.active_ink,
            accent: r.accent,
            accent_text: r.accent_text,
            ink: r.ink,
            muted: r.muted,
            selected: r.selected,
            selected_edge: r.selected_edge,
            focus: r.focus,
            radius_card: r.radius_card,
            radius_pill: r.radius_pill,
            radius_row: r.radius_row,
            border_width: r.border_width,
            resolved: r,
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
    fn sidebar_ink_is_aa_for_every_accent() {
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
    fn default_auto_is_b_light_a_dark_d_glass() {
        use crabby_suite_ui::theme::ThemeId;
        assert_eq!(
            FilesDesign::from_theme(&Theme::light()).resolved.id,
            ThemeId::Soft
        );
        assert_eq!(
            FilesDesign::from_theme(&Theme::dark()).resolved.id,
            ThemeId::Sleek
        );
        let g = FilesDesign::from_theme(&Theme::glass());
        assert_eq!(g.resolved.id, ThemeId::Glass);
        assert!(g.command.a < 255, "glass translucent");
        // Every built-in resolves in Files with AA sidebar ink.
        for id in ThemeId::BUILTINS {
            let d =
                FilesDesign::from_theme_id(&Theme::light(), id.id(), false, false, false, false);
            assert_eq!(d.resolved.id, id);
            assert!(
                d.sidebar_ink
                    .contrast_ratio(d.sidebar_top.blend_over(d.canvas))
                    >= 4.5
            );
        }
    }

    #[test]
    fn logo_is_small_and_radii_are_modern() {
        assert!(LOGO_PX <= 20.0);
        for t in themes() {
            let d = FilesDesign::from_theme(&t);
            assert!((0.0..=20.0).contains(&d.radius_card));
            assert!((0.0..=14.0).contains(&d.radius_row));
        }
        assert_eq!(WINDOW_RADIUS, 14.0);
    }

    #[test]
    fn accent_choice_recolors_active_pill() {
        let orange = FilesDesign::from_theme_id(
            &Theme::light().with_accent(Color::rgb(0xea, 0x58, 0x0c)),
            "auto",
            false,
            false,
            true,
            false,
        );
        let violet = FilesDesign::from_theme_id(
            &Theme::light().with_accent(Color::rgb(0x7c, 0x3a, 0xed)),
            "auto",
            false,
            false,
            true,
            false,
        );
        // Default (uncustomized) accent keeps per-theme identity:
        // Sleek stays teal even though Theme accent is orange.
        let sleek = FilesDesign::from_theme_id(
            &Theme::dark().with_accent(Color::rgb(0xea, 0x58, 0x0c)),
            "crabby.sleek",
            false,
            false,
            false,
            false,
        );
        assert!(
            sleek.accent.g > sleek.accent.r,
            "sleek teal, not default orange"
        );
        // Density setting reaches resolution.
        let compact =
            FilesDesign::from_theme_id(&Theme::light(), "auto", false, false, false, true);
        assert!(compact.resolved.row_height < orange.resolved.row_height);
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
