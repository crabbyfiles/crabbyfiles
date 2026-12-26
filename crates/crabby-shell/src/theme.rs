//! Shell design tokens: the unified Crabby look for the
//! desktop shell — navy taskbar/panels in every theme with
//! an accent hairline, coral primary / teal secondary, a
//! floating taskbar pill with the shared 18px crab mark
//! (no tile, no local copy), opaque clipped rounded cards
//! in every theme, and Glass translucency on chrome /
//! panels / pill only, never on content cards.
//!
//! Every surface/ink token resolves from the shared owners
//! first: `crabby_suite_ui::app_palette_with_accent`
//! (`color.*`, accent family from the shell's accent
//! setting classified by the shared
//! [`AccentChoice::from_color`] / `from_setting` grammar,
//! or `load_shared_accent` for the QA override) and
//! `crabby_suite_ui::chrome::palette` for the semantic
//! good/warn/danger tokens. This module only chooses which
//! shared token fills which shell role. The [`Pal`] for
//! suite components comes from the shared
//! `app_pal_with_accent` bridge — no local palette fork,
//! and high contrast is never overridden. One bridge gap
//! is repaired here, not forked: the shared bridge sets
//! `Pal::key_op` to a white chrome-track wash (its docs
//! name Calculator's `Btn::Op` keys as the case that does
//! not read on it; shell secondary pill/key surfaces read
//! through the same slot), so [`ShellDesign::pal`]
//! re-points `key_op` at the teal secondary surface,
//! exactly as Clock/Clipboard repaired it locally.
//! Flagged to the chief as a shared-bridge inconsistency.
//!
//! Token naming mirrors the shared scheme
//! (`color.surface.*` / `space.*` / `radius.*` /
//! `motion.*` / `density.*`); spacing is NOT mirrored —
//! draw code reads `suite::space::*` and
//! `density_metrics()` from the shared owner directly.
//! Radii are the shared density radii plus a fixed offset,
//! clamped (same policy as the sibling overhauls; the
//! shared scale is deliberately tighter than the overhaul
//! bar — flagged to the chief as a unified-system
//! inconsistency).
//!
//! The shell's exact accent colour (Settings
//! orange/blue/green/purple, `ShellConfig` hex) still
//! drives the active pill / hairline / mark, deepened
//! until white text on it meets AA; the shared family
//! tokens drive the palette accent roles. That split is
//! the shell's pre-existing customizable-accent behaviour,
//! kept deliberately and flagged in the overhaul report.

use crabby_suite_ui::chrome::{self as suite, Pal};
use crabby_suite_ui::AccentChoice;
use foundation::Color;
use ui::ThemeKind;

/// `density.logo` — small crab mark size (16–20px bar; no
/// tile). Matches the sibling overhauls.
pub(crate) const LOGO_PX: f32 = 18.0;
/// Floating taskbar pill inset from the screen edges
/// (visual only; hit geometry is unchanged).
pub(crate) const TASKBAR_INSET: f32 = 8.0;

/// The accent family for QA renders: `CRABBY_SHELL_ACCENT`
/// override (family name or canonical `#rrggbb`, shared
/// grammar), else the shared loader. Live shell draws
/// classify the Settings/config accent instead (see
/// [`ShellDesign::from`]).
pub(crate) fn load_accent() -> AccentChoice {
    if let Ok(v) = std::env::var("CRABBY_SHELL_ACCENT") {
        if let Some(choice) = AccentChoice::from_setting(v.trim()) {
            return choice;
        }
    }
    crabby_suite_ui::load_shared_accent()
}

/// Move `accent` until it reads as text (AA) on `surface`:
/// darken on light surfaces, lighten on dark ones. Same
/// derivation the sibling overhauls use.
fn ink_on(accent: Color, surface: Color) -> Color {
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

/// Accent fill deepened until white text on it meets AA,
/// for any exact accent colour.
pub(crate) fn active_pill(accent: Color) -> Color {
    let mut c = Color::rgb(accent.r, accent.g, accent.b);
    for _ in 0..40 {
        if Color::WHITE.contrast_ratio(c) >= 4.5 {
            break;
        }
        c = c.lerp(Color::BLACK, 0.08);
    }
    c
}

/// Derived shell tokens for one (kind, accent, density)
/// combination. Cheap to copy; derivation is cached.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct ShellDesign {
    pub kind: ThemeKind,
    pub accent: AccentChoice,
    // color.surface.*
    /// Navy chrome band / taskbar pill (translucent in
    /// Glass, opaque otherwise).
    pub surface_chrome: Color,
    pub surface_chrome_bottom: Color,
    pub chrome: Color,
    pub chrome_bottom: Color,
    /// Navy panel surface (Start/search/quick/notification/
    /// switcher/dialogs): opaque Light/Dark, translucent
    /// Glass (panels are chrome-class in the Glass rule).
    pub surface_panel: Color,
    /// Navy sidebar / secondary panel surface.
    pub surface_sidebar: Color,
    pub sidebar: Color,
    /// Opaque content-card fill in every theme (Glass rule:
    /// cards never go translucent). Blended, never
    /// alpha-forced: the shared Dark/Glass card token is a
    /// translucent white overlay.
    pub surface_card: Color,
    pub surface_card_hover: Color,
    /// Inset field fill (search fields).
    pub surface_field: Color,
    /// Secondary pill/key fills (shared `key`/`key_op`).
    pub surface_key: Color,
    pub surface_key_op: Color,
    // color.ink.* / color.accent.*
    pub on_chrome: Color,
    pub on_chrome_muted: Color,
    pub ink: Color,
    pub muted: Color,
    pub faint: Color,
    pub border: Color,
    pub border_strong: Color,
    pub hover: Color,
    pub pressed: Color,
    pub selected: Color,
    /// Exact-accent active pill (white text AA) + hairline
    /// / mark strength on navy.
    pub active_pill: Color,
    pub accent_fill: Color,
    pub accent_mark: Color,
    pub accent_soft: Color,
    pub on_accent: Color,
    pub focus: Color,
    pub teal: Color,
    pub teal_soft: Color,
    pub good: Color,
    pub warn: Color,
    pub danger: Color,
    pub shadow: Color,
    // radius.* (shared density radii + offset, clamped)
    pub radius_control: f32,
    pub radius_card: f32,
    pub radius_dialog: f32,
    pub radius_taskbar: f32,
    pub radius_pill: f32,
    // motion.* (ms; collapse under reduced motion)
    pub motion_fast_ms: u32,
    pub motion_base_ms: u32,
}

impl ShellDesign {
    /// Live-shell entry: classify the exact Settings/config
    /// accent into its shared family, keep the exact colour
    /// for the active pill.
    pub(crate) fn from(kind: ThemeKind, accent: Color) -> Self {
        Self::derive(kind, AccentChoice::from_color(accent), accent, false, false)
    }

    /// Cached derivation: draw code asks every frame, and
    /// the accent contrast searches must not rerun per
    /// frame. Keyed on everything the tokens derive from.
    pub(crate) fn derive(
        kind: ThemeKind,
        accent: AccentChoice,
        exact_accent: Color,
        reduced_transparency: bool,
        reduced_motion: bool,
    ) -> Self {
        use std::cell::Cell;
        thread_local! {
            static CACHE: Cell<Option<(u64, ShellDesign)>> = const { Cell::new(None) };
        }
        let m = crabby_suite_ui::density_metrics();
        let exact = ((exact_accent.r as u64) << 16)
            | ((exact_accent.g as u64) << 8)
            | exact_accent.b as u64;
        let key = ((kind as u64) << 62)
            | ((accent as u64) << 60)
            | (exact << 36)
            | ((m.radius_lg.to_bits() as u64 & 0xfff) << 20)
            | ((m.space_md.to_bits() as u64 & 0xfff) << 8)
            | ((reduced_transparency as u64) << 1)
            | (reduced_motion as u64);
        if let Some((k, d)) = CACHE.with(|c| c.get()) {
            if k == key {
                return d;
            }
        }
        let d = Self::build(
            kind,
            accent,
            exact_accent,
            reduced_transparency,
            reduced_motion,
            &m,
        );
        CACHE.with(|c| c.set(Some((key, d))));
        d
    }

    fn build(
        kind: ThemeKind,
        accent: AccentChoice,
        exact_accent: Color,
        reduced_transparency: bool,
        reduced_motion: bool,
        m: &crabby_suite_ui::Metrics,
    ) -> Self {
        let app = crabby_suite_ui::app_palette_with_accent(kind, accent);
        let sem = suite::palette(kind);
        let glass = kind == ThemeKind::Glass;
        let chrome_alpha = |c: Color| {
            if reduced_transparency {
                c.with_alpha(255)
            } else {
                c
            }
        };
        let radius_card = (m.radius_lg + 6.0).clamp(12.0, 18.0);
        let radius_control = (m.radius_md + 4.0).clamp(8.0, 12.0);
        let radius_dialog = (m.radius_xl + 4.0).clamp(14.0, 20.0);
        let (motion_fast_ms, motion_base_ms) = if reduced_motion { (0, 0) } else { (120, 200) };
        // Panel base the cards sit on, opaque form for
        // blending (Glass panel itself stays translucent).
        let panel_opaque = app.chrome.blend_over(app.bg_bottom.with_alpha(255));
        let sidebar_opaque = app.sidebar.blend_over(app.bg_bottom.with_alpha(255));
        // Content cards: opaque in every theme. Blend the
        // shared card overlay over the panel; forcing alpha
        // 255 would turn Dark/Glass cards solid white.
        let card = sidebar_opaque.lerp(Color::WHITE, 0.07);
        let card_hover = sidebar_opaque.lerp(Color::WHITE, 0.13);
        let on_chrome_muted = ink_on(
            Color::WHITE.lerp(app.chrome_bottom, 0.30),
            app.chrome_bottom.blend_over(app.bg_bottom.with_alpha(255)),
        );
        let faint = ink_on(on_chrome_muted.lerp(panel_opaque, 0.25), panel_opaque);
        let pill = active_pill(exact_accent);
        Self {
            kind,
            accent,
            surface_chrome: chrome_alpha(app.chrome),
            surface_chrome_bottom: chrome_alpha(app.chrome_bottom),
            chrome: chrome_alpha(app.chrome),
            chrome_bottom: chrome_alpha(app.chrome_bottom),
            surface_panel: if glass {
                chrome_alpha(app.chrome.with_alpha(232))
            } else {
                panel_opaque
            },
            surface_sidebar: chrome_alpha(app.sidebar),
            sidebar: chrome_alpha(app.sidebar),
            surface_card: card,
            surface_card_hover: card_hover,
            surface_field: panel_opaque.lerp(Color::BLACK, 0.18),
            surface_key: card,
            surface_key_op: app.teal_soft.blend_over(card),
            on_chrome: Color::WHITE,
            on_chrome_muted,
            ink: Color::WHITE,
            muted: on_chrome_muted,
            faint,
            border: Color::WHITE.with_alpha(36),
            border_strong: Color::WHITE.with_alpha(64),
            hover: Color::WHITE.with_alpha(26),
            pressed: Color::WHITE.with_alpha(40),
            selected: app.teal_soft.blend_over(card),
            active_pill: pill,
            accent_fill: pill,
            accent_mark: ink_on(exact_accent, panel_opaque),
            accent_soft: exact_accent.with_alpha(if kind == ThemeKind::Light { 34 } else { 56 }),
            on_accent: Color::WHITE,
            focus: ink_on(exact_accent, panel_opaque),
            teal: ink_on(app.teal, card),
            teal_soft: app.teal_soft,
            good: ink_on(sem.good, card),
            warn: ink_on(sem.warn, card),
            danger: ink_on(Color::rgb(0xf5, 0xa4, 0x9a), card),
            shadow: app.shadow,
            radius_control,
            radius_card,
            radius_dialog,
            radius_taskbar: (m.radius_xl + 6.0).clamp(16.0, 22.0),
            radius_pill: 21.0,
            motion_fast_ms,
            motion_base_ms,
        }
    }

    pub(crate) fn is_glass(&self) -> bool {
        self.kind == ThemeKind::Glass
    }

    /// Shared [`Pal`] via the shared accent bridge (high
    /// contrast untouched), with the documented `key_op`
    /// bridge gap repaired and resting fills made opaque
    /// blends so ink contrast is exact in Dark/Glass.
    pub(crate) fn pal(&self, a11y: &crabby_suite_ui::SuiteA11y, high_contrast: bool) -> Pal {
        let mut pal = crabby_suite_ui::app_pal_with_accent(a11y, self.kind, self.accent);
        if high_contrast {
            return pal;
        }
        pal.key = self.surface_key;
        pal.key_op = self.surface_key_op;
        pal.field = self.surface_field;
        pal.hover = self.hover;
        pal.pressed = self.pressed;
        pal.faint = self.faint;
        pal.border_strong = self.border_strong;
        pal.sidebar = self.surface_sidebar;
        pal.info = self.teal;
        pal.good = self.good;
        pal.warn = self.warn;
        pal.danger = self.danger;
        pal
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn designs() -> Vec<ShellDesign> {
        let mut out = Vec::new();
        for kind in [ThemeKind::Light, ThemeKind::Dark, ThemeKind::Glass] {
            for accent in [AccentChoice::Coral, AccentChoice::Teal, AccentChoice::Navy] {
                let exact = match accent {
                    AccentChoice::Coral => Color::rgb(0xf0, 0x64, 0x23),
                    AccentChoice::Teal => Color::rgb(0x1f, 0xa8, 0x6b),
                    AccentChoice::Navy => Color::rgb(0x2f, 0x7d, 0xf6),
                };
                out.push(ShellDesign::derive(kind, accent, exact, false, false));
            }
        }
        out
    }

    #[test]
    fn tokens_derive_from_shared_app_palette() {
        for kind in [ThemeKind::Light, ThemeKind::Dark, ThemeKind::Glass] {
            let d = ShellDesign::from(kind, Color::rgb(0xf0, 0x64, 0x23));
            let app = crabby_suite_ui::app_palette(kind);
            assert_eq!(d.chrome, app.chrome, "{kind:?} chrome");
            assert_eq!(d.sidebar, app.sidebar, "{kind:?} sidebar");
            assert_eq!(d.teal_soft, app.teal_soft, "{kind:?} teal soft");
            assert_eq!(d.shadow, app.shadow, "{kind:?} shadow");
            assert!(d.chrome.b > d.chrome.r, "{kind:?} navy chrome");
        }
    }

    #[test]
    fn active_pill_aa_any_accent() {
        for a in [
            Color::rgb(255, 255, 0),
            Color::WHITE,
            Color::rgb(240, 100, 35),
            Color::rgb(0x2f, 0x7d, 0xf6),
            Color::rgb(0x8b, 0x5c, 0xf6),
        ] {
            assert!(Color::WHITE.contrast_ratio(active_pill(a)) >= 4.5);
        }
    }

    #[test]
    fn chrome_panel_card_ink_is_aa() {
        for d in designs() {
            let panel = d.surface_panel.blend_over(d.surface_chrome_bottom);
            for (name, bg) in [
                ("panel", panel),
                ("card", d.surface_card),
                ("card_hover", d.surface_card_hover),
                ("key", d.surface_key),
                ("key_op", d.surface_key_op),
                ("selected", d.selected),
            ] {
                assert!(
                    d.ink.contrast_ratio(bg) >= 4.5,
                    "{:?} {:?} {name} ink {:.2}",
                    d.kind,
                    d.accent,
                    d.ink.contrast_ratio(bg)
                );
            }
            assert!(d.muted.contrast_ratio(panel) >= 4.5, "{:?} muted", d.kind);
            assert!(d.faint.contrast_ratio(panel) >= 4.5, "{:?} faint", d.kind);
            assert!(
                d.accent_mark.contrast_ratio(panel) >= 4.5,
                "{:?} {:?} mark",
                d.kind,
                d.accent
            );
            assert!(d.on_accent.contrast_ratio(d.active_pill) >= 4.5);
            assert!(d.danger.contrast_ratio(d.surface_card) >= 4.5);
        }
    }

    #[test]
    fn glass_only_chrome_and_panels_translucent() {
        let g = ShellDesign::from(ThemeKind::Glass, Color::rgb(0xf0, 0x64, 0x23));
        assert!(g.surface_chrome.a < 255 && g.surface_panel.a < 255);
        assert_eq!(g.surface_card.a, 255, "cards opaque in Glass");
        assert_eq!(g.surface_key.a, 255);
        for kind in [ThemeKind::Light, ThemeKind::Dark] {
            let d = ShellDesign::from(kind, Color::rgb(0xf0, 0x64, 0x23));
            assert_eq!(d.surface_panel.a, 255, "{kind:?} panel opaque");
            assert_eq!(d.surface_chrome.a, 255, "{kind:?} chrome opaque");
        }
        let reduced = ShellDesign::derive(
            ThemeKind::Glass,
            AccentChoice::Coral,
            Color::rgb(0xf0, 0x64, 0x23),
            true,
            false,
        );
        assert_eq!(reduced.surface_chrome.a, 255);
        assert_eq!(reduced.surface_panel.a, 255);
    }

    #[test]
    fn logo_small_radii_modern_motion_collapses() {
        assert!((16.0..=20.0).contains(&LOGO_PX));
        for d in designs() {
            assert!((12.0..=18.0).contains(&d.radius_card));
            assert!((8.0..=12.0).contains(&d.radius_control));
            assert!((14.0..=20.0).contains(&d.radius_dialog));
            assert!(d.radius_taskbar > d.radius_card);
        }
        let d = ShellDesign::derive(
            ThemeKind::Light,
            AccentChoice::Coral,
            Color::rgb(0xf0, 0x64, 0x23),
            false,
            true,
        );
        assert_eq!((d.motion_fast_ms, d.motion_base_ms), (0, 0));
    }

    #[test]
    fn render_size_strict_not_clamped() {
        // Shared chrome::parse_render_size: 640x480..5120x2880,
        // strict — the old local copy clamped out-of-range
        // sizes and accepted an uppercase 'X'.
        use crabby_suite_ui::chrome::parse_render_size;
        assert_eq!(parse_render_size("2560x1440"), Some((2560, 1440)));
        assert_eq!(parse_render_size("1440x900"), Some((1440, 900)));
        assert_eq!(parse_render_size("640x480"), Some((640, 480)));
        assert_eq!(parse_render_size("5120x2880"), Some((5120, 2880)));
        for bad in [
            "",
            "1920",
            "x1080",
            "-5x10",
            "aXb",
            // Formerly clamped into range, now refused.
            "10x10",
            "99999x99999",
            "639x480",
            "5121x2880",
            "640x479",
            "640x2881",
            // Formerly accepted: uppercase 'X', leading zeros.
            "2560X1440",
            "0640x0480",
        ] {
            assert_eq!(parse_render_size(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn pal_bridge_key_op_repaired() {
        let a11y = crabby_suite_ui::SuiteA11y::default();
        for d in designs() {
            let pal = d.pal(&a11y, false);
            assert_eq!(pal.key_op, d.surface_key_op, "{:?}", d.kind);
            assert_eq!(pal.key_op.a, 255);
        }
    }
}
