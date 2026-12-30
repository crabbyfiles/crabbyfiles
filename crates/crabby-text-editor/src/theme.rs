//! Text Editor design tokens: the unified Crabby look for the
//! editor — navy chrome bands, cream/paper text surface in
//! Light, coral accent used sparingly (active tab, caret,
//! primary toggles), sea-teal secondary marks (selection,
//! outline current row, minimap viewport), a floating command
//! pill, rounded clipped cards, and a small crab mark (18px,
//! never a tile).
//!
//! Unlike Paint's theme (which predates the shared palette),
//! every surface/ink token here resolves from the shared
//! owners first: `crabby_suite_ui::app_palette` (`color.*`)
//! for surfaces/ink/accent/teal/shadow and
//! `crabby_suite_ui::chrome::palette` for the semantic
//! good/warn/danger/info tokens. This module only chooses
//! which shared token fills which editor role, derives the
//! user's accent (`appearance.accent` in the shared Crabby
//! settings file, `CRABBY_TEXT_EDITOR_ACCENT` / `--accent` QA
//! overrides) into AA fill/ink forms, and projects onto the
//! shared [`Pal`] / engine [`Theme`] so suite components and
//! the existing draw code speak the same language. No local
//! palette fork: a shared token change lifts the editor too.
//!
//! Token naming mirrors the shared scheme (`color.surface.*`
//! / `space.*` / `radius.*` / `motion.*` / `density.*`);
//! spacing is NOT mirrored — draw code reads `suite::space::*`
//! and `density_metrics()` from the shared owner directly.
//! Radii are the shared density radii plus a fixed offset,
//! clamped (same policy as Paint; the shared scale is
//! deliberately tighter than the overhaul bar — flagged to
//! the chief as a unified-system inconsistency).
//!
//! Glass rule: only chrome (tab band, command pill, outline
//! sidebar, status bar) is translucent; the text surface and
//! dialogs stay opaque in every theme. High-contrast palettes
//! from the a11y layer are never overridden (see
//! [`TextEditorDesign::pal`]).

use crabby_suite_ui::chrome::{self as suite, Pal};
use crabby_suite_ui::ink_on;
use foundation::Color;
use ui::{Theme, ThemeKind};

/// `density.logo` — small crab mark size (16–20px bar; the
/// old oversized logo tile is gone).
pub(crate) const LOGO_PX: f32 = 18.0;
/// Default accent: the shared crab coral (`suite::CRAB`),
/// not an editor-local copy of the same value.
pub(crate) const DEFAULT_ACCENT: Color = suite::CRAB;
/// Secondary brand mark colour (sea teal), sparing use.
/// Same anchor Paint uses for its teal accent family.
pub(crate) const TEAL: Color = Color::rgb(0x0e, 0x7c, 0x86);

/// Rotate `base`'s hue by `deg` (syntax roles stay related
/// to the accent/teal anchors instead of a forked VS Code
/// palette), keeping saturation/lightness.
fn hue_shift(base: Color, deg: f32) -> Color {
    let (h, s, l) = base.to_hsl();
    Color::from_hsl(
        (h + deg).rem_euclid(360.0),
        s.max(0.45),
        l.clamp(0.35, 0.65),
    )
}

/// Canonical `#rrggbb` accent (the `--accent` CLI spelling);
/// anything else refuses so a hostile value cannot smuggle
/// alpha or format characters into the palette.
pub(crate) fn parse_accent(s: &str) -> Option<Color> {
    let h = s.strip_prefix('#')?;
    if h.len() != 6 || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let v = u32::from_str_radix(h, 16).ok()?;
    Some(Color::from_argb_u32(0xff00_0000 | v))
}

/// Representative colour for an accent family: the exact
/// colour the editor's token derivation starts from. Coral
/// is the shared crab coral, teal the brand sea teal, navy
/// the shared brand navy — no editor-local copies of shared
/// values.
fn accent_family_color(choice: crabby_suite_ui::AccentChoice) -> Color {
    match choice {
        crabby_suite_ui::AccentChoice::Coral => DEFAULT_ACCENT,
        crabby_suite_ui::AccentChoice::Teal => TEAL,
        crabby_suite_ui::AccentChoice::Navy => crabby_suite_ui::NAVY,
    }
}

/// The user's accent: `CRABBY_TEXT_EDITOR_ACCENT` QA
/// override (family name `coral|teal|navy` or a canonical
/// `#rrggbb`, classified by hue — the shared
/// [`AccentChoice::from_setting`] grammar every sibling
/// overhaul uses), else the shared loader (`CRABBY_ACCENT`,
/// then `appearance.accent` in the shared Crabby settings
/// file), else crab coral. The family resolves to its
/// representative colour for the editor's exact-colour
/// token derivation; an exact colour is still available
/// through the `--accent #rrggbb` CLI override
/// ([`parse_accent`], handled by the caller, which stores
/// it on the app state and wins over all of these). Read
/// once and cached.
pub(crate) fn load_accent() -> Color {
    static CACHE: std::sync::OnceLock<Color> = std::sync::OnceLock::new();
    *CACHE.get_or_init(|| {
        if let Ok(v) = std::env::var("CRABBY_TEXT_EDITOR_ACCENT") {
            if let Some(choice) = crabby_suite_ui::AccentChoice::from_setting(v.trim()) {
                return accent_family_color(choice);
            }
        }
        accent_family_color(crabby_suite_ui::load_shared_accent())
    })
}

/// Derived editor tokens for one (kind, accent, density)
/// combination. Cheap to copy; derivation is cached.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct TextEditorDesign {
    pub kind: ThemeKind,
    pub accent: Color,
    // color.surface.*
    /// Window surround behind the floating pill/cards
    /// (cream Light / deep navy Dark+Glass), from
    /// `app_palette` bg tokens.
    pub surface_canvas: Color,
    pub surface_canvas_bottom: Color,
    /// Tab/status chrome band (navy in every theme,
    /// translucent in Glass).
    pub surface_chrome: Color,
    pub surface_chrome_bottom: Color,
    pub chrome_ink: Color,
    pub chrome_muted: Color,
    /// Outline sidebar (navy rail in Light, translucent in
    /// Glass) + ink that stays AA on it.
    pub surface_sidebar: Color,
    pub sidebar_ink: Color,
    pub sidebar_muted: Color,
    pub sidebar_hover: Color,
    /// Text surface: opaque in every theme (Glass rule).
    pub surface_paper: Color,
    /// Gutter strip beside the text (paper tinted toward
    /// the canvas; opaque like the paper).
    pub surface_gutter: Color,
    /// Resting card / panel fill (problems, references).
    pub surface_card: Color,
    /// Dialog surface: opaque in every theme (Glass rule).
    pub surface_dialog: Color,
    /// Floating command-pill fill + hairline (translucent
    /// in Glass: it is chrome).
    pub surface_command: Color,
    pub surface_command_border: Color,
    /// Inset field fill (find / path / go-to / palette).
    pub surface_field: Color,
    // color.ink.* / color.accent.*
    pub ink: Color,
    pub muted: Color,
    pub faint: Color,
    pub border: Color,
    pub border_strong: Color,
    pub chip: Color,
    pub hover: Color,
    pub pressed: Color,
    /// Primary-action fill (white text AA for any accent).
    pub accent_fill: Color,
    pub accent_fill_hover: Color,
    /// Accent as text/icon ink on resting surfaces (AA).
    pub accent_ink: Color,
    pub accent_soft: Color,
    pub focus: Color,
    pub teal: Color,
    pub teal_soft: Color,
    pub good: Color,
    pub warn: Color,
    pub danger: Color,
    pub info: Color,
    /// Text selection wash (teal family, distinct from the
    /// coral find-match wash).
    pub selection: Color,
    /// Current-line wash on the paper.
    pub current_line: Color,
    /// Find-match wash / current-match wash.
    pub match_wash: Color,
    pub match_current: Color,
    pub shadow: Color,
    // color.syntax.* — derived from the accent/teal/semantic
    // anchors, AA on the paper in every theme.
    pub syntax_keyword: Color,
    pub syntax_string: Color,
    pub syntax_comment: Color,
    pub syntax_number: Color,
    pub syntax_type: Color,
    pub syntax_function: Color,
    pub syntax_property: Color,
    pub syntax_heading: Color,
    pub syntax_link: Color,
    // radius.* (logical px; shared density radii + offset,
    // clamped — see module docs).
    pub radius_control: f32,
    pub radius_card: f32,
    pub radius_dialog: f32,
    pub radius_pill: f32,
    // motion.* (ms; nothing animates yet — the tokens pin
    // the scale and collapse under reduced motion)
    pub motion_fast_ms: u32,
    pub motion_base_ms: u32,
}

impl TextEditorDesign {
    /// Cached derivation: draw code asks every frame, and the
    /// accent contrast searches must not rerun per frame.
    /// Keyed on everything the tokens derive from (kind,
    /// accent, density metrics, reduced transparency/motion);
    /// a settings change misses and recomputes exactly once.
    pub(crate) fn derive(
        kind: ThemeKind,
        accent: Color,
        reduced_transparency: bool,
        reduced_motion: bool,
    ) -> Self {
        use std::cell::Cell;
        thread_local! {
            static CACHE: Cell<Option<(u64, TextEditorDesign)>> = const { Cell::new(None) };
        }
        let m = crabby_suite_ui::density_metrics();
        let key = ((kind as u64) << 60)
            | ((accent.r as u64) << 48)
            | ((accent.g as u64) << 40)
            | ((accent.b as u64) << 32)
            | ((m.radius_lg.to_bits() as u64 & 0xfff) << 20)
            | ((m.space_md.to_bits() as u64 & 0xfff) << 8)
            | ((reduced_transparency as u64) << 1)
            | (reduced_motion as u64);
        if let Some((k, d)) = CACHE.with(|c| c.get()) {
            if k == key {
                return d;
            }
        }
        let d = Self::build(kind, accent, reduced_transparency, reduced_motion, &m);
        CACHE.with(|c| c.set(Some((key, d))));
        d
    }

    fn build(
        kind: ThemeKind,
        accent: Color,
        reduced_transparency: bool,
        reduced_motion: bool,
        m: &crabby_suite_ui::Metrics,
    ) -> Self {
        let app = crabby_suite_ui::app_palette(kind);
        let sem = suite::palette(kind);
        let glass = kind == ThemeKind::Glass;
        // Reduced transparency opaque-ifies Glass chrome too
        // (a11y preference wins over the look).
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
        let accent_fill = ink_on(accent, Color::WHITE);
        let (motion_fast_ms, motion_base_ms) = if reduced_motion { (0, 0) } else { (120, 200) };
        // Paper/dialog are opaque in every theme (Glass
        // rule): the shared Glass content token is 228 alpha,
        // the editor's reading surface takes it opaque.
        let paper = app.content.with_alpha(255);
        // The shared Dark/Glass card token is a translucent
        // white overlay (alpha 16/22), NOT an opaque surface:
        // forcing alpha 255 turns dialogs/command pill solid
        // white with white ink. Blend it over the paper to
        // get the intended lifted opaque surface instead.
        let dialog = if glass {
            app.content.with_alpha(255)
        } else {
            app.card.blend_over(paper)
        };
        let ink = app.ink;
        let muted = app.muted;
        // Faint is muted stepped toward the paper, kept AA
        // for the small hint/placeholder text it carries.
        let faint = ink_on(muted.lerp(paper, 0.18), paper);
        let accent_ink = ink_on(accent, paper);
        let teal = ink_on(app.teal, paper);
        Self {
            kind,
            accent,
            surface_canvas: app.bg_top,
            surface_canvas_bottom: app.bg_bottom,
            surface_chrome: chrome_alpha(app.chrome),
            surface_chrome_bottom: chrome_alpha(app.chrome_bottom),
            // Chrome is dark navy-teal in every theme, so
            // chrome ink is white-family (shared palette
            // guarantee), muted stepped toward the band.
            chrome_ink: Color::WHITE,
            chrome_muted: ink_on(
                Color::WHITE.lerp(app.chrome_bottom, 0.30),
                app.chrome_bottom,
            ),
            surface_sidebar: chrome_alpha(app.sidebar),
            sidebar_ink: Color::WHITE,
            sidebar_muted: ink_on(Color::WHITE.lerp(app.sidebar, 0.30), app.sidebar),
            sidebar_hover: Color::WHITE.with_alpha(26),
            surface_paper: paper,
            surface_gutter: paper.lerp(
                app.bg_bottom,
                if kind == ThemeKind::Light { 0.45 } else { 0.35 },
            ),
            surface_card: app.card,
            surface_dialog: dialog,
            surface_command: if glass {
                chrome_alpha(app.chrome_bottom.with_alpha(205))
            } else {
                // Blend, never with_alpha(255): see dialog.
                app.card.blend_over(paper)
            },
            surface_command_border: app.line,
            surface_field: if glass {
                paper.lerp(app.bg_top, 0.25)
            } else {
                app.bg_top.lerp(paper, 0.55)
            },
            ink,
            muted,
            faint,
            border: app.line,
            border_strong: app.line.lerp(ink, 0.28),
            chip: app.teal_soft.blend_over(paper),
            hover: app.teal_soft.blend_over(paper).lerp(paper, 0.35),
            pressed: app.teal_soft.blend_over(paper).lerp(ink, 0.10),
            accent_fill,
            accent_fill_hover: accent_fill.lerp(Color::BLACK, 0.10),
            accent_ink,
            accent_soft: accent.with_alpha(if kind == ThemeKind::Light { 34 } else { 56 }),
            focus: accent_ink,
            teal,
            teal_soft: app.teal_soft,
            good: ink_on(sem.good, paper),
            warn: ink_on(sem.warn, paper),
            danger: ink_on(sem.danger, paper),
            info: ink_on(sem.info, paper),
            selection: app
                .teal
                .with_alpha(if kind == ThemeKind::Light { 64 } else { 84 }),
            current_line: app.teal_soft.blend_over(paper).lerp(paper, 0.45),
            match_wash: sem
                .warn
                .with_alpha(if kind == ThemeKind::Light { 70 } else { 52 }),
            match_current: accent.with_alpha(110),
            shadow: app.shadow,
            syntax_keyword: accent_ink,
            syntax_string: ink_on(hue_shift(app.teal, -45.0), paper),
            syntax_comment: faint,
            syntax_number: ink_on(sem.warn, paper),
            syntax_type: teal,
            syntax_function: ink_on(hue_shift(accent, 190.0), paper),
            syntax_property: ink_on(sem.info, paper),
            syntax_heading: accent_ink,
            syntax_link: teal,
            radius_control,
            radius_card,
            radius_dialog,
            // Command-pill radius: half the pill height the
            // command bar draws (tool_h + inset), not the
            // shared chip pill.
            radius_pill: 21.0,
            motion_fast_ms,
            motion_base_ms,
        }
    }

    pub(crate) fn is_glass(&self) -> bool {
        self.kind == ThemeKind::Glass
    }

    /// Project the tokens onto the shared suite palette so
    /// suite components (buttons, rows, fields, scrollbars,
    /// focus ring) render in the editor look. `base` is the
    /// a11y-resolved palette; when high contrast is active
    /// the caller passes `high_contrast = true` and the base
    /// is returned untouched — the AAA palette always wins.
    pub(crate) fn pal(&self, base: Pal, high_contrast: bool) -> Pal {
        if high_contrast {
            return base;
        }
        Pal {
            chrome: self.surface_chrome,
            chrome_top: self.surface_chrome,
            chrome_bottom: self.surface_chrome_bottom,
            sidebar: self.surface_sidebar,
            sidebar_top: self.surface_sidebar,
            sidebar_bottom: self.surface_sidebar,
            bg: self.surface_canvas,
            bg_top: self.surface_canvas,
            bg_bottom: self.surface_canvas_bottom,
            card: self.surface_card,
            card_top: self.surface_card,
            card_sel: self.accent_soft,
            paper: self.surface_dialog,
            ink: self.ink,
            muted: self.muted,
            faint: self.faint,
            border: self.border,
            border_strong: self.border_strong,
            chip: self.chip,
            field: self.surface_field,
            key: self.surface_card,
            key_op: self.chip,
            chrome_track: Color::WHITE.with_alpha(14),
            hover: self.hover,
            pressed: self.pressed,
            accent: self.accent_fill,
            accent_top: self.accent_fill_hover,
            accent_soft: self.accent_soft,
            on_accent: Color::WHITE,
            accent_ink: self.accent_ink,
            focus: self.focus,
            divider: self.border,
            disabled_ink: self.faint,
            shadow: self.shadow,
            info: self.teal,
            on_chrome: self.chrome_ink,
            on_chrome_muted: self.chrome_muted,
            good: self.good,
            warn: self.warn,
            danger: self.danger,
            surface0: self.surface_canvas,
            surface1: self.surface_card,
            surface2: self.surface_card,
            surface3: self.chip,
            selected: self.selection,
            stroke_strong: self.border_strong,
            acrylic: self.surface_command,
        }
    }

    /// Palette variant for controls on the navy outline
    /// rail: same components, ink/fills that stay AA on navy.
    pub(crate) fn sidebar_pal(&self, base: Pal, high_contrast: bool) -> Pal {
        if high_contrast {
            return base;
        }
        let mut pal = self.pal(base, false);
        pal.card = Color::WHITE.with_alpha(18);
        pal.card_top = pal.card;
        pal.card_sel = self.accent_fill;
        pal.paper = self.surface_sidebar;
        pal.ink = self.sidebar_ink;
        pal.muted = self.sidebar_muted;
        pal.faint = self.sidebar_muted;
        pal.border = Color::WHITE.with_alpha(52);
        pal.border_strong = Color::WHITE.with_alpha(96);
        pal.chip = Color::WHITE.with_alpha(26);
        pal.field = Color::WHITE.with_alpha(22);
        pal.key = Color::WHITE.with_alpha(20);
        pal.key_op = Color::WHITE.with_alpha(14);
        pal.chrome_track = Color::WHITE.with_alpha(14);
        pal.hover = self.sidebar_hover;
        pal.pressed = Color::WHITE.with_alpha(40);
        pal.accent_ink = ink_on(self.accent, self.surface_sidebar);
        pal.focus = pal.accent_ink;
        pal.divider = Color::WHITE.with_alpha(40);
        pal.disabled_ink = self.sidebar_muted.with_alpha(150);
        pal.selected = self.accent_soft;
        pal
    }

    /// Map the tokens onto the engine [`Theme`] roles the
    /// draw code already reads, so one token change lifts
    /// every region. `base` carries the a11y-resolved theme
    /// (density metrics, text scale); in high contrast it is
    /// returned untouched.
    pub(crate) fn theme(&self, base: Theme, high_contrast: bool) -> Theme {
        if high_contrast {
            return base;
        }
        let mut t = base;
        t.background = self.surface_canvas_bottom;
        t.surface = self.surface_card;
        t.content = self.surface_paper;
        t.control = self.chip;
        t.control_hover = self.hover;
        t.control_pressed = self.pressed;
        t.surface_hover = self.hover;
        t.surface_selected = self.selection;
        t.border = self.border;
        t.text = self.ink;
        t.text_muted = self.muted;
        t.text_faint = self.faint;
        t.accent = self.accent_ink;
        t.accent_hover = self.accent_fill_hover;
        t.accent_pressed = self.accent_fill;
        t.accent_text = Color::WHITE;
        t.focus_ring = self.focus;
        t.divider = self.border;
        t.text_disabled = self.faint;
        t.shadow = self.shadow;
        t.danger = self.danger;
        t.danger_text = Color::WHITE;
        t
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn designs() -> Vec<TextEditorDesign> {
        let mut out = Vec::new();
        for kind in [ThemeKind::Light, ThemeKind::Dark, ThemeKind::Glass] {
            for accent in [
                DEFAULT_ACCENT,
                Color::rgb(0xea, 0x58, 0x0c),
                Color::rgb(0xf5, 0x9e, 0x0b),
                Color::rgb(0xff, 0xff, 0x00),
                Color::rgb(0x7c, 0x3a, 0xed),
                Color::rgb(0x0f, 0x76, 0x6e),
                Color::WHITE,
                Color::BLACK,
            ] {
                out.push(TextEditorDesign::derive(kind, accent, false, false));
            }
        }
        out
    }

    #[test]
    fn tokens_derive_from_shared_app_palette() {
        for kind in [ThemeKind::Light, ThemeKind::Dark, ThemeKind::Glass] {
            let d = TextEditorDesign::derive(kind, DEFAULT_ACCENT, false, false);
            let app = crabby_suite_ui::app_palette(kind);
            assert_eq!(d.surface_canvas, app.bg_top, "{kind:?} canvas");
            assert_eq!(d.surface_chrome, app.chrome, "{kind:?} chrome");
            assert_eq!(d.surface_sidebar, app.sidebar, "{kind:?} sidebar");
            assert_eq!(d.ink, app.ink, "{kind:?} ink");
            assert_eq!(d.shadow, app.shadow, "{kind:?} shadow");
            // Paper is the shared content token made opaque.
            assert_eq!(d.surface_paper, app.content.with_alpha(255));
        }
    }

    #[test]
    fn chrome_and_sidebar_ink_is_aa_on_navy_for_every_accent() {
        for d in designs() {
            for bg in [d.surface_chrome, d.surface_chrome_bottom, d.surface_sidebar] {
                let eff = bg.blend_over(d.surface_canvas_bottom);
                assert!(
                    d.chrome_ink.contrast_ratio(eff) >= 4.5,
                    "{:?} chrome ink",
                    d.kind
                );
                assert!(
                    d.chrome_muted.contrast_ratio(eff) >= 4.5,
                    "{:?} chrome muted {:.2}",
                    d.kind,
                    d.chrome_muted.contrast_ratio(eff)
                );
                assert!(
                    d.sidebar_ink.contrast_ratio(eff) >= 4.5,
                    "{:?} sidebar ink",
                    d.kind
                );
                assert!(
                    d.sidebar_muted.contrast_ratio(eff) >= 4.5,
                    "{:?} sidebar muted {:.2}",
                    d.kind,
                    d.sidebar_muted.contrast_ratio(eff)
                );
            }
            assert!(
                Color::WHITE.contrast_ratio(d.accent_fill) >= 4.5,
                "{:?} accent fill",
                d.kind
            );
        }
    }

    #[test]
    fn body_and_syntax_ink_is_aa_on_paper() {
        for d in designs() {
            for (name, c) in [
                ("ink", d.ink),
                ("muted", d.muted),
                ("faint", d.faint),
                ("accent_ink", d.accent_ink),
                ("teal", d.teal),
                ("keyword", d.syntax_keyword),
                ("string", d.syntax_string),
                ("comment", d.syntax_comment),
                ("number", d.syntax_number),
                ("type", d.syntax_type),
                ("function", d.syntax_function),
                ("property", d.syntax_property),
            ] {
                assert!(
                    c.contrast_ratio(d.surface_paper) >= 4.5,
                    "{:?} {name} {:.2}",
                    d.kind,
                    c.contrast_ratio(d.surface_paper)
                );
            }
        }
    }

    #[test]
    fn light_is_cream_and_navy_dark_keeps_navy_identity() {
        let l = TextEditorDesign::derive(ThemeKind::Light, DEFAULT_ACCENT, false, false);
        assert!(l.surface_canvas.r > 0xf0 && l.surface_canvas.b < l.surface_canvas.r);
        assert!(l.surface_sidebar.b > l.surface_sidebar.r, "navy rail");
        assert!(l.surface_chrome.b > l.surface_chrome.r, "navy chrome");
        let d = TextEditorDesign::derive(ThemeKind::Dark, DEFAULT_ACCENT, false, false);
        assert!(
            d.surface_canvas.b > d.surface_canvas.r,
            "dark navy, not grey"
        );
        assert!(d.surface_paper.b > d.surface_paper.r);
    }

    #[test]
    fn glass_only_chrome_is_translucent() {
        let g = TextEditorDesign::derive(ThemeKind::Glass, DEFAULT_ACCENT, false, false);
        assert!(g.surface_chrome.a < 255 && g.surface_sidebar.a < 255);
        assert!(g.surface_command.a < 255, "command pill is chrome");
        assert_eq!(g.surface_paper.a, 255, "text surface opaque");
        assert_eq!(g.surface_dialog.a, 255, "dialog opaque");
        assert_eq!(g.surface_gutter.a, 255, "gutter opaque");
        let reduced = TextEditorDesign::derive(ThemeKind::Glass, DEFAULT_ACCENT, true, false);
        assert_eq!(reduced.surface_chrome.a, 255);
        assert_eq!(reduced.surface_sidebar.a, 255);
        assert_eq!(reduced.surface_command.a, 255);
    }

    #[test]
    fn logo_is_small_and_radii_are_modern() {
        assert!((16.0..=20.0).contains(&LOGO_PX));
        for d in designs() {
            assert!((12.0..=18.0).contains(&d.radius_card));
            assert!((8.0..=12.0).contains(&d.radius_control));
            assert!((14.0..=20.0).contains(&d.radius_dialog));
        }
    }

    #[test]
    fn dialog_and_command_surfaces_carry_ink_in_every_theme() {
        // Regression: Dark/Glass shared card is white at
        // alpha 16/22; surfaces derived from it must blend,
        // not force opaque (solid white + white ink).
        for d in designs() {
            for (name, bg) in [("dialog", d.surface_dialog), ("command", d.surface_command)] {
                let eff = bg.blend_over(d.surface_canvas_bottom);
                assert!(
                    d.ink.contrast_ratio(eff) >= 4.5,
                    "{:?} {name} ink {:.2}",
                    d.kind,
                    d.ink.contrast_ratio(eff)
                );
            }
        }
    }

    #[test]
    fn accent_choice_recolors_fill_and_soft() {
        let orange =
            TextEditorDesign::derive(ThemeKind::Light, Color::rgb(0xea, 0x58, 0x0c), false, false);
        let violet =
            TextEditorDesign::derive(ThemeKind::Light, Color::rgb(0x7c, 0x3a, 0xed), false, false);
        assert_ne!(orange.accent_fill, violet.accent_fill);
        assert!(orange.accent_fill.r > orange.accent_fill.b);
        assert!(violet.accent_fill.b > violet.accent_fill.r);
        assert_ne!(orange.syntax_keyword, violet.syntax_keyword);
    }

    #[test]
    fn accent_parse_is_canonical() {
        assert_eq!(parse_accent("#f06423"), Some(DEFAULT_ACCENT));
        assert_eq!(parse_accent("#F06423"), Some(DEFAULT_ACCENT));
        for bad in ["f06423", "#f0642", "#f064234", "#gg6423", "", "# f06423"] {
            assert_eq!(parse_accent(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn accent_families_map_to_representative_colors() {
        use crabby_suite_ui::AccentChoice;
        assert_eq!(accent_family_color(AccentChoice::Coral), DEFAULT_ACCENT);
        assert_eq!(accent_family_color(AccentChoice::Teal), TEAL);
        assert_eq!(
            accent_family_color(AccentChoice::Navy),
            crabby_suite_ui::NAVY
        );
        assert_eq!(AccentChoice::from_setting("teal"), Some(AccentChoice::Teal));
        assert_eq!(
            AccentChoice::from_setting("#7c3aed"),
            Some(AccentChoice::Navy)
        );
        assert_eq!(AccentChoice::from_setting("violet"), None);
    }

    #[test]
    fn reduced_motion_collapses_motion_tokens() {
        let d = TextEditorDesign::derive(ThemeKind::Light, DEFAULT_ACCENT, false, true);
        assert_eq!((d.motion_fast_ms, d.motion_base_ms), (0, 0));
        let d = TextEditorDesign::derive(ThemeKind::Light, DEFAULT_ACCENT, false, false);
        assert!(d.motion_base_ms > d.motion_fast_ms && d.motion_fast_ms > 0);
    }

    #[test]
    fn high_contrast_base_is_never_overridden() {
        let base_pal = suite::palette(ThemeKind::Light);
        let d = TextEditorDesign::derive(ThemeKind::Light, DEFAULT_ACCENT, false, false);
        let pal = d.pal(base_pal, true);
        assert_eq!(pal.ink, base_pal.ink);
        assert_eq!(pal.card, base_pal.card);
        let pal = d.pal(base_pal, false);
        assert_eq!(pal.info, d.teal, "teal is the secondary accent");
        assert_eq!(pal.chrome, d.surface_chrome);
        let base_theme = suite::theme_for(ThemeKind::Light);
        assert_eq!(d.theme(base_theme, true).content, base_theme.content);
        assert_eq!(d.theme(base_theme, false).content, d.surface_paper);
    }
}
