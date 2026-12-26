//! Terminal design tokens: the unified Crabby look for the
//! terminal — navy tab/status bands, cream canvas surround in
//! Light, coral accent used sparingly (active tab, cursor,
//! primary toggles), sea-teal secondary marks (selection,
//! links, status dot), a floating command pill, rounded
//! clipped pane/dialog cards, and a small crab mark (18px,
//! never a tile).
//!
//! Every surface/ink token resolves from the shared owners
//! first: `crabby_suite_ui::app_palette_with_accent`
//! (`color.*`, with the user's accent family from
//! `load_shared_accent`) for surfaces/ink/accent/teal/shadow
//! and `crabby_suite_ui::chrome::palette` for the semantic
//! good/warn/danger/info tokens. This module only chooses
//! which shared token fills which terminal role (the pane
//! stays a dark terminal surface in every theme, like
//! Windows Terminal) and projects onto the engine [`Theme`]
//! so existing draw code speaks the same language. The
//! [`Pal`] for suite components comes from the shared
//! `app_pal_with_accent` bridge at the call site — no local
//! palette fork, and high contrast is never overridden.
//!
//! Token naming mirrors the shared scheme (`color.surface.*`
//! / `space.*` / `radius.*` / `motion.*` / `density.*`);
//! spacing is NOT mirrored — draw code reads `suite::space::*`
//! and `density_metrics()` from the shared owner directly.
//! Radii are the shared density radii plus a fixed offset,
//! clamped (same policy as Paint/Text Editor; the shared
//! scale is deliberately tighter than the overhaul bar —
//! flagged to the chief as a unified-system inconsistency).
//!
//! Glass rule: only chrome (tab band, command pill, status
//! bar) is translucent; the pane card and dialogs stay
//! opaque in every theme.

use crabby_suite_ui::chrome::{self as suite, Pal};
use crabby_suite_ui::AccentChoice;
use foundation::Color;
use ui::{Theme, ThemeKind};

/// `density.logo` — small crab mark size (16–20px bar; the
/// old oversized logo tile is gone). Matches Paint/Text.
pub(crate) const LOGO_PX: f32 = 18.0;

/// The user's accent family: `CRABBY_TERMINAL_ACCENT` QA
/// override (family name `coral|teal|navy` or a canonical
/// `#rrggbb`, classified by hue — the shared
/// [`AccentChoice::from_setting`] grammar), else the shared
/// loader (`CRABBY_ACCENT`, then `appearance.accent` in the
/// shared Crabby settings file), else crab coral. Unlike
/// Paint/Text Editor, which still carry local exact-hex
/// accent loaders, Terminal adopts the shared family loader
/// from the start (flagged inconsistency for the chief).
pub(crate) fn load_accent() -> AccentChoice {
    if let Ok(v) = std::env::var("CRABBY_TERMINAL_ACCENT") {
        if let Some(choice) = AccentChoice::from_setting(v.trim()) {
            return choice;
        }
    }
    crabby_suite_ui::load_shared_accent()
}

/// Move `accent` until it reads as text (AA) on `surface`:
/// darken on light surfaces, lighten on dark ones. Same
/// derivation Paint/Text Editor use for accent ink on
/// surfaces the shared palette does not cover (the pane).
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

/// Derived terminal tokens for one (kind, accent, density)
/// combination. Cheap to copy; derivation is cached.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct TerminalDesign {
    pub kind: ThemeKind,
    pub accent: AccentChoice,
    // color.surface.*
    /// Window surround behind the floating pill/pane card
    /// (cream Light / deep navy Dark+Glass), from the shared
    /// `app_palette` bg tokens.
    pub surface_canvas: Color,
    pub surface_canvas_bottom: Color,
    /// Tab/status chrome band (navy in every theme,
    /// translucent in Glass).
    pub surface_chrome: Color,
    pub surface_chrome_bottom: Color,
    pub chrome_ink: Color,
    pub chrome_muted: Color,
    /// Resting card / panel fill on the canvas.
    pub surface_card: Color,
    /// Dialog surface: opaque in every theme (Glass rule).
    pub surface_dialog: Color,
    /// Floating command-pill fill + hairline (translucent
    /// in Glass: it is chrome).
    pub surface_command: Color,
    pub surface_command_border: Color,
    /// Inset field fill (find / rename).
    pub surface_field: Color,
    /// Terminal pane: a dark navy-teal surface in every
    /// theme (program colours assume a dark grid), opaque
    /// in Glass too — it carries reading material.
    pub surface_pane: Color,
    pub surface_pane_bottom: Color,
    /// Split-pane header strip, focused / unfocused.
    pub surface_pane_header: Color,
    pub surface_pane_header_dim: Color,
    pub pane_ink: Color,
    pub pane_muted: Color,
    // color.ink.* / color.accent.*
    pub ink: Color,
    pub muted: Color,
    pub faint: Color,
    pub border: Color,
    pub border_strong: Color,
    pub chip: Color,
    pub hover: Color,
    pub pressed: Color,
    /// Primary-action fill (shared accent token; `on_accent`
    /// text on it is AA in every theme).
    pub accent_fill: Color,
    pub accent_fill_hover: Color,
    /// Accent as text/icon ink on resting surfaces (AA).
    pub accent_ink: Color,
    /// Accent as a mark on the navy chrome / dark pane
    /// (brand-strength, not the paper-AA ink).
    pub accent_mark: Color,
    pub accent_soft: Color,
    pub on_accent: Color,
    pub focus: Color,
    pub teal: Color,
    pub teal_soft: Color,
    pub good: Color,
    pub warn: Color,
    pub danger: Color,
    /// Text selection wash on the pane (teal family,
    /// distinct from the coral find-current wash).
    pub selection: Color,
    /// Find-match wash / current-match fill on the pane.
    pub match_wash: Color,
    pub match_current: Color,
    /// Link underline on the pane.
    pub link: Color,
    /// Cursor block fill (scheme cursor overrides at draw).
    pub cursor: Color,
    pub shadow: Color,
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

impl TerminalDesign {
    /// Cached derivation: draw code asks every frame, and
    /// the accent contrast searches must not rerun per
    /// frame. Keyed on everything the tokens derive from
    /// (kind, accent family, density metrics, reduced
    /// transparency/motion); a settings change misses and
    /// recomputes exactly once.
    pub(crate) fn derive(
        kind: ThemeKind,
        accent: AccentChoice,
        reduced_transparency: bool,
        reduced_motion: bool,
    ) -> Self {
        use std::cell::Cell;
        thread_local! {
            static CACHE: Cell<Option<(u64, TerminalDesign)>> = const { Cell::new(None) };
        }
        let m = crabby_suite_ui::density_metrics();
        let key = ((kind as u64) << 60)
            | ((accent as u64) << 56)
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
        accent: AccentChoice,
        reduced_transparency: bool,
        reduced_motion: bool,
        m: &crabby_suite_ui::Metrics,
    ) -> Self {
        let app = crabby_suite_ui::app_palette_with_accent(kind, accent);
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
        let (motion_fast_ms, motion_base_ms) = if reduced_motion { (0, 0) } else { (120, 200) };
        // The pane is the shared content token taken dark and
        // opaque in every theme: in Light the shared content
        // is paper, so the pane derives from the chrome navy
        // instead (a terminal grid is dark even in light
        // chrome — the pre-overhaul behaviour, kept).
        let pane = match kind {
            ThemeKind::Light => app.chrome_bottom.lerp(Color::BLACK, 0.50),
            ThemeKind::Dark | ThemeKind::Glass => app.content.with_alpha(255),
        };
        let pane_bottom = pane.lerp(Color::BLACK, 0.25);
        // Paper/dialog are opaque in every theme (Glass
        // rule). The shared Dark/Glass card token is a
        // translucent white overlay (alpha 16/22), NOT an
        // opaque surface: forcing alpha 255 turns dialogs
        // solid white with white ink. Blend it over the
        // canvas to get the intended lifted opaque surface
        // (the Text Editor regression, avoided here too).
        let paper = app.content.with_alpha(255);
        let dialog = if glass {
            paper
        } else {
            app.card.blend_over(paper)
        };
        let ink = app.ink;
        let muted = app.muted;
        // Faint is muted stepped toward the dialog surface,
        // kept AA for the small hint/placeholder text it
        // carries.
        let faint = ink_on(muted.lerp(dialog, 0.18), dialog);
        // Accent mark on navy/dark: the shared accent token
        // stepped until it reads on the chrome band (the
        // navy accent family would vanish on navy chrome,
        // so it steps toward white; coral/teal pass as-is
        // or near it).
        let accent_mark = ink_on(app.accent, app.chrome_bottom.with_alpha(255));
        Self {
            kind,
            accent,
            surface_canvas: app.bg_top,
            surface_canvas_bottom: app.bg_bottom,
            surface_chrome: chrome_alpha(app.chrome),
            surface_chrome_bottom: chrome_alpha(app.chrome_bottom),
            chrome_ink: Color::WHITE,
            chrome_muted: ink_on(
                Color::WHITE.lerp(app.chrome_bottom, 0.30),
                app.chrome_bottom,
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
            surface_pane: pane,
            surface_pane_bottom: pane_bottom,
            surface_pane_header: pane.lerp(Color::WHITE, 0.08),
            surface_pane_header_dim: pane.lerp(Color::WHITE, 0.03),
            pane_ink: Color::rgb(0xe6, 0xed, 0xf3),
            pane_muted: ink_on(Color::rgb(0x8d, 0x9f, 0xb5), pane),
            ink,
            muted,
            faint,
            border: app.line,
            border_strong: app.line.lerp(ink, 0.28),
            chip: app.teal_soft.blend_over(paper),
            hover: app.teal_soft.blend_over(paper).lerp(paper, 0.35),
            pressed: app.teal_soft.blend_over(paper).lerp(ink, 0.10),
            accent_fill: app.accent,
            accent_fill_hover: app.accent.lerp(Color::BLACK, 0.10),
            accent_ink: app.accent_ink,
            accent_mark,
            accent_soft: app
                .accent
                .with_alpha(if kind == ThemeKind::Light { 34 } else { 56 }),
            on_accent: app.on_accent,
            focus: app.accent_ink,
            teal: ink_on(app.teal, dialog),
            teal_soft: app.teal_soft,
            good: ink_on(sem.good, dialog),
            warn: ink_on(sem.warn, dialog),
            danger: ink_on(sem.danger, dialog),
            selection: app.teal.with_alpha(96),
            match_wash: sem.warn.with_alpha(110),
            match_current: app.accent,
            link: ink_on(app.teal, pane),
            cursor: app.accent,
            shadow: app.shadow,
            radius_control,
            radius_card,
            radius_dialog,
            // Command-pill radius: half the pill height the
            // command bar draws, not the shared chip pill.
            radius_pill: 21.0,
            motion_fast_ms,
            motion_base_ms,
        }
    }

    pub(crate) fn is_glass(&self) -> bool {
        self.kind == ThemeKind::Glass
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
        t.content = self.surface_dialog;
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
        t.accent_text = self.on_accent;
        t.focus_ring = self.focus;
        t.divider = self.border;
        t.text_disabled = self.faint;
        t.shadow = self.shadow;
        t.danger = self.danger;
        t.danger_text = Color::WHITE;
        t
    }

    /// The shared [`Pal`] for suite components, via the
    /// shared accent bridge (high contrast and reduced
    /// transparency honoured there, never tinted over).
    pub(crate) fn pal(&self, a11y: &crabby_suite_ui::SuiteA11y) -> Pal {
        crabby_suite_ui::app_pal_with_accent(a11y, self.kind, self.accent)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn designs() -> Vec<TerminalDesign> {
        let mut out = Vec::new();
        for kind in [ThemeKind::Light, ThemeKind::Dark, ThemeKind::Glass] {
            for accent in [AccentChoice::Coral, AccentChoice::Teal, AccentChoice::Navy] {
                out.push(TerminalDesign::derive(kind, accent, false, false));
            }
        }
        out
    }

    #[test]
    fn tokens_derive_from_shared_app_palette() {
        for kind in [ThemeKind::Light, ThemeKind::Dark, ThemeKind::Glass] {
            let d = TerminalDesign::derive(kind, AccentChoice::Coral, false, false);
            let app = crabby_suite_ui::app_palette(kind);
            assert_eq!(d.surface_canvas, app.bg_top, "{kind:?} canvas");
            assert_eq!(d.surface_chrome, app.chrome, "{kind:?} chrome");
            assert_eq!(d.ink, app.ink, "{kind:?} ink");
            assert_eq!(d.accent_fill, app.accent, "{kind:?} accent");
            assert_eq!(d.on_accent, app.on_accent, "{kind:?} on-accent");
            assert_eq!(d.shadow, app.shadow, "{kind:?} shadow");
        }
    }

    #[test]
    fn accent_family_recolors_fill_and_mark() {
        for kind in [ThemeKind::Light, ThemeKind::Dark, ThemeKind::Glass] {
            let coral = TerminalDesign::derive(kind, AccentChoice::Coral, false, false);
            let teal = TerminalDesign::derive(kind, AccentChoice::Teal, false, false);
            let navy = TerminalDesign::derive(kind, AccentChoice::Navy, false, false);
            assert_ne!(coral.accent_fill, teal.accent_fill, "{kind:?}");
            assert_ne!(coral.accent_fill, navy.accent_fill, "{kind:?}");
            // On-accent ink stays AA on the fill per family.
            for d in [coral, teal, navy] {
                assert!(
                    d.on_accent.contrast_ratio(d.accent_fill) >= 4.5,
                    "{kind:?} {:?} on-accent {:.2}",
                    d.accent,
                    d.on_accent.contrast_ratio(d.accent_fill)
                );
                // The mark reads on the navy chrome band even
                // for the navy family.
                let band = d.surface_chrome_bottom.blend_over(d.surface_canvas_bottom);
                assert!(
                    d.accent_mark.contrast_ratio(band) >= 4.5,
                    "{kind:?} {:?} mark {:.2}",
                    d.accent,
                    d.accent_mark.contrast_ratio(band)
                );
            }
        }
    }

    #[test]
    fn chrome_and_pane_ink_is_aa() {
        for d in designs() {
            for bg in [d.surface_chrome, d.surface_chrome_bottom] {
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
            }
            assert!(
                d.pane_ink.contrast_ratio(d.surface_pane) >= 4.5,
                "{:?} pane ink",
                d.kind
            );
            assert!(
                d.pane_muted.contrast_ratio(d.surface_pane) >= 4.5,
                "{:?} pane muted {:.2}",
                d.kind,
                d.pane_muted.contrast_ratio(d.surface_pane)
            );
            assert!(
                d.link.contrast_ratio(d.surface_pane) >= 4.5,
                "{:?} link {:.2}",
                d.kind,
                d.link.contrast_ratio(d.surface_pane)
            );
        }
    }

    #[test]
    fn dialog_and_command_surfaces_carry_ink_in_every_theme() {
        // Regression guard (Text Editor): Dark/Glass shared
        // card is white at alpha 16/22; surfaces derived
        // from it must blend, not force opaque.
        for d in designs() {
            for (name, bg) in [("dialog", d.surface_dialog), ("command", d.surface_command)] {
                let eff = bg.blend_over(d.surface_canvas_bottom);
                // In Glass the command pill is navy chrome:
                // its ink is chrome ink, not dialog ink.
                let ink = if d.is_glass() && name == "command" {
                    d.chrome_ink
                } else {
                    d.ink
                };
                assert!(
                    ink.contrast_ratio(eff) >= 4.5,
                    "{:?} {name} ink {:.2}",
                    d.kind,
                    ink.contrast_ratio(eff)
                );
            }
            assert!(
                d.faint.contrast_ratio(d.surface_dialog) >= 4.5,
                "{:?} faint/dialog {:.2}",
                d.kind,
                d.faint.contrast_ratio(d.surface_dialog)
            );
        }
    }

    #[test]
    fn light_is_cream_and_pane_stays_dark() {
        let l = TerminalDesign::derive(ThemeKind::Light, AccentChoice::Coral, false, false);
        assert!(l.surface_canvas.r > 0xf0 && l.surface_canvas.b < l.surface_canvas.r);
        assert!(l.surface_chrome.b > l.surface_chrome.r, "navy chrome");
        // Pane stays a dark terminal surface in Light too.
        assert!(
            l.surface_pane.relative_luminance() < 0.05,
            "dark pane in Light"
        );
        let d = TerminalDesign::derive(ThemeKind::Dark, AccentChoice::Coral, false, false);
        assert!(
            d.surface_canvas.b > d.surface_canvas.r,
            "dark navy, not grey"
        );
        assert!(d.surface_pane.relative_luminance() < 0.05);
    }

    #[test]
    fn glass_only_chrome_is_translucent() {
        let g = TerminalDesign::derive(ThemeKind::Glass, AccentChoice::Coral, false, false);
        assert!(g.surface_chrome.a < 255 && g.surface_command.a < 255);
        assert_eq!(g.surface_pane.a, 255, "pane opaque");
        assert_eq!(g.surface_dialog.a, 255, "dialog opaque");
        let reduced = TerminalDesign::derive(ThemeKind::Glass, AccentChoice::Coral, true, false);
        assert_eq!(reduced.surface_chrome.a, 255);
        assert_eq!(reduced.surface_command.a, 255);
    }

    #[test]
    fn logo_is_small_and_radii_are_modern() {
        assert!((16.0..=20.0).contains(&LOGO_PX));
        for d in designs() {
            assert!((12.0..=18.0).contains(&d.radius_card));
            assert!((8.0..=12.0).contains(&d.radius_control));
            assert!((14.0..=20.0).contains(&d.radius_dialog));
            assert_eq!(d.radius_pill, 21.0);
        }
    }

    #[test]
    fn reduced_motion_collapses_motion_tokens() {
        let d = TerminalDesign::derive(ThemeKind::Light, AccentChoice::Coral, false, true);
        assert_eq!((d.motion_fast_ms, d.motion_base_ms), (0, 0));
        let d = TerminalDesign::derive(ThemeKind::Light, AccentChoice::Coral, false, false);
        assert!(d.motion_base_ms > d.motion_fast_ms && d.motion_fast_ms > 0);
    }

    #[test]
    fn high_contrast_theme_is_never_overridden() {
        let base = Theme::light();
        let d = TerminalDesign::derive(ThemeKind::Light, AccentChoice::Teal, false, false);
        assert_eq!(d.theme(base, true).text, base.text);
        assert_eq!(d.theme(base, false).text, d.ink);
        assert_eq!(d.theme(base, false).accent_text, d.on_accent);
    }
}
