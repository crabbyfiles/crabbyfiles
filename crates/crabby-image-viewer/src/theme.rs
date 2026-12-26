//! Image Viewer design tokens: the unified Crabby look for the
//! image viewer — navy title/status bands, cream canvas
//! surround in Light, coral accent used sparingly (primary
//! actions, active theme segment, favorite marks), sea-teal
//! secondary marks (selection, status dot, focus), floating
//! command-pill group tracks, rounded clipped card
//! surfaces, and a small crab mark (18px, never a tile).
//!
//! Every surface/ink token resolves from the shared owners
//! first: `crabby_suite_ui::app_palette_with_accent`
//! (`color.*`, with the user's accent family from
//! `load_shared_accent`) for surfaces/ink/accent/teal/shadow
//! and `crabby_suite_ui::chrome::palette` for the semantic
//! good/warn/danger/info tokens. This module only chooses
//! which shared token fills which image viewer role. The
//! [`Pal`] for suite components comes from the shared
//! `app_pal_with_accent` bridge — no local palette fork, and
//! high contrast is never overridden. One bridge gap is
//! repaired here, not forked: the shared bridge sets
//! `Pal::key_op` to a white chrome-track wash (its docs name
//! Calculator's `Btn::Op` keys as the case that does not
//! read on it; Image Viewer's secondary pill/key surfaces read
//! through the same slot), so [`ImageViewerDesign::pal`] re-points
//! `key_op` at the teal secondary surface below, exactly as
//! Clock/Clipboard repaired it locally. Flagged
//! to the chief as a shared-bridge inconsistency.
//!
//! Token naming mirrors the shared scheme (`color.surface.*`
//! / `space.*` / `radius.*` / `motion.*` / `density.*`);
//! spacing is NOT mirrored — draw code reads `suite::space::*`
//! and `density_metrics()` from the shared owner directly.
//! Radii are the shared density radii plus a fixed offset,
//! clamped (same policy as Paint/Text Editor/Terminal; the
//! shared scale is deliberately tighter than the overhaul
//! bar — flagged to the chief as a unified-system
//! inconsistency).
//!
//! Glass rule: only chrome (title band, command pill,
//! filmstrip tray, status pill) is translucent; the photo
//! stage, gallery, panels and dialogs stay opaque in every
//! theme — they carry reading material.
//!
//! Neutral-canvas rule (photo-specific, preserved from the
//! pre-overhaul palette): the photo stage, transparency
//! checker, thumbnail wells, error card and black label/chip
//! pills stay literal-neutral in every theme (never
//! accent/teal-tinted) so photo colours judge against the
//! same surround in Light, Dark and Glass alike.

use crabby_suite_ui::chrome::{self as suite, Pal};
use crabby_suite_ui::AccentChoice;
use foundation::Color;
use ui::ThemeKind;

/// `density.logo` — small crab mark size (16–20px bar; the
/// old oversized logo tile is gone). Matches Paint/Text/
/// Terminal.
pub(crate) const LOGO_PX: f32 = 18.0;

/// The user's accent family: `CRABBY_IMAGE_ACCENT` QA
/// override (family name `coral|teal|navy` or a canonical
/// `#rrggbb`, classified by hue — the shared
/// [`AccentChoice::from_setting`] grammar), else the shared
/// loader (`CRABBY_ACCENT`, then `appearance.accent` in the
/// shared Crabby settings file), else crab coral. Like
/// Terminal/Clock/Archive, Image Viewer adopts the shared family loader
/// directly (Paint/Text Editor still carry local exact-hex
/// loaders — flagged inconsistency for the chief).
pub(crate) fn load_accent() -> AccentChoice {
    if let Ok(v) = std::env::var("CRABBY_IMAGE_ACCENT") {
        if let Some(choice) = AccentChoice::from_setting(v.trim()) {
            return choice;
        }
    }
    crabby_suite_ui::load_shared_accent()
}

/// Move `accent` until it reads as text (AA) on `surface`:
/// darken on light surfaces, lighten on dark ones. Same
/// derivation the sibling overhauls use for accent ink on
/// surfaces the shared palette does not cover.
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

/// Derived image viewer tokens for one (kind, accent, density)
/// combination. Cheap to copy; derivation is cached.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct ImageViewerDesign {
    pub kind: ThemeKind,
    pub accent: AccentChoice,
    // color.surface.*
    /// Window surround behind the floating pill/cards (cream
    /// Light / deep navy Dark+Glass), from the shared
    /// `app_palette` bg tokens.
    pub surface_canvas: Color,
    pub surface_canvas_bottom: Color,
    /// Title/status chrome band (navy in every theme,
    /// translucent in Glass).
    pub surface_chrome: Color,
    pub surface_chrome_bottom: Color,
    pub chrome_ink: Color,
    pub chrome_muted: Color,
    /// Resting card / panel fill on the canvas.
    pub surface_card: Color,
    /// Reading surface (gallery/panels/dialogs):
    /// opaque in every theme (Glass rule).
    pub surface_dialog: Color,
    /// Floating command-pill fill + hairline (translucent in
    /// Glass: it is chrome).
    pub surface_command: Color,
    pub surface_command_border: Color,
    /// Inset field fill (search / label / duration fields).
    pub surface_field: Color,
    /// Secondary pill/key fill and its teal-tinted secondary
    /// variant (the shared `key`/`key_op` slots).
    pub surface_key: Color,
    pub surface_key_op: Color,
    /// Navy info/queue sidebar (translucent in Glass: it is
    /// chrome; the gallery stays opaque).
    pub surface_sidebar: Color,
    /// Opaque card fill stacked over other content (the
    /// shared card token is a translucent overlay in
    /// Dark/Glass and would bleed).
    pub surface_card_opaque: Color,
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
    /// Accent as a mark on the navy chrome (brand-strength,
    /// not the paper-AA ink).
    pub accent_mark: Color,
    pub accent_soft: Color,
    pub on_accent: Color,
    pub focus: Color,
    pub teal: Color,
    pub teal_soft: Color,
    pub good: Color,
    pub warn: Color,
    pub danger: Color,
    /// Danger ink readable on the navy sidebar/chrome.
    pub danger_on_dark: Color,
    pub shadow: Color,
    // color.surface.stage.* — literal-neutral photo tokens
    // (identical in every theme/accent; see module docs).
    pub surface_stage: Color,
    pub checker_a: Color,
    pub checker_b: Color,
    pub surface_thumb: Color,
    pub surface_error: Color,
    /// Black label/chip pill over a photo + its ink and the
    /// semantic dots drawn on it.
    pub surface_pill: Color,
    pub on_pill: Color,
    pub good_on_pill: Color,
    pub warn_on_pill: Color,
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

impl ImageViewerDesign {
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
            static CACHE: Cell<Option<(u64, ImageViewerDesign)>> = const { Cell::new(None) };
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
        // Paper/dialog are opaque in every theme (Glass
        // rule). The shared Dark/Glass card token is a
        // translucent white overlay (alpha 16/22), NOT an
        // opaque surface: forcing alpha 255 turns cards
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
        // Accent mark on navy: the shared accent token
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
            surface_key: dialog,
            // Operator keys: teal wash over the dialog
            // surface, opaque so ink contrast is exact.
            surface_key_op: app.teal_soft.blend_over(dialog),
            surface_sidebar: chrome_alpha(app.sidebar),
            surface_card_opaque: dialog,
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
            danger_on_dark: ink_on(
                Color::rgb(0xf5, 0xa4, 0x9a),
                app.sidebar.blend_over(app.bg_bottom.with_alpha(255)),
            ),
            shadow: app.shadow,
            surface_stage: Color::rgb(0x10, 0x10, 0x13),
            checker_a: Color::rgb(0x2a, 0x2a, 0x2e),
            checker_b: Color::rgb(0x3a, 0x3a, 0x40),
            surface_thumb: Color::rgb(0x1a, 0x1a, 0x1e),
            surface_error: Color::rgb(0x2b, 0x2b, 0x30),
            surface_pill: Color::BLACK.with_alpha(205),
            on_pill: Color::WHITE,
            good_on_pill: Color::rgb(0x7e, 0xe6, 0x8a),
            warn_on_pill: Color::rgb(0xf2, 0xc6, 0x4c),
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

    /// The shared [`Pal`] for suite components, via the
    /// shared accent bridge (high contrast and reduced
    /// transparency honoured there, never tinted over),
    /// with the one documented bridge gap repaired:
    /// `key_op` is re-pointed from the bridge's white
    /// chrome-track wash to the teal secondary surface, and
    /// the resting key/field/chip fills are made opaque
    /// blends so toggle ink contrast is exact in Dark/Glass
    /// (the bridge card token is a translucent overlay).
    /// In high contrast the AAA palette returns untouched.
    pub(crate) fn pal(&self, a11y: &crabby_suite_ui::SuiteA11y, high_contrast: bool) -> Pal {
        let mut pal = crabby_suite_ui::app_pal_with_accent(a11y, self.kind, self.accent);
        if high_contrast {
            return pal;
        }
        pal.key = self.surface_key;
        pal.key_op = self.surface_key_op;
        pal.field = self.surface_field;
        pal.chip = self.chip;
        pal.paper = self.surface_dialog;
        pal.card = self.surface_dialog;
        pal.card_top = self.surface_dialog;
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

    fn designs() -> Vec<ImageViewerDesign> {
        let mut out = Vec::new();
        for kind in [ThemeKind::Light, ThemeKind::Dark, ThemeKind::Glass] {
            for accent in [AccentChoice::Coral, AccentChoice::Teal, AccentChoice::Navy] {
                out.push(ImageViewerDesign::derive(kind, accent, false, false));
            }
        }
        out
    }

    #[test]
    fn tokens_derive_from_shared_app_palette() {
        for kind in [ThemeKind::Light, ThemeKind::Dark, ThemeKind::Glass] {
            let d = ImageViewerDesign::derive(kind, AccentChoice::Coral, false, false);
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
            let coral = ImageViewerDesign::derive(kind, AccentChoice::Coral, false, false);
            let teal = ImageViewerDesign::derive(kind, AccentChoice::Teal, false, false);
            let navy = ImageViewerDesign::derive(kind, AccentChoice::Navy, false, false);
            assert_ne!(coral.accent_fill, teal.accent_fill, "{kind:?}");
            assert_ne!(coral.accent_fill, navy.accent_fill, "{kind:?}");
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
    fn chrome_and_key_ink_is_aa() {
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
            // Secondary pills/keys carry ink in every
            // theme/accent (the shared bridge key_op gap).
            for (name, bg) in [("key", d.surface_key), ("key_op", d.surface_key_op)] {
                assert_eq!(bg.a, 255, "{:?} {name} opaque", d.kind);
                assert!(
                    d.ink.contrast_ratio(bg) >= 4.5,
                    "{:?} {:?} {name} ink {:.2}",
                    d.kind,
                    d.accent,
                    d.ink.contrast_ratio(bg)
                );
            }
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
    fn light_is_cream_with_navy_chrome() {
        let l = ImageViewerDesign::derive(ThemeKind::Light, AccentChoice::Coral, false, false);
        assert!(l.surface_canvas.r > 0xf0 && l.surface_canvas.b < l.surface_canvas.r);
        assert!(l.surface_chrome.b > l.surface_chrome.r, "navy chrome");
        let d = ImageViewerDesign::derive(ThemeKind::Dark, AccentChoice::Coral, false, false);
        assert!(
            d.surface_canvas.b > d.surface_canvas.r,
            "dark navy, not grey"
        );
    }

    #[test]
    fn glass_only_chrome_is_translucent() {
        let g = ImageViewerDesign::derive(ThemeKind::Glass, AccentChoice::Coral, false, false);
        assert!(g.surface_chrome.a < 255 && g.surface_command.a < 255);
        assert_eq!(g.surface_dialog.a, 255, "dialog opaque");
        assert_eq!(g.surface_key.a, 255, "keys opaque");
        let reduced = ImageViewerDesign::derive(ThemeKind::Glass, AccentChoice::Coral, true, false);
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
        let d = ImageViewerDesign::derive(ThemeKind::Light, AccentChoice::Coral, false, true);
        assert_eq!((d.motion_fast_ms, d.motion_base_ms), (0, 0));
        let d = ImageViewerDesign::derive(ThemeKind::Light, AccentChoice::Coral, false, false);
        assert!(d.motion_base_ms > d.motion_fast_ms && d.motion_fast_ms > 0);
    }

    #[test]
    fn sidebar_and_stacked_cards_carry_ink() {
        for d in designs() {
            let sidebar = d.surface_sidebar.blend_over(d.surface_canvas_bottom);
            assert!(
                d.chrome_ink.contrast_ratio(sidebar) >= 4.5,
                "{:?} sidebar ink",
                d.kind
            );
            assert!(
                d.danger_on_dark.contrast_ratio(sidebar) >= 4.5,
                "{:?} danger on sidebar {:.2}",
                d.kind,
                d.danger_on_dark.contrast_ratio(sidebar)
            );
            assert_eq!(
                d.surface_card_opaque.a, 255,
                "{:?} stacked card opaque",
                d.kind
            );
            assert!(d.ink.contrast_ratio(d.surface_card_opaque) >= 4.5);
            assert!(
                d.danger.contrast_ratio(d.surface_dialog) >= 4.5,
                "{:?} danger",
                d.kind
            );
        }
        let g = ImageViewerDesign::derive(ThemeKind::Glass, AccentChoice::Coral, false, false);
        assert!(g.surface_sidebar.a < 255, "glass sidebar is chrome");
        let reduced = ImageViewerDesign::derive(ThemeKind::Glass, AccentChoice::Coral, true, false);
        assert_eq!(reduced.surface_sidebar.a, 255);
    }
    #[test]
    fn photo_stage_tokens_are_neutral_in_every_theme() {
        let mut stages = Vec::new();
        for d in designs() {
            stages.push((
                d.surface_stage,
                d.checker_a,
                d.checker_b,
                d.surface_thumb,
                d.surface_error,
            ));
            assert_ne!(d.checker_a, d.checker_b);
            let pill = d.surface_pill.blend_over(d.surface_stage);
            assert!(d.on_pill.contrast_ratio(pill) >= 7.0, "{:?} pill", d.kind);
            assert!(
                d.on_pill.contrast_ratio(d.surface_error) >= 7.0,
                "{:?} error card",
                d.kind
            );
        }
        assert!(
            stages.windows(2).all(|w| w[0] == w[1]),
            "photo stage tinted by theme/accent"
        );
    }
}
