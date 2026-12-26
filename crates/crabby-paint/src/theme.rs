//! Paint design tokens: the distinct Crabby look for Paint —
//! deep navy tool rail, warm cream/paper canvas surround in
//! Light, coral accent used sparingly (active tool pill,
//! primary action, selection), sea-teal secondary marks, a
//! floating command pill, rounded clipped cards, and a small
//! crab mark (18px, never a tile).
//!
//! Token naming mirrors the shared scheme
//! (`color.surface.*` / `space.*` / `radius.*` / `motion.*` /
//! `density.*`); the fields below are those tokens, derived
//! from the theme kind, the user's accent colour
//! (`appearance.accent` in the shared Crabby settings file,
//! `CRABBY_PAINT_ACCENT` QA override) and the shared density
//! metrics, so customisation flows through instead of being
//! hard-coded per draw site. Dark keeps the navy identity
//! instead of neutral charcoal. Glass rule: only chrome
//! (title bar, command pill, tool rail, inspector, status
//! bar) is translucent; the canvas card and dialogs stay
//! opaque in every theme.
//!
//! Geometry is deliberately untouched by this module: hit
//! rects and layout stay where the tested code puts them.
//! This module only supplies colours/radii/spacing, plus a
//! [`Pal`] projection so shared suite-ui components
//! (buttons, rows, fields, scrollbars) speak the same
//! language. High-contrast palettes from the a11y layer are
//! never overridden (see `PaintDesign::apply`).

use crabby_suite_ui::chrome::Pal;
use foundation::{Color, Rect};
use ui::ThemeKind;

/// `density.logo` — small crab mark size. The old oversized
/// logo tile is gone; 18px matches native icon scale.
pub(crate) const LOGO_PX: f32 = 18.0;
/// `radius.window` — corner radius the frame background is
/// clipped to inside a rounded host window.
pub(crate) const WINDOW_RADIUS: f32 = 14.0;
/// Default accent: crab coral.
pub(crate) const DEFAULT_ACCENT: Color = Color::rgb(0xf0, 0x64, 0x23);
/// Secondary brand mark colour (sea teal), sparing use.
pub(crate) const TEAL: Color = Color::rgb(0x0e, 0x7c, 0x86);

fn hex(v: u32) -> Color {
    Color::from_argb_u32(0xff00_0000 | v)
}

/// Deepen `accent` toward black until white text on it is AA.
/// Any user colour works: pale yellows become a readable
/// amber, saturated hues keep their identity.
fn deepen_for_white(accent: Color) -> Color {
    let mut c = Color::rgb(accent.r, accent.g, accent.b);
    for _ in 0..48 {
        if Color::WHITE.contrast_ratio(c) >= 4.5 {
            break;
        }
        c = c.lerp(Color::BLACK, 0.08);
    }
    c
}

/// Move `accent` until it reads as text (AA) on `surface`:
/// darken on light surfaces, lighten on dark ones.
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

/// Canonical `#rrggbb` accent (the shared-settings spelling);
/// anything else refuses so a hostile value cannot smuggle
/// alpha or format characters into the palette.
pub(crate) fn parse_accent(s: &str) -> Option<Color> {
    let h = s.strip_prefix('#')?;
    if h.len() != 6 || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let v = u32::from_str_radix(h, 16).ok()?;
    Some(hex(v))
}

/// The user's accent: `CRABBY_PAINT_ACCENT` QA override, else
/// `appearance.accent` from the shared Crabby settings file
/// (same file density/a11y load from), else crab coral.
/// Read once and cached by the caller; the file read is
/// capped so a planted oversized settings file cannot hang
/// startup.
pub(crate) fn load_accent() -> Color {
    static CACHE: std::sync::OnceLock<Color> = std::sync::OnceLock::new();
    *CACHE.get_or_init(load_accent_uncached)
}

fn load_accent_uncached() -> Color {
    if let Ok(v) = std::env::var("CRABBY_PAINT_ACCENT") {
        if let Some(c) = parse_accent(v.trim()) {
            return c;
        }
    }
    let path = crabby_suite_ui::density::shared_settings_path();
    if let Ok(file) = std::fs::File::open(path) {
        use std::io::Read;
        let mut buf = Vec::new();
        if file.take(256 * 1024 + 1).read_to_end(&mut buf).is_ok() && buf.len() <= 256 * 1024 {
            if let Ok(text) = String::from_utf8(buf) {
                if let Ok(cfg) = foundation::Config::parse(&text) {
                    if let Some(c) = cfg
                        .get_string("appearance.accent")
                        .and_then(|s| parse_accent(&s))
                    {
                        return c;
                    }
                }
            }
        }
    }
    DEFAULT_ACCENT
}

/// Derived Paint tokens for one (kind, accent, density)
/// combination. Cheap to copy; derivation is cached.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct PaintDesign {
    pub kind: ThemeKind,
    pub accent: Color,
    // color.surface.*
    /// Window surround (cream Light / deep navy Dark+Glass).
    pub surface_canvas: Color,
    pub surface_canvas_bottom: Color,
    /// Inspector / resting card fill + hairline.
    pub surface_card: Color,
    pub surface_card_border: Color,
    /// Canvas card: opaque in every theme (Glass rule).
    pub surface_paper: Color,
    /// Dialog surface: opaque in every theme (Glass rule).
    pub surface_dialog: Color,
    /// Floating command-pill fill + hairline.
    pub surface_command: Color,
    pub surface_command_border: Color,
    /// Inset field fill (path / hex / rename / search).
    pub surface_field: Color,
    /// Navy tool-rail gradient + ink that stays AA on it.
    pub surface_sidebar_top: Color,
    pub surface_sidebar_bottom: Color,
    pub sidebar_ink: Color,
    pub sidebar_muted: Color,
    pub sidebar_hover: Color,
    /// Active tool pill: accent deepened until white is AA.
    pub sidebar_active: Color,
    pub sidebar_active_ink: Color,
    /// Title/status chrome (navy band in every theme).
    pub surface_chrome: Color,
    pub chrome_ink: Color,
    pub chrome_muted: Color,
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
    pub good: Color,
    pub warn: Color,
    pub danger: Color,
    /// Transparency checkerboard under the canvas.
    pub checker_a: Color,
    pub checker_b: Color,
    pub shadow: Color,
    // space.* / radius.* / density.* (logical px)
    pub space_xs: f32,
    pub space_sm: f32,
    pub space_md: f32,
    pub space_lg: f32,
    pub space_xl: f32,
    pub radius_control: f32,
    pub radius_card: f32,
    pub radius_dialog: f32,
    pub radius_pill: f32,
    pub control_h: f32,
    pub chip_h: f32,
    // motion.* (ms; honoured only where Paint animates —
    // currently nothing animates, the tokens pin the scale
    // and collapse under reduced motion)
    pub motion_fast_ms: u32,
    pub motion_base_ms: u32,
}

impl PaintDesign {
    /// Cached derivation: draw code asks every frame, and the
    /// accent contrast searches must not rerun per frame.
    /// Keyed on everything the tokens derive from (kind,
    /// accent, density metrics, reduced transparency); a
    /// settings change misses and recomputes exactly once.
    pub(crate) fn derive(
        kind: ThemeKind,
        accent: Color,
        reduced_transparency: bool,
        reduced_motion: bool,
    ) -> Self {
        use std::cell::Cell;
        thread_local! {
            static CACHE: Cell<Option<(u64, PaintDesign)>> = const { Cell::new(None) };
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
        // Radius follows the density metrics the user picked,
        // clamped to the modern range (never square, never
        // blob). Pill radius is half the command height.
        let radius_card = (m.radius_lg + 6.0).clamp(12.0, 18.0);
        let radius_control = (m.radius_md + 4.0).clamp(8.0, 12.0);
        let radius_dialog = (m.radius_xl + 4.0).clamp(14.0, 20.0);
        let accent_fill = deepen_for_white(accent);
        let (motion_fast_ms, motion_base_ms) = if reduced_motion { (0, 0) } else { (120, 200) };
        let base = Self {
            kind,
            accent,
            surface_canvas: hex(0xfaf6ef),
            surface_canvas_bottom: hex(0xf3ecdd),
            surface_card: Color::WHITE,
            surface_card_border: hex(0xe7ddcb),
            surface_paper: Color::WHITE,
            surface_dialog: Color::WHITE,
            surface_command: Color::WHITE,
            surface_command_border: hex(0xe8e0d2),
            surface_field: hex(0xfaf6ef),
            surface_sidebar_top: hex(0x0d2650),
            surface_sidebar_bottom: hex(0x071633),
            sidebar_ink: hex(0xf4f7ff),
            sidebar_muted: hex(0xa9bcd9),
            sidebar_hover: Color::WHITE.with_alpha(26),
            sidebar_active: accent_fill,
            sidebar_active_ink: Color::WHITE,
            surface_chrome: hex(0x0d2650),
            chrome_ink: hex(0xf4f7ff),
            chrome_muted: hex(0xa9bcd9),
            ink: hex(0x16283f),
            muted: hex(0x46586e),
            faint: hex(0x5d6f86),
            border: hex(0xe7ddcb),
            border_strong: hex(0xcdbfa4),
            chip: hex(0xf3ecdd),
            hover: hex(0xf6efe1),
            pressed: hex(0xede2cd),
            accent_fill,
            accent_fill_hover: accent_fill.lerp(Color::BLACK, 0.10),
            accent_ink: ink_on(accent, hex(0xfaf6ef)),
            accent_soft: accent.with_alpha(34),
            focus: ink_on(accent, hex(0xfaf6ef)),
            teal: TEAL,
            good: hex(0x146c43),
            warn: hex(0x8a5200),
            danger: hex(0xb3261e),
            checker_a: Color::WHITE,
            checker_b: hex(0xe6dfd0),
            shadow: hex(0x0d2650).with_alpha(36),
            space_xs: m.space_xs,
            space_sm: m.space_sm,
            space_md: m.space_md,
            space_lg: m.space_lg,
            space_xl: m.space_xl,
            radius_control,
            radius_card,
            radius_dialog,
            radius_pill: 19.0,
            control_h: m.control_h,
            chip_h: m.chip_h,
            motion_fast_ms,
            motion_base_ms,
        };
        match kind {
            ThemeKind::Light => Self {
                // Cream faintly tinted by the chosen accent so
                // a violet accent does not sit on orange paper.
                surface_canvas: hex(0xfaf6ef).lerp(accent, 0.03),
                surface_canvas_bottom: hex(0xf3ecdd).lerp(accent, 0.04),
                surface_field: hex(0xfaf6ef).lerp(accent, 0.03),
                ..base
            },
            ThemeKind::Dark => Self {
                surface_canvas: hex(0x0b1526),
                surface_canvas_bottom: hex(0x081020),
                surface_card: hex(0x101e35),
                surface_card_border: hex(0x22345a),
                surface_paper: hex(0x0e1c33),
                surface_dialog: hex(0x12233f),
                surface_command: hex(0x14233d),
                surface_command_border: hex(0x24365a),
                surface_field: hex(0x1b2e4f),
                surface_sidebar_top: hex(0x0a1e42),
                surface_sidebar_bottom: hex(0x050f24),
                surface_chrome: hex(0x081831),
                ink: hex(0xf4f7ff),
                muted: hex(0xb3c3dc),
                faint: hex(0x93a7c4),
                border: hex(0x22345a),
                border_strong: hex(0x35507e),
                chip: hex(0x1b2e4f),
                hover: hex(0x1a2c4c),
                pressed: hex(0x0d1a30),
                accent_ink: ink_on(accent, hex(0x101e35)),
                accent_soft: accent.with_alpha(52),
                focus: ink_on(accent, hex(0x101e35)),
                teal: hex(0x4cc9c0),
                good: hex(0x6ccb8f),
                warn: hex(0xf0b35e),
                danger: hex(0xf5a49a),
                checker_a: hex(0x22345a),
                checker_b: hex(0x16263f),
                shadow: Color::BLACK.with_alpha(90),
                ..base
            },
            ThemeKind::Glass => {
                // Chrome translucent, canvas/dialog opaque.
                // Reduced transparency opaque-ifies the chrome
                // too (a11y preference wins over the look).
                let a = |c: Color, alpha: u8| {
                    if reduced_transparency {
                        c
                    } else {
                        c.with_alpha(alpha)
                    }
                };
                Self {
                    surface_canvas: hex(0x10263f),
                    surface_canvas_bottom: hex(0x081426),
                    surface_card: a(hex(0x162c47), 215),
                    surface_card_border: Color::WHITE.with_alpha(48),
                    surface_paper: hex(0x0e1f38),
                    surface_dialog: hex(0x12233f),
                    surface_command: a(hex(0x1a3458), 190),
                    surface_command_border: Color::WHITE.with_alpha(56),
                    surface_field: a(Color::WHITE, 30),
                    surface_sidebar_top: a(hex(0x0d2650), 205),
                    surface_sidebar_bottom: a(hex(0x071633), 225),
                    sidebar_muted: hex(0xb9cbe6),
                    sidebar_hover: Color::WHITE.with_alpha(34),
                    surface_chrome: a(hex(0x0d2650), 205),
                    chrome_muted: hex(0xb9cbe6),
                    ink: hex(0xf4f7ff),
                    muted: hex(0xc3d2e8),
                    faint: hex(0xa4b8d4),
                    border: Color::WHITE.with_alpha(48),
                    border_strong: Color::WHITE.with_alpha(96),
                    chip: Color::WHITE.with_alpha(28),
                    hover: Color::WHITE.with_alpha(38),
                    pressed: Color::WHITE.with_alpha(16),
                    accent_ink: ink_on(accent, hex(0x10263f)),
                    accent_soft: accent.with_alpha(64),
                    focus: ink_on(accent, hex(0x10263f)),
                    teal: hex(0x5fd4c8),
                    good: hex(0x7fd6a4),
                    warn: hex(0xf5c26b),
                    danger: hex(0xffa79c),
                    checker_a: hex(0x22345a),
                    checker_b: hex(0x16263f),
                    shadow: Color::BLACK.with_alpha(110),
                    radius_card: radius_card.max(14.0),
                    ..base
                }
            }
        }
    }

    pub(crate) fn is_light(&self) -> bool {
        self.kind == ThemeKind::Light
    }
    pub(crate) fn is_glass(&self) -> bool {
        self.kind == ThemeKind::Glass
    }

    /// Project the tokens onto the shared suite palette so
    /// suite components (buttons, rows, fields, scrollbars,
    /// focus ring) render in the Paint look. `base` is the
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
            chrome_bottom: self.surface_chrome,
            sidebar: self.surface_sidebar_top,
            sidebar_top: self.surface_sidebar_top,
            sidebar_bottom: self.surface_sidebar_bottom,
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
            selected: self.accent_soft,
            stroke_strong: self.border_strong,
            acrylic: self.surface_command,
        }
    }

    /// Palette variant for controls sitting on the navy tool
    /// rail: same components, ink/fills that stay AA on navy.
    pub(crate) fn sidebar_pal(&self, base: Pal, high_contrast: bool) -> Pal {
        if high_contrast {
            return base;
        }
        let mut pal = self.pal(base, false);
        pal.card = Color::WHITE.with_alpha(18);
        pal.card_top = pal.card;
        pal.card_sel = self.sidebar_active;
        pal.paper = self.surface_sidebar_bottom;
        pal.ink = self.sidebar_ink;
        pal.muted = self.sidebar_muted;
        pal.faint = self.sidebar_muted;
        pal.border = Color::WHITE.with_alpha(52);
        pal.border_strong = Color::WHITE.with_alpha(96);
        pal.chip = Color::WHITE.with_alpha(26);
        pal.field = Color::WHITE.with_alpha(22);
        pal.key = Color::WHITE.with_alpha(20);
        pal.key_op = Color::WHITE.with_alpha(14);
        pal.hover = self.sidebar_hover;
        pal.pressed = Color::WHITE.with_alpha(40);
        pal.accent_ink = ink_on(self.accent, self.surface_sidebar_top);
        pal.focus = pal.accent_ink;
        pal.divider = Color::WHITE.with_alpha(40);
        pal.disabled_ink = self.sidebar_muted.with_alpha(150);
        pal.selected = self.sidebar_active;
        pal.accent_soft = self.sidebar_active;
        pal
    }
}

/// Damage tracking for present: the union of logical rects
/// changed since the last presented frame, in device pixels.
/// The platform `present_region` contract assumes the rest
/// of the window already shows the previous frame, so the
/// caller must only use a sub-region when the previous
/// framebuffer is retained and redrawn in place; anything
/// structural (resize, theme, first frame) is full damage.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(crate) struct Damage {
    rect: Option<Rect>,
}

impl Damage {
    pub(crate) fn full() -> Self {
        Self {
            rect: Some(Rect::new(0.0, 0.0, f32::MAX / 4.0, f32::MAX / 4.0)),
        }
    }
    pub(crate) fn add(&mut self, r: Rect) {
        if !(r.width() > 0.0 && r.height() > 0.0) {
            return;
        }
        self.rect = Some(match self.rect {
            None => r,
            Some(d) => Rect::new(
                d.x().min(r.x()),
                d.y().min(r.y()),
                d.right().max(r.right()) - d.x().min(r.x()),
                d.bottom().max(r.bottom()) - d.y().min(r.y()),
            ),
        });
    }
    pub(crate) fn is_empty(&self) -> bool {
        self.rect.is_none()
    }
    /// Device-pixel region clamped to the framebuffer, or
    /// `None` for empty damage. A region covering (nearly)
    /// the whole frame reports as the whole frame so the
    /// caller can take the plain full-present path.
    pub(crate) fn device_region(
        &self,
        scale: f32,
        fb_w: u32,
        fb_h: u32,
    ) -> Option<(u32, u32, u32, u32)> {
        let r = self.rect?;
        let x0 = (r.x() * scale).floor().max(0.0) as u32;
        let y0 = (r.y() * scale).floor().max(0.0) as u32;
        let x1 = ((r.right() * scale).ceil() as i64).clamp(0, fb_w as i64) as u32;
        let y1 = ((r.bottom() * scale).ceil() as i64).clamp(0, fb_h as i64) as u32;
        if x1 <= x0 || y1 <= y0 {
            return None;
        }
        Some((
            x0.min(fb_w),
            y0.min(fb_h),
            x1 - x0.min(fb_w),
            y1 - y0.min(fb_h),
        ))
    }
    /// True when the region is worth a partial present
    /// (strictly smaller than the frame by a real margin).
    pub(crate) fn is_partial(&self, scale: f32, fb_w: u32, fb_h: u32) -> bool {
        match self.device_region(scale, fb_w, fb_h) {
            Some((_, _, w, h)) => (w as u64 * h as u64) < (fb_w as u64 * fb_h as u64) * 3 / 4,
            None => false,
        }
    }
}

/// Frame pacing: coalesce pointer-move redraws to at most
/// one present per interval while drawing (the event loop
/// already only redraws on events; this caps a fast pointer
/// stream at display rate instead of event rate). Returns
/// how long to wait before the next present is due.
pub(crate) fn pace_wait_ms(since_last_present_ms: u64, drawing: bool) -> u64 {
    const FRAME_MS: u64 = 16;
    if !drawing {
        return 0;
    }
    FRAME_MS.saturating_sub(since_last_present_ms)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn designs() -> Vec<PaintDesign> {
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
                out.push(PaintDesign::derive(kind, accent, false, false));
            }
        }
        out
    }

    #[test]
    fn sidebar_and_chrome_ink_is_aa_on_navy_for_every_accent() {
        for d in designs() {
            for bg in [d.surface_sidebar_top, d.surface_sidebar_bottom] {
                let eff = bg.blend_over(d.surface_canvas_bottom);
                assert!(d.sidebar_ink.contrast_ratio(eff) >= 4.5, "{:?} ink", d.kind);
                assert!(
                    d.sidebar_muted.contrast_ratio(eff) >= 4.5,
                    "{:?} muted {:.2}",
                    d.kind,
                    d.sidebar_muted.contrast_ratio(eff)
                );
            }
            assert!(
                d.sidebar_active_ink.contrast_ratio(d.sidebar_active) >= 4.5,
                "{:?} active pill",
                d.kind
            );
            assert!(
                Color::WHITE.contrast_ratio(d.accent_fill) >= 4.5,
                "{:?} accent fill",
                d.kind
            );
        }
    }

    #[test]
    fn body_ink_is_aa_on_card_and_canvas() {
        for d in designs() {
            let card = d.surface_card.blend_over(d.surface_canvas_bottom);
            assert!(d.ink.contrast_ratio(card) >= 4.5, "{:?} ink/card", d.kind);
            assert!(
                d.muted.contrast_ratio(card) >= 4.5,
                "{:?} muted/card",
                d.kind
            );
            assert!(
                d.accent_ink.contrast_ratio(card) >= 4.5,
                "{:?} accent ink/card {:.2}",
                d.kind,
                d.accent_ink.contrast_ratio(card)
            );
        }
    }

    #[test]
    fn light_is_cream_and_navy_dark_keeps_navy_identity() {
        let l = PaintDesign::derive(ThemeKind::Light, DEFAULT_ACCENT, false, false);
        assert!(l.surface_canvas.r > 0xf0 && l.surface_canvas.b < l.surface_canvas.r);
        assert!(
            l.surface_sidebar_top.b > l.surface_sidebar_top.r,
            "navy rail"
        );
        let d = PaintDesign::derive(ThemeKind::Dark, DEFAULT_ACCENT, false, false);
        assert!(
            d.surface_canvas.b > d.surface_canvas.r,
            "dark navy, not grey"
        );
        assert!(d.surface_card.b > d.surface_card.r);
    }

    #[test]
    fn glass_only_chrome_is_translucent() {
        let g = PaintDesign::derive(ThemeKind::Glass, DEFAULT_ACCENT, false, false);
        assert!(g.surface_command.a < 255 && g.surface_sidebar_top.a < 255);
        assert_eq!(g.surface_paper.a, 255, "canvas card opaque");
        assert_eq!(g.surface_dialog.a, 255, "dialog opaque");
        let reduced = PaintDesign::derive(ThemeKind::Glass, DEFAULT_ACCENT, true, false);
        assert_eq!(reduced.surface_command.a, 255);
        assert_eq!(reduced.surface_sidebar_top.a, 255);
    }

    #[test]
    fn logo_is_small_and_radii_are_modern() {
        assert!((16.0..=20.0).contains(&LOGO_PX));
        for d in designs() {
            assert!((12.0..=18.0).contains(&d.radius_card));
            assert!((8.0..=12.0).contains(&d.radius_control));
            assert_eq!(d.radius_pill, 19.0);
        }
        assert_eq!(WINDOW_RADIUS, 14.0);
    }

    #[test]
    fn accent_choice_recolors_active_pill_and_soft() {
        let orange =
            PaintDesign::derive(ThemeKind::Light, Color::rgb(0xea, 0x58, 0x0c), false, false);
        let violet =
            PaintDesign::derive(ThemeKind::Light, Color::rgb(0x7c, 0x3a, 0xed), false, false);
        assert_ne!(orange.sidebar_active, violet.sidebar_active);
        assert!(orange.sidebar_active.r > orange.sidebar_active.b);
        assert!(violet.sidebar_active.b > violet.sidebar_active.r);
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
    fn reduced_motion_collapses_motion_tokens() {
        let d = PaintDesign::derive(ThemeKind::Light, DEFAULT_ACCENT, false, true);
        assert_eq!((d.motion_fast_ms, d.motion_base_ms), (0, 0));
        let d = PaintDesign::derive(ThemeKind::Light, DEFAULT_ACCENT, false, false);
        assert!(d.motion_base_ms > d.motion_fast_ms && d.motion_fast_ms > 0);
    }

    #[test]
    fn high_contrast_base_palette_is_never_overridden() {
        let base = crabby_suite_ui::chrome::palette(ThemeKind::Light);
        let d = PaintDesign::derive(ThemeKind::Light, DEFAULT_ACCENT, false, false);
        let pal = d.pal(base, true);
        assert_eq!(pal.ink, base.ink);
        assert_eq!(pal.card, base.card);
        let pal = d.pal(base, false);
        assert_eq!(pal.card, d.surface_card);
        assert_eq!(pal.sidebar_top, d.surface_sidebar_top);
    }

    #[test]
    fn damage_union_clamps_and_classifies() {
        let mut dmg = Damage::default();
        assert!(dmg.is_empty());
        assert_eq!(dmg.device_region(1.0, 100, 100), None);
        dmg.add(Rect::new(10.0, 10.0, 20.0, 10.0));
        dmg.add(Rect::new(50.0, 5.0, 10.0, 10.0));
        assert_eq!(dmg.device_region(2.0, 200, 200), Some((20, 10, 100, 30)));
        assert!(dmg.is_partial(2.0, 200, 200));
        // Off-frame damage clamps instead of wrapping.
        let mut off = Damage::default();
        off.add(Rect::new(90.0, 90.0, 50.0, 50.0));
        assert_eq!(off.device_region(1.0, 100, 100), Some((90, 90, 10, 10)));
        // Full damage is never partial.
        assert!(!Damage::full().is_partial(1.0, 100, 100));
        assert_eq!(
            Damage::full().device_region(1.0, 100, 100),
            Some((0, 0, 100, 100))
        );
    }

    #[test]
    fn frame_pacing_only_caps_drawing() {
        assert_eq!(pace_wait_ms(0, false), 0);
        assert_eq!(pace_wait_ms(0, true), 16);
        assert_eq!(pace_wait_ms(10, true), 6);
        assert_eq!(pace_wait_ms(100, true), 0);
    }
}
