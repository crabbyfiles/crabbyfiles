//! Settings design tokens: unified Crabby look from the shared
//! `app_palette` single owner (navy command pill, cream Light
//! canvas, coral active pill, teal secondary, rounded cards).
//! No per-app palette copy: colours resolve through
//! `crabby_suite_ui::app_palette`; geometry/hit rects unchanged.
//! Accessibility high-contrast / reduced-transparency palettes
//! (resolved by `SuiteA11y::palette`) always win over the brand
//! surfaces — see `SettingsDesign::from`.
use crabby_suite_ui::chrome as suite;
use foundation::Color;
use ui::ThemeKind;

pub(crate) const LOGO_PX: f32 = 20.0;
pub(crate) const WINDOW_RADIUS: f32 = 14.0;
pub(crate) const RADIUS_CARD: f32 = 16.0;
pub(crate) const RADIUS_ROW: f32 = 12.0;
pub(crate) const RADIUS_PILL: f32 = 999.0;

/// Coral active-pill fill deepened until white text meets AA,
/// for any accent the shared palette hands us.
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

/// Strict `WxH` render-QA size: digits only, clamped to a sane
/// screenshot range, `None` on anything malformed (fail closed).
pub(crate) fn parse_render_size(v: &str) -> Option<(u32, u32)> {
    let (w, h) = v.split_once(['x', 'X'])?;
    if w.is_empty()
        || h.is_empty()
        || !w.bytes().all(|b| b.is_ascii_digit())
        || !h.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let w: u32 = w.parse().ok()?;
    let h: u32 = h.parse().ok()?;
    Some((w.clamp(640, 5120), h.clamp(480, 2880)))
}

/// Row height that stretches `rows` rows (with `gap` between
/// them) to fill `avail`, clamped to `[min, max]`; `None` when
/// even `min`-height rows do not fit, so callers keep their
/// compact layout instead of squeezing. Tall cards use this so
/// content distributes over the card instead of clustering at
/// the top above a large empty area.
pub(crate) fn stretch_rows(avail: f32, rows: usize, gap: f32, min: f32, max: f32) -> Option<f32> {
    if rows == 0 || !avail.is_finite() {
        return None;
    }
    let each = (avail - gap * (rows - 1) as f32) / rows as f32;
    (each >= min).then(|| each.min(max))
}

/// How many `row_h` rows (with `gap` between them) fit in
/// `avail`, capped at `max`; 0 when not even one fits.
pub(crate) fn rows_that_fit(avail: f32, row_h: f32, gap: f32, max: usize) -> usize {
    if !avail.is_finite() || row_h <= 0.0 || avail < row_h {
        return 0;
    }
    (((avail + gap) / (row_h + gap)).floor() as usize).min(max)
}

/// Resolved unified surfaces for one frame: shared
/// `app_palette` unless accessibility resolved a different
/// palette (high contrast / reduced transparency wins verbatim).
#[derive(Clone, Copy)]
pub(crate) struct SettingsDesign {
    pub canvas: Color,
    pub canvas_bottom: Color,
    pub chrome: Color,
    pub chrome_bottom: Color,
    pub content: Color,
    pub card: Color,
    pub ink: Color,
    pub muted: Color,
    pub faint: Color,
    pub line: Color,
    pub active_pill: Color,
    pub on_accent: Color,
    pub teal: Color,
    pub teal_soft: Color,
    pub shadow: Color,
    pub danger: Color,
    pub on_chrome: Color,
    pub on_chrome_muted: Color,
    pub sidebar: Color,
    pub sidebar_bottom: Color,
    pub on_sidebar: Color,
    pub on_sidebar_muted: Color,
}

impl SettingsDesign {
    pub(crate) fn from(kind: ThemeKind, pal: suite::Pal) -> Self {
        let base = suite::palette(kind);
        if pal.chrome != base.chrome || pal.ink != base.ink || pal.bg != base.bg {
            return Self {
                canvas: pal.bg_top,
                canvas_bottom: pal.bg_bottom,
                chrome: pal.chrome,
                chrome_bottom: pal.chrome_bottom,
                content: pal.paper,
                card: pal.card,
                ink: pal.ink,
                muted: pal.muted,
                faint: pal.faint,
                line: pal.border,
                active_pill: active_pill(pal.accent),
                on_accent: pal.on_accent,
                teal: pal.info,
                teal_soft: pal.accent_soft,
                shadow: pal.shadow,
                danger: pal.danger,
                on_chrome: pal.on_chrome,
                on_chrome_muted: pal.on_chrome_muted,
                sidebar: pal.paper,
                sidebar_bottom: pal.paper,
                on_sidebar: pal.ink,
                on_sidebar_muted: pal.muted,
            };
        }
        let app = crabby_suite_ui::app_palette(kind);
        Self {
            canvas: app.bg_top,
            canvas_bottom: app.bg_bottom,
            chrome: app.chrome,
            chrome_bottom: app.chrome_bottom,
            content: app.content,
            card: app.card,
            ink: app.ink,
            muted: app.muted,
            faint: app.muted.lerp(app.bg_top, 0.35),
            line: app.line,
            active_pill: active_pill(app.accent),
            on_accent: app.on_accent,
            teal: app.teal,
            teal_soft: app.teal_soft,
            shadow: app.shadow,
            danger: base.danger,
            on_chrome: Color::WHITE,
            on_chrome_muted: Color::WHITE.lerp(app.sidebar, 0.38),
            sidebar: app.sidebar,
            sidebar_bottom: app.sidebar.lerp(app.chrome_bottom, 0.55),
            on_sidebar: Color::WHITE,
            on_sidebar_muted: Color::WHITE.lerp(app.sidebar, 0.42),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn active_pill_aa_any_accent() {
        for a in [
            Color::rgb(255, 255, 0),
            Color::WHITE,
            Color::rgb(240, 100, 35),
            Color::rgb(0, 200, 255),
        ] {
            assert!(Color::WHITE.contrast_ratio(active_pill(a)) >= 4.5);
        }
    }
    #[test]
    fn render_size_strict_and_clamped() {
        assert_eq!(parse_render_size("1920x1080"), Some((1920, 1080)));
        assert_eq!(parse_render_size("10x10"), Some((640, 480)));
        assert_eq!(parse_render_size("99999x99999"), Some((5120, 2880)));
        for bad in ["", "1920", "x1080", "1920x", "-5x10", "19 20x1080", "aXb"] {
            assert_eq!(parse_render_size(bad), None, "{bad:?}");
        }
    }
    #[test]
    fn tokens() {
        assert_eq!(LOGO_PX, 20.0);
        assert_eq!(WINDOW_RADIUS, 14.0);
        assert!(RADIUS_CARD > RADIUS_ROW);
    }
    #[test]
    fn stretch_rows_fills_or_declines() {
        // 246px for 3 rows, 10px gaps: fills exactly.
        assert_eq!(stretch_rows(246.0, 3, 10.0, 48.0, 96.0), Some(75.333336));
        // Very tall: capped, never ballooning rows.
        assert_eq!(stretch_rows(900.0, 3, 10.0, 48.0, 96.0), Some(96.0));
        // Too short for minimum rows: caller stays compact.
        assert_eq!(stretch_rows(120.0, 3, 10.0, 48.0, 96.0), None);
        assert_eq!(stretch_rows(f32::NAN, 3, 10.0, 48.0, 96.0), None);
        assert_eq!(stretch_rows(300.0, 0, 10.0, 48.0, 96.0), None);
    }
    #[test]
    fn rows_that_fit_counts_and_caps() {
        assert_eq!(rows_that_fit(240.0, 24.0, 0.0, 12), 10);
        assert_eq!(rows_that_fit(1000.0, 24.0, 0.0, 12), 12);
        assert_eq!(rows_that_fit(100.0, 40.0, 8.0, 3), 2);
        assert_eq!(rows_that_fit(20.0, 24.0, 0.0, 12), 0);
        assert_eq!(rows_that_fit(f32::INFINITY, 24.0, 0.0, 12), 0);
    }
    #[test]
    fn design_from_app_palette() {
        for kind in [ThemeKind::Light, ThemeKind::Dark, ThemeKind::Glass] {
            let d = SettingsDesign::from(kind, suite::palette(kind));
            let app = crabby_suite_ui::app_palette(kind);
            assert_eq!(d.canvas, app.bg_top);
            assert_eq!(d.chrome, app.chrome);
            assert_eq!(d.teal, app.teal);
            assert!(Color::WHITE.contrast_ratio(d.active_pill) >= 4.5);
        }
    }
}
