//! Calendar design tokens: unified Crabby look from the shared
//! `app_palette` single owner (navy command pill/sidebar, cream
//! Light canvas, coral active pill, teal secondary, rounded
//! cards). No per-app palette copy: colours resolve through
//! `crabby_suite_ui::app_palette`; geometry/hit rects unchanged.
//! Accessibility high-contrast / reduced-transparency palettes
//! (resolved by `SuiteA11y::palette`) always win over the brand
//! surfaces — see `design_from` in main.rs.
use foundation::Color;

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
}
