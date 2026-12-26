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
    fn tokens() {
        assert_eq!(LOGO_PX, 20.0);
        assert_eq!(WINDOW_RADIUS, 14.0);
        assert!(RADIUS_CARD > RADIUS_ROW);
    }
}
