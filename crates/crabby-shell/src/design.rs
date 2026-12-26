//! Shell design tokens: unified Crabby look from the shared
//! `app_palette` single owner (navy chrome/taskbar, coral
//! active pill, teal secondary, rounded floating surfaces).
//! No per-app palette copy. Accessibility contrast /
//! reduced-transparency overrides in `os_tokens` still win.
use foundation::Color;
use ui::ThemeKind;

pub(crate) const LOGO_PX: f32 = 20.0;
pub(crate) const RADIUS_CARD: f32 = 16.0;
pub(crate) const RADIUS_TASKBAR: f32 = 18.0;
pub(crate) const TASKBAR_INSET: f32 = 8.0;

/// Coral active-pill fill deepened until white text meets AA,
/// for any accent.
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

/// Strict `WxH` render-QA size: digits only, clamped, `None`
/// on anything malformed (fail closed).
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

#[derive(Clone, Copy)]
pub(crate) struct ShellDesign {
    pub chrome: Color,
    pub chrome_bottom: Color,
    pub sidebar: Color,
    pub active_pill: Color,
    pub teal_soft: Color,
    pub shadow: Color,
    pub on_chrome: Color,
    pub on_chrome_muted: Color,
}

impl ShellDesign {
    pub(crate) fn from(kind: ThemeKind, accent: Color) -> Self {
        // Cached per (kind, accent): os_tokens/palette resolve
        // several times per frame.
        thread_local! {
            static CACHE: std::cell::Cell<Option<(ThemeKind, u32, ShellDesign)>> =
                const { std::cell::Cell::new(None) };
        }
        let key = ((accent.r as u32) << 16) | ((accent.g as u32) << 8) | accent.b as u32;
        if let Some(d) = CACHE.with(|c| match c.get() {
            Some((k, a, d)) if k == kind && a == key => Some(d),
            _ => None,
        }) {
            return d;
        }
        let app = crabby_suite_ui::app_palette(kind);
        let design = Self {
            chrome: app.chrome,
            chrome_bottom: app.chrome_bottom,
            sidebar: app.sidebar,
            active_pill: active_pill(accent),
            teal_soft: app.teal_soft,
            shadow: app.shadow,
            on_chrome: Color::WHITE,
            on_chrome_muted: Color::WHITE.lerp(app.sidebar, 0.38),
        };
        CACHE.with(|c| c.set(Some((kind, key, design))));
        design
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
        ] {
            assert!(Color::WHITE.contrast_ratio(active_pill(a)) >= 4.5);
        }
    }
    #[test]
    fn render_size_strict_and_clamped() {
        assert_eq!(parse_render_size("1920x1080"), Some((1920, 1080)));
        assert_eq!(parse_render_size("10x10"), Some((640, 480)));
        assert_eq!(parse_render_size("99999x99999"), Some((5120, 2880)));
        for bad in ["", "1920", "x1080", "-5x10", "aXb"] {
            assert_eq!(parse_render_size(bad), None, "{bad:?}");
        }
    }
    #[test]
    fn design_from_app_palette() {
        for kind in [ThemeKind::Light, ThemeKind::Dark, ThemeKind::Glass] {
            let d = ShellDesign::from(kind, Color::rgb(240, 100, 35));
            let app = crabby_suite_ui::app_palette(kind);
            assert_eq!(d.chrome, app.chrome);
            assert_eq!(d.sidebar, app.sidebar);
            assert!(Color::WHITE.contrast_ratio(d.active_pill) >= 4.5);
        }
        assert_eq!(LOGO_PX, 20.0);
        assert!(RADIUS_TASKBAR > RADIUS_CARD);
    }
}
