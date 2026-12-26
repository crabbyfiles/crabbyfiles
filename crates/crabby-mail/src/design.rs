//! Mail design system: distinct Crabby look derived from shared
//! Theme (accent/density/radius flow through). Deep navy sidebar
//! card, warm cream Light canvas, coral active pill, floating
//! command pill, rounded list/reading cards, small crab mark.
//! Geometry/hit rects unchanged; tokens only.
use foundation::Color;
use ui::{Theme, ThemeKind};
pub(crate) const LOGO_PX: f32 = 20.0;
pub(crate) const WINDOW_RADIUS: f32 = 14.0;
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct MailDesign {
    pub kind: ThemeKind,
    pub canvas: Color,
    pub canvas_bottom: Color,
    pub command: Color,
    pub command_border: Color,
    pub card: Color,
    pub card_border: Color,
    pub sidebar_top: Color,
    pub sidebar_bottom: Color,
    pub sidebar_ink: Color,
    pub sidebar_muted: Color,
    pub sidebar_hover: Color,
    pub sidebar_active: Color,
    pub sidebar_active_ink: Color,
    pub accent: Color,
    pub radius_card: f32,
    pub radius_pill: f32,
    pub radius_row: f32,
}
fn hex(v: u32) -> Color {
    Color::from_argb_u32(0xff00_0000 | v)
}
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
impl MailDesign {
    pub(crate) fn from_theme(t: &Theme) -> Self {
        use std::cell::Cell;
        thread_local! { static CACHE: Cell<Option<(u64, MailDesign)>> = const { Cell::new(None) }; }
        let key = ((t.kind as u64) << 56)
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
        let d = Self::derive(t);
        CACHE.with(|c| c.set(Some((key, d))));
        d
    }
    fn derive(t: &Theme) -> Self {
        let radius_card = (t.radius_lg + 6.0).clamp(10.0, 20.0);
        let radius_row = (t.radius_md + 4.0).clamp(8.0, 14.0);
        let accent = t.accent;
        let base = |canvas, canvas_bottom, command, card| Self {
            kind: t.kind,
            canvas,
            canvas_bottom,
            command,
            command_border: Color::WHITE.with_alpha(48),
            card,
            card_border: t.border,
            sidebar_top: hex(0x16283f),
            sidebar_bottom: hex(0x0d1a2c),
            sidebar_ink: hex(0xe8eff7),
            sidebar_muted: hex(0xa8bdd6),
            sidebar_hover: Color::WHITE.with_alpha(18),
            sidebar_active: active_pill(accent),
            sidebar_active_ink: Color::WHITE,
            accent,
            radius_card,
            radius_pill: 999.0,
            radius_row,
        };
        match t.kind {
            ThemeKind::Light => base(
                hex(0xfaf6ef).lerp(accent, 0.03),
                hex(0xf3ecdf).lerp(accent, 0.04),
                hex(0x122238),
                hex(0xfffdf8),
            ),
            ThemeKind::Dark => base(hex(0x0e1622), hex(0x0a111b), hex(0x16283f), t.surface),
            ThemeKind::Glass => base(
                hex(0x1e3a5f),
                hex(0x101e33),
                Color::rgb(0x16, 0x2c, 0x47).with_alpha(205),
                Color::rgb(0x1c, 0x2f, 0x4a),
            ),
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
    fn tokens_per_theme() {
        for k in [ThemeKind::Light, ThemeKind::Dark, ThemeKind::Glass] {
            let d = MailDesign::derive(&Theme::for_kind(k));
            assert_eq!(d.kind, k);
            assert!((10.0..=20.0).contains(&d.radius_card));
            assert!(d.sidebar_ink.contrast_ratio(d.sidebar_bottom) >= 4.5);
        }
        assert_eq!(LOGO_PX, 20.0);
        assert_eq!(WINDOW_RADIUS, 14.0);
    }
}
