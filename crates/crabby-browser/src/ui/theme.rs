//! Browser design tokens (unified Crabby UI system).
//!
//! Token names follow the shared convention decided for every
//! app: `color.surface.*`, `color.accent.*`, `space.*`,
//! `radius.*`, `motion.*`, `density.*`. The values here are the
//! Browser expression of that system -- deep navy surfaces,
//! teal glass, coral accent -- expressed once so the sidebar,
//! command bar, content card and dialogs cannot drift apart.
//! Nothing in this module touches the shared suite-ui/render
//! crates; it consumes their theme kind and returns colors.

use foundation::Color;
use ui::ThemeKind;

/// space.1 .. space.6 (4pt grid).
pub const SPACE_1: f32 = 4.0;
pub const SPACE_2: f32 = 8.0;
pub const SPACE_3: f32 = 12.0;
pub const SPACE_4: f32 = 16.0;
pub const SPACE_5: f32 = 24.0;
pub const SPACE_6: f32 = 32.0;

/// radius.sm / radius.md / radius.lg / radius.xl / radius.pill.
pub const RADIUS_SM: f32 = 8.0;
pub const RADIUS_MD: f32 = 12.0;
pub const RADIUS_LG: f32 = 16.0;
pub const RADIUS_XL: f32 = 20.0;
pub const RADIUS_PILL: f32 = 999.0;

/// motion.fast / motion.base (ms). Hover/selection transitions
/// stay under the frame budget; nothing animates layout. The
/// Browser chrome currently paints state changes immediately
/// (damage + pacing, no layout animation), so these tokens are
/// the shared budget other surfaces animate within.
#[allow(dead_code)]
pub const MOTION_FAST_MS: u32 = 90;
#[allow(dead_code)]
pub const MOTION_BASE_MS: u32 = 160;

/// The crab mark is a mark, not a tile: 16-20px everywhere.
pub const LOGO_SIZE: f32 = 18.0;

/// color.accent.coral (brand) and color.accent.teal.
pub const CORAL: Color = Color::rgb(0xf0, 0x64, 0x23);
pub const TEAL: Color = Color::rgb(0x14, 0xb8, 0xa6);
pub const NAVY: Color = Color::rgb(0x0b, 0x1d, 0x33);

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct BrowserTokens {
    /// color.surface.window (behind rail + content card).
    pub surface_window_top: Color,
    pub surface_window_bottom: Color,
    /// color.surface.sidebar.
    pub surface_sidebar: Color,
    /// color.surface.command (floating pill).
    pub surface_command: Color,
    /// color.surface.card (tab cards, panels).
    pub surface_card: Color,
    pub surface_card_hover: Color,
    pub surface_card_active: Color,
    /// color.surface.content.
    pub surface_content: Color,
    pub border: Color,
    pub border_strong: Color,
    pub text: Color,
    pub text_muted: Color,
    pub text_faint: Color,
    /// color.accent.* (user-customizable, coral by default).
    pub accent: Color,
    pub accent_hover: Color,
    pub accent_text: Color,
    pub teal: Color,
    pub shadow: Color,
}

fn mix(a: Color, b: Color, t: f32) -> Color {
    let t = t.clamp(0.0, 1.0);
    let lerp = |x: u8, y: u8| (x as f32 + (y as f32 - x as f32) * t).round() as u8;
    Color::rgba(lerp(a.r, b.r), lerp(a.g, b.g), lerp(a.b, b.b), a.a)
}

/// Relative luminance (sRGB coefficients); used only for the
/// accent-text contrast guard, not for color science claims.
pub fn luminance(c: Color) -> f32 {
    (0.2126 * c.r as f32 + 0.7152 * c.g as f32 + 0.0722 * c.b as f32) / 255.0
}

/// Text color that stays legible on a filled accent surface.
pub fn accent_text_on(accent: Color) -> Color {
    if luminance(accent) > 0.62 {
        Color::rgb(0x14, 0x1c, 0x28)
    } else {
        Color::WHITE
    }
}

/// Parse a user accent: `#RGB` or `#RRGGBB`, bounded length,
/// no alpha (an accent must be opaque to pass contrast).
pub fn parse_accent(raw: &str) -> Option<Color> {
    let raw = raw.trim();
    if raw.len() > 7 {
        return None;
    }
    let color = Color::from_hex(raw)?;
    if color.a != 255 {
        return None;
    }
    Some(color)
}

/// Accent from `CRABBY_BROWSER_ACCENT` (any color), falling
/// back to coral on missing/malformed values.
pub fn accent_from_env() -> Color {
    std::env::var("CRABBY_BROWSER_ACCENT")
        .ok()
        .and_then(|v| parse_accent(&v))
        .unwrap_or(CORAL)
}

pub fn tokens_for(kind: ThemeKind, accent: Color) -> BrowserTokens {
    let accent_hover = mix(accent, Color::WHITE, 0.14);
    let accent_text = accent_text_on(accent);
    match kind {
        ThemeKind::Light => BrowserTokens {
            surface_window_top: Color::rgb(0xe8, 0xef, 0xf4),
            surface_window_bottom: Color::rgb(0xd9, 0xe6, 0xee),
            surface_sidebar: Color::rgb(0x10, 0x2a, 0x44),
            surface_command: Color::rgb(0xff, 0xff, 0xff),
            surface_card: Color::rgba(255, 255, 255, 26),
            surface_card_hover: Color::rgba(255, 255, 255, 44),
            surface_card_active: Color::rgba(20, 184, 166, 52),
            surface_content: Color::rgb(0xf7, 0xf3, 0xec),
            border: Color::rgb(0xc9, 0xd6, 0xe2),
            border_strong: Color::rgb(0xa8, 0xbc, 0xcf),
            text: Color::rgb(0x16, 0x24, 0x33),
            text_muted: Color::rgb(0x4d, 0x61, 0x74),
            text_faint: Color::rgb(0x7c, 0x8f, 0xa3),
            accent,
            accent_hover,
            accent_text,
            teal: TEAL,
            shadow: Color::rgba(10, 24, 42, 44),
        },
        ThemeKind::Dark => BrowserTokens {
            surface_window_top: Color::rgb(0x0a, 0x16, 0x26),
            surface_window_bottom: Color::rgb(0x06, 0x10, 0x1c),
            surface_sidebar: Color::rgb(0x0d, 0x20, 0x36),
            surface_command: Color::rgb(0x14, 0x2a, 0x44),
            surface_card: Color::rgba(255, 255, 255, 18),
            surface_card_hover: Color::rgba(255, 255, 255, 34),
            surface_card_active: Color::rgba(20, 184, 166, 64),
            surface_content: Color::rgb(0x16, 0x1d, 0x27),
            border: Color::rgb(0x2a, 0x3d, 0x55),
            border_strong: Color::rgb(0x3d, 0x57, 0x76),
            text: Color::rgb(0xe8, 0xef, 0xf6),
            text_muted: Color::rgb(0xa9, 0xbb, 0xcc),
            text_faint: Color::rgb(0x74, 0x8a, 0xa0),
            accent,
            accent_hover,
            accent_text,
            teal: TEAL,
            shadow: Color::rgba(0, 0, 0, 110),
        },
        ThemeKind::Glass => BrowserTokens {
            surface_window_top: Color::rgb(0x0a, 0x2e, 0x3a),
            surface_window_bottom: Color::rgb(0x07, 0x1a, 0x2e),
            surface_sidebar: Color::rgba(10, 38, 52, 214),
            surface_command: Color::rgba(13, 46, 62, 226),
            surface_card: Color::rgba(255, 255, 255, 22),
            surface_card_hover: Color::rgba(255, 255, 255, 40),
            surface_card_active: Color::rgba(20, 184, 166, 78),
            surface_content: Color::rgb(0x12, 0x2c, 0x47),
            border: Color::rgba(94, 234, 212, 92),
            border_strong: Color::rgba(94, 234, 212, 150),
            text: Color::rgb(0xec, 0xf7, 0xf5),
            text_muted: Color::rgb(0xb7, 0xd8, 0xd4),
            text_faint: Color::rgb(0x7f, 0xa8, 0xa4),
            accent,
            accent_hover,
            accent_text,
            teal: Color::rgb(0x2d, 0xd4, 0xbf),
            shadow: Color::rgba(0, 10, 18, 130),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_scales_are_ordered() {
        assert!(SPACE_1 < SPACE_2 && SPACE_2 < SPACE_3 && SPACE_3 < SPACE_4);
        assert!(SPACE_4 < SPACE_5 && SPACE_5 < SPACE_6);
        assert!(RADIUS_SM < RADIUS_MD && RADIUS_MD < RADIUS_LG && RADIUS_LG < RADIUS_XL);
        assert!(MOTION_FAST_MS < MOTION_BASE_MS);
        assert!((16.0..=20.0).contains(&LOGO_SIZE));
    }

    #[test]
    fn accent_parse_is_bounded_and_opaque() {
        assert_eq!(parse_accent("#f06423"), Some(CORAL));
        assert_eq!(parse_accent("#0af"), Some(Color::rgb(0, 0xaa, 0xff)));
        assert_eq!(parse_accent("#f0642380"), None);
        assert_eq!(parse_accent("not-a-color"), None);
        assert_eq!(parse_accent("#123456789"), None);
        assert_eq!(parse_accent(""), None);
    }

    #[test]
    fn accent_text_contrast_guard() {
        assert_eq!(accent_text_on(Color::WHITE), Color::rgb(0x14, 0x1c, 0x28));
        assert_eq!(accent_text_on(NAVY), Color::WHITE);
        assert_eq!(accent_text_on(CORAL), Color::WHITE);
    }

    #[test]
    fn tokens_differ_per_theme_and_keep_accent() {
        let custom = Color::rgb(0x7c, 0x3a, 0xed);
        let light = tokens_for(ThemeKind::Light, custom);
        let dark = tokens_for(ThemeKind::Dark, custom);
        let glass = tokens_for(ThemeKind::Glass, custom);
        assert_eq!(light.accent, custom);
        assert_ne!(light.surface_content, dark.surface_content);
        assert_ne!(dark.surface_sidebar, glass.surface_sidebar);
        // Sidebar stays navy-family in every theme (identity),
        // content follows the theme.
        assert!(luminance(light.surface_sidebar) < 0.25);
        assert!(luminance(light.surface_content) > 0.8);
    }
}
