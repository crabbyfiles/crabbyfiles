//! Shared token-plus-offset helpers for spacing and type.
//!
//! This is the single owner of the `space_token` /
//! `type_token` pair that the system apps (devmgr, diskmgr,
//! eventviewer, firewall, launcher, lock, login,
//! notifications, recovery, search, security, services) each
//! carried as a byte-identical local copy, mirroring the
//! earlier [`crate::radius_token`] promotion. The helpers live
//! here rather than in [`crate::density`] /
//! [`crate::chrome`] so this promotion touches neither of
//! those modules; they only read the density metrics and the
//! type-scale constants those modules own.
//!
//! Both helpers resolve a nominal literal as the nearest
//! shared token at or below it plus its offset from that
//! token, so call sites name their token provenance instead
//! of freezing bare literals, and a future scale
//! reconciliation has one place to land. They differ in what
//! they return, deliberately:
//!
//! * [`space_token`] returns a density-scaled length (token
//!   and offset scaled by the padding/UI-scale sliders),
//!   pixel-identical to the literal at default density.
//! * [`type_token`] returns the nominal size, because
//!   `Text::width`/`draw` already multiply by
//!   `current_density().text()` (UI scale x text scale);
//!   scaling here would double-apply. It is pixel-identical
//!   at every density and text-scale responsive downstream.

use crate::chrome::type_scale;
use crate::density::{metrics, Metrics};

/// `elevation.shadow.alpha.*` scale: the exact shadow
/// opacities the system apps already drew, named by surface
/// role so a future reconciliation has one place to land.
/// Colour stays at call sites (palette `shadow` token,
/// fixed black, or accent glow are per-surface choices);
/// only the alpha is tokenised here. Values are nominal
/// 0..=255 alphas — `Painter::shadow` does not scale alpha
/// by density, so neither does this scale.
pub mod shadow_alpha {
    /// Resting panel on a solid surface.
    pub const RESTING: u8 = 28;
    /// Floating pill / command bar / credential field.
    pub const FLOATING: u8 = 36;
    /// Raised panel (search results).
    pub const RAISED: u8 = 60;
    /// Soft accent glow (launcher accent tile).
    pub const GLOW_SOFT: u8 = 64;
    /// Accent glow (launcher accent marks).
    pub const GLOW: u8 = 70;
    /// Toast / floating notification surface.
    pub const TOAST: u8 = 70;
    /// Card / glass panel / sidebar card.
    pub const CARD: u8 = 80;
    /// Stronger glass card (firewall/services panels).
    pub const CARD_STRONG: u8 = 90;
    /// Modal dialog.
    pub const DIALOG: u8 = 140;
    /// Strongest modal dialog (disk/recovery).
    pub const DIALOG_STRONG: u8 = 160;
}

/// `overlay.scrim.alpha.*` scale: the exact full-window dim
/// opacities the system apps already drew behind modal
/// dialogs and state overlays, named by strength so a
/// future reconciliation has one place to land. Colour
/// stays at call sites (fixed black today); only the alpha
/// is tokenised here. Values are nominal 0..=255 alphas —
/// scrims do not scale by density, so neither does this
/// scale. Near-duplicate levels are preserved exactly
/// rather than reconciled.
pub mod scrim_alpha {
    /// Soft state-overlay dim (login render-QA overlay).
    pub const SOFT: u8 = 70;
    /// Light dialog dim (lock/login/search).
    pub const LIGHT: u8 = 90;
    /// Light dialog dim, a step stronger (notifications).
    pub const LIGHT_STRONG: u8 = 96;
    /// Medium-soft dialog dim (event viewer).
    pub const MEDIUM_SOFT: u8 = 110;
    /// Standard dialog dim (most system apps).
    pub const MEDIUM: u8 = 120;
    /// Medium-strong dialog dim (recovery).
    pub const MEDIUM_STRONG: u8 = 130;
    /// Strongest dialog dim (disk/services).
    pub const STRONG: u8 = 150;
}

/// `overlay.wash.alpha.*` scale: the exact translucent
/// tint-fill opacities the system apps already drew for
/// chips, badges, banners, hover/active rows and resting
/// panels, named by surface role. Colour stays at call
/// sites (accent, danger, warn, panel and white washes are
/// per-surface choices); only the alpha is tokenised here.
/// Border strokes and text ink live on
/// [`border_alpha`] / [`ink_alpha`]; opaque (255) fills
/// and icon/data-viz detail alphas are not on this scale. Values are nominal 0..=255 alphas and do
/// not scale by density. Near-duplicate levels (and
/// same-value roles such as [`TRACK`] / [`DISABLED`]) are
/// preserved exactly rather than reconciled.
pub mod wash_alpha {
    /// Faint glass-card wash (firewall).
    pub const FAINT: u8 = 14;
    /// Disabled fill on glass (services).
    pub const GLASS: u8 = 16;
    /// Faint hover wash (firewall theme segments).
    pub const HOVER_FAINT: u8 = 18;
    /// Resting start-button wash (launcher).
    pub const RESTING: u8 = 20;
    /// Tinted card / resting button wash.
    pub const CARD: u8 = 22;
    /// Hover row / command wash (launcher).
    pub const HOVER: u8 = 24;
    /// Sidebar active/hover wash (login).
    pub const SIDEBAR: u8 = 26;
    /// Quiet chip fill (danger/warn/info tones).
    pub const CHIP: u8 = 28;
    /// Status pill / icon-disc wash.
    pub const STATUS: u8 = 30;
    /// Danger hover wash (disk/launcher).
    pub const HOVER_TINT: u8 = 30;
    /// Warn chip fill (notifications).
    pub const WARN_CHIP: u8 = 32;
    /// Status pill fill (security).
    pub const PILL: u8 = 34;
    /// Standard tint fill (chip/accent/status/button).
    pub const TINT: u8 = 36;
    /// Stronger tint fill (zebra row, light danger,
    /// gradient surface stop).
    pub const TINT_STRONG: u8 = 40;
    /// Warn chip fill (caps-lock).
    pub const WARN: u8 = 46;
    /// Icon wash fill (recovery section/step icons).
    pub const ICON: u8 = 48;
    /// Strong hover / dark status tint fill.
    pub const HOVER_STRONG: u8 = 52;
    /// Badge / glass chip / dark danger fill.
    pub const BADGE: u8 = 64;
    /// Progress-track fill.
    pub const TRACK: u8 = 90;
    /// Resting row panel wash (disk partitions).
    pub const PANEL_RESTING: u8 = 90;
    /// Disabled fill wash.
    pub const DISABLED: u8 = 90;
    /// Disabled control fill (services).
    pub const CONTROL: u8 = 110;
    /// Resting/disabled panel surface wash.
    pub const SURFACE: u8 = 120;
    /// Locked toggle-track wash (security).
    pub const LOCKED: u8 = 140;
    /// Hover row panel wash (firewall).
    pub const PANEL_HOVER: u8 = 160;
}

/// `color.border.alpha.*` scale: the exact border, divider,
/// keyline and ring stroke opacities the system apps already
/// drew, named by surface role. Colour stays at call sites;
/// only alpha is tokenised. Icon/data-viz detail strokes,
/// decorative wallpaper alphas and opaque (255) borders are
/// deliberately not on this scale. Values are nominal
/// 0..=255 alphas and do not scale by density.
/// Near-duplicate and same-value role levels are preserved
/// exactly rather than reconciled.
pub mod border_alpha {
    /// Faint glass-card border (firewall).
    pub const FAINT: u8 = 36;
    /// Sidebar divider (launcher).
    pub const DIVIDER: u8 = 45;
    /// Glass button border (login).
    pub const GLASS: u8 = 60;
    /// Soft divider / pin / top-highlight stroke.
    pub const SOFT: u8 = 90;
    /// Unavailable control border (services).
    pub const DISABLED: u8 = 110;
    /// Soft semantic chip border (search).
    pub const CHIP_SOFT: u8 = 120;
    /// Soft avatar outer ring (lock/login).
    pub const RING_SOFT: u8 = 120;
    /// Stronger divider (security audit list).
    pub const DIVIDER_STRONG: u8 = 130;
    /// Selected / severity / pill border.
    pub const MEDIUM: u8 = 140;
    /// Chip / banner border.
    pub const CHIP: u8 = 150;
    /// Standard accent / semantic / high-contrast border.
    pub const STANDARD: u8 = 160;
    /// Accent top keyline / danger button border.
    pub const KEYLINE: u8 = 170;
    /// Badge / danger-action border.
    pub const BADGE: u8 = 180;
    /// Avatar inner ring (lock/login).
    pub const RING: u8 = 200;
}

/// `color.ink.alpha.*` scale: the exact translucent text
/// and glyph ink opacities the system apps already drew,
/// named by role. Colour stays at call sites; only alpha
/// is tokenised. Opaque (255) ink and icon/data-viz detail
/// alphas are deliberately not on this scale. Values are
/// nominal 0..=255 alphas and do not scale by density.
/// Near-duplicate levels are preserved exactly rather than
/// reconciled.
pub mod ink_alpha {
    /// Disabled action ink (devmgr).
    pub const DISABLED: u8 = 120;
    /// Placeholder ink (disk dialog).
    pub const PLACEHOLDER: u8 = 140;
    /// Muted count ink (launcher hero).
    pub const MUTED: u8 = 150;
    /// Faint timestamp ink (notifications toast).
    pub const FAINT: u8 = 160;
    /// Muted sidebar ink (devmgr/firewall).
    pub const SIDEBAR_MUTED: u8 = 172;
    /// Sidebar section ink (event viewer).
    pub const SIDEBAR: u8 = 175;
    /// Muted taskbar ink (launcher).
    pub const MUTED_STRONG: u8 = 180;
    /// Subtitle ink (disk/launcher).
    pub const SUBTITLE: u8 = 190;
    /// Strong sidebar / note / close-glyph ink.
    pub const STRONG: u8 = 200;
    /// Dialog / toast body ink.
    pub const BODY: u8 = 205;
    /// Card body ink (launcher).
    pub const CARD: u8 = 210;
    /// Active on-accent ink (launcher).
    pub const ON_ACCENT: u8 = 210;
    /// Bright sidebar ink (security).
    pub const SIDEBAR_BRIGHT: u8 = 225;
    /// Active navigation ink (security).
    pub const NAV: u8 = 235;
}

/// `space.*` token-plus-offset helper: resolve a nominal
/// spacing length to a density-scaled token, preserving its
/// offset from the band base. App spacing sits between and
/// above the shared scale (xs/sm/md/lg/xl = 4/8/12/16/24 at
/// 100% density), so a nominal length resolves as the
/// nearest shared token at or below it plus its offset, with
/// the offset scaled by the same factor as the token.
/// Pixel-identical at default density; honours the
/// padding/UI-scale sliders instead of freezing literals.
/// Sub-8 detail offsets, element sizes, font metrics and
/// text baselines stay literal at call sites — they are
/// geometry, not spacing tokens.
pub fn space_token(nominal: f32) -> f32 {
    space_token_with(metrics(), nominal)
}

/// [`space_token`] against explicit [`Metrics`] (see its
/// docs for the band/offset semantics).
pub fn space_token_with(m: Metrics, nominal: f32) -> f32 {
    if !nominal.is_finite() || nominal <= 0.0 {
        return 0.0;
    }
    let (token, base) = if nominal >= 24.0 {
        (m.space_xl, 24.0)
    } else if nominal >= 16.0 {
        (m.space_lg, 16.0)
    } else if nominal >= 12.0 {
        (m.space_md, 12.0)
    } else if nominal >= 8.0 {
        (m.space_sm, 8.0)
    } else {
        (m.space_xs, 4.0)
    };
    (token + (nominal - base) * (token / base)).max(0.0)
}

/// `type.*` token-plus-offset helper: name a nominal font
/// size by its nearest shared [`type_scale`] token at or
/// below it (MICRO 11 / CAPTION 12 / BODY_SM 13.5 / BODY 14
/// / TITLE 16 / DISPLAY 32) plus its offset — e.g. 13 is
/// CAPTION+1, 26 is TITLE+10.
///
/// Returns the NOMINAL size: `Text::width`/`draw` already
/// multiply by `current_density().text()` (UI scale x text
/// scale), so scaling here would double-apply.
/// Pixel-identical at every density; text-scale responsive
/// downstream. Coordinates, rect/icon/glyph sizes and
/// line-height constants stay literal at call sites.
pub fn type_token(nominal: f32) -> f32 {
    type_token_with(1.0, nominal)
}

/// [`type_token`] with an explicit scale factor applied to
/// the resolved nominal size, for the rare caller that does
/// its own text scaling instead of going through
/// `Text::width`/`draw`. A non-finite or non-positive scale
/// fails closed to zero, like an invalid nominal size.
/// Callers on the normal text path must use [`type_token`]
/// (scale 1.0) or the density text multiplier double-applies.
pub fn type_token_with(scale: f32, nominal: f32) -> f32 {
    if !nominal.is_finite() || nominal <= 0.0 || !scale.is_finite() || scale <= 0.0 {
        return 0.0;
    }
    let base = if nominal >= type_scale::DISPLAY {
        type_scale::DISPLAY
    } else if nominal >= type_scale::TITLE {
        type_scale::TITLE
    } else if nominal >= type_scale::BODY {
        type_scale::BODY
    } else if nominal >= type_scale::BODY_SM {
        type_scale::BODY_SM
    } else if nominal >= type_scale::CAPTION {
        type_scale::CAPTION
    } else {
        type_scale::MICRO
    };
    (base + (nominal - base)) * scale
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::density::{set_current, UiDensity, TEST_DENSITY_LOCK};

    #[test]
    fn space_token_offset_preserves_nominal_and_scales() {
        // Padding slider clamps at 60..=160, so build the
        // 200%/50% equivalents by scaling the space tokens
        // of the default metrics directly (ported from the
        // identical per-app copies).
        let at = |factor: f32| {
            let mut m = UiDensity::default().metrics();
            m.space_xs *= factor;
            m.space_sm *= factor;
            m.space_md *= factor;
            m.space_lg *= factor;
            m.space_xl *= factor;
            m
        };
        // Default density: pixel-identical to the literals.
        for nominal in [8.0, 12.0, 16.0, 18.0, 24.0, 28.0, 48.0] {
            assert_eq!(space_token_with(at(1.0), nominal), nominal);
        }
        // Token and offset scale together.
        assert_eq!(space_token_with(at(2.0), 18.0), 36.0);
        assert_eq!(space_token_with(at(0.5), 18.0), 9.0);
        assert_eq!(space_token_with(at(0.0), 18.0), 0.0);
        // Band boundaries and just below each band resolve
        // through the lower band with the offset preserved.
        for nominal in [4.0, 7.5, 8.0, 11.5, 12.0, 15.5, 16.0, 23.5, 24.0] {
            assert_eq!(space_token_with(at(1.0), nominal), nominal);
            assert_eq!(space_token_with(at(2.0), nominal), nominal * 2.0);
            assert_eq!(space_token_with(at(0.5), nominal), nominal / 2.0);
        }
        // Sub-4 nominals take the xs band with a negative
        // offset, exactly as the per-app copies did (call
        // sites still keep such detail offsets literal).
        for nominal in [1.0, 2.0] {
            assert_eq!(space_token_with(at(1.0), nominal), nominal);
            assert_eq!(space_token_with(at(2.0), nominal), nominal * 2.0);
            assert_eq!(space_token_with(at(0.5), nominal), nominal / 2.0);
            assert_eq!(space_token_with(at(0.0), nominal), 0.0);
        }
        // Non-finite / zero / negative are zero spacing.
        for nominal in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY, 0.0, -8.0] {
            assert_eq!(space_token_with(at(1.0), nominal), 0.0);
        }
        // The current-metrics wrapper reads the global density:
        // padding 160 scales an 18 nominal to 28.8.
        let _guard = TEST_DENSITY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        set_current(UiDensity::default());
        assert_eq!(space_token(18.0), 18.0);
        set_current(UiDensity {
            padding_pct: 160,
            ..Default::default()
        });
        assert_eq!(space_token(18.0), 18.0 * 1.6);
        set_current(UiDensity::default());
    }

    #[test]
    fn shadow_alpha_scale_pinned() {
        assert_eq!(shadow_alpha::RESTING, 28);
        assert_eq!(shadow_alpha::FLOATING, 36);
        assert_eq!(shadow_alpha::RAISED, 60);
        assert_eq!(shadow_alpha::GLOW_SOFT, 64);
        assert_eq!(shadow_alpha::GLOW, 70);
        assert_eq!(shadow_alpha::TOAST, 70);
        assert_eq!(shadow_alpha::CARD, 80);
        assert_eq!(shadow_alpha::CARD_STRONG, 90);
        assert_eq!(shadow_alpha::DIALOG, 140);
        assert_eq!(shadow_alpha::DIALOG_STRONG, 160);
    }

    #[test]
    fn scrim_wash_alpha_scales_pinned() {
        assert_eq!(scrim_alpha::SOFT, 70);
        assert_eq!(scrim_alpha::LIGHT, 90);
        assert_eq!(scrim_alpha::LIGHT_STRONG, 96);
        assert_eq!(scrim_alpha::MEDIUM_SOFT, 110);
        assert_eq!(scrim_alpha::MEDIUM, 120);
        assert_eq!(scrim_alpha::MEDIUM_STRONG, 130);
        assert_eq!(scrim_alpha::STRONG, 150);
        assert_eq!(wash_alpha::FAINT, 14);
        assert_eq!(wash_alpha::GLASS, 16);
        assert_eq!(wash_alpha::HOVER_FAINT, 18);
        assert_eq!(wash_alpha::RESTING, 20);
        assert_eq!(wash_alpha::CARD, 22);
        assert_eq!(wash_alpha::HOVER, 24);
        assert_eq!(wash_alpha::SIDEBAR, 26);
        assert_eq!(wash_alpha::CHIP, 28);
        assert_eq!(wash_alpha::STATUS, 30);
        assert_eq!(wash_alpha::HOVER_TINT, 30);
        assert_eq!(wash_alpha::WARN_CHIP, 32);
        assert_eq!(wash_alpha::PILL, 34);
        assert_eq!(wash_alpha::TINT, 36);
        assert_eq!(wash_alpha::TINT_STRONG, 40);
        assert_eq!(wash_alpha::WARN, 46);
        assert_eq!(wash_alpha::ICON, 48);
        assert_eq!(wash_alpha::HOVER_STRONG, 52);
        assert_eq!(wash_alpha::BADGE, 64);
        assert_eq!(wash_alpha::TRACK, 90);
        assert_eq!(wash_alpha::PANEL_RESTING, 90);
        assert_eq!(wash_alpha::DISABLED, 90);
        assert_eq!(wash_alpha::CONTROL, 110);
        assert_eq!(wash_alpha::SURFACE, 120);
        assert_eq!(wash_alpha::LOCKED, 140);
        assert_eq!(wash_alpha::PANEL_HOVER, 160);
    }

    #[test]
    fn border_ink_alpha_scales_pinned() {
        assert_eq!(border_alpha::FAINT, 36);
        assert_eq!(border_alpha::DIVIDER, 45);
        assert_eq!(border_alpha::GLASS, 60);
        assert_eq!(border_alpha::SOFT, 90);
        assert_eq!(border_alpha::DISABLED, 110);
        assert_eq!(border_alpha::CHIP_SOFT, 120);
        assert_eq!(border_alpha::RING_SOFT, 120);
        assert_eq!(border_alpha::DIVIDER_STRONG, 130);
        assert_eq!(border_alpha::MEDIUM, 140);
        assert_eq!(border_alpha::CHIP, 150);
        assert_eq!(border_alpha::STANDARD, 160);
        assert_eq!(border_alpha::KEYLINE, 170);
        assert_eq!(border_alpha::BADGE, 180);
        assert_eq!(border_alpha::RING, 200);
        assert_eq!(ink_alpha::DISABLED, 120);
        assert_eq!(ink_alpha::PLACEHOLDER, 140);
        assert_eq!(ink_alpha::MUTED, 150);
        assert_eq!(ink_alpha::FAINT, 160);
        assert_eq!(ink_alpha::SIDEBAR_MUTED, 172);
        assert_eq!(ink_alpha::SIDEBAR, 175);
        assert_eq!(ink_alpha::MUTED_STRONG, 180);
        assert_eq!(ink_alpha::SUBTITLE, 190);
        assert_eq!(ink_alpha::STRONG, 200);
        assert_eq!(ink_alpha::BODY, 205);
        assert_eq!(ink_alpha::CARD, 210);
        assert_eq!(ink_alpha::ON_ACCENT, 210);
        assert_eq!(ink_alpha::SIDEBAR_BRIGHT, 225);
        assert_eq!(ink_alpha::NAV, 235);
    }

    #[test]
    fn type_token_offset_preserves_nominal() {
        // Pixel-identical to the literals at every density:
        // type_token returns the nominal size (density scaling
        // happens inside Text::width/draw). Ported from the
        // identical per-app copies.
        for nominal in [
            11.0, 12.0, 13.0, 13.5, 14.0, 15.0, 16.0, 17.0, 26.0, 32.0, 40.0,
        ] {
            assert_eq!(type_token(nominal), nominal);
            assert_eq!(type_token_with(1.0, nominal), nominal);
        }
        // Exact token sizes resolve to the shared tokens.
        assert_eq!(type_token(11.0), type_scale::MICRO);
        assert_eq!(type_token(12.0), type_scale::CAPTION);
        assert_eq!(type_token(13.5), type_scale::BODY_SM);
        assert_eq!(type_token(14.0), type_scale::BODY);
        assert_eq!(type_token(16.0), type_scale::TITLE);
        assert_eq!(type_token(32.0), type_scale::DISPLAY);
        // Sub-MICRO nominals take the MICRO band with a
        // negative offset, exactly as the per-app copies did.
        assert_eq!(type_token(10.0), 10.0);
        // Explicit scale multiplies the resolved nominal.
        assert_eq!(type_token_with(2.0, 13.0), 26.0);
        assert_eq!(type_token_with(0.5, 26.0), 13.0);
        // Invalid sizes and scales fail closed to zero.
        for nominal in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY, 0.0, -13.0] {
            assert_eq!(type_token(nominal), 0.0);
            assert_eq!(type_token_with(2.0, nominal), 0.0);
        }
        for scale in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY, 0.0, -1.0] {
            assert_eq!(type_token_with(scale, 14.0), 0.0);
        }
    }
}
