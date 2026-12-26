//! Shared token-plus-offset helpers for spacing and type,
//! plus the `elevation.*` shadow scale.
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
use foundation::Point;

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

/// One `elevation.*` shadow level: the nominal vertical
/// offset and blur radius handed to `Painter::shadow`.
/// Colour/alpha stay at the call site (palette shadow,
/// fixed black alpha, or accent glow are per-surface
/// choices, not elevation). Values are nominal: the
/// painter already multiplies offset and blur by the UI
/// scale, so scaling here would double-apply — exactly
/// like [`type_token`]. Pixel-identical at every density.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Elevation {
    pub offset_y: f32,
    pub blur: f32,
}

impl Elevation {
    pub const fn new(offset_y: f32, blur: f32) -> Self {
        Self { offset_y, blur }
    }

    /// Shadow offset point (shadows fall straight down).
    pub fn offset(self) -> Point {
        Point::new(0.0, self.offset_y)
    }
}

/// `elevation.*` shadow scale, named by surface role.
/// The levels are the exact (offset, blur) pairs the
/// system apps already drew with, so adoption is
/// pixel-identical; reconciling near-duplicate levels
/// (e.g. CARD_SM vs CARD) is a later design step.
pub mod elevation {
    use super::Elevation;

    /// Accent badge glow (launcher pin badge).
    pub const GLOW: Elevation = Elevation::new(1.5, 4.0);
    /// Accent active-pill glow (launcher section pill).
    pub const ACCENT: Elevation = Elevation::new(2.0, 5.0);
    /// Resting panel in Light/Dark (devmgr/diskmgr panels).
    pub const RESTING: Elevation = Elevation::new(2.0, 8.0);
    /// Text field (lock/login credential, search field).
    pub const FIELD: Elevation = Elevation::new(3.0, 8.0);
    /// Small raised sheet (search preview paper).
    pub const RAISED_SM: Elevation = Elevation::new(3.0, 9.0);
    /// Command pill / header pill.
    pub const PILL: Elevation = Elevation::new(3.0, 10.0);
    /// Toast (notifications).
    pub const TOAST: Elevation = Elevation::new(5.0, 14.0);
    /// Small card/dialog (lock/login/notifications dialog).
    pub const CARD_SM: Elevation = Elevation::new(6.0, 16.0);
    /// Card / glass panel.
    pub const CARD: Elevation = Elevation::new(6.0, 18.0);
    /// Floating card (launcher launch dialog).
    pub const FLOATING: Elevation = Elevation::new(8.0, 22.0);
    /// Modal dialog, compact blur (security/services).
    pub const DIALOG_SM: Elevation = Elevation::new(10.0, 24.0);
    /// Modal dialog.
    pub const DIALOG: Elevation = Elevation::new(10.0, 28.0);
}

/// `elevation.*` token-plus-offset helper for an off-scale
/// shadow: name a nominal (offset, blur) pair as an
/// [`Elevation`], preserving both values exactly (the
/// painter applies UI scale downstream). Non-finite or
/// negative components fail closed to a zero shadow.
pub fn elevation_token(offset_y: f32, blur: f32) -> Elevation {
    if !offset_y.is_finite() || offset_y < 0.0 || !blur.is_finite() || blur < 0.0 {
        return Elevation::new(0.0, 0.0);
    }
    Elevation::new(offset_y, blur)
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

    #[test]
    fn elevation_scale_preserves_nominal_pairs() {
        // Levels pin the exact pairs the apps already drew.
        let levels = [
            (elevation::GLOW, 1.5, 4.0),
            (elevation::ACCENT, 2.0, 5.0),
            (elevation::RESTING, 2.0, 8.0),
            (elevation::FIELD, 3.0, 8.0),
            (elevation::RAISED_SM, 3.0, 9.0),
            (elevation::PILL, 3.0, 10.0),
            (elevation::TOAST, 5.0, 14.0),
            (elevation::CARD_SM, 6.0, 16.0),
            (elevation::CARD, 6.0, 18.0),
            (elevation::FLOATING, 8.0, 22.0),
            (elevation::DIALOG_SM, 10.0, 24.0),
            (elevation::DIALOG, 10.0, 28.0),
        ];
        for (level, offset_y, blur) in levels {
            assert_eq!(level.offset_y, offset_y);
            assert_eq!(level.blur, blur);
            assert_eq!(level.offset(), Point::new(0.0, offset_y));
            assert_eq!(elevation_token(offset_y, blur), level);
        }
        // Off-scale pairs pass through nominally; invalid
        // components fail closed to a zero shadow.
        assert_eq!(elevation_token(4.0, 12.0), Elevation::new(4.0, 12.0));
        for (y, b) in [
            (f32::NAN, 8.0),
            (2.0, f32::INFINITY),
            (-1.0, 8.0),
            (2.0, -8.0),
        ] {
            assert_eq!(elevation_token(y, b), Elevation::new(0.0, 0.0));
        }
    }
}
