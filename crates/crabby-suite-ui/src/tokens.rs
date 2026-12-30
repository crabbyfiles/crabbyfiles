//! Shared token-plus-offset helpers for spacing, type,
//! icon size and sidebar width, plus the `elevation.*` shadow scale and the
//! `stroke.width.*` stroke scale and the
//! `layout.content.max-width.*` content cap scale, the
//! `layout.breakpoint.*` threshold scale, the
//! `layout.dialog.size.*` dialog size scale and the
//! `layout.panel.size.*` panel/card size scale and the
//! `layout.row.pitch.*` row pitch scale.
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
//! * [`icon_token`] returns a density-scaled length (token
//!   and offset scaled by the icon/UI-scale sliders),
//!   pixel-identical to the literal at default density —
//!   the painter's HiDPI scale is a separate device-pixel
//!   conversion and does not double-apply.
//! * [`sidebar_token`] returns a density-scaled length
//!   (token and offset scaled by the sidebar/UI-scale
//!   sliders), pixel-identical at default density.

use crate::chrome::type_scale;
use crate::density::{metrics, Metrics};
use foundation::Point;

/// Magnitude ceiling for token geometry, matching the
/// Hits registry: finite-but-astronomical nominals are
/// hostile geometry, not design tokens, and must fail
/// closed like NaN/inf already did.
const MAX_TOKEN_PX: f32 = 1_000_000.0;

fn nominal_ok(nominal: f32, allow_zero: bool) -> bool {
    nominal.is_finite()
        && nominal <= MAX_TOKEN_PX
        && if allow_zero {
            nominal >= 0.0
        } else {
            nominal > 0.0
        }
}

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

/// `stroke.width.*` scale: the exact border / line /
/// circle-ring stroke widths the system apps already drew,
/// named by role so a future reconciliation has one place
/// to land. Colour stays at call sites; only the width is
/// tokenised here. Values are nominal: `Painter::border` /
/// `line` / `circle_border` already multiply the width by
/// the UI scale, so scaling here would double-apply —
/// exactly like [`elevation`]. Pixel-identical at every
/// density. Proportional widths derived from a glyph size
/// (e.g. `s * 0.16`) stay literal at call sites — they are
/// geometry, not stroke tokens. Near-duplicate levels are
/// preserved exactly rather than reconciled.
pub mod stroke {
    /// Hairline border / divider stroke (resting surfaces).
    pub const HAIRLINE: f32 = 1.0;
    /// Fine ring / glyph detail stroke.
    pub const FINE: f32 = 1.2;
    /// Soft ring / decorative arc stroke.
    pub const SOFT: f32 = 1.4;
    /// Accent-button ring / resting ring stroke.
    pub const RING: f32 = 1.5;
    /// Glyph stroke (category/section icons).
    pub const GLYPH: f32 = 1.6;
    /// Emphasis stroke (selected border, icon outline).
    pub const EMPHASIS: f32 = 1.8;
    /// Focus / strong glyph stroke.
    pub const FOCUS: f32 = 2.0;
    /// Bold glyph stroke (check marks, icon detail).
    pub const GLYPH_BOLD: f32 = 2.2;
    /// Heavy check / glyph stroke.
    pub const CHECK: f32 = 2.4;
    /// Strong selected-row border stroke.
    pub const STRONG: f32 = 2.5;
    /// Heaviest glyph stroke (magnifier, shield detail).
    pub const GLYPH_HEAVY: f32 = 2.6;
    /// Magnifier handle stroke (search glyph).
    pub const HANDLE: f32 = 2.8;
    /// Display glyph stroke (power/arrow marks).
    pub const DISPLAY: f32 = 3.0;
    /// Bold display glyph stroke (power stem).
    pub const DISPLAY_BOLD: f32 = 4.0;
    /// Score-arc stroke (security gauge segments).
    pub const ARC: f32 = 9.0;
}

/// `stroke.width.*` helper for an off-scale stroke: name a
/// nominal width, preserving it exactly (the painter
/// applies UI scale downstream). Non-finite or negative
/// widths fail closed to a zero-width (invisible) stroke.
pub fn stroke_token(nominal: f32) -> f32 {
    if !nominal_ok(nominal, true) {
        return 0.0;
    }
    nominal
}

/// `layout.breakpoint.*` scale: the exact window/content
/// size thresholds at which the system apps already
/// collapsed a sidebar, widened a panel, compacted rows
/// or refused to render, named by role so a future
/// reconciliation has one place to land. Values are
/// nominal logical pixels and deliberately not
/// density-scaled: the window size they compare against
/// is already logical, and the density sliders do not
/// move collapse points today (current look only).
/// Render-QA size validation ranges, dialog/panel size
/// caps and OS minimum-window hints are not layout
/// breakpoints and stay literal at call sites.
/// Near-duplicate and same-value role levels are
/// preserved exactly rather than reconciled.
pub mod breakpoint {
    /// Compact-window width guard: below it the app draws
    /// only a resize message (launcher/notifications).
    pub const COMPACT_W: f32 = 720.0;
    /// Compact-window height guard (launcher/notifications).
    pub const COMPACT_H: f32 = 520.0;
    /// Width at which the lock user-switcher shows the
    /// full "(sample)" label.
    pub const LABEL_W: f32 = 520.0;
    /// Narrow width at which lock accessibility buttons
    /// drop their extra label padding.
    pub const NARROW_W: f32 = 640.0;
    /// Short-window height at which login compacts its
    /// user/session rows.
    pub const SHORT_H: f32 = 720.0;
    /// Minimum supported window width (security).
    pub const MIN_W: f32 = 1000.0;
    /// Minimum supported window height (security).
    pub const MIN_H: f32 = 720.0;
    /// Sidebar collapse width, compact variant (search).
    pub const SIDEBAR_COMPACT_W: f32 = 980.0;
    /// Sidebar collapse width: below it the navy sidebar
    /// hides (launcher/lock/login/notifications).
    pub const SIDEBAR_W: f32 = 1100.0;
    /// Content width at which lock widens its left panel
    /// to the fixed desktop measure.
    pub const CONTENT_WIDE_W: f32 = 1200.0;
    /// Width at which notifications widens its side
    /// column.
    pub const SIDE_PANEL_WIDE_W: f32 = 1400.0;
    /// Width at which firewall widens its sidebar.
    pub const SIDEBAR_WIDE_W: f32 = 1500.0;
}

/// `layout.breakpoint.*` helper for an off-scale
/// threshold: name a nominal width/height, preserving it
/// exactly. Non-finite or negative thresholds fail
/// closed to zero (never collapses / always passes a
/// minimum-size guard's width arm only if the caller
/// compares that way — callers keep their comparison).
pub fn breakpoint_token(nominal: f32) -> f32 {
    if !nominal_ok(nominal, true) {
        return 0.0;
    }
    nominal
}

/// Resolve a token-plus-offset length, failing closed on a
/// forged `Metrics` token: fields are pub, so NaN/inf/
/// negative/astronomical tokens must not mint non-finite or
/// negative geometry (real density metrics are < 1000px).
fn resolve_token(token: f32, base: f32, nominal: f32) -> f32 {
    if !token.is_finite() || !(0.0..=100_000.0).contains(&token) {
        return 0.0;
    }
    let resolved = token + (nominal - base) * (token / base);
    if resolved.is_finite() && (0.0..=MAX_TOKEN_PX).contains(&resolved) {
        resolved
    } else {
        0.0
    }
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
    resolve_token(token, base, nominal)
}

/// `control.height.*` token-plus-offset helper: resolve a
/// nominal interactive-control height (button, field, tab,
/// chip/pill, segment, toggle, nav/sidebar row) to a
/// density-scaled token, preserving its offset from the
/// band base. Bands are the shared component geometry in
/// [`Metrics`]: chip 26 / control 36 / tab 38 / row 40 at
/// 100% density; a nominal height resolves as the nearest
/// band at or below it plus its offset, with the offset
/// scaled by the same factor as the band (so the Metrics
/// font floors for large text scale apply too).
/// Pixel-identical at default density; honours the
/// UI/text-scale sliders instead of freezing literals.
/// Current look only — no new visual style: every nominal
/// is a height the apps already drew. Status bars, square
/// icon buttons/tiles, glyph/battery detail and card/panel
/// heights stay literal at call sites — they are chrome or
/// geometry, not control heights. Layout positions/pitches
/// around controls stay literal too, so at non-default
/// density controls grow/shrink in place (same caveat as
/// [`space_token`]).
pub fn control_token(nominal: f32) -> f32 {
    control_token_with(metrics(), nominal)
}

/// [`control_token`] against explicit [`Metrics`] (see its
/// docs for the band/offset semantics).
pub fn control_token_with(m: Metrics, nominal: f32) -> f32 {
    if !nominal.is_finite() || nominal <= 0.0 {
        return 0.0;
    }
    let (token, base) = if nominal >= 40.0 {
        (m.row_h, 40.0)
    } else if nominal >= 38.0 {
        (m.tab_h, 38.0)
    } else if nominal >= 36.0 {
        (m.control_h, 36.0)
    } else {
        (m.chip_h, 26.0)
    };
    resolve_token(token, base, nominal)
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
    let resolved = (base + (nominal - base)) * scale;
    if resolved.is_finite() && (0.0..=MAX_TOKEN_PX).contains(&resolved) {
        resolved
    } else {
        0.0
    }
}

/// `icon.*` token-plus-offset helper: resolve a nominal
/// icon size (mark/glyph radius or tile diameter — the
/// unit stays whatever the draw call already used) to a
/// density-scaled token, preserving its offset from the
/// band base. App icon sizes sit below, between and above
/// the shared scale (`icon` / `icon_lg` / `icon_tile` =
/// 20/28/44 at 100% density), so a nominal size resolves
/// as the nearest shared token at or below it plus its
/// offset, with the offset scaled by the same factor as
/// the token. Pixel-identical at default density; honours
/// the icon/UI-scale sliders instead of freezing literals.
/// Icon-internal geometry (stroke widths, proportional
/// detail inside a glyph) and layout positions stay
/// literal at call sites — they are geometry, not icon
/// size tokens.
pub fn icon_token(nominal: f32) -> f32 {
    icon_token_with(metrics(), nominal)
}

/// [`icon_token`] against explicit [`Metrics`] (see its
/// docs for the band/offset semantics).
pub fn icon_token_with(m: Metrics, nominal: f32) -> f32 {
    if !nominal.is_finite() || nominal <= 0.0 {
        return 0.0;
    }
    let (token, base) = if nominal >= 44.0 {
        (m.icon_tile, 44.0)
    } else if nominal >= 28.0 {
        (m.icon_lg, 28.0)
    } else {
        (m.icon, 20.0)
    };
    resolve_token(token, base, nominal)
}

/// `sidebar.width.*` token-plus-offset helper: resolve a
/// nominal sidebar width to the density-scaled shared
/// sidebar token, preserving its offset from the nominal
/// token. The shared token is `Metrics::sidebar_w` (232 at
/// 100% density, scaled by the UI-scale and sidebar
/// sliders); app sidebars sit below, on and above it
/// (204/216/232/236/248/264, proportional-panel clamp
/// bounds 200..384), so a nominal width resolves as the
/// token plus its offset, with the offset scaled by the
/// same factor as the token — the pattern Notes already
/// open-coded as `SIDEBAR_W * metrics.sidebar_w / 232`.
/// Pixel-identical at default density; honours the
/// sidebar/UI-scale sliders instead of freezing literals.
/// Collapse breakpoints, proportional fractions and inner
/// insets stay literal at call sites — they are layout
/// policy, not sidebar width tokens. Inner nav widths are
/// expressed as the resolved sidebar width minus their
/// inset so the inset survives scaling.
pub fn sidebar_token(nominal: f32) -> f32 {
    sidebar_token_with(metrics(), nominal)
}

/// [`sidebar_token`] against explicit [`Metrics`] (see its
/// docs for the token/offset semantics).
pub fn sidebar_token_with(m: Metrics, nominal: f32) -> f32 {
    if !nominal.is_finite() || nominal <= 0.0 {
        return 0.0;
    }
    resolve_token(m.sidebar_w, 232.0, nominal)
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
    if !nominal_ok(offset_y, true) || !nominal_ok(blur, true) {
        return Elevation::new(0.0, 0.0);
    }
    Elevation::new(offset_y, blur)
}

/// `layout.content.max-width.*` scale: the exact centred
/// content-column caps the system apps already used on
/// wide windows, named by role so a future reconciliation
/// has one place to land. Values are nominal layout
/// widths and do not scale by density (the cap is a
/// readability measure, not a density length); the two
/// near-duplicate levels are preserved exactly rather
/// than reconciled. Panel/dialog/column caps inside the
/// content column stay literal at call sites.
pub mod content {
    /// Compact content cap (devmgr/diskmgr).
    pub const COMPACT: f32 = 1680.0;
    /// Standard content cap (the other system apps).
    pub const STANDARD: f32 = 1720.0;
}

/// `layout.content.max-width.*` helper for an off-scale
/// cap: name a nominal width, preserving it exactly.
/// Non-finite or non-positive widths fail closed to a
/// zero-width cap.
pub fn content_token(nominal: f32) -> f32 {
    if !nominal_ok(nominal, false) {
        return 0.0;
    }
    nominal
}

/// One `layout.dialog.size.*` level: the nominal width and
/// height of a centred modal dialog (or toast) card.
/// Values are nominal logical pixels and do not scale by
/// density — dialog sizes are fixed today at every density,
/// and the window-edge clamp at call sites
/// ([`dialog::EDGE_MARGIN`]) is what adapts them to small
/// windows.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct DialogSize {
    pub width: f32,
    pub height: f32,
}

impl DialogSize {
    pub const fn new(width: f32, height: f32) -> Self {
        Self { width, height }
    }
}

/// `layout.dialog.size.*` scale: the exact dialog card
/// sizes the system apps already drew, named by role so a
/// future reconciliation has one place to land. The apps
/// diverged (widths 460..=600, heights 212..=664 for
/// comparable confirmations); every level is preserved
/// exactly rather than reconciled, so adoption is
/// pixel-identical and reconciling to fewer sizes is a
/// later design step. Dialog-internal geometry (button
/// sizes, insets, text baselines) stays literal at call
/// sites.
pub mod dialog {
    use super::DialogSize;

    /// Window-edge margin dialog widths clamp against
    /// (`width.min(w - EDGE_MARGIN)`).
    pub const EDGE_MARGIN: f32 = 48.0;
    /// Tighter window-edge margin (security vault height).
    pub const EDGE_MARGIN_TIGHT: f32 = 32.0;
    /// Toast banner (notifications).
    pub const TOAST: DialogSize = DialogSize::new(384.0, 114.0);
    /// Compact confirmation (event viewer clear-log).
    pub const COMPACT: DialogSize = DialogSize::new(460.0, 230.0);
    /// Small standard confirmation (devmgr device action).
    pub const STANDARD_SM: DialogSize = DialogSize::new(480.0, 300.0);
    /// Small confirmation (notifications clear-all/history).
    pub const CONFIRM_SM: DialogSize = DialogSize::new(520.0, 212.0);
    /// Unlocked card (lock).
    pub const UNLOCKED: DialogSize = DialogSize::new(520.0, 248.0);
    /// Medium confirmation (search delete).
    pub const CONFIRM_MD: DialogSize = DialogSize::new(540.0, 260.0);
    /// Launch confirmation (launcher).
    pub const LAUNCH: DialogSize = DialogSize::new(560.0, 260.0);
    /// Standard dialog (security info/grant, login
    /// signed-in preview).
    pub const STANDARD: DialogSize = DialogSize::new(560.0, 300.0);
    /// Vault unlock form (security).
    pub const VAULT_UNLOCK: DialogSize = DialogSize::new(560.0, 318.0);
    /// Large confirmation (services service action).
    pub const CONFIRM_LG: DialogSize = DialogSize::new(540.0, 320.0);
    /// Tall confirmation (firewall rule change).
    pub const CONFIRM_TALL: DialogSize = DialogSize::new(560.0, 340.0);
    /// Power confirmation (login).
    pub const POWER: DialogSize = DialogSize::new(560.0, 344.0);
    /// Destructive confirmation (disk format/delete/unmount).
    pub const DESTRUCTIVE: DialogSize = DialogSize::new(540.0, 360.0);
    /// Credential form (security TOTP enrol, vault create).
    pub const FORM: DialogSize = DialogSize::new(560.0, 396.0);
    /// Details dialog (notifications).
    pub const DETAILS: DialogSize = DialogSize::new(580.0, 416.0);
    /// Reset dialog (recovery).
    pub const RESET: DialogSize = DialogSize::new(580.0, 420.0);
    /// TOTP verify form (security).
    pub const TOTP_VERIFY: DialogSize = DialogSize::new(560.0, 474.0);
    /// Recovery-drive dialog (recovery).
    pub const DRIVE: DialogSize = DialogSize::new(580.0, 520.0);
    /// Tall form (firewall new rule).
    pub const FORM_TALL: DialogSize = DialogSize::new(560.0, 560.0);
    /// Create-recovery dialog (recovery).
    pub const CREATE: DialogSize = DialogSize::new(580.0, 600.0);
    /// Unlocked vault (security).
    pub const VAULT: DialogSize = DialogSize::new(600.0, 664.0);
}

/// `layout.dialog.size.*` helper for an off-scale dialog:
/// name a nominal (width, height) pair as a
/// [`DialogSize`], preserving both values exactly.
/// Non-finite or non-positive components fail closed to a
/// zero-size dialog.
pub fn dialog_token(width: f32, height: f32) -> DialogSize {
    if !nominal_ok(width, false) || !nominal_ok(height, false) {
        return DialogSize::new(0.0, 0.0);
    }
    DialogSize::new(width, height)
}

/// `layout.panel.size.*` scale: the exact fixed panel /
/// card dimensions the system apps already drew (stat and
/// hero card heights, detail/side column widths and their
/// clamp bounds, state-card size, panel height caps),
/// named by role so a future reconciliation has one place
/// to land. Values are nominal logical pixels and
/// deliberately not density-scaled: these surfaces are
/// fixed at every density today (current look only), and
/// proportional columns keep their proportion with only
/// their clamp bounds tokenised. Dialog card sizes,
/// sidebar widths, control/row heights and panel-internal
/// geometry (insets, baselines, button sizes) are not
/// panel sizes and stay literal at call sites (dialog and
/// sidebar have their own sequenced scales).
/// Near-duplicate and same-value role levels are
/// preserved exactly rather than reconciled. The module
/// is `panel_size`, not `panel`, because several apps
/// already own a local `panel` draw helper.
pub mod panel_size {
    /// Empty/error/loading state card width.
    pub const STATE_W: f32 = 600.0;
    /// Empty/error/loading state card height.
    pub const STATE_H: f32 = 220.0;
    /// Compact state card width (login).
    pub const STATE_COMPACT_W: f32 = 460.0;
    /// Compact state card height (login).
    pub const STATE_COMPACT_H: f32 = 200.0;
    /// Banner panel height (recovery).
    pub const BANNER_H: f32 = 56.0;
    /// Analytics strip panel height (event viewer).
    pub const ANALYTICS_H: f32 = 64.0;
    /// Detail strip height (launcher).
    pub const DETAIL_STRIP_H: f32 = 66.0;
    /// Sidebar note card height (event viewer).
    pub const NOTE_H: f32 = 70.0;
    /// Small stat card height (devmgr).
    pub const STAT_H_SM: f32 = 84.0;
    /// Small hero band height (launcher).
    pub const HERO_H_SM: f32 = 84.0;
    /// Small detail panel height (recovery).
    pub const DETAIL_H_SM: f32 = 84.0;
    /// Stat card height (services).
    pub const STAT_H: f32 = 86.0;
    /// Large stat card height (diskmgr).
    pub const STAT_H_LG: f32 = 96.0;
    /// Summary card height (recovery cards row).
    pub const CARD_H: f32 = 104.0;
    /// Inbox card height (notifications).
    pub const INBOX_CARD_H: f32 = 108.0;
    /// Profile card height (firewall).
    pub const PROFILE_CARD_H: f32 = 118.0;
    /// Summary card height (notifications).
    pub const SUMMARY_H: f32 = 118.0;
    /// Hero panel height (firewall).
    pub const HERO_H: f32 = 132.0;
    /// Engine card height (security scan).
    pub const ENGINE_CARD_H: f32 = 132.0;
    /// Detail panel height (event viewer).
    pub const DETAIL_H: f32 = 148.0;
    /// Do-not-disturb card height (notifications).
    pub const DND_CARD_H: f32 = 150.0;
    /// Score card height (security overview).
    pub const SCORE_CARD_H: f32 = 150.0;
    /// Generator card height (security vault).
    pub const GENERATOR_CARD_H: f32 = 168.0;
    /// Empty-state illustration card height (notifications).
    pub const EMPTY_CARD_H: f32 = 180.0;
    /// Vault card height (security).
    pub const VAULT_CARD_H: f32 = 196.0;
    /// Focus card height (notifications).
    pub const FOCUS_CARD_H: f32 = 216.0;
    /// TOTP/passkey card height (security vault).
    pub const TOTP_CARD_H: f32 = 232.0;
    /// Partition map bar height (diskmgr).
    pub const MAP_BAR_H: f32 = 48.0;
    /// Taskbar strip height (launcher).
    pub const TASKBAR_H: f32 = 50.0;
    /// Detail column width, lower clamp (devmgr).
    pub const DETAIL_W_MIN: f32 = 308.0;
    /// Detail column width, upper clamp (devmgr).
    pub const DETAIL_W_MAX: f32 = 392.0;
    /// Detail column width cap (services).
    pub const DETAIL_W: f32 = 368.0;
    /// Side column width (notifications).
    pub const SIDE_W: f32 = 292.0;
    /// Side column width, wide windows (notifications).
    pub const SIDE_W_WIDE: f32 = 340.0;
    /// Results list column width cap (search).
    pub const LIST_W_MAX: f32 = 760.0;
    /// Credential panel width (lock wide / login cap).
    pub const CREDENTIAL_W: f32 = 560.0;
    /// Credential panel width, lower clamp (lock).
    pub const CREDENTIAL_W_MIN: f32 = 420.0;
    /// Credential panel width, upper clamp (lock).
    pub const CREDENTIAL_W_MAX: f32 = 540.0;
    /// PIN pad panel width (lock/login).
    pub const PIN_PANEL_W: f32 = 328.0;
    /// App tile height, lower clamp (launcher).
    pub const TILE_H_MIN: f32 = 72.0;
    /// App tile height, upper clamp (launcher).
    pub const TILE_H_MAX: f32 = 112.0;
    /// Volumes panel height, lower clamp (diskmgr).
    pub const VOLUMES_H_MIN: f32 = 104.0;
    /// Volumes panel height, upper clamp (diskmgr).
    pub const VOLUMES_H_MAX: f32 = 380.0;
    /// Centred panel height cap (lock).
    pub const PANEL_MAX_H: f32 = 980.0;
    /// Content panel height cap (devmgr).
    pub const CONTENT_MAX_H: f32 = 1080.0;
}

/// `layout.panel.size.*` helper for an off-scale panel /
/// card dimension: name a nominal width/height,
/// preserving it exactly. Non-finite or non-positive
/// dimensions fail closed to zero.
pub fn panel_token(nominal: f32) -> f32 {
    if !nominal_ok(nominal, false) {
        return 0.0;
    }
    nominal
}

/// `layout.row.pitch.*` scale: the exact vertical strides
/// between repeated rows (sidebar nav, table/list rows,
/// card rows) the system apps already drew, named by role
/// so a future reconciliation has one place to land.
/// Levels are nominal 100%-density pitches. Table/list
/// rows that already density-scaled resolve through
/// [`row_pitch_token`] (nominal / 40 x the density
/// `row_h` metric, whose 100% value is 40 — the exact
/// arithmetic those apps already used); fixed nav/card
/// rows use the nominal level directly, exactly as
/// before, so adoption is pixel-identical at every
/// density. Text line-height, dialog-internal rows and
/// proportional rows (only their clamp bounds are here)
/// stay literal at call sites. Near-duplicate and
/// same-value role levels are preserved exactly rather
/// than reconciled.
pub mod row_pitch {
    /// Compact sidebar nav pitch (login sections).
    pub const NAV_COMPACT: f32 = 44.0;
    /// Sidebar nav pitch (lock/notifications/search).
    pub const NAV: f32 = 48.0;
    /// Tall sidebar nav pitch (security).
    pub const NAV_TALL: f32 = 52.0;
    /// Wide sidebar nav pitch (recovery/services).
    pub const NAV_WIDE: f32 = 54.0;
    /// Sidebar section pitch (launcher).
    pub const SECTION: f32 = 44.0;
    /// Compact sidebar section pitch (launcher Linux).
    pub const SECTION_COMPACT: f32 = 38.0;
    /// Category row pitch, density-scaled (devmgr).
    pub const CATEGORY: f32 = 38.0;
    /// Device table row pitch, density-scaled (devmgr).
    pub const DEVICE: f32 = 54.0;
    /// Disk row pitch, density-scaled (diskmgr).
    pub const DISK: f32 = 58.0;
    /// Partition row pitch, density-scaled (diskmgr).
    pub const PARTITION: f32 = 36.0;
    /// Event table row pitch, density-scaled.
    pub const EVENT: f32 = 30.0;
    /// Event source row pitch, density-scaled.
    pub const SOURCE: f32 = 46.0;
    /// Event level row pitch, density-scaled.
    pub const LEVEL: f32 = 34.0;
    /// Firewall rule row pitch, density-scaled.
    pub const RULE: f32 = 36.0;
    /// Recovery points row pitch, density-scaled.
    pub const POINT: f32 = 46.0;
    /// Search result row pitch, density-scaled.
    pub const RESULT: f32 = 60.0;
    /// Services table row pitch, density-scaled.
    pub const SERVICE: f32 = 42.0;
    /// Launcher app row pitch (recommended/discovered).
    pub const APP: f32 = 48.0;
    /// Launcher all-apps row pitch.
    pub const ALL_APPS: f32 = 35.0;
    /// Lock notification preview row pitch (panel-scaled).
    pub const PREVIEW: f32 = 50.0;
    /// Lock policy row pitch (panel-scaled).
    pub const POLICY: f32 = 36.0;
    /// Lock toggle row pitch (panel-scaled).
    pub const TOGGLE: f32 = 32.0;
    /// Login user row pitch.
    pub const USER: f32 = 50.0;
    /// Login user row pitch, short windows.
    pub const USER_COMPACT: f32 = 40.0;
    /// Login session row pitch.
    pub const SESSION: f32 = 40.0;
    /// Login session row pitch, short windows.
    pub const SESSION_COMPACT: f32 = 36.0;
    /// Notifications history row height (pitch adds GAP).
    pub const HISTORY_ROW_H: f32 = 58.0;
    /// Notifications permission row height (pitch adds GAP).
    pub const PERMISSION_ROW_H: f32 = 62.0;
    /// Gap between notification card rows.
    pub const GAP: f32 = 8.0;
    /// Recovery provider row pitch (sidebar foot).
    pub const PROVIDER: f32 = 34.0;
    /// Recovery plan row pitch.
    pub const PLAN: f32 = 34.0;
    /// Recovery step row pitch.
    pub const STEP: f32 = 44.0;
    /// Gap between recovery list card rows.
    pub const LIST_GAP: f32 = 10.0;
    /// Recovery backup list card row height.
    pub const LIST_BACKUP_H: f32 = 92.0;
    /// Recovery startup list card row height.
    pub const LIST_STARTUP_H: f32 = 84.0;
    /// Recovery reset list card row height.
    pub const LIST_RESET_H: f32 = 104.0;
    /// Security recommendation row pitch.
    pub const RECOMMENDATION: f32 = 30.0;
    /// Security quarantine row pitch.
    pub const QUARANTINE: f32 = 30.0;
    /// Security privacy toggle row pitch.
    pub const PRIVACY: f32 = 76.0;
    /// Security agent-scope row pitch.
    pub const AGENT_SCOPE: f32 = 58.0;
    /// Security audit row pitch.
    pub const AUDIT: f32 = 50.0;
    /// Security vault entry row pitch (dialog-internal).
    pub const VAULT_ENTRY: f32 = 26.0;
    /// Security check row pitch, lower clamp (proportional).
    pub const CHECK_MIN: f32 = 30.0;
    /// Security check row pitch, upper clamp (proportional).
    pub const CHECK_MAX: f32 = 88.0;
}

/// `layout.row.pitch.*` helper for a density-scaled row:
/// resolve a nominal pitch against the density `row_h`
/// metric (40 at 100%), preserving the exact
/// `nominal / 40 * row_h` arithmetic the table/list rows
/// already used. Pixel-identical at default density;
/// honours the UI/text-scale sliders via `row_h`.
/// Non-finite or non-positive pitches fail closed to
/// zero. Fixed nav/card rows use the nominal
/// [`row_pitch`] level directly instead.
pub fn row_pitch_token(nominal: f32) -> f32 {
    row_pitch_token_with(metrics(), nominal)
}

/// [`row_pitch_token`] against explicit [`Metrics`].
pub fn row_pitch_token_with(m: Metrics, nominal: f32) -> f32 {
    if !nominal.is_finite() || nominal <= 0.0 {
        return 0.0;
    }
    if !m.row_h.is_finite() || !(0.0..=100_000.0).contains(&m.row_h) {
        return 0.0;
    }
    let resolved = nominal / 40.0 * m.row_h;
    if resolved.is_finite() && (0.0..=MAX_TOKEN_PX).contains(&resolved) {
        resolved
    } else {
        0.0
    }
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
    fn control_token_offset_preserves_nominal_and_scales() {
        // Scale the band tokens of the default metrics
        // directly (like the space test) for exact factors.
        let at = |factor: f32| {
            let mut m = UiDensity::default().metrics();
            m.chip_h *= factor;
            m.control_h *= factor;
            m.tab_h *= factor;
            m.row_h *= factor;
            m
        };
        // Default density: pixel-identical to the literals,
        // across every band and below the chip band.
        for nominal in [
            20.0, 22.0, 24.0, 26.0, 28.0, 32.0, 34.0, 36.0, 38.0, 40.0, 42.0, 44.0, 46.0, 48.0,
        ] {
            assert_eq!(control_token_with(at(1.0), nominal), nominal);
            assert_eq!(control_token_with(at(2.0), nominal), nominal * 2.0);
            assert_eq!(control_token_with(at(0.5), nominal), nominal / 2.0);
            assert_eq!(control_token_with(at(0.0), nominal), 0.0);
        }
        // Exact band heights resolve to the shared tokens.
        let m = UiDensity::default().metrics();
        assert_eq!(control_token_with(m, 26.0), m.chip_h);
        assert_eq!(control_token_with(m, 36.0), m.control_h);
        assert_eq!(control_token_with(m, 38.0), m.tab_h);
        assert_eq!(control_token_with(m, 40.0), m.row_h);
        // Non-finite / zero / negative are zero height.
        for nominal in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY, 0.0, -36.0] {
            assert_eq!(control_token_with(at(1.0), nominal), 0.0);
        }
        // The current-metrics wrapper reads the global
        // density: UI scale 200% doubles a 36 control.
        let _guard = TEST_DENSITY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        set_current(UiDensity::default());
        assert_eq!(control_token(36.0), 36.0);
        set_current(UiDensity {
            ui_scale_pct: 200,
            ..Default::default()
        });
        assert_eq!(control_token(36.0), 72.0);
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
    fn stroke_width_scale_pinned() {
        // Levels pin the exact widths the apps already drew;
        // the painter applies UI scale downstream.
        assert_eq!(stroke::HAIRLINE, 1.0);
        assert_eq!(stroke::FINE, 1.2);
        assert_eq!(stroke::SOFT, 1.4);
        assert_eq!(stroke::RING, 1.5);
        assert_eq!(stroke::GLYPH, 1.6);
        assert_eq!(stroke::EMPHASIS, 1.8);
        assert_eq!(stroke::FOCUS, 2.0);
        assert_eq!(stroke::GLYPH_BOLD, 2.2);
        assert_eq!(stroke::CHECK, 2.4);
        assert_eq!(stroke::STRONG, 2.5);
        assert_eq!(stroke::GLYPH_HEAVY, 2.6);
        assert_eq!(stroke::HANDLE, 2.8);
        assert_eq!(stroke::DISPLAY, 3.0);
        assert_eq!(stroke::DISPLAY_BOLD, 4.0);
        assert_eq!(stroke::ARC, 9.0);
        // Off-scale widths pass through nominally; invalid
        // widths fail closed to zero.
        assert_eq!(stroke_token(1.75), 1.75);
        assert_eq!(stroke_token(0.0), 0.0);
        for nominal in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY, -1.0] {
            assert_eq!(stroke_token(nominal), 0.0);
        }
    }

    #[test]
    fn breakpoint_scale_pinned() {
        // Levels pin the exact thresholds the apps already
        // compared against; nominal logical pixels, not
        // density-scaled.
        assert_eq!(breakpoint::COMPACT_W, 720.0);
        assert_eq!(breakpoint::COMPACT_H, 520.0);
        assert_eq!(breakpoint::LABEL_W, 520.0);
        assert_eq!(breakpoint::NARROW_W, 640.0);
        assert_eq!(breakpoint::SHORT_H, 720.0);
        assert_eq!(breakpoint::MIN_W, 1000.0);
        assert_eq!(breakpoint::MIN_H, 720.0);
        assert_eq!(breakpoint::SIDEBAR_COMPACT_W, 980.0);
        assert_eq!(breakpoint::SIDEBAR_W, 1100.0);
        assert_eq!(breakpoint::CONTENT_WIDE_W, 1200.0);
        assert_eq!(breakpoint::SIDE_PANEL_WIDE_W, 1400.0);
        assert_eq!(breakpoint::SIDEBAR_WIDE_W, 1500.0);
        // Collapse ordering the apps rely on.
        assert!(breakpoint::SIDEBAR_COMPACT_W < breakpoint::SIDEBAR_W);
        assert!(breakpoint::SIDEBAR_W < breakpoint::SIDEBAR_WIDE_W);
        assert!(breakpoint::COMPACT_H < breakpoint::SHORT_H);
        // Off-scale thresholds pass through nominally;
        // invalid thresholds fail closed to zero.
        assert_eq!(breakpoint_token(900.0), 900.0);
        assert_eq!(breakpoint_token(0.0), 0.0);
        for nominal in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY, -720.0] {
            assert_eq!(breakpoint_token(nominal), 0.0);
        }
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
    fn icon_token_offset_preserves_nominal_and_scales() {
        // Icon slider clamps at 75..=200, so build the
        // 200%/50% equivalents by scaling the icon tokens
        // of the default metrics directly.
        let at = |factor: f32| {
            let mut m = UiDensity::default().metrics();
            m.icon *= factor;
            m.icon_lg *= factor;
            m.icon_tile *= factor;
            m
        };
        // Default density: pixel-identical to the literals
        // (mark radii below the scale, tile diameters on
        // and above it).
        for nominal in [8.0, 9.0, 13.0, 18.0, 20.0, 26.0, 28.0, 34.0, 44.0, 48.0] {
            assert_eq!(icon_token_with(at(1.0), nominal), nominal);
        }
        // Exact token sizes resolve to the shared tokens.
        assert_eq!(icon_token_with(at(1.0), 20.0), at(1.0).icon);
        assert_eq!(icon_token_with(at(1.0), 28.0), at(1.0).icon_lg);
        assert_eq!(icon_token_with(at(1.0), 44.0), at(1.0).icon_tile);
        // Token and offset scale together, below-band too.
        assert_eq!(icon_token_with(at(2.0), 9.0), 18.0);
        assert_eq!(icon_token_with(at(0.5), 9.0), 4.5);
        assert_eq!(icon_token_with(at(2.0), 34.0), 68.0);
        assert_eq!(icon_token_with(at(0.5), 34.0), 17.0);
        assert_eq!(icon_token_with(at(0.0), 34.0), 0.0);
        // Band boundaries and just below each band resolve
        // through the lower band with the offset preserved.
        for nominal in [19.5, 20.0, 27.5, 28.0, 43.5, 44.0] {
            assert_eq!(icon_token_with(at(1.0), nominal), nominal);
            assert_eq!(icon_token_with(at(2.0), nominal), nominal * 2.0);
            assert_eq!(icon_token_with(at(0.5), nominal), nominal / 2.0);
        }
        // Non-finite / zero / negative are zero size.
        for nominal in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY, 0.0, -9.0] {
            assert_eq!(icon_token_with(at(1.0), nominal), 0.0);
        }
        // The current-metrics wrapper reads the global
        // density: icon 200% doubles a 9 nominal.
        let _guard = TEST_DENSITY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        set_current(UiDensity::default());
        assert_eq!(icon_token(9.0), 9.0);
        set_current(UiDensity {
            icon_scale_pct: 200,
            ..Default::default()
        });
        assert_eq!(icon_token(9.0), 18.0);
        set_current(UiDensity::default());
    }

    #[test]
    fn sidebar_token_offset_preserves_nominal_and_scales() {
        // Sidebar slider clamps at 75..=150.
        let at = |sidebar_pct: u16| {
            UiDensity {
                sidebar_pct,
                ..Default::default()
            }
            .metrics()
        };
        // Default density: pixel-identical to the literals
        // (compact/standard/wide sidebars and the
        // proportional-panel clamp bounds).
        for nominal in [
            200.0, 204.0, 216.0, 232.0, 236.0, 248.0, 256.0, 264.0, 272.0, 300.0, 384.0,
        ] {
            assert_eq!(sidebar_token_with(at(100), nominal), nominal);
        }
        // Exact token width resolves to the shared token.
        assert_eq!(sidebar_token_with(at(100), 232.0), at(100).sidebar_w);
        // Token and offset scale together.
        assert_eq!(sidebar_token_with(at(150), 264.0), 396.0);
        assert_eq!(sidebar_token_with(at(75), 264.0), 198.0);
        assert_eq!(sidebar_token_with(at(150), 204.0), 306.0);
        assert_eq!(sidebar_token_with(at(75), 204.0), 153.0);
        // Non-finite / zero / negative are zero width.
        for nominal in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY, 0.0, -264.0] {
            assert_eq!(sidebar_token_with(at(100), nominal), 0.0);
        }
        // The current-metrics wrapper reads the global
        // density: sidebar 150% scales a 264 nominal.
        let _guard = TEST_DENSITY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        set_current(UiDensity::default());
        assert_eq!(sidebar_token(264.0), 264.0);
        set_current(UiDensity {
            sidebar_pct: 150,
            ..Default::default()
        });
        assert_eq!(sidebar_token(264.0), 396.0);
        set_current(UiDensity::default());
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

    #[test]
    fn content_max_width_scale_preserves_nominal_caps() {
        // Levels pin the exact caps the apps already used.
        assert_eq!(content::COMPACT, 1680.0);
        assert_eq!(content::STANDARD, 1720.0);
        assert_eq!(content_token(content::COMPACT), 1680.0);
        assert_eq!(content_token(content::STANDARD), 1720.0);
        // Off-scale caps pass through nominally; invalid
        // widths fail closed to zero.
        assert_eq!(content_token(1440.0), 1440.0);
        for nominal in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY, 0.0, -1720.0] {
            assert_eq!(content_token(nominal), 0.0);
        }
    }

    #[test]
    fn dialog_size_scale_preserves_nominal_sizes() {
        // Levels pin the exact card sizes the apps already
        // drew; divergence is preserved, not reconciled.
        let levels = [
            (dialog::TOAST, 384.0, 114.0),
            (dialog::COMPACT, 460.0, 230.0),
            (dialog::STANDARD_SM, 480.0, 300.0),
            (dialog::CONFIRM_SM, 520.0, 212.0),
            (dialog::UNLOCKED, 520.0, 248.0),
            (dialog::CONFIRM_MD, 540.0, 260.0),
            (dialog::LAUNCH, 560.0, 260.0),
            (dialog::STANDARD, 560.0, 300.0),
            (dialog::VAULT_UNLOCK, 560.0, 318.0),
            (dialog::CONFIRM_LG, 540.0, 320.0),
            (dialog::CONFIRM_TALL, 560.0, 340.0),
            (dialog::POWER, 560.0, 344.0),
            (dialog::DESTRUCTIVE, 540.0, 360.0),
            (dialog::FORM, 560.0, 396.0),
            (dialog::DETAILS, 580.0, 416.0),
            (dialog::RESET, 580.0, 420.0),
            (dialog::TOTP_VERIFY, 560.0, 474.0),
            (dialog::DRIVE, 580.0, 520.0),
            (dialog::FORM_TALL, 560.0, 560.0),
            (dialog::CREATE, 580.0, 600.0),
            (dialog::VAULT, 600.0, 664.0),
        ];
        for (level, width, height) in levels {
            assert_eq!(level.width, width);
            assert_eq!(level.height, height);
            assert_eq!(dialog_token(width, height), level);
        }
        assert_eq!(dialog::EDGE_MARGIN, 48.0);
        assert_eq!(dialog::EDGE_MARGIN_TIGHT, 32.0);
        // Off-scale sizes pass through nominally; invalid
        // components fail closed to zero size.
        assert_eq!(dialog_token(500.0, 280.0), DialogSize::new(500.0, 280.0));
        for (w, h) in [
            (f32::NAN, 280.0),
            (500.0, f32::INFINITY),
            (0.0, 280.0),
            (500.0, -280.0),
        ] {
            assert_eq!(dialog_token(w, h), DialogSize::new(0.0, 0.0));
        }
    }

    #[test]
    fn panel_size_scale_pinned() {
        // Levels pin the exact panel/card dimensions the
        // apps already drew; nominal logical pixels, not
        // density-scaled.
        assert_eq!(panel_size::STATE_W, 600.0);
        assert_eq!(panel_size::STATE_H, 220.0);
        assert_eq!(panel_size::STATE_COMPACT_W, 460.0);
        assert_eq!(panel_size::STATE_COMPACT_H, 200.0);
        assert_eq!(panel_size::BANNER_H, 56.0);
        assert_eq!(panel_size::ANALYTICS_H, 64.0);
        assert_eq!(panel_size::DETAIL_STRIP_H, 66.0);
        assert_eq!(panel_size::NOTE_H, 70.0);
        assert_eq!(panel_size::STAT_H_SM, 84.0);
        assert_eq!(panel_size::HERO_H_SM, 84.0);
        assert_eq!(panel_size::DETAIL_H_SM, 84.0);
        assert_eq!(panel_size::STAT_H, 86.0);
        assert_eq!(panel_size::STAT_H_LG, 96.0);
        assert_eq!(panel_size::CARD_H, 104.0);
        assert_eq!(panel_size::INBOX_CARD_H, 108.0);
        assert_eq!(panel_size::PROFILE_CARD_H, 118.0);
        assert_eq!(panel_size::SUMMARY_H, 118.0);
        assert_eq!(panel_size::HERO_H, 132.0);
        assert_eq!(panel_size::ENGINE_CARD_H, 132.0);
        assert_eq!(panel_size::DETAIL_H, 148.0);
        assert_eq!(panel_size::DND_CARD_H, 150.0);
        assert_eq!(panel_size::SCORE_CARD_H, 150.0);
        assert_eq!(panel_size::GENERATOR_CARD_H, 168.0);
        assert_eq!(panel_size::EMPTY_CARD_H, 180.0);
        assert_eq!(panel_size::VAULT_CARD_H, 196.0);
        assert_eq!(panel_size::FOCUS_CARD_H, 216.0);
        assert_eq!(panel_size::TOTP_CARD_H, 232.0);
        assert_eq!(panel_size::MAP_BAR_H, 48.0);
        assert_eq!(panel_size::TASKBAR_H, 50.0);
        assert_eq!(panel_size::DETAIL_W_MIN, 308.0);
        assert_eq!(panel_size::DETAIL_W_MAX, 392.0);
        assert_eq!(panel_size::DETAIL_W, 368.0);
        assert_eq!(panel_size::SIDE_W, 292.0);
        assert_eq!(panel_size::SIDE_W_WIDE, 340.0);
        assert_eq!(panel_size::LIST_W_MAX, 760.0);
        assert_eq!(panel_size::CREDENTIAL_W, 560.0);
        assert_eq!(panel_size::CREDENTIAL_W_MIN, 420.0);
        assert_eq!(panel_size::CREDENTIAL_W_MAX, 540.0);
        assert_eq!(panel_size::PIN_PANEL_W, 328.0);
        assert_eq!(panel_size::TILE_H_MIN, 72.0);
        assert_eq!(panel_size::TILE_H_MAX, 112.0);
        assert_eq!(panel_size::VOLUMES_H_MIN, 104.0);
        assert_eq!(panel_size::VOLUMES_H_MAX, 380.0);
        assert_eq!(panel_size::PANEL_MAX_H, 980.0);
        assert_eq!(panel_size::CONTENT_MAX_H, 1080.0);
        // Clamp bounds the apps rely on stay ordered.
        assert!(panel_size::DETAIL_W_MIN < panel_size::DETAIL_W_MAX);
        assert!(panel_size::CREDENTIAL_W_MIN < panel_size::CREDENTIAL_W_MAX);
        assert!(panel_size::SIDE_W < panel_size::SIDE_W_WIDE);
        // Off-scale dimensions pass through nominally;
        // invalid dimensions fail closed to zero.
        assert_eq!(panel_token(144.0), 144.0);
        for nominal in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY, 0.0, -84.0] {
            assert_eq!(panel_token(nominal), 0.0);
        }
    }
    #[test]
    fn row_pitch_scale_pinned() {
        // Levels pin the exact strides the apps already
        // drew; nominal 100%-density pitches.
        assert_eq!(row_pitch::NAV_COMPACT, 44.0);
        assert_eq!(row_pitch::NAV, 48.0);
        assert_eq!(row_pitch::NAV_TALL, 52.0);
        assert_eq!(row_pitch::NAV_WIDE, 54.0);
        assert_eq!(row_pitch::SECTION, 44.0);
        assert_eq!(row_pitch::SECTION_COMPACT, 38.0);
        assert_eq!(row_pitch::CATEGORY, 38.0);
        assert_eq!(row_pitch::DEVICE, 54.0);
        assert_eq!(row_pitch::DISK, 58.0);
        assert_eq!(row_pitch::PARTITION, 36.0);
        assert_eq!(row_pitch::EVENT, 30.0);
        assert_eq!(row_pitch::SOURCE, 46.0);
        assert_eq!(row_pitch::LEVEL, 34.0);
        assert_eq!(row_pitch::RULE, 36.0);
        assert_eq!(row_pitch::POINT, 46.0);
        assert_eq!(row_pitch::RESULT, 60.0);
        assert_eq!(row_pitch::SERVICE, 42.0);
        assert_eq!(row_pitch::APP, 48.0);
        assert_eq!(row_pitch::ALL_APPS, 35.0);
        assert_eq!(row_pitch::PREVIEW, 50.0);
        assert_eq!(row_pitch::POLICY, 36.0);
        assert_eq!(row_pitch::TOGGLE, 32.0);
        assert_eq!(row_pitch::USER, 50.0);
        assert_eq!(row_pitch::USER_COMPACT, 40.0);
        assert_eq!(row_pitch::SESSION, 40.0);
        assert_eq!(row_pitch::SESSION_COMPACT, 36.0);
        assert_eq!(row_pitch::HISTORY_ROW_H, 58.0);
        assert_eq!(row_pitch::PERMISSION_ROW_H, 62.0);
        assert_eq!(row_pitch::GAP, 8.0);
        assert_eq!(row_pitch::PROVIDER, 34.0);
        assert_eq!(row_pitch::PLAN, 34.0);
        assert_eq!(row_pitch::STEP, 44.0);
        assert_eq!(row_pitch::LIST_GAP, 10.0);
        assert_eq!(row_pitch::LIST_BACKUP_H, 92.0);
        assert_eq!(row_pitch::LIST_STARTUP_H, 84.0);
        assert_eq!(row_pitch::LIST_RESET_H, 104.0);
        assert_eq!(row_pitch::RECOMMENDATION, 30.0);
        assert_eq!(row_pitch::QUARANTINE, 30.0);
        assert_eq!(row_pitch::PRIVACY, 76.0);
        assert_eq!(row_pitch::AGENT_SCOPE, 58.0);
        assert_eq!(row_pitch::AUDIT, 50.0);
        assert_eq!(row_pitch::CHECK_MIN, 30.0);
        assert_eq!(row_pitch::CHECK_MAX, 88.0);
        assert!(row_pitch::CHECK_MIN < row_pitch::CHECK_MAX);
        // Density-scaled rows: pixel-identical at the
        // default row_h metric (40), scaling with it.
        let mut m = UiDensity::default().metrics();
        assert_eq!(m.row_h, 40.0);
        for nominal in [30.0, 38.0, 46.0, 54.0, 60.0] {
            assert_eq!(row_pitch_token_with(m, nominal), nominal);
        }
        m.row_h = 80.0;
        assert_eq!(row_pitch_token_with(m, 46.0), 92.0);
        m.row_h = 20.0;
        assert_eq!(row_pitch_token_with(m, 46.0), 23.0);
        // Invalid pitches fail closed to zero.
        for nominal in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY, 0.0, -46.0] {
            assert_eq!(row_pitch_token_with(m, nominal), 0.0);
        }
        // The current-metrics wrapper reads global density.
        let _guard = TEST_DENSITY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        set_current(UiDensity::default());
        assert_eq!(row_pitch_token(row_pitch::POINT), 46.0);
        set_current(UiDensity::default());
    }

    #[test]
    fn proof2211_forged_metrics_fail_closed() {
        // Metrics fields are pub: a forged NaN/inf/negative/
        // astronomical token must not mint non-finite or
        // negative geometry through the *_with helpers.
        for bad in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY, -10.0, 1.0e38] {
            let mut m = UiDensity::default().metrics();
            m.space_xl = bad;
            m.chip_h = bad;
            m.icon = bad;
            m.sidebar_w = bad;
            m.row_h = bad;
            m.radius_sm = bad;
            for got in [
                space_token_with(m, 24.0),
                control_token_with(m, 26.0),
                icon_token_with(m, 20.0),
                sidebar_token_with(m, 232.0),
                row_pitch_token_with(m, 46.0),
                crate::density::radius_token_with(m, 4.0),
            ] {
                assert_eq!(got, 0.0, "bad={bad} got={got}");
            }
        }
        // Finite inputs whose product overflows also fail
        // closed instead of returning infinity.
        assert_eq!(type_token_with(1.0e38, 1.0e38), 0.0);
        assert_eq!(type_token_with(2.0, 14.0), 28.0);
        let m = UiDensity::default().metrics();
        assert_eq!(space_token_with(m, 18.0), 18.0);
        assert_eq!(row_pitch_token_with(m, 46.0), 46.0);
    }
}

#[cfg(test)]
mod hostile_token_tests {
    use super::*;
    use crate::density::UiDensity;

    #[test]
    fn astronomical_nominals_fail_closed() {
        for nominal in [1e30, f32::MAX] {
            assert_eq!(stroke_token(nominal), 0.0);
            assert_eq!(breakpoint_token(nominal), 0.0);
            assert_eq!(content_token(nominal), 0.0);
            assert_eq!(panel_token(nominal), 0.0);
            assert_eq!(elevation_token(nominal, 4.0), Elevation::new(0.0, 0.0));
            assert_eq!(dialog_token(nominal, 100.0), DialogSize::new(0.0, 0.0));
            let m = UiDensity::default().metrics();
            assert_eq!(space_token_with(m, nominal), 0.0);
            assert_eq!(row_pitch_token_with(m, nominal), 0.0);
            assert_eq!(type_token_with(1e30, 14.0), 0.0);
        }
        // Ordinary nominals are preserved exactly.
        assert_eq!(stroke_token(2.0), 2.0);
        assert_eq!(content_token(1720.0), 1720.0);
    }
}
