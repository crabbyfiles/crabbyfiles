//! Unified theme engine (Phase 1): one theme, suite-wide.
//!
//! A theme is declarative data resolved through tokens — never
//! code. Every built-in direction A–I plus high contrast is
//! expressible here with no per-design branches in app code:
//! apps consume [`ResolvedTheme`] semantic/component tokens and
//! the expressive primitives (shape, fill, stroke, shadow,
//! material, typography, density, layout, motion) and paint.
//!
//! Native-first: behavior/chrome stay platform (see spec §11);
//! theme identity lives inside the native frame. Accessibility
//! overrides resolve last and win verbatim.

use foundation::Color;
use ui::ThemeKind;

fn hex(v: u32) -> Color {
    Color::from_argb_u32(0xff00_0000 | v)
}

/// Built-in theme identity. `Auto` is the suite default mapping:
/// B Soft in Light, A Sleek in Dark, D Glass in Glass.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ThemeId {
    Auto,
    Sleek,     // A dark sleek pro
    Soft,      // B soft colorful friendly (default Light)
    Compact,   // C dense power-user preset
    Glass,     // D frosted glass spatial (default Glass)
    Editorial, // E editorial magazine
    Swiss,     // F Swiss grid minimal
    Coastal,   // G coastal organic, wavy
    Brutalist, // H neo-brutalist bold
    Command,   // I command center
}

impl ThemeId {
    pub const ALL: [ThemeId; 10] = [
        ThemeId::Auto,
        ThemeId::Sleek,
        ThemeId::Soft,
        ThemeId::Compact,
        ThemeId::Glass,
        ThemeId::Editorial,
        ThemeId::Swiss,
        ThemeId::Coastal,
        ThemeId::Brutalist,
        ThemeId::Command,
    ];
    /// Concrete built-ins A–I (Auto excluded).
    pub const BUILTINS: [ThemeId; 9] = [
        ThemeId::Sleek,
        ThemeId::Soft,
        ThemeId::Compact,
        ThemeId::Glass,
        ThemeId::Editorial,
        ThemeId::Swiss,
        ThemeId::Coastal,
        ThemeId::Brutalist,
        ThemeId::Command,
    ];
    pub fn id(self) -> &'static str {
        match self {
            ThemeId::Auto => "auto",
            ThemeId::Sleek => "crabby.sleek",
            ThemeId::Soft => "crabby.soft",
            ThemeId::Compact => "crabby.compact",
            ThemeId::Glass => "crabby.glass",
            ThemeId::Editorial => "crabby.editorial",
            ThemeId::Swiss => "crabby.swiss",
            ThemeId::Coastal => "crabby.coastal",
            ThemeId::Brutalist => "crabby.brutalist",
            ThemeId::Command => "crabby.command",
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            ThemeId::Auto => "Crabby (Auto)",
            ThemeId::Sleek => "Dark Sleek",
            ThemeId::Soft => "Soft Neutral",
            ThemeId::Compact => "Compact Pro",
            ThemeId::Glass => "Frosted Glass",
            ThemeId::Editorial => "Editorial",
            ThemeId::Swiss => "Swiss Grid",
            ThemeId::Coastal => "Coastal Organic",
            ThemeId::Brutalist => "Neo-Brutalist",
            ThemeId::Command => "Command Center",
        }
    }
    pub fn from_id(s: &str) -> Option<Self> {
        let s = s.trim().to_ascii_lowercase();
        Self::ALL.into_iter().find(|t| {
            t.id() == s
                || t.id().trim_start_matches("crabby.") == s
                || match s.as_str() {
                    "a" => *t == ThemeId::Sleek,
                    "b" => *t == ThemeId::Soft,
                    "c" => *t == ThemeId::Compact,
                    "d" => *t == ThemeId::Glass,
                    "e" => *t == ThemeId::Editorial,
                    "f" => *t == ThemeId::Swiss,
                    "g" => *t == ThemeId::Coastal,
                    "h" => *t == ThemeId::Brutalist,
                    "i" => *t == ThemeId::Command,
                    _ => false,
                }
        })
    }
    pub fn next(self) -> Self {
        let i = Self::ALL.iter().position(|t| *t == self).unwrap_or(0);
        Self::ALL[(i + 1) % Self::ALL.len()]
    }
    /// Resolve Auto against the active mode; concrete ids pass through.
    pub fn concrete(self, kind: ThemeKind) -> Self {
        match self {
            ThemeId::Auto => match kind {
                ThemeKind::Light => ThemeId::Soft,
                ThemeKind::Dark => ThemeId::Sleek,
                ThemeKind::Glass => ThemeId::Glass,
            },
            other => other,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThemeDensity {
    Comfortable,
    Compact,
}
impl ThemeDensity {
    pub fn from_id(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "comfortable" | "comfort" => Some(Self::Comfortable),
            "compact" | "dense" => Some(Self::Compact),
            _ => None,
        }
    }
    pub fn id(self) -> &'static str {
        match self {
            Self::Comfortable => "comfortable",
            Self::Compact => "compact",
        }
    }
}

/// Shape primitive assigned to regions/components (spec §8.1).
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum ShapeKind {
    Rounded,
    Square,
    Pill,
    Wave { amplitude: f32, wavelength: f32 },
    Blob { seed: u32 },
}

/// Fill primitive (spec §8.2), simplified to what painters need.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FillKind {
    Flat,
    Gradient,
    PatternDots,
    PatternGrid,
    Paper,
}

/// Shadow primitive (spec §8.4). Hard = blur 0 offset (H).
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum ShadowKind {
    None,
    Soft { blur: f32, alpha: u8 },
    Hard { dx: f32, dy: f32 },
    Glow { blur: f32 },
}

/// Material primitive (spec §8.5). Frosted never on content.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MaterialKind {
    Flat,
    Tinted,
    Frosted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TypeKind {
    Sans,
    SerifDisplay,
    MonoDetails,
    BoldGrotesque,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LayoutKind {
    Classic,
    Command,
    CompactPro,
}

/// Fully resolved semantic + component tokens for one
/// (theme, mode, density, accent, a11y) combination. Apps paint
/// from this only; no literal look in app code.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ResolvedTheme {
    pub id: ThemeId,
    pub kind: ThemeKind,
    pub density: ThemeDensity,
    pub high_contrast: bool,
    // Semantic colors
    pub canvas: Color,
    pub canvas_bottom: Color,
    pub sidebar_top: Color,
    pub sidebar_bottom: Color,
    pub sidebar_ink: Color,
    pub sidebar_muted: Color,
    pub sidebar_hover: Color,
    pub command: Color,
    pub command_border: Color,
    pub field: Color,
    pub card: Color,
    pub card_border: Color,
    pub ink: Color,
    pub muted: Color,
    pub accent: Color,
    /// Accent safe as text on canvas/card (AA-adjusted).
    pub accent_text: Color,
    pub active: Color,
    pub active_ink: Color,
    pub selected: Color,
    pub selected_edge: Color,
    pub focus: Color,
    pub shadow: Color,
    // Component metrics / primitives
    pub radius_card: f32,
    pub radius_row: f32,
    pub radius_pill: f32,
    pub border_width: f32,
    pub row_height: f32,
    pub shape: ShapeKind,
    pub fill: FillKind,
    pub shadow_kind: ShadowKind,
    pub material: MaterialKind,
    pub typography: TypeKind,
    pub layout: LayoutKind,
    pub uppercase_labels: bool,
    pub motion_ms: u32,
}

/// Deepen accent until white ink on it clears WCAG AA.
fn aa_pill(accent: Color) -> Color {
    let mut c = Color::rgb(accent.r, accent.g, accent.b);
    for _ in 0..48 {
        if Color::WHITE.contrast_ratio(c) >= 4.5 {
            break;
        }
        c = c.lerp(Color::BLACK, 0.08);
    }
    c
}

/// Adjust `color` toward black or white (whichever direction
/// gains contrast on `bg`) until it clears `target` on `bg`.
/// Used for focus rings / selected edges / accent-as-text so a
/// pale custom accent can never make them invisible.
fn ensure_contrast(color: Color, bg: Color, target: f32) -> Color {
    let mut c = Color::rgb(color.r, color.g, color.b);
    let toward = if Color::BLACK.contrast_ratio(bg) >= Color::WHITE.contrast_ratio(bg) {
        Color::BLACK
    } else {
        Color::WHITE
    };
    for _ in 0..64 {
        if c.contrast_ratio(bg) >= target {
            break;
        }
        c = c.lerp(toward, 0.08);
    }
    c
}

struct Base {
    canvas: u32,
    canvas_bottom: u32,
    sidebar_top: u32,
    sidebar_bottom: u32,
    sidebar_ink: u32,
    sidebar_muted: u32,
    command: u32,
    command_border: u32,
    field: u32,
    card: u32,
    card_border: u32,
    ink: u32,
    muted: u32,
    accent: u32,
    selected: u32,
    radius_card: f32,
    radius_row: f32,
    radius_pill: f32,
    border_width: f32,
    shape: ShapeKind,
    fill: FillKind,
    shadow_kind: ShadowKind,
    material: MaterialKind,
    typography: TypeKind,
    layout: LayoutKind,
    uppercase_labels: bool,
    motion_ms: u32,
    translucent: bool,
}

fn base(id: ThemeId, kind: ThemeKind) -> Base {
    let dark = kind != ThemeKind::Light;
    match (id, dark) {
        // A Dark Sleek — regular neutral black (Roshan
        // 2026-12-26: black enough, no black-teal tint).
        // White/gray ink, accent only selection/focus.
        (ThemeId::Sleek, true) => Base {
            canvas: 0x101010,
            canvas_bottom: 0x0c0c0c,
            sidebar_top: 0x161616,
            sidebar_bottom: 0x121212,
            sidebar_ink: 0xf5f5f5,
            sidebar_muted: 0xa3a3a3,
            command: 0x1a1a1a,
            command_border: 0x2e2e2e,
            field: 0x1f1f1f,
            card: 0x171717,
            card_border: 0x2b2b2b,
            ink: 0xf5f5f5,
            muted: 0xa3a3a3,
            accent: 0xe5e5e5,
            selected: 0x2a2a2a,
            radius_card: 10.0,
            radius_row: 6.0,
            radius_pill: 8.0,
            border_width: 1.0,
            shape: ShapeKind::Rounded,
            fill: FillKind::Flat,
            shadow_kind: ShadowKind::Soft {
                blur: 12.0,
                alpha: 64,
            },
            material: MaterialKind::Flat,
            typography: TypeKind::Sans,
            layout: LayoutKind::Classic,
            uppercase_labels: false,
            motion_ms: 120,
            translucent: kind == ThemeKind::Glass,
        },
        (ThemeId::Sleek, false) => Base {
            canvas: 0xf5f5f5,
            canvas_bottom: 0xebebeb,
            sidebar_top: 0x171717,
            sidebar_bottom: 0x111111,
            sidebar_ink: 0xf5f5f5,
            sidebar_muted: 0xb5b5b5,
            command: 0xffffff,
            command_border: 0xd9d9d9,
            field: 0xf0f0f0,
            card: 0xffffff,
            card_border: 0xdedede,
            ink: 0x171717,
            muted: 0x5c5c5c,
            accent: 0x404040,
            selected: 0xe6e6e6,
            radius_card: 10.0,
            radius_row: 6.0,
            radius_pill: 8.0,
            border_width: 1.0,
            shape: ShapeKind::Rounded,
            fill: FillKind::Flat,
            shadow_kind: ShadowKind::Soft {
                blur: 12.0,
                alpha: 28,
            },
            material: MaterialKind::Flat,
            typography: TypeKind::Sans,
            layout: LayoutKind::Classic,
            uppercase_labels: false,
            motion_ms: 120,
            translucent: false,
        },
        // B Soft — default Light, neutral professional
        // surfaces (Roshan 2026-12-26: no pastel/cute).
        // One restrained accent, sparing use only.
        (ThemeId::Soft, false) => Base {
            canvas: 0xf6f6f6,
            canvas_bottom: 0xececec,
            sidebar_top: 0xf0f0f0,
            sidebar_bottom: 0xe9e9e9,
            sidebar_ink: 0x1a1a1a,
            sidebar_muted: 0x5c5c5c,
            command: 0xffffff,
            command_border: 0xdcdcdc,
            field: 0xf2f2f2,
            card: 0xffffff,
            card_border: 0xe2e2e2,
            ink: 0x1a1a1a,
            muted: 0x5c5c5c,
            accent: 0xc2410c,
            selected: 0xe8e8e8,
            radius_card: 10.0,
            radius_row: 6.0,
            radius_pill: 8.0,
            border_width: 1.0,
            shape: ShapeKind::Rounded,
            fill: FillKind::Flat,
            shadow_kind: ShadowKind::Soft {
                blur: 12.0,
                alpha: 24,
            },
            material: MaterialKind::Flat,
            typography: TypeKind::Sans,
            layout: LayoutKind::Classic,
            uppercase_labels: false,
            motion_ms: 140,
            translucent: false,
        },
        (ThemeId::Soft, true) => Base {
            canvas: 0x111111,
            canvas_bottom: 0x0d0d0d,
            sidebar_top: 0x171717,
            sidebar_bottom: 0x131313,
            sidebar_ink: 0xf5f5f5,
            sidebar_muted: 0xa8a8a8,
            command: 0x1b1b1b,
            command_border: 0x2f2f2f,
            field: 0x202020,
            card: 0x181818,
            card_border: 0x2c2c2c,
            ink: 0xf5f5f5,
            muted: 0xa8a8a8,
            accent: 0xe8e8e8,
            selected: 0x2b2b2b,
            radius_card: 10.0,
            radius_row: 6.0,
            radius_pill: 8.0,
            border_width: 1.0,
            shape: ShapeKind::Rounded,
            fill: FillKind::Flat,
            shadow_kind: ShadowKind::Soft {
                blur: 12.0,
                alpha: 56,
            },
            material: MaterialKind::Flat,
            typography: TypeKind::Sans,
            layout: LayoutKind::Classic,
            uppercase_labels: false,
            motion_ms: 140,
            translucent: kind == ThemeKind::Glass,
        },
        // C Compact Pro — dense, square-ish, mono details.
        (ThemeId::Compact, false) => Base {
            canvas: 0xf2f3f5,
            canvas_bottom: 0xe8eaed,
            sidebar_top: 0xe9ebee,
            sidebar_bottom: 0xdfe2e6,
            sidebar_ink: 0x1c2128,
            sidebar_muted: 0x59636e,
            command: 0xffffff,
            command_border: 0xd3d8de,
            field: 0xf2f3f5,
            card: 0xffffff,
            card_border: 0xd8dde2,
            ink: 0x1c2128,
            muted: 0x59636e,
            accent: 0x0f766e,
            selected: 0xd7f0ec,
            radius_card: 6.0,
            radius_row: 4.0,
            radius_pill: 6.0,
            border_width: 1.0,
            shape: ShapeKind::Square,
            fill: FillKind::Flat,
            shadow_kind: ShadowKind::None,
            material: MaterialKind::Flat,
            typography: TypeKind::MonoDetails,
            layout: LayoutKind::CompactPro,
            uppercase_labels: false,
            motion_ms: 60,
            translucent: false,
        },
        (ThemeId::Compact, true) => Base {
            canvas: 0x16191d,
            canvas_bottom: 0x121418,
            sidebar_top: 0x1d2126,
            sidebar_bottom: 0x171a1f,
            sidebar_ink: 0xeef2f5,
            sidebar_muted: 0xa3adb7,
            command: 0x20252c,
            command_border: 0x303741,
            field: 0x262c34,
            card: 0x1c2026,
            card_border: 0x2d343e,
            ink: 0xeef2f5,
            muted: 0xa3adb7,
            accent: 0x2dd4bf,
            selected: 0x123f3a,
            radius_card: 6.0,
            radius_row: 4.0,
            radius_pill: 6.0,
            border_width: 1.0,
            shape: ShapeKind::Square,
            fill: FillKind::Flat,
            shadow_kind: ShadowKind::None,
            material: MaterialKind::Flat,
            typography: TypeKind::MonoDetails,
            layout: LayoutKind::CompactPro,
            uppercase_labels: false,
            motion_ms: 60,
            translucent: kind == ThemeKind::Glass,
        },
        // D Frosted Glass — neutral graphite frosted panels,
        // no blue tint, white/gray ink.
        (ThemeId::Glass, _) => Base {
            canvas: 0x1c1c1e,
            canvas_bottom: 0x111112,
            sidebar_top: 0x262628,
            sidebar_bottom: 0x1a1a1c,
            sidebar_ink: 0xf5f5f7,
            sidebar_muted: 0xc7c7cc,
            command: 0x2c2c2e,
            command_border: 0x48484a,
            field: 0x333335,
            card: 0x242426,
            card_border: 0x3a3a3c,
            ink: 0xf5f5f7,
            muted: 0xc7c7cc,
            accent: 0xe5e5e5,
            selected: 0x38383a,
            radius_card: 12.0,
            radius_row: 8.0,
            radius_pill: 10.0,
            border_width: 1.0,
            shape: ShapeKind::Rounded,
            fill: FillKind::Flat,
            shadow_kind: ShadowKind::Soft {
                blur: 18.0,
                alpha: 64,
            },
            material: MaterialKind::Frosted,
            typography: TypeKind::Sans,
            layout: LayoutKind::Classic,
            uppercase_labels: false,
            motion_ms: 160,
            translucent: true,
        },
        // E Editorial — warm paper, serif display, ink rules.
        (ThemeId::Editorial, false) => Base {
            canvas: 0xf7f1e5,
            canvas_bottom: 0xf1e8d8,
            sidebar_top: 0xf7f1e5,
            sidebar_bottom: 0xefe4d0,
            sidebar_ink: 0x241d16,
            sidebar_muted: 0x6f6152,
            command: 0xfbf7ee,
            command_border: 0xd8cbb4,
            field: 0xf7f1e5,
            card: 0xfbf7ee,
            card_border: 0xdccfb8,
            ink: 0x241d16,
            muted: 0x6f6152,
            accent: 0xc2410c,
            selected: 0xf3e2c8,
            radius_card: 2.0,
            radius_row: 2.0,
            radius_pill: 4.0,
            border_width: 1.0,
            shape: ShapeKind::Square,
            fill: FillKind::Paper,
            shadow_kind: ShadowKind::None,
            material: MaterialKind::Flat,
            typography: TypeKind::SerifDisplay,
            layout: LayoutKind::Classic,
            uppercase_labels: true,
            motion_ms: 80,
            translucent: false,
        },
        (ThemeId::Editorial, true) => Base {
            canvas: 0x1e1a15,
            canvas_bottom: 0x171410,
            sidebar_top: 0x262019,
            sidebar_bottom: 0x1e1913,
            sidebar_ink: 0xf5ecdd,
            sidebar_muted: 0xc4b49c,
            command: 0x2a231b,
            command_border: 0x453a2c,
            field: 0x332a20,
            card: 0x27201a,
            card_border: 0x413627,
            ink: 0xf5ecdd,
            muted: 0xc4b49c,
            accent: 0xfb923c,
            selected: 0x45301c,
            radius_card: 2.0,
            radius_row: 2.0,
            radius_pill: 4.0,
            border_width: 1.0,
            shape: ShapeKind::Square,
            fill: FillKind::Paper,
            shadow_kind: ShadowKind::None,
            material: MaterialKind::Flat,
            typography: TypeKind::SerifDisplay,
            layout: LayoutKind::Classic,
            uppercase_labels: true,
            motion_ms: 80,
            translucent: kind == ThemeKind::Glass,
        },
        // F Swiss Grid — white, black, one red, square.
        (ThemeId::Swiss, false) => Base {
            canvas: 0xffffff,
            canvas_bottom: 0xffffff,
            sidebar_top: 0xffffff,
            sidebar_bottom: 0xf5f5f5,
            sidebar_ink: 0x111111,
            sidebar_muted: 0x555555,
            command: 0xffffff,
            command_border: 0x111111,
            field: 0xffffff,
            card: 0xffffff,
            card_border: 0xcccccc,
            ink: 0x111111,
            muted: 0x555555,
            accent: 0xd92323,
            selected: 0xf2f2f2,
            radius_card: 0.0,
            radius_row: 0.0,
            radius_pill: 0.0,
            border_width: 1.0,
            shape: ShapeKind::Square,
            fill: FillKind::Flat,
            shadow_kind: ShadowKind::None,
            material: MaterialKind::Flat,
            typography: TypeKind::BoldGrotesque,
            layout: LayoutKind::Classic,
            uppercase_labels: true,
            motion_ms: 0,
            translucent: false,
        },
        (ThemeId::Swiss, true) => Base {
            canvas: 0x0d0d0d,
            canvas_bottom: 0x0d0d0d,
            sidebar_top: 0x141414,
            sidebar_bottom: 0x101010,
            sidebar_ink: 0xffffff,
            sidebar_muted: 0xbbbbbb,
            command: 0x161616,
            command_border: 0xffffff,
            field: 0x1c1c1c,
            card: 0x141414,
            card_border: 0x444444,
            ink: 0xffffff,
            muted: 0xbbbbbb,
            accent: 0xff4444,
            selected: 0x2a2a2a,
            radius_card: 0.0,
            radius_row: 0.0,
            radius_pill: 0.0,
            border_width: 1.0,
            shape: ShapeKind::Square,
            fill: FillKind::Flat,
            shadow_kind: ShadowKind::None,
            material: MaterialKind::Flat,
            typography: TypeKind::BoldGrotesque,
            layout: LayoutKind::Classic,
            uppercase_labels: true,
            motion_ms: 0,
            translucent: kind == ThemeKind::Glass,
        },
        // G Coastal Organic — sand/seafoam, wavy sidebar edge.
        (ThemeId::Coastal, false) => Base {
            canvas: 0xfdf6ec,
            canvas_bottom: 0xf6ead6,
            sidebar_top: 0xbfe3d8,
            sidebar_bottom: 0x8fc9b8,
            sidebar_ink: 0x173b33,
            sidebar_muted: 0x1e4d40,
            command: 0xffffff,
            command_border: 0xe4d5bd,
            field: 0xfdf6ec,
            card: 0xffffff,
            card_border: 0xe9dbc4,
            ink: 0x27332e,
            muted: 0x64756c,
            accent: 0xea580c,
            selected: 0xd9efe6,
            radius_card: 20.0,
            radius_row: 14.0,
            radius_pill: 20.0,
            border_width: 1.0,
            shape: ShapeKind::Wave {
                amplitude: 10.0,
                wavelength: 90.0,
            },
            fill: FillKind::Gradient,
            shadow_kind: ShadowKind::Soft {
                blur: 22.0,
                alpha: 34,
            },
            material: MaterialKind::Flat,
            typography: TypeKind::Sans,
            layout: LayoutKind::Classic,
            uppercase_labels: false,
            motion_ms: 240,
            translucent: false,
        },
        (ThemeId::Coastal, true) => Base {
            canvas: 0x10201d,
            canvas_bottom: 0x0b1715,
            sidebar_top: 0x173b33,
            sidebar_bottom: 0x102a25,
            sidebar_ink: 0xe6f5ef,
            sidebar_muted: 0xa9cdc2,
            command: 0x1a2f2a,
            command_border: 0x2b4a42,
            field: 0x213a34,
            card: 0x182b27,
            card_border: 0x29463e,
            ink: 0xe6f5ef,
            muted: 0xa9cdc2,
            accent: 0xfb923c,
            selected: 0x1f4a3f,
            radius_card: 20.0,
            radius_row: 14.0,
            radius_pill: 20.0,
            border_width: 1.0,
            shape: ShapeKind::Wave {
                amplitude: 10.0,
                wavelength: 90.0,
            },
            fill: FillKind::Gradient,
            shadow_kind: ShadowKind::Soft {
                blur: 22.0,
                alpha: 64,
            },
            material: MaterialKind::Flat,
            typography: TypeKind::Sans,
            layout: LayoutKind::Classic,
            uppercase_labels: false,
            motion_ms: 240,
            translucent: kind == ThemeKind::Glass,
        },
        // H Neo-Brutalist — cream, thick borders, hard shadows.
        (ThemeId::Brutalist, false) => Base {
            canvas: 0xfff6e5,
            canvas_bottom: 0xffeec9,
            sidebar_top: 0xffd23f,
            sidebar_bottom: 0xffc61a,
            sidebar_ink: 0x111111,
            sidebar_muted: 0x333333,
            command: 0xffffff,
            command_border: 0x111111,
            field: 0xffffff,
            card: 0xffffff,
            card_border: 0x111111,
            ink: 0x111111,
            muted: 0x444444,
            accent: 0xff5d3b,
            selected: 0x7fe7dc,
            radius_card: 0.0,
            radius_row: 0.0,
            radius_pill: 0.0,
            border_width: 3.0,
            shape: ShapeKind::Square,
            fill: FillKind::Flat,
            shadow_kind: ShadowKind::Hard { dx: 5.0, dy: 5.0 },
            material: MaterialKind::Flat,
            typography: TypeKind::BoldGrotesque,
            layout: LayoutKind::Classic,
            uppercase_labels: true,
            motion_ms: 60,
            translucent: false,
        },
        (ThemeId::Brutalist, true) => Base {
            canvas: 0x171717,
            canvas_bottom: 0x111111,
            sidebar_top: 0xffd23f,
            sidebar_bottom: 0xf5b800,
            sidebar_ink: 0x111111,
            sidebar_muted: 0x2b2b2b,
            command: 0x222222,
            command_border: 0xffffff,
            field: 0x2b2b2b,
            card: 0x202020,
            card_border: 0xffffff,
            ink: 0xffffff,
            muted: 0xcccccc,
            accent: 0xff7a59,
            selected: 0x14524d,
            radius_card: 0.0,
            radius_row: 0.0,
            radius_pill: 0.0,
            border_width: 3.0,
            shape: ShapeKind::Square,
            fill: FillKind::Flat,
            shadow_kind: ShadowKind::Hard { dx: 5.0, dy: 5.0 },
            material: MaterialKind::Flat,
            typography: TypeKind::BoldGrotesque,
            layout: LayoutKind::Classic,
            uppercase_labels: true,
            motion_ms: 60,
            translucent: kind == ThemeKind::Glass,
        },
        // I Command Center — rail, command bar, inspector.
        (ThemeId::Command, true) => Base {
            canvas: 0x0e1a2b,
            canvas_bottom: 0x0a1421,
            sidebar_top: 0x12263f,
            sidebar_bottom: 0x0d1c30,
            sidebar_ink: 0xeaf2fb,
            sidebar_muted: 0xa9c0d9,
            command: 0x17304f,
            command_border: 0x2a4a73,
            field: 0x1e3a5c,
            card: 0x14273f,
            card_border: 0x27476b,
            ink: 0xeaf2fb,
            muted: 0xa9c0d9,
            accent: 0x2dd4bf,
            selected: 0x16423e,
            radius_card: 14.0,
            radius_row: 10.0,
            radius_pill: 16.0,
            border_width: 1.0,
            shape: ShapeKind::Rounded,
            fill: FillKind::Flat,
            shadow_kind: ShadowKind::Soft {
                blur: 18.0,
                alpha: 64,
            },
            material: MaterialKind::Tinted,
            typography: TypeKind::MonoDetails,
            layout: LayoutKind::Command,
            uppercase_labels: true,
            motion_ms: 160,
            translucent: kind == ThemeKind::Glass,
        },
        (ThemeId::Command, false) => Base {
            canvas: 0xf2f6fb,
            canvas_bottom: 0xe6eef7,
            sidebar_top: 0x12263f,
            sidebar_bottom: 0x0d1c30,
            sidebar_ink: 0xeaf2fb,
            sidebar_muted: 0xa9c0d9,
            command: 0xffffff,
            command_border: 0xd2deeb,
            field: 0xf2f6fb,
            card: 0xffffff,
            card_border: 0xd8e2ee,
            ink: 0x14273f,
            muted: 0x5a7089,
            accent: 0x0f766e,
            selected: 0xd7f0ec,
            radius_card: 14.0,
            radius_row: 10.0,
            radius_pill: 16.0,
            border_width: 1.0,
            shape: ShapeKind::Rounded,
            fill: FillKind::Flat,
            shadow_kind: ShadowKind::Soft {
                blur: 18.0,
                alpha: 36,
            },
            material: MaterialKind::Flat,
            typography: TypeKind::MonoDetails,
            layout: LayoutKind::Command,
            uppercase_labels: true,
            motion_ms: 160,
            translucent: false,
        },
        (ThemeId::Auto, _) => unreachable!("concrete() first"),
    }
}

/// Resolve a theme. `user_accent` re-derives the active pill
/// (contrast-checked); pass the theme accent by using
/// [`resolve_default_accent`]. High contrast wins verbatim:
/// palette/material forced flat opaque AAA, shapes may remain.
pub fn resolve(
    id: ThemeId,
    kind: ThemeKind,
    density: ThemeDensity,
    user_accent: Option<Color>,
    high_contrast: bool,
    reduce_motion: bool,
) -> ResolvedTheme {
    let concrete = id.concrete(kind);
    let b = base(concrete, kind);
    let accent = user_accent.unwrap_or_else(|| hex(b.accent));
    let alpha = if b.translucent && !high_contrast {
        205
    } else {
        255
    };
    let t = |c: u32| hex(c).with_alpha(alpha);
    let mut r = ResolvedTheme {
        id: concrete,
        kind,
        density,
        high_contrast,
        canvas: hex(b.canvas),
        canvas_bottom: hex(b.canvas_bottom),
        sidebar_top: t(b.sidebar_top),
        sidebar_bottom: t(b.sidebar_bottom),
        sidebar_ink: hex(b.sidebar_ink),
        sidebar_muted: hex(b.sidebar_muted),
        sidebar_hover: hex(b.sidebar_ink).with_alpha(28),
        command: t(b.command),
        command_border: hex(b.command_border),
        field: hex(b.field),
        card: t(b.card),
        card_border: hex(b.card_border),
        ink: hex(b.ink),
        muted: hex(b.muted),
        accent,
        accent_text: ensure_contrast(accent, hex(b.card), 4.5),
        active: aa_pill(accent),
        active_ink: Color::WHITE,
        selected: hex(b.selected),
        selected_edge: ensure_contrast(accent, hex(b.card), 3.0),
        focus: ensure_contrast(accent, hex(b.canvas), 3.0),
        shadow: Color::BLACK.with_alpha(70),
        radius_card: b.radius_card,
        radius_row: b.radius_row,
        radius_pill: b.radius_pill,
        border_width: b.border_width,
        row_height: match density {
            ThemeDensity::Comfortable => 36.0,
            ThemeDensity::Compact => 28.0,
        },
        shape: b.shape,
        fill: b.fill,
        shadow_kind: b.shadow_kind,
        material: if kind == ThemeKind::Glass && b.material == MaterialKind::Flat {
            MaterialKind::Tinted
        } else {
            b.material
        },
        typography: b.typography,
        layout: b.layout,
        uppercase_labels: b.uppercase_labels,
        motion_ms: if reduce_motion { 0 } else { b.motion_ms },
    };
    if concrete == ThemeId::Compact {
        r.density = ThemeDensity::Compact;
        r.row_height = 28.0;
    }
    if high_contrast {
        // AAA verbatim over any theme; defining shape/layout stay.
        let dark = kind != ThemeKind::Light;
        let (bg, ink, accent_hc) = if dark {
            (Color::BLACK, Color::WHITE, hex(0xffff00))
        } else {
            (Color::WHITE, Color::BLACK, hex(0x0000cc))
        };
        r.canvas = bg;
        r.canvas_bottom = bg;
        r.sidebar_top = bg;
        r.sidebar_bottom = bg;
        r.sidebar_ink = ink;
        r.sidebar_muted = ink;
        r.sidebar_hover = ink.with_alpha(48);
        r.command = bg;
        r.command_border = ink;
        r.field = bg;
        r.card = bg;
        r.card_border = ink;
        r.ink = ink;
        r.muted = ink;
        r.accent = accent_hc;
        r.active = accent_hc;
        r.active_ink = if dark { Color::BLACK } else { Color::WHITE };
        r.selected = ink.with_alpha(24).blend_over(bg);
        r.accent_text = accent_hc;
        r.selected_edge = accent_hc;
        r.focus = accent_hc;
        r.border_width = r.border_width.max(2.0);
        r.material = MaterialKind::Flat;
        r.fill = FillKind::Flat;
        r.shadow_kind = ShadowKind::None;
        r.motion_ms = 0;
    }
    r
}

pub fn resolve_default_accent(
    id: ThemeId,
    kind: ThemeKind,
    density: ThemeDensity,
    high_contrast: bool,
) -> ResolvedTheme {
    resolve(id, kind, density, None, high_contrast, false)
}

/// Wave edge points for a vertical edge (G sidebar): x offsets
/// along y in `0..=height`, sine wave capped by amplitude.
/// Pure function; painters turn points into a polygon.
pub fn wave_edge_points(
    height: f32,
    amplitude: f32,
    wavelength: f32,
    steps: usize,
) -> Vec<(f32, f32)> {
    let steps = steps.clamp(2, 256);
    let amp = amplitude.clamp(0.0, 24.0);
    let wl = wavelength.max(16.0);
    (0..=steps)
        .map(|i| {
            let y = height * i as f32 / steps as f32;
            let x = amp * (y / wl * std::f32::consts::TAU).sin();
            (x, y)
        })
        .collect()
}

/// Environment selection for live switching / screenshots:
/// `CRABBY_THEME_ID`, `CRABBY_DENSITY`. Invalid values fall back
/// to Auto/Comfortable (never panic, never partial apply).
pub fn from_env() -> (ThemeId, ThemeDensity) {
    let id = std::env::var("CRABBY_THEME_ID")
        .ok()
        .and_then(|v| ThemeId::from_id(&v))
        .unwrap_or(ThemeId::Auto);
    let density = std::env::var("CRABBY_DENSITY")
        .ok()
        .and_then(|v| ThemeDensity::from_id(&v))
        .unwrap_or(ThemeDensity::Comfortable);
    (id, density)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auto_maps_b_light_a_dark_d_glass() {
        assert_eq!(ThemeId::Auto.concrete(ThemeKind::Light), ThemeId::Soft);
        assert_eq!(ThemeId::Auto.concrete(ThemeKind::Dark), ThemeId::Sleek);
        assert_eq!(ThemeId::Auto.concrete(ThemeKind::Glass), ThemeId::Glass);
    }

    #[test]
    fn all_builtins_resolve_all_modes_densities_aa() {
        for id in ThemeId::BUILTINS {
            for kind in [ThemeKind::Light, ThemeKind::Dark, ThemeKind::Glass] {
                for density in [ThemeDensity::Comfortable, ThemeDensity::Compact] {
                    let r = resolve_default_accent(id, kind, density, false);
                    assert_eq!(r.id, id);
                    // Ink on canvas/card and sidebar ink must be AA
                    // (blend translucent surfaces over canvas first).
                    assert!(
                        r.ink.contrast_ratio(r.canvas) >= 4.5,
                        "{id:?} {kind:?} ink/canvas {:.2}",
                        r.ink.contrast_ratio(r.canvas)
                    );
                    assert!(
                        r.sidebar_ink
                            .contrast_ratio(r.sidebar_top.blend_over(r.canvas))
                            >= 4.5,
                        "{id:?} {kind:?} sidebar ink"
                    );
                    assert!(
                        r.active_ink.contrast_ratio(r.active) >= 4.5,
                        "{id:?} {kind:?} active pill"
                    );
                    assert!(r.row_height >= 28.0);
                    // Remy review: muted/sidebar_muted on both
                    // gradient ends, ink on card/selected,
                    // focus/selected-edge non-text contrast.
                    for bg in [r.canvas, r.card.blend_over(r.canvas)] {
                        assert!(
                            r.muted.contrast_ratio(bg) >= 4.5,
                            "{id:?} {kind:?} muted {:.2}",
                            r.muted.contrast_ratio(bg)
                        );
                        assert!(r.ink.contrast_ratio(bg) >= 4.5, "{id:?} {kind:?} ink");
                    }
                    for bg in [
                        r.sidebar_top.blend_over(r.canvas),
                        r.sidebar_bottom.blend_over(r.canvas),
                    ] {
                        assert!(
                            r.sidebar_muted.contrast_ratio(bg) >= 4.5,
                            "{id:?} {kind:?} sidebar_muted {:.2}",
                            r.sidebar_muted.contrast_ratio(bg)
                        );
                        assert!(r.sidebar_ink.contrast_ratio(bg) >= 4.5);
                    }
                    assert!(
                        r.ink.contrast_ratio(r.selected) >= 4.5,
                        "{id:?} {kind:?} ink/selected {:.2}",
                        r.ink.contrast_ratio(r.selected)
                    );
                    assert!(
                        r.focus.contrast_ratio(r.canvas) >= 3.0,
                        "{id:?} {kind:?} focus {:.2}",
                        r.focus.contrast_ratio(r.canvas)
                    );
                    assert!(
                        r.selected_edge.contrast_ratio(r.card.blend_over(r.canvas)) >= 3.0,
                        "{id:?} {kind:?} selected_edge"
                    );
                    assert!(
                        r.accent_text.contrast_ratio(r.card.blend_over(r.canvas)) >= 4.5,
                        "{id:?} {kind:?} accent_text {:.2}",
                        r.accent_text.contrast_ratio(r.card.blend_over(r.canvas))
                    );
                }
            }
        }
    }

    #[test]
    fn defining_primitives_survive_modes() {
        for kind in [ThemeKind::Light, ThemeKind::Dark, ThemeKind::Glass] {
            let g =
                resolve_default_accent(ThemeId::Coastal, kind, ThemeDensity::Comfortable, false);
            assert!(
                matches!(g.shape, ShapeKind::Wave { .. }),
                "G waves {kind:?}"
            );
            let h =
                resolve_default_accent(ThemeId::Brutalist, kind, ThemeDensity::Comfortable, false);
            assert!(matches!(h.shadow_kind, ShadowKind::Hard { .. }));
            assert!(h.border_width >= 3.0 && h.radius_card == 0.0);
            let f = resolve_default_accent(ThemeId::Swiss, kind, ThemeDensity::Comfortable, false);
            assert_eq!(f.radius_card, 0.0);
            let e =
                resolve_default_accent(ThemeId::Editorial, kind, ThemeDensity::Comfortable, false);
            assert_eq!(e.typography, TypeKind::SerifDisplay);
            let i =
                resolve_default_accent(ThemeId::Command, kind, ThemeDensity::Comfortable, false);
            assert_eq!(i.layout, LayoutKind::Command);
            let d = resolve_default_accent(ThemeId::Glass, kind, ThemeDensity::Comfortable, false);
            assert_eq!(d.material, MaterialKind::Frosted);
            let c =
                resolve_default_accent(ThemeId::Compact, kind, ThemeDensity::Comfortable, false);
            assert_eq!(c.density, ThemeDensity::Compact);
        }
    }

    #[test]
    fn high_contrast_wins_over_every_theme() {
        for id in ThemeId::BUILTINS {
            let r = resolve_default_accent(id, ThemeKind::Dark, ThemeDensity::Comfortable, true);
            assert_eq!(r.canvas, Color::BLACK);
            assert_eq!(r.ink, Color::WHITE);
            assert_eq!(r.material, MaterialKind::Flat);
            assert_eq!(r.motion_ms, 0);
            assert!(r.ink.contrast_ratio(r.canvas) >= 7.0);
        }
        // Shape may remain under HC (waves still waves).
        let g = resolve_default_accent(
            ThemeId::Coastal,
            ThemeKind::Light,
            ThemeDensity::Comfortable,
            true,
        );
        assert!(matches!(g.shape, ShapeKind::Wave { .. }));
    }

    #[test]
    fn wave_points_bounded_and_ids_parse() {
        let pts = wave_edge_points(900.0, 10.0, 90.0, 64);
        assert_eq!(pts.len(), 65);
        assert!(pts.iter().all(|(x, _)| x.abs() <= 10.01));
        assert_eq!(ThemeId::from_id("g"), Some(ThemeId::Coastal));
        assert_eq!(
            ThemeId::from_id("crabby.brutalist"),
            Some(ThemeId::Brutalist)
        );
        assert_eq!(ThemeId::from_id("nope"), None);
        assert_eq!(ThemeId::Auto.next(), ThemeId::Sleek);
    }

    #[test]
    fn user_accent_pill_aa_for_pale_colors() {
        for accent in [Color::WHITE, hex(0xffff00), hex(0xf5f5f5)] {
            let r = resolve(
                ThemeId::Soft,
                ThemeKind::Light,
                ThemeDensity::Comfortable,
                Some(accent),
                false,
                false,
            );
            assert!(r.active_ink.contrast_ratio(r.active) >= 4.5);
            assert!(
                r.focus.contrast_ratio(r.canvas) >= 3.0,
                "pale focus visible"
            );
            assert!(r.selected_edge.contrast_ratio(r.card) >= 3.0);
            assert!(r.accent_text.contrast_ratio(r.card) >= 4.5);
        }
        // Per-theme accent identity when no user accent:
        // Sleek neutral, Swiss red, Soft coral — not one orange.
        let sleek = resolve_default_accent(
            ThemeId::Sleek,
            ThemeKind::Dark,
            ThemeDensity::Comfortable,
            false,
        );
        let swiss = resolve_default_accent(
            ThemeId::Swiss,
            ThemeKind::Light,
            ThemeDensity::Comfortable,
            false,
        );
        assert_ne!(sleek.accent, swiss.accent);
        assert_eq!(sleek.accent.r, sleek.accent.g, "sleek neutral");
        assert_eq!(sleek.accent.g, sleek.accent.b, "sleek neutral");
        assert!(swiss.accent.r > swiss.accent.g, "swiss red");
    }
}
