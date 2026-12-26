//! Shared UI for Crabby suite apps, extracted from the per-crate
//! copies of `chrome.rs` / `png.rs` that Calculator, Clock,
//! Clipboard and Paint carried byte-identically (plus the PNG-only
//! copies in Notes, Calendar and Browser).
//!
//! * [`chrome`] — glyph-cached text, the navy / crab-orange / paper
//!   palette in Light, Dark and Glass, drawn crab mark, title bar
//!   with theme switcher, status bar, buttons, tabs, chips/status
//!   pills, search bar, modal dialog panel and the click-hit
//!   registry.
//! * [`icons`] — per-app vector glyphs, category tints, tile
//!   drawing and standalone SVG generation for every suite app.
//! * [`png`] — zero-dependency PNG encoder (per-row filters +
//!   fixed-Huffman DEFLATE) for screenshot QA and image export.
//!
//! Glass rule (suite-wide): only chrome is translucent. Content
//! surfaces that carry reading material (paper, canvas, display,
//! dialog) stay opaque in every theme.
//!
//! Migration guide for the remaining suite crates:
//! `docs/SUITE_UI_MIGRATION.md` in the repository root.
//! Pure Rust, no external dependencies, no emojis (icons are drawn
//! vector shapes).

pub mod a11y;
pub mod chrome;
pub mod density;
pub mod icons;
pub mod os;
pub mod palette;
pub mod png;

pub use chrome::{
    button, button_ex, button_surface, button_width, card, card_selected, chip, draw_background,
    draw_dialog, draw_scrollbar, draw_statusbar, draw_titlebar, field_surface, heading, list_row,
    palette, panel, panel_gradient, radius, search_bar, status_h, status_pill, tab_strip,
    theme_for, theme_from_str, theme_name, title_h, type_scale, Btn, BtnState, HitMeta, Hits, Pal,
    PillTone, Text, CRAB, NAVY, STATUS_H, TITLE_H,
};
pub use density::load_shared as load_density_settings;
pub use density::{
    current as current_density, load_and_publish as load_and_publish_density,
    metrics as density_metrics, set_current as set_density, Metrics, UiDensity,
};
pub use icons::{draw_app_tile_icon, draw_glyph, svg_icon, IconGlyph, SuiteIcon, SUITE_ICONS};
pub use os::{default_tokens, tokens, OsTokens};
pub use palette::{
    accent_from_config, accent_from_config_str, app_pal, app_pal_with_accent, app_palette,
    app_palette_with_accent, load_shared_accent, AccentChoice, AppPalette,
};
pub use png::{encode_png_argb, encode_png_rgba};
pub use ui::{Density, DensityMetrics, UiScaleSettings};

pub use a11y::{settings_from_shared_config, A11yKey, A11yKeyOutcome, SuiteA11y};
