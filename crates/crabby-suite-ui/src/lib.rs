//! Shared UI for Crabby suite apps, extracted from the per-crate
//! copies of `chrome.rs` / `png.rs` that Calculator, Clock,
//! Clipboard and Paint carried byte-identically (plus the PNG-only
//! copies in Notes, Calendar and Browser).
//!
//! * [`chrome`] — glyph-cached text, the neutral OS palette
//!   (`Pal`, crab-orange accent) in Light, Dark and Glass, drawn
//!   crab mark, title bar
//!   with theme switcher, status bar, buttons, tabs, chips/status
//!   pills, search bar, modal dialog panel and the click-hit
//!   registry.
//! * [`icons`] — per-app vector glyphs, category tints, tile
//!   drawing and standalone SVG generation for every suite app.
//! * [`png`] — zero-dependency PNG encoder (per-row filters +
//!   fixed-Huffman DEFLATE) for screenshot QA and image export.
//! * [`hover`] — shared hover-fade state ([`HoverFades`] over
//!   `ui::HoverMap`, reduced-motion snap) and [`hover_fill`]
//!   alpha scaling; the single owner replacing the per-app
//!   `hover_fade` / `hover_fill` copies.
//! * [`tokens`] — shared token-plus-offset helpers
//!   ([`space_token`] / [`icon_token`] / [`sidebar_token`] /
//!   [`control_token`] density-scaled, [`type_token`] nominal,
//!   [`elevation`] shadow scale,
//!   [`shadow_alpha`] elevation
//!   opacity scale, [`scrim_alpha`] / [`wash_alpha`] overlay
//!   opacity scales, [`stroke`] stroke-width scale,
//!   [`content`] content max-width scale, [`breakpoint`]
//!   layout-threshold scale, [`dialog`] dialog
//!   size scale, [`panel_size`] panel/card
//!   size scale, [`row_pitch`] row pitch scale,
//!   [`border_alpha`] / [`ink_alpha`] stroke and text
//!   opacity scales)
//!   replacing the per-app copies, mirroring
//!   [`radius_token`].
//!
//! Glass rule (suite-wide): only chrome is translucent. Content
//! surfaces that carry reading material (paper, canvas, display,
//! dialog) stay opaque in every theme.
//!
//! Design tokens (shared naming standard; Rust field/module
//! names are legacy spellings until the sequenced rename, token
//! names are canonical): `color.*` lives on [`AppPalette`]
//! (per-field docs in [`palette`]), [`Pal`] (mapping table on
//! the struct in [`chrome`]) and [`OsTokens`] (mapping in
//! [`os`]); `space.*` / `radius.*` are the density-scaled
//! [`space`] / [`radius`] accessors over [`density::Metrics`]
//! (the single owner; `os::RADIUS_*` are nominal 100% values;
//! [`radius_token`] maps a nominal corner radius onto the
//! scaled `radius.*` token preserving its band offset, and
//! [`space_token`] does the same for `space.*` lengths);
//! `type.*` is [`type_scale`] (`os::TYPE_*` alias it;
//! [`type_token`] names a nominal font size by its band
//! token plus offset, returning the nominal size because
//! text drawing applies the density text multiplier);
//! `icon.*` is the density-scaled `icon`/`icon_lg`/
//! `icon_tile` steps on [`Metrics`] ([`icon_token`] maps a
//! nominal icon size onto them preserving its band offset,
//! mirroring [`space_token`]);
//! `sidebar.width.*` is the density-scaled `sidebar_w` on
//! [`Metrics`] (232 nominal; [`sidebar_token`] maps a
//! nominal sidebar width onto it preserving its offset);
//! `control.height.*` is [`control_token`] (chip/control/
//! tab/row bands from [`density::Metrics`], nominal height
//! plus scaled offset, current look only);
//! `elevation.*` is the [`elevation`] shadow scale in
//! [`tokens`] (nominal offset/blur pairs; the painter applies
//! UI scale, colour/alpha stay per-surface);
//! `stroke.width.*` is the [`stroke`] scale in [`tokens`]
//! (nominal border/line/ring widths; the painter applies UI
//! scale, colour stays per-surface);
//! `layout.content.max-width.*` is the [`content`] scale in
//! [`tokens`] (nominal centred content-column caps; density
//! does not scale a readability measure);
//! `layout.breakpoint.*` is the [`breakpoint`] scale in
//! [`tokens`] (nominal logical-pixel collapse/compact
//! thresholds, not density-scaled);
//! `layout.dialog.size.*` is the [`dialog`] scale in
//! [`tokens`] (nominal centred dialog card sizes; density
//! does not scale them, the window-edge clamp adapts);
//! `layout.panel.size.*` is the [`panel_size`] scale in
//! [`tokens`] (nominal fixed panel/card dimensions and
//! clamp bounds, not density-scaled; dialog/sidebar/
//! control sizes keep their own scales);
//! `layout.row.pitch.*` is the [`row_pitch`] scale in
//! [`tokens`] (nominal repeated-row strides; table/list
//! rows resolve density-scaled via [`row_pitch_token`],
//! fixed nav/card rows use the nominal level);
//! `motion.*` is [`motion`] (frame pacing only; transition
//! durations live in `ui::animation`); `density.*` is
//! [`UiDensity`] / [`Metrics`] in [`density`]. All of
//! `space`/`radius`/`type_scale`/`motion`/`app_palette`/
//! `app_pal` are re-exported at the crate root; nominal
//! `os::RADIUS_*`/`os::TYPE_*` deliberately stay under [`os`]
//! so the scaled accessors are the obvious root surface.
//!
//! WARNING, opposite meanings: `Pal::accent_ink` /
//! `AppPalette::accent_ink` is `color.accent.ink` (accent as
//! text on resting surfaces); `OsTokens::accent_ink` is a
//! legacy alias of `OsTokens::on_accent`
//! (`color.accent.on-accent`, ink ON the accent fill). Map by
//! token name, never by field name across those types.
//!
//! Migration guide for the remaining suite crates:
//! `docs/SUITE_UI_MIGRATION.md` in the repository root.
//! Pure Rust, no external dependencies, no emojis (icons are drawn
//! vector shapes).

pub mod a11y;
pub mod chrome;
pub mod density;
pub mod hover;
pub mod icons;
pub mod os;
pub mod palette;
pub mod png;
pub mod tokens;

pub use chrome::{
    button, button_ex, button_surface, button_width, card, card_selected, chip, crab_mark,
    draw_background, draw_crab_mark, draw_dialog, draw_scrollbar, draw_statusbar, draw_titlebar,
    field_surface, heading, list_row, motion, palette, panel, panel_gradient, radius, search_bar,
    space, status_h, status_pill, tab_strip, theme_for, theme_from_str, theme_name, title_h,
    type_scale, Btn, BtnState, HitMeta, Hits, Pal, PillTone, Text, CRAB, NAVY, STATUS_H, TITLE_H,
};
pub use density::load_shared as load_density_settings;
pub use density::{
    current as current_density, load_and_publish as load_and_publish_density,
    metrics as density_metrics, radius_token, radius_token_with, set_current as set_density,
    Metrics, UiDensity,
};
pub use hover::{hover_fill, HoverFades, HoverSlot};
pub use icons::{draw_app_tile_icon, draw_glyph, svg_icon, IconGlyph, SuiteIcon, SUITE_ICONS};
pub use os::{default_tokens, tokens, OsTokens};
pub use palette::{
    accent_from_config, accent_from_config_str, app_pal, app_pal_with_accent, app_palette,
    app_palette_with_accent, ink_on, load_shared_accent, AccentChoice, AppPalette,
};
pub use png::{adler32, crc32, encode_png_argb, encode_png_rgba, png_chunk};
pub use tokens::{
    border_alpha, breakpoint, breakpoint_token, content, content_token, control_token,
    control_token_with, dialog, dialog_token, elevation, elevation_token, icon_token,
    icon_token_with, ink_alpha, panel_size, panel_token, row_pitch, row_pitch_token,
    row_pitch_token_with, scrim_alpha, shadow_alpha, sidebar_token, sidebar_token_with,
    space_token, space_token_with, stroke, stroke_token, type_token, type_token_with, wash_alpha,
    DialogSize, Elevation,
};
pub use ui::{Density, DensityMetrics, UiScaleSettings};

pub use a11y::{settings_from_shared_config, A11yKey, A11yKeyOutcome, SuiteA11y};

#[cfg(test)]
mod token_tests {
    //! Pin the canonical token mapping across the three colour
    //! types and the geometry scales, so a future rename or
    //! value tweak cannot silently split a canonical token
    //! from its legacy alias (or merge the two opposite
    //! `accent_ink` meanings).
    use super::*;
    use ui::ThemeKind;

    const KINDS: [ThemeKind; 3] = [ThemeKind::Light, ThemeKind::Dark, ThemeKind::Glass];

    #[test]
    fn root_reexports_reach_token_surface() {
        // Compile-time reachability of the root token surface
        // (values pinned by the tests below).
        let _ = (
            space::xs,
            radius::sm,
            motion::frame_pacer,
            radius_token,
            radius_token_with,
            space_token,
            space_token_with,
            control_token,
            control_token_with,
            type_token,
            type_token_with,
            elevation_token,
            icon_token,
            icon_token_with,
            sidebar_token,
            sidebar_token_with,
            elevation::CARD,
            stroke::HAIRLINE,
            stroke_token,
            content::STANDARD,
            content_token,
            breakpoint::SIDEBAR_W,
            breakpoint_token,
            dialog::STANDARD,
            dialog_token,
            panel_size::STATE_W,
            panel_token,
            row_pitch::NAV,
            row_pitch_token,
            row_pitch_token_with,
            shadow_alpha::CARD,
            scrim_alpha::MEDIUM,
            wash_alpha::TINT,
            border_alpha::STANDARD,
            ink_alpha::STRONG,
        );
        let _ = type_scale::BODY;
        let _ = app_palette(ThemeKind::Light);
        let _ = app_pal;
    }

    #[test]
    fn accent_ink_opposite_meanings_pinned() {
        for kind in KINDS {
            let pal = palette(kind);
            let app = app_palette(kind);
            let os = default_tokens(kind);
            // Pal/AppPalette: accent-as-text, never the on-accent
            // ink; the two agree with each other.
            assert_eq!(pal.accent_ink, app.accent_ink, "{kind:?}");
            assert_eq!(pal.on_accent, app.on_accent, "{kind:?}");
            assert_ne!(pal.accent_ink, pal.on_accent, "{kind:?} Pal");
            assert_ne!(app.accent_ink, app.on_accent, "{kind:?} AppPalette");
            // OsTokens: accent_ink is the legacy on_accent alias
            // (opposite meaning). Its on_accent is contrast-
            // chosen against the raw accent (proof2211), while
            // Pal deepens the accent so white clears AA there.
            assert_eq!(os.accent_ink, os.on_accent, "{kind:?} OsTokens alias");
            assert!(os.on_accent.contrast_ratio(os.accent) >= 4.5, "{kind:?} AA");
            assert_ne!(os.accent_ink, pal.accent_ink, "{kind:?} opposite meanings");
        }
    }

    #[test]
    #[allow(deprecated)]
    fn nominal_os_constants_match_canonical_scales() {
        // os::TYPE_* alias chrome::type_scale (wired, not copied).
        assert_eq!(os::TYPE_CAPTION, type_scale::CAPTION);
        assert_eq!(os::TYPE_BODY, type_scale::BODY);
        assert_eq!(os::TYPE_BODY_LG, type_scale::BODY_LG);
        assert_eq!(os::TYPE_TITLE, type_scale::TITLE);
        assert_eq!(os::TYPE_DISPLAY, type_scale::DISPLAY);
        // os::RADIUS_* are the nominal (100% density) radius
        // steps: equal to default Metrics and to the deprecated
        // nominal chrome::radius constants for md/lg/xl.
        let m = UiDensity::default().metrics();
        assert_eq!(os::RADIUS_SM, m.radius_sm);
        assert_eq!(os::RADIUS_MD, m.radius_md);
        assert_eq!(os::RADIUS_LG, m.radius_lg);
        assert_eq!(os::RADIUS_XL, m.radius_xl);
        assert_eq!(os::RADIUS_MD, radius::CONTROL);
        assert_eq!(os::RADIUS_LG, radius::CARD);
        assert_eq!(os::RADIUS_XL, radius::DIALOG);
        // WINDOW_TITLE_H (44) is the documented trap: not the
        // drawn title height (48), pinned so nobody "fixes" it
        // by accident. Nominal PILL is the correct 100% value
        // (chip_h/2 = 13 default), deprecated only because it
        // does not follow the density sliders.
        assert_ne!(os::WINDOW_TITLE_H, TITLE_H);
        assert_eq!(m.title_h, TITLE_H);
        assert_eq!(radius::PILL, m.pill_radius());
        assert_eq!(m.pill_radius(), 13.0);
    }

    #[test]
    fn scaled_accessors_alias_density_metrics() {
        let _guard = density::TEST_DENSITY_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        set_density(UiDensity::default());
        let m = density_metrics();
        assert_eq!(space::xs(), m.space_xs);
        assert_eq!(space::sm(), m.space_sm);
        assert_eq!(space::md(), m.space_md);
        assert_eq!(space::lg(), m.space_lg);
        assert_eq!(space::xl(), m.space_xl);
        // Canonical radius names and semantic aliases agree.
        assert_eq!(radius::sm(), m.radius_sm);
        assert_eq!(radius::md(), m.radius_md);
        assert_eq!(radius::lg(), m.radius_lg);
        assert_eq!(radius::xl(), m.radius_xl);
        assert_eq!(radius::control(), radius::md());
        assert_eq!(radius::card(), radius::lg());
        assert_eq!(radius::dialog(), radius::xl());
        assert_eq!(radius::pill(), m.pill_radius());
        assert_eq!(title_h(), m.title_h);
        assert_eq!(status_h(), m.status_h);
        set_density(UiDensity::default());
    }

    #[test]
    fn single_navy_owner_pinned() {
        // chrome::NAVY / crate-root NAVY alias the palette
        // anchor the AppPalette Light surfaces derive from;
        // the old dead 0x10243e copy is gone for good.
        assert_eq!(NAVY, crate::palette::NAVY);
        assert_eq!(chrome::NAVY, crate::palette::NAVY);
        assert_eq!((NAVY.r, NAVY.g, NAVY.b), (0x12, 0x2a, 0x45));
    }

    #[test]
    fn os_danger_divergence_pinned() {
        // Same token name (color.semantic.danger), deliberately
        // surface-specific values: OS-chrome reds on OsTokens,
        // suite-content reds on Pal. Pinned so a future
        // unification is a conscious visual change, not drift.
        for kind in KINDS {
            assert_ne!(
                default_tokens(kind).danger,
                palette(kind).danger,
                "{kind:?}"
            );
        }
    }

    #[test]
    fn motion_tokens_pinned() {
        assert_eq!(motion::FRAME_INTERVAL.as_micros(), 16_667);
        assert_eq!(motion::FRAME_INTERVAL_FAST.as_micros(), 8_333);
        assert!(motion::FRAME_INTERVAL_FAST < motion::FRAME_INTERVAL);
        // Both pacer constructors build (interval wiring is
        // render-owned; this pins the token surface exists).
        let _ = motion::frame_pacer();
        let _ = motion::frame_pacer_fast();
    }
}
