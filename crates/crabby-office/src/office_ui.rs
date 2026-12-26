//! Crabby Office UI library: the special-purpose layer above
//! the shared suite chrome for document apps with many tools.
//!
//! Writer, Sheets and Slides declare actions once (ribbon
//! groups, galleries, sheet tabs, status segments); this
//! module owns how that declaration collapses as width shrinks
//! and which design tokens it draws with, so the three apps
//! stay one product instead of three lookalikes. Mail, Paint
//! and Editor can borrow the same planners for their toolbars.
//!
//! Naming follows the shared standard: modules `snake_case`
//! by region, types PascalCase (`OfficeDesign`, `RibbonLayout`,
//! `CommandBar` pieces), functions `verb_noun`
//! (`layout_ribbon`, `fit_gallery`, `plan_status_bar`), tokens
//! documented as `color.*` / `space.*` / `radius.*` /
//! `motion.*` / `density.*`.
//!
//! Colours come only from the shared single owner
//! [`crabby_suite_ui::app_palette`] — no per-app palette copy.
//! Layout planners are pure and allocation-light: the ribbon
//! re-plans per frame from counts, never from owned strings.

use crabby_suite_ui::{app_palette, density_metrics, AppPalette};
use foundation::{Color, Rect};
use ui::ThemeKind;

/// `radius.window` — whole frame clipped to this radius so no
/// square background corner shows inside a rounded host window.
pub const WINDOW_RADIUS: f32 = 14.0;
/// Small crab mark in the command bar (`space.logo`).
pub const LOGO_PX: f32 = 20.0;
/// `motion.frame-interval-ms` — hover/drag repaint coalescing.
pub const FRAME_INTERVAL_MS: u64 = 16;

/// Design tokens for one Office frame, resolved once per draw
/// (never per row/cell/button).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct OfficeDesign {
    pub kind: ThemeKind,
    /// Shared `color.*` tokens (single owner: suite-ui).
    pub palette: AppPalette,
    /// `color.surface.ribbon` — floating ribbon card fill.
    pub ribbon: Color,
    /// `color.surface.ribbon-band` — navy band behind app
    /// switcher + ribbon tabs, in every theme.
    pub ribbon_band: Color,
    /// `color.text.on-band` — ink on the navy band.
    pub on_band: Color,
    /// `color.text.on-band-muted`.
    pub on_band_muted: Color,
    /// `color.surface.group` — ribbon group card fill.
    pub group: Color,
    /// `color.accent.active-pill` — coral active pill, darkened
    /// until white text on it meets WCAG AA for any accent.
    pub active_pill: Color,
    /// `color.accent.teal-ink` — secondary accent for
    /// selection edges, formula bar, sheet-tab underline.
    pub teal_ink: Color,
    /// `radius.card` / `radius.pill` / `radius.control`.
    pub radius_card: f32,
    pub radius_pill: f32,
    pub radius_control: f32,
    /// `density.ribbon-button` — full ribbon button width.
    pub button_w: f32,
    /// `density.ribbon-button-compact` — collapsed width before
    /// groups overflow into a chip.
    pub button_w_compact: f32,
}

fn active_pill(accent: Color) -> Color {
    let mut c = Color::rgb(accent.r, accent.g, accent.b);
    for _ in 0..48 {
        if Color::WHITE.contrast_ratio(c) >= 4.5 {
            break;
        }
        c = c.lerp(Color::BLACK, 0.08);
    }
    c
}

impl OfficeDesign {
    /// Resolve tokens for `kind`, cached per theme+density so
    /// a frame never re-derives contrast steps per element.
    pub fn resolve(kind: ThemeKind) -> Self {
        use std::cell::Cell;
        thread_local! {
            static CACHE: Cell<Option<(u64, OfficeDesign)>> = const { Cell::new(None) };
        }
        let m = density_metrics();
        let key = ((kind as u64) << 56)
            | ((m.radius_lg.to_bits() as u64 & 0xfff) << 24)
            | ((m.radius_md.to_bits() as u64 & 0xfff) << 12)
            | (m.space_md.to_bits() as u64 & 0xfff);
        if let Some((k, d)) = CACHE.with(|c| c.get()) {
            if k == key {
                return d;
            }
        }
        let palette = app_palette(kind);
        let d = Self {
            kind,
            palette,
            ribbon: palette.content,
            ribbon_band: palette.sidebar,
            on_band: Color::WHITE,
            on_band_muted: Color::WHITE.with_alpha(190),
            group: palette.card,
            active_pill: active_pill(palette.accent),
            teal_ink: palette.teal,
            radius_card: (m.radius_lg + 6.0).clamp(12.0, 22.0),
            radius_pill: 999.0,
            radius_control: (m.radius_md + 3.0).clamp(8.0, 14.0),
            button_w: 62.0,
            button_w_compact: 46.0,
        };
        CACHE.with(|c| c.set(Some((key, d))));
        d
    }
}

/// How one ribbon group is presented at the current width.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RibbonGroupMode {
    /// Full labelled buttons.
    Full,
    /// Narrower buttons, labels fitted smaller.
    Compact,
    /// Collapsed into one overflow chip naming the group;
    /// its actions stay reachable by widening or keyboard.
    Overflow,
}

/// Planned ribbon geometry for one frame.
#[derive(Clone, Debug, PartialEq)]
pub struct RibbonLayout {
    pub modes: Vec<RibbonGroupMode>,
    /// Button slot width actually used.
    pub button_w: f32,
    /// Buttons hidden behind overflow chips.
    pub overflow_buttons: usize,
    /// Total width the planned groups occupy.
    pub used_w: f32,
}

/// Plan ribbon groups into `avail_w`: full buttons first,
/// then compact, then trailing groups collapse to overflow
/// chips (one chip each) instead of silently dropping
/// buttons off the panel edge — the old behaviour, which hid
/// real actions at laptop widths with no signal.
pub fn layout_ribbon(group_sizes: &[usize], avail_w: f32, design: &OfficeDesign) -> RibbonLayout {
    let gap = 14.0; // divider + breathing room between groups
    let chip_w = 76.0;
    let total: usize = group_sizes.iter().sum();
    let width_at = |bw: f32, modes: &[RibbonGroupMode]| -> f32 {
        group_sizes
            .iter()
            .zip(modes)
            .map(|(n, mode)| match mode {
                RibbonGroupMode::Overflow => chip_w,
                _ => *n as f32 * bw,
            })
            .sum::<f32>()
            + gap * group_sizes.len().saturating_sub(1) as f32
    };
    let mut modes = vec![RibbonGroupMode::Full; group_sizes.len()];
    if width_at(design.button_w, &modes) <= avail_w {
        return RibbonLayout {
            used_w: width_at(design.button_w, &modes),
            modes,
            button_w: design.button_w,
            overflow_buttons: 0,
        };
    }
    for m in &mut modes {
        *m = RibbonGroupMode::Compact;
    }
    // Scale button width continuously between compact and
    // full so a near-fit (1280px Home ribbon) keeps readable
    // labels instead of snapping to the compact floor.
    if total > 0 {
        let gaps = gap * group_sizes.len().saturating_sub(1) as f32;
        let scaled = (avail_w - gaps) / total as f32;
        if scaled >= design.button_w_compact {
            let bw = scaled.min(design.button_w);
            return RibbonLayout {
                used_w: width_at(bw, &modes),
                modes,
                button_w: bw,
                overflow_buttons: 0,
            };
        }
    }
    // Collapse trailing groups one at a time; keep at least
    // the first group expanded so the tab is never all chips.
    let mut overflow_buttons = 0;
    for i in (1..group_sizes.len()).rev() {
        if width_at(design.button_w_compact, &modes) <= avail_w {
            break;
        }
        modes[i] = RibbonGroupMode::Overflow;
        overflow_buttons += group_sizes[i];
    }
    let _ = total;
    RibbonLayout {
        used_w: width_at(design.button_w_compact, &modes),
        modes,
        button_w: design.button_w_compact,
        overflow_buttons,
    }
}

/// Styles/layout gallery: how many columns of `tile_w` fit in
/// `avail_w`, and the resulting tile width (tiles stretch to
/// fill the row, capped, so no ragged right edge).
pub fn fit_gallery(avail_w: f32, tile_w: f32, gap: f32, max_cols: usize) -> (usize, f32) {
    if avail_w <= 0.0 || tile_w <= 0.0 || max_cols == 0 {
        return (0, 0.0);
    }
    let cols = (((avail_w + gap) / (tile_w + gap)).floor() as usize).clamp(1, max_cols);
    let stretched = ((avail_w - gap * (cols - 1) as f32) / cols as f32).min(tile_w * 1.35);
    (cols, stretched.max(24.0))
}

/// Status bar segments: keep left status, drop middle
/// segments from the right as width shrinks, always keep the
/// final segment (zoom / position) visible.
pub fn plan_status_bar(segment_widths: &[f32], avail_w: f32, gap: f32) -> Vec<bool> {
    let mut keep = vec![true; segment_widths.len()];
    let used = |keep: &[bool]| -> f32 {
        segment_widths
            .iter()
            .zip(keep)
            .filter(|(_, k)| **k)
            .map(|(w, _)| *w)
            .sum::<f32>()
            + gap * keep.iter().filter(|k| **k).count().saturating_sub(1) as f32
    };
    if segment_widths.len() <= 2 {
        return keep;
    }
    for i in (1..segment_widths.len() - 1).rev() {
        if used(&keep) <= avail_w {
            break;
        }
        keep[i] = false;
    }
    keep
}

/// Sheet tabs: visible tab count for `avail_w`, reserving the
/// new-sheet button and an overflow indicator when tabs hide.
pub fn plan_sheet_tabs(tab_widths: &[f32], avail_w: f32, reserve_w: f32) -> usize {
    let mut used = reserve_w;
    let mut visible = 0;
    for w in tab_widths {
        if used + w > avail_w && visible > 0 {
            break;
        }
        used += w + 6.0;
        visible += 1;
    }
    visible.min(tab_widths.len())
}

/// Ruler ticks for a page/sheet ruler: major tick every
/// `unit_px`, minor subdivisions only when they stay at
/// least 6px apart (no moire at small zoom).
pub fn plan_ruler_ticks(width_px: f32, unit_px: f32) -> (usize, usize) {
    if width_px <= 0.0 || unit_px <= 0.0 {
        return (0, 0);
    }
    let majors = (width_px / unit_px).floor() as usize + 1;
    let minors = if unit_px / 4.0 >= 6.0 {
        3
    } else if unit_px / 2.0 >= 6.0 {
        1
    } else {
        0
    };
    (majors, minors)
}

/// Which regions a change dirties, so per-element refresh
/// repaints only what moved (hover row, ribbon, content)
/// instead of the whole window. Presentation damage is
/// bounded by the shared render `DamageSet`; this is the
/// Office-level region declaration feeding it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OfficeChange {
    Hover,
    RibbonTab,
    AppSwitch,
    Theme,
    ContentEdit,
    Selection,
    Resize,
    Overlay,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct OfficeDamage {
    pub command_bar: bool,
    pub ribbon: bool,
    pub content: bool,
    pub status_bar: bool,
    pub full: bool,
}

pub fn plan_damage(change: OfficeChange) -> OfficeDamage {
    let none = OfficeDamage {
        command_bar: false,
        ribbon: false,
        content: false,
        status_bar: false,
        full: false,
    };
    match change {
        OfficeChange::Hover => OfficeDamage {
            ribbon: true,
            content: true,
            ..none
        },
        OfficeChange::RibbonTab => OfficeDamage {
            ribbon: true,
            ..none
        },
        OfficeChange::AppSwitch | OfficeChange::Theme | OfficeChange::Resize => OfficeDamage {
            command_bar: true,
            ribbon: true,
            content: true,
            status_bar: true,
            full: true,
        },
        OfficeChange::ContentEdit => OfficeDamage {
            content: true,
            status_bar: true,
            ..none
        },
        OfficeChange::Selection => OfficeDamage {
            content: true,
            status_bar: true,
            ..none
        },
        OfficeChange::Overlay => OfficeDamage {
            content: true,
            ..none
        },
    }
}

/// Damage rectangle for a region inside the window, clamped
/// to the window so presentation never reads outside.
pub fn clamp_damage(region: Rect, window_w: f32, window_h: f32) -> Rect {
    let x = region.x().clamp(0.0, window_w.max(0.0));
    let y = region.y().clamp(0.0, window_h.max(0.0));
    Rect::new(
        x,
        y,
        region.width().min((window_w - x).max(0.0)).max(0.0),
        region.height().min((window_h - y).max(0.0)).max(0.0),
    )
}

/// Strict bounded render-QA size (`WxH`, digits only),
/// shared spelling with the other suite apps.
pub fn parse_render_size(v: &str) -> Option<(u32, u32)> {
    let (w, h) = v.split_once('x')?;
    if w.is_empty()
        || h.is_empty()
        || !w.bytes().all(|b| b.is_ascii_digit())
        || !h.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let (w, h) = (w.parse::<u32>().ok()?, h.parse::<u32>().ok()?);
    if (640..=5120).contains(&w) && (480..=2880).contains(&h) {
        Some((w, h))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn design() -> OfficeDesign {
        OfficeDesign::resolve(ThemeKind::Light)
    }

    #[test]
    fn tokens_come_from_shared_palette() {
        for kind in [ThemeKind::Light, ThemeKind::Dark, ThemeKind::Glass] {
            let d = OfficeDesign::resolve(kind);
            assert_eq!(d.palette, app_palette(kind));
            assert_eq!(d.ribbon_band, d.palette.sidebar);
            assert!(
                Color::WHITE.contrast_ratio(d.active_pill) >= 4.5,
                "{kind:?} active pill AA"
            );
            assert!(
                d.on_band
                    .contrast_ratio(d.ribbon_band.blend_over(d.palette.bg_bottom))
                    >= 4.5,
                "{kind:?} band ink AA"
            );
        }
    }

    #[test]
    fn ribbon_full_compact_then_overflow() {
        let d = design();
        let groups = [6, 1, 3, 6, 3];
        let full = layout_ribbon(&groups, 1600.0, &d);
        assert!(full.modes.iter().all(|m| *m == RibbonGroupMode::Full));
        assert_eq!(full.overflow_buttons, 0);
        let compact = layout_ribbon(&groups, 1000.0, &d);
        assert!(compact.modes.iter().all(|m| *m == RibbonGroupMode::Compact));
        assert_eq!(compact.overflow_buttons, 0);
        let narrow = layout_ribbon(&groups, 560.0, &d);
        assert_eq!(narrow.modes[0], RibbonGroupMode::Compact);
        assert!(narrow.overflow_buttons > 0);
        assert!(narrow.used_w <= 560.0 + 76.0, "used {}", narrow.used_w);
    }

    #[test]
    fn gallery_status_tabs_ruler_planners() {
        assert_eq!(fit_gallery(0.0, 80.0, 8.0, 4), (0, 0.0));
        let (cols, w) = fit_gallery(360.0, 80.0, 8.0, 4);
        assert_eq!(cols, 4);
        assert!(w >= 79.0 && w <= 108.0);
        let keep = plan_status_bar(&[300.0, 120.0, 120.0, 90.0], 560.0, 12.0);
        assert_eq!(keep, vec![true, true, false, true]);
        assert_eq!(plan_sheet_tabs(&[120.0, 80.0, 80.0], 260.0, 40.0), 2);
        assert_eq!(plan_ruler_ticks(800.0, 48.0), (17, 3));
        assert_eq!(plan_ruler_ticks(800.0, 10.0).1, 0);
    }

    #[test]
    fn damage_regions_are_minimal() {
        assert!(!plan_damage(OfficeChange::RibbonTab).content);
        assert!(plan_damage(OfficeChange::Theme).full);
        let d = plan_damage(OfficeChange::ContentEdit);
        assert!(d.content && d.status_bar && !d.ribbon);
        let r = clamp_damage(Rect::new(-10.0, 700.0, 2000.0, 200.0), 1280.0, 820.0);
        assert_eq!(
            (r.x(), r.y(), r.width(), r.height()),
            (0.0, 700.0, 1280.0, 120.0)
        );
    }

    #[test]
    fn render_size_strict_and_bounded() {
        assert_eq!(parse_render_size("2560x1440"), Some((2560, 1440)));
        assert_eq!(parse_render_size("1366x768"), Some((1366, 768)));
        for bad in [
            "", "x", "1280", "1280x", "12a0x800", "100x100", "9999x800", "-5x800",
        ] {
            assert_eq!(parse_render_size(bad), None, "{bad}");
        }
    }
}
