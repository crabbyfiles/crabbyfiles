//! Window-management model: integer geometry, tiling layouts
//! (BSP / grid / master-stack / floating), snap zones and named
//! snap layouts, workspaces (virtual desktops), multi-monitor
//! placement, the minimize/maximize/fullscreen state machine,
//! focus policies, MRU order and the Alt-Tab switcher session,
//! and directional focus.
//!
//! This is a *model*: it computes where windows should go and
//! tracks their state. It does not talk to a compositor. On a
//! real desktop the placements computed here would be applied
//! through the platform paths documented in `probe` and
//! `docs/WINDOW_MANAGEMENT.md` (X11/EWMH, Wayland foreign-
//! toplevel, Win32, macOS Accessibility); until one of those
//! control channels is wired, every window here is a model
//! window and the UI labels it as such.
//!
//! All geometry is integer logical pixels. Ratios are per-mille
//! integers so layouts are exact and testable.

use std::collections::{HashMap, HashSet};

use crate::shell::{
    sanitize_display_text, MAX_APP_CHARS, MAX_MONITOR_NAME_CHARS, MAX_TITLE_CHARS,
    MAX_WORKSPACE_NAME_CHARS,
};

// ---------- geometry ----------

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Geo {
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
}

impl Geo {
    pub const fn new(x: i32, y: i32, w: i32, h: i32) -> Self {
        Self { x, y, w, h }
    }
    pub fn right(&self) -> i32 {
        self.x.saturating_add(self.w)
    }
    pub fn bottom(&self) -> i32 {
        self.y.saturating_add(self.h)
    }
    pub fn area(&self) -> i64 {
        (self.w.max(0) as i64) * (self.h.max(0) as i64)
    }
    pub fn center(&self) -> (i32, i32) {
        (
            self.x.saturating_add(self.w / 2),
            self.y.saturating_add(self.h / 2),
        )
    }
    pub fn contains(&self, px: i32, py: i32) -> bool {
        px >= self.x && px < self.right() && py >= self.y && py < self.bottom()
    }
    pub fn intersects(&self, other: &Geo) -> bool {
        self.x < other.right()
            && other.x < self.right()
            && self.y < other.bottom()
            && other.y < self.bottom()
    }
    /// Shrink by `n` on every side (never below 1x1, and
    /// never escaping the rect: an oversized inset on a
    /// tiny area used to land wholly outside it, proof20).
    pub fn inset(&self, n: i32) -> Geo {
        let n = n.max(0).min(((self.w.min(self.h).max(1) - 1) / 2).max(0));
        Geo::new(
            self.x.saturating_add(n),
            self.y.saturating_add(n),
            self.w.saturating_sub(n.saturating_mul(2)).max(1),
            self.h.saturating_sub(n.saturating_mul(2)).max(1),
        )
    }
    /// Clamp this rect fully inside `bounds`, shrinking if needed.
    pub fn clamped_inside(&self, bounds: Geo) -> Geo {
        // Degenerate bounds (zero/negative size, from hostile
        // restored state) must not invert the clamp range:
        // `i32::clamp` panics when min > max.
        let w = self.w.min(bounds.w).max(1);
        let h = self.h.min(bounds.h).max(1);
        let max_x = bounds.right().saturating_sub(w).max(bounds.x);
        let max_y = bounds.bottom().saturating_sub(h).max(bounds.y);
        let x = self.x.clamp(bounds.x, max_x);
        let y = self.y.clamp(bounds.y, max_y);
        Geo::new(x, y, w, h)
    }
    /// Split vertically: left gets `ratio_milli`/1000 of the width,
    /// minus half the gap on each side of the seam.
    pub fn split_vertical(&self, ratio_milli: u32, gap: i32) -> (Geo, Geo) {
        // wm7: gap past the width pushed the right half wholly
        // outside a tiny rect.
        let gap = gap.clamp(0, self.w.max(0).min(4096));
        let left_w = ((self.w.max(0) as i64 * ratio_milli.min(1000) as i64) / 1000) as i32;
        let left = Geo::new(
            self.x,
            self.y,
            (left_w - gap / 2).clamp(1, self.w.max(1)),
            self.h.max(1),
        );
        let right_x = self
            .x
            .saturating_add(left_w)
            .saturating_add(gap - gap / 2)
            .clamp(self.x, self.right().saturating_sub(1).max(self.x));
        let right = Geo::new(
            right_x,
            self.y,
            self.right().saturating_sub(right_x).max(1),
            self.h.max(1),
        );
        (left, right)
    }
    pub fn split_horizontal(&self, ratio_milli: u32, gap: i32) -> (Geo, Geo) {
        let gap = gap.clamp(0, self.h.max(0).min(4096));
        let top_h = ((self.h.max(0) as i64 * ratio_milli.min(1000) as i64) / 1000) as i32;
        let top = Geo::new(
            self.x,
            self.y,
            self.w.max(1),
            (top_h - gap / 2).clamp(1, self.h.max(1)),
        );
        let bot_y = self
            .y
            .saturating_add(top_h)
            .saturating_add(gap - gap / 2)
            .clamp(self.y, self.bottom().saturating_sub(1).max(self.y));
        let bottom = Geo::new(
            self.x,
            bot_y,
            self.w.max(1),
            self.bottom().saturating_sub(bot_y).max(1),
        );
        (top, bottom)
    }
}

/// Proportionally remap a rect from one work area to another
/// (moving a window between monitors of different sizes).
pub fn remap_rect(rect: Geo, from: Geo, to: Geo) -> Geo {
    if from.w <= 0 || from.h <= 0 || to.w <= 0 || to.h <= 0 {
        return rect.clamped_inside(to);
    }
    // i64 throughout, clamped back to i32: hostile rects at
    // i32 extremes previously overflowed the subtraction (and
    // truncated the scaled result) before clamping could run.
    let clamp_i32 = |v: i64| v.clamp(i32::MIN as i64, i32::MAX as i64) as i32;
    let fx = (rect.x as i64 - from.x as i64) * to.w as i64 / from.w as i64;
    let fy = (rect.y as i64 - from.y as i64) * to.h as i64 / from.h as i64;
    let fw = clamp_i32((rect.w as i64 * to.w as i64 / from.w as i64).max(1));
    let fh = clamp_i32((rect.h as i64 * to.h as i64 / from.h as i64).max(1));
    Geo::new(
        // Saturating: fx alone can approach i64::MAX for
        // extreme rects, and adding the origin overflowed.
        clamp_i32((to.x as i64).saturating_add(fx)),
        clamp_i32((to.y as i64).saturating_add(fy)),
        fw,
        fh,
    )
    .clamped_inside(to)
}

// ---------- layouts ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LayoutKind {
    Bsp,
    Grid,
    MasterStack,
    Floating,
}

impl LayoutKind {
    pub fn label(self) -> &'static str {
        match self {
            LayoutKind::Bsp => "BSP",
            LayoutKind::Grid => "Grid",
            LayoutKind::MasterStack => "Master-stack",
            LayoutKind::Floating => "Floating",
        }
    }
    pub const ALL: [LayoutKind; 4] = [
        LayoutKind::Bsp,
        LayoutKind::Grid,
        LayoutKind::MasterStack,
        LayoutKind::Floating,
    ];
    pub fn from_label(s: &str) -> Option<LayoutKind> {
        LayoutKind::ALL.iter().find(|l| l.label() == s).copied()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LayoutConfig {
    /// Gap between tiled windows.
    pub gap: i32,
    /// Gap between the work-area edge and the outermost windows.
    pub outer_gap: i32,
    /// Master column share, per-mille (550 = 55%).
    pub master_ratio_milli: u32,
    /// Windows in the master column.
    pub master_count: usize,
}

impl Default for LayoutConfig {
    fn default() -> Self {
        Self {
            gap: 10,
            outer_gap: 10,
            master_ratio_milli: 550,
            master_count: 1,
        }
    }
}

impl LayoutConfig {
    /// Clamp a config that may have come from persisted or
    /// agent-supplied state into the supported range, so gap
    /// arithmetic in the layout functions cannot overflow.
    pub fn sanitized(self) -> LayoutConfig {
        LayoutConfig {
            gap: self.gap.clamp(0, 256),
            outer_gap: self.outer_gap.clamp(0, 256),
            master_ratio_milli: self.master_ratio_milli.clamp(100, 900),
            master_count: self.master_count.clamp(1, 8),
        }
    }
}

/// Most tiles one layout pass will compute. Real desktops
/// never approach this; the bound keeps a hostile window
/// count from forcing an unbounded allocation/recursion.
pub const MAX_TILES: usize = 512;

/// Compute `n` tile rects inside `area`. Floating returns empty:
/// floating windows keep their own rects (see `cascade_rect`).
pub fn layout_rects(kind: LayoutKind, area: Geo, n: usize, cfg: &LayoutConfig) -> Vec<Geo> {
    if n == 0 || kind == LayoutKind::Floating {
        return Vec::new();
    }
    let n = n.min(MAX_TILES);
    let cfg = &cfg.sanitized();
    let area = area.sanitized();
    let inner = area.inset(cfg.outer_gap);
    let rects = match kind {
        LayoutKind::Bsp => {
            let mut out = Vec::with_capacity(n);
            bsp(inner, n, cfg.gap, &mut out);
            out
        }
        LayoutKind::Grid => grid(inner, n, cfg.gap),
        LayoutKind::MasterStack => master_stack(inner, n, cfg),
        LayoutKind::Floating => unreachable!(),
    };
    // Containment is the promise (proof20): max gaps on a
    // tiny area must not push tiles outside it.
    rects.into_iter().map(|r| r.clamped_inside(area)).collect()
}

fn bsp(area: Geo, n: usize, gap: i32, out: &mut Vec<Geo>) {
    if n == 1 {
        out.push(area);
        return;
    }
    // Split the longer axis; the first half takes ceil(n/2) so
    // the tree stays balanced and earlier windows get more room.
    let first = n.div_ceil(2);
    if area.w >= area.h {
        let (a, b) = area.split_vertical(500, gap);
        bsp(a, first, gap, out);
        bsp(b, n - first, gap, out);
    } else {
        let (a, b) = area.split_horizontal(500, gap);
        bsp(a, first, gap, out);
        bsp(b, n - first, gap, out);
    }
}

fn grid(area: Geo, n: usize, gap: i32) -> Vec<Geo> {
    // Columns chosen for near-square cells given the aspect.
    let aspect = area.w.max(1) as f64 / area.h.max(1) as f64;
    let cols = ((n as f64 * aspect).sqrt().ceil() as usize).clamp(1, n);
    let rows = n.div_ceil(cols);
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        let (col, row) = (i % cols, i / cols);
        // Last row with fewer items stretches its cells evenly.
        let in_row = if row == rows - 1 {
            n - row * cols
        } else {
            cols
        };
        let cell_w = ((area.w as i64 - gap as i64 * (in_row as i64 - 1)) / in_row as i64) as i32;
        let cell_h = ((area.h as i64 - gap as i64 * (rows as i64 - 1)) / rows as i64) as i32;
        let x = area
            .x
            .saturating_add((col as i64 * (cell_w as i64 + gap as i64)) as i32);
        let y = area
            .y
            .saturating_add((row as i64 * (cell_h as i64 + gap as i64)) as i32);
        // Last column/row absorbs rounding remainder.
        let w = if col == in_row - 1 {
            area.right().saturating_sub(x)
        } else {
            cell_w
        };
        let h = if row == rows - 1 {
            area.bottom().saturating_sub(y)
        } else {
            cell_h
        };
        out.push(Geo::new(x, y, w.max(1), h.max(1)));
    }
    out
}

fn master_stack(area: Geo, n: usize, cfg: &LayoutConfig) -> Vec<Geo> {
    let masters = cfg.master_count.clamp(1, n);
    if n == masters {
        // Everything is master: one column split evenly.
        return split_column(area, n, cfg.gap);
    }
    let (master_area, stack_area) = area.split_vertical(cfg.master_ratio_milli, cfg.gap);
    let mut out = split_column(master_area, masters, cfg.gap);
    out.extend(split_column(stack_area, n - masters, cfg.gap));
    out
}

fn split_column(area: Geo, n: usize, gap: i32) -> Vec<Geo> {
    let cell_h = ((area.h as i64 - gap as i64 * (n as i64 - 1)) / n as i64) as i32;
    (0..n)
        .map(|i| {
            let y = area
                .y
                .saturating_add((i as i64 * (cell_h as i64 + gap as i64)) as i32);
            let h = if i == n - 1 {
                area.bottom().saturating_sub(y)
            } else {
                cell_h
            };
            Geo::new(area.x, y, area.w.max(1), h.max(1))
        })
        .collect()
}

/// Default floating placement: centred-ish cascade by index.
pub fn cascade_rect(area: Geo, index: usize, w: i32, h: i32) -> Geo {
    // wm7: forged extreme/negative area saturated the origin
    // or yielded a rect outside the area.
    let area = area.sanitized();
    let step = 36i64;
    let w = w.max(1);
    let h = h.max(1);
    let span_x = area.w.saturating_sub(w).max(0);
    let span_y = area.h.saturating_sub(h).max(0);
    // i64: `index as i32 * step` overflowed for large indexes.
    let off = (((index % 1_000_000) as i64).saturating_mul(step)
        % (span_x.min(span_y).max(1) as i64 + step)) as i32;
    Geo::new(
        area.x.saturating_add((span_x / 4 + off).min(span_x)),
        area.y.saturating_add((span_y / 5 + off).min(span_y)),
        w.min(area.w).max(1),
        h.min(area.h).max(1),
    )
}

// ---------- snap ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SnapZone {
    LeftHalf,
    RightHalf,
    TopHalf,
    BottomHalf,
    TopLeft,
    TopRight,
    BottomLeft,
    BottomRight,
    LeftThird,
    CenterThird,
    RightThird,
    LeftTwoThirds,
    RightTwoThirds,
    Center,
    Maximize,
}

impl SnapZone {
    pub fn label(self) -> &'static str {
        match self {
            SnapZone::LeftHalf => "Left half",
            SnapZone::RightHalf => "Right half",
            SnapZone::TopHalf => "Top half",
            SnapZone::BottomHalf => "Bottom half",
            SnapZone::TopLeft => "Top-left quarter",
            SnapZone::TopRight => "Top-right quarter",
            SnapZone::BottomLeft => "Bottom-left quarter",
            SnapZone::BottomRight => "Bottom-right quarter",
            SnapZone::LeftThird => "Left third",
            SnapZone::CenterThird => "Centre third",
            SnapZone::RightThird => "Right third",
            SnapZone::LeftTwoThirds => "Left two-thirds",
            SnapZone::RightTwoThirds => "Right two-thirds",
            SnapZone::Center => "Centre",
            SnapZone::Maximize => "Maximize",
        }
    }
    pub const ALL: [SnapZone; 15] = [
        SnapZone::LeftHalf,
        SnapZone::RightHalf,
        SnapZone::TopHalf,
        SnapZone::BottomHalf,
        SnapZone::TopLeft,
        SnapZone::TopRight,
        SnapZone::BottomLeft,
        SnapZone::BottomRight,
        SnapZone::LeftThird,
        SnapZone::CenterThird,
        SnapZone::RightThird,
        SnapZone::LeftTwoThirds,
        SnapZone::RightTwoThirds,
        SnapZone::Center,
        SnapZone::Maximize,
    ];
}

pub fn snap_rect(zone: SnapZone, area: Geo, gap: i32) -> Geo {
    let gap = gap.clamp(0, 256);
    let area = area.sanitized();
    let a = area.inset(gap);
    let half_w = (a.w - gap) / 2;
    let half_h = (a.h - gap) / 2;
    let third_w = (a.w - 2 * gap) / 3;
    let (x, y, w, h) = match zone {
        SnapZone::LeftHalf => (a.x, a.y, half_w, a.h),
        SnapZone::RightHalf => (a.right() - half_w, a.y, half_w, a.h),
        SnapZone::TopHalf => (a.x, a.y, a.w, half_h),
        SnapZone::BottomHalf => (a.x, a.bottom() - half_h, a.w, half_h),
        SnapZone::TopLeft => (a.x, a.y, half_w, half_h),
        SnapZone::TopRight => (a.right() - half_w, a.y, half_w, half_h),
        SnapZone::BottomLeft => (a.x, a.bottom() - half_h, half_w, half_h),
        SnapZone::BottomRight => (a.right() - half_w, a.bottom() - half_h, half_w, half_h),
        SnapZone::LeftThird => (a.x, a.y, third_w, a.h),
        SnapZone::CenterThird => (a.x + third_w + gap, a.y, third_w, a.h),
        SnapZone::RightThird => (a.right() - third_w, a.y, third_w, a.h),
        SnapZone::LeftTwoThirds => (a.x, a.y, a.w - third_w - gap, a.h),
        SnapZone::RightTwoThirds => (a.x + third_w + gap, a.y, a.w - third_w - gap, a.h),
        SnapZone::Center => {
            let w = (a.w as i64 * 2 / 3) as i32;
            let h = (a.h as i64 * 2 / 3) as i32;
            (a.x + (a.w - w) / 2, a.y + (a.h - h) / 2, w, h)
        }
        SnapZone::Maximize => (area.x, area.y, area.w, area.h),
    };
    Geo::new(x, y, w.max(1), h.max(1)).clamped_inside(area)
}

/// Drag-to-edge detection: which zone a pointer at (px, py)
/// triggers. Corners beat edges; top edge alone maximizes
/// (Windows convention). `edge` is the trigger band in pixels.
pub fn snap_zone_at(px: i32, py: i32, area: Geo, edge: i32) -> Option<SnapZone> {
    if !area.contains(px, py) {
        return None;
    }
    let edge = edge.clamp(0, 4096) as i64;
    let left = (px as i64 - area.x as i64) < edge;
    let right = (area.right() as i64 - 1 - px as i64) < edge;
    let top = (py as i64 - area.y as i64) < edge;
    let bottom = (area.bottom() as i64 - 1 - py as i64) < edge;
    match (left, right, top, bottom) {
        (true, _, true, _) => Some(SnapZone::TopLeft),
        (_, true, true, _) => Some(SnapZone::TopRight),
        (true, _, _, true) => Some(SnapZone::BottomLeft),
        (_, true, _, true) => Some(SnapZone::BottomRight),
        (true, _, _, _) => Some(SnapZone::LeftHalf),
        (_, true, _, _) => Some(SnapZone::RightHalf),
        (_, _, true, _) => Some(SnapZone::Maximize),
        (_, _, _, true) => Some(SnapZone::BottomHalf),
        _ => None,
    }
}

/// Named multi-window snap layouts (Windows 11 Snap Layouts
/// style): pick a layout, windows fill its zones in order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SnapLayout {
    TwoColumns,
    ThreeColumns,
    MainAndSide,
    Quad,
    MainAndStack,
}

impl SnapLayout {
    pub fn label(self) -> &'static str {
        match self {
            SnapLayout::TwoColumns => "Two columns",
            SnapLayout::ThreeColumns => "Three columns",
            SnapLayout::MainAndSide => "Main + side",
            SnapLayout::Quad => "Quad",
            SnapLayout::MainAndStack => "Main + stack",
        }
    }
    pub const ALL: [SnapLayout; 5] = [
        SnapLayout::TwoColumns,
        SnapLayout::ThreeColumns,
        SnapLayout::MainAndSide,
        SnapLayout::Quad,
        SnapLayout::MainAndStack,
    ];
    pub fn zones(self) -> &'static [SnapZone] {
        match self {
            SnapLayout::TwoColumns => &[SnapZone::LeftHalf, SnapZone::RightHalf],
            SnapLayout::ThreeColumns => &[
                SnapZone::LeftThird,
                SnapZone::CenterThird,
                SnapZone::RightThird,
            ],
            SnapLayout::MainAndSide => &[SnapZone::LeftTwoThirds, SnapZone::RightThird],
            SnapLayout::Quad => &[
                SnapZone::TopLeft,
                SnapZone::TopRight,
                SnapZone::BottomLeft,
                SnapZone::BottomRight,
            ],
            SnapLayout::MainAndStack => &[
                SnapZone::LeftHalf,
                SnapZone::TopRight,
                SnapZone::BottomRight,
            ],
        }
    }
    pub fn rects(self, area: Geo, gap: i32) -> Vec<Geo> {
        self.zones()
            .iter()
            .map(|z| snap_rect(*z, area, gap))
            .collect()
    }
}

// ---------- windows, workspaces, monitors ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WindowState {
    Normal,
    Minimized,
    Maximized,
    Fullscreen,
}

impl WindowState {
    pub fn label(self) -> &'static str {
        match self {
            WindowState::Normal => "Normal",
            WindowState::Minimized => "Minimized",
            WindowState::Maximized => "Maximized",
            WindowState::Fullscreen => "Fullscreen",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Placement {
    Tiled,
    Floating,
    Snapped(SnapZone),
}

impl Placement {
    pub fn label(self) -> String {
        match self {
            Placement::Tiled => "Tiled".into(),
            Placement::Floating => "Floating".into(),
            Placement::Snapped(z) => format!("Snapped: {}", z.label()),
        }
    }
}

#[derive(Clone, PartialEq)]
pub struct Window {
    pub id: u64,
    pub title: String,
    pub app: String,
    pub workspace: u64,
    pub monitor: u64,
    pub state: WindowState,
    /// State to return to from Minimized/Fullscreen.
    pub prev_state: WindowState,
    pub placement: Placement,
    pub rect: Geo,
    /// Rect before maximize/fullscreen/snap, for restore.
    pub restore_rect: Geo,
    pub min_w: i32,
    pub min_h: i32,
    pub always_on_top: bool,
    /// Visible on every workspace of its monitor.
    pub sticky: bool,
    /// Demands attention (EWMH `_NET_WM_STATE_DEMANDS_ATTENTION`
    /// / shell urgency). Cleared when the window is focused.
    pub urgent: bool,
}

/// A real window owned by the host compositor/WM, imported
/// into the model (EWMH listing today). The external id is
/// kept as the model id so shell/Alt-Tab references stay
/// stable across re-syncs.
#[derive(Clone, PartialEq)]
pub struct ExternalWindow {
    pub id: u64,
    pub title: String,
    pub app: String,
    pub workspace: u64,
    pub monitor: u64,
    pub rect: Option<Geo>,
    pub sticky: bool,
    pub urgent: bool,
    pub minimized: bool,
    pub maximized: bool,
    pub fullscreen: bool,
    pub always_on_top: bool,
}

#[derive(Clone, PartialEq)]
pub struct Workspace {
    pub id: u64,
    pub name: String,
    pub layout: LayoutKind,
}

#[derive(Clone, PartialEq)]
pub struct Monitor {
    pub id: u64,
    pub name: String,
    pub rect: Geo,
    /// Rect minus panels/taskbar.
    pub work_area: Geo,
    /// Scale per-mille (1000 = 100%).
    pub scale_milli: u32,
    pub primary: bool,
    /// Workspace currently shown on this monitor.
    pub workspace: u64,
}

// Manual Debug for the label-bearing records: titles, app
// names and workspace/monitor names are user content (and,
// in a forged record, unbounded hostile text), so a stray
// `{:?}` in a log line must not echo them. Ids, geometry
// and state — what debugging actually needs — stay visible.
impl std::fmt::Debug for Window {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Window")
            .field("id", &self.id)
            .field("title", &"<redacted>")
            .field("app", &"<redacted>")
            .field("workspace", &self.workspace)
            .field("monitor", &self.monitor)
            .field("state", &self.state)
            .field("prev_state", &self.prev_state)
            .field("placement", &self.placement)
            .field("rect", &self.rect)
            .field("restore_rect", &self.restore_rect)
            .field("min_w", &self.min_w)
            .field("min_h", &self.min_h)
            .field("always_on_top", &self.always_on_top)
            .field("sticky", &self.sticky)
            .field("urgent", &self.urgent)
            .finish()
    }
}

impl std::fmt::Debug for ExternalWindow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExternalWindow")
            .field("id", &self.id)
            .field("title", &"<redacted>")
            .field("app", &"<redacted>")
            .field("workspace", &self.workspace)
            .field("monitor", &self.monitor)
            .field("rect", &self.rect)
            .field("sticky", &self.sticky)
            .field("urgent", &self.urgent)
            .field("minimized", &self.minimized)
            .field("maximized", &self.maximized)
            .field("fullscreen", &self.fullscreen)
            .field("always_on_top", &self.always_on_top)
            .finish()
    }
}

impl std::fmt::Debug for Workspace {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Workspace")
            .field("id", &self.id)
            .field("name", &"<redacted>")
            .field("layout", &self.layout)
            .finish()
    }
}

impl std::fmt::Debug for Monitor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Monitor")
            .field("id", &self.id)
            .field("name", &"<redacted>")
            .field("rect", &self.rect)
            .field("work_area", &self.work_area)
            .field("scale_milli", &self.scale_milli)
            .field("primary", &self.primary)
            .field("workspace", &self.workspace)
            .finish()
    }
}

impl std::fmt::Debug for Wm {
    /// Counts, not contents: formatting a forged model with
    /// a million windows must not allocate a million-record
    /// string (nor leak every title in it).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Wm")
            .field("windows", &self.windows.len())
            .field("workspaces", &self.workspaces.len())
            .field("monitors", &self.monitors.len())
            .field("focused", &self.focused)
            .field("mru", &self.mru.len())
            .field("z_order", &self.z_order.len())
            .field("focus_policy", &self.focus_policy)
            .field("layout_cfg", &self.layout_cfg)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FocusPolicy {
    ClickToFocus,
    FollowsMouse,
    /// Follows mouse, but keeps focus over empty desktop.
    Sloppy,
    /// Follows mouse after a dwell delay.
    FollowsMouseDelayed,
}

impl FocusPolicy {
    pub fn label(self) -> &'static str {
        match self {
            FocusPolicy::ClickToFocus => "Click to focus",
            FocusPolicy::FollowsMouse => "Focus follows mouse",
            FocusPolicy::Sloppy => "Sloppy focus",
            FocusPolicy::FollowsMouseDelayed => "Focus follows (delayed)",
        }
    }
    pub const ALL: [FocusPolicy; 4] = [
        FocusPolicy::ClickToFocus,
        FocusPolicy::FollowsMouse,
        FocusPolicy::Sloppy,
        FocusPolicy::FollowsMouseDelayed,
    ];
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    Left,
    Right,
    Up,
    Down,
}

/// An in-progress Alt-Tab: MRU order frozen at begin, a cursor,
/// commit focuses the cursor, cancel changes nothing.
#[derive(Clone, Debug, PartialEq)]
pub struct AltTabSession {
    pub order: Vec<u64>,
    pub index: usize,
}

impl AltTabSession {
    pub fn selected(&self) -> Option<u64> {
        self.order.get(self.index).copied()
    }
    pub fn cycle(&mut self, forward: bool) {
        if self.order.is_empty() {
            return;
        }
        let n = self.order.len();
        // Normalise first: a corrupt/restored cursor at
        // usize::MAX previously overflowed the addition.
        let cur = self.index % n;
        self.index = if forward {
            (cur + 1) % n
        } else {
            (cur + n - 1) % n
        };
    }
}

pub const MAX_WORKSPACES: usize = 12;
/// Most windows the model will hold. New windows (model or
/// external) past the cap are refused; updates to an
/// existing external window are still applied.
pub const MAX_WINDOWS: usize = 1024;
/// Most monitors the model will hold; `add_monitor` past
/// the cap is refused (returns the 0 sentinel).
pub const MAX_MONITORS: usize = 64;

/// Case-insensitive equality for already-sanitised names,
/// without allocating lowercased copies.
fn names_equal_ci(a: &str, b: &str) -> bool {
    a.chars()
        .flat_map(char::to_lowercase)
        .eq(b.chars().flat_map(char::to_lowercase))
}

#[derive(Clone)]
pub struct Wm {
    pub windows: Vec<Window>,
    pub workspaces: Vec<Workspace>,
    pub monitors: Vec<Monitor>,
    pub focused: Option<u64>,
    /// Most-recently-used window ids, front = most recent.
    pub mru: Vec<u64>,
    /// Stacking order, back = topmost.
    pub z_order: Vec<u64>,
    pub focus_policy: FocusPolicy,
    pub layout_cfg: LayoutConfig,
    next_id: u64,
    pending_focus: Option<(u64, i64)>,
}

impl Default for Wm {
    fn default() -> Self {
        Self::new()
    }
}

impl Wm {
    pub fn new() -> Self {
        let mut wm = Self {
            windows: Vec::new(),
            workspaces: Vec::new(),
            monitors: Vec::new(),
            focused: None,
            mru: Vec::new(),
            z_order: Vec::new(),
            focus_policy: FocusPolicy::ClickToFocus,
            layout_cfg: LayoutConfig::default(),
            next_id: 1,
            pending_focus: None,
        };
        let ws = wm.create_workspace("1").expect("first workspace");
        wm.add_monitor(
            "Primary display (model)",
            Geo::new(0, 0, 1920, 1080),
            Geo::new(0, 0, 1920, 1040),
            1000,
            true,
            ws,
        );
        wm
    }

    fn alloc_id(&mut self) -> u64 {
        // Never reissue a live id (proof13): a restored id at
        // u64::MAX used to saturate the counter and hand MAX
        // out again. Wrap past the top (0 is never an id) and
        // scan for the first unused id; the live set is
        // finite, so this terminates.
        // Index the live ids once: scanning every vec per
        // candidate was quadratic when the counter wrapped
        // into a dense id range.
        let used: HashSet<u64> = self
            .windows
            .iter()
            .map(|w| w.id)
            .chain(self.workspaces.iter().map(|w| w.id))
            .chain(self.monitors.iter().map(|m| m.id))
            .collect();
        let mut candidate = self.next_id;
        while candidate == 0 || used.contains(&candidate) {
            candidate = candidate.wrapping_add(1);
        }
        self.next_id = candidate.wrapping_add(1);
        candidate
    }

    /// After session restore: guarantee future allocations
    /// cannot collide with restored ids.
    pub fn ensure_next_id_above(&mut self, max_existing: u64) {
        if self.next_id <= max_existing {
            // Wrapping: above u64::MAX there is no id, so the
            // counter wraps and alloc_id scans for an unused
            // one instead of saturating onto MAX itself.
            self.next_id = max_existing.wrapping_add(1);
        }
    }

    // ----- lookups -----
    pub fn window(&self, id: u64) -> Option<&Window> {
        self.windows.iter().find(|w| w.id == id)
    }
    pub fn window_mut(&mut self, id: u64) -> Option<&mut Window> {
        // wm6: public accessor must not bypass duplicate-id
        // guards by mutating the first twin.
        if self.ambiguous_window(id) {
            return None;
        }
        self.windows.iter_mut().find(|w| w.id == id)
    }
    /// True when `id` names more than one window (forged/
    /// restored model): id-targeted mutators refuse rather
    /// than silently acting on the first record while the
    /// twin survives (wm5).
    fn ambiguous_window(&self, id: u64) -> bool {
        self.windows.iter().filter(|w| w.id == id).take(2).count() > 1
    }
    fn ambiguous_workspace(&self, id: u64) -> bool {
        self.workspaces
            .iter()
            .filter(|w| w.id == id)
            .take(2)
            .count()
            > 1
    }
    fn ambiguous_monitor(&self, id: u64) -> bool {
        self.monitors.iter().filter(|m| m.id == id).take(2).count() > 1
    }
    /// Ids occurring more than once, in one pass. Loops
    /// over a forged collection must use this instead of
    /// an `ambiguous_*` scan per element (quadratic).
    fn duplicate_ids(ids: impl Iterator<Item = u64>) -> HashSet<u64> {
        let mut seen: HashSet<u64> = HashSet::new();
        let mut dup: HashSet<u64> = HashSet::new();
        for id in ids {
            if !seen.insert(id) {
                dup.insert(id);
            }
        }
        dup
    }
    pub fn workspace(&self, id: u64) -> Option<&Workspace> {
        self.workspaces.iter().find(|w| w.id == id)
    }
    pub fn monitor(&self, id: u64) -> Option<&Monitor> {
        self.monitors.iter().find(|m| m.id == id)
    }
    pub fn primary_monitor(&self) -> Option<&Monitor> {
        self.monitors
            .iter()
            .find(|m| m.primary)
            .or_else(|| self.monitors.first())
    }
    pub fn monitor_at(&self, px: i32, py: i32) -> Option<&Monitor> {
        self.monitors.iter().find(|m| m.rect.contains(px, py))
    }
    pub fn windows_on(&self, workspace: u64) -> Vec<&Window> {
        self.windows
            .iter()
            .filter(|w| w.workspace == workspace)
            .collect()
    }
    /// Visible = on the workspace its monitor shows (or sticky)
    /// and not minimized.
    pub fn is_visible(&self, w: &Window) -> bool {
        if w.state == WindowState::Minimized {
            return false;
        }
        if self.ambiguous_window(w.id) || self.ambiguous_monitor(w.monitor) {
            // Twins may show different workspaces / carry
            // different state: neither record is the visible
            // one a caller may act on.
            return false;
        }
        match self.monitor(w.monitor) {
            Some(m) => w.sticky || m.workspace == w.workspace,
            None => false,
        }
    }
    pub fn visible_windows(&self) -> Vec<&Window> {
        // Index once: a window/monitor lookup per z-order
        // entry was quadratic in the window count. A
        // duplicated window or monitor id is ambiguous and
        // yields nothing (matching `is_visible`), and a
        // duplicated z-order entry yields the window once.
        let mut by_id: HashMap<u64, &Window> = HashMap::new();
        let mut dup_windows: HashSet<u64> = HashSet::new();
        for w in &self.windows {
            if by_id.insert(w.id, w).is_some() {
                dup_windows.insert(w.id);
            }
        }
        let mut shown: HashMap<u64, u64> = HashMap::new();
        let mut dup_monitors: HashSet<u64> = HashSet::new();
        for m in &self.monitors {
            if shown.insert(m.id, m.workspace).is_some() {
                dup_monitors.insert(m.id);
            }
        }
        let mut seen: HashSet<u64> = HashSet::new();
        self.z_order
            .iter()
            .filter(|id| seen.insert(**id))
            .filter(|id| !dup_windows.contains(id))
            .filter_map(|id| by_id.get(id).copied())
            .filter(|w| {
                w.state != WindowState::Minimized
                    && !dup_monitors.contains(&w.monitor)
                    && shown
                        .get(&w.monitor)
                        .is_some_and(|ws| w.sticky || *ws == w.workspace)
            })
            .collect()
    }

    /// Focus the most recent visible window in MRU order
    /// (skipping `exclude`, duplicates and dead ids), or
    /// clear focus. Indexed single pass; the fallback
    /// searches scattered through the state machine used to
    /// re-scan the window vec per MRU entry.
    fn focus_mru_fallback(&mut self, exclude: Option<u64>) {
        let mut by_id: HashMap<u64, &Window> = HashMap::new();
        let mut dup_windows: HashSet<u64> = HashSet::new();
        for w in &self.windows {
            if by_id.insert(w.id, w).is_some() {
                dup_windows.insert(w.id);
            }
        }
        let mut shown: HashMap<u64, u64> = HashMap::new();
        let mut dup_monitors: HashSet<u64> = HashSet::new();
        for m in &self.monitors {
            if shown.insert(m.id, m.workspace).is_some() {
                dup_monitors.insert(m.id);
            }
        }
        let mut seen: HashSet<u64> = HashSet::new();
        // Skip ambiguous ids outright: picking one and then
        // having `focus` refuse it cleared focus instead of
        // falling back to the next visible window.
        let next = self.mru.iter().copied().find(|id| {
            seen.insert(*id)
                && Some(*id) != exclude
                && !dup_windows.contains(id)
                && by_id.get(id).is_some_and(|w| {
                    w.state != WindowState::Minimized
                        && !dup_monitors.contains(&w.monitor)
                        && shown
                            .get(&w.monitor)
                            .is_some_and(|ws| w.sticky || *ws == w.workspace)
                })
        });
        self.focused = None;
        if let Some(next) = next {
            self.focus(next);
        }
    }

    // ----- monitors -----
    /// Add a monitor, returning its id. Refused adds return
    /// 0 (never a live id): past [`MAX_MONITORS`], or when
    /// the sanitised name duplicates an existing monitor's
    /// sanitised name (case-insensitive) — a duplicate name
    /// makes name-based targeting hit the wrong display.
    /// An empty name gets a generated unique `Display` name
    /// instead of colliding. A refused add changes nothing,
    /// including which monitor is primary.
    pub fn add_monitor(
        &mut self,
        name: &str,
        rect: Geo,
        work_area: Geo,
        scale_milli: u32,
        primary: bool,
        workspace: u64,
    ) -> u64 {
        if self.monitors.len() >= MAX_MONITORS {
            return 0;
        }
        let sanitized = sanitize_display_text(name, MAX_MONITOR_NAME_CHARS);
        let name = if sanitized.is_empty() {
            // Generated fallback: uniquify rather than refuse.
            let mut candidate = "Display".to_string();
            let mut n = 2usize;
            while self.monitors.iter().any(|m| {
                names_equal_ci(
                    &sanitize_display_text(&m.name, MAX_MONITOR_NAME_CHARS),
                    &candidate,
                )
            }) {
                candidate = format!("Display {n}");
                n += 1;
            }
            candidate
        } else if self.monitors.iter().any(|m| {
            names_equal_ci(
                &sanitize_display_text(&m.name, MAX_MONITOR_NAME_CHARS),
                &sanitized,
            )
        }) {
            return 0;
        } else {
            sanitized
        };
        // A monitor must show a real, unambiguous workspace:
        // a forged/stale/duplicate workspace id would make
        // every window on it invisible or ambiguous with no
        // switch target. Fall back to the first unambiguous
        // workspace; if workspaces exist but every id is
        // duplicated, refuse (0) before touching primary.
        // (A model with no workspaces at all keeps the
        // caller's id; diagnose() flags that model.)
        let workspace =
            if self.workspace(workspace).is_some() && !self.ambiguous_workspace(workspace) {
                workspace
            } else if let Some(ws) = {
                let dup = Self::duplicate_ids(self.workspaces.iter().map(|w| w.id));
                self.workspaces.iter().find(|w| !dup.contains(&w.id))
            } {
                ws.id
            } else if self.workspaces.is_empty() {
                workspace
            } else {
                return 0;
            };
        let id = self.alloc_id();
        if primary {
            for m in &mut self.monitors {
                m.primary = false;
            }
        }
        self.monitors.push(Monitor {
            id,
            name,
            rect: rect.sanitized(),
            work_area: work_area.sanitized(),
            scale_milli: scale_milli.clamp(250, 4000),
            primary,
            workspace,
        });
        id
    }

    /// Remove a monitor: its windows migrate to the primary
    /// monitor (rects remapped), never destroyed. Refuses to
    /// remove the last monitor.
    pub fn remove_monitor(&mut self, id: u64) -> Result<(), String> {
        if self.ambiguous_monitor(id) {
            return Err(format!("ambiguous duplicate monitor id {id}; refusing"));
        }
        if self.monitors.len() <= 1 {
            return Err("cannot remove the only monitor".into());
        }
        let Some(pos) = self.monitors.iter().position(|m| m.id == id) else {
            return Err(format!("no monitor {id}"));
        };
        // Validate the migration target before removing
        // anything: the primary remaining monitor, or the
        // first remaining one showing a real workspace. If
        // every remaining monitor shows a forged/missing
        // workspace, refuse rather than strand the migrated
        // windows on a workspace that does not exist.
        // The migration target must itself be unambiguous:
        // migrating windows onto a duplicated monitor id (or
        // a monitor showing a duplicated workspace) strands
        // them on a target every later verb refuses.
        let dup_monitors = Self::duplicate_ids(self.monitors.iter().map(|m| m.id));
        let dup_workspaces = Self::duplicate_ids(self.workspaces.iter().map(|w| w.id));
        let usable = |m: &Monitor| {
            m.id != id
                && !dup_monitors.contains(&m.id)
                && self.workspace(m.workspace).is_some()
                && !dup_workspaces.contains(&m.workspace)
        };
        let target = self
            .monitors
            .iter()
            .filter(|m| usable(m))
            .find(|m| m.primary)
            .or_else(|| self.monitors.iter().find(|m| usable(m)))
            .cloned()
            .ok_or("no remaining monitor shows an existing workspace")?;
        let gone = self.monitors.remove(pos);
        // Exactly one primary afterwards: promoting the
        // first remaining monitor unconditionally created a
        // second primary when a forged/restored model
        // already had another one. Keep the first surviving
        // primary, clear any extras, and only promote (the
        // migration target) when none survives.
        if self.monitors.iter().any(|m| m.primary) {
            let mut kept = false;
            for m in &mut self.monitors {
                if m.primary {
                    if kept {
                        m.primary = false;
                    }
                    kept = true;
                }
            }
        } else if let Some(target) = self.monitors.iter_mut().find(|m| m.id == target.id) {
            target.primary = true;
        } else if let Some(first) = self.monitors.first_mut() {
            first.primary = true;
        }
        let gap = self.layout_cfg.gap;
        for w in &mut self.windows {
            if w.monitor == id {
                w.monitor = target.id;
                w.restore_rect = remap_rect(w.restore_rect, gone.work_area, target.work_area);
                // Maximized/fullscreen/snapped geometry is
                // defined by the monitor, not proportional:
                // resize to the target instead of remapping.
                w.rect = match w.state {
                    WindowState::Maximized => target.work_area,
                    WindowState::Fullscreen => target.rect,
                    _ => match w.placement {
                        Placement::Snapped(zone) if zone != SnapZone::Maximize => {
                            snap_rect(zone, target.work_area, gap)
                        }
                        _ => remap_rect(w.rect, gone.work_area, target.work_area),
                    },
                };
            }
        }
        self.retile_all();
        self.repair_focus_if_invisible();
        Ok(())
    }

    // ----- workspaces -----
    pub fn create_workspace(&mut self, name: &str) -> Result<u64, String> {
        if self.workspaces.len() >= MAX_WORKSPACES {
            return Err(format!("workspace limit ({MAX_WORKSPACES}) reached"));
        }
        let sanitized = sanitize_display_text(name, MAX_WORKSPACE_NAME_CHARS);
        // Duplicate sanitised names (case-insensitive) are
        // refused: name-based targeting (rules) must never
        // be ambiguous between two workspaces. An empty
        // name gets the smallest unused numeric name.
        let name = if sanitized.is_empty() {
            let mut n = 1usize;
            loop {
                let candidate = n.to_string();
                if !self.workspaces.iter().any(|w| {
                    names_equal_ci(
                        &sanitize_display_text(&w.name, MAX_WORKSPACE_NAME_CHARS),
                        &candidate,
                    )
                }) {
                    break candidate;
                }
                n += 1;
            }
        } else if self.workspaces.iter().any(|w| {
            names_equal_ci(
                &sanitize_display_text(&w.name, MAX_WORKSPACE_NAME_CHARS),
                &sanitized,
            )
        }) {
            return Err(format!("workspace name {sanitized:?} already exists"));
        } else {
            sanitized
        };
        let id = self.alloc_id();
        self.workspaces.push(Workspace {
            id,
            name,
            layout: LayoutKind::Bsp,
        });
        Ok(id)
    }

    pub fn rename_workspace(&mut self, id: u64, name: &str) -> Result<(), String> {
        if self.ambiguous_workspace(id) {
            return Err(format!("ambiguous duplicate workspace id {id}; refusing"));
        }
        if self.workspace(id).is_none() {
            return Err(format!("no workspace {id}"));
        }
        // Sanitise first: a name of only bidi/zero-width
        // characters is empty for every practical purpose and
        // was previously accepted as an invisible label.
        let name = sanitize_display_text(name, MAX_WORKSPACE_NAME_CHARS);
        if name.is_empty() {
            return Err("workspace name must not be empty".into());
        }
        // Renaming onto another workspace's sanitised name
        // (case-insensitive) would make name targeting
        // ambiguous; renaming to its own name is fine.
        if self.workspaces.iter().any(|w| {
            w.id != id
                && names_equal_ci(
                    &sanitize_display_text(&w.name, MAX_WORKSPACE_NAME_CHARS),
                    &name,
                )
        }) {
            return Err(format!("workspace name {name:?} already exists"));
        }
        let ws = self
            .workspaces
            .iter_mut()
            .find(|w| w.id == id)
            .expect("checked above");
        ws.name = name;
        Ok(())
    }

    /// Delete a non-last workspace. Workspaces holding
    /// non-sticky windows are refused, so a delete can never
    /// strand or destroy a window; sticky windows (visible
    /// everywhere, the workspace field is only their home)
    /// are re-homed to the fallback instead of blocking.
    /// Monitors showing the deleted workspace move to a
    /// workspace no other monitor shows when one exists, so
    /// the delete never creates a duplicate-shown workspace.
    pub fn delete_workspace(&mut self, id: u64) -> Result<(), String> {
        if self.ambiguous_workspace(id) {
            return Err(format!("ambiguous duplicate workspace id {id}; refusing"));
        }
        if self.workspaces.len() <= 1 {
            return Err("cannot delete the only workspace".into());
        }
        if self.windows.iter().any(|w| w.workspace == id && !w.sticky) {
            return Err("workspace still holds windows; move them first".into());
        }
        let pos = self
            .workspaces
            .iter()
            .position(|w| w.id == id)
            .ok_or_else(|| format!("no workspace {id}"))?;
        // Sticky windows and monitors need an unambiguous
        // home afterwards; if every remaining workspace id
        // is duplicated, refuse before removing anything.
        let dup_workspaces = Self::duplicate_ids(self.workspaces.iter().map(|w| w.id));
        if !self
            .workspaces
            .iter()
            .any(|w| w.id != id && !dup_workspaces.contains(&w.id))
        {
            return Err("no unambiguous workspace remains to move to".into());
        }
        self.workspaces.remove(pos);
        let shown_elsewhere: HashSet<u64> = self
            .monitors
            .iter()
            .filter(|m| m.workspace != id)
            .map(|m| m.workspace)
            .collect();
        let fallback = self
            .workspaces
            .iter()
            .find(|w| !shown_elsewhere.contains(&w.id) && !dup_workspaces.contains(&w.id))
            .or_else(|| {
                self.workspaces
                    .iter()
                    .find(|w| !dup_workspaces.contains(&w.id))
            })
            .map(|w| w.id)
            .expect("checked above: an unambiguous workspace remains");
        for w in &mut self.windows {
            if w.workspace == id {
                w.workspace = fallback;
            }
        }
        // Each monitor showing the deleted workspace gets a
        // distinct unshown workspace when enough exist; the
        // fallback is only shared when duplicates are
        // unavoidable (fewer workspaces than monitors).
        let mut unshown_seen: HashSet<u64> = HashSet::new();
        let unshown: Vec<u64> = self
            .workspaces
            .iter()
            .map(|w| w.id)
            .filter(|id| {
                !shown_elsewhere.contains(id)
                    && !dup_workspaces.contains(id)
                    && unshown_seen.insert(*id)
            })
            .collect();
        let mut next_unshown = 0usize;
        for m in &mut self.monitors {
            if m.workspace == id {
                m.workspace = if next_unshown < unshown.len() {
                    let ws = unshown[next_unshown];
                    next_unshown += 1;
                    ws
                } else {
                    fallback
                };
            }
        }
        self.repair_focus_if_invisible();
        Ok(())
    }

    /// Show `workspace` on `monitor`. If another monitor already
    /// shows it, the two monitors swap (the usual tiling-WM rule,
    /// so a workspace is never shown twice).
    pub fn switch_workspace(&mut self, monitor: u64, workspace: u64) -> Result<(), String> {
        if self.ambiguous_monitor(monitor) || self.ambiguous_workspace(workspace) {
            return Err("ambiguous duplicate monitor/workspace id; refusing".into());
        }
        if self.workspace(workspace).is_none() {
            return Err(format!("no workspace {workspace}"));
        }
        // First record wins for a duplicated monitor id
        // (forged/restored model): only that record is the
        // switch target; later duplicates are other
        // monitors, not extra copies to move in lockstep.
        let Some(target_pos) = self.monitors.iter().position(|m| m.id == monitor) else {
            return Err(format!("no monitor {monitor}"));
        };
        let previous = self.monitors[target_pos].workspace;
        if previous == workspace {
            return Ok(());
        }
        // Swap with the first other monitor showing the
        // target. Extra monitors showing it too (a hostile or
        // partially restored snapshot) must not all swap to
        // `previous` or all keep the target: each extra moves
        // to a workspace nobody shows when one exists, else
        // to `previous` (duplicate then unavoidable: fewer
        // workspaces than monitors).
        let shown: HashSet<u64> = self.monitors.iter().map(|m| m.workspace).collect();
        // Dedupe: a duplicated workspace record must not
        // hand the same free workspace to two monitors.
        let mut free_seen: HashSet<u64> = HashSet::new();
        let dup_workspaces = Self::duplicate_ids(self.workspaces.iter().map(|w| w.id));
        let free: Vec<u64> = self
            .workspaces
            .iter()
            .map(|w| w.id)
            .filter(|id| {
                !shown.contains(id) && !dup_workspaces.contains(id) && free_seen.insert(*id)
            })
            .collect();
        // `previous` is only a valid swap destination when
        // it is a real, unambiguous workspace. A target
        // monitor showing a forged/missing workspace must
        // not strand the other monitor on that same missing
        // workspace via the swap.
        let previous_usable =
            self.workspace(previous).is_some() && !self.ambiguous_workspace(previous);
        let mut next_free = 0usize;
        let mut swapped = false;
        for (pos, m) in self.monitors.iter_mut().enumerate() {
            if pos == target_pos {
                m.workspace = workspace;
            } else if m.workspace == workspace {
                if !swapped && previous_usable {
                    m.workspace = previous;
                    swapped = true;
                } else if next_free < free.len() {
                    m.workspace = free[next_free];
                    next_free += 1;
                } else if previous_usable {
                    m.workspace = previous;
                }
                // Else: no usable workspace to move this
                // monitor to; it keeps showing the target
                // (duplicate-shown, but not stranded on a
                // workspace that does not exist).
            }
        }
        // Focus follows the workspace: most recent visible window.
        self.focus_mru_fallback(None);
        Ok(())
    }

    pub fn set_layout(&mut self, workspace: u64, layout: LayoutKind) -> Result<(), String> {
        if self.ambiguous_workspace(workspace) {
            return Err(format!(
                "ambiguous duplicate workspace id {workspace}; refusing"
            ));
        }
        let ws = self
            .workspaces
            .iter_mut()
            .find(|w| w.id == workspace)
            .ok_or_else(|| format!("no workspace {workspace}"))?;
        ws.layout = layout;
        self.retile(workspace);
        Ok(())
    }

    // ----- windows -----
    pub fn add_window(
        &mut self,
        title: &str,
        app: &str,
        workspace: u64,
        monitor: u64,
    ) -> Result<u64, String> {
        if self.windows.len() >= MAX_WINDOWS {
            return Err(format!("window limit ({MAX_WINDOWS}) reached"));
        }
        if self.ambiguous_workspace(workspace) {
            return Err(format!(
                "ambiguous duplicate workspace id {workspace}; refusing"
            ));
        }
        if self.ambiguous_monitor(monitor) {
            return Err(format!(
                "ambiguous duplicate monitor id {monitor}; refusing"
            ));
        }
        if self.workspace(workspace).is_none() {
            return Err(format!("no workspace {workspace}"));
        }
        let Some(mon) = self.monitor(monitor).cloned() else {
            return Err(format!("no monitor {monitor}"));
        };
        let id = self.alloc_id();
        let layout = self
            .workspace(workspace)
            .map(|w| w.layout)
            .unwrap_or(LayoutKind::Floating);
        let floating_count = self
            .windows
            .iter()
            .filter(|w| w.workspace == workspace && w.placement == Placement::Floating)
            .count();
        let rect = cascade_rect(mon.work_area, floating_count, 880, 560);
        self.windows.push(Window {
            id,
            title: sanitize_display_text(title, MAX_TITLE_CHARS),
            app: sanitize_display_text(app, MAX_APP_CHARS),
            workspace,
            monitor,
            state: WindowState::Normal,
            prev_state: WindowState::Normal,
            placement: if layout == LayoutKind::Floating {
                Placement::Floating
            } else {
                Placement::Tiled
            },
            rect,
            restore_rect: rect,
            min_w: 320,
            min_h: 200,
            always_on_top: false,
            sticky: false,
            urgent: false,
        });
        self.z_order.push(id);
        self.retile(workspace);
        // Focus refuses a window on a workspace its monitor is
        // not showing; the window still belongs in the MRU
        // (least-recent end) so Alt-Tab/persist see it.
        if !self.focus(id) && !self.mru.contains(&id) {
            self.mru.push(id);
        }
        Ok(id)
    }

    /// Insert or update a host-owned window, preserving its
    /// external id. State flags map onto the state machine
    /// directly (no focus repair: the host WM owns focus, the
    /// sync layer sets it from the active window). Placement
    /// is Floating because we did not tile this window.
    ///
    /// Returns true when the record was applied, false when
    /// it was refused whole (hostile/contradictory record,
    /// a new window past [`MAX_WINDOWS`], or a duplicated
    /// existing id, where updating only the first record
    /// would target the wrong window). Updates to an
    /// existing window are applied even at the cap.
    pub fn upsert_external_window(&mut self, ext: ExternalWindow) -> bool {
        // Refuse hostile records whole (no partial update):
        // id 0 is the missing sentinel; an unknown workspace
        // or monitor cannot be placed; more than one of
        // minimized/maximized/fullscreen is a contradictory
        // state the single-state machine cannot represent
        // (priority-guessing would silently pick one); and
        // ids share one allocation space, so an id colliding
        // with a workspace or monitor is not a window id.
        let state_flags = [ext.minimized, ext.maximized, ext.fullscreen]
            .iter()
            .filter(|f| **f)
            .count();
        if ext.id == 0
            || self.ambiguous_workspace(ext.workspace)
            || self.ambiguous_monitor(ext.monitor)
            || self.workspace(ext.workspace).is_none()
            || self.monitor(ext.monitor).is_none()
            || state_flags > 1
            || self.workspaces.iter().any(|w| w.id == ext.id)
            || self.monitors.iter().any(|m| m.id == ext.id)
        {
            return false;
        }
        let existing = self.windows.iter().filter(|w| w.id == ext.id).count();
        if existing > 1 || (existing == 0 && self.windows.len() >= MAX_WINDOWS) {
            return false;
        }
        // Keep model-allocated ids clear of external ids.
        if ext.id >= self.next_id {
            self.next_id = ext.id.wrapping_add(1);
        }
        let state = if ext.minimized {
            WindowState::Minimized
        } else if ext.fullscreen {
            WindowState::Fullscreen
        } else if ext.maximized {
            WindowState::Maximized
        } else {
            WindowState::Normal
        };
        let is_focused = self.focused == Some(ext.id);
        let title = sanitize_display_text(&ext.title, MAX_TITLE_CHARS);
        let app = sanitize_display_text(&ext.app, MAX_APP_CHARS);
        if existing == 1 {
            let (old_workspace, old_monitor, old_placement) = {
                let w = self.window(ext.id).expect("one existing record");
                (w.workspace, w.monitor, w.placement)
            };
            {
                let w = self.window_mut(ext.id).expect("one existing record");
                w.title = title;
                w.app = app;
                w.workspace = ext.workspace;
                w.monitor = ext.monitor;
                if let Some(rect) = ext.rect {
                    let rect = rect.sanitized();
                    // A maximized/fullscreen rect is not a
                    // restore rect: overwriting restore_rect
                    // with it made un-maximizing restore to
                    // full size. Entering max/fullscreen
                    // remembers the pre-state rect; staying
                    // there preserves the remembered one.
                    match state {
                        WindowState::Maximized | WindowState::Fullscreen => {
                            if !matches!(w.state, WindowState::Maximized | WindowState::Fullscreen)
                            {
                                w.restore_rect = w.rect;
                            }
                        }
                        _ => w.restore_rect = rect,
                    }
                    w.rect = rect;
                }
                w.sticky = ext.sticky;
                w.urgent = ext.urgent && !is_focused;
                w.always_on_top = ext.always_on_top;
                if state == WindowState::Minimized && w.state != WindowState::Minimized {
                    w.prev_state = w.state;
                }
                w.state = state;
                w.placement = Placement::Floating;
            }
            // A workspace/monitor move (or leaving the tiled
            // set for Floating) changes both sides' tiles.
            if old_workspace != ext.workspace
                || old_monitor != ext.monitor
                || old_placement == Placement::Tiled
            {
                self.retile(old_workspace);
                if ext.workspace != old_workspace {
                    self.retile(ext.workspace);
                }
            }
            // An external update must not strand focus on a
            // now-minimized/hidden window (proof23), matching
            // move/set_state repair — including falling back
            // to the most recent visible window, not just
            // clearing focus.
            if is_focused && !self.window(ext.id).is_some_and(|w| self.is_visible(w)) {
                self.focus_mru_fallback(Some(ext.id));
            }
            return true;
        }
        let cascade = self
            .monitor(ext.monitor)
            .map(|m| cascade_rect(m.work_area, self.windows.len(), 880, 560))
            .unwrap_or(Geo::new(0, 0, 880, 560));
        let rect = ext.rect.map(|r| r.sanitized()).unwrap_or(cascade);
        // A new maximized/fullscreen window's restore rect
        // is a plausible normal rect, not its full-size rect.
        let restore_rect = match state {
            WindowState::Maximized | WindowState::Fullscreen => cascade,
            _ => rect,
        };
        self.windows.push(Window {
            id: ext.id,
            title,
            app,
            workspace: ext.workspace,
            monitor: ext.monitor,
            state,
            prev_state: WindowState::Normal,
            placement: Placement::Floating,
            rect,
            restore_rect,
            min_w: 320,
            min_h: 200,
            always_on_top: ext.always_on_top,
            sticky: ext.sticky,
            // A dangling `focused` naming this new window
            // must not leave it focused and urgent at once.
            urgent: ext.urgent && !is_focused,
        });
        self.z_order.push(ext.id);
        if !self.mru.contains(&ext.id) {
            self.mru.push(ext.id);
        }
        true
    }

    /// Mark a window urgent (demands attention). The focused
    /// window never becomes urgent; focusing clears urgency.
    pub fn set_urgent(&mut self, id: u64, urgent: bool) {
        if self.ambiguous_window(id) {
            return;
        }
        if urgent && self.focused == Some(id) {
            return;
        }
        if let Some(w) = self.window_mut(id) {
            w.urgent = urgent;
        }
    }

    /// Remove a window from the model. The agent API and the UI
    /// both gate this behind explicit confirmation; the model
    /// itself just removes and repairs focus/MRU/z-order.
    pub fn close_window(&mut self, id: u64) -> Result<Window, String> {
        if self.ambiguous_window(id) {
            return Err(format!("ambiguous duplicate window id {id}; refusing"));
        }
        let pos = self
            .windows
            .iter()
            .position(|w| w.id == id)
            .ok_or_else(|| format!("no window {id}"))?;
        let gone = self.windows.remove(pos);
        self.mru.retain(|x| *x != id);
        self.z_order.retain(|x| *x != id);
        if self.focused == Some(id) {
            self.focus_mru_fallback(Some(id));
        }
        self.retile(gone.workspace);
        Ok(gone)
    }

    pub fn move_window_to_workspace(&mut self, id: u64, workspace: u64) -> Result<(), String> {
        if self.ambiguous_window(id) {
            return Err(format!("ambiguous duplicate window id {id}; refusing"));
        }
        // Remy #1321: duplicated target id must refuse, not
        // land on the first twin's layout/home.
        if self.ambiguous_workspace(workspace) {
            return Err(format!(
                "ambiguous duplicate workspace id {workspace}; refusing"
            ));
        }
        if self.workspace(workspace).is_none() {
            return Err(format!("no workspace {workspace}"));
        }
        let old = {
            let w = self
                .window_mut(id)
                .ok_or_else(|| format!("no window {id}"))?;
            let old = w.workspace;
            w.workspace = workspace;
            if w.placement == Placement::Snapped(SnapZone::Maximize) {
                w.placement = Placement::Tiled;
            }
            old
        };
        self.retile(old);
        self.retile(workspace);
        // Moving the focused window to a hidden workspace
        // does not follow it (the user stays): focus repairs
        // to the most recent visible window instead of
        // staying on an invisible one. Sticky windows stay
        // visible and keep focus.
        self.repair_focus_if_invisible();
        Ok(())
    }

    pub fn move_window_to_monitor(&mut self, id: u64, monitor: u64) -> Result<(), String> {
        if self.ambiguous_window(id) {
            return Err(format!("ambiguous duplicate window id {id}; refusing"));
        }
        if self.ambiguous_monitor(monitor) {
            return Err(format!(
                "ambiguous duplicate monitor id {monitor}; refusing"
            ));
        }
        let target = self
            .monitor(monitor)
            .cloned()
            .ok_or_else(|| format!("no monitor {monitor}"))?;
        // The window lands on the workspace the target
        // monitor shows; if that workspace does not exist
        // the move would strand it invisibly. Refuse before
        // mutating anything.
        if self.ambiguous_workspace(target.workspace) {
            return Err(format!(
                "monitor {monitor} shows ambiguous duplicate workspace {}; refusing",
                target.workspace
            ));
        }
        if self.workspace(target.workspace).is_none() {
            return Err(format!(
                "monitor {monitor} shows missing workspace {}",
                target.workspace
            ));
        }
        if let Some(w) = self.window(id) {
            if self.ambiguous_monitor(w.monitor) {
                return Err(format!(
                    "ambiguous duplicate source monitor id {}; refusing",
                    w.monitor
                ));
            }
        }
        let (old_ws, from_area) = {
            let w = self.window(id).ok_or_else(|| format!("no window {id}"))?;
            let from = self
                .monitor(w.monitor)
                .map(|m| m.work_area)
                .unwrap_or(target.work_area);
            (w.workspace, from)
        };
        let gap = self.layout_cfg.gap;
        {
            let w = self.window_mut(id).expect("checked above");
            w.monitor = monitor;
            w.restore_rect = remap_rect(w.restore_rect, from_area, target.work_area);
            // Maximized/fullscreen/snapped geometry is
            // defined by the monitor: resize to the target
            // area instead of proportionally remapping a
            // full-size rect into a smaller/larger one.
            w.rect = match w.state {
                WindowState::Maximized => target.work_area,
                WindowState::Fullscreen => target.rect,
                _ => match w.placement {
                    Placement::Snapped(zone) if zone != SnapZone::Maximize => {
                        snap_rect(zone, target.work_area, gap)
                    }
                    _ => remap_rect(w.rect, from_area, target.work_area),
                },
            };
            // Land on the workspace that monitor is showing.
            w.workspace = target.workspace;
        }
        self.retile(old_ws);
        self.retile(target.workspace);
        self.repair_focus_if_invisible();
        Ok(())
    }

    /// Recompute tiled rects for one workspace (per monitor: a
    /// workspace's tiled windows tile in their own monitor's
    /// work area). Floating/snapped/maximized/fullscreen and
    /// minimized windows are left alone.
    ///
    /// Returns how many windows were actually placed. A
    /// layout pass places at most [`MAX_TILES`] windows per
    /// monitor; tiled windows past that keep their previous
    /// rect, and the shortfall is visible here (placed <
    /// tiled count) instead of being silently dropped. A
    /// missing or Floating-layout workspace places 0.
    pub fn retile(&mut self, workspace: u64) -> usize {
        if self.ambiguous_workspace(workspace) {
            return 0;
        }
        let Some(layout) = self.workspace(workspace).map(|w| w.layout) else {
            return 0;
        };
        if layout == LayoutKind::Floating {
            return 0;
        }
        let dup_windows = Self::duplicate_ids(self.windows.iter().map(|w| w.id));
        let dup_monitors = Self::duplicate_ids(self.monitors.iter().map(|m| m.id));
        let mut by_monitor: HashMap<u64, Vec<u64>> = HashMap::new();
        for w in &self.windows {
            if w.workspace == workspace
                && w.placement == Placement::Tiled
                && w.state == WindowState::Normal
                && !dup_windows.contains(&w.id)
                && !dup_monitors.contains(&w.monitor)
            {
                by_monitor.entry(w.monitor).or_default().push(w.id);
            }
        }
        // First-record index per id, so assigning rects is
        // not a linear window search per tile.
        let mut pos_by_id: HashMap<u64, usize> = HashMap::new();
        for (pos, w) in self.windows.iter().enumerate() {
            pos_by_id.entry(w.id).or_insert(pos);
        }
        let cfg = self.layout_cfg;
        let mut placed = 0usize;
        for (monitor, ids) in by_monitor {
            let Some(area) = self.monitor(monitor).map(|m| m.work_area) else {
                continue;
            };
            let rects = layout_rects(layout, area, ids.len(), &cfg);
            for (id, rect) in ids.iter().zip(rects) {
                if let Some(&pos) = pos_by_id.get(id) {
                    self.windows[pos].rect = rect;
                    placed += 1;
                }
            }
        }
        placed
    }

    /// Retile every workspace; returns the total placed.
    pub fn retile_all(&mut self) -> usize {
        // Dedupe first: a forged workspace list repeating
        // one id made every repeat re-scan all windows.
        // chief1141: distinct forged ids were just as
        // quadratic (each retile re-indexes every window),
        // so only the first MAX_WORKSPACES distinct
        // workspaces retile — a real model never holds
        // more, and retile(id) stays available per id.
        let mut seen: HashSet<u64> = HashSet::new();
        let ids: Vec<u64> = self
            .workspaces
            .iter()
            .map(|w| w.id)
            .filter(|id| seen.insert(*id))
            .take(MAX_WORKSPACES)
            .collect();
        ids.into_iter().map(|id| self.retile(id)).sum()
    }

    pub fn set_floating(&mut self, id: u64, floating: bool) -> Result<(), String> {
        if self.ambiguous_window(id) {
            return Err(format!("ambiguous duplicate window id {id}; refusing"));
        }
        // wm7: floating clamps into the monitor work area; a
        // duplicated monitor id must not pick the first twin.
        if floating {
            if let Some(w) = self.window(id) {
                if self.ambiguous_monitor(w.monitor) {
                    return Err(format!(
                        "ambiguous duplicate monitor id {}; refusing",
                        w.monitor
                    ));
                }
            }
        }
        let ws = {
            let w = self
                .window_mut(id)
                .ok_or_else(|| format!("no window {id}"))?;
            if floating {
                if matches!(w.state, WindowState::Maximized | WindowState::Fullscreen) {
                    // Floating a maximized/fullscreen window
                    // exits that state at its restore rect,
                    // not at full-monitor size.
                    w.rect = w.restore_rect;
                    w.state = WindowState::Normal;
                } else if w.placement == Placement::Tiled {
                    // Pop out at a sensible size, centred on tile.
                    let (cx, cy) = w.rect.center();
                    w.rect = Geo::new(cx.saturating_sub(440), cy.saturating_sub(280), 880, 560);
                }
                w.placement = Placement::Floating;
            } else {
                w.placement = Placement::Tiled;
            }
            w.workspace
        };
        if floating {
            let area = self
                .window(id)
                .and_then(|w| self.monitor(w.monitor))
                .map(|m| m.work_area);
            if let (Some(area), Some(w)) = (area, self.window_mut(id)) {
                w.rect = w.rect.clamped_inside(area);
                // The popped-out rect is the Normal geometry
                // minimize/restore must return to (wm5),
                // unless this float exited maximize/
                // fullscreen, whose restore rect is already
                // the pre-state geometry now in `rect` too.
                if w.state == WindowState::Normal {
                    w.restore_rect = w.rect;
                }
            }
        }
        self.retile(ws);
        Ok(())
    }

    pub fn snap(&mut self, id: u64, zone: SnapZone) -> Result<(), String> {
        if self.ambiguous_window(id) {
            return Err(format!("ambiguous duplicate window id {id}; refusing"));
        }
        let area = {
            let w = self.window(id).ok_or_else(|| format!("no window {id}"))?;
            // Snap must not silently un-minimize or exit
            // fullscreen: that made a minimized window visible
            // without focus repair and stranded restore_rect
            // (set_state(Normal) then no-ops). Restore first.
            if matches!(w.state, WindowState::Minimized | WindowState::Fullscreen) {
                return Err(format!(
                    "window {id} is {:?}; restore it before snapping",
                    w.state
                ));
            }
            if self.ambiguous_monitor(w.monitor) {
                return Err(format!(
                    "ambiguous duplicate monitor id {}; refusing",
                    w.monitor
                ));
            }
            self.monitor(w.monitor)
                .map(|m| m.work_area)
                .ok_or("window has no monitor")?
        };
        let gap = self.layout_cfg.gap;
        let ws = {
            let w = self.window_mut(id).expect("checked above");
            // Only leaving a non-snapped Normal placement
            // saves restore geometry (wm5): snap Left ->
            // snap Right must keep the pre-snap rect, not
            // overwrite it with the Left snap rect.
            if !matches!(w.placement, Placement::Snapped(_)) && w.state == WindowState::Normal {
                w.restore_rect = w.rect;
            }
            w.placement = Placement::Snapped(zone);
            w.state = if zone == SnapZone::Maximize {
                WindowState::Maximized
            } else {
                WindowState::Normal
            };
            w.rect = snap_rect(zone, area, gap);
            w.workspace
        };
        self.retile(ws);
        Ok(())
    }

    /// Apply a named snap layout to the first N windows of a
    /// workspace in MRU order, so the focused window takes
    /// the main zone. Floating windows opted out of tiling
    /// and are skipped; extra windows keep their placement.
    pub fn apply_snap_layout(
        &mut self,
        workspace: u64,
        layout: SnapLayout,
    ) -> Result<usize, String> {
        if self.ambiguous_workspace(workspace) {
            return Err(format!(
                "ambiguous duplicate workspace id {workspace}; refusing"
            ));
        }
        if self.workspace(workspace).is_none() {
            return Err(format!("no workspace {workspace}"));
        }
        // A forged MRU repeating one id is one window, not
        // a full layout (proof22): dedupe before counting —
        // and before taking zone slots, or the duplicate
        // crowds a distinct window out (proof23).
        let mut by_id: HashMap<u64, &Window> = HashMap::new();
        for w in &self.windows {
            by_id.entry(w.id).or_insert(w);
        }
        let mut seen = HashSet::new();
        let ids: Vec<u64> = self
            .mru
            .iter()
            .copied()
            .filter(|id| seen.insert(*id))
            .filter(|id| {
                by_id.get(id).is_some_and(|w| {
                    w.workspace == workspace
                        && w.state != WindowState::Minimized
                        && w.placement != Placement::Floating
                })
            })
            .take(layout.zones().len())
            .collect();
        // Prevalidate every target (proof14): a fullscreen
        // window later in MRU errored after earlier windows
        // were already snapped — partial apply + Err.
        for id in &ids {
            if self.ambiguous_window(*id) {
                return Err(format!("ambiguous duplicate window id {id}; refusing"));
            }
            let w = self.window(*id).ok_or_else(|| format!("no window {id}"))?;
            if self.ambiguous_monitor(w.monitor) {
                return Err(format!(
                    "ambiguous duplicate monitor id {}; refusing",
                    w.monitor
                ));
            }
            if matches!(w.state, WindowState::Minimized | WindowState::Fullscreen) {
                return Err(format!(
                    "window {id} is {:?}; restore it before snapping",
                    w.state
                ));
            }
            if self.monitor(w.monitor).is_none() {
                return Err("window has no monitor".into());
            }
        }
        for (id, zone) in ids.iter().zip(layout.zones()) {
            self.snap(*id, *zone)?;
        }
        Ok(ids.len())
    }

    // ----- state machine -----
    /// Minimize / maximize / fullscreen / restore transitions.
    /// Rules: fullscreen must be exited before minimize;
    /// restore returns to `prev_state`; maximizing a maximized
    /// window restores it (toggle).
    pub fn set_state(&mut self, id: u64, target: WindowState) -> Result<(), String> {
        if self.ambiguous_window(id) {
            return Err(format!("ambiguous duplicate window id {id}; refusing"));
        }
        let gap = self.layout_cfg.gap;
        let (ws, area, full) = {
            let w = self.window(id).ok_or_else(|| format!("no window {id}"))?;
            if self.ambiguous_monitor(w.monitor) {
                return Err(format!(
                    "ambiguous duplicate monitor id {}; refusing",
                    w.monitor
                ));
            }
            let mon = self.monitor(w.monitor).ok_or("window has no monitor")?;
            (w.workspace, mon.work_area, mon.rect)
        };
        {
            let w = self.window_mut(id).expect("checked above");
            match (w.state, target) {
                // Same-state is not a no-op success on forged
                // state (proof24): repair geometry here and
                // focus below, then retile.
                (cur, t) if cur == t => match t {
                    WindowState::Maximized => w.rect = area,
                    WindowState::Fullscreen => w.rect = full,
                    _ => {}
                },
                (WindowState::Fullscreen, WindowState::Minimized) => {
                    return Err("exit fullscreen before minimizing".into());
                }
                (_, WindowState::Minimized) => {
                    w.prev_state = w.state;
                    w.state = WindowState::Minimized;
                }
                (WindowState::Minimized, WindowState::Normal) => {
                    w.state = if w.prev_state == WindowState::Minimized {
                        WindowState::Normal
                    } else {
                        w.prev_state
                    };
                    match w.state {
                        WindowState::Normal => {
                            // A snapped window returns to its snap
                            // geometry, not the pre-snap rect it
                            // keeps for unsnap.
                            w.rect = match w.placement {
                                Placement::Snapped(zone) if zone != SnapZone::Maximize => {
                                    snap_rect(zone, area, gap)
                                }
                                _ => w.restore_rect,
                            };
                        }
                        // Restoring into Maximized/Fullscreen must
                        // apply that state's geometry, not keep
                        // whatever (possibly forged/restored)
                        // small rect the minimized window carried.
                        WindowState::Maximized => w.rect = area,
                        WindowState::Fullscreen => w.rect = full,
                        WindowState::Minimized => {}
                    }
                }
                (_, WindowState::Normal) => {
                    // From Maximized/Fullscreen (or prev-state return).
                    w.state = WindowState::Normal;
                    w.rect = w.restore_rect;
                    if w.placement == Placement::Snapped(SnapZone::Maximize) {
                        w.placement = Placement::Floating;
                    }
                }
                (_, WindowState::Maximized) => {
                    if w.state == WindowState::Normal {
                        w.restore_rect = w.rect;
                    }
                    w.prev_state = WindowState::Normal;
                    w.state = WindowState::Maximized;
                    w.rect = area;
                }
                (_, WindowState::Fullscreen) => {
                    if w.state == WindowState::Normal {
                        w.restore_rect = w.rect;
                    }
                    w.prev_state = w.state;
                    w.state = WindowState::Fullscreen;
                    w.rect = full;
                }
            }
        }
        if target == WindowState::Minimized && self.focused == Some(id) {
            self.focus_mru_fallback(Some(id));
        }
        self.retile(ws);
        Ok(())
    }

    pub fn toggle_maximize(&mut self, id: u64) -> Result<(), String> {
        let cur = self
            .window(id)
            .ok_or_else(|| format!("no window {id}"))?
            .state;
        self.set_state(
            id,
            if cur == WindowState::Maximized {
                WindowState::Normal
            } else {
                WindowState::Maximized
            },
        )
    }

    // ----- focus -----
    pub fn focus(&mut self, id: u64) -> bool {
        if self.ambiguous_window(id) {
            return false;
        }
        let Some(w) = self.window(id) else {
            return false;
        };
        // Refuse a window on a workspace its monitor is not
        // showing (sticky excepted, unknown monitor included):
        // keyboard focus must not rest on an invisible window.
        // Checked before any mutation, so state — including a
        // minimized hidden window's state — is untouched.
        // Callers that mean "go there" switch workspace first
        // (Alt-Tab commit, shell adapter focus). A minimized
        // window on the shown workspace still restores below.
        let shown = !self.ambiguous_monitor(w.monitor)
            && self
                .monitor(w.monitor)
                .is_some_and(|m| w.sticky || m.workspace == w.workspace);
        if !shown {
            return false;
        }
        if w.state == WindowState::Minimized {
            // Focusing a minimized window restores it (taskbar /
            // Alt-Tab convention).
            let _ = self.set_state(id, WindowState::Normal);
        }
        if let Some(w) = self.window_mut(id) {
            w.urgent = false;
        }
        self.focused = Some(id);
        self.mru.retain(|x| *x != id);
        self.mru.insert(0, id);
        self.z_order.retain(|x| *x != id);
        // Always-on-top windows stay above the newly focused
        // one. Index the flag once: a window lookup per
        // z-order entry made focus quadratic.
        let mut on_top_by_id: HashMap<u64, bool> = HashMap::new();
        for w in &self.windows {
            on_top_by_id.entry(w.id).or_insert(w.always_on_top);
        }
        let insert_at = self
            .z_order
            .iter()
            .rposition(|x| !on_top_by_id.get(x).copied().unwrap_or(false))
            .map(|i| i + 1)
            .unwrap_or(0);
        let on_top = on_top_by_id.get(&id).copied().unwrap_or(false);
        if on_top {
            self.z_order.push(id);
        } else {
            self.z_order.insert(insert_at, id);
        }
        true
    }

    /// Topmost visible window at a point, if any.
    pub fn window_at(&self, px: i32, py: i32) -> Option<u64> {
        // Index once instead of a window+monitor lookup per
        // z-order entry (pointer-move hot path).
        let mut by_id: HashMap<u64, &Window> = HashMap::new();
        let mut dup_windows: HashSet<u64> = HashSet::new();
        for w in &self.windows {
            if by_id.insert(w.id, w).is_some() {
                dup_windows.insert(w.id);
            }
        }
        let mut shown: HashMap<u64, u64> = HashMap::new();
        let mut dup_monitors: HashSet<u64> = HashSet::new();
        for m in &self.monitors {
            if shown.insert(m.id, m.workspace).is_some() {
                dup_monitors.insert(m.id);
            }
        }
        // An ambiguous id under the pointer is not a focus
        // target: returning it made pointer-focus call a
        // `focus` that refuses, leaving stale focus in place.
        self.z_order.iter().rev().copied().find(|id| {
            !dup_windows.contains(id)
                && by_id.get(id).is_some_and(|w| {
                    w.state != WindowState::Minimized
                        && !dup_monitors.contains(&w.monitor)
                        && shown
                            .get(&w.monitor)
                            .is_some_and(|ws| w.sticky || *ws == w.workspace)
                        && w.rect.contains(px, py)
                })
        })
    }

    /// Pointer moved. Behaviour depends on the focus policy;
    /// `now_ms` drives the delayed policy (call `tick` to apply).
    pub fn pointer_moved(&mut self, px: i32, py: i32, now_ms: i64) {
        match self.focus_policy {
            FocusPolicy::ClickToFocus => {}
            FocusPolicy::FollowsMouse => match self.window_at(px, py) {
                Some(id) => {
                    self.focus(id);
                }
                None => self.focused = None,
            },
            FocusPolicy::Sloppy => {
                if let Some(id) = self.window_at(px, py) {
                    self.focus(id);
                }
            }
            FocusPolicy::FollowsMouseDelayed => match self.window_at(px, py) {
                Some(id) if Some(id) != self.focused => {
                    if self.pending_focus.map(|(p, _)| p) != Some(id) {
                        self.pending_focus = Some((id, now_ms));
                    }
                }
                _ => self.pending_focus = None,
            },
        }
    }

    /// Apply a matured delayed-focus. Returns true if focus moved.
    pub fn tick(&mut self, now_ms: i64, delay_ms: i64) -> bool {
        if let Some((id, since)) = self.pending_focus {
            if now_ms.saturating_sub(since) >= delay_ms.max(0) {
                self.pending_focus = None;
                return self.focus(id);
            }
        }
        false
    }

    /// Directional focus (Super+H/J/K/L): nearest visible window
    /// centre in that direction from the focused window.
    pub fn focus_direction(&mut self, dir: Direction) -> Option<u64> {
        if self.focused.is_some_and(|id| self.ambiguous_window(id)) {
            return None;
        }
        let cur = self.focused.and_then(|id| self.window(id))?;
        let (cx, cy) = cur.rect.center();
        let mut best: Option<(i64, u64)> = None;
        for w in self.visible_windows() {
            if w.id == cur.id {
                continue;
            }
            let (x, y) = w.rect.center();
            // i64: centres at opposite i32 extremes overflowed i32.
            let (dx, dy) = (x as i64 - cx as i64, y as i64 - cy as i64);
            let primary = match dir {
                Direction::Left => -dx,
                Direction::Right => dx,
                Direction::Up => -dy,
                Direction::Down => dy,
            };
            if primary <= 0 {
                continue;
            }
            let secondary = match dir {
                Direction::Left | Direction::Right => dy.abs(),
                Direction::Up | Direction::Down => dx.abs(),
            };
            // Prefer aligned windows: penalise off-axis distance.
            let score = primary.saturating_add(2i64.saturating_mul(secondary));
            if best.is_none_or(|(s, _)| score < s) {
                best = Some((score, w.id));
            }
        }
        let (_, id) = best?;
        // wm7: focus can refuse (duplicate id/monitor); do not
        // report a focus that never happened.
        self.focus(id).then_some(id)
    }

    /// If focus points at a closed or hidden (non-minimized)
    /// window, move it to the most recent visible window
    /// (MRU order, duplicates/closed ids skipped) or clear
    /// it. Used after migrations that can hide the focused
    /// window; never steals focus from a visible one.
    pub fn repair_focus_if_invisible(&mut self) {
        let Some(id) = self.focused else { return };
        // A minimized focused window may be host-owned focus
        // (EWMH active window); migrations do not steal it.
        if self
            .window(id)
            .is_some_and(|w| w.state == WindowState::Minimized || self.is_visible(w))
        {
            return;
        }
        self.focus_mru_fallback(Some(id));
    }

    // ----- Alt-Tab -----
    /// Begin a switcher session over MRU order. With
    /// `current_workspace_only`, windows on hidden workspaces are
    /// excluded. Cursor starts on the previous window (index 1)
    /// so a quick Alt-Tab toggles, like every desktop.
    pub fn alt_tab_begin(&self, current_workspace_only: bool) -> AltTabSession {
        // Hostile snapshot rules: duplicate MRU ids collapse
        // to first occurrence, closed ids drop, duplicate
        // window records are one window (first wins, matching
        // `window()`), and live windows missing from the MRU
        // (restored/forged model) append in snapshot order
        // instead of being unreachable by Alt-Tab. Minimized
        // windows stay in the order (commit restores them).
        // Index once: order.contains + a window/monitor
        // lookup per MRU/window entry was quadratic.
        let mut by_id: HashMap<u64, &Window> = HashMap::new();
        for w in &self.windows {
            by_id.entry(w.id).or_insert(w);
        }
        let mut shown: HashMap<u64, u64> = HashMap::new();
        for m in &self.monitors {
            shown.entry(m.id).or_insert(m.workspace);
        }
        let in_scope = |w: &Window| {
            !current_workspace_only
                || w.sticky
                || shown.get(&w.monitor).is_some_and(|ws| *ws == w.workspace)
        };
        let mut order: Vec<u64> = Vec::new();
        let mut seen: HashSet<u64> = HashSet::new();
        for id in &self.mru {
            if seen.insert(*id) {
                if let Some(w) = by_id.get(id) {
                    if in_scope(w) {
                        order.push(*id);
                    }
                }
            }
        }
        for w in &self.windows {
            if !seen.contains(&w.id) && in_scope(w) {
                // Skip a duplicate record whose first record
                // was out of scope: one id, one verdict.
                if by_id.get(&w.id).is_some_and(|first| in_scope(first)) {
                    seen.insert(w.id);
                    order.push(w.id);
                }
            }
        }
        AltTabSession {
            index: if order.len() > 1 { 1 } else { 0 },
            order,
        }
    }

    /// Commit: focus the selected window, switching its monitor
    /// to its workspace first if needed. Returns the window id.
    pub fn alt_tab_commit(&mut self, session: &AltTabSession) -> Option<u64> {
        let id = session.selected()?;
        let (monitor, workspace, sticky) = {
            let w = self.window(id)?;
            (w.monitor, w.workspace, w.sticky)
        };
        // An orphan window (missing monitor, or non-sticky on
        // a missing workspace) has nowhere to be shown:
        // refuse instead of focusing an invisible window and
        // reporting success. Sticky windows only need their
        // monitor.
        if self.monitor(monitor).is_none() || (!sticky && self.workspace(workspace).is_none()) {
            return None;
        }
        // wm7: prevalidate ambiguity before switching workspace;
        // a refused focus must not leave a side effect behind.
        if self.ambiguous_window(id)
            || self.ambiguous_monitor(monitor)
            || (!sticky && self.ambiguous_workspace(workspace))
        {
            return None;
        }
        if !sticky {
            self.switch_workspace(monitor, workspace).ok()?;
        }
        if self.focus(id) {
            Some(id)
        } else {
            None
        }
    }
}

/// Seeded demo desktop: two monitors, four workspaces, a mix of
/// tiled/floating/snapped/minimized windows. Labelled demo data;
/// nothing here is read from a real compositor.
pub fn demo_wm() -> Wm {
    let mut wm = Wm::new();
    let ws1 = wm.workspaces[0].id;
    wm.rename_workspace(ws1, "1 · Code").ok();
    let ws2 = wm.create_workspace("2 · Web").expect("ws2");
    let ws3 = wm.create_workspace("3 · Chat").expect("ws3");
    let ws4 = wm.create_workspace("4 · Media").expect("ws4");
    let primary = wm.primary_monitor().expect("primary").id;
    let second = wm.add_monitor(
        "Second display (model)",
        Geo::new(1920, 0, 1920, 1080),
        Geo::new(1920, 0, 1920, 1040),
        1250,
        false,
        ws2,
    );
    wm.set_layout(ws1, LayoutKind::MasterStack).ok();
    wm.set_layout(ws2, LayoutKind::Bsp).ok();
    wm.set_layout(ws3, LayoutKind::Grid).ok();
    wm.set_layout(ws4, LayoutKind::Floating).ok();

    let editor = wm
        .add_window(
            "main.rs — Crabby Text Editor",
            "Crabby Text Editor",
            ws1,
            primary,
        )
        .unwrap();
    let _term = wm
        .add_window(
            "cargo test — Crabby Terminal",
            "Crabby Terminal",
            ws1,
            primary,
        )
        .unwrap();
    let _files = wm
        .add_window("Documents — CrabbyFiles", "CrabbyFiles", ws1, primary)
        .unwrap();
    let notes = wm
        .add_window("Release notes — Crabby Notes", "Crabby Notes", ws1, primary)
        .unwrap();
    wm.set_floating(notes, true).ok();
    if let Some(w) = wm.window_mut(notes) {
        w.rect = Geo::new(1180, 560, 620, 400);
        w.always_on_top = true;
    }
    let _browser = wm
        .add_window(
            "crabbyfiles.com — Crabby Browser",
            "Crabby Browser",
            ws2,
            second,
        )
        .unwrap();
    let _mail = wm
        .add_window("Inbox — Crabby Mail", "Crabby Mail", ws2, second)
        .unwrap();
    let _chat = wm
        .add_window("Discord — #dev-log", "Discord", ws3, primary)
        .unwrap();
    let _music = wm
        .add_window("Playlist — Crabby Media", "Crabby Media", ws3, primary)
        .unwrap();
    let _paint = wm
        .add_window("poster.png — Crabby Paint", "Crabby Paint", ws3, primary)
        .unwrap();
    let _cal = wm
        .add_window(
            "December — Crabby Calendar",
            "Crabby Calendar",
            ws3,
            primary,
        )
        .unwrap();
    let video = wm
        .add_window("Demo reel — Crabby Media", "Crabby Media", ws4, primary)
        .unwrap();
    wm.snap(video, SnapZone::RightHalf).ok();
    let calc = wm
        .add_window("Crabby Calculator", "Crabby Calculator", ws1, primary)
        .unwrap();
    wm.set_state(calc, WindowState::Minimized).ok();
    wm.focus(editor);
    wm
}

#[cfg(test)]
mod tests {

    #[test]
    fn proof8_snap_geometry_survives_minimize_restore() {
        let mut wm = demo_wm();
        let id = wm.windows[0].id;
        wm.snap(id, SnapZone::LeftHalf).unwrap();
        let snapped = wm.window(id).unwrap().rect;
        wm.set_state(id, WindowState::Minimized).unwrap();
        wm.set_state(id, WindowState::Normal).unwrap();
        let w = wm.window(id).unwrap();
        assert_eq!(w.placement, Placement::Snapped(SnapZone::LeftHalf));
        assert_eq!(w.rect, snapped);
    }

    #[test]
    fn proof8_move_to_hidden_workspace_repairs_focus() {
        let mut wm = demo_wm();
        let editor = wm.windows[0].id;
        wm.focus(editor);
        let ws2 = wm.workspaces[1].id;
        wm.move_window_to_workspace(editor, ws2).unwrap();
        assert!(
            wm.focused != Some(editor) || wm.window(editor).is_some_and(|w| wm.is_visible(w)),
            "focus left on invisible window"
        );
    }
    use super::*;

    fn area() -> Geo {
        Geo::new(0, 0, 1920, 1040)
    }

    fn overlaps(rects: &[Geo]) -> bool {
        for i in 0..rects.len() {
            for j in i + 1..rects.len() {
                if rects[i].intersects(&rects[j]) {
                    return true;
                }
            }
        }
        false
    }

    #[test]
    fn bsp_tiles_without_overlap_and_fills_area() {
        let cfg = LayoutConfig::default();
        for n in 1..=9 {
            let rects = layout_rects(LayoutKind::Bsp, area(), n, &cfg);
            assert_eq!(rects.len(), n);
            assert!(!overlaps(&rects), "bsp n={n} overlaps: {rects:?}");
            for r in &rects {
                assert!(r.x >= cfg.outer_gap && r.right() <= 1920 - cfg.outer_gap + 1);
                assert!(r.w > 50 && r.h > 50, "bsp n={n} tiny tile {r:?}");
            }
        }
        let one = layout_rects(LayoutKind::Bsp, area(), 1, &cfg);
        assert_eq!(one[0], area().inset(cfg.outer_gap));
    }

    #[test]
    fn grid_and_master_stack_tile_cleanly() {
        let cfg = LayoutConfig::default();
        for kind in [LayoutKind::Grid, LayoutKind::MasterStack] {
            for n in 1..=8 {
                let rects = layout_rects(kind, area(), n, &cfg);
                assert_eq!(rects.len(), n, "{kind:?} n={n}");
                assert!(!overlaps(&rects), "{kind:?} n={n} overlaps");
            }
        }
        // Master is wider than the stack at 55%.
        let rects = layout_rects(LayoutKind::MasterStack, area(), 3, &cfg);
        assert!(rects[0].w > rects[1].w);
        assert_eq!(rects[0].h, area().h - 2 * cfg.outer_gap);
        assert_eq!(rects[1].x, rects[2].x);
        // Grid last row stretches to the right edge.
        let rects = layout_rects(LayoutKind::Grid, area(), 5, &cfg);
        assert_eq!(rects[4].right(), 1920 - cfg.outer_gap);
        assert!(layout_rects(LayoutKind::Floating, area(), 4, &cfg).is_empty());
        assert!(layout_rects(LayoutKind::Bsp, area(), 0, &cfg).is_empty());
    }

    #[test]
    fn snap_zones_and_edge_detection() {
        let left = snap_rect(SnapZone::LeftHalf, area(), 10);
        let right = snap_rect(SnapZone::RightHalf, area(), 10);
        assert!(!left.intersects(&right));
        assert_eq!(left.w, right.w);
        assert_eq!(snap_rect(SnapZone::Maximize, area(), 10), area());
        let quad = SnapLayout::Quad.rects(area(), 10);
        assert_eq!(quad.len(), 4);
        assert!(!overlaps(&quad));
        assert_eq!(snap_zone_at(2, 500, area(), 8), Some(SnapZone::LeftHalf));
        assert_eq!(snap_zone_at(1918, 2, area(), 8), Some(SnapZone::TopRight));
        assert_eq!(snap_zone_at(960, 2, area(), 8), Some(SnapZone::Maximize));
        assert_eq!(snap_zone_at(960, 500, area(), 8), None);
        assert_eq!(snap_zone_at(-5, 500, area(), 8), None);
        // Thirds partition the width.
        let thirds = SnapLayout::ThreeColumns.rects(area(), 10);
        assert!(!overlaps(&thirds));
        assert_eq!(thirds[2].right(), 1920 - 10);
    }

    #[test]
    fn snap_layout_previews_tile_without_overlap() {
        // Snap Assist thumbnails draw these rects: every layout
        // must partition the work area, never overlap, and stay
        // inside it, at desktop and small-laptop sizes alike.
        for area in [Geo::new(0, 0, 1920, 1040), Geo::new(0, 0, 1280, 720)] {
            for layout in SnapLayout::ALL {
                let rects = layout.rects(area, 12);
                assert_eq!(rects.len(), layout.zones().len(), "{}", layout.label());
                assert!(!overlaps(&rects), "{} overlaps", layout.label());
                for r in &rects {
                    assert!(r.x >= area.x && r.y >= area.y, "{} escapes", layout.label());
                    assert!(r.right() <= area.right() && r.bottom() <= area.bottom());
                    assert!(r.w > 100 && r.h > 100, "{} zone too small", layout.label());
                }
            }
        }
        // Main + side is asymmetric: main zone wider than side.
        let rects = SnapLayout::MainAndSide.rects(area(), 10);
        assert!(rects[0].w > rects[1].w * 3 / 2);
    }

    #[test]
    fn state_machine_transitions_and_restore() {
        let mut wm = Wm::new();
        let ws = wm.workspaces[0].id;
        let mon = wm.primary_monitor().unwrap().id;
        let id = wm.add_window("A", "App", ws, mon).unwrap();
        let normal_rect = wm.window(id).unwrap().rect;
        wm.set_state(id, WindowState::Maximized).unwrap();
        assert_eq!(
            wm.window(id).unwrap().rect,
            wm.primary_monitor().unwrap().work_area
        );
        wm.toggle_maximize(id).unwrap();
        assert_eq!(wm.window(id).unwrap().state, WindowState::Normal);
        assert_eq!(wm.window(id).unwrap().rect, normal_rect);
        wm.set_state(id, WindowState::Fullscreen).unwrap();
        assert_eq!(
            wm.window(id).unwrap().rect,
            wm.primary_monitor().unwrap().rect
        );
        assert!(wm.set_state(id, WindowState::Minimized).is_err());
        wm.set_state(id, WindowState::Normal).unwrap();
        wm.set_state(id, WindowState::Minimized).unwrap();
        assert!(!wm.is_visible(wm.window(id).unwrap()));
        // Focusing a minimized window restores it.
        assert!(wm.focus(id));
        assert_eq!(wm.window(id).unwrap().state, WindowState::Normal);
        assert!(wm.set_state(9999, WindowState::Normal).is_err());
    }

    #[test]
    fn workspaces_switch_move_and_delete_rules() {
        let mut wm = demo_wm();
        let (ws1, ws2) = (wm.workspaces[0].id, wm.workspaces[1].id);
        let primary = wm.primary_monitor().unwrap().id;
        let second = wm.monitors[1].id;
        // ws2 is shown on the second monitor; switching primary
        // to ws2 swaps the monitors instead of duplicating.
        wm.switch_workspace(primary, ws2).unwrap();
        assert_eq!(wm.monitor(primary).unwrap().workspace, ws2);
        assert_eq!(wm.monitor(second).unwrap().workspace, ws1);
        // Move a window across workspaces; counts follow.
        let before = wm.windows_on(ws2).len();
        let some = wm.windows_on(ws1)[0].id;
        wm.move_window_to_workspace(some, ws2).unwrap();
        assert_eq!(wm.windows_on(ws2).len(), before + 1);
        // Delete rules: non-empty and last workspace refused.
        assert!(wm.delete_workspace(ws2).is_err());
        let empty = wm.create_workspace("scratch").unwrap();
        wm.delete_workspace(empty).unwrap();
        assert!(wm.create_workspace("").is_ok());
        assert!(wm.rename_workspace(ws1, "  ").is_err());
    }

    #[test]
    fn mru_alt_tab_cycle_commit_cancel() {
        let mut wm = Wm::new();
        let ws = wm.workspaces[0].id;
        let mon = wm.primary_monitor().unwrap().id;
        let a = wm.add_window("A", "App", ws, mon).unwrap();
        let b = wm.add_window("B", "App", ws, mon).unwrap();
        let c = wm.add_window("C", "App", ws, mon).unwrap();
        wm.focus(a);
        wm.focus(b);
        assert_eq!(wm.mru, vec![b, a, c]);
        let mut session = wm.alt_tab_begin(false);
        assert_eq!(session.selected(), Some(a)); // quick toggle target
        session.cycle(true);
        assert_eq!(session.selected(), Some(c));
        session.cycle(true);
        assert_eq!(session.selected(), Some(b)); // wraps
        session.cycle(false);
        assert_eq!(session.selected(), Some(c));
        // Cancel = drop the session; focus unchanged.
        assert_eq!(wm.focused, Some(b));
        assert_eq!(wm.alt_tab_commit(&session), Some(c));
        assert_eq!(wm.focused, Some(c));
        assert_eq!(wm.mru[0], c);
    }

    #[test]
    fn focus_policies() {
        let mut wm = demo_wm();
        let editor = wm.focused.unwrap();
        // Click policy: pointer movement never refocuses.
        let other = wm
            .visible_windows()
            .iter()
            .find(|w| w.id != editor && w.placement == Placement::Tiled)
            .map(|w| (w.id, w.rect.center()))
            .unwrap();
        wm.pointer_moved(other.1 .0, other.1 .1, 0);
        assert_eq!(wm.focused, Some(editor));
        // Follows-mouse focuses under pointer, clears over empty.
        wm.focus_policy = FocusPolicy::FollowsMouse;
        wm.pointer_moved(other.1 .0, other.1 .1, 0);
        assert_eq!(wm.focused, Some(other.0));
        // Sloppy keeps focus over empty desktop.
        wm.focus_policy = FocusPolicy::Sloppy;
        wm.pointer_moved(5, 1035, 0);
        assert_eq!(wm.focused, Some(other.0));
        // Delayed: only after the dwell.
        wm.focus_policy = FocusPolicy::FollowsMouseDelayed;
        let (ex, ey) = wm.window(editor).unwrap().rect.center();
        wm.pointer_moved(ex, ey, 1000);
        assert!(!wm.tick(1100, 250));
        assert_eq!(wm.focused, Some(other.0));
        assert!(wm.tick(1300, 250));
        assert_eq!(wm.focused, Some(editor));
    }

    #[test]
    fn multi_monitor_move_remap_and_removal_migration() {
        let mut wm = demo_wm();
        let browser = wm
            .windows
            .iter()
            .find(|w| w.app == "Crabby Browser")
            .map(|w| w.id)
            .unwrap();
        let primary = wm.primary_monitor().unwrap().id;
        wm.move_window_to_monitor(browser, primary).unwrap();
        let w = wm.window(browser).unwrap();
        assert_eq!(w.monitor, primary);
        assert!(w.rect.x < 1920, "remapped into primary: {:?}", w.rect);
        // Removing the second monitor migrates, never destroys.
        let second = wm.monitors[1].id;
        let count = wm.windows.len();
        wm.remove_monitor(second).unwrap();
        assert_eq!(wm.windows.len(), count);
        assert!(wm.windows.iter().all(|w| w.monitor == primary));
        assert!(wm.remove_monitor(primary).is_err()); // last monitor
                                                      // Remap is proportional and clamped.
        let r = remap_rect(
            Geo::new(960, 520, 960, 520),
            Geo::new(0, 0, 1920, 1040),
            Geo::new(0, 0, 1280, 720),
        );
        assert_eq!(r, Geo::new(640, 360, 640, 360));
    }

    #[test]
    fn directional_focus_and_close_repairs_focus() {
        let mut wm = Wm::new();
        let ws = wm.workspaces[0].id;
        let mon = wm.primary_monitor().unwrap().id;
        wm.set_layout(ws, LayoutKind::MasterStack).unwrap();
        let master = wm.add_window("Master", "App", ws, mon).unwrap();
        let stack = wm.add_window("Stack", "App", ws, mon).unwrap();
        wm.focus(master);
        assert_eq!(wm.focus_direction(Direction::Right), Some(stack));
        assert_eq!(wm.focus_direction(Direction::Left), Some(master));
        assert_eq!(wm.focus_direction(Direction::Left), None);
        // Closing the focused window focuses the MRU survivor.
        wm.focus(stack);
        wm.close_window(stack).unwrap();
        assert_eq!(wm.focused, Some(master));
        assert!(!wm.mru.contains(&stack));
        assert!(wm.close_window(stack).is_err());
    }

    #[test]
    fn hostile_geometry_never_panics() {
        // Degenerate bounds used to invert the clamp range and panic.
        let g = Geo::new(10, 10, 100, 100).clamped_inside(Geo::new(0, 0, 0, -5));
        assert!(g.w >= 1 && g.h >= 1);
        let extreme = Geo::new(i32::MAX, i32::MIN, i32::MAX, i32::MAX);
        assert_eq!(extreme.right(), i32::MAX);
        let _ = extreme.center();
        let _ = extreme.inset(i32::MAX);
        let _ = extreme.split_vertical(1000, i32::MAX);
        let _ = extreme.split_horizontal(0, i32::MIN);
        let _ = remap_rect(extreme, Geo::new(i32::MIN, 0, 1, 1), area());
        let _ = cascade_rect(area(), usize::MAX, -10, i32::MAX);
        for zone in SnapZone::ALL {
            let r = snap_rect(zone, extreme, i32::MAX);
            assert!(r.w >= 1 && r.h >= 1, "{zone:?} {r:?}");
        }
        assert_eq!(snap_zone_at(i32::MAX, 0, area(), i32::MAX), None);
        // Hostile layout config and window count are bounded.
        let cfg = LayoutConfig {
            gap: i32::MAX,
            outer_gap: -100,
            master_ratio_milli: u32::MAX,
            master_count: usize::MAX,
        };
        for kind in LayoutKind::ALL {
            let rects = layout_rects(kind, area(), usize::MAX, &cfg);
            assert!(rects.len() <= MAX_TILES);
            assert!(rects.iter().all(|r| r.w >= 1 && r.h >= 1));
        }
        // Corrupt Alt-Tab cursor normalises instead of overflowing.
        let mut session = AltTabSession {
            order: vec![1, 2, 3],
            index: usize::MAX,
        };
        session.cycle(true);
        assert!(session.index < 3);
        session.index = usize::MAX;
        session.cycle(false);
        assert!(session.index < 3);
    }

    #[test]
    fn hostile_names_are_sanitised_at_entry() {
        let mut wm = Wm::new();
        let ws = wm.workspaces[0].id;
        let mon = wm.primary_monitor().unwrap().id;
        // Invisible-only workspace names are rejected, not stored.
        assert!(wm.rename_workspace(ws, "\u{202E}\u{200B}").is_err());
        wm.rename_workspace(ws, "  Code\u{202E}  Room  ").unwrap();
        assert_eq!(wm.workspace(ws).unwrap().name, "Code Room");
        let created = wm.create_workspace("\u{FEFF}").unwrap();
        assert!(!wm.workspace(created).unwrap().name.is_empty());
        let id = wm
            .add_window(
                &format!("title\u{1B}[31m {}", "x".repeat(1000)),
                "app\u{200B}name",
                ws,
                mon,
            )
            .unwrap();
        let w = wm.window(id).unwrap();
        assert!(w.title.chars().count() <= crate::shell::MAX_TITLE_CHARS);
        assert!(!w.title.contains('\u{1B}'));
        assert_eq!(w.app, "appname");
        // External (host) windows get the same treatment.
        wm.upsert_external_window(ExternalWindow {
            id: 4242,
            title: "host\u{202E}title".into(),
            app: "host".into(),
            workspace: ws,
            monitor: mon,
            rect: Some(Geo::new(i32::MAX, i32::MIN, -1, i32::MAX)),
            sticky: false,
            urgent: false,
            minimized: false,
            maximized: false,
            fullscreen: false,
            always_on_top: false,
        });
        let w = wm.window(4242).unwrap();
        assert_eq!(w.title, "hosttitle");
        assert!(w.rect.is_plausible());
    }

    #[test]
    fn demo_desktop_is_coherent() {
        let wm = demo_wm();
        assert_eq!(wm.workspaces.len(), 4);
        assert_eq!(wm.monitors.len(), 2);
        assert!(wm.windows.len() >= 10);
        assert!(wm.focused.is_some());
        // Every window's monitor and workspace exist.
        for w in &wm.windows {
            assert!(wm.monitor(w.monitor).is_some());
            assert!(wm.workspace(w.workspace).is_some());
        }
        // Tiled windows on the visible workspace don't overlap.
        let ws1 = wm.workspaces[0].id;
        let tiled: Vec<Geo> = wm
            .windows_on(ws1)
            .iter()
            .filter(|w| w.placement == Placement::Tiled && w.state == WindowState::Normal)
            .map(|w| w.rect)
            .collect();
        assert!(!overlaps(&tiled), "demo tiles overlap: {tiled:?}");
    }
}

#[cfg(test)]
mod proof9_tests {
    use super::*;
    #[test]
    fn proof9_snap_refuses_minimized_and_fullscreen() {
        let mut wm = demo_wm();
        let id = wm.windows[0].id;
        wm.set_state(id, WindowState::Fullscreen).unwrap();
        let rect = wm.window(id).unwrap().rect;
        assert!(wm.snap(id, SnapZone::LeftHalf).is_err());
        assert_eq!(wm.window(id).unwrap().state, WindowState::Fullscreen);
        assert_eq!(wm.window(id).unwrap().rect, rect);
        // Restore path still coherent after the refused snap.
        wm.set_state(id, WindowState::Normal).unwrap();
        wm.set_state(id, WindowState::Minimized).unwrap();
        assert!(wm.snap(id, SnapZone::RightHalf).is_err());
        assert_eq!(wm.window(id).unwrap().state, WindowState::Minimized);
    }
    #[test]
    fn proof9_restore_to_fullscreen_applies_full_geometry() {
        let mut wm = demo_wm();
        let id = wm.windows[0].id;
        // Forged/restored: minimized with prev_state Fullscreen
        // but a small rect.
        {
            let w = wm.window_mut(id).unwrap();
            w.state = WindowState::Minimized;
            w.prev_state = WindowState::Fullscreen;
            w.rect = Geo::new(10, 10, 200, 100);
        }
        wm.set_state(id, WindowState::Normal).unwrap();
        let w = wm.window(id).unwrap();
        assert_eq!(w.state, WindowState::Fullscreen);
        let mon = wm.monitor(w.monitor).unwrap();
        assert_eq!(w.rect, mon.rect);
    }
}

#[cfg(test)]
mod proof13_tests {
    use super::*;
    #[test]
    fn proof13_allocator_never_reissues_max_id() {
        let mut wm = Wm::new();
        wm.ensure_next_id_above(u64::MAX);
        let (ws, mon) = (wm.workspaces[0].id, wm.monitors[0].id);
        let a = wm.add_window("A", "a", ws, mon).unwrap();
        let b = wm.add_window("B", "b", ws, mon).unwrap();
        assert_ne!(a, b, "allocator reissued id {a}");
    }
}

#[cfg(test)]
mod proof14_tests {
    use super::*;
    #[test]
    fn proof14_snap_layout_error_leaves_model_unchanged() {
        let mut wm = demo_wm();
        let ws = wm.workspaces[0].id;
        let ids: Vec<u64> = wm
            .mru
            .iter()
            .copied()
            .filter(|id| wm.window(*id).is_some_and(|w| w.workspace == ws))
            .collect();
        assert!(ids.len() >= 2, "demo ws1 windows: {ids:?}");
        let (first, second) = (ids[0], ids[1]);
        wm.set_state(second, WindowState::Fullscreen).unwrap();
        let before: Vec<(u64, Geo, Placement, WindowState)> = wm
            .windows
            .iter()
            .map(|w| (w.id, w.rect, w.placement, w.state))
            .collect();
        let result = wm.apply_snap_layout(ws, SnapLayout::MainAndStack);
        let after: Vec<(u64, Geo, Placement, WindowState)> = wm
            .windows
            .iter()
            .map(|w| (w.id, w.rect, w.placement, w.state))
            .collect();
        assert!(
            result.is_err() && before == after,
            "partial snap: result={result:?} first={first}"
        );
    }
}

#[cfg(test)]
mod proof170_tests {
    use super::*;
    #[test]
    fn proof170_layout_label_exact() {
        for bad in [
            "grid",
            "MasterStack",
            "master-stack",
            " Grid",
            "Bsp",
            "floating",
        ] {
            assert_eq!(LayoutKind::from_label(bad), None, "{bad:?}");
        }
        for l in LayoutKind::ALL {
            assert_eq!(LayoutKind::from_label(l.label()), Some(l));
        }
    }

    #[test]
    fn lane5_alt_tab_hostile_mru_and_orphan_commit() {
        let mut wm = Wm::new();
        let ws1 = wm.workspaces[0].id;
        let ws2 = wm.create_workspace("2").unwrap();
        let mon = wm.primary_monitor().unwrap().id;
        let a = wm.add_window("A", "files", ws1, mon).unwrap();
        let b = wm.add_window("B", "mail", ws1, mon).unwrap();
        let c = wm.add_window("C", "term", ws2, mon).unwrap();
        wm.focus(a);
        // Hostile MRU: duplicates, a closed id, c missing.
        wm.mru = vec![a, a, 999_999, b, b];
        let session = wm.alt_tab_begin(false);
        assert_eq!(session.order, vec![a, b, c], "dedupe/drop/append missing");
        assert_eq!(session.selected(), Some(b));
        // Current-workspace scope excludes c (hidden) but keeps
        // minimized windows; commit restores a minimized target.
        wm.set_state(b, WindowState::Minimized).unwrap();
        let scoped = wm.alt_tab_begin(true);
        assert_eq!(scoped.order, vec![a, b]);
        let mut commit = scoped.clone();
        commit.index = 1;
        assert_eq!(wm.alt_tab_commit(&commit), Some(b));
        assert_eq!(wm.window(b).unwrap().state, WindowState::Normal);
        // Orphan workspace/monitor: commit refuses, focus stays.
        wm.window_mut(c).unwrap().workspace = 888_888;
        let orphan = AltTabSession {
            order: vec![c],
            index: 0,
        };
        assert_eq!(wm.alt_tab_commit(&orphan), None);
        assert_eq!(wm.focused, Some(b));
        wm.window_mut(c).unwrap().workspace = ws2;
        wm.window_mut(c).unwrap().monitor = 777_777;
        assert_eq!(wm.alt_tab_commit(&orphan), None);
        assert_eq!(wm.focused, Some(b));
    }

    #[test]
    fn lane5_virtual_desktop_migration_focus_rules() {
        let mut wm = Wm::new();
        let ws1 = wm.workspaces[0].id;
        let ws2 = wm.create_workspace("2").unwrap();
        let ws3 = wm.create_workspace("3").unwrap();
        let mon = wm.primary_monitor().unwrap().id;
        let a = wm.add_window("A", "files", ws1, mon).unwrap();
        let b = wm.add_window("B", "mail", ws1, mon).unwrap();
        wm.focus(b);
        wm.focus(a);
        // Moving focused a to a hidden workspace: user stays,
        // focus repairs to b instead of following invisibly.
        wm.move_window_to_workspace(a, ws2).unwrap();
        assert_eq!(wm.focused, Some(b));
        // Sticky focused window keeps focus when re-homed.
        wm.window_mut(b).unwrap().sticky = true;
        wm.move_window_to_workspace(b, ws3).unwrap();
        assert_eq!(wm.focused, Some(b));
        // Deleting a workspace holding only a sticky window
        // re-homes it instead of refusing/stranding it.
        wm.delete_workspace(ws3).unwrap();
        assert!(wm.workspace(wm.window(b).unwrap().workspace).is_some());
        assert_eq!(wm.focused, Some(b));
        // Non-sticky windows still block deletion.
        assert!(wm.delete_workspace(ws2).is_err());
    }

    #[test]
    fn lane5_duplicate_shown_workspace_and_monitor_fallbacks() {
        let mut wm = Wm::new();
        let ws1 = wm.workspaces[0].id;
        let ws2 = wm.create_workspace("2").unwrap();
        let ws3 = wm.create_workspace("3").unwrap();
        let mon1 = wm.primary_monitor().unwrap().id;
        // Monitor with a forged workspace falls back to a real one.
        let mon2 = wm.add_monitor(
            "M2",
            Geo::new(1920, 0, 1920, 1080),
            Geo::new(1920, 0, 1920, 1040),
            1000,
            false,
            999_999,
        );
        assert_eq!(wm.monitor(mon2).unwrap().workspace, ws1);
        let mon3 = wm.add_monitor(
            "M3",
            Geo::new(3840, 0, 1920, 1080),
            Geo::new(3840, 0, 1920, 1040),
            1000,
            false,
            ws2,
        );
        // Hostile: mon2 and mon3 both show ws2; switching mon1
        // to ws2 swaps one and moves the extra to unshown ws3,
        // never leaving a duplicate-shown workspace.
        wm.monitors
            .iter_mut()
            .find(|m| m.id == mon2)
            .unwrap()
            .workspace = ws2;
        wm.switch_workspace(mon1, ws2).unwrap();
        let mut shown: Vec<u64> = wm.monitors.iter().map(|m| m.workspace).collect();
        shown.sort_unstable();
        assert_eq!(shown, vec![ws1, ws2, ws3]);
        assert_eq!(wm.monitor(mon3).unwrap().workspace, ws3);
        // Deleting ws3 (shown on mon3, empty) picks an unshown
        // fallback rather than duplicating a shown workspace.
        let ws4 = wm.create_workspace("4").unwrap();
        wm.delete_workspace(ws3).unwrap();
        assert_eq!(wm.monitor(mon3).unwrap().workspace, ws4);
    }
}

#[cfg(test)]
mod proof17_tests {
    use super::*;

    #[test]
    fn proof17_focus_hidden_workspace_window_refused() {
        // Discord sits on a workspace its monitor is not
        // showing; focusing it would put keyboard focus on an
        // invisible window. Focus must refuse and leave the
        // current focus untouched.
        let mut wm = demo_wm();
        let discord = wm
            .windows
            .iter()
            .find(|w| w.app == "Discord")
            .expect("demo Discord window")
            .id;
        assert!(
            !wm.is_visible(wm.window(discord).unwrap()),
            "fixture: Discord should start hidden"
        );
        let before = wm.focused;
        assert!(!wm.focus(discord), "hidden-workspace window focused");
        assert_eq!(wm.focused, before, "focus moved to hidden window");
    }

    #[test]
    fn proof17_upsert_external_window_hostile_refused() {
        fn ext(workspace: u64, monitor: u64) -> ExternalWindow {
            ExternalWindow {
                id: 4242,
                title: "Host window".into(),
                app: "host".into(),
                workspace,
                monitor,
                rect: None,
                sticky: false,
                urgent: false,
                minimized: false,
                maximized: false,
                fullscreen: false,
                always_on_top: false,
            }
        }
        // Positive control: a well-formed external window lands.
        let mut wm = Wm::new();
        let (ws, mon) = (wm.workspaces[0].id, wm.primary_monitor().unwrap().id);
        wm.upsert_external_window(ext(ws, mon));
        assert!(wm.window(4242).is_some(), "valid external window refused");
        // Hostile records are refused whole: the model must
        // not gain a window it cannot place or identify.
        for case in 0..5 {
            let mut wm = Wm::new();
            let (ws, mon) = (wm.workspaces[0].id, wm.primary_monitor().unwrap().id);
            let mut e = ext(ws, mon);
            match case {
                0 => e.id = 0,
                1 => e.workspace = 999,
                2 => e.monitor = 999,
                3 => {
                    e.minimized = true;
                    e.maximized = true;
                    e.fullscreen = true;
                }
                _ => e.id = ws,
            }
            let id = e.id;
            wm.upsert_external_window(e);
            assert!(
                wm.windows.is_empty() && wm.window(id).is_none(),
                "hostile external window case {case} added: {:?}",
                wm.windows.iter().map(|w| w.id).collect::<Vec<_>>()
            );
        }
    }
}

#[cfg(test)]
mod proof20_tests {
    use super::*;
    #[test]
    fn proof20_tiny_area_max_gap_rects_stay_inside() {
        let area = Geo::new(0, 0, 10, 10);
        let inside = |r: Geo| r.x >= 0 && r.y >= 0 && r.right() <= 10 && r.bottom() <= 10;
        for zone in SnapZone::ALL {
            assert!(inside(snap_rect(zone, area, 256)), "{zone:?} escaped");
        }
        let cfg = LayoutConfig {
            gap: 256,
            outer_gap: 256,
            ..Default::default()
        };
        for kind in LayoutKind::ALL {
            for r in layout_rects(kind, area, 4, &cfg) {
                assert!(inside(r), "{kind:?} tile {r:?} escaped");
            }
        }
    }
}

#[cfg(test)]
mod proof21_tests {
    use super::*;
    #[test]
    fn proof21_remove_monitor_repairs_hidden_focus() {
        let mut wm = demo_wm();
        let browser = wm
            .windows
            .iter()
            .find(|w| w.app == "Crabby Browser")
            .unwrap()
            .id;
        let second = wm.window(browser).unwrap().monitor;
        assert!(wm.focus(browser));
        wm.remove_monitor(second).unwrap();
        assert_ne!(wm.focused, Some(browser), "focus stranded on hidden window");
        assert!(wm
            .focused
            .is_none_or(|f| wm.window(f).is_some_and(|w| wm.is_visible(w))));
    }
}

#[cfg(test)]
mod proof22_tests {
    use super::*;
    #[test]
    fn proof22_alt_tab_commit_reports_refused_focus() {
        let mut wm = demo_wm();
        let id = wm.windows[0].id;
        wm.windows[0].workspace = 999_999;
        wm.focused = None;
        let session = AltTabSession {
            order: vec![id],
            index: 0,
        };
        assert_eq!(wm.alt_tab_commit(&session), None);
        assert_ne!(wm.focused, Some(id));
    }
    #[test]
    fn proof22_snap_layout_dedupes_forged_mru() {
        let mut wm = demo_wm();
        let ws = wm.workspaces[0].id;
        let id = wm
            .windows
            .iter()
            .find(|w| {
                w.workspace == ws
                    && w.state == WindowState::Normal
                    && w.placement != Placement::Floating
            })
            .unwrap()
            .id;
        wm.mru = vec![id, id, id, id];
        assert_eq!(wm.apply_snap_layout(ws, SnapLayout::Quad).unwrap(), 1);
    }
}

#[cfg(test)]
mod proof23_tests {
    use super::*;
    #[test]
    fn proof23_snap_layout_dedupes_before_taking_zones() {
        let mut wm = demo_wm();
        let ws = wm.workspaces[0].id;
        let primary = wm.primary_monitor().unwrap().id;
        wm.add_window("Extra", "Extra", ws, primary).unwrap();
        let ids: Vec<u64> = wm
            .windows
            .iter()
            .filter(|w| {
                w.workspace == ws
                    && w.state != WindowState::Minimized
                    && w.placement != Placement::Floating
            })
            .map(|w| w.id)
            .collect();
        assert!(ids.len() >= 4, "fixture needs 4 eligible windows: {ids:?}");
        wm.mru = vec![ids[0], ids[0], ids[1], ids[2], ids[3]];
        let n = wm.apply_snap_layout(ws, SnapLayout::Quad).unwrap();
        assert_eq!(n, 4, "duplicate MRU entry crowded out a distinct window");
    }
    #[test]
    fn proof23_upsert_external_minimized_repairs_focus() {
        let mut wm = demo_wm();
        let w = wm.windows[0].clone();
        wm.focus(w.id);
        assert_eq!(wm.focused, Some(w.id));
        wm.upsert_external_window(ExternalWindow {
            id: w.id,
            title: w.title.clone(),
            app: w.app.clone(),
            workspace: w.workspace,
            monitor: w.monitor,
            rect: None,
            sticky: false,
            urgent: false,
            minimized: true,
            maximized: false,
            fullscreen: false,
            always_on_top: false,
        });
        assert_ne!(wm.focused, Some(w.id), "focus stranded on minimized window");
    }
}

#[cfg(test)]
mod proof24_tests {
    use super::*;
    #[test]
    fn proof24_alt_tab_begin_dedupes_forged_mru() {
        let mut wm = demo_wm();
        let a = wm.windows[0].id;
        let b = wm.windows[1].id;
        wm.mru = vec![a, a, b];
        let session = wm.alt_tab_begin(false);
        // Main also appends live windows missing from the MRU
        // after the MRU prefix; the proof24 invariant is that
        // the duplicate collapses and quick Alt-Tab picks b.
        assert_eq!(
            &session.order[..2],
            &[a, b],
            "duplicate MRU in alt-tab order"
        );
        let mut deduped = session.order.clone();
        deduped.sort_unstable();
        deduped.dedup();
        assert_eq!(deduped.len(), session.order.len(), "duplicate id in order");
        assert_eq!(session.selected(), Some(b));
    }
    #[test]
    fn proof24_set_state_same_state_repairs_focus_and_geometry() {
        let mut wm = demo_wm();
        let id = wm.windows[0].id;
        wm.window_mut(id).unwrap().state = WindowState::Minimized;
        wm.focused = Some(id);
        wm.set_state(id, WindowState::Minimized).unwrap();
        assert_ne!(wm.focused, Some(id), "focus stranded on minimized window");
        let mut wm = demo_wm();
        let id = wm.windows[0].id;
        let area = wm
            .monitor(wm.window(id).unwrap().monitor)
            .unwrap()
            .work_area;
        {
            let w = wm.window_mut(id).unwrap();
            w.state = WindowState::Maximized;
            w.rect = Geo {
                x: 0,
                y: 0,
                w: 10,
                h: 10,
            };
        }
        wm.set_state(id, WindowState::Maximized).unwrap();
        assert_eq!(
            wm.window(id).unwrap().rect,
            area,
            "maximized geometry not repaired"
        );
    }
}

#[cfg(test)]
mod resume1_tests {
    use super::*;
    #[test]
    fn remap_negative_target_and_huge_cascade() {
        let _ = remap_rect(
            Geo::new(i32::MIN, 0, 10, 10),
            Geo::new(i32::MAX, 0, 1, 1),
            Geo::new(0, 0, i32::MIN, 10),
        );
        let r = cascade_rect(Geo::new(0, 0, 100, 100), usize::MAX, 10, 10);
        assert!(r.x >= 0 && r.y >= 0);
    }
}

#[cfg(test)]
mod wm3_tests {
    use super::*;

    fn ext(id: u64, workspace: u64, monitor: u64) -> ExternalWindow {
        ExternalWindow {
            id,
            title: "host".into(),
            app: "host".into(),
            workspace,
            monitor,
            rect: None,
            sticky: false,
            urgent: false,
            minimized: false,
            maximized: false,
            fullscreen: false,
            always_on_top: false,
        }
    }

    #[test]
    fn wm3_caps_and_duplicate_names_refused() {
        let mut wm = Wm::new();
        let ws = wm.workspaces[0].id;
        let mon = wm.primary_monitor().unwrap().id;
        // Duplicate sanitised workspace names, any case.
        assert!(wm.create_workspace("1").is_err());
        let code = wm.create_workspace("Code").unwrap();
        assert!(wm.create_workspace("code").is_err());
        assert!(wm.rename_workspace(code, "1").is_err());
        assert!(wm.rename_workspace(code, "CODE").is_ok());
        // Duplicate monitor name refused with the 0 sentinel,
        // and nothing changes.
        let before = wm.monitors.len();
        assert_eq!(
            wm.add_monitor(
                "primary display (model)",
                Geo::new(0, 0, 800, 600),
                Geo::new(0, 0, 800, 600),
                1000,
                false,
                ws
            ),
            0
        );
        assert_eq!(wm.monitors.len(), before);
        // Empty monitor names get distinct generated names.
        let m1 = wm.add_monitor(
            "",
            Geo::new(0, 0, 800, 600),
            Geo::new(0, 0, 800, 600),
            1000,
            false,
            ws,
        );
        let m2 = wm.add_monitor(
            "",
            Geo::new(0, 0, 800, 600),
            Geo::new(0, 0, 800, 600),
            1000,
            false,
            ws,
        );
        assert!(m1 != 0 && m2 != 0 && m1 != m2);
        assert_ne!(wm.monitor(m1).unwrap().name, wm.monitor(m2).unwrap().name);
        // Window cap: new refused, existing external update allowed.
        let id = wm.add_window("A", "a", ws, mon).unwrap();
        let template = wm.window(id).unwrap().clone();
        while wm.windows.len() < MAX_WINDOWS {
            let mut w = template.clone();
            w.id = 10_000 + wm.windows.len() as u64;
            wm.windows.push(w);
        }
        assert!(wm.add_window("B", "b", ws, mon).is_err());
        assert!(!wm.upsert_external_window(ext(999_999, ws, mon)));
        let mut update = ext(id, ws, mon);
        update.title = "updated".into();
        assert!(wm.upsert_external_window(update));
        assert_eq!(wm.window(id).unwrap().title, "updated");
        // Monitor cap.
        let mtemplate = wm.monitors[0].clone();
        while wm.monitors.len() < MAX_MONITORS {
            let mut m = mtemplate.clone();
            m.id = 20_000 + wm.monitors.len() as u64;
            m.name = format!("M{}", m.id);
            wm.monitors.push(m);
        }
        assert_eq!(
            wm.add_monitor(
                "one more",
                Geo::new(0, 0, 800, 600),
                Geo::new(0, 0, 800, 600),
                1000,
                false,
                ws
            ),
            0
        );
    }

    #[test]
    fn wm3_upsert_restore_focus_fallback_and_retile() {
        let mut wm = Wm::new();
        let ws = wm.workspaces[0].id;
        let ws2 = wm.create_workspace("2").unwrap();
        let mon = wm.primary_monitor().unwrap().id;
        let a = wm.add_window("A", "a", ws, mon).unwrap();
        let b = wm.add_window("B", "b", ws, mon).unwrap();
        let b_width_before = wm.window(b).unwrap().rect.w;
        // Moving a out via external upsert retiles b to full width.
        assert!(wm.upsert_external_window(ext(a, ws2, mon)));
        assert!(wm.window(b).unwrap().rect.w > b_width_before);
        assert!(wm.upsert_external_window(ext(a, ws, mon)));
        // Focused-then-minimized falls back, not just clears.
        wm.focus(b);
        wm.focus(a);
        let mut min = ext(a, ws, mon);
        min.minimized = true;
        assert!(wm.upsert_external_window(min));
        assert_eq!(wm.focused, Some(b));
        // Entering maximized remembers the normal rect;
        // staying maximized preserves it.
        let normal = Geo::new(10, 10, 400, 300);
        {
            let w = wm.window_mut(a).unwrap();
            w.state = WindowState::Normal;
            w.rect = normal;
            w.restore_rect = normal;
        }
        let area = wm.monitor(mon).unwrap().work_area;
        let mut max = ext(a, ws, mon);
        max.maximized = true;
        max.rect = Some(area);
        assert!(wm.upsert_external_window(max.clone()));
        assert_eq!(wm.window(a).unwrap().restore_rect, normal);
        assert!(wm.upsert_external_window(max));
        assert_eq!(wm.window(a).unwrap().restore_rect, normal);
        // Refused records report false.
        assert!(!wm.upsert_external_window(ext(0, ws, mon)));
    }

    #[test]
    fn wm3_monitor_move_remove_and_set_floating_geometry() {
        let mut wm = Wm::new();
        let ws = wm.workspaces[0].id;
        let ws2 = wm.create_workspace("2").unwrap();
        let mon = wm.primary_monitor().unwrap().id;
        let mon2 = wm.add_monitor(
            "Second",
            Geo::new(1920, 0, 1280, 720),
            Geo::new(1920, 0, 1280, 680),
            1000,
            false,
            ws2,
        );
        assert!(mon2 != 0);
        let id = wm.add_window("A", "a", ws, mon).unwrap();
        wm.set_state(id, WindowState::Maximized).unwrap();
        wm.move_window_to_monitor(id, mon2).unwrap();
        assert_eq!(
            wm.window(id).unwrap().rect,
            wm.monitor(mon2).unwrap().work_area
        );
        // Target monitor showing a missing workspace: refused whole.
        wm.monitors
            .iter_mut()
            .find(|m| m.id == mon)
            .unwrap()
            .workspace = 999_999;
        assert!(wm.move_window_to_monitor(id, mon).is_err());
        assert_eq!(wm.window(id).unwrap().monitor, mon2);
        wm.monitors
            .iter_mut()
            .find(|m| m.id == mon)
            .unwrap()
            .workspace = ws;
        // Removing mon2 resizes the maximized window to primary.
        wm.remove_monitor(mon2).unwrap();
        assert_eq!(
            wm.window(id).unwrap().rect,
            wm.monitor(mon).unwrap().work_area
        );
        // set_floating on maximized restores the restore rect.
        let restore = Geo::new(50, 50, 500, 400);
        wm.window_mut(id).unwrap().restore_rect = restore;
        wm.set_floating(id, true).unwrap();
        let w = wm.window(id).unwrap();
        assert_eq!(w.state, WindowState::Normal);
        assert_eq!(w.rect, restore);
    }

    #[test]
    fn wm3_retile_reports_placed_past_tile_cap() {
        let mut wm = Wm::new();
        let ws = wm.workspaces[0].id;
        let mon = wm.primary_monitor().unwrap().id;
        let id = wm.add_window("A", "a", ws, mon).unwrap();
        let template = wm.window(id).unwrap().clone();
        for i in 0..600u64 {
            let mut w = template.clone();
            w.id = 30_000 + i;
            wm.windows.push(w);
        }
        assert_eq!(wm.retile(ws), MAX_TILES);
        assert_eq!(wm.retile(999_999), 0);
    }
}

#[cfg(test)]
mod wm4_tests {
    use super::*;

    #[test]
    fn wm4_remove_primary_never_creates_duplicate_primaries() {
        // Forged model with two primaries: removing one
        // leaves exactly the other, not a promoted third.
        let mut wm = demo_wm();
        assert_eq!(wm.monitors.len(), 2);
        wm.monitors[1].primary = true;
        let first = wm.monitors[0].id;
        let second = wm.monitors[1].id;
        wm.remove_monitor(first).unwrap();
        assert_eq!(wm.monitors.iter().filter(|m| m.primary).count(), 1);
        assert_eq!(wm.primary_monitor().unwrap().id, second);
        // Removing the sole primary promotes exactly one.
        let mut wm = demo_wm();
        let first = wm.monitors[0].id;
        assert!(wm.monitors[0].primary && !wm.monitors[1].primary);
        wm.remove_monitor(first).unwrap();
        assert_eq!(wm.monitors.iter().filter(|m| m.primary).count(), 1);
        // Removing a non-primary from a duplicate-primary
        // model also normalises to one.
        let mut wm = demo_wm();
        let third = wm.add_monitor(
            "Third display (model)",
            Geo::new(3840, 0, 1920, 1080),
            Geo::new(3840, 0, 1920, 1040),
            1000,
            false,
            wm.workspaces[2].id,
        );
        assert_ne!(third, 0);
        wm.monitors[1].primary = true;
        wm.remove_monitor(third).unwrap();
        assert_eq!(wm.monitors.iter().filter(|m| m.primary).count(), 1);
    }

    #[test]
    fn wm4_switch_workspace_duplicate_monitor_id_moves_only_first() {
        let mut wm = demo_wm();
        let primary = wm.monitors[0].id;
        let ws1 = wm.workspaces[0].id;
        let ws2 = wm.workspaces[1].id;
        let ws3 = wm.workspaces[2].id;
        // Forged duplicate of the primary monitor record,
        // showing ws3. WM5: an ambiguous duplicate id is
        // refused whole instead of moving only the first
        // record while its twin keeps a stale workspace.
        let mut dup = wm.monitors[0].clone();
        dup.workspace = ws3;
        dup.primary = false;
        wm.monitors.push(dup);
        assert!(wm.switch_workspace(primary, ws2).is_err());
        assert_eq!(wm.monitors[0].workspace, ws1);
        assert_eq!(wm.monitors[1].workspace, ws2);
        assert_eq!(wm.monitors[2].workspace, ws3);
    }
}

#[cfg(test)]
mod wm5_tests {
    use super::*;
    #[test]
    fn wm5_duplicate_id_mutators_refuse() {
        let mut wm = demo_wm();
        let id = wm.windows[0].id;
        let dup = wm.windows[0].clone();
        wm.windows.push(dup);
        assert!(wm.close_window(id).is_err());
        assert!(wm.snap(id, SnapZone::LeftHalf).is_err());
        assert!(wm.set_floating(id, true).is_err());
        assert!(wm.set_state(id, WindowState::Minimized).is_err());
        assert!(!wm.focus(id));
        assert_eq!(wm.windows.iter().filter(|w| w.id == id).count(), 2);
    }
    #[test]
    fn wm5_restore_rect_survives_snap_change_and_float_popout() {
        let mut wm = demo_wm();
        let id = wm.windows[0].id;
        let orig = wm.window(id).unwrap().rect;
        wm.snap(id, SnapZone::LeftHalf).unwrap();
        wm.snap(id, SnapZone::RightHalf).unwrap();
        assert_eq!(wm.window(id).unwrap().restore_rect, orig);
        // Tiled -> float -> minimize -> restore stays popped out.
        let mut wm = demo_wm();
        let id = wm.windows[0].id;
        wm.set_floating(id, true).unwrap();
        let popped = wm.window(id).unwrap().rect;
        wm.set_state(id, WindowState::Minimized).unwrap();
        wm.set_state(id, WindowState::Normal).unwrap();
        assert_eq!(wm.window(id).unwrap().rect, popped);
    }
}

#[cfg(test)]
mod wm6_tests {
    use super::*;
    #[test]
    fn wm6_move_duplicated_target_refuses() {
        let mut wm = demo_wm();
        let id = wm.windows[0].id;
        let ws = wm.workspaces[1].id;
        let dup = wm.workspaces[1].clone();
        wm.workspaces.push(dup);
        assert!(wm.move_window_to_workspace(id, ws).is_err());
        let mut wm = demo_wm();
        let id = wm.windows[0].id;
        let mon = wm.monitors[0].id;
        let dup = wm.monitors[0].clone();
        wm.monitors.push(dup);
        assert!(wm.move_window_to_monitor(id, mon).is_err());
        // window_mut refuses duplicated window
        let mut wm = demo_wm();
        let id = wm.windows[0].id;
        let dup = wm.windows[0].clone();
        wm.windows.push(dup);
        assert!(wm.window_mut(id).is_none());
        assert_eq!(
            wm.retile(wm.workspaces[0].id),
            wm.retile(wm.workspaces[0].id)
        );
    }
}

#[cfg(test)]
mod wm7_tests {
    use super::*;
    #[test]
    fn wm7_duplicate_monitor_refused_and_geometry_contained() {
        let mut wm = demo_wm();
        let id = wm.windows[0].id;
        let mon = wm.windows[0].monitor;
        let dup = wm.monitors.iter().find(|m| m.id == mon).unwrap().clone();
        wm.monitors.push(dup);
        assert!(wm.snap(id, SnapZone::LeftHalf).is_err());
        assert!(wm.set_state(id, WindowState::Maximized).is_err());
        assert!(wm.set_floating(id, true).is_err());
        assert!(!wm.focus(id));
        let w = wm.window(id).unwrap().clone();
        assert!(!wm.is_visible(&w));
        // Alt-Tab commit to a duplicated window must not switch
        // workspace as a side effect of a refused focus.
        let mut wm = demo_wm();
        let target = wm.windows.iter().find(|w| !w.sticky).unwrap().clone();
        let before = wm
            .monitors
            .iter()
            .find(|m| m.id == target.monitor)
            .unwrap()
            .workspace;
        wm.windows.push(target.clone());
        let session = AltTabSession {
            order: vec![target.id],
            index: 0,
        };
        assert_eq!(wm.alt_tab_commit(&session), None);
        assert_eq!(
            wm.monitors
                .iter()
                .find(|m| m.id == target.monitor)
                .unwrap()
                .workspace,
            before
        );
        // Split/cascade stay inside tiny/extreme areas.
        let (l, r) = Geo::new(0, 0, 10, 10).split_vertical(500, 4096);
        assert!(l.x >= 0 && r.right() <= 10, "{l:?} {r:?}");
        let (t, b) = Geo::new(0, 0, 10, 10).split_horizontal(500, 4096);
        assert!(t.y >= 0 && b.bottom() <= 10, "{t:?} {b:?}");
        let c = cascade_rect(Geo::new(i32::MAX, 0, 1920, 1080), 3, 880, 560);
        assert!(c.x <= 1_001_920 && c.w <= 1920, "{c:?}");
        let c = cascade_rect(Geo::new(0, 0, -100, -100), 0, 880, 560);
        assert!(c.w >= 1 && c.h >= 1 && c.x.abs() <= 1_000_000, "{c:?}");
    }
}

#[cfg(test)]
mod wm_depth_tests {
    use super::*;

    #[test]
    fn wm_depth_remap_extreme_rect_does_not_overflow() {
        // fx alone approaches i64::MAX here; adding the
        // target origin used to overflow (panic in debug).
        let out = remap_rect(
            Geo::new(i32::MAX, i32::MIN, 10, 10),
            Geo::new(i32::MIN, i32::MAX, 1, 1),
            Geo::new(i32::MAX, i32::MIN, i32::MAX, i32::MAX),
        );
        assert!(out.w >= 1 && out.h >= 1, "{out:?}");
    }

    #[test]
    fn wm_depth_ambiguous_ids_are_not_visible_or_focus_fallback() {
        let mut wm = demo_wm();
        let dup_win = wm.windows[0].clone();
        let dup_id = dup_win.id;
        wm.windows.push(dup_win);
        assert!(!wm.visible_windows().iter().any(|w| w.id == dup_id));
        let w = wm.window(dup_id).unwrap().clone();
        assert!(!wm.is_visible(&w));
        // MRU fallback skips the ambiguous head and lands on
        // the next visible window instead of clearing focus.
        let other = wm
            .windows
            .iter()
            .find(|w| w.id != dup_id && wm.is_visible(w))
            .map(|w| w.id)
            .unwrap();
        wm.mru = vec![dup_id, other];
        wm.focused = Some(dup_id);
        wm.repair_focus_if_invisible();
        assert_eq!(wm.focused, Some(other));
        // Pointer hit-testing likewise skips the twin.
        let rect = wm.window(dup_id).unwrap().rect;
        assert_ne!(wm.window_at(rect.x + 1, rect.y + 1), Some(dup_id));
    }

    #[test]
    fn wm_depth_switch_does_not_strand_other_monitor_on_missing_workspace() {
        let mut wm = demo_wm();
        // Primary shows a forged missing workspace; second
        // shows ws2. Switching primary to ws2 must not swap
        // the missing workspace onto the second monitor.
        let primary = wm.monitors[0].id;
        let ws2 = wm.workspaces[1].id;
        wm.monitors[0].workspace = 999_999;
        wm.switch_workspace(primary, ws2).unwrap();
        assert_eq!(wm.monitors[0].workspace, ws2);
        assert!(wm.workspace(wm.monitors[1].workspace).is_some());
        assert_ne!(wm.monitors[1].workspace, 999_999);
    }

    #[test]
    fn wm_depth_debug_redacts_labels() {
        let mut wm = demo_wm();
        wm.windows[0].title = "secret-title-xyz".into();
        wm.windows[0].app = "secret-app-xyz".into();
        wm.workspaces[0].name = "secret-ws-xyz".into();
        wm.monitors[0].name = "secret-mon-xyz".into();
        for shown in [
            format!("{:?}", wm.windows[0]),
            format!("{:?}", wm.workspaces[0]),
            format!("{:?}", wm.monitors[0]),
            format!("{wm:?}"),
        ] {
            assert!(!shown.contains("secret-"), "{shown}");
        }
    }

    #[test]
    fn chief1141_retile_all_caps_distinct_forged_workspaces() {
        // 21 workspaces (cap is 12), each with one tiled
        // window: retile_all places only the first 12
        // workspaces' windows; a past-cap workspace still
        // retiles when named directly.
        let mut wm = Wm::new();
        let ws1 = wm.workspaces[0].id;
        let mon = wm.monitors[0].id;
        wm.set_layout(ws1, LayoutKind::MasterStack).unwrap();
        let first = wm.add_window("A", "app", ws1, mon).unwrap();
        let proto = wm.window(first).unwrap().clone();
        let sentinel = Geo::new(7, 7, 111, 111);
        for i in 0..20u64 {
            let ws_id = 5000 + i;
            wm.workspaces.push(Workspace {
                id: ws_id,
                name: format!("forged{i}"),
                layout: LayoutKind::MasterStack,
            });
            let mut w = proto.clone();
            w.id = 6000 + i;
            w.workspace = ws_id;
            w.monitor = mon;
            w.placement = Placement::Tiled;
            w.state = WindowState::Normal;
            w.rect = sentinel;
            wm.windows.push(w);
        }
        assert_eq!(wm.workspaces.len(), MAX_WORKSPACES + 9);
        assert_eq!(wm.retile_all(), MAX_WORKSPACES);
        // 13th workspace (index 12) was not retiled.
        let past_cap_ws = wm.workspaces[MAX_WORKSPACES].id;
        let past_cap_win = wm
            .windows
            .iter()
            .find(|w| w.workspace == past_cap_ws)
            .unwrap();
        assert_eq!(past_cap_win.rect, sentinel);
        assert_eq!(wm.retile(past_cap_ws), 1);
        assert_ne!(
            wm.windows
                .iter()
                .find(|w| w.workspace == past_cap_ws)
                .unwrap()
                .rect,
            sentinel
        );
    }
}
