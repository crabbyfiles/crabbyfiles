//! Placement depth: reserved-edge struts (panels/docks),
//! new-window placement strategies with overlap scoring,
//! stacking layers with a restack planner, and the
//! focus-stealing-prevention decision every real WM makes
//! when a background app asks for attention.
//!
//! All of it is planner-style pure Rust over [`Geo`] and the
//! model types: functions take the current desktop as data
//! and return rects / orders / decisions. Nothing here talks
//! to a compositor; applying a plan to real windows goes
//! through the control paths documented in `probe`.
//!
//! Honest limits: smart placement is a bounded candidate
//! search (edge-aligned positions from existing windows plus
//! a coarse grid), not a global optimum; overlap scoring is
//! area-based and does not model which windows are actually
//! visible under others. Struts follow the EWMH
//! `_NET_WM_STRUT_PARTIAL` shape (edge thickness plus the
//! span it covers) but no X property is read here.

use crate::model::{cascade_rect, Geo, Window, WindowState, Wm};

// ---------- struts / work area ----------

/// Which screen edge a panel/dock reserves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Edge {
    Left,
    Right,
    Top,
    Bottom,
}

impl Edge {
    pub fn label(self) -> &'static str {
        match self {
            Edge::Left => "left",
            Edge::Right => "right",
            Edge::Top => "top",
            Edge::Bottom => "bottom",
        }
    }
    pub const ALL: [Edge; 4] = [Edge::Left, Edge::Right, Edge::Top, Edge::Bottom];
}

/// A reserved strip along one edge of a monitor, optionally
/// covering only part of the edge (EWMH strut-partial):
/// `span_start..=span_end` are coordinates along the edge
/// (y for left/right, x for top/bottom) in the same space as
/// the monitor rect. `None` span = the whole edge.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Strut {
    pub edge: Edge,
    pub thickness: i32,
    pub span: Option<(i32, i32)>,
}

impl Strut {
    pub fn full(edge: Edge, thickness: i32) -> Strut {
        Strut {
            edge,
            thickness,
            span: None,
        }
    }
    pub fn partial(edge: Edge, thickness: i32, span_start: i32, span_end: i32) -> Strut {
        Strut {
            edge,
            thickness,
            span: Some((span_start.min(span_end), span_start.max(span_end))),
        }
    }
    fn sanitized(self, monitor: Geo) -> Strut {
        // A strut thicker than half the monitor is a bug or
        // hostile state; clamp so a work area always remains.
        let limit = match self.edge {
            Edge::Left | Edge::Right => monitor.w / 2,
            Edge::Top | Edge::Bottom => monitor.h / 2,
        };
        // wm7: a forged reversed span never covered anything,
        // so the strut was silently escapable. `partial()`
        // sorts; sanitizing a struct literal must too. The
        // span is also intersected with the monitor's edge:
        // a span lying wholly past the monitor reserved a
        // strip in invisible space and pushed windows that
        // never touched this monitor.
        let (edge_lo, edge_hi) = match self.edge {
            Edge::Left | Edge::Right => (monitor.y, monitor.bottom().saturating_sub(1)),
            Edge::Top | Edge::Bottom => (monitor.x, monitor.right().saturating_sub(1)),
        };
        let span = self.span.map(|(s, e)| {
            (
                s.min(e).clamp(edge_lo, edge_hi.max(edge_lo)),
                s.max(e).clamp(edge_lo, edge_hi.max(edge_lo)),
            )
        });
        let span_on_monitor = match self.span {
            None => true,
            Some((s, e)) => s.min(e) <= edge_hi && edge_lo <= s.max(e),
        };
        Strut {
            thickness: if span_on_monitor {
                self.thickness.clamp(0, limit.max(0))
            } else {
                0
            },
            span,
            ..self
        }
    }
    /// Does this strut's span cover the given along-edge
    /// coordinate range (a candidate window's extent)?
    fn covers(&self, lo: i32, hi: i32) -> bool {
        match self.span {
            None => true,
            Some((s, e)) => lo <= e && s <= hi,
        }
    }
}

/// Compute the usable work area of `monitor` after reserving
/// every full-edge strut. Partial struts are *not* subtracted
/// here (a partial dock only blocks its span); use
/// [`rect_avoids_struts`] / [`push_out_of_struts`] for those.
/// This mirrors EWMH: `_NET_WORKAREA` is a single rect, so
/// only full reservations shrink it.
pub fn work_area_with_struts(monitor: Geo, struts: &[Strut]) -> Geo {
    let m = monitor.sanitized();
    let (mut x, mut y, mut r, mut b) = (m.x, m.y, m.right(), m.bottom());
    // wm8: aggregate every full strut. The old 64-prefix cap
    // made a 65th reservation invisible, so the returned
    // work area falsely claimed reserved pixels were usable
    // (false-ready). Aggregation is one linear, allocation-
    // free pass over a slice the caller already built; only
    // the quadratic candidate search in push_out_of_struts
    // stays capped.
    for s in struts.iter().map(|s| s.sanitized(m)) {
        if s.span.is_some() {
            continue;
        }
        match s.edge {
            Edge::Left => x = x.max(m.x.saturating_add(s.thickness)),
            Edge::Right => r = r.min(m.right().saturating_sub(s.thickness)),
            Edge::Top => y = y.max(m.y.saturating_add(s.thickness)),
            Edge::Bottom => b = b.min(m.bottom().saturating_sub(s.thickness)),
        }
    }
    // Opposing struts can consume the whole monitor: the
    // degenerate 1px strip stays inside the monitor
    // (wm5) instead of landing inside the far strut.
    let x = x.min(m.right().saturating_sub(1)).max(m.x);
    let y = y.min(m.bottom().saturating_sub(1)).max(m.y);
    Geo::new(
        x,
        y,
        (r - x).max(1).min(m.right() - x),
        (b - y).max(1).min(m.bottom() - y),
    )
}

/// True when `rect` does not intrude into any strut
/// (full or partial) of `monitor`.
pub fn rect_avoids_struts(rect: Geo, monitor: Geo, struts: &[Strut]) -> bool {
    // An empty/inverted rect intrudes into nothing; its
    // reversed extent otherwise matched the strip test.
    if rect.w <= 0 || rect.h <= 0 {
        return true;
    }
    let m = monitor.sanitized();
    // wm8: check every strut (linear, allocation-free, early
    // exit on intrusion). Capping at a 64-prefix returned
    // `true` for a rect intruding into the 65th strut.
    for s in struts.iter().map(|s| s.sanitized(m)) {
        if s.thickness == 0 {
            continue;
        }
        // True strip intersection (wm5): a rect wholly
        // outside the monitor on the strut side does not
        // intrude into the strip inside it.
        let intrudes = match s.edge {
            Edge::Left => {
                rect.x < m.x.saturating_add(s.thickness)
                    && rect.right() > m.x
                    && s.covers(rect.y, rect.bottom().saturating_sub(1))
            }
            Edge::Right => {
                rect.right() > m.right().saturating_sub(s.thickness)
                    && rect.x < m.right()
                    && s.covers(rect.y, rect.bottom().saturating_sub(1))
            }
            Edge::Top => {
                rect.y < m.y.saturating_add(s.thickness)
                    && rect.bottom() > m.y
                    && s.covers(rect.x, rect.right().saturating_sub(1))
            }
            Edge::Bottom => {
                rect.bottom() > m.bottom().saturating_sub(s.thickness)
                    && rect.y < m.bottom()
                    && s.covers(rect.x, rect.right().saturating_sub(1))
            }
        };
        if intrudes {
            return false;
        }
    }
    true
}

/// Move (never resize, unless the rect cannot fit at all)
/// `rect` the shortest way out of every strut it intrudes
/// into, then clamp inside the full-strut work area.
/// Iterates a bounded number of times because pushing out of
/// one partial strut can push into another on the same edge.
pub fn push_out_of_struts(rect: Geo, monitor: Geo, struts: &[Strut]) -> Geo {
    let m = monitor.sanitized();
    let mut r = rect.sanitized();
    // wm8: push passes scan every strut (8 bounded linear
    // passes, no allocation). The old 64-prefix cap left a
    // rect sitting inside the 65th strut while the result
    // looked pushed clear. Only candidate generation below
    // (quadratic if unbounded) remains capped.
    for _ in 0..8 {
        let mut moved = false;
        for s in struts.iter().map(|s| s.sanitized(m)) {
            if s.thickness == 0 {
                continue;
            }
            match s.edge {
                Edge::Left
                    if r.x < m.x.saturating_add(s.thickness)
                        && r.right() > m.x
                        && s.covers(r.y, r.bottom().saturating_sub(1)) =>
                {
                    r.x = m.x.saturating_add(s.thickness);
                    moved = true;
                }
                Edge::Right
                    if r.right() > m.right().saturating_sub(s.thickness)
                        && r.x < m.right()
                        && s.covers(r.y, r.bottom().saturating_sub(1)) =>
                {
                    r.x = m.right().saturating_sub(s.thickness).saturating_sub(r.w);
                    moved = true;
                }
                Edge::Top
                    if r.y < m.y.saturating_add(s.thickness)
                        && r.bottom() > m.y
                        && s.covers(r.x, r.right().saturating_sub(1)) =>
                {
                    r.y = m.y.saturating_add(s.thickness);
                    moved = true;
                }
                Edge::Bottom
                    if r.bottom() > m.bottom().saturating_sub(s.thickness)
                        && r.y < m.bottom()
                        && s.covers(r.x, r.right().saturating_sub(1)) =>
                {
                    r.y = m.bottom().saturating_sub(s.thickness).saturating_sub(r.h);
                    moved = true;
                }
                _ => {}
            }
        }
        if !moved {
            break;
        }
    }
    let work = work_area_with_struts(m, struts);
    let clamped = r.clamped_inside(work);
    if rect_avoids_struts(clamped, m, struts) {
        return clamped;
    }
    // Final clamping can push a rect back into a partial
    // strut (wm5): try the work-area edges and past each
    // partial span; first candidate that truly avoids
    // every strut wins. If none fits, the clamped rect is
    // the documented fallback.
    // wm8: candidate generation/checking is the quadratic
    // part (candidates x struts), so it stays bounded:
    // spans come from a 64-prefix, and a forged flood past
    // 4096 struts skips refinement entirely and returns
    // the clamped fallback — rect_avoids_struts still
    // answers honestly for it, nothing claims it is clear.
    if struts.len() > 4096 {
        return clamped;
    }
    let mut candidates = vec![
        Geo::new(work.x, clamped.y, clamped.w, clamped.h),
        Geo::new(work.right() - clamped.w, clamped.y, clamped.w, clamped.h),
        Geo::new(clamped.x, work.y, clamped.w, clamped.h),
        Geo::new(clamped.x, work.bottom() - clamped.h, clamped.w, clamped.h),
    ];
    for s in struts.iter().take(64).map(|s| s.sanitized(m)) {
        if let Some((lo, hi)) = s.span {
            candidates.push(Geo::new(
                clamped.x,
                hi.saturating_add(1),
                clamped.w,
                clamped.h,
            ));
            candidates.push(Geo::new(
                clamped.x,
                lo.saturating_sub(clamped.h),
                clamped.w,
                clamped.h,
            ));
            candidates.push(Geo::new(
                hi.saturating_add(1),
                clamped.y,
                clamped.w,
                clamped.h,
            ));
            candidates.push(Geo::new(
                lo.saturating_sub(clamped.w),
                clamped.y,
                clamped.w,
                clamped.h,
            ));
        }
    }
    for cand in candidates {
        let cand = cand.clamped_inside(work);
        if rect_avoids_struts(cand, m, struts) {
            return cand;
        }
    }
    clamped
}

// ---------- overlap scoring & placement strategies ----------

/// Intersection area of two rects (0 when disjoint).
pub fn overlap_area(a: Geo, b: Geo) -> i64 {
    let w = (a.right().min(b.right()) as i64 - a.x.max(b.x) as i64).max(0);
    let h = (a.bottom().min(b.bottom()) as i64 - a.y.max(b.y) as i64).max(0);
    w * h
}

/// Total overlap of `candidate` with `existing`, counting
/// each existing window separately (stacked overlaps count
/// repeatedly, which correctly penalises burying the new
/// window under a pile).
pub fn total_overlap(candidate: Geo, existing: &[Geo]) -> i64 {
    existing
        .iter()
        .map(|e| overlap_area(candidate, *e))
        .fold(0i64, i64::saturating_add)
}

/// How a new floating window chooses its starting rect.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlacementStrategy {
    /// Centre of the work area.
    Center,
    /// Diagonal cascade from the top-left (classic).
    Cascade,
    /// Least-overlap position from a bounded candidate set
    /// (X11 "smart placement" tradition).
    Smart,
    /// Centred on the pointer, clamped into the work area.
    UnderPointer,
    /// Top-left of the work area with a small margin.
    TopLeft,
    /// Wherever the app asked, clamped into the work area.
    AppRequested,
}

impl PlacementStrategy {
    pub fn label(self) -> &'static str {
        match self {
            PlacementStrategy::Center => "Centre",
            PlacementStrategy::Cascade => "Cascade",
            PlacementStrategy::Smart => "Smart (least overlap)",
            PlacementStrategy::UnderPointer => "Under pointer",
            PlacementStrategy::TopLeft => "Top-left",
            PlacementStrategy::AppRequested => "App requested",
        }
    }
    pub const ALL: [PlacementStrategy; 6] = [
        PlacementStrategy::Center,
        PlacementStrategy::Cascade,
        PlacementStrategy::Smart,
        PlacementStrategy::UnderPointer,
        PlacementStrategy::TopLeft,
        PlacementStrategy::AppRequested,
    ];
}

/// Inputs for one placement decision.
#[derive(Clone, Debug)]
pub struct PlacementRequest {
    pub strategy: PlacementStrategy,
    pub work_area: Geo,
    /// Desired size (already includes min-size floors).
    pub w: i32,
    pub h: i32,
    /// Rects already occupying the work area (visible,
    /// non-minimized windows on the target workspace).
    pub existing: Vec<Geo>,
    /// Cascade index (how many windows already cascaded).
    pub cascade_index: usize,
    pub pointer: Option<(i32, i32)>,
    /// Rect the app asked for, if any.
    pub requested: Option<Geo>,
    pub struts: Vec<Strut>,
    /// Monitor rect the struts belong to; defaults to the
    /// work area when the caller has no separate monitor.
    pub monitor: Option<Geo>,
}

/// Why the planner chose what it chose, for logging/UI.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlacementOutcome {
    pub rect: Geo,
    pub strategy: PlacementStrategy,
    /// Overlap area with existing windows at the chosen rect.
    pub overlap: i64,
    /// True when the chosen rect had to be pushed out of a
    /// strut or clamped (the raw strategy result was unusable
    /// as-is).
    pub adjusted: bool,
}

/// Place one new floating window. The result is always
/// inside the work area, at least 1x1, and pushed out of
/// struts when struts were supplied.
pub fn place_window(req: &PlacementRequest) -> PlacementOutcome {
    let area = req.work_area.sanitized();
    let w = req.w.clamp(1, area.w.max(1));
    let h = req.h.clamp(1, area.h.max(1));
    let raw = match req.strategy {
        PlacementStrategy::Center => Geo::new(
            area.x.saturating_add((area.w - w) / 2),
            area.y.saturating_add((area.h - h) / 2),
            w,
            h,
        ),
        PlacementStrategy::Cascade => cascade_rect(area, req.cascade_index, w, h),
        PlacementStrategy::Smart => smart_place(area, w, h, &req.existing),
        PlacementStrategy::UnderPointer => match req.pointer {
            Some((px, py)) => Geo::new(px.saturating_sub(w / 2), py.saturating_sub(h / 2), w, h),
            None => Geo::new(
                area.x.saturating_add((area.w - w) / 2),
                area.y.saturating_add((area.h - h) / 2),
                w,
                h,
            ),
        },
        PlacementStrategy::TopLeft => {
            Geo::new(area.x.saturating_add(16), area.y.saturating_add(16), w, h)
        }
        PlacementStrategy::AppRequested => match req.requested {
            Some(r) => Geo::new(r.x, r.y, w, h),
            None => Geo::new(
                area.x.saturating_add((area.w - w) / 2),
                area.y.saturating_add((area.h - h) / 2),
                w,
                h,
            ),
        },
    };
    let clamped = raw.clamped_inside(area);
    let pushed = if req.struts.is_empty() {
        clamped
    } else {
        push_out_of_struts(clamped, req.monitor.unwrap_or(area), &req.struts)
    };
    // The documented promise is "always inside the work
    // area": a monitor disjoint from the work area (forged
    // request) must not let strut-pushing place the window
    // on the other monitor.
    let rect = pushed.clamped_inside(area);
    PlacementOutcome {
        overlap: total_overlap(rect, &req.existing),
        adjusted: rect != raw,
        rect,
        strategy: req.strategy,
    }
}

/// Least-overlap placement. Candidates: work-area corners/
/// centre/edge-midpoints, positions flush against each
/// existing window's edges (the places a human would slide
/// a window to), and a coarse 4x4 grid. Bounded: at most
/// `9 + 8*existing + 16` candidates, existing capped.
/// Ties break toward the top-left-most candidate so results
/// are deterministic.
pub fn smart_place(area: Geo, w: i32, h: i32, existing: &[Geo]) -> Geo {
    let area = area.sanitized();
    // wm8: score against *every* existing window. Capping
    // the scored set (64 in proof18, then 4096) let the
    // first occupant past the cap be overlapped as if
    // absent while a zero-overlap candidate existed.
    // Scoring is linear per candidate over a slice the
    // caller already built (overlap_area widens to i64, so
    // hostile rects cannot overflow it); the quadratic
    // part is candidates x existing, so flush-candidate
    // generation below is skipped for a forged flood past
    // 4096 occupants, leaving anchors+grid (<=25) scored
    // exactly against all of them.
    let w = w.clamp(1, area.w.max(1));
    let h = h.clamp(1, area.h.max(1));
    let max_x = area.right() - w;
    let max_y = area.bottom() - h;
    let mut candidates: Vec<(i32, i32)> = Vec::new();
    let mut seen_candidates: std::collections::HashSet<(i32, i32)> =
        std::collections::HashSet::new();
    let mut push = |x: i32, y: i32| {
        let c = (
            x.clamp(area.x, max_x.max(area.x)),
            y.clamp(area.y, max_y.max(area.y)),
        );
        if seen_candidates.insert(c) {
            candidates.push(c);
        }
    };
    // Anchors.
    for &(x, y) in &[
        (area.x, area.y),
        (max_x, area.y),
        (area.x, max_y),
        (max_x, max_y),
        (area.x + (area.w - w) / 2, area.y + (area.h - h) / 2),
        (area.x + (area.w - w) / 2, area.y),
        (area.x, area.y + (area.h - h) / 2),
        (max_x, area.y + (area.h - h) / 2),
        (area.x + (area.w - w) / 2, max_y),
    ] {
        push(x, y);
    }
    // Flush against existing windows (with a 1px breathing
    // gap so borders do not merge visually). Sanitised so
    // hostile rects cannot overflow candidate arithmetic;
    // skipped entirely past 4096 occupants (see above).
    let flush = if existing.len() <= 4096 { 64 } else { 0 };
    for e in existing.iter().take(flush).map(|e| e.sanitized()) {
        push(e.right().saturating_add(1), e.y);
        push(e.x.saturating_sub(w).saturating_sub(1), e.y);
        push(e.x, e.bottom().saturating_add(1));
        push(e.x, e.y.saturating_sub(h).saturating_sub(1));
        push(e.right().saturating_add(1), e.bottom().saturating_sub(h));
        push(
            e.x.saturating_sub(w).saturating_sub(1),
            e.bottom().saturating_sub(h),
        );
        push(e.right().saturating_sub(w), e.bottom().saturating_add(1));
        push(
            e.right().saturating_sub(w),
            e.y.saturating_sub(h).saturating_sub(1),
        );
    }
    // Coarse grid fallback for crowded desktops.
    for gy in 0..4 {
        for gx in 0..4 {
            push(
                area.x + (area.w - w) * gx / 3,
                area.y + (area.h - h) * gy / 3,
            );
        }
    }
    let mut best: Option<(i64, i32, i32)> = None; // (overlap, y, x)
    for (x, y) in candidates {
        let rect = Geo::new(x, y, w, h);
        let score = total_overlap(rect, existing);
        let key = (score, y, x);
        if best.is_none_or(|b| key < b) {
            best = Some(key);
            if score == 0 && x == area.x && y == area.y {
                break; // cannot do better than zero at origin
            }
        }
    }
    let (_, y, x) = best.unwrap_or((0, area.y, area.x));
    Geo::new(x, y, w, h)
}

/// Collect the occupying rects for a placement request from
/// the model: windows *visible on* `workspace` — the
/// window's monitor shows `workspace`, the window belongs
/// to it (or is sticky, so it shows there too), and it is
/// not minimized — excluding `exclude` (the window being
/// placed, when re-placing). A workspace no monitor shows
/// has no visible occupants and yields nothing; a window
/// assigned to `workspace` but sitting on a monitor showing
/// something else does not occupy this workspace's area,
/// and neither does a sticky window on another monitor.
/// Duplicate window ids occupy once; rects are sanitised.
pub fn occupying_rects(wm: &Wm, workspace: u64, exclude: Option<u64>) -> Vec<Geo> {
    // Duplicated monitor ids are ambiguous (see below).
    let mut shown: std::collections::HashMap<u64, u64> = std::collections::HashMap::new();
    let mut ambiguous: std::collections::HashSet<u64> = std::collections::HashSet::new();
    for m in &wm.monitors {
        // A duplicated monitor id is ambiguous: the model
        // treats its windows as not visible, so they occupy
        // nothing here either (first-record-wins disagreed).
        if shown.insert(m.id, m.workspace).is_some() {
            ambiguous.insert(m.id);
        }
    }
    let mut seen: std::collections::HashSet<u64> = std::collections::HashSet::new();
    wm.windows
        .iter()
        .filter(|w| !ambiguous.contains(&w.monitor))
        .filter(|w| Some(w.id) != exclude && seen.insert(w.id))
        .filter(|w| w.workspace == workspace || w.sticky)
        .filter(|w| w.state != WindowState::Minimized)
        .filter(|w| shown.get(&w.monitor) == Some(&workspace))
        .map(|w| w.rect.sanitized())
        .collect()
}

// ---------- stacking layers ----------

/// Stacking layer, bottom to top. Mirrors the EWMH window
/// type / state layering every desktop converged on:
/// desktop icons below, normal windows, always-on-top,
/// docks/panels, fullscreen above everything on its monitor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum StackLayer {
    Desktop = 0,
    Below = 1,
    Normal = 2,
    Above = 3,
    Dock = 4,
    Fullscreen = 5,
}

impl StackLayer {
    pub fn label(self) -> &'static str {
        match self {
            StackLayer::Desktop => "Desktop",
            StackLayer::Below => "Below",
            StackLayer::Normal => "Normal",
            StackLayer::Above => "Above (always on top)",
            StackLayer::Dock => "Dock / panel",
            StackLayer::Fullscreen => "Fullscreen",
        }
    }
    pub const ALL: [StackLayer; 6] = [
        StackLayer::Desktop,
        StackLayer::Below,
        StackLayer::Normal,
        StackLayer::Above,
        StackLayer::Dock,
        StackLayer::Fullscreen,
    ];
    pub fn from_label(s: &str) -> Option<StackLayer> {
        StackLayer::ALL.iter().find(|l| l.label() == s).copied()
    }
}

/// The layer a model window belongs in, derived from its
/// state/flags unless a rule pinned an explicit layer
/// (caller passes overrides to [`restack`]).
pub fn layer_of(window: &Window) -> StackLayer {
    if window.state == WindowState::Fullscreen {
        StackLayer::Fullscreen
    } else if window.always_on_top {
        StackLayer::Above
    } else {
        StackLayer::Normal
    }
}

/// Compute a full stacking order (bottom first, top last —
/// same convention as `Wm::z_order`) honouring layers while
/// preserving the current relative order inside each layer
/// (stable restack: raising one window must not shuffle its
/// neighbours). Windows missing from `current` (new) go on
/// top of their layer; ids in `current` that no longer exist
/// are dropped. `overrides` pin explicit layers by id.
pub fn restack(windows: &[Window], current: &[u64], overrides: &[(u64, StackLayer)]) -> Vec<u64> {
    // Index once: per-comparison linear searches over
    // overrides/current made forged 30k-window inputs
    // quadratic-plus. First occurrence wins for duplicates.
    let mut override_map: std::collections::HashMap<u64, StackLayer> =
        std::collections::HashMap::new();
    for (id, l) in overrides {
        override_map.entry(*id).or_insert(*l);
    }
    let mut rank_map: std::collections::HashMap<u64, usize> = std::collections::HashMap::new();
    for (i, id) in current.iter().enumerate() {
        rank_map.entry(*id).or_insert(i);
    }
    // Duplicate window ids appear once in the stacking order.
    let mut seen: std::collections::HashSet<u64> = std::collections::HashSet::new();
    let mut order: Vec<&Window> = windows.iter().filter(|w| seen.insert(w.id)).collect();
    order.sort_by_key(|w| {
        (
            override_map
                .get(&w.id)
                .copied()
                .unwrap_or_else(|| layer_of(w)),
            rank_map.get(&w.id).copied().unwrap_or(usize::MAX),
        )
    });
    order.iter().map(|w| w.id).collect()
}

/// Raise `id` to the top of its own layer (never above a
/// higher layer: an always-on-top window stays above a
/// raised normal window). Returns the new order.
pub fn raise_within_layer(
    windows: &[Window],
    current: &[u64],
    overrides: &[(u64, StackLayer)],
    id: u64,
) -> Vec<u64> {
    // Index once: filtering `current` with a linear window
    // search per entry was quadratic.
    let valid: std::collections::HashSet<u64> = windows.iter().map(|w| w.id).collect();
    let mut seen: std::collections::HashSet<u64> = std::collections::HashSet::new();
    let mut order: Vec<u64> = current
        .iter()
        .copied()
        .filter(|c| *c != id && valid.contains(c) && seen.insert(*c))
        .collect();
    // Windows missing from `current` must be ranked
    // explicitly below the raised window: leaving them out
    // gave them restack's top-of-layer rank, so a missing
    // same-layer window ended up *above* the raised one.
    for w in windows {
        if w.id != id && seen.insert(w.id) {
            order.push(w.id);
        }
    }
    if valid.contains(&id) {
        order.push(id);
    }
    restack(windows, &order, overrides)
}

/// Lower `id` to the bottom of its own layer.
pub fn lower_within_layer(
    windows: &[Window],
    current: &[u64],
    overrides: &[(u64, StackLayer)],
    id: u64,
) -> Vec<u64> {
    let valid: std::collections::HashSet<u64> = windows.iter().map(|w| w.id).collect();
    let mut seen: std::collections::HashSet<u64> = std::collections::HashSet::new();
    // Output holds at most one entry per window; reserving
    // for a forged current list would allocate for ids that
    // are all dropped as duplicates/unknown.
    let mut order: Vec<u64> =
        Vec::with_capacity(current.len().min(windows.len().saturating_add(1)));
    if valid.contains(&id) {
        seen.insert(id);
        order.push(id);
    }
    order.extend(
        current
            .iter()
            .copied()
            .filter(|c| *c != id && valid.contains(c) && seen.insert(*c)),
    );
    // Missing windows keep restack's top-of-layer position,
    // ranked explicitly after the current order.
    for w in windows {
        if seen.insert(w.id) {
            order.push(w.id);
        }
    }
    restack(windows, &order, overrides)
}

/// Is `id` the topmost window of its layer in `order`?
pub fn is_top_of_layer(
    windows: &[Window],
    order: &[u64],
    overrides: &[(u64, StackLayer)],
    id: u64,
) -> bool {
    // Index once: a window+override search per order entry
    // was quadratic. First occurrence wins for duplicates.
    let mut by_id: std::collections::HashMap<u64, &Window> = std::collections::HashMap::new();
    for w in windows {
        by_id.entry(w.id).or_insert(w);
    }
    let mut override_map: std::collections::HashMap<u64, StackLayer> =
        std::collections::HashMap::new();
    for (oid, l) in overrides {
        override_map.entry(*oid).or_insert(*l);
    }
    let Some(w) = by_id.get(&id) else {
        return false;
    };
    let my_layer = override_map
        .get(&id)
        .copied()
        .unwrap_or_else(|| layer_of(w));
    // Walk top-down; the first window of my layer decides.
    for oid in order.iter().rev() {
        if let Some(other) = by_id.get(oid) {
            let l = override_map
                .get(oid)
                .copied()
                .unwrap_or_else(|| layer_of(other));
            if l == my_layer {
                return *oid == id;
            }
        }
    }
    false
}

// ---------- focus-stealing prevention ----------

/// Who is asking for focus, and how the request arrived.
/// The distinction is the whole of focus-stealing
/// prevention: user-initiated activation is honoured,
/// background apps get an urgency hint instead.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FocusRequestSource {
    /// The user clicked / Alt-Tabbed / launched it just now.
    UserAction,
    /// A new window opened from a user launch, but the user
    /// has since started typing in another window.
    NewWindowAfterTyping,
    /// A background app raised itself (timer, network event,
    /// finished download...).
    BackgroundApp,
    /// The currently focused window closed/minimized and
    /// focus must go somewhere.
    FocusFallback,
}

/// What the WM should do with a focus request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FocusDecision {
    /// Focus (and raise) the window.
    Focus,
    /// Do not focus; mark urgent / flash the taskbar entry.
    MarkUrgent,
    /// Do nothing at all (already focused, or minimized).
    Ignore,
}

/// Decide a focus request. `ms_since_user_input` is how long
/// ago the user last typed/clicked in the *currently focused*
/// window; `grace_ms` is the launch grace period during
/// which a new window may still take focus (desktops use
/// roughly 1-5s). Pure function of its inputs so the policy
/// is testable without a compositor clock.
pub fn focus_decision(
    source: FocusRequestSource,
    target_state: WindowState,
    already_focused: bool,
    ms_since_user_input: i64,
    grace_ms: i64,
) -> FocusDecision {
    if already_focused {
        return FocusDecision::Ignore;
    }
    match source {
        FocusRequestSource::UserAction | FocusRequestSource::FocusFallback => {
            // Even a user action does not un-minimize by
            // focus alone in this model; the caller restores
            // first, then focuses. Report urgent so the
            // taskbar entry flashes if it cannot focus.
            if target_state == WindowState::Minimized {
                FocusDecision::MarkUrgent
            } else {
                FocusDecision::Focus
            }
        }
        FocusRequestSource::NewWindowAfterTyping => {
            if target_state == WindowState::Minimized {
                FocusDecision::Ignore
            } else if ms_since_user_input >= grace_ms.max(0) {
                FocusDecision::Focus
            } else {
                FocusDecision::MarkUrgent
            }
        }
        FocusRequestSource::BackgroundApp => {
            if target_state == WindowState::Minimized {
                FocusDecision::Ignore
            } else {
                FocusDecision::MarkUrgent
            }
        }
    }
}

/// Pick the fallback focus target when the focused window
/// goes away: most-recently-used visible, non-minimized
/// window on the same workspace (sticky counts), else any
/// visible window, else none. `mru` is front = most recent,
/// matching `Wm::mru`. With no MRU candidate the stacking
/// order decides, topmost (`z_order` back) first, with the
/// same same-workspace preference.
pub fn focus_fallback(wm: &Wm, closing: u64) -> Option<u64> {
    // Index once: a window+monitor lookup per MRU entry
    // (twice) was quadratic.
    let mut by_id: std::collections::HashMap<u64, &Window> = std::collections::HashMap::new();
    for w in &wm.windows {
        by_id.entry(w.id).or_insert(w);
    }
    let mut shown: std::collections::HashMap<u64, u64> = std::collections::HashMap::new();
    let mut ambiguous: std::collections::HashSet<u64> = std::collections::HashSet::new();
    for m in &wm.monitors {
        if shown.insert(m.id, m.workspace).is_some() {
            ambiguous.insert(m.id);
        }
    }
    let closing_ws = by_id.get(&closing).map(|w| w.workspace);
    let usable = |w: &Window| {
        w.id != closing
            && !ambiguous.contains(&w.monitor)
            && w.state != WindowState::Minimized
            && shown
                .get(&w.monitor)
                .is_some_and(|ws| w.sticky || *ws == w.workspace)
    };
    // Same workspace first, in MRU order; remember the
    // first usable window anywhere as the second choice.
    let mut seen: std::collections::HashSet<u64> = std::collections::HashSet::new();
    let mut any: Option<u64> = None;
    for id in &wm.mru {
        if !seen.insert(*id) {
            continue;
        }
        if let Some(w) = by_id.get(id) {
            if usable(w) {
                if Some(w.workspace) == closing_ws || w.sticky {
                    return Some(w.id);
                }
                if any.is_none() {
                    any = Some(w.id);
                }
            }
        }
    }
    if any.is_some() {
        return any;
    }
    // No MRU candidate: fall back to stacking order,
    // topmost first (`z_order` back = topmost, so walk it
    // in reverse), still preferring the closing window's
    // workspace over a merely visible window elsewhere.
    // Duplicated z-order entries count once.
    let mut seen: std::collections::HashSet<u64> = std::collections::HashSet::new();
    let mut any: Option<u64> = None;
    for id in wm.z_order.iter().rev() {
        if !seen.insert(*id) {
            continue;
        }
        if let Some(w) = by_id.get(id) {
            if usable(w) {
                if Some(w.workspace) == closing_ws || w.sticky {
                    return Some(w.id);
                }
                if any.is_none() {
                    any = Some(w.id);
                }
            }
        }
    }
    any
}

#[cfg(test)]
mod tests {

    #[test]
    fn proof8_under_pointer_extreme_pointer_no_overflow() {
        let mut r = request(PlacementStrategy::UnderPointer);
        r.pointer = Some((i32::MIN, i32::MIN));
        let out = place_window(&r);
        assert_eq!((out.rect.x, out.rect.y), (0, 0));
        r.pointer = Some((i32::MAX, i32::MAX));
        let out = place_window(&r);
        assert!(out.rect.right() <= 1920 && out.rect.bottom() <= 1080);
    }
    use super::*;
    use crate::model::demo_wm;

    fn area() -> Geo {
        Geo::new(0, 0, 1920, 1080)
    }

    #[test]
    fn full_struts_shrink_work_area() {
        let wa = work_area_with_struts(
            area(),
            &[
                Strut::full(Edge::Top, 32),
                Strut::full(Edge::Bottom, 48),
                Strut::full(Edge::Left, 64),
            ],
        );
        assert_eq!(wa, Geo::new(64, 32, 1920 - 64, 1080 - 32 - 48));
    }

    #[test]
    fn partial_strut_does_not_shrink_work_area_but_blocks_span() {
        let struts = [Strut::partial(Edge::Bottom, 48, 0, 400)];
        assert_eq!(work_area_with_struts(area(), &struts), area());
        // Window over the dock span intrudes; beside it does not.
        assert!(!rect_avoids_struts(
            Geo::new(0, 1000, 300, 80),
            area(),
            &struts
        ));
        assert!(rect_avoids_struts(
            Geo::new(500, 1000, 300, 80),
            area(),
            &struts
        ));
        let pushed = push_out_of_struts(Geo::new(0, 1000, 300, 80), area(), &struts);
        assert!(rect_avoids_struts(pushed, area(), &struts));
        assert_eq!(pushed.bottom(), 1080 - 48);
    }

    #[test]
    fn hostile_strut_is_clamped() {
        let wa = work_area_with_struts(area(), &[Strut::full(Edge::Left, 999_999)]);
        assert!(wa.w >= 960);
        let wa2 = work_area_with_struts(area(), &[Strut::full(Edge::Top, -50)]);
        assert_eq!(wa2, area());
    }

    #[test]
    fn overlap_math() {
        assert_eq!(
            overlap_area(Geo::new(0, 0, 100, 100), Geo::new(50, 50, 100, 100)),
            2500
        );
        assert_eq!(
            overlap_area(Geo::new(0, 0, 10, 10), Geo::new(20, 20, 10, 10)),
            0
        );
        assert_eq!(
            total_overlap(
                Geo::new(0, 0, 100, 100),
                &[Geo::new(0, 0, 100, 100), Geo::new(0, 0, 50, 50)]
            ),
            12_500
        );
    }

    fn request(strategy: PlacementStrategy) -> PlacementRequest {
        PlacementRequest {
            strategy,
            work_area: area(),
            w: 800,
            h: 600,
            existing: Vec::new(),
            cascade_index: 0,
            pointer: None,
            requested: None,
            struts: Vec::new(),
            monitor: None,
        }
    }

    #[test]
    fn center_and_topleft_and_pointer() {
        let c = place_window(&request(PlacementStrategy::Center));
        assert_eq!(c.rect, Geo::new(560, 240, 800, 600));
        assert!(!c.adjusted);
        let mut r = request(PlacementStrategy::UnderPointer);
        r.pointer = Some((10, 10));
        let p = place_window(&r);
        assert_eq!((p.rect.x, p.rect.y), (0, 0)); // clamped
        assert!(p.adjusted);
        let mut r2 = request(PlacementStrategy::AppRequested);
        r2.requested = Some(Geo::new(5000, 5000, 10, 10));
        let a = place_window(&r2);
        assert!(a.rect.right() <= 1920 && a.rect.bottom() <= 1080);
    }

    #[test]
    fn smart_avoids_existing() {
        let mut r = request(PlacementStrategy::Smart);
        r.existing = vec![Geo::new(0, 0, 960, 1080)];
        let out = place_window(&r);
        assert_eq!(out.overlap, 0);
        assert!(out.rect.x >= 960);
    }

    #[test]
    fn smart_crowded_still_inside_and_deterministic() {
        let existing: Vec<Geo> = (0..20)
            .map(|i| Geo::new((i % 5) * 380, (i / 5) * 260, 380, 260))
            .collect();
        let a = smart_place(area(), 800, 600, &existing);
        let b = smart_place(area(), 800, 600, &existing);
        assert_eq!(a, b);
        assert!(a.x >= 0 && a.right() <= 1920 && a.y >= 0 && a.bottom() <= 1080);
    }

    #[test]
    fn placement_respects_struts() {
        let mut r = request(PlacementStrategy::TopLeft);
        r.struts = vec![Strut::full(Edge::Top, 40)];
        r.monitor = Some(area());
        let out = place_window(&r);
        assert!(out.rect.y >= 40);
    }

    #[test]
    fn oversized_window_shrinks_to_area() {
        let mut r = request(PlacementStrategy::Center);
        r.w = 99999;
        r.h = 99999;
        let out = place_window(&r);
        assert_eq!((out.rect.w, out.rect.h), (1920, 1080));
    }

    #[test]
    fn restack_honours_layers_and_stability() {
        let mut wm = demo_wm();
        // Make window[0] always-on-top, window[1] fullscreen.
        let ids: Vec<u64> = wm.windows.iter().map(|w| w.id).collect();
        wm.windows[0].always_on_top = true;
        wm.windows[1].state = WindowState::Fullscreen;
        let order = restack(&wm.windows, &ids, &[]);
        assert_eq!(*order.last().unwrap(), ids[1], "fullscreen on top");
        let pos = |id: u64| order.iter().position(|o| *o == id).unwrap();
        assert!(pos(ids[0]) > pos(ids[2]), "above layer over normal");
        // Stability: normal-layer windows keep relative order
        // (demo desktop already has an always-on-top window).
        let normal_ids: Vec<u64> = wm
            .windows
            .iter()
            .filter(|w| layer_of(w) == StackLayer::Normal)
            .map(|w| w.id)
            .collect();
        let normals: Vec<u64> = order
            .iter()
            .copied()
            .filter(|id| normal_ids.contains(id))
            .collect();
        assert_eq!(normals, normal_ids);
    }

    #[test]
    fn raise_stays_within_layer() {
        let mut wm = demo_wm();
        let ids: Vec<u64> = wm.windows.iter().map(|w| w.id).collect();
        wm.windows[0].always_on_top = true;
        let order = raise_within_layer(&wm.windows, &ids, &[], ids[2]);
        // Raised normal window is top of Normal, still below Above.
        assert!(is_top_of_layer(&wm.windows, &order, &[], ids[2]));
        // Topmost overall is an Above-layer window, not the
        // raised normal one.
        let top = wm.window(*order.last().unwrap()).unwrap();
        assert_eq!(layer_of(top), StackLayer::Above);
        let lowered = lower_within_layer(&wm.windows, &order, &[], ids[2]);
        assert_eq!(lowered[0], ids[2]);
    }

    #[test]
    fn restack_drops_dead_and_appends_new() {
        let wm = demo_wm();
        let ids: Vec<u64> = wm.windows.iter().map(|w| w.id).collect();
        let mut current = vec![999_999];
        current.extend_from_slice(&ids[1..]);
        let order = restack(&wm.windows, &current, &[]);
        assert!(!order.contains(&999_999));
        assert_eq!(order.len(), ids.len());
        assert!(order.contains(&ids[0]));
    }

    #[test]
    fn focus_decision_matrix() {
        use FocusDecision::*;
        use FocusRequestSource::*;
        assert_eq!(
            focus_decision(UserAction, WindowState::Normal, false, 0, 1000),
            Focus
        );
        assert_eq!(
            focus_decision(UserAction, WindowState::Normal, true, 0, 1000),
            Ignore
        );
        assert_eq!(
            focus_decision(BackgroundApp, WindowState::Normal, false, 99999, 1000),
            MarkUrgent
        );
        assert_eq!(
            focus_decision(BackgroundApp, WindowState::Minimized, false, 0, 1000),
            Ignore
        );
        // Typing 100ms ago, grace 2000ms: do not steal.
        assert_eq!(
            focus_decision(NewWindowAfterTyping, WindowState::Normal, false, 100, 2000),
            MarkUrgent
        );
        // Idle past grace: focus is fine.
        assert_eq!(
            focus_decision(NewWindowAfterTyping, WindowState::Normal, false, 5000, 2000),
            Focus
        );
    }

    #[test]
    fn focus_fallback_prefers_mru_same_workspace() {
        let mut wm = demo_wm();
        let focused = wm.focused.expect("demo has focus");
        let fb = focus_fallback(&wm, focused).expect("fallback exists");
        assert_ne!(fb, focused);
        assert!(wm.is_visible(wm.window(fb).unwrap()));
        // Closing everything leaves none.
        let all: Vec<u64> = wm.windows.iter().map(|w| w.id).collect();
        for id in all {
            let _ = wm.close_window(id);
        }
        assert_eq!(focus_fallback(&wm, focused), None);
    }

    #[test]
    fn occupying_rects_excludes_minimized_and_self() {
        let mut wm = demo_wm();
        let ws = wm.windows[0].workspace;
        let before = occupying_rects(&wm, ws, None).len();
        let id = wm.windows[0].id;
        assert_eq!(occupying_rects(&wm, ws, Some(id)).len(), before - 1);
        wm.set_state(id, WindowState::Minimized).ok();
        assert_eq!(occupying_rects(&wm, ws, None).len(), before - 1);
    }
}

#[cfg(test)]
mod proof3_tests {
    use super::*;
    #[test]
    fn smart_place_hostile_existing_never_panics() {
        let area = Geo::new(0, 0, 1920, 1080);
        let existing = vec![Geo::new(i32::MAX - 10, i32::MIN + 10, 100, 100); 5000];
        let out = smart_place(area, 800, 600, &existing);
        assert!(out.x >= 0 && out.y >= 0 && out.right() <= 1920 && out.bottom() <= 1080);
        assert_eq!(
            total_overlap(area, &[Geo::new(0, 0, i32::MAX, i32::MAX); 4]),
            4 * 1920 * 1080
        );
    }
}

#[cfg(test)]
mod proof9_tests {
    use super::*;
    #[test]
    fn proof9_place_window_stays_inside_work_area_with_disjoint_monitor() {
        let req = PlacementRequest {
            work_area: Geo::new(0, 0, 100, 100),
            w: 50,
            h: 50,
            strategy: PlacementStrategy::Center,
            existing: Vec::new(),
            cascade_index: 0,
            pointer: None,
            requested: None,
            struts: vec![Strut::full(Edge::Left, 10)],
            monitor: Some(Geo::new(1000, 0, 100, 100)),
        };
        let out = place_window(&req);
        assert!(
            out.rect.x >= 0
                && out.rect.right() <= 100
                && out.rect.y >= 0
                && out.rect.bottom() <= 100,
            "placed outside work area: {:?}",
            out.rect
        );
    }
    #[test]
    fn proof9_restack_dedupes_window_ids() {
        let wm = crate::model::demo_wm();
        let w = wm.windows[0].clone();
        let order = restack(&[w.clone(), w.clone()], &[w.id, w.id], &[]);
        assert_eq!(order, vec![w.id]);
    }
}

#[cfg(test)]
mod proof18_tests {
    use super::*;

    #[test]
    fn proof18_smart_place_65th_existing_window_not_ignored() {
        let area = Geo::new(0, 0, 400, 400);
        let mut existing: Vec<Geo> = (0..64).map(|_| Geo::new(390, 390, 10, 10)).collect();
        // The real occupant of the top-left 200x200.
        existing.push(Geo::new(0, 0, 200, 200));
        let placed = smart_place(area, 100, 100, &existing);
        let overlap = total_overlap(placed, &existing);
        assert_eq!(overlap, 0, "placed {placed:?} overlaps existing");
    }
}

#[cfg(test)]
mod proof170_tests {
    use super::*;
    #[test]
    fn proof170_stack_layer_label_exact() {
        for bad in ["above", "Above", "fullscreen", "Desktop ", "Dock "] {
            assert_eq!(StackLayer::from_label(bad), None, "{bad:?}");
        }
        for l in StackLayer::ALL {
            assert_eq!(StackLayer::from_label(l.label()), Some(l));
        }
    }
}

#[cfg(test)]
mod wm3_tests {
    use super::*;
    use crate::model::demo_wm;

    #[test]
    fn wm3_raise_missing_same_layer_window_stays_below() {
        let mut wm = demo_wm();
        // All Normal layer for a clean same-layer check.
        for w in &mut wm.windows {
            w.always_on_top = false;
            if w.state == WindowState::Fullscreen {
                w.state = WindowState::Normal;
            }
        }
        let ids: Vec<u64> = wm.windows.iter().map(|w| w.id).collect();
        let (raised, missing) = (ids[0], ids[1]);
        // `missing` is absent from the current order.
        let current: Vec<u64> = ids.iter().copied().filter(|id| *id != missing).collect();
        let order = raise_within_layer(&wm.windows, &current, &[], raised);
        assert_eq!(order.len(), ids.len());
        assert_eq!(
            *order.last().unwrap(),
            raised,
            "missing window above raised: {order:?}"
        );
        assert!(is_top_of_layer(&wm.windows, &order, &[], raised));
        assert!(!is_top_of_layer(&wm.windows, &order, &[], missing));
        let lowered = lower_within_layer(&wm.windows, &current, &[], raised);
        assert_eq!(lowered[0], raised);
        assert_eq!(lowered.len(), ids.len());
    }

    #[test]
    fn wm3_focus_fallback_dedupes_forged_mru() {
        let mut wm = demo_wm();
        let focused = wm.focused.unwrap();
        let other = wm
            .visible_windows()
            .iter()
            .find(|w| w.id != focused)
            .map(|w| w.id)
            .unwrap();
        wm.mru = vec![focused, focused, 999_999, other, other];
        assert_eq!(focus_fallback(&wm, focused), Some(other));
    }
}

#[cfg(test)]
mod wm4_tests {
    use super::*;
    use crate::model::demo_wm;

    #[test]
    fn wm4_focus_fallback_z_order_topmost_same_workspace_first() {
        let mut wm = demo_wm();
        // Visible windows: ws1 on primary, ws2 on second.
        let ws1: Vec<u64> = wm
            .windows
            .iter()
            .filter(|w| w.workspace == wm.workspaces[0].id && w.state != WindowState::Minimized)
            .map(|w| w.id)
            .collect();
        let ws2: Vec<u64> = wm
            .windows
            .iter()
            .filter(|w| w.workspace == wm.workspaces[1].id)
            .map(|w| w.id)
            .collect();
        assert!(ws1.len() >= 3 && !ws2.is_empty());
        let closing = ws1[0];
        // No MRU candidates: z-order decides. A ws2 window
        // sits topmost overall, but same-workspace wins;
        // within ws1 the topmost (back of z_order) wins,
        // not the bottom-most the old front scan picked.
        wm.mru = vec![closing];
        wm.z_order = vec![ws1[1], ws1[2], ws2[0]];
        assert_eq!(focus_fallback(&wm, closing), Some(ws1[2]));
        // No same-workspace candidate: topmost visible.
        wm.z_order = vec![ws2[0], ws1[1]];
        wm.window_mut(ws1[1]).unwrap().state = WindowState::Minimized;
        assert_eq!(focus_fallback(&wm, closing), Some(ws2[0]));
    }

    #[test]
    fn wm4_occupying_rects_visible_on_workspace_only() {
        let mut wm = demo_wm();
        let ws1 = wm.workspaces[0].id;
        let ws2 = wm.workspaces[1].id;
        let ws3 = wm.workspaces[2].id; // shown nowhere
        let primary = wm.monitors[0].id;
        let second = wm.monitors[1].id;
        let base = occupying_rects(&wm, ws1, None).len();
        assert!(base >= 3);
        // A ws1 window sitting on the second monitor (which
        // shows ws2) is not visible on ws1 and must not
        // occupy ws1's area.
        let moved = wm
            .windows
            .iter()
            .find(|w| w.workspace == ws1 && w.state != WindowState::Minimized)
            .map(|w| w.id)
            .unwrap();
        wm.window_mut(moved).unwrap().monitor = second;
        assert_eq!(occupying_rects(&wm, ws1, None).len(), base - 1);
        wm.window_mut(moved).unwrap().monitor = primary;
        // Sticky on the other monitor occupies ws2, not ws1;
        // sticky on primary occupies ws1.
        let sticky = wm
            .windows
            .iter()
            .find(|w| w.workspace == ws3)
            .map(|w| w.id)
            .unwrap();
        let ws2_base = occupying_rects(&wm, ws2, None).len();
        {
            let w = wm.window_mut(sticky).unwrap();
            w.sticky = true;
            w.monitor = second;
        }
        assert_eq!(occupying_rects(&wm, ws1, None).len(), base);
        assert_eq!(occupying_rects(&wm, ws2, None).len(), ws2_base + 1);
        // A workspace no monitor shows has no visible
        // occupants, however many windows belong to it.
        assert!(occupying_rects(&wm, ws3, None).is_empty());
        // Duplicate records occupy once.
        let dup = wm.windows[0].clone();
        wm.windows.push(dup);
        assert_eq!(occupying_rects(&wm, ws1, None).len(), base);
    }
}

#[cfg(test)]
mod wm5_tests {
    use super::*;
    #[test]
    fn wm5_strut_strip_intersection_and_pushout() {
        let mon = Geo::new(0, 0, 1000, 1000);
        // Wholly left of the monitor: no intrusion.
        let struts = [Strut::full(Edge::Left, 100)];
        assert!(rect_avoids_struts(
            Geo::new(-500, 0, 300, 100),
            mon,
            &struts
        ));
        // Oversized rect vs partial strut: pushed past the
        // span when the axis push cannot fit.
        let partial = [Strut::partial(Edge::Left, 400, 0, 100)];
        let pushed = push_out_of_struts(Geo::new(0, 0, 700, 100), mon, &partial);
        assert!(rect_avoids_struts(pushed, mon, &partial), "{pushed:?}");
        // Opposing half struts: degenerate work area stays
        // inside the monitor.
        let wa = work_area_with_struts(
            Geo::new(0, 0, 100, 100),
            &[Strut::full(Edge::Left, 50), Strut::full(Edge::Right, 50)],
        );
        assert!(wa.x >= 0 && wa.right() <= 100 && wa.w >= 1, "{wa:?}");
    }
}

#[cfg(test)]
mod wm7_tests {
    use super::*;
    #[test]
    fn wm7_reversed_strut_span_still_blocks() {
        let monitor = Geo::new(0, 0, 800, 600);
        let strut = Strut {
            edge: Edge::Left,
            thickness: 64,
            span: Some((500, 100)),
        };
        assert!(!rect_avoids_struts(
            Geo::new(0, 200, 800, 600),
            monitor,
            &[strut]
        ));
        let moved = push_out_of_struts(Geo::new(0, 200, 400, 300), monitor, &[strut]);
        assert!(moved.x >= 64, "{moved:?}");
    }
}

#[cfg(test)]
mod wm8_tests {
    use super::*;
    #[test]
    fn wm8_strut_past_old_cap_still_blocks() {
        let monitor = Geo::new(0, 0, 1000, 800);
        // 64 harmless zero struts, then a real left reservation
        // as the 65th: the old prefix cap made it invisible.
        let mut struts = vec![Strut::full(Edge::Left, 0); 64];
        struts.push(Strut::full(Edge::Left, 120));
        let rect = Geo::new(0, 100, 400, 300);
        assert!(
            !rect_avoids_struts(rect, monitor, &struts),
            "65th strut ignored: false-ready"
        );
        let wa = work_area_with_struts(monitor, &struts);
        assert_eq!(wa.x, 120, "work area claimed reserved pixels: {wa:?}");
        let moved = push_out_of_struts(rect, monitor, &struts);
        assert!(moved.x >= 120, "not pushed out of 65th strut: {moved:?}");
        assert!(rect_avoids_struts(moved, monitor, &struts));
        // A partial strut past the cap blocks its span too.
        let mut partial = vec![Strut::full(Edge::Top, 0); 64];
        partial.push(Strut::partial(Edge::Bottom, 48, 0, 400));
        assert!(!rect_avoids_struts(
            Geo::new(0, 700, 300, 80),
            monitor,
            &partial
        ));
        let moved = push_out_of_struts(Geo::new(0, 700, 300, 80), monitor, &partial);
        assert!(
            rect_avoids_struts(moved, monitor, &partial),
            "partial 65th strut not avoided: {moved:?}"
        );
    }
    #[test]
    fn wm8_smart_place_scores_occupant_past_old_cap() {
        // 4096 occupants in the far corner, then a 4097th
        // covering the origin quadrant: the old scored-prefix
        // cap returned the origin overlapping it by 10_000
        // while zero-overlap candidates exist.
        let area = Geo::new(0, 0, 400, 400);
        let mut existing = vec![Geo::new(390, 390, 10, 10); 4096];
        existing.push(Geo::new(0, 0, 200, 200));
        let placed = smart_place(area, 100, 100, &existing);
        assert_eq!(
            total_overlap(placed, &existing),
            0,
            "placed overlapping past-cap occupant: {placed:?}"
        );
    }
}

#[cfg(test)]
mod wm_depth_d_tests {
    use super::*;
    use crate::model::demo_wm;

    #[test]
    fn wm_depth_d_strut_span_off_monitor_and_empty_rect() {
        let monitor = Geo::new(0, 0, 1000, 800);
        // Span wholly below the monitor: no reservation in
        // invisible space, no push for a window down there.
        let off = [Strut::partial(Edge::Left, 100, 2000, 3000)];
        assert!(rect_avoids_struts(
            Geo::new(0, 2100, 300, 100),
            monitor,
            &off
        ));
        assert_eq!(
            push_out_of_struts(Geo::new(0, 100, 300, 100), monitor, &off).x,
            0
        );
        // Span partly on the monitor still blocks its part.
        let part = [Strut::partial(Edge::Left, 100, 700, 3000)];
        assert!(!rect_avoids_struts(
            Geo::new(0, 750, 300, 40),
            monitor,
            &part
        ));
        assert!(rect_avoids_struts(
            Geo::new(0, 100, 300, 40),
            monitor,
            &part
        ));
        // Empty/inverted rects intrude into nothing.
        let full = [Strut::full(Edge::Left, 100)];
        assert!(rect_avoids_struts(
            Geo::new(10, 10, -5, 100),
            monitor,
            &full
        ));
        assert!(rect_avoids_struts(Geo::new(10, 10, 100, 0), monitor, &full));
    }

    #[test]
    fn wm_depth_d_duplicate_monitor_windows_not_visible() {
        let mut wm = demo_wm();
        let ws1 = wm.workspaces[0].id;
        let base = occupying_rects(&wm, ws1, None).len();
        assert!(base >= 1);
        // Duplicate the primary monitor record: its windows
        // are ambiguous/not visible in the model, so they
        // occupy nothing and are never a focus fallback.
        let dup = wm.monitors[0].clone();
        wm.monitors.push(dup);
        assert_eq!(occupying_rects(&wm, ws1, None).len(), 0);
        let closing = wm
            .windows
            .iter()
            .find(|w| w.workspace == ws1)
            .map(|w| w.id)
            .unwrap();
        if let Some(id) = focus_fallback(&wm, closing) {
            let w = wm.window(id).unwrap();
            assert_ne!(
                w.monitor, wm.monitors[0].id,
                "fallback on ambiguous monitor"
            );
        }
    }
}
