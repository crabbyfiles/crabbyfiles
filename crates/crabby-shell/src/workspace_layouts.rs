//! Named workspace layouts: save / restore / duplicate /
//! rename / delete reusable window arrangements, with
//! monitor-relative geometry, snap zones, a layout diff, a
//! restore planner (missing-app handling + overlap
//! resolution), validated import/export, and a per-layout
//! hotkey binding model.
//!
//! Distinct from the neighbours, deliberately:
//! - `workspaces` is the shell adapter over the single
//!   `crabby_wm::Wm` model (switching, Alt-Tab, MRU).
//! - `crabby_wm::persist` serializes ONE live session so it
//!   survives a restart. This module is a library of NAMED,
//!   reusable arrangements a user applies on demand, possibly
//!   on different monitors than they were captured on.
//! - Leap-8 search overlay and Leap-9 privacy center live in
//!   `settings_search` / `settings_privacy_security`; nothing
//!   here overlaps them.
//!
//! Geometry is stored monitor-relative in per-mille of the
//! monitor work area (or as a snap zone), never as absolute
//! pixels, so a layout captured on a 4K display restores
//! proportionally on a laptop panel and is always clamped
//! fully inside the target work area. The planner is pure:
//! it computes steps for the host to execute (move an existing
//! window, launch a missing app, skip with a reason). Nothing
//! here spawns processes, talks to a compositor, or moves real
//! windows; `apply_plan_to_wm` applies a plan to the WM model
//! only, exactly like the rest of the shell's model state.
//! No telemetry; layout names/titles are user data stored only
//! where the caller saves the exported text.

use std::collections::BTreeSet;
use std::path::Path;

use crabby_wm::model::{snap_rect, Geo, Placement as WmPlacement, SnapZone, WindowState, Wm};

pub const MAX_LAYOUTS: usize = 64;
pub const MAX_PLACEMENTS_PER_LAYOUT: usize = 128;
pub const MAX_LAYOUT_NAME_CHARS: usize = 64;
pub const MAX_DESCRIPTION_CHARS: usize = 280;
/// Smallest restored window, logical px (before clamping to a
/// work area smaller than this, which wins).
pub const MIN_WINDOW_W: i32 = 160;
pub const MIN_WINDOW_H: i32 = 100;
/// Cascade step when resolving overlaps, logical px.
pub const CASCADE_STEP: i32 = 36;
pub const EXPORT_HEADER: &str = "crabby-workspace-layouts\t1";

// ---------------------------------------------------------------- geometry

/// Monitor-relative rectangle, per-mille (0..=1000) of the
/// work area. `x + w` / `y + h` may exceed 1000 only before
/// normalization; constructors clamp so they never do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RelativeGeo {
    pub x_milli: u32,
    pub y_milli: u32,
    pub w_milli: u32,
    pub h_milli: u32,
}

impl RelativeGeo {
    pub fn new(x_milli: u32, y_milli: u32, w_milli: u32, h_milli: u32) -> Self {
        let w = w_milli.clamp(1, 1000);
        let h = h_milli.clamp(1, 1000);
        Self {
            x_milli: x_milli.min(1000 - w),
            y_milli: y_milli.min(1000 - h),
            w_milli: w,
            h_milli: h,
        }
    }

    /// Capture an absolute rect against its monitor work area.
    pub fn from_absolute(rect: Geo, work_area: Geo) -> Self {
        if work_area.w <= 0 || work_area.h <= 0 {
            return Self::new(0, 0, 1000, 1000);
        }
        let rel = |v: i32, origin: i32, span: i32| -> u32 {
            (((i64::from(v) - i64::from(origin)) * 1000) / i64::from(span)).clamp(0, 1000) as u32
        };
        let size = |v: i32, span: i32| -> u32 {
            ((v.max(1) as i64 * 1000) / span as i64).clamp(1, 1000) as u32
        };
        Self::new(
            rel(rect.x, work_area.x, work_area.w),
            rel(rect.y, work_area.y, work_area.h),
            size(rect.w, work_area.w),
            size(rect.h, work_area.h),
        )
    }

    /// Resolve against a (possibly different) work area.
    /// Result is at least `MIN_WINDOW_W x MIN_WINDOW_H` unless
    /// the work area itself is smaller, and always fully
    /// inside the work area.
    pub fn to_absolute(&self, work_area: Geo) -> Geo {
        if work_area.w <= 0 || work_area.h <= 0 {
            return work_area;
        }
        // Clamp forged milli values before multiplying:
        // u32::MAX milli cast through i64 overflowed i32 and
        // wrapped the rect to the opposite side.
        let milli = |v: u32| i64::from(v.min(1000));
        let w = ((i64::from(work_area.w) * milli(self.w_milli)) / 1000) as i32;
        let h = ((i64::from(work_area.h) * milli(self.h_milli)) / 1000) as i32;
        let w = w.max(MIN_WINDOW_W.min(work_area.w)).min(work_area.w);
        let h = h.max(MIN_WINDOW_H.min(work_area.h)).min(work_area.h);
        let x = work_area
            .x
            .saturating_add(((i64::from(work_area.w) * milli(self.x_milli)) / 1000) as i32);
        let y = work_area
            .y
            .saturating_add(((i64::from(work_area.h) * milli(self.y_milli)) / 1000) as i32);
        Geo::new(x, y, w, h).clamped_inside(work_area)
    }

    pub fn is_valid(&self) -> bool {
        self.w_milli >= 1
            && self.h_milli >= 1
            && self
                .x_milli
                .checked_add(self.w_milli)
                .is_some_and(|v| v <= 1000)
            && self
                .y_milli
                .checked_add(self.h_milli)
                .is_some_and(|v| v <= 1000)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlacementGeometry {
    Relative(RelativeGeo),
    Snap(SnapZone),
}

impl PlacementGeometry {
    pub fn resolve(&self, work_area: Geo, gap: i32) -> Geo {
        match self {
            Self::Relative(r) => r.to_absolute(work_area),
            Self::Snap(zone) => snap_rect(*zone, work_area, gap).clamped_inside(work_area),
        }
    }
    pub fn label(&self) -> String {
        match self {
            Self::Relative(r) => format!(
                "{}%,{}% {}%x{}%",
                r.x_milli / 10,
                r.y_milli / 10,
                r.w_milli / 10,
                r.h_milli / 10
            ),
            Self::Snap(z) => format!("snap: {}", z.label()),
        }
    }
    fn as_str(&self) -> String {
        match self {
            Self::Relative(r) => format!(
                "rel:{},{},{},{}",
                r.x_milli, r.y_milli, r.w_milli, r.h_milli
            ),
            Self::Snap(z) => format!("snap:{}", snap_zone_key(*z)),
        }
    }
    fn parse(s: &str) -> Option<Self> {
        if let Some(rest) = s.strip_prefix("rel:") {
            let p: Vec<u32> = rest
                .split(',')
                .map(|v| v.trim().parse::<u32>().ok())
                .collect::<Option<Vec<_>>>()?;
            if p.len() != 4 {
                return None;
            }
            // Reject out-of-range instead of silently clamping
            // on import: a corrupt file should fail validation.
            if p.iter().any(|v| *v > 1000) || p[2] == 0 || p[3] == 0 {
                return None;
            }
            Some(Self::Relative(RelativeGeo::new(p[0], p[1], p[2], p[3])))
        } else if let Some(rest) = s.strip_prefix("snap:") {
            snap_zone_from_key(rest.trim()).map(Self::Snap)
        } else {
            None
        }
    }
}

pub fn snap_zone_key(zone: SnapZone) -> &'static str {
    match zone {
        SnapZone::LeftHalf => "left-half",
        SnapZone::RightHalf => "right-half",
        SnapZone::TopHalf => "top-half",
        SnapZone::BottomHalf => "bottom-half",
        SnapZone::TopLeft => "top-left",
        SnapZone::TopRight => "top-right",
        SnapZone::BottomLeft => "bottom-left",
        SnapZone::BottomRight => "bottom-right",
        SnapZone::LeftThird => "left-third",
        SnapZone::CenterThird => "center-third",
        SnapZone::RightThird => "right-third",
        SnapZone::LeftTwoThirds => "left-two-thirds",
        SnapZone::RightTwoThirds => "right-two-thirds",
        SnapZone::Center => "center",
        SnapZone::Maximize => "maximize",
    }
}

pub fn snap_zone_from_key(key: &str) -> Option<SnapZone> {
    SnapZone::ALL.into_iter().find(|z| snap_zone_key(*z) == key)
}

// ---------------------------------------------------------------- hotkeys

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Modifiers {
    pub ctrl: bool,
    pub alt: bool,
    pub shift: bool,
    pub super_key: bool,
}

impl Modifiers {
    pub fn any(&self) -> bool {
        self.ctrl || self.alt || self.shift || self.super_key
    }
}

/// One per-layout hotkey, e.g. `Ctrl+Alt+1` or `Super+Shift+F9`.
/// Canonical form is what gets stored/exported/compared, so
/// `alt+ctrl+1` and `Ctrl+Alt+1` are the same binding.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Hotkey {
    pub modifiers: Modifiers,
    /// Canonical key: single ASCII alphanumeric (upper-cased),
    /// `F1`..=`F12`, or one of the named keys in `NAMED_KEYS`.
    pub key: String,
}

pub const NAMED_KEYS: [&str; 8] = [
    "Space", "Tab", "Enter", "Escape", "Left", "Right", "Up", "Down",
];

/// Combos the shell/OS already owns; binding a layout to one
/// would shadow it, so they are refused at bind/import time.
pub const RESERVED_HOTKEYS: [&str; 6] = [
    "Alt+Tab",
    "Alt+Shift+Tab",
    "Alt+F4",
    "Ctrl+Alt+Delete",
    "Super+L",
    "Super+D",
];

impl Hotkey {
    pub fn parse(s: &str) -> Result<Self, String> {
        // Bound the scan before splitting: a valid hotkey is
        // at most four modifiers plus a key (well under 128
        // bytes even padded), so anything longer is refused
        // from its length alone instead of collecting a
        // million split parts (or lower-casing a huge modifier)
        // only to refuse it. `take(6)` likewise caps the part
        // count the collect can materialise; six parts already
        // prove the over-five refusal below.
        if s.len() > 128 {
            return Err(format!(
                "hotkey {s:?} must look like Ctrl+Alt+1",
                s = crate::core::bounded_echo(&s)
            ));
        }
        let parts: Vec<&str> = s.split('+').take(6).map(str::trim).collect();
        if parts.len() < 2 || parts.len() > 5 {
            return Err(format!(
                "hotkey {s:?} must look like Ctrl+Alt+1",
                s = crate::core::bounded_echo(&s)
            ));
        }
        let (mods, key) = parts.split_at(parts.len() - 1);
        let mut modifiers = Modifiers::default();
        for m in mods {
            let slot = match m.to_ascii_lowercase().as_str() {
                "ctrl" | "control" => &mut modifiers.ctrl,
                "alt" => &mut modifiers.alt,
                "shift" => &mut modifiers.shift,
                "super" | "meta" | "win" => &mut modifiers.super_key,
                _ => {
                    return Err(format!(
                        "unknown modifier {m:?} in hotkey {s:?}",
                        m = crate::core::bounded_echo(&m),
                        s = crate::core::bounded_echo(&s)
                    ))
                }
            };
            if *slot {
                return Err(format!(
                    "repeated modifier {m:?} in hotkey {s:?}",
                    m = crate::core::bounded_echo(&m),
                    s = crate::core::bounded_echo(&s)
                ));
            }
            *slot = true;
        }
        if !modifiers.any() {
            return Err(format!(
                "hotkey {s:?} needs at least one modifier",
                s = crate::core::bounded_echo(&s)
            ));
        }
        let raw = key[0];
        let key = if raw.len() == 1 && raw.bytes().all(|b| b.is_ascii_alphanumeric()) {
            raw.to_ascii_uppercase()
        } else if let Some(n) = raw
            .strip_prefix(['F', 'f'])
            .and_then(|n| n.parse::<u8>().ok())
            .filter(|n| (1..=12).contains(n))
        {
            format!("F{n}")
        } else if let Some(named) = NAMED_KEYS.into_iter().find(|k| k.eq_ignore_ascii_case(raw)) {
            named.to_string()
        } else if raw.eq_ignore_ascii_case("delete") || raw.eq_ignore_ascii_case("del") {
            "Delete".to_string()
        } else {
            return Err(format!(
                "unsupported key {raw:?} in hotkey {s:?}",
                raw = crate::core::bounded_echo(&raw),
                s = crate::core::bounded_echo(&s)
            ));
        };
        let hotkey = Self { modifiers, key };
        if RESERVED_HOTKEYS.contains(&hotkey.canonical().as_str()) {
            return Err(format!(
                "hotkey {} is reserved by the shell/OS",
                hotkey.canonical()
            ));
        }
        Ok(hotkey)
    }

    pub fn canonical(&self) -> String {
        let mut parts: Vec<&str> = Vec::new();
        if self.modifiers.ctrl {
            parts.push("Ctrl");
        }
        if self.modifiers.alt {
            parts.push("Alt");
        }
        if self.modifiers.shift {
            parts.push("Shift");
        }
        if self.modifiers.super_key {
            parts.push("Super");
        }
        format!("{}+{}", parts.join("+"), self.key)
    }
}

impl std::fmt::Display for Hotkey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.canonical())
    }
}

// ---------------------------------------------------------------- placements

/// Which monitor a placement targets at restore time.
/// `Named` falls back to the primary monitor (with a planner
/// warning) when that display is not connected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MonitorRef {
    Primary,
    Index(usize),
    Named(String),
}

impl MonitorRef {
    fn as_str(&self) -> String {
        match self {
            Self::Primary => "primary".into(),
            Self::Index(i) => format!("index:{i}"),
            Self::Named(n) => format!("name:{}", esc(n)),
        }
    }
    fn parse(s: &str) -> Option<Self> {
        if s == "primary" {
            Some(Self::Primary)
        } else if let Some(i) = s.strip_prefix("index:") {
            i.parse::<usize>().ok().map(Self::Index)
        } else if let Some(n) = s.strip_prefix("name:") {
            let name = unesc(n);
            (!name.is_empty()).then_some(Self::Named(name))
        } else {
            None
        }
    }
    pub fn label(&self) -> String {
        match self {
            Self::Primary => "primary monitor".into(),
            Self::Index(i) => format!("monitor {}", i.saturating_add(1)),
            Self::Named(n) => format!("monitor {n:?}", n = crate::core::bounded_echo(&n)),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LayoutWindowState {
    Normal,
    Minimized,
    Maximized,
    Fullscreen,
}

impl LayoutWindowState {
    pub fn label(self) -> &'static str {
        match self {
            Self::Normal => "Normal",
            Self::Minimized => "Minimized",
            Self::Maximized => "Maximized",
            Self::Fullscreen => "Fullscreen",
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::Minimized => "minimized",
            Self::Maximized => "maximized",
            Self::Fullscreen => "fullscreen",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "normal" => Some(Self::Normal),
            "minimized" => Some(Self::Minimized),
            "maximized" => Some(Self::Maximized),
            "fullscreen" => Some(Self::Fullscreen),
            _ => None,
        }
    }
}

impl From<WindowState> for LayoutWindowState {
    fn from(s: WindowState) -> Self {
        match s {
            WindowState::Normal => Self::Normal,
            WindowState::Minimized => Self::Minimized,
            WindowState::Maximized => Self::Maximized,
            WindowState::Fullscreen => Self::Fullscreen,
        }
    }
}

impl From<LayoutWindowState> for WindowState {
    fn from(s: LayoutWindowState) -> Self {
        match s {
            LayoutWindowState::Normal => WindowState::Normal,
            LayoutWindowState::Minimized => WindowState::Minimized,
            LayoutWindowState::Maximized => WindowState::Maximized,
            LayoutWindowState::Fullscreen => WindowState::Fullscreen,
        }
    }
}

/// One window/app slot in a layout. Matched to a live window
/// by `app_id` (plus `title_contains` when several windows of
/// the same app must be told apart); occurrence order breaks
/// remaining ties deterministically.
#[derive(Clone, Debug, PartialEq)]
pub struct Placement {
    pub app_id: String,
    pub title_contains: Option<String>,
    /// Workspace index (0-based) at restore time; clamped to
    /// the last workspace if fewer exist then.
    pub workspace: usize,
    pub monitor: MonitorRef,
    pub geometry: PlacementGeometry,
    pub state: LayoutWindowState,
    pub sticky: bool,
    pub always_on_top: bool,
    /// Stacking hint: higher restores later / ends up on top.
    pub z_order: i32,
    /// Planner may propose launching this app when no live
    /// window matches (still subject to the restore options
    /// and the app being installed).
    pub launch_if_missing: bool,
    /// Focus this window after restore (at most one wins; the
    /// last flagged placement in z-order).
    pub focus_after_restore: bool,
}

impl Placement {
    pub fn new(app_id: &str, workspace: usize, geometry: PlacementGeometry) -> Self {
        Self {
            app_id: app_id.into(),
            title_contains: None,
            workspace,
            monitor: MonitorRef::Primary,
            geometry,
            state: LayoutWindowState::Normal,
            sticky: false,
            always_on_top: false,
            z_order: 0,
            launch_if_missing: true,
            focus_after_restore: false,
        }
    }
    fn validate(&self) -> Result<(), String> {
        if self.app_id.trim().is_empty() || self.app_id.chars().count() > 128 {
            return Err("placement app_id must be 1..=128 chars".into());
        }
        if self.app_id.chars().any(char::is_control) {
            return Err(format!(
                "placement app_id {:?} has control chars",
                crate::core::bounded_echo(&self.app_id)
            ));
        }
        if let PlacementGeometry::Relative(r) = self.geometry {
            if !r.is_valid() {
                return Err(format!(
                    "placement for {:?} has invalid geometry",
                    crate::core::bounded_echo(&self.app_id)
                ));
            }
        }
        if self.workspace > 63 {
            return Err(format!(
                "placement for {:?} workspace {} out of range",
                crate::core::bounded_echo(&self.app_id),
                self.workspace
            ));
        }
        // Monitor index is bounded like workspace (proof32):
        // a forged huge index is corrupt, not a monitor.
        if let MonitorRef::Index(i) = self.monitor {
            if i > 63 {
                return Err(format!(
                    "placement for {:?} monitor index {i} out of range",
                    crate::core::bounded_echo(&self.app_id)
                ));
            }
        }
        if let MonitorRef::Named(n) = &self.monitor {
            if n.trim().is_empty() || n.chars().any(char::is_control) {
                return Err(format!(
                    "placement for {:?} has invalid monitor name",
                    crate::core::bounded_echo(&self.app_id)
                ));
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------- layout + store

#[derive(Clone, Debug, PartialEq)]
pub struct WorkspaceLayout {
    pub id: u64,
    pub name: String,
    pub description: String,
    pub placements: Vec<Placement>,
    pub hotkey: Option<Hotkey>,
    pub created_unix: i64,
    pub modified_unix: i64,
    pub last_restored_unix: Option<i64>,
    pub restore_count: u64,
}

impl WorkspaceLayout {
    pub fn summary(&self) -> String {
        format!(
            "{}: {} window(s){}",
            self.name,
            self.placements.len(),
            self.hotkey
                .as_ref()
                .map(|h| format!(", hotkey {h}"))
                .unwrap_or_default()
        )
    }
    fn validate(&self) -> Result<(), String> {
        validate_layout_name(&self.name)?;
        if self.description.chars().count() > MAX_DESCRIPTION_CHARS {
            return Err("layout description too long".into());
        }
        if self.placements.len() > MAX_PLACEMENTS_PER_LAYOUT {
            return Err(format!(
                "layout {:?} has more than {MAX_PLACEMENTS_PER_LAYOUT} placements",
                crate::core::bounded_echo(&self.name)
            ));
        }
        for p in &self.placements {
            p.validate()?;
        }
        Ok(())
    }
}

pub fn validate_layout_name(name: &str) -> Result<String, String> {
    let name = name.trim();
    if name.is_empty() {
        return Err("layout name must not be empty".into());
    }
    if name.chars().count() > MAX_LAYOUT_NAME_CHARS {
        return Err(format!(
            "layout name longer than {MAX_LAYOUT_NAME_CHARS} chars"
        ));
    }
    if name.chars().any(char::is_control) {
        return Err("layout name has control chars".into());
    }
    Ok(name.to_string())
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct LayoutStore {
    layouts: Vec<WorkspaceLayout>,
    next_id: u64,
    active_id: Option<u64>,
}

impl LayoutStore {
    pub fn new() -> Self {
        Self {
            layouts: Vec::new(),
            next_id: 1,
            active_id: None,
        }
    }

    pub fn len(&self) -> usize {
        self.layouts.len()
    }
    pub fn is_empty(&self) -> bool {
        self.layouts.is_empty()
    }
    /// All layouts, name-sorted (case-insensitive) for display.
    pub fn list(&self) -> Vec<&WorkspaceLayout> {
        let mut v: Vec<&WorkspaceLayout> = self.layouts.iter().collect();
        // Cached key: fold each name once, not per comparison.
        v.sort_by_cached_key(|l| (l.name.to_ascii_lowercase(), l.id));
        v
    }
    pub fn get(&self, id: u64) -> Option<&WorkspaceLayout> {
        self.layouts.iter().find(|l| l.id == id)
    }
    pub fn get_by_name(&self, name: &str) -> Option<&WorkspaceLayout> {
        let name = name.trim();
        self.layouts
            .iter()
            .find(|l| l.name.eq_ignore_ascii_case(name))
    }
    pub fn active(&self) -> Option<&WorkspaceLayout> {
        self.active_id.and_then(|id| self.get(id))
    }
    fn name_taken(&self, name: &str, except: Option<u64>) -> bool {
        self.layouts
            .iter()
            .any(|l| Some(l.id) != except && l.name.eq_ignore_ascii_case(name.trim()))
    }
    fn hotkey_taken(&self, hotkey: &Hotkey, except: Option<u64>) -> Option<&WorkspaceLayout> {
        self.layouts
            .iter()
            .find(|l| Some(l.id) != except && l.hotkey.as_ref() == Some(hotkey))
    }

    /// Save a new named layout. Names are unique
    /// case-insensitively; saving over an existing name is an
    /// explicit `update`/`save_or_replace`, never silent.
    pub fn create(
        &mut self,
        name: &str,
        description: &str,
        placements: Vec<Placement>,
        now: i64,
    ) -> Result<u64, String> {
        let name = validate_layout_name(name)?;
        if self.name_taken(&name, None) {
            return Err(format!(
                "a layout named {name:?} already exists",
                name = crate::core::bounded_echo(&name)
            ));
        }
        if self.layouts.len() >= MAX_LAYOUTS {
            return Err(format!("layout limit reached ({MAX_LAYOUTS})"));
        }
        let layout = WorkspaceLayout {
            id: self.next_id,
            name,
            description: description.trim().to_string(),
            placements,
            hotkey: None,
            created_unix: now,
            modified_unix: now,
            last_restored_unix: None,
            restore_count: 0,
        };
        layout.validate()?;
        self.next_id += 1;
        let id = layout.id;
        self.layouts.push(layout);
        Ok(id)
    }

    /// Replace an existing layout's placements/description
    /// (the "save current windows over this layout" path).
    /// Hotkey, creation time and restore stats are kept.
    pub fn update(
        &mut self,
        id: u64,
        description: Option<&str>,
        placements: Vec<Placement>,
        now: i64,
    ) -> Result<(), String> {
        let layout = self
            .layouts
            .iter_mut()
            .find(|l| l.id == id)
            .ok_or_else(|| format!("no layout with id {id}"))?;
        let mut candidate = layout.clone();
        if let Some(d) = description {
            candidate.description = d.trim().to_string();
        }
        candidate.placements = placements;
        candidate.validate()?;
        candidate.modified_unix = now;
        *layout = candidate;
        Ok(())
    }

    pub fn rename(&mut self, id: u64, new_name: &str, now: i64) -> Result<(), String> {
        let new_name = validate_layout_name(new_name)?;
        if self.name_taken(&new_name, Some(id)) {
            return Err(format!(
                "a layout named {new_name:?} already exists",
                new_name = crate::core::bounded_echo(&new_name)
            ));
        }
        let layout = self
            .layouts
            .iter_mut()
            .find(|l| l.id == id)
            .ok_or_else(|| format!("no layout with id {id}"))?;
        layout.name = new_name;
        layout.modified_unix = now;
        Ok(())
    }

    /// Duplicate under `new_name`, or `"<name> copy"`,
    /// `"<name> copy 2"`, ... when omitted. The copy does NOT
    /// inherit the hotkey (one binding, one layout).
    pub fn duplicate(&mut self, id: u64, new_name: Option<&str>, now: i64) -> Result<u64, String> {
        let source = self
            .get(id)
            .cloned()
            .ok_or_else(|| format!("no layout with id {id}"))?;
        if self.layouts.len() >= MAX_LAYOUTS {
            return Err(format!("layout limit reached ({MAX_LAYOUTS})"));
        }
        let name = match new_name {
            Some(n) => {
                let n = validate_layout_name(n)?;
                if self.name_taken(&n, None) {
                    return Err(format!(
                        "a layout named {n:?} already exists",
                        n = crate::core::bounded_echo(&n)
                    ));
                }
                n
            }
            None => {
                let mut candidate = format!("{} copy", source.name);
                let mut n = 2;
                while self.name_taken(&candidate, None) {
                    candidate = format!("{} copy {n}", source.name);
                    n += 1;
                }
                validate_layout_name(&candidate)?
            }
        };
        let copy = WorkspaceLayout {
            id: self.next_id,
            name,
            description: source.description,
            placements: source.placements,
            hotkey: None,
            created_unix: now,
            modified_unix: now,
            last_restored_unix: None,
            restore_count: 0,
        };
        copy.validate()?;
        self.next_id += 1;
        let new_id = copy.id;
        self.layouts.push(copy);
        Ok(new_id)
    }

    pub fn delete(&mut self, id: u64) -> Result<WorkspaceLayout, String> {
        let pos = self
            .layouts
            .iter()
            .position(|l| l.id == id)
            .ok_or_else(|| format!("no layout with id {id}"))?;
        if self.active_id == Some(id) {
            self.active_id = None;
        }
        Ok(self.layouts.remove(pos))
    }

    /// Bind (or clear, with `None`) a layout's hotkey.
    /// Conflicts with another layout are refused, naming it.
    pub fn set_hotkey(&mut self, id: u64, hotkey: Option<Hotkey>, now: i64) -> Result<(), String> {
        if let Some(h) = &hotkey {
            if let Some(other) = self.hotkey_taken(h, Some(id)) {
                return Err(format!(
                    "hotkey {h} is already bound to layout {:?}",
                    crate::core::bounded_echo(&other.name)
                ));
            }
        }
        let layout = self
            .layouts
            .iter_mut()
            .find(|l| l.id == id)
            .ok_or_else(|| format!("no layout with id {id}"))?;
        layout.hotkey = hotkey;
        layout.modified_unix = now;
        Ok(())
    }

    pub fn find_by_hotkey(&self, hotkey: &Hotkey) -> Option<&WorkspaceLayout> {
        self.hotkey_taken(hotkey, None)
    }

    /// Record a successful restore (stats + active marker).
    pub fn mark_restored(&mut self, id: u64, now: i64) -> Result<(), String> {
        let layout = self
            .layouts
            .iter_mut()
            .find(|l| l.id == id)
            .ok_or_else(|| format!("no layout with id {id}"))?;
        layout.last_restored_unix = Some(now);
        layout.restore_count += 1;
        self.active_id = Some(id);
        Ok(())
    }

    pub fn clear_active(&mut self) {
        self.active_id = None;
    }
}

// ---------------------------------------------------------------- capture

/// A live window as the host sees it (WM model, EWMH sync, or
/// a test fixture). The planner and capture both speak this.
#[derive(Clone, Debug, PartialEq)]
pub struct CurrentWindow {
    pub id: u64,
    pub app_id: String,
    pub title: String,
    pub workspace: usize,
    pub monitor_index: usize,
    pub rect: Geo,
    pub state: LayoutWindowState,
    pub sticky: bool,
    pub always_on_top: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct MonitorProfile {
    pub name: String,
    pub work_area: Geo,
    pub primary: bool,
}

impl MonitorProfile {
    pub fn new(name: &str, work_area: Geo, primary: bool) -> Self {
        Self {
            name: name.into(),
            work_area,
            primary,
        }
    }
}

/// Capture placements from live windows. Snapped windows keep
/// their snap zone; everything else becomes monitor-relative
/// geometry. `snap_zones` maps window id -> zone for hosts
/// that know it (the WM model does).
pub fn capture_placements(
    windows: &[CurrentWindow],
    monitors: &[MonitorProfile],
    snap_zones: &[(u64, SnapZone)],
) -> Vec<Placement> {
    let mut placements: Vec<Placement> = windows
        .iter()
        .enumerate()
        .map(|(i, w)| {
            let monitor = monitors.get(w.monitor_index);
            let geometry = match snap_zones.iter().find(|(id, _)| *id == w.id) {
                Some((_, zone)) => PlacementGeometry::Snap(*zone),
                None => PlacementGeometry::Relative(RelativeGeo::from_absolute(
                    w.rect,
                    monitor.map(|m| m.work_area).unwrap_or(w.rect),
                )),
            };
            Placement {
                app_id: w.app_id.clone(),
                title_contains: None,
                workspace: w.workspace,
                monitor: match monitor {
                    Some(m) if m.primary => MonitorRef::Primary,
                    Some(m) if !m.name.is_empty() => MonitorRef::Named(m.name.clone()),
                    _ => MonitorRef::Index(w.monitor_index),
                },
                geometry,
                state: w.state,
                sticky: w.sticky,
                always_on_top: w.always_on_top,
                z_order: i as i32,
                launch_if_missing: true,
                focus_after_restore: false,
            }
        })
        .collect();
    placements.truncate(MAX_PLACEMENTS_PER_LAYOUT);
    placements
}

/// Capture straight from the single WM model: workspace and
/// monitor ids become indices, snapped placement keeps its
/// zone, the focused window is flagged for refocus.
pub fn capture_from_wm(wm: &Wm) -> (Vec<Placement>, Vec<MonitorProfile>) {
    let monitors: Vec<MonitorProfile> = wm
        .monitors
        .iter()
        .map(|m| MonitorProfile::new(&m.name, m.work_area, m.primary))
        .collect();
    let windows: Vec<CurrentWindow> = wm
        .windows
        .iter()
        .map(|w| CurrentWindow {
            id: w.id,
            app_id: w.app.clone(),
            title: w.title.clone(),
            workspace: wm
                .workspaces
                .iter()
                .position(|ws| ws.id == w.workspace)
                .unwrap_or(0),
            monitor_index: wm
                .monitors
                .iter()
                .position(|m| m.id == w.monitor)
                .unwrap_or(0),
            rect: w.rect,
            state: w.state.into(),
            sticky: w.sticky,
            always_on_top: w.always_on_top,
        })
        .collect();
    let snap_zones: Vec<(u64, SnapZone)> = wm
        .windows
        .iter()
        .filter_map(|w| match w.placement {
            WmPlacement::Snapped(zone) => Some((w.id, zone)),
            _ => None,
        })
        .collect();
    let mut placements = capture_placements(&windows, &monitors, &snap_zones);
    if let Some(focused) = wm.focused {
        if let Some(pos) = windows.iter().position(|w| w.id == focused) {
            if let Some(p) = placements.get_mut(pos) {
                p.focus_after_restore = true;
            }
        }
    }
    (placements, monitors)
}

impl LayoutStore {
    /// Capture the WM model into a new named layout.
    pub fn capture_from_wm(
        &mut self,
        wm: &Wm,
        name: &str,
        description: &str,
        now: i64,
    ) -> Result<u64, String> {
        let (placements, _) = capture_from_wm(wm);
        self.create(name, description, placements, now)
    }
}

// ---------------------------------------------------------------- diff

#[derive(Clone, Debug, PartialEq)]
pub struct PlacementChange {
    pub app_id: String,
    /// Human-readable field changes, e.g. "workspace 0 -> 1".
    pub changes: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct LayoutDiff {
    /// In `b`, not in `a`.
    pub added: Vec<Placement>,
    /// In `a`, not in `b`.
    pub removed: Vec<Placement>,
    /// Present in both, with differing fields.
    pub changed: Vec<PlacementChange>,
    pub unchanged: usize,
}

impl LayoutDiff {
    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.removed.is_empty() && self.changed.is_empty()
    }
    pub fn summary(&self) -> String {
        format!(
            "+{} -{} ~{} ={}",
            self.added.len(),
            self.removed.len(),
            self.changed.len(),
            self.unchanged
        )
    }
}

/// Identity key for matching placements across layouts:
/// app + title filter + occurrence among identical keys, so
/// two windows of one app diff against their counterparts in
/// order instead of collapsing.
fn placement_keys(placements: &[Placement]) -> Vec<(String, Option<String>, usize)> {
    // HashMap count (chief1111): the Vec find per placement
    // was quadratic in the (uncapped) placement list.
    let mut seen: std::collections::HashMap<(String, Option<String>), usize> =
        std::collections::HashMap::new();
    placements
        .iter()
        .map(|p| {
            let base = (p.app_id.to_ascii_lowercase(), p.title_contains.clone());
            let count = seen.entry(base.clone()).or_insert(0);
            let occurrence = *count;
            *count += 1;
            (base.0, base.1, occurrence)
        })
        .collect()
}

fn describe_changes(a: &Placement, b: &Placement) -> Vec<String> {
    let mut changes = Vec::new();
    if a.workspace != b.workspace {
        changes.push(format!("workspace {} -> {}", a.workspace, b.workspace));
    }
    if a.monitor != b.monitor {
        changes.push(format!(
            "monitor {} -> {}",
            a.monitor.label(),
            b.monitor.label()
        ));
    }
    if a.geometry != b.geometry {
        changes.push(format!(
            "geometry {} -> {}",
            a.geometry.label(),
            b.geometry.label()
        ));
    }
    if a.state != b.state {
        changes.push(format!("state {} -> {}", a.state.label(), b.state.label()));
    }
    if a.sticky != b.sticky {
        changes.push(format!("sticky {} -> {}", a.sticky, b.sticky));
    }
    if a.always_on_top != b.always_on_top {
        changes.push(format!(
            "always-on-top {} -> {}",
            a.always_on_top, b.always_on_top
        ));
    }
    if a.launch_if_missing != b.launch_if_missing {
        changes.push(format!(
            "launch-if-missing {} -> {}",
            a.launch_if_missing, b.launch_if_missing
        ));
    }
    changes
}

/// Diff two placement sets (`a` -> `b`). Used layout-vs-layout
/// and, via `diff_against_current`, layout-vs-live-windows.
pub fn diff_placements(a: &[Placement], b: &[Placement]) -> LayoutDiff {
    let a_keys = placement_keys(a);
    let b_keys = placement_keys(b);
    // Key indexes (chief1111): position/contains rescans
    // made the diff quadratic. Keys are unique by
    // construction (occurrence suffix), so first-position
    // and membership are exactly the map answers.
    let b_pos: std::collections::HashMap<&(String, Option<String>, usize), usize> =
        b_keys.iter().enumerate().map(|(j, k)| (k, j)).collect();
    let a_key_set: std::collections::HashSet<&(String, Option<String>, usize)> =
        a_keys.iter().collect();
    let mut diff = LayoutDiff::default();
    for (i, pa) in a.iter().enumerate() {
        match b_pos.get(&a_keys[i]).copied() {
            None => diff.removed.push(pa.clone()),
            Some(j) => {
                let changes = describe_changes(pa, &b[j]);
                if changes.is_empty() {
                    diff.unchanged += 1;
                } else {
                    diff.changed.push(PlacementChange {
                        app_id: pa.app_id.clone(),
                        changes,
                    });
                }
            }
        }
    }
    for (j, pb) in b.iter().enumerate() {
        if !a_key_set.contains(&b_keys[j]) {
            diff.added.push(pb.clone());
        }
    }
    diff
}

pub fn diff_layouts(a: &WorkspaceLayout, b: &WorkspaceLayout) -> LayoutDiff {
    diff_placements(&a.placements, &b.placements)
}

/// What restoring `layout` would change relative to the live
/// windows: `added` = placements with no live window,
/// `removed` = live windows the layout does not mention
/// (restore never closes them; this is informational),
/// `changed` = matched windows that would move/change.
pub fn diff_against_current(
    layout: &WorkspaceLayout,
    current: &[CurrentWindow],
    monitors: &[MonitorProfile],
) -> LayoutDiff {
    let live = capture_placements(current, monitors, &[]);
    diff_placements(&live, &layout.placements)
}

// ---------------------------------------------------------------- restore planner

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MissingAppPolicy {
    /// Propose launching missing apps that are installed.
    LaunchIfInstalled,
    /// Never launch; skip missing placements with a reason.
    Skip,
    /// Plan only the moves; report missing apps as warnings
    /// without skip steps (dry-run/report mode).
    ReportOnly,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RestoreOptions {
    pub missing: MissingAppPolicy,
    /// Cascade floating windows that would overlap heavily.
    pub resolve_overlaps: bool,
    /// Gap passed to snap-zone resolution, logical px.
    pub snap_gap: i32,
    /// Number of workspaces that exist at restore time
    /// (placements beyond it clamp to the last one).
    pub workspace_count: usize,
}

impl Default for RestoreOptions {
    fn default() -> Self {
        Self {
            missing: MissingAppPolicy::LaunchIfInstalled,
            resolve_overlaps: true,
            snap_gap: 8,
            workspace_count: 4,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum RestoreStep {
    /// Move/resize/state an existing window.
    MoveWindow {
        window_id: u64,
        app_id: String,
        workspace: usize,
        monitor_index: usize,
        target: Geo,
        geometry: PlacementGeometry,
        state: LayoutWindowState,
        sticky: bool,
        always_on_top: bool,
    },
    /// Host should launch this app, then place its window.
    LaunchApp {
        app_id: String,
        workspace: usize,
        monitor_index: usize,
        target: Geo,
        geometry: PlacementGeometry,
        state: LayoutWindowState,
        sticky: bool,
        always_on_top: bool,
    },
    /// Placement cannot be restored; reason is user-facing.
    Skip { app_id: String, reason: String },
    /// Focus after all moves/launches (emitted last).
    FocusWindow { window_id: u64, app_id: String },
}

impl RestoreStep {
    pub fn app_id(&self) -> &str {
        match self {
            Self::MoveWindow { app_id, .. }
            | Self::LaunchApp { app_id, .. }
            | Self::Skip { app_id, .. }
            | Self::FocusWindow { app_id, .. } => app_id,
        }
    }
    pub fn label(&self) -> String {
        match self {
            Self::MoveWindow {
                app_id,
                workspace,
                target,
                ..
            } => format!(
                "move {app_id} to workspace {workspace} at {},{} {}x{}",
                target.x, target.y, target.w, target.h
            ),
            Self::LaunchApp {
                app_id, workspace, ..
            } => {
                format!("launch {app_id} on workspace {workspace}")
            }
            Self::Skip { app_id, reason } => format!("skip {app_id}: {reason}"),
            Self::FocusWindow { app_id, .. } => format!("focus {app_id}"),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct RestorePlan {
    pub layout_id: u64,
    pub layout_name: String,
    pub steps: Vec<RestoreStep>,
    pub warnings: Vec<String>,
}

impl RestorePlan {
    pub fn moves(&self) -> usize {
        self.steps
            .iter()
            .filter(|s| matches!(s, RestoreStep::MoveWindow { .. }))
            .count()
    }
    pub fn launches(&self) -> usize {
        self.steps
            .iter()
            .filter(|s| matches!(s, RestoreStep::LaunchApp { .. }))
            .count()
    }
    pub fn skips(&self) -> usize {
        self.steps
            .iter()
            .filter(|s| matches!(s, RestoreStep::Skip { .. }))
            .count()
    }
    pub fn summary(&self) -> String {
        format!(
            "restore {:?}: {} move(s), {} launch(es), {} skip(s), {} warning(s)",
            crate::core::bounded_echo(&self.layout_name),
            self.moves(),
            self.launches(),
            self.skips(),
            self.warnings.len()
        )
    }
}

/// Resolve a monitor reference against precomputed
/// primary/name indexes (first named match wins, exactly
/// like the old per-placement linear scans).
fn resolve_monitor_indexed(
    reference: &MonitorRef,
    monitor_count: usize,
    primary: usize,
    by_name: &std::collections::HashMap<&str, usize>,
    warnings: &mut Vec<String>,
) -> usize {
    match reference {
        MonitorRef::Primary => primary,
        MonitorRef::Index(i) if *i < monitor_count => *i,
        MonitorRef::Index(i) => {
            warnings.push(format!(
                "monitor {} is not connected; using the primary monitor",
                i + 1
            ));
            primary
        }
        MonitorRef::Named(name) => match by_name.get(name.as_str()) {
            Some(&i) => i,
            None => {
                warnings.push(format!(
                    "monitor {name:?} is not connected; using the primary monitor",
                    name = crate::core::bounded_echo(&name)
                ));
                primary
            }
        },
    }
}

fn overlap_area(a: Geo, b: Geo) -> i64 {
    let w = (a.right().min(b.right()) - a.x.max(b.x)).max(0) as i64;
    let h = (a.bottom().min(b.bottom()) - a.y.max(b.y)).max(0) as i64;
    w * h
}

/// Plan restoring `layout` onto the live windows/monitors.
/// Pure and deterministic: placements are processed in
/// z-order, each live window matches at most one placement,
/// targets are clamped inside their monitor work area, and
/// (optionally) heavily-overlapping floating windows are
/// cascaded apart. Snap/maximized/fullscreen placements are
/// never cascaded; their overlaps are reported as warnings.
pub fn plan_restore(
    layout: &WorkspaceLayout,
    current: &[CurrentWindow],
    monitors: &[MonitorProfile],
    installed_apps: &BTreeSet<String>,
    options: RestoreOptions,
) -> RestorePlan {
    let mut plan = RestorePlan {
        layout_id: layout.id,
        layout_name: layout.name.clone(),
        steps: Vec::new(),
        warnings: Vec::new(),
    };
    if monitors.is_empty() {
        plan.warnings
            .push("no monitors reported; nothing can be placed".into());
        for p in &layout.placements {
            plan.steps.push(RestoreStep::Skip {
                app_id: p.app_id.clone(),
                reason: "no monitors available".into(),
            });
        }
        return plan;
    }
    let workspace_count = options.workspace_count.max(1);
    let mut ordered: Vec<&Placement> = layout.placements.iter().collect();
    ordered.sort_by_key(|p| p.z_order);
    let mut used_windows: BTreeSet<u64> = BTreeSet::new();
    // Indexes built once: per placement the planner used to
    // rescan monitors (primary + named), every live window
    // (re-folding its title and the needle per candidate),
    // and the whole installed set with eq_ignore_ascii_case
    // (defeating the BTreeSet). Buckets keep live-window
    // order, so first-unused-match semantics are unchanged;
    // ASCII folding is eq_ignore_ascii_case equivalence.
    let primary_monitor = monitors.iter().position(|m| m.primary).unwrap_or(0);
    let mut monitor_by_name: std::collections::HashMap<&str, usize> =
        std::collections::HashMap::new();
    for (i, m) in monitors.iter().enumerate() {
        monitor_by_name.entry(m.name.as_str()).or_insert(i);
    }
    let mut windows_by_app: std::collections::HashMap<String, Vec<usize>> =
        std::collections::HashMap::new();
    for (i, w) in current.iter().enumerate() {
        windows_by_app
            .entry(w.app_id.to_ascii_lowercase())
            .or_default()
            .push(i);
    }
    let installed_folded: std::collections::HashSet<String> = installed_apps
        .iter()
        .map(|a| a.to_ascii_lowercase())
        .collect();
    // Folded titles cached per live window, filled lazily
    // only for windows a title needle actually reaches.
    let mut folded_titles: std::collections::HashMap<usize, String> =
        std::collections::HashMap::new();
    // (step index, workspace, monitor, target, cascadeable)
    let mut placed: Vec<(usize, usize, usize, Geo, bool)> = Vec::new();
    let mut focus: Option<(u64, String)> = None;

    for p in ordered {
        let monitor_index = resolve_monitor_indexed(
            &p.monitor,
            monitors.len(),
            primary_monitor,
            &monitor_by_name,
            &mut plan.warnings,
        );
        let work_area = monitors[monitor_index].work_area;
        let workspace = if p.workspace >= workspace_count {
            plan.warnings.push(format!(
                "{:?} targets workspace {} but only {workspace_count} exist; using workspace {}",
                crate::core::bounded_echo(&p.app_id),
                p.workspace,
                workspace_count - 1
            ));
            workspace_count - 1
        } else {
            p.workspace
        };
        let target = p.geometry.resolve(work_area, options.snap_gap);
        let cascadeable = matches!(p.geometry, PlacementGeometry::Relative(_))
            && p.state == LayoutWindowState::Normal;
        let needle_folded = p
            .title_contains
            .as_ref()
            .map(|needle| needle.to_ascii_lowercase());
        let matched = windows_by_app
            .get(&p.app_id.to_ascii_lowercase())
            .and_then(|bucket| {
                bucket.iter().copied().find(|&i| {
                    let w = &current[i];
                    !used_windows.contains(&w.id)
                        && needle_folded.as_ref().is_none_or(|needle| {
                            folded_titles
                                .entry(i)
                                .or_insert_with(|| w.title.to_ascii_lowercase())
                                .contains(needle.as_str())
                        })
                })
            })
            .map(|i| &current[i]);
        match matched {
            Some(window) => {
                used_windows.insert(window.id);
                placed.push((
                    plan.steps.len(),
                    workspace,
                    monitor_index,
                    target,
                    cascadeable,
                ));
                plan.steps.push(RestoreStep::MoveWindow {
                    window_id: window.id,
                    app_id: p.app_id.clone(),
                    workspace,
                    monitor_index,
                    target,
                    geometry: p.geometry,
                    state: p.state,
                    sticky: p.sticky,
                    always_on_top: p.always_on_top,
                });
                if p.focus_after_restore {
                    focus = Some((window.id, p.app_id.clone()));
                }
            }
            None => {
                let installed = installed_folded.contains(&p.app_id.to_ascii_lowercase());
                match options.missing {
                    MissingAppPolicy::LaunchIfInstalled if p.launch_if_missing && installed => {
                        placed.push((
                            plan.steps.len(),
                            workspace,
                            monitor_index,
                            target,
                            cascadeable,
                        ));
                        plan.steps.push(RestoreStep::LaunchApp {
                            app_id: p.app_id.clone(),
                            workspace,
                            monitor_index,
                            target,
                            geometry: p.geometry,
                            state: p.state,
                            sticky: p.sticky,
                            always_on_top: p.always_on_top,
                        });
                    }
                    MissingAppPolicy::ReportOnly => {
                        plan.warnings.push(format!(
                            "no live window for {:?}{}",
                            crate::core::bounded_echo(&p.app_id),
                            if installed {
                                " (installed, could launch)"
                            } else {
                                " (not installed)"
                            }
                        ));
                    }
                    _ => {
                        let reason = if !p.launch_if_missing {
                            "no live window and launch-if-missing is off".to_string()
                        } else if !installed {
                            "app is not installed".to_string()
                        } else {
                            "missing-app policy is skip".to_string()
                        };
                        plan.steps.push(RestoreStep::Skip {
                            app_id: p.app_id.clone(),
                            reason,
                        });
                    }
                }
            }
        }
    }

    // Overlap resolution over the final targets, per
    // workspace+monitor. A window counts as heavily
    // overlapping when >50% of the smaller window is covered.
    for i in 0..placed.len() {
        for j in (i + 1)..placed.len() {
            let (_, ws_i, mon_i, rect_i, casc_i) = placed[i];
            let (step_j, ws_j, mon_j, rect_j, casc_j) = placed[j];
            if ws_i != ws_j || mon_i != mon_j {
                continue;
            }
            let smaller = rect_i.area().min(rect_j.area());
            if smaller <= 0 || overlap_area(rect_i, rect_j) * 2 <= smaller {
                continue;
            }
            if options.resolve_overlaps && casc_j {
                let work_area = monitors[mon_j].work_area;
                let mut shifted = rect_j;
                for _ in 0..16 {
                    shifted = Geo::new(
                        shifted.x + CASCADE_STEP,
                        shifted.y + CASCADE_STEP,
                        shifted.w,
                        shifted.h,
                    )
                    .clamped_inside(work_area);
                    if overlap_area(rect_i, shifted) * 2 <= smaller
                        || (shifted.x == rect_j.x && shifted.y == rect_j.y)
                    {
                        break;
                    }
                }
                if shifted != rect_j {
                    plan.warnings.push(format!(
                        "{:?} overlapped another window; cascaded to {},{}",
                        crate::core::bounded_echo(plan.steps[step_j].app_id()),
                        shifted.x,
                        shifted.y
                    ));
                    match &mut plan.steps[step_j] {
                        RestoreStep::MoveWindow { target, .. }
                        | RestoreStep::LaunchApp { target, .. } => *target = shifted,
                        _ => {}
                    }
                    placed[j].3 = shifted;
                    continue;
                }
            }
            let _ = casc_i;
            plan.warnings.push(format!(
                "{:?} overlaps another window on workspace {ws_j} (kept as saved)",
                crate::core::bounded_echo(plan.steps[step_j].app_id())
            ));
        }
    }

    if let Some((window_id, app_id)) = focus {
        plan.steps
            .push(RestoreStep::FocusWindow { window_id, app_id });
    }
    plan
}

/// Apply a plan's MoveWindow/Focus steps to the WM model.
/// Launch/Skip steps are the host's job (the model cannot
/// spawn apps); they are counted in the returned report.
/// Returns (moved, launched_pending, skipped).
pub fn apply_plan_to_wm(plan: &RestorePlan, wm: &mut Wm) -> (usize, usize, usize) {
    let (mut moved, mut launches, mut skips) = (0, 0, 0);
    for step in &plan.steps {
        match step {
            RestoreStep::MoveWindow {
                window_id,
                workspace,
                monitor_index,
                target,
                geometry,
                state,
                sticky,
                always_on_top,
                ..
            } => {
                // Out-of-range targets are skips, not clamps
                // to the last workspace / silent no-ops, and
                // a failed WM operation is not a "moved".
                let Some(ws_id) = wm.workspaces.get(*workspace).map(|w| w.id) else {
                    skips += 1;
                    continue;
                };
                let Some(monitor) = wm.monitors.get(*monitor_index).map(|m| m.id) else {
                    skips += 1;
                    continue;
                };
                if wm.window(*window_id).is_none() {
                    skips += 1;
                    continue;
                }
                let mut ok = wm.move_window_to_monitor(*window_id, monitor).is_ok();
                ok &= wm.move_window_to_workspace(*window_id, ws_id).is_ok();
                match geometry {
                    PlacementGeometry::Snap(zone) => {
                        ok &= wm.snap(*window_id, *zone).is_ok();
                    }
                    PlacementGeometry::Relative(_) => {
                        ok &= wm.set_floating(*window_id, true).is_ok();
                        if let Some(w) = wm.window_mut(*window_id) {
                            w.rect = *target;
                            w.restore_rect = *target;
                        }
                    }
                }
                if let Some(w) = wm.window_mut(*window_id) {
                    w.sticky = *sticky;
                    w.always_on_top = *always_on_top;
                }
                ok &= wm.set_state(*window_id, (*state).into()).is_ok();
                if ok {
                    moved += 1;
                } else {
                    skips += 1;
                }
            }
            RestoreStep::LaunchApp { .. } => launches += 1,
            RestoreStep::Skip { .. } => skips += 1,
            RestoreStep::FocusWindow { window_id, .. } => {
                wm.focus(*window_id);
            }
        }
    }
    (moved, launches, skips)
}

// ---------------------------------------------------------------- import / export

fn esc(s: &str) -> String {
    foundation::text::escape_percent_field(s)
}

fn unesc(s: &str) -> String {
    // Decode percent-escapes as BYTES, then interpret the
    // whole result as UTF-8: pushing each byte as a `char`
    // turned `%C3%A9` into mojibake, and slicing
    // `s[i + 1..i + 3]` panicked when the bytes after `%`
    // ended inside a multi-byte char ("%a\u{e9}").
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && bytes[i + 1].is_ascii_hexdigit()
            && bytes[i + 2].is_ascii_hexdigit()
        {
            // Both bytes are ASCII hex, so the slice is on
            // char boundaries.
            if let Ok(n) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(n);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn bool_str(b: bool) -> &'static str {
    if b {
        "1"
    } else {
        "0"
    }
}
fn parse_bool(s: &str) -> Option<bool> {
    match s {
        "1" | "true" => Some(true),
        "0" | "false" => Some(false),
        _ => None,
    }
}

fn export_layout_lines(layout: &WorkspaceLayout, out: &mut String) {
    out.push_str(&format!(
        "layout\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
        esc(&layout.name),
        esc(&layout.description),
        layout
            .hotkey
            .as_ref()
            .map(|h| h.canonical())
            .unwrap_or_else(|| "-".into()),
        layout.created_unix,
        layout.modified_unix,
        layout
            .last_restored_unix
            .map(|t| t.to_string())
            .unwrap_or_else(|| "-".into()),
        layout.restore_count,
    ));
    for p in &layout.placements {
        out.push_str(&format!(
            "place\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
            esc(&p.app_id),
            p.title_contains
                .as_ref()
                .map(|t| {
                    // A literal "-" must not collide with
                    // the none sentinel (proof32).
                    let e = esc(t);
                    if e == "-" {
                        "%2D".to_string()
                    } else {
                        e
                    }
                })
                .unwrap_or_else(|| "-".into()),
            p.workspace,
            p.monitor.as_str(),
            p.geometry.as_str(),
            p.state.as_str(),
            bool_str(p.sticky),
            bool_str(p.always_on_top),
            p.z_order,
            bool_str(p.launch_if_missing),
            bool_str(p.focus_after_restore),
        ));
    }
    out.push_str("end\n");
}

impl LayoutStore {
    /// Export the whole store (versioned tab-separated text,
    /// same family as the WM session format).
    pub fn export_text(&self) -> String {
        let mut out = format!("{EXPORT_HEADER}\n");
        for layout in self.list() {
            export_layout_lines(layout, &mut out);
        }
        out
    }

    pub fn export_layout_text(&self, id: u64) -> Result<String, String> {
        let layout = self
            .get(id)
            .ok_or_else(|| format!("no layout with id {id}"))?;
        let mut out = format!("{EXPORT_HEADER}\n");
        export_layout_lines(layout, &mut out);
        Ok(out)
    }

    /// Save the store atomically (write temp + rename in the
    /// same directory) so a crash cannot truncate layouts.
    pub fn save_to_path(&self, path: &Path) -> std::io::Result<()> {
        crate::atomic_write_private(path, self.export_text().as_bytes())
    }

    /// Load a store file. Missing file = empty store (first
    /// run); a present-but-invalid file is an error, never a
    /// silent reset.
    pub fn load_from_path(path: &Path) -> Result<Self, String> {
        // Bounded while reading: an oversized file is an
        // error, never a whole-file slurp then a cap check.
        // Non-blocking regular-only open: a FIFO/device at
        // the store path is an error promptly, never a hang.
        // Symlinks to regular files still load.
        match crate::core::open_regular_nonblocking(path, true) {
            Ok(mut f) => {
                use std::io::Read;
                let mut buf = Vec::new();
                let read = f
                    .by_ref()
                    .take(1024 * 1024 + 1)
                    .read_to_end(&mut buf)
                    .map_err(|e| {
                        format!(
                            "cannot read {:?}: {e}",
                            crate::core::bounded_path_echo(&path)
                        )
                    })?;
                if read > 1024 * 1024 {
                    return Err(format!(
                        "{:?} is too large to be a layout store",
                        crate::core::bounded_path_echo(&path)
                    ));
                }
                let text = String::from_utf8(buf).map_err(|_| {
                    format!(
                        "{:?} is not valid UTF-8",
                        crate::core::bounded_path_echo(&path)
                    )
                })?;
                let mut store = Self::new();
                store.import_text(&text, ImportOptions::default())?;
                Ok(store)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::new()),
            Err(e) => Err(format!(
                "cannot read {:?}: {e}",
                crate::core::bounded_path_echo(&path)
            )),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImportNamePolicy {
    /// Whole import fails if any name already exists.
    Reject,
    /// Imported copy gets " (imported)", " (imported 2)", ...
    Rename,
    /// Replace the existing layout of the same name in place
    /// (keeps its id; hotkey/stats from the file win).
    Replace,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImportHotkeyPolicy {
    /// Drop a conflicting imported hotkey, keep the layout.
    DropConflicting,
    /// Whole import fails on a hotkey conflict.
    Reject,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ImportOptions {
    pub names: ImportNamePolicy,
    pub hotkeys: ImportHotkeyPolicy,
}

impl Default for ImportOptions {
    fn default() -> Self {
        Self {
            names: ImportNamePolicy::Rename,
            hotkeys: ImportHotkeyPolicy::DropConflicting,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ImportReport {
    pub imported: Vec<String>,
    pub renamed: Vec<(String, String)>,
    pub replaced: Vec<String>,
    pub dropped_hotkeys: Vec<String>,
}

impl ImportReport {
    pub fn summary(&self) -> String {
        format!(
            "imported {} layout(s), {} renamed, {} replaced, {} hotkey(s) dropped",
            self.imported.len(),
            self.renamed.len(),
            self.replaced.len(),
            self.dropped_hotkeys.len()
        )
    }
}

/// Parse + validate exported text into layouts (ids are
/// placeholders; the store assigns real ones). Every problem
/// is collected with its line number; any error fails the
/// whole parse so imports are atomic.
pub fn parse_layouts_text(text: &str) -> Result<Vec<WorkspaceLayout>, Vec<String>> {
    let mut errors: Vec<String> = Vec::new();
    let mut layouts: Vec<WorkspaceLayout> = Vec::new();
    let mut current: Option<WorkspaceLayout> = None;
    let mut lines = text.lines().enumerate();
    match lines.next() {
        Some((_, header)) if header.trim() == EXPORT_HEADER => {}
        Some((_, other)) => {
            return Err(vec![format!(
                "line 1: expected header {EXPORT_HEADER:?}, found {other:?}",
                other = crate::core::bounded_echo(other)
            )]);
        }
        None => return Err(vec!["empty layout file".into()]),
    }
    for (idx, line) in lines {
        let lineno = idx + 1;
        let line = line.trim_end_matches('\r');
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.split('\t').collect();
        match fields[0] {
            "layout" => {
                if current.is_some() {
                    errors.push(format!(
                        "line {lineno}: layout started before previous 'end'"
                    ));
                }
                if fields.len() != 8 {
                    errors.push(format!(
                        "line {lineno}: layout needs 8 fields, found {}",
                        fields.len()
                    ));
                    continue;
                }
                let hotkey = if fields[3] == "-" {
                    None
                } else {
                    match Hotkey::parse(fields[3]) {
                        Ok(h) => Some(h),
                        Err(e) => {
                            errors.push(format!("line {lineno}: {e}"));
                            None
                        }
                    }
                };
                let parse_i64 = |s: &str, what: &str, errors: &mut Vec<String>| -> i64 {
                    s.parse::<i64>().unwrap_or_else(|_| {
                        errors.push(format!(
                            "line {lineno}: bad {what} {s:?}",
                            s = crate::core::bounded_echo(&s)
                        ));
                        0
                    })
                };
                current = Some(WorkspaceLayout {
                    id: 0,
                    name: unesc(fields[1]),
                    description: unesc(fields[2]),
                    placements: Vec::new(),
                    hotkey,
                    created_unix: parse_i64(fields[4], "created_unix", &mut errors),
                    modified_unix: parse_i64(fields[5], "modified_unix", &mut errors),
                    last_restored_unix: if fields[6] == "-" {
                        None
                    } else {
                        Some(parse_i64(fields[6], "last_restored_unix", &mut errors))
                    },
                    restore_count: fields[7].parse::<u64>().unwrap_or_else(|_| {
                        errors.push(format!(
                            "line {lineno}: bad restore_count {:?}",
                            crate::core::bounded_echo(&fields[7])
                        ));
                        0
                    }),
                });
            }
            "place" => {
                let Some(layout) = current.as_mut() else {
                    errors.push(format!("line {lineno}: placement outside a layout"));
                    continue;
                };
                if fields.len() != 12 {
                    errors.push(format!(
                        "line {lineno}: place needs 12 fields, found {}",
                        fields.len()
                    ));
                    continue;
                }
                let workspace = fields[3].parse::<usize>().ok();
                let monitor = MonitorRef::parse(fields[4]);
                let geometry = PlacementGeometry::parse(fields[5]);
                let state = LayoutWindowState::parse(fields[6]);
                let sticky = parse_bool(fields[7]);
                let always_on_top = parse_bool(fields[8]);
                let z_order = fields[9].parse::<i32>().ok();
                let launch = parse_bool(fields[10]);
                let focus = parse_bool(fields[11]);
                match (
                    workspace,
                    monitor,
                    geometry,
                    state,
                    sticky,
                    always_on_top,
                    z_order,
                    launch,
                    focus,
                ) {
                    (
                        Some(workspace),
                        Some(monitor),
                        Some(geometry),
                        Some(state),
                        Some(sticky),
                        Some(always_on_top),
                        Some(z_order),
                        Some(launch_if_missing),
                        Some(focus_after_restore),
                    ) => layout.placements.push(Placement {
                        app_id: unesc(fields[1]),
                        title_contains: (fields[2] != "-").then(|| unesc(fields[2])),
                        workspace,
                        monitor,
                        geometry,
                        state,
                        sticky,
                        always_on_top,
                        z_order,
                        launch_if_missing,
                        focus_after_restore,
                    }),
                    _ => errors.push(format!("line {lineno}: malformed placement fields")),
                }
            }
            "end" if fields.len() == 1 => match current.take() {
                Some(layout) => layouts.push(layout),
                None => errors.push(format!("line {lineno}: 'end' without a layout")),
            },
            other => errors.push(format!(
                "line {lineno}: unknown record {other:?}",
                other = crate::core::bounded_echo(other)
            )),
        }
    }
    if current.is_some() {
        errors.push("last layout missing its 'end' line".into());
    }
    if layouts.len() > MAX_LAYOUTS {
        errors.push(format!(
            "file has {} layouts, limit is {MAX_LAYOUTS}",
            layouts.len()
        ));
    }
    // Per-layout validation + duplicates inside the file.
    for layout in &layouts {
        if let Err(e) = layout.validate() {
            errors.push(format!(
                "layout {:?}: {e}",
                crate::core::bounded_echo(&layout.name)
            ));
        }
    }
    // Duplicate detection via hash grouping: the pairwise
    // scan was quadratic in layout count, and it ran even
    // past MAX_LAYOUTS (the over-cap error above does not
    // stop validation), so a hostile file with many unique
    // layouts paid layouts^2 comparisons. Grouping finds
    // the same duplicate pairs; events are replayed in the
    // pairwise (i, j, name-before-hotkey) order so the
    // error list is byte-identical.
    {
        let mut by_name: std::collections::HashMap<String, Vec<usize>> =
            std::collections::HashMap::new();
        let mut by_hotkey: std::collections::HashMap<&Hotkey, Vec<usize>> =
            std::collections::HashMap::new();
        for (i, layout) in layouts.iter().enumerate() {
            by_name
                .entry(layout.name.to_ascii_lowercase())
                .or_default()
                .push(i);
            if let Some(hotkey) = &layout.hotkey {
                by_hotkey.entry(hotkey).or_default().push(i);
            }
        }
        // (i, j, kind) with kind 0 = name, 1 = hotkey.
        let mut events: Vec<(usize, usize, u8)> = Vec::new();
        for group in by_name.values() {
            for a in 0..group.len() {
                for b in (a + 1)..group.len() {
                    events.push((group[a], group[b], 0));
                }
            }
        }
        for group in by_hotkey.values() {
            for a in 0..group.len() {
                for b in (a + 1)..group.len() {
                    events.push((group[a], group[b], 1));
                }
            }
        }
        events.sort_unstable();
        for (i, j, kind) in events {
            if kind == 0 {
                errors.push(format!(
                    "duplicate layout name {:?} in file",
                    crate::core::bounded_echo(&layouts[i].name)
                ));
            } else {
                errors.push(format!(
                    "hotkey {} bound to both {:?} and {:?} in file",
                    layouts[i].hotkey.as_ref().unwrap(),
                    crate::core::bounded_echo(&layouts[i].name),
                    crate::core::bounded_echo(&layouts[j].name)
                ));
            }
        }
    }
    if errors.is_empty() {
        Ok(layouts)
    } else {
        Err(errors)
    }
}

impl LayoutStore {
    /// Import exported text atomically: parse/validate and
    /// resolve every conflict first; on any error the store
    /// is untouched.
    pub fn import_text(
        &mut self,
        text: &str,
        options: ImportOptions,
    ) -> Result<ImportReport, String> {
        let parsed = parse_layouts_text(text).map_err(|errors| errors.join("; "))?;
        // Pre-flight conflict resolution against a scratch
        // view of names/hotkeys so failure changes nothing.
        let mut report = ImportReport::default();
        let mut prepared: Vec<WorkspaceLayout> = Vec::new();
        let mut taken_names: Vec<String> = self
            .layouts
            .iter()
            .map(|l| l.name.to_ascii_lowercase())
            .collect();
        let mut taken_hotkeys: Vec<Hotkey> = self
            .layouts
            .iter()
            .filter_map(|l| l.hotkey.clone())
            .collect();
        let mut new_count = 0usize;
        for mut layout in parsed {
            let name_key = layout.name.to_ascii_lowercase();
            if taken_names.contains(&name_key) {
                match options.names {
                    ImportNamePolicy::Reject => {
                        return Err(format!(
                            "a layout named {:?} already exists",
                            crate::core::bounded_echo(&layout.name)
                        ));
                    }
                    ImportNamePolicy::Rename => {
                        let original = layout.name.clone();
                        let mut candidate = format!("{original} (imported)");
                        let mut n = 2;
                        while taken_names.contains(&candidate.to_ascii_lowercase()) {
                            candidate = format!("{original} (imported {n})");
                            n += 1;
                        }
                        layout.name = validate_layout_name(&candidate)?;
                        report.renamed.push((original, layout.name.clone()));
                        taken_names.push(layout.name.to_ascii_lowercase());
                        new_count += 1;
                    }
                    ImportNamePolicy::Replace => {
                        report.replaced.push(layout.name.clone());
                        // Its old hotkey frees up for the file's.
                        if let Some(old) = self.get_by_name(&layout.name) {
                            if let Some(h) = &old.hotkey {
                                taken_hotkeys.retain(|k| k != h);
                            }
                        }
                    }
                }
            } else {
                taken_names.push(name_key);
                new_count += 1;
            }
            if let Some(hotkey) = &layout.hotkey {
                if taken_hotkeys.contains(hotkey) {
                    match options.hotkeys {
                        ImportHotkeyPolicy::Reject => {
                            return Err(format!("hotkey {hotkey} is already bound"));
                        }
                        ImportHotkeyPolicy::DropConflicting => {
                            report.dropped_hotkeys.push(format!(
                                "{} (from {:?})",
                                hotkey,
                                crate::core::bounded_echo(&layout.name)
                            ));
                            layout.hotkey = None;
                        }
                    }
                } else {
                    taken_hotkeys.push(hotkey.clone());
                }
            }
            report.imported.push(layout.name.clone());
            prepared.push(layout);
        }
        if self.layouts.len() + new_count > MAX_LAYOUTS {
            return Err(format!(
                "import would exceed the {MAX_LAYOUTS} layout limit"
            ));
        }
        for mut layout in prepared {
            if report.replaced.contains(&layout.name) {
                // Names are unique case-insensitively
                // everywhere else (`name_taken`, `get_by_name`,
                // the pre-flight above), so the replace target
                // must match case-insensitively too: an exact
                // match here turned importing "work" over
                // "Work" into a duplicate layout.
                if let Some(existing) = self
                    .layouts
                    .iter_mut()
                    .find(|l| l.name.eq_ignore_ascii_case(&layout.name))
                {
                    layout.id = existing.id;
                    *existing = layout;
                    continue;
                }
            }
            layout.id = self.next_id;
            self.next_id += 1;
            self.layouts.push(layout);
        }
        Ok(report)
    }
}

// ---------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;

    fn rel(x: u32, y: u32, w: u32, h: u32) -> PlacementGeometry {
        PlacementGeometry::Relative(RelativeGeo::new(x, y, w, h))
    }
    fn placement(app: &str, workspace: usize, geometry: PlacementGeometry) -> Placement {
        Placement::new(app, workspace, geometry)
    }
    fn monitors() -> Vec<MonitorProfile> {
        vec![
            MonitorProfile::new("DP-1", Geo::new(0, 0, 1920, 1040), true),
            MonitorProfile::new("HDMI-1", Geo::new(1920, 0, 1280, 720), false),
        ]
    }
    fn window(id: u64, app: &str, workspace: usize, rect: Geo) -> CurrentWindow {
        CurrentWindow {
            id,
            app_id: app.into(),
            title: format!("{app} window"),
            workspace,
            monitor_index: 0,
            rect,
            state: LayoutWindowState::Normal,
            sticky: false,
            always_on_top: false,
        }
    }
    fn store_with_layout() -> (LayoutStore, u64) {
        let mut store = LayoutStore::new();
        let id = store
            .create(
                "Work",
                "editor + terminal",
                vec![
                    placement("code", 0, PlacementGeometry::Snap(SnapZone::LeftHalf)),
                    placement("terminal", 0, rel(500, 0, 500, 500)),
                    placement("browser", 1, rel(100, 100, 800, 800)),
                ],
                100,
            )
            .unwrap();
        (store, id)
    }

    #[test]
    fn relative_geometry_round_trips_and_clamps() {
        let area = Geo::new(0, 0, 1920, 1040);
        let r = RelativeGeo::from_absolute(Geo::new(960, 0, 960, 520), area);
        assert_eq!(r, RelativeGeo::new(500, 0, 500, 500));
        assert_eq!(r.to_absolute(area), Geo::new(960, 0, 960, 520));
        // Same layout on a smaller panel: proportional, inside.
        let small = Geo::new(0, 0, 1280, 720);
        let got = r.to_absolute(small);
        assert_eq!(got, Geo::new(640, 0, 640, 360));
        // Off-area capture and tiny sizes clamp, never escape.
        let edge = RelativeGeo::new(950, 950, 500, 500);
        assert!(edge.is_valid());
        let got = edge.to_absolute(area);
        assert!(got.right() <= area.right() && got.bottom() <= area.bottom());
        let tiny = RelativeGeo::new(0, 0, 10, 10).to_absolute(area);
        assert_eq!((tiny.w, tiny.h), (MIN_WINDOW_W, MIN_WINDOW_H));
        // Work area smaller than the minimum wins.
        let tiny_area = Geo::new(0, 0, 100, 80);
        assert_eq!(
            RelativeGeo::new(0, 0, 1000, 1000).to_absolute(tiny_area),
            tiny_area
        );
        // Snap zones resolve inside the work area.
        let snapped = PlacementGeometry::Snap(SnapZone::BottomRight).resolve(area, 8);
        assert!(snapped.right() <= area.right() && snapped.bottom() <= area.bottom());
        for zone in SnapZone::ALL {
            assert_eq!(snap_zone_from_key(snap_zone_key(zone)), Some(zone));
        }
    }

    #[test]
    fn hotkey_parse_canonical_reserved() {
        assert_eq!(
            Hotkey::parse("alt+ctrl+1").unwrap().canonical(),
            "Ctrl+Alt+1"
        );
        assert_eq!(
            Hotkey::parse("Super+Shift+f9").unwrap().canonical(),
            "Shift+Super+F9"
        );
        assert_eq!(
            Hotkey::parse("ctrl+space").unwrap().canonical(),
            "Ctrl+Space"
        );
        assert!(Hotkey::parse("1").is_err());
        assert!(Hotkey::parse("Ctrl+Ctrl+1").is_err());
        assert!(Hotkey::parse("Ctrl+Banana").is_err());
        assert!(Hotkey::parse("Alt+Tab").is_err());
        assert!(Hotkey::parse("ctrl+alt+delete").is_err());
        assert!(Hotkey::parse("Super+L").is_err());
    }

    #[test]
    fn store_crud_duplicate_rename_delete_hotkey() {
        let (mut store, id) = store_with_layout();
        assert_eq!(store.len(), 1);
        assert!(store.create("work", "", vec![], 101).is_err());
        assert!(store.create("  ", "", vec![], 101).is_err());
        // Update keeps id/hotkey, replaces placements.
        store
            .set_hotkey(id, Some(Hotkey::parse("Ctrl+Alt+1").unwrap()), 102)
            .unwrap();
        store
            .update(
                id,
                None,
                vec![placement("code", 0, rel(0, 0, 1000, 1000))],
                103,
            )
            .unwrap();
        assert_eq!(store.get(id).unwrap().placements.len(), 1);
        assert!(store.get(id).unwrap().hotkey.is_some());
        // Duplicate: auto name, no hotkey inheritance.
        let copy = store.duplicate(id, None, 104).unwrap();
        assert_eq!(store.get(copy).unwrap().name, "Work copy");
        assert!(store.get(copy).unwrap().hotkey.is_none());
        let copy2 = store.duplicate(id, None, 105).unwrap();
        assert_eq!(store.get(copy2).unwrap().name, "Work copy 2");
        assert!(store.duplicate(id, Some("work"), 106).is_err());
        // Hotkey conflict names the owner; lookup works.
        let err = store
            .set_hotkey(copy, Some(Hotkey::parse("alt+ctrl+1").unwrap()), 107)
            .unwrap_err();
        assert!(err.contains("Work"), "{err}");
        assert_eq!(
            store
                .find_by_hotkey(&Hotkey::parse("Ctrl+Alt+1").unwrap())
                .unwrap()
                .id,
            id
        );
        // Rename + restore stats + delete clears active.
        store.rename(copy, "Focus", 108).unwrap();
        assert!(store.rename(copy, "WORK", 109).is_err());
        store.mark_restored(id, 110).unwrap();
        assert_eq!(store.active().unwrap().id, id);
        assert_eq!(store.get(id).unwrap().restore_count, 1);
        store.delete(id).unwrap();
        assert!(store.active().is_none());
        assert!(store.delete(id).is_err());
        assert_eq!(store.list()[0].name, "Focus");
    }

    #[test]
    fn capture_from_wm_keeps_snap_and_focus() {
        let mut wm = Wm::new();
        let ws = wm.workspaces[0].id;
        let mon = wm.monitors[0].id;
        let a = wm.add_window("Editor", "code", ws, mon).unwrap();
        let b = wm.add_window("Term", "terminal", ws, mon).unwrap();
        wm.snap(a, SnapZone::LeftHalf).unwrap();
        wm.set_floating(b, true).unwrap();
        if let Some(w) = wm.window_mut(b) {
            w.rect = Geo::new(960, 0, 960, 520);
        }
        wm.focus(b);
        let mut store = LayoutStore::new();
        let id = store.capture_from_wm(&wm, "Captured", "", 200).unwrap();
        let layout = store.get(id).unwrap();
        assert_eq!(layout.placements.len(), 2);
        let code = &layout.placements[0];
        assert_eq!(code.geometry, PlacementGeometry::Snap(SnapZone::LeftHalf));
        assert_eq!(code.monitor, MonitorRef::Primary);
        let term = &layout.placements[1];
        assert!(term.focus_after_restore);
        match term.geometry {
            PlacementGeometry::Relative(r) => assert_eq!(r.x_milli, 500),
            other => panic!("expected relative, got {other:?}"),
        }
    }

    #[test]
    fn diff_added_removed_changed_unchanged() {
        let a = vec![
            placement("code", 0, rel(0, 0, 500, 1000)),
            placement("terminal", 0, rel(500, 0, 500, 500)),
            placement("browser", 1, rel(0, 0, 1000, 1000)),
        ];
        let b = vec![
            placement("code", 0, rel(0, 0, 500, 1000)),
            placement("terminal", 1, rel(500, 0, 500, 1000)),
            placement("mail", 1, rel(0, 0, 500, 500)),
        ];
        let diff = diff_placements(&a, &b);
        assert_eq!(diff.unchanged, 1);
        assert_eq!(diff.added.len(), 1);
        assert_eq!(diff.added[0].app_id, "mail");
        assert_eq!(diff.removed.len(), 1);
        assert_eq!(diff.removed[0].app_id, "browser");
        assert_eq!(diff.changed.len(), 1);
        assert!(diff.changed[0]
            .changes
            .iter()
            .any(|c| c.contains("workspace")));
        assert!(diff.changed[0]
            .changes
            .iter()
            .any(|c| c.contains("geometry")));
        assert!(!diff.is_empty());
        assert!(diff_placements(&a, &a).is_empty());
        // Duplicate apps match by occurrence, not collapse.
        let dup_a = vec![
            placement("term", 0, rel(0, 0, 500, 500)),
            placement("term", 0, rel(500, 0, 500, 500)),
        ];
        let dup_b = vec![placement("term", 0, rel(0, 0, 500, 500))];
        let diff = diff_placements(&dup_a, &dup_b);
        assert_eq!(diff.unchanged, 1);
        assert_eq!(diff.removed.len(), 1);
    }

    #[test]
    fn planner_moves_launches_skips_and_focuses() {
        let (store, id) = store_with_layout();
        let mut layout = store.get(id).unwrap().clone();
        layout.placements[0].focus_after_restore = true;
        let current = vec![window(10, "code", 1, Geo::new(100, 100, 800, 600))];
        let installed: BTreeSet<String> = ["terminal".to_string()].into_iter().collect();
        let plan = plan_restore(
            &layout,
            &current,
            &monitors(),
            &installed,
            RestoreOptions::default(),
        );
        assert_eq!(plan.moves(), 1);
        assert_eq!(plan.launches(), 1);
        assert_eq!(plan.skips(), 1); // browser not installed
        assert!(matches!(
            plan.steps.last(),
            Some(RestoreStep::FocusWindow { window_id: 10, .. })
        ));
        // Move target is the left-half snap rect on monitor 0.
        match &plan.steps[0] {
            RestoreStep::MoveWindow {
                workspace, target, ..
            } => {
                assert_eq!(*workspace, 0);
                assert!(target.x <= 8 && target.w < 1000);
            }
            other => panic!("expected move, got {other:?}"),
        }
        // Skip policy: nothing launches.
        let plan = plan_restore(
            &layout,
            &current,
            &monitors(),
            &installed,
            RestoreOptions {
                missing: MissingAppPolicy::Skip,
                ..RestoreOptions::default()
            },
        );
        assert_eq!(plan.launches(), 0);
        assert_eq!(plan.skips(), 2);
        // Report-only: missing apps are warnings, not steps.
        let plan = plan_restore(
            &layout,
            &current,
            &monitors(),
            &installed,
            RestoreOptions {
                missing: MissingAppPolicy::ReportOnly,
                ..RestoreOptions::default()
            },
        );
        assert_eq!(plan.skips(), 0);
        assert_eq!(plan.warnings.len(), 2);
        // launch_if_missing=false is honoured even if installed.
        layout.placements[1].launch_if_missing = false;
        let plan = plan_restore(
            &layout,
            &current,
            &monitors(),
            &installed,
            RestoreOptions::default(),
        );
        assert_eq!(plan.launches(), 0);
        assert!(plan
            .steps
            .iter()
            .any(|s| matches!(s, RestoreStep::Skip { reason, .. } if reason.contains("launch-if-missing"))));
    }

    #[test]
    fn planner_monitor_fallback_workspace_clamp_title_match() {
        let mut layout = WorkspaceLayout {
            id: 7,
            name: "Docked".into(),
            description: String::new(),
            placements: vec![{
                let mut p = placement("term", 9, rel(0, 0, 500, 500));
                p.monitor = MonitorRef::Named("DP-9".into());
                p.title_contains = Some("build".into());
                p
            }],
            hotkey: None,
            created_unix: 0,
            modified_unix: 0,
            last_restored_unix: None,
            restore_count: 0,
        };
        let mut wrong = window(1, "term", 0, Geo::new(0, 0, 400, 300));
        wrong.title = "term shell".into();
        let mut right = window(2, "term", 0, Geo::new(0, 0, 400, 300));
        right.title = "term build log".into();
        let plan = plan_restore(
            &layout,
            &[wrong, right],
            &monitors(),
            &BTreeSet::new(),
            RestoreOptions {
                workspace_count: 2,
                ..RestoreOptions::default()
            },
        );
        assert_eq!(plan.moves(), 1);
        match &plan.steps[0] {
            RestoreStep::MoveWindow {
                window_id,
                workspace,
                monitor_index,
                ..
            } => {
                assert_eq!(*window_id, 2);
                assert_eq!(*workspace, 1);
                assert_eq!(*monitor_index, 0);
            }
            other => panic!("expected move, got {other:?}"),
        }
        assert!(plan.warnings.iter().any(|w| w.contains("DP-9")));
        assert!(plan.warnings.iter().any(|w| w.contains("workspace 9")));
        // No monitors: everything skips with a reason.
        layout.placements[0].title_contains = None;
        let plan = plan_restore(
            &layout,
            &[],
            &[],
            &BTreeSet::new(),
            RestoreOptions::default(),
        );
        assert_eq!(plan.skips(), 1);
    }

    #[test]
    fn planner_resolves_overlaps_by_cascading() {
        let layout = WorkspaceLayout {
            id: 1,
            name: "Stack".into(),
            description: String::new(),
            placements: vec![
                placement("a", 0, rel(100, 100, 600, 600)),
                placement("b", 0, rel(100, 100, 600, 600)),
                placement("c", 0, PlacementGeometry::Snap(SnapZone::Maximize)),
            ],
            hotkey: None,
            created_unix: 0,
            modified_unix: 0,
            last_restored_unix: None,
            restore_count: 0,
        };
        let current = vec![
            window(1, "a", 0, Geo::new(0, 0, 100, 100)),
            window(2, "b", 0, Geo::new(0, 0, 100, 100)),
            window(3, "c", 0, Geo::new(0, 0, 100, 100)),
        ];
        let plan = plan_restore(
            &layout,
            &current,
            &monitors(),
            &BTreeSet::new(),
            RestoreOptions::default(),
        );
        let targets: Vec<Geo> = plan
            .steps
            .iter()
            .filter_map(|s| match s {
                RestoreStep::MoveWindow { target, .. } => Some(*target),
                _ => None,
            })
            .collect();
        assert_ne!(targets[0], targets[1], "b cascaded away from a");
        assert!(plan.warnings.iter().any(|w| w.contains("cascaded")));
        // Snap/maximized overlap is warned, not moved.
        assert!(plan.warnings.iter().any(|w| w.contains("kept as saved")));
        // With resolution off, targets stay as saved + warning.
        let plan = plan_restore(
            &layout,
            &current,
            &monitors(),
            &BTreeSet::new(),
            RestoreOptions {
                resolve_overlaps: false,
                ..RestoreOptions::default()
            },
        );
        let targets: Vec<Geo> = plan
            .steps
            .iter()
            .filter_map(|s| match s {
                RestoreStep::MoveWindow { target, .. } => Some(*target),
                _ => None,
            })
            .collect();
        assert_eq!(targets[0], targets[1]);
    }

    #[test]
    fn apply_plan_to_wm_moves_and_reports() {
        let mut wm = Wm::new();
        let ws0 = wm.workspaces[0].id;
        let mon = wm.monitors[0].id;
        let a = wm.add_window("Editor", "code", ws0, mon).unwrap();
        let (store, id) = store_with_layout();
        let layout = store.get(id).unwrap();
        let current = vec![window(a, "code", 0, Geo::new(0, 0, 100, 100))];
        let mons = vec![MonitorProfile::new(
            "Primary",
            wm.monitors[0].work_area,
            true,
        )];
        let installed: BTreeSet<String> = ["terminal".to_string()].into_iter().collect();
        let plan = plan_restore(
            layout,
            &current,
            &mons,
            &installed,
            RestoreOptions::default(),
        );
        let (moved, launches, skips) = apply_plan_to_wm(&plan, &mut wm);
        assert_eq!((moved, launches, skips), (1, 1, 1));
        assert_eq!(
            wm.window(a).unwrap().placement,
            WmPlacement::Snapped(SnapZone::LeftHalf)
        );
    }

    #[test]
    fn chief0041_duplicate_layout_errors_keep_pairwise_order() {
        let text = format!(
            "{EXPORT_HEADER}\n\
             layout\tWork\t\tCtrl+Alt+1\t100\t100\t-\t0\nend\n\
             layout\twork\t\tCtrl+Alt+1\t100\t100\t-\t0\nend\n\
             layout\tWORK\t\t-\t100\t100\t-\t0\nend\n\
             layout\tOther\t\tCtrl+Alt+1\t100\t100\t-\t0\nend\n"
        );
        let errors = parse_layouts_text(&text).unwrap_err();
        assert_eq!(
            errors,
            vec![
                "duplicate layout name \"Work\" in file",
                "hotkey Ctrl+Alt+1 bound to both \"Work\" and \"work\" in file",
                "duplicate layout name \"Work\" in file",
                "hotkey Ctrl+Alt+1 bound to both \"Work\" and \"Other\" in file",
                "duplicate layout name \"work\" in file",
                "hotkey Ctrl+Alt+1 bound to both \"work\" and \"Other\" in file",
            ]
        );
        // list(): folded name, then id.
        let mk = |id: u64, name: &str| WorkspaceLayout {
            id,
            name: name.into(),
            description: String::new(),
            placements: Vec::new(),
            hotkey: None,
            created_unix: 0,
            modified_unix: 0,
            last_restored_unix: None,
            restore_count: 0,
        };
        let store = LayoutStore {
            layouts: vec![mk(3, "beta"), mk(2, "Alpha"), mk(1, "alpha")],
            next_id: 4,
            active_id: None,
        };
        let ids: Vec<u64> = store.list().iter().map(|l| l.id).collect();
        assert_eq!(ids, vec![1, 2, 3]);
    }

    #[test]
    fn export_import_round_trip_and_policies() {
        let (mut store, id) = store_with_layout();
        store
            .set_hotkey(id, Some(Hotkey::parse("Ctrl+Alt+1").unwrap()), 101)
            .unwrap();
        store.mark_restored(id, 102).unwrap();
        let text = store.export_text();
        assert!(text.starts_with(EXPORT_HEADER));
        let mut fresh = LayoutStore::new();
        let report = fresh.import_text(&text, ImportOptions::default()).unwrap();
        assert_eq!(report.imported, vec!["Work".to_string()]);
        let imported = fresh.get_by_name("work").unwrap();
        assert_eq!(imported.placements.len(), 3);
        assert_eq!(imported.hotkey.as_ref().unwrap().canonical(), "Ctrl+Alt+1");
        assert_eq!(imported.restore_count, 1);
        assert_eq!(fresh.export_text(), text);
        // Re-import with default policies: renamed, hotkey dropped.
        let report = fresh.import_text(&text, ImportOptions::default()).unwrap();
        assert_eq!(report.renamed.len(), 1);
        assert_eq!(report.dropped_hotkeys.len(), 1);
        assert!(fresh
            .get_by_name("Work (imported)")
            .unwrap()
            .hotkey
            .is_none());
        // Reject policies fail atomically.
        let before = fresh.len();
        assert!(fresh
            .import_text(
                &text,
                ImportOptions {
                    names: ImportNamePolicy::Reject,
                    hotkeys: ImportHotkeyPolicy::Reject,
                },
            )
            .is_err());
        assert_eq!(fresh.len(), before);
        // Replace keeps the id, takes file contents.
        let original_id = fresh.get_by_name("Work").unwrap().id;
        let report = fresh
            .import_text(
                &text,
                ImportOptions {
                    names: ImportNamePolicy::Replace,
                    hotkeys: ImportHotkeyPolicy::DropConflicting,
                },
            )
            .unwrap();
        assert_eq!(report.replaced, vec!["Work".to_string()]);
        assert_eq!(fresh.get_by_name("Work").unwrap().id, original_id);
    }

    #[test]
    fn import_validation_rejects_corrupt_files_atomically() {
        let mut store = LayoutStore::new();
        for bad in [
            "",
            "nonsense\n",
            "crabby-workspace-layouts\t99\n",
            // placement outside layout
            "crabby-workspace-layouts\t1\nplace\ta\t-\t0\tprimary\trel:0,0,500,500\tnormal\t0\t0\t0\t1\t0\nend\n",
            // geometry out of range
            "crabby-workspace-layouts\t1\nlayout\tX\t\t-\t0\t0\t-\t0\nplace\ta\t-\t0\tprimary\trel:0,0,5000,500\tnormal\t0\t0\t0\t1\t0\nend\n",
            // reserved hotkey
            "crabby-workspace-layouts\t1\nlayout\tX\t\tAlt+Tab\t0\t0\t-\t0\nend\n",
            // duplicate names in file
            "crabby-workspace-layouts\t1\nlayout\tX\t\t-\t0\t0\t-\t0\nend\nlayout\tx\t\t-\t0\t0\t-\t0\nend\n",
            // missing end
            "crabby-workspace-layouts\t1\nlayout\tX\t\t-\t0\t0\t-\t0\n",
            // unknown record
            "crabby-workspace-layouts\t1\nbogus\t1\n",
        ] {
            assert!(
                store.import_text(bad, ImportOptions::default()).is_err(),
                "should reject: {bad:?}"
            );
            assert!(store.is_empty());
        }
        // Escaping: tabs/percent in names survive a round trip.
        let mut store = LayoutStore::new();
        store.create("50% done", "a\tb", vec![], 1).unwrap();
        let text = store.export_text();
        let mut fresh = LayoutStore::new();
        fresh.import_text(&text, ImportOptions::default()).unwrap();
        assert_eq!(fresh.list()[0].name, "50% done");
        assert_eq!(fresh.list()[0].description, "a\tb");
    }

    #[test]
    fn save_load_path_round_trip_and_missing_file() {
        let dir = std::env::temp_dir().join(format!("crabby-layouts-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("layouts.txt");
        let _ = std::fs::remove_file(&path);
        assert!(LayoutStore::load_from_path(&path).unwrap().is_empty());
        let (store, _) = store_with_layout();
        store.save_to_path(&path).unwrap();
        let loaded = LayoutStore::load_from_path(&path).unwrap();
        assert_eq!(loaded.len(), 1);
        std::fs::write(&path, "garbage").unwrap();
        assert!(LayoutStore::load_from_path(&path).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn load_from_path_fifo_refuses_promptly() {
        let dir = std::env::temp_dir().join(format!("crabby-layouts-fifo-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let fifo = dir.join("layouts.txt");
        let c = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
        assert_eq!(unsafe { libc_mkfifo(c.as_ptr()) }, 0);
        let (tx, rx) = std::sync::mpsc::channel();
        let probe = fifo.clone();
        std::thread::spawn(move || {
            let _ = tx.send(LayoutStore::load_from_path(&probe).is_err());
        });
        assert_eq!(
            rx.recv_timeout(std::time::Duration::from_secs(5)),
            Ok(true),
            "FIFO layout store hung or loaded"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    unsafe fn libc_mkfifo(path: *const std::os::raw::c_char) -> i32 {
        extern "C" {
            fn mkfifo(path: *const std::os::raw::c_char, mode: u32) -> i32;
        }
        unsafe { mkfifo(path, 0o644) }
    }
}

#[cfg(test)]
mod proof3_tests {
    use super::*;
    #[test]
    fn unesc_percent_before_multibyte_never_panics_and_decodes_utf8() {
        assert_eq!(unesc("%a\u{e9}"), "%a\u{e9}");
        // Percent-escaped UTF-8 decodes to one char, not mojibake.
        assert_eq!(unesc("caf%C3%A9"), "caf\u{e9}");
    }
}

#[cfg(test)]
mod proof5_tests {
    use super::*;
    #[test]
    fn proof5_import_replace_case_variant_name_replaces_not_duplicates() {
        let mut store = LayoutStore::new();
        let id = store.create("Work", "", Vec::new(), 100).unwrap();
        let text = store.export_text().replace("Work", "work");
        let report = store
            .import_text(
                &text,
                ImportOptions {
                    names: ImportNamePolicy::Replace,
                    hotkeys: ImportHotkeyPolicy::DropConflicting,
                },
            )
            .unwrap();
        assert_eq!(report.replaced.len(), 1);
        assert_eq!(store.len(), 1, "case-variant replace duplicated the layout");
        assert_eq!(store.get_by_name("WORK").unwrap().id, id, "id retained");
    }
}

#[cfg(test)]
mod proof7b_tests {
    use super::*;
    #[test]
    fn proof7_forged_relative_geo_no_overflow() {
        let g = RelativeGeo {
            x_milli: u32::MAX,
            y_milli: 0,
            w_milli: 1,
            h_milli: 1,
        };
        assert!(!g.is_valid());
        let abs = g.to_absolute(Geo::new(0, 0, 1920, 1080));
        assert!(abs.x >= 0 && abs.x + abs.w <= 1920, "{abs:?}");
        let rel = RelativeGeo::from_absolute(
            Geo::new(i32::MAX, i32::MAX, 100, 100),
            Geo::new(i32::MIN, i32::MIN, 1920, 1080),
        );
        assert!(rel.is_valid(), "{rel:?}");
    }
}

#[cfg(test)]
mod proof7c_tests {
    use super::*;
    #[test]
    fn proof7_apply_plan_out_of_range_targets_are_skips_not_moves() {
        let mut wm = Wm::new();
        let ws0 = wm.workspaces[0].id;
        let mon = wm.monitors[0].id;
        let a = wm.add_window("Editor", "code", ws0, mon).unwrap();
        let step = |workspace, monitor_index| RestoreStep::MoveWindow {
            window_id: a,
            app_id: "code".into(),
            workspace,
            monitor_index,
            target: Geo::new(0, 0, 800, 600),
            geometry: PlacementGeometry::Relative(RelativeGeo::new(0, 0, 500, 500)),
            state: LayoutWindowState::Normal,
            sticky: false,
            always_on_top: false,
        };
        let plan = RestorePlan {
            layout_id: 1,
            layout_name: "x".into(),
            steps: vec![step(999, 0), step(0, 999)],
            warnings: Vec::new(),
        };
        let (moved, _, skips) = apply_plan_to_wm(&plan, &mut wm);
        assert_eq!((moved, skips), (0, 2));
        assert_eq!(wm.window(a).unwrap().workspace, ws0);
    }
}

#[cfg(test)]
mod proof32_tests {
    use super::*;

    #[test]
    fn proof32_layout_huge_monitor_index_and_end_junk_refused() {
        let text = format!(
            "{EXPORT_HEADER}\nlayout\tWork\t\t-\t100\t100\t-\t0\nplace\teditor\t-\t0\tindex:{}\trel:0,0,500,500\tnormal\t0\t0\t0\t1\t0\nend\n",
            usize::MAX
        );
        assert!(
            parse_layouts_text(&text).is_err(),
            "usize::MAX monitor index accepted (label would overflow)"
        );
        let text = format!("{EXPORT_HEADER}\nlayout\tWork\t\t-\t100\t100\t-\t0\nend\tjunk\n");
        assert!(
            parse_layouts_text(&text).is_err(),
            "'end' with extra fields accepted"
        );
    }

    #[test]
    fn proof32_layout_dash_title_contains_round_trips() {
        let mut store = LayoutStore::new();
        let mut p = Placement::new("editor", 0, PlacementGeometry::Snap(SnapZone::LeftHalf));
        p.title_contains = Some("-".to_string());
        store.create("Work", "", vec![p], 100).unwrap();
        let back = parse_layouts_text(&store.export_text()).unwrap();
        assert_eq!(
            back[0].placements[0].title_contains.as_deref(),
            Some("-"),
            "literal '-' title filter lost to the none sentinel"
        );
    }
}

#[cfg(test)]
mod chief0311_tests {
    use super::*;

    fn window(id: u64, app: &str, title: &str) -> CurrentWindow {
        CurrentWindow {
            id,
            app_id: app.into(),
            title: title.into(),
            workspace: 0,
            monitor_index: 0,
            rect: Geo::new(0, 0, 800, 600),
            state: LayoutWindowState::Normal,
            sticky: false,
            always_on_top: false,
        }
    }

    #[test]
    fn chief0311_plan_restore_indexed_matching_order() {
        let geo = PlacementGeometry::Relative(RelativeGeo::new(0, 0, 500, 500));
        let mut titled = Placement::new("CODE", 0, geo);
        titled.title_contains = Some("MAIN".into());
        titled.monitor = MonitorRef::Named("DP-1".into());
        let mut missing_mon = Placement::new("term", 0, geo);
        missing_mon.monitor = MonitorRef::Named("GONE".into());
        let layout = WorkspaceLayout {
            id: 1,
            name: "L".into(),
            description: String::new(),
            placements: vec![
                titled,
                Placement::new("code", 0, geo),
                missing_mon,
                Placement::new("Browser", 0, geo),
            ],
            hotkey: None,
            created_unix: 0,
            modified_unix: 0,
            last_restored_unix: None,
            restore_count: 0,
        };
        // Duplicate monitor names: first wins; primary is the
        // second entry, so fallback must land on index 1.
        let monitors = vec![
            MonitorProfile::new("DP-1", Geo::new(0, 0, 1000, 800), false),
            MonitorProfile::new("DP-1", Geo::new(1000, 0, 1000, 800), true),
        ];
        let current = vec![
            window(10, "code", "other file"),
            window(11, "Code", "Main editor"),
            window(12, "term", "shell"),
        ];
        let installed: BTreeSet<String> = ["browser".to_string()].into_iter().collect();
        let plan = plan_restore(
            &layout,
            &current,
            &monitors,
            &installed,
            RestoreOptions::default(),
        );
        let moves: Vec<(u64, usize)> = plan
            .steps
            .iter()
            .filter_map(|s| match s {
                RestoreStep::MoveWindow {
                    window_id,
                    monitor_index,
                    ..
                } => Some((*window_id, *monitor_index)),
                _ => None,
            })
            .collect();
        // Title needle picks window 11 first; plain code then
        // takes the remaining first window 10; term falls
        // back to primary monitor index 1.
        assert_eq!(moves, vec![(11, 0), (10, 1), (12, 1)], "{plan:?}");
        assert_eq!(plan.launches(), 1, "installed case-fold launch: {plan:?}");
        assert!(
            plan.warnings.iter().any(|w| w.contains("GONE")),
            "{:?}",
            plan.warnings
        );
    }
}

#[cfg(test)]
mod chief1111_tests {
    use super::*;

    #[test]
    fn chief1111_diff_duplicate_placements_occurrence_order() {
        let geo = PlacementGeometry::Snap(SnapZone::LeftHalf);
        let a: Vec<Placement> = (0..2000)
            .map(|i| Placement::new(&format!("app{}", i % 20), i % 3, geo))
            .collect();
        // Identical sets diff clean; dropping the last copy
        // of one app removes exactly that occurrence.
        let diff = diff_placements(&a, &a);
        assert_eq!(diff.unchanged, 2000);
        assert!(diff.added.is_empty() && diff.removed.is_empty());
        let b = &a[..1999];
        let diff = diff_placements(&a, b);
        assert_eq!(diff.removed.len(), 1);
        assert_eq!(diff.added.len(), 0);
        let diff = diff_placements(b, &a);
        assert_eq!(diff.added.len(), 1);
        assert_eq!(diff.removed.len(), 0);
    }
}

#[cfg(test)]
mod hostile_echo_pin_tests {
    #[test]
    fn hotkey_parse_refusal_bounds_hostile_input() {
        let hostile = "x".repeat(100_000);
        let err = super::Hotkey::parse(&hostile).unwrap_err();
        assert!(err.len() < 600, "row grew to {}", err.len());
        assert!(err.contains('…'));
        let benign = super::Hotkey::parse("bogus").unwrap_err();
        assert!(benign.contains("\"bogus\""), "{benign}");
        // A million separators refuse from length alone, with
        // the same bounded row, instead of collecting a
        // million parts first.
        let many = "+".repeat(1_000_000);
        let err = super::Hotkey::parse(&many).unwrap_err();
        assert!(err.len() < 600, "row grew to {}", err.len());
        assert!(err.contains('…'));
        // Benign hotkeys, including padded spellings inside
        // the length bound, still parse.
        assert!(super::Hotkey::parse("Ctrl+Alt+1").is_ok());
        assert!(super::Hotkey::parse("  Control + Shift + F5  ").is_ok());
        assert!(super::Hotkey::parse("Super+Shift+Escape").is_ok());
    }
}

#[cfg(test)]
mod path_echo_pin_tests {
    use super::*;
    use std::path::{Path, PathBuf};

    fn hostile_path() -> PathBuf {
        PathBuf::from(format!("/tmp/\n\u{1b}{}", "x".repeat(100_000)))
    }

    fn assert_bounded_row(row: &str) {
        assert!(row.len() < 600, "row grew to {} bytes", row.len());
        assert!(row.contains('…'), "missing truncation marker: {row}");
        assert!(!row.contains('\u{1b}'), "raw ESC in row: {row:?}");
        assert!(!row.contains('\n'), "raw LF in row: {row:?}");
    }

    #[test]
    fn load_row_bounds_hostile_path() {
        let row = LayoutStore::load_from_path(&hostile_path()).unwrap_err();
        assert_bounded_row(&row);
        let row = LayoutStore::load_from_path(Path::new("/tmp")).unwrap_err();
        assert!(row.contains("\"/tmp\""), "{row}");
    }
}

// ---------------------------------------------------------------- layout digest + restore readiness
//
// Additive, non-visual planners beside the diff/restore
// planner above: a counts-first digest of one layout, and a
// pre-flight readiness verdict (would a restore have anything
// to do, and what would fall back or be skipped) that a host
// can show before committing to `plan_restore`. Pure reads;
// names/app ids pass through the shared display sanitiser and
// are capped, reasons are fixed strings (untrusted text is
// never echoed), and every input scan is bounded so a forged
// layout/catalogue cannot make planning quadratic.

/// Most placements one digest/readiness scan reads. Past this
/// the result says `truncated` instead of pretending to be
/// whole (a valid layout holds at most
/// [`MAX_PLACEMENTS_PER_LAYOUT`]).
pub const MAX_LAYOUT_PLAN_SCAN: usize = 512;
/// Most live windows / installed apps one readiness scan reads.
pub const MAX_LAYOUT_LIVE_SCAN: usize = 4_096;
/// Most monitors one readiness scan reads.
pub const MAX_LAYOUT_MONITOR_SCAN: usize = 64;
/// Most app labels a layout digest carries.
pub const MAX_LAYOUT_DIGEST_APPS: usize = 24;
const MAX_LAYOUT_LABEL_CHARS: usize = 64;

fn layout_label(raw: &str) -> Option<String> {
    let label = crabby_wm::sanitize_display_text(raw, MAX_LAYOUT_LABEL_CHARS);
    (!label.is_empty()).then_some(label)
}

/// Canonical app key for readiness matching: trimmed,
/// lowercased, 1..=128 chars, no control characters. The
/// length probe is bounded, so a huge forged id is refused
/// without walking it.
fn layout_app_key(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.chars().take(129).count() > 128
        || trimmed.chars().take(128).any(char::is_control)
    {
        return None;
    }
    Some(trimmed.to_lowercase())
}

/// A placement is only handed to `validate` when its strings
/// are short enough that validation itself stays bounded.
fn placement_strings_bounded(p: &Placement) -> bool {
    p.app_id.len() <= 512
        && p.title_contains.as_ref().is_none_or(|t| t.len() <= 1_024)
        && match &p.monitor {
            MonitorRef::Named(name) => name.len() <= 512,
            _ => true,
        }
}

fn placement_is_valid(p: &Placement) -> bool {
    placement_strings_bounded(p) && p.validate().is_ok()
}

/// Counts-first digest of one layout for list/overview
/// surfaces. `placement_count` is the stored total;
/// `scanned` is how many were actually judged.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LayoutDigest {
    /// Sanitised, capped layout name, or a fixed placeholder.
    pub name: String,
    pub placement_count: usize,
    pub scanned: usize,
    pub invalid_placements: usize,
    pub distinct_apps: usize,
    /// Distinct valid app labels, sorted and capped.
    pub apps: Vec<String>,
    /// (lowest, highest) workspace among valid placements.
    pub workspace_span: Option<(usize, usize)>,
    pub snap_placements: usize,
    pub relative_placements: usize,
    pub sticky_placements: usize,
    pub always_on_top_placements: usize,
    pub launch_if_missing_placements: usize,
    pub focus_flagged: usize,
    pub truncated: bool,
}

impl LayoutDigest {
    pub fn summary(&self) -> String {
        format!(
            "layout: {} placement(s), {} distinct app(s), {} snap/{} relative, {} invalid{}",
            self.placement_count,
            self.distinct_apps,
            self.snap_placements,
            self.relative_placements,
            self.invalid_placements,
            if self.truncated { " (truncated)" } else { "" }
        )
    }
}

pub fn layout_digest(layout: &WorkspaceLayout) -> LayoutDigest {
    let mut digest = LayoutDigest {
        name: layout_label(&layout.name).unwrap_or_else(|| "unnamed layout".into()),
        placement_count: layout.placements.len(),
        scanned: 0,
        invalid_placements: 0,
        distinct_apps: 0,
        apps: Vec::new(),
        workspace_span: None,
        snap_placements: 0,
        relative_placements: 0,
        sticky_placements: 0,
        always_on_top_placements: 0,
        launch_if_missing_placements: 0,
        focus_flagged: 0,
        truncated: layout.placements.len() > MAX_LAYOUT_PLAN_SCAN,
    };
    let mut app_keys: BTreeSet<String> = BTreeSet::new();
    for p in layout.placements.iter().take(MAX_LAYOUT_PLAN_SCAN) {
        digest.scanned += 1;
        if !placement_is_valid(p) {
            digest.invalid_placements = digest.invalid_placements.saturating_add(1);
            continue;
        }
        if let Some(key) = layout_app_key(&p.app_id) {
            if app_keys.insert(key) {
                if let Some(label) = layout_label(&p.app_id) {
                    if digest.apps.len() < MAX_LAYOUT_DIGEST_APPS {
                        digest.apps.push(label);
                    } else {
                        digest.truncated = true;
                    }
                }
            }
        }
        digest.workspace_span = Some(match digest.workspace_span {
            None => (p.workspace, p.workspace),
            Some((lo, hi)) => (lo.min(p.workspace), hi.max(p.workspace)),
        });
        match p.geometry {
            PlacementGeometry::Snap(_) => {
                digest.snap_placements = digest.snap_placements.saturating_add(1)
            }
            PlacementGeometry::Relative(_) => {
                digest.relative_placements = digest.relative_placements.saturating_add(1)
            }
        }
        if p.sticky {
            digest.sticky_placements = digest.sticky_placements.saturating_add(1);
        }
        if p.always_on_top {
            digest.always_on_top_placements = digest.always_on_top_placements.saturating_add(1);
        }
        if p.launch_if_missing {
            digest.launch_if_missing_placements =
                digest.launch_if_missing_placements.saturating_add(1);
        }
        if p.focus_after_restore {
            digest.focus_flagged = digest.focus_flagged.saturating_add(1);
        }
    }
    digest.distinct_apps = app_keys.len();
    digest.apps.sort();
    digest
}

/// Pre-flight verdict for restoring a layout.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LayoutReadiness {
    /// Every valid placement matches a live window or an
    /// installed app, with no fallbacks.
    Ready,
    /// Restorable, but something falls back, clamps, or skips.
    ReadyWithWarnings,
    /// Nothing restorable, or nowhere to restore onto.
    /// Fails closed: the host should not start a restore.
    Blocked,
}

impl LayoutReadiness {
    pub fn as_str(self) -> &'static str {
        match self {
            LayoutReadiness::Ready => "ready",
            LayoutReadiness::ReadyWithWarnings => "ready-with-warnings",
            LayoutReadiness::Blocked => "blocked",
        }
    }
}

/// App-level restore readiness. Matching is deliberately
/// coarser than [`plan_restore`] (which also honours
/// `title_contains` and occurrence order): this answers
/// "is a restore worth starting, and what will not land
/// cleanly", with fixed-string reasons only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LayoutRestoreReadiness {
    pub status: LayoutReadiness,
    pub placements: usize,
    pub matched_live: usize,
    /// No live window, but the app is installed (launchable).
    pub missing_installed: usize,
    /// No live window and not installed (would skip).
    pub missing_uninstalled: usize,
    pub invalid_placements: usize,
    /// Placements whose monitor would fall back to primary.
    pub monitor_fallbacks: usize,
    /// Placements past the last workspace (would clamp).
    pub workspace_clamps: usize,
    /// Placements `plan_restore` must title-match exactly.
    pub title_filtered_placements: usize,
    pub duplicate_live_reports: usize,
    pub truncated: bool,
    /// Fixed reason strings, never untrusted text.
    pub reasons: Vec<&'static str>,
}

impl LayoutRestoreReadiness {
    pub fn summary(&self) -> String {
        format!(
            "restore {}: {} matched, {} launchable, {} missing, {} invalid{}",
            self.status.as_str(),
            self.matched_live,
            self.missing_installed,
            self.missing_uninstalled,
            self.invalid_placements,
            if self.truncated { " (truncated)" } else { "" }
        )
    }
}

pub fn plan_layout_readiness(
    layout: &WorkspaceLayout,
    current: &[CurrentWindow],
    monitors: &[MonitorProfile],
    installed_apps: &BTreeSet<String>,
    workspace_count: usize,
) -> LayoutRestoreReadiness {
    let truncated = layout.placements.len() > MAX_LAYOUT_PLAN_SCAN
        || current.len() > MAX_LAYOUT_LIVE_SCAN
        || monitors.len() > MAX_LAYOUT_MONITOR_SCAN
        || installed_apps.len() > MAX_LAYOUT_LIVE_SCAN;
    // Live app multiset; duplicate window ids count once.
    let mut live: std::collections::HashMap<String, usize> = Default::default();
    let mut seen_windows: BTreeSet<u64> = BTreeSet::new();
    let mut duplicate_live_reports = 0usize;
    for w in current.iter().take(MAX_LAYOUT_LIVE_SCAN) {
        if !seen_windows.insert(w.id) {
            duplicate_live_reports = duplicate_live_reports.saturating_add(1);
            continue;
        }
        if let Some(key) = layout_app_key(&w.app_id) {
            *live.entry(key).or_insert(0) += 1;
        }
    }
    let installed: BTreeSet<String> = installed_apps
        .iter()
        .take(MAX_LAYOUT_LIVE_SCAN)
        .filter_map(|app| layout_app_key(app))
        .collect();
    let monitor_names: BTreeSet<&str> = monitors
        .iter()
        .take(MAX_LAYOUT_MONITOR_SCAN)
        .map(|m| m.name.trim())
        .collect();
    let monitor_count = monitors.len().min(MAX_LAYOUT_MONITOR_SCAN);

    let mut out = LayoutRestoreReadiness {
        status: LayoutReadiness::Blocked,
        placements: 0,
        matched_live: 0,
        missing_installed: 0,
        missing_uninstalled: 0,
        invalid_placements: 0,
        monitor_fallbacks: 0,
        workspace_clamps: 0,
        title_filtered_placements: 0,
        duplicate_live_reports,
        truncated: false,
        reasons: Vec::new(),
    };
    for p in layout.placements.iter().take(MAX_LAYOUT_PLAN_SCAN) {
        out.placements += 1;
        if !placement_is_valid(p) {
            out.invalid_placements = out.invalid_placements.saturating_add(1);
            continue;
        }
        if p.title_contains.is_some() {
            out.title_filtered_placements = out.title_filtered_placements.saturating_add(1);
        }
        let monitor_falls_back = match &p.monitor {
            MonitorRef::Primary => monitor_count == 0,
            MonitorRef::Index(i) => *i >= monitor_count,
            MonitorRef::Named(name) => !monitor_names.contains(name.trim()),
        };
        if monitor_falls_back {
            out.monitor_fallbacks = out.monitor_fallbacks.saturating_add(1);
        }
        if p.workspace >= workspace_count {
            out.workspace_clamps = out.workspace_clamps.saturating_add(1);
        }
        match layout_app_key(&p.app_id) {
            Some(key) => {
                if let Some(count) = live.get_mut(&key) {
                    if *count > 0 {
                        *count -= 1;
                        out.matched_live = out.matched_live.saturating_add(1);
                        continue;
                    }
                }
                if installed.contains(&key) {
                    out.missing_installed = out.missing_installed.saturating_add(1);
                } else {
                    out.missing_uninstalled = out.missing_uninstalled.saturating_add(1);
                }
            }
            None => {
                out.invalid_placements = out.invalid_placements.saturating_add(1);
            }
        }
    }
    out.truncated = truncated;
    let restorable = out.matched_live.saturating_add(out.missing_installed);
    if workspace_count == 0 {
        out.reasons.push("no workspaces to restore onto");
    }
    if monitor_count == 0 {
        out.reasons.push("no monitors connected");
    }
    if restorable == 0 {
        out.reasons
            .push("no placement matches a live or installed app");
    }
    if out.invalid_placements > 0 {
        out.reasons.push("invalid placements would be skipped");
    }
    if out.missing_uninstalled > 0 {
        out.reasons.push("missing apps are not installed");
    }
    if out.monitor_fallbacks > 0 {
        out.reasons.push("some monitors would fall back to primary");
    }
    if out.workspace_clamps > 0 {
        out.reasons.push("some workspaces would clamp to the last");
    }
    if out.title_filtered_placements > 0 {
        out.reasons
            .push("title-filtered placements need exact matching");
    }
    if out.duplicate_live_reports > 0 {
        out.reasons.push("duplicate live window reports ignored");
    }
    if truncated {
        out.reasons.push("inputs exceeded scan caps");
    }
    out.status = if workspace_count == 0 || monitor_count == 0 || restorable == 0 {
        LayoutReadiness::Blocked
    } else if out.reasons.is_empty() {
        LayoutReadiness::Ready
    } else {
        LayoutReadiness::ReadyWithWarnings
    };
    out
}

#[cfg(test)]
mod layout_digest_readiness_tests {
    use super::*;

    fn rel() -> PlacementGeometry {
        PlacementGeometry::Relative(RelativeGeo::new(0, 0, 500, 1000))
    }
    fn layout(placements: Vec<Placement>) -> WorkspaceLayout {
        WorkspaceLayout {
            id: 7,
            name: "Work".into(),
            description: String::new(),
            placements,
            hotkey: None,
            created_unix: 0,
            modified_unix: 0,
            last_restored_unix: None,
            restore_count: 0,
        }
    }
    fn live(id: u64, app: &str) -> CurrentWindow {
        CurrentWindow {
            id,
            app_id: app.into(),
            title: format!("{app} window"),
            workspace: 0,
            monitor_index: 0,
            rect: Geo::new(0, 0, 800, 600),
            state: LayoutWindowState::Normal,
            sticky: false,
            always_on_top: false,
        }
    }
    fn monitors() -> Vec<MonitorProfile> {
        vec![MonitorProfile::new(
            "DP-1",
            Geo::new(0, 0, 1920, 1040),
            true,
        )]
    }

    #[test]
    fn layout_digest_counts_span_and_hostile_name() {
        let mut code = Placement::new("code", 0, PlacementGeometry::Snap(SnapZone::LeftHalf));
        code.focus_after_restore = true;
        let mut term = Placement::new("terminal", 2, rel());
        term.sticky = true;
        term.always_on_top = true;
        let mut forged = Placement::new("code", 99, rel()); // workspace out of range
        forged.launch_if_missing = false;
        let mut l = layout(vec![code, term, forged]);
        l.name = format!("evil\n\u{202e}spoof{}", "x".repeat(500));
        let digest = layout_digest(&l);
        assert!(
            !digest.name.contains('\n') && !digest.name.contains('\u{202e}'),
            "raw hostile name echoed: {:?}",
            digest.name
        );
        assert!(digest.name.chars().count() <= MAX_LAYOUT_LABEL_CHARS + 1);
        assert_eq!(
            (
                digest.placement_count,
                digest.scanned,
                digest.invalid_placements
            ),
            (3, 3, 1)
        );
        assert_eq!(digest.distinct_apps, 2);
        assert_eq!(digest.apps, ["code", "terminal"]);
        assert_eq!(digest.workspace_span, Some((0, 2)));
        assert_eq!(
            (
                digest.snap_placements,
                digest.relative_placements,
                digest.sticky_placements,
                digest.always_on_top_placements,
                digest.focus_flagged
            ),
            (1, 1, 1, 1, 1)
        );
        assert!(!digest.truncated);
        assert!(digest.summary().contains("3 placement(s)"));
    }

    #[test]
    fn layout_readiness_ready_warnings_and_blocked() {
        let installed: BTreeSet<String> = ["terminal".to_string()].into_iter().collect();
        // Ready: one live match, one launchable, no fallbacks.
        let l = layout(vec![
            Placement::new("code", 0, rel()),
            Placement::new("terminal", 1, rel()),
        ]);
        let ready = plan_layout_readiness(&l, &[live(1, "code")], &monitors(), &installed, 4);
        assert_eq!(ready.status, LayoutReadiness::Ready);
        assert_eq!((ready.matched_live, ready.missing_installed), (1, 1));
        assert!(ready.reasons.is_empty());

        // Warnings: uninstalled app, missing monitor, clamped
        // workspace, title filter, duplicate live report.
        let mut browser = Placement::new("browser", 9, rel());
        browser.monitor = MonitorRef::Named("HDMI-9".into());
        browser.title_contains = Some("Docs".into());
        let l = layout(vec![Placement::new("code", 0, rel()), browser]);
        let warn = plan_layout_readiness(
            &l,
            &[live(1, "code"), live(1, "code")],
            &monitors(),
            &installed,
            4,
        );
        assert_eq!(warn.status, LayoutReadiness::ReadyWithWarnings);
        assert_eq!(
            (
                warn.missing_uninstalled,
                warn.monitor_fallbacks,
                warn.workspace_clamps,
                warn.title_filtered_placements,
                warn.duplicate_live_reports
            ),
            (1, 1, 1, 1, 1)
        );
        assert!(
            !format!("{warn:?}").contains("HDMI-9"),
            "monitor name echoed"
        );

        // Blocked: nothing restorable, and nowhere to restore.
        let l = layout(vec![Placement::new("browser", 0, rel())]);
        let blocked = plan_layout_readiness(&l, &[], &monitors(), &installed, 4);
        assert_eq!(blocked.status, LayoutReadiness::Blocked);
        let blocked = plan_layout_readiness(&l, &[live(1, "browser")], &[], &installed, 0);
        assert_eq!(blocked.status, LayoutReadiness::Blocked);
        assert!(blocked.reasons.contains(&"no workspaces to restore onto"));
    }

    #[test]
    fn layout_digest_and_readiness_bound_flooded_inputs() {
        let placements: Vec<Placement> = (0..600)
            .map(|i| Placement::new(&format!("app{i}"), 0, rel()))
            .collect();
        let l = layout(placements);
        let digest = layout_digest(&l);
        assert_eq!(digest.scanned, MAX_LAYOUT_PLAN_SCAN);
        assert_eq!(digest.apps.len(), MAX_LAYOUT_DIGEST_APPS);
        assert!(digest.truncated);

        let current: Vec<CurrentWindow> = (0..5_000).map(|i| live(i, "code")).collect();
        let installed: BTreeSet<String> = (0..5_000).map(|i| format!("app{i}")).collect();
        let readiness = plan_layout_readiness(&l, &current, &monitors(), &installed, 4);
        assert_eq!(readiness.placements, MAX_LAYOUT_PLAN_SCAN);
        assert!(readiness.truncated);
        assert_eq!(
            readiness.matched_live + readiness.missing_installed + readiness.missing_uninstalled,
            MAX_LAYOUT_PLAN_SCAN
        );
    }
}

// ---------------------------------------------------------------- layout search / catalog planners
//
// Additive, non-visual planners over a layout catalogue:
// ranked layout search and a whole-catalogue digest. Pure reads;
// results carry ids and counts only, never layout names,
// descriptions, or app text. Every scan is bounded, forged
// oversize strings are judged without walking them whole.

/// Most layouts one catalogue scan reads (a valid store
/// holds at most [`MAX_LAYOUTS`]).
pub const MAX_LAYOUT_CATALOG_SCAN: usize = 256;
/// Most hits one layout search returns.
pub const MAX_LAYOUT_SEARCH_RESULTS: usize = 64;
const MAX_LAYOUT_QUERY_CHARS: usize = 64;
const MAX_LAYOUT_TEXT_PROBE_CHARS: usize = 256;
const MAX_CATALOG_DISTINCT_APPS: usize = 512;

fn layout_query_key(query: &str) -> Option<String> {
    let trimmed = query.trim();
    if trimmed.is_empty()
        || trimmed.chars().take(MAX_LAYOUT_QUERY_CHARS + 1).count() > MAX_LAYOUT_QUERY_CHARS
        || trimmed.chars().any(char::is_control)
    {
        return None;
    }
    Some(trimmed.to_ascii_lowercase())
}

fn layout_text_key(text: &str) -> (String, bool) {
    let capped: String = text.chars().take(MAX_LAYOUT_TEXT_PROBE_CHARS).collect();
    let truncated =
        text.chars().take(MAX_LAYOUT_TEXT_PROBE_CHARS + 1).count() > MAX_LAYOUT_TEXT_PROBE_CHARS;
    (capped.to_ascii_lowercase(), truncated)
}

/// A layout is only handed to `validate` when its strings
/// are short enough that validation itself stays bounded.
fn layout_strings_bounded(layout: &WorkspaceLayout) -> bool {
    layout.name.len() <= 512
        && layout.description.len() <= 2_048
        && layout.placements.len() <= MAX_PLACEMENTS_PER_LAYOUT
        && layout.placements.iter().all(placement_strings_bounded)
}

fn layout_is_valid(layout: &WorkspaceLayout) -> bool {
    layout_strings_bounded(layout) && layout.validate().is_ok()
}

/// How one layout search hit matched.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LayoutMatchKind {
    ExactName,
    NamePrefix,
    NameContains,
    AppContains,
    DescriptionContains,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LayoutSearchHit {
    pub id: u64,
    pub match_kind: LayoutMatchKind,
    pub score: u8,
    pub placement_count: usize,
    pub restore_count: u64,
}

/// Ranked layout search result: ids only, the query and the
/// matched text are never echoed back.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LayoutSearch {
    pub hits: Vec<LayoutSearchHit>,
    pub total: usize,
    pub scanned: usize,
    pub duplicate_reports: usize,
    pub truncated: bool,
    /// Empty/overlong/control query, or a zero limit.
    pub refused: bool,
}

pub fn search_layouts(layouts: &[WorkspaceLayout], query: &str, limit: usize) -> LayoutSearch {
    let mut out = LayoutSearch {
        hits: Vec::new(),
        total: layouts.len(),
        scanned: 0,
        duplicate_reports: 0,
        truncated: layouts.len() > MAX_LAYOUT_CATALOG_SCAN,
        refused: false,
    };
    let Some(needle) = layout_query_key(query) else {
        out.refused = true;
        return out;
    };
    if limit == 0 {
        out.refused = true;
        return out;
    }
    let mut seen_ids: BTreeSet<u64> = BTreeSet::new();
    for layout in layouts.iter().take(MAX_LAYOUT_CATALOG_SCAN) {
        out.scanned += 1;
        if !seen_ids.insert(layout.id) {
            out.duplicate_reports = out.duplicate_reports.saturating_add(1);
            continue;
        }
        let (name_key, name_truncated) = layout_text_key(&layout.name);
        let (desc_key, desc_truncated) = layout_text_key(&layout.description);
        out.truncated |= name_truncated || desc_truncated;
        let matched = if name_key.trim() == needle {
            Some((LayoutMatchKind::ExactName, 100))
        } else if name_key.starts_with(&needle) {
            Some((LayoutMatchKind::NamePrefix, 85))
        } else if name_key.contains(&needle) {
            Some((LayoutMatchKind::NameContains, 70))
        } else if layout
            .placements
            .iter()
            .take(MAX_PLACEMENTS_PER_LAYOUT)
            .any(|p| {
                placement_strings_bounded(p)
                    && layout_app_key(&p.app_id).is_some_and(|key| key.contains(&needle))
            })
        {
            Some((LayoutMatchKind::AppContains, 60))
        } else if desc_key.contains(&needle) {
            Some((LayoutMatchKind::DescriptionContains, 40))
        } else {
            None
        };
        if let Some((match_kind, score)) = matched {
            out.hits.push(LayoutSearchHit {
                id: layout.id,
                match_kind,
                score,
                placement_count: layout.placements.len(),
                restore_count: layout.restore_count,
            });
        }
    }
    // Rank, then most-restored, then id for determinism.
    out.hits.sort_by_key(|hit| {
        (
            std::cmp::Reverse(hit.score),
            std::cmp::Reverse(hit.restore_count),
            hit.id,
        )
    });
    out.hits.truncate(limit.min(MAX_LAYOUT_SEARCH_RESULTS));
    out
}

/// Whole-catalogue digest for overview/status surfaces.
/// Counts only; no layout name or app text is carried.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LayoutCatalogDigest {
    pub total: usize,
    pub scanned: usize,
    pub empty_layouts: usize,
    pub hotkey_bound: usize,
    pub never_restored: usize,
    pub invalid_layouts: usize,
    pub duplicate_names: usize,
    pub duplicate_ids: usize,
    pub total_placements: u64,
    /// Distinct valid app keys, capped (see `truncated`).
    pub distinct_apps: usize,
    /// Layouts not modified within the stale window.
    pub stale_layouts: usize,
    /// Most-restored layout id (ties: lowest id).
    pub most_restored: Option<u64>,
    pub most_restored_count: u64,
    pub truncated: bool,
}

impl LayoutCatalogDigest {
    pub fn summary(&self) -> String {
        format!(
            "layout catalogue: {} layout(s), {} placement(s), {} distinct app(s), {} never restored, {} invalid{}",
            self.scanned,
            self.total_placements,
            self.distinct_apps,
            self.never_restored,
            self.invalid_layouts,
            if self.truncated { " (truncated)" } else { "" }
        )
    }
}

pub fn layout_catalog_digest(
    layouts: &[WorkspaceLayout],
    now_unix: i64,
    stale_after_secs: i64,
) -> LayoutCatalogDigest {
    let mut digest = LayoutCatalogDigest {
        total: layouts.len(),
        scanned: 0,
        empty_layouts: 0,
        hotkey_bound: 0,
        never_restored: 0,
        invalid_layouts: 0,
        duplicate_names: 0,
        duplicate_ids: 0,
        total_placements: 0,
        distinct_apps: 0,
        stale_layouts: 0,
        most_restored: None,
        most_restored_count: 0,
        truncated: layouts.len() > MAX_LAYOUT_CATALOG_SCAN,
    };
    let mut seen_ids: BTreeSet<u64> = BTreeSet::new();
    let mut seen_names: BTreeSet<String> = BTreeSet::new();
    let mut app_keys: BTreeSet<String> = BTreeSet::new();
    for layout in layouts.iter().take(MAX_LAYOUT_CATALOG_SCAN) {
        digest.scanned += 1;
        if !seen_ids.insert(layout.id) {
            digest.duplicate_ids = digest.duplicate_ids.saturating_add(1);
            continue;
        }
        let (name_key, name_truncated) = layout_text_key(layout.name.trim());
        digest.truncated |= name_truncated;
        if !name_key.is_empty() && !seen_names.insert(name_key) {
            digest.duplicate_names = digest.duplicate_names.saturating_add(1);
        }
        if layout.placements.is_empty() {
            digest.empty_layouts = digest.empty_layouts.saturating_add(1);
        }
        if layout.hotkey.is_some() {
            digest.hotkey_bound = digest.hotkey_bound.saturating_add(1);
        }
        if layout.last_restored_unix.is_none() && layout.restore_count == 0 {
            digest.never_restored = digest.never_restored.saturating_add(1);
        }
        if stale_after_secs >= 0
            && layout.modified_unix > 0
            && layout.modified_unix <= now_unix
            && now_unix.saturating_sub(layout.modified_unix) > stale_after_secs
        {
            digest.stale_layouts = digest.stale_layouts.saturating_add(1);
        }
        let better = layout.restore_count > digest.most_restored_count
            || (layout.restore_count == digest.most_restored_count
                && layout.restore_count > 0
                && digest.most_restored.is_some_and(|id| layout.id < id));
        if better {
            digest.most_restored = Some(layout.id);
            digest.most_restored_count = layout.restore_count;
        }
        if !layout_is_valid(layout) {
            digest.invalid_layouts = digest.invalid_layouts.saturating_add(1);
            continue;
        }
        digest.total_placements = digest
            .total_placements
            .saturating_add(layout.placements.len() as u64);
        for p in &layout.placements {
            if let Some(key) = layout_app_key(&p.app_id) {
                if app_keys.len() < MAX_CATALOG_DISTINCT_APPS {
                    app_keys.insert(key);
                } else if !app_keys.contains(&key) {
                    digest.truncated = true;
                }
            }
        }
    }
    digest.distinct_apps = app_keys.len();
    digest
}

#[cfg(test)]
mod layout_search_catalog_tests {
    use super::*;

    fn rel() -> PlacementGeometry {
        PlacementGeometry::Relative(RelativeGeo::new(0, 0, 500, 1000))
    }
    fn layout(id: u64, name: &str, apps: &[&str]) -> WorkspaceLayout {
        WorkspaceLayout {
            id,
            name: name.into(),
            description: String::new(),
            placements: apps
                .iter()
                .map(|app| Placement::new(app, 0, rel()))
                .collect(),
            hotkey: None,
            created_unix: 0,
            modified_unix: 0,
            last_restored_unix: None,
            restore_count: 0,
        }
    }

    #[test]
    fn layout_search_ranks_by_name_app_description() {
        let mut work = layout(1, "Work", &["code", "terminal"]);
        work.restore_count = 5;
        let mut workshop = layout(2, "Workshop", &["browser"]);
        workshop.description = "weekend workbench".into();
        let mut dup = layout(1, "Work copy", &["code"]);
        dup.restore_count = 99;
        let layouts = vec![work, workshop, dup];
        let search = search_layouts(&layouts, "WORK", 64);
        assert!(!search.refused);
        assert_eq!(search.duplicate_reports, 1);
        let ids: Vec<u64> = search.hits.iter().map(|h| h.id).collect();
        assert_eq!(ids, [1, 2]);
        assert_eq!(search.hits[0].match_kind, LayoutMatchKind::ExactName);
        assert_eq!(search.hits[1].match_kind, LayoutMatchKind::NamePrefix);
        // App and description matches rank below name matches.
        let search = search_layouts(&layouts, "terminal", 64);
        assert_eq!(search.hits[0].match_kind, LayoutMatchKind::AppContains);
        let search = search_layouts(&layouts, "workbench", 64);
        assert_eq!(
            search.hits[0].match_kind,
            LayoutMatchKind::DescriptionContains
        );
        assert!(!format!("{search:?}").contains("Workshop"));
        for bad in ["", "a\nb"] {
            assert!(search_layouts(&layouts, bad, 8).refused);
        }
        assert!(search_layouts(&layouts, &"x".repeat(65), 8).refused);
        assert!(search_layouts(&layouts, "work", 0).refused);
    }

    #[test]
    fn layout_catalog_digest_counts_and_protects_text() {
        let now = 1_000_000;
        let mut work = layout(2, "Work", &["code", "terminal"]);
        work.modified_unix = now - 900_000;
        work.restore_count = 7;
        work.last_restored_unix = Some(now - 10);
        let mut dupe_name = layout(1, "work", &["code"]);
        dupe_name.restore_count = 7; // tie: lowest id wins
        let empty = layout(3, "Empty", &[]);
        let mut invalid = layout(4, "Bad", &["code"]);
        invalid.placements[0].workspace = 99;
        let mut hostile = layout(5, "evil\n\u{202e}spoof", &["browser"]);
        hostile.description = "x".repeat(5_000);
        let layouts = vec![
            work,
            dupe_name,
            empty,
            invalid,
            hostile,
            layout(2, "Again", &[]),
        ];
        let digest = layout_catalog_digest(&layouts, now, 100_000);
        assert_eq!((digest.total, digest.scanned), (6, 6));
        assert_eq!(digest.duplicate_ids, 1);
        assert_eq!(digest.duplicate_names, 1);
        assert_eq!(digest.empty_layouts, 1);
        assert_eq!(digest.never_restored, 3);
        assert_eq!(digest.stale_layouts, 1);
        assert_eq!(digest.most_restored, Some(1));
        assert_eq!(digest.most_restored_count, 7);
        // Invalid layouts contribute no placements/apps.
        assert_eq!(digest.invalid_layouts, 2);
        assert_eq!(digest.total_placements, 3);
        assert_eq!(digest.distinct_apps, 2);
        assert!(!format!("{digest:?}").contains("spoof"));
        assert!(digest.summary().contains("6 layout(s)"));
    }

    #[test]
    fn layout_catalogue_planners_bound_floods() {
        let layouts: Vec<WorkspaceLayout> = (0..600)
            .map(|i| layout(i, &format!("Layout {i}"), &["code"]))
            .collect();
        let search = search_layouts(&layouts, "layout", 10_000);
        assert_eq!(search.scanned, MAX_LAYOUT_CATALOG_SCAN);
        assert_eq!(search.hits.len(), MAX_LAYOUT_SEARCH_RESULTS);
        assert!(search.truncated);
        let digest = layout_catalog_digest(&layouts, 1_000_000, 10);
        assert_eq!(digest.scanned, MAX_LAYOUT_CATALOG_SCAN);
        assert!(digest.truncated);
    }
}

// ---------------------------------------------------------------- layout overlap / merge planners
//
// Additive, non-visual planners over one or two layouts:
// how much a layout's windows overlap each other, and what
// merging one layout into another would accept. Pure reads;
// results carry indices and counts only, never layout names,
// app ids, or titles. Scans reuse the bounded placement
// prefix, so forged placement floods stay linear-ish (the
// pairwise overlap pass is capped by the scan cap).

/// Most placements one overlap/merge scan judges. A valid
/// layout holds at most [`MAX_PLACEMENTS_PER_LAYOUT`]; the
/// headroom lets a slightly over-cap stored layout still be
/// judged whole instead of truncated at the valid limit.
pub const MAX_LAYOUT_OVERLAP_SCAN: usize = 256;

/// Approximate monitor-relative rectangle for a snap zone,
/// for overlap/coverage estimation only. Restore geometry
/// still resolves through `snap_rect`; this mirror exists so
/// snap and relative placements can be compared in one
/// space. `Center` is approximated as the middle half.
fn snap_zone_relative(zone: SnapZone) -> RelativeGeo {
    let (x, y, w, h) = match zone {
        SnapZone::LeftHalf => (0, 0, 500, 1000),
        SnapZone::RightHalf => (500, 0, 500, 1000),
        SnapZone::TopHalf => (0, 0, 1000, 500),
        SnapZone::BottomHalf => (0, 500, 1000, 500),
        SnapZone::TopLeft => (0, 0, 500, 500),
        SnapZone::TopRight => (500, 0, 500, 500),
        SnapZone::BottomLeft => (0, 500, 500, 500),
        SnapZone::BottomRight => (500, 500, 500, 500),
        SnapZone::LeftThird => (0, 0, 333, 1000),
        SnapZone::CenterThird => (333, 0, 334, 1000),
        SnapZone::RightThird => (667, 0, 333, 1000),
        SnapZone::LeftTwoThirds => (0, 0, 667, 1000),
        SnapZone::RightTwoThirds => (333, 0, 667, 1000),
        SnapZone::Center => (250, 250, 500, 500),
        SnapZone::Maximize => (0, 0, 1000, 1000),
    };
    RelativeGeo::new(x, y, w, h)
}

fn placement_relative(geometry: PlacementGeometry) -> RelativeGeo {
    match geometry {
        PlacementGeometry::Relative(r) => RelativeGeo::new(
            r.x_milli.min(1000),
            r.y_milli.min(1000),
            r.w_milli.clamp(1, 1000),
            r.h_milli.clamp(1, 1000),
        ),
        PlacementGeometry::Snap(zone) => snap_zone_relative(zone),
    }
}

/// Monitor identity for comparison, without carrying the
/// name into any result. Named monitors compare by trimmed
/// lower-case name; the caller has already bounded the
/// string length before this is built.
fn monitor_compare_key(monitor: &MonitorRef) -> (u8, usize, String) {
    match monitor {
        MonitorRef::Primary => (0, 0, String::new()),
        MonitorRef::Index(i) => (1, *i, String::new()),
        MonitorRef::Named(name) => (2, 0, name.trim().to_lowercase()),
    }
}

/// How much one layout's windows overlap each other, for
/// layout-editor warnings ("these windows stack exactly")
/// and restore previews. Only placements on the same
/// workspace and monitor can overlap; identical geometry on
/// different workspaces is the normal case, not a warning.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LayoutOverlapDigest {
    pub placement_count: usize,
    pub scanned: usize,
    pub invalid_placements: usize,
    /// Pairs (same workspace and monitor) whose rectangles
    /// intersect with positive area.
    pub overlapping_pairs: usize,
    /// Pairs whose rectangles are exactly identical.
    pub identical_pairs: usize,
    /// Largest single overlap as permille of one monitor
    /// (1000 = a whole monitor covered twice).
    pub max_overlap_permille: u32,
    /// Sum of placement areas in monitor permille; past
    /// 1000 means stacking, by roughly that much.
    pub summed_coverage_permille: u64,
    pub distinct_workspaces: usize,
    /// (workspace, valid placements) with the most windows;
    /// ties go to the lowest workspace.
    pub busiest_workspace: Option<(usize, usize)>,
    /// Index of the placement that would take focus: the
    /// focus-flagged valid placement with the highest
    /// z-order, later index breaking ties, mirroring the
    /// restore rule that the last flagged placement wins.
    pub focus_winner_index: Option<usize>,
    pub focus_flagged: usize,
    /// (lowest, highest) z-order among valid placements.
    pub z_span: Option<(i32, i32)>,
    pub truncated: bool,
}

impl LayoutOverlapDigest {
    pub fn summary(&self) -> String {
        format!(
            "layout overlap: {} overlapping pair(s), {} identical, coverage {} permille{}",
            self.overlapping_pairs,
            self.identical_pairs,
            self.summed_coverage_permille,
            if self.truncated { " (truncated)" } else { "" }
        )
    }
}

pub fn layout_overlap_digest(layout: &WorkspaceLayout) -> LayoutOverlapDigest {
    let mut digest = LayoutOverlapDigest {
        placement_count: layout.placements.len(),
        scanned: 0,
        invalid_placements: 0,
        overlapping_pairs: 0,
        identical_pairs: 0,
        max_overlap_permille: 0,
        summed_coverage_permille: 0,
        distinct_workspaces: 0,
        busiest_workspace: None,
        focus_winner_index: None,
        focus_flagged: 0,
        z_span: None,
        truncated: layout.placements.len() > MAX_LAYOUT_OVERLAP_SCAN,
    };
    // Valid placements reduced to comparison tuples once, so
    // the pairwise pass never re-reads untrusted strings.
    struct Judged {
        workspace: usize,
        monitor: (u8, usize, String),
        geo: RelativeGeo,
    }
    let mut judged: Vec<Judged> = Vec::new();
    let mut per_workspace: Vec<(usize, usize)> = Vec::new();
    let mut focus_best: Option<(i32, usize)> = None;
    for (index, p) in layout
        .placements
        .iter()
        .take(MAX_LAYOUT_OVERLAP_SCAN)
        .enumerate()
    {
        digest.scanned += 1;
        if !placement_is_valid(p) {
            digest.invalid_placements = digest.invalid_placements.saturating_add(1);
            continue;
        }
        let geo = placement_relative(p.geometry);
        digest.summed_coverage_permille = digest
            .summed_coverage_permille
            .saturating_add((u64::from(geo.w_milli).saturating_mul(u64::from(geo.h_milli))) / 1000);
        match per_workspace.iter_mut().find(|(ws, _)| *ws == p.workspace) {
            Some((_, count)) => *count += 1,
            None => per_workspace.push((p.workspace, 1)),
        }
        if p.focus_after_restore {
            digest.focus_flagged = digest.focus_flagged.saturating_add(1);
            let candidate = (p.z_order, index);
            if focus_best.is_none_or(|best| candidate > best) {
                focus_best = Some(candidate);
            }
        }
        digest.z_span = Some(match digest.z_span {
            None => (p.z_order, p.z_order),
            Some((lo, hi)) => (lo.min(p.z_order), hi.max(p.z_order)),
        });
        judged.push(Judged {
            workspace: p.workspace,
            monitor: monitor_compare_key(&p.monitor),
            geo,
        });
    }
    digest.distinct_workspaces = per_workspace.len();
    digest.busiest_workspace = per_workspace
        .into_iter()
        .max_by_key(|(ws, count)| (*count, std::cmp::Reverse(*ws)));
    digest.focus_winner_index = focus_best.map(|(_, index)| index);
    for (i, a) in judged.iter().enumerate() {
        for b in &judged[i + 1..] {
            if a.workspace != b.workspace || a.monitor != b.monitor {
                continue;
            }
            if a.geo == b.geo {
                digest.identical_pairs = digest.identical_pairs.saturating_add(1);
            }
            let overlap_w = (a.geo.x_milli + a.geo.w_milli)
                .min(b.geo.x_milli + b.geo.w_milli)
                .saturating_sub(a.geo.x_milli.max(b.geo.x_milli));
            let overlap_h = (a.geo.y_milli + a.geo.h_milli)
                .min(b.geo.y_milli + b.geo.h_milli)
                .saturating_sub(a.geo.y_milli.max(b.geo.y_milli));
            if overlap_w > 0 && overlap_h > 0 {
                digest.overlapping_pairs = digest.overlapping_pairs.saturating_add(1);
                let permille =
                    (u64::from(overlap_w).saturating_mul(u64::from(overlap_h)) / 1000) as u32;
                digest.max_overlap_permille = digest.max_overlap_permille.max(permille);
            }
        }
    }
    digest
}

/// What merging `incoming` into `base` would do, by index:
/// which incoming placements to append, which are duplicates
/// of a window slot the merged layout already has, which are
/// invalid, and which overflow the placement cap. The host
/// applies the plan; nothing here mutates either layout, and
/// no name/app/title text is carried in the result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LayoutMergePlan {
    pub base_id: u64,
    pub incoming_id: u64,
    /// Valid base placements already occupying slots.
    pub base_placements: usize,
    pub accepted_indices: Vec<usize>,
    pub duplicate_indices: Vec<usize>,
    pub invalid_indices: Vec<usize>,
    pub overflow_indices: Vec<usize>,
    /// Both layouts bind the same hotkey; the merged layout
    /// keeps the base binding.
    pub hotkey_conflict: bool,
    /// Accepted placements whose focus flag the host must
    /// clear because a focus winner already exists (in the
    /// base, or earlier among the accepted).
    pub focus_flags_to_clear: usize,
    pub resulting_placements: usize,
    pub truncated: bool,
    /// A zero placement cap refuses the merge whole.
    pub refused: bool,
}

impl LayoutMergePlan {
    pub fn summary(&self) -> String {
        if self.refused {
            return "layout merge refused".to_string();
        }
        format!(
            "layout merge: accept {}, duplicate {}, invalid {}, overflow {}{}",
            self.accepted_indices.len(),
            self.duplicate_indices.len(),
            self.invalid_indices.len(),
            self.overflow_indices.len(),
            if self.truncated { " (truncated)" } else { "" }
        )
    }
}

/// Slot identity for merge de-duplication: same app, same
/// workspace and monitor, and same title filter (two windows
/// of one app told apart by title are distinct slots; the
/// same slot twice is a duplicate restore would fight over).
fn placement_slot_key(p: &Placement) -> Option<(String, usize, (u8, usize, String), String)> {
    let app = layout_app_key(&p.app_id)?;
    let title = match &p.title_contains {
        None => String::new(),
        Some(t) => t.trim().to_lowercase(),
    };
    Some((app, p.workspace, monitor_compare_key(&p.monitor), title))
}

pub fn plan_layout_merge(
    base: &WorkspaceLayout,
    incoming: &WorkspaceLayout,
    max_placements: usize,
) -> LayoutMergePlan {
    let cap = max_placements.min(MAX_PLACEMENTS_PER_LAYOUT);
    let mut plan = LayoutMergePlan {
        base_id: base.id,
        incoming_id: incoming.id,
        base_placements: 0,
        accepted_indices: Vec::new(),
        duplicate_indices: Vec::new(),
        invalid_indices: Vec::new(),
        overflow_indices: Vec::new(),
        hotkey_conflict: false,
        focus_flags_to_clear: 0,
        resulting_placements: 0,
        truncated: base.placements.len() > MAX_LAYOUT_OVERLAP_SCAN
            || incoming.placements.len() > MAX_LAYOUT_OVERLAP_SCAN,
        refused: cap == 0,
    };
    if plan.refused {
        return plan;
    }
    // Hotkeys compare only when both keys are short enough
    // that canonicalising them stays trivially bounded; a
    // forged overlong key is not a binding anyone can press.
    if let (Some(a), Some(b)) = (&base.hotkey, &incoming.hotkey) {
        plan.hotkey_conflict = a.key.len() <= 32
            && b.key.len() <= 32
            && a.modifiers == b.modifiers
            && a.key.eq_ignore_ascii_case(&b.key);
    }
    let mut slots: BTreeSet<(String, usize, (u8, usize, String), String)> = BTreeSet::new();
    let mut focus_taken = false;
    for p in base.placements.iter().take(MAX_LAYOUT_OVERLAP_SCAN) {
        if !placement_is_valid(p) {
            continue;
        }
        plan.base_placements = plan.base_placements.saturating_add(1);
        if let Some(key) = placement_slot_key(p) {
            slots.insert(key);
        }
        focus_taken |= p.focus_after_restore;
    }
    plan.resulting_placements = plan.base_placements;
    for (index, p) in incoming
        .placements
        .iter()
        .take(MAX_LAYOUT_OVERLAP_SCAN)
        .enumerate()
    {
        if !placement_is_valid(p) {
            plan.invalid_indices.push(index);
            continue;
        }
        let Some(key) = placement_slot_key(p) else {
            plan.invalid_indices.push(index);
            continue;
        };
        if slots.contains(&key) {
            plan.duplicate_indices.push(index);
            continue;
        }
        if plan.resulting_placements >= cap {
            plan.overflow_indices.push(index);
            continue;
        }
        slots.insert(key);
        plan.accepted_indices.push(index);
        plan.resulting_placements = plan.resulting_placements.saturating_add(1);
        if p.focus_after_restore {
            if focus_taken {
                plan.focus_flags_to_clear = plan.focus_flags_to_clear.saturating_add(1);
            } else {
                focus_taken = true;
            }
        }
    }
    plan
}

#[cfg(test)]
mod layout_overlap_merge_tests {
    use super::*;

    fn placement(app: &str, workspace: usize, geo: PlacementGeometry) -> Placement {
        Placement::new(app, workspace, geo)
    }

    fn rel(x: u32, y: u32, w: u32, h: u32) -> PlacementGeometry {
        PlacementGeometry::Relative(RelativeGeo::new(x, y, w, h))
    }

    fn layout(id: u64, placements: Vec<Placement>) -> WorkspaceLayout {
        WorkspaceLayout {
            id,
            name: format!("Layout {id}"),
            description: String::new(),
            placements,
            hotkey: None,
            created_unix: 0,
            modified_unix: 0,
            last_restored_unix: None,
            restore_count: 0,
        }
    }

    #[test]
    fn overlap_counts_same_workspace_and_monitor_only() {
        let mut focus_low = placement("code", 0, rel(0, 0, 500, 1000));
        focus_low.focus_after_restore = true;
        focus_low.z_order = 1;
        let mut focus_high = placement("term", 0, rel(250, 0, 500, 1000));
        focus_high.focus_after_restore = true;
        focus_high.z_order = 5;
        let subject = layout(
            1,
            vec![
                focus_low,
                focus_high,
                // Identical to the first, but another
                // workspace: not an overlap.
                placement("browser", 1, rel(0, 0, 500, 1000)),
                // Snap left-half exactly covers the first.
                placement("files", 0, PlacementGeometry::Snap(SnapZone::LeftHalf)),
            ],
        );
        let digest = layout_overlap_digest(&subject);
        assert_eq!(digest.scanned, 4);
        assert_eq!(digest.invalid_placements, 0);
        // Pairs on workspace 0: code/term, code/files,
        // term/files all intersect.
        assert_eq!(digest.overlapping_pairs, 3);
        assert_eq!(digest.identical_pairs, 1);
        assert_eq!(digest.max_overlap_permille, 500);
        assert_eq!(digest.summed_coverage_permille, 2000);
        assert_eq!(digest.distinct_workspaces, 2);
        assert_eq!(digest.busiest_workspace, Some((0, 3)));
        assert_eq!(digest.focus_winner_index, Some(1));
        assert_eq!(digest.focus_flagged, 2);
        assert_eq!(digest.z_span, Some((0, 5)));
        assert!(digest.summary().contains("3 overlapping pair(s)"));
        // Empty layout judges clean.
        let digest = layout_overlap_digest(&layout(2, Vec::new()));
        assert_eq!(digest.overlapping_pairs, 0);
        assert_eq!(digest.busiest_workspace, None);
        assert_eq!(digest.focus_winner_index, None);
    }

    #[test]
    fn overlap_bounds_forged_and_flooded_layouts() {
        let mut bad = placement("code", 0, rel(0, 0, 500, 1000));
        bad.workspace = usize::MAX;
        let mut placements = vec![bad];
        placements.extend((0..600).map(|_| placement("app", 0, rel(0, 0, 100, 100))));
        let digest = layout_overlap_digest(&layout(3, placements));
        assert_eq!(digest.scanned, MAX_LAYOUT_OVERLAP_SCAN);
        assert!(digest.truncated);
        assert_eq!(digest.invalid_placements, 1);
        // Every valid pair overlaps identically.
        let valid = MAX_LAYOUT_OVERLAP_SCAN - 1;
        assert_eq!(digest.identical_pairs, valid * (valid - 1) / 2);
    }

    #[test]
    fn merge_accepts_new_slots_and_reports_the_rest() {
        let mut base_focus = placement("code", 0, rel(0, 0, 500, 1000));
        base_focus.focus_after_restore = true;
        let mut base = layout(1, vec![base_focus]);
        base.hotkey = Hotkey::parse("Ctrl+Alt+1").ok();
        let mut dupe = placement("CODE", 0, rel(500, 0, 500, 1000));
        dupe.title_contains = None;
        let mut titled = placement("code", 0, rel(500, 0, 500, 1000));
        titled.title_contains = Some("notes".into());
        let mut new_focus = placement("term", 0, rel(0, 500, 500, 500));
        new_focus.focus_after_restore = true;
        let mut invalid = placement("browser", 0, rel(0, 0, 500, 500));
        invalid.workspace = 999;
        let mut incoming = layout(
            2,
            vec![
                dupe,
                titled,
                new_focus,
                invalid,
                placement("files", 1, rel(0, 0, 500, 500)),
            ],
        );
        incoming.hotkey = Hotkey::parse("alt+ctrl+1").ok();
        // Cap of 3: base(1) + titled + term fit, files overflows.
        let plan = plan_layout_merge(&base, &incoming, 3);
        assert!(!plan.refused);
        assert_eq!(plan.base_placements, 1);
        assert_eq!(plan.accepted_indices, vec![1, 2]);
        assert_eq!(plan.duplicate_indices, vec![0]);
        assert_eq!(plan.invalid_indices, vec![3]);
        assert_eq!(plan.overflow_indices, vec![4]);
        assert!(plan.hotkey_conflict);
        assert_eq!(plan.focus_flags_to_clear, 1);
        assert_eq!(plan.resulting_placements, 3);
        assert!(plan.summary().contains("accept 2"));
        // No app or layout text rides along in the plan.
        assert!(!format!("{plan:?}").contains("code"));
        // Zero cap refuses whole; an oversize cap clamps.
        assert!(plan_layout_merge(&base, &incoming, 0).refused);
        let plan = plan_layout_merge(&base, &incoming, usize::MAX);
        assert_eq!(plan.accepted_indices, vec![1, 2, 4]);
    }

    #[test]
    fn merge_bounds_floods_and_forged_hotkeys() {
        let base = layout(1, Vec::new());
        let incoming = layout(
            2,
            (0..600)
                .map(|i| placement(&format!("app{i}"), 0, rel(0, 0, 100, 100)))
                .collect(),
        );
        let plan = plan_layout_merge(&base, &incoming, MAX_PLACEMENTS_PER_LAYOUT);
        assert!(plan.truncated);
        assert_eq!(plan.accepted_indices.len(), MAX_PLACEMENTS_PER_LAYOUT);
        assert_eq!(
            plan.overflow_indices.len(),
            MAX_LAYOUT_OVERLAP_SCAN - MAX_PLACEMENTS_PER_LAYOUT
        );
        // A forged overlong hotkey key never conflicts.
        let mut a = layout(3, Vec::new());
        let mut b = layout(4, Vec::new());
        let forged = Hotkey {
            modifiers: Modifiers {
                ctrl: true,
                ..Modifiers::default()
            },
            key: "x".repeat(10_000),
        };
        a.hotkey = Some(forged.clone());
        b.hotkey = Some(forged);
        assert!(!plan_layout_merge(&a, &b, 8).hotkey_conflict);
    }
}
