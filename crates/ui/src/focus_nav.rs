//! Focus order / keyboard navigation registry.
//!
//! The original [`crate::focus::FocusManager`] is a flat list of
//! widget ids cycled by Tab. Real OS surfaces need more, and every
//! suite app was re-deriving it ad hoc (modal overlays suppressing
//! traversal underneath, the file list's roving tabindex, arrow-key
//! movement in grids/toolbars, access keys in menus). This module
//! is the shared model those behaviours should converge on. It is
//! additive: nothing here changes existing widgets; a surface
//! registers its focusable controls once per layout and routes
//! navigation keys through [`FocusRegistry::handle_key`].
//!
//! Model, following Windows / ARIA practice:
//! * **Tab order** — entries with a positive `tab_index` come first
//!   (ascending, registration order breaks ties), then `tab_index
//!   == 0` in registration order. `tab_index < 0` is programmatic /
//!   arrow-key focus only, never a Tab stop. Disabled or hidden
//!   entries are skipped by every navigation mode.
//! * **Scopes** — a stack of focus scopes. Pushing a modal scope
//!   (dialog, menu, palette) traps Tab and arrow navigation inside
//!   it and remembers the previously focused entry; popping
//!   restores focus to it (or to the nearest surviving entry).
//! * **Roving groups** — a group (list, toolbar, tab list, radio
//!   group) contributes exactly one Tab stop: its active member.
//!   Arrow/Home/End keys move the active member inside the group.
//! * **Spatial navigation** — for free-form surfaces (Start grid,
//!   desktop icons, settings cards) arrow keys pick the best
//!   geometric neighbour: primary-axis distance plus a heavy
//!   perpendicular penalty, with an overlap bonus so aligned
//!   controls win over nearer diagonal ones.
//! * **Access keys** (Alt+letter mnemonics) cycle through entries
//!   sharing a letter, like Windows menus.
//! * **Focus-visible modality** — the ring is shown when focus last
//!   moved by keyboard / access key / AT, not after a pointer
//!   click, matching Windows and `:focus-visible`.

use std::collections::HashMap;

use foundation::Rect;

use crate::accessibility::{A11yNode, Role};
use crate::focus::WidgetId;

/// Identifies a focus scope (window, dialog, menu, palette...).
/// Scope 0 is the implicit root scope of a surface.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ScopeId(pub u32);

/// Identifies a roving-tabindex group (list, toolbar, tab list).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct GroupId(pub u32);

/// How focus last moved; decides whether the focus ring is drawn.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum FocusModality {
    /// Tab / arrows / access key: ring visible.
    Keyboard,
    /// Pointer click: ring suppressed (Windows behaviour).
    Pointer,
    /// Assistive technology or programmatic restore: ring visible,
    /// because the user did not point at the control.
    #[default]
    Programmatic,
}

impl FocusModality {
    pub fn ring_visible(self) -> bool {
        !matches!(self, FocusModality::Pointer)
    }
}

/// Why focus changed, for announcements / telemetry-free logging /
/// deciding whether to scroll the newly focused control into view.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FocusReason {
    Tab,
    ShiftTab,
    Arrow,
    HomeEnd,
    PageJump,
    AccessKey,
    Pointer,
    Programmatic,
    ScopePush,
    ScopeRestore,
    /// The previously focused entry was disabled/hidden/removed and
    /// focus advanced to the next surviving entry.
    FocusedVanished,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FocusChange {
    pub from: Option<WidgetId>,
    pub to: Option<WidgetId>,
    pub reason: FocusReason,
}

/// One registered focusable control.
#[derive(Clone, Debug, PartialEq)]
pub struct FocusEntry {
    pub id: WidgetId,
    pub scope: ScopeId,
    /// `> 0`: priority Tab order; `0`: natural order; `< 0`:
    /// focusable by arrow/programmatic/AT only.
    pub tab_index: i32,
    pub enabled: bool,
    pub visible: bool,
    /// Logical-pixel bounds, for spatial navigation and ring paint.
    pub bounds: Rect,
    /// Roving group this entry belongs to, if any.
    pub group: Option<GroupId>,
    /// Selected member of its roving group (active tab, checked
    /// radio, selected list row): the group's Tab stop lands
    /// here until arrows move the active member elsewhere.
    pub selected: bool,
    /// Alt+letter mnemonic (case-insensitive).
    pub access_key: Option<char>,
    /// Stable semantic id shared with the accessibility tree
    /// (`nav.back`, `field.search`...), so an AT `Focus` command
    /// and keyboard focus land on the same control.
    pub action_id: Option<String>,
}

impl FocusEntry {
    pub fn new(id: WidgetId, bounds: Rect) -> Self {
        Self {
            id,
            scope: ScopeId(0),
            tab_index: 0,
            enabled: true,
            visible: true,
            bounds,
            group: None,
            selected: false,
            access_key: None,
            action_id: None,
        }
    }
    pub fn scope(mut self, scope: ScopeId) -> Self {
        self.scope = scope;
        self
    }
    pub fn tab_index(mut self, tab_index: i32) -> Self {
        self.tab_index = tab_index;
        self
    }
    pub fn enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }
    pub fn visible(mut self, visible: bool) -> Self {
        self.visible = visible;
        self
    }
    pub fn group(mut self, group: GroupId) -> Self {
        self.group = Some(group);
        self
    }
    pub fn selected(mut self, selected: bool) -> Self {
        self.selected = selected;
        self
    }
    pub fn access_key(mut self, key: char) -> Self {
        self.access_key = Some(normalize_access_key(key));
        self
    }
    pub fn action_id(mut self, action_id: impl Into<String>) -> Self {
        self.action_id = Some(action_id.into());
        self
    }
    /// Reachable by *some* navigation mode right now.
    pub fn is_reachable(&self) -> bool {
        self.enabled && self.visible
    }
}

/// Arrow-key direction for spatial / group navigation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NavDirection {
    Left,
    Right,
    Up,
    Down,
}

impl NavDirection {
    /// Mirrored direction for right-to-left locales: Left/Right
    /// swap, Up/Down are unchanged.
    pub fn mirrored_rtl(self) -> Self {
        match self {
            NavDirection::Left => NavDirection::Right,
            NavDirection::Right => NavDirection::Left,
            other => other,
        }
    }
    fn is_horizontal(self) -> bool {
        matches!(self, NavDirection::Left | NavDirection::Right)
    }
}

/// Navigation keys a surface forwards to the registry. Activation
/// (Enter/Space) is deliberately not here: the registry moves
/// focus, the surface activates — the same split AT commands use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NavKey {
    Tab,
    ShiftTab,
    Arrow(NavDirection),
    Home,
    End,
    PageUp,
    PageDown,
    AccessKey(char),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NavOutcome {
    Moved(FocusChange),
    /// Key is a navigation key but focus could not move (edge of a
    /// non-wrapping scope, single entry, ...). The surface should
    /// still swallow the key.
    Trapped,
    /// Not handled: no entries, access key with no match, ...
    Unhandled,
}

struct ScopeFrame {
    scope: ScopeId,
    /// Focus to restore when this scope is popped.
    restore: Option<WidgetId>,
    modal: bool,
}

/// The registry. Registration order is document order; call
/// [`FocusRegistry::register`] in layout order each time the
/// surface rebuilds, or [`FocusRegistry::retain_scope`] +
/// re-register for one dialog.
#[derive(Default)]
pub struct FocusRegistry {
    entries: Vec<FocusEntry>,
    focused: Option<WidgetId>,
    modality: FocusModality,
    scopes: Vec<ScopeFrame>,
    /// Active (Tab-stop) member per roving group.
    group_active: HashMap<GroupId, WidgetId>,
    /// Wrap Tab at the ends of the active scope (dialogs: yes;
    /// a settings page that should hand focus back to the shell:
    /// no). Default: wrap.
    pub wrap_tab: bool,
    /// Entries jumped by PageUp/PageDown inside a group/scope.
    pub page_jump: usize,
}

impl FocusRegistry {
    pub fn new() -> Self {
        Self {
            wrap_tab: true,
            page_jump: 10,
            ..Default::default()
        }
    }

    // ---------- registration ----------

    /// Insert or replace an entry (matched by id). Replacing the
    /// focused entry with a disabled/hidden one advances focus to
    /// the next surviving Tab stop and reports the change.
    pub fn register(&mut self, entry: FocusEntry) -> Option<FocusChange> {
        if let Some(slot) = self.entries.iter_mut().find(|e| e.id == entry.id) {
            *slot = entry;
        } else {
            self.entries.push(entry);
        }
        self.repair_focus()
    }

    pub fn unregister(&mut self, id: WidgetId) -> Option<FocusChange> {
        // Capture the focused entry's registration position before
        // removal so repair can advance to its successor.
        let hint = self.focused_position_hint();
        self.entries.retain(|e| e.id != id);
        self.group_active.retain(|_, &mut active| active != id);
        self.repair_focus_from(hint)
    }

    /// Drop every entry in `scope` (a dialog closed for good).
    pub fn retain_scope(&mut self, scope: ScopeId) -> Option<FocusChange> {
        let hint = self.focused_position_hint();
        self.entries.retain(|e| e.scope != scope);
        let surviving: std::collections::HashSet<WidgetId> =
            self.entries.iter().map(|e| e.id).collect();
        self.group_active
            .retain(|_, active| surviving.contains(active));
        self.repair_focus_from(hint)
    }

    fn focused_position_hint(&self) -> Option<usize> {
        self.focused
            .and_then(|f| self.entries.iter().position(|e| e.id == f))
    }

    pub fn clear(&mut self) {
        self.entries.clear();
        self.focused = None;
        self.scopes.clear();
        self.group_active.clear();
    }

    pub fn entry(&self, id: WidgetId) -> Option<&FocusEntry> {
        self.entries.iter().find(|e| e.id == id)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// All registered entries in registration order (including
    /// non-Tab-stop roving members and arrow-only entries, which
    /// `tab_order` omits). Surfaces syncing a layout need this to
    /// find stale entries of every kind.
    pub fn entries(&self) -> &[FocusEntry] {
        &self.entries
    }

    /// Bounded health report: duplicate ids/action ids (AT focus
    /// would be ambiguous), entries with non-finite bounds
    /// (spatial navigation can never pick them), a modal scope
    /// with no reachable stop (keyboard trap with no exit), and
    /// a focused entry that is no longer reachable.
    pub fn diagnose(&self) -> Vec<&'static str> {
        let mut out = Vec::new();
        let mut ids = std::collections::HashSet::new();
        let mut action_ids = std::collections::HashSet::new();
        for e in &self.entries {
            if !ids.insert(e.id) {
                out.push("duplicate-widget-id");
            }
            if let Some(a) = &e.action_id {
                if a.trim().is_empty() {
                    out.push("empty-action-id");
                } else if !action_ids.insert(a.as_str()) {
                    out.push("duplicate-action-id");
                }
            }
            let b = e.bounds;
            if !(b.x().is_finite()
                && b.y().is_finite()
                && b.width().is_finite()
                && b.height().is_finite())
            {
                out.push("bounds-not-finite");
            }
            if out.len() >= 64 {
                return out;
            }
        }
        if self.scopes.last().is_some_and(|f| f.modal) && self.tab_order().is_empty() {
            out.push("modal-scope-has-no-tab-stop");
        }
        if let Some(f) = self.focused {
            if !self
                .entry(f)
                .is_some_and(|e| e.is_reachable() && self.in_active_scope(e))
            {
                out.push("focused-entry-unreachable");
            }
        }
        out
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Build a registry from an accessibility-tree snapshot: every
    /// focusable node becomes an entry in document order, carrying
    /// its bounds and stable `action_id`. This is the bridge that
    /// keeps keyboard order, AT order and the semantics tree from
    /// drifting apart — one tree, three consumers.
    pub fn from_a11y_tree(root: &A11yNode) -> Self {
        let mut reg = Self::new();
        fn walk(node: &A11yNode, reg: &mut FocusRegistry) {
            // WidgetId is u32; truncating a larger node id would
            // silently alias two controls onto one focus entry.
            if node.is_focusable() && node.id <= u32::MAX as u64 {
                let mut entry = FocusEntry::new(WidgetId(node.id as u32), node.bounds)
                    .selected(node.state.selected);
                if let Some(action_id) = &node.action_id {
                    entry = entry.action_id(action_id.clone());
                }
                // Roving groups: list/tree/tab-list children share
                // one Tab stop keyed by the container's node id.
                reg.entries.push(entry);
            }
            for child in &node.children {
                walk(child, reg);
            }
        }
        // Second pass for groups needs parent context; do it with a
        // dedicated walk instead of complicating the first.
        fn walk_groups(node: &A11yNode, reg: &mut FocusRegistry) {
            let group_role = matches!(node.role, Role::List | Role::Tree | Role::TabList);
            for child in &node.children {
                if group_role && child.is_focusable() && node.id <= u32::MAX as u64 {
                    if let Some(e) = reg.entries.iter_mut().find(|e| e.id.0 == child.id as u32) {
                        e.group = Some(GroupId(node.id as u32));
                    }
                }
                walk_groups(child, reg);
            }
        }
        walk(root, &mut reg);
        walk_groups(root, &mut reg);
        reg
    }

    // ---------- scopes ----------

    /// The scope navigation is currently confined to, if a modal
    /// scope is on top of the stack.
    pub fn active_scope(&self) -> Option<ScopeId> {
        self.scopes.last().map(|f| f.scope)
    }

    pub fn modal_depth(&self) -> usize {
        self.scopes.iter().filter(|f| f.modal).count()
    }

    /// Push a scope (dialog/menu/palette opened). Focus moves to
    /// `initial` when given and reachable, else to the scope's
    /// first Tab stop. The previously focused entry is remembered
    /// for restore on [`FocusRegistry::pop_scope`].
    pub fn push_scope(
        &mut self,
        scope: ScopeId,
        modal: bool,
        initial: Option<WidgetId>,
    ) -> Option<FocusChange> {
        let restore = self.focused;
        self.scopes.push(ScopeFrame {
            scope,
            restore,
            modal,
        });
        let target = initial
            .filter(|id| {
                self.entry(*id)
                    .is_some_and(|e| e.is_reachable() && e.scope == scope)
            })
            .or_else(|| self.tab_order().into_iter().next());
        self.set_focus(target, FocusReason::ScopePush, FocusModality::Programmatic)
    }

    /// Pop the top scope and restore focus to whatever had it
    /// before the push. If that entry vanished while the dialog
    /// was open, focus lands on the first Tab stop of the scope
    /// underneath instead of being lost.
    pub fn pop_scope(&mut self) -> Option<FocusChange> {
        let frame = self.scopes.pop()?;
        let target = frame
            .restore
            .filter(|id| {
                self.entry(*id).is_some_and(|e| {
                    e.is_reachable()
                        // The restore entry may have been
                        // re-registered into the closing scope
                        // while it was open; focus must not be
                        // restored into a closed dialog.
                        && e.scope != frame.scope
                        && self.in_active_scope(e)
                })
            })
            .or_else(|| {
                self.tab_order()
                    .into_iter()
                    .find(|id| self.entry(*id).is_some_and(|e| e.scope != frame.scope))
            });
        self.set_focus(
            target,
            FocusReason::ScopeRestore,
            FocusModality::Programmatic,
        )
    }

    // ---------- focus state ----------

    pub fn focused(&self) -> Option<WidgetId> {
        self.focused
    }
    pub fn is_focused(&self, id: WidgetId) -> bool {
        self.focused == Some(id)
    }
    pub fn modality(&self) -> FocusModality {
        self.modality
    }
    /// Whether the focus ring should be painted right now.
    pub fn ring_visible(&self) -> bool {
        self.focused.is_some() && self.modality.ring_visible()
    }
    /// Bounds of the focused entry, for ring paint / scroll-into-view.
    pub fn focused_bounds(&self) -> Option<Rect> {
        self.focused.and_then(|id| self.entry(id)).map(|e| e.bounds)
    }

    fn set_focus(
        &mut self,
        to: Option<WidgetId>,
        reason: FocusReason,
        modality: FocusModality,
    ) -> Option<FocusChange> {
        let from = self.focused;
        if from == to {
            return None;
        }
        self.focused = to;
        self.modality = modality;
        if let Some(id) = to {
            if let Some(group) = self.entry(id).and_then(|e| e.group) {
                self.group_active.insert(group, id);
            }
        }
        Some(FocusChange { from, to, reason })
    }

    /// Programmatic / pointer / AT focus. Refuses disabled, hidden
    /// or unknown entries, and entries outside a modal scope —
    /// AT focus must not escape a modal dialog either.
    pub fn focus(&mut self, id: WidgetId, modality: FocusModality) -> Option<FocusChange> {
        let entry = self.entry(id)?;
        if !entry.is_reachable() || !self.in_active_scope(entry) {
            return None;
        }
        let reason = match modality {
            FocusModality::Pointer => FocusReason::Pointer,
            _ => FocusReason::Programmatic,
        };
        self.set_focus(Some(id), reason, modality)
    }

    /// Focus by stable semantic id (the AT `Focus` command path).
    pub fn focus_by_action_id(&mut self, action_id: &str) -> Option<FocusChange> {
        // Duplicate action ids are a bug (see diagnose), but AT
        // focus should still land on a reachable copy rather than
        // failing because the first copy is disabled/hidden.
        let id = self
            .entries
            .iter()
            .filter(|e| e.action_id.as_deref() == Some(action_id))
            .find(|e| e.is_reachable() && self.in_active_scope(e))
            .map(|e| e.id)?;
        self.focus(id, FocusModality::Programmatic)
    }

    pub fn blur(&mut self) -> Option<FocusChange> {
        self.set_focus(None, FocusReason::Programmatic, self.modality)
    }

    fn in_active_scope(&self, entry: &FocusEntry) -> bool {
        match self.scopes.last() {
            // A modal top scope confines navigation; a non-modal
            // scope (a pane) does not.
            Some(frame) if frame.modal => entry.scope == frame.scope,
            _ => true,
        }
    }

    /// If the focused entry vanished / was disabled / hidden,
    /// advance to the next Tab stop after its old position.
    fn repair_focus(&mut self) -> Option<FocusChange> {
        // Entry still registered (disabled/hidden in place): the
        // successor is strictly after it.
        let hint = self.focused_position_hint().map(|p| p + 1);
        self.repair_focus_from(hint)
    }

    fn repair_focus_from(&mut self, hint: Option<usize>) -> Option<FocusChange> {
        let focused = self.focused?;
        let still_ok = self
            .entry(focused)
            .is_some_and(|e| e.is_reachable() && self.in_active_scope(e));
        if still_ok {
            return None;
        }
        // Advance to the first Tab stop at/after the vanished
        // entry's old position (wrapping), not always to the
        // first stop: disabling the focused row in a long list
        // used to throw keyboard users back to the top.
        let order = self.tab_order();
        let target = match hint {
            Some(pos) => {
                // First registration position per id (the old
                // per-stop `position` scan was O(stops * entries)
                // and also resolved duplicates to the first).
                let mut first_pos: HashMap<WidgetId, usize> = HashMap::new();
                for (i, e) in self.entries.iter().enumerate() {
                    first_pos.entry(e.id).or_insert(i);
                }
                order
                    .iter()
                    .copied()
                    .find(|id| first_pos.get(id).is_some_and(|&p| p >= pos))
                    .or_else(|| order.first().copied())
            }
            None => order.first().copied(),
        };
        self.set_focus(
            target,
            FocusReason::FocusedVanished,
            FocusModality::Programmatic,
        )
    }

    // ---------- tab order ----------

    /// The Tab stops in order, honouring tab_index, the modal
    /// scope, disabled/hidden, and roving groups (one stop each).
    pub fn tab_order(&self) -> Vec<WidgetId> {
        let mut stops: Vec<(i32, usize, WidgetId)> = Vec::new();
        // Groups are keyed by (scope, group): the same GroupId
        // reused in a dialog and the page underneath is two
        // groups, and a modal scope must never produce a Tab stop
        // outside itself via a shared group.
        // Indexed in one pass: the previous form rescanned all
        // entries per group (selected-member search, active-member
        // `entry()` lookup, seen-group `contains`), which is
        // O(entries * groups) on surfaces with many roving
        // groups. First occurrence wins everywhere, matching the
        // old linear `find` semantics for duplicate ids.
        let mut seen_groups: std::collections::HashSet<(ScopeId, GroupId)> =
            std::collections::HashSet::new();
        let mut first_entry: HashMap<WidgetId, &FocusEntry> = HashMap::new();
        let mut selected_of: HashMap<(ScopeId, GroupId), WidgetId> = HashMap::new();
        for e in &self.entries {
            first_entry.entry(e.id).or_insert(e);
            if let Some(group) = e.group {
                if e.selected && e.is_reachable() && self.in_active_scope(e) {
                    selected_of.entry((e.scope, group)).or_insert(e.id);
                }
            }
        }
        for (idx, e) in self.entries.iter().enumerate() {
            if !e.is_reachable() || e.tab_index < 0 || !self.in_active_scope(e) {
                continue;
            }
            if let Some(group) = e.group {
                if !seen_groups.insert((e.scope, group)) {
                    continue;
                }
                // The group's stop is its active member when that
                // member is still reachable, else the selected
                // member (active tab / checked radio), else its
                // first member.
                let active = self
                    .group_active
                    .get(&group)
                    .copied()
                    .filter(|id| {
                        first_entry.get(id).is_some_and(|a| {
                            a.is_reachable()
                                && a.group == Some(group)
                                && a.scope == e.scope
                                && self.in_active_scope(a)
                        })
                    })
                    .or_else(|| selected_of.get(&(e.scope, group)).copied())
                    .unwrap_or(e.id);
                stops.push((e.tab_index, idx, active));
            } else {
                stops.push((e.tab_index, idx, e.id));
            }
        }
        // Positive tab_index first (ascending), then natural order.
        stops.sort_by_key(|&(tab_index, idx, _)| {
            if tab_index > 0 {
                (0, tab_index, idx)
            } else {
                (1, 0, idx)
            }
        });
        stops.into_iter().map(|(_, _, id)| id).collect()
    }

    fn cycle_tab(&mut self, forward: bool) -> NavOutcome {
        let order = self.tab_order();
        if order.is_empty() {
            return NavOutcome::Unhandled;
        }
        let reason = if forward {
            FocusReason::Tab
        } else {
            FocusReason::ShiftTab
        };
        // Focus may sit on a roving-group member that is not the
        // group's Tab stop; map it back to the stop first.
        let current_stop = self.focused.and_then(|id| {
            if order.contains(&id) {
                Some(id)
            } else {
                let group = self.entry(id).and_then(|e| e.group)?;
                // First-occurrence group per id, indexed once
                // instead of a linear `entry()` scan per stop.
                let mut group_of: HashMap<WidgetId, Option<GroupId>> = HashMap::new();
                for e in &self.entries {
                    group_of.entry(e.id).or_insert(e.group);
                }
                order
                    .iter()
                    .copied()
                    .find(|stop| group_of.get(stop).copied().flatten() == Some(group))
            }
        });
        let next = match current_stop.and_then(|id| order.iter().position(|&x| x == id)) {
            None => {
                if forward {
                    order[0]
                } else {
                    *order.last().unwrap()
                }
            }
            Some(i) => {
                let n = order.len();
                if forward {
                    if i + 1 >= n {
                        if !self.wrap_tab {
                            return NavOutcome::Trapped;
                        }
                        order[0]
                    } else {
                        order[i + 1]
                    }
                } else if i == 0 {
                    if !self.wrap_tab {
                        return NavOutcome::Trapped;
                    }
                    order[n - 1]
                } else {
                    order[i - 1]
                }
            }
        };
        match self.set_focus(Some(next), reason, FocusModality::Keyboard) {
            Some(change) => NavOutcome::Moved(change),
            None => NavOutcome::Trapped,
        }
    }

    // ---------- group / spatial arrow navigation ----------

    fn group_members(&self, group: GroupId) -> Vec<WidgetId> {
        self.entries
            .iter()
            .filter(|e| e.group == Some(group) && e.is_reachable() && self.in_active_scope(e))
            .map(|e| e.id)
            .collect()
    }

    /// Move within the focused entry's roving group by `delta`
    /// (wrapping), or jump to first/last. Returns `None` when the
    /// focused entry is not in a group.
    fn move_in_group(&mut self, delta: isize, wrap: bool) -> Option<NavOutcome> {
        let focused = self.focused?;
        let group = self.entry(focused).and_then(|e| e.group)?;
        let members = self.group_members(group);
        if members.is_empty() {
            return Some(NavOutcome::Trapped);
        }
        let pos = members.iter().position(|&id| id == focused).unwrap_or(0) as isize;
        let n = members.len() as isize;
        // Saturating: a hostile page_jump must not overflow.
        let next_pos = if wrap {
            pos.saturating_add(delta).rem_euclid(n)
        } else {
            pos.saturating_add(delta).clamp(0, n - 1)
        };
        let next = members[next_pos as usize];
        Some(
            match self.set_focus(Some(next), FocusReason::Arrow, FocusModality::Keyboard) {
                Some(change) => NavOutcome::Moved(change),
                None => NavOutcome::Trapped,
            },
        )
    }

    /// Best geometric neighbour of the focused entry in `dir`,
    /// among reachable entries in the active scope. Scoring:
    /// primary-axis gap + 2.5x perpendicular centre offset, minus
    /// an overlap bonus when the candidate's span overlaps the
    /// current span on the perpendicular axis (aligned rows/columns
    /// beat closer diagonals — the Start-grid / icon-view rule).
    pub fn spatial_neighbour(&self, dir: NavDirection) -> Option<WidgetId> {
        let current = self.focused.and_then(|id| self.entry(id))?;
        let c = current.bounds;
        let cc = c.center();
        let mut best: Option<(f32, WidgetId)> = None;
        for e in &self.entries {
            if e.id == current.id || !e.is_reachable() || !self.in_active_scope(e) {
                continue;
            }
            // NaN/inf bounds produce NaN/inf scores that can win
            // or poison comparisons; such entries are unreachable
            // spatially (diagnose() flags them).
            let b0 = e.bounds;
            if !(b0.x().is_finite()
                && b0.y().is_finite()
                && b0.width().is_finite()
                && b0.height().is_finite())
            {
                continue;
            }
            let b = e.bounds;
            let bc = b.center();
            let (primary, perpendicular, overlap) = match dir {
                NavDirection::Right => (
                    b.left() - c.right(),
                    (bc.y - cc.y).abs(),
                    span_overlap(c.top(), c.bottom(), b.top(), b.bottom()),
                ),
                NavDirection::Left => (
                    c.left() - b.right(),
                    (bc.y - cc.y).abs(),
                    span_overlap(c.top(), c.bottom(), b.top(), b.bottom()),
                ),
                NavDirection::Down => (
                    b.top() - c.bottom(),
                    (bc.x - cc.x).abs(),
                    span_overlap(c.left(), c.right(), b.left(), b.right()),
                ),
                NavDirection::Up => (
                    c.top() - b.bottom(),
                    (bc.x - cc.x).abs(),
                    span_overlap(c.left(), c.right(), b.left(), b.right()),
                ),
            };
            // Candidate centre must actually lie in that direction;
            // edge gap may be negative for overlapping layouts.
            let centre_ok = match dir {
                NavDirection::Right => bc.x > cc.x + 0.5,
                NavDirection::Left => bc.x < cc.x - 0.5,
                NavDirection::Down => bc.y > cc.y + 0.5,
                NavDirection::Up => bc.y < cc.y - 0.5,
            };
            if !centre_ok {
                continue;
            }
            let score = primary.max(0.0) + perpendicular * 2.5 - overlap.min(48.0);
            if best.is_none_or(|(s, _)| score < s) {
                best = Some((score, e.id));
            }
        }
        best.map(|(_, id)| id)
    }

    fn move_spatial(&mut self, dir: NavDirection) -> NavOutcome {
        match self.spatial_neighbour(dir) {
            Some(id) => match self.set_focus(Some(id), FocusReason::Arrow, FocusModality::Keyboard)
            {
                Some(change) => NavOutcome::Moved(change),
                None => NavOutcome::Trapped,
            },
            None => NavOutcome::Trapped,
        }
    }

    // ---------- access keys ----------

    /// Alt+letter: focus the next reachable entry with that
    /// mnemonic, cycling when several share the letter (Windows
    /// menu behaviour). A unique match is also *activated* by the
    /// caller; the registry only moves focus and reports whether
    /// the match was unique via [`FocusRegistry::access_key_matches`].
    pub fn access_key_matches(&self, key: char) -> Vec<WidgetId> {
        let key = normalize_access_key(key);
        self.entries
            .iter()
            .filter(|e| e.access_key == Some(key) && e.is_reachable() && self.in_active_scope(e))
            .map(|e| e.id)
            .collect()
    }

    fn move_access_key(&mut self, key: char) -> NavOutcome {
        let matches = self.access_key_matches(key);
        if matches.is_empty() {
            return NavOutcome::Unhandled;
        }
        let next = match self
            .focused
            .and_then(|id| matches.iter().position(|&x| x == id))
        {
            Some(i) => matches[(i + 1) % matches.len()],
            None => matches[0],
        };
        match self.set_focus(Some(next), FocusReason::AccessKey, FocusModality::Keyboard) {
            Some(change) => NavOutcome::Moved(change),
            // Single match already focused: still handled.
            None => NavOutcome::Trapped,
        }
    }

    // ---------- key routing ----------

    /// Route one navigation key. `rtl` mirrors Left/Right.
    ///
    /// Arrow policy: inside a roving group, Left/Right (or Up/Down
    /// for vertical groups — both axes are tried, group first)
    /// move within the group; otherwise arrows are spatial. This
    /// matches toolbars/tab lists (group) inside free-form pages
    /// (spatial) without the surface special-casing either.
    pub fn handle_key(&mut self, key: NavKey, rtl: bool) -> NavOutcome {
        match key {
            NavKey::Tab => self.cycle_tab(true),
            NavKey::ShiftTab => self.cycle_tab(false),
            NavKey::AccessKey(ch) => self.move_access_key(ch),
            NavKey::Arrow(dir) => {
                let dir = if rtl { dir.mirrored_rtl() } else { dir };
                let delta = match dir {
                    NavDirection::Right | NavDirection::Down => 1,
                    NavDirection::Left | NavDirection::Up => -1,
                };
                // Group first when the focused entry is in one and
                // the group is laid out along this axis (or is a
                // single row/column we cannot tell apart — then
                // both axes move in the group, like a list).
                if let Some(outcome) = self.move_in_group(delta, true) {
                    if matches!(outcome, NavOutcome::Moved(_)) {
                        return outcome;
                    }
                    // Single-member group: fall through to spatial.
                    if self
                        .focused
                        .and_then(|id| self.entry(id))
                        .and_then(|e| e.group)
                        .is_some_and(|g| self.group_members(g).len() > 1)
                    {
                        return outcome;
                    }
                }
                let _ = dir.is_horizontal();
                self.move_spatial(dir)
            }
            NavKey::Home | NavKey::End => {
                let first = key == NavKey::Home;
                if let Some(group) = self
                    .focused
                    .and_then(|id| self.entry(id))
                    .and_then(|e| e.group)
                {
                    let members = self.group_members(group);
                    if let Some(&target) = if first {
                        members.first()
                    } else {
                        members.last()
                    } {
                        return match self.set_focus(
                            Some(target),
                            FocusReason::HomeEnd,
                            FocusModality::Keyboard,
                        ) {
                            Some(change) => NavOutcome::Moved(change),
                            None => NavOutcome::Trapped,
                        };
                    }
                }
                let order = self.tab_order();
                let target = if first { order.first() } else { order.last() }.copied();
                match target {
                    Some(id) => match self.set_focus(
                        Some(id),
                        FocusReason::HomeEnd,
                        FocusModality::Keyboard,
                    ) {
                        Some(change) => NavOutcome::Moved(change),
                        None => NavOutcome::Trapped,
                    },
                    None => NavOutcome::Unhandled,
                }
            }
            NavKey::PageUp | NavKey::PageDown => {
                // Clamp before casting: page_jump is a pub usize,
                // and `usize::MAX as isize` is -1 (PageDown would
                // page *up*, or overflow outright).
                let jump = self.page_jump.clamp(1, 10_000) as isize;
                let delta = jump * if key == NavKey::PageDown { 1 } else { -1 };
                if let Some(outcome) = self.move_in_group(delta, false) {
                    return outcome;
                }
                // No group: page through the Tab order without wrap.
                let order = self.tab_order();
                if order.is_empty() {
                    return NavOutcome::Unhandled;
                }
                let pos = self
                    .focused
                    .and_then(|id| order.iter().position(|&x| x == id))
                    .unwrap_or(0) as isize;
                let next = pos.saturating_add(delta).clamp(0, order.len() as isize - 1);
                match self.set_focus(
                    Some(order[next as usize]),
                    FocusReason::PageJump,
                    FocusModality::Keyboard,
                ) {
                    Some(change) => NavOutcome::Moved(change),
                    None => NavOutcome::Trapped,
                }
            }
        }
    }
}

/// Case-fold an access key. ASCII-only folding made mnemonics
/// like Alt+É unreachable from Alt+é (and vice versa) in
/// non-English locales.
fn normalize_access_key(key: char) -> char {
    key.to_lowercase().next().unwrap_or(key)
}

fn span_overlap(a0: f32, a1: f32, b0: f32, b1: f32) -> f32 {
    (a1.min(b1) - a0.max(b0)).max(0.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(id: u32, x: f32, y: f32) -> FocusEntry {
        FocusEntry::new(WidgetId(id), Rect::new(x, y, 80.0, 32.0))
    }

    fn registry(ids: &[u32]) -> FocusRegistry {
        let mut reg = FocusRegistry::new();
        for (i, &id) in ids.iter().enumerate() {
            reg.register(entry(id, i as f32 * 100.0, 0.0));
        }
        reg
    }

    #[test]
    fn tab_order_positive_index_first_then_natural() {
        let mut reg = FocusRegistry::new();
        reg.register(entry(1, 0.0, 0.0));
        reg.register(entry(2, 100.0, 0.0).tab_index(2));
        reg.register(entry(3, 200.0, 0.0).tab_index(1));
        reg.register(entry(4, 300.0, 0.0).tab_index(-1)); // arrow-only
        reg.register(entry(5, 400.0, 0.0).enabled(false));
        reg.register(entry(6, 500.0, 0.0).visible(false));
        assert_eq!(reg.tab_order(), vec![WidgetId(3), WidgetId(2), WidgetId(1)]);
        assert_eq!(
            reg.handle_key(NavKey::Tab, false),
            NavOutcome::Moved(FocusChange {
                from: None,
                to: Some(WidgetId(3)),
                reason: FocusReason::Tab
            })
        );
        reg.handle_key(NavKey::Tab, false);
        reg.handle_key(NavKey::Tab, false);
        assert_eq!(reg.focused(), Some(WidgetId(1)));
        // Wraps.
        reg.handle_key(NavKey::Tab, false);
        assert_eq!(reg.focused(), Some(WidgetId(3)));
        // Shift+Tab from the first stop wraps to the last.
        reg.handle_key(NavKey::ShiftTab, false);
        assert_eq!(reg.focused(), Some(WidgetId(1)));
        // Programmatic focus can still reach tab_index -1.
        assert!(reg
            .focus(WidgetId(4), FocusModality::Programmatic)
            .is_some());
        // Disabled/hidden refuse focus.
        assert!(reg.focus(WidgetId(5), FocusModality::Keyboard).is_none());
        assert!(reg.focus(WidgetId(6), FocusModality::Keyboard).is_none());
    }

    #[test]
    fn non_wrapping_tab_traps_at_edges() {
        let mut reg = registry(&[1, 2]);
        reg.wrap_tab = false;
        reg.handle_key(NavKey::Tab, false);
        reg.handle_key(NavKey::Tab, false);
        assert_eq!(reg.focused(), Some(WidgetId(2)));
        assert_eq!(reg.handle_key(NavKey::Tab, false), NavOutcome::Trapped);
        reg.handle_key(NavKey::ShiftTab, false);
        assert_eq!(reg.handle_key(NavKey::ShiftTab, false), NavOutcome::Trapped);
    }

    #[test]
    fn modal_scope_traps_and_restores() {
        let mut reg = FocusRegistry::new();
        reg.register(entry(1, 0.0, 0.0));
        reg.register(entry(2, 100.0, 0.0));
        let dialog = ScopeId(7);
        reg.register(entry(10, 0.0, 100.0).scope(dialog));
        reg.register(entry(11, 100.0, 100.0).scope(dialog).enabled(false));
        reg.register(entry(12, 200.0, 100.0).scope(dialog));
        reg.focus(WidgetId(2), FocusModality::Keyboard);
        let change = reg.push_scope(dialog, true, None).unwrap();
        assert_eq!(change.to, Some(WidgetId(10)));
        assert_eq!(reg.modal_depth(), 1);
        // Tab cycles only inside the dialog, skipping disabled 11.
        reg.handle_key(NavKey::Tab, false);
        assert_eq!(reg.focused(), Some(WidgetId(12)));
        reg.handle_key(NavKey::Tab, false);
        assert_eq!(reg.focused(), Some(WidgetId(10)));
        // AT/programmatic focus cannot escape the modal scope.
        assert!(reg
            .focus(WidgetId(1), FocusModality::Programmatic)
            .is_none());
        // Pop restores the pre-dialog focus.
        let change = reg.pop_scope().unwrap();
        assert_eq!(change.to, Some(WidgetId(2)));
        assert_eq!(change.reason, FocusReason::ScopeRestore);
        // Restore target vanished while open: land on first stop.
        reg.push_scope(dialog, true, Some(WidgetId(12)));
        reg.unregister(WidgetId(2));
        let change = reg.pop_scope().unwrap();
        assert_eq!(change.to, Some(WidgetId(1)));
    }

    #[test]
    fn roving_group_is_one_tab_stop_and_arrows_move_inside() {
        let mut reg = FocusRegistry::new();
        reg.register(entry(1, 0.0, 0.0)); // search field
        let list = GroupId(50);
        for i in 0..4u32 {
            reg.register(entry(10 + i, 0.0, 50.0 + i as f32 * 36.0).group(list));
        }
        reg.register(entry(2, 0.0, 300.0)); // status button
        assert_eq!(
            reg.tab_order(),
            vec![WidgetId(1), WidgetId(10), WidgetId(2)]
        );
        reg.handle_key(NavKey::Tab, false);
        reg.handle_key(NavKey::Tab, false);
        assert_eq!(reg.focused(), Some(WidgetId(10)));
        reg.handle_key(NavKey::Arrow(NavDirection::Down), false);
        reg.handle_key(NavKey::Arrow(NavDirection::Down), false);
        assert_eq!(reg.focused(), Some(WidgetId(12)));
        // Tab leaves the group; Shift+Tab returns to the *active*
        // member, not the first.
        reg.handle_key(NavKey::Tab, false);
        assert_eq!(reg.focused(), Some(WidgetId(2)));
        reg.handle_key(NavKey::ShiftTab, false);
        assert_eq!(reg.focused(), Some(WidgetId(12)));
        // End/Home inside the group; arrows wrap.
        reg.handle_key(NavKey::End, false);
        assert_eq!(reg.focused(), Some(WidgetId(13)));
        reg.handle_key(NavKey::Arrow(NavDirection::Down), false);
        assert_eq!(reg.focused(), Some(WidgetId(10)));
        reg.handle_key(NavKey::Home, false);
        assert_eq!(reg.focused(), Some(WidgetId(10)));
        // PageDown clamps at the group end instead of wrapping.
        reg.page_jump = 10;
        reg.handle_key(NavKey::PageDown, false);
        assert_eq!(reg.focused(), Some(WidgetId(13)));
    }

    #[test]
    fn spatial_navigation_prefers_aligned_neighbours() {
        // 3x2 grid of cards.
        let mut reg = FocusRegistry::new();
        let mut id = 1;
        for row in 0..2 {
            for col in 0..3 {
                reg.register(FocusEntry::new(
                    WidgetId(id),
                    Rect::new(col as f32 * 120.0, row as f32 * 90.0, 100.0, 70.0),
                ));
                id += 1;
            }
        }
        reg.focus(WidgetId(1), FocusModality::Keyboard);
        reg.handle_key(NavKey::Arrow(NavDirection::Right), false);
        assert_eq!(reg.focused(), Some(WidgetId(2)));
        reg.handle_key(NavKey::Arrow(NavDirection::Down), false);
        assert_eq!(reg.focused(), Some(WidgetId(5)));
        reg.handle_key(NavKey::Arrow(NavDirection::Left), false);
        assert_eq!(reg.focused(), Some(WidgetId(4)));
        // Edge: no neighbour above the top row.
        reg.handle_key(NavKey::Arrow(NavDirection::Up), false);
        assert_eq!(reg.focused(), Some(WidgetId(1)));
        assert_eq!(
            reg.handle_key(NavKey::Arrow(NavDirection::Up), false),
            NavOutcome::Trapped
        );
        // RTL mirrors Left/Right.
        reg.handle_key(NavKey::Arrow(NavDirection::Left), true);
        assert_eq!(reg.focused(), Some(WidgetId(2)));
    }

    #[test]
    fn access_keys_cycle_duplicates() {
        let mut reg = FocusRegistry::new();
        reg.register(entry(1, 0.0, 0.0).access_key('o')); // Open
        reg.register(entry(2, 100.0, 0.0).access_key('s')); // Save
        reg.register(entry(3, 200.0, 0.0).access_key('O')); // Options
        assert_eq!(reg.access_key_matches('o').len(), 2);
        reg.handle_key(NavKey::AccessKey('o'), false);
        assert_eq!(reg.focused(), Some(WidgetId(1)));
        reg.handle_key(NavKey::AccessKey('o'), false);
        assert_eq!(reg.focused(), Some(WidgetId(3)));
        reg.handle_key(NavKey::AccessKey('o'), false);
        assert_eq!(reg.focused(), Some(WidgetId(1)));
        assert_eq!(
            reg.handle_key(NavKey::AccessKey('z'), false),
            NavOutcome::Unhandled
        );
    }

    #[test]
    fn focus_visible_modality_and_vanished_focus_repair() {
        let mut reg = registry(&[1, 2, 3]);
        reg.focus(WidgetId(2), FocusModality::Pointer);
        assert!(!reg.ring_visible(), "pointer focus hides the ring");
        reg.handle_key(NavKey::Tab, false);
        assert_eq!(reg.focused(), Some(WidgetId(3)));
        assert!(reg.ring_visible(), "keyboard focus shows the ring");
        // Disabling the focused entry advances focus, ring stays.
        let change = reg.register(entry(3, 200.0, 0.0).enabled(false)).unwrap();
        assert_eq!(change.reason, FocusReason::FocusedVanished);
        assert_eq!(change.to, Some(WidgetId(1)));
        // Removing everything clears focus instead of dangling.
        reg.unregister(WidgetId(1));
        reg.unregister(WidgetId(2));
        assert_eq!(reg.focused(), None);
        assert_eq!(reg.handle_key(NavKey::Tab, false), NavOutcome::Unhandled);
    }

    #[test]
    fn registry_builds_from_a11y_tree_with_groups_and_action_ids() {
        use crate::accessibility::A11yState;
        let row = |id: u64, name: &str, y: f32| {
            A11yNode::new(id, Role::ListItem, name, Rect::new(0.0, y, 200.0, 32.0))
                .action_id(format!("row:{name}"))
        };
        let tree = A11yNode::new(
            1,
            Role::Window,
            "CrabbyFiles",
            Rect::new(0.0, 0.0, 800.0, 600.0),
        )
        .children(vec![
            A11yNode::new(
                2,
                Role::TextField,
                "Search",
                Rect::new(0.0, 0.0, 300.0, 32.0),
            )
            .action_id("field.search"),
            A11yNode::new(3, Role::List, "Files", Rect::new(0.0, 40.0, 400.0, 200.0))
                .children(vec![row(4, "a.txt", 40.0), row(5, "b.txt", 76.0)]),
            A11yNode::new(6, Role::Button, "Delete", Rect::new(0.0, 260.0, 90.0, 32.0))
                .state(A11yState {
                    disabled: true,
                    ..Default::default()
                })
                .action_id("edit.delete"),
        ]);
        let mut reg = FocusRegistry::from_a11y_tree(&tree);
        // Search + one roving stop for the file list; the disabled
        // Delete button is not focusable in the tree at all.
        assert_eq!(reg.tab_order(), vec![WidgetId(2), WidgetId(4)]);
        assert!(reg.focus_by_action_id("row:b.txt").is_some());
        assert_eq!(reg.focused(), Some(WidgetId(5)));
        assert!(reg.focus_by_action_id("edit.delete").is_none());
        assert!(reg.focus_by_action_id("nope").is_none());
    }

    #[test]
    fn roving_group_tab_stop_lands_on_selected_member() {
        // Active tab / checked radio is the group's Tab stop
        // until arrows move the active member elsewhere.
        let mut reg = FocusRegistry::new();
        reg.register(entry(1, 0.0, 0.0));
        for i in 0..3u32 {
            reg.register(
                entry(10 + i, 100.0 + i as f32 * 100.0, 0.0)
                    .group(GroupId(7))
                    .selected(i == 2),
            );
        }
        reg.register(entry(2, 500.0, 0.0));
        assert_eq!(
            reg.tab_order(),
            vec![WidgetId(1), WidgetId(12), WidgetId(2)]
        );
        reg.handle_key(NavKey::Tab, false);
        reg.handle_key(NavKey::Tab, false);
        assert_eq!(reg.focused(), Some(WidgetId(12)));
    }

    #[test]
    fn vanished_focus_advances_to_successor_not_top() {
        let mut reg = registry(&[1, 2, 3, 4]);
        reg.focus(WidgetId(2), FocusModality::Keyboard);
        let change = reg.unregister(WidgetId(2)).unwrap();
        assert_eq!(change.to, Some(WidgetId(3)));
        // Disabling the focused entry also advances.
        let change = reg.register(entry(3, 200.0, 0.0).enabled(false)).unwrap();
        assert_eq!(change.to, Some(WidgetId(4)));
        // Vanishing at the end wraps to the first survivor.
        let change = reg.unregister(WidgetId(4)).unwrap();
        assert_eq!(change.to, Some(WidgetId(1)));
    }

    #[test]
    fn modal_tab_order_never_escapes_via_shared_group_id() {
        let mut reg = FocusRegistry::new();
        let group = GroupId(9);
        // Page group member is selected; dialog reuses the id.
        reg.register(entry(1, 0.0, 0.0).group(group).selected(true));
        reg.register(entry(2, 0.0, 40.0).group(group));
        let dialog = ScopeId(7);
        reg.register(entry(10, 0.0, 100.0).scope(dialog).group(group));
        reg.register(entry(11, 0.0, 140.0).scope(dialog).group(group));
        reg.push_scope(dialog, true, None);
        assert_eq!(reg.tab_order(), vec![WidgetId(10)]);
        reg.handle_key(NavKey::Tab, false);
        assert_eq!(reg.focused(), Some(WidgetId(10)));
        // With no modal scope active both groups are Tab stops
        // (surfaces unregister a closed dialog's entries).
        reg.pop_scope();
        assert_eq!(reg.tab_order(), vec![WidgetId(1), WidgetId(10)]);
    }

    #[test]
    fn pop_scope_never_restores_into_closed_dialog() {
        let mut reg = FocusRegistry::new();
        reg.register(entry(1, 0.0, 0.0));
        reg.register(entry(2, 100.0, 0.0));
        let dialog = ScopeId(7);
        reg.register(entry(10, 0.0, 100.0).scope(dialog));
        reg.focus(WidgetId(1), FocusModality::Keyboard);
        reg.push_scope(dialog, true, None);
        // Restore target gets re-registered into the dialog scope
        // while it is open (relayout bug); pop must not land there.
        reg.register(entry(1, 0.0, 0.0).scope(dialog));
        let change = reg.pop_scope().unwrap();
        assert_eq!(change.to, Some(WidgetId(2)));
    }

    #[test]
    fn access_keys_fold_unicode_and_page_jump_is_clamped() {
        let mut reg = FocusRegistry::new();
        reg.register(entry(1, 0.0, 0.0).access_key('\u{c9}')); // É
        reg.register(entry(2, 100.0, 0.0));
        assert_eq!(reg.access_key_matches('\u{e9}'), vec![WidgetId(1)]);
        reg.page_jump = usize::MAX;
        reg.focus(WidgetId(1), FocusModality::Keyboard);
        reg.handle_key(NavKey::PageDown, false);
        assert_eq!(reg.focused(), Some(WidgetId(2)), "PageDown pages down");
    }

    #[test]
    fn focus_by_action_id_skips_disabled_duplicate() {
        let mut reg = FocusRegistry::new();
        reg.register(entry(1, 0.0, 0.0).action_id("dup").enabled(false));
        reg.register(entry(2, 100.0, 0.0).action_id("dup"));
        assert!(reg.focus_by_action_id("dup").is_some());
        assert_eq!(reg.focused(), Some(WidgetId(2)));
        assert!(reg.diagnose().contains(&"duplicate-action-id"));
    }

    #[test]
    fn diagnose_flags_modal_without_stop_and_bad_bounds() {
        let mut reg = FocusRegistry::new();
        reg.register(entry(1, 0.0, 0.0));
        reg.register(FocusEntry::new(
            WidgetId(2),
            Rect::new(f32::NAN, 0.0, 10.0, 10.0),
        ));
        let dialog = ScopeId(3);
        reg.register(entry(10, 0.0, 0.0).scope(dialog).enabled(false));
        reg.push_scope(dialog, true, None);
        let codes = reg.diagnose();
        assert!(codes.contains(&"bounds-not-finite"), "{codes:?}");
        assert!(codes.contains(&"modal-scope-has-no-tab-stop"), "{codes:?}");
        // Spatial nav ignores the NaN-bounds entry.
        reg.pop_scope();
        reg.focus(WidgetId(1), FocusModality::Keyboard);
        assert_eq!(reg.spatial_neighbour(NavDirection::Right), None);
    }
    #[test]
    fn many_groups_tab_order_and_repair_stay_exact() {
        // 400 roving groups x 3 members; the selected (last)
        // member is each group's stop. Indexed tab_order must
        // return exactly those stops in registration order.
        let mut reg = FocusRegistry::new();
        for g in 0..400u32 {
            for m in 0..3u32 {
                let id = g * 3 + m + 1;
                reg.register(
                    entry(id, 0.0, id as f32 * 10.0)
                        .group(GroupId(g))
                        .selected(m == 2),
                );
            }
        }
        let order = reg.tab_order();
        assert_eq!(order.len(), 400);
        for (g, stop) in order.iter().enumerate() {
            assert_eq!(*stop, WidgetId(g as u32 * 3 + 3));
        }
        // Focus a non-stop member, Tab: maps to its group stop,
        // then advances to the next group's stop.
        reg.focus(WidgetId(4), FocusModality::Keyboard);
        reg.handle_key(NavKey::Tab, false);
        assert_eq!(reg.focused(), Some(WidgetId(9)));
        // Disabling the focused stop repairs to the next stop
        // at/after its old registration position.
        reg.focus(WidgetId(6), FocusModality::Keyboard);
        reg.register(
            entry(6, 0.0, 60.0)
                .group(GroupId(1))
                .selected(true)
                .enabled(false),
        );
        // Group 1's stop falls back to its first member (4),
        // which sits before the hint, so repair lands on the
        // next group whose stop is at/after the hint: group 2.
        assert_eq!(reg.focused(), Some(WidgetId(9)));
    }
}
