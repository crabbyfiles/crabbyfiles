//! Shell-depth model for window management: an accessibility /
//! focus-order tree over workspaces, monitors, windows and the
//! Alt-Tab task switcher, display-text sanitisation for names
//! that come from apps or persisted state, and validation
//! diagnostics over the whole WM model.
//!
//! Window titles, app names, workspace names and monitor names
//! are all externally influenced: an app chooses its own title,
//! EWMH desktop names come from the host window manager, and a
//! restored session file can contain anything. Those strings
//! must never carry terminal escapes, bidi overrides or
//! unbounded length into the shell UI, a screen reader, or the
//! agent snapshot, so every externally-sourced label passes
//! through [`sanitize_display_text`] before it is stored or
//! announced.
//!
//! PRIVACY: the tree describes only what the shell itself
//! shows — sanitised, length-capped window titles and app
//! names (as in the task switcher / workspace overview),
//! workspace and monitor names, and window state. It never
//! includes window contents, document paths beyond what a
//! title already shows, or any per-window data the overview
//! would not display. Node ids are positions, never raw
//! window ids or titles, so the ids themselves leak nothing.
//! The tree is a read-only description; it offers no focus,
//! move, switch or close action to anyone.

use crate::model::{AltTabSession, Geo, WindowState, Wm, MAX_WORKSPACES};

/// Longest label announced for any single WM element.
pub const MAX_LABEL_CHARS: usize = 80;
/// Longest stored window title (announcements cap further).
pub const MAX_TITLE_CHARS: usize = 256;
/// Longest stored app name.
pub const MAX_APP_CHARS: usize = 128;
/// Longest stored workspace name.
pub const MAX_WORKSPACE_NAME_CHARS: usize = 64;
/// Longest stored monitor name.
pub const MAX_MONITOR_NAME_CHARS: usize = 128;
/// Bound on accessibility-tree size, so a hostile restored
/// session with tens of thousands of windows cannot make a
/// screen reader (or an agent) ingest an unbounded tree. The
/// tree reports truncation instead of silently dropping nodes.
pub const MAX_ACCESS_NODES: usize = 256;
/// Largest plausible logical-pixel coordinate or dimension.
/// Geometry beyond this is treated as corrupt/hostile input
/// and clamped by [`Geo::sanitized`].
pub const MAX_COORDINATE: i32 = 1_000_000;

/// Strip control characters, bidi overrides/isolates and
/// zero-width characters, collapse whitespace runs to one
/// space, and cap the result at `max_chars` characters
/// (with an ellipsis when truncated). Pure and total: any
/// input, however hostile, yields a safe single-line label.
pub fn sanitize_display_text(text: &str, max_chars: usize) -> String {
    // No caller needs a label past this; a forged huge cap
    // must not turn the bounded scan into an unbounded one.
    let max_chars = max_chars.min(8192);
    let mut out = String::new();
    let mut chars = 0usize;
    let mut pending_space = false;
    // Bounded scan: a megabyte of hostile/space characters
    // past the cap is not walked to find printable text.
    for c in text
        .chars()
        .take(max_chars.saturating_mul(32).saturating_add(1024))
    {
        // Canonical extended set (proof105): the narrower list
        // missed Mongolian separators, deprecated formats,
        // braille blank and shorthand/musical format controls.
        // Proof8's musical format tail U+1D17B..=U+1D182 is
        // beyond the canonical set's U+1D17A end, so keep it.
        let hostile = c.is_control()
            || crate::rules::is_format_char(c)
            || matches!(c, '\u{1D17B}'..='\u{1D182}' | '\u{E0080}'..='\u{E00FF}');
        if c.is_whitespace() {
            pending_space = !out.is_empty();
            continue;
        }
        if hostile {
            continue;
        }
        if pending_space {
            if chars >= max_chars {
                // More printable text past the cap: mark the
                // truncation instead of looking complete
                // (proof22).
                if max_chars > 0 {
                    out.pop();
                    out.push('…');
                }
                return out;
            }
            out.push(' ');
            chars += 1;
            pending_space = false;
        }
        if chars >= max_chars {
            // Truncated: mark it, but stay within the cap.
            if max_chars > 0 {
                out.pop();
                out.push('…');
            }
            return out;
        }
        out.push(c);
        chars += 1;
    }
    out
}

/// True when `text` is already a safe single-line label of at
/// most `max_chars` characters (diagnostics use this to flag
/// names that had to be sanitised).
pub fn is_clean_label(text: &str, max_chars: usize) -> bool {
    let max_chars = max_chars.min(8192);
    // Bounded scan: a char is at most 4 bytes, so a longer
    // byte string is over the cap without walking it; the
    // char count itself stops at max_chars + 1.
    if text.len() > max_chars.saturating_mul(4) {
        return false;
    }
    text.chars().take(max_chars.saturating_add(1)).count() <= max_chars
        && sanitize_display_text(text, max_chars) == text
}

/// Cap on model entries any single shell read will scan.
/// Forged/restored models are pub state and can carry far
/// more than a real desktop (restore caps windows at 1024);
/// reads cap their input *before* building output so node
/// construction and diagnostics stay bounded work, and say
/// so (truncation node / `model-too-large`) instead of
/// silently presenting a prefix as the whole.
pub(crate) const MAX_SHELL_SCAN: usize = 8192;

impl Geo {
    /// Clamp hostile geometry into the plausible range:
    /// origins within ±[`MAX_COORDINATE`], dimensions within
    /// `1..=MAX_COORDINATE`. Applied to geometry arriving from
    /// apps (EWMH) or a restored session file so later layout
    /// arithmetic can never overflow or produce empty rects.
    pub fn sanitized(self) -> Geo {
        Geo::new(
            self.x.clamp(-MAX_COORDINATE, MAX_COORDINATE),
            self.y.clamp(-MAX_COORDINATE, MAX_COORDINATE),
            self.w.clamp(1, MAX_COORDINATE),
            self.h.clamp(1, MAX_COORDINATE),
        )
    }

    /// True when this rect is already inside the plausible
    /// range [`Geo::sanitized`] enforces.
    pub fn is_plausible(&self) -> bool {
        *self == self.sanitized()
    }
}

// ---------- accessibility / focus-order tree ----------

/// Role of a WM element, mirroring the semantics a screen
/// reader would announce.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccessRole {
    Status,
    WorkspaceTab,
    Monitor,
    Window,
}

impl AccessRole {
    pub fn label(self) -> &'static str {
        match self {
            AccessRole::Status => "status",
            AccessRole::WorkspaceTab => "workspace tab",
            AccessRole::Monitor => "monitor",
            AccessRole::Window => "window",
        }
    }
}

/// One node of the WM accessibility tree, in focus order.
#[derive(Clone, PartialEq, Eq)]
pub struct AccessNode {
    /// Stable id ("workspace:0", "window:2", ...). Positions,
    /// never window ids or titles, so ids leak nothing.
    pub id: String,
    pub role: AccessRole,
    pub label: String,
    pub value: String,
    pub detail: String,
    pub enabled: bool,
    /// Status/monitor text is announced but does not take focus.
    pub focusable: bool,
    /// Shown workspace, or the task-switcher cursor.
    pub selected: bool,
    /// The window holding keyboard focus, if this is it.
    pub focused: bool,
}

impl std::fmt::Debug for AccessNode {
    /// wm9: label/value/detail carry window titles and app
    /// names; a stray `{:?}` must not log them. The
    /// positional id, role and flags stay visible.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AccessNode")
            .field("id", &self.id)
            .field("role", &self.role)
            .field("label", &"<redacted>")
            .field("value", &"<redacted>")
            .field("detail", &"<redacted>")
            .field("enabled", &self.enabled)
            .field("focusable", &self.focusable)
            .field("selected", &self.selected)
            .field("focused", &self.focused)
            .finish()
    }
}

impl AccessNode {
    /// Full announcement a screen reader would speak.
    pub fn announcement(&self) -> String {
        // wm6: pub fields may be forged; sanitise on emit.
        let label = sanitize_display_text(&self.label, 128);
        let value = sanitize_display_text(&self.value, 128);
        let detail = sanitize_display_text(&self.detail, 256);
        // wm9: forged empty label/value must not announce
        // as ", window, " punctuation.
        let mut parts: Vec<&str> = Vec::new();
        if !label.is_empty() {
            parts.push(&label);
        }
        parts.push(self.role.label());
        if !value.is_empty() {
            parts.push(&value);
        }
        let mut out = parts.join(", ");
        if !detail.is_empty() {
            out.push_str(". ");
            out.push_str(&detail);
        }
        if !self.enabled {
            out.push_str(". Unavailable");
        }
        out
    }
}

#[allow(clippy::too_many_arguments)]
fn node(
    id: String,
    role: AccessRole,
    label: String,
    value: String,
    detail: String,
    enabled: bool,
    focusable: bool,
    selected: bool,
    focused: bool,
) -> AccessNode {
    AccessNode {
        id,
        role,
        label: sanitize_display_text(&label, MAX_LABEL_CHARS),
        value: sanitize_display_text(&value, MAX_LABEL_CHARS),
        detail: sanitize_display_text(&detail, MAX_LABEL_CHARS * 2),
        enabled,
        focusable,
        selected,
        focused,
    }
}

fn window_label(title: &str) -> String {
    let clean = sanitize_display_text(title, MAX_LABEL_CHARS);
    if clean.is_empty() {
        "Untitled window".into()
    } else {
        clean
    }
}

fn workspace_label(wm: &Wm, index: usize, name: &str) -> String {
    let clean = sanitize_display_text(name, MAX_LABEL_CHARS);
    if clean.is_empty() {
        let _ = wm;
        format!("Workspace {}", index + 1)
    } else {
        clean
    }
}

/// Accessibility tree for the WM surfaces in focus order:
/// status, workspace tabs, monitor status, then windows in
/// MRU (task-switcher) order — the same order Alt-Tab walks.
/// Windows on hidden workspaces and minimized windows stay in
/// the tree (the switcher shows them; focusing one restores /
/// switches to it), but only with the sanitised title/app the
/// switcher itself displays. The tree is capped at
/// [`MAX_ACCESS_NODES`]; overflow is reported by a final
/// truncation status node rather than dropped silently.
pub fn accessibility_tree(wm: &Wm) -> Vec<AccessNode> {
    // Bounded before building: cap every input slice first,
    // index once, never scan the whole model per node.
    let monitors = &wm.monitors[..wm.monitors.len().min(MAX_SHELL_SCAN)];
    let workspaces = &wm.workspaces[..wm.workspaces.len().min(MAX_SHELL_SCAN)];
    let windows = &wm.windows[..wm.windows.len().min(MAX_SHELL_SCAN)];
    // wm7: first record wins for duplicate ids, matching the
    // model/agent views (collect() kept the last twin, so the
    // tree could display a different record than verbs act on).
    let mut ws_index: std::collections::HashMap<u64, usize> = std::collections::HashMap::new();
    for (i, ws) in workspaces.iter().enumerate() {
        ws_index.entry(ws.id).or_insert(i);
    }
    let mut ws_counts: std::collections::HashMap<u64, (usize, usize)> =
        std::collections::HashMap::new();
    for w in windows {
        let e = ws_counts.entry(w.workspace).or_default();
        e.0 += 1;
        if w.urgent {
            e.1 += 1;
        }
    }
    let shown_ws: std::collections::HashSet<u64> = monitors.iter().map(|m| m.workspace).collect();
    let shown: Vec<String> = monitors
        .iter()
        .take(16)
        .filter_map(|m| ws_index.get(&m.workspace))
        .map(|&i| workspace_label(wm, i, &workspaces[i].name))
        .collect();
    let mut nodes = vec![node(
        "status:wm".into(),
        AccessRole::Status,
        "Window manager".into(),
        format!(
            "{} workspace(s), {} window(s), {} monitor(s)",
            wm.workspaces.len(),
            wm.windows.len(),
            wm.monitors.len()
        ),
        if shown.is_empty() {
            String::new()
        } else {
            format!("Showing {}", shown.join(", "))
        },
        true,
        false,
        false,
        false,
    )];
    // The cap bounds every node kind, not just windows:
    // forged workspaces/monitors are pub state too. Reserve
    // the final slot for the truncation status node.
    let mut truncated = wm.workspaces.len() > workspaces.len()
        || wm.monitors.len() > monitors.len()
        || wm.windows.len() > windows.len();
    for (i, ws) in workspaces.iter().enumerate() {
        if nodes.len() + 1 >= MAX_ACCESS_NODES {
            truncated = true;
            break;
        }
        let (win_count, urgent) = ws_counts.get(&ws.id).copied().unwrap_or_default();
        let is_shown = shown_ws.contains(&ws.id);
        nodes.push(node(
            format!("workspace:{i}"),
            AccessRole::WorkspaceTab,
            workspace_label(wm, i, &ws.name),
            if is_shown { "shown" } else { "hidden" }.into(),
            format!(
                "{} layout, {} window(s){}",
                ws.layout.label(),
                win_count,
                if urgent > 0 {
                    format!(", {urgent} demanding attention")
                } else {
                    String::new()
                }
            ),
            true,
            true,
            is_shown,
            false,
        ));
    }
    for (i, m) in monitors.iter().enumerate() {
        if nodes.len() + 1 >= MAX_ACCESS_NODES {
            truncated = true;
            break;
        }
        let ws_name = ws_index
            .get(&m.workspace)
            .map(|&pos| workspace_label(wm, pos, &workspaces[pos].name))
            .unwrap_or_else(|| "unknown workspace".into());
        nodes.push(node(
            format!("monitor:{i}"),
            AccessRole::Monitor,
            {
                let clean = sanitize_display_text(&m.name, MAX_LABEL_CHARS);
                if clean.is_empty() {
                    format!("Monitor {}", i + 1)
                } else {
                    clean
                }
            },
            if m.primary {
                "primary".into()
            } else {
                "secondary".into()
            },
            format!(
                "showing {}, {} by {}",
                ws_name,
                m.rect.w.clamp(0, MAX_COORDINATE),
                m.rect.h.clamp(0, MAX_COORDINATE)
            ),
            true,
            false,
            m.primary,
            false,
        ));
    }
    // Windows in MRU order, then any window the MRU forgot
    // (corrupt state) in model order, each at most once.
    // Both inputs are capped before the walk and lookups go
    // through an index, so this is linear in the cap, never
    // quadratic in a forged model.
    let mut win_by_id: std::collections::HashMap<u64, &crate::model::Window> =
        std::collections::HashMap::new();
    for w in windows {
        win_by_id.entry(w.id).or_insert(w);
    }
    let mut order: Vec<u64> = Vec::new();
    let mut seen_ids = std::collections::HashSet::new();
    for id in wm.mru[..wm.mru.len().min(MAX_SHELL_SCAN)]
        .iter()
        .chain(windows.iter().map(|w| &w.id))
    {
        if seen_ids.insert(*id) {
            order.push(*id);
        }
    }
    let total_windows = if wm.windows.len() > windows.len() {
        wm.windows.len()
    } else {
        order.iter().filter(|id| win_by_id.contains_key(id)).count()
    };
    let mut emitted = 0usize;
    for id in &order {
        let Some(w) = win_by_id.get(id).copied() else {
            continue;
        };
        // Reserve the last slot for a truncation node when
        // more windows remain than fit.
        if nodes.len() >= MAX_ACCESS_NODES
            || (nodes.len() + 1 >= MAX_ACCESS_NODES && (truncated || emitted + 1 < total_windows))
        {
            break;
        }
        let focused = wm.focused == Some(w.id);
        let value = if focused {
            "focused".to_string()
        } else if w.urgent {
            "demanding attention".to_string()
        } else {
            w.state.label().to_lowercase()
        };
        let ws_name = ws_index
            .get(&w.workspace)
            .map(|&pos| workspace_label(wm, pos, &workspaces[pos].name))
            .unwrap_or_else(|| "unknown workspace".into());
        let app = sanitize_display_text(&w.app, MAX_LABEL_CHARS);
        nodes.push(node(
            format!("window:{emitted}"),
            AccessRole::Window,
            window_label(&w.title),
            value,
            format!(
                "{}{}workspace {}, {}{}{}",
                app,
                if app.is_empty() { "" } else { ", " },
                ws_name,
                w.placement.label().to_lowercase(),
                if w.always_on_top {
                    ", always on top"
                } else {
                    ""
                },
                if w.sticky { ", on all workspaces" } else { "" }
            ),
            true,
            true,
            focused,
            focused,
        ));
        emitted += 1;
    }
    if emitted < total_windows || truncated {
        nodes.push(node(
            "status:truncated".into(),
            AccessRole::Status,
            "Window list truncated".into(),
            format!("{} of {} window(s) shown", emitted, total_windows),
            "Tree size is bounded; use the workspace overview for the rest".into(),
            true,
            false,
            false,
            false,
        ));
    }
    nodes
}

/// Accessibility tree for an in-progress Alt-Tab task
/// switcher: the frozen MRU order with the cursor marked.
/// Entries whose window has closed since the session began
/// are omitted and counted in the status detail; a cursor
/// index outside the order selects nothing rather than
/// panicking or wrapping silently.
pub fn task_switcher_tree(wm: &Wm, session: &AltTabSession) -> Vec<AccessNode> {
    let mut nodes = Vec::new();
    let mut missing = 0usize;
    let mut present = 0usize;
    let mut emitted = 0usize;
    // Cap both inputs before building; lookups via index.
    let windows = &wm.windows[..wm.windows.len().min(MAX_SHELL_SCAN)];
    let mut win_by_id: std::collections::HashMap<u64, &crate::model::Window> =
        std::collections::HashMap::new();
    for w in windows {
        win_by_id.entry(w.id).or_insert(w);
    }
    let order = &session.order[..session.order.len().min(MAX_SHELL_SCAN)];
    // wm9: the cursor names a window, not a slot in a
    // possibly-duplicated forged order; selection follows
    // the id so dedupe cannot lose or duplicate it.
    let selected_id = order.get(session.index).copied();
    let mut seen: std::collections::HashSet<u64> = std::collections::HashSet::new();
    for id in order {
        // wm9: duplicate order entries are one window, not
        // two switcher rows (the main tree already dedupes).
        if !seen.insert(*id) {
            continue;
        }
        let Some(w) = win_by_id.get(id).copied() else {
            missing += 1;
            continue;
        };
        present += 1;
        // wm9: keep counting present/missing past the node
        // cap instead of breaking, so the status count is
        // the real total and truncation is honest.
        if emitted + 1 >= MAX_ACCESS_NODES {
            continue;
        }
        let selected = selected_id == Some(*id);
        let app = sanitize_display_text(&w.app, MAX_LABEL_CHARS);
        nodes.push(node(
            format!("switcher:{emitted}"),
            AccessRole::Window,
            window_label(&w.title),
            if selected {
                "selected".into()
            } else {
                "not selected".into()
            },
            format!(
                "{}{}{}",
                app,
                if app.is_empty() { "" } else { ", " },
                w.state.label().to_lowercase()
            ),
            true,
            true,
            selected,
            wm.focused == Some(w.id),
        ));
        emitted += 1;
    }
    let truncated = session.order.len() > order.len() || present > emitted;
    nodes.insert(
        0,
        node(
            "status:switcher".into(),
            AccessRole::Status,
            "Task switcher".into(),
            format!("{present} window(s)"),
            format!(
                "{}{}",
                if missing > 0 {
                    format!("{missing} closed window(s) omitted. ")
                } else {
                    String::new()
                },
                if truncated {
                    "List truncated at the tree size bound"
                } else {
                    ""
                }
            ),
            true,
            false,
            false,
            false,
        ),
    );
    nodes
}

/// Where keyboard focus should land when a WM surface appears
/// or its state changes under the user: the focused window
/// (so focus is never silently moved), else the task-switcher
/// cursor, else a shown workspace tab, else the first
/// focusable node. An urgent window is deliberately *not*
/// preferred — demanding attention must not steal focus.
/// A node id focus may land on / return: tree ids are
/// short positional strings (`window:2`). wm9: a forged
/// node's megabyte/escape-laden id was cloned back raw
/// to callers (and terminals) by the focus helpers.
fn valid_node_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .chars()
            .all(|c| !c.is_whitespace() && !c.is_control() && !crate::rules::is_format_char(c))
}

pub fn initial_focus(nodes: &[AccessNode]) -> Option<String> {
    // Selected window first: in the task switcher that is the
    // cursor (which differs from the still-focused window);
    // in the main tree the selected window *is* the focused
    // one, so this also covers the no-focus-move rule.
    let nodes = &nodes[..nodes.len().min(MAX_SHELL_SCAN)];
    if let Some(n) = nodes.iter().find(|n| {
        n.focusable
            && n.enabled
            && n.selected
            && n.role == AccessRole::Window
            && valid_node_id(&n.id)
    }) {
        return Some(n.id.clone());
    }
    if let Some(n) = nodes
        .iter()
        .find(|n| n.focusable && n.enabled && n.focused && valid_node_id(&n.id))
    {
        return Some(n.id.clone());
    }
    if let Some(n) = nodes.iter().find(|n| {
        n.focusable
            && n.enabled
            && n.selected
            && n.role == AccessRole::WorkspaceTab
            && valid_node_id(&n.id)
    }) {
        return Some(n.id.clone());
    }
    nodes
        .iter()
        .find(|n| n.focusable && n.enabled && valid_node_id(&n.id))
        .map(|n| n.id.clone())
}

/// Next focusable node id after `current`, wrapping at both
/// ends. An unknown or non-focusable `current` starts from the
/// first (or last, moving backwards) focusable node. `None`
/// when nothing is focusable.
pub fn next_focus(nodes: &[AccessNode], current: Option<&str>, forward: bool) -> Option<String> {
    // Disabled nodes never take focus (proof21): a forged/
    // restored list must not park screen-reader focus on a
    // dead control announcement() calls "Unavailable".
    let nodes = &nodes[..nodes.len().min(MAX_SHELL_SCAN)];
    let focusable: Vec<&AccessNode> = nodes
        .iter()
        .filter(|n| n.focusable && n.enabled && valid_node_id(&n.id))
        .collect();
    if focusable.is_empty() {
        return None;
    }
    let pos = current.and_then(|id| focusable.iter().position(|n| n.id == id));
    let idx = match (pos, forward) {
        (Some(i), true) => (i + 1) % focusable.len(),
        (Some(0), false) => focusable.len() - 1,
        (Some(i), false) => i - 1,
        (None, true) => 0,
        (None, false) => focusable.len() - 1,
    };
    Some(focusable[idx].id.clone())
}

// ---------- validation diagnostics ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiagnosticSeverity {
    Error,
    Warning,
    Info,
}

impl DiagnosticSeverity {
    pub fn label(self) -> &'static str {
        match self {
            DiagnosticSeverity::Error => "error",
            DiagnosticSeverity::Warning => "warning",
            DiagnosticSeverity::Info => "info",
        }
    }
}

/// One validation finding. `code` is stable for tests/agents;
/// `message` is human text with counts only — never window
/// titles, app names, workspace names or raw ids.
#[derive(Clone, PartialEq, Eq)]
pub struct Diagnostic {
    pub severity: DiagnosticSeverity,
    pub code: &'static str,
    pub message: String,
}

impl std::fmt::Debug for Diagnostic {
    /// wm9: messages are counts-only by construction, but
    /// the field is pub/forgable; Debug shows severity and
    /// the stable code, never the message text.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Diagnostic")
            .field("severity", &self.severity)
            .field("code", &self.code)
            .field("message", &"<redacted>")
            .finish()
    }
}

fn diag(severity: DiagnosticSeverity, code: &'static str, message: String) -> Diagnostic {
    Diagnostic {
        severity,
        code,
        message,
    }
}

fn duplicate_count(ids: &[u64]) -> usize {
    // Hash set: forged/restored models can carry tens of
    // thousands of ids, and a linear scan per id made the
    // health check quadratic on exactly the hostile state
    // it exists to inspect. The scan itself is capped and
    // the set is never pre-sized from an uncapped length.
    let ids = &ids[..ids.len().min(MAX_SHELL_SCAN)];
    let mut seen = std::collections::HashSet::with_capacity(ids.len());
    ids.iter().filter(|id| !seen.insert(**id)).count()
}

/// Emit a count that is a true lower bound over the scanned
/// prefix (duplicates, bad geometry, ...): a positive count
/// is real even when the model was truncated, so it is
/// reported and marked partial.
fn partial_count_diag(
    out: &mut Vec<Diagnostic>,
    severity: DiagnosticSeverity,
    code: &'static str,
    count: usize,
    partial: bool,
    message: String,
) {
    if count > 0 {
        out.push(diag(
            severity,
            code,
            if partial {
                format!("{message} (partial count: scan truncated)")
            } else {
                message
            },
        ));
    }
}

/// Emit a reference count (orphans, dangling refs, missing
/// entries): when the referenced set was truncated, a
/// reference past the prefix is indistinguishable from a
/// dangling one, so report it as unknown under
/// `unknown_code` instead of asserting a false count.
#[allow(clippy::too_many_arguments)]
fn ref_count_diag(
    out: &mut Vec<Diagnostic>,
    severity: DiagnosticSeverity,
    code: &'static str,
    unknown_code: &'static str,
    count: usize,
    unknown: bool,
    message: String,
    unknown_message: String,
) {
    if count == 0 {
        return;
    }
    if unknown {
        out.push(diag(severity, unknown_code, unknown_message));
    } else {
        out.push(diag(severity, code, message));
    }
}

/// Validate WM state the way a shell health check would:
/// duplicate ids (within and across kinds, since ids share one
/// allocation space), orphan windows/monitors, focus pointing
/// at a closed/minimized/hidden window, MRU and z-order
/// integrity, implausible geometry, layout-config bounds and
/// unsanitised names. Read-only; never mutates the model.
pub fn diagnose(wm: &Wm) -> Vec<Diagnostic> {
    let mut out = Vec::new();
    // Cap every input before scanning: counts below cover
    // the scanned prefix, and an over-cap model is itself
    // an error finding rather than unbounded work.
    let windows = &wm.windows[..wm.windows.len().min(MAX_SHELL_SCAN)];
    let workspaces = &wm.workspaces[..wm.workspaces.len().min(MAX_SHELL_SCAN)];
    let monitors = &wm.monitors[..wm.monitors.len().min(MAX_SHELL_SCAN)];
    let mru = &wm.mru[..wm.mru.len().min(MAX_SHELL_SCAN)];
    let z_order = &wm.z_order[..wm.z_order.len().min(MAX_SHELL_SCAN)];
    let windows_truncated = windows.len() < wm.windows.len();
    let workspaces_truncated = workspaces.len() < wm.workspaces.len();
    let monitors_truncated = monitors.len() < wm.monitors.len();
    let mru_truncated = mru.len() < wm.mru.len();
    let z_truncated = z_order.len() < wm.z_order.len();
    if windows_truncated
        || workspaces_truncated
        || monitors_truncated
        || mru_truncated
        || z_truncated
    {
        out.push(diag(
            DiagnosticSeverity::Error,
            "model-too-large",
            format!(
                "Model exceeds the {MAX_SHELL_SCAN}-entry diagnostic scan bound; counts cover a prefix"
            ),
        ));
    }
    if workspaces.is_empty() {
        out.push(diag(
            DiagnosticSeverity::Error,
            "no-workspaces",
            "No workspaces exist".into(),
        ));
    }
    if wm.workspaces.len() > MAX_WORKSPACES {
        out.push(diag(
            DiagnosticSeverity::Error,
            "too-many-workspaces",
            format!(
                "{} workspaces exceed the limit of {MAX_WORKSPACES}",
                wm.workspaces.len()
            ),
        ));
    }
    if monitors.is_empty() {
        out.push(diag(
            DiagnosticSeverity::Error,
            "no-monitors",
            "No monitors exist".into(),
        ));
    }
    if windows.is_empty() {
        out.push(diag(
            DiagnosticSeverity::Info,
            "no-windows",
            "No windows are open".into(),
        ));
    }

    let win_ids: Vec<u64> = windows.iter().map(|w| w.id).collect();
    let ws_ids: Vec<u64> = workspaces.iter().map(|w| w.id).collect();
    let mon_ids: Vec<u64> = monitors.iter().map(|m| m.id).collect();
    for (ids, code, what, partial) in [
        (&win_ids, "duplicate-window-id", "window", windows_truncated),
        (
            &ws_ids,
            "duplicate-workspace-id",
            "workspace",
            workspaces_truncated,
        ),
        (
            &mon_ids,
            "duplicate-monitor-id",
            "monitor",
            monitors_truncated,
        ),
    ] {
        let dupes = duplicate_count(ids);
        partial_count_diag(
            &mut out,
            DiagnosticSeverity::Error,
            code,
            dupes,
            partial,
            format!("{dupes} duplicate {what} id(s)"),
        );
    }
    // Cross-kind duplicates counted directly from the
    // per-kind id sets (wm5): subtracting per-kind counts
    // from a capped combined count underflowed when the
    // combined prefix held only windows (8,192 windows +
    // a duplicated workspace panicked in debug).
    let cross = {
        let win_set: std::collections::HashSet<u64> = win_ids.iter().copied().collect();
        let ws_set2: std::collections::HashSet<u64> = ws_ids.iter().copied().collect();
        let mon_set2: std::collections::HashSet<u64> = mon_ids.iter().copied().collect();
        // wm9: count distinct shared ids; one id present
        // in all three kinds is one shared id, not three.
        win_set
            .intersection(&ws_set2)
            .chain(win_set.intersection(&mon_set2))
            .chain(ws_set2.intersection(&mon_set2))
            .collect::<std::collections::HashSet<_>>()
            .len()
    };
    partial_count_diag(
        &mut out,
        DiagnosticSeverity::Error,
        "duplicate-id-across-kinds",
        cross,
        windows_truncated || workspaces_truncated || monitors_truncated,
        format!("{cross} id(s) shared between windows, workspaces or monitors"),
    );

    let ws_set: std::collections::HashSet<u64> = ws_ids.iter().copied().collect();
    let mon_set: std::collections::HashSet<u64> = mon_ids.iter().copied().collect();
    let orphan_ws = windows
        .iter()
        .filter(|w| !ws_set.contains(&w.workspace))
        .count();
    ref_count_diag(
        &mut out,
        DiagnosticSeverity::Error,
        "orphan-window-workspace",
        "orphan-window-workspace-unknown",
        orphan_ws,
        workspaces_truncated,
        format!("{orphan_ws} window(s) reference a missing workspace"),
        format!(
            "{orphan_ws} scanned window(s) reference a workspace outside the scanned prefix; whether it is missing is unknown"
        ),
    );
    let orphan_mon = windows
        .iter()
        .filter(|w| !mon_set.contains(&w.monitor))
        .count();
    ref_count_diag(
        &mut out,
        DiagnosticSeverity::Error,
        "orphan-window-monitor",
        "orphan-window-monitor-unknown",
        orphan_mon,
        monitors_truncated,
        format!("{orphan_mon} window(s) reference a missing monitor"),
        format!(
            "{orphan_mon} scanned window(s) reference a monitor outside the scanned prefix; whether it is missing is unknown"
        ),
    );
    let mon_missing_ws = monitors
        .iter()
        .filter(|m| !ws_set.contains(&m.workspace))
        .count();
    ref_count_diag(
        &mut out,
        DiagnosticSeverity::Error,
        "monitor-workspace-missing",
        "monitor-workspace-missing-unknown",
        mon_missing_ws,
        workspaces_truncated,
        format!("{mon_missing_ws} monitor(s) show a missing workspace"),
        format!(
            "{mon_missing_ws} scanned monitor(s) show a workspace outside the scanned prefix; whether it is missing is unknown"
        ),
    );
    let shown: Vec<u64> = monitors.iter().map(|m| m.workspace).collect();
    if duplicate_count(&shown) > 0 {
        out.push(diag(
            DiagnosticSeverity::Warning,
            "workspace-shown-on-multiple-monitors",
            "A workspace is shown on more than one monitor".into(),
        ));
    }
    let primaries = monitors.iter().filter(|m| m.primary).count();
    if !monitors.is_empty() && primaries == 0 && !monitors_truncated {
        out.push(diag(
            DiagnosticSeverity::Warning,
            "no-primary-monitor",
            "No monitor is marked primary".into(),
        ));
    }
    partial_count_diag(
        &mut out,
        DiagnosticSeverity::Warning,
        "multiple-primary-monitors",
        if primaries > 1 { primaries } else { 0 },
        monitors_truncated,
        format!("{primaries} monitors are marked primary"),
    );

    // Visibility within the scanned prefix only: the
    // model's is_visible scans every monitor, and a monitor
    // past the prefix must read as unknown, not invisible.
    // First record wins for a duplicated monitor id,
    // matching model/tree views (collect kept the last).
    let mut mon_by_id: std::collections::HashMap<u64, &crate::model::Monitor> =
        std::collections::HashMap::new();
    for m in monitors {
        mon_by_id.entry(m.id).or_insert(m);
    }
    let visible_in_prefix = |w: &crate::model::Window| -> Option<bool> {
        if w.state == WindowState::Minimized {
            return Some(false);
        }
        match mon_by_id.get(&w.monitor) {
            Some(m) => Some(w.sticky || m.workspace == w.workspace),
            None if monitors_truncated => None,
            None => Some(false),
        }
    };
    match wm.focused {
        Some(id) => match windows.iter().find(|w| w.id == id) {
            None if windows_truncated => out.push(diag(
                DiagnosticSeverity::Warning,
                "focused-window-unknown",
                "Focus points outside the scanned window prefix; whether that window exists is unknown"
                    .into(),
            )),
            None => out.push(diag(
                DiagnosticSeverity::Error,
                "focused-window-missing",
                "Focus points at a window that does not exist".into(),
            )),
            Some(w) => {
                if w.state == WindowState::Minimized {
                    out.push(diag(
                        DiagnosticSeverity::Warning,
                        "focused-window-minimized",
                        "The focused window is minimized".into(),
                    ));
                } else if visible_in_prefix(w) == Some(false) {
                    out.push(diag(
                        DiagnosticSeverity::Warning,
                        "focused-window-not-visible",
                        "The focused window is not on a shown workspace".into(),
                    ));
                }
                if w.urgent {
                    out.push(diag(
                        DiagnosticSeverity::Warning,
                        "urgent-focused-window",
                        "The focused window is still marked as demanding attention".into(),
                    ));
                }
            }
        },
        None => {
            if windows
                .iter()
                .any(|w| visible_in_prefix(w) == Some(true))
            {
                out.push(diag(
                    DiagnosticSeverity::Info,
                    "no-focused-window",
                    "Visible windows exist but none holds focus".into(),
                ));
            }
        }
    }

    let win_set: std::collections::HashSet<u64> = win_ids.iter().copied().collect();
    for (
        list,
        list_truncated,
        dangling_code,
        dangling_unknown,
        dupe_code,
        missing_code,
        missing_unknown,
        what,
    ) in [
        (
            mru,
            mru_truncated,
            "mru-dangling-ref",
            "mru-dangling-ref-unknown",
            "mru-duplicate-ref",
            "mru-missing-window",
            "mru-missing-window-unknown",
            "MRU list",
        ),
        (
            z_order,
            z_truncated,
            "z-order-dangling-ref",
            "z-order-dangling-ref-unknown",
            "z-order-duplicate-ref",
            "z-order-missing-window",
            "z-order-missing-window-unknown",
            "z-order",
        ),
    ] {
        let list_set: std::collections::HashSet<u64> = list.iter().copied().collect();
        let dangling = list.iter().filter(|id| !win_set.contains(id)).count();
        ref_count_diag(
            &mut out,
            DiagnosticSeverity::Warning,
            dangling_code,
            dangling_unknown,
            dangling,
            windows_truncated,
            format!("{what} references {dangling} missing window(s)"),
            format!(
                "{what} references {dangling} window(s) outside the scanned prefix; whether they are missing is unknown"
            ),
        );
        let dupes = duplicate_count(list);
        partial_count_diag(
            &mut out,
            DiagnosticSeverity::Warning,
            dupe_code,
            dupes,
            list_truncated,
            format!("{what} contains {dupes} duplicate entr(ies)"),
        );
        let missing = win_ids.iter().filter(|id| !list_set.contains(id)).count();
        ref_count_diag(
            &mut out,
            DiagnosticSeverity::Warning,
            missing_code,
            missing_unknown,
            missing,
            list_truncated,
            format!("{missing} window(s) are missing from the {what}"),
            format!(
                "{missing} scanned window(s) are absent from the scanned {what} prefix; whether they are missing from the whole list is unknown"
            ),
        );
    }

    let bad_window_geo = windows
        .iter()
        .filter(|w| !w.rect.is_plausible() || !w.restore_rect.is_plausible())
        .count();
    partial_count_diag(
        &mut out,
        DiagnosticSeverity::Warning,
        "invalid-window-geometry",
        bad_window_geo,
        windows_truncated,
        format!("{bad_window_geo} window(s) have implausible geometry"),
    );
    let bad_min = windows
        .iter()
        .filter(|w| {
            w.min_w < 0 || w.min_h < 0 || w.min_w > MAX_COORDINATE || w.min_h > MAX_COORDINATE
        })
        .count();
    partial_count_diag(
        &mut out,
        DiagnosticSeverity::Warning,
        "invalid-window-min-size",
        bad_min,
        windows_truncated,
        format!("{bad_min} window(s) have an implausible minimum size"),
    );
    let bad_monitor_geo = monitors
        .iter()
        .filter(|m| !m.rect.is_plausible() || !m.work_area.is_plausible())
        .count();
    partial_count_diag(
        &mut out,
        DiagnosticSeverity::Warning,
        "invalid-monitor-geometry",
        bad_monitor_geo,
        monitors_truncated,
        format!("{bad_monitor_geo} monitor(s) have implausible geometry"),
    );
    let work_outside = monitors
        .iter()
        .filter(|m| {
            m.rect.is_plausible()
                && m.work_area.is_plausible()
                && (m.work_area.x < m.rect.x
                    || m.work_area.y < m.rect.y
                    || m.work_area.right() > m.rect.right()
                    || m.work_area.bottom() > m.rect.bottom())
        })
        .count();
    partial_count_diag(
        &mut out,
        DiagnosticSeverity::Warning,
        "work-area-outside-monitor",
        work_outside,
        monitors_truncated,
        format!("{work_outside} monitor work area(s) extend outside the monitor"),
    );
    let bad_scale = monitors
        .iter()
        .filter(|m| !(250..=4000).contains(&m.scale_milli))
        .count();
    partial_count_diag(
        &mut out,
        DiagnosticSeverity::Warning,
        "invalid-monitor-scale",
        bad_scale,
        monitors_truncated,
        format!("{bad_scale} monitor(s) have an implausible scale factor"),
    );
    let cfg = wm.layout_cfg;
    // Gap bounds match persist's restore/save range (64):
    // a larger gap would be clamped on restore, so it is
    // out of range here too, not silently healthy.
    if !(0..=64).contains(&cfg.gap)
        || !(0..=64).contains(&cfg.outer_gap)
        || !(100..=900).contains(&cfg.master_ratio_milli)
        || !(1..=8).contains(&cfg.master_count)
    {
        out.push(diag(
            DiagnosticSeverity::Warning,
            "invalid-layout-config",
            "Layout gaps, master ratio or master count are out of range and will be clamped".into(),
        ));
    }
    let bad_prev = windows
        .iter()
        .filter(|w| w.prev_state == WindowState::Minimized)
        .count();
    partial_count_diag(
        &mut out,
        DiagnosticSeverity::Warning,
        "invalid-prev-state",
        bad_prev,
        windows_truncated,
        format!("{bad_prev} window(s) would restore into the minimized state"),
    );

    if workspaces
        .iter()
        .any(|ws| sanitize_display_text(&ws.name, MAX_WORKSPACE_NAME_CHARS).is_empty())
    {
        out.push(diag(
            DiagnosticSeverity::Warning,
            "empty-workspace-name",
            "A workspace has an empty or invisible name".into(),
        ));
    }
    if monitors
        .iter()
        .any(|m| sanitize_display_text(&m.name, MAX_MONITOR_NAME_CHARS).is_empty())
    {
        out.push(diag(
            DiagnosticSeverity::Warning,
            "empty-monitor-name",
            "A monitor has an empty or invisible name".into(),
        ));
    }
    let unsanitised = windows.iter().any(|w| {
        !is_clean_label(&w.title, MAX_TITLE_CHARS) || !is_clean_label(&w.app, MAX_APP_CHARS)
    }) || workspaces
        .iter()
        .any(|ws| !is_clean_label(&ws.name, MAX_WORKSPACE_NAME_CHARS))
        || monitors
            .iter()
            .any(|m| !is_clean_label(&m.name, MAX_MONITOR_NAME_CHARS));
    if unsanitised {
        out.push(diag(
            DiagnosticSeverity::Warning,
            "unsanitised-label",
            "A window, workspace or monitor label needed sanitising before display".into(),
        ));
    }
    let untitled = windows
        .iter()
        .filter(|w| sanitize_display_text(&w.title, MAX_TITLE_CHARS).is_empty())
        .count();
    partial_count_diag(
        &mut out,
        DiagnosticSeverity::Info,
        "untitled-windows",
        untitled,
        windows_truncated,
        format!("{untitled} window(s) have no title"),
    );
    let urgent = windows.iter().filter(|w| w.urgent).count();
    partial_count_diag(
        &mut out,
        DiagnosticSeverity::Info,
        "urgent-windows",
        urgent,
        windows_truncated,
        format!("{urgent} window(s) demand attention"),
    );
    out
}

/// True when no error-severity diagnostic is present.
pub fn is_healthy(diagnostics: &[Diagnostic]) -> bool {
    // wm9: diagnose() emits a bounded list; an over-cap
    // forged list is not scanned whole and is not healthy.
    diagnostics.len() <= MAX_SHELL_SCAN
        && !diagnostics
            .iter()
            .any(|d| d.severity == DiagnosticSeverity::Error)
}

#[cfg(test)]
mod tests {

    #[test]
    fn proof8_diagnose_forged_counts_stay_linear() {
        let mut wm = crate::model::demo_wm();
        let base = wm.windows[0].clone();
        wm.windows.clear();
        wm.mru.clear();
        wm.z_order.clear();
        for i in 0..30_000u64 {
            let mut w = base.clone();
            w.id = 1_000_000 + i;
            wm.windows.push(w);
            wm.mru.push(1_000_000 + i);
            wm.z_order.push(1_000_000 + i);
        }
        let started = std::time::Instant::now();
        let diags = diagnose(&wm);
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "diagnose took {:?}",
            started.elapsed()
        );
        assert!(!diags.iter().any(|d| d.code.contains("duplicate")));
    }

    #[test]
    fn proof8_sanitiser_covers_deprecated_format_blocks() {
        assert_eq!(
            sanitize_display_text(
                "a\u{206a}b\u{180b}c\u{1bca0}d\u{1d173}e\u{13430}f\u{fff0}g",
                80
            ),
            "abcdefg"
        );
        assert!(!is_clean_label("Fire\u{206a}fox", 80));
    }
    use super::*;
    use crate::model::{demo_wm, LayoutKind};

    #[test]
    fn sanitize_strips_hostile_label_characters() {
        assert_eq!(
            sanitize_display_text("  Documents\t—\nFiles  ", 80),
            "Documents — Files"
        );
        assert_eq!(
            sanitize_display_text("a\u{202E}b\u{200B}c\u{1B}[31m", 80),
            "abc[31m"
        );
        assert_eq!(sanitize_display_text("\u{FEFF}\u{2066}x\u{2069}", 80), "x");
        assert_eq!(sanitize_display_text("a\u{E0041}b\u{00AD}c", 80), "abc");
        let long = "x".repeat(500);
        let capped = sanitize_display_text(&long, 10);
        assert_eq!(capped.chars().count(), 10);
        assert!(capped.ends_with('…'));
        // Multi-byte characters cap on char boundaries.
        let emoji = "🦀".repeat(50);
        assert_eq!(sanitize_display_text(&emoji, 5).chars().count(), 5);
        assert_eq!(sanitize_display_text("anything", 0), "");
        assert!(is_clean_label("1 · Code", 80));
        assert!(!is_clean_label("a\u{202E}b", 80));
        assert!(!is_clean_label("two  spaces", 80));
    }

    #[test]
    fn geo_sanitized_clamps_hostile_values() {
        let g = Geo::new(i32::MIN, i32::MAX, -5, i32::MAX).sanitized();
        assert_eq!(
            g,
            Geo::new(-MAX_COORDINATE, MAX_COORDINATE, 1, MAX_COORDINATE)
        );
        assert!(g.is_plausible());
        assert!(!Geo::new(0, 0, 0, 10).is_plausible());
        assert!(Geo::new(-1920, 0, 1920, 1080).is_plausible());
    }

    #[test]
    fn tree_order_focus_and_title_privacy() {
        let mut wm = demo_wm();
        // A hostile title must be announced sanitised and capped.
        let first = wm.windows[0].id;
        wm.window_mut(first).unwrap().title = format!("evil\u{202E}\u{1B}[31m {}", "x".repeat(300));
        let nodes = accessibility_tree(&wm);
        assert_eq!(nodes[0].id, "status:wm");
        assert!(!nodes[0].focusable);
        assert!(nodes.iter().any(|n| n.role == AccessRole::WorkspaceTab));
        assert!(nodes
            .iter()
            .any(|n| n.role == AccessRole::Monitor && !n.focusable));
        let windows: Vec<&AccessNode> = nodes
            .iter()
            .filter(|n| n.role == AccessRole::Window)
            .collect();
        assert_eq!(windows.len(), wm.windows.len());
        for n in &windows {
            assert!(n.label.chars().count() <= MAX_LABEL_CHARS);
            assert!(!n.label.contains('\u{202E}'));
            assert!(!n.announcement().contains('\u{1B}'));
        }
        // Exactly one focused node, and it is the safe default.
        let focused: Vec<&&AccessNode> = windows.iter().filter(|n| n.focused).collect();
        assert_eq!(focused.len(), 1);
        assert_eq!(
            initial_focus(&nodes).as_deref(),
            Some(focused[0].id.as_str())
        );
        // Focus walks focusable nodes only and wraps.
        let first_focusable = next_focus(&nodes, None, true).unwrap();
        assert_eq!(first_focusable, "workspace:0");
        let last = next_focus(&nodes, Some(&first_focusable), false).unwrap();
        assert_eq!(
            next_focus(&nodes, Some(&last), true).unwrap(),
            first_focusable
        );
        assert_eq!(next_focus(&[], None, true), None);
        // Node ids carry no titles.
        assert!(nodes.iter().all(|n| !n.id.contains("evil")));
    }

    #[test]
    fn tree_is_bounded_and_reports_truncation() {
        let mut wm = Wm::new();
        let ws = wm.workspaces[0].id;
        let mon = wm.primary_monitor().unwrap().id;
        wm.set_layout(ws, LayoutKind::Floating).unwrap();
        for i in 0..(MAX_ACCESS_NODES + 40) {
            wm.add_window(&format!("Window {i}"), "App", ws, mon)
                .unwrap();
        }
        let nodes = accessibility_tree(&wm);
        assert!(nodes.len() <= MAX_ACCESS_NODES, "{}", nodes.len());
        assert_eq!(nodes.last().unwrap().id, "status:truncated");
    }

    #[test]
    fn switcher_tree_marks_cursor_and_skips_closed() {
        let mut wm = demo_wm();
        let mut session = wm.alt_tab_begin(false);
        let cursor = session.selected().unwrap();
        // Close a non-cursor entry: it is omitted, not announced.
        let victim = *session.order.last().unwrap();
        if victim != cursor {
            wm.close_window(victim).unwrap();
        }
        let nodes = task_switcher_tree(&wm, &session);
        assert_eq!(nodes[0].id, "status:switcher");
        let selected: Vec<&AccessNode> = nodes.iter().filter(|n| n.selected).collect();
        assert_eq!(selected.len(), 1);
        assert_eq!(
            initial_focus(&nodes).as_deref(),
            Some(selected[0].id.as_str())
        );
        // A corrupt cursor index selects nothing, never panics.
        session.index = usize::MAX;
        let nodes = task_switcher_tree(&wm, &session);
        assert!(nodes.iter().all(|n| !n.selected));
    }

    #[test]
    fn diagnostics_healthy_demo_and_broken_state() {
        let wm = demo_wm();
        let diags = diagnose(&wm);
        assert!(is_healthy(&diags), "{diags:?}");

        let mut wm = demo_wm();
        wm.focused = Some(999_999);
        wm.mru.push(888_888);
        wm.z_order.remove(0);
        wm.windows[0].workspace = 777_777;
        wm.windows[1].rect = Geo::new(i32::MAX, 0, -10, 0);
        wm.windows[2].title = "bad\u{202E}title".into();
        wm.workspaces[0].name = "\u{200B}".into();
        wm.monitors[1].workspace = wm.monitors[0].workspace;
        wm.monitors[1].primary = true;
        wm.layout_cfg.gap = -5;
        let diags = diagnose(&wm);
        assert!(!is_healthy(&diags));
        for code in [
            "focused-window-missing",
            "mru-dangling-ref",
            "z-order-missing-window",
            "orphan-window-workspace",
            "invalid-window-geometry",
            "unsanitised-label",
            "empty-workspace-name",
            "workspace-shown-on-multiple-monitors",
            "multiple-primary-monitors",
            "invalid-layout-config",
        ] {
            assert!(
                diags.iter().any(|d| d.code == code),
                "missing {code}: {diags:?}"
            );
        }
        // Messages carry counts/codes only, never titles or names.
        let text = format!("{diags:?}");
        assert!(!text.contains("bad"));
        assert!(!text.contains("999999"));
    }

    #[test]
    fn diagnostics_duplicate_and_cross_kind_ids() {
        let mut wm = demo_wm();
        let dupe = wm.windows[0].clone();
        wm.windows.push(dupe);
        wm.workspaces[0].id = wm.windows[1].id;
        let diags = diagnose(&wm);
        assert!(diags.iter().any(|d| d.code == "duplicate-window-id"));
        assert!(diags.iter().any(|d| d.code == "duplicate-id-across-kinds"));
    }
}

#[cfg(test)]
mod proof7b_tests {
    use super::*;
    #[test]
    fn proof7_accessibility_tree_cap_bounds_forged_workspaces() {
        let mut wm = Wm::new();
        let base = wm.workspaces[0].clone();
        for i in 0..10_000u64 {
            let mut ws = base.clone();
            ws.id = 100_000 + i;
            wm.workspaces.push(ws);
        }
        let nodes = accessibility_tree(&wm);
        assert!(nodes.len() <= MAX_ACCESS_NODES + 1, "{} nodes", nodes.len());
    }
}

#[cfg(test)]
mod proof21_tests {
    use super::*;
    fn node(id: &str, role: AccessRole, enabled: bool, selected: bool) -> AccessNode {
        AccessNode {
            id: id.into(),
            role,
            label: id.into(),
            value: String::new(),
            detail: String::new(),
            enabled,
            focusable: true,
            selected,
            focused: false,
        }
    }
    #[test]
    fn proof21_a11y_focus_never_lands_on_disabled_node() {
        let nodes = vec![
            node("window:0", AccessRole::Window, false, true),
            node("workspace:0", AccessRole::WorkspaceTab, true, true),
        ];
        assert_eq!(initial_focus(&nodes).as_deref(), Some("workspace:0"));
        assert_eq!(
            next_focus(&nodes, Some("workspace:0"), true).as_deref(),
            Some("workspace:0")
        );
        assert_eq!(
            next_focus(&nodes, None, false).as_deref(),
            Some("workspace:0")
        );
    }
}

#[cfg(test)]
mod proof22_tests {
    use super::*;
    #[test]
    fn proof22_sanitise_hostile_prefix_does_not_erase_text() {
        let s = sanitize_display_text(&format!("{}Secret", "\u{200b}".repeat(400)), 80);
        assert_eq!(s, "Secret");
        let t = sanitize_display_text(&format!("{} y", "x".repeat(80)), 80);
        assert!(t.ends_with('…'), "truncation unmarked: {t:?}");
    }
}

#[cfg(test)]
mod proof23_tests {
    use super::*;
    #[test]
    fn proof23_sanitise_tag_and_format_holes() {
        assert_eq!(sanitize_display_text("a\u{2065}b\u{e0080}c", 80), "abc");
    }
}

#[cfg(test)]
mod proof105_tests {
    use super::*;
    #[test]
    fn proof105_sanitize_display_canonical_set() {
        let out = sanitize_display_text("A\u{180b}B\u{206a}C\u{2800}D\u{1bca0}E\u{1d173}F", 64);
        assert_eq!(out, "ABCDEF");
    }
}

#[cfg(test)]
mod wm3_tests {
    use super::*;
    #[test]
    fn wm3_is_clean_label_bounded_scan() {
        assert!(is_clean_label("Code", 64));
        assert!(!is_clean_label(&"x".repeat(1_000_000), 64));
        assert!(!is_clean_label(&"\u{1f600}".repeat(100), 64));
        assert!(is_clean_label(&"\u{1f600}".repeat(64), 64));
    }
    #[test]
    fn wm3_forged_huge_model_reads_stay_bounded_and_say_so() {
        let mut wm = crate::model::demo_wm();
        let base = wm.windows[0].clone();
        for i in 0..30_000u64 {
            let mut w = base.clone();
            w.id = 2_000_000 + i;
            wm.windows.push(w);
            wm.mru.push(2_000_000 + i);
        }
        let started = std::time::Instant::now();
        let nodes = accessibility_tree(&wm);
        assert!(nodes.len() <= MAX_ACCESS_NODES, "{}", nodes.len());
        assert_eq!(nodes.last().unwrap().id, "status:truncated");
        let session = crate::model::AltTabSession {
            order: wm.mru.clone(),
            index: 0,
        };
        let switcher = task_switcher_tree(&wm, &session);
        assert!(switcher.len() <= MAX_ACCESS_NODES);
        let diags = diagnose(&wm);
        assert!(
            diags.iter().any(|d| d.code == "model-too-large"),
            "{diags:?}"
        );
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "bounded reads took {:?}",
            started.elapsed()
        );
    }
}

#[cfg(test)]
mod wm4_tests {
    use super::*;
    #[test]
    fn wm4_diagnose_truncated_refs_unknown_not_false_dangling() {
        let mut wm = crate::model::demo_wm();
        let base = wm.windows[0].clone();
        wm.windows.clear();
        wm.mru.clear();
        wm.z_order.clear();
        wm.focused = None;
        // More windows than the scan cap; MRU/z-order lead
        // with a window past the scanned prefix, which must
        // read as unknown, never as a dangling reference.
        for i in 0..(MAX_SHELL_SCAN as u64 + 10) {
            let mut w = base.clone();
            w.id = 3_000_000 + i;
            wm.windows.push(w);
        }
        let past_prefix = 3_000_000 + MAX_SHELL_SCAN as u64 + 5;
        wm.mru.push(past_prefix);
        wm.z_order.push(past_prefix);
        wm.focused = Some(past_prefix);
        let diags = diagnose(&wm);
        for code in [
            "mru-dangling-ref",
            "z-order-dangling-ref",
            "focused-window-missing",
            "orphan-window-workspace",
            "orphan-window-monitor",
        ] {
            assert!(
                !diags.iter().any(|d| d.code == code),
                "false {code}: {diags:?}"
            );
        }
        for code in [
            "model-too-large",
            "mru-dangling-ref-unknown",
            "z-order-dangling-ref-unknown",
            "focused-window-unknown",
        ] {
            assert!(diags.iter().any(|d| d.code == code), "missing {code}");
        }
        // A genuinely dangling ref in a complete model is
        // still reported as dangling.
        let mut wm = crate::model::demo_wm();
        wm.mru.push(999_999);
        let diags = diagnose(&wm);
        assert!(diags.iter().any(|d| d.code == "mru-dangling-ref"));
        assert!(!diags.iter().any(|d| d.code == "mru-dangling-ref-unknown"));
    }
    #[test]
    fn wm4_empty_monitor_name_and_gap_limit_match_persist() {
        let mut wm = crate::model::demo_wm();
        wm.monitors[0].name = "\u{200b}".into();
        let diags = diagnose(&wm);
        assert!(
            diags.iter().any(|d| d.code == "empty-monitor-name"),
            "{diags:?}"
        );
        // Gap 64 is persist's restore limit; 65+ is invalid
        // here too (was silently healthy up to 256).
        let mut wm = crate::model::demo_wm();
        wm.layout_cfg.gap = 64;
        wm.layout_cfg.outer_gap = 64;
        assert!(!diagnose(&wm)
            .iter()
            .any(|d| d.code == "invalid-layout-config"));
        wm.layout_cfg.gap = 65;
        assert!(diagnose(&wm)
            .iter()
            .any(|d| d.code == "invalid-layout-config"));
    }
}

#[cfg(test)]
mod wm5_tests {
    use super::*;
    #[test]
    fn wm5_diagnose_cross_kind_no_underflow() {
        let mut wm = crate::model::demo_wm();
        let base = wm.windows[0].clone();
        for i in 0..8192u64 {
            let mut w = base.clone();
            w.id = 900_000 + i;
            wm.windows.push(w);
        }
        let dup_ws = wm.workspaces[0].clone();
        wm.workspaces.push(dup_ws);
        // Must not panic (debug) or wrap (release).
        let diags = diagnose(&wm);
        assert!(diags.iter().any(|d| d.code == "duplicate-workspace-id"));
    }
}

#[cfg(test)]
mod wm9_tests {
    use super::*;
    use crate::model::demo_wm;

    fn forged_node(id: &str) -> AccessNode {
        AccessNode {
            id: id.into(),
            role: AccessRole::Window,
            label: "Secret Title".into(),
            value: "Secret Value".into(),
            detail: "Secret Detail".into(),
            enabled: true,
            focusable: true,
            selected: true,
            focused: true,
        }
    }

    #[test]
    fn wm9_debug_redacts_node_and_diagnostic_text() {
        let out = format!("{:?}", forged_node("window:0"));
        for secret in ["Secret Title", "Secret Value", "Secret Detail"] {
            assert!(!out.contains(secret), "Debug leaked {secret}: {out}");
        }
        let d = Diagnostic {
            severity: DiagnosticSeverity::Error,
            code: "x",
            message: "Secret Message".into(),
        };
        assert!(!format!("{d:?}").contains("Secret Message"));
    }

    #[test]
    fn wm9_focus_never_returns_forged_node_id() {
        let evil = forged_node("window:0\nforged\u{202e}");
        let huge = forged_node(&"x".repeat(10_000));
        let good = forged_node("window:1");
        let nodes = vec![evil, huge, good];
        assert_eq!(initial_focus(&nodes).as_deref(), Some("window:1"));
        assert_eq!(next_focus(&nodes, None, true).as_deref(), Some("window:1"));
        assert_eq!(initial_focus(&nodes[..2]), None);
    }

    #[test]
    fn wm9_announcement_empty_fields_no_stray_punctuation() {
        let mut n = forged_node("window:0");
        n.label = "\u{202e}".into();
        n.value = String::new();
        n.detail = String::new();
        assert_eq!(n.announcement(), "window");
    }

    #[test]
    fn wm9_task_switcher_dedupes_and_counts_past_cap() {
        let mut wm = demo_wm();
        let a = wm.windows[0].id;
        let b = wm.windows[1].id;
        // Duplicated order + a closed id; cursor on the
        // duplicate slot still selects that window once.
        let session = AltTabSession {
            order: vec![a, a, 999_999, b, a],
            index: 4,
        };
        let nodes = task_switcher_tree(&wm, &session);
        assert_eq!(nodes.len(), 3, "status + two windows: {nodes:?}");
        assert_eq!(nodes[0].value, "2 window(s)");
        assert!(nodes[0].detail.contains("1 closed"));
        let selected: Vec<_> = nodes.iter().filter(|n| n.selected).collect();
        assert_eq!(selected.len(), 1);
        assert_eq!(selected[0].id, "switcher:0");
        // Past the node cap the status count stays exact.
        let base = wm.windows[0].clone();
        let mut order = Vec::new();
        for i in 0..400u64 {
            let mut w = base.clone();
            w.id = 500_000 + i;
            order.push(w.id);
            wm.windows.push(w);
        }
        order.push(999_998);
        let session = AltTabSession { order, index: 0 };
        let nodes = task_switcher_tree(&wm, &session);
        assert_eq!(nodes.len(), MAX_ACCESS_NODES);
        assert_eq!(nodes[0].value, "400 window(s)");
        assert!(nodes[0].detail.contains("1 closed"), "{}", nodes[0].detail);
        assert!(nodes[0].detail.contains("truncated"), "{}", nodes[0].detail);
    }

    #[test]
    fn wm9_diagnose_cross_kind_counts_distinct_ids() {
        let mut wm = demo_wm();
        // One id shared by a window, workspace and monitor.
        let shared = wm.windows[0].id;
        wm.workspaces[0].id = shared;
        wm.monitors[0].id = shared;
        let diags = diagnose(&wm);
        let cross = diags
            .iter()
            .find(|d| d.code == "duplicate-id-across-kinds")
            .expect("cross-kind diagnostic");
        assert!(cross.message.starts_with("1 id(s)"), "{}", cross.message);
    }

    #[test]
    fn wm9_diagnose_duplicate_monitor_first_record_wins() {
        let mut wm = demo_wm();
        // Focused window on the workspace its (first)
        // monitor shows; a duplicate monitor twin showing
        // another workspace must not flip visibility.
        let focused = wm.focused.expect("demo focus");
        let win = wm.window(focused).unwrap().clone();
        let mon_pos = wm
            .monitors
            .iter()
            .position(|m| m.id == win.monitor)
            .unwrap();
        wm.monitors[mon_pos].workspace = win.workspace;
        let mut twin = wm.monitors[mon_pos].clone();
        twin.workspace = wm
            .workspaces
            .iter()
            .map(|w| w.id)
            .find(|id| *id != win.workspace)
            .unwrap();
        wm.monitors.push(twin);
        let diags = diagnose(&wm);
        assert!(
            !diags.iter().any(|d| d.code == "focused-window-not-visible"),
            "{diags:?}"
        );
    }

    #[test]
    fn wm9_is_healthy_caps_forged_diagnostics() {
        let info = Diagnostic {
            severity: DiagnosticSeverity::Info,
            code: "x",
            message: String::new(),
        };
        assert!(is_healthy(&vec![info.clone(); MAX_SHELL_SCAN]));
        assert!(!is_healthy(&vec![info; MAX_SHELL_SCAN + 1]));
    }
}

#[cfg(test)]
mod lane3_1511_tests {
    use super::*;

    #[test]
    fn sanitize_cap_is_bounded() {
        let huge = "x".repeat(1_000_000);
        assert!(sanitize_display_text(&huge, usize::MAX).chars().count() <= 8192);
        assert!(!is_clean_label(&huge, usize::MAX));
        // Exactly at the 8,192-char cap: kept whole, no ellipsis.
        let exact = "x".repeat(8192);
        assert_eq!(sanitize_display_text(&exact, usize::MAX), exact);
        assert!(is_clean_label(&exact, usize::MAX));
        // One past: truncated to the cap with an ellipsis.
        let over = sanitize_display_text(&"x".repeat(8193), usize::MAX);
        assert_eq!(over.chars().count(), 8192);
        assert!(over.ends_with('…'));
    }
}
