//! Crabby Window Management core: window/workspace/monitor
//! model, tiling geometry (BSP / grid / master-stack /
//! floating), snap zones and layouts, focus policies, MRU
//! Alt-Tab, a shortcut registry, an honest host probe, and a
//! deny-by-default semantic agent API.
//!
//! Pure Rust, no new dependencies. The GUI binary (`main.rs`)
//! renders the model on the shared Crabby UI engine.
//! `shell` adds the shell-depth layer: an accessibility /
//! focus-order tree over workspaces, monitors, windows and
//! the task switcher, display-text sanitisation for
//! app/persisted names, and identifier-free validation
//! diagnostics; hostile geometry and restored state are
//! clamped/repaired rather than panicked on.
//!
//! Honest limits: `ewmh` lists real windows read-only from an
//! X11/EWMH window manager and syncs them into the model;
//! `foreground` publishes the active window's `WM_CLASS`
//! class (never its title) to the shell's foreground-app
//! seam, explicit `none` whenever no identity is established,
//! and `foreground_wayland` does the same from a toplevel's
//! `app_id` via `zwlr_foreign_toplevel_manager_v1` on
//! wlroots-style compositors (activated toplevel), falling
//! back to `ext_foreign_toplevel_list_v1` where only that
//! is offered (sole mapped toplevel only — the ext list
//! carries no activation state; explicit `none` where
//! neither global is offered or the readout is ambiguous);
//! `ewmh_control` can ask that WM to focus/move/restate/close
//! them, but only behind a deny-by-default gate plus per-call
//! confirmation for close; `wayland_toplevels` is the
//! Wayland counterpart — enumerate real toplevels (app_id,
//! title, state, outputs) via
//! `zwlr_foreign_toplevel_manager_v1`, sync them into the
//! model, read/activate workspaces via `ext-workspace-v1`,
//! and send gated activate/close/maximize/minimize/
//! fullscreen requests (same deny-by-default gate shape,
//! close needs separate permission plus per-call
//! confirmation). The GUI lists real Wayland toplevels when
//! the compositor offers the global and labels the source;
//! it does not drive control itself, and its window
//! actions act on model windows only. `--render` renders
//! the demo desktop only — it never probes the host or
//! embeds real windows in the PNG. GNOME/Mutter offers
//! neither Wayland global, so those readouts honestly error
//! there.
//! `rules` adds declarative window rules (app/title pattern
//! matching merged per-field with a provenance trace, applied
//! to model windows); `placement` adds strut/work-area
//! computation, smart least-overlap placement, stacking
//! layers with a stable restack planner, and focus-stealing
//! prevention; `drag` adds interactive move/resize geometry
//! (handles, size constraints, threshold, edge resistance,
//! magnetic guides, snap preview, off-screen rescue). All
//! three are pure planners: they decide, the platform paths
//! apply.
//! `probe` reads real session/DRM/process
//! state on Linux and names the control path that applies
//! on this host; Win32 and macOS Accessibility remain
//! unwired, and where no real channel answers the windows
//! are model windows and the UI labels them as such. There
//! is no kill/force-close anywhere in the API.

pub mod agent;
pub mod drag;
pub mod ewmh;
pub mod ewmh_control;
pub mod foreground;
pub mod foreground_wayland;
pub mod model;
pub mod persist;
pub mod placement;
pub mod rules;
pub use crabby_suite_ui::png;
pub mod probe;
pub mod shell;
pub mod shortcuts;
pub mod wayland_toplevels;

pub use agent::{
    ActionInfo, AgentApi, AgentPermissions, AuditEntry, CloseToken, ListTruncation, MonitorView,
    WindowView, WorkspaceView, CLOSE_TOKEN_TTL_SECS, MAX_AUDIT_ENTRIES, MAX_LIST_MONITORS,
    MAX_LIST_WINDOWS, MAX_LIST_WORKSPACES,
};
pub use drag::{
    clamp_titlebar_visible, hit_test, is_offscreen, keyboard_move, keyboard_resize,
    rescue_offscreen, DragConfig, DragStep, Guide, MoveDrag, ResizeDrag, ResizeHandle,
    SizeConstraints,
};
pub use ewmh::{
    list_windows as ewmh_list_windows, sync_into as ewmh_sync_into, EwmhSnapshot, EwmhWindow,
};
pub use ewmh_control::{
    execute as ewmh_execute, parse_cli_spec as ewmh_parse_cli_spec, plan as ewmh_plan, ControlGate,
    ControlRequest, PlannedMessage, StateAction, WmState,
};
pub use foreground::{
    identity_from_snapshot as foreground_identity_from_snapshot,
    normalize_identity as normalize_foreground_identity, publish as publish_foreground_app,
    render as render_foreground_app, should_publish as should_publish_foreground,
    Published as PublishedForeground, MAX_IDENTITY_BYTES as MAX_FOREGROUND_IDENTITY_BYTES,
    REFRESH_SECS as FOREGROUND_REFRESH_SECS,
};
pub use foreground_wayland::{
    read_identity_once as wayland_foreground_identity_once,
    select_source as select_foreground_source, Feed as WaylandForegroundFeed, ForegroundSource,
    ForegroundTracker as WaylandForegroundTracker, ToplevelProtocol as WaylandToplevelProtocol,
    WaylandForeground, DEFAULT_HANDSHAKE_TIMEOUT as WAYLAND_FOREGROUND_HANDSHAKE_TIMEOUT,
    EXT_LIST_INTERFACE as WAYLAND_FOREGROUND_EXT_LIST_INTERFACE,
    MANAGER_INTERFACE as WAYLAND_FOREGROUND_MANAGER_INTERFACE,
};
pub use model::{
    cascade_rect, demo_wm, layout_rects, remap_rect, snap_rect, snap_zone_at, AltTabSession,
    Direction, ExternalWindow, FocusPolicy, Geo, LayoutConfig, LayoutKind, Monitor, Placement,
    SnapLayout, SnapZone, Window, WindowState, Wm, Workspace,
};
pub use persist::{
    alt_tab_filter, deserialize_wm, load_wm, save_wm, serialize_wm, workspace_overview,
    RestoreReport, WorkspaceCard,
};
pub use placement::{
    focus_decision, focus_fallback, is_top_of_layer, layer_of, lower_within_layer, occupying_rects,
    overlap_area, place_window, push_out_of_struts, raise_within_layer, rect_avoids_struts,
    restack, smart_place, total_overlap, work_area_with_struts, Edge, FocusDecision,
    FocusRequestSource, PlacementOutcome, PlacementRequest, PlacementStrategy, StackLayer, Strut,
};
pub use png::{encode_png_argb, encode_png_rgba};
pub use probe::{probe_host, SessionKind, SessionProbe};
pub use rules::{
    apply_to_window, glob_match, resolve_monitor, resolve_workspace, validate_rule, window_matches,
    ApplyReport, MatchKind, MonitorTarget, Pattern, ResolvedPlacement, RuleActions, RuleDiagnostic,
    RuleSet, WindowRule, WorkspaceTarget, MAX_PATTERN_CHARS, MAX_RULES, MAX_SUBJECT_CHARS,
};
pub use shell::{
    accessibility_tree, diagnose, initial_focus, is_clean_label, is_healthy, next_focus,
    sanitize_display_text, task_switcher_tree, AccessNode, AccessRole, Diagnostic,
    DiagnosticSeverity, MAX_ACCESS_NODES, MAX_LABEL_CHARS,
};
pub use shortcuts::{Chord, ShortcutRegistry, WmAction};
pub use wayland_toplevels::{
    check_control_gate as wayland_check_control_gate, list_toplevels as wayland_list_toplevels,
    list_workspaces as wayland_list_workspaces, parse_cli_spec as wayland_parse_cli_spec,
    plan_control as wayland_plan_control, plan_workspace as wayland_plan_workspace,
    sync_into as wayland_sync_into, sync_workspaces_into as wayland_sync_workspaces_into,
    PlannedWaylandRequest, PlannedWorkspaceRequest, ToplevelSelector, ToplevelSnapshot,
    WaylandControlRequest, WaylandGate, WaylandOutput, WaylandToplevel, WaylandWm,
    WaylandWorkspace, WaylandWorkspaceGroup, WaylandWorkspaceRequest, WorkspaceSelector,
    WorkspaceSnapshot, DEFAULT_TIMEOUT as WAYLAND_TIMEOUT,
    TOPLEVEL_MANAGER_INTERFACE as WAYLAND_TOPLEVEL_MANAGER_INTERFACE,
    WORKSPACE_MANAGER_INTERFACE as WAYLAND_WORKSPACE_MANAGER_INTERFACE,
};

/// Wall-clock Unix seconds.
pub fn now_unix() -> i64 {
    // Clamp to the agent ceiling (2100) instead of
    // wrapping a far-future clock negative (wm5), which
    // would distort confirmation expiry/freshness.
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs().min(4_102_444_800) as i64)
        .unwrap_or(0)
}
