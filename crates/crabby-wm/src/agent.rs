//! Semantic agent API: a UI-free facade over the window model
//! for agents and automation, following the suite pattern with
//! one tightening — **deny by default**. Every permission
//! starts false; a caller must be explicitly granted read,
//! control, and (separately) close.
//!
//! Close is the only destructive action and it is triple-gated:
//! `can_close` permission, a two-step bound confirmation token
//! ([`AgentApi::request_close`] issues a single-use token bound
//! to the window's id + title + app for 120s;
//! [`AgentApi::close_with_token`] redeems it — a bare
//! `confirmed = true` boolean no longer closes anything), and
//! an audit entry either way. Reads (`wm_snapshot`, `focused`,
//! `actions`, lists, audit) all require `can_read`;
//! `replace_wm` requires a mutating permission
//! (`can_control` or `can_close`). There is no kill /
//! force-close action at all, mirroring EWMH `_NET_CLOSE_WINDOW`
//! being a polite request to the window manager. Every control
//! attempt — allowed or denied — is audited. Library facade
//! only, not a network service.
//!
//! Read verbs include the accessibility/focus-order tree and
//! validation diagnostics from `crate::shell` (sanitised,
//! capped titles only — never window contents). The generic
//! string dispatch, [`AgentApi::attempt_action`], performs no
//! mutation at all: mutating verbs must go through the typed,
//! permission-gated methods, and kill/force-close/unknown
//! verbs are refused and audited. The audit trail is bounded
//! so refusal-spam cannot grow it without limit, and audit
//! entries never contain window titles.

use crate::model::{Geo, LayoutKind, SnapZone, WindowState, Wm};
use crate::shell::{
    self, sanitize_display_text, AccessNode, Diagnostic, MAX_APP_CHARS, MAX_MONITOR_NAME_CHARS,
    MAX_TITLE_CHARS, MAX_WORKSPACE_NAME_CHARS,
};

/// Bound so refusal-spam cannot grow the audit trail without
/// limit. Oldest entries drop first and the drop is counted.
pub const MAX_AUDIT_ENTRIES: usize = 512;
/// List-view caps; compare against [`AgentApi::list_truncation`]
/// totals to tell a complete list from a truncated one.
pub const MAX_LIST_WINDOWS: usize = 1024;
pub const MAX_LIST_WORKSPACES: usize = 64;
pub const MAX_LIST_MONITORS: usize = 64;
/// Close-confirmation token lifetime, seconds.
pub const CLOSE_TOKEN_TTL_SECS: i64 = 120;

/// A bound close-confirmation token from
/// [`AgentApi::request_close`]. Show `title`/`app` (sanitised)
/// to whoever confirms; pass `token` back to
/// [`AgentApi::close_with_token`] within
/// [`CLOSE_TOKEN_TTL_SECS`]. Single-use: any redemption
/// attempt consumes it, and it only ever closes the exact
/// window identity it was issued for.
#[derive(Clone, Debug, PartialEq)]
pub struct CloseToken {
    pub token: String,
    pub window_id: u64,
    pub title: String,
    pub app: String,
    pub expires_at_unix: i64,
}

/// Totals behind the capped list views, so truncation is
/// visible instead of a capped list looking complete.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ListTruncation {
    pub windows_total: usize,
    pub windows_shown: usize,
    pub workspaces_total: usize,
    pub workspaces_shown: usize,
    pub monitors_total: usize,
    pub monitors_shown: usize,
}

impl ListTruncation {
    pub fn is_truncated(&self) -> bool {
        self.windows_shown < self.windows_total
            || self.workspaces_shown < self.workspaces_total
            || self.monitors_shown < self.monitors_total
    }
}

struct PendingClose {
    token: String,
    window_id: u64,
    title: String,
    app: String,
    issued_at_unix: i64,
    expires_at_unix: i64,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct AgentPermissions {
    pub can_read: bool,
    pub can_control: bool,
    /// Close windows. Separate from can_control on purpose, and
    /// still requires per-call confirmation.
    pub can_close: bool,
}

impl Default for AgentPermissions {
    fn default() -> Self {
        // Deny by default.
        Self {
            can_read: false,
            can_control: false,
            can_close: false,
        }
    }
}

impl AgentPermissions {
    pub fn read_only() -> Self {
        Self {
            can_read: true,
            ..Self::default()
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct AuditEntry {
    pub at_unix: i64,
    pub action: String,
    pub detail: String,
    pub ok: bool,
    pub undo_note: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ActionInfo {
    pub name: &'static str,
    pub description: &'static str,
    pub allowed: bool,
    pub requires_confirmation: bool,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct WindowView {
    pub id: u64,
    pub title: String,
    pub app: String,
    pub workspace: u64,
    pub workspace_name: String,
    pub monitor: u64,
    pub state: String,
    pub placement: String,
    pub rect: Geo,
    pub focused: bool,
    pub visible: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct WorkspaceView {
    pub id: u64,
    pub name: String,
    pub layout: String,
    pub window_count: usize,
    pub shown_on_monitor: Option<u64>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct MonitorView {
    pub id: u64,
    pub name: String,
    pub rect: Geo,
    pub work_area: Geo,
    pub scale_milli: u32,
    pub primary: bool,
    pub workspace: u64,
}

pub struct AgentApi {
    // Private: pub fields let any holder self-grant
    // can_close or mutate/close via `api.wm` directly,
    // bypassing permission, confirmation and audit.
    // Grants are fixed at construction; host sync goes
    // through the explicit verbs below.
    wm: Wm,
    permissions: AgentPermissions,
    audit: Vec<AuditEntry>,
    audit_dropped: usize,
    pending_closes: Vec<PendingClose>,
    close_counter: u64,
}

impl AgentApi {
    pub fn new(wm: Wm, permissions: AgentPermissions) -> Self {
        Self {
            wm,
            permissions,
            audit: Vec::new(),
            audit_dropped: 0,
            pending_closes: Vec::new(),
            close_counter: 0,
        }
    }

    pub fn permissions(&self) -> AgentPermissions {
        self.permissions
    }

    /// Host-sync snapshot (the shell surface owns the live
    /// model and commits agent mutations back). Read-only
    /// clone; mutating it changes nothing here. A read like
    /// any other: `None` without `can_read` (the full model,
    /// titles included, must not leak past the read gate).
    pub fn wm_snapshot(&self) -> Option<Wm> {
        self.permissions.can_read.then(|| self.wm.clone())
    }

    /// Host-sync replace: install the surface's current
    /// model before agent verbs run. Permissions and audit
    /// are untouched, so this cannot grant capabilities —
    /// but replacing the whole model is a write, so it
    /// requires a mutating permission (`can_control` or
    /// `can_close`); a read-only or permissionless holder
    /// gets `false` and the model is unchanged. Pending
    /// close tokens are voided: the identity they were
    /// bound to may no longer be the window shown.
    pub fn replace_wm(&mut self, wm: Wm) -> bool {
        if !self.permissions.can_control && !self.permissions.can_close {
            return false;
        }
        self.wm = wm;
        self.pending_closes.clear();
        true
    }

    /// Focused window id, or `None` without `can_read`
    /// (indistinguishable from nothing focused, by design).
    pub fn focused(&self) -> Option<u64> {
        if self.permissions.can_read {
            self.wm.focused
        } else {
            None
        }
    }

    /// Totals vs. shown counts for the capped list views.
    pub fn list_truncation(&self) -> Result<ListTruncation, String> {
        self.require_read()?;
        Ok(ListTruncation {
            windows_total: self.wm.windows.len(),
            windows_shown: self.wm.windows.len().min(MAX_LIST_WINDOWS),
            workspaces_total: self.wm.workspaces.len(),
            workspaces_shown: self.wm.workspaces.len().min(MAX_LIST_WORKSPACES),
            monitors_total: self.wm.monitors.len(),
            monitors_shown: self.wm.monitors.len().min(MAX_LIST_MONITORS),
        })
    }

    pub fn audit(&self) -> &[AuditEntry] {
        // Audit is a read like any other (proof23).
        if self.permissions.can_read {
            &self.audit
        } else {
            &[]
        }
    }

    /// Audit entries dropped because the trail hit its bound.
    pub fn audit_dropped(&self) -> usize {
        if self.permissions.can_read {
            self.audit_dropped
        } else {
            0
        }
    }

    fn log(&mut self, now: i64, action: &str, detail: String, ok: bool, undo: &str) {
        // A holder with no permissions at all gets no audit
        // writes: unauthenticated refusal-spam must not evict
        // real evidence from the bounded trail.
        if !self.permissions.can_read
            && !self.permissions.can_control
            && !self.permissions.can_close
        {
            return;
        }
        if self.audit.len() >= MAX_AUDIT_ENTRIES {
            // Evict the oldest failure first; a failure never
            // evicts a success (evidence of a real mutation),
            // so refusal-spam cannot wash the trail clean.
            match self.audit.iter().position(|e| !e.ok) {
                Some(pos) => {
                    self.audit.remove(pos);
                    self.audit_dropped = self.audit_dropped.saturating_add(1);
                }
                None if !ok => {
                    self.audit_dropped = self.audit_dropped.saturating_add(1);
                    return;
                }
                None => {
                    self.audit.remove(0);
                    self.audit_dropped = self.audit_dropped.saturating_add(1);
                }
            }
        }
        // Timestamps are clamped monotonic non-decreasing: a
        // caller-supplied clock going backwards must not make
        // the trail look reordered.
        let at_unix = self.audit.last().map(|e| now.max(e.at_unix)).unwrap_or(now);
        self.audit.push(AuditEntry {
            at_unix,
            // Action names are caller-controlled: cap them so a
            // refused attempt cannot bloat the audit entry.
            action: sanitize_display_text(action, 64),
            detail: sanitize_display_text(&detail, 160),
            ok,
            undo_note: undo.to_string(),
        });
    }

    fn require_read(&self) -> Result<(), String> {
        if self.permissions.can_read {
            Ok(())
        } else {
            Err("permission denied: agent may not read window state (deny by default)".into())
        }
    }

    fn require_control(&mut self, now: i64, action: &str, detail: &str) -> Result<(), String> {
        if self.permissions.can_control {
            Ok(())
        } else {
            self.log(
                now,
                action,
                format!("{detail}: no control permission"),
                false,
                "no state changed",
            );
            Err("permission denied: agent has no control permission (deny by default)".into())
        }
    }

    // ----- reads -----
    pub fn list_windows(&self) -> Result<Vec<WindowView>, String> {
        self.require_read()?;
        // Index first (capped): per-window linear lookups over
        // a forged model would be quadratic.
        let ws_names: std::collections::HashMap<u64, String> = self
            .wm
            .workspaces
            .iter()
            .take(8192)
            .map(|ws| {
                (
                    ws.id,
                    sanitize_display_text(&ws.name, MAX_WORKSPACE_NAME_CHARS),
                )
            })
            .collect();
        let mon_ws: std::collections::HashMap<u64, u64> = self
            .wm
            .monitors
            .iter()
            .take(8192)
            .map(|m| (m.id, m.workspace))
            .collect();
        Ok(self
            .wm
            .windows
            .iter()
            .take(MAX_LIST_WINDOWS)
            .map(|w| WindowView {
                id: w.id,
                // Defence in depth: model fields are pub, so a
                // title mutated after entry is re-sanitised here
                // before it reaches an agent.
                title: sanitize_display_text(&w.title, MAX_TITLE_CHARS),
                app: sanitize_display_text(&w.app, MAX_APP_CHARS),
                workspace: w.workspace,
                workspace_name: ws_names.get(&w.workspace).cloned().unwrap_or_default(),
                monitor: w.monitor,
                state: w.state.label().to_string(),
                placement: w.placement.label(),
                rect: w.rect,
                focused: self.wm.focused == Some(w.id),
                visible: w.state != WindowState::Minimized
                    && mon_ws
                        .get(&w.monitor)
                        .is_some_and(|ws| w.sticky || *ws == w.workspace),
            })
            .collect())
    }

    pub fn list_workspaces(&self) -> Result<Vec<WorkspaceView>, String> {
        self.require_read()?;
        let mut counts: std::collections::HashMap<u64, usize> = std::collections::HashMap::new();
        for w in self.wm.windows.iter().take(8192) {
            *counts.entry(w.workspace).or_default() += 1;
        }
        let shown: std::collections::HashMap<u64, u64> = self
            .wm
            .monitors
            .iter()
            .take(8192)
            .map(|m| (m.workspace, m.id))
            .collect();
        Ok(self
            .wm
            .workspaces
            .iter()
            .take(MAX_LIST_WORKSPACES)
            .map(|ws| WorkspaceView {
                id: ws.id,
                name: sanitize_display_text(&ws.name, MAX_WORKSPACE_NAME_CHARS),
                layout: ws.layout.label().to_string(),
                window_count: counts.get(&ws.id).copied().unwrap_or(0),
                shown_on_monitor: shown.get(&ws.id).copied(),
            })
            .collect())
    }

    pub fn list_monitors(&self) -> Result<Vec<MonitorView>, String> {
        self.require_read()?;
        Ok(self
            .wm
            .monitors
            .iter()
            .take(MAX_LIST_MONITORS)
            .map(|m| MonitorView {
                id: m.id,
                name: sanitize_display_text(&m.name, MAX_MONITOR_NAME_CHARS),
                rect: m.rect,
                work_area: m.work_area,
                scale_milli: m.scale_milli,
                primary: m.primary,
                workspace: m.workspace,
            })
            .collect())
    }

    pub fn actions(&self) -> Vec<ActionInfo> {
        // The catalogue is a read: without can_read it is
        // empty, not a menu of what to ask for.
        if !self.permissions.can_read {
            return Vec::new();
        }
        let read = self.permissions.can_read;
        let control = self.permissions.can_control;
        let close = self.permissions.can_close;
        let mk = |name, description, allowed, requires_confirmation, reason: &str| ActionInfo {
            name,
            description,
            allowed,
            requires_confirmation,
            reason: reason.to_string(),
        };
        vec![
            mk(
                "list_windows",
                "List windows with workspace/monitor/state",
                read,
                false,
                if read {
                    "allowed"
                } else {
                    "denied by default: needs can_read"
                },
            ),
            mk(
                "list_workspaces",
                "List workspaces and layouts",
                read,
                false,
                if read {
                    "allowed"
                } else {
                    "denied by default: needs can_read"
                },
            ),
            mk(
                "list_monitors",
                "List monitors and work areas",
                read,
                false,
                if read {
                    "allowed"
                } else {
                    "denied by default: needs can_read"
                },
            ),
            mk(
                "accessibility_tree",
                "Read the workspace/window accessibility and focus-order tree",
                read,
                false,
                if read {
                    "allowed"
                } else {
                    "denied by default: needs can_read"
                },
            ),
            mk(
                "task_switcher_tree",
                "Read the Alt-Tab task-switcher tree",
                read,
                false,
                if read {
                    "allowed"
                } else {
                    "denied by default: needs can_read"
                },
            ),
            mk(
                "diagnostics",
                "Read WM validation diagnostics (stable codes, no titles)",
                read,
                false,
                if read {
                    "allowed"
                } else {
                    "denied by default: needs can_read"
                },
            ),
            mk(
                "focus",
                "Focus a window (restores if minimized)",
                control,
                false,
                if control {
                    "allowed"
                } else {
                    "denied by default: needs can_control"
                },
            ),
            mk(
                "switch_workspace",
                "Show a workspace on a monitor",
                control,
                false,
                if control {
                    "allowed"
                } else {
                    "denied by default: needs can_control"
                },
            ),
            mk(
                "move_to_workspace",
                "Move a window to a workspace",
                control,
                false,
                if control {
                    "allowed"
                } else {
                    "denied by default: needs can_control"
                },
            ),
            mk(
                "move_to_monitor",
                "Move a window to a monitor",
                control,
                false,
                if control {
                    "allowed"
                } else {
                    "denied by default: needs can_control"
                },
            ),
            mk(
                "tile",
                "Set a workspace layout (BSP/grid/master-stack/floating)",
                control,
                false,
                if control {
                    "allowed"
                } else {
                    "denied by default: needs can_control"
                },
            ),
            mk(
                "snap",
                "Snap a window to a zone",
                control,
                false,
                if control {
                    "allowed"
                } else {
                    "denied by default: needs can_control"
                },
            ),
            mk(
                "set_state",
                "Minimize/maximize/fullscreen/restore",
                control,
                false,
                if control {
                    "allowed"
                } else {
                    "denied by default: needs can_control"
                },
            ),
            mk(
                "close",
                "Close a window (polite request; no kill exists)",
                close,
                true,
                if close {
                    "allowed only via request_close token (bound, 120s, single-use)"
                } else {
                    "denied by default: needs can_close plus a bound confirmation token"
                },
            ),
            mk(
                "kill_window",
                "Kill a window's process",
                false,
                false,
                "never allowed: no kill action exists in this API",
            ),
            mk(
                "force_close",
                "Force-close a window without confirmation",
                false,
                false,
                "never allowed: close is a polite, confirmed request only",
            ),
        ]
    }

    // ----- control (audited) -----
    pub fn focus(&mut self, id: u64, now: i64) -> Result<(), String> {
        self.require_control(now, "focus", &format!("window {id}"))?;
        if self.wm.focus(id) {
            self.log(
                now,
                "focus",
                format!("focused window {id}"),
                true,
                "focus another window",
            );
            Ok(())
        } else {
            // Exists but on a hidden workspace is a different
            // refusal from no such window; say which.
            let reason = if self.wm.window(id).is_some() {
                format!("window {id} is on a hidden workspace; switch to it first")
            } else {
                format!("no window {id}")
            };
            self.log(now, "focus", reason.clone(), false, "no state changed");
            Err(reason)
        }
    }

    pub fn switch_workspace(
        &mut self,
        monitor: u64,
        workspace: u64,
        now: i64,
    ) -> Result<(), String> {
        self.require_control(
            now,
            "switch_workspace",
            &format!("monitor {monitor} -> workspace {workspace}"),
        )?;
        match self.wm.switch_workspace(monitor, workspace) {
            Ok(()) => {
                self.log(
                    now,
                    "switch_workspace",
                    format!("monitor {monitor} shows workspace {workspace}"),
                    true,
                    "switch back",
                );
                Ok(())
            }
            Err(e) => {
                self.log(
                    now,
                    "switch_workspace",
                    e.clone(),
                    false,
                    "no state changed",
                );
                Err(e)
            }
        }
    }

    pub fn move_to_workspace(&mut self, id: u64, workspace: u64, now: i64) -> Result<(), String> {
        self.require_control(
            now,
            "move_to_workspace",
            &format!("window {id} -> workspace {workspace}"),
        )?;
        match self.wm.move_window_to_workspace(id, workspace) {
            Ok(()) => {
                self.log(
                    now,
                    "move_to_workspace",
                    format!("window {id} moved to workspace {workspace}"),
                    true,
                    "move it back",
                );
                Ok(())
            }
            Err(e) => {
                self.log(
                    now,
                    "move_to_workspace",
                    e.clone(),
                    false,
                    "no state changed",
                );
                Err(e)
            }
        }
    }

    pub fn move_to_monitor(&mut self, id: u64, monitor: u64, now: i64) -> Result<(), String> {
        self.require_control(
            now,
            "move_to_monitor",
            &format!("window {id} -> monitor {monitor}"),
        )?;
        match self.wm.move_window_to_monitor(id, monitor) {
            Ok(()) => {
                self.log(
                    now,
                    "move_to_monitor",
                    format!("window {id} moved to monitor {monitor}"),
                    true,
                    "move it back",
                );
                Ok(())
            }
            Err(e) => {
                self.log(now, "move_to_monitor", e.clone(), false, "no state changed");
                Err(e)
            }
        }
    }

    pub fn tile(&mut self, workspace: u64, layout: LayoutKind, now: i64) -> Result<(), String> {
        self.require_control(
            now,
            "tile",
            &format!("workspace {workspace} layout {}", layout.label()),
        )?;
        match self.wm.set_layout(workspace, layout) {
            Ok(()) => {
                self.log(
                    now,
                    "tile",
                    format!("workspace {workspace} layout {}", layout.label()),
                    true,
                    "set the previous layout",
                );
                Ok(())
            }
            Err(e) => {
                self.log(now, "tile", e.clone(), false, "no state changed");
                Err(e)
            }
        }
    }

    pub fn snap(&mut self, id: u64, zone: SnapZone, now: i64) -> Result<(), String> {
        self.require_control(now, "snap", &format!("window {id} -> {}", zone.label()))?;
        match self.wm.snap(id, zone) {
            Ok(()) => {
                self.log(
                    now,
                    "snap",
                    format!("window {id} snapped {}", zone.label()),
                    true,
                    "restore the window",
                );
                Ok(())
            }
            Err(e) => {
                self.log(now, "snap", e.clone(), false, "no state changed");
                Err(e)
            }
        }
    }

    pub fn set_state(&mut self, id: u64, state: WindowState, now: i64) -> Result<(), String> {
        self.require_control(
            now,
            "set_state",
            &format!("window {id} -> {}", state.label()),
        )?;
        match self.wm.set_state(id, state) {
            Ok(()) => {
                self.log(
                    now,
                    "set_state",
                    format!("window {id} {}", state.label()),
                    true,
                    "restore the window",
                );
                Ok(())
            }
            Err(e) => {
                self.log(now, "set_state", e.clone(), false, "no state changed");
                Err(e)
            }
        }
    }

    /// Read-gated accessibility/focus-order tree over
    /// workspaces, monitors and windows (MRU order). Same
    /// privacy rules as the list views: sanitised, capped
    /// titles only, never window contents.
    pub fn accessibility_tree(&self) -> Result<Vec<AccessNode>, String> {
        self.require_read()?;
        Ok(shell::accessibility_tree(&self.wm))
    }

    /// Read-gated task-switcher tree for an Alt-Tab session.
    pub fn task_switcher_tree(
        &self,
        session: &crate::model::AltTabSession,
    ) -> Result<Vec<AccessNode>, String> {
        self.require_read()?;
        Ok(shell::task_switcher_tree(&self.wm, session))
    }

    /// Read-gated validation diagnostics (stable codes,
    /// counts only — no titles, names or raw ids).
    pub fn diagnostics(&self) -> Result<Vec<Diagnostic>, String> {
        self.require_read()?;
        Ok(shell::diagnose(&self.wm))
    }

    /// Deny-by-default generic dispatch: this entry point
    /// performs **no** mutation. Read verbs point at their
    /// dedicated methods; mutating verbs point at the typed,
    /// permission-gated methods (confirmation here can never
    /// substitute for those gates); kill/force-close and every
    /// unknown verb are refused outright. Every attempt is
    /// audited with the verb sanitised and capped.
    pub fn attempt_action(
        &mut self,
        action: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<(), String> {
        let clean = sanitize_display_text(action, 64);
        let detail = match action {
            "list_windows" | "list_workspaces" | "list_monitors" | "accessibility_tree"
            | "task_switcher_tree" | "diagnostics" => {
                format!("refused: {clean} is a read verb; use its dedicated method")
            }
            "focus" | "switch_workspace" | "move_to_workspace" | "move_to_monitor" | "tile"
            | "snap" | "set_state" | "close" => format!(
                "refused: {clean} must go through its typed permission-gated method{}",
                if confirmed {
                    "; confirmation here does not authorise it"
                } else {
                    ""
                }
            ),
            "kill_window" | "kill" | "force_close" => {
                format!("refused: {clean} is never allowed; no kill/force-close exists")
            }
            _ => format!("refused: unknown verb {clean}"),
        };
        self.log(now, action, detail, false, "no state changed");
        Err(format!(
            "refused: the agent API cannot perform {clean} via generic dispatch"
        ))
    }

    /// Step 1 of close: issue a single-use confirmation
    /// token bound to this window's id + title + app,
    /// expiring after [`CLOSE_TOKEN_TTL_SECS`]. Requires
    /// `can_close`. Issuing a new token for a window voids
    /// its previous one; at most 16 tokens are outstanding.
    pub fn request_close(&mut self, id: u64, now: i64) -> Result<CloseToken, String> {
        if !self.permissions.can_close {
            self.log(
                now,
                "request_close",
                format!("window {id}: no close permission"),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not close windows (deny by default)".into());
        }
        let Some(win) = self.wm.window(id) else {
            self.log(
                now,
                "request_close",
                format!("no window {id}"),
                false,
                "no state changed",
            );
            return Err(format!("no window {id}"));
        };
        let (title, app) = (win.title.clone(), win.app.clone());
        self.pending_closes.retain(|p| p.window_id != id);
        while self.pending_closes.len() >= 16 {
            self.pending_closes.remove(0);
        }
        self.close_counter = self.close_counter.wrapping_add(1);
        let token = close_token_value(self.close_counter, id, now);
        let expires_at_unix = now.saturating_add(CLOSE_TOKEN_TTL_SECS);
        self.pending_closes.push(PendingClose {
            token: token.clone(),
            window_id: id,
            title: title.clone(),
            app: app.clone(),
            issued_at_unix: now,
            expires_at_unix,
        });
        self.log(
            now,
            "request_close",
            format!("close confirmation issued for window {id}"),
            true,
            "let the token expire or close with it",
        );
        Ok(CloseToken {
            token,
            window_id: id,
            title: sanitize_display_text(&title, MAX_TITLE_CHARS),
            app: sanitize_display_text(&app, MAX_APP_CHARS),
            expires_at_unix,
        })
    }

    /// Step 2 of close: redeem a [`CloseToken`]. The token
    /// is consumed by any redemption attempt (single-use),
    /// must be unexpired, must name this window, and the
    /// window's title/app must still match the identity the
    /// confirmer was shown — a window that changed (or was
    /// replaced) since the prompt cancels the close.
    pub fn close_with_token(&mut self, id: u64, token: &str, now: i64) -> Result<(), String> {
        if !self.permissions.can_close {
            self.log(
                now,
                "close",
                format!("window {id}: no close permission"),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not close windows (deny by default)".into());
        }
        let Some(pos) = self.pending_closes.iter().position(|p| p.token == token) else {
            self.log(
                now,
                "close",
                format!("window {id}: unknown or already-used confirmation token"),
                false,
                "no state changed",
            );
            return Err(
                "confirmation token unknown, already used, or voided; request_close again".into(),
            );
        };
        let pending = self.pending_closes.remove(pos);
        let refuse = |api: &mut Self, reason: String| -> String {
            api.log(now, "close", reason.clone(), false, "no state changed");
            reason
        };
        if pending.window_id != id {
            return Err(refuse(
                self,
                format!("confirmation token was issued for a different window than {id}"),
            ));
        }
        if now < pending.issued_at_unix || now > pending.expires_at_unix {
            return Err(refuse(
                self,
                format!("close confirmation for window {id} expired; request_close again"),
            ));
        }
        match self.wm.window(id) {
            Some(win) if win.title == pending.title && win.app == pending.app => {}
            Some(_) => {
                return Err(refuse(
                    self,
                    format!(
                        "window {id} changed since confirmation was requested; close cancelled"
                    ),
                ));
            }
            None => {
                return Err(refuse(self, format!("no window {id}")));
            }
        }
        match self.wm.close_window(id) {
            Ok(_gone) => {
                self.log(
                    now,
                    "close",
                    // No title in the audit trail: titles are
                    // user content and the id is enough to trace.
                    format!("closed window {id} with bound confirmation token"),
                    true,
                    "reopen the app; unsaved state is the app's responsibility",
                );
                Ok(())
            }
            Err(e) => {
                self.log(now, "close", e.clone(), false, "no state changed");
                Err(e)
            }
        }
    }

    /// Legacy boolean-confirmation close: **refused**. A
    /// `confirmed` bool is not bound to the window identity
    /// the confirmer saw and never expires, so it no longer
    /// closes anything; use [`AgentApi::request_close`] +
    /// [`AgentApi::close_with_token`]. Kept (refusing) so
    /// existing callers fail visibly instead of silently.
    pub fn close(&mut self, id: u64, confirmed: bool, now: i64) -> Result<(), String> {
        let _ = confirmed;
        self.log(
            now,
            "close",
            format!("window {id}: boolean confirmation refused; bound token required"),
            false,
            "no state changed",
        );
        Err(
            "confirmation required: use request_close + close_with_token (bound, expiring, single-use); a confirmed flag does not close"
                .into(),
        )
    }
}

/// Unpredictable token value: OS randomness where available,
/// else a splitmix hash of time/pid/counter/window. Hex, so
/// it can cross a JSON/host boundary as a plain string.
fn close_token_value(counter: u64, window_id: u64, now: i64) -> String {
    use std::io::Read;
    let mut bytes = [0u8; 16];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        if f.read_exact(&mut bytes).is_ok() {
            return bytes.iter().map(|b| format!("{b:02x}")).collect();
        }
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let mut state = nanos
        ^ (std::process::id() as u64).rotate_left(32)
        ^ counter.wrapping_mul(0x9E37_79B9_7F4A_7C15)
        ^ window_id.rotate_left(17)
        ^ (now as u64).rotate_left(41);
    let mut out = String::with_capacity(32);
    for _ in 0..2 {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        out.push_str(&format!("{z:016x}"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::demo_wm;

    #[test]
    fn deny_by_default_everything() {
        let mut api = AgentApi::new(demo_wm(), AgentPermissions::default());
        assert!(api.list_windows().is_err());
        assert!(api.list_workspaces().is_err());
        assert!(api.list_monitors().is_err());
        let id = api.wm.windows[0].id;
        assert!(api.focus(id, 1).is_err());
        assert!(api.close(id, true, 1).is_err());
        // No permissions at all: no audit writes (refusal
        // spam must not evict evidence), catalogue is empty,
        // snapshot/focused leak nothing.
        assert!(api.audit().is_empty());
        assert!(api.actions().is_empty());
        assert!(api.wm_snapshot().is_none());
        assert_eq!(api.focused(), None);
        api.permissions.can_read = true;
        assert_eq!(api.audit().len(), 0);
        assert!(api.wm_snapshot().is_some());
    }

    #[test]
    fn read_only_can_list_but_not_control() {
        let mut api = AgentApi::new(demo_wm(), AgentPermissions::read_only());
        let windows = api.list_windows().unwrap();
        assert!(windows.len() >= 10);
        assert_eq!(windows.iter().filter(|w| w.focused).count(), 1);
        assert_eq!(api.list_workspaces().unwrap().len(), 4);
        assert_eq!(api.list_monitors().unwrap().len(), 2);
        let id = windows[0].id;
        assert!(api.focus(id, 1).is_err());
        assert!(api.snap(id, SnapZone::LeftHalf, 1).is_err());
    }

    #[test]
    fn close_needs_permission_and_confirmation() {
        let perms = AgentPermissions {
            can_read: true,
            can_control: true,
            can_close: true,
        };
        let mut api = AgentApi::new(demo_wm(), perms);
        let id = api.wm.windows[0].id;
        let count = api.wm.windows.len();
        // Permission alone is not enough, and neither is a
        // bare confirmed flag any more.
        assert!(api.close(id, false, 10).is_err());
        assert!(api.close(id, true, 10).is_err());
        assert_eq!(api.wm.windows.len(), count);
        // Bound-token close works and is audited.
        let token = api.request_close(id, 11).unwrap();
        assert_eq!(token.window_id, id);
        api.close_with_token(id, &token.token, 11).unwrap();
        assert_eq!(api.wm.windows.len(), count - 1);
        let last = api.audit().last().unwrap();
        assert!(last.ok && last.action == "close");
        // Control actions work and audit.
        let ws = api.wm.workspaces[0].id;
        api.tile(ws, LayoutKind::Grid, 12).unwrap();
        assert_eq!(api.wm.workspace(ws).unwrap().layout, LayoutKind::Grid);
        // Kill/force-close are catalogued only as never-allowed.
        assert!(api
            .actions()
            .iter()
            .filter(|a| a.name.contains("kill") || a.name.contains("force"))
            .all(|a| !a.allowed));
        let close_info = api
            .actions()
            .into_iter()
            .find(|a| a.name == "close")
            .unwrap();
        assert!(close_info.requires_confirmation);
    }
    #[test]
    fn shell_reads_are_read_gated_and_sanitised() {
        let mut wm = demo_wm();
        let id = wm.windows[0].id;
        wm.window_mut(id).unwrap().title = format!("secret\u{202E}title {}", "x".repeat(500));
        let denied = AgentApi::new(wm.clone(), AgentPermissions::default());
        assert!(denied.accessibility_tree().is_err());
        assert!(denied.diagnostics().is_err());
        let api = AgentApi::new(wm, AgentPermissions::read_only());
        let tree = api.accessibility_tree().unwrap();
        assert!(tree.iter().all(|n| !n.label.contains('\u{202E}')));
        assert!(tree
            .iter()
            .all(|n| n.label.chars().count() <= crate::shell::MAX_LABEL_CHARS));
        let diags = api.diagnostics().unwrap();
        assert!(diags.iter().any(|d| d.code == "unsanitised-label"));
        assert!(!format!("{diags:?}").contains("secret"));
        // List views re-sanitise a title mutated after entry.
        let view = api
            .list_windows()
            .unwrap()
            .into_iter()
            .find(|v| v.id == id)
            .unwrap();
        assert!(!view.title.contains('\u{202E}'));
        assert!(view.title.chars().count() <= MAX_TITLE_CHARS);
        // Catalogue advertises the new read verbs as allowed.
        for name in ["accessibility_tree", "diagnostics"] {
            let info = api.actions().into_iter().find(|a| a.name == name).unwrap();
            assert!(info.allowed, "{name}");
        }
    }

    #[test]
    fn attempt_action_refuses_everything_and_audits() {
        let perms = AgentPermissions {
            can_read: true,
            can_control: true,
            can_close: true,
        };
        let mut api = AgentApi::new(demo_wm(), perms);
        let windows_before = api.wm.windows.len();
        let focused_before = api.wm.focused;
        for verb in [
            "focus",
            "close",
            "kill_window",
            "force_close",
            "list_windows",
            "accessibility_tree",
            "rm_rf",
            "evil\u{202E}verb",
        ] {
            assert!(api.attempt_action(verb, true, 1).is_err(), "{verb}");
            assert!(api.attempt_action(verb, false, 1).is_err(), "{verb}");
        }
        // Even with every permission and confirmation, generic
        // dispatch changed nothing.
        assert_eq!(api.wm.windows.len(), windows_before);
        assert_eq!(api.wm.focused, focused_before);
        assert_eq!(api.audit().len(), 16);
        assert!(api.audit().iter().all(|a| !a.ok));
        assert!(api.audit().iter().all(|a| !a.action.contains('\u{202E}')));
    }

    #[test]
    fn audit_trail_is_bounded_and_title_free() {
        let perms = AgentPermissions {
            can_read: true,
            can_control: true,
            can_close: true,
        };
        let mut api = AgentApi::new(demo_wm(), perms);
        for i in 0..(MAX_AUDIT_ENTRIES + 10) {
            let _ = api.attempt_action("kill_window", true, i as i64);
        }
        assert_eq!(api.audit().len(), MAX_AUDIT_ENTRIES);
        assert_eq!(api.audit_dropped(), 10);
        // A confirmed close audits the id, never the title.
        let id = api.wm.windows[0].id;
        let title = api.wm.windows[0].title.clone();
        let token = api.request_close(id, 99).unwrap();
        api.close_with_token(id, &token.token, 99).unwrap();
        let last = api.audit().last().unwrap();
        assert!(last.ok);
        assert!(!last.detail.contains(&title));
    }
}

#[cfg(test)]
mod proof23_tests {
    use super::*;
    use crate::model::demo_wm;
    #[test]
    fn proof23_audit_reads_gated_by_can_read() {
        let mut api = AgentApi::new(demo_wm(), AgentPermissions::default());
        let id = api.wm.windows[0].id;
        let _ = api.focus(id, 1);
        assert!(api.audit().is_empty(), "audit readable without can_read");
        assert_eq!(api.audit_dropped(), 0);
    }
}

#[cfg(test)]
mod wm2_tests {
    use super::*;
    #[test]
    fn replace_wm_cannot_grant_permissions() {
        let mut api = AgentApi::new(crate::model::demo_wm(), AgentPermissions::default());
        // No mutating permission: replace refused outright.
        assert!(!api.replace_wm(crate::model::demo_wm()));
        assert_eq!(api.permissions(), AgentPermissions::default());
        assert!(api.list_windows().is_err());
        // Catalogue itself is read-gated.
        assert!(api.actions().is_empty());
        let mut reader = AgentApi::new(crate::model::demo_wm(), AgentPermissions::read_only());
        assert!(!reader.replace_wm(crate::model::demo_wm()));
        assert!(reader
            .actions()
            .iter()
            .any(|a| a.name == "task_switcher_tree"));
    }
}

#[cfg(test)]
mod wm3_tests {
    use super::*;
    fn full() -> AgentPermissions {
        AgentPermissions {
            can_read: true,
            can_control: true,
            can_close: true,
        }
    }
    #[test]
    fn wm3_close_token_bound_expiring_single_use() {
        let mut api = AgentApi::new(crate::model::demo_wm(), full());
        let id = api.wm.windows[0].id;
        let other = api.wm.windows[1].id;
        // Wrong window: refused and consumed.
        let t = api.request_close(id, 100).unwrap();
        assert!(api.close_with_token(other, &t.token, 101).is_err());
        assert!(api.close_with_token(id, &t.token, 101).is_err());
        assert!(api.wm.window(id).is_some());
        // Expired (>120s): refused.
        let t = api.request_close(id, 100).unwrap();
        assert_eq!(t.expires_at_unix, 100 + CLOSE_TOKEN_TTL_SECS);
        assert!(api
            .close_with_token(id, &t.token, 100 + CLOSE_TOKEN_TTL_SECS + 1)
            .is_err());
        assert!(api.wm.window(id).is_some());
        // Identity changed since prompt: cancelled.
        let t = api.request_close(id, 200).unwrap();
        api.wm.window_mut(id).unwrap().title = "Something else".into();
        assert!(api.close_with_token(id, &t.token, 201).is_err());
        assert!(api.wm.window(id).is_some());
        // Fresh token for the new identity closes exactly once.
        let t = api.request_close(id, 300).unwrap();
        api.close_with_token(id, &t.token, 300 + CLOSE_TOKEN_TTL_SECS)
            .unwrap();
        assert!(api.wm.window(id).is_none());
        assert!(api.close_with_token(id, &t.token, 301).is_err());
        // No can_close: no token issued.
        let mut ro = AgentApi::new(crate::model::demo_wm(), AgentPermissions::read_only());
        let id2 = ro.wm.windows[0].id;
        assert!(ro.request_close(id2, 1).is_err());
        // replace_wm voids outstanding tokens.
        let id3 = api.wm.windows[0].id;
        let t = api.request_close(id3, 400).unwrap();
        assert!(api.replace_wm(crate::model::demo_wm()));
        assert!(api.close_with_token(id3, &t.token, 401).is_err());
    }
    #[test]
    fn wm3_audit_spam_cannot_evict_evidence_and_clock_is_monotonic() {
        let mut api = AgentApi::new(crate::model::demo_wm(), full());
        let ws = api.wm.workspaces[0].id;
        api.tile(ws, LayoutKind::Grid, 500).unwrap();
        // Refusal spam from a permissioned-but-refused verb.
        for _ in 0..(MAX_AUDIT_ENTRIES + 50) {
            let _ = api.attempt_action("kill_window", true, 1);
        }
        assert!(
            api.audit().iter().any(|e| e.ok && e.action == "tile"),
            "success evidence evicted by refusal spam"
        );
        // Backwards caller clock clamped non-decreasing.
        assert!(api.audit().windows(2).all(|w| w[0].at_unix <= w[1].at_unix));
        assert!(api.audit().iter().all(|e| e.at_unix >= 500));
        // Permissionless holder writes nothing at all.
        let mut none = AgentApi::new(crate::model::demo_wm(), AgentPermissions::default());
        for _ in 0..10 {
            let _ = none.attempt_action("kill_window", true, 1);
            let _ = none.focus(1, 1);
        }
        none.permissions.can_read = true;
        assert!(none.audit().is_empty());
    }
    #[test]
    fn wm3_list_truncation_is_reported() {
        let mut wm = crate::model::demo_wm();
        let base = wm.windows[0].clone();
        for i in 0..1100u64 {
            let mut w = base.clone();
            w.id = 500_000 + i;
            wm.windows.push(w);
        }
        let api = AgentApi::new(wm, AgentPermissions::read_only());
        assert_eq!(api.list_windows().unwrap().len(), MAX_LIST_WINDOWS);
        let t = api.list_truncation().unwrap();
        assert!(t.is_truncated() && t.windows_total > t.windows_shown);
        let denied = AgentApi::new(crate::model::demo_wm(), AgentPermissions::default());
        assert!(denied.list_truncation().is_err());
    }
}
