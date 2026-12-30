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

use crate::model::{
    Geo, LayoutKind, SnapZone, WindowState, Wm, MAX_MONITORS, MAX_WINDOWS, MAX_WORKSPACES,
};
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
/// Sane ceiling for caller-supplied unix timestamps
/// (2100-01-01 UTC). A caller clock at `i64::MAX` must not
/// poison the monotonic audit clamp (every later entry
/// would inherit the absurd time) or mint a close token
/// that effectively never expires.
pub const MAX_UNIX_TIME: i64 = 4_102_444_800;
/// Wrong-token guesses tolerated before every pending
/// close token is voided. A guessed token names no pending
/// entry, so the attempt cannot be charged to one token;
/// voiding all of them is the bound that stops online
/// guessing against any outstanding confirmation.
pub const MAX_CLOSE_TOKEN_GUESSES: usize = 5;

/// A bound close-confirmation token from
/// [`AgentApi::request_close`]. Show `title`/`app` (sanitised)
/// to whoever confirms; pass `token` back to
/// [`AgentApi::close_with_token`] within
/// [`CLOSE_TOKEN_TTL_SECS`]. Single-use: any redemption
/// attempt consumes it, and it only ever closes the exact
/// window identity it was issued for.
#[derive(Clone, PartialEq)]
pub struct CloseToken {
    pub token: String,
    pub window_id: u64,
    pub title: String,
    pub app: String,
    pub expires_at_unix: i64,
}

impl std::fmt::Debug for CloseToken {
    /// Redacted: the token is a bearer credential and the
    /// title/app are user content; neither belongs in a log
    /// line a stray `{:?}` might produce.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CloseToken")
            .field("token", &"<redacted>")
            .field("window_id", &self.window_id)
            .field("title", &"<redacted>")
            .field("app", &"<redacted>")
            .field("expires_at_unix", &self.expires_at_unix)
            .finish()
    }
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
    /// Sanitised, capped display identity (what the
    /// confirmer was shown). Never the raw title/app: a
    /// forged model title must not sit unbounded in the
    /// pending list.
    title: String,
    app: String,
    /// Fingerprint of the *raw* title/app, so identity
    /// change detection still catches a change past the
    /// display cap or inside stripped characters, without
    /// storing the raw strings.
    identity: [u64; 2],
    issued_at_unix: i64,
    expires_at_unix: i64,
}

/// Two independent 64-bit FNV-1a-style fingerprints of the
/// raw title/app pair (lengths folded in, so a title/app
/// boundary shift cannot collide trivially). Change
/// detection only — not a security MAC.
fn identity_fingerprint(title: &str, app: &str) -> [u64; 2] {
    fn hash(seed: u64, parts: &[&[u8]]) -> u64 {
        let mut h = seed;
        for part in parts {
            for b in (part.len() as u64).to_le_bytes() {
                h = (h ^ b as u64).wrapping_mul(0x0000_0100_0000_01b3);
            }
            for &b in *part {
                h = (h ^ b as u64).wrapping_mul(0x0000_0100_0000_01b3);
            }
        }
        // Splitmix finaliser so similar titles diverge.
        h ^= h >> 30;
        h = h.wrapping_mul(0xbf58_476d_1ce4_e5b9);
        h ^= h >> 27;
        h = h.wrapping_mul(0x94d0_49bb_1331_11eb);
        h ^ (h >> 31)
    }
    [
        hash(0xcbf2_9ce4_8422_2325, &[title.as_bytes(), app.as_bytes()]),
        hash(0x8422_2325_cbf2_9ce4, &[app.as_bytes(), title.as_bytes()]),
    ]
}

/// Constant-ish token comparison: work depends on the
/// stored token's length (fixed 32 hex chars), never on
/// where the supplied guess first differs or how long it
/// is, and the caller scans every pending entry.
fn token_matches(stored: &str, supplied: &str) -> bool {
    let (a, b) = (stored.as_bytes(), supplied.as_bytes());
    let mut diff = (a.len() ^ b.len()) as u64;
    for (i, &x) in a.iter().enumerate() {
        diff |= (x ^ b.get(i).copied().unwrap_or(0)) as u64;
    }
    diff == 0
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

#[derive(Clone, PartialEq)]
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

#[derive(Clone, PartialEq)]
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

#[derive(Clone, PartialEq)]
pub struct WorkspaceView {
    pub id: u64,
    pub name: String,
    pub layout: String,
    pub window_count: usize,
    pub shown_on_monitor: Option<u64>,
}

#[derive(Clone, PartialEq)]
pub struct MonitorView {
    pub id: u64,
    pub name: String,
    pub rect: Geo,
    pub work_area: Geo,
    pub scale_milli: u32,
    pub primary: bool,
    pub workspace: u64,
}

// Manual Debug for the read views and audit entries: their
// strings are sanitised, but they are still user content
// (titles, names, a caller-supplied verb) and a stray
// `{:?}` must not put them in a log line — the same rule
// `CloseToken` already follows.
impl std::fmt::Debug for AuditEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditEntry")
            .field("at_unix", &self.at_unix)
            .field("action", &"<redacted>")
            .field("detail", &"<redacted>")
            .field("ok", &self.ok)
            .field("undo_note", &"<redacted>")
            .finish()
    }
}

impl std::fmt::Debug for WindowView {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WindowView")
            .field("id", &self.id)
            .field("title", &"<redacted>")
            .field("app", &"<redacted>")
            .field("workspace", &self.workspace)
            .field("workspace_name", &"<redacted>")
            .field("monitor", &self.monitor)
            .field("state", &self.state)
            .field("placement", &self.placement)
            .field("rect", &self.rect)
            .field("focused", &self.focused)
            .field("visible", &self.visible)
            .finish()
    }
}

impl std::fmt::Debug for WorkspaceView {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WorkspaceView")
            .field("id", &self.id)
            .field("name", &"<redacted>")
            .field("layout", &self.layout)
            .field("window_count", &self.window_count)
            .field("shown_on_monitor", &self.shown_on_monitor)
            .finish()
    }
}

impl std::fmt::Debug for MonitorView {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MonitorView")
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

/// Why an incoming replacement model is refused, if it is.
/// Caps are checked before the duplicate scan so a hostile
/// oversized model is refused without walking it all.
fn validate_replacement(wm: &Wm) -> Option<&'static str> {
    // The model invariants delete/remove enforce (never
    // zero workspaces/monitors) apply to a replacement too:
    // installing an empty model strands every later verb.
    if wm.workspaces.is_empty() || wm.monitors.is_empty() {
        return Some("model has no workspace or no monitor");
    }
    if wm.windows.len() > MAX_WINDOWS {
        return Some("window count over cap");
    }
    if wm.workspaces.len() > MAX_WORKSPACES {
        return Some("workspace count over cap");
    }
    if wm.monitors.len() > MAX_MONITORS {
        return Some("monitor count over cap");
    }
    // MRU/z-order are window-id lists: past the window cap
    // they can only be forged duplicates/dangling ids, and
    // every focus/close retain over them is linear in the
    // forged length (wm5).
    if wm.mru.len() > MAX_WINDOWS || wm.z_order.len() > MAX_WINDOWS {
        return Some("mru/z-order over cap");
    }
    if wm.layout_cfg.sanitized() != wm.layout_cfg {
        return Some("layout config outside supported range");
    }
    let mut seen = std::collections::HashSet::new();
    for id in wm
        .windows
        .iter()
        .map(|w| w.id)
        .chain(wm.workspaces.iter().map(|w| w.id))
        .chain(wm.monitors.iter().map(|m| m.id))
    {
        if id == 0 {
            return Some("id 0 is the missing sentinel, never a live id");
        }
        if !seen.insert(id) {
            return Some("duplicate id");
        }
    }
    // Labels: byte-length cap first (O(1)), so a megabyte
    // title is refused without sanitising/cloning it into
    // snapshots and pending-close fingerprints (wm5).
    let over = |s: &str, cap: usize| s.len() > cap.saturating_mul(4);
    if wm
        .windows
        .iter()
        .any(|w| over(&w.title, MAX_TITLE_CHARS) || over(&w.app, MAX_APP_CHARS))
        || wm
            .workspaces
            .iter()
            .any(|w| over(&w.name, MAX_WORKSPACE_NAME_CHARS))
        || wm
            .monitors
            .iter()
            .any(|m| over(&m.name, MAX_MONITOR_NAME_CHARS))
    {
        return Some("label over cap");
    }
    // References must resolve and names must stay
    // unambiguous after sanitisation: a dangling
    // focused/workspace/monitor reference or two
    // workspaces sanitising to one name makes every
    // name/id-targeted verb guess (wm5).
    let ws_ids: std::collections::HashSet<u64> = wm.workspaces.iter().map(|w| w.id).collect();
    let mon_ids: std::collections::HashSet<u64> = wm.monitors.iter().map(|m| m.id).collect();
    let win_ids: std::collections::HashSet<u64> = wm.windows.iter().map(|w| w.id).collect();
    if wm.focused.is_some_and(|id| !win_ids.contains(&id)) {
        return Some("focused window does not exist");
    }
    if wm
        .mru
        .iter()
        .chain(&wm.z_order)
        .any(|id| !win_ids.contains(id))
    {
        return Some("mru/z-order references a missing window");
    }
    // A repeated id in MRU/z-order is forged state the
    // model itself never produces (focus/close retain the
    // id out before reinserting); it makes stacking and
    // Alt-Tab order ambiguous.
    for order in [&wm.mru, &wm.z_order] {
        let mut seen_order = std::collections::HashSet::new();
        if order.iter().any(|id| !seen_order.insert(*id)) {
            return Some("duplicate id in mru/z-order");
        }
    }
    let mut names = std::collections::HashSet::new();
    for ws in &wm.workspaces {
        let clean = sanitize_display_text(&ws.name, MAX_WORKSPACE_NAME_CHARS);
        if clean.is_empty() {
            return Some("workspace name is empty after sanitisation");
        }
        if !names.insert(clean.to_lowercase()) {
            return Some("duplicate workspace name after sanitisation");
        }
    }
    names.clear();
    for m in &wm.monitors {
        let clean = sanitize_display_text(&m.name, MAX_MONITOR_NAME_CHARS);
        if clean.is_empty() {
            return Some("monitor name is empty after sanitisation");
        }
        if !names.insert(clean.to_lowercase()) {
            return Some("duplicate monitor name after sanitisation");
        }
        if !ws_ids.contains(&m.workspace) {
            return Some("monitor shows a missing workspace");
        }
        if !m.rect.is_plausible()
            || !m.work_area.is_plausible()
            || !(250..=4000).contains(&m.scale_milli)
        {
            return Some("monitor geometry/scale outside plausible range");
        }
    }
    if wm.monitors.iter().filter(|m| m.primary).count() > 1 {
        return Some("multiple primary monitors");
    }
    for w in &wm.windows {
        if !ws_ids.contains(&w.workspace) || !mon_ids.contains(&w.monitor) {
            return Some("window references a missing workspace/monitor");
        }
        if !w.rect.is_plausible()
            || !w.restore_rect.is_plausible()
            || !(0..=16384).contains(&w.min_w)
            || !(0..=16384).contains(&w.min_h)
        {
            return Some("window geometry/min-size outside plausible range");
        }
    }
    None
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
    /// Consecutive wrong-token guesses; reaching
    /// [`MAX_CLOSE_TOKEN_GUESSES`] voids every pending
    /// token and resets the count.
    close_guess_failures: usize,
}

impl AgentApi {
    pub fn new(mut wm: Wm, permissions: AgentPermissions) -> Self {
        // Construction keeps the host model as-is for
        // diagnostics/list-truncation honesty (a forged
        // model is reported, not silently rewritten), but
        // MRU/z-order are bounded to the window cap (wm5):
        // focus/close retains over a forged million-entry
        // list were linear in the forged length.
        wm.mru.truncate(MAX_WINDOWS);
        wm.z_order.truncate(MAX_WINDOWS);
        wm.layout_cfg = wm.layout_cfg.sanitized();
        Self {
            wm,
            permissions,
            audit: Vec::new(),
            audit_dropped: 0,
            pending_closes: Vec::new(),
            close_counter: 0,
            close_guess_failures: 0,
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
        if !self.permissions.can_read {
            return None;
        }
        // Bound the clone before making it: a forged model
        // past the collection caps, or with a label past
        // the byte cap every entry path enforces, is refused
        // (`None`) rather than cloned whole. Truncating
        // instead would destroy windows on host commit-back.
        if self.wm.windows.len() > MAX_WINDOWS
            || self.wm.workspaces.len() > MAX_LIST_WORKSPACES
            || self.wm.monitors.len() > MAX_LIST_MONITORS
            || self.wm.mru.len() > MAX_WINDOWS
            || self.wm.z_order.len() > MAX_WINDOWS
        {
            return None;
        }
        let over = |s: &str, cap: usize| s.len() > cap.saturating_mul(4);
        if self
            .wm
            .windows
            .iter()
            .any(|w| over(&w.title, MAX_TITLE_CHARS) || over(&w.app, MAX_APP_CHARS))
            || self
                .wm
                .workspaces
                .iter()
                .any(|w| over(&w.name, MAX_WORKSPACE_NAME_CHARS))
            || self
                .wm
                .monitors
                .iter()
                .any(|m| over(&m.name, MAX_MONITOR_NAME_CHARS))
        {
            return None;
        }
        // The clone crosses the read gate, so its labels get
        // the same sanitise+cap every list view applies: a
        // title mutated past entry (model fields are pub)
        // must not leak unbounded/hostile text through the
        // snapshot. Collections are not truncated — the
        // host commits this model back, and dropping windows
        // would destroy them.
        let mut wm = self.wm.clone();
        for w in &mut wm.windows {
            w.title = sanitize_display_text(&w.title, MAX_TITLE_CHARS);
            w.app = sanitize_display_text(&w.app, MAX_APP_CHARS);
        }
        for ws in &mut wm.workspaces {
            ws.name = sanitize_display_text(&ws.name, MAX_WORKSPACE_NAME_CHARS);
        }
        for m in &mut wm.monitors {
            m.name = sanitize_display_text(&m.name, MAX_MONITOR_NAME_CHARS);
        }
        Some(wm)
    }

    /// Host-sync replace: install the surface's current
    /// model before agent verbs run. Permissions and audit
    /// are untouched, so this cannot grant capabilities —
    /// but replacing the whole model is a write, so it
    /// requires a mutating permission (`can_control` or
    /// `can_close`); a read-only or permissionless holder
    /// gets `false` and the model is unchanged. The
    /// incoming model is validated (window/workspace/
    /// monitor caps, unique non-zero ids) and a refused
    /// replace likewise keeps the old model. Either way
    /// the attempt is audited (a permissionless holder
    /// still writes no audit, as everywhere). On success
    /// pending close tokens are voided: the identity they
    /// were bound to may no longer be the window shown.
    pub fn replace_wm(&mut self, wm: Wm) -> bool {
        // No caller clock on this verb; audit at wall time
        // (clamped like every other timestamp).
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs().min(MAX_UNIX_TIME as u64) as i64)
            .unwrap_or(0);
        let counts = format!(
            "{} window(s), {} workspace(s), {} monitor(s)",
            wm.windows.len(),
            wm.workspaces.len(),
            wm.monitors.len()
        );
        if !self.permissions.can_control && !self.permissions.can_close {
            self.log(
                now,
                "replace_wm",
                format!("refused ({counts}): no mutating permission"),
                false,
                "no state changed",
            );
            return false;
        }
        // Validate before installing: caps the model itself
        // enforces on entry, and unique ids across the one
        // shared id space (0 is the missing sentinel). A
        // refused replace keeps the old model *and* its
        // pending close tokens.
        if let Some(reason) = validate_replacement(&wm) {
            self.log(
                now,
                "replace_wm",
                format!("refused ({counts}): {reason}"),
                false,
                "no state changed",
            );
            return false;
        }
        self.wm = wm;
        self.pending_closes.clear();
        self.close_guess_failures = 0;
        self.log(
            now,
            "replace_wm",
            format!("model replaced ({counts}); pending close tokens voided"),
            true,
            "replace with the previous model",
        );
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
        // the trail look reordered. The ceiling comes first:
        // one `i64::MAX` stamp would otherwise poison the
        // monotonic clamp for every later entry.
        let now = now.min(MAX_UNIX_TIME);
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
        // First-wins to match model lookups (wm6); collect()
        // was last-wins and could describe the other twin.
        let mut ws_names: std::collections::HashMap<u64, String> = Default::default();
        for ws in self.wm.workspaces.iter().take(8192) {
            ws_names
                .entry(ws.id)
                .or_insert_with(|| sanitize_display_text(&ws.name, MAX_WORKSPACE_NAME_CHARS));
        }
        let mut mon_ws: std::collections::HashMap<u64, u64> = Default::default();
        let mut dup_monitors: std::collections::HashSet<u64> = Default::default();
        for m in self.wm.monitors.iter().take(8192) {
            if mon_ws.insert(m.id, m.workspace).is_some() {
                dup_monitors.insert(m.id);
            }
        }
        // Duplicate window ids within the shown window:
        // neither twin is focused/visible for targeting,
        // matching the model's own refusal to act on them.
        let mut seen_windows: std::collections::HashSet<u64> = Default::default();
        let mut dup_windows: std::collections::HashSet<u64> = Default::default();
        for w in self.wm.windows.iter().take(8192) {
            if !seen_windows.insert(w.id) {
                dup_windows.insert(w.id);
            }
        }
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
                focused: self.wm.focused == Some(w.id) && !dup_windows.contains(&w.id),
                visible: w.state != WindowState::Minimized
                    && !dup_windows.contains(&w.id)
                    && !dup_monitors.contains(&w.monitor)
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
        let mut shown: std::collections::HashMap<u64, u64> = Default::default();
        for m in self.wm.monitors.iter().take(8192) {
            shown.entry(m.workspace).or_insert(m.id);
        }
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
        // Close issuance reveals the window identity the
        // confirmer must verify, so it needs can_read as
        // well as can_close (wm5).
        let close = self.permissions.can_close && read;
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
            let reason = if self
                .wm
                .windows
                .iter()
                .filter(|w| w.id == id)
                .take(2)
                .count()
                > 1
            {
                format!("ambiguous duplicate window id {id}; refusing")
            } else if self.wm.window(id).is_some() {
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
    /// `can_read` + `can_close` (issuance returns the
    /// sanitised title/app for confirmation, so a
    /// close-only holder must not enumerate identities).
    /// Issuing a new token for a window voids its previous
    /// one; at most 16 live tokens are outstanding and a
    /// 17th is refused rather than silently evicting the
    /// oldest holder's confirmation (wm5).
    pub fn request_close(&mut self, id: u64, now: i64) -> Result<CloseToken, String> {
        let now = now.min(MAX_UNIX_TIME);
        if !self.permissions.can_read || !self.permissions.can_close {
            self.log(
                now,
                "request_close",
                format!("window {id}: no close permission"),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not close windows (deny by default)".into());
        }
        if self
            .wm
            .windows
            .iter()
            .filter(|w| w.id == id)
            .take(2)
            .count()
            > 1
        {
            let reason = format!("ambiguous duplicate window id {id}; refusing");
            self.log(
                now,
                "request_close",
                reason.clone(),
                false,
                "no state changed",
            );
            return Err(reason);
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
        // Bound the identity work before cloning/hashing:
        // a forged megabyte title must not be cloned and
        // fingerprinted whole. The byte cap is the one
        // every entry path enforces (chars x 4), so a
        // legitimately stored label always passes.
        if win.title.len() > MAX_TITLE_CHARS * 4 || win.app.len() > MAX_APP_CHARS * 4 {
            let reason = format!("window {id} identity label over cap; refusing");
            self.log(
                now,
                "request_close",
                reason.clone(),
                false,
                "no state changed",
            );
            return Err(reason);
        }
        let (title, app) = (win.title.clone(), win.app.clone());
        // Expired tokens free their slots first; live ones
        // are never silently evicted (wm5).
        self.pending_closes
            .retain(|p| p.window_id != id && now <= p.expires_at_unix);
        if self.pending_closes.len() >= 16 {
            self.log(
                now,
                "request_close",
                format!("window {id}: 16 live close confirmations already outstanding"),
                false,
                "no state changed",
            );
            return Err(
                "too many outstanding close confirmations; redeem or let one expire".into(),
            );
        }
        self.close_counter = self.close_counter.wrapping_add(1);
        let token = close_token_value(self.close_counter, id, now);
        let expires_at_unix = now.saturating_add(CLOSE_TOKEN_TTL_SECS);
        self.pending_closes.push(PendingClose {
            token: token.clone(),
            window_id: id,
            title: sanitize_display_text(&title, MAX_TITLE_CHARS),
            app: sanitize_display_text(&app, MAX_APP_CHARS),
            identity: identity_fingerprint(&title, &app),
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
        let now = now.min(MAX_UNIX_TIME);
        if !self.permissions.can_read || !self.permissions.can_close {
            self.log(
                now,
                "close",
                format!("window {id}: no close permission"),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not close windows (deny by default)".into());
        }
        // Scan every pending entry with a constant-ish
        // compare; no early exit on the first mismatch.
        let mut found: Option<usize> = None;
        for (i, p) in self.pending_closes.iter().enumerate() {
            if token_matches(&p.token, token) && found.is_none() {
                found = Some(i);
            }
        }
        let Some(pos) = found else {
            // A wrong guess names no pending entry, so it is
            // charged against all of them: after
            // MAX_CLOSE_TOKEN_GUESSES wrong guesses every
            // pending token is voided, bounding online
            // guessing against an outstanding confirmation.
            self.close_guess_failures = self.close_guess_failures.saturating_add(1);
            let voided = self.close_guess_failures >= MAX_CLOSE_TOKEN_GUESSES;
            if voided {
                self.pending_closes.clear();
                self.close_guess_failures = 0;
            }
            self.log(
                now,
                "close",
                format!(
                    "window {id}: unknown or already-used confirmation token{}",
                    if voided {
                        "; guess limit reached, all pending tokens voided"
                    } else {
                        ""
                    }
                ),
                false,
                "no state changed",
            );
            return Err(
                "confirmation token unknown, already used, or voided; request_close again".into(),
            );
        };
        // A matched-but-invalid token (wrong window,
        // expired, changed identity) does not reset guess
        // accounting (wm5): interleaving a known token
        // must not launder wrong guesses. Only a
        // successful close resets the count, below.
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
            Some(win)
                if win.title.len() <= MAX_TITLE_CHARS * 4
                    && win.app.len() <= MAX_APP_CHARS * 4
                    && identity_fingerprint(&win.title, &win.app) == pending.identity
                    && sanitize_display_text(&win.title, MAX_TITLE_CHARS) == pending.title
                    && sanitize_display_text(&win.app, MAX_APP_CHARS) == pending.app => {}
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
                self.close_guess_failures = 0;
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

#[cfg(test)]
mod wm4_tests {
    use super::*;
    fn full() -> AgentPermissions {
        AgentPermissions {
            can_read: true,
            can_control: true,
            can_close: true,
        }
    }

    #[test]
    fn wm4_replace_wm_validates_and_audits() {
        let mut api = AgentApi::new(crate::model::demo_wm(), full());
        let windows_before = api.wm.windows.len();
        let id = api.wm.windows[0].id;
        let token = api.request_close(id, 10).unwrap();
        // Duplicate window id: refused, old model and the
        // pending token survive, failure is audited.
        let mut bad = crate::model::demo_wm();
        bad.windows[1].id = bad.windows[0].id;
        assert!(!api.replace_wm(bad));
        assert_eq!(api.wm.windows.len(), windows_before);
        assert!(api
            .audit()
            .iter()
            .any(|e| e.action == "replace_wm" && !e.ok));
        // Cross-category duplicate and over-cap models too.
        let mut bad = crate::model::demo_wm();
        bad.monitors[0].id = bad.workspaces[0].id;
        assert!(!api.replace_wm(bad));
        let mut bad = crate::model::demo_wm();
        let base = bad.windows[0].clone();
        for i in 0..crate::model::MAX_WINDOWS as u64 {
            let mut w = base.clone();
            w.id = 900_000 + i;
            bad.windows.push(w);
        }
        assert!(!api.replace_wm(bad));
        let mut bad = crate::model::demo_wm();
        while bad.workspaces.len() <= crate::model::MAX_WORKSPACES {
            let mut ws = bad.workspaces[0].clone();
            ws.id = 800_000 + bad.workspaces.len() as u64;
            bad.workspaces.push(ws);
        }
        assert!(!api.replace_wm(bad));
        // The token issued before the refused replaces works.
        api.close_with_token(id, &token.token, 11).unwrap();
        // A valid replace succeeds and audits success.
        assert!(api.replace_wm(crate::model::demo_wm()));
        assert!(api.audit().iter().any(|e| e.action == "replace_wm" && e.ok));
        // Read-only refusal is audited; permissionless is not
        // (refusal-spam must not write audit evidence).
        let mut reader = AgentApi::new(crate::model::demo_wm(), AgentPermissions::read_only());
        assert!(!reader.replace_wm(crate::model::demo_wm()));
        assert!(reader
            .audit()
            .iter()
            .any(|e| e.action == "replace_wm" && !e.ok));
    }

    #[test]
    fn wm4_wrong_token_guesses_void_pending_and_debug_redacts() {
        let mut api = AgentApi::new(crate::model::demo_wm(), full());
        let id = api.wm.windows[0].id;
        let token = api.request_close(id, 100).unwrap();
        let shown = format!("{token:?}");
        assert!(!shown.contains(&token.token), "{shown}");
        assert!(!shown.contains(&token.title), "{shown}");
        assert!(!shown.contains(&token.app), "{shown}");
        // Four wrong guesses: the real token still works
        // (and a correct presentation resets the count).
        for i in 0..(MAX_CLOSE_TOKEN_GUESSES - 1) {
            assert!(api.close_with_token(id, &format!("guess{i}"), 101).is_err());
        }
        api.close_with_token(id, &token.token, 101).unwrap();
        // Five wrong guesses void every pending token.
        let id2 = api.wm.windows[0].id;
        let id3 = api.wm.windows[1].id;
        let t2 = api.request_close(id2, 200).unwrap();
        let t3 = api.request_close(id3, 200).unwrap();
        for i in 0..MAX_CLOSE_TOKEN_GUESSES {
            assert!(api
                .close_with_token(id2, &format!("wrong{i}"), 201)
                .is_err());
        }
        assert!(api.close_with_token(id2, &t2.token, 201).is_err());
        assert!(api.close_with_token(id3, &t3.token, 201).is_err());
        assert!(api.wm.window(id2).is_some() && api.wm.window(id3).is_some());
        // A fresh token after the void works normally.
        let t4 = api.request_close(id2, 300).unwrap();
        api.close_with_token(id2, &t4.token, 301).unwrap();
    }

    #[test]
    fn wm4_pending_close_stores_capped_display_but_raw_identity() {
        let mut wm = crate::model::demo_wm();
        let id = wm.windows[0].id;
        let long_title = format!("{}tail-a", "x".repeat(MAX_TITLE_CHARS + 50));
        wm.window_mut(id).unwrap().title = long_title;
        let mut api = AgentApi::new(wm, full());
        let token = api.request_close(id, 10).unwrap();
        assert!(token.title.chars().count() <= MAX_TITLE_CHARS);
        assert!(api
            .pending_closes
            .iter()
            .all(|p| p.title.chars().count() <= MAX_TITLE_CHARS
                && p.app.chars().count() <= MAX_APP_CHARS));
        // A change past the display cap still cancels: the
        // fingerprint is over the raw title, not the cap.
        api.wm.window_mut(id).unwrap().title =
            format!("{}tail-b", "x".repeat(MAX_TITLE_CHARS + 50));
        assert!(api.close_with_token(id, &token.token, 11).is_err());
        assert!(api.wm.window(id).is_some());
    }

    #[test]
    fn wm4_snapshot_sanitises_labels_and_audit_clock_has_ceiling() {
        let mut wm = crate::model::demo_wm();
        wm.windows[0].title = format!("evil\u{202e}{}", "y".repeat(500));
        wm.windows[0].app = format!("app\u{1b}[31m{}", "z".repeat(300));
        wm.workspaces[0].name = format!("ws\u{202e}{}", "w".repeat(200));
        wm.monitors[0].name = format!("mon\u{202e}{}", "m".repeat(300));
        let mut api = AgentApi::new(wm, full());
        let snap = api.wm_snapshot().unwrap();
        assert!(!snap.windows[0].title.contains('\u{202e}'));
        assert!(snap.windows[0].title.chars().count() <= MAX_TITLE_CHARS);
        assert!(!snap.windows[0].app.contains('\u{1b}'));
        assert!(snap.windows[0].app.chars().count() <= MAX_APP_CHARS);
        assert!(snap.workspaces[0].name.chars().count() <= MAX_WORKSPACE_NAME_CHARS);
        assert!(snap.monitors[0].name.chars().count() <= MAX_MONITOR_NAME_CHARS);
        // i64::MAX caller clock clamps to the ceiling and
        // does not poison later entries.
        let _ = api.attempt_action("kill_window", true, i64::MAX);
        assert_eq!(api.audit().last().unwrap().at_unix, MAX_UNIX_TIME);
        let _ = api.attempt_action("kill_window", true, 5);
        assert!(api.audit().iter().all(|e| e.at_unix <= MAX_UNIX_TIME));
        assert!(api.audit().windows(2).all(|w| w[0].at_unix <= w[1].at_unix));
    }
}

#[cfg(test)]
mod wm5_tests {
    use super::*;
    fn full() -> AgentPermissions {
        AgentPermissions {
            can_read: true,
            can_control: true,
            can_close: true,
        }
    }
    #[test]
    fn wm5_close_only_cannot_enumerate_identity() {
        let mut api = AgentApi::new(
            crate::model::demo_wm(),
            AgentPermissions {
                can_read: false,
                can_control: false,
                can_close: true,
            },
        );
        let id = api.wm.windows[0].id;
        // Neither existence nor title/app leaks.
        let err = api.request_close(id, 10).unwrap_err();
        assert!(!err.contains("Crabby"), "{err}");
        assert!(api.request_close(999_999, 10).is_err());
        assert!(api.close_with_token(id, "x", 10).is_err());
    }
    #[test]
    fn wm5_pending_cap_refuses_instead_of_evicting_and_guess_reset_on_success_only() {
        let mut wm = crate::model::demo_wm();
        let base = wm.windows[0].clone();
        for i in 0..20u64 {
            let mut w = base.clone();
            w.id = 700_000 + i;
            wm.windows.push(w);
        }
        let mut api = AgentApi::new(wm, full());
        let ids: Vec<u64> = api.wm.windows.iter().map(|w| w.id).collect();
        let first = api.request_close(ids[0], 100).unwrap();
        for id in &ids[1..16] {
            api.request_close(*id, 100).unwrap();
        }
        // 17th live token refused; oldest still redeemable.
        assert!(api.request_close(ids[16], 100).is_err());
        // Wrong-window redemption does not reset guesses:
        // 4 guesses + wrong-window token + 1 guess voids all.
        for i in 0..(MAX_CLOSE_TOKEN_GUESSES - 1) {
            assert!(api.close_with_token(ids[1], &format!("g{i}"), 101).is_err());
        }
        assert!(api.close_with_token(ids[1], &first.token, 101).is_err());
        assert!(api.close_with_token(ids[1], "last", 101).is_err());
        assert!(api.pending_closes.is_empty());
        // Expired slots are reusable.
        let t = api.request_close(ids[0], 200).unwrap();
        for id in &ids[1..16] {
            api.request_close(*id, 200).unwrap();
        }
        assert!(api
            .request_close(ids[16], 200 + CLOSE_TOKEN_TTL_SECS + 1)
            .is_ok());
        let _ = t;
    }
    #[test]
    fn wm5_replace_refuses_forged_refs_labels_and_mru() {
        let mut api = AgentApi::new(crate::model::demo_wm(), full());
        let mut bad = crate::model::demo_wm();
        bad.mru = vec![bad.windows[0].id; MAX_WINDOWS + 1];
        assert!(!api.replace_wm(bad));
        let mut bad = crate::model::demo_wm();
        bad.windows[0].title = "x".repeat(MAX_TITLE_CHARS * 4 + 1);
        assert!(!api.replace_wm(bad));
        let mut bad = crate::model::demo_wm();
        bad.focused = Some(999_999);
        assert!(!api.replace_wm(bad));
        let mut bad = crate::model::demo_wm();
        bad.windows[0].workspace = 999_999;
        assert!(!api.replace_wm(bad));
        let mut bad = crate::model::demo_wm();
        bad.monitors[1].primary = true;
        assert!(!api.replace_wm(bad));
        // Construction bounds forged MRU/z-order.
        let mut wm = crate::model::demo_wm();
        wm.mru = vec![1; MAX_WINDOWS + 500];
        wm.z_order = vec![1; MAX_WINDOWS + 500];
        let api = AgentApi::new(wm, full());
        assert!(api.wm.mru.len() <= MAX_WINDOWS && api.wm.z_order.len() <= MAX_WINDOWS);
    }
}

#[cfg(test)]
mod wm_depth_tests {
    use super::*;
    fn full() -> AgentPermissions {
        AgentPermissions {
            can_read: true,
            can_control: true,
            can_close: true,
        }
    }

    #[test]
    fn wm_depth_close_identity_label_cap_and_snapshot_bound() {
        let mut wm = crate::model::demo_wm();
        let id = wm.windows[0].id;
        wm.windows[0].title = "x".repeat(MAX_TITLE_CHARS * 4 + 1);
        let mut api = AgentApi::new(wm, full());
        // Over-cap identity: refused, no token minted, and
        // the snapshot refuses the unbounded clone too.
        assert!(api.request_close(id, 10).is_err());
        assert!(api.pending_closes.is_empty());
        assert!(api.wm_snapshot().is_none());
        // A title mutated over cap after issuance cancels
        // the close instead of being hashed whole.
        let mut api = AgentApi::new(crate::model::demo_wm(), full());
        let id = api.wm.windows[0].id;
        let token = api.request_close(id, 10).unwrap();
        api.wm.windows[0].title = "y".repeat(MAX_TITLE_CHARS * 4 + 1);
        assert!(api.close_with_token(id, &token.token, 11).is_err());
        assert!(api.wm.window(id).is_some());
    }

    #[test]
    fn wm_depth_replace_refuses_empty_and_duplicate_order() {
        let mut api = AgentApi::new(crate::model::demo_wm(), full());
        let mut bad = crate::model::demo_wm();
        bad.workspaces.clear();
        bad.monitors.clear();
        bad.windows.clear();
        bad.focused = None;
        bad.mru.clear();
        bad.z_order.clear();
        assert!(!api.replace_wm(bad));
        let mut bad = crate::model::demo_wm();
        let first = bad.mru[0];
        bad.mru.push(first);
        assert!(!api.replace_wm(bad));
        let mut bad = crate::model::demo_wm();
        bad.workspaces[0].name = "\u{202e}\u{200b}".into();
        assert!(!api.replace_wm(bad));
        assert!(api.replace_wm(crate::model::demo_wm()));
    }

    #[test]
    fn wm_depth_list_and_focus_report_ambiguity_and_debug_redacts() {
        let mut wm = crate::model::demo_wm();
        let dup = wm.windows[0].clone();
        let id = dup.id;
        wm.focused = Some(id);
        wm.windows.push(dup);
        let mut api = AgentApi::new(wm, full());
        let views = api.list_windows().unwrap();
        assert!(views
            .iter()
            .filter(|v| v.id == id)
            .all(|v| !v.focused && !v.visible));
        let err = api.focus(id, 10).unwrap_err();
        assert!(err.contains("ambiguous"), "{err}");
        assert!(!format!("{:?}", views[0]).contains(views[0].title.as_str()));
    }
}
