//! X11/EWMH **control** requests, gated deny-by-default.
//!
//! [`crate::ewmh`] is read-only listing. This module is the write
//! side the docs always said must be a separate, gated step:
//! client messages to the root window asking the *host* window
//! manager to focus / move-resize / restate / move between
//! desktops / politely close a real window. Crabby never moves
//! windows itself and there is still no kill: `_NET_CLOSE_WINDOW`
//! is a request the app may ignore or answer with a save dialog.
//!
//! Gating, three layers, all required before a byte is sent:
//! 1. [`ControlGate`] — every capability starts `false`. The CLI
//!    fills it only from `CRABBY_WM_EWMH_CONTROL` (comma list of
//!    `focus,move,state,workspace,close`; `all` deliberately does
//!    **not** include `close`). Library callers construct it
//!    explicitly; there is no "allow everything" constructor.
//! 2. Close additionally needs a per-call `confirmed: true`
//!    (the UI confirm dialog / CLI `--yes`), mirroring the agent
//!    API's triple-gated close.
//! 3. [`execute`] re-reads a fresh EWMH snapshot and plans against
//!    it, so a stale window id, an unsupported (bare X) server, or
//!    an out-of-range desktop is refused instead of messaged.
//!
//! [`plan`] is pure: request + gate + optional snapshot ->
//! [`PlannedMessage`] (message-type atom name, target, five
//! format-32 longs, human description for audit logs). Encoding
//! follows the EWMH spec's client-message layouts; source
//! indication is 2 (pager/taskbar) because the shell is one.
//! Timestamps are 0 (CurrentTime); some WMs use them for focus
//! stealing prevention, and 0 is the honest "no user-time known".

use crate::ewmh::{EwmhSnapshot, MAX_EWMH_WINDOWS};
use crate::model::Geo;

/// Capabilities, all off by default. See module docs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ControlGate {
    pub focus: bool,
    pub move_resize: bool,
    pub state: bool,
    pub workspace: bool,
    pub close: bool,
}

impl ControlGate {
    /// Parse `CRABBY_WM_EWMH_CONTROL`-style lists. Unknown tokens
    /// are an error (a typo must not silently widen or narrow the
    /// gate). `all` = focus+move+state+workspace, never close.
    pub fn parse(spec: &str) -> Result<ControlGate, String> {
        if spec.len() > 256 {
            return Err("EWMH control capability spec too long".into());
        }
        let mut gate = ControlGate::default();
        if spec.is_empty() {
            return Ok(gate);
        }
        for token in spec.split(',') {
            // Empty/duplicate tokens are malformed gate specs,
            // not silently normalised away.
            // Exact tokens only (proof170): no trim, case-fold
            // or alias repair on a capability gate.
            let slot = match token {
                "focus" => &mut gate.focus,
                "move" => &mut gate.move_resize,
                "state" => &mut gate.state,
                "workspace" => &mut gate.workspace,
                "close" => &mut gate.close,
                "all" => {
                    if gate.focus || gate.move_resize || gate.state || gate.workspace {
                        return Err("duplicate EWMH control capability \"all\"".into());
                    }
                    gate.focus = true;
                    gate.move_resize = true;
                    gate.state = true;
                    gate.workspace = true;
                    continue;
                }
                _other => {
                    return Err("unknown EWMH control capability \
                         (focus|move|state|workspace|close|all)"
                        .into())
                }
            };
            if *slot {
                return Err("duplicate EWMH control capability".into());
            }
            *slot = true;
        }
        Ok(gate)
    }

    pub fn from_env() -> Result<ControlGate, String> {
        match std::env::var("CRABBY_WM_EWMH_CONTROL") {
            Ok(spec) => ControlGate::parse(&spec),
            Err(_) => Ok(ControlGate::default()),
        }
    }

    fn allows(&self, req: &ControlRequest) -> bool {
        match req {
            ControlRequest::Activate { .. } => self.focus,
            // Minimize is a window-state change, not focus
            // (the Wayland side already gates it as state).
            ControlRequest::Minimize { .. } => self.state,
            ControlRequest::MoveResize { .. } => self.move_resize,
            ControlRequest::SetState { .. } => self.state,
            ControlRequest::MoveToDesktop { .. } | ControlRequest::SwitchDesktop { .. } => {
                self.workspace
            }
            ControlRequest::Close { .. } => self.close,
        }
    }

    fn capability_name(req: &ControlRequest) -> &'static str {
        match req {
            ControlRequest::Activate { .. } => "focus",
            ControlRequest::Minimize { .. } => "state",
            ControlRequest::MoveResize { .. } => "move",
            ControlRequest::SetState { .. } => "state",
            ControlRequest::MoveToDesktop { .. } | ControlRequest::SwitchDesktop { .. } => {
                "workspace"
            }
            ControlRequest::Close { .. } => "close",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StateAction {
    Remove,
    Add,
    Toggle,
}

impl StateAction {
    pub fn wire(self) -> i64 {
        match self {
            StateAction::Remove => 0,
            StateAction::Add => 1,
            StateAction::Toggle => 2,
        }
    }
    pub fn parse(s: &str) -> Option<StateAction> {
        match s {
            "remove" => Some(StateAction::Remove),
            "add" => Some(StateAction::Add),
            "toggle" => Some(StateAction::Toggle),
            _ => None,
        }
    }
}

/// `_NET_WM_STATE_*` values a pager may request. `Maximized`
/// expands to the vert+horz atom pair in one message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WmState {
    Maximized,
    Fullscreen,
    Above,
    Below,
    Sticky,
    DemandsAttention,
}

impl WmState {
    pub fn atom_names(self) -> [Option<&'static str>; 2] {
        match self {
            WmState::Maximized => [
                Some("_NET_WM_STATE_MAXIMIZED_VERT"),
                Some("_NET_WM_STATE_MAXIMIZED_HORZ"),
            ],
            WmState::Fullscreen => [Some("_NET_WM_STATE_FULLSCREEN"), None],
            WmState::Above => [Some("_NET_WM_STATE_ABOVE"), None],
            WmState::Below => [Some("_NET_WM_STATE_BELOW"), None],
            WmState::Sticky => [Some("_NET_WM_STATE_STICKY"), None],
            WmState::DemandsAttention => [Some("_NET_WM_STATE_DEMANDS_ATTENTION"), None],
        }
    }
    pub fn parse(s: &str) -> Option<WmState> {
        match s {
            "maximized" => Some(WmState::Maximized),
            "fullscreen" => Some(WmState::Fullscreen),
            "above" => Some(WmState::Above),
            "below" => Some(WmState::Below),
            "sticky" => Some(WmState::Sticky),
            "demands-attention" => Some(WmState::DemandsAttention),
            _ => None,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            WmState::Maximized => "maximized",
            WmState::Fullscreen => "fullscreen",
            WmState::Above => "above",
            WmState::Below => "below",
            WmState::Sticky => "sticky",
            WmState::DemandsAttention => "demands-attention",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum ControlRequest {
    Activate {
        window: u64,
    },
    /// ICCCM `WM_CHANGE_STATE` to IconicState.
    Minimize {
        window: u64,
    },
    MoveResize {
        window: u64,
        rect: Geo,
    },
    SetState {
        window: u64,
        action: StateAction,
        state: WmState,
    },
    /// `desktop: None` = sticky / all desktops.
    MoveToDesktop {
        window: u64,
        desktop: Option<usize>,
    },
    SwitchDesktop {
        desktop: usize,
    },
    /// Polite close request; never a kill.
    Close {
        window: u64,
    },
}

impl ControlRequest {
    pub fn window(&self) -> Option<u64> {
        match self {
            ControlRequest::Activate { window }
            | ControlRequest::Minimize { window }
            | ControlRequest::MoveResize { window, .. }
            | ControlRequest::SetState { window, .. }
            | ControlRequest::MoveToDesktop { window, .. }
            | ControlRequest::Close { window } => Some(*window),
            ControlRequest::SwitchDesktop { .. } => None,
        }
    }
}

/// One validated client message, ready to send or to log as a
/// dry run. `data` holds the five format-32 longs; state-atom
/// slots are named in `state_atoms` and resolved at send time
/// (atom ids are per-display), leaving zeroes in `data[1..3]`.
#[derive(Clone, Debug, PartialEq)]
pub struct PlannedMessage {
    pub message_type: &'static str,
    /// Window the message is about; `None` = the root window.
    pub target_window: Option<u64>,
    pub data: [i64; 5],
    pub state_atoms: [Option<&'static str>; 2],
    pub description: String,
}

const SOURCE_PAGER: i64 = 2;

/// Validate + encode one request. Pure; sends nothing.
pub fn plan(
    req: &ControlRequest,
    gate: &ControlGate,
    confirmed: bool,
    snapshot: Option<&EwmhSnapshot>,
) -> Result<PlannedMessage, String> {
    if !gate.allows(req) {
        return Err(format!(
            "EWMH control denied: capability {:?} is not enabled \
             (set CRABBY_WM_EWMH_CONTROL={} to opt in)",
            ControlGate::capability_name(req),
            ControlGate::capability_name(req)
        ));
    }
    if matches!(req, ControlRequest::Close { .. }) && !confirmed {
        return Err(
            "EWMH close denied: needs explicit per-call confirmation (UI dialog / --yes)".into(),
        );
    }
    if let Some(window) = req.window() {
        if window == 0 {
            return Err("window id 0 is not a window".into());
        }
        if window > u64::from(u32::MAX) {
            return Err(format!(
                "window id 0x{window:x} exceeds the X11 32-bit id space"
            ));
        }
    }
    // Desktop indices are bounded well below overflow: a
    // library caller passing usize::MAX must get an error,
    // not a panic in `d + 1` description formatting.
    let req_desktop = match req {
        ControlRequest::MoveToDesktop { desktop, .. } => *desktop,
        ControlRequest::SwitchDesktop { desktop } => Some(*desktop),
        _ => None,
    };
    if req_desktop.is_some_and(|d| d >= 1024) {
        return Err("desktop index implausibly large".into());
    }
    // Desktop bound holds even without a snapshot: an
    // extreme index overflowed `d + 1` in descriptions and
    // cast to a negative planned desktop.
    let requested_desktop = match req {
        ControlRequest::MoveToDesktop { desktop, .. } => *desktop,
        ControlRequest::SwitchDesktop { desktop } => Some(*desktop),
        _ => None,
    };
    if let Some(d) = requested_desktop {
        if d >= 1024 {
            return Err(format!("desktop {} out of range", d.saturating_add(1)));
        }
    }
    if let Some(snap) = snapshot {
        if !snap.supported {
            return Err(format!(
                "no EWMH window manager on {} (bare X server); refusing to send control messages",
                crate::shell::sanitize_display_text(&snap.display, 64)
            ));
        }
        // Forged-snapshot caps before any scan: an oversized
        // window list is refused, and duplicate ids are
        // ambiguous identity evidence (which twin would the
        // message hit?) — refuse whole, like sync does.
        if snap.windows.len() > MAX_EWMH_WINDOWS {
            return Err("snapshot exceeds the EWMH window cap; refusing".into());
        }
        {
            let mut seen = std::collections::HashSet::new();
            if snap.windows.iter().any(|w| !seen.insert(w.id)) {
                return Err(
                    "snapshot contains duplicate window ids; refusing ambiguous target".into(),
                );
            }
        }
        if let Some(window) = req.window() {
            if !snap.windows.iter().any(|w| w.id == window) {
                return Err(format!(
                    "window 0x{window:x} is not in the current EWMH client list; refusing"
                ));
            }
        }
        let desktop = match req {
            ControlRequest::MoveToDesktop { desktop, .. } => *desktop,
            ControlRequest::SwitchDesktop { desktop } => Some(*desktop),
            _ => None,
        };
        if let Some(d) = desktop {
            // Unknown desktop count: a numbered-desktop
            // request cannot be range-validated, so it is
            // refused rather than sent on a guess. (Sticky
            // moves carry no index and stay allowed.)
            match snap.desktop_count {
                // wm9: a count outside the reader's plausible
                // 1..=64 is corrupt evidence, not a licence
                // for desktop 1023.
                Some(count) if (1..=64).contains(&count) && d < count => {}
                Some(count) if (1..=64).contains(&count) => {
                    return Err(format!(
                        "desktop {} out of range ({count} desktop(s))",
                        d.saturating_add(1)
                    ));
                }
                _ => {
                    return Err(
                        "desktop count is unknown (absent/corrupt _NET_NUMBER_OF_DESKTOPS); refusing a numbered-desktop request"
                            .into(),
                    );
                }
            }
        }
    }

    let planned = match *req {
        ControlRequest::Activate { window } => PlannedMessage {
            message_type: "_NET_ACTIVE_WINDOW",
            target_window: Some(window),
            data: [SOURCE_PAGER, 0, 0, 0, 0],
            state_atoms: [None, None],
            description: format!("activate window 0x{window:x}"),
        },
        ControlRequest::Minimize { window } => PlannedMessage {
            message_type: "WM_CHANGE_STATE",
            target_window: Some(window),
            // ICCCM IconicState = 3.
            data: [3, 0, 0, 0, 0],
            state_atoms: [None, None],
            description: format!("minimize window 0x{window:x}"),
        },
        ControlRequest::MoveResize { window, rect } => {
            if rect.w < 1 || rect.h < 1 || rect.w > 16384 || rect.h > 16384 {
                return Err(format!(
                    "move/resize size {}x{} is implausible",
                    rect.w, rect.h
                ));
            }
            // unsigned_abs: rect comes from caller/CLI i32s, and
            // i32::MIN.abs() panics in debug / wraps in release.
            if rect.x.unsigned_abs() > 32768 || rect.y.unsigned_abs() > 32768 {
                return Err(format!(
                    "move/resize origin {},{} is implausible",
                    rect.x, rect.y
                ));
            }
            // data[0]: gravity (1 = NorthWest) | x/y/w/h present
            // flags in bits 8..12 | source in bits 12..16.
            let flags: i64 = 1 | (0b1111 << 8) | (SOURCE_PAGER << 12);
            PlannedMessage {
                message_type: "_NET_MOVERESIZE_WINDOW",
                target_window: Some(window),
                data: [
                    flags,
                    rect.x as i64,
                    rect.y as i64,
                    rect.w as i64,
                    rect.h as i64,
                ],
                state_atoms: [None, None],
                description: format!(
                    "move/resize window 0x{window:x} to {}x{}+{}+{}",
                    rect.w, rect.h, rect.x, rect.y
                ),
            }
        }
        ControlRequest::SetState {
            window,
            action,
            state,
        } => PlannedMessage {
            message_type: "_NET_WM_STATE",
            target_window: Some(window),
            data: [action.wire(), 0, 0, SOURCE_PAGER, 0],
            state_atoms: state.atom_names(),
            description: format!("{:?} {} on window 0x{window:x}", action, state.label())
                .to_lowercase(),
        },
        ControlRequest::MoveToDesktop { window, desktop } => PlannedMessage {
            message_type: "_NET_WM_DESKTOP",
            target_window: Some(window),
            data: [
                desktop.map(|d| d as i64).unwrap_or(0xFFFF_FFFF),
                SOURCE_PAGER,
                0,
                0,
                0,
            ],
            state_atoms: [None, None],
            description: match desktop {
                Some(d) => format!(
                    "move window 0x{window:x} to desktop {}",
                    d.saturating_add(1)
                ),
                None => format!("make window 0x{window:x} sticky (all desktops)"),
            },
        },
        ControlRequest::SwitchDesktop { desktop } => PlannedMessage {
            message_type: "_NET_CURRENT_DESKTOP",
            target_window: None,
            data: [desktop as i64, 0, 0, 0, 0],
            state_atoms: [None, None],
            description: format!("switch to desktop {}", desktop.saturating_add(1)),
        },
        ControlRequest::Close { window } => PlannedMessage {
            message_type: "_NET_CLOSE_WINDOW",
            target_window: Some(window),
            data: [0, SOURCE_PAGER, 0, 0, 0],
            state_atoms: [None, None],
            description: format!("request close of window 0x{window:x} (polite, not a kill)"),
        },
    };
    Ok(planned)
}

/// Check a planned message against the WM's advertised
/// `_NET_SUPPORTED` atom names, when that list is
/// available. Close/state (and every other EWMH message
/// type) must be advertised; a state request's state
/// atoms must be advertised too. `WM_CHANGE_STATE` is
/// ICCCM, not EWMH, and is exempt. No list available
/// (`None`) means no evidence either way: allowed, as
/// before. A present-but-empty/corrupt list (`Some([])`,
/// wm8) is affirmative evidence the WM advertises
/// nothing: EWMH messages refuse.
pub fn check_supported_atoms(
    supported_names: Option<&[String]>,
    planned: &PlannedMessage,
) -> Result<(), String> {
    let Some(names) = supported_names else {
        return Ok(());
    };
    if names.is_empty() && planned.message_type != "WM_CHANGE_STATE" {
        return Err(
            "window manager advertised an empty or corrupt _NET_SUPPORTED list; refusing".into(),
        );
    }
    // Cap + set-ify before scanning: a forged list must
    // not make each atom check a linear scan, and an atom
    // past the cap is simply not advertised evidence.
    // wm9: over-long forged names are never advertised
    // evidence and are not hashed whole.
    let advertised: std::collections::HashSet<&str> = names
        .iter()
        .take(1024)
        .map(String::as_str)
        .filter(|n| n.len() <= 128)
        .collect();
    let has = |atom: &str| advertised.contains(atom);
    if planned.message_type != "WM_CHANGE_STATE" && !has(planned.message_type) {
        return Err(format!(
            "window manager does not advertise {} in _NET_SUPPORTED; refusing",
            planned.message_type
        ));
    }
    for atom in planned.state_atoms.into_iter().flatten() {
        if !has(atom) {
            return Err(format!(
                "window manager does not advertise {atom} in _NET_SUPPORTED; refusing"
            ));
        }
    }
    Ok(())
}

/// Target-identity revalidation, pure part: the window
/// id must still be in the fresh client list, and when
/// the snapshot recorded a `WM_CLASS`/pid, the fresh
/// reading must still match it — an id recycled by a
/// different app between snapshot and send must not
/// receive the request (close above all).
///
/// Close is stricter: when the snapshot recorded
/// *neither* class nor pid there is no identity evidence
/// to revalidate against, so presence in the list alone
/// never authorises closing a window that may have been
/// recycled. Non-close requests keep presence-only.
pub fn check_target_identity(
    window: u64,
    fresh_client_ids: &[u64],
    snapshot_app: &str,
    fresh_app: &str,
    snapshot_pid: Option<u32>,
    fresh_pid: Option<u32>,
    close: bool,
) -> Result<(), String> {
    if fresh_client_ids.len() > MAX_EWMH_WINDOWS {
        return Err("fresh client list exceeds the EWMH window cap; refusing".into());
    }
    // wm9: WM_CLASS class is capped at 128 chars by the
    // reader; a longer forged identity is unverifiable and
    // is not compared (or echoed) whole.
    if snapshot_app.chars().count() > 128 || fresh_app.chars().count() > 128 {
        return Err(format!(
            "window 0x{window:x} identity is implausibly long; refusing"
        ));
    }
    if close && snapshot_app.is_empty() && snapshot_pid.is_none() {
        return Err(format!(
            "window 0x{window:x} has no recorded WM_CLASS or _NET_WM_PID to \
             revalidate a close against; refusing"
        ));
    }
    if !fresh_client_ids.contains(&window) {
        return Err(format!(
            "window 0x{window:x} is no longer in the EWMH client list; refusing"
        ));
    }
    // wm9: errors name the window id only; app identity
    // and pid are not echoed into logs/audit strings.
    if !snapshot_app.is_empty() && fresh_app != snapshot_app {
        return Err(format!(
            "window 0x{window:x} identity changed (WM_CLASS mismatch); refusing"
        ));
    }
    if let Some(pid) = snapshot_pid {
        if fresh_pid != Some(pid) {
            return Err(format!(
                "window 0x{window:x} identity changed (_NET_WM_PID mismatch); refusing"
            ));
        }
    }
    Ok(())
}

/// Fresh client ids for send-time revalidation. wm9: the
/// plain `_NET_CLIENT_LIST` is the authoritative set; a
/// stacking-only subset (plain corrupt/absent since the
/// snapshot) or an over-cap merged list must refuse, not
/// authorise a message to a window it happens to name.
pub fn fresh_client_ids(
    stacking: Option<&[u32]>,
    plain: Option<&[u32]>,
) -> Result<Vec<u64>, String> {
    if !crate::ewmh::client_lists_complete(stacking, plain) {
        return Err("fresh EWMH client list is incomplete or over cap; refusing".into());
    }
    Ok(crate::ewmh::merge_client_lists(stacking, plain))
}

/// Send-time desktop revalidation. wm9: desktops can
/// shrink between snapshot and send; a numbered-desktop
/// request rechecks the fresh count (sticky/`None` needs
/// no index and stays allowed).
pub fn check_fresh_desktop(desktop: Option<usize>, fresh_count: Option<u32>) -> Result<(), String> {
    let Some(d) = desktop else {
        return Ok(());
    };
    match fresh_count {
        Some(count) if (1..=64).contains(&count) && d < count as usize => Ok(()),
        _ => Err(format!(
            "desktop {} is no longer in range; refusing",
            d.saturating_add(1)
        )),
    }
}

fn parse_window_id(s: &str) -> Result<u64, String> {
    // Canonical only: no sign, leading zeros, whitespace, zero,
    // or ids outside the X11 32-bit space.
    let bad = || format!("bad window id {s:?} (decimal or 0xHEX)");
    let parsed = if let Some(hex) = s.strip_prefix("0x") {
        if hex.is_empty()
            || hex.len() > 8
            || !hex.bytes().all(|b| b.is_ascii_hexdigit())
            || (hex.len() > 1 && hex.starts_with('0'))
        {
            return Err(bad());
        }
        u64::from_str_radix(hex, 16).map_err(|_| bad())?
    } else {
        if s.is_empty()
            || s.len() > 10
            || !s.bytes().all(|b| b.is_ascii_digit())
            || (s.len() > 1 && s.starts_with('0'))
        {
            return Err(bad());
        }
        s.parse::<u64>().map_err(|_| bad())?
    };
    if parsed == 0 || parsed > u64::from(u32::MAX) {
        return Err(bad());
    }
    Ok(parsed)
}

fn parse_canon_i32(s: &str) -> Option<i32> {
    foundation::text::canonical_i32_option(s)
}

/// Parse the CLI spec (desktops are 1-based here, as users see
/// them): `activate:0x200`, `minimize:0x200`, `close:0x200`,
/// `moveresize:0x200:10,10,800,600`, `state:0x200:add:fullscreen`,
/// `desktop:0x200:2`, `desktop:0x200:sticky`, `switch:2`.
pub fn parse_cli_spec(spec: &str) -> Result<ControlRequest, String> {
    if spec.len() > 256 {
        return Err("control spec too long".into());
    }
    let parts: Vec<&str> = spec.split(':').collect();
    let desktop_1based = |s: &str| -> Result<usize, String> {
        if s.is_empty()
            || s.len() > 4
            || !s.bytes().all(|b| b.is_ascii_digit())
            || (s.len() > 1 && s.starts_with('0'))
        {
            return Err(format!("bad desktop {s:?} (1-based number)"));
        }
        let n: usize = s
            .parse()
            .map_err(|_| format!("bad desktop {s:?} (1-based number)"))?;
        if n > 1024 {
            return Err(format!("bad desktop {s:?} (1-based number)"));
        }
        n.checked_sub(1)
            .ok_or_else(|| "desktops are 1-based; 0 is invalid".to_string())
    };
    match parts.as_slice() {
        ["activate", id] => Ok(ControlRequest::Activate {
            window: parse_window_id(id)?,
        }),
        ["minimize", id] => Ok(ControlRequest::Minimize {
            window: parse_window_id(id)?,
        }),
        ["close", id] => Ok(ControlRequest::Close {
            window: parse_window_id(id)?,
        }),
        ["switch", d] => Ok(ControlRequest::SwitchDesktop {
            desktop: desktop_1based(d)?,
        }),
        ["desktop", id, d] => Ok(ControlRequest::MoveToDesktop {
            window: parse_window_id(id)?,
            desktop: if *d == "sticky" {
                None
            } else {
                Some(desktop_1based(d)?)
            },
        }),
        ["state", id, action, state] => Ok(ControlRequest::SetState {
            window: parse_window_id(id)?,
            action: StateAction::parse(action)
                .ok_or_else(|| format!("bad state action {action:?} (add|remove|toggle)"))?,
            state: WmState::parse(state).ok_or_else(|| {
                format!("bad state {state:?} (maximized|fullscreen|above|below|sticky|demands-attention)")
            })?,
        }),
        ["moveresize", id, rect] => {
            let nums: Vec<i32> = rect
                .split(',')
                .map(parse_canon_i32)
                .collect::<Option<_>>()
                .ok_or_else(|| format!("bad rect {rect:?} (x,y,w,h)"))?;
            match nums.as_slice() {
                // Positive and bounded (proof11): a moveresize
                // size no display reports is refused at parse.
                [x, y, w, h] if *w >= 1 && *h >= 1 && *w <= 32768 && *h <= 32768 => {
                    Ok(ControlRequest::MoveResize {
                        window: parse_window_id(id)?,
                        rect: Geo::new(*x, *y, *w, *h),
                    })
                }
                _ => Err(format!("bad rect {rect:?} (x,y,w,h)")),
            }
        }
        _ => Err(format!(
            "bad control spec {spec:?} (activate:ID | minimize:ID | close:ID | \
             moveresize:ID:x,y,w,h | state:ID:add|remove|toggle:STATE | \
             desktop:ID:N|sticky | switch:N)"
        )),
    }
}

/// Send one request for real: fresh snapshot, plan against it,
/// then one `XSendEvent` client message to the root window.
/// Returns the audit description of what was sent. The WM may
/// still ignore or adjust the request — that is EWMH semantics,
/// and callers verify by re-listing, never by assuming.
#[cfg(target_os = "linux")]
pub fn execute(
    display: Option<&str>,
    req: &ControlRequest,
    gate: &ControlGate,
    confirmed: bool,
) -> Result<String, String> {
    // wm9: gate/confirmation/shape first — a denied
    // request must not even connect to (or read every
    // window title from) the display it was denied for.
    plan(req, gate, confirmed, None)?;
    // One resolved display, one connection: snapshot,
    // plan, revalidate, and send all happen on it, so
    // the window identity checked is the one messaged.
    let (conn, display_name) = crate::ewmh::linux::open(display)?;
    let snap = crate::ewmh::linux::snapshot(&conn, &display_name);
    let planned = plan(req, gate, confirmed, Some(&snap))?;
    linux::send(&conn, &snap, req, &planned)?;
    Ok(planned.description)
}

#[cfg(not(target_os = "linux"))]
pub fn execute(
    _display: Option<&str>,
    req: &ControlRequest,
    gate: &ControlGate,
    confirmed: bool,
) -> Result<String, String> {
    // Denial is reported as denial on every platform.
    plan(req, gate, confirmed, None)?;
    Err(
        "EWMH control is X11/Linux only; this host needs the Win32 or \
         macOS Accessibility path (not wired)"
            .into(),
    )
}

#[cfg(target_os = "linux")]
mod linux {
    use super::{
        check_fresh_desktop, check_supported_atoms, check_target_identity, fresh_client_ids,
        ControlRequest, PlannedMessage,
    };
    use crate::ewmh::linux::{set_error_handler, sync_display, Conn, Display, XErrorEvent, Xid};
    use crate::ewmh::EwmhSnapshot;
    use std::ffi::{c_int, c_long, c_ulong};
    use std::sync::atomic::{AtomicI32, Ordering};

    const CLIENT_MESSAGE: c_int = 33;
    const SUBSTRUCTURE_NOTIFY_MASK: c_long = 1 << 19;
    const SUBSTRUCTURE_REDIRECT_MASK: c_long = 1 << 20;

    /// XClientMessageEvent layout (Xlib.h). The union is the
    /// 20-byte format-32 payload we use.
    #[repr(C)]
    struct XClientMessageEvent {
        ty: c_int,
        serial: c_ulong,
        send_event: c_int,
        display: *mut Display,
        window: Xid,
        message_type: Xid,
        format: c_int,
        data: [c_long; 5],
    }

    #[link(name = "X11")]
    extern "C" {
        fn XSendEvent(
            dpy: *mut Display,
            w: Xid,
            propagate: c_int,
            event_mask: c_long,
            event: *mut XClientMessageEvent,
        ) -> c_int;
    }

    /// Last async X error code captured around send/sync
    /// (0 = none). The default X error handler exits the
    /// process; a target that vanished mid-send must be an
    /// `Err`, not an exit. The handler is process-global
    /// (Xlib has no per-display handler), so it is
    /// installed only for the send+sync window and the
    /// previous handler is restored immediately after —
    /// the same pattern the listing path already uses.
    static CAPTURED_ERROR: AtomicI32 = AtomicI32::new(0);

    unsafe extern "C" fn capture_errors(_dpy: *mut Display, ev: *mut XErrorEvent) -> c_int {
        let code = if ev.is_null() {
            -1
        } else {
            i32::from(unsafe { (*ev).error_code })
        };
        CAPTURED_ERROR.store(if code == 0 { -1 } else { code }, Ordering::SeqCst);
        0
    }

    /// Send on the snapshot's own connection, after
    /// revalidating on that connection immediately before
    /// `XSendEvent`: the target still exists with the
    /// same identity, and the requested atoms are in
    /// `_NET_SUPPORTED` when that list is available.
    pub fn send(
        conn: &Conn,
        snap: &EwmhSnapshot,
        req: &ControlRequest,
        planned: &PlannedMessage,
    ) -> Result<(), String> {
        let dpy = conn.dpy();
        let root = conn.root();
        // _NET_SUPPORTED, when available as a format-32
        // atom list, gates the requested atoms.
        // wm8: present-but-empty/wrong-format/unresolvable
        // is Some([]) (affirmative corrupt evidence, refused
        // by check_supported_atoms); only an absent/
        // unreadable property is None (no evidence).
        let supported_names: Option<Vec<String>> =
            match conn.prop(root, conn.atom("_NET_SUPPORTED")) {
                Some((32, _, values)) => Some(
                    values
                        .iter()
                        .take(256)
                        .filter(|a| **a != 0 && **a <= u64::from(u32::MAX))
                        .filter_map(|a| conn.atom_name(*a as Xid))
                        .collect(),
                ),
                Some(_) => Some(Vec::new()),
                None => None,
            };
        check_supported_atoms(supported_names.as_deref(), planned)?;
        // wm9: revalidate a numbered desktop against the
        // fresh count, not only the snapshot's.
        let req_desktop = match req {
            ControlRequest::MoveToDesktop { desktop, .. } => *desktop,
            ControlRequest::SwitchDesktop { desktop } => Some(*desktop),
            _ => None,
        };
        if req_desktop.is_some() {
            let fresh_count = conn
                .cardinals_prop(root, "_NET_NUMBER_OF_DESKTOPS")
                .and_then(|v| crate::ewmh::single_cardinal(&v));
            check_fresh_desktop(req_desktop, fresh_count)?;
        }
        // Target revalidation on the sending connection.
        if let Some(window) = req.window() {
            let stacking = conn.cardinals_prop(root, "_NET_CLIENT_LIST_STACKING");
            let plain = conn.cardinals_prop(root, "_NET_CLIENT_LIST");
            let fresh_ids = fresh_client_ids(stacking.as_deref(), plain.as_deref())?;
            let snapshot_window = snap.windows.iter().find(|w| w.id == window);
            let fresh_app = conn.wm_class(window as Xid);
            let fresh_pid = conn
                .cardinals_prop(window as Xid, "_NET_WM_PID")
                .and_then(|v| crate::ewmh::single_cardinal(&v))
                .filter(|p| *p != 0);
            check_target_identity(
                window,
                &fresh_ids,
                snapshot_window.map(|w| w.app.as_str()).unwrap_or(""),
                &fresh_app,
                snapshot_window.and_then(|w| w.pid),
                fresh_pid,
                matches!(req, ControlRequest::Close { .. }),
            )?;
        }
        // Intern message/state atoms (creating them is
        // harmless when no WM listens; execute already
        // refused that case via the snapshot).
        let intern = |name: &str| -> Result<Xid, String> {
            let atom = conn.atom_create(name);
            if atom == 0 {
                Err(format!("XInternAtom({name}) failed"))
            } else {
                Ok(atom)
            }
        };
        let mut data: [c_long; 5] = planned.data.map(|v| v as c_long);
        for (slot, name) in planned.state_atoms.iter().enumerate() {
            if let Some(name) = name {
                data[1 + slot] = intern(name)? as c_long;
            }
        }
        let mut event = XClientMessageEvent {
            ty: CLIENT_MESSAGE,
            serial: 0,
            send_event: 1,
            display: dpy,
            window: planned.target_window.map(|w| w as Xid).unwrap_or(root),
            message_type: intern(planned.message_type)?,
            format: 32,
            data,
        };
        // EWMH: client messages go to the root window with
        // SubstructureRedirect|SubstructureNotify so the WM
        // (which selected redirect on root) receives them.
        // Capture async errors around send/sync so a
        // vanished target returns Err instead of the
        // default handler exiting the process.
        unsafe {
            let previous = set_error_handler(Some(capture_errors));
            // Flush errors from the revalidation reads so
            // only send/sync errors are attributed here.
            sync_display(dpy);
            CAPTURED_ERROR.store(0, Ordering::SeqCst);
            let ok = XSendEvent(
                dpy,
                root,
                0,
                SUBSTRUCTURE_REDIRECT_MASK | SUBSTRUCTURE_NOTIFY_MASK,
                &mut event,
            );
            sync_display(dpy);
            let captured = CAPTURED_ERROR.swap(0, Ordering::SeqCst);
            set_error_handler(previous);
            if captured != 0 {
                return Err(format!(
                    "X error {captured} sending {} (target may have vanished)",
                    planned.message_type
                ));
            }
            if ok == 0 {
                return Err("XSendEvent failed".into());
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn proof8_minimize_is_state_not_focus() {
        let req = ControlRequest::Minimize { window: 0x200 };
        assert!(plan(
            &req,
            &ControlGate::parse("focus").unwrap(),
            false,
            Some(&snap())
        )
        .is_err());
        assert!(plan(
            &req,
            &ControlGate::parse("state").unwrap(),
            false,
            Some(&snap())
        )
        .is_ok());
    }
    use super::*;
    use crate::ewmh::EwmhWindow;

    fn snap() -> EwmhSnapshot {
        EwmhSnapshot {
            display: ":99".into(),
            supported: true,
            wm_name: Some("Openbox".into()),
            active_window: Some(0x200),
            current_desktop: Some(0),
            desktop_count: Some(2),
            desktop_names: vec!["One".into(), "Two".into()],
            workareas: vec![Geo::new(0, 0, 1920, 1040); 2],
            windows: vec![EwmhWindow {
                id: 0x200,
                title: "Files".into(),
                app: "CrabbyFiles".into(),
                desktop: Some(0),
                sticky: false,
                pid: Some(42),
                rect: Some(Geo::new(10, 10, 800, 600)),
                minimized: false,
                maximized: false,
                fullscreen: false,
                always_on_top: false,
                urgent: false,
                state_atoms: vec![],
                wm_state: None,
            }],
        }
    }

    fn full_gate() -> ControlGate {
        ControlGate::parse("all,close").unwrap()
    }

    #[test]
    fn gate_is_deny_by_default_and_all_excludes_close() {
        let req = ControlRequest::Activate { window: 0x200 };
        let err = plan(&req, &ControlGate::default(), false, Some(&snap())).unwrap_err();
        assert!(err.contains("denied") && err.contains("CRABBY_WM_EWMH_CONTROL=focus"));
        let all = ControlGate::parse("all").unwrap();
        assert!(all.focus && all.move_resize && all.state && all.workspace);
        assert!(!all.close, "all must never imply close");
        assert!(ControlGate::parse("focus, bogus").is_err());
        assert_eq!(ControlGate::parse("").unwrap(), ControlGate::default());
    }

    #[test]
    fn close_needs_gate_and_confirmation() {
        let req = ControlRequest::Close { window: 0x200 };
        assert!(plan(
            &req,
            &ControlGate::parse("all").unwrap(),
            true,
            Some(&snap())
        )
        .is_err());
        assert!(plan(&req, &full_gate(), false, Some(&snap()))
            .unwrap_err()
            .contains("confirmation"));
        let planned = plan(&req, &full_gate(), true, Some(&snap())).unwrap();
        assert_eq!(planned.message_type, "_NET_CLOSE_WINDOW");
        assert_eq!(planned.data, [0, 2, 0, 0, 0]);
        assert!(planned.description.contains("not a kill"));
    }

    #[test]
    fn encodings_match_ewmh_layouts() {
        let g = full_gate();
        let s = snap();
        let p = plan(
            &ControlRequest::Activate { window: 0x200 },
            &g,
            false,
            Some(&s),
        )
        .unwrap();
        assert_eq!(
            (p.message_type, p.data),
            ("_NET_ACTIVE_WINDOW", [2, 0, 0, 0, 0])
        );
        let p = plan(
            &ControlRequest::MoveResize {
                window: 0x200,
                rect: Geo::new(10, 20, 800, 600),
            },
            &g,
            false,
            Some(&s),
        )
        .unwrap();
        assert_eq!(p.message_type, "_NET_MOVERESIZE_WINDOW");
        assert_eq!(p.data, [1 | (0b1111 << 8) | (2 << 12), 10, 20, 800, 600]);
        let p = plan(
            &ControlRequest::SetState {
                window: 0x200,
                action: StateAction::Toggle,
                state: WmState::Maximized,
            },
            &g,
            false,
            Some(&s),
        )
        .unwrap();
        assert_eq!(p.data, [2, 0, 0, 2, 0]);
        assert_eq!(
            p.state_atoms,
            [
                Some("_NET_WM_STATE_MAXIMIZED_VERT"),
                Some("_NET_WM_STATE_MAXIMIZED_HORZ")
            ]
        );
        let p = plan(
            &ControlRequest::MoveToDesktop {
                window: 0x200,
                desktop: None,
            },
            &g,
            false,
            Some(&s),
        )
        .unwrap();
        assert_eq!(p.data[0], 0xFFFF_FFFF, "sticky sentinel");
        let p = plan(
            &ControlRequest::SwitchDesktop { desktop: 1 },
            &g,
            false,
            Some(&s),
        )
        .unwrap();
        assert_eq!(
            (p.message_type, p.target_window, p.data[0]),
            ("_NET_CURRENT_DESKTOP", None, 1)
        );
        let p = plan(
            &ControlRequest::Minimize { window: 0x200 },
            &g,
            false,
            Some(&s),
        )
        .unwrap();
        assert_eq!((p.message_type, p.data[0]), ("WM_CHANGE_STATE", 3));
    }

    #[test]
    fn snapshot_validation_refuses_stale_targets() {
        let g = full_gate();
        let s = snap();
        assert!(plan(
            &ControlRequest::Activate { window: 0x999 },
            &g,
            false,
            Some(&s)
        )
        .unwrap_err()
        .contains("not in the current EWMH client list"));
        assert!(plan(
            &ControlRequest::SwitchDesktop { desktop: 5 },
            &g,
            false,
            Some(&s)
        )
        .unwrap_err()
        .contains("out of range"));
        let mut bare = snap();
        bare.supported = false;
        assert!(plan(
            &ControlRequest::Activate { window: 0x200 },
            &g,
            false,
            Some(&bare)
        )
        .unwrap_err()
        .contains("bare X"));
        // No snapshot = pure encoding still gate-checked (dry runs
        // against a model), but geometry sanity always applies.
        assert!(plan(
            &ControlRequest::MoveResize {
                window: 1,
                rect: Geo::new(0, 0, 0, 600)
            },
            &g,
            false,
            None
        )
        .is_err());
        // i32::MIN origin must refuse, not panic/wrap past.
        for rect in [
            Geo::new(i32::MIN, 0, 800, 600),
            Geo::new(0, i32::MIN, 800, 600),
        ] {
            assert!(plan(
                &ControlRequest::MoveResize { window: 1, rect },
                &g,
                false,
                None
            )
            .is_err());
        }
    }

    #[test]
    fn cli_spec_parsing() {
        assert_eq!(
            parse_cli_spec("activate:0x200").unwrap(),
            ControlRequest::Activate { window: 0x200 }
        );
        assert_eq!(
            parse_cli_spec("switch:2").unwrap(),
            ControlRequest::SwitchDesktop { desktop: 1 },
            "CLI desktops are 1-based"
        );
        assert_eq!(
            parse_cli_spec("desktop:512:sticky").unwrap(),
            ControlRequest::MoveToDesktop {
                window: 512,
                desktop: None
            }
        );
        assert_eq!(
            parse_cli_spec("state:0x200:add:fullscreen").unwrap(),
            ControlRequest::SetState {
                window: 0x200,
                action: StateAction::Add,
                state: WmState::Fullscreen
            }
        );
        assert_eq!(
            parse_cli_spec("moveresize:0x200:10,20,800,600").unwrap(),
            ControlRequest::MoveResize {
                window: 0x200,
                rect: Geo::new(10, 20, 800, 600)
            }
        );
        assert!(parse_cli_spec("kill:0x200").is_err(), "no kill verb exists");
        assert!(parse_cli_spec("switch:0").is_err());
        assert!(parse_cli_spec("activate:xyz").is_err());
    }
    #[test]
    fn proof62_control_canonical_ids_and_no_overflow() {
        for bad in [
            "activate:0",
            "activate:+512",
            "activate:0512",
            "activate:0x0200",
            "activate:0x+200",
            "activate:4294967296",
            "switch:+2",
            "switch:02",
            "switch:999999999",
            "desktop:0x200:999999999",
            "moveresize:0x200:+10,10,800,600",
            "moveresize:0x200:010,10,800,600",
            "moveresize:0x200:10,10,0,600",
        ] {
            assert!(parse_cli_spec(bad).is_err(), "{bad}");
        }
        // Library-constructed huge desktop must error, not overflow-panic.
        let g = full_gate();
        assert!(plan(
            &ControlRequest::SwitchDesktop {
                desktop: usize::MAX
            },
            &g,
            false,
            None
        )
        .is_err());
        assert!(plan(
            &ControlRequest::MoveToDesktop {
                window: 0x200,
                desktop: Some(usize::MAX)
            },
            &g,
            false,
            None
        )
        .is_err());
        assert!(plan(
            &ControlRequest::Activate {
                window: 0x1_0000_0000
            },
            &g,
            false,
            None
        )
        .is_err());
        assert!(ControlGate::parse("focus,,close").is_err());
        assert!(ControlGate::parse("focus,focus").is_err());
        assert!(ControlGate::parse(",focus").is_err());
    }
}

#[cfg(test)]
mod proof170_tests {
    use super::*;
    #[test]
    fn proof170_ewmh_gate_state_and_cli_exact_grammar() {
        for bad in [
            " focus",
            "focus ",
            "FOCUS",
            "move_resize",
            "moveresize",
            "desktop",
            "focus,all",
            "all,focus",
            "focus,\u{a0}close",
            "focus, close",
        ] {
            assert!(ControlGate::parse(bad).is_err(), "{bad:?}");
        }
        assert!(ControlGate::parse("focus,move,state,workspace,close").is_ok());
        assert!(ControlGate::parse("all,close").is_ok());
        for bad in ["on", "off", "Add", "ADD", " add"] {
            assert_eq!(StateAction::parse(bad), None, "{bad:?}");
        }
        for bad in [
            "maximize",
            "always-on-top",
            "urgent",
            "Fullscreen",
            "demands_attention",
        ] {
            assert_eq!(WmState::parse(bad), None, "{bad:?}");
        }
        assert_eq!(
            WmState::parse("demands-attention"),
            Some(WmState::DemandsAttention)
        );
        for bad in [
            "desktop:512:all",
            "desktop:512:STICKY",
            "state:512:on:fullscreen",
            "state:512:add:urgent",
        ] {
            assert!(parse_cli_spec(bad).is_err(), "{bad:?}");
        }
    }
}

#[cfg(test)]
mod proof7b_tests {
    use super::*;
    #[test]
    fn proof7_desktop_extreme_refused_without_snapshot() {
        let gate = ControlGate {
            workspace: true,
            ..Default::default()
        };
        assert!(plan(
            &ControlRequest::SwitchDesktop {
                desktop: usize::MAX
            },
            &gate,
            true,
            None
        )
        .is_err());
        assert!(plan(
            &ControlRequest::MoveToDesktop {
                window: 1,
                desktop: Some(usize::MAX)
            },
            &gate,
            true,
            None
        )
        .is_err());
        assert!(plan(
            &ControlRequest::SwitchDesktop { desktop: 3 },
            &gate,
            true,
            None
        )
        .is_ok());
    }
}

#[cfg(test)]
mod proof11_tests {
    use super::*;
    #[test]
    fn proof11_cli_spec_canonical_bounded_ids() {
        assert!(parse_cli_spec("activate:0x200").is_ok());
        assert!(parse_cli_spec("switch:2").is_ok());
        for bad in [
            "activate:0",
            "activate:+512",
            "activate:0512",
            "activate:0x000200",
            "activate:4294967296",
            "switch:+2",
            "switch:02",
            "switch:999999999",
            "moveresize:0x200:10,10,0,600",
            "moveresize:0x200:10,10,-5,600",
            "moveresize:0x200:+10,10,800,600",
        ] {
            assert!(parse_cli_spec(bad).is_err(), "{bad}");
        }
    }
}

#[cfg(test)]
mod proof13_tests {
    use super::*;
    #[test]
    fn proof13_control_gate_canonical_tokens_only() {
        assert!(ControlGate::parse("focus,close").unwrap().close);
        for bad in [
            "CLOSE",
            " close ",
            "focus,,close",
            "focus,close,",
            "move_resize",
            "desktop",
            "\u{a0}close\u{a0}",
            "focus,focus",
        ] {
            assert!(
                ControlGate::parse(bad).is_err(),
                "{bad:?} granted a capability"
            );
        }
    }
}

#[cfg(test)]
mod proof21_tests {
    use super::*;
    #[test]
    fn proof21_plan_refuses_window_id_that_truncates_on_wire() {
        let gate = ControlGate::parse("focus").unwrap();
        let req = ControlRequest::Activate {
            window: 0x1_0000_0001,
        };
        assert!(
            plan(&req, &gate, false, None).is_err(),
            "wide window id planned; wire cast truncates to 0x1"
        );
    }
}

#[cfg(test)]
mod wm3_tests {
    use super::*;
    use crate::ewmh::EwmhWindow;

    fn snap() -> EwmhSnapshot {
        EwmhSnapshot {
            display: ":99".into(),
            supported: true,
            wm_name: None,
            active_window: Some(0x200),
            current_desktop: Some(0),
            desktop_count: Some(2),
            desktop_names: vec![],
            workareas: vec![],
            windows: vec![EwmhWindow {
                id: 0x200,
                title: "Files".into(),
                app: "CrabbyFiles".into(),
                desktop: Some(0),
                sticky: false,
                pid: Some(42),
                rect: None,
                minimized: false,
                maximized: false,
                fullscreen: false,
                always_on_top: false,
                urgent: false,
                state_atoms: vec![],
                wm_state: None,
            }],
        }
    }

    #[test]
    fn unknown_desktop_count_refuses_numbered_desktop() {
        let gate = ControlGate::parse("workspace").unwrap();
        let mut s = snap();
        s.desktop_count = None;
        assert!(plan(
            &ControlRequest::SwitchDesktop { desktop: 0 },
            &gate,
            false,
            Some(&s)
        )
        .is_err());
        assert!(plan(
            &ControlRequest::MoveToDesktop {
                window: 0x200,
                desktop: Some(0)
            },
            &gate,
            false,
            Some(&s)
        )
        .is_err());
        // Sticky move carries no index and stays allowed.
        assert!(plan(
            &ControlRequest::MoveToDesktop {
                window: 0x200,
                desktop: None
            },
            &gate,
            false,
            Some(&s)
        )
        .is_ok());
    }

    #[test]
    fn supported_atoms_gate_close_and_state() {
        let gate = ControlGate::parse("all,close").unwrap();
        let s = snap();
        let close = plan(
            &ControlRequest::Close { window: 0x200 },
            &gate,
            true,
            Some(&s),
        )
        .unwrap();
        // No list available: allowed. Present-but-empty
        // list (wm8): refused. List without the atom:
        // refused. List with it: allowed.
        assert!(check_supported_atoms(None, &close).is_ok());
        assert!(check_supported_atoms(Some(&[]), &close).is_err());
        let names = vec!["_NET_ACTIVE_WINDOW".to_string()];
        assert!(check_supported_atoms(Some(&names), &close).is_err());
        let names = vec!["_NET_CLOSE_WINDOW".to_string()];
        assert!(check_supported_atoms(Some(&names), &close).is_ok());
        // State atoms must be advertised too.
        let state = plan(
            &ControlRequest::SetState {
                window: 0x200,
                action: StateAction::Add,
                state: WmState::Fullscreen,
            },
            &gate,
            false,
            Some(&s),
        )
        .unwrap();
        let names = vec!["_NET_WM_STATE".to_string()];
        assert!(check_supported_atoms(Some(&names), &state).is_err());
        let names = vec![
            "_NET_WM_STATE".to_string(),
            "_NET_WM_STATE_FULLSCREEN".to_string(),
        ];
        assert!(check_supported_atoms(Some(&names), &state).is_ok());
        // ICCCM minimize is exempt from _NET_SUPPORTED,
        // even an empty/corrupt one.
        let minimize = plan(
            &ControlRequest::Minimize { window: 0x200 },
            &gate,
            false,
            Some(&s),
        )
        .unwrap();
        assert!(check_supported_atoms(Some(&names), &minimize).is_ok());
        assert!(check_supported_atoms(Some(&[]), &minimize).is_ok());
    }

    #[test]
    fn target_identity_revalidation() {
        // Still present, same class and pid.
        assert!(check_target_identity(
            0x200,
            &[0x200, 0x300],
            "CrabbyFiles",
            "CrabbyFiles",
            Some(42),
            Some(42),
            true
        )
        .is_ok());
        // Vanished from the client list.
        assert!(
            check_target_identity(0x200, &[0x300], "CrabbyFiles", "", Some(42), None, false)
                .is_err()
        );
        // Id recycled by another app / pid.
        assert!(check_target_identity(
            0x200,
            &[0x200],
            "CrabbyFiles",
            "Firefox",
            Some(42),
            Some(42),
            true
        )
        .is_err());
        assert!(check_target_identity(
            0x200,
            &[0x200],
            "CrabbyFiles",
            "CrabbyFiles",
            Some(42),
            Some(99),
            true
        )
        .is_err());
        // No snapshot identity recorded: presence is enough
        // for a non-close request, never for close.
        assert!(check_target_identity(0x200, &[0x200], "", "Anything", None, None, false).is_ok());
        assert!(check_target_identity(0x200, &[0x200], "", "Anything", None, None, true).is_err());
        assert!(check_target_identity(0x200, &[0x200], "", "", None, Some(42), true).is_err());
        // One recorded identity that still matches is enough
        // to close: class-only, and pid-only.
        assert!(check_target_identity(
            0x200,
            &[0x200],
            "CrabbyFiles",
            "CrabbyFiles",
            None,
            None,
            true
        )
        .is_ok());
        assert!(
            check_target_identity(0x200, &[0x200], "", "Anything", Some(42), Some(42), true)
                .is_ok()
        );
        // Oversized fresh list refuses before scanning.
        let flood = vec![0x200u64; MAX_EWMH_WINDOWS + 1];
        assert!(check_target_identity(
            0x200,
            &flood,
            "CrabbyFiles",
            "CrabbyFiles",
            None,
            None,
            false
        )
        .is_err());
    }

    #[test]
    fn plan_refuses_duplicate_and_oversized_snapshot_windows() {
        let gate = ControlGate::parse("all,close").unwrap();
        let req = ControlRequest::Activate { window: 0x200 };
        let mut dup = snap();
        dup.windows.push(dup.windows[0].clone());
        assert!(plan(&req, &gate, false, Some(&dup))
            .unwrap_err()
            .contains("duplicate"));
        let mut flood = snap();
        let template = flood.windows[0].clone();
        flood.windows = (0..=MAX_EWMH_WINDOWS)
            .map(|i| {
                let mut w = template.clone();
                w.id = 0x1000 + i as u64;
                w
            })
            .collect();
        assert!(plan(&req, &gate, false, Some(&flood))
            .unwrap_err()
            .contains("cap"));
    }
}

#[cfg(test)]
mod wm9_tests {
    use super::*;

    #[test]
    fn wm9_denied_execute_never_touches_display() {
        // A display name that would fail validation/open:
        // the gate denial must win, proving execute checks
        // the gate before connecting or reading windows.
        let req = ControlRequest::Close { window: 0x200 };
        let err = execute(
            Some("bad display\nforged"),
            &req,
            &ControlGate::default(),
            true,
        )
        .unwrap_err();
        assert!(err.contains("denied"), "{err}");
        // Unconfirmed close with the capability enabled is
        // likewise refused before any display access.
        let gate = ControlGate::parse("close").unwrap();
        let err = execute(Some("bad display\nforged"), &req, &gate, false).unwrap_err();
        assert!(err.contains("confirmation"), "{err}");
    }

    #[test]
    fn wm9_fresh_client_list_needs_authoritative_plain() {
        // Stacking-only (plain corrupt/absent since the
        // snapshot) must not authorise a send.
        assert!(fresh_client_ids(Some(&[0x200]), None).is_err());
        assert!(fresh_client_ids(None, None).is_err());
        assert_eq!(
            fresh_client_ids(Some(&[0x200]), Some(&[0x200, 0x300])).unwrap(),
            vec![0x200, 0x300]
        );
        assert_eq!(
            fresh_client_ids(None, Some(&[])).unwrap(),
            Vec::<u64>::new()
        );
        // Over-cap merged list is partial truth.
        let full: Vec<u32> = (1..=MAX_EWMH_WINDOWS as u32).collect();
        assert!(fresh_client_ids(Some(&full), Some(&[999_999])).is_err());
    }

    #[test]
    fn wm9_fresh_desktop_rechecked_at_send() {
        assert!(
            check_fresh_desktop(None, None).is_ok(),
            "sticky needs no count"
        );
        assert!(check_fresh_desktop(Some(1), Some(2)).is_ok());
        // Shrunk / corrupt / implausible fresh count refuses.
        assert!(check_fresh_desktop(Some(1), Some(1)).is_err());
        assert!(check_fresh_desktop(Some(0), None).is_err());
        assert!(check_fresh_desktop(Some(0), Some(0)).is_err());
        assert!(check_fresh_desktop(Some(100), Some(1000)).is_err());
    }

    #[test]
    fn wm9_identity_errors_redact_app_and_pid() {
        let err = check_target_identity(
            0x200,
            &[0x200],
            "SecretApp",
            "OtherApp",
            Some(4242),
            Some(4242),
            true,
        )
        .unwrap_err();
        assert!(
            !err.contains("SecretApp") && !err.contains("OtherApp"),
            "{err}"
        );
        let err =
            check_target_identity(0x200, &[0x200], "App", "App", Some(4242), Some(9999), true)
                .unwrap_err();
        assert!(!err.contains("4242") && !err.contains("9999"), "{err}");
        // Over-long forged identity refuses, never compares.
        let long = "x".repeat(129);
        assert!(check_target_identity(0x200, &[0x200], &long, &long, None, None, false).is_err());
    }

    #[test]
    fn wm9_plan_forged_desktop_count_and_supported_names() {
        let gate = ControlGate::parse("workspace").unwrap();
        let req = ControlRequest::SwitchDesktop { desktop: 100 };
        let mut snap = EwmhSnapshot {
            display: ":0".into(),
            supported: true,
            wm_name: None,
            active_window: None,
            current_desktop: Some(0),
            desktop_count: Some(1000),
            desktop_names: Vec::new(),
            workareas: Vec::new(),
            windows: Vec::new(),
        };
        assert!(plan(&req, &gate, false, Some(&snap)).is_err());
        snap.desktop_count = Some(0);
        let req0 = ControlRequest::SwitchDesktop { desktop: 0 };
        assert!(plan(&req0, &gate, false, Some(&snap)).is_err());
        // An over-long forged supported-name is not evidence.
        let planned = plan(
            &ControlRequest::Activate { window: 0x200 },
            &ControlGate::parse("focus").unwrap(),
            false,
            None,
        )
        .unwrap();
        let names = vec![format!("_NET_ACTIVE_WINDOW{}", "x".repeat(200))];
        assert!(check_supported_atoms(Some(&names), &planned).is_err());
    }
}
