//! Crabby Window Management — tiling / workspaces / Alt-Tab
//! demo surface on the Crabby UI engine (own platform/render/
//! text/theme crates, no frameworks, no new dependencies, no
//! emojis: icons are drawn vector shapes).
//!
//!   crabby-wm [--theme light|dark|glass]
//!             [--view tiling|overview|alttab|snap|dialog]
//!   crabby-wm --render out.png   (headless screenshot of
//!             the demo desktop only: no host probe, no
//!             real windows, ever)
//!   crabby-wm --list-windows     (real X11/EWMH readout)
//!   crabby-wm --wayland-list-windows
//!             (real Wayland toplevel readout, zwlr)
//!   crabby-wm --publish-foreground-app FILE [--watch-secs N]
//!             (foreground-app seam producer, EWMH/Wayland-fed)
//! Env equivalents: CRABBY_WM_THEME / _VIEW / _RENDER.
//!
//! Honest scope: on a Wayland session whose compositor offers
//! `zwlr_foreign_toplevel_manager_v1`, the canvas windows are
//! the real toplevels enumerated from the compositor (and
//! workspaces from `ext-workspace-v1` when offered), labelled
//! as such; otherwise they are model windows. The sidebar
//! shows the real host probe (session, DRM outputs, compositor
//! process on Linux), `--list-windows` lists real windows
//! read-only from an X11/EWMH window manager, and gated CLI
//! control (`--control` / `--wayland-control`, dry-run by
//! default) can ask the host WM/compositor to
//! focus/restate/close real windows; the GUI itself does not
//! drive control. Closing a
//! window always asks first, in the UI and in the agent API;
//! there is no kill action anywhere.

use crabby_suite_ui::chrome;

use std::time::Duration;

use chrome::{Btn, Hits, Pal, Text, CRAB};
use crabby_wm::encode_png_argb;
use crabby_wm::model::{
    demo_wm, AltTabSession, Direction, FocusPolicy, Geo, LayoutKind, Placement, SnapLayout,
    SnapZone, Window, WindowState, Wm,
};
use crabby_wm::probe::{probe_host, SessionProbe};
use foundation::{Color, Point, Rect};
use platform::{create_window, Event, Key as PKey, MouseButton, WindowConfig};
use render::{Framebuffer, Painter};
use ui::ThemeKind;

const SIDEBAR_W: f32 = 252.0;

/// Externally sourced labels (titles/app ids/output names)
/// never reach terminal/dialog raw: ESC/newline/bidi in a
/// title was terminal injection / forged listing lines /
/// misleading close-confirmation text.
fn clean_label(text: &str) -> String {
    crabby_wm::shell::sanitize_display_text(text, 256)
}

/// Shape-only rendering of a caller-supplied argument for
/// error messages: never echo the raw value (it may be a
/// secret pasted into the wrong flag, or carry terminal
/// escapes), only how long it was.
fn arg_shape(value: &str) -> String {
    format!("<{} char(s)>", value.chars().take(4097).count())
}

/// Rows printed by the terminal list modes before the
/// truncation marker.
const MAX_LIST_ROWS: usize = 256;

/// Items joined into one list-mode row before the
/// `…(+N more)` marker: a toplevel on thousands of outputs
/// (or a workspace with thousands of coordinates) must not
/// produce an unbounded row.
const MAX_LIST_JOIN: usize = 16;

/// Write one line of terminal output, ignoring errors —
/// a closed pipe (`--list-windows | head -1`) is a clean
/// exit, not a panic. `println!` panics on EPIPE.
fn emit_line(w: &mut dyn std::io::Write, text: &str) {
    let _ = writeln!(w, "{text}");
}

macro_rules! outln {
    ($($t:tt)*) => {{
        let mut lock = std::io::stdout().lock();
        emit_line(&mut lock, &format!($($t)*));
    }};
}
macro_rules! errln {
    ($($t:tt)*) => {{
        let mut lock = std::io::stderr().lock();
        emit_line(&mut lock, &format!($($t)*));
    }};
}

/// `[a, b, …(+N more)]` for a list-mode row, capped at
/// [`MAX_LIST_JOIN`] items however long the input is.
fn capped_list<T: std::fmt::Display>(items: &[T]) -> String {
    let shown: Vec<String> = items
        .iter()
        .take(MAX_LIST_JOIN)
        .map(|i| i.to_string())
        .collect();
    if items.len() > MAX_LIST_JOIN {
        format!(
            "[{},\u{2026}(+{} more)]",
            shown.join(", "),
            items.len() - MAX_LIST_JOIN
        )
    } else {
        format!("[{}]", shown.join(", "))
    }
}

/// Close-confirmation state: identity snapshot + expiry.
/// The dialog only ever closes the exact window (id +
/// title + app) it was armed for, within 120s.
struct ConfirmClose {
    id: u64,
    title: String,
    app: String,
    /// Monotonic deadline: a wall-clock set-back must not
    /// extend a close confirmation past its TTL.
    expires_at: std::time::Instant,
}

const CONFIRM_CLOSE_TTL_SECS: u64 = 120;

/// Tile window for the Alt-Tab switcher: `tiles` entries
/// around `index`, so the selection is always visible even
/// past the first screenful. Returns (start, end).
fn alt_tab_window(order_len: usize, index: usize, tiles: usize) -> (usize, usize) {
    if order_len <= tiles {
        return (0, order_len);
    }
    let index = index.min(order_len - 1);
    let start = index.saturating_sub(tiles / 2).min(order_len - tiles);
    (start, start + tiles)
}

/// Workspace rows that fit the sidebar budget (48px each),
/// at least one: rows past the budget were drawn (and hit-
/// registered) over the layout/view/probe sections and the
/// status bar, so invisible rows stayed clickable.
fn capped_sidebar_rows(total: usize, budget_px: f32) -> usize {
    if total == 0 {
        return 0;
    }
    ((budget_px / 48.0).floor() as usize).clamp(1, total)
}

#[derive(Clone, Copy, PartialEq)]
enum View {
    Tiling,
    Overview,
    AltTab,
    Snap,
}

impl View {
    fn from_str(s: &str) -> Option<View> {
        // Exact documented tokens only (proof172): no case-fold
        // or alias repair, so CLI/env/view: hit ids agree.
        match s {
            "tiling" => Some(View::Tiling),
            "overview" => Some(View::Overview),
            "alttab" => Some(View::AltTab),
            "snap" => Some(View::Snap),
            _ => None,
        }
    }
    fn label(self) -> &'static str {
        match self {
            View::Tiling => "Tiling",
            View::Overview => "Overview",
            View::AltTab => "Alt-Tab",
            View::Snap => "Snap",
        }
    }
}

/// Hit-id numeric suffix exactly as the writer formats it
/// (`ws:{id}` / `win:{id}` / `snap-layout:{i}`): canonical
/// decimal, no sign, padding or leading zeros (proof172).
fn canonical_hit_id(n: &str) -> Option<u64> {
    if n.is_empty() || !n.bytes().all(|b| b.is_ascii_digit()) || (n.len() > 1 && n.starts_with('0'))
    {
        return None;
    }
    n.parse().ok()
}

struct App {
    kind: ThemeKind,
    hover: Point,
    hits: Hits,
    status: String,
    wm: Wm,
    probe: SessionProbe,
    view: View,
    alt_tab: Option<AltTabSession>,
    confirm_close: Option<ConfirmClose>,
    snap_layout: Option<SnapLayout>,
    /// Honest window-source label: real Wayland toplevels
    /// when the compositor offered them, else model.
    source_label: String,
    /// True only when `probe` was read from this host.
    /// The `--render` demo app never probes, and its
    /// sidebar must not claim a real host readout.
    probe_real: bool,
}

impl App {
    fn new(kind: ThemeKind, view: View, dialog: bool) -> Self {
        let mut wm = demo_wm();
        let probe = probe_host();
        // On a Wayland session, source the window list from
        // the compositor's foreign-toplevel enumeration when
        // offered (short deadline: this is GUI startup, and
        // a slow compositor must not hang it). Failure keeps
        // the model desktop, labelled as such.
        let mut source_label = "model windows only".to_string();
        let mut status =
            "Model desktop: master-stack on workspace 1. Click a window, try Alt-Tab.".to_string();
        if probe.kind == crabby_wm::SessionKind::Wayland {
            match crabby_wm::WaylandWm::connect_env(Duration::from_secs(1)) {
                Ok(conn) if conn.has_toplevel_manager() => {
                    if let Ok(workspaces) = conn.workspaces() {
                        crabby_wm::wayland_sync_workspaces_into(&mut wm, &workspaces);
                    }
                    match conn.toplevels() {
                        Ok(snap) => {
                            let count = snap.toplevels.len();
                            crabby_wm::wayland_sync_into(&mut wm, &snap);
                            source_label = "real Wayland toplevels (zwlr), model canvas".into();
                            status = format!(
                                "{count} real toplevel(s) from the compositor                                  (zwlr-foreign-toplevel); canvas layout is a model."
                            );
                        }
                        Err(e) => {
                            status = format!("Model desktop (Wayland readout failed: {e})");
                        }
                    }
                }
                Ok(conn) => {
                    if let Ok(workspaces) = conn.workspaces() {
                        crabby_wm::wayland_sync_workspaces_into(&mut wm, &workspaces);
                    }
                    status = "Model windows: compositor offers ext-workspace but no                               foreign-toplevel global."
                        .into();
                }
                Err(_) => {
                    status = "Model desktop: compositor offers no foreign-toplevel                               or ext-workspace global (e.g. GNOME/Mutter)."
                        .into();
                }
            }
        }
        Self::finish(kind, view, dialog, wm, probe, status, source_label, true)
    }

    /// The `--render` app: demo model only. It must never
    /// embed real desktop state in a screenshot file, so
    /// it does not probe the host and does not sync real
    /// Wayland toplevels/workspaces — unlike the GUI path
    /// above, which is unchanged. There is deliberately
    /// no opt-in flag to render real state.
    fn new_demo(kind: ThemeKind, view: View, dialog: bool) -> Self {
        Self::finish(
            kind,
            view,
            dialog,
            demo_wm(),
            SessionProbe {
                kind: crabby_wm::SessionKind::None,
                display: None,
                wayland_display: None,
                desktop: None,
                compositor: None,
                drm_outputs: Vec::new(),
            },
            "Demo desktop render: model windows only, no host state.".to_string(),
            "demo windows only (render; no host state)".to_string(),
            false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn finish(
        kind: ThemeKind,
        view: View,
        dialog: bool,
        wm: Wm,
        probe: SessionProbe,
        status: String,
        source_label: String,
        probe_real: bool,
    ) -> Self {
        let mut app = Self {
            kind,
            hover: Point::new(-10.0, -10.0),
            hits: Hits::default(),
            status,
            wm,
            probe,
            view,
            alt_tab: None,
            confirm_close: None,
            snap_layout: None,
            source_label,
            probe_real,
        };
        if view == View::AltTab {
            app.begin_alt_tab();
        }
        if view == View::Snap {
            app.enter_snap();
        }
        if dialog {
            if let Some(id) = app.wm.focused {
                app.arm_close(id);
            }
        }
        app
    }

    fn arm_close(&mut self, id: u64) {
        if let Some(win) = self.wm.window(id) {
            self.confirm_close = Some(ConfirmClose {
                id,
                title: win.title.clone(),
                app: win.app.clone(),
                expires_at: std::time::Instant::now() + Duration::from_secs(CONFIRM_CLOSE_TTL_SECS),
            });
        }
    }

    /// The armed confirmation is still valid: unexpired and
    /// the window identity unchanged. Otherwise cancel it
    /// (with a status) and return false.
    fn confirm_still_valid(&mut self) -> bool {
        let Some(confirm) = &self.confirm_close else {
            return false;
        };
        let valid = std::time::Instant::now() <= confirm.expires_at
            && self
                .wm
                .window(confirm.id)
                .is_some_and(|w| w.title == confirm.title && w.app == confirm.app);
        if !valid {
            self.confirm_close = None;
            self.status =
                "Close confirmation expired or the model window changed. Nothing was closed."
                    .into();
        }
        valid
    }

    fn primary_id(&self) -> u64 {
        self.wm.primary_monitor().map(|m| m.id).unwrap_or(0)
    }
    fn active_workspace(&self) -> u64 {
        // No monitor/workspace in a forged/synced model:
        // 0 is the missing sentinel, never an index panic
        // (wm5).
        self.wm
            .primary_monitor()
            .map(|m| m.workspace)
            .or_else(|| self.wm.workspaces.first().map(|w| w.id))
            .unwrap_or(0)
    }

    fn begin_alt_tab(&mut self) {
        self.alt_tab = Some(self.wm.alt_tab_begin(false));
        self.view = View::AltTab;
        self.status = "Alt-Tab: Tab cycles, Enter switches, Esc cancels.".into();
    }

    /// Snap view: apply the Main + stack snap layout to the
    /// active workspace so the zones are visible, not just
    /// buttons. Model windows only, like every view here.
    fn enter_snap(&mut self) {
        let ws = self.active_workspace();
        match self.wm.apply_snap_layout(ws, SnapLayout::MainAndStack) {
            Ok(n) => {
                self.snap_layout = Some(SnapLayout::MainAndStack);
                self.status = format!(
                    "Snap layout Main + stack applied to {n} model window(s). Drag-to-edge zones: 15."
                );
            }
            Err(e) => self.status = clean_label(&e),
        }
        self.alt_tab = None;
        self.view = View::Snap;
    }

    fn commit_alt_tab(&mut self) {
        if let Some(session) = self.alt_tab.take() {
            match self.wm.alt_tab_commit(&session) {
                Some(id) => {
                    let title = self
                        .wm
                        .window(id)
                        .map(|w| clean_label(&w.title))
                        .unwrap_or_default();
                    self.status = format!("Switched to model window {title} (model only).");
                }
                None => {
                    self.status = "Alt-Tab: no model window to switch to; focus unchanged.".into();
                }
            }
        }
        self.view = View::Tiling;
    }

    fn click(&mut self, pt: Point) {
        if let Some(id) = self.hits.hit(pt).map(str::to_string) {
            self.activate(&id);
        }
    }

    fn activate(&mut self, id: &str) {
        // The confirm modal blocks everything else,
        // theme clicks included: nothing behind the
        // dialog may change while it is armed.
        if self.confirm_close.is_some() {
            match id {
                "dialog:cancel" => {
                    self.confirm_close = None;
                    self.status = "Close cancelled. No model window was closed.".into();
                }
                "dialog:confirm" => {
                    if self.confirm_still_valid() {
                        if let Some(confirm) = self.confirm_close.take() {
                            match self.wm.close_window(confirm.id) {
                                Ok(gone) => {
                                    self.status = format!(
                                        "Closed model window {} after confirmation (model only).",
                                        clean_label(&gone.title)
                                    )
                                }
                                Err(e) => self.status = clean_label(&e),
                            }
                        }
                    }
                }
                _ => {}
            }
            return;
        }
        // The switcher is modal over the canvas: any other
        // control (sidebar, layout, window actions) cancels
        // the session instead of leaving it stale behind the
        // new state for a later Enter to commit.
        if self.alt_tab.is_some() && !id.starts_with("win:") {
            self.alt_tab = None;
            if self.view == View::AltTab {
                self.view = View::Tiling;
            }
        }
        if let Some(name) = id.strip_prefix("theme:") {
            if let Some(k) = chrome::theme_from_str(name) {
                self.kind = k;
                self.status = format!("{} theme", chrome::theme_name(k));
            }
            return;
        }
        // Overview cards use `ws-card:`: sharing `ws:` with
        // the sidebar row made the card's hit a duplicate
        // registration, so overview cards were dead clicks.
        if let Some(n) = id
            .strip_prefix("ws-card:")
            .or_else(|| id.strip_prefix("ws:"))
        {
            if let Some(ws) = canonical_hit_id(n) {
                let primary = self.primary_id();
                match self.wm.switch_workspace(primary, ws) {
                    Ok(()) => {
                        let name = self
                            .wm
                            .workspace(ws)
                            .map(|w| clean_label(&w.name))
                            .unwrap_or_default();
                        self.status = format!(
                            "Model workspace {name} shown on the primary display (model only)."
                        );
                        self.view = View::Tiling;
                    }
                    Err(e) => self.status = clean_label(&e),
                }
            }
            return;
        }
        if let Some(n) = id.strip_prefix("layout:") {
            if let Some(layout) = LayoutKind::from_label(n) {
                let ws = self.active_workspace();
                match self.wm.set_layout(ws, layout) {
                    Ok(()) => {
                        self.status =
                            format!("Layout: {} (model windows reflowed).", layout.label());
                    }
                    Err(e) => self.status = clean_label(&e),
                }
            }
            return;
        }
        if let Some(n) = id.strip_prefix("view:") {
            match n {
                "tiling" => {
                    self.view = View::Tiling;
                    self.alt_tab = None;
                }
                "overview" => {
                    self.view = View::Overview;
                    self.alt_tab = None;
                    self.status =
                        "Workspace overview: click a model workspace to switch (model only)."
                            .into();
                }
                "alttab" => self.begin_alt_tab(),
                "snap" => self.enter_snap(),
                _ => {}
            }
            return;
        }
        if let Some(n) = id.strip_prefix("win:") {
            if let Some(wid) = canonical_hit_id(n) {
                if self.view == View::AltTab {
                    if let Some(session) = &mut self.alt_tab {
                        if let Some(pos) = session.order.iter().position(|x| *x == wid) {
                            session.index = pos;
                        }
                    }
                    self.commit_alt_tab();
                } else if self.wm.focus(wid) {
                    let title = self
                        .wm
                        .window(wid)
                        .map(|w| clean_label(&w.title))
                        .unwrap_or_default();
                    self.status = format!("Focused model window {title} (model only).");
                } else {
                    self.status = "That model window cannot be focused now.".into();
                }
            }
            return;
        }
        if let Some(n) = id.strip_prefix("snap-layout:") {
            if let Some(i) = canonical_hit_id(n).and_then(|i| usize::try_from(i).ok()) {
                if let Some(layout) = SnapLayout::ALL.get(i).copied() {
                    let ws = self.active_workspace();
                    match self.wm.apply_snap_layout(ws, layout) {
                        Ok(count) => {
                            self.snap_layout = Some(layout);
                            self.status = format!(
                                "Snap layout {} applied to {count} model window(s).",
                                layout.label()
                            );
                        }
                        Err(e) => self.status = clean_label(&e),
                    }
                }
            }
            return;
        }
        let focused = self.wm.focused;
        match id {
            "snap:left" => self.with_focused(
                |wm, wid| wm.snap(wid, SnapZone::LeftHalf),
                "Snapped model window to the left half (model only).",
            ),
            "snap:right" => self.with_focused(
                |wm, wid| wm.snap(wid, SnapZone::RightHalf),
                "Snapped model window to the right half (model only).",
            ),
            "snap:quad" => {
                let ws = self.active_workspace();
                match self.wm.apply_snap_layout(ws, SnapLayout::Quad) {
                    Ok(n) => {
                        self.snap_layout = Some(SnapLayout::Quad);
                        self.status = format!("Quad snap layout applied to {n} model window(s).");
                    }
                    Err(e) => self.status = clean_label(&e),
                }
            }
            "act:float" => {
                if let Some(wid) = focused {
                    let floating = self
                        .wm
                        .window(wid)
                        .is_some_and(|w| w.placement == Placement::Floating);
                    match self.wm.set_floating(wid, !floating) {
                        Ok(()) => {
                            self.status = if floating {
                                "Model window returned to the tiling layout.".into()
                            } else {
                                "Model window is floating now; model tiles reflowed around it."
                                    .into()
                            };
                        }
                        Err(e) => self.status = clean_label(&e),
                    }
                }
            }
            "act:min" => self.with_focused(
                |wm, wid| wm.set_state(wid, WindowState::Minimized),
                "Minimized model window (model only). Focus moved to the previous model window.",
            ),
            "act:max" => self.with_focused(
                |wm, wid| wm.toggle_maximize(wid),
                "Model window maximize toggled (model only).",
            ),
            "act:full" => {
                if let Some(wid) = focused {
                    let full = self
                        .wm
                        .window(wid)
                        .is_some_and(|w| w.state == WindowState::Fullscreen);
                    let target = if full {
                        WindowState::Normal
                    } else {
                        WindowState::Fullscreen
                    };
                    self.with_focused(
                        |wm, w| wm.set_state(w, target),
                        "Model window fullscreen toggled (model only).",
                    );
                }
            }
            "act:close" => {
                if let Some(wid) = focused {
                    // Never close without confirmation.
                    self.arm_close(wid);
                }
            }
            "act:alttab" => self.begin_alt_tab(),
            "act:policy" => {
                let all = FocusPolicy::ALL;
                let idx = all
                    .iter()
                    .position(|p| *p == self.wm.focus_policy)
                    .unwrap_or(0);
                self.wm.focus_policy = all[(idx + 1) % all.len()];
                self.status = format!("Focus policy: {}.", self.wm.focus_policy.label());
            }
            "act:newws" => match self.wm.create_workspace("") {
                Ok(ws) => {
                    let primary = self.primary_id();
                    match self.wm.switch_workspace(primary, ws) {
                        Ok(()) => {
                            self.status =
                                "New model workspace created and shown (model only).".into();
                        }
                        Err(e) => {
                            self.status = format!(
                                "New model workspace created but not shown: {}",
                                clean_label(&e)
                            );
                        }
                    }
                }
                Err(e) => self.status = clean_label(&e),
            },
            _ => {}
        }
    }

    fn with_focused(&mut self, f: impl FnOnce(&mut Wm, u64) -> Result<(), String>, ok_msg: &str) {
        match self.wm.focused {
            Some(wid) => match f(&mut self.wm, wid) {
                Ok(()) => self.status = ok_msg.to_string(),
                Err(e) => self.status = clean_label(&e),
            },
            None => self.status = "No focused model window.".into(),
        }
    }

    fn key(&mut self, key: PKey, shift: bool, alt: bool, ctrl: bool, meta: bool) {
        if self.confirm_close.is_some() {
            match key {
                PKey::Escape => self.activate("dialog:cancel"),
                // Modified Enter (Shift/Alt/Ctrl/Meta) is a
                // different chord, not confirmation.
                PKey::Enter if !shift && !alt && !ctrl && !meta => self.activate("dialog:confirm"),
                _ => {}
            }
            return;
        }
        match key {
            // Alt-Tab is Alt+Tab: plain Tab, Ctrl+Tab and
            // Meta+Tab are different chords and must not
            // start or cycle the switcher. Shift reverses.
            PKey::Tab if alt && !ctrl && !meta => {
                if self.alt_tab.is_none() {
                    self.begin_alt_tab();
                    if shift {
                        if let Some(s) = &mut self.alt_tab {
                            s.cycle(false);
                            s.cycle(false);
                        }
                    }
                } else if let Some(s) = &mut self.alt_tab {
                    s.cycle(!shift);
                }
            }
            PKey::Enter if self.alt_tab.is_some() && !ctrl && !meta => self.commit_alt_tab(),
            PKey::Escape => {
                if self.alt_tab.take().is_some() {
                    self.view = View::Tiling;
                    self.status = "Alt-Tab cancelled; focus unchanged.".into();
                }
            }
            // Modified arrows are host chords (word nav,
            // workspace switching), not focus moves; and
            // arrows must not move focus behind the switcher.
            PKey::Left if !alt && !ctrl && !meta && self.alt_tab.is_none() => {
                self.focus_dir(Direction::Left)
            }
            PKey::Right if !alt && !ctrl && !meta && self.alt_tab.is_none() => {
                self.focus_dir(Direction::Right)
            }
            PKey::Up if !alt && !ctrl && !meta && self.alt_tab.is_none() => {
                self.focus_dir(Direction::Up)
            }
            PKey::Down if !alt && !ctrl && !meta && self.alt_tab.is_none() => {
                self.focus_dir(Direction::Down)
            }
            // Char actions are unmodified keys only:
            // Ctrl/Meta/Alt chords belong to the host
            // session, not to this model surface.
            PKey::Char(c) if !alt && !ctrl && !meta => match c {
                '1'..='9' => {
                    let idx = c as usize - '1' as usize;
                    if let Some(ws) = self.wm.workspaces.get(idx).map(|w| w.id) {
                        self.activate(&format!("ws:{ws}"));
                    }
                }
                'q' | 'Q' => self.activate("act:close"),
                'f' | 'F' => self.activate("act:full"),
                'm' | 'M' => self.activate("act:min"),
                _ => {}
            },
            _ => {}
        }
    }

    fn focus_dir(&mut self, dir: Direction) {
        match self.wm.focus_direction(dir) {
            Some(id) => {
                let title = self
                    .wm
                    .window(id)
                    .map(|w| clean_label(&w.title))
                    .unwrap_or_default();
                self.status = format!("Focused model window {title} (model only).");
            }
            None => self.status = format!("No model window to the {dir:?}."),
        }
    }
}

// ---------- drawing ----------

fn app_color(app: &str) -> Color {
    const COLORS: [u32; 8] = [
        0xf06423, 0x2e6fb8, 0x1f9d6b, 0x8e5bb5, 0xc9a227, 0x2a9db8, 0xb84a6b, 0x5b7a3a,
    ];
    let hash = app
        .bytes()
        .fold(0usize, |a, b| a.wrapping_mul(31).wrapping_add(b as usize));
    chrome::hex(COLORS[hash % COLORS.len()])
}

/// Map a model rect into a canvas rect for a monitor.
fn map_rect(rect: Geo, work: Geo, canvas: Rect) -> Rect {
    // Degenerate work/canvas geometry must not divide by
    // zero or invert clamp bounds (wm5: tiny resizes
    // panicked in f32::clamp).
    let sx = canvas.width() / work.w.max(1) as f32;
    let sy = canvas.height() / work.h.max(1) as f32;
    // wm7: i64 subtraction; extreme forged rect/work origins
    // overflowed i32 before the f32 cast.
    let x = canvas.x() + (rect.x as i64 - work.x as i64) as f32 * sx;
    let y = canvas.y() + (rect.y as i64 - work.y as i64) as f32 * sy;
    let w = rect.w as f32 * sx;
    let h = rect.h as f32 * sy;
    // Clamp into the canvas (fullscreen covers the panel area too).
    let x = x.clamp(
        canvas.x(),
        (canvas.x() + canvas.width() - 8.0).max(canvas.x()),
    );
    let y = y.clamp(
        canvas.y(),
        (canvas.y() + canvas.height() - 8.0).max(canvas.y()),
    );
    Rect::new(
        x,
        y,
        w.min(canvas.x() + canvas.width() - x).max(8.0),
        h.min(canvas.y() + canvas.height() - y).max(8.0),
    )
}

fn draw_mini_window(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    win: &Window,
    r: Rect,
    pal: &Pal,
    glass: bool,
    interactive: bool,
) {
    let focused = app.wm.focused == Some(win.id);
    // Body: opaque paper in every theme (content surface).
    p.shadow(
        r,
        9.0,
        Point::new(0.0, 3.0),
        8.0,
        Color::BLACK.with_alpha(40),
    );
    p.rounded_rect(r, 9.0, pal.paper);
    let bar_h = if r.height() > 90.0 { 27.0 } else { 21.0 };
    let bar = Rect::new(r.x(), r.y(), r.width(), bar_h);
    let bar_color = if focused {
        chrome::hex(0x10243e)
    } else if glass {
        chrome::hex(0x22385a)
    } else {
        pal.chip
    };
    p.rounded_rect(bar, 9.0, bar_color);
    p.fill_rect(
        Rect::new(r.x(), r.y() + bar_h - 9.0, r.width(), 9.0),
        bar_color,
    );
    // App tile + title.
    let tile = 15.0;
    let tx = r.x() + 8.0;
    let ty = r.y() + (bar_h - tile) / 2.0;
    p.rounded_rect(Rect::new(tx, ty, tile, tile), 4.0, app_color(&win.app));
    let clean_app = clean_label(&win.app);
    let initial = clean_app.chars().last().unwrap_or('C').to_string();
    // Last word initial reads better ("Crabby Terminal" -> T).
    let initial = clean_app
        .split_whitespace()
        .last()
        .and_then(|w| w.chars().next())
        .map(|c| c.to_string())
        .unwrap_or(initial);
    text.draw_center(
        p,
        &initial,
        tx + tile / 2.0,
        ty + 12.0,
        10.5,
        Color::WHITE,
        true,
    );
    let title_color = if focused || glass {
        Color::WHITE
    } else {
        pal.ink
    };
    let title = text.fit(
        &clean_label(&win.title),
        11.5,
        (r.width() - if interactive { 96.0 } else { 42.0 }).max(10.0),
    );
    text.draw(
        p,
        &title,
        tx + tile + 7.0,
        r.y() + bar_h / 2.0 + 4.0,
        11.5,
        title_color,
    );
    // Window controls: drawn shapes (min / max / close).
    if interactive && r.width() > 130.0 {
        let cy = r.y() + bar_h / 2.0;
        let mut cx = r.x() + r.width() - 16.0;
        let glyph = if focused || glass {
            Color::WHITE.with_alpha(215)
        } else {
            pal.muted
        };
        // close X
        p.line(
            Point::new(cx - 4.0, cy - 4.0),
            Point::new(cx + 4.0, cy + 4.0),
            1.6,
            glyph,
        );
        p.line(
            Point::new(cx - 4.0, cy + 4.0),
            Point::new(cx + 4.0, cy - 4.0),
            1.6,
            glyph,
        );
        cx -= 24.0;
        p.border(Rect::new(cx - 4.5, cy - 4.5, 9.0, 9.0), 1.5, 1.5, glyph);
        cx -= 24.0;
        p.line(
            Point::new(cx - 5.0, cy + 3.0),
            Point::new(cx + 5.0, cy + 3.0),
            1.8,
            glyph,
        );
    }
    // Mock content lines.
    if r.height() > bar_h + 34.0 {
        let lx = r.x() + 14.0;
        let lw = (r.width() - 28.0).max(10.0);
        for i in 0..6 {
            let ly = r.y() + bar_h + 14.0 + i as f32 * 15.0;
            if ly + 7.0 > r.y() + r.height() - 34.0 {
                break;
            }
            let frac = [0.92, 0.78, 0.55, 0.84, 0.64, 0.42][i];
            p.rounded_rect(
                Rect::new(lx, ly, lw * frac, 7.0),
                3.5,
                pal.faint.with_alpha(if glass { 90 } else { 70 }),
            );
        }
    }
    if r.height() > 200.0 && r.width() > 180.0 {
        let gs = 54.0;
        let gx = r.x() + (r.width() - gs) / 2.0;
        let gy = r.y() + bar_h + (r.height() - bar_h - gs) / 2.0;
        p.rounded_rect(
            Rect::new(gx, gy, gs, gs),
            13.0,
            app_color(&win.app).with_alpha(46),
        );
        text.draw_center(
            p,
            &initial,
            gx + gs / 2.0,
            gy + 37.0,
            27.0,
            app_color(&win.app).with_alpha(150),
            true,
        );
    }
    // Bottom status strip, like a real app window.
    if r.height() > 150.0 && r.width() > 200.0 {
        let strip = Rect::new(r.x() + 1.0, r.bottom() - 23.0, r.width() - 2.0, 22.0);
        p.fill_rect(strip, pal.chip.with_alpha(120));
        text.draw(
            p,
            &text.fit(&clean_label(&win.app), 10.5, r.width() - 90.0),
            r.x() + 12.0,
            r.bottom() - 8.0,
            10.5,
            pal.muted,
        );
        text.draw_right(
            p,
            win.state.label(),
            r.right() - 12.0,
            r.bottom() - 8.0,
            10.5,
            pal.faint,
            false,
        );
    }
    // Placement chip for floating/snapped.
    if win.placement != Placement::Tiled && r.height() > 64.0 {
        let label = win.placement.label();
        let w = text.width(&label, 10.5) + 16.0;
        let chip_y = if r.height() > 150.0 {
            r.bottom() - 52.0
        } else {
            r.bottom() - 26.0
        };
        let chip = Rect::new(r.x() + 10.0, chip_y, w, 18.0);
        p.rounded_rect(chip, 9.0, CRAB.with_alpha(235));
        text.draw(
            p,
            &label,
            chip.x() + 8.0,
            chip.y() + 13.0,
            10.5,
            Color::WHITE,
        );
    }
    p.border(
        r,
        9.0,
        if focused { 2.6 } else { 1.0 },
        if focused { CRAB } else { pal.border },
    );
    if interactive {
        app.hits.push(r, format!("win:{}", win.id));
    }
}

fn draw_canvas(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    outer: Rect,
    pal: &Pal,
    glass: bool,
    interactive: bool,
) {
    // Forged/synced model without a primary monitor or
    // its workspace: draw the empty canvas honestly
    // instead of panicking (wm5).
    let Some(primary) = app.wm.primary_monitor().cloned() else {
        p.rounded_rect(outer, 14.0, chrome::hex(0x0d1c30));
        return;
    };
    let Some(ws) = app.wm.workspace(primary.workspace).cloned() else {
        p.rounded_rect(outer, 14.0, chrome::hex(0x0d1c30));
        return;
    };
    // Bezel + label bar.
    p.rounded_rect(outer, 14.0, chrome::hex(0x0d1c30));
    let label = format!(
        "{} · {} · {} · {}x{} @{}%",
        clean_label(&primary.name),
        clean_label(&ws.name),
        ws.layout.label(),
        primary.rect.w,
        primary.rect.h,
        primary.scale_milli / 10
    );
    text.draw(
        p,
        &text.fit(&label, 12.0, outer.width() - 28.0),
        outer.x() + 14.0,
        outer.y() + 21.0,
        12.0,
        Color::WHITE.with_alpha(215),
    );
    let model = "MODEL";
    let mw = text.width(model, 10.5) + 16.0;
    let chip = Rect::new(
        outer.x() + outer.width() - mw - 12.0,
        outer.y() + 7.0,
        mw,
        19.0,
    );
    p.rounded_rect(chip, 9.5, CRAB);
    text.draw_center(
        p,
        model,
        chip.x() + mw / 2.0,
        chip.y() + 13.5,
        10.5,
        Color::WHITE,
        true,
    );
    let inner = Rect::new(
        outer.x() + 10.0,
        outer.y() + 32.0,
        outer.width() - 20.0,
        outer.height() - 42.0,
    );
    // Desktop backdrop inside the bezel.
    if glass {
        p.rounded_rect_gradient(inner, 8.0, chrome::hex(0x24466e), chrome::hex(0x12263f));
    } else if app.kind == ThemeKind::Dark {
        p.rounded_rect(inner, 8.0, chrome::hex(0x162c47));
    } else {
        p.rounded_rect(inner, 8.0, chrome::hex(0xe9e0cb));
    }
    // Windows in z-order, visible on this monitor only.
    let ids = app.wm.z_order.clone();
    for id in ids {
        let Some(win) = app.wm.window(id).cloned() else {
            continue;
        };
        if win.monitor != primary.id || !app.wm.is_visible(&win) {
            continue;
        }
        let r = map_rect(win.rect, primary.work_area, inner);
        draw_mini_window(app, text, p, &win, r, pal, glass, interactive);
    }
}

fn draw_sidebar(app: &mut App, text: &Text, p: &mut Painter, h: f32, pal: &Pal, glass: bool) {
    let r = Rect::new(
        0.0,
        chrome::title_h(),
        SIDEBAR_W,
        h - chrome::title_h() - chrome::status_h(),
    );
    chrome::panel(p, r, pal.sidebar, glass);
    let x = 16.0;
    let w = SIDEBAR_W - 32.0;
    let mut y = chrome::title_h() + 16.0;
    let on = pal.on_chrome;
    let muted = pal.on_chrome_muted;

    text.draw_bold(p, "WORKSPACES", x, y + 12.0, 11.5, muted);
    let new_r = Rect::new(x + w - 64.0, y - 4.0, 64.0, 24.0);
    p.rounded_rect(new_r, 7.0, Color::WHITE.with_alpha(24));
    text.draw_center(
        p,
        "+ New",
        new_r.x() + 32.0,
        new_r.y() + 16.5,
        11.5,
        on,
        false,
    );
    app.hits.push(new_r, "act:newws");
    y += 26.0;
    let active = app.active_workspace();
    // Reserve room for layout/view/policy/probe below.
    let budget =
        h - chrome::status_h() - 14.0 - y - (6.0 + 22.0 + 86.0 + 22.0 + 90.0 + 48.0 + 60.0);
    let total_ws = app.wm.workspaces.len();
    let mut shown_ws = capped_sidebar_rows(total_ws, budget);
    if shown_ws < total_ws && shown_ws > 1 {
        shown_ws -= 1; // room for the "+N more" note
    }
    for ws in app.wm.workspaces.clone().into_iter().take(shown_ws) {
        let row = Rect::new(x, y, w, 42.0);
        let is_active = ws.id == active;
        let shown_elsewhere = app
            .wm
            .monitors
            .iter()
            .any(|m| m.workspace == ws.id && !m.primary);
        if is_active {
            p.rounded_rect(row, 9.0, CRAB.with_alpha(235));
        } else if row.contains(app.hover) {
            p.rounded_rect(row, 9.0, Color::WHITE.with_alpha(22));
        } else {
            p.rounded_rect(row, 9.0, Color::WHITE.with_alpha(12));
        }
        text.draw_bold(p, &clean_label(&ws.name), x + 12.0, y + 19.0, 13.0, on);
        let sub = format!(
            "{} · {} window(s){}",
            ws.layout.label(),
            app.wm.windows_on(ws.id).len(),
            if shown_elsewhere {
                " · on display 2"
            } else {
                ""
            }
        );
        text.draw(
            p,
            &sub,
            x + 12.0,
            y + 35.0,
            11.0,
            if is_active {
                Color::WHITE.with_alpha(220)
            } else {
                muted
            },
        );
        app.hits.push(row, format!("ws:{}", ws.id));
        y += 48.0;
    }
    if total_ws > shown_ws {
        text.draw(
            p,
            &format!("+{} more workspace(s) in Overview", total_ws - shown_ws),
            x + 12.0,
            y + 14.0,
            11.0,
            muted,
        );
        y += 20.0;
    }

    y += 6.0;
    text.draw_bold(p, "LAYOUT (ACTIVE WORKSPACE)", x, y + 12.0, 11.5, muted);
    y += 22.0;
    let cur_layout = app
        .wm
        .workspace(active)
        .map(|w| w.layout)
        .unwrap_or(LayoutKind::Bsp);
    for (i, layout) in LayoutKind::ALL.iter().enumerate() {
        let bw = (w - 8.0) / 2.0;
        let bx = x + (i % 2) as f32 * (bw + 8.0);
        let by = y + (i / 2) as f32 * 40.0;
        let r = Rect::new(bx, by, bw, 34.0);
        let sel = *layout == cur_layout;
        p.rounded_rect(
            r,
            8.0,
            if sel {
                CRAB
            } else {
                Color::WHITE.with_alpha(20)
            },
        );
        if !sel {
            p.border(r, 8.0, 1.0, Color::WHITE.with_alpha(40));
        }
        text.draw_center(
            p,
            layout.label(),
            bx + bw / 2.0,
            by + 21.5,
            12.0,
            if sel { Color::WHITE } else { on },
            sel,
        );
        app.hits.push(r, format!("layout:{}", layout.label()));
    }
    y += 86.0;

    text.draw_bold(p, "VIEW", x, y + 12.0, 11.5, muted);
    y += 22.0;
    for (i, view) in [View::Tiling, View::Overview, View::AltTab, View::Snap]
        .iter()
        .enumerate()
    {
        let bw = (w - 8.0) / 2.0;
        let bx = x + (i % 2) as f32 * (bw + 8.0);
        let by = y + (i / 2) as f32 * 42.0;
        let r = Rect::new(bx, by, bw, 34.0);
        let sel = *view == app.view;
        p.rounded_rect(
            r,
            8.0,
            if sel {
                CRAB
            } else {
                Color::WHITE.with_alpha(20)
            },
        );
        if !sel {
            p.border(r, 8.0, 1.0, Color::WHITE.with_alpha(40));
        }
        text.draw_center(
            p,
            view.label(),
            bx + bw / 2.0,
            by + 21.5,
            12.0,
            if sel { Color::WHITE } else { on },
            sel,
        );
        app.hits.push(
            r,
            format!(
                "view:{}",
                view.label().to_ascii_lowercase().replace('-', "")
            ),
        );
    }
    y += 90.0;

    // Focus policy cycler.
    let r = Rect::new(x, y, w, 34.0);
    p.rounded_rect(r, 8.0, Color::WHITE.with_alpha(16));
    p.border(r, 8.0, 1.0, Color::WHITE.with_alpha(36));
    text.draw(
        p,
        &format!("Focus: {}", app.wm.focus_policy.label()),
        x + 12.0,
        y + 21.5,
        12.0,
        on,
    );
    app.hits.push(r, "act:policy");
    y += 48.0;

    // Real host probe, with the honest control path.
    let card_h = (h - chrome::status_h() - 14.0 - y).max(60.0);
    let card = Rect::new(x, y, w, card_h);
    p.rounded_rect(card, 10.0, Color::WHITE.with_alpha(14));
    p.border(card, 10.0, 1.0, Color::WHITE.with_alpha(34));
    text.draw_bold(
        p,
        if app.probe_real {
            "HOST PROBE (REAL)"
        } else {
            "HOST PROBE (DEMO RENDER)"
        },
        x + 12.0,
        y + 20.0,
        11.5,
        muted,
    );
    let mut ly = y + 40.0;
    let probe_summary = if app.probe_real {
        clean_label(&app.probe.summary())
    } else {
        "Demo render: host not probed, no real state.".to_string()
    };
    for line in text.wrap(&probe_summary, 11.5, w - 24.0, 3) {
        text.draw(p, &line, x + 12.0, ly, 11.5, on);
        ly += 16.0;
    }
    let control_path = if app.probe_real {
        clean_label(app.probe.control_path())
    } else {
        "Model only in this render; nothing was read from or sent to the host.".to_string()
    };
    for line in text.wrap(&control_path, 11.0, w - 24.0, 4) {
        if ly > y + card_h - 10.0 {
            break;
        }
        text.draw(p, &line, x + 12.0, ly, 11.0, muted);
        ly += 15.0;
    }
    ly += 8.0;
    if ly < y + card_h - 70.0 {
        p.fill_rect(
            Rect::new(x + 12.0, ly, w - 24.0, 1.0),
            Color::WHITE.with_alpha(36),
        );
        ly += 18.0;
        text.draw_bold(p, "DISPLAYS (MODEL)", x + 12.0, ly, 11.0, muted);
        ly += 17.0;
        for m in app.wm.monitors.clone() {
            if ly > y + card_h - 12.0 {
                break;
            }
            let ws_name = app
                .wm
                .workspace(m.workspace)
                .map(|s| clean_label(&s.name))
                .unwrap_or_default();
            text.draw(
                p,
                &text.fit(
                    &format!(
                        "{} · {}x{} · {}",
                        clean_label(&m.name),
                        m.rect.w,
                        m.rect.h,
                        ws_name
                    ),
                    11.0,
                    w - 24.0,
                ),
                x + 12.0,
                ly,
                11.0,
                on,
            );
            ly += 16.0;
        }
        ly += 6.0;
        for hint in [
            "1..9  model workspace",
            "Alt+Tab  switch model window",
            "Q  close model window (asks)",
        ] {
            if ly > y + card_h - 12.0 {
                break;
            }
            text.draw(p, hint, x + 12.0, ly, 11.0, muted);
            ly += 16.0;
        }
    }
}

fn draw_controls(app: &mut App, text: &Text, p: &mut Painter, x: f32, y: f32, w: f32, pal: &Pal) {
    let buttons: [(&str, &str, Btn); 9] = [
        ("Alt-Tab", "act:alttab", Btn::Accent),
        ("Snap left", "snap:left", Btn::Normal),
        ("Snap right", "snap:right", Btn::Normal),
        ("Quad layout", "snap:quad", Btn::Normal),
        ("Float / tile", "act:float", Btn::Normal),
        ("Minimize", "act:min", Btn::Op),
        ("Maximize", "act:max", Btn::Op),
        ("Fullscreen", "act:full", Btn::Op),
        ("Close", "act:close", Btn::Danger),
    ];
    let gap = 8.0;
    // Widths follow label length so long labels ("Quad layout",
    // "Fullscreen") never truncate while short ones stay compact.
    let weights: Vec<f32> = buttons
        .iter()
        .map(|(label, _, _)| 44.0 + label.chars().count() as f32 * 7.4)
        .collect();
    let total: f32 = weights.iter().sum::<f32>() + gap * (buttons.len() as f32 - 1.0);
    let scale = w / total;
    let mut bx = x;
    for (i, (label, id, style)) in buttons.iter().enumerate() {
        let bw = weights[i] * scale;
        let r = Rect::new(bx, y, bw, 38.0);
        bx += bw + gap;
        chrome::button(text, p, r, label, *style, pal, r.contains(app.hover), 12.5);
        app.hits.push(r, *id);
    }
}

/// Snap Assist: floating layout picker over the canvas, like the
/// Windows 11 snap-layout flyout. Thumbnails are drawn from the
/// real model geometry (`SnapLayout::rects`), and clicking one
/// applies that layout to the model windows. Model only: no real
/// window is moved (see the host probe).
fn draw_snap_assist(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    canvas: Rect,
    pal: &Pal,
    glass: bool,
) {
    let thumb_w = 96.0;
    let thumb_h = 54.0;
    let gap = 10.0;
    let panel_w = SnapLayout::ALL.len() as f32 * (thumb_w + gap) - gap + 32.0;
    let panel_h = thumb_h + 62.0;
    let panel = Rect::new(
        canvas.x() + (canvas.width() - panel_w) / 2.0,
        canvas.y() + 44.0,
        panel_w,
        panel_h,
    );
    p.shadow(
        panel,
        16.0,
        Point::new(0.0, 10.0),
        28.0,
        Color::BLACK.with_alpha(120),
    );
    if glass {
        p.glass_panel(panel, 16.0, pal.paper, 8.0);
        p.border(panel, 16.0, 1.0, pal.border);
    } else {
        p.rounded_rect(panel, 16.0, pal.paper);
        p.border(panel, 16.0, 1.0, pal.border);
    }
    text.draw_bold(
        p,
        "Snap layouts",
        panel.x() + 16.0,
        panel.y() + 24.0,
        13.5,
        pal.ink,
    );
    text.draw_right(
        p,
        &clean_label(&app.source_label),
        panel.right() - 16.0,
        panel.y() + 24.0,
        11.0,
        pal.faint,
        false,
    );
    for (i, layout) in SnapLayout::ALL.iter().enumerate() {
        let tx = panel.x() + 16.0 + i as f32 * (thumb_w + gap);
        let thumb = Rect::new(tx, panel.y() + 34.0, thumb_w, thumb_h);
        let selected = app.snap_layout == Some(*layout);
        let hover = thumb.contains(app.hover);
        p.rounded_rect(thumb, 8.0, if hover { pal.hover } else { pal.chip });
        // Zone rects from real model geometry, scaled to thumb.
        let area = Geo::new(0, 0, 1920, 1040);
        for zone in layout.rects(area, 24) {
            let zx = thumb.x() + 5.0 + zone.x as f32 / 1920.0 * (thumb_w - 10.0);
            let zy = thumb.y() + 5.0 + zone.y as f32 / 1040.0 * (thumb_h - 10.0);
            let zw = zone.w as f32 / 1920.0 * (thumb_w - 10.0);
            let zh = zone.h as f32 / 1040.0 * (thumb_h - 10.0);
            p.rounded_rect(
                Rect::new(zx, zy, zw.max(4.0), zh.max(4.0)),
                3.0,
                if selected || hover {
                    CRAB.with_alpha(220)
                } else {
                    pal.muted.with_alpha(150)
                },
            );
        }
        p.border(
            thumb,
            8.0,
            if selected { 2.2 } else { 1.0 },
            if selected {
                CRAB
            } else if hover {
                pal.muted
            } else {
                pal.border
            },
        );
        let label = text.fit(layout.label(), 11.0, thumb_w);
        text.draw_center(
            p,
            &label,
            tx + thumb_w / 2.0,
            panel.bottom() - 8.0,
            11.0,
            if selected { pal.ink } else { pal.muted },
            selected,
        );
        app.hits.push(thumb, format!("snap-layout:{i}"));
    }
}

fn draw_overview(app: &mut App, text: &Text, p: &mut Painter, area: Rect, pal: &Pal, glass: bool) {
    let workspaces = app.wm.workspaces.clone();
    let cols = 2usize;
    let rows = workspaces.len().div_ceil(cols).max(1);
    let gap = 16.0;
    let cw = (area.width() - gap * (cols as f32 - 1.0)) / cols as f32;
    let ch = (area.height() - gap * (rows as f32 - 1.0)) / rows as f32;
    for (i, ws) in workspaces.iter().enumerate() {
        let cx = area.x() + (i % cols) as f32 * (cw + gap);
        let cy = area.y() + (i / cols) as f32 * (ch + gap);
        let card = Rect::new(cx, cy, cw, ch);
        chrome::card(p, card, pal, glass);
        let is_active = ws.id == app.active_workspace();
        text.draw_bold(
            p,
            &clean_label(&ws.name),
            cx + 16.0,
            cy + 28.0,
            15.0,
            pal.ink,
        );
        let sub = format!(
            "{} · {} window(s){}",
            ws.layout.label(),
            app.wm.windows_on(ws.id).len(),
            if is_active { " · showing" } else { "" }
        );
        text.draw_right(p, &sub, cx + cw - 16.0, cy + 28.0, 12.0, pal.muted, false);
        if is_active {
            p.border(card, 10.0, 2.2, CRAB);
        }
        // Mini preview against the monitor those windows live on.
        let preview = Rect::new(cx + 14.0, cy + 42.0, cw - 28.0, ch - 56.0);
        p.rounded_rect(
            preview,
            8.0,
            if glass {
                chrome::hex(0x1a3049)
            } else if app.kind == ThemeKind::Dark {
                chrome::hex(0x162c47)
            } else {
                chrome::hex(0xe9e0cb)
            },
        );
        let wins: Vec<Window> = app
            .wm
            .windows_on(ws.id)
            .into_iter()
            .filter(|w| w.state != WindowState::Minimized)
            .cloned()
            .collect();
        if wins.is_empty() {
            text.draw_center(
                p,
                "Empty workspace",
                cx + cw / 2.0,
                cy + ch / 2.0 + 16.0,
                13.0,
                pal.muted,
                false,
            );
        }
        for win in &wins {
            let work = app
                .wm
                .monitor(win.monitor)
                .map(|m| m.work_area)
                .unwrap_or(Geo::new(0, 0, 1920, 1040));
            let r = map_rect(win.rect, work, preview.inset(6.0, 6.0, 6.0, 6.0));
            draw_mini_window(app, text, p, win, r, pal, glass, false);
        }
        app.hits.push(card, format!("ws-card:{}", ws.id));
    }
}

fn draw_alt_tab(app: &mut App, text: &Text, p: &mut Painter, w: f32, h: f32, pal: &Pal) {
    // Dim the desktop behind the switcher.
    p.fill_rect(
        Rect::new(
            SIDEBAR_W,
            chrome::title_h(),
            w - SIDEBAR_W,
            h - chrome::title_h() - chrome::status_h(),
        ),
        Color::BLACK.with_alpha(105),
    );
    let Some(session) = app.alt_tab.clone() else {
        return;
    };
    // Window of tiles around the cursor: selection visible
    // even when it is past the first screenful.
    let (start, end) = alt_tab_window(session.order.len(), session.index, 7);
    let shown: Vec<u64> = session.order[start..end].to_vec();
    let tile_w = 124.0;
    let tile_h = 148.0;
    let gap = 12.0;
    let panel_w = shown.len() as f32 * tile_w + (shown.len() as f32 + 1.0) * gap;
    let panel_h = tile_h + 92.0;
    let px = SIDEBAR_W + ((w - SIDEBAR_W) - panel_w) / 2.0;
    let py = chrome::title_h() + ((h - chrome::title_h() - chrome::status_h()) - panel_h) / 2.0;
    let panel = Rect::new(px, py, panel_w, panel_h);
    // Opaque switcher panel in every theme.
    p.shadow(
        panel,
        16.0,
        Point::new(0.0, 8.0),
        18.0,
        Color::BLACK.with_alpha(90),
    );
    p.rounded_rect(panel, 16.0, chrome::hex(0x10243e));
    p.border(panel, 16.0, 1.0, Color::WHITE.with_alpha(60));
    text.draw_bold(p, "Switch window", px + 18.0, py + 30.0, 15.0, Color::WHITE);
    text.draw_right(
        p,
        &if session.order.len() > shown.len() {
            format!(
                "most recently used first · {}-{} of {}",
                start + 1,
                end,
                session.order.len()
            )
        } else {
            "most recently used first".to_string()
        },
        px + panel_w - 18.0,
        py + 30.0,
        11.5,
        Color::WHITE.with_alpha(165),
        false,
    );
    for (i, id) in shown.iter().enumerate() {
        let Some(win) = app.wm.window(*id).cloned() else {
            continue;
        };
        let tx = px + gap + i as f32 * (tile_w + gap);
        let ty = py + 44.0;
        let tile = Rect::new(tx, ty, tile_w, tile_h);
        let selected = session.index == start + i;
        p.rounded_rect(
            tile,
            12.0,
            if selected {
                Color::WHITE.with_alpha(38)
            } else {
                Color::WHITE.with_alpha(14)
            },
        );
        if selected {
            p.border(tile, 12.0, 2.6, CRAB);
        }
        // App glyph tile.
        let glyph = Rect::new(tx + (tile_w - 46.0) / 2.0, ty + 14.0, 46.0, 46.0);
        p.rounded_rect(glyph, 11.0, app_color(&win.app));
        let clean_app = clean_label(&win.app);
        let initial = clean_app
            .split_whitespace()
            .last()
            .and_then(|s| s.chars().next())
            .map(|c| c.to_string())
            .unwrap_or_else(|| "C".into());
        text.draw_center(
            p,
            &initial,
            tx + tile_w / 2.0,
            ty + 45.0,
            22.0,
            Color::WHITE,
            true,
        );
        let app_name = text.fit(&clean_label(&win.app), 11.5, tile_w - 14.0);
        text.draw_center(
            p,
            &app_name,
            tx + tile_w / 2.0,
            ty + 80.0,
            11.5,
            Color::WHITE,
            selected,
        );
        for (li, line) in text
            .wrap(&clean_label(&win.title), 10.5, tile_w - 16.0, 2)
            .iter()
            .enumerate()
        {
            text.draw_center(
                p,
                line,
                tx + tile_w / 2.0,
                ty + 97.0 + li as f32 * 14.0,
                10.5,
                Color::WHITE.with_alpha(185),
                false,
            );
        }
        let ws_name = app
            .wm
            .workspace(win.workspace)
            .map(|s| clean_label(&s.name))
            .unwrap_or_default();
        let state = if win.state == WindowState::Minimized {
            " · minimized"
        } else {
            ""
        };
        text.draw_center(
            p,
            &text.fit(&format!("{ws_name}{state}"), 10.0, tile_w - 12.0),
            tx + tile_w / 2.0,
            ty + tile_h - 10.0,
            10.0,
            Color::WHITE.with_alpha(150),
            false,
        );
        app.hits.push(tile, format!("win:{id}"));
    }
    let _ = pal;
    text.draw_center(
        p,
        "Alt+Tab next  ·  Alt+Shift+Tab previous  ·  Enter switch  ·  Esc cancel",
        px + panel_w / 2.0,
        py + panel_h - 16.0,
        12.0,
        Color::WHITE.with_alpha(200),
        false,
    );
}

fn draw_confirm(app: &mut App, text: &Text, p: &mut Painter, w: f32, h: f32, pal: &Pal) {
    if app.confirm_close.is_none() || !app.confirm_still_valid() {
        return;
    }
    let Some(id) = app.confirm_close.as_ref().map(|c| c.id) else {
        return;
    };
    p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::BLACK.with_alpha(120));
    let (title, app_name) = app
        .wm
        .window(id)
        .map(|win| (clean_label(&win.title), clean_label(&win.app)))
        .unwrap_or_default();
    let dw = 460.0;
    let dh = 208.0;
    let dx = (w - dw) / 2.0;
    let dy = (h - dh) / 2.0;
    let dialog = Rect::new(dx, dy, dw, dh);
    // Opaque dialog in every theme, Glass included.
    p.shadow(
        dialog,
        14.0,
        Point::new(0.0, 8.0),
        18.0,
        Color::BLACK.with_alpha(100),
    );
    p.rounded_rect(dialog, 14.0, pal.paper);
    p.border(dialog, 14.0, 1.0, pal.border);
    p.fill_rect(Rect::new(dx + 16.0, dy, dw - 32.0, 4.0), CRAB);
    text.draw_bold(
        p,
        "Close this model window?",
        dx + 24.0,
        dy + 42.0,
        17.0,
        pal.ink,
    );
    let mut ly = dy + 70.0;
    for line in text.wrap(
        &format!("{title} ({app_name}) is a model window; removing it does not close any real window. Crabby never closes or kills a window without your confirmation."),
        13.0,
        dw - 48.0,
        3,
    ) {
        text.draw(p, &line, dx + 24.0, ly, 13.0, pal.muted);
        ly += 19.0;
    }
    let cancel = Rect::new(
        dx + dw - 24.0 - 118.0 - 10.0 - 118.0,
        dy + dh - 62.0,
        118.0,
        40.0,
    );
    let confirm = Rect::new(dx + dw - 24.0 - 118.0, dy + dh - 62.0, 118.0, 40.0);
    chrome::button(
        text,
        p,
        cancel,
        "Cancel",
        Btn::Normal,
        pal,
        cancel.contains(app.hover),
        13.5,
    );
    chrome::button(
        text,
        p,
        confirm,
        "Close model",
        Btn::Accent,
        pal,
        confirm.contains(app.hover),
        13.5,
    );
    app.hits.push(cancel, "dialog:cancel");
    app.hits.push(confirm, "dialog:confirm");
}

fn draw(app: &mut App, text: &Text, fb: &mut Framebuffer, w: f32, h: f32, scale: f32) {
    app.hits.clear();
    let pal = chrome::palette(app.kind);
    let glass = app.kind == ThemeKind::Glass;
    let mut p = Painter::new(fb);
    p.set_scale(scale);
    chrome::draw_background(&mut p, w, h, app.kind, &pal);
    chrome::draw_titlebar(
        text,
        &mut p,
        w,
        "Crabby Window Management",
        "Tiling · workspaces · Alt-Tab · snap — model desktop, honest probe",
        app.kind,
        &pal,
        &mut app.hits,
    );
    draw_sidebar(app, text, &mut p, h, &pal, glass);

    let main_x = SIDEBAR_W + 18.0;
    let main_w = w - main_x - 18.0;
    let main_y = chrome::title_h() + 16.0;
    let main_h = h - main_y - chrome::status_h() - 14.0;
    match app.view {
        View::Tiling | View::AltTab | View::Snap => {
            let canvas = Rect::new(main_x, main_y, main_w, main_h - 118.0);
            draw_canvas(
                app,
                text,
                &mut p,
                canvas,
                &pal,
                glass,
                app.view != View::AltTab,
            );
            // Minimized strip.
            let minimized: Vec<Window> = app
                .wm
                .windows
                .iter()
                .filter(|win| win.state == WindowState::Minimized)
                .cloned()
                .collect();
            let strip_y = main_y + main_h - 108.0;
            if minimized.is_empty() {
                text.draw(
                    &mut p,
                    "No minimized model windows. 1..9 model workspaces · Alt+Tab switch · Q close model window (asks first)",
                    main_x,
                    strip_y + 18.0,
                    12.0,
                    pal.muted,
                );
            } else {
                text.draw_bold(
                    &mut p,
                    "Minimized:",
                    main_x,
                    strip_y + 18.0,
                    12.0,
                    pal.muted,
                );
                let mut cx = main_x + 112.0;
                for (i, win) in minimized.iter().enumerate() {
                    let label = text.fit(&clean_label(&win.title), 12.0, 220.0);
                    let cw = text.width(&label, 12.0) + 26.0;
                    // Chips past the main column were drawn
                    // off-window with unreachable hits.
                    if cx + cw > main_x + main_w {
                        text.draw(
                            &mut p,
                            &format!("+{} more", minimized.len() - i),
                            cx,
                            strip_y + 17.5,
                            12.0,
                            pal.muted,
                        );
                        break;
                    }
                    let chip = Rect::new(cx, strip_y, cw, 26.0);
                    p.rounded_rect(chip, 13.0, pal.chip);
                    p.border(chip, 13.0, 1.0, pal.border);
                    text.draw(&mut p, &label, cx + 13.0, strip_y + 17.5, 12.0, pal.ink);
                    app.hits.push(chip, format!("win:{}", win.id));
                    cx += cw + 8.0;
                }
            }
            draw_controls(
                app,
                text,
                &mut p,
                main_x,
                main_y + main_h - 66.0,
                main_w,
                &pal,
            );
            text.draw(
                &mut p,
                "Arrows move focus · 1-9 switch workspace · Tab opens Alt-Tab · Q asks before closing",
                main_x,
                main_y + main_h - 8.0,
                11.5,
                pal.faint,
            );
            if app.view == View::Snap {
                draw_snap_assist(app, text, &mut p, canvas, &pal, glass);
            }
            if app.view == View::AltTab {
                draw_alt_tab(app, text, &mut p, w, h, &pal);
            }
        }
        View::Overview => {
            draw_overview(
                app,
                text,
                &mut p,
                Rect::new(main_x, main_y, main_w, main_h),
                &pal,
                glass,
            );
        }
    }
    draw_confirm(app, text, &mut p, w, h, &pal);
    let right = format!(
        "{} windows · {} workspaces · {} displays · {}",
        app.wm.windows.len(),
        app.wm.workspaces.len(),
        app.wm.monitors.len(),
        clean_label(&app.source_label)
    );
    chrome::draw_statusbar(
        text,
        &mut p,
        w,
        h,
        &clean_label(&app.status),
        &right,
        app.kind,
        &pal,
    );
}

// ---------- args + main ----------

struct Args {
    theme: Option<ThemeKind>,
    view: Option<View>,
    dialog: bool,
    render: Option<String>,
    list_windows: bool,
    control: Option<String>,
    wayland_list_windows: bool,
    wayland_control: Option<String>,
    wayland_list_workspaces: bool,
    wayland_activate_workspace: Option<String>,
    confirm: bool,
    yes: bool,
    display: Option<String>,
    publish_foreground_app: Option<String>,
    watch_secs: Option<u64>,
    help: bool,
}

impl Args {
    /// Modes that are not the GUI/--render surface.
    fn non_gui_mode(&self) -> bool {
        self.list_windows
            || self.control.is_some()
            || self.wayland_list_windows
            || self.wayland_control.is_some()
            || self.wayland_list_workspaces
            || self.wayland_activate_workspace.is_some()
            || self.publish_foreground_app.is_some()
    }
}

fn parse_args() -> Result<Args, String> {
    // args_os: std::env::args() panics on non-UTF-8 argv.
    let mut out = Vec::new();
    for arg in std::env::args_os().skip(1) {
        if out.len() >= 64 {
            return Err("too many arguments".into());
        }
        let arg = arg
            .into_string()
            .map_err(|_| "argument is not valid UTF-8".to_string())?;
        if arg.len() > 4096 {
            return Err("argument too long".into());
        }
        out.push(arg);
    }
    parse_args_from(out)
}

/// Strict parser: unknown flags, duplicates, values attached
/// to boolean flags, empty/missing values (a following
/// `--flag` is never swallowed as a value; use `--flag=value`
/// for a value that starts with `--`), and conflicting modes
/// are all usage errors. `--help` still wins over mode
/// conflicts, but not over syntax errors.
fn parse_args_from(args: impl IntoIterator<Item = String>) -> Result<Args, String> {
    let mut a = Args {
        theme: None,
        view: None,
        dialog: false,
        render: None,
        list_windows: false,
        control: None,
        wayland_list_windows: false,
        wayland_control: None,
        wayland_list_workspaces: false,
        wayland_activate_workspace: None,
        confirm: false,
        yes: false,
        display: None,
        publish_foreground_app: None,
        watch_secs: None,
        help: false,
    };
    let mut it = args.into_iter().collect::<Vec<_>>().into_iter();
    while let Some(arg) = it.next() {
        let (key, inline) = match arg.split_once('=') {
            Some((k, v)) => (k.to_string(), Some(v.to_string())),
            None => (arg.clone(), None),
        };
        // A value flag's value: inline `--flag=value`, else the
        // next argument unless it looks like another flag.
        let value = |it: &mut std::vec::IntoIter<String>, name: &str| -> Result<String, String> {
            let v = match inline.clone() {
                Some(v) => v,
                None => match it.next() {
                    Some(next) if !next.starts_with("--") => next,
                    _ => return Err(format!("{name} needs a value")),
                },
            };
            if v.is_empty() {
                return Err(format!("{name} needs a non-empty value"));
            }
            Ok(v)
        };
        let no_value = |name: &str| -> Result<(), String> {
            if inline.is_some() {
                return Err(format!("{name} takes no value"));
            }
            Ok(())
        };
        match key.as_str() {
            "--help" | "-h" => {
                no_value("--help")?;
                a.help = true;
            }
            "--theme" => {
                if a.theme.is_some() {
                    return Err("duplicate --theme".into());
                }
                let v = value(&mut it, "--theme")?;
                a.theme = Some(chrome::theme_from_str(&v).ok_or_else(|| {
                    format!("unknown theme {} (light|dark|glass)", arg_shape(&v))
                })?);
            }
            "--view" => {
                if a.view.is_some() {
                    return Err("duplicate --view".into());
                }
                let v = value(&mut it, "--view")?;
                if v == "dialog" {
                    a.dialog = true;
                    a.view = Some(View::Tiling);
                } else {
                    a.view = Some(View::from_str(&v).ok_or_else(|| {
                        format!(
                            "unknown view {} (tiling|overview|alttab|snap|dialog)",
                            arg_shape(&v)
                        )
                    })?);
                }
            }
            "--render" => {
                if a.render.is_some() {
                    return Err("duplicate --render".into());
                }
                let v = value(&mut it, "--render")?;
                if v.chars().any(char::is_control) {
                    return Err(format!(
                        "invalid --render {} (control characters)",
                        arg_shape(&v)
                    ));
                }
                a.render = Some(v);
            }
            "--list-windows" => {
                no_value("--list-windows")?;
                if a.list_windows {
                    return Err("duplicate --list-windows".into());
                }
                a.list_windows = true;
            }
            "--control" => {
                if a.control.is_some() {
                    return Err("duplicate --control".into());
                }
                a.control = Some(value(&mut it, "--control")?);
            }
            "--wayland-list-windows" => {
                no_value("--wayland-list-windows")?;
                if a.wayland_list_windows {
                    return Err("duplicate --wayland-list-windows".into());
                }
                a.wayland_list_windows = true;
            }
            "--wayland-control" => {
                if a.wayland_control.is_some() {
                    return Err("duplicate --wayland-control".into());
                }
                a.wayland_control = Some(value(&mut it, "--wayland-control")?);
            }
            "--wayland-list-workspaces" => {
                no_value("--wayland-list-workspaces")?;
                if a.wayland_list_workspaces {
                    return Err("duplicate --wayland-list-workspaces".into());
                }
                a.wayland_list_workspaces = true;
            }
            "--wayland-activate-workspace" => {
                if a.wayland_activate_workspace.is_some() {
                    return Err("duplicate --wayland-activate-workspace".into());
                }
                a.wayland_activate_workspace =
                    Some(value(&mut it, "--wayland-activate-workspace")?);
            }
            "--confirm" => {
                no_value("--confirm")?;
                if a.confirm {
                    return Err("duplicate --confirm".into());
                }
                a.confirm = true;
            }
            "--yes" => {
                no_value("--yes")?;
                if a.yes {
                    return Err("duplicate --yes".into());
                }
                a.yes = true;
            }
            "--display" => {
                if a.display.is_some() {
                    return Err("duplicate --display".into());
                }
                let v = value(&mut it, "--display")?;
                if v.chars().any(|c| {
                    c.is_control()
                        || c.is_whitespace()
                        || matches!(c, '\u{00ad}' | '\u{061c}' | '\u{180b}'..='\u{180f}'
                            | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
                            | '\u{2060}'..='\u{206f}' | '\u{feff}')
                }) {
                    return Err(format!(
                        "invalid --display {} (whitespace/control/format characters)",
                        arg_shape(&v)
                    ));
                }
                a.display = Some(v);
            }
            "--publish-foreground-app" => {
                if a.publish_foreground_app.is_some() {
                    return Err("duplicate --publish-foreground-app".into());
                }
                let v = value(&mut it, "--publish-foreground-app")?;
                if v.chars().any(char::is_control) {
                    return Err(format!(
                        "invalid --publish-foreground-app {} (control characters)",
                        arg_shape(&v)
                    ));
                }
                a.publish_foreground_app = Some(v);
            }
            "--watch-secs" => {
                if a.watch_secs.is_some() {
                    return Err("duplicate --watch-secs".into());
                }
                let v = value(&mut it, "--watch-secs")?;
                a.watch_secs = Some(parse_watch_secs(&v)?);
            }
            other => {
                return Err(format!(
                    "unknown argument {} (try --help)",
                    arg_shape(other)
                ))
            }
        }
    }
    if !a.help {
        let modes = [
            a.list_windows,
            a.control.is_some(),
            a.wayland_list_windows,
            a.wayland_control.is_some(),
            a.wayland_list_workspaces,
            a.wayland_activate_workspace.is_some(),
            a.render.is_some(),
            a.publish_foreground_app.is_some(),
        ]
        .iter()
        .filter(|m| **m)
        .count();
        if modes > 1 {
            return Err(
                "--list-windows, --control, --wayland-list-windows, --wayland-control, \
                 --wayland-list-workspaces, --wayland-activate-workspace, --render and \
                 --publish-foreground-app are mutually exclusive"
                    .into(),
            );
        }
        if a.watch_secs.is_some() && a.publish_foreground_app.is_none() {
            return Err("--watch-secs requires --publish-foreground-app".into());
        }
        if a.yes
            && a.control.is_none()
            && a.wayland_control.is_none()
            && a.wayland_activate_workspace.is_none()
        {
            return Err(
                "--yes requires --control, --wayland-control or --wayland-activate-workspace"
                    .into(),
            );
        }
        if a.confirm && a.wayland_control.is_none() {
            return Err("--confirm requires --wayland-control".into());
        }
        if a.display.is_some()
            && !a.list_windows
            && a.control.is_none()
            && a.publish_foreground_app.is_none()
        {
            return Err(
                "--display requires --list-windows, --control or --publish-foreground-app".into(),
            );
        }
        if (a.theme.is_some() || a.view.is_some())
            && (a.list_windows
                || a.control.is_some()
                || a.wayland_list_windows
                || a.wayland_control.is_some()
                || a.wayland_list_workspaces
                || a.wayland_activate_workspace.is_some()
                || a.publish_foreground_app.is_some())
        {
            return Err("--theme/--view apply to the GUI and --render, not to the \
                 list/control/publish modes"
                .into());
        }
    }
    Ok(a)
}

/// `--watch-secs N`: canonical decimal, 5..=120. The bounds
/// are the seam contract: poll no faster than 5s, and never
/// let the stamp age past the 120s producer refresh cadence
/// between checks.
fn parse_watch_secs(v: &str) -> Result<u64, String> {
    let canonical = !v.is_empty()
        && v.bytes().all(|b| b.is_ascii_digit())
        && (v.len() == 1 || !v.starts_with('0'));
    let n: u64 = if canonical {
        v.parse()
            .map_err(|_| format!("invalid --watch-secs {} (5..=120)", arg_shape(v)))?
    } else {
        return Err(format!("invalid --watch-secs {} (5..=120)", arg_shape(v)));
    };
    if !(5..=120).contains(&n) {
        return Err(format!("invalid --watch-secs {} (5..=120)", arg_shape(v)));
    }
    Ok(n)
}

const HELP: &str = "\
Crabby Window Management — tiling, workspaces, Alt-Tab, snap

Usage: crabby-wm [--theme light|dark|glass]
                 [--view tiling|overview|alttab|snap|dialog]
                 [--render out.png]
                 [--list-windows [--display :0]]
                 [--control SPEC [--yes] [--display :0]]
                 [--wayland-list-windows]
                 [--wayland-control SPEC [--yes] [--confirm]]
                 [--wayland-list-workspaces]
                 [--wayland-activate-workspace SEL [--yes]]
                 [--publish-foreground-app FILE
                    [--watch-secs N] [--display :0]]

  --theme <name>   Light, Dark or Glass (default: light;
                   env CRABBY_WM_THEME works too)
  --view <name>    Start view (env CRABBY_WM_VIEW too);
                   'dialog' shows the close confirmation
  --render <path>  Render one frame of the demo desktop
                   headlessly to a PNG (env
                   CRABBY_WM_RENDER too). Demo model
                   only: the host is not probed and no
                   real windows are read or embedded
  --list-windows   List real windows read-only from the
                   X11/EWMH window manager and exit
  --display <name> X display for --list-windows/--control/
                   --publish-foreground-app (with the last,
                   pins the X11 readout even in a Wayland
                   session)
  --publish-foreground-app <file>
                   Publish the foreground app identity to
                   the shell's foreground-app seam file and
                   exit. X11: the EWMH active window's
                   WM_CLASS class. Wayland session (no
                   --display): the activated toplevel's
                   app_id via zwlr_foreign_toplevel_manager_v1
                   (wlroots compositors), falling back to
                   ext_foreign_toplevel_list_v1 where only
                   that is offered (sole mapped toplevel
                   only; it has no activation state).
                   Never a window title. Explicit
                   'none' when no identity is established
                   (no EWMH WM / neither global offered,
                   no, several or minimized active/sole
                   toplevels, invalid class/app_id). The parent directory must exist;
                   symlinks are refused. On a readout error,
                   'none' is still published (fail closed)
                   and the exit code is 1.
  --watch-secs <n> With --publish-foreground-app only:
                   keep publishing until killed, on identity
                   change or when the stamp is 60s old. X11
                   re-checks every n seconds (5..=120);
                   Wayland holds the compositor connection
                   and wakes on activation changes, using n
                   as the reconnect cadence after an error.
                   A readout error publishes 'none' and
                   keeps watching; a publish error exits 1.
  --control <spec> EWMH control request, DRY RUN unless --yes:
                   activate:ID | minimize:ID | close:ID |
                   moveresize:ID:x,y,w,h |
                   state:ID:add|remove|toggle:STATE |
                   desktop:ID:N|sticky | switch:N
                   (ID decimal or 0xHEX, desktops 1-based).
                   Sending also needs the capability opted in
                   via CRABBY_WM_EWMH_CONTROL=focus,move,state,
                   workspace,close (deny by default; 'all'
                   never includes close). Close is a polite
                   request, never a kill.
  --yes            Actually send --control (and confirm
                   close), --wayland-control or
                   --wayland-activate-workspace
  --wayland-list-windows
                   List real toplevels read-only from the
                   compositor via zwlr_foreign_toplevel_
                   manager_v1 (wlroots compositors; GNOME/
                   Mutter offers no such global and this
                   exits 1 saying so) and exit
  --wayland-control <spec>
                   Wayland toplevel control request, DRY
                   RUN unless --yes: activate:SEL |
                   close:SEL | maximize:SEL |
                   unmaximize:SEL | minimize:SEL |
                   unminimize:SEL | fullscreen:SEL
                   [:output:N] | unfullscreen:SEL
                   (SEL = index from --wayland-list-
                   windows, or app:<app_id> matching
                   exactly one toplevel). Sending also
                   needs the capability opted in via
                   CRABBY_WM_WAYLAND_CONTROL=focus,state,
                   workspace,close (deny by default;
                   'all' never includes close). Close is
                   a polite request, never a kill, and
                   additionally needs --confirm.
  --confirm        Per-call confirmation for a
                   --wayland-control close (required
                   even for the dry run)
  --wayland-list-workspaces
                   List workspaces/groups read-only via
                   ext-workspace-v1 and exit (exits 1
                   where the compositor does not offer it)
  --wayland-activate-workspace <sel>
                   Activate a workspace by index (from
                   --wayland-list-workspaces) or exact
                   name/id, DRY RUN unless --yes; needs
                   CRABBY_WM_WAYLAND_CONTROL=workspace
  --help           This text

On a Wayland session offering zwlr-foreign-toplevel, the
GUI canvas windows are the real toplevels enumerated from
the compositor (labelled in the status bar; workspaces
from ext-workspace-v1 when offered); otherwise the canvas
is a model desktop. --render always renders the demo
desktop only. GUI window actions act on model windows
only; real control is the gated CLI modes above. The host probe in the sidebar reads the real
session/DRM/compositor state on Linux, --list-windows reads
the real EWMH window list, --control and --wayland-control
(gated, dry-run by default) can ask the host WM/compositor
to focus/restate/close real windows, and
--publish-foreground-app feeds the shell's foreground-app
seam from the same EWMH readout, or from the compositor's
foreign-toplevel readout in a Wayland session. The GUI
itself does not drive control. Closing always asks first.
";

/// `--wayland-list-windows`: real toplevels from the
/// compositor, read-only. Exit 1 where the global is not
/// offered (GNOME/Mutter) — never an invented list.
fn run_wayland_list_windows() -> i32 {
    let conn = match crabby_wm::WaylandWm::connect_env(crabby_wm::WAYLAND_TIMEOUT) {
        Ok(conn) => conn,
        Err(e) => {
            errln!("crabby-wm: {}", clean_label(&e.to_string()));
            return 1;
        }
    };
    match conn.toplevels() {
        Ok(snap) => {
            outln!("{}", clean_label(&snap.summary()));
            for (i, out) in snap.outputs.iter().take(MAX_LIST_ROWS).enumerate() {
                outln!(
                    "output {i}: id={} {}",
                    out.id,
                    clean_label(out.name.as_deref().unwrap_or("(unnamed)"))
                );
            }
            // First printed row wins for a duplicated output
            // id; `collect` mapped to the last twin.
            let mut output_index: std::collections::HashMap<u32, usize> =
                std::collections::HashMap::new();
            for (i, o) in snap.outputs.iter().take(MAX_LIST_ROWS).enumerate() {
                output_index.entry(o.id).or_insert(i);
            }
            for (i, top) in snap.toplevels.iter().take(MAX_LIST_ROWS).enumerate() {
                let mut flags = Vec::new();
                if top.activated {
                    flags.push("activated");
                }
                if top.maximized {
                    flags.push("maximized");
                }
                if top.minimized {
                    flags.push("minimized");
                }
                if top.fullscreen {
                    flags.push("fullscreen");
                }
                // Bounded: index only the printed output
                // rows once, and join at most MAX_LIST_JOIN
                // entries (a toplevel claiming thousands of
                // outputs must not make an unbounded row or
                // a quadratic position scan).
                let outputs = capped_list(
                    &top.outputs
                        .iter()
                        .take(MAX_LIST_JOIN)
                        .map(|id| {
                            output_index
                                .get(id)
                                .map(|i| i.to_string())
                                .unwrap_or_else(|| "?".into())
                        })
                        .collect::<Vec<_>>(),
                );
                let outputs = if top.outputs.len() > MAX_LIST_JOIN {
                    format!(
                        "{},\u{2026}(+{} more)]",
                        outputs.trim_end_matches(']'),
                        top.outputs.len() - MAX_LIST_JOIN
                    )
                } else {
                    outputs
                };
                outln!(
                    "{i} handle={} [{}] {} outputs={}{}",
                    top.handle,
                    if top.app_id.is_empty() {
                        "(no app_id)".to_string()
                    } else {
                        clean_label(&top.app_id)
                    },
                    clean_label(&top.title),
                    outputs,
                    if flags.is_empty() {
                        String::new()
                    } else {
                        format!(" {}", flags.join(","))
                    },
                );
            }
            if snap.outputs.len() > MAX_LIST_ROWS || snap.toplevels.len() > MAX_LIST_ROWS {
                outln!(
                    "... truncated: showing {} of {} output(s), {} of {} toplevel(s)",
                    snap.outputs.len().min(MAX_LIST_ROWS),
                    snap.outputs.len(),
                    snap.toplevels.len().min(MAX_LIST_ROWS),
                    snap.toplevels.len()
                );
            }
            0
        }
        Err(e) => {
            errln!("crabby-wm: {}", clean_label(&e.to_string()));
            1
        }
    }
}

/// `--wayland-control`: dry-run by default. Sending
/// requires `--yes` *and* the capability opted in via
/// `CRABBY_WM_WAYLAND_CONTROL`; close additionally requires
/// `--confirm` (even to dry-run it).
fn run_wayland_control(spec: &str, yes: bool, confirm: bool) -> i32 {
    let req = match crabby_wm::wayland_parse_cli_spec(spec) {
        Ok(req) => req,
        Err(e) => {
            errln!("crabby-wm: {}", clean_label(&e.to_string()));
            return 2;
        }
    };
    let gate = match crabby_wm::WaylandGate::from_env() {
        Ok(gate) => gate,
        Err(e) => {
            errln!("crabby-wm: {}", clean_label(&e.to_string()));
            return 2;
        }
    };
    // Gate/confirmation refusals happen before connecting.
    if let Err(e) = crabby_wm::wayland_check_control_gate(&req, &gate, confirm) {
        errln!("crabby-wm: {}", clean_label(&e.to_string()));
        return 1;
    }
    let mut conn = match crabby_wm::WaylandWm::connect_env(crabby_wm::WAYLAND_TIMEOUT) {
        Ok(conn) => conn,
        Err(e) => {
            errln!("crabby-wm: {}", clean_label(&e.to_string()));
            return 1;
        }
    };
    if !yes {
        let snap = match conn.toplevels() {
            Ok(snap) => snap,
            Err(e) => {
                errln!("crabby-wm: {}", clean_label(&e.to_string()));
                return 1;
            }
        };
        match crabby_wm::wayland_plan_control(&req, &gate, confirm, &snap) {
            Ok(planned) => {
                outln!(
                    "DRY RUN (nothing sent): {} [handle {} opcode {}]",
                    clean_label(&planned.description),
                    planned.handle,
                    planned.opcode
                );
                outln!("re-run with --yes to send (capability must stay opted in)");
                0
            }
            Err(e) => {
                errln!("crabby-wm: {}", clean_label(&e.to_string()));
                1
            }
        }
    } else {
        match conn.control(&req, &gate, confirm) {
            Ok(description) => {
                outln!(
                    "sent: {} (the compositor may still ignore it; \
                     verify with --wayland-list-windows)",
                    clean_label(&description)
                );
                0
            }
            Err(e) => {
                errln!("crabby-wm: {}", clean_label(&e.to_string()));
                1
            }
        }
    }
}

/// `--wayland-list-workspaces`: ext-workspace-v1 readout.
fn run_wayland_list_workspaces() -> i32 {
    let conn = match crabby_wm::WaylandWm::connect_env(crabby_wm::WAYLAND_TIMEOUT) {
        Ok(conn) => conn,
        Err(e) => {
            errln!("crabby-wm: {}", clean_label(&e.to_string()));
            return 1;
        }
    };
    match conn.workspaces() {
        Ok(snap) => {
            outln!("{}", clean_label(&snap.summary()));
            for (i, group) in snap.groups.iter().take(MAX_LIST_ROWS).enumerate() {
                outln!(
                    "group {i}: handle={} outputs={} workspaces={}",
                    group.handle,
                    capped_list(&group.outputs),
                    capped_list(&group.workspaces)
                );
            }
            for (i, ws) in snap.workspaces.iter().take(MAX_LIST_ROWS).enumerate() {
                let mut flags = Vec::new();
                if ws.active {
                    flags.push("active");
                }
                if ws.urgent {
                    flags.push("urgent");
                }
                if ws.hidden {
                    flags.push("hidden");
                }
                outln!(
                    "{i} handle={} id={} name={} coordinates={}{}",
                    ws.handle,
                    clean_label(ws.id.as_deref().unwrap_or("-")),
                    clean_label(&ws.name),
                    capped_list(&ws.coordinates),
                    if flags.is_empty() {
                        String::new()
                    } else {
                        format!(" {}", flags.join(","))
                    },
                );
            }
            if snap.groups.len() > MAX_LIST_ROWS || snap.workspaces.len() > MAX_LIST_ROWS {
                outln!(
                    "... truncated: showing {} of {} group(s), {} of {} workspace(s)",
                    snap.groups.len().min(MAX_LIST_ROWS),
                    snap.groups.len(),
                    snap.workspaces.len().min(MAX_LIST_ROWS),
                    snap.workspaces.len()
                );
            }
            0
        }
        Err(e) => {
            errln!("crabby-wm: {}", clean_label(&e.to_string()));
            1
        }
    }
}

/// `--wayland-activate-workspace`: dry-run unless `--yes`,
/// gated by `CRABBY_WM_WAYLAND_CONTROL=workspace`.
fn run_wayland_activate_workspace(selector: &str, yes: bool) -> i32 {
    let selector = match crabby_wm::WorkspaceSelector::parse(selector) {
        Ok(selector) => selector,
        Err(e) => {
            errln!("crabby-wm: {}", clean_label(&e.to_string()));
            return 2;
        }
    };
    let gate = match crabby_wm::WaylandGate::from_env() {
        Ok(gate) => gate,
        Err(e) => {
            errln!("crabby-wm: {}", clean_label(&e.to_string()));
            return 2;
        }
    };
    if let Err(e) = gate.require("workspace") {
        errln!("crabby-wm: {}", clean_label(&e.to_string()));
        return 1;
    }
    let mut conn = match crabby_wm::WaylandWm::connect_env(crabby_wm::WAYLAND_TIMEOUT) {
        Ok(conn) => conn,
        Err(e) => {
            errln!("crabby-wm: {}", clean_label(&e.to_string()));
            return 1;
        }
    };
    let req = crabby_wm::WaylandWorkspaceRequest::Activate(selector);
    if !yes {
        let snap = match conn.workspaces() {
            Ok(snap) => snap,
            Err(e) => {
                errln!("crabby-wm: {}", clean_label(&e.to_string()));
                return 1;
            }
        };
        match crabby_wm::wayland_plan_workspace(&req, &gate, false, &snap) {
            Ok(planned) => {
                outln!(
                    "DRY RUN (nothing sent): {}",
                    clean_label(&planned.description)
                );
                outln!("re-run with --yes to send (capability must stay opted in)");
                0
            }
            Err(e) => {
                errln!("crabby-wm: {}", clean_label(&e.to_string()));
                1
            }
        }
    } else {
        match conn.workspace_control(&req, &gate, false) {
            Ok(description) => {
                outln!(
                    "sent: {} (verify with --wayland-list-workspaces)",
                    clean_label(&description)
                );
                0
            }
            Err(e) => {
                errln!("crabby-wm: {}", clean_label(&e.to_string()));
                1
            }
        }
    }
}

/// `--control`: dry-run by default. Sending requires `--yes`
/// (which is also the per-call close confirmation) *and* the
/// capability opted in via `CRABBY_WM_EWMH_CONTROL`.
fn run_control(spec: &str, yes: bool, display: Option<&str>) -> i32 {
    let req = match crabby_wm::ewmh_parse_cli_spec(spec) {
        Ok(req) => req,
        Err(e) => {
            errln!("crabby-wm: {}", clean_label(&e.to_string()));
            return 2;
        }
    };
    let gate = match crabby_wm::ControlGate::from_env() {
        Ok(gate) => gate,
        Err(e) => {
            errln!("crabby-wm: {}", clean_label(&e.to_string()));
            return 2;
        }
    };
    if !yes {
        // Plan against a live snapshot when reachable so stale
        // ids/desktops are caught in the dry run too. Without
        // a snapshot the dry run cannot validate the target,
        // so it must not report a successful plan; a close
        // dry-run likewise still needs --yes confirmation.
        let snap = match crabby_wm::ewmh_list_windows(display) {
            Ok(snap) => snap,
            Err(e) => {
                errln!("crabby-wm: cannot validate dry run: {}", clean_label(&e));
                return 1;
            }
        };
        match crabby_wm::ewmh_plan(&req, &gate, false, Some(&snap)) {
            Ok(planned) => {
                outln!(
                    "DRY RUN (nothing sent): {} [{} data={:?}]",
                    clean_label(&planned.description),
                    planned.message_type,
                    planned.data
                );
                outln!("re-run with --yes to send (capability must stay opted in)");
                0
            }
            Err(e) => {
                errln!("crabby-wm: {}", clean_label(&e.to_string()));
                1
            }
        }
    } else {
        match crabby_wm::ewmh_execute(display, &req, &gate, true) {
            Ok(description) => {
                outln!(
                    "sent: {} (the WM may still adjust or ignore it; verify with --list-windows)",
                    clean_label(&description)
                );
                0
            }
            Err(e) => {
                errln!("crabby-wm: {}", clean_label(&e.to_string()));
                1
            }
        }
    }
}

/// One X11 foreground reading: the identity to publish,
/// plus the snapshot error when the readout itself failed
/// or no EWMH WM answered. An error reading always carries
/// `None` — publish explicit `none`, fail closed, never the
/// last known identity.
fn read_foreground_identity(display: Option<&str>) -> (Option<String>, Option<String>) {
    match crabby_wm::ewmh_list_windows(display) {
        Ok(snap) if snap.supported => (crabby_wm::foreground_identity_from_snapshot(&snap), None),
        Ok(snap) => (
            None,
            Some(format!(
                "no EWMH window manager answered on {}",
                clean_label(&snap.display)
            )),
        ),
        Err(e) => (None, Some(e)),
    }
}

/// Publish one reading when the seam needs it (identity
/// change or stamp refresh), naming any readout error that
/// came with it. `Err` means the publish itself failed and
/// the producer should exit — a supervisor should restart
/// a producer that cannot write its seam.
fn publish_foreground_reading(
    path: &std::path::Path,
    pid: u32,
    published: &mut Option<crabby_wm::PublishedForeground>,
    identity: Option<String>,
    readout_error: Option<&str>,
) -> Result<(), ()> {
    let now = crabby_wm::now_unix().max(0) as u64;
    if !crabby_wm::should_publish_foreground(published.as_ref(), identity.as_deref(), now) {
        return Ok(());
    }
    match crabby_wm::publish_foreground_app(path, identity.as_deref(), pid, now) {
        Ok(_) => {
            let name = identity.as_deref().unwrap_or("none (explicit)");
            match readout_error {
                None => outln!(
                    "published foreground app {} to {}",
                    clean_label(name),
                    clean_label(&path.display().to_string())
                ),
                Some(e) => {
                    errln!(
                        "crabby-wm: {}; published foreground app {} to {}",
                        clean_label(e),
                        clean_label(name),
                        clean_label(&path.display().to_string())
                    )
                }
            }
            *published = Some(crabby_wm::PublishedForeground {
                app: identity,
                epoch_secs: now,
            });
            Ok(())
        }
        Err(e) => {
            match readout_error {
                None => errln!(
                    "crabby-wm: could not publish foreground app: {}",
                    clean_label(&e)
                ),
                Some(read_e) => {
                    errln!(
                        "crabby-wm: {}; and could not publish foreground app none: {}",
                        clean_label(read_e),
                        clean_label(&e)
                    )
                }
            }
            Err(())
        }
    }
}

/// `--publish-foreground-app` on X11: one-shot, or a watch
/// loop re-reading the EWMH snapshot every `watch_secs`.
/// Exit 0 on publish (explicit `none` included), 1 on
/// snapshot/publish error. On a snapshot error `none` is
/// still published first (fail closed for the family gate)
/// and the error is named; in watch mode a snapshot error
/// keeps watching (the X session may come back).
fn run_publish_foreground_app_x11(
    path: &std::path::Path,
    display: Option<&str>,
    watch_secs: Option<u64>,
) -> i32 {
    let pid = std::process::id();
    let mut published: Option<crabby_wm::PublishedForeground> = None;
    loop {
        let (identity, snapshot_error) = read_foreground_identity(display);
        if publish_foreground_reading(
            path,
            pid,
            &mut published,
            identity,
            snapshot_error.as_deref(),
        )
        .is_err()
        {
            return 1;
        }
        match watch_secs {
            None => return if snapshot_error.is_some() { 1 } else { 0 },
            Some(secs) => std::thread::sleep(Duration::from_secs(secs)),
        }
    }
}

/// `--publish-foreground-app` on Wayland: one-shot, or a
/// watch loop holding the compositor connection and waking
/// on activation changes. Same exit and fail-closed rules
/// as the X11 producer: an unsupported/unreachable/broken
/// compositor publishes explicit `none` (exit 1 one-shot);
/// in watch mode it keeps retrying on the `watch_secs`
/// cadence (the compositor may come back), and a publish
/// error exits. While connected, the poll slice is the
/// watch cadence capped at the seam's stamp-refresh age,
/// so an unchanged identity is still republished in time
/// and a change is published as it commits, not at the
/// next tick.
fn run_publish_foreground_app_wayland(path: &std::path::Path, watch_secs: Option<u64>) -> i32 {
    let pid = std::process::id();
    let mut published: Option<crabby_wm::PublishedForeground> = None;
    loop {
        let mut conn = match crabby_wm::WaylandForeground::connect_env(
            crabby_wm::WAYLAND_FOREGROUND_HANDSHAKE_TIMEOUT,
        ) {
            Ok(conn) => conn,
            Err(e) => {
                if publish_foreground_reading(path, pid, &mut published, None, Some(&e)).is_err() {
                    return 1;
                }
                match watch_secs {
                    None => return 1,
                    Some(secs) => {
                        std::thread::sleep(Duration::from_secs(secs));
                        continue;
                    }
                }
            }
        };
        if publish_foreground_reading(path, pid, &mut published, conn.identity(), None).is_err() {
            return 1;
        }
        let Some(secs) = watch_secs else {
            return 0;
        };
        loop {
            let now = crabby_wm::now_unix().max(0) as u64;
            let stamp_age = published
                .as_ref()
                .map(|p| now.saturating_sub(p.epoch_secs))
                .unwrap_or(crabby_wm::FOREGROUND_REFRESH_SECS);
            let slice = secs
                .min(
                    crabby_wm::FOREGROUND_REFRESH_SECS
                        .saturating_sub(stamp_age)
                        .max(1),
                )
                .max(1);
            match conn.poll(Duration::from_secs(slice)) {
                Ok(_) => {
                    if publish_foreground_reading(path, pid, &mut published, conn.identity(), None)
                        .is_err()
                    {
                        return 1;
                    }
                }
                Err(e) => {
                    if publish_foreground_reading(path, pid, &mut published, None, Some(&e))
                        .is_err()
                    {
                        return 1;
                    }
                    break;
                }
            }
        }
        std::thread::sleep(Duration::from_secs(secs));
    }
}

/// `--publish-foreground-app`: pick the readout for the
/// session (see `select_foreground_source`: `--display`
/// pins X11, a Wayland session uses the compositor's
/// foreign-toplevel readout, anything else is X11/EWMH)
/// and run it.
fn run_publish_foreground_app(path: &str, display: Option<&str>, watch_secs: Option<u64>) -> i32 {
    let path = std::path::Path::new(path);
    let wayland_display = std::env::var("WAYLAND_DISPLAY").ok();
    let session_type = std::env::var("XDG_SESSION_TYPE").ok();
    match crabby_wm::select_foreground_source(
        display,
        wayland_display.as_deref(),
        session_type.as_deref(),
    ) {
        crabby_wm::ForegroundSource::Wayland => {
            run_publish_foreground_app_wayland(path, watch_secs)
        }
        crabby_wm::ForegroundSource::X11 => {
            run_publish_foreground_app_x11(path, display, watch_secs)
        }
    }
}

/// Resolve theme/view/render from CLI args plus the
/// `CRABBY_WM_THEME` / `_VIEW` / `_RENDER` env equivalents,
/// validating every `CRABBY_WM_*` env value (including the
/// control gates) before any mode dispatch: an invalid
/// value is a usage error in the list/control/publish
/// modes too, never silently ignored because that mode
/// would not have consulted it, and an env render path
/// conflicts with a non-GUI mode exactly like `--render`
/// does. Env values overridden by a CLI flag are not
/// consulted. Returns (theme, view, dialog, render).
fn resolve_env(
    args: &Args,
    get: impl Fn(&str) -> Option<Result<String, ()>>,
) -> Result<(ThemeKind, View, bool, Option<String>), String> {
    // Control-gate env: parse (never echo the raw value)
    // even in modes that will not send anything, so a
    // typo'd capability is a usage error everywhere
    // instead of a silent deny/widen later. Non-UTF-8 is
    // invalid too (the gates' from_env silently defaulted).
    for name in ["CRABBY_WM_EWMH_CONTROL", "CRABBY_WM_WAYLAND_CONTROL"] {
        match get(name) {
            None => {}
            Some(Ok(v)) => {
                let parsed = if name == "CRABBY_WM_EWMH_CONTROL" {
                    crabby_wm::ControlGate::parse(&v).map(|_| ())
                } else {
                    crabby_wm::WaylandGate::parse(&v).map(|_| ())
                };
                if parsed.is_err() {
                    return Err(format!(
                        "invalid {name} {} (unknown or duplicate capability)",
                        arg_shape(&v)
                    ));
                }
            }
            Some(Err(())) => return Err(format!("invalid {name} (not valid UTF-8)")),
        }
    }
    // Env values overridden by a CLI flag are still
    // validated (wm5): a typo'd/invalid env value is a
    // usage error, not silently ignored until the flag
    // is dropped. The CLI value still wins when valid.
    let env_theme = match get("CRABBY_WM_THEME") {
        None => ThemeKind::Light,
        Some(Ok(v)) => chrome::theme_from_str(&v).ok_or_else(|| {
            format!(
                "invalid CRABBY_WM_THEME {} (light|dark|glass)",
                arg_shape(&v)
            )
        })?,
        Some(Err(())) => {
            return Err("invalid CRABBY_WM_THEME (not valid UTF-8)".into());
        }
    };
    let kind = args.theme.unwrap_or(env_theme);
    let (env_view, env_dialog) = match get("CRABBY_WM_VIEW") {
        None => (View::Tiling, args.dialog),
        Some(Ok(v)) if v == "dialog" => (View::Tiling, true),
        Some(Ok(v)) => (
            View::from_str(&v).ok_or_else(|| {
                format!(
                    "invalid CRABBY_WM_VIEW {} (tiling|overview|alttab|snap|dialog)",
                    arg_shape(&v)
                )
            })?,
            args.dialog,
        ),
        Some(Err(())) => {
            return Err("invalid CRABBY_WM_VIEW (not valid UTF-8)".into());
        }
    };
    let (view, dialog) = match args.view {
        Some(v) => (v, args.dialog),
        None => (env_view, env_dialog),
    };
    let env_render = match get("CRABBY_WM_RENDER") {
        None => None,
        Some(Ok(v)) if !v.is_empty() && !v.chars().any(char::is_control) => Some(v),
        Some(Ok(v)) => {
            return Err(format!(
                "invalid CRABBY_WM_RENDER {} (empty or control characters)",
                arg_shape(&v)
            ));
        }
        Some(Err(())) => {
            return Err("invalid CRABBY_WM_RENDER (not valid UTF-8)".into());
        }
    };
    let render = args.render.clone().or(env_render);
    if render.is_some() && args.render.is_none() && args.non_gui_mode() {
        return Err(
            "CRABBY_WM_RENDER conflicts with the list/control/publish modes              (like --render, it is mutually exclusive with them)"
                .into(),
        );
    }
    Ok((kind, view, dialog, render))
}

fn env_get(name: &str) -> Option<Result<String, ()>> {
    std::env::var_os(name).map(|v| v.into_string().map_err(|_| ()))
}

fn refuse_symlinked_ancestors(path: &std::path::Path) -> std::io::Result<()> {
    for ancestor in path.ancestors() {
        if ancestor.as_os_str().is_empty() {
            continue;
        }
        if let Ok(md) = std::fs::symlink_metadata(ancestor) {
            if md.file_type().is_symlink() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "render path ancestor is a symlink; refusing",
                ));
            }
        }
    }
    Ok(())
}

/// Write the render PNG without destroying the prior file
/// on failure: validate first, refuse symlinked ancestors
/// and a symlinked/hardlinked/non-regular destination,
/// then write a short unpredictable temp file (0600) in
/// the same directory and rename over the destination.
/// The existing destination is never chmodded or opened
/// for writing before the rename succeeds — that both
/// mutated the prior file on a later failure and made a
/// read-only destination in a writable directory fail
/// where rename would have replaced it cleanly.
fn write_render_png(path: &std::path::Path, png: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    if png.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "render image is empty; refusing",
        ));
    }
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
    if let Some(parent) = parent {
        refuse_symlinked_ancestors(parent)?;
        std::fs::create_dir_all(parent)?;
        refuse_symlinked_ancestors(parent)?;
    }
    // Destination checks on every platform (symlink refusal
    // is not Unix-only).
    if let Ok(md) = std::fs::symlink_metadata(path) {
        if md.file_type().is_symlink() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "render destination is a symlink; refusing",
            ));
        }
        if !md.is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "render destination is not a regular file",
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if md.nlink() != 1 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "render destination is hardlinked; refusing",
                ));
            }
        }
    }
    let dir = parent
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| std::path::PathBuf::from("."));
    let mut last_err = None;
    for attempt in 0..16u64 {
        let nonce = {
            use std::io::Read;
            let mut bytes = [0u8; 8];
            if std::fs::File::open("/dev/urandom")
                .and_then(|mut f| f.read_exact(&mut bytes))
                .is_ok()
            {
                u64::from_le_bytes(bytes)
            } else {
                let nanos = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos() as u64)
                    .unwrap_or(0);
                nanos ^ (std::process::id() as u64).rotate_left(32) ^ attempt
            }
        };
        let tmp = dir.join(format!(".crabby-wm-render-{nonce:016x}-{attempt}.tmp"));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&tmp) {
            Ok(mut file) => {
                let write = file.write_all(png).and_then(|()| file.sync_all());
                drop(file);
                if let Err(e) = write {
                    let _ = std::fs::remove_file(&tmp);
                    return Err(e);
                }
                std::fs::rename(&tmp, path).inspect_err(|_| {
                    let _ = std::fs::remove_file(&tmp);
                })?;
                #[cfg(unix)]
                if let Ok(dir_file) = std::fs::File::open(&dir) {
                    let _ = dir_file.sync_all();
                }
                return Ok(());
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => last_err = Some(e),
            Err(e) => return Err(e),
        }
    }
    Err(last_err.unwrap_or_else(|| std::io::Error::other("could not create temp render file")))
}

/// Unknown `CRABBY_WM_*` env name (a typo must not silently
/// launch the GUI). Byte-prefix check so a non-UTF-8 name
/// with the prefix is not silently ignored either; the raw
/// name is never echoed (it may carry a pasted secret).
fn is_unknown_wm_env(name: &std::ffi::OsStr) -> bool {
    const KNOWN_WM_ENV: [&str; 5] = [
        "CRABBY_WM_THEME",
        "CRABBY_WM_VIEW",
        "CRABBY_WM_RENDER",
        "CRABBY_WM_EWMH_CONTROL",
        "CRABBY_WM_WAYLAND_CONTROL",
    ];
    #[cfg(unix)]
    let has_prefix = {
        use std::os::unix::ffi::OsStrExt;
        name.as_bytes().starts_with(b"CRABBY_WM_")
    };
    #[cfg(not(unix))]
    let has_prefix = name.to_str().is_some_and(|n| n.starts_with("CRABBY_WM_"));
    has_prefix && !KNOWN_WM_ENV.iter().any(|k| name == *k)
}

fn main() {
    platform::enable_dpi_awareness();
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            errln!("crabby-wm: {}", clean_label(&e.to_string()));
            std::process::exit(2);
        }
    };
    if args.help {
        // Broken pipe (`--help | head`) exits clean.
        use std::io::Write as _;
        let _ = write!(std::io::stdout().lock(), "{HELP}");
        return;
    }
    // Unknown CRABBY_WM_* names are usage errors (wm5):
    // a typo like CRABBY_WM_RENDR must not silently launch
    // the GUI instead of rendering.
    for (name, _) in std::env::vars_os() {
        if is_unknown_wm_env(&name) {
            errln!("crabby-wm: unknown CRABBY_WM_* environment variable (name not echoed)");
            std::process::exit(2);
        }
    }
    // Validate all CRABBY_WM_* env before dispatching any
    // mode, so invalid values error in list/control/
    // publish modes too and an env render path cannot
    // silently coexist with them.
    let (kind, view, dialog, render) = match resolve_env(&args, env_get) {
        Ok(resolved) => resolved,
        Err(e) => {
            errln!("crabby-wm: {}", clean_label(&e.to_string()));
            std::process::exit(2);
        }
    };
    if args.list_windows {
        match crabby_wm::ewmh_list_windows(args.display.as_deref()) {
            Ok(snap) => {
                outln!("{}", clean_label(&snap.summary()));
                if let Some(active) = snap.active_window {
                    outln!("active: 0x{active:x}");
                }
                for win in snap.windows.iter().take(MAX_LIST_ROWS) {
                    let desktop = win
                        .desktop
                        .map(|d| d.saturating_add(1).to_string())
                        .unwrap_or_else(|| if win.sticky { "all".into() } else { "?".into() });
                    let rect = win
                        .rect
                        .map(|r| format!("{}x{}+{}+{}", r.w, r.h, r.x, r.y))
                        .unwrap_or_else(|| "?".into());
                    let mut flags = Vec::new();
                    if win.minimized {
                        flags.push("minimized");
                    }
                    if win.maximized {
                        flags.push("maximized");
                    }
                    if win.fullscreen {
                        flags.push("fullscreen");
                    }
                    if win.always_on_top {
                        flags.push("above");
                    }
                    if win.urgent {
                        flags.push("urgent");
                    }
                    outln!(
                        "0x{:x} desktop={} {} [{}] {} ({}){}",
                        win.id,
                        desktop,
                        rect,
                        clean_label(&win.app),
                        clean_label(&win.title),
                        win.pid
                            .map(|p| format!("pid {p}"))
                            .unwrap_or_else(|| "pid ?".into()),
                        if flags.is_empty() {
                            String::new()
                        } else {
                            format!(" {}", flags.join(","))
                        },
                    );
                }
                if snap.windows.len() > MAX_LIST_ROWS {
                    outln!(
                        "... truncated: showing {} of {} window(s)",
                        MAX_LIST_ROWS,
                        snap.windows.len()
                    );
                }
                if !snap.supported {
                    std::process::exit(1);
                }
            }
            Err(e) => {
                errln!("crabby-wm: {}", clean_label(&e.to_string()));
                std::process::exit(1);
            }
        }
        return;
    }
    if let Some(spec) = &args.control {
        let code = run_control(spec, args.yes, args.display.as_deref());
        std::process::exit(code);
    }
    if args.wayland_list_windows {
        std::process::exit(run_wayland_list_windows());
    }
    if let Some(spec) = &args.wayland_control {
        std::process::exit(run_wayland_control(spec, args.yes, args.confirm));
    }
    if args.wayland_list_workspaces {
        std::process::exit(run_wayland_list_workspaces());
    }
    if let Some(selector) = &args.wayland_activate_workspace {
        std::process::exit(run_wayland_activate_workspace(selector, args.yes));
    }
    if let Some(path) = &args.publish_foreground_app {
        let code = run_publish_foreground_app(path, args.display.as_deref(), args.watch_secs);
        std::process::exit(code);
    }
    // --render is demo-only (no host probe, no real
    // toplevel sync); the interactive GUI keeps the real
    // probe/sync path.
    let mut app = if render.is_some() {
        App::new_demo(kind, view, dialog)
    } else {
        App::new(kind, view, dialog)
    };
    let text = Text::load();

    if let Some(path) = render {
        let (w, h) = (1280u32, 820u32);
        let mut fb = Framebuffer::new(w, h);
        draw(&mut app, &text, &mut fb, w as f32, h as f32, 1.0);
        let png = encode_png_argb(fb.pixels(), w, h);
        // No-follow, no-FIFO-hang, no panic: fs::write
        // truncated through symlinks, blocked on FIFOs and
        // expect() panicked on unwritable paths.
        if let Err(e) = write_render_png(std::path::Path::new(&path), &png) {
            errln!("crabby-wm: cannot write render {}: {e}", clean_label(&path));
            std::process::exit(1);
        }
        outln!("rendered {} ({w}x{h})", clean_label(&path));
        return;
    }

    let config = WindowConfig {
        title: "Crabby Window Management".into(),
        width: 1220,
        height: 780,
    };
    let mut window = match create_window(&config) {
        Ok(w) => w,
        Err(e) => {
            errln!("crabby-wm: {}", clean_label(&e.to_string()));
            std::process::exit(1);
        }
    };
    let (mut w, mut h) = window.size();
    let mut dirty = true;
    loop {
        match window.next_event(Duration::from_millis(100)) {
            Some(Event::Close) => break,
            Some(Event::Resize { width, height }) => {
                w = width;
                h = height;
                dirty = true;
            }
            Some(Event::MouseMove { x, y, .. }) => {
                app.hover = Point::new(x as f32, y as f32);
                dirty = true;
            }
            Some(Event::MouseDown {
                x,
                y,
                button: MouseButton::Left,
                ..
            }) => {
                app.click(Point::new(x as f32, y as f32));
                dirty = true;
            }
            Some(Event::Key {
                key,
                pressed: true,
                modifiers,
            }) => {
                app.key(
                    key,
                    modifiers.shift,
                    modifiers.alt,
                    modifiers.ctrl,
                    modifiers.meta,
                );
                dirty = true;
            }
            _ => {}
        }
        if dirty {
            let (pw, ph, scale) = framebuffer_geometry(w, h, window.scale_factor());
            let mut fb = Framebuffer::new(pw, ph);
            draw(&mut app, &text, &mut fb, w as f32, h as f32, scale);
            window.present(fb.pixels(), pw, ph);
            dirty = false;
        }
    }
}

/// Physical framebuffer geometry for a logical window
/// size and platform scale factor (chief1141, mirroring
/// crabby-lock): a non-finite/non-positive scale falls
/// back to 1.0, and the effective scale is capped so
/// each physical dimension is at most 16384 and the
/// total at most 64M pixels, whatever the window/scale
/// claim — the raw cast allocated an unbounded
/// framebuffer (or a 0-sized one for NaN scale).
fn framebuffer_geometry(w: u32, h: u32, scale: f32) -> (u32, u32, f32) {
    const MAX_DIM: f64 = 16384.0;
    const MAX_PIXELS: f64 = 64.0 * 1024.0 * 1024.0;
    let scale = if scale.is_finite() && scale > 0.0 {
        f64::from(scale)
    } else {
        1.0
    };
    let (lw, lh) = (f64::from(w.max(1)), f64::from(h.max(1)));
    let cap = (MAX_DIM / lw)
        .min(MAX_DIM / lh)
        .min((MAX_PIXELS / (lw * lh)).sqrt());
    let scale = scale.min(cap);
    let pw = ((lw * scale) as u32).clamp(1, MAX_DIM as u32);
    let ph = ((lh * scale) as u32).clamp(1, MAX_DIM as u32);
    (pw, ph, scale as f32)
}

#[cfg(test)]
mod cli_tests {
    use super::*;

    fn parse(argv: &[&str]) -> Result<Args, String> {
        parse_args_from(argv.iter().map(|s| s.to_string()))
    }

    #[test]
    fn chief1141_framebuffer_geometry_validates_scale_and_clamps() {
        assert_eq!(framebuffer_geometry(1280, 820, 2.0), (2560, 1640, 2.0));
        for bad in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY, 0.0, -2.0] {
            assert_eq!(
                framebuffer_geometry(1280, 820, bad),
                (1280, 820, 1.0),
                "scale {bad}"
            );
        }
        for (w, h, scale) in [
            (1280, 820, 1.0e30),
            (u32::MAX, u32::MAX, 1.0),
            (100_000, 100_000, 4.0),
            (0, 0, 2.0),
            (1, u32::MAX, 8.0),
        ] {
            let (pw, ph, eff) = framebuffer_geometry(w, h, scale);
            assert!((1..=16384).contains(&pw), "{w}x{h}@{scale} -> {pw}x{ph}");
            assert!((1..=16384).contains(&ph), "{w}x{h}@{scale} -> {pw}x{ph}");
            assert!(
                u64::from(pw) * u64::from(ph) <= 64 * 1024 * 1024,
                "{w}x{h}@{scale} -> {pw}x{ph}"
            );
            assert!(eff.is_finite() && eff > 0.0, "{w}x{h}@{scale} eff {eff}");
        }
    }

    #[test]
    fn publish_and_watch_parse() {
        let a = parse(&["--publish-foreground-app", "/tmp/fg.txt"]).unwrap();
        assert_eq!(a.publish_foreground_app.as_deref(), Some("/tmp/fg.txt"));
        assert_eq!(a.watch_secs, None);
        let a = parse(&[
            "--publish-foreground-app=/tmp/fg.txt",
            "--watch-secs",
            "30",
            "--display",
            ":0",
        ])
        .unwrap();
        assert_eq!(a.watch_secs, Some(30));
        assert_eq!(a.display.as_deref(), Some(":0"));
        // Bounds are inclusive.
        assert_eq!(
            parse(&["--publish-foreground-app", "f", "--watch-secs=5"])
                .unwrap()
                .watch_secs,
            Some(5)
        );
        assert_eq!(
            parse(&["--publish-foreground-app", "f", "--watch-secs=120"])
                .unwrap()
                .watch_secs,
            Some(120)
        );
        // A value starting with `--` works in inline form.
        let a = parse(&["--publish-foreground-app=--odd-name"]).unwrap();
        assert_eq!(a.publish_foreground_app.as_deref(), Some("--odd-name"));
    }

    #[test]
    fn watch_secs_is_strict() {
        for bad in [
            "0",
            "4",
            "121",
            "030",
            "+30",
            "-30",
            "30.0",
            " 30",
            "30 ",
            "abc",
            "999999999999999999999",
        ] {
            let argv = ["--publish-foreground-app", "f", "--watch-secs", bad];
            // A leading-dash value is not swallowed as a value.
            assert!(parse(&argv).is_err(), "{bad:?}");
            let inline = format!("--watch-secs={bad}");
            assert!(
                parse(&["--publish-foreground-app", "f", &inline]).is_err(),
                "{bad:?} inline"
            );
        }
    }

    #[test]
    fn publish_conflicts_and_duplicates_are_usage_errors() {
        for argv in [
            vec!["--watch-secs", "30"],
            vec!["--publish-foreground-app"],
            vec!["--publish-foreground-app", "--watch-secs", "30"],
            vec!["--publish-foreground-app="],
            vec![
                "--publish-foreground-app",
                "a",
                "--publish-foreground-app",
                "b",
            ],
            vec![
                "--publish-foreground-app",
                "a",
                "--watch-secs",
                "30",
                "--watch-secs",
                "31",
            ],
            vec!["--publish-foreground-app", "a", "--list-windows"],
            vec!["--publish-foreground-app", "a", "--control", "activate:1"],
            vec!["--publish-foreground-app", "a", "--render", "out.png"],
            vec!["--publish-foreground-app", "a", "--yes"],
            vec!["--publish-foreground-app", "a", "--theme", "dark"],
            vec!["--publish-foreground-app", "a", "--view", "tiling"],
            vec![
                "--publish-foreground-app",
                "a",
                "--display",
                ":0",
                "--display",
                ":1",
            ],
            vec!["--publish-foreground-app", "a", "--bogus"],
            vec!["--publish-foreground-app", "a", "positional"],
        ] {
            assert!(parse(&argv).is_err(), "{argv:?}");
        }
    }

    #[test]
    fn wayland_modes_parse() {
        assert!(
            parse(&["--wayland-list-windows"])
                .unwrap()
                .wayland_list_windows
        );
        assert!(
            parse(&["--wayland-list-workspaces"])
                .unwrap()
                .wayland_list_workspaces
        );
        let a = parse(&["--wayland-control", "close:0", "--confirm", "--yes"]).unwrap();
        assert_eq!(a.wayland_control.as_deref(), Some("close:0"));
        assert!(a.confirm && a.yes);
        let a = parse(&["--wayland-activate-workspace=Code", "--yes"]).unwrap();
        assert_eq!(a.wayland_activate_workspace.as_deref(), Some("Code"));
        // Help wins over mode conflicts, not syntax errors.
        assert!(parse(&["--help", "--wayland-list-windows", "--list-windows"]).is_ok());
    }

    #[test]
    fn wayland_modes_stay_strict() {
        for argv in [
            vec!["--wayland-list-windows=x"],
            vec!["--wayland-list-workspaces=x"],
            vec!["--confirm=true", "--wayland-control", "close:0"],
            vec!["--wayland-list-windows", "--wayland-list-windows"],
            vec![
                "--wayland-control",
                "activate:0",
                "--wayland-control",
                "activate:1",
            ],
            vec!["--wayland-list-windows", "--list-windows"],
            vec!["--wayland-list-windows", "--wayland-list-workspaces"],
            vec!["--wayland-control", "activate:0", "--control", "activate:1"],
            vec!["--wayland-activate-workspace", "1", "--render", "out.png"],
            vec!["--confirm"],
            vec!["--confirm", "--control", "close:1"],
            vec!["--wayland-list-windows", "--yes"],
            vec!["--wayland-list-windows", "--display", ":0"],
            vec!["--wayland-list-workspaces", "--theme", "dark"],
            vec!["--wayland-control"],
            vec!["--wayland-activate-workspace"],
        ] {
            assert!(parse(&argv).is_err(), "{argv:?}");
        }
    }

    #[test]
    fn existing_modes_stay_strict() {
        // Previously-working invocations still parse.
        assert!(parse(&[]).is_ok());
        assert!(parse(&["--theme", "glass", "--view", "alttab"]).is_ok());
        assert!(parse(&["--view", "overview", "--render", "out.png"]).is_ok());
        assert!(parse(&["--list-windows", "--display", ":0"]).is_ok());
        assert!(parse(&["--control", "close:0x200", "--yes"]).is_ok());
        assert!(parse(&["--help"]).unwrap().help);
        // Help wins over mode conflicts, not syntax errors.
        assert!(parse(&["--help", "--list-windows", "--control", "activate:1"]).is_ok());
        for argv in [
            vec!["--list-windows=x"],
            vec!["--yes=true", "--control", "activate:1"],
            vec!["--help=x"],
            vec!["--list-windows", "--list-windows"],
            vec!["--theme", "dark", "--theme", "light"],
            vec!["--list-windows", "--control", "activate:1"],
            vec!["--yes"],
            vec!["--display", ":0"],
            vec!["--render"],
            vec!["--render", "--theme", "dark"],
            vec!["--bogus"],
        ] {
            assert!(parse(&argv).is_err(), "{argv:?}");
        }
    }

    #[test]
    fn proof172_view_and_display_exact_grammar() {
        for ok in ["tiling", "overview", "alttab", "snap", "dialog"] {
            assert!(parse(&["--view", ok]).is_ok(), "{ok}");
        }
        for bad in [
            "TILING", "Tiling", "Dialog", "DIALOG", "alt-tab", "AltTab", " tiling", "tiling ",
        ] {
            assert!(parse(&["--view", bad]).is_err(), "{bad:?}");
            assert!(View::from_str(bad).is_none(), "{bad:?}");
        }
        for bad in [
            " :0",
            ":0 ",
            ":0\u{200b}",
            ":0\u{202e}",
            "\u{00a0}:0",
            ":0\t",
        ] {
            assert!(
                parse(&["--list-windows", "--display", bad]).is_err(),
                "display {bad:?}"
            );
        }
        assert!(parse(&["--list-windows", "--display", ":0"]).is_ok());
        assert!(parse(&["--render", "out\n.png"]).is_err());
    }

    #[test]
    fn proof172_hit_ids_canonical_decimal_only() {
        let mut app = App::new(ThemeKind::Light, View::Tiling, false);
        let start = app.active_workspace();
        for bad in ["ws:03", "ws:+3", "ws: 3", "ws:3 ", "ws:0x3"] {
            app.activate(bad);
            assert_eq!(app.active_workspace(), start, "{bad}");
        }
        app.activate("ws:3");
        assert_ne!(app.active_workspace(), start);
        let focused = app.wm.focused;
        let other = app
            .wm
            .windows
            .iter()
            .map(|w| w.id)
            .find(|id| Some(*id) != focused)
            .expect("a non-focused window");
        for bad in [format!("win:0{other}"), format!("win:+{other}")] {
            app.activate(&bad);
            assert_eq!(app.wm.focused, focused, "{bad}");
        }
        let status = app.status.clone();
        app.activate("snap-layout:01");
        assert_eq!(app.status, status);
        app.activate("snap-layout:+1");
        assert_eq!(app.status, status);
    }
}

#[cfg(test)]
mod wm2_tests {
    use super::*;
    #[test]
    fn labels_cleaned_and_render_refuses_symlink() {
        assert!(!clean_label("a\u{1b}[2Jb\nc").contains('\u{1b}'));
        assert!(!clean_label("a\nb").contains('\n'));
        #[cfg(unix)]
        {
            let dir = std::env::temp_dir().join(format!("crabby-wm2r-{}", std::process::id()));
            let _ = std::fs::create_dir_all(&dir);
            let victim = dir.join("victim.png");
            std::fs::write(&victim, b"keep").unwrap();
            let link = dir.join("link.png");
            let _ = std::fs::remove_file(&link);
            std::os::unix::fs::symlink(&victim, &link).unwrap();
            assert!(write_render_png(&link, b"png").is_err());
            assert_eq!(std::fs::read(&victim).unwrap(), b"keep");
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}

#[cfg(test)]
mod wm3_tests {
    use super::*;
    #[test]
    fn wm3_unknown_arg_echoes_shape_only() {
        let err = parse_args_from(["--hunter2secret\u{1b}[31m".to_string()])
            .err()
            .expect("unknown arg refused");
        assert!(
            !err.contains("hunter2") && !err.contains('\u{1b}'),
            "{err:?}"
        );
        let err = parse_args_from(["--theme".into(), "hunter2secret".into()])
            .err()
            .expect("bad theme refused");
        assert!(!err.contains("hunter2"), "{err:?}");
    }
    #[test]
    fn wm3_env_invalid_is_usage_error_valid_render_works() {
        let args = parse_args_from(Vec::<String>::new()).unwrap();
        let get = |pairs: &[(&str, &str)]| {
            let owned: Vec<(String, String)> = pairs
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect();
            move |name: &str| {
                owned
                    .iter()
                    .find(|(k, _)| k == name)
                    .map(|(_, v)| Ok(v.clone()))
            }
        };
        assert!(resolve_env(&args, get(&[("CRABBY_WM_THEME", "bogus")])).is_err());
        assert!(resolve_env(&args, get(&[("CRABBY_WM_THEME", "")])).is_err());
        assert!(resolve_env(&args, get(&[("CRABBY_WM_VIEW", "bogus")])).is_err());
        assert!(resolve_env(&args, get(&[("CRABBY_WM_RENDER", "")])).is_err());
        assert!(resolve_env(&args, get(&[("CRABBY_WM_RENDER", "a\nb.png")])).is_err());
        let (_k, _v, _d, render) =
            resolve_env(&args, get(&[("CRABBY_WM_RENDER", "out.png")])).unwrap();
        assert_eq!(render.as_deref(), Some("out.png"));
        let (_k, _v, dialog, _r) =
            resolve_env(&args, get(&[("CRABBY_WM_VIEW", "dialog")])).unwrap();
        assert!(dialog);
    }
    #[test]
    fn wm3_alt_tab_window_keeps_selection_visible() {
        for index in 0..20 {
            let (start, end) = alt_tab_window(20, index, 7);
            assert!(
                start <= index && index < end,
                "{index} not in {start}..{end}"
            );
            assert_eq!(end - start, 7);
        }
        assert_eq!(alt_tab_window(3, 2, 7), (0, 3));
        assert_eq!(alt_tab_window(20, 19, 7), (13, 20));
    }
    #[test]
    fn wm3_confirm_expiry_identity_and_modified_enter() {
        let mut app = App::new(ThemeKind::Light, View::Tiling, false);
        let id = app.wm.focused.expect("focused demo window");
        // Modified Enter does not confirm.
        app.arm_close(id);
        app.key(PKey::Enter, true, false, false, false);
        assert!(app.wm.window(id).is_some() && app.confirm_close.is_some());
        app.key(PKey::Enter, false, true, false, false);
        assert!(app.wm.window(id).is_some());
        // Identity changed since arming: cancel, no close.
        app.wm.window_mut(id).unwrap().title = "Changed".into();
        app.key(PKey::Enter, false, false, false, false);
        assert!(app.wm.window(id).is_some() && app.confirm_close.is_none());
        // Expired: cancel, no close.
        app.arm_close(id);
        app.confirm_close.as_mut().unwrap().expires_at =
            std::time::Instant::now() - Duration::from_secs(1);
        app.activate("dialog:confirm");
        assert!(app.wm.window(id).is_some() && app.confirm_close.is_none());
        // Fresh arm + plain Enter closes.
        app.arm_close(id);
        app.key(PKey::Enter, false, false, false, false);
        assert!(app.wm.window(id).is_none());
    }
    #[cfg(unix)]
    #[test]
    fn wm3_render_fchmod_hardlink_ancestor_and_prior_preserved() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!(
            "crabby-wm3-render-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("out.png");
        std::fs::write(&path, b"old").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        write_render_png(&path, b"new-png").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"new-png");
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        // Empty render refuses and preserves the prior file.
        assert!(write_render_png(&path, b"").is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"new-png");
        // Hardlinked destination refuses; both names keep bytes.
        let other = dir.join("other.png");
        std::fs::hard_link(&path, &other).unwrap();
        assert!(write_render_png(&path, b"evil").is_err());
        assert_eq!(std::fs::read(&other).unwrap(), b"new-png");
        // Symlinked ancestor refuses.
        let link = dir.join("link");
        std::os::unix::fs::symlink(&dir, &link).unwrap();
        assert!(write_render_png(&link.join("x.png"), b"png").is_err());
        // No temp leftovers.
        assert!(std::fs::read_dir(&dir).unwrap().all(|e| !e
            .unwrap()
            .file_name()
            .to_string_lossy()
            .ends_with(".tmp")));
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod wm4_tests {
    use super::*;
    fn env_getter(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<Result<String, ()>> {
        let owned: Vec<(String, String)> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        move |name: &str| {
            owned
                .iter()
                .find(|(k, _)| k == name)
                .map(|(_, v)| Ok(v.clone()))
        }
    }
    #[test]
    fn wm4_render_app_is_demo_only_no_host_state() {
        let app = App::new_demo(ThemeKind::Light, View::Tiling, false);
        assert!(!app.probe_real);
        assert!(app.probe.display.is_none() && app.probe.wayland_display.is_none());
        assert!(app.probe.desktop.is_none() && app.probe.compositor.is_none());
        assert!(app.probe.drm_outputs.is_empty());
        assert!(app.source_label.contains("demo"), "{}", app.source_label);
        // Exactly the demo model, nothing synced from a host.
        let demo = demo_wm();
        assert_eq!(app.wm.windows.len(), demo.windows.len());
        assert_eq!(
            app.wm.windows.iter().map(|w| w.id).collect::<Vec<_>>(),
            demo.windows.iter().map(|w| w.id).collect::<Vec<_>>()
        );
    }
    #[test]
    fn wm4_env_validated_before_non_gui_modes_and_render_conflicts() {
        for argv in [
            vec!["--list-windows"],
            vec!["--control", "activate:1"],
            vec!["--wayland-list-windows"],
            vec!["--wayland-list-workspaces"],
            vec!["--publish-foreground-app", "fg.txt"],
        ] {
            let args = parse_args_from(argv.iter().map(|s| s.to_string())).unwrap();
            for (name, value) in [
                ("CRABBY_WM_THEME", "bogus"),
                ("CRABBY_WM_VIEW", "bogus"),
                ("CRABBY_WM_RENDER", ""),
                ("CRABBY_WM_EWMH_CONTROL", "bogus"),
                ("CRABBY_WM_WAYLAND_CONTROL", "focus,focus"),
                // Valid env render still conflicts with a
                // non-GUI mode, like --render does.
                ("CRABBY_WM_RENDER", "out.png"),
            ] {
                assert!(
                    resolve_env(&args, env_getter(&[(name, value)])).is_err(),
                    "{argv:?} with {name}={value:?} accepted"
                );
            }
            // Valid env values do not block the mode.
            assert!(resolve_env(
                &args,
                env_getter(&[
                    ("CRABBY_WM_THEME", "dark"),
                    ("CRABBY_WM_EWMH_CONTROL", "focus,close"),
                    ("CRABBY_WM_WAYLAND_CONTROL", "all"),
                ])
            )
            .is_ok());
        }
        // Env render remains valid for the GUI/render path.
        let args = parse_args_from(Vec::<String>::new()).unwrap();
        let (_k, _v, _d, render) =
            resolve_env(&args, env_getter(&[("CRABBY_WM_RENDER", "out.png")])).unwrap();
        assert_eq!(render.as_deref(), Some("out.png"));
    }
    #[test]
    fn wm4_modifier_guards_and_theme_blocked_by_confirm_modal() {
        let mut app = App::new_demo(ThemeKind::Light, View::Tiling, false);
        // Plain / Ctrl / Meta Tab never start Alt-Tab.
        app.key(PKey::Tab, false, false, false, false);
        assert!(app.alt_tab.is_none());
        app.key(PKey::Tab, false, true, true, false);
        assert!(app.alt_tab.is_none());
        app.key(PKey::Tab, false, true, false, true);
        assert!(app.alt_tab.is_none());
        // Alt+Tab does; Alt+Shift+Tab cycles.
        app.key(PKey::Tab, false, true, false, false);
        assert!(app.alt_tab.is_some());
        app.key(PKey::Escape, false, false, false, false);
        assert!(app.alt_tab.is_none());
        // Char actions need no Ctrl/Meta/Alt.
        for (alt, ctrl, meta) in [
            (true, false, false),
            (false, true, false),
            (false, false, true),
        ] {
            app.key(PKey::Char('q'), false, alt, ctrl, meta);
            assert!(app.confirm_close.is_none(), "modified q armed close");
        }
        let start_ws = app.active_workspace();
        app.key(PKey::Char('2'), false, false, false, true);
        assert_eq!(app.active_workspace(), start_ws);
        app.key(PKey::Char('2'), false, false, false, false);
        assert_ne!(app.active_workspace(), start_ws);
        assert!(
            app.status.to_lowercase().contains("model workspace"),
            "{}",
            app.status
        );
        // Theme click is blocked while confirm is armed.
        let id = app.wm.windows[0].id;
        app.arm_close(id);
        let status = app.status.clone();
        app.activate("theme:dark");
        assert_eq!(chrome::theme_name(app.kind), "Light");
        assert_eq!(app.status, status);
        assert!(app.confirm_close.is_some());
        app.activate("dialog:cancel");
        app.activate("theme:dark");
        assert_eq!(chrome::theme_name(app.kind), "Dark");
    }
    #[test]
    fn wm4_model_only_status_wording() {
        let mut app = App::new_demo(ThemeKind::Light, View::Tiling, false);
        let focused = app.wm.focused.unwrap();
        let other = app
            .wm
            .windows
            .iter()
            .map(|w| w.id)
            .find(|id| *id != focused)
            .unwrap();
        app.activate(&format!("win:{other}"));
        assert!(app.status.contains("model window"), "{}", app.status);
        app.activate("act:min");
        assert!(app.status.contains("model window"), "{}", app.status);
        // Close flow says model window at confirm and after.
        let id = app.wm.focused.expect("focus after minimize");
        app.arm_close(id);
        app.activate("dialog:confirm");
        assert!(app.status.contains("model window"), "{}", app.status);
        assert!(app.wm.window(id).is_none());
    }
    #[test]
    fn wm4_capped_list_and_broken_pipe_emit() {
        let items: Vec<u32> = (0..100).collect();
        let text = capped_list(&items);
        assert!(text.contains("+84 more"), "{text}");
        assert!(text.len() < 120, "{text}");
        assert_eq!(capped_list(&[1u32, 2, 3]), "[1, 2, 3]");
        assert_eq!(capped_list::<u32>(&[]), "[]");
        struct BrokenPipe;
        impl std::io::Write for BrokenPipe {
            fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
                Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "closed",
                ))
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "closed",
                ))
            }
        }
        // Must not panic: list/help output to a closed pipe
        // is a clean exit.
        emit_line(&mut BrokenPipe, "row");
    }
    #[cfg(unix)]
    #[test]
    fn wm4_render_readonly_dest_replaced_and_prior_not_chmodded() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!(
            "crabby-wm4-render-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("out.png");
        std::fs::write(&path, b"old").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        // A failed render must not chmod (or otherwise
        // mutate) the prior destination.
        assert!(write_render_png(&path, b"").is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"old");
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o644
        );
        // Read-only destination in a writable directory
        // succeeds via rename, landing at 0600.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o444)).unwrap();
        write_render_png(&path, b"new-png").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"new-png");
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod wm5_tests {
    use super::*;
    #[test]
    fn wm5_map_rect_tiny_canvas_and_env_override_validated() {
        // Tiny/degenerate canvases must not panic in clamp.
        for (w, h) in [(0.0, 0.0), (4.0, 4.0), (7.0, 100.0), (100.0, 7.0)] {
            let r = map_rect(
                Geo::new(0, 0, 800, 600),
                Geo::new(0, 0, 1920, 1080),
                Rect::new(0.0, 0.0, w, h),
            );
            assert!(r.width() >= 8.0 && r.height() >= 8.0);
        }
        let _ = app_color(&"z".repeat(4096));
        // Invalid env still errors when a CLI flag overrides it.
        let args = parse_args_from(
            ["--theme", "dark", "--view", "overview", "--render", "x.png"]
                .iter()
                .map(|s| s.to_string()),
        )
        .unwrap();
        let get = |pairs: &[(&str, &str)]| {
            let owned: Vec<(String, String)> = pairs
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect();
            move |name: &str| {
                owned
                    .iter()
                    .find(|(k, _)| k == name)
                    .map(|(_, v)| Ok(v.clone()))
            }
        };
        assert!(resolve_env(&args, get(&[("CRABBY_WM_THEME", "bogus")])).is_err());
        assert!(resolve_env(&args, get(&[("CRABBY_WM_VIEW", "bogus")])).is_err());
        assert!(resolve_env(&args, get(&[("CRABBY_WM_RENDER", "")])).is_err());
        assert!(resolve_env(&args, get(&[("CRABBY_WM_THEME", "light")])).is_ok());
    }
}

#[cfg(test)]
mod wm_depth_d_tests {
    use super::*;

    #[test]
    fn wm_depth_d_overview_card_and_alt_tab_stale_and_arrow_chords() {
        let mut app = App::new_demo(ThemeKind::Light, View::Overview, false);
        let start = app.active_workspace();
        let other = app
            .wm
            .workspaces
            .iter()
            .map(|w| w.id)
            .find(|id| *id != start)
            .unwrap();
        // Overview card hit id (distinct from the sidebar
        // row's `ws:` registration) switches workspace.
        app.activate(&format!("ws-card:{other}"));
        assert_eq!(app.active_workspace(), other);
        // A sidebar/control action cancels a live switcher
        // instead of leaving it for a later Enter to commit.
        app.begin_alt_tab();
        assert!(app.alt_tab.is_some());
        app.activate(&format!("ws:{start}"));
        assert!(app.alt_tab.is_none(), "stale switcher survived ws switch");
        let focused = app.wm.focused;
        app.key(PKey::Enter, false, false, false, false);
        assert_eq!(app.wm.focused, focused);
        // Modified arrows are host chords, not focus moves.
        app.key(PKey::Right, false, false, true, false);
        assert_eq!(app.wm.focused, focused);
        app.key(PKey::Right, false, true, false, false);
        assert_eq!(app.wm.focused, focused);
    }

    #[test]
    fn wm_depth_d_sidebar_rows_capped_and_unknown_env() {
        assert_eq!(capped_sidebar_rows(12, 48.0 * 3.0), 3);
        assert_eq!(capped_sidebar_rows(12, 0.0), 1);
        assert_eq!(capped_sidebar_rows(2, 48.0 * 10.0), 2);
        assert_eq!(capped_sidebar_rows(0, 100.0), 0);
        assert!(!is_unknown_wm_env(std::ffi::OsStr::new("CRABBY_WM_THEME")));
        assert!(is_unknown_wm_env(std::ffi::OsStr::new("CRABBY_WM_RENDR")));
        assert!(!is_unknown_wm_env(std::ffi::OsStr::new("HOME")));
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            let bad = std::ffi::OsString::from_vec(b"CRABBY_WM_\xff".to_vec());
            assert!(is_unknown_wm_env(&bad));
        }
    }
}
