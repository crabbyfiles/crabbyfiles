//! Crabby Device Manager — standalone app on the Crabby UI engine
//! (own platform/render/text/theme crates, no frameworks, no new
//! dependencies). Category sidebar, searchable device list, properties
//! pane, and confirmation-gated Enable / Disable / Uninstall actions
//! backed by the semantic agent API in the library crate.
//!
//!   crabby-devmgr [--theme light|dark|glass]
//!   crabby-devmgr --render out.png   (headless screenshot)
//!   crabby-devmgr --once [--json] [--search q] [--category name]
//! Env equivalents: CRABBY_DEVMGR_THEME, CRABBY_DEVMGR_RENDER.
//!
//! CRABBY_DEVMGR_RENDER_SIZE=2560x1440|1366x768 sizes the render
//! frame; CRABBY_DEVMGR_RENDER_STATE=empty|error|loading forces
//! that state in-frame (visual QA only, render mode only);
//! CRABBY_DEVMGR_ACCENT=coral|teal|navy|amber picks the accent
//! token (command-pill dot cycles it live; GUI/render only).
//!
//! Mode matrix (conflicts are usage errors, exit 2; see
//! `validate_modes`): exactly one of GUI / --render / --once-family
//! (--once, --json, --export) / --help. --json and --export conflict
//! with each other. --theme/--locale apply only to GUI/--render.
//! --search/--category/--problems apply to GUI/--render/--once-family.
//! CRABBY_DEVMGR_RENDER selects render mode (empty/non-UTF-8 is an
//! error, never a GUI fall-through); CRABBY_DEVMGR_THEME is validated
//! where a theme applies and no --theme overrides it.

use std::cell::RefCell;
use std::collections::HashMap;
use std::time::{Duration, Instant};

use crabby_devmgr::*;
use crabby_suite_ui::chrome as suite;
use crabby_suite_ui::{
    border_alpha, content, control_token, dialog, elevation, hover_fill, icon_token, ink_alpha,
    panel_size, radius_token, row_pitch, row_pitch_token, scrim_alpha, shadow_alpha, sidebar_token,
    space_token, stroke, type_token, wash_alpha, HoverFades,
};
use crabby_text::{AlphaBitmap, Font};
use foundation::{Color, Point, Rect};
use platform::{create_window, Event, Key, Modifiers, MouseButton, WindowConfig};
use render::{Framebuffer, Painter};
use ui::{Theme, ThemeKind};

// ---------- design tokens (unified Crabby: navy / coral / teal) ----------
// Thin field mapping over the shared suite-ui palette
// (`app_palette` + chrome `Pal`); no per-app colour copy.
// Naming standard: color.surface.* / color.ink.* /
// color.accent.* / space.* / radius.* / density.* — space, radius
// and density come from the shared owner
// (`crabby_suite_ui::density_metrics`), never a local fork.
/// `motion.*` adoption: sidebar/command hover fades via
/// the shared suite-ui `HoverFades` / `hover_fill` helper
/// (`motion.hover-in` 120ms / `motion.hover-out` 180ms;
/// reduced motion snaps; slot category 0 = sidebar
/// elements, 1 = command-bar elements — theme buttons
/// 0..2, other buttons 16+), and
/// the event-loop wait is capped at
/// `motion.frame-interval` while a fade is animating.
/// The event-loop sleep cap below remains a wakeup
/// bound — how long the loop may sleep before
/// rechecking tick/expiry state with no following
/// event — not a transition duration, so it stays a
/// named local constant rather than borrowing a motion
/// token with the wrong meaning.
const TICK_WAKEUP_CAP: Duration = Duration::from_millis(200);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum AccentChoice {
    Coral,
    Teal,
    Navy,
    Amber,
}
impl AccentChoice {
    fn parse(v: &str) -> Option<Self> {
        match v {
            "coral" => Some(Self::Coral),
            "teal" => Some(Self::Teal),
            "navy" => Some(Self::Navy),
            "amber" => Some(Self::Amber),
            _ => None,
        }
    }
    fn next(self) -> Self {
        match self {
            Self::Coral => Self::Teal,
            Self::Teal => Self::Navy,
            Self::Navy => Self::Amber,
            Self::Amber => Self::Coral,
        }
    }
    /// Shared `appearance.accent` family this choice maps to;
    /// Amber is this app's extra cycle stop with no shared
    /// accent family, so it resolves through the shared
    /// semantic warn token (`Pal::warn`) instead.
    fn shared(self) -> Option<crabby_suite_ui::AccentChoice> {
        match self {
            Self::Coral => Some(crabby_suite_ui::AccentChoice::Coral),
            Self::Teal => Some(crabby_suite_ui::AccentChoice::Teal),
            Self::Navy => Some(crabby_suite_ui::AccentChoice::Navy),
            Self::Amber => None,
        }
    }
    fn from_shared(shared: crabby_suite_ui::AccentChoice) -> Self {
        match shared {
            crabby_suite_ui::AccentChoice::Coral => Self::Coral,
            crabby_suite_ui::AccentChoice::Teal => Self::Teal,
            crabby_suite_ui::AccentChoice::Navy => Self::Navy,
        }
    }
}

/// color.* tokens for one theme+accent. Field names carry the
/// token path: `surface_panel` = color.surface.panel, etc.
#[derive(Clone, Copy)]
struct DevmgrTokens {
    surface_bg_top: Color,    // color.surface.bg-top
    surface_bg_bottom: Color, // color.surface.bg-bottom
    surface_chrome: Color,    // color.surface.chrome (command pill)
    surface_panel: Color,     // color.surface.panel
    surface_panel2: Color,    // color.surface.panel-2 (cards/chips)
    ink_primary: Color,       // color.ink.primary
    ink_muted: Color,         // color.ink.muted
    ink_faint: Color,         // color.ink.faint
    border: Color,            // color.border
    accent: Color,            // color.accent.fill
    accent_ink: Color,        // color.accent.ink
    accent_soft: Color,       // color.accent.soft
    on_accent: Color,         // color.accent.on-accent (ink on accent fill; on-warn when Amber)
    teal: Color,              // color.teal
    navy: Color,              // color.navy
    warn: Color,              // color.status.warn
    danger: Color,            // color.status.danger
    good: Color,              // color.status.good
    track: Color,             // color.track
}
fn tokens_for(kind: ThemeKind, accent: AccentChoice) -> DevmgrTokens {
    // Shared suite-ui palette is the single owner: surfaces/ink/
    // teal from `app_palette`, semantic/faint/track tokens from
    // the chrome `Pal` it derives from. No per-app hex copy.
    let app = crabby_suite_ui::app_palette(kind);
    let pal = suite::palette(kind);
    // Coral/teal/navy resolve through the shared
    // app_palette_with_accent; Amber (no shared accent
    // family) resolves through the shared semantic warn
    // token for fill, ink, soft wash and on-fill ink alike
    // — no local amber hex, and no teal wash under warn
    // ink. The wash keeps the teal-soft alpha so its
    // weight is unchanged. Dark/Glass warn is a pale
    // amber: white ink on it fails AA, so its on-fill ink
    // is contrast-picked (on_fill), as app_palette_with_accent
    // does for the shared families' on_accent.
    let (a_fill, a_ink, a_soft, a_on) = match accent.shared() {
        Some(shared) => {
            let accented = crabby_suite_ui::app_palette_with_accent(kind, shared);
            (
                accented.accent,
                accented.accent_ink,
                app.teal_soft,
                accented.on_accent,
            )
        }
        None => (
            pal.warn,
            pal.warn,
            pal.warn.with_alpha(app.teal_soft.a),
            on_fill(pal.warn),
        ),
    };
    DevmgrTokens {
        surface_bg_top: app.bg_top,
        surface_bg_bottom: app.bg_bottom,
        surface_chrome: app.chrome,
        surface_panel: app.card,
        surface_panel2: app.content,
        ink_primary: app.ink,
        ink_muted: app.muted,
        ink_faint: pal.faint,
        border: app.line,
        accent: a_fill,
        accent_ink: a_ink,
        accent_soft: a_soft,
        on_accent: a_on,
        teal: app.teal,
        navy: app.chrome_bottom,
        warn: pal.warn,
        danger: pal.danger,
        good: pal.good,
        track: pal.chip,
    }
}

/// Ink on a filled token: white/black whichever contrasts
/// more (the rule `app_palette_with_accent` uses for
/// `on_accent`). Pale Dark/Glass semantic fills (warn,
/// danger, good) take black; deep fills keep white.
fn on_fill(fill: Color) -> Color {
    if Color::WHITE.contrast_ratio(fill) >= Color::BLACK.contrast_ratio(fill) {
        Color::WHITE
    } else {
        Color::BLACK
    }
}

/// density.row.device: device card row, shared density metrics.
fn row_h() -> f32 {
    row_pitch_token(row_pitch::DEVICE)
}
/// density.row.category: sidebar row, shared density metrics.
fn cat_row_h() -> f32 {
    row_pitch_token(row_pitch::CATEGORY)
}
fn parse_render_size(v: &str) -> Option<(u32, u32)> {
    let (a, b) = v.split_once('x')?;
    let (w, h): (u32, u32) = (a.parse().ok()?, b.parse().ok()?);
    ((900..=3840).contains(&w) && (600..=2160).contains(&h)).then_some((w, h))
}
/// Render-QA forced state (CRABBY_DEVMGR_RENDER_STATE).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum DevmgrUiState {
    Ready,
    Loading,
    Empty,
    Error,
}

// ---------- safety helpers (pure, unit-tested) ----------

/// Confirmation dialog lifetime; after this the pending action is
/// cancelled without calling the executor.
const CONFIRM_TTL: Duration = Duration::from_secs(120);
/// Confirm clicks/Enter inside this window after the dialog opens
/// are ignored (a click/keystroke already in flight must not confirm
/// a dialog the user has not seen yet).
const CONFIRM_DEBOUNCE: Duration = Duration::from_millis(400);
/// Undo-arm lifetime; an expired arm re-arms on the next Ctrl+Z
/// instead of executing.
const UNDO_ARM_TTL: Duration = Duration::from_secs(30);
/// GUI search caps (mirrors the library matcher bound).
const SEARCH_MAX_BYTES: usize = 2048;
const SEARCH_MAX_CHARS: usize = 512;
const SEARCH_MAX_TOKENS: usize = 16;
/// Smallest window in which the confirmation dialog (plus
/// margin) is fully visible; confirming below this is refused.
const DIALOG_MIN_W: f32 = dialog::STANDARD_SM.width + 40.0;
const DIALOG_MIN_H: f32 = dialog::STANDARD_SM.height + 20.0;

/// Strip terminal/GUI injection characters (controls incl. ESC and
/// newline, bidi overrides, zero-width/invisible format chars) and
/// cap length in chars. Used for every untrusted string that reaches
/// stdout, stderr, the status line or the confirmation dialog.
fn sanitize_terminal(text: &str, max_chars: usize) -> String {
    // Bounded scan, like the library sanitizer: a field of
    // millions of format chars is not walked whole for a cap.
    text.chars()
        .take(max_chars.saturating_mul(8).saturating_add(1024))
        .filter(|c| {
            !c.is_control()
                && !matches!(
                    c,
                    '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{115f}'..='\u{1160}'
                        | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}'
                        | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
                        | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
                        | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
                        | '\u{fff9}'..='\u{fffc}' | '\u{1bca0}'..='\u{1bca3}'
                        | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e007f}'
                        | '\u{e0100}'..='\u{e01ef}' | '\u{fdd0}'..='\u{fdef}'
                        | '\u{fff0}'..='\u{fff8}'
                )
        })
        .take(max_chars)
        .collect()
}

/// Whether `query` is inside the GUI search caps.
fn search_within_caps(query: &str) -> bool {
    query.len() <= SEARCH_MAX_BYTES
        && query.chars().count() <= SEARCH_MAX_CHARS
        && query.split_whitespace().count() <= SEARCH_MAX_TOKENS
}

/// Candidate query after appending typed text (control/invisible
/// chars dropped), or `Err(())` when the result would exceed the
/// caps -- the caller refuses the input and says so, rather than
/// silently truncating the search.
fn search_candidate(query: &str, add: &str) -> Result<String, ()> {
    // Refuse over-cap input whole: sanitizing with a truncating
    // cap first silently accepted the first 512 chars of a paste.
    if add.chars().take(SEARCH_MAX_CHARS + 1).count() > SEARCH_MAX_CHARS {
        return Err(());
    }
    // Control/format chars become spaces, never join tokens.
    let add: String = add
        .chars()
        .map(|c| {
            if c.is_control()
                || matches!(
                    c,
                    '\u{00ad}' | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}'
                        | '\u{2060}'..='\u{206f}' | '\u{feff}'
                )
            {
                ' '
            } else {
                c
            }
        })
        .collect();
    let add = sanitize_terminal(&add, SEARCH_MAX_CHARS);
    if add.is_empty() {
        return Ok(query.to_string());
    }
    let cand = format!("{query}{add}");
    if search_within_caps(&cand) {
        Ok(cand)
    } else {
        Err(())
    }
}

/// (total, working, no_driver, disabled, unknown); the four status
/// counts always sum to the total.
fn status_counts(devices: &[Device]) -> (usize, usize, usize, usize, usize) {
    let mut c = (devices.len(), 0, 0, 0, 0);
    for d in devices {
        match d.status {
            Status::Working => c.1 += 1,
            Status::NoDriver => c.2 += 1,
            Status::Disabled => c.3 += 1,
            Status::Unknown => c.4 += 1,
        }
    }
    c
}

fn count_label(
    visible: usize,
    total: usize,
    category: Option<Category>,
    problems_only: bool,
) -> String {
    let mut label = format!("{visible} of {total} devices");
    if let Some(c) = category {
        label.push_str(&format!(" in {}", c.label()));
    }
    if problems_only {
        label.push_str(" \u{b7} problems only");
    }
    label
}

/// Effective UID from `/proc/self/status` text: the `Uid:` line is
/// real, effective, saved, fs -- the effective field decides what
/// the process may actually do (a setuid/dropped-privilege process
/// must not be labelled by its real UID).
fn parse_effective_uid(status: &str) -> Option<u32> {
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            return rest.split_whitespace().nth(1)?.parse().ok();
        }
    }
    None
}

/// Identity snapshot a confirmation was issued for. Any change to
/// these fields before confirming cancels the action: the user
/// confirmed a specific device in a specific state, not whatever
/// later occupies the id.
#[derive(Clone, PartialEq, Eq)]
struct DeviceSnapshot {
    id: String,
    name: String,
    location: String,
    bus: String,
    status: Status,
    driver: Option<String>,
    category: crabby_devmgr::Category,
    manufacturer: Option<String>,
    sysfs_path: Option<String>,
    /// Full property set: identity-bearing rows (hardware ids,
    /// class GUID, alternate serial keys) are bound too, not
    /// only a property literally named `Serial`.
    properties: Vec<(String, String)>,
}

impl DeviceSnapshot {
    /// The snapshot as a Device, for the library's redacted
    /// display_* accessors (name/id/driver) and bundle's
    /// redact-before-cap field helper (location/manufacturer).
    fn as_device(&self) -> Device {
        Device {
            id: self.id.clone(),
            name: self.name.clone(),
            category: self.category,
            status: self.status,
            manufacturer: self.manufacturer.clone(),
            driver: self.driver.clone(),
            bus: self.bus.clone(),
            location: self.location.clone(),
            sysfs_path: self.sysfs_path.clone(),
            properties: self.properties.clone(),
        }
    }
    fn display_name(&self) -> String {
        sanitize_terminal(&self.as_device().display_name(), 96)
    }
    fn display_id(&self) -> String {
        sanitize_terminal(&self.as_device().display_id(), 256)
    }
    fn display_location(&self) -> String {
        sanitize_terminal(
            &crabby_devmgr::bundle::redacted_display_field(&self.as_device(), &self.location),
            256,
        )
    }
    fn of(d: &Device) -> Self {
        Self {
            id: d.id.clone(),
            name: d.name.clone(),
            location: d.location.clone(),
            bus: d.bus.clone(),
            status: d.status,
            driver: d.driver.clone(),
            category: d.category,
            manufacturer: d.manufacturer.clone(),
            sysfs_path: d.sysfs_path.clone(),
            properties: d.properties.clone(),
        }
    }
    fn matches(&self, d: &Device) -> bool {
        *self == Self::of(d)
    }
}

/// Manual Debug: a derived impl printed the raw id (win serial),
/// name, location and every property value into logs/panics.
impl std::fmt::Debug for DeviceSnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let dev = self.as_device();
        f.debug_struct("DeviceSnapshot")
            .field("id", &dev.display_id())
            .field("name", &dev.display_name())
            .field(
                "location",
                &crabby_devmgr::bundle::redacted_display_field(&dev, &self.location),
            )
            .field(
                "bus",
                &crabby_devmgr::bundle::redacted_display_field(&dev, &self.bus),
            )
            .field("status", &self.status)
            .field(
                "driver",
                &self.driver.as_ref().map(|_| dev.display_driver()),
            )
            .field("category", &self.category)
            .field(
                "manufacturer",
                &self
                    .manufacturer
                    .as_ref()
                    .map(|m| crabby_devmgr::bundle::redacted_display_field(&dev, m)),
            )
            .field(
                "sysfs_path",
                &self.sysfs_path.as_ref().map(|_| "[redacted]"),
            )
            .field(
                "properties",
                &format_args!("[{} rows redacted]", self.properties.len()),
            )
            .finish()
    }
}

#[derive(Clone)]
struct ConfirmState {
    action: Action,
    snapshot: DeviceSnapshot,
    global: bool,
    opened_at: Instant,
    deadline: Instant,
}

/// Manual Debug for the same reason as DeviceSnapshot: the
/// snapshot inside must never print raw identity.
impl std::fmt::Debug for ConfirmState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConfirmState")
            .field("action", &self.action)
            .field("snapshot", &self.snapshot)
            .field("global", &self.global)
            .field("opened_at", &self.opened_at)
            .field("deadline", &self.deadline)
            .finish()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ConfirmDecision {
    Execute,
    /// Too soon after opening; keep the dialog, do nothing.
    IgnoreDebounce,
    /// Window too small to show the dialog; keep it, do nothing.
    RefuseTooSmall,
    /// Deadline passed; cancel without executing.
    CancelExpired,
    /// Device changed/gone since the dialog opened; cancel.
    CancelMismatch,
    /// Preflight now refuses (permission/platform/can_perform); cancel.
    CancelBlocked,
}

fn confirm_decision(
    state: &ConfirmState,
    now: Instant,
    w: f32,
    h: f32,
    current: Option<&Device>,
    blocked: bool,
) -> ConfirmDecision {
    if now >= state.deadline {
        return ConfirmDecision::CancelExpired;
    }
    if now < state.opened_at + CONFIRM_DEBOUNCE {
        return ConfirmDecision::IgnoreDebounce;
    }
    if w < DIALOG_MIN_W || h < DIALOG_MIN_H {
        return ConfirmDecision::RefuseTooSmall;
    }
    if !state.global {
        match current {
            Some(d) if state.snapshot.matches(d) => {}
            _ => return ConfirmDecision::CancelMismatch,
        }
    }
    if blocked {
        return ConfirmDecision::CancelBlocked;
    }
    ConfirmDecision::Execute
}

/// What an armed undo would act on, mirrored from the actions this
/// window performed (the library exposes no undo-target accessor).
#[derive(Clone, Debug, PartialEq, Eq)]
struct UndoTarget {
    id: Option<String>,
    name: String,
    inverse: Option<Action>,
}

#[derive(Clone, Debug)]
struct UndoArm {
    target: UndoTarget,
    deadline: Instant,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum UndoDecision {
    /// No live arm: arm now and warn, do not execute.
    Arm,
    /// Arm expired or aimed at a different target: re-arm and warn
    /// again, do not execute.
    Rearm,
    Execute,
}

fn undo_decision(
    arm: Option<&UndoArm>,
    target: &UndoTarget,
    now: Instant,
    needs_confirmation: bool,
) -> UndoDecision {
    if !needs_confirmation {
        return UndoDecision::Execute;
    }
    match arm {
        Some(a) if now < a.deadline && a.target == *target => UndoDecision::Execute,
        Some(_) => UndoDecision::Rearm,
        None => UndoDecision::Arm,
    }
}

/// Whether undo must arm-and-confirm first. The library flag
/// covers inverses that `needs_confirmation` (Disable/Enable),
/// but undoing an Uninstall performs a Rescan, whose
/// confirmation is contextual (it reverses a recorded Admin
/// uninstall) and the library flag misses it -- Ctrl+Z executed
/// it sight-unseen. A Rescan inverse, or a recorded uninstall
/// with an unknown mirror target, always confirms.
fn undo_confirmation_required(
    inverse: Option<Action>,
    library_flag: bool,
    rescan_reverses_uninstall: bool,
) -> bool {
    library_flag
        || inverse == Some(Action::Rescan)
        || (inverse.is_none() && rescan_reverses_uninstall)
}

/// Admin preflight for undo: reversing a recorded uninstall
/// (inverse Rescan) needs Admin, checked before arming so an
/// operator is refused outright, not armed then denied.
fn undo_admin_block(inverse: Option<Action>, permission: Permission) -> Option<String> {
    (inverse == Some(Action::Rescan) && permission < Permission::Admin).then(|| {
        "Undo would rescan to reverse a recorded uninstall and needs administrator permission."
            .to_string()
    })
}

/// Duplicate-id preflight: selection/execution address devices
/// by id, so with two records sharing an id an action could hit
/// the record the user did not pick. Refuse before any dialog.
fn duplicate_id_block(devices: &[Device], id: &str) -> Option<String> {
    (devices.iter().filter(|d| d.id == id).count() > 1).then(|| {
        "Multiple devices share this device ID; refusing to act on an ambiguous record.".to_string()
    })
}

/// Primary-only chord: exactly one of Ctrl/Meta and no Shift/
/// Alt, so Ctrl+Shift+Z (redo), Ctrl+Alt+P etc. never trigger
/// the plain Ctrl+Z / Ctrl+P actions.
fn primary_only(m: Modifiers) -> bool {
    (m.ctrl ^ m.meta) && !m.shift && !m.alt
}

/// Scroll clamped to the last full page (0 when everything fits).
fn clamped_scroll(scroll: usize, len: usize, page: usize) -> usize {
    scroll.min(len.saturating_sub(page.max(1)))
}

/// Row index for a click `offset` px into a row stack with the
/// given pitch, or None in the inter-row gap (rows are drawn
/// `drawn_h` tall, shorter than the pitch): gap clicks must not
/// select the row above/below.
fn row_at(offset: f32, pitch: f32, drawn_h: f32) -> Option<usize> {
    if offset < 0.0 || pitch <= 0.0 {
        return None;
    }
    let idx = (offset / pitch).floor();
    (offset - idx * pitch < drawn_h).then_some(idx as usize)
}

/// Mirror sync for a direct Rescan: the library consumes the
/// newest recorded-uninstall undo record when a rescan reverses
/// it, so the mirrored target stack must drop that entry too --
/// otherwise Ctrl+Z arms against the stale uninstall target and
/// executes whatever older record is actually on top.
fn mirror_after_direct_rescan(targets: &mut Vec<UndoTarget>) {
    if let Some(pos) = targets
        .iter()
        .rposition(|t| t.inverse == Some(Action::Rescan))
    {
        targets.remove(pos);
    }
}

/// Whether an undo result consumed/dropped the library record
/// (mirror pops) or refused and kept it (mirror stays). Only
/// the library's two record-dropping NotApplicable messages
/// count as consumed; a can-perform/executor refusal keeps the
/// record for a later retry.
fn undo_mirror_consumed(result: &Result<ActionOutcome, ActionError>) -> bool {
    match result {
        Ok(_) => true,
        Err(ActionError::NotApplicable(m)) => {
            m == "nothing to undo" || m.starts_with("undo target ")
        }
        Err(_) => false,
    }
}

/// Selection after a filter/refresh/action change: keep it when
/// still visible, else first visible, else none; scroll clamped so
/// a full page is shown when possible.
fn reconciled_selection(
    selected: Option<&str>,
    visible_ids: &[String],
    scroll: usize,
    page: usize,
) -> (Option<String>, usize) {
    let sel = match selected {
        Some(id) if visible_ids.iter().any(|v| v == id) => Some(id.to_string()),
        _ => visible_ids.first().cloned(),
    };
    (sel, clamped_scroll(scroll, visible_ids.len(), page))
}

/// Why `action` cannot run on `dev` right now, checked *before* any
/// confirmation dialog: platform/update unavailability, then
/// permission, then per-device applicability. `platform_block` is
/// the cfg-derived reason (macOS/other: actions unimplemented;
/// UpdateDriver: no driver store on any platform).
fn action_block_reason_with(
    dev: &Device,
    action: Action,
    permission: Permission,
    platform_block: Option<String>,
) -> Option<String> {
    if let Some(reason) = platform_block {
        return Some(reason);
    }
    let needed = action.required_permission();
    if permission < needed {
        return Some(format!(
            "{} needs {} permission; you are {}.",
            action.label(),
            needed.label(),
            permission.label()
        ));
    }
    if action != Action::Rescan {
        if let Err(reason) = can_perform(dev, action) {
            return Some(sanitize_terminal(&reason, 256));
        }
    }
    None
}

fn platform_block_reason(dev: &Device, action: Action) -> Option<String> {
    if action == Action::UpdateDriver {
        // Honest per-device wording from the diagnosis (not
        // applicable vs no driver store); never confirmable.
        return Some(sanitize_terminal(&diagnose(dev).driver_update.summary, 256));
    }
    #[cfg(target_os = "macos")]
    {
        Some("Device actions are not implemented on macOS (read-only enumeration).".into())
    }
    #[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
    {
        Some(platform_note().into())
    }
    #[cfg(any(target_os = "linux", windows))]
    {
        None
    }
}

fn action_block_reason(dev: &Device, action: Action, permission: Permission) -> Option<String> {
    action_block_reason_with(dev, action, permission, platform_block_reason(dev, action))
}

/// Export completion status: says *all* devices (the export ignores
/// the current filter) and the destination, sanitized; a failed
/// parent-directory fsync is reported, not hidden.
fn export_status(count: usize, dest: &str, dir_sync_error: Option<&str>) -> String {
    let dest = sanitize_terminal(dest, 256);
    // The CSV itself caps rows (with an in-file truncation
    // marker); the status must not claim "all" past the cap.
    let exported = if count > EXPORT_MAX_ROWS {
        format!("{EXPORT_MAX_ROWS} of {count} devices (export row cap)")
    } else {
        format!("all {count} devices")
    };
    match dir_sync_error {
        None => format!("Exported {exported} to {dest}"),
        Some(e) => format!(
            "Exported {exported} to {dest}, but syncing its directory failed: {}",
            sanitize_terminal(e, 160)
        ),
    }
}

/// One `--once` table row; name/driver are untrusted enumeration
/// text and must not inject terminal escapes or extra lines.
fn once_line(dev: &Device) -> String {
    format!(
        "  {:<52} {:<14} driver: {}",
        sanitize_terminal(&dev.display_name(), 52),
        dev.status.short_label(),
        sanitize_terminal(&dev.display_driver(), 64)
    )
}

fn render_success_line(path: &str, w: u32, h: u32) -> String {
    format!("rendered {} ({w}x{h})", sanitize_terminal(path, 256))
}

// ---------- CLI/env mode validation ----------

#[derive(Clone, Debug, PartialEq, Eq)]
enum Mode {
    Help,
    Once,
    Render(String),
    Gui,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ResolvedModes {
    mode: Mode,
    /// Theme from --theme / CRABBY_DEVMGR_THEME, if either supplied
    /// one (prefs/default are the caller's fallback).
    theme: Option<ThemeChoice>,
}

/// Validate CLI + env mode selection. `env_render`/`env_theme` are
/// `None` when unset and `Some(Err(()))` when set but non-UTF-8.
/// Error strings name flags/variables only -- a supplied value is
/// never echoed. Matrix: see the crate docs at the top of this file.
fn validate_modes(
    args: &Args,
    env_render: Option<Result<String, ()>>,
    env_theme: Option<Result<String, ()>>,
) -> Result<ResolvedModes, String> {
    // A set-but-empty/non-UTF-8 render variable is a broken mode
    // selection, never a silent GUI fall-through -- even when a CLI
    // mode would also conflict with it.
    let env_render_path = match &env_render {
        None => None,
        Some(Ok(p)) if !p.is_empty() => Some(p.clone()),
        Some(_) => return Err("CRABBY_DEVMGR_RENDER is set but empty or not valid UTF-8".into()),
    };
    if let Some(p) = &args.render {
        if p.is_empty() {
            return Err("--render needs a non-empty path".into());
        }
    }
    let render = args.render.clone().or(env_render_path);
    let once_family = args.once || args.json || args.export.is_some();

    if args.help {
        if render.is_some()
            || once_family
            || args.theme.is_some()
            || args.locale.is_some()
            || !args.search.is_empty()
            || args.category.is_some()
            || args.problems_only
        {
            return Err("--help cannot be combined with other options".into());
        }
        return Ok(ResolvedModes {
            mode: Mode::Help,
            theme: None,
        });
    }
    if render.is_some() && once_family {
        return Err("--render cannot be combined with --once, --json or --export".into());
    }
    if args.json && args.export.is_some() {
        return Err("--export cannot be combined with --json".into());
    }
    if once_family && (args.theme.is_some() || args.locale.is_some()) {
        return Err("--theme and --locale do not apply to --once, --json or --export".into());
    }
    if once_family {
        // Env theme is ambient configuration for a mode that has no
        // theme; it is neither applied nor validated here.
        return Ok(ResolvedModes {
            mode: Mode::Once,
            theme: None,
        });
    }
    // GUI or render: a theme applies. --theme wins; a supplied env
    // theme that would be used must be valid, not silently ignored.
    let theme =
        match (args.theme, &env_theme) {
            (Some(t), _) => Some(t),
            (None, None) => None,
            (None, Some(Ok(v))) => Some(parse_theme(v).ok_or(
                "CRABBY_DEVMGR_THEME is not a valid theme (expected light, dark or glass)",
            )?),
            (None, Some(Err(()))) => return Err("CRABBY_DEVMGR_THEME is not valid UTF-8".into()),
        };
    Ok(ResolvedModes {
        mode: match render {
            Some(path) => Mode::Render(path),
            None => Mode::Gui,
        },
        theme,
    })
}

// ---------- text (same glyph-cache approach as the explorer/shell) ----------
struct Text {
    font: Option<Font>,
    cache: RefCell<HashMap<(char, u32), (AlphaBitmap, f32)>>,
    /// Perf: measured widths keyed by (text, size bits); device
    /// names repeat every frame, measuring is O(chars). Exact
    /// string keys, not hash-only: a hash collision must not
    /// return another device's fitted name.
    widths: RefCell<HashMap<String, (u32, f32)>>,
    /// Perf: fitted (ellipsized) strings, keyed by text with
    /// (size bits, max bits, fitted) checked on hit.
    fits: RefCell<HashMap<String, (u32, u32, String)>>,
}
impl Text {
    fn load() -> Self {
        Self::load_inner(true)
    }
    fn load_hermetic() -> Self {
        // Render: no operator density/text settings.
        Self::load_inner(false)
    }
    fn load_inner(shared_density: bool) -> Self {
        if shared_density {
            static DENSITY_ONCE: std::sync::Once = std::sync::Once::new();
            DENSITY_ONCE.call_once(|| {
                crabby_suite_ui::load_and_publish_density();
            });
        }
        Self {
            font: crabby_text::load_ui_font(),
            cache: RefCell::new(HashMap::new()),
            widths: RefCell::new(HashMap::new()),
            fits: RefCell::new(HashMap::new()),
        }
    }
    fn width(&self, s: &str, size: f32) -> f32 {
        let size = size * crabby_suite_ui::current_density().text();
        if let Some((bits, w)) = self.widths.borrow().get(s) {
            if *bits == size.to_bits() {
                return *w;
            }
        }
        let key = s.to_string();
        let w = self
            .font
            .as_ref()
            .map(|f| f.measure(s, size))
            .unwrap_or(s.len() as f32 * size * 0.55);
        let mut widths = self.widths.borrow_mut();
        if widths.len() >= 4096 {
            widths.clear();
        }
        widths.insert(key, (size.to_bits(), w));
        w
    }
    fn draw(&self, p: &mut Painter, s: &str, x: f32, baseline: f32, size: f32, color: Color) {
        let size = size * crabby_suite_ui::current_density().text();
        let Some(font) = &self.font else { return };
        let k = p.scale();
        let ds = size * k;
        let mut pen = x;
        for ch in s.chars() {
            let key = (ch, (ds * 16.0).round() as u32);
            let mut cache = self.cache.borrow_mut();
            if cache.len() >= 4096 && !cache.contains_key(&key) {
                cache.clear();
            }
            if !cache.contains_key(&key) {
                let gid = font.glyph_id(ch);
                let adv = font.advance(gid) * size / font.units_per_em() as f32;
                cache.insert(key, (font.rasterize(gid, ds), adv));
            }
            let (bmp, adv) = &cache[&key];
            let adv = *adv;
            p.glyph_at(
                bmp,
                pen + bmp.left as f32 / k,
                baseline - bmp.top as f32 / k,
                color,
            );
            drop(cache);
            pen += adv;
        }
    }
    fn draw_center(
        &self,
        p: &mut Painter,
        s: &str,
        cx: f32,
        baseline: f32,
        size: f32,
        color: Color,
    ) {
        self.draw(p, s, cx - self.width(s, size) / 2.0, baseline, size, color);
    }
    fn fit(&self, s: &str, size: f32, max: f32) -> String {
        // Cached: fit() was O(n^2) measure calls per row per frame.
        if let Some((sb, mb, f)) = self.fits.borrow().get(s) {
            if *sb == size.to_bits() && *mb == max.to_bits() {
                return f.clone();
            }
        }
        let key = s.to_string();
        let out = if self.width(s, size) <= max {
            s.to_string()
        } else {
            let mut out = String::new();
            for ch in s.chars() {
                if self.width(&out, size) + self.width("…", size) > max {
                    break;
                }
                out.push(ch);
            }
            out.push('…');
            out
        };
        let mut fits = self.fits.borrow_mut();
        if fits.len() >= 2048 {
            fits.clear();
        }
        fits.insert(key, (size.to_bits(), max.to_bits(), out.clone()));
        out
    }
    /// Greedy word wrap into at most `max_lines` fitted lines.
    fn wrap(&self, s: &str, size: f32, max: f32, max_lines: usize) -> Vec<String> {
        let mut lines: Vec<String> = Vec::new();
        let mut cur = String::new();
        for word in s.split_whitespace() {
            let cand = if cur.is_empty() {
                word.to_string()
            } else {
                format!("{cur} {word}")
            };
            if self.width(&cand, size) <= max || cur.is_empty() {
                cur = cand;
            } else {
                lines.push(cur);
                cur = word.to_string();
                if lines.len() == max_lines {
                    break;
                }
            }
        }
        if lines.len() < max_lines && !cur.is_empty() {
            lines.push(cur);
        }
        lines.into_iter().map(|l| self.fit(&l, size, max)).collect()
    }
}

// ---------- app state ----------
struct App {
    theme: Theme,
    mgr: DeviceManager,
    category: Option<Category>,
    query: String,
    selected: Option<String>,
    scroll: usize,
    /// Last known list page size, for scroll clamping on reconcile.
    page: usize,
    hover: Point,
    /// Per-element sidebar/command hover fades (shared
    /// suite-ui `HoverFades`; reduced motion snaps).
    /// Chrome only, never content/credential surfaces.
    hover_fades: HoverFades,
    status: String,
    confirm: Option<ConfirmState>,
    undo_arm: Option<UndoArm>,
    /// Mirror of this window's undoable actions, newest last, so an
    /// armed undo can name its target.
    undo_targets: Vec<UndoTarget>,
    permission: Permission,
    /// Honest header label for `permission` (effective UID where
    /// known, "elevation undetected" where not).
    permission_note: String,
    locale: Locale,
    problems_only: bool,
    accent: AccentChoice,
    /// Render-QA forced state; Ready in the live GUI.
    ui_state: DevmgrUiState,
    /// Bumped whenever the device inventory is re-enumerated;
    /// part of every cache key below.
    generation: u64,
    cache: RefCell<DevmgrCache>,
}

/// Perf cache: filtered/sorted visible rows (as device indices),
/// category counts and status counts, recomputed only when the
/// (generation, category, problems, query) key changes — never
/// per frame, never re-probing hardware.
#[derive(Default)]
struct DevmgrCache {
    key: Option<(u64, Option<Category>, bool, String)>,
    visible_idx: Vec<usize>,
    category_counts: Vec<(Category, usize)>,
    counts: (usize, usize, usize, usize, usize),
    /// is_problem() count, generation-keyed (diagnose per device
    /// is far too costly per frame / per keystroke).
    problems: usize,
    gen_key: Option<u64>,
    /// Diagnosis for (generation, selected id): diagnose() builds
    /// evidence strings, so it must not run per frame.
    diag_key: Option<(u64, String)>,
    diag: Option<Diagnosis>,
}

/// Local permission from the *effective* UID on Linux (the only
/// platform with a std-only source: `/proc/self/status`). No
/// platform/foundation helper exposes euid, so elsewhere this fails
/// closed to Operator and labels itself undetected rather than
/// guessing administrator.
fn local_permission() -> (Permission, String) {
    #[cfg(target_os = "linux")]
    {
        if let Some(status) =
            read_bounded_text(std::path::Path::new("/proc/self/status"), 64 * 1024)
        {
            if let Some(euid) = parse_effective_uid(&status) {
                return if euid == 0 {
                    (Permission::Admin, "administrator (effective UID 0)".into())
                } else {
                    (
                        Permission::Operator,
                        format!("operator (effective UID {euid})"),
                    )
                };
            }
        }
        (
            Permission::Operator,
            "operator (effective UID unknown)".into(),
        )
    }
    #[cfg(not(target_os = "linux"))]
    {
        (
            Permission::Operator,
            "operator (elevation undetected)".into(),
        )
    }
}

impl App {
    fn with_locale(
        theme: Theme,
        query: String,
        category: Option<Category>,
        locale: Locale,
        problems_only: bool,
    ) -> Self {
        let (permission, permission_note) = local_permission();
        // An over-cap initial query (CLI/prefs) is refused whole,
        // not silently truncated into a different search.
        let query: String = query
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect();
        let query = sanitize_terminal(&query, SEARCH_MAX_CHARS + 1);
        let (query, status) = if search_within_caps(&query) {
            (query, platform_note().to_string())
        } else {
            (
                String::new(),
                format!(
                    "Search refused: over {SEARCH_MAX_CHARS} characters or {SEARCH_MAX_TOKENS} words."
                ),
            )
        };
        let mut app = Self {
            theme,
            mgr: DeviceManager::system(),
            category,
            query,
            selected: None,
            scroll: 0,
            page: 10,
            hover: Point::new(-100.0, -100.0),
            hover_fades: HoverFades::new(crabby_suite_ui::SuiteA11y::load().reduced_motion()),
            status,
            confirm: None,
            undo_arm: None,
            undo_targets: Vec::new(),
            permission,
            permission_note,
            locale,
            problems_only,
            accent: AccentChoice::Coral,
            ui_state: DevmgrUiState::Ready,
            generation: 0,
            cache: RefCell::new(DevmgrCache::default()),
        };
        app.select_first_interesting();
        app
    }
    fn tk(&self) -> DevmgrTokens {
        tokens_for(self.theme.kind, self.accent)
    }
    fn visible(&self) -> Vec<&Device> {
        self.mgr
            .list_devices(&DeviceFilter {
                category: self.category,
                status: None,
                query: self.query.clone(),
            })
            .into_iter()
            .filter(|d| !self.problems_only || is_problem(d))
            .collect()
    }
    /// Fill the perf cache if its key changed. Draw paths read
    /// indices/counts from here instead of re-filtering.
    fn ensure_cache(&self) {
        let key = (
            self.generation,
            self.category,
            self.problems_only,
            self.query.clone(),
        );
        if self.cache.borrow().key.as_ref() == Some(&key)
            && self.cache.borrow().gen_key == Some(self.generation)
        {
            return;
        }
        // Same predicate as visible(), by index: duplicate ids
        // keep both rows, in inventory (sorted) order.
        let filter = DeviceFilter {
            category: self.category,
            status: None,
            query: self.query.clone(),
        };
        let visible_idx: Vec<usize> = self
            .mgr
            .devices()
            .iter()
            .enumerate()
            .filter(|(_, d)| filter.accepts(d) && (!self.problems_only || is_problem(d)))
            .map(|(i, _)| i)
            .collect();
        let stale_gen = self.cache.borrow().gen_key != Some(self.generation);
        let (category_counts, counts, problems) = if stale_gen {
            (
                self.mgr.category_counts(),
                status_counts(self.mgr.devices()),
                self.mgr.devices().iter().filter(|d| is_problem(d)).count(),
            )
        } else {
            let c = self.cache.borrow();
            (c.category_counts.clone(), c.counts, c.problems)
        };
        let mut cache = self.cache.borrow_mut();
        cache.visible_idx = visible_idx;
        cache.category_counts = category_counts;
        cache.counts = counts;
        cache.problems = problems;
        cache.gen_key = Some(self.generation);
        cache.key = Some(key);
    }
    fn cached_diagnosis(&self, dev: &Device) -> Diagnosis {
        let key = (self.generation, dev.id.clone());
        {
            let cache = self.cache.borrow();
            if cache.diag_key.as_ref() == Some(&key) {
                if let Some(d) = &cache.diag {
                    return d.clone();
                }
            }
        }
        let diag = diagnose(dev);
        let mut cache = self.cache.borrow_mut();
        cache.diag_key = Some(key);
        cache.diag = Some(diag.clone());
        diag
    }
    fn bump_generation(&mut self) {
        self.generation = self.generation.wrapping_add(1);
    }
    /// Any status change disarms a pending undo confirmation: the
    /// warning the user armed against is no longer what is on
    /// screen. Status text is sanitized/capped centrally.
    fn set_status(&mut self, status: String) {
        self.disarm_undo();
        self.status = sanitize_terminal(&status, 512);
    }
    fn disarm_undo(&mut self) {
        if self.undo_arm.take().is_some() && self.status.contains("Press Ctrl+Z again") {
            self.status = "Undo confirmation cancelled.".into();
        }
    }
    /// Selection reconcile after search/category/problems/refresh/
    /// action/undo changes: visible-or-first-visible-or-none, any
    /// pending confirmation/arm cleared, scroll clamped.
    fn reconcile_selection(&mut self) {
        self.confirm = None;
        self.disarm_undo();
        let ids: Vec<String> = self.visible().iter().map(|d| d.id.clone()).collect();
        let (sel, scroll) =
            reconciled_selection(self.selected.as_deref(), &ids, self.scroll, self.page);
        self.selected = sel;
        self.scroll = scroll;
    }
    /// Deadline housekeeping, run every event-loop tick: an expired
    /// confirmation cancels (no executor call) and an expired undo
    /// arm clears so the next Ctrl+Z re-arms instead of executing.
    fn expire_pending(&mut self, now: Instant) -> bool {
        let mut changed = false;
        if self.confirm.as_ref().is_some_and(|c| now >= c.deadline) {
            self.confirm = None;
            changed = true;
            self.set_status(
                "Confirmation expired; nothing was done. Request the action again.".into(),
            );
        }
        if self.undo_arm.as_ref().is_some_and(|a| now >= a.deadline) {
            self.undo_arm = None;
            changed = true;
            self.status = "Undo confirmation expired. Press Ctrl+Z to re-arm.".into();
        }
        changed
    }
    fn toggle_problems(&mut self) {
        self.problems_only = !self.problems_only;
        self.scroll = 0;
        self.reconcile_selection();
        let status = if self.problems_only {
            format!(
                "{}: {} devices need attention. Ctrl+P shows all.",
                self.locale.tr("problems_only"),
                self.visible().len()
            )
        } else {
            "Showing all devices.".into()
        };
        self.set_status(status);
        self.save_prefs();
    }
    fn export_inventory(&mut self) {
        // Never clobber: create_new with a numeric suffix, 0600 on Unix
        // (inventory carries device ids/locations), no symlink following.
        // Exports *all* devices, ignoring the current filter; the
        // status line says so.
        let Some(home) = std::env::var_os("HOME") else {
            self.set_status("Export failed: HOME is not set".into());
            return;
        };
        let dir = std::path::PathBuf::from(home);
        if !dir.is_absolute() {
            self.set_status("Export failed: HOME is not an absolute path".into());
            return;
        }
        // Refuse a symlinked HOME component: create_new protects
        // the filename, not the directory it lands in.
        {
            let mut cur = std::path::PathBuf::new();
            for comp in dir.components() {
                cur.push(comp);
                if std::fs::symlink_metadata(&cur).is_ok_and(|md| md.file_type().is_symlink()) {
                    self.set_status("Export failed: HOME contains a symlink".into());
                    return;
                }
            }
        }
        let count = self.mgr.devices().len();
        let body = export_csv(self.mgr.devices());
        let mut result: Result<(std::path::PathBuf, Option<String>), std::io::Error> = Err(
            std::io::Error::new(std::io::ErrorKind::AlreadyExists, "export name exhausted"),
        );
        for n in 0..100u32 {
            let name = if n == 0 {
                "devmgr-inventory.csv".to_string()
            } else {
                format!("devmgr-inventory-{n}.csv")
            };
            let path = dir.join(name);
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            match opts.open(&path) {
                Ok(mut f) => {
                    use std::io::Write;
                    result = f
                        .write_all(body.as_bytes())
                        .and_then(|()| f.sync_all())
                        .map(|()| {
                            // Fsync the parent directory too, or the
                            // new directory entry itself may not
                            // survive a crash (unix).
                            #[cfg(unix)]
                            let dir_sync_error = std::fs::File::open(&dir)
                                .and_then(|d| d.sync_all())
                                .err()
                                .map(|e| e.to_string());
                            #[cfg(not(unix))]
                            let dir_sync_error: Option<String> = None;
                            (path.clone(), dir_sync_error)
                        });
                    if result.is_err() {
                        drop(f);
                        let _ = std::fs::remove_file(&path);
                    }
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => result = Err(e),
                Err(e) => {
                    result = Err(e);
                    break;
                }
            }
        }
        let status = match result {
            Ok((path, dir_sync_error)) => export_status(
                count,
                &path.display().to_string(),
                dir_sync_error.as_deref(),
            ),
            Err(e) => format!("Export failed: {e}"),
        };
        self.set_status(status);
    }
    fn save_prefs(&mut self) {
        let prefs = Prefs {
            theme: match self.theme.kind {
                ThemeKind::Light => "light",
                ThemeKind::Dark => "dark",
                ThemeKind::Glass => "glass",
            }
            .into(),
            locale: self.locale,
            category: self.category,
            problems_only: self.problems_only,
        };
        if let Err(e) = prefs.save() {
            self.set_status(format!("Preferences not saved: {e}"));
        }
    }
    fn selected_device(&self) -> Option<&Device> {
        self.selected
            .as_deref()
            .and_then(|id| self.mgr.get_device(id))
    }
    fn select_first_interesting(&mut self) {
        let vis = self.visible();
        let pick = vis
            .iter()
            .find(|d| {
                d.category == Category::Network && d.status == Status::Working && d.driver.is_some()
            })
            .or_else(|| {
                vis.iter()
                    .find(|d| d.category == Category::Network && d.status == Status::Working)
            })
            .or_else(|| vis.first());
        self.selected = pick.map(|d| d.id.clone());
    }
    fn refresh(&mut self) {
        // A pending confirmation describes the pre-refresh device;
        // never let it survive into changed state.
        self.confirm = None;
        self.disarm_undo();
        let n = self.mgr.refresh();
        self.bump_generation();
        self.reconcile_selection();
        self.set_status(format!("Refreshed: {n} devices. {}", platform_note()));
    }
    fn move_selection(&mut self, delta: i32, page: usize) {
        self.page = page.max(1);
        let vis = self.visible();
        if vis.is_empty() {
            self.reconcile_selection();
            return;
        }
        let cur = self
            .selected
            .as_ref()
            .and_then(|id| vis.iter().position(|d| &d.id == id))
            .unwrap_or(0) as i32;
        let next = (cur + delta).clamp(0, vis.len() as i32 - 1) as usize;
        let vis_len = vis.len();
        self.selected = Some(vis[next].id.clone());
        self.confirm = None;
        self.disarm_undo();
        if next < self.scroll {
            self.scroll = next;
        } else if next >= self.scroll + page {
            self.scroll = next + 1 - page;
        }
        self.scroll = clamped_scroll(self.scroll, vis_len, page);
    }
    /// Typed search input, capped: over-cap input is refused whole
    /// with a status explanation, never silently truncated.
    fn apply_search_text(&mut self, text: &str) {
        match search_candidate(&self.query, text) {
            Ok(cand) if cand != self.query => {
                self.query = cand;
                self.scroll = 0;
                self.reconcile_selection();
            }
            // Control-only input changes nothing, but it is still an
            // intervening keystroke for an armed undo.
            Ok(_) => self.disarm_undo(),
            Err(()) => self.set_status(format!(
                "Search refused: limit is {SEARCH_MAX_CHARS} characters / {SEARCH_MAX_TOKENS} words."
            )),
        }
    }
    fn search_backspace(&mut self) {
        if self.query.pop().is_some() {
            self.scroll = 0;
            self.reconcile_selection();
        } else {
            self.disarm_undo();
        }
    }
    /// Destructive actions open the opaque confirmation dialog first;
    /// enable/rescan run immediately through the agent API. Every
    /// action is preflighted (can_perform / platform / permission)
    /// before any dialog, so a doomed action never asks to confirm.
    fn request_action(&mut self, action: Action) {
        self.disarm_undo();
        if action == Action::Rescan {
            // Preflight against any device record for the platform
            // wording; with no devices, platform/permission still gate.
            let blocked = match self.mgr.devices().first() {
                Some(dev) => action_block_reason(dev, action, self.permission),
                None => platform_block_reason(
                    &Device {
                        id: String::new(),
                        name: String::new(),
                        category: Category::Other,
                        status: Status::Unknown,
                        manufacturer: None,
                        driver: None,
                        bus: String::new(),
                        location: String::new(),
                        sysfs_path: None,
                        properties: Vec::new(),
                    },
                    action,
                )
                .or_else(|| {
                    (self.permission < action.required_permission()).then(|| {
                        format!(
                            "{} needs {} permission; you are {}.",
                            action.label(),
                            action.required_permission().label(),
                            self.permission.label()
                        )
                    })
                }),
            };
            if let Some(reason) = blocked {
                self.set_status(reason);
                return;
            }
            if self.mgr.rescan_needs_confirmation() {
                if self.permission < Permission::Admin {
                    self.set_status(
                        "Scan for hardware changes would reverse a recorded uninstall and needs administrator permission.".into(),
                    );
                    return;
                }
                let now = Instant::now();
                self.confirm = Some(ConfirmState {
                    action,
                    global: true,
                    snapshot: DeviceSnapshot {
                        id: "global".into(),
                        name: "all devices (reverses a recorded uninstall)".into(),
                        location: "global".into(),
                        bus: String::new(),
                        status: Status::Unknown,
                        driver: None,
                        category: Category::Other,
                        manufacturer: None,
                        sysfs_path: None,
                        properties: Vec::new(),
                    },
                    opened_at: now,
                    deadline: now + CONFIRM_TTL,
                });
                self.set_status(format!(
                    "Confirm {} within {} seconds.",
                    action.label(),
                    CONFIRM_TTL.as_secs()
                ));
                return;
            }
            self.run_action(None, action);
            return;
        }
        let Some(dev) = self.selected_device().cloned() else {
            self.set_status("Select a device first".into());
            return;
        };
        if let Some(reason) = duplicate_id_block(self.mgr.devices(), &dev.id) {
            self.set_status(reason);
            return;
        }
        if let Some(reason) = action_block_reason(&dev, action, self.permission) {
            self.set_status(reason);
            return;
        }
        if action.needs_confirmation() {
            let now = Instant::now();
            self.confirm = Some(ConfirmState {
                action,
                global: false,
                snapshot: DeviceSnapshot::of(&dev),
                opened_at: now,
                deadline: now + CONFIRM_TTL,
            });
            self.set_status(format!(
                "Confirm {} for {} ({}) within {} seconds.",
                action.label(),
                sanitize_terminal(&dev.display_name(), 80),
                sanitize_terminal(&dev.display_id(), 80),
                CONFIRM_TTL.as_secs()
            ));
        } else {
            self.run_action(Some(dev.id), action);
        }
    }
    /// The one confirm path (click and Enter): debounce, window
    /// size, deadline, identity snapshot and preflight are all
    /// re-checked here; expiry/mismatch/blocked cancel without
    /// calling the executor.
    fn attempt_confirm(&mut self, now: Instant, w: f32, h: f32) {
        let Some(state) = self.confirm.clone() else {
            return;
        };
        // Cheap pre-checks first: expired/debounced/too-small
        // attempts must not trigger re-enumeration.
        if now >= state.deadline
            || now < state.opened_at + CONFIRM_DEBOUNCE
            || w < DIALOG_MIN_W
            || h < DIALOG_MIN_H
        {
            let current = self.mgr.get_device(&state.snapshot.id).cloned();
            match confirm_decision(&state, now, w, h, current.as_ref(), false) {
                ConfirmDecision::CancelExpired => {
                    self.confirm = None;
                    self.set_status(
                        "Confirmation expired; nothing was done. Request the action again.".into(),
                    );
                }
                ConfirmDecision::IgnoreDebounce => {
                    self.set_status(
                        "Confirmation ignored: too soon after the dialog opened.".into(),
                    );
                }
                ConfirmDecision::RefuseTooSmall => {
                    self.set_status(
                        "Window too small to show the confirmation; enlarge it, then confirm."
                            .into(),
                    );
                }
                _ => {}
            }
            return;
        }
        // Re-enumerate before executing: the snapshot must match
        // current hardware, not the stale cache from dialog open.
        if !state.global {
            self.mgr.refresh();
            self.bump_generation();
        }
        let current = self.mgr.get_device(&state.snapshot.id).cloned();
        let blocked = !state.global
            && (duplicate_id_block(self.mgr.devices(), &state.snapshot.id).is_some()
                || current.as_ref().is_some_and(|d| {
                    action_block_reason(d, state.action, self.permission).is_some()
                }));
        match confirm_decision(&state, now, w, h, current.as_ref(), blocked) {
            ConfirmDecision::Execute => {
                self.confirm = None;
                if state.global {
                    self.run_action(None, state.action);
                } else {
                    self.run_action(Some(state.snapshot.id.clone()), state.action);
                }
            }
            ConfirmDecision::IgnoreDebounce => {
                self.set_status("Confirmation ignored: too soon after the dialog opened.".into());
            }
            ConfirmDecision::RefuseTooSmall => {
                self.set_status(
                    "Window too small to show the confirmation; enlarge it, then confirm.".into(),
                );
            }
            ConfirmDecision::CancelExpired => {
                self.confirm = None;
                self.set_status(
                    "Confirmation expired; nothing was done. Request the action again.".into(),
                );
            }
            ConfirmDecision::CancelMismatch => {
                self.confirm = None;
                self.reconcile_selection();
                self.set_status(
                    "Device changed since the dialog opened; cancelled, nothing was done.".into(),
                );
            }
            ConfirmDecision::CancelBlocked => {
                self.confirm = None;
                let reason = duplicate_id_block(self.mgr.devices(), &state.snapshot.id)
                    .or_else(|| {
                        current
                            .as_ref()
                            .and_then(|d| action_block_reason(d, state.action, self.permission))
                    })
                    .unwrap_or_else(|| "action is no longer available".into());
                self.set_status(format!("Cancelled: {reason}"));
            }
        }
    }
    fn cancel_confirm(&mut self) {
        self.confirm = None;
        self.set_status("Cancelled".into());
    }
    fn run_action(&mut self, device_id: Option<String>, action: Action) {
        // An intervening action pushes a new undo record; a stale
        // armed confirmation must not confirm it sight-unseen.
        self.disarm_undo();
        if let Some(id) = &device_id {
            if let Some(reason) = duplicate_id_block(self.mgr.devices(), id) {
                self.set_status(reason);
                return;
            }
        }
        // Display identity only (the library owns execution):
        // store the redacted id, never the raw win serial, for
        // the undo-arm status line.
        let target = UndoTarget {
            inverse: action.inverse(),
            id: device_id
                .as_deref()
                .and_then(|id| self.mgr.get_device(id).map(|d| d.display_id())),
            name: device_id
                .as_deref()
                .and_then(|id| self.mgr.get_device(id))
                .map(|d| d.display_name())
                .unwrap_or_else(|| "(global)".into()),
        };
        let result = self.mgr.perform_action(
            "local user",
            self.permission,
            device_id.as_deref(),
            action,
            true,
        );
        let status = match &result {
            Ok(outcome) => {
                let undo = if outcome.undoable {
                    " Undo is available (Ctrl+Z)."
                } else {
                    ""
                };
                format!("{}{}", outcome.message, undo)
            }
            Err(e) => e.to_string(),
        };
        if let Ok(outcome) = &result {
            if outcome.undoable {
                self.undo_targets.push(target);
                if self.undo_targets.len() > 512 {
                    self.undo_targets.drain(..self.undo_targets.len() - 512);
                }
            } else if action == Action::Rescan {
                mirror_after_direct_rescan(&mut self.undo_targets);
            }
        }
        // Reflect the new hardware state honestly, then reconcile
        // selection against the (possibly filtered) visible list.
        self.mgr.refresh();
        self.bump_generation();
        self.reconcile_selection();
        self.set_status(status);
    }
    fn undo(&mut self) {
        let target = self.undo_targets.last().cloned().unwrap_or(UndoTarget {
            inverse: None,
            id: self.selected_device().map(|d| d.display_id()),
            name: self
                .selected_device()
                .map(|d| d.display_name())
                .unwrap_or_else(|| "the last changed device".into()),
        });
        // Admin preflight before arming: an operator undoing a
        // recorded uninstall is refused, never armed-then-denied,
        // and the library record is not consumed.
        if let Some(reason) = undo_admin_block(target.inverse, self.permission) {
            self.undo_arm = None;
            self.set_status(reason);
            return;
        }
        let now = Instant::now();
        match undo_decision(
            self.undo_arm.as_ref(),
            &target,
            now,
            undo_confirmation_required(
                target.inverse,
                self.mgr.undo_needs_confirmation(),
                self.mgr.rescan_needs_confirmation(),
            ),
        ) {
            UndoDecision::Arm | UndoDecision::Rearm => {
                let expired = self.undo_arm.is_some();
                self.undo_arm = Some(UndoArm {
                    target: target.clone(),
                    deadline: now + UNDO_ARM_TTL,
                });
                // Direct assignment: set_status would disarm the arm
                // this warning belongs to.
                self.status = sanitize_terminal(
                    &format!(
                        "{}Undo would perform {} on {} ({}). Press Ctrl+Z again within {} seconds to confirm.",
                        if expired {
                            "Undo confirmation expired or target changed. "
                        } else {
                            ""
                        },
                        target
                            .inverse
                            .map(|a| a.label())
                            .unwrap_or("the inverse action"),
                        sanitize_terminal(&target.name, 80),
                        sanitize_terminal(target.id.as_deref().unwrap_or("global"), 96),
                        UNDO_ARM_TTL.as_secs()
                    ),
                    512,
                );
                return;
            }
            UndoDecision::Execute => {}
        }
        self.undo_arm = None;
        let result = self.mgr.undo_last("local user", self.permission, true);
        // Keep the mirrored target stack in sync with the library:
        // a consumed/dropped record pops, a refused one stays.
        if undo_mirror_consumed(&result) {
            self.undo_targets.pop();
        }
        let status = match result {
            Ok(outcome) => outcome.message,
            Err(e) => e.to_string(),
        };
        self.mgr.refresh();
        self.bump_generation();
        self.reconcile_selection();
        self.set_status(status);
    }
}

// ---------- layout_content (shared by draw + hit) ----------
struct Layout {
    command_bar: Rect,
    locale_btn: Rect,
    accent_btn: Rect,
    theme_btns: [Rect; 3],
    refresh_btn: Rect,
    search: Rect,
    problems_btn: Rect,
    rescan_btn: Rect,
    cards: [Rect; 4],
    sidebar: Rect,
    list: Rect,
    detail: Rect,
    status_bar: Rect,
    state_btn: Rect,
    enable_btn: Rect,
    uninstall_btn: Rect,
    update_btn: Rect,
}

/// layout_content: one geometry owner for draw + hit testing.
/// Content caps at 1680x1080 and centers on desktop; laptop uses
/// the full frame. Without the height cap a 2560x1440 window
/// stretched the body panels full-height, stranding the detail
/// diagnosis/actions at the bottom under a tall void.
/// space.*/radius.*/density.* from shared metrics.
fn layout_content(w: f32, h: f32) -> Layout {
    let m = crabby_suite_ui::density_metrics();
    let content_w = w.min(content::COMPACT);
    let ox = (w - content_w) / 2.0;
    let content_h = h.min(panel_size::CONTENT_MAX_H);
    let oy = (h - content_h) / 2.0;
    let pad = (content_w * 0.02).clamp(space_token(16.0), space_token(32.0));
    let gap = m.card_gap.max(space_token(12.0));
    // Command pill (header right): locale | accent dot | theme | refresh.
    let refresh_btn = Rect::new(
        ox + content_w - pad - space_token(8.0) - 96.0,
        oy + 14.0,
        96.0,
        control_token(32.0),
    );
    let tx = refresh_btn.x() - space_token(8.0) - 62.0 * 3.0;
    let theme_btns = [
        Rect::new(tx, oy + 14.0, 62.0, control_token(32.0)),
        Rect::new(tx + 62.0, oy + 14.0, 62.0, control_token(32.0)),
        Rect::new(tx + 124.0, oy + 14.0, 62.0, control_token(32.0)),
    ];
    let accent_btn = Rect::new(tx - space_token(8.0) - 32.0, oy + 14.0, 32.0, 32.0);
    let locale_btn = Rect::new(
        accent_btn.x() - space_token(8.0) - 52.0,
        oy + 14.0,
        52.0,
        control_token(32.0),
    );
    let command_bar = Rect::new(
        locale_btn.x() - space_token(8.0),
        oy + 10.0,
        refresh_btn.right() + space_token(8.0) - (locale_btn.x() - space_token(8.0)),
        control_token(40.0),
    );
    // Toolbar: search | problems toggle | rescan.
    let toolbar_y = oy + 64.0;
    let rescan_btn = Rect::new(
        ox + content_w - pad - 196.0,
        toolbar_y,
        196.0,
        control_token(42.0),
    );
    let problems_btn = Rect::new(
        rescan_btn.x() - gap - 168.0,
        toolbar_y,
        168.0,
        control_token(42.0),
    );
    let search_w = (problems_btn.x() - gap - (ox + pad)).clamp(220.0, 560.0);
    let search = Rect::new(ox + pad, toolbar_y, search_w, control_token(42.0));
    // Stat cards.
    let card_y = toolbar_y + 42.0 + gap;
    let card_h = panel_size::STAT_H_SM;
    let card_w = (content_w - pad * 2.0 - gap * 3.0) / 4.0;
    let cards = [
        Rect::new(ox + pad, card_y, card_w, card_h),
        Rect::new(ox + pad + (card_w + gap), card_y, card_w, card_h),
        Rect::new(ox + pad + (card_w + gap) * 2.0, card_y, card_w, card_h),
        Rect::new(ox + pad + (card_w + gap) * 3.0, card_y, card_w, card_h),
    ];
    // Body: sidebar | device list | detail. Status pill status_bar.
    let status_bar = Rect::new(
        ox + pad,
        oy + content_h - space_token(10.0) - 40.0,
        content_w - pad * 2.0,
        40.0,
    );
    let body_y = card_y + card_h + gap;
    let body_h = (status_bar.y() - gap - body_y).max(200.0);
    let sidebar_w = (content_w * 0.17).clamp(sidebar_token(200.0), sidebar_token(256.0));
    let detail_w = (content_w * 0.26).clamp(panel_size::DETAIL_W_MIN, panel_size::DETAIL_W_MAX);
    let sidebar = Rect::new(ox + pad, body_y, sidebar_w, body_h);
    let detail = Rect::new(ox + content_w - pad - detail_w, body_y, detail_w, body_h);
    let list = Rect::new(
        sidebar.right() + gap,
        body_y,
        (detail.x() - gap - (sidebar.right() + gap)).max(200.0),
        body_h,
    );
    let state_btn = Rect::new(
        list.center().x - 64.0,
        list.center().y + 44.0,
        128.0,
        control_token(38.0),
    );
    let btn_y = detail.bottom() - space_token(16.0) - 40.0;
    let btn_w = (detail.width() - space_token(32.0) - gap) / 2.0;
    let enable_btn = Rect::new(
        detail.x() + space_token(16.0),
        btn_y,
        btn_w,
        control_token(40.0),
    );
    let uninstall_btn = Rect::new(enable_btn.right() + gap, btn_y, btn_w, control_token(40.0));
    let update_btn = Rect::new(
        detail.x() + space_token(16.0),
        btn_y - gap - 40.0,
        detail.width() - space_token(32.0),
        control_token(40.0),
    );
    Layout {
        command_bar,
        locale_btn,
        accent_btn,
        theme_btns,
        refresh_btn,
        search,
        problems_btn,
        rescan_btn,
        cards,
        sidebar,
        list,
        detail,
        status_bar,
        state_btn,
        enable_btn,
        uninstall_btn,
        update_btn,
    }
}

/// List heading band height inside the list panel.
const LIST_HEAD_H: f32 = 40.0;
fn page_size(l: &Layout) -> usize {
    (((l.list.height() - LIST_HEAD_H - space_token(12.0)) / row_h()).floor() as usize).max(1)
}
fn dialog_rect(w: f32, h: f32) -> Rect {
    Rect::new(
        w / 2.0 - dialog::STANDARD_SM.width / 2.0,
        h / 2.0 - dialog::STANDARD_SM.height / 2.0,
        dialog::STANDARD_SM.width,
        dialog::STANDARD_SM.height,
    )
}
fn dialog_buttons(d: Rect) -> (Rect, Rect) {
    let cancel = Rect::new(
        d.right() - space_token(16.0) - 112.0 - space_token(16.0) - 112.0,
        d.bottom() - space_token(16.0) - 40.0,
        112.0,
        control_token(40.0),
    );
    let confirm = Rect::new(
        d.right() - space_token(16.0) - 112.0,
        d.bottom() - space_token(16.0) - 40.0,
        112.0,
        control_token(40.0),
    );
    (cancel, confirm)
}

// ---------- drawing helpers (tokens only; no literal palette) ----------
fn draw_panel(app: &App, p: &mut Painter, r: Rect, radius: f32) {
    let tk = app.tk();
    if app.theme.is_glass() {
        p.shadow(
            r,
            radius,
            elevation::CARD.offset(),
            elevation::CARD.blur,
            Color::BLACK.with_alpha(shadow_alpha::CARD),
        );
        p.glass_panel(r, radius, tk.surface_panel, 6.0);
    } else {
        p.shadow(
            r,
            radius,
            elevation::RESTING.offset(),
            elevation::RESTING.blur,
            Color::BLACK.with_alpha(shadow_alpha::RESTING),
        );
        p.rounded_rect(r, radius, tk.surface_panel);
    }
    p.border(r, radius, stroke::HAIRLINE, tk.border);
}

fn draw_button(
    app: &App,
    text: &Text,
    p: &mut Painter,
    r: Rect,
    label: &str,
    filled: Option<Color>,
    enabled: bool,
) {
    let tk = app.tk();
    let rad = (r.height() / 2.0).min(20.0);
    match filled {
        Some(c) => {
            p.rounded_rect_gradient(
                r,
                rad,
                c.lerp(Color::WHITE, 0.10),
                c.with_alpha(if enabled { 255 } else { wash_alpha::DISABLED }),
            );
            p.border(r, rad, stroke::HAIRLINE, c.lerp(Color::BLACK, 0.18));
        }
        None => {
            let fill = if !enabled {
                tk.surface_panel2.with_alpha(wash_alpha::SURFACE)
            } else if r.contains(app.hover) {
                tk.surface_panel2
            } else {
                tk.surface_panel
            };
            p.rounded_rect(r, rad, fill);
            p.border(r, rad, stroke::HAIRLINE, tk.border);
        }
    }
    // Filled buttons take accent/good/danger fills; pale
    // Dark/Glass fills (incl. Amber's warn) need black ink.
    let col = if let Some(c) = filled {
        on_fill(c)
    } else if enabled {
        tk.ink_primary
    } else {
        tk.ink_faint
    };
    text.draw_center(
        p,
        &text.fit(label, type_token(13.5), r.width() - space_token(16.0)),
        r.center().x,
        r.center().y + 5.0,
        type_token(13.5),
        col,
    );
}

fn status_color(app: &App, status: Status) -> Color {
    let tk = app.tk();
    match status {
        Status::Working => tk.good,
        Status::NoDriver => tk.warn,
        Status::Disabled => tk.danger,
        Status::Unknown => tk.ink_faint,
    }
}

fn draw_status_pill(app: &App, text: &Text, p: &mut Painter, right: f32, cy: f32, status: Status) {
    let tk = app.tk();
    let label = status.short_label();
    let w = text.width(label, type_token(12.0)) + space_token(26.0);
    let r = Rect::new(right - w, cy - 11.0, w, control_token(22.0));
    let c = status_color(app, status);
    p.rounded_rect(r, radius_token(11.0), c.with_alpha(wash_alpha::TINT));
    p.circle(Point::new(r.x() + 12.0, cy), 3.5, c);
    text.draw(
        p,
        label,
        r.x() + space_token(20.0),
        cy + 4.5,
        type_token(12.0),
        tk.ink_primary,
    );
}

/// Vector category icons (no emojis, no image assets): simple strokes
/// drawn with the painter, consistent 22px box around `c`.
fn category_icon(p: &mut Painter, cat: Option<Category>, c: Point, color: Color) {
    let s = stroke::EMPHASIS;
    let (x, y) = (c.x, c.y);
    match cat {
        None => {
            for (dx, dy) in [(-6.0, -6.0), (2.0, -6.0), (-6.0, 2.0), (2.0, 2.0)] {
                p.border(Rect::new(x + dx, y + dy, 7.0, 7.0), 2.0, s, color);
            }
        }
        Some(Category::Processors) => {
            p.border(Rect::new(x - 7.0, y - 7.0, 14.0, 14.0), 2.5, s, color);
            p.border(Rect::new(x - 3.5, y - 3.5, 7.0, 7.0), 1.5, s, color);
            for i in -1..=1 {
                let o = i as f32 * 5.0;
                p.line(
                    Point::new(x + o, y - 11.0),
                    Point::new(x + o, y - 7.0),
                    s,
                    color,
                );
                p.line(
                    Point::new(x + o, y + 7.0),
                    Point::new(x + o, y + 11.0),
                    s,
                    color,
                );
                p.line(
                    Point::new(x - 11.0, y + o),
                    Point::new(x - 7.0, y + o),
                    s,
                    color,
                );
                p.line(
                    Point::new(x + 7.0, y + o),
                    Point::new(x + 11.0, y + o),
                    s,
                    color,
                );
            }
        }
        Some(Category::Display) => {
            p.border(Rect::new(x - 11.0, y - 8.0, 22.0, 15.0), 2.5, s, color);
            p.line(Point::new(x, y + 7.0), Point::new(x, y + 11.0), s, color);
            p.line(
                Point::new(x - 6.0, y + 11.0),
                Point::new(x + 6.0, y + 11.0),
                s,
                color,
            );
        }
        Some(Category::Network) => {
            p.circle_border(c, 10.0, s, color);
            p.line(Point::new(x - 10.0, y), Point::new(x + 10.0, y), s, color);
            p.line(Point::new(x, y - 10.0), Point::new(x, y + 10.0), s, color);
            p.circle_border(c, 5.0, stroke::FINE, color.with_alpha(160));
        }
        Some(Category::Storage) => {
            for i in 0..3 {
                let ry = y - 9.0 + i as f32 * 7.0;
                p.border(Rect::new(x - 10.0, ry, 20.0, 6.0), 3.0, s, color);
            }
            p.circle(Point::new(x + 6.0, y + 8.0), 1.6, color);
        }
        Some(Category::Usb) => {
            p.line(Point::new(x, y + 11.0), Point::new(x, y - 4.0), s, color);
            p.polygon(
                &[
                    Point::new(x - 4.0, y - 4.0),
                    Point::new(x + 4.0, y - 4.0),
                    Point::new(x, y - 11.0),
                ],
                color,
            );
            p.line(
                Point::new(x, y + 4.0),
                Point::new(x - 8.0, y - 2.0),
                s,
                color,
            );
            p.circle_border(Point::new(x - 8.0, y - 5.0), 3.0, s, color);
            p.line(
                Point::new(x, y + 7.0),
                Point::new(x + 8.0, y + 1.0),
                s,
                color,
            );
            p.border(Rect::new(x + 5.0, y - 5.0, 6.0, 6.0), 1.5, s, color);
        }
        Some(Category::Input) => {
            p.border(Rect::new(x - 11.0, y - 7.0, 22.0, 14.0), 3.0, s, color);
            for row in 0..2 {
                for col in 0..4 {
                    p.circle(
                        Point::new(x - 7.5 + col as f32 * 5.0, y - 3.0 + row as f32 * 5.0),
                        1.3,
                        color,
                    );
                }
            }
            p.line(
                Point::new(x - 5.0, y + 4.5),
                Point::new(x + 5.0, y + 4.5),
                s,
                color,
            );
        }
        Some(Category::Audio) => {
            p.polygon(
                &[
                    Point::new(x - 10.0, y - 3.0),
                    Point::new(x - 5.0, y - 3.0),
                    Point::new(x + 1.0, y - 9.0),
                    Point::new(x + 1.0, y + 9.0),
                    Point::new(x - 5.0, y + 3.0),
                    Point::new(x - 10.0, y + 3.0),
                ],
                color,
            );
            p.circle_border(Point::new(x + 3.0, y), 5.0, s, color);
            p.circle_border(
                Point::new(x + 3.0, y),
                9.0,
                stroke::SOFT,
                color.with_alpha(150),
            );
        }
        Some(Category::Power) => {
            p.border(Rect::new(x - 11.0, y - 6.0, 20.0, 12.0), 3.0, s, color);
            p.rounded_rect(Rect::new(x - 8.0, y - 3.0, 11.0, 6.0), 2.0, color);
            p.line(
                Point::new(x + 11.0, y - 3.0),
                Point::new(x + 11.0, y + 3.0),
                stroke::GLYPH_HEAVY,
                color,
            );
        }
        Some(Category::System) => {
            p.circle_border(c, 6.5, s, color);
            p.circle(c, 2.2, color);
            for i in 0..8 {
                let a = i as f32 * std::f32::consts::FRAC_PI_4;
                p.line(
                    Point::new(x + a.cos() * 8.0, y + a.sin() * 8.0),
                    Point::new(x + a.cos() * 11.0, y + a.sin() * 11.0),
                    stroke::GLYPH_BOLD,
                    color,
                );
            }
        }
        Some(Category::Firmware) => {
            p.border(Rect::new(x - 8.0, y - 10.0, 16.0, 20.0), 2.5, s, color);
            p.polygon(
                &[
                    Point::new(x + 2.0, y - 6.0),
                    Point::new(x - 3.0, y + 1.0),
                    Point::new(x, y + 1.0),
                    Point::new(x - 2.0, y + 6.0),
                    Point::new(x + 3.0, y - 1.0),
                    Point::new(x, y - 1.0),
                ],
                color,
            );
        }
        Some(Category::Other) => {
            p.circle_border(c, 10.0, s, color);
            p.circle(c, 2.0, color);
            p.line(Point::new(x, y - 6.0), Point::new(x, y - 2.0), s, color);
        }
    }
}

// ---------- main draw ----------
fn draw(app: &App, text: &Text, fb: &mut Framebuffer, w: f32, h: f32, scale: f32) {
    let tk = app.tk();
    let l = layout_content(w, h);
    let mut p = Painter::new(fb);
    p.set_scale(scale);
    app.ensure_cache();
    let (total, working, no_driver, disabled, unknown, problems, visible_n) = {
        let c = app.cache.borrow();
        (
            c.counts.0,
            c.counts.1,
            c.counts.2,
            c.counts.3,
            c.counts.4,
            c.problems,
            c.visible_idx.len(),
        )
    };
    p.rounded_rect_gradient(
        Rect::new(0.0, 0.0, w, h),
        0.0,
        tk.surface_bg_top,
        tk.surface_bg_bottom,
    );
    draw_header(app, text, &mut p, &l, total, working, unknown);
    draw_toolbar(app, text, &mut p, &l, visible_n, total, problems);
    draw_cards(app, text, &mut p, &l, (total, working, no_driver, disabled));
    draw_sidebar(app, text, &mut p, &l);
    draw_list(app, text, &mut p, &l);
    draw_detail(app, text, &mut p, &l);
    draw_status_bar(app, text, &mut p, &l);
    if app.ui_state != DevmgrUiState::Ready {
        draw_state(app, text, &mut p, &l);
    }
    if let Some(state) = &app.confirm {
        draw_confirm(app, text, &mut p, w, h, state);
    }
}

fn draw_header(
    app: &App,
    text: &Text,
    p: &mut Painter,
    l: &Layout,
    total: usize,
    working: usize,
    unknown: usize,
) {
    let tk = app.tk();
    let hx = l.cards[0].x();
    suite::crab_mark(
        p,
        Point::new(hx + 9.0, l.command_bar.y() + 21.0),
        icon_token(9.0),
        tk.accent_ink,
    );
    text.draw(
        p,
        &format!("Crabby {}", app.locale.tr("title")),
        hx + space_token(28.0),
        l.command_bar.y() + 20.0,
        type_token(19.0),
        tk.ink_primary,
    );
    let sub = format!(
        "{total} devices  ·  {working} working  ·  {unknown} unknown  ·  {}",
        app.permission_note
    );
    text.draw(
        p,
        &text.fit(
            &sub,
            type_token(12.5),
            (l.command_bar.x() - hx - space_token(44.0)).max(40.0),
        ),
        hx + space_token(28.0),
        l.command_bar.y() + 40.0,
        type_token(12.5),
        tk.ink_muted,
    );
    // Command pill: locale | accent dot | theme | refresh.
    p.shadow(
        l.command_bar,
        radius_token(20.0),
        elevation::PILL.offset(),
        elevation::PILL.blur,
        Color::BLACK.with_alpha(shadow_alpha::FLOATING),
    );
    if app.theme.is_glass() {
        p.glass_panel(l.command_bar, radius_token(20.0), tk.surface_chrome, 6.0);
    } else {
        p.rounded_rect(l.command_bar, radius_token(20.0), tk.surface_chrome);
    }
    p.border(
        l.command_bar,
        radius_token(20.0),
        stroke::HAIRLINE,
        tk.border,
    );
    let pill_btn = |p: &mut Painter, r: Rect, label: &str, active: bool, slot: (u8, usize)| {
        let fade = app.hover_fades.fade(slot, !active && r.contains(app.hover));
        if active {
            p.rounded_rect(r, radius_token(16.0), tk.accent);
        } else if fade > 0.001 {
            // Shared chrome is dark navy-teal in every theme.
            p.rounded_rect(r, radius_token(16.0), hover_fill(tk.navy, fade));
        }
        text.draw_center(
            p,
            label,
            r.center().x,
            r.center().y + 4.5,
            type_token(12.5),
            // Active pill sits on the accent fill (pale warn
            // when Amber); inactive sits on dark chrome.
            if active { tk.on_accent } else { Color::WHITE },
        );
    };
    pill_btn(
        p,
        l.locale_btn,
        &app.locale.code().to_uppercase(),
        false,
        (1, 16),
    );
    p.circle(l.accent_btn.center(), 9.0, tk.accent);
    p.circle_border(l.accent_btn.center(), 9.0, stroke::RING, tk.border);
    for (i, (label, kind)) in [
        ("Light", ThemeKind::Light),
        ("Dark", ThemeKind::Dark),
        ("Glass", ThemeKind::Glass),
    ]
    .iter()
    .enumerate()
    {
        pill_btn(p, l.theme_btns[i], label, app.theme.kind == *kind, (1, i));
    }
    pill_btn(p, l.refresh_btn, app.locale.tr("refresh"), false, (1, 17));
}

fn draw_toolbar(
    app: &App,
    text: &Text,
    p: &mut Painter,
    l: &Layout,
    visible_n: usize,
    total: usize,
    problems: usize,
) {
    let tk = app.tk();
    let s = l.search;
    let rad = s.height() / 2.0;
    if app.theme.is_glass() {
        p.glass_panel(s, rad, tk.surface_panel, 6.0);
    } else {
        p.rounded_rect(s, rad, tk.surface_panel);
    }
    p.border(s, rad, stroke::HAIRLINE, tk.border);
    p.circle_border(
        Point::new(s.x() + 20.0, s.center().y - 2.0),
        6.0,
        stroke::EMPHASIS,
        tk.ink_faint,
    );
    p.line(
        Point::new(s.x() + 24.5, s.center().y + 2.5),
        Point::new(s.x() + 29.0, s.center().y + 7.0),
        stroke::EMPHASIS,
        tk.ink_faint,
    );
    if app.query.is_empty() {
        text.draw(
            p,
            "Search name, driver, vendor or ID…",
            s.x() + space_token(38.0),
            s.center().y + 5.0,
            type_token(14.0),
            tk.ink_faint,
        );
    } else {
        text.draw(
            p,
            &text.fit(&app.query, type_token(14.0), s.width() - space_token(52.0)),
            s.x() + space_token(38.0),
            s.center().y + 5.0,
            type_token(14.0),
            tk.ink_primary,
        );
    }
    let label = count_label(visible_n, total, app.category, app.problems_only);
    let label_x = s.right() + space_token(16.0);
    let label_max = l.problems_btn.x() - label_x - space_token(12.0);
    if label_max > 60.0 {
        text.draw(
            p,
            &text.fit(&label, type_token(13.0), label_max),
            label_x,
            s.center().y + 5.0,
            type_token(13.0),
            tk.ink_muted,
        );
    }
    // Problems toggle chip (Ctrl+P equivalent, now clickable).
    let pb = l.problems_btn;
    let prad = pb.height() / 2.0;
    p.rounded_rect(
        pb,
        prad,
        if app.problems_only {
            tk.accent_soft
        } else if pb.contains(app.hover) {
            tk.surface_panel2
        } else {
            tk.surface_panel
        },
    );
    p.border(
        pb,
        prad,
        stroke::HAIRLINE,
        if app.problems_only {
            tk.accent
        } else {
            tk.border
        },
    );
    p.circle(
        Point::new(pb.x() + 18.0, pb.center().y),
        4.0,
        if problems > 0 { tk.warn } else { tk.good },
    );
    text.draw(
        p,
        &text.fit(
            &format!("{} ({problems})", app.locale.tr("problems_only")),
            type_token(13.0),
            pb.width() - space_token(36.0),
        ),
        pb.x() + space_token(30.0),
        pb.center().y + 5.0,
        type_token(13.0),
        tk.ink_primary,
    );
    // Rescan: enabled state from the same preflight as the action.
    let devices = app.mgr.devices();
    let rescan_ok = devices
        .first()
        .map(|d| action_block_reason(d, Action::Rescan, app.permission).is_none())
        .unwrap_or_else(|| {
            app.permission >= Action::Rescan.required_permission()
                && platform_block_reason(
                    &Device {
                        id: String::new(),
                        name: String::new(),
                        category: Category::Other,
                        status: Status::Unknown,
                        manufacturer: None,
                        driver: None,
                        bus: String::new(),
                        location: String::new(),
                        sysfs_path: None,
                        properties: Vec::new(),
                    },
                    Action::Rescan,
                )
                .is_none()
        });
    draw_button(
        app,
        text,
        p,
        l.rescan_btn,
        app.locale.tr("rescan"),
        None,
        rescan_ok,
    );
}

fn draw_cards(
    app: &App,
    text: &Text,
    p: &mut Painter,
    l: &Layout,
    counts: (usize, usize, usize, usize),
) {
    let tk = app.tk();
    let (total, working, no_driver, disabled) = counts;
    let pct = |n: usize| {
        if total == 0 {
            "—".to_string()
        } else {
            format!("{}% of devices", n * 100 / total)
        }
    };
    let cards: [(&str, usize, String, Color); 4] = [
        (
            "TOTAL DEVICES",
            total,
            "enumerated this scan".into(),
            tk.navy,
        ),
        ("WORKING", working, pct(working), tk.good),
        ("NO DRIVER", no_driver, pct(no_driver), tk.warn),
        ("DISABLED", disabled, pct(disabled), tk.danger),
    ];
    for (i, (label, n, sub, color)) in cards.iter().enumerate() {
        let r = l.cards[i];
        draw_panel(app, p, r, radius_token(16.0));
        p.rounded_rect(
            Rect::new(r.x() + space_token(16.0), r.y() - 1.5, 22.0, 3.0),
            1.5,
            *color,
        );
        text.draw(
            p,
            label,
            r.x() + space_token(16.0),
            r.y() + 24.0,
            type_token(11.0),
            tk.ink_muted,
        );
        text.draw(
            p,
            &n.to_string(),
            r.x() + space_token(16.0),
            r.y() + 54.0,
            type_token(26.0),
            tk.ink_primary,
        );
        text.draw(
            p,
            &text.fit(sub, type_token(12.0), r.width() - space_token(32.0)),
            r.x() + space_token(16.0),
            r.y() + 72.0,
            type_token(12.0),
            tk.ink_faint,
        );
        p.circle(Point::new(r.right() - 24.0, r.y() + 24.0), 5.0, *color);
    }
}

fn draw_sidebar(app: &App, text: &Text, p: &mut Painter, l: &Layout) {
    let tk = app.tk();
    draw_panel(app, p, l.sidebar, radius_token(16.0));
    text.draw(
        p,
        "CATEGORIES",
        l.sidebar.x() + space_token(16.0),
        l.sidebar.y() + 28.0,
        type_token(12.0),
        tk.ink_muted,
    );
    // Cached counts: no per-frame recount.
    let (rows, total): (Vec<(Option<Category>, String, usize)>, usize) = {
        let c = app.cache.borrow();
        let total: usize = c.category_counts.iter().map(|(_, n)| n).sum();
        let mut rows = vec![(None, app.locale.tr("all_devices").to_string(), total)];
        for (cat, n) in &c.category_counts {
            rows.push((Some(*cat), app.locale.category(*cat).to_string(), *n));
        }
        (rows, total)
    };
    let _ = total;
    for (i, (cat, label, n)) in rows.iter().enumerate() {
        let r = Rect::new(
            l.sidebar.x() + space_token(8.0),
            l.sidebar.y() + 42.0 + i as f32 * cat_row_h(),
            l.sidebar.width() - space_token(16.0),
            cat_row_h() - 4.0,
        );
        if r.bottom() > l.sidebar.bottom() - space_token(8.0) {
            break;
        }
        let selected = app.category == *cat;
        let fade = app
            .hover_fades
            .fade((0, i), !selected && r.contains(app.hover));
        if selected {
            p.rounded_rect(r, radius_token(10.0), tk.accent_soft);
            p.rounded_rect(
                Rect::new(r.x(), r.y() + 6.0, 3.0, r.height() - 12.0),
                1.5,
                tk.accent,
            );
        } else if fade > 0.001 {
            p.rounded_rect(r, radius_token(10.0), hover_fill(tk.surface_panel2, fade));
        }
        category_icon(
            p,
            *cat,
            Point::new(r.x() + 24.0, r.center().y),
            if selected {
                tk.accent_ink
            } else {
                tk.ink_muted
            },
        );
        text.draw(
            p,
            &text.fit(label, type_token(13.5), r.width() - space_token(92.0)),
            r.x() + space_token(46.0),
            r.center().y + 5.0,
            type_token(13.5),
            if selected {
                tk.ink_primary
            } else {
                tk.ink_muted
            },
        );
        let label_n = n.to_string();
        let pw = text.width(&label_n, type_token(12.0)) + space_token(16.0);
        let pill = Rect::new(
            r.right() - space_token(10.0) - pw,
            r.center().y - 11.0,
            pw,
            control_token(22.0),
        );
        p.rounded_rect(pill, radius_token(11.0), tk.surface_panel2);
        text.draw_center(
            p,
            &label_n,
            pill.center().x,
            pill.center().y + 4.5,
            type_token(12.0),
            tk.ink_muted,
        );
    }
}

fn draw_list(app: &App, text: &Text, p: &mut Painter, l: &Layout) {
    let tk = app.tk();
    draw_panel(app, p, l.list, radius_token(16.0));
    let visible_idx: Vec<usize> = app.cache.borrow().visible_idx.clone();
    text.draw(
        p,
        "DEVICES",
        l.list.x() + space_token(16.0),
        l.list.y() + 26.0,
        type_token(12.0),
        tk.ink_muted,
    );
    let shown = format!("{} shown", visible_idx.len());
    text.draw(
        p,
        &shown,
        l.list.right() - space_token(16.0) - text.width(&shown, type_token(12.0)),
        l.list.y() + 26.0,
        type_token(12.0),
        tk.ink_faint,
    );
    if visible_idx.is_empty() {
        let msg = if app.mgr.devices().is_empty() {
            platform_note()
        } else {
            "No devices match your search or category."
        };
        for (i, line) in text
            .wrap(msg, type_token(14.0), l.list.width() - space_token(48.0), 3)
            .iter()
            .enumerate()
        {
            text.draw_center(
                p,
                line,
                l.list.center().x,
                l.list.y() + LIST_HEAD_H + 40.0 + i as f32 * 20.0,
                type_token(14.0),
                tk.ink_muted,
            );
        }
        return;
    }
    let page = page_size(l);
    // Clamp at draw: a resize/filter change can leave scroll
    // past the last full page, drawing a blank tail.
    let scroll = clamped_scroll(app.scroll, visible_idx.len(), page);
    let selected_count = app
        .selected
        .as_deref()
        .map(|sel| app.mgr.devices().iter().filter(|d| d.id == sel).count())
        .unwrap_or(0);
    p.push_clip(Rect::new(
        l.list.x() + 1.0,
        l.list.y() + LIST_HEAD_H,
        l.list.width() - 2.0,
        l.list.height() - LIST_HEAD_H - 4.0,
    ));
    for (i, &idx) in visible_idx.iter().skip(scroll).take(page).enumerate() {
        let Some(dev) = app.mgr.devices().get(idx) else {
            continue;
        };
        let r = Rect::new(
            l.list.x() + space_token(8.0),
            l.list.y() + LIST_HEAD_H + 4.0 + i as f32 * row_h(),
            l.list.width() - space_token(16.0),
            row_h() - 6.0,
        );
        // Duplicate ids: neither row is "the" selected device.
        let selected = app.selected.as_deref() == Some(dev.id.as_str()) && selected_count == 1;
        if selected {
            p.rounded_rect(r, radius_token(12.0), tk.accent_soft);
            p.border(
                r,
                radius_token(12.0),
                stroke::HAIRLINE,
                tk.accent.with_alpha(border_alpha::MEDIUM),
            );
        } else if r.contains(app.hover) {
            p.rounded_rect(r, radius_token(12.0), tk.surface_panel2);
        }
        let chip = Rect::new(r.x() + space_token(10.0), r.center().y - 18.0, 36.0, 36.0);
        p.rounded_rect(
            chip,
            radius_token(10.0),
            if selected {
                tk.accent_soft
            } else {
                tk.surface_panel2
            },
        );
        category_icon(
            p,
            Some(dev.category),
            chip.center(),
            if selected {
                tk.accent_ink
            } else {
                tk.ink_muted
            },
        );
        let pill_w = text.width(dev.status.short_label(), type_token(12.0)) + space_token(26.0);
        let name_max = (r.width() - space_token(64.0) - pill_w - space_token(18.0)).max(40.0);
        text.draw(
            p,
            &text.fit(
                &sanitize_terminal(&dev.display_name(), 96),
                type_token(14.0),
                name_max,
            ),
            r.x() + space_token(58.0),
            r.y() + 22.0,
            type_token(14.0),
            tk.ink_primary,
        );
        // Redacted display fields only: manufacturer/location
        // can quote the serial/MAC the id redaction masks.
        let field =
            |v: &str| sanitize_terminal(&crabby_devmgr::bundle::redacted_display_field(dev, v), 96);
        let sub = match (&dev.manufacturer, &dev.driver) {
            (Some(m), Some(_)) => format!("{}  \u{b7}  driver {}", field(m), dev.display_driver()),
            (Some(m), None) => format!("{}  \u{b7}  {}", field(m), field(&dev.location)),
            (None, Some(_)) => {
                format!(
                    "driver {}  \u{b7}  {}",
                    dev.display_driver(),
                    field(&dev.location)
                )
            }
            (None, None) => field(&dev.location),
        };
        text.draw(
            p,
            &text.fit(&sub, type_token(12.0), name_max),
            r.x() + space_token(58.0),
            r.y() + 41.0,
            type_token(12.0),
            tk.ink_muted,
        );
        draw_status_pill(
            app,
            text,
            p,
            r.right() - space_token(12.0),
            r.center().y,
            dev.status,
        );
    }
    p.pop_clip();
    if visible_idx.len() > page {
        let track = Rect::new(
            l.list.right() - space_token(8.0),
            l.list.y() + LIST_HEAD_H + 6.0,
            4.0,
            l.list.height() - LIST_HEAD_H - space_token(16.0),
        );
        p.rounded_rect(track, 2.0, tk.track);
        let thumb_h = (track.height() * page as f32 / visible_idx.len() as f32).max(28.0);
        let max_scroll = visible_idx.len() - page;
        let frac = scroll.min(max_scroll) as f32 / max_scroll as f32;
        p.rounded_rect(
            Rect::new(
                track.x(),
                track.y() + (track.height() - thumb_h) * frac,
                4.0,
                thumb_h,
            ),
            2.0,
            tk.ink_faint,
        );
    }
}

/// Detail property-row divider Y for a row whose first baseline
/// is `baseline` and whose value wrapped to `value_lines` lines.
/// Rows advance 22px per line-block (16px per extra value line);
/// the divider sits 5px below the last baseline — clear of
/// descenders (~3px) and of the next row's text top (~10px
/// above its baseline). The old `next_baseline - 6` placement
/// struck through the next row's text.
fn detail_divider_y(baseline: f32, value_lines: usize) -> f32 {
    baseline + value_lines.saturating_sub(1) as f32 * 16.0 + 5.0
}

fn draw_detail(app: &App, text: &Text, p: &mut Painter, l: &Layout) {
    let tk = app.tk();
    draw_panel(app, p, l.detail, radius_token(16.0));
    let Some(dev) = app.selected_device() else {
        text.draw_center(
            p,
            "Select a device to see its properties.",
            l.detail.center().x,
            l.detail.y() + 56.0,
            type_token(13.5),
            tk.ink_muted,
        );
        return;
    };
    let x = l.detail.x() + space_token(18.0);
    let inner_w = l.detail.width() - space_token(36.0);
    let chip = Rect::new(x, l.detail.y() + space_token(18.0), 44.0, 44.0);
    p.rounded_rect_gradient(
        chip,
        radius_token(12.0),
        tk.accent.lerp(Color::WHITE, 0.12),
        tk.accent,
    );
    category_icon(p, Some(dev.category), chip.center(), tk.on_accent);
    let name_lines = text.wrap(
        &sanitize_terminal(&dev.display_name(), 128),
        type_token(16.0),
        inner_w - space_token(58.0),
        2,
    );
    for (i, line) in name_lines.iter().enumerate() {
        text.draw(
            p,
            line,
            x + space_token(58.0),
            l.detail.y() + 38.0 + i as f32 * 20.0,
            type_token(16.0),
            tk.ink_primary,
        );
    }
    let cat_y = l.detail.y() + 38.0 + name_lines.len() as f32 * 20.0;
    text.draw(
        p,
        dev.category.label(),
        x + space_token(58.0),
        cat_y,
        type_token(12.5),
        tk.ink_muted,
    );
    draw_status_pill(
        app,
        text,
        p,
        l.detail.right() - space_token(18.0),
        cat_y + 18.0,
        dev.status,
    );
    text.draw(
        p,
        dev.status.label(),
        x,
        cat_y + 22.0,
        type_token(13.0),
        tk.ink_muted,
    );

    // Redacted rows only: display_* for name/id/driver, bundle's
    // redact-before-cap helper for manufacturer/location/keys,
    // and sensitive property values masked whole. Property scan
    // is bounded; the remainder is counted, not cloned per frame.
    let field =
        |v: &str| sanitize_terminal(&crabby_devmgr::bundle::redacted_display_field(dev, v), 256);
    let mut rows: Vec<(String, String)> = vec![
        (
            "Manufacturer".into(),
            dev.manufacturer
                .as_deref()
                .map(&field)
                .unwrap_or_else(|| "\u{2014}".into()),
        ),
        (
            "Driver".into(),
            if dev.driver.is_some() {
                sanitize_terminal(&dev.display_driver(), 256)
            } else {
                "None bound".into()
            },
        ),
        ("Location".into(), field(&dev.location)),
        (
            "Device ID".into(),
            sanitize_terminal(&dev.display_id(), 256),
        ),
    ];
    let total_rows = rows.len() + dev.properties.len();
    rows.extend(dev.properties.iter().take(64).map(|(k, v)| {
        (
            field(k),
            if is_sensitive_property(k) {
                "[redacted]".to_string()
            } else {
                field(v)
            },
        )
    }));
    let rows_top = cat_y + 44.0;
    let diag_h = 124.0;
    let diag_top = l.update_btn.y() - space_token(38.0) - diag_h;
    let rows_bottom = diag_top - space_token(12.0);
    p.push_clip(Rect::new(
        l.detail.x() + 1.0,
        rows_top - space_token(16.0),
        l.detail.width() - 2.0,
        (rows_bottom - rows_top + space_token(16.0)).max(0.0),
    ));
    let mut y = rows_top;
    let mut shown_rows = 0usize;
    for (k, v) in &rows {
        if y > rows_bottom {
            break;
        }
        shown_rows += 1;
        text.draw(
            p,
            &text.fit(k, type_token(12.5), 118.0),
            x,
            y,
            type_token(12.5),
            tk.ink_muted,
        );
        let vlines = text.wrap(v, type_token(12.5), inner_w - 128.0, 2);
        for (i, line) in vlines.iter().enumerate() {
            text.draw(
                p,
                line,
                x + 128.0,
                y + i as f32 * 16.0,
                type_token(12.5),
                tk.ink_primary,
            );
        }
        let divider_y = detail_divider_y(y, vlines.len());
        y += 22.0 + (vlines.len().saturating_sub(1) as f32) * 16.0;
        p.fill_rect(
            Rect::new(x, divider_y, inner_w, 1.0),
            tk.border.with_alpha(border_alpha::SOFT),
        );
    }
    if shown_rows < total_rows {
        text.draw(
            p,
            &format!("+{} more properties not shown", total_rows - shown_rows),
            x,
            rows_bottom,
            type_token(12.5),
            tk.ink_muted,
        );
    }
    p.pop_clip();

    // Diagnosis card (cached diagnose()).
    let diag = app.cached_diagnosis(dev);
    let sev_color = match diag.severity {
        Severity::Ok => tk.good,
        Severity::Info => tk.teal,
        Severity::Warning => tk.warn,
        Severity::Problem => tk.danger,
    };
    let card = Rect::new(x, diag_top, inner_w, diag_h);
    p.rounded_rect(
        card,
        radius_token(14.0),
        sev_color.with_alpha(wash_alpha::CARD),
    );
    p.border(
        card,
        radius_token(14.0),
        stroke::HAIRLINE,
        sev_color.with_alpha(border_alpha::MEDIUM),
    );
    p.rounded_rect(Rect::new(x, diag_top, 4.0, diag_h), 2.0, sev_color);
    text.draw(
        p,
        "DIAGNOSIS",
        x + space_token(14.0),
        diag_top + 22.0,
        type_token(10.5),
        sev_color,
    );
    text.draw(
        p,
        &text.fit(
            &sanitize_terminal(
                &crabby_devmgr::bundle::redacted_display_field(dev, &diag.headline),
                256,
            ),
            type_token(14.0),
            inner_w - space_token(28.0),
        ),
        x + space_token(14.0),
        diag_top + 42.0,
        type_token(14.0),
        tk.ink_primary,
    );
    let mut dy = diag_top + 60.0;
    for line in text.wrap(
        &sanitize_terminal(
            &crabby_devmgr::bundle::redacted_display_field(dev, &diag.detail),
            256,
        ),
        type_token(12.0),
        inner_w - space_token(28.0),
        2,
    ) {
        text.draw(
            p,
            &line,
            x + space_token(14.0),
            dy,
            type_token(12.0),
            tk.ink_muted,
        );
        dy += 16.0;
    }
    text.draw(
        p,
        &text.fit(
            &sanitize_terminal(&diag.driver_update.summary, 256),
            type_token(11.5),
            inner_w - space_token(28.0),
        ),
        x + space_token(14.0),
        diag_top + diag_h - 14.0,
        type_token(11.5),
        tk.ink_faint,
    );

    // Actions (preflight reasons shown, never hidden).
    let toggle = if dev.status == Status::Disabled {
        Action::Enable
    } else {
        Action::Disable
    };
    let dup_block = duplicate_id_block(app.mgr.devices(), &dev.id);
    let toggle_block = dup_block
        .clone()
        .or_else(|| action_block_reason(dev, toggle, app.permission));
    draw_button(
        app,
        text,
        p,
        l.enable_btn,
        toggle.label(),
        Some(if toggle == Action::Enable {
            tk.good
        } else {
            tk.accent
        }),
        toggle_block.is_none(),
    );
    let uninstall_block =
        dup_block.or_else(|| action_block_reason(dev, Action::Uninstall, app.permission));
    let ub = l.uninstall_btn;
    let urad = (ub.height() / 2.0).min(20.0);
    p.rounded_rect(
        ub,
        urad,
        if uninstall_block.is_none() && ub.contains(app.hover) {
            tk.danger.with_alpha(wash_alpha::TINT)
        } else {
            tk.surface_panel
        },
    );
    p.border(
        ub,
        urad,
        stroke::HAIRLINE,
        tk.danger.with_alpha(if uninstall_block.is_none() {
            255
        } else {
            border_alpha::SOFT
        }),
    );
    text.draw_center(
        p,
        "Uninstall device",
        ub.center().x,
        ub.center().y + 5.0,
        type_token(13.5),
        tk.danger.with_alpha(if uninstall_block.is_none() {
            255
        } else {
            ink_alpha::DISABLED
        }),
    );
    let update_block = action_block_reason(dev, Action::UpdateDriver, app.permission);
    if let Some(reason) = toggle_block
        .as_ref()
        .or(uninstall_block.as_ref())
        .or(update_block.as_ref())
    {
        text.draw(
            p,
            &text.fit(reason, type_token(11.5), inner_w),
            x,
            l.update_btn.y() - 10.0,
            type_token(11.5),
            tk.ink_faint,
        );
    }
    draw_button(
        app,
        text,
        p,
        l.update_btn,
        "Update driver",
        None,
        update_block.is_none(),
    );
}

fn draw_status_bar(app: &App, text: &Text, p: &mut Painter, l: &Layout) {
    let tk = app.tk();
    let r = l.status_bar;
    let rad = r.height() / 2.0;
    if app.theme.is_glass() {
        p.glass_panel(r, rad, tk.surface_chrome, 6.0);
    } else {
        p.rounded_rect(r, rad, tk.surface_chrome);
    }
    p.border(r, rad, stroke::HAIRLINE, tk.border);
    p.circle(Point::new(r.x() + 20.0, r.center().y), 4.0, tk.teal);
    let hint = if app.status.is_empty() {
        "Type to search · Up/Down select".to_string()
    } else {
        app.status.clone()
    };
    let keys = "F5 Refresh · Ctrl+P Problems · Ctrl+E Export · Ctrl+Z Undo";
    let keys_w = text.width(keys, type_token(12.0));
    let show_keys = r.width() > keys_w + 420.0;
    let max = if show_keys {
        r.width() - keys_w - space_token(72.0)
    } else {
        r.width() - space_token(48.0)
    };
    // Status bar sits on shared chrome (dark navy-teal in every
    // theme), so its labels are white, not the content ink tokens.
    text.draw(
        p,
        &text.fit(&hint, type_token(13.0), max.max(40.0)),
        r.x() + space_token(34.0),
        r.center().y + 5.0,
        type_token(13.0),
        Color::WHITE,
    );
    if show_keys {
        text.draw(
            p,
            keys,
            r.right() - space_token(20.0) - keys_w,
            r.center().y + 4.5,
            type_token(12.0),
            Color::WHITE.with_alpha(ink_alpha::SIDEBAR_MUTED),
        );
    }
}

fn draw_state(app: &App, text: &Text, p: &mut Painter, l: &Layout) {
    let tk = app.tk();
    let r = l.list;
    p.rounded_rect(r, radius_token(16.0), tk.surface_bg_bottom);
    p.border(r, radius_token(16.0), stroke::HAIRLINE, tk.border);
    let (title, body) = match app.ui_state {
        DevmgrUiState::Loading => ("Scanning devices…", "Enumerating hardware and drivers."),
        DevmgrUiState::Empty => (
            "No devices found",
            "Attach hardware or check permissions, then Refresh.",
        ),
        DevmgrUiState::Error => (
            "Could not read devices",
            if app.status.is_empty() {
                "The device inventory failed. Refresh to retry."
            } else {
                &app.status
            },
        ),
        DevmgrUiState::Ready => return,
    };
    if app.ui_state == DevmgrUiState::Loading {
        for i in 0..3 {
            p.circle(
                Point::new(r.center().x - 18.0 + i as f32 * 18.0, r.center().y - 44.0),
                5.0,
                if i == 1 { tk.accent } else { tk.track },
            );
        }
    } else {
        category_icon(
            p,
            None,
            Point::new(r.center().x, r.center().y - 44.0),
            tk.ink_faint,
        );
    }
    text.draw_center(
        p,
        title,
        r.center().x,
        r.center().y + 2.0,
        type_token(18.0),
        tk.ink_primary,
    );
    text.draw_center(
        p,
        &text.fit(body, type_token(13.0), r.width() - space_token(80.0)),
        r.center().x,
        r.center().y + 26.0,
        type_token(13.0),
        tk.ink_muted,
    );
    draw_button(
        app,
        text,
        p,
        l.state_btn,
        app.locale.tr("refresh"),
        Some(tk.accent),
        true,
    );
}

fn draw_confirm(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32, state: &ConfirmState) {
    let tk = app.tk();
    let action = state.action;
    // Dim the chrome; the dialog itself is fully opaque in every theme.
    p.fill_rect(
        Rect::new(0.0, 0.0, w, h),
        Color::BLACK.with_alpha(scrim_alpha::MEDIUM),
    );
    let d = dialog_rect(w, h);
    p.shadow(
        d,
        radius_token(16.0),
        elevation::DIALOG.offset(),
        elevation::DIALOG.blur,
        Color::BLACK.with_alpha(shadow_alpha::DIALOG),
    );
    // Opaque content surface from the shared palette.
    let surface = tk.surface_panel2;
    p.rounded_rect(d, radius_token(16.0), surface);
    p.border(d, radius_token(16.0), stroke::HAIRLINE, tk.border);
    // Identity comes from the snapshot the confirmation was issued
    // for, sanitized: the dialog must name the exact device (name,
    // id and location), not whatever the list now shows.
    let dev_name = state.snapshot.display_name();
    text.draw(
        p,
        &format!("{}?", action.label()),
        d.x() + space_token(24.0),
        d.y() + 42.0,
        type_token(19.0),
        tk.ink_primary,
    );
    let body = match action {
        Action::Disable => format!(
            "Disabling {dev_name} stops it working immediately. You can enable it again here, or undo with Ctrl+Z."
        ),
        Action::Uninstall => format!(
            "Uninstalling {dev_name} removes it from the system until the next hardware scan or restart. This needs administrator permission. Undo rescans the bus."
        ),
        _ => format!("Apply {} to {dev_name}?", action.label()),
    };
    for (i, line) in text
        .wrap(&body, type_token(14.0), d.width() - space_token(48.0), 3)
        .iter()
        .enumerate()
    {
        text.draw(
            p,
            line,
            d.x() + space_token(24.0),
            d.y() + 72.0 + i as f32 * 20.0,
            type_token(14.0),
            tk.ink_muted,
        );
    }
    // Identity lines wrap the redacted display id/location
    // (never the raw serial, never fit-truncated).
    let id_line = format!("ID: {}", state.snapshot.display_id());
    for (i, line) in text
        .wrap(&id_line, type_token(12.5), d.width() - space_token(48.0), 2)
        .iter()
        .enumerate()
    {
        text.draw(
            p,
            line,
            d.x() + space_token(24.0),
            d.y() + 148.0 + i as f32 * 16.0,
            type_token(12.5),
            tk.ink_muted,
        );
    }
    let loc_line = format!("Location: {}", state.snapshot.display_location());
    for (i, line) in text
        .wrap(
            &loc_line,
            type_token(12.5),
            d.width() - space_token(48.0),
            2,
        )
        .iter()
        .enumerate()
    {
        text.draw(
            p,
            line,
            d.x() + space_token(24.0),
            d.y() + 182.0 + i as f32 * 16.0,
            type_token(12.5),
            tk.ink_muted,
        );
    }
    if w < DIALOG_MIN_W || h < DIALOG_MIN_H {
        text.draw(
            p,
            "Window too small: enlarge it to confirm.",
            d.x() + space_token(24.0),
            d.y() + 222.0,
            type_token(12.5),
            tk.danger,
        );
    }
    let (cancel, confirm) = dialog_buttons(d);
    draw_button(app, text, p, cancel, "Cancel", None, true);
    draw_button(
        app,
        text,
        p,
        confirm,
        action.label(),
        Some(if action == Action::Uninstall {
            tk.danger
        } else {
            tk.accent
        }),
        true,
    );
}

// ---------- input (hit_* region functions) ----------
/// hit_toolbar: command pill + toolbar + cards. Returns true if consumed.
fn hit_toolbar(app: &mut App, l: &Layout, pt: Point) -> bool {
    if l.locale_btn.contains(pt) {
        app.locale = match app.locale {
            Locale::En => Locale::Fr,
            Locale::Fr => Locale::De,
            Locale::De => Locale::Es,
            Locale::Es => Locale::En,
        };
        app.save_prefs();
        return true;
    }
    if l.accent_btn.contains(pt) {
        app.accent = app.accent.next();
        return true;
    }
    for (i, kind) in [ThemeKind::Light, ThemeKind::Dark, ThemeKind::Glass]
        .iter()
        .enumerate()
    {
        if l.theme_btns[i].contains(pt) {
            if app.theme.kind != *kind {
                app.theme = suite::theme_for(*kind);
                app.save_prefs();
            }
            return true;
        }
    }
    if l.refresh_btn.contains(pt) {
        app.ui_state = DevmgrUiState::Ready;
        app.refresh();
        return true;
    }
    if l.problems_btn.contains(pt) {
        app.toggle_problems();
        return true;
    }
    if l.rescan_btn.contains(pt) {
        app.request_action(Action::Rescan);
        return true;
    }
    false
}

fn click(app: &mut App, x: f32, y: f32, w: f32, h: f32) {
    let pt = Point::new(x, y);
    // Any click is an intervening action for an armed undo.
    app.disarm_undo();
    // Modal confirmation captures all clicks.
    if app.confirm.is_some() {
        let (cancel, confirm) = dialog_buttons(dialog_rect(w, h));
        if cancel.contains(pt) {
            app.cancel_confirm();
        } else if confirm.contains(pt) {
            app.attempt_confirm(Instant::now(), w, h);
        }
        return;
    }
    let l = layout_content(w, h);
    app.page = page_size(&l);
    if hit_toolbar(app, &l, pt) {
        return;
    }
    // Forced-state overlay: its Refresh button is live.
    if app.ui_state != DevmgrUiState::Ready && l.state_btn.contains(pt) {
        app.ui_state = DevmgrUiState::Ready;
        app.refresh();
        return;
    }
    // Sidebar categories (cached counts, same rows as drawn).
    if l.sidebar.contains(pt) {
        app.ensure_cache();
        let mut cats: Vec<Option<Category>> = vec![None];
        cats.extend(
            app.cache
                .borrow()
                .category_counts
                .iter()
                .map(|(c, _)| Some(*c)),
        );
        // Only the drawn row rect is clickable: x margins and
        // the 4px inter-row gap select nothing.
        let in_x =
            x >= l.sidebar.x() + space_token(8.0) && x < l.sidebar.right() - space_token(8.0);
        let idx = in_x
            .then(|| row_at(y - l.sidebar.y() - 42.0, cat_row_h(), cat_row_h() - 4.0))
            .flatten();
        if let Some(idx) = idx {
            let row_bottom = l.sidebar.y() + 42.0 + (idx as f32 + 1.0) * cat_row_h() - 4.0;
            if row_bottom <= l.sidebar.bottom() - space_token(8.0) {
                if let Some(cat) = cats.get(idx) {
                    if app.category != *cat {
                        app.category = *cat;
                        app.scroll = 0;
                        app.reconcile_selection();
                        app.save_prefs();
                    }
                }
            }
        }
        return;
    }
    // Detail actions. Disabled buttons still route here so the
    // preflight reason lands in the status line; request_action
    // refuses before any confirmation dialog.
    if app.selected_device().is_some() {
        if l.enable_btn.contains(pt) {
            let toggle = if app.selected_device().map(|d| d.status) == Some(Status::Disabled) {
                Action::Enable
            } else {
                Action::Disable
            };
            app.request_action(toggle);
            return;
        }
        if l.uninstall_btn.contains(pt) {
            app.request_action(Action::Uninstall);
            return;
        }
        if l.update_btn.contains(pt) {
            app.request_action(Action::UpdateDriver);
            return;
        }
    }
    // Device list (cached visible indices, same rows as drawn).
    if l.list.contains(pt) {
        // Drawn row rect only: x margins/scrollbar and the 6px
        // inter-row gap select nothing; scroll clamped exactly
        // as draw clamps it, so hit rows match drawn rows.
        let in_x = x >= l.list.x() + space_token(8.0) && x < l.list.right() - space_token(8.0);
        let Some(row) = in_x
            .then(|| row_at(y - l.list.y() - LIST_HEAD_H - 4.0, row_h(), row_h() - 6.0))
            .flatten()
        else {
            return;
        };
        if row >= page_size(&l) {
            return;
        }
        app.ensure_cache();
        let scroll = clamped_scroll(
            app.scroll,
            app.cache.borrow().visible_idx.len(),
            page_size(&l),
        );
        app.scroll = scroll;
        let idx = scroll + row;
        let dev_idx = app.cache.borrow().visible_idx.get(idx).copied();
        if let Some(dev) = dev_idx.and_then(|i| app.mgr.devices().get(i)) {
            app.selected = Some(dev.id.clone());
            app.confirm = None;
            app.disarm_undo();
        }
    }
}

fn theme_from(choice: ThemeChoice) -> Theme {
    match choice {
        ThemeChoice::Light => suite::theme_for(ThemeKind::Light),
        ThemeChoice::Dark => suite::theme_for(ThemeKind::Dark),
        ThemeChoice::Glass => suite::theme_for(ThemeKind::Glass),
    }
}

/// Write to stdout; broken pipe is a quiet success, any other
/// failure (e.g. /dev/full) is reported so the caller exits
/// nonzero instead of claiming output was produced.
fn print_stdout(text: &str) -> bool {
    use std::io::Write as _;
    let mut out = std::io::stdout().lock();
    match out.write_all(text.as_bytes()).and_then(|_| out.flush()) {
        Ok(()) => true,
        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => true,
        Err(_) => false,
    }
}
fn print_stderr(text: &str) {
    use std::io::Write as _;
    let _ = std::io::stderr().lock().write_all(text.as_bytes());
}

fn print_once(args: &Args) -> bool {
    // Same search caps as the GUI: an over-cap query is refused,
    // not processed at unbounded size in once/export mode.
    if !search_within_caps(&args.search) {
        print_stderr(&format!(
            "crabby-devmgr: search refused: over {SEARCH_MAX_CHARS} characters or {SEARCH_MAX_TOKENS} words\n"
        ));
        return false;
    }
    let mgr = DeviceManager::system();
    let filter = DeviceFilter {
        category: args.category,
        status: None,
        query: args.search.clone(),
    };
    let vis: Vec<&Device> = mgr
        .list_devices(&filter)
        .into_iter()
        .filter(|d| !args.problems_only || is_problem(d))
        .collect();
    if let Some(kind) = &args.export {
        if vis.len() < mgr.devices().len() {
            print_stderr(&format!(
                "crabby-devmgr: export is filtered: {} of {} devices\n",
                vis.len(),
                mgr.devices().len()
            ));
        }
        // Unfiltered export borrows the inventory; only a
        // filtered subset needs owned copies for the slice API.
        if vis.len() == mgr.devices().len() {
            return print_stdout(&if kind == "csv" {
                export_csv(mgr.devices())
            } else {
                export_text(mgr.devices())
            });
        }
        let owned: Vec<Device> = vis.iter().map(|d| (*d).clone()).collect();
        return print_stdout(&if kind == "csv" {
            export_csv(&owned)
        } else {
            export_text(&owned)
        });
    }
    if args.json {
        return print_stdout(&format!("{}\n", devices_to_json(&vis)));
    }
    let mut out = format!(
        "Crabby Device Manager — {} devices ({} shown). {}\n",
        mgr.devices().len(),
        vis.len(),
        platform_note()
    );
    let mut current: Option<Category> = None;
    for dev in &vis {
        if current != Some(dev.category) {
            current = Some(dev.category);
            out.push_str(&format!("\n{}\n", dev.category.label()));
        }
        out.push_str(&once_line(dev));
        out.push('\n');
    }
    print_stdout(&out)
}

fn render_png(app: &mut App, text: &Text, path: &str) {
    // Render-QA env (diskmgr pattern): size + forced state.
    if let Some(v) = env_var("CRABBY_DEVMGR_RENDER_STATE") {
        app.ui_state = match v {
            Ok(v) if v.is_empty() => DevmgrUiState::Ready,
            Ok(v) if v == "empty" => DevmgrUiState::Empty,
            Ok(v) if v == "error" => DevmgrUiState::Error,
            Ok(v) if v == "loading" => DevmgrUiState::Loading,
            _ => {
                print_stderr(
                    "crabby-devmgr: CRABBY_DEVMGR_RENDER_STATE value is not a known state\n",
                );
                std::process::exit(2);
            }
        };
        if app.ui_state == DevmgrUiState::Error && app.status.is_empty() {
            app.status = "inventory read failed (render QA)".into();
        }
    }
    let (w, h) = match env_var("CRABBY_DEVMGR_RENDER_SIZE") {
        Some(Ok(v)) if !v.is_empty() => parse_render_size(&v).unwrap_or_else(|| {
            print_stderr(
                "crabby-devmgr: CRABBY_DEVMGR_RENDER_SIZE must be WxH within 900x600..3840x2160\n",
            );
            std::process::exit(2);
        }),
        Some(Ok(_)) | None => (1240, 780),
        Some(Err(())) => {
            print_stderr("crabby-devmgr: CRABBY_DEVMGR_RENDER_SIZE is not valid UTF-8\n");
            std::process::exit(2);
        }
    };
    let mut fb = Framebuffer::new(w, h);
    draw(app, text, &mut fb, w as f32, h as f32, 1.0);
    let png = encode_png_argb(fb.pixels(), w, h);
    if let Err(e) = write_render_png(path, &png) {
        // The library error may embed the destination path; sanitize
        // the whole line so a hostile path cannot inject terminal
        // escapes or extra lines into stderr.
        print_stderr(&format!("crabby-devmgr: {}\n", sanitize_terminal(&e, 512)));
        std::process::exit(1);
    }
    if !print_stdout(&format!("{}\n", render_success_line(path, w, h))) {
        std::process::exit(1);
    }
}

fn env_var(name: &str) -> Option<Result<String, ()>> {
    std::env::var_os(name).map(|v| v.into_string().map_err(|_| ()))
}

fn main() {
    let argv = match utf8_args(std::env::args_os().skip(1)) {
        Ok(a) => a,
        Err(e) => {
            print_stderr(&format!("crabby-devmgr: {}\n", sanitize_terminal(&e, 512)));
            std::process::exit(2);
        }
    };
    let args = match parse_args(argv.into_iter()) {
        Ok(a) => a,
        Err(e) => {
            print_stderr(&format!("crabby-devmgr: {}\n", sanitize_terminal(&e, 512)));
            std::process::exit(2);
        }
    };
    // CLI/env mode conflicts are usage errors (exit 2), decided
    // before any mode runs; see validate_modes for the matrix.
    let resolved = match validate_modes(
        &args,
        env_var("CRABBY_DEVMGR_RENDER"),
        env_var("CRABBY_DEVMGR_THEME"),
    ) {
        Ok(r) => r,
        Err(e) => {
            print_stderr(&format!("crabby-devmgr: {}\n", sanitize_terminal(&e, 512)));
            std::process::exit(2);
        }
    };
    match &resolved.mode {
        Mode::Help => {
            if !print_stdout(HELP) {
                std::process::exit(1);
            }
            return;
        }
        Mode::Once => {
            if !print_once(&args) {
                std::process::exit(1);
            }
            return;
        }
        Mode::Render(_) | Mode::Gui => {}
    }
    // Screenshot renders are hermetic: explicit args only, never the
    // operator's saved prefs (theme/locale/category/problems filter).
    let rendering = matches!(resolved.mode, Mode::Render(_));
    let prefs = if rendering {
        Prefs::default()
    } else {
        Prefs::load()
    };
    let choice = resolved
        .theme
        .or_else(|| parse_theme(&prefs.theme))
        .unwrap_or(ThemeChoice::Glass);
    let locale = args.locale.unwrap_or(prefs.locale);
    let mut app = App::with_locale(
        theme_from(choice),
        args.search.clone(),
        args.category.or(prefs.category),
        locale,
        args.problems_only || prefs.problems_only,
    );
    // Accent token (GUI/render only; validated, never echoed).
    // Shared appearance.accent seeds; per-app env wins.
    app.accent = AccentChoice::from_shared(crabby_suite_ui::load_shared_accent());
    match env_var("CRABBY_DEVMGR_ACCENT") {
        None => {}
        Some(Ok(v)) if v.is_empty() => {}
        Some(Ok(v)) => match AccentChoice::parse(&v) {
            Some(a) => app.accent = a,
            None => {
                print_stderr("crabby-devmgr: CRABBY_DEVMGR_ACCENT value is not a known accent\n");
                std::process::exit(2);
            }
        },
        Some(Err(())) => {
            print_stderr("crabby-devmgr: CRABBY_DEVMGR_ACCENT is not valid UTF-8\n");
            std::process::exit(2);
        }
    }
    let text = if rendering {
        Text::load_hermetic()
    } else {
        Text::load()
    };

    if let Mode::Render(path) = &resolved.mode {
        render_png(&mut app, &text, path);
        return;
    }

    let config = WindowConfig {
        title: "Crabby Device Manager".into(),
        width: 1180,
        height: 740,
    };
    let mut window = match create_window(&config) {
        Ok(w) => w,
        Err(e) => {
            print_stderr(&format!(
                "crabby-devmgr: {}\n",
                sanitize_terminal(&e.to_string(), 512)
            ));
            std::process::exit(1);
        }
    };
    let (mut w, mut h) = window.size();
    // Shared FramePacer (motion.* token) coalesces redraw bursts
    // (hover/wheel floods) to the display rate; two retained
    // framebuffers + DamageSet present only changed regions.
    let mut pacer = suite::motion::frame_pacer();
    pacer.request_redraw();
    let mut front = Framebuffer::new(1, 1);
    let mut back = Framebuffer::new(1, 1);
    let mut hover_last_tick = Instant::now();
    let mut hover_prev = app.hover;
    loop {
        let mut dirty = false;
        app.page = page_size(&layout_content(w as f32, h as f32));
        // Expiry with no following event must still redraw, or
        // the cancelled dialog stays on screen indefinitely.
        let expired = app.expire_pending(Instant::now());
        if expired {
            dirty = true;
        }
        // Advance hover fades; while animating keep redrawing
        // (diff-present confines the present to the changed
        // neighbourhood around hover_prev/app.hover) and cap
        // the wait at the frame interval.
        let hover_animating = app
            .hover_fades
            .tick(hover_last_tick.elapsed().as_secs_f32());
        hover_last_tick = Instant::now();
        if hover_animating {
            let _ = hover_prev;
            dirty = true;
        }
        // Sleep until the next frame is due (capped so confirmation
        // expiry is still noticed with no following event).
        let mut wait = pacer
            .wait_duration(Instant::now())
            .unwrap_or(TICK_WAKEUP_CAP)
            .min(TICK_WAKEUP_CAP);
        if hover_animating {
            wait = wait.min(suite::motion::FRAME_INTERVAL);
        }
        let event = window.next_event(wait);
        if event.is_some() {
            dirty = true;
        }
        match event {
            Some(Event::Close) => break,
            Some(Event::Resize { width, height }) => {
                w = width;
                h = height;
            }
            Some(Event::MouseMove { x, y, .. }) => {
                hover_prev = app.hover;
                app.hover = Point::new(x as f32, y as f32);
            }
            Some(Event::MouseDown {
                x,
                y,
                button: MouseButton::Left,
                ..
            }) => click(&mut app, x as f32, y as f32, w as f32, h as f32),
            Some(Event::MouseDown { .. }) => app.disarm_undo(),
            Some(Event::Wheel { delta_y, .. }) => {
                if app.confirm.is_none() {
                    app.disarm_undo();
                    let page = page_size(&layout_content(w as f32, h as f32));
                    let n = app.visible().len();
                    let step = (delta_y * 3.0).round() as i32;
                    app.scroll =
                        clamped_scroll((app.scroll as i32 + step).max(0) as usize, n, page);
                }
            }
            Some(Event::Text(s)) => {
                if app.confirm.is_none() {
                    app.apply_search_text(&s);
                }
            }
            Some(Event::Key {
                key,
                pressed: true,
                modifiers,
            }) => {
                let page = page_size(&layout_content(w as f32, h as f32));
                // Confirmation is modal for keyboard too: refresh/
                // undo/export must not change state under the dialog.
                // Enter confirms only unmodified (no Ctrl/Alt/Shift/
                // Meta chord can confirm by accident).
                if app.confirm.is_some() {
                    match key {
                        Key::Escape => app.cancel_confirm(),
                        Key::Enter
                            if !modifiers.shift
                                && !modifiers.ctrl
                                && !modifiers.alt
                                && !modifiers.meta =>
                        {
                            app.attempt_confirm(Instant::now(), w as f32, h as f32)
                        }
                        _ => dirty = false,
                    }
                } else if matches!(key, Key::Char('z')) && primary_only(modifiers) {
                    app.undo();
                } else {
                    // Any other key is intervening for an armed undo.
                    app.disarm_undo();
                    // Plain keys act only without Ctrl/Alt/Meta:
                    // Ctrl+Down/F5/Escape must not move/refresh/clear.
                    let plain = !modifiers.ctrl && !modifiers.alt && !modifiers.meta;
                    match key {
                        Key::Escape if plain => {
                            let had_category = app.category.is_some();
                            app.query.clear();
                            app.category = None;
                            app.scroll = 0;
                            app.reconcile_selection();
                            if had_category {
                                app.save_prefs();
                            }
                        }
                        Key::Backspace if plain => app.search_backspace(),
                        Key::Down if plain => app.move_selection(1, page),
                        Key::Up if plain => app.move_selection(-1, page),
                        Key::PageDown if plain => app.move_selection(page as i32, page),
                        Key::PageUp if plain => app.move_selection(-(page as i32), page),
                        Key::Home if plain => {
                            app.scroll = 0;
                            app.move_selection(-(app.visible().len() as i32), page);
                        }
                        Key::End if plain => {
                            let n = app.visible().len();
                            app.move_selection(n as i32, page);
                        }
                        Key::F(5) if plain => app.refresh(),
                        Key::Char('r') if primary_only(modifiers) => app.refresh(),
                        Key::Char('p') if primary_only(modifiers) => app.toggle_problems(),
                        Key::Char('e') if primary_only(modifiers) => app.export_inventory(),
                        _ => dirty = false,
                    }
                }
            }
            _ => {}
        }
        if dirty {
            pacer.request_redraw();
        }
        if pacer.take_due(Instant::now()) {
            let scale = window.scale_factor();
            let (pw, ph) = (
                ((w as f32 * scale) as u32).max(1),
                ((h as f32 * scale) as u32).max(1),
            );
            if back.width() != pw || back.height() != ph {
                back = Framebuffer::new(pw, ph);
            }
            draw(&app, &text, &mut back, w as f32, h as f32, scale);
            // invalidate_region: present only the damaged bounding
            // region; an identical frame presents nothing.
            let damage = back.compute_damage(&front);
            if let Some(region) = damage
                .bounding_rect()
                .and_then(|r| r.to_present_region(pw, ph))
            {
                window.present_region(back.pixels(), pw, ph, region);
            }
            std::mem::swap(&mut front, &mut back);
        }
    }
}

#[cfg(test)]
mod resume1_tests {
    use super::*;

    fn dev(id: &str, status: Status) -> Device {
        Device {
            id: id.into(),
            name: format!("Device {id}"),
            category: Category::Network,
            status,
            manufacturer: Some("Acme".into()),
            driver: Some("e1000e".into()),
            bus: "pci".into(),
            location: "PCI bus 0".into(),
            sysfs_path: None,
            properties: vec![],
        }
    }

    fn args() -> Args {
        Args::default()
    }

    #[test]
    fn mode_conflicts_are_usage_errors_without_echoing_values() {
        // --render vs once-family/help
        for mut a in [
            Args {
                once: true,
                ..args()
            },
            Args {
                json: true,
                ..args()
            },
            Args {
                export: Some("csv".into()),
                ..args()
            },
        ] {
            a.render = Some("secret-path.png".into());
            let e = validate_modes(&a, None, None).unwrap_err();
            assert!(!e.contains("secret-path"), "{e}");
        }
        let a = Args {
            help: true,
            render: Some("x.png".into()),
            ..args()
        };
        assert!(validate_modes(&a, None, None).is_err());
        // env render counts as render mode for conflicts
        let a = Args {
            once: true,
            ..args()
        };
        assert!(validate_modes(&a, Some(Ok("x.png".into())), None).is_err());
        let a = Args {
            help: true,
            ..args()
        };
        assert!(validate_modes(&a, Some(Ok("x.png".into())), None).is_err());
        // --export vs --json
        let a = Args {
            json: true,
            export: Some("csv".into()),
            ..args()
        };
        assert!(validate_modes(&a, None, None).is_err());
        // inapplicable theme/locale with once-family
        for a in [
            Args {
                once: true,
                theme: Some(ThemeChoice::Dark),
                ..args()
            },
            Args {
                json: true,
                locale: Some(Locale::Fr),
                ..args()
            },
            Args {
                export: Some("text".into()),
                theme: Some(ThemeChoice::Light),
                ..args()
            },
        ] {
            assert!(validate_modes(&a, None, None).is_err(), "{a:?}");
        }
        // help is exclusive
        let a = Args {
            help: true,
            search: "q".into(),
            ..args()
        };
        assert!(validate_modes(&a, None, None).is_err());
    }

    #[test]
    fn mode_matrix_accepts_coherent_combinations() {
        // GUI with theme/locale/search/category/problems
        let a = Args {
            theme: Some(ThemeChoice::Dark),
            locale: Some(Locale::De),
            search: "eth".into(),
            category: Some(Category::Network),
            problems_only: true,
            ..args()
        };
        let r = validate_modes(&a, None, None).unwrap();
        assert_eq!(r.mode, Mode::Gui);
        assert_eq!(r.theme, Some(ThemeChoice::Dark));
        // render with theme/locale/filters (initial view)
        let a = Args {
            render: Some("x.png".into()),
            theme: Some(ThemeChoice::Light),
            locale: Some(Locale::Fr),
            search: "eth".into(),
            ..args()
        };
        assert_eq!(
            validate_modes(&a, None, None).unwrap().mode,
            Mode::Render("x.png".into())
        );
        // once-family with filters; json/export imply once
        for a in [
            Args {
                once: true,
                search: "q".into(),
                problems_only: true,
                ..args()
            },
            Args {
                json: true,
                ..args()
            },
            Args {
                export: Some("csv".into()),
                ..args()
            },
        ] {
            assert_eq!(validate_modes(&a, None, None).unwrap().mode, Mode::Once);
        }
        assert_eq!(
            validate_modes(
                &Args {
                    help: true,
                    ..args()
                },
                None,
                None
            )
            .unwrap()
            .mode,
            Mode::Help
        );
        // CLI render overrides env render path
        let a = Args {
            render: Some("cli.png".into()),
            ..args()
        };
        assert_eq!(
            validate_modes(&a, Some(Ok("env.png".into())), None)
                .unwrap()
                .mode,
            Mode::Render("cli.png".into())
        );
    }

    #[test]
    fn env_render_and_theme_validation() {
        // empty / non-UTF-8 env render: error, never GUI
        assert!(validate_modes(&args(), Some(Ok(String::new())), None).is_err());
        assert!(validate_modes(&args(), Some(Err(())), None).is_err());
        // invalid env theme where a theme applies: error, no echo
        let e = validate_modes(&args(), None, Some(Ok("SECRETTHEME".into()))).unwrap_err();
        assert!(!e.contains("SECRETTHEME"), "{e}");
        assert!(validate_modes(&args(), None, Some(Err(()))).is_err());
        assert!(validate_modes(&args(), None, Some(Ok(String::new()))).is_err());
        // valid env theme resolves; --theme overrides (env not validated)
        let r = validate_modes(&args(), None, Some(Ok("dark".into()))).unwrap();
        assert_eq!(r.theme, Some(ThemeChoice::Dark));
        let a = Args {
            theme: Some(ThemeChoice::Light),
            ..args()
        };
        let r = validate_modes(&a, None, Some(Ok("bogus".into()))).unwrap();
        assert_eq!(r.theme, Some(ThemeChoice::Light));
        // env theme is ambient/inapplicable for once-family and help
        let a = Args {
            once: true,
            ..args()
        };
        assert!(validate_modes(&a, None, Some(Ok("bogus".into()))).is_ok());
        let a = Args {
            help: true,
            ..args()
        };
        assert!(validate_modes(&a, None, Some(Ok("bogus".into()))).is_ok());
    }

    fn confirm_state(opened: Instant) -> ConfirmState {
        ConfirmState {
            action: Action::Disable,
            global: false,
            snapshot: DeviceSnapshot::of(&dev("pci:1", Status::Working)),
            opened_at: opened,
            deadline: opened + CONFIRM_TTL,
        }
    }

    #[test]
    fn confirm_decision_debounce_expiry_mismatch_size_blocked() {
        let opened = Instant::now();
        let state = confirm_state(opened);
        let cur = dev("pci:1", Status::Working);
        let ready = opened + CONFIRM_DEBOUNCE + Duration::from_millis(1);
        assert_eq!(
            confirm_decision(&state, ready, 1180.0, 740.0, Some(&cur), false),
            ConfirmDecision::Execute
        );
        // in-flight click/Enter right after opening is ignored
        assert_eq!(
            confirm_decision(&state, opened, 1180.0, 740.0, Some(&cur), false),
            ConfirmDecision::IgnoreDebounce
        );
        // expired cancels
        assert_eq!(
            confirm_decision(
                &state,
                opened + CONFIRM_TTL,
                1180.0,
                740.0,
                Some(&cur),
                false
            ),
            ConfirmDecision::CancelExpired
        );
        // identity drift (status/driver/location/name/bus) or gone cancels
        let mut changed = cur.clone();
        changed.status = Status::Disabled;
        assert_eq!(
            confirm_decision(&state, ready, 1180.0, 740.0, Some(&changed), false),
            ConfirmDecision::CancelMismatch
        );
        let mut changed = cur.clone();
        changed.driver = Some("other".into());
        assert_eq!(
            confirm_decision(&state, ready, 1180.0, 740.0, Some(&changed), false),
            ConfirmDecision::CancelMismatch
        );
        assert_eq!(
            confirm_decision(&state, ready, 1180.0, 740.0, None, false),
            ConfirmDecision::CancelMismatch
        );
        // too-small window refuses (dialog not fully visible)
        assert_eq!(
            confirm_decision(&state, ready, DIALOG_MIN_W - 1.0, 740.0, Some(&cur), false),
            ConfirmDecision::RefuseTooSmall
        );
        assert_eq!(
            confirm_decision(&state, ready, 1180.0, DIALOG_MIN_H - 1.0, Some(&cur), false),
            ConfirmDecision::RefuseTooSmall
        );
        // preflight block cancels
        assert_eq!(
            confirm_decision(&state, ready, 1180.0, 740.0, Some(&cur), true),
            ConfirmDecision::CancelBlocked
        );
    }

    #[test]
    fn undo_decision_arm_rearm_execute() {
        let now = Instant::now();
        let target = UndoTarget {
            inverse: Some(Action::Disable),
            id: Some("pci:1".into()),
            name: "NIC".into(),
        };
        assert_eq!(undo_decision(None, &target, now, true), UndoDecision::Arm);
        let arm = UndoArm {
            target: target.clone(),
            deadline: now + UNDO_ARM_TTL,
        };
        assert_eq!(
            undo_decision(Some(&arm), &target, now, true),
            UndoDecision::Execute
        );
        // expired arm re-arms instead of executing
        assert_eq!(
            undo_decision(Some(&arm), &target, now + UNDO_ARM_TTL, true),
            UndoDecision::Rearm
        );
        // arm aimed at another target re-arms
        let other = UndoTarget {
            inverse: Some(Action::Disable),
            id: Some("pci:2".into()),
            name: "GPU".into(),
        };
        assert_eq!(
            undo_decision(Some(&arm), &other, now, true),
            UndoDecision::Rearm
        );
        // no confirmation needed: execute directly
        assert_eq!(
            undo_decision(None, &target, now, false),
            UndoDecision::Execute
        );
    }

    #[test]
    fn reconciled_selection_visible_first_none_and_scroll_clamp() {
        let ids: Vec<String> = (0..10).map(|i| format!("id{i}")).collect();
        // still visible: keep, clamp scroll to a full page
        assert_eq!(
            reconciled_selection(Some("id7"), &ids, 99, 4),
            (Some("id7".into()), 6)
        );
        // not visible: first visible
        assert_eq!(
            reconciled_selection(Some("gone"), &ids, 3, 4),
            (Some("id0".into()), 3)
        );
        // none visible: none, scroll 0
        assert_eq!(reconciled_selection(Some("id1"), &[], 5, 4), (None, 0));
        assert_eq!(
            reconciled_selection(None, &ids, 0, 4),
            (Some("id0".into()), 0)
        );
    }

    #[test]
    fn search_caps_refuse_over_byte_and_token_limits() {
        assert!(search_candidate("", "eth").is_ok());
        let full = "a".repeat(SEARCH_MAX_CHARS);
        assert!(search_candidate(&full, "b").is_err());
        assert!(search_candidate("", &full).is_ok());
        // Multibyte query within the char cap is accepted.
        assert!(search_within_caps(&"é".repeat(SEARCH_MAX_CHARS)));
        let tokens = (0..SEARCH_MAX_TOKENS)
            .map(|i| format!("t{i}"))
            .collect::<Vec<_>>()
            .join(" ");
        assert!(search_candidate(&tokens, " extra").is_err());
        // control chars are dropped, not searched or displayed
        assert_eq!(
            search_candidate("ab", "\u{1b}[31m\nc").unwrap(),
            "ab [31m c"
        );
        assert!(!search_within_caps(&"x".repeat(SEARCH_MAX_CHARS + 1)));
    }

    #[test]
    fn header_counts_include_unknown_and_sum_to_total() {
        let devices = vec![
            dev("a", Status::Working),
            dev("b", Status::NoDriver),
            dev("c", Status::Disabled),
            dev("d", Status::Unknown),
            dev("e", Status::Unknown),
        ];
        let (total, w, nd, dis, unk) = status_counts(&devices);
        assert_eq!((total, w, nd, dis, unk), (5, 1, 1, 1, 2));
        assert_eq!(w + nd + dis + unk, total);
        assert!(count_label(2, 5, None, true).contains("problems only"));
        assert!(!count_label(2, 5, Some(Category::Network), false).contains("problems"));
    }

    #[test]
    fn effective_uid_is_second_uid_field() {
        let status = "Name:\tx\nUid:\t1000\t0\t0\t1000\nGid:\t1000\t1000\t1000\t1000\n";
        assert_eq!(parse_effective_uid(status), Some(0));
        let status = "Uid:\t0\t1000\t1000\t0\n";
        assert_eq!(parse_effective_uid(status), Some(1000));
        assert_eq!(parse_effective_uid("no uid here"), None);
        assert_eq!(parse_effective_uid("Uid:\t1000\n"), None);
    }

    #[test]
    fn once_line_and_render_line_sanitize_and_cap() {
        let mut d = dev("pci:1", Status::Working);
        d.name = format!("\u{1b}[31mEvil\nName\u{202e}{}", "x".repeat(200));
        d.driver = Some("\u{1b}]8;;http://evil\u{7}drv\n".into());
        let line = once_line(&d);
        assert!(!line.contains('\u{1b}'), "{line:?}");
        assert!(!line.contains('\n'), "{line:?}");
        assert!(!line.contains('\u{202e}'), "{line:?}");
        assert!(line.chars().count() < 140, "{}", line.chars().count());
        let rendered = render_success_line("/tmp/\u{1b}[31mx\n.png", 1240, 780);
        assert!(!rendered.contains('\u{1b}') && !rendered.contains('\n'));
        assert!(rendered.contains("1240x780"));
    }

    #[test]
    fn export_status_says_all_devices_and_destination() {
        let s = export_status(42, "/home/u/devmgr-inventory.csv", None);
        assert!(s.contains("all 42 devices"), "{s}");
        assert!(s.contains("/home/u/devmgr-inventory.csv"), "{s}");
        let s = export_status(1, "/tmp/\u{1b}x.csv", Some("io error\n"));
        assert!(!s.contains('\u{1b}') && !s.contains('\n'), "{s:?}");
        assert!(s.contains("syncing its directory failed"), "{s}");
    }

    #[test]
    fn action_preflight_blocks_update_permission_and_platform() {
        let d = dev("pci:1", Status::Working);
        // UpdateDriver: unavailable on every platform, even as admin
        let reason = action_block_reason(&d, Action::UpdateDriver, Permission::Admin)
            .expect("update must be preflight-blocked");
        assert!(reason.contains("driver"), "{reason}");
        // Uninstall needs admin: operator blocked before any dialog
        let reason = action_block_reason(&d, Action::Uninstall, Permission::Operator)
            .expect("operator uninstall must be blocked");
        assert!(
            reason.contains("administrator") || reason.contains("not implemented"),
            "{reason}"
        );
        // Platform block wins over permission, can_perform over both
        let reason = action_block_reason_with(
            &d,
            Action::Disable,
            Permission::Operator,
            Some("not implemented here".into()),
        );
        assert_eq!(reason.as_deref(), Some("not implemented here"));
        let mut cpu = dev("cpu:0", Status::Working);
        cpu.category = Category::Processors;
        cpu.bus = "cpu".into();
        cpu.driver = None;
        let reason = action_block_reason(&cpu, Action::Disable, Permission::Admin)
            .expect("cpu disable must be blocked");
        assert!(reason.contains("cannot be disabled"), "{reason}");
        // Update on a CPU says not-applicable, not no-driver-store
        let reason = action_block_reason(&cpu, Action::UpdateDriver, Permission::Admin).unwrap();
        assert!(reason.contains("No loadable driver"), "{reason}");
        // A plain disable as operator on Linux/Windows is allowed;
        // on macOS/other the platform block applies.
        #[cfg(any(target_os = "linux", windows))]
        assert!(action_block_reason(&d, Action::Disable, Permission::Operator).is_none());
        #[cfg(not(any(target_os = "linux", windows)))]
        assert!(action_block_reason(&d, Action::Disable, Permission::Operator).is_some());
    }
}

#[cfg(test)]
mod devmgr6_tests {
    use super::*;
    #[test]
    fn search_paste_over_cap_refused_not_truncated() {
        assert!(search_candidate("", &"a".repeat(600)).is_err());
        assert_eq!(search_candidate("", "a\u{200b}b").unwrap(), "a b");
    }
    #[test]
    fn snapshot_binds_all_properties() {
        let mut d = Device {
            id: "pci:1".into(),
            name: "Dev".into(),
            category: Category::Network,
            status: Status::Working,
            manufacturer: None,
            driver: None,
            bus: "pci".into(),
            location: "slot".into(),
            sysfs_path: None,
            properties: vec![("Hardware IDs".into(), "VID_1".into())],
        };
        let snap = DeviceSnapshot::of(&d);
        assert!(snap.matches(&d));
        d.properties[0].1 = "VID_2".into();
        assert!(!snap.matches(&d));
    }
}

#[cfg(test)]
mod devmgr_ui_tests {
    use super::*;

    fn overlaps(a: Rect, b: Rect) -> bool {
        a.x() < b.right() && b.x() < a.right() && a.y() < b.bottom() && b.y() < a.bottom()
    }

    #[test]
    fn layout_fits_laptop_and_desktop() {
        for (w, h) in [
            (1366.0, 768.0),
            (2560.0, 1440.0),
            (1180.0, 740.0),
            (900.0, 600.0),
        ] {
            let l = layout_content(w, h);
            for r in [
                l.command_bar,
                l.search,
                l.problems_btn,
                l.rescan_btn,
                l.sidebar,
                l.list,
                l.detail,
                l.status_bar,
            ] {
                assert!(r.x() >= 0.0 && r.right() <= w + 0.5, "{w}x{h}: {r:?}");
                assert!(r.y() >= 0.0 && r.bottom() <= h + 0.5, "{w}x{h}: {r:?}");
            }
            assert!(!overlaps(l.sidebar, l.list));
            assert!(!overlaps(l.list, l.detail));
            assert!(!overlaps(l.search, l.problems_btn));
            assert!(!overlaps(l.problems_btn, l.rescan_btn));
            for pair in l.cards.windows(2) {
                assert!(!overlaps(pair[0], pair[1]));
            }
            assert!(page_size(&l) >= 1);
            // Detail actions stay inside the detail panel.
            for r in [l.enable_btn, l.uninstall_btn, l.update_btn] {
                assert!(r.x() >= l.detail.x() && r.right() <= l.detail.right() + 0.5);
                assert!(r.bottom() <= l.detail.bottom() + 0.5);
            }
        }
    }

    #[test]
    fn layout_caps_height_and_centers_at_2560() {
        // 2560x1440: content is 1680x1080 centered, so the body
        // panels match a 1080-tall frame instead of stretching
        // to the full 1440 height.
        let big = layout_content(2560.0, 1440.0);
        let capped = layout_content(1680.0, 1080.0);
        assert_eq!(big.detail.height(), capped.detail.height());
        assert_eq!(big.list.height(), capped.list.height());
        assert_eq!(big.command_bar.y(), 190.0);
        assert_eq!(big.status_bar.bottom(), 1440.0 - 180.0 - 10.0);
        assert_eq!(big.sidebar.x(), capped.sidebar.x() + 440.0);
        // Laptop/normal sizes are unchanged (no vertical offset).
        let lap = layout_content(1366.0, 768.0);
        assert_eq!(lap.command_bar.y(), 10.0);
        assert_eq!(lap.status_bar.bottom(), 758.0);
    }

    #[test]
    fn detail_divider_clears_both_rows() {
        for lines in [1usize, 2] {
            let baseline = 100.0;
            let last_baseline = baseline + (lines - 1) as f32 * 16.0;
            let next_baseline = baseline + 22.0 + (lines - 1) as f32 * 16.0;
            let d = detail_divider_y(baseline, lines);
            // Below descenders of this row, above the next row's
            // text top (12.5px font, ~10px ascent): no strikethrough.
            assert!(d > last_baseline + 3.0, "{lines}: {d}");
            assert!(d + 1.0 < next_baseline - 10.0, "{lines}: {d}");
        }
    }

    #[test]
    fn tokens_and_accent_cycle() {
        assert_eq!(AccentChoice::parse("coral"), Some(AccentChoice::Coral));
        assert_eq!(AccentChoice::parse("teal"), Some(AccentChoice::Teal));
        assert_eq!(AccentChoice::parse("amber"), Some(AccentChoice::Amber));
        assert_eq!(AccentChoice::parse("bogus"), None);
        let mut a = AccentChoice::Coral;
        for _ in 0..4 {
            a = a.next();
        }
        assert_eq!(a, AccentChoice::Coral);
        // Every theme resolves distinct surface/ink tokens and the
        // accent choice actually changes the accent token.
        for kind in [ThemeKind::Light, ThemeKind::Dark, ThemeKind::Glass] {
            let coral = tokens_for(kind, AccentChoice::Coral);
            let teal = tokens_for(kind, AccentChoice::Teal);
            assert_ne!(coral.accent, teal.accent);
            assert_ne!(coral.surface_panel, coral.ink_primary);
            // Tokens are the shared suite-ui palette, not a local
            // copy: surfaces/ink/teal from `app_palette`,
            // semantic/faint/track from the chrome `Pal`.
            let app = crabby_suite_ui::app_palette(kind);
            let pal = suite::palette(kind);
            assert_eq!(coral.surface_bg_top, app.bg_top);
            assert_eq!(coral.surface_bg_bottom, app.bg_bottom);
            assert_eq!(coral.surface_chrome, app.chrome);
            assert_eq!(coral.surface_panel, app.card);
            assert_eq!(coral.surface_panel2, app.content);
            assert_eq!(coral.ink_primary, app.ink);
            assert_eq!(coral.ink_muted, app.muted);
            assert_eq!(coral.ink_faint, pal.faint);
            assert_eq!(coral.border, app.line);
            assert_eq!(coral.accent, app.accent);
            assert_eq!(coral.accent_ink, app.accent_ink);
            assert_eq!(coral.accent_soft, app.teal_soft);
            assert_eq!(coral.on_accent, app.on_accent);
            assert_eq!(coral.teal, app.teal);
            assert_eq!(coral.navy, app.chrome_bottom);
            assert_eq!(coral.warn, pal.warn);
            assert_eq!(coral.danger, pal.danger);
            assert_eq!(coral.good, pal.good);
            assert_eq!(coral.track, pal.chip);
            // Accent choice maps onto shared tokens only.
            assert_eq!(teal.accent, app.teal);
            assert_eq!(teal.accent_ink, app.teal);
            let navy = tokens_for(kind, AccentChoice::Navy);
            // Navy is the shared family: sidebar fill, palette
            // ink (never the sidebar colour as ink).
            assert_eq!(navy.accent, app.sidebar);
            assert_eq!(navy.accent_ink, app.ink);
            assert_eq!(
                AccentChoice::from_shared(crabby_suite_ui::AccentChoice::Teal),
                AccentChoice::Teal
            );
            assert_eq!(AccentChoice::Amber.shared(), None);
            // Amber is the shared semantic warn token end to
            // end: fill, ink and soft wash, no local hex and
            // no teal wash under warn ink.
            let amber = tokens_for(kind, AccentChoice::Amber);
            assert_eq!(amber.warn, pal.warn, "{kind:?} warn");
            assert_eq!(amber.accent, pal.warn, "{kind:?} amber fill");
            assert_eq!(amber.accent_ink, pal.warn, "{kind:?} amber ink");
            assert_eq!(
                amber.accent_soft,
                pal.warn.with_alpha(app.teal_soft.a),
                "{kind:?} amber soft"
            );
            // On-accent ink when Amber is the on-warn ink and
            // meets AA on the warn fill in every theme
            // (white fails on Dark/Glass pale amber).
            assert_eq!(amber.on_accent, on_fill(pal.warn), "{kind:?} on-warn");
            assert!(
                amber.on_accent.contrast_ratio(pal.warn) >= 4.5,
                "{kind:?} on-warn contrast {}",
                amber.on_accent.contrast_ratio(pal.warn)
            );
            // Every accent family's on-fill ink meets AA on
            // its fill, as does the filled-button rule
            // (on_fill) on the semantic fills it carries.
            for choice in [
                AccentChoice::Coral,
                AccentChoice::Teal,
                AccentChoice::Navy,
                AccentChoice::Amber,
            ] {
                let tk = tokens_for(kind, choice);
                assert!(
                    tk.on_accent.contrast_ratio(tk.accent) >= 4.5,
                    "{kind:?} {choice:?} on_accent contrast {}",
                    tk.on_accent.contrast_ratio(tk.accent)
                );
            }
            for fill in [pal.warn, pal.danger, pal.good] {
                assert!(
                    on_fill(fill).contrast_ratio(fill) >= 4.5,
                    "{kind:?} on_fill"
                );
            }
        }
    }

    #[test]
    fn render_size_bounds() {
        assert_eq!(parse_render_size("2560x1440"), Some((2560, 1440)));
        assert_eq!(parse_render_size("1366x768"), Some((1366, 768)));
        assert_eq!(parse_render_size("100x100"), None);
        assert_eq!(parse_render_size("9999x1440"), None);
        assert_eq!(parse_render_size("wide"), None);
        assert_eq!(parse_render_size("2560"), None);
    }
    #[test]
    fn hover_fade_fill_alpha_and_slot_behaviour() {
        // Shared hover_fill scales alpha only (suite-ui owns
        // the full endpoint/midpoint/bounds pinning).
        assert_eq!(hover_fill(Color::WHITE, 1.0).a, 255);
        assert_eq!(hover_fill(Color::WHITE, 0.5).a, 128);
        assert_eq!(hover_fill(Color::WHITE, 0.0).a, 0);
        // A partial tick lands strictly between rest and full.
        let fades = HoverFades::new(false);
        assert_eq!(fades.fade((0, 1), true), 0.0);
        assert!(fades.tick(0.016));
        let v = fades.fade((0, 1), true);
        assert!(v > 0.0 && v < 1.0, "{v}");
        // Reduced motion snaps straight to full.
        let reduced = HoverFades::new(true);
        assert_eq!(reduced.fade((1, 0), true), 1.0);
    }

    #[test]
    fn shadow_alpha_levels_pinned() {
        assert_eq!(shadow_alpha::RESTING, 28);
        assert_eq!(shadow_alpha::FLOATING, 36);
        assert_eq!(shadow_alpha::CARD, 80);
        assert_eq!(shadow_alpha::DIALOG, 140);
    }

    #[test]
    fn scrim_wash_alpha_levels_pinned() {
        assert_eq!(wash_alpha::DISABLED, 90);
        assert_eq!(wash_alpha::SURFACE, 120);
        assert_eq!(wash_alpha::TINT, 36);
        assert_eq!(wash_alpha::CARD, 22);
        assert_eq!(scrim_alpha::MEDIUM, 120);
    }

    #[test]
    fn type_token_offset_preserves_nominal() {
        use crabby_suite_ui::type_scale as ts;
        // Pixel-identical to the nominal literals at every
        // density (scaling happens downstream in Text).
        for nominal in [
            11.0, 12.0, 13.0, 13.5, 14.0, 15.0, 16.0, 17.0, 26.0, 32.0, 40.0,
        ] {
            assert_eq!(type_token(nominal), nominal);
        }
        // Exact token sizes resolve to the shared tokens.
        assert_eq!(type_token(11.0), ts::MICRO);
        assert_eq!(type_token(12.0), ts::CAPTION);
        assert_eq!(type_token(13.5), ts::BODY_SM);
        assert_eq!(type_token(14.0), ts::BODY);
        assert_eq!(type_token(16.0), ts::TITLE);
        assert_eq!(type_token(32.0), ts::DISPLAY);
        // Invalid sizes collapse to zero, never NaN/negative.
        assert_eq!(type_token(f32::NAN), 0.0);
        assert_eq!(type_token(0.0), 0.0);
        assert_eq!(type_token(-12.0), 0.0);
    }

    #[test]
    fn space_token_offset_preserves_nominal_and_scales() {
        // Call sites resolve through the current density.
        assert_eq!(
            super::space_token(16.0),
            crabby_suite_ui::space_token_with(crabby_suite_ui::density_metrics(), 16.0)
        );
        // Padding slider clamps to 60..=160, so build the
        // 200%/50% equivalents by scaling the space fields
        // of the default (100%) metrics directly.
        let at = |scale: f32| {
            let mut m = crabby_suite_ui::UiDensity::default().metrics();
            m.space_xs *= scale;
            m.space_sm *= scale;
            m.space_md *= scale;
            m.space_lg *= scale;
            m.space_xl *= scale;
            m
        };
        // Default density: pixel-identical to the literals.
        for nominal in [8.0, 12.0, 16.0, 18.0, 24.0, 28.0, 48.0] {
            assert_eq!(crabby_suite_ui::space_token_with(at(1.0), nominal), nominal);
            assert_eq!(
                crabby_suite_ui::space_token_with(at(2.0), nominal),
                nominal * 2.0
            );
            assert_eq!(
                crabby_suite_ui::space_token_with(at(0.5), nominal),
                nominal / 2.0
            );
        }
        assert_eq!(crabby_suite_ui::space_token_with(at(1.0), f32::NAN), 0.0);
        assert_eq!(crabby_suite_ui::space_token_with(at(1.0), 0.0), 0.0);
        assert_eq!(crabby_suite_ui::space_token_with(at(1.0), -8.0), 0.0);
    }

    #[test]
    fn border_ink_alpha_levels_pinned() {
        assert_eq!(border_alpha::MEDIUM, 140);
        assert_eq!(border_alpha::SOFT, 90);
        assert_eq!(ink_alpha::DISABLED, 120);
        assert_eq!(ink_alpha::SIDEBAR_MUTED, 172);
    }

    #[test]
    fn radius_token_offset_preserves_nominal_and_scales() {
        // Device call sites resolve to the shared suite-ui helper.
        assert_eq!(
            super::radius_token(16.0),
            crabby_suite_ui::radius_token(16.0)
        );
        let at = |radius_pct: u16| {
            crabby_suite_ui::UiDensity {
                radius_pct,
                ..Default::default()
            }
            .metrics()
        };
        // Default density: pixel-identical to the literals.
        for nominal in [4.0, 8.0, 10.0, 12.0, 16.0, 18.0, 22.0, 26.0] {
            assert_eq!(
                crabby_suite_ui::radius_token_with(at(100), nominal),
                nominal
            );
        }
        // Radius slider scales token and offset together.
        assert_eq!(crabby_suite_ui::radius_token_with(at(200), 16.0), 32.0);
        assert_eq!(crabby_suite_ui::radius_token_with(at(50), 16.0), 8.0);
        assert_eq!(crabby_suite_ui::radius_token_with(at(0), 16.0), 0.0);
        assert_eq!(crabby_suite_ui::radius_token_with(at(100), f32::NAN), 0.0);
    }
}

#[cfg(test)]
mod elevation_token_tests {
    use super::elevation;

    #[test]
    fn elevation_levels_preserve_shadow_pairs() {
        // Shared elevation.* levels pin the exact nominal
        // (offset, blur) pairs this app drew before adoption;
        // the painter applies UI scale downstream.
        for (level, offset_y, blur) in [
            (elevation::RESTING, 2.0, 8.0),
            (elevation::PILL, 3.0, 10.0),
            (elevation::CARD, 6.0, 18.0),
            (elevation::DIALOG, 10.0, 28.0),
        ] {
            assert_eq!(level.offset_y, offset_y);
            assert_eq!(level.blur, blur);
            assert_eq!(level.offset(), super::Point::new(0.0, offset_y));
        }
    }
}

#[cfg(test)]
mod icon_token_tests {
    #[test]
    fn icon_token_preserves_nominal_sizes_and_scales() {
        // Shared icon.* tokens pin the exact nominal sizes
        // this app drew before adoption; pixel-identical at
        // default density, icon slider scales token+offset.
        let at = |icon_scale_pct: u16| {
            crabby_suite_ui::UiDensity {
                icon_scale_pct,
                ..Default::default()
            }
            .metrics()
        };
        for nominal in [9.0] {
            assert_eq!(crabby_suite_ui::icon_token_with(at(100), nominal), nominal);
            assert_eq!(
                crabby_suite_ui::icon_token_with(at(200), nominal),
                nominal * 2.0
            );
        }
        assert_eq!(crabby_suite_ui::icon_token_with(at(100), f32::NAN), 0.0);
    }
}

#[cfg(test)]
mod stroke_token_tests {
    use super::stroke;

    #[test]
    fn stroke_width_levels_pinned() {
        // Shared stroke.width.* levels pin the exact nominal
        // widths this app drew before adoption; the painter
        // applies UI scale downstream.
        assert_eq!(stroke::HAIRLINE, 1.0);
        assert_eq!(stroke::FINE, 1.2);
        assert_eq!(stroke::SOFT, 1.4);
        assert_eq!(stroke::RING, 1.5);
        assert_eq!(stroke::EMPHASIS, 1.8);
        assert_eq!(stroke::GLYPH_BOLD, 2.2);
        assert_eq!(stroke::GLYPH_HEAVY, 2.6);
    }
}

#[cfg(test)]
mod content_token_tests {
    use super::content;

    #[test]
    fn content_max_width_level_pinned() {
        // Shared layout.content.max-width.* level pins the
        // exact nominal cap this app used before adoption;
        // density does not scale a readability measure.
        assert_eq!(content::COMPACT, 1680.0);
    }
}

#[cfg(test)]
mod breakpoint_token_tests {
    use crabby_suite_ui::breakpoint;

    #[test]
    fn breakpoint_levels_pinned() {
        // This app has no layout collapse breakpoint today
        // (fixed/proportional sidebar); pin the shared
        // layout.breakpoint.* levels a future collapse
        // must use instead of a fresh literal.
        assert_eq!(breakpoint::SIDEBAR_W, 1100.0);
        assert_eq!(breakpoint::COMPACT_W, 720.0);
    }
}

#[cfg(test)]
mod dialog_token_tests {
    use super::dialog;

    #[test]
    fn dialog_size_levels_pinned() {
        // Shared layout.dialog.size.* levels pin the exact
        // nominal card sizes this app drew before adoption;
        // density does not scale dialog sizes.
        assert_eq!(dialog::STANDARD_SM.width, 480.0);
        assert_eq!(dialog::STANDARD_SM.height, 300.0);
        assert_eq!(super::DIALOG_MIN_W, 520.0);
        assert_eq!(super::DIALOG_MIN_H, 320.0);
    }
}

#[cfg(test)]
mod panel_token_tests {
    use crabby_suite_ui::panel_size;

    #[test]
    fn panel_levels_pinned() {
        // layout.panel.size.* levels pin the exact fixed
        // panel/card dimensions this app drew before
        // adoption; nominal, not density-scaled.
        assert_eq!(panel_size::STAT_H_SM, 84.0);
        assert_eq!(panel_size::DETAIL_W_MIN, 308.0);
        assert_eq!(panel_size::DETAIL_W_MAX, 392.0);
        assert_eq!(panel_size::CONTENT_MAX_H, 1080.0);
    }
}

#[cfg(test)]
mod row_pitch_token_tests {
    use crabby_suite_ui::row_pitch;

    #[test]
    fn row_pitch_levels_pinned() {
        // layout.row.pitch.* levels pin the exact nominal
        // repeated-row strides this app drew before
        // adoption (density-scaled rows resolve through
        // row_pitch_token, fixed rows use the level).
        assert_eq!(row_pitch::DEVICE, 54.0);
        assert_eq!(row_pitch::CATEGORY, 38.0);
    }
}

#[cfg(test)]
mod sidebar_token_tests {
    #[test]
    fn sidebar_token_preserves_nominal_widths_and_scales() {
        // Shared sidebar.width.* tokens pin the exact nominal
        // widths this app drew before adoption; pixel-identical
        // at default density, sidebar slider scales token+offset.
        let at = |sidebar_pct: u16| {
            crabby_suite_ui::UiDensity {
                sidebar_pct,
                ..Default::default()
            }
            .metrics()
        };
        for nominal in [200.0, 256.0] {
            assert_eq!(
                crabby_suite_ui::sidebar_token_with(at(100), nominal),
                nominal
            );
            assert_eq!(
                crabby_suite_ui::sidebar_token_with(at(150), nominal),
                nominal * 1.5
            );
        }
        assert_eq!(crabby_suite_ui::sidebar_token_with(at(100), f32::NAN), 0.0);
    }
}

#[cfg(test)]
mod control_token_tests {
    #[test]
    fn control_heights_preserve_nominal_and_scale() {
        // Shared control.height.* bands pin the exact
        // heights this app drew before adoption:
        // pixel-identical at default density, scaling
        // with the UI slider instead of freezing literals.
        let at = |ui_scale_pct: u16| {
            crabby_suite_ui::UiDensity {
                ui_scale_pct,
                ..Default::default()
            }
            .metrics()
        };
        for nominal in [22.0, 32.0, 38.0, 40.0, 42.0] {
            assert_eq!(
                crabby_suite_ui::control_token_with(at(100), nominal),
                nominal
            );
            assert_eq!(
                crabby_suite_ui::control_token_with(at(200), nominal),
                nominal * 2.0
            );
        }
    }
}

#[cfg(test)]
mod depth_audit_tests {
    use super::*;

    fn target(inverse: Option<Action>, id: &str) -> UndoTarget {
        UndoTarget {
            inverse,
            id: Some(id.into()),
            name: id.into(),
        }
    }

    #[test]
    fn direct_rescan_mirror_drops_only_newest_uninstall() {
        let mut targets = vec![
            target(Some(Action::Enable), "a"),
            target(Some(Action::Rescan), "b"),
            target(Some(Action::Disable), "c"),
            target(Some(Action::Rescan), "d"),
        ];
        mirror_after_direct_rescan(&mut targets);
        let ids: Vec<&str> = targets.iter().filter_map(|t| t.id.as_deref()).collect();
        assert_eq!(ids, ["a", "b", "c"]);
        // No recorded uninstall: mirror untouched.
        let mut targets = vec![target(Some(Action::Enable), "a")];
        mirror_after_direct_rescan(&mut targets);
        assert_eq!(targets.len(), 1);
    }

    #[test]
    fn undo_mirror_consumed_only_when_record_dropped() {
        let outcome = ActionOutcome {
            action: Action::Enable,
            device_id: None,
            message: "done".into(),
            undoable: false,
        };
        assert!(undo_mirror_consumed(&Ok(outcome)));
        assert!(undo_mirror_consumed(&Err(ActionError::NotApplicable(
            "nothing to undo".into()
        ))));
        assert!(undo_mirror_consumed(&Err(ActionError::NotApplicable(
            "undo target x no longer matches the device that was acted on; refusing to act on a replacement".into()
        ))));
        // A refused inverse keeps the library record, so the
        // mirror must keep its target too.
        assert!(!undo_mirror_consumed(&Err(ActionError::NotApplicable(
            "Device is not disabled".into()
        ))));
        assert!(!undo_mirror_consumed(&Err(ActionError::Failed(
            "boom".into()
        ))));
    }

    #[test]
    fn export_status_discloses_row_cap() {
        let s = export_status(EXPORT_MAX_ROWS + 5, "/home/u/devmgr-inventory.csv", None);
        assert!(
            s.contains(&format!("{EXPORT_MAX_ROWS} of {}", EXPORT_MAX_ROWS + 5)),
            "{s}"
        );
        assert!(!s.contains("all"), "{s}");
        let s = export_status(3, "/home/u/devmgr-inventory.csv", None);
        assert!(s.contains("all 3 devices"), "{s}");
    }

    #[test]
    fn sanitize_and_search_inputs_are_bounded() {
        // Millions of format chars do not need a whole scan to
        // produce a capped, clean status string.
        let evil = format!("{}\u{1b}[31mName", "\u{200b}".repeat(100_000));
        let clean = sanitize_terminal(&evil, 16);
        assert!(!clean.contains('\u{1b}'));
        assert!(clean.chars().count() <= 16);
        assert!(search_candidate("", &"a".repeat(100_000)).is_err());
    }

    #[test]
    fn text_fit_cache_is_exact_per_string() {
        let text = Text {
            font: None,
            cache: RefCell::new(HashMap::new()),
            widths: RefCell::new(HashMap::new()),
            fits: RefCell::new(HashMap::new()),
        };
        let a = text.fit("aaaaaaaaaa", 10.0, 10_000.0);
        let b = text.fit("bbbbbbbbbb", 10.0, 10_000.0);
        assert_eq!(a, "aaaaaaaaaa");
        assert_eq!(b, "bbbbbbbbbb");
        assert_eq!(text.fit("aaaaaaaaaa", 10.0, 10_000.0), a);
    }
}

#[cfg(test)]
mod reapply_tests {
    use super::*;

    fn dev(id: &str) -> Device {
        Device {
            id: id.into(),
            name: "NIC SECRET-SERIAL-1234".into(),
            category: Category::Network,
            status: Status::Working,
            manufacturer: Some("Acme SECRET-SERIAL-1234".into()),
            driver: Some("drv".into()),
            bus: "pci".into(),
            location: "slot SECRET-SERIAL-1234".into(),
            sysfs_path: Some("/sys/SECRET-SERIAL-1234".into()),
            properties: vec![
                ("Serial".into(), "SECRET-SERIAL-1234".into()),
                ("MAC address".into(), "AA:BB:CC:DD:EE:FF".into()),
            ],
        }
    }

    #[test]
    fn undo_rescan_inverse_arms_and_needs_admin() {
        // Library flag misses the Rescan inverse; ours must not.
        assert!(undo_confirmation_required(
            Some(Action::Rescan),
            false,
            true
        ));
        assert!(undo_confirmation_required(None, false, true));
        assert!(undo_confirmation_required(
            Some(Action::Disable),
            true,
            false
        ));
        assert!(!undo_confirmation_required(
            Some(Action::Enable),
            false,
            false
        ));
        // Arm, then execute only on the second press.
        let target = UndoTarget {
            id: Some("pci:1".into()),
            name: "NIC".into(),
            inverse: Some(Action::Rescan),
        };
        let now = Instant::now();
        let needs = undo_confirmation_required(target.inverse, false, true);
        assert_eq!(undo_decision(None, &target, now, needs), UndoDecision::Arm);
        let arm = UndoArm {
            target: target.clone(),
            deadline: now + UNDO_ARM_TTL,
        };
        assert_eq!(
            undo_decision(Some(&arm), &target, now, needs),
            UndoDecision::Execute
        );
        // Admin preflight: operator refused, admin allowed,
        // non-Rescan inverses unaffected.
        assert!(undo_admin_block(Some(Action::Rescan), Permission::Operator).is_some());
        assert!(undo_admin_block(Some(Action::Rescan), Permission::Admin).is_none());
        assert!(undo_admin_block(Some(Action::Enable), Permission::Operator).is_none());
        assert!(undo_admin_block(None, Permission::Operator).is_none());
    }

    #[test]
    fn primary_only_chords_reject_extra_modifiers() {
        let m = |shift, ctrl, alt, meta| Modifiers {
            shift,
            ctrl,
            alt,
            meta,
        };
        assert!(primary_only(m(false, true, false, false)));
        assert!(primary_only(m(false, false, false, true)));
        assert!(!primary_only(m(true, true, false, false))); // Ctrl+Shift+Z = redo
        assert!(!primary_only(m(false, true, true, false)));
        assert!(!primary_only(m(false, true, false, true)));
        assert!(!primary_only(m(false, false, false, false)));
        assert!(!primary_only(m(true, false, false, false)));
    }

    #[test]
    fn snapshot_and_confirm_debug_and_display_are_redacted() {
        let snap = DeviceSnapshot::of(&dev("win:USB\\VID_1\\SECRET-SERIAL-1234"));
        for text in [
            format!("{snap:?}"),
            snap.display_name(),
            snap.display_id(),
            snap.display_location(),
        ] {
            assert!(!text.contains("SECRET-SERIAL-1234"), "{text}");
            assert!(!text.contains("AA:BB"), "{text}");
        }
        let state = ConfirmState {
            action: Action::Uninstall,
            snapshot: snap,
            global: false,
            opened_at: Instant::now(),
            deadline: Instant::now() + CONFIRM_TTL,
        };
        let text = format!("{state:?}");
        assert!(!text.contains("SECRET-SERIAL-1234"), "{text}");
        assert!(text.contains("[redacted]"), "{text}");
    }

    #[test]
    fn duplicate_id_preflight_blocks_only_duplicates() {
        let devices = vec![dev("pci:1"), dev("pci:1"), dev("pci:2")];
        assert!(duplicate_id_block(&devices, "pci:1").is_some());
        assert!(duplicate_id_block(&devices, "pci:2").is_none());
        assert!(duplicate_id_block(&devices, "pci:9").is_none());
        assert!(duplicate_id_block(&[], "pci:1").is_none());
    }

    #[test]
    fn scroll_clamp_and_hit_gaps() {
        assert_eq!(clamped_scroll(99, 20, 10), 10);
        assert_eq!(clamped_scroll(3, 20, 10), 3);
        assert_eq!(clamped_scroll(5, 8, 10), 0);
        assert_eq!(clamped_scroll(5, 0, 10), 0);
        // List rows: pitch 56, drawn 50, 6px gap selects nothing.
        assert_eq!(row_at(0.0, 56.0, 50.0), Some(0));
        assert_eq!(row_at(49.9, 56.0, 50.0), Some(0));
        assert_eq!(row_at(50.0, 56.0, 50.0), None);
        assert_eq!(row_at(55.9, 56.0, 50.0), None);
        assert_eq!(row_at(56.0, 56.0, 50.0), Some(1));
        assert_eq!(row_at(-1.0, 56.0, 50.0), None);
        // Sidebar rows: 4px gap likewise.
        assert_eq!(row_at(40.0, 44.0, 40.0), None);
        assert_eq!(row_at(44.0, 44.0, 40.0), Some(1));
    }
}
