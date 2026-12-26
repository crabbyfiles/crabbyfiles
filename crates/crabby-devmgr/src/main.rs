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
use crabby_text::{AlphaBitmap, Font};
use foundation::{Color, Point, Rect};
use platform::{create_window, Event, Key, MouseButton, WindowConfig};
use render::{Framebuffer, Painter};
use ui::{Theme, ThemeKind};

const BRAND: Color = Color::rgb(0xf0, 0x64, 0x23);
/// Density-scaled (was const 54.0 at 100%).
fn row_h() -> f32 {
    54.0 / 40.0 * crabby_suite_ui::density_metrics().row_h
}
/// Density-scaled (was const 38.0 at 100%).
fn cat_row_h() -> f32 {
    38.0 / 40.0 * crabby_suite_ui::density_metrics().row_h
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
/// Smallest window in which the 480x260 confirmation dialog (plus
/// margin) is fully visible; confirming below this is refused.
const DIALOG_MIN_W: f32 = 520.0;
const DIALOG_MIN_H: f32 = 320.0;

/// Strip terminal/GUI injection characters (controls incl. ESC and
/// newline, bidi overrides, zero-width/invisible format chars) and
/// cap length in chars. Used for every untrusted string that reaches
/// stdout, stderr, the status line or the confirmation dialog.
fn sanitize_terminal(text: &str, max_chars: usize) -> String {
    text.chars()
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
    if add.chars().count() > SEARCH_MAX_CHARS {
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
#[derive(Clone, Debug, PartialEq, Eq)]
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

#[derive(Clone, Debug)]
struct ConfirmState {
    action: Action,
    snapshot: DeviceSnapshot,
    global: bool,
    opened_at: Instant,
    deadline: Instant,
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
    let max_scroll = visible_ids.len().saturating_sub(page.max(1));
    (sel, scroll.min(max_scroll))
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
    match dir_sync_error {
        None => format!("Exported all {count} devices to {dest}"),
        Some(e) => format!(
            "Exported all {count} devices to {dest}, but syncing its directory failed: {}",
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
        }
    }
    fn width(&self, s: &str, size: f32) -> f32 {
        let size = size * crabby_suite_ui::current_density().text();
        self.font
            .as_ref()
            .map(|f| f.measure(s, size))
            .unwrap_or(s.len() as f32 * size * 0.55)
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
        if self.width(s, size) <= max {
            return s.into();
        }
        let mut out = String::new();
        for ch in s.chars() {
            if self.width(&out, size) + self.width("…", size) > max {
                break;
            }
            out.push(ch);
        }
        out.push('…');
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
            status,
            confirm: None,
            undo_arm: None,
            undo_targets: Vec::new(),
            permission,
            permission_note,
            locale,
            problems_only,
        };
        app.select_first_interesting();
        app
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
        self.selected = Some(vis[next].id.clone());
        self.confirm = None;
        self.disarm_undo();
        if next < self.scroll {
            self.scroll = next;
        } else if next >= self.scroll + page {
            self.scroll = next + 1 - page;
        }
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
        }
        let current = self.mgr.get_device(&state.snapshot.id).cloned();
        let blocked = !state.global
            && current
                .as_ref()
                .is_some_and(|d| action_block_reason(d, state.action, self.permission).is_some());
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
                let reason = current
                    .as_ref()
                    .and_then(|d| action_block_reason(d, state.action, self.permission))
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
        let target = UndoTarget {
            inverse: action.inverse(),
            id: device_id.clone(),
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
            }
        }
        // Reflect the new hardware state honestly, then reconcile
        // selection against the (possibly filtered) visible list.
        self.mgr.refresh();
        self.reconcile_selection();
        self.set_status(status);
    }
    fn undo(&mut self) {
        let target = self.undo_targets.last().cloned().unwrap_or(UndoTarget {
            inverse: None,
            id: self.selected.clone(),
            name: self
                .selected_device()
                .map(|d| d.display_name())
                .unwrap_or_else(|| "the last changed device".into()),
        });
        let now = Instant::now();
        match undo_decision(
            self.undo_arm.as_ref(),
            &target,
            now,
            self.mgr.undo_needs_confirmation(),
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
        match &result {
            Ok(_) | Err(ActionError::NotApplicable(_)) => {
                self.undo_targets.pop();
            }
            Err(_) => {}
        }
        let status = match result {
            Ok(outcome) => outcome.message,
            Err(e) => e.to_string(),
        };
        self.mgr.refresh();
        self.reconcile_selection();
        self.set_status(status);
    }
}

// ---------- layout (shared by draw + click) ----------
struct Layout {
    theme_btns: [Rect; 3],
    search: Rect,
    refresh_btn: Rect,
    rescan_btn: Rect,
    sidebar: Rect,
    list: Rect,
    detail: Rect,
    footer: Rect,
    enable_btn: Rect,
    uninstall_btn: Rect,
    update_btn: Rect,
}

fn layout(w: f32, h: f32) -> Layout {
    let pad = 24.0;
    let theme_w = 64.0 * 3.0;
    let theme_btns = [
        Rect::new(w - pad - theme_w, 20.0, 64.0, 36.0),
        Rect::new(w - pad - theme_w + 64.0, 20.0, 64.0, 36.0),
        Rect::new(w - pad - theme_w + 128.0, 20.0, 64.0, 36.0),
    ];
    let search = Rect::new(pad, 84.0, 380.0, 38.0);
    let rescan_btn = Rect::new(w - pad - 196.0, 84.0, 196.0, 38.0);
    let refresh_btn = Rect::new(rescan_btn.x() - 12.0 - 96.0, 84.0, 96.0, 38.0);
    let body_y = 138.0;
    let body_h = h - body_y - 56.0;
    let sidebar = Rect::new(pad, body_y, 216.0, body_h);
    let detail_w = 324.0;
    let detail = Rect::new(w - pad - detail_w, body_y, detail_w, body_h);
    let list = Rect::new(
        sidebar.right() + 14.0,
        body_y,
        detail.x() - sidebar.right() - 28.0,
        body_h,
    );
    let footer = Rect::new(pad, h - 44.0, w - pad * 2.0, 32.0);
    // Detail action buttons pinned to the detail panel bottom.
    let btn_y = detail.bottom() - 16.0 - 38.0;
    let enable_btn = Rect::new(detail.x() + 16.0, btn_y, 136.0, 38.0);
    let uninstall_btn = Rect::new(detail.right() - 16.0 - 136.0, btn_y, 136.0, 38.0);
    let update_btn = Rect::new(
        detail.x() + 16.0,
        btn_y - 12.0 - 38.0,
        detail.width() - 32.0,
        38.0,
    );
    Layout {
        theme_btns,
        search,
        refresh_btn,
        rescan_btn,
        sidebar,
        list,
        detail,
        footer,
        enable_btn,
        uninstall_btn,
        update_btn,
    }
}

fn page_size(l: &Layout) -> usize {
    (((l.list.height() - 16.0) / row_h()).floor() as usize).max(1)
}

fn dialog_rect(w: f32, h: f32) -> Rect {
    Rect::new(w / 2.0 - 240.0, h / 2.0 - 150.0, 480.0, 300.0)
}
fn dialog_buttons(d: Rect) -> (Rect, Rect) {
    let cancel = Rect::new(
        d.right() - 16.0 - 240.0,
        d.bottom() - 16.0 - 40.0,
        112.0,
        40.0,
    );
    let confirm = Rect::new(
        d.right() - 16.0 - 112.0,
        d.bottom() - 16.0 - 40.0,
        112.0,
        40.0,
    );
    (cancel, confirm)
}

// ---------- drawing helpers ----------
fn panel(app: &App, p: &mut Painter, r: Rect, radius: f32) {
    let t = &app.theme;
    if t.is_glass() {
        p.shadow(
            r,
            radius,
            Point::new(0.0, 6.0),
            18.0,
            Color::BLACK.with_alpha(90),
        );
        p.glass_panel(r, radius, t.content, 6.0);
    } else {
        p.rounded_rect(r, radius, t.content);
    }
    p.border(r, radius, 1.0, t.border);
}

fn button(
    app: &App,
    text: &Text,
    p: &mut Painter,
    r: Rect,
    label: &str,
    filled: Option<Color>,
    enabled: bool,
) {
    let t = &app.theme;
    match filled {
        Some(c) => {
            // Caller-chosen fill (e.g. danger) on the shared radius.
            let rad = crabby_suite_ui::density_metrics().radius_md;
            p.rounded_rect_gradient(
                r,
                rad,
                c.lerp(Color::WHITE, 0.10),
                c.with_alpha(if enabled { 255 } else { 90 }),
            );
            p.border(r, rad, 1.0, c.lerp(Color::BLACK, 0.18));
        }
        None => {
            let pal = suite::palette(t.kind);
            let style = if enabled {
                suite::Btn::Normal
            } else {
                suite::Btn::Disabled
            };
            suite::button_surface(
                p,
                r,
                style,
                &pal,
                suite::BtnState {
                    hover: enabled && r.contains(app.hover),
                    ..Default::default()
                },
            );
        }
    }
    let col = if filled.is_some() {
        Color::WHITE
    } else if enabled {
        t.text
    } else {
        t.text_faint
    };
    text.draw_center(p, label, r.center().x, r.center().y + 5.0, 13.5, col);
}

fn chip_color(app: &App) -> Color {
    if app.theme.is_glass() {
        Color::WHITE.with_alpha(30)
    } else {
        app.theme.control_hover.with_alpha(170)
    }
}

fn status_color(app: &App, status: Status) -> Color {
    match status {
        Status::Working => Color::rgb(0x22, 0xc5, 0x5e),
        Status::NoDriver => Color::rgb(0xf5, 0x9e, 0x0b),
        Status::Disabled => app.theme.danger,
        Status::Unknown => app.theme.text_faint,
    }
}

fn status_pill(app: &App, text: &Text, p: &mut Painter, right: f32, cy: f32, status: Status) {
    let label = status.short_label();
    let w = text.width(label, 12.0) + 26.0;
    let r = Rect::new(right - w, cy - 11.0, w, 22.0);
    let c = status_color(app, status);
    p.rounded_rect(r, 11.0, c.with_alpha(36));
    p.circle(Point::new(r.x() + 12.0, cy), 3.5, c);
    text.draw(p, label, r.x() + 20.0, cy + 4.5, 12.0, app.theme.text);
}

/// Vector category icons (no emojis, no image assets): simple strokes
/// drawn with the painter, consistent 22px box around `c`.
fn category_icon(p: &mut Painter, cat: Option<Category>, c: Point, color: Color) {
    let s = 1.8;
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
            p.circle_border(c, 5.0, 1.2, color.with_alpha(160));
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
            p.circle_border(Point::new(x + 3.0, y), 9.0, 1.4, color.with_alpha(150));
        }
        Some(Category::Power) => {
            p.border(Rect::new(x - 11.0, y - 6.0, 20.0, 12.0), 3.0, s, color);
            p.rounded_rect(Rect::new(x - 8.0, y - 3.0, 11.0, 6.0), 2.0, color);
            p.line(
                Point::new(x + 11.0, y - 3.0),
                Point::new(x + 11.0, y + 3.0),
                2.6,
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
                    2.2,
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
    let t = &app.theme;
    let l = layout(w, h);
    let mut p = Painter::new(fb);
    p.set_scale(scale);

    suite::draw_background(&mut p, w, h, t.kind, &suite::palette(t.kind));

    let devices = app.mgr.devices();
    let (total, working, no_driver, disabled, unknown) = status_counts(devices);
    let sub = format!(
        "{total} devices  ·  {working} working  ·  {no_driver} no driver  ·  {disabled} disabled  ·  {unknown} unknown  ·  {}",
        app.permission_note
    );
    // Navy OS header band (shared suite chrome); Refresh/Scan stay
    // in the toolbar row below, so the band carries no action.
    suite::draw_os_header_ex(
        &mut p,
        w,
        &format!("Crabby {}", app.locale.tr("title")),
        &sub,
        t.kind,
        &suite::palette(t.kind),
        l.theme_btns,
        l.theme_btns[0].x(),
        None,
        &|p, s, x, y, size, c| text.draw(p, s, x, y, size, c),
        &|s, size| text.width(s, size),
    );

    // Search + actions.
    let s = l.search;
    suite::field_surface(&mut p, s, &suite::palette(t.kind), false);
    p.circle_border(
        Point::new(s.x() + 20.0, s.center().y - 2.0),
        6.0,
        1.8,
        t.text_faint,
    );
    p.line(
        Point::new(s.x() + 24.5, s.center().y + 2.5),
        Point::new(s.x() + 29.0, s.center().y + 7.0),
        1.8,
        t.text_faint,
    );
    if app.query.is_empty() {
        text.draw(
            &mut p,
            "Search name, driver, vendor or ID…",
            s.x() + 38.0,
            s.center().y + 5.0,
            14.0,
            t.text_faint,
        );
    } else {
        text.draw(
            &mut p,
            &text.fit(&app.query, 14.0, s.width() - 52.0),
            s.x() + 38.0,
            s.center().y + 5.0,
            14.0,
            t.text,
        );
    }
    button(
        app,
        text,
        &mut p,
        l.refresh_btn,
        app.locale.tr("refresh"),
        None,
        true,
    );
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
    button(
        app,
        text,
        &mut p,
        l.rescan_btn,
        app.locale.tr("rescan"),
        None,
        rescan_ok,
    );
    let vis = app.visible();
    let count_label = count_label(vis.len(), devices.len(), app.category, app.problems_only);
    text.draw(
        &mut p,
        &text.fit(&count_label, 13.0, l.refresh_btn.x() - s.right() - 24.0),
        s.right() + 16.0,
        s.center().y + 5.0,
        13.0,
        t.text_muted,
    );

    draw_sidebar(app, text, &mut p, &l);
    draw_list(app, text, &mut p, &l, &vis);
    draw_detail(app, text, &mut p, &l);

    // Footer status / hints.
    let hint = if app.status.is_empty() {
        "Type to search · Up/Down select · F5 refresh · Ctrl+P problems · Ctrl+E export · Ctrl+Z undo".to_string()
    } else {
        app.status.clone()
    };
    text.draw(
        &mut p,
        &text.fit(&hint, 13.0, l.footer.width()),
        l.footer.x(),
        l.footer.center().y + 5.0,
        13.0,
        t.text_faint,
    );

    if let Some(state) = &app.confirm {
        draw_confirm(app, text, &mut p, w, h, state);
    }
}

fn draw_sidebar(app: &App, text: &Text, p: &mut Painter, l: &Layout) {
    let t = &app.theme;
    panel(app, p, l.sidebar, t.radius_lg);
    text.draw(
        p,
        "CATEGORIES",
        l.sidebar.x() + 16.0,
        l.sidebar.y() + 28.0,
        12.0,
        t.text_muted,
    );
    let counts = app.mgr.category_counts();
    let total: usize = counts.iter().map(|(_, n)| n).sum();
    let mut rows: Vec<(Option<Category>, &str, usize)> =
        vec![(None, app.locale.tr("all_devices"), total)];
    for (cat, n) in &counts {
        rows.push((Some(*cat), app.locale.category(*cat), *n));
    }
    for (i, (cat, label, n)) in rows.iter().enumerate() {
        let r = Rect::new(
            l.sidebar.x() + 8.0,
            l.sidebar.y() + 42.0 + i as f32 * cat_row_h(),
            l.sidebar.width() - 16.0,
            cat_row_h() - 4.0,
        );
        if r.bottom() > l.sidebar.bottom() - 8.0 {
            break;
        }
        let selected = app.category == *cat;
        suite::list_row(
            p,
            r,
            &suite::palette(t.kind),
            r.contains(app.hover),
            selected,
        );
        let icon_col = if selected {
            if t.is_glass() {
                BRAND
            } else {
                t.accent
            }
        } else {
            t.text_muted
        };
        category_icon(p, *cat, Point::new(r.x() + 24.0, r.center().y), icon_col);
        text.draw(
            p,
            &text.fit(label, 13.5, r.width() - 92.0),
            r.x() + 46.0,
            r.center().y + 5.0,
            13.5,
            if selected { t.text } else { t.text_muted },
        );
        // Count pill.
        let label_n = n.to_string();
        let pw = text.width(&label_n, 12.0) + 16.0;
        let pill = Rect::new(r.right() - 10.0 - pw, r.center().y - 11.0, pw, 22.0);
        p.rounded_rect(pill, 11.0, chip_color(app));
        text.draw_center(
            p,
            &label_n,
            pill.center().x,
            pill.center().y + 4.5,
            12.0,
            t.text_muted,
        );
    }
}

fn draw_list(app: &App, text: &Text, p: &mut Painter, l: &Layout, vis: &[&Device]) {
    let t = &app.theme;
    panel(app, p, l.list, t.radius_lg);
    if vis.is_empty() {
        let msg = if app.mgr.devices().is_empty() {
            platform_note()
        } else {
            "No devices match your search or category."
        };
        for (i, line) in text
            .wrap(msg, 14.0, l.list.width() - 48.0, 3)
            .iter()
            .enumerate()
        {
            text.draw_center(
                p,
                line,
                l.list.center().x,
                l.list.y() + 56.0 + i as f32 * 20.0,
                14.0,
                t.text_muted,
            );
        }
        return;
    }
    let page = page_size(l);
    p.push_clip(Rect::new(
        l.list.x() + 1.0,
        l.list.y() + 4.0,
        l.list.width() - 2.0,
        l.list.height() - 8.0,
    ));
    for (i, dev) in vis.iter().skip(app.scroll).take(page).enumerate() {
        let r = Rect::new(
            l.list.x() + 6.0,
            l.list.y() + 8.0 + i as f32 * row_h(),
            l.list.width() - 12.0,
            row_h() - 4.0,
        );
        let selected = app.selected.as_deref() == Some(dev.id.as_str());
        suite::list_row(
            p,
            r,
            &suite::palette(t.kind),
            r.contains(app.hover),
            selected,
        );
        // Icon chip.
        let chip = Rect::new(r.x() + 10.0, r.center().y - 18.0, 36.0, 36.0);
        p.rounded_rect(chip, 9.0, chip_color(app));
        category_icon(
            p,
            Some(dev.category),
            chip.center(),
            if selected && !t.is_glass() {
                t.accent
            } else if selected {
                BRAND
            } else {
                t.text_muted
            },
        );
        let pill_w = text.width(dev.status.short_label(), 12.0) + 26.0;
        let name_max = r.width() - 64.0 - pill_w - 18.0;
        text.draw(
            p,
            &text.fit(&dev.name, 14.0, name_max),
            r.x() + 58.0,
            r.y() + 22.0,
            14.0,
            t.text,
        );
        let sub = match (&dev.manufacturer, &dev.driver) {
            (Some(m), Some(d)) => format!("{m}  ·  driver {d}"),
            (Some(m), None) => format!("{m}  ·  {}", dev.location),
            (None, Some(d)) => format!("driver {d}  ·  {}", dev.location),
            (None, None) => dev.location.clone(),
        };
        text.draw(
            p,
            &text.fit(&sub, 12.0, name_max),
            r.x() + 58.0,
            r.y() + 41.0,
            12.0,
            t.text_muted,
        );
        status_pill(app, text, p, r.right() - 12.0, r.center().y, dev.status);
    }
    p.pop_clip();
    if vis.len() > page {
        let track = Rect::new(
            l.list.right() - 8.0,
            l.list.y() + 10.0,
            4.0,
            l.list.height() - 20.0,
        );
        p.rounded_rect(track, 2.0, t.border.with_alpha(90));
        let thumb_h = (track.height() * page as f32 / vis.len() as f32).max(28.0);
        let max_scroll = vis.len() - page;
        let frac = app.scroll.min(max_scroll) as f32 / max_scroll as f32;
        p.rounded_rect(
            Rect::new(
                track.x(),
                track.y() + (track.height() - thumb_h) * frac,
                4.0,
                thumb_h,
            ),
            2.0,
            t.text_faint,
        );
    }
}

fn draw_detail(app: &App, text: &Text, p: &mut Painter, l: &Layout) {
    let t = &app.theme;
    panel(app, p, l.detail, t.radius_lg);
    let Some(dev) = app.selected_device() else {
        text.draw_center(
            p,
            "Select a device to see its properties.",
            l.detail.center().x,
            l.detail.y() + 56.0,
            13.5,
            t.text_muted,
        );
        return;
    };
    let x = l.detail.x() + 18.0;
    let inner_w = l.detail.width() - 36.0;
    // Icon + name (up to 2 lines) + category.
    let chip = Rect::new(x, l.detail.y() + 18.0, 44.0, 44.0);
    p.rounded_rect(chip, 11.0, chip_color(app));
    category_icon(
        p,
        Some(dev.category),
        chip.center(),
        if t.is_glass() { BRAND } else { t.accent },
    );
    let name_lines = text.wrap(&dev.name, 16.0, inner_w - 58.0, 2);
    for (i, line) in name_lines.iter().enumerate() {
        text.draw(
            p,
            line,
            x + 58.0,
            l.detail.y() + 38.0 + i as f32 * 20.0,
            16.0,
            t.text,
        );
    }
    let cat_y = l.detail.y() + 38.0 + name_lines.len() as f32 * 20.0;
    text.draw(p, dev.category.label(), x + 58.0, cat_y, 12.5, t.text_muted);
    status_pill(
        app,
        text,
        p,
        l.detail.right() - 18.0,
        cat_y + 18.0,
        dev.status,
    );
    text.draw(p, dev.status.label(), x, cat_y + 22.0, 13.0, t.text_muted);

    // Property rows.
    let mut rows: Vec<(String, String)> = vec![
        (
            "Manufacturer".into(),
            dev.manufacturer.clone().unwrap_or_else(|| "—".into()),
        ),
        (
            "Driver".into(),
            dev.driver.clone().unwrap_or_else(|| "None bound".into()),
        ),
        ("Location".into(), dev.location.clone()),
        ("Device ID".into(), dev.id.clone()),
    ];
    rows.extend(dev.properties.iter().cloned());
    let rows_top = cat_y + 44.0;
    let diag_h = 124.0;
    // 24px between card and Update button carries the disabled-
    // button reason line.
    let diag_top = l.update_btn.y() - 38.0 - diag_h;
    let rows_bottom = diag_top - 12.0;
    p.push_clip(Rect::new(
        l.detail.x() + 1.0,
        rows_top - 16.0,
        l.detail.width() - 2.0,
        rows_bottom - rows_top + 16.0,
    ));
    let mut y = rows_top;
    let mut shown_rows = 0usize;
    for (k, v) in &rows {
        if y > rows_bottom {
            break;
        }
        shown_rows += 1;
        text.draw(p, &text.fit(k, 12.5, 118.0), x, y, 12.5, t.text_muted);
        let vlines = text.wrap(v, 12.5, inner_w - 128.0, 2);
        for (i, line) in vlines.iter().enumerate() {
            text.draw(p, line, x + 128.0, y + i as f32 * 16.0, 12.5, t.text);
        }
        y += 22.0 + (vlines.len().saturating_sub(1) as f32) * 16.0;
    }
    if shown_rows < rows.len() {
        text.draw(
            p,
            &format!("+{} more properties not shown", rows.len() - shown_rows),
            x,
            rows_bottom,
            12.5,
            t.text_muted,
        );
    }
    p.pop_clip();

    // Actions.
    let toggle = if dev.status == Status::Disabled {
        Action::Enable
    } else {
        Action::Disable
    };
    let toggle_block = action_block_reason(dev, toggle, app.permission);
    let toggle_ok = toggle_block.is_none();
    button(
        app,
        text,
        p,
        l.enable_btn,
        toggle.label(),
        Some(if toggle == Action::Enable {
            Color::rgb(0x16, 0xa3, 0x4a)
        } else if t.is_glass() {
            BRAND
        } else {
            t.accent
        }),
        toggle_ok,
    );
    let uninstall_block = action_block_reason(dev, Action::Uninstall, app.permission);
    let uninstall_ok = uninstall_block.is_none();
    // Outlined danger button.
    let ub = l.uninstall_btn;
    p.rounded_rect(
        ub,
        10.0,
        if uninstall_ok && ub.contains(app.hover) {
            t.danger.with_alpha(36)
        } else {
            t.control
        },
    );
    p.border(
        ub,
        10.0,
        1.0,
        t.danger.with_alpha(if uninstall_ok { 255 } else { 90 }),
    );
    text.draw_center(
        p,
        "Uninstall device",
        ub.center().x,
        ub.center().y + 5.0,
        13.5,
        t.danger.with_alpha(if uninstall_ok { 255 } else { 120 }),
    );
    // Diagnosis card: honest verdict + driver-update reality,
    // anchored above the actions so properties never overlap it.
    let diag = diagnose(dev);
    let sev_color = match diag.severity {
        Severity::Ok => Color::rgb(0x16, 0xa3, 0x4a),
        Severity::Info => t.accent,
        Severity::Warning => Color::rgb(0xd9, 0x77, 0x06),
        Severity::Problem => t.danger,
    };
    let card = Rect::new(x, diag_top, inner_w, diag_h);
    p.rounded_rect(card, 12.0, sev_color.with_alpha(22));
    p.border(card, 12.0, 1.0, sev_color.with_alpha(140));
    p.rounded_rect(Rect::new(x, diag_top, 4.0, diag_h), 2.0, sev_color);
    text.draw(p, "DIAGNOSIS", x + 14.0, diag_top + 22.0, 10.5, sev_color);
    text.draw(
        p,
        &text.fit(&diag.headline, 14.0, inner_w - 28.0),
        x + 14.0,
        diag_top + 42.0,
        14.0,
        t.text,
    );
    let mut dy = diag_top + 60.0;
    for line in text.wrap(&diag.detail, 12.0, inner_w - 28.0, 2) {
        text.draw(p, &line, x + 14.0, dy, 12.0, t.text_muted);
        dy += 16.0;
    }
    text.draw(
        p,
        &text.fit(&diag.driver_update.summary, 11.5, inner_w - 28.0),
        x + 14.0,
        diag_top + diag_h - 14.0,
        11.5,
        t.text_faint,
    );
    // Update is always preflight-blocked today (no driver store, or
    // not applicable); the button is disabled and the reason line
    // above it says why. Clicking it still surfaces the reason in
    // the status line via request_action.
    let update_block = action_block_reason(dev, Action::UpdateDriver, app.permission);
    if let Some(reason) = toggle_block
        .as_ref()
        .or(uninstall_block.as_ref())
        .or(update_block.as_ref())
    {
        text.draw(
            p,
            &text.fit(reason, 11.5, inner_w),
            x,
            l.update_btn.y() - 10.0,
            11.5,
            t.text_faint,
        );
    }
    button(
        app,
        text,
        p,
        l.update_btn,
        "Update driver",
        None,
        update_block.is_none(),
    );
}

fn draw_confirm(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32, state: &ConfirmState) {
    let t = &app.theme;
    let action = state.action;
    // Dim the chrome; the dialog itself is fully opaque in every theme.
    p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::BLACK.with_alpha(120));
    let d = dialog_rect(w, h);
    p.shadow(
        d,
        16.0,
        Point::new(0.0, 10.0),
        28.0,
        Color::BLACK.with_alpha(140),
    );
    p.rounded_rect(d, 16.0, t.dialog_surface());
    p.border(d, 16.0, 1.0, t.border);
    // Identity comes from the snapshot the confirmation was issued
    // for, sanitized: the dialog must name the exact device (name,
    // id and location), not whatever the list now shows.
    let dev_name = sanitize_terminal(&state.snapshot.name, 96);
    text.draw(
        p,
        &format!("{}?", action.label()),
        d.x() + 24.0,
        d.y() + 42.0,
        19.0,
        t.text,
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
        .wrap(&body, 14.0, d.width() - 48.0, 3)
        .iter()
        .enumerate()
    {
        text.draw(
            p,
            line,
            d.x() + 24.0,
            d.y() + 72.0 + i as f32 * 20.0,
            14.0,
            t.text_muted,
        );
    }
    // Identity lines wrap (never fit-truncate the distinguishing
    // serial suffix out of view).
    let id_line = format!("ID: {}", sanitize_terminal(&state.snapshot.id, 256));
    for (i, line) in text
        .wrap(&id_line, 12.5, d.width() - 48.0, 2)
        .iter()
        .enumerate()
    {
        text.draw(
            p,
            line,
            d.x() + 24.0,
            d.y() + 148.0 + i as f32 * 16.0,
            12.5,
            t.text_muted,
        );
    }
    let loc_line = format!(
        "Location: {}",
        sanitize_terminal(&state.snapshot.location, 256)
    );
    for (i, line) in text
        .wrap(&loc_line, 12.5, d.width() - 48.0, 2)
        .iter()
        .enumerate()
    {
        text.draw(
            p,
            line,
            d.x() + 24.0,
            d.y() + 182.0 + i as f32 * 16.0,
            12.5,
            t.text_muted,
        );
    }
    if w < DIALOG_MIN_W || h < DIALOG_MIN_H {
        text.draw(
            p,
            "Window too small: enlarge it to confirm.",
            d.x() + 24.0,
            d.y() + 222.0,
            12.5,
            t.danger,
        );
    }
    let (cancel, confirm) = dialog_buttons(d);
    button(app, text, p, cancel, "Cancel", None, true);
    button(
        app,
        text,
        p,
        confirm,
        action.label(),
        Some(if action == Action::Uninstall {
            Color::rgb(0xdc, 0x26, 0x26)
        } else if t.is_glass() {
            BRAND
        } else {
            t.accent
        }),
        true,
    );
}

// ---------- input ----------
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
    let l = layout(w, h);
    app.page = page_size(&l);
    for (i, kind) in [ThemeKind::Light, ThemeKind::Dark, ThemeKind::Glass]
        .iter()
        .enumerate()
    {
        if l.theme_btns[i].contains(pt) {
            if app.theme.kind != *kind {
                app.theme = match kind {
                    ThemeKind::Light => suite::theme_for(ThemeKind::Light),
                    ThemeKind::Dark => suite::theme_for(ThemeKind::Dark),
                    ThemeKind::Glass => suite::theme_for(ThemeKind::Glass),
                };
                app.save_prefs();
            }
            return;
        }
    }
    if l.refresh_btn.contains(pt) {
        app.refresh();
        return;
    }
    if l.rescan_btn.contains(pt) {
        app.request_action(Action::Rescan);
        return;
    }
    // Sidebar categories.
    if l.sidebar.contains(pt) {
        let counts = app.mgr.category_counts();
        let mut cats: Vec<Option<Category>> = vec![None];
        cats.extend(counts.iter().map(|(c, _)| Some(*c)));
        let idx = ((y - l.sidebar.y() - 42.0) / cat_row_h()).floor();
        // Only rows actually drawn are clickable.
        let row_bottom = l.sidebar.y() + 42.0 + (idx + 1.0) * cat_row_h() - 4.0;
        if idx >= 0.0 && row_bottom <= l.sidebar.bottom() - 8.0 {
            if let Some(cat) = cats.get(idx as usize) {
                if app.category != *cat {
                    app.category = *cat;
                    app.scroll = 0;
                    app.reconcile_selection();
                    app.save_prefs();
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
    // Device list.
    if l.list.contains(pt) {
        let row = ((y - l.list.y() - 8.0) / row_h()).floor();
        if row < 0.0 || row as usize >= page_size(&l) {
            return;
        }
        let idx = app.scroll + row as usize;
        let vis = app.visible();
        if let Some(dev) = vis.get(idx) {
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

fn render_png(app: &App, text: &Text, path: &str) {
    let (w, h) = (1240u32, 780u32);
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
    let app = App::with_locale(
        theme_from(choice),
        args.search.clone(),
        args.category.or(prefs.category),
        locale,
        args.problems_only || prefs.problems_only,
    );
    let text = if rendering {
        Text::load_hermetic()
    } else {
        Text::load()
    };

    if let Mode::Render(path) = &resolved.mode {
        render_png(&app, &text, path);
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
    let mut app = app;
    loop {
        let mut dirty = true;
        app.page = page_size(&layout(w as f32, h as f32));
        // Expiry with no following event must still redraw, or
        // the cancelled dialog stays on screen indefinitely.
        let expired = app.expire_pending(Instant::now());
        let event = window.next_event(Duration::from_millis(200));
        if event.is_none() && !expired {
            dirty = false;
        }
        match event {
            Some(Event::Close) => break,
            Some(Event::Resize { width, height }) => {
                w = width;
                h = height;
            }
            Some(Event::MouseMove { x, y, .. }) => app.hover = Point::new(x as f32, y as f32),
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
                    let page = page_size(&layout(w as f32, h as f32));
                    let n = app.visible().len();
                    let max_scroll = n.saturating_sub(page);
                    let step = (delta_y * 3.0).round() as i32;
                    app.scroll = (app.scroll as i32 + step).clamp(0, max_scroll as i32) as usize;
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
                let page = page_size(&layout(w as f32, h as f32));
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
                } else if matches!(key, Key::Char('z')) && modifiers.primary() {
                    app.undo();
                } else {
                    // Any other key is intervening for an armed undo.
                    app.disarm_undo();
                    match key {
                        Key::Escape => {
                            let had_category = app.category.is_some();
                            app.query.clear();
                            app.category = None;
                            app.scroll = 0;
                            app.reconcile_selection();
                            if had_category {
                                app.save_prefs();
                            }
                        }
                        Key::Backspace => app.search_backspace(),
                        Key::Down => app.move_selection(1, page),
                        Key::Up => app.move_selection(-1, page),
                        Key::PageDown => app.move_selection(page as i32, page),
                        Key::PageUp => app.move_selection(-(page as i32), page),
                        Key::Home => {
                            app.scroll = 0;
                            app.move_selection(-(app.visible().len() as i32), page);
                        }
                        Key::End => {
                            let n = app.visible().len();
                            app.move_selection(n as i32, page);
                        }
                        Key::F(5) => app.refresh(),
                        Key::Char('r') if modifiers.primary() => app.refresh(),
                        Key::Char('p') if modifiers.primary() => app.toggle_problems(),
                        Key::Char('e') if modifiers.primary() => app.export_inventory(),
                        _ => dirty = false,
                    }
                }
            }
            _ => {}
        }
        if dirty {
            let scale = window.scale_factor();
            let (pw, ph) = ((w as f32 * scale) as u32, (h as f32 * scale) as u32);
            let mut fb = Framebuffer::new(pw.max(1), ph.max(1));
            draw(&app, &text, &mut fb, w as f32, h as f32, scale);
            window.present(fb.pixels(), pw, ph);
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
