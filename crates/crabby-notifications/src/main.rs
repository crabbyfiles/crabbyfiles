//! Crabby Notifications — notification center on the Crabby UI
//! engine (own platform/render/text/theme crates, no
//! frameworks, no new dependencies, no emojis: icons are drawn
//! vector shapes).
//!
//!   crabby-notifications [--theme light|dark|glass] [--demo]
//!                        [--store PATH] [--focus off|dnd|focus]
//!                        [--tab inbox|history|apps|platform]
//!                        [--dialog details|clear]
//!   crabby-notifications --render out.png  (headless screenshot)
//! Env equivalents: CRABBY_NOTIFICATIONS_THEME / _RENDER / _STORE.
//! Env CRABBY_NOTIFICATIONS_RENDER_STATE=history|apps|dnd renders
//! those demo states for screenshots (see apply_render_state).
//! CRABBY_NOTIFICATIONS_RENDER_SIZE=2560x1440 sizes the render
//! frame; CRABBY_NOTIFICATIONS_STATE=empty|error|loading|dialog
//! forces that render-only UI state for screenshot QA (never
//! live); CRABBY_NOTIFICATIONS_ACCENT=coral|teal|navy picks the
//! accent token.
//!
//! Honest limits, labelled in the window (Platform tab): Linux
//! D-Bus is wired opt-in (`--serve-dbus`); Windows toast and
//! macOS bridges are designed stubs with tested payload
//! conversion. Banners are drawn by this window.

use crabby_suite_ui::chrome;
use crabby_suite_ui::{
    border_alpha, breakpoint, content, control_token, dialog, elevation, hover_fill, icon_token,
    ink_alpha, panel_size, radius_token, row_pitch, scrim_alpha, shadow_alpha, sidebar_token,
    space_token, stroke, type_token, wash_alpha, HoverFades,
};

use std::path::PathBuf;
use std::time::{Duration, Instant};

use chrome::{Btn, Hits, Pal, Text};
use crabby_notifications::model::{
    future_label, relative_label, seed_demo, Center, Delivery, FocusMode, Group, NewNotification,
    Notification, Source, Urgency,
};
use crabby_notifications::{all_bridges, encode_png_argb, LocalClock, Locale};
use crabby_suite_ui::{app_palette, app_palette_with_accent, load_shared_accent, AccentChoice};
use foundation::{Color, Point, Rect};
use platform::{create_window, Event, Key as PKey, MouseButton, WindowConfig};
use render::framebuffer::{DamageRect, DamageSet};
use render::{Framebuffer, Painter};
use ui::ThemeKind;

const TABS: [&str; 4] = ["Inbox", "History", "Apps", "Platform"];
const DEMO_NOW_UNIX: i64 = 1_797_372_330; // Tue 2026-12-15 17:05:30 at UTC-5

// ---------- shared design tokens (no local palette fork) ----------
// Every surface/ink/accent resolves from the shared
// `AppPalette` (`color.*`, bridged into `Pal` for the chrome
// helpers) plus suite `Pal` semantic tokens;
// density/FramePacer/DamageSet are picked up, not forked.
// AccentChoice, load_shared_accent (shared
// `appearance.accent`) and app_palette_with_accent are
// shared crabby-suite-ui tokens, not a per-app copy;
// the per-app CRABBY_<APP>_ACCENT env still wins.

/// `motion.*` adoption: sidebar/command-bar hover now
/// fades via the shared suite-ui `HoverFades` /
/// `hover_fill` helper (`motion.hover-in` 120ms /
/// `motion.hover-out` 180ms; reduced motion snaps;
/// slot category 0 = sidebar tabs, 1 = command-bar
/// theme buttons 0..2 and refresh at 16), ticked by the
/// event loop, which caps its wait at the frame interval
/// while a fade animates. The event-loop sleep cap
/// below remains a wakeup bound — how long the loop
/// may sleep before rechecking tick/expiry state with
/// no following event — not a transition duration, so
/// it stays a named local constant rather than
/// borrowing a motion token with the wrong meaning.
const TICK_WAKEUP_CAP: Duration = Duration::from_millis(250);

/// Render-only forced UI state (store refresh is synchronous,
/// so loading never claims async progress in the live app;
/// dialog arms the real clear-all confirmation and never
/// clears anything).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum UiState {
    Normal,
    Empty,
    Error,
    Loading,
    Dialog,
}

/// Shared `AppPalette` bridged into `Pal`, accent choice
/// applied to the accent roles only; semantic good/warn/
/// danger/info stay suite tokens in every accent.
fn notifications_pal(kind: ThemeKind, accent: AccentChoice) -> Pal {
    let app = app_palette_with_accent(kind, accent);
    let mut pal = Pal::from_app_palette(&app, &chrome::palette(kind));
    if accent != AccentChoice::Coral {
        pal.accent_top = app.accent.lerp(Color::BLACK, 0.12);
    }
    pal.focus = app.accent_ink;
    pal
}

fn accent_fill(app: &App) -> Color {
    app_palette_with_accent(app.kind, app.accent).accent
}

/// Pending redraw flags hoisted outside the event loop: hover
/// damage can never downgrade a pending full redraw, and a
/// click/key coalescing inside one pacer interval cannot lose
/// its full frame (e.g. a confirmation dialog or a toast).
#[derive(Default)]
struct PendingRedraw {
    dirty: bool,
    full: bool,
}
impl PendingRedraw {
    fn invalidate_region(&mut self) {
        self.dirty = true;
    }
    fn request_full(&mut self) {
        self.dirty = true;
        self.full = true;
    }
    fn clear_after_present(&mut self) {
        self.dirty = false;
        self.full = false;
    }
}

fn env_accent(raw: Option<std::ffi::OsString>) -> Result<Option<AccentChoice>, String> {
    match raw {
        None => Ok(None),
        Some(v) => {
            let v = v
                .into_string()
                .map_err(|_| "CRABBY_NOTIFICATIONS_ACCENT is not valid UTF-8".to_string())?;
            AccentChoice::from_name(&v).map(Some).ok_or_else(|| {
                format!("unknown CRABBY_NOTIFICATIONS_ACCENT {v:?} (coral|teal|navy)")
            })
        }
    }
}

fn env_ui_state(raw: Option<std::ffi::OsString>) -> Result<Option<UiState>, String> {
    match raw {
        None => Ok(None),
        Some(v) => {
            let v = v
                .into_string()
                .map_err(|_| "CRABBY_NOTIFICATIONS_STATE is not valid UTF-8".to_string())?;
            match v.as_str() {
                "empty" => Ok(Some(UiState::Empty)),
                "error" => Ok(Some(UiState::Error)),
                "loading" => Ok(Some(UiState::Loading)),
                "dialog" => Ok(Some(UiState::Dialog)),
                _ => Err(format!(
                    "unknown CRABBY_NOTIFICATIONS_STATE {v:?} (empty|error|loading|dialog)"
                )),
            }
        }
    }
}

fn parse_render_size(s: &str) -> Option<(u32, u32)> {
    let (w, h) = s.split_once('x')?;
    if w.is_empty()
        || h.is_empty()
        || !w.bytes().all(|b| b.is_ascii_digit())
        || !h.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let (w, h) = (w.parse().ok()?, h.parse().ok()?);
    (1000..=3840)
        .contains(&w)
        .then_some(())
        .and((720..=2160).contains(&h).then_some((w, h)))
}

fn env_render_size(raw: Option<std::ffi::OsString>) -> Result<Option<(u32, u32)>, String> {
    match raw {
        None => Ok(None),
        Some(v) => {
            let v = v
                .into_string()
                .map_err(|_| "CRABBY_NOTIFICATIONS_RENDER_SIZE is not valid UTF-8".to_string())?;
            parse_render_size(&v).map(Some).ok_or_else(|| {
                format!("invalid CRABBY_NOTIFICATIONS_RENDER_SIZE {v:?} (WxH, 1000x720..3840x2160)")
            })
        }
    }
}

/// Frame geometry shared by draw and tests: deep navy sidebar
/// (density `sidebar_w`, 232 at 100%) on wide windows,
/// collapsing to a tab chip row below 1100px; content capped
/// at 1720 and centred on desktop widths, full-frame on
/// laptop widths.
struct Layout {
    sidebar: Option<Rect>,
    nav: [Rect; 4],
    content_x: f32,
    content_w: f32,
    content_y: f32,
    content_h: f32,
    accent_btn: Rect,
    theme_btns: [Rect; 3],
    refresh_btn: Rect,
    status_bar: Rect,
}

fn layout_content(w: f32, h: f32) -> Layout {
    let sidebar_w = if w >= breakpoint::SIDEBAR_W {
        crabby_suite_ui::density_metrics()
            .sidebar_w
            .clamp(sidebar_token(232.0), sidebar_token(300.0))
    } else {
        0.0
    };
    let sidebar = (sidebar_w > 0.0).then(|| Rect::new(0.0, 0.0, sidebar_w, h));
    let mut nav = [Rect::ZERO; 4];
    for (i, r) in nav.iter_mut().enumerate() {
        *r = Rect::new(
            space_token(16.0),
            124.0 + i as f32 * row_pitch::NAV,
            (sidebar_w - space_token(32.0)).max(0.0),
            control_token(42.0),
        );
    }
    let avail = (w - sidebar_w - space_token(48.0)).max(320.0);
    let content_w = avail.min(content::STANDARD);
    let content_x = sidebar_w + space_token(24.0) + (avail - content_w) / 2.0;
    let refresh_btn = Rect::new(
        content_x + content_w - 84.0,
        20.0,
        84.0,
        control_token(36.0),
    );
    let tx = refresh_btn.x() - space_token(12.0) - 192.0;
    let theme_btns = [
        Rect::new(tx, 20.0, 64.0, control_token(36.0)),
        Rect::new(tx + 64.0, 20.0, 64.0, control_token(36.0)),
        Rect::new(tx + 128.0, 20.0, 64.0, control_token(36.0)),
    ];
    let accent_btn = Rect::new(tx - 36.0 - space_token(12.0), 20.0, 36.0, 36.0);
    let status_bar = Rect::new(content_x, h - 36.0 - space_token(12.0), content_w, 36.0);
    // Collapsed sidebar: a tab chip row sits under the header.
    let content_y = if sidebar.is_some() { 84.0 } else { 128.0 };
    let content_h = (status_bar.y() - space_token(12.0) - content_y).max(200.0);
    Layout {
        sidebar,
        nav,
        content_x,
        content_w,
        content_y,
        content_h,
        accent_btn,
        theme_btns,
        refresh_btn,
        status_bar,
    }
}

/// Draw-path derived data (counts + inbox groups), cached so
/// hover repaints do not rescan/reallocate the whole center
/// every frame. Invalidated explicitly on any activation or
/// tick change, and aged out after 750ms so snooze/expiry
/// boundaries still move counts without a mutation.
#[derive(Clone, Copy, Default)]
struct Counts {
    unread: usize,
    snoozed: usize,
    critical: usize,
    history: usize,
    items: usize,
    apps: usize,
}

struct DerivedCache {
    at: Instant,
    counts: Counts,
    groups: Vec<Group>,
}

#[derive(Clone, PartialEq)]
enum Dialog {
    None,
    Details(u64),
    ClearAll(Vec<u64>),
    ClearHistory(Vec<u64>),
}

/// Hit-id component encoding: app/action ids may contain
/// ':' (D-Bus action keys, --post --app-id), which would
/// otherwise split into the wrong verb/target. '%' and ':'
/// are percent-encoded at construction and decoded here.
fn hit_enc(s: &str) -> String {
    s.replace('%', "%25").replace(':', "%3A")
}

fn hit_dec(s: &str) -> String {
    s.replace("%3A", ":").replace("%25", "%")
}

/// Bounded escaped echo for CLI success lines: an app id or
/// path containing newlines/ANSI must not forge log lines.
fn echo_bounded(v: &str) -> String {
    let capped: String = v.chars().take(128).collect();
    if v.chars().count() > 128 {
        format!("{capped:?}...")
    } else {
        format!("{capped:?}")
    }
}

/// Hostile app/action names must not forge status lines or
/// spoof direction: strip controls/bidi marks, cap length.
fn status_safe(v: &str) -> String {
    let cleaned: String = v
        .chars()
        .filter(|c| {
            !c.is_control()
                && !matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{feff}')
        })
        .take(64)
        .collect();
    if cleaned.trim().is_empty() {
        "(unnamed)".into()
    } else {
        cleaned
    }
}

struct App {
    kind: ThemeKind,
    accent: AccentChoice,
    ui_state: UiState,
    derived: Option<DerivedCache>,
    tab: usize,
    hover: Point,
    /// Per-element sidebar/command-bar hover fades via
    /// the shared suite-ui `HoverFades` (`motion.hover-in`
    /// 120ms / `motion.hover-out` 180ms; reduced motion
    /// snaps).
    hover_fades: HoverFades,
    hits: Hits,
    status: String,
    demo: bool,
    center: Center,
    store_path: Option<PathBuf>,
    frozen_now: Option<i64>,
    start: Instant,
    selected: Option<u64>,
    dialog: Dialog,
    toast: Option<u64>,
    scroll: f32,
    test_counter: usize,
    collapsed_groups: std::collections::HashSet<String>,
    locale: Locale,
    /// Shared-store sync: merges external `--post`/`--serve-dbus`
    /// writes instead of clobbering them on save, and preserves
    /// unsaved local edits across a tick reload.
    store_sync: Option<crabby_notifications::StoreSync>,
    /// Cheap stat gate for the tick fingerprint check, plus
    /// when it last ran (same-stat rewrites are still caught
    /// by the periodic fingerprint).
    store_stat: Option<(Option<std::time::SystemTime>, u64, bool)>,
    last_store_check: Instant,
    /// Local clock for quiet hours/schedules: a DST-aware
    /// timezone when zone data is available, else the legacy
    /// fixed offset. Re-evaluated every tick, so a DST
    /// transition applies without a restart.
    clock: LocalClock,
    /// Shared-store reload failed; retry next tick and never
    /// persist over a store we could not read.
    store_reload_failed: bool,
    /// Sound engine honouring recorded decisions for posts
    /// made in this window. Disabled in demo/render and by
    /// `--no-sound` / `CRABBY_NOTIFICATIONS_SOUND=off`.
    sound: crabby_notifications::SoundEngine,
}

fn store_stat_of(path: &std::path::Path) -> Option<(Option<std::time::SystemTime>, u64, bool)> {
    std::fs::symlink_metadata(path)
        .ok()
        .map(|m| (m.modified().ok(), m.len(), m.file_type().is_symlink()))
}

impl App {
    fn new(
        kind: ThemeKind,
        demo: bool,
        store_path: Option<PathBuf>,
        focus: Option<FocusMode>,
        clock: LocalClock,
        no_sound: bool,
    ) -> Self {
        let mut center = Center::default();
        let mut status: String;
        let mut store_path = store_path;
        let mut store_sync = None;
        if demo {
            seed_demo(&mut center, DEMO_NOW_UNIX);
            status =
                "Demo data: seeded notifications. Linux D-Bus wired opt-in - see Platform.".into();
        } else if let Some(path) = &store_path {
            let existed = crabby_notifications::store_entry_exists(path);
            match crabby_notifications::StoreSync::open(path) {
                Ok((loaded, sync)) => {
                    center = loaded;
                    store_sync = Some(sync);
                    status = if existed {
                        format!("Loaded from {}.", echo_bounded(&path.display().to_string()))
                    } else {
                        "No store yet; notifications you receive will be saved.".into()
                    };
                }
                Err(e) => {
                    // Never clobber a corrupt/oversized/symlinked
                    // store: run session-only until it is repaired.
                    status = format!("Store unreadable ({e}); not overwriting it.");
                    store_path = None;
                }
            }
        } else {
            status =
                "Session only. Start with --store PATH to persist, --demo for sample data.".into();
        }
        center.set_clock(
            if demo {
                DEMO_NOW_UNIX
            } else {
                crabby_notifications::now_unix()
            },
            &clock,
        );
        if let Some(mode) = focus {
            center.focus = mode;
            if mode != FocusMode::Off {
                status = format!(
                    "{} is on: only {} notifications banner.",
                    mode.label(),
                    if mode == FocusMode::Focus {
                        "critical and allow-listed"
                    } else {
                        "critical"
                    }
                );
            }
        }
        // Demo opens with the newest banner-worthy item as a
        // toast, unless a focus mode would have held it back.
        let toast = if demo && center.effective_focus() == FocusMode::Off {
            center
                .items()
                .iter()
                .find(|n| n.app_id == "crabby-calendar")
                .map(|n| n.id)
        } else {
            None
        };
        let selected = center.items().first().map(|n| n.id);
        let store_stat = store_path.as_ref().and_then(|p| store_stat_of(p));
        Self {
            kind,
            accent: AccentChoice::Coral,
            ui_state: UiState::Normal,
            derived: None,
            tab: 0,
            hover: Point::new(-10.0, -10.0),
            hover_fades: HoverFades::new(crabby_suite_ui::SuiteA11y::load().reduced_motion()),
            hits: Hits::default(),
            status,
            demo,
            center,
            store_path,
            frozen_now: if demo { Some(DEMO_NOW_UNIX) } else { None },
            start: Instant::now(),
            selected,
            dialog: Dialog::None,
            toast,
            scroll: 0.0,
            test_counter: 0,
            collapsed_groups: std::collections::HashSet::new(),
            locale: Locale::En,
            store_sync,
            store_stat,
            // First tick checks the fingerprint immediately.
            last_store_check: Instant::now() - Duration::from_secs(60),
            clock,
            store_reload_failed: false,
            sound: crabby_notifications::SoundEngine::new(no_sound || demo),
        }
    }

    /// Cached counts/groups for the draw path (see
    /// DerivedCache). Recomputed at most every 750ms and
    /// immediately after `invalidate_derived`.
    fn derived(&mut self) -> &DerivedCache {
        let stale = self
            .derived
            .as_ref()
            .map(|d| d.at.elapsed() >= Duration::from_millis(750))
            .unwrap_or(true);
        if stale {
            let now = self.now();
            self.derived = Some(DerivedCache {
                at: Instant::now(),
                counts: Counts {
                    unread: self.center.unread(now),
                    snoozed: self.center.snoozed_count(now),
                    critical: self.center.critical_count(),
                    history: self.center.history().len(),
                    items: self.center.items().len(),
                    apps: self.center.permissions.len(),
                },
                groups: self.center.groups(),
            });
        }
        self.derived.as_ref().expect("derived just filled")
    }

    fn invalidate_derived(&mut self) {
        self.derived = None;
    }

    fn now(&self) -> i64 {
        match self.frozen_now {
            Some(t) => t,
            None => crabby_notifications::now_unix(),
        }
    }

    fn persist(&mut self) {
        if self.demo || self.store_reload_failed {
            // Never clobber a shared store whose reload failed;
            // tick retries the merge first, then persists any
            // local edits made meanwhile.
            return;
        }
        if let Some(sync) = &mut self.store_sync {
            // Merge-before-save: an external write since our
            // last sync is merged in, never overwritten. A
            // corrupt newer store refuses the save outright.
            match sync.save(&mut self.center) {
                Ok(()) => {
                    self.store_stat = self.store_path.as_ref().and_then(|p| store_stat_of(p));
                    self.last_store_check = Instant::now();
                    self.prune_selection();
                }
                Err(e) => {
                    self.store_reload_failed = true;
                    self.status = format!("Could not save: {e}");
                }
            }
        }
    }

    /// Selection/dialog/toast must not point at notifications
    /// an external merge removed.
    fn prune_selection(&mut self) {
        let live = |id: u64| self.center.get(id).is_some();
        if self.selected.map(|id| !live(id)).unwrap_or(false) {
            self.selected = self.center.items().first().map(|n| n.id);
        }
        if self.toast.map(|id| !live(id)).unwrap_or(false) {
            self.toast = None;
        }
        if let Dialog::Details(id) = self.dialog {
            if !live(id) {
                self.dialog = Dialog::None;
            }
        }
        // Skip building the app-id set when nothing is
        // collapsed (retain on an empty set is a no-op).
        if !self.collapsed_groups.is_empty() {
            let apps: std::collections::HashSet<&str> = self
                .center
                .items()
                .iter()
                .map(|n| n.app_id.as_str())
                .collect();
            self.collapsed_groups.retain(|a| apps.contains(a.as_str()));
        }
    }

    /// Per-tick housekeeping: shared-store merge, expiry and
    /// snooze wake-ups. The merge is three-way, so unsaved
    /// local edits (read flags, focus override) survive an
    /// external write instead of being reloaded away.
    fn tick(&mut self) -> bool {
        if self.demo {
            return false;
        }
        let mut changed = false;
        let mut was_reload_failed = false;
        if let Some(path) = self.store_path.clone() {
            let stat = store_stat_of(&path);
            // Stat gate keeps the per-frame tick cheap; the
            // periodic fingerprint catches same-stat rewrites.
            if stat != self.store_stat || self.last_store_check.elapsed() >= Duration::from_secs(2)
            {
                self.store_stat = stat;
                self.last_store_check = Instant::now();
                if let Some(sync) = &mut self.store_sync {
                    match sync.reload_if_changed(&mut self.center) {
                        Ok(merged) => {
                            was_reload_failed = self.store_reload_failed;
                            self.store_reload_failed = false;
                            if merged {
                                changed = true;
                                self.status = "Merged shared notification store changes.".into();
                                self.prune_selection();
                            }
                        }
                        Err(e) => {
                            // Fail closed: keep local state, do
                            // not persist over the unreadable
                            // store, retry on a later tick. The
                            // sync fingerprint has not advanced,
                            // so the change is not consumed.
                            self.store_reload_failed = true;
                            self.status = format!("Shared store reload failed ({e}); will retry.");
                        }
                    }
                }
            }
        }
        let now = self.now();
        // Weekday + minute-of-day for quiet hours/schedules
        // from the local clock (DST-aware zone when available).
        self.center.set_clock(now, &self.clock);
        let expired = self.center.expire_due(now);
        let woken = self.center.wake_due(now);
        if expired > 0 || !woken.is_empty() {
            changed = true;
            if let Some(id) = woken.first() {
                // Wake unread always; banner only if current
                // focus/permission rules would banner it.
                if self
                    .center
                    .get(*id)
                    .map(|n| self.toast_eligible(n))
                    .unwrap_or(false)
                {
                    self.toast = Some(*id);
                }
                self.status = "A snoozed notification is back.".into();
            }
        }
        // Digest timer: a due summary delivers once focus is
        // off (deliver_due_digest defers under focus/DND and
        // never drains into a blocked digest app). A banner
        // outcome becomes the toast; a silent one still lands
        // in the inbox and is named in the status line.
        let digest_before = self.center.digest.len();
        let digest_outcome = self.center.deliver_due_digest(now, false);
        let digest_delivered = digest_outcome.delivered().is_some();
        if let Some((summary, outcome)) = digest_outcome.delivered() {
            if outcome.delivery.is_banner() {
                self.toast = outcome.id;
            }
            self.status = format!(
                "Digest: {} notification{} while you were away ({}).",
                summary.total,
                if summary.total == 1 { "" } else { "s" },
                outcome.delivery.label()
            );
            self.prune_selection();
        }
        // Expiry/wake/digest may have removed the item the
        // dialog/selection/toast points at; prune here, not
        // only inside a successful persist (session-only and
        // failed-save ticks must not leave a dialog open on a
        // gone notification).
        self.prune_selection();
        if expired > 0
            || !woken.is_empty()
            || was_reload_failed
            || digest_delivered
            || self.center.digest.len() != digest_before
        {
            changed = true;
            self.persist();
        }
        let _ = self.start;
        if changed {
            self.invalidate_derived();
        }
        changed
    }

    /// A banner toast may only show while current delivery
    /// rules would banner it: snooze wake-ups, quiet-hours
    /// toggles and external merges must not bypass focus/DND
    /// or per-app banner permissions.
    fn toast_eligible(&self, n: &Notification) -> bool {
        if let Some(perm) = self.center.permission(&n.app_id) {
            if !perm.allowed || !perm.banners {
                return false;
            }
        }
        match self.center.effective_focus() {
            FocusMode::Off => true,
            FocusMode::DoNotDisturb => n.urgency == Urgency::Critical,
            FocusMode::Focus => {
                n.urgency == Urgency::Critical
                    || self
                        .center
                        .permission(&n.app_id)
                        .map(|perm| perm.allow_in_focus)
                        .unwrap_or(false)
            }
        }
    }

    fn click(&mut self, pt: Point) {
        if let Some(id) = self.hits.hit(pt).map(str::to_string) {
            self.activate(&id);
        }
    }

    fn send_test(&mut self) {
        const SAMPLES: [(&str, &str, &str, &str, Urgency); 4] = [
            (
                "crabby-mail",
                "Crabby Mail",
                "New message",
                "A teammate replied to the release checklist thread.",
                Urgency::Normal,
            ),
            (
                "crabby-backup",
                "Crabby Backup",
                "Snapshot verified",
                "The latest backup passed its integrity check.",
                Urgency::Low,
            ),
            (
                "crabby-calendar",
                "Crabby Calendar",
                "Standup in 10 minutes",
                "Daily sync with the shell team.",
                Urgency::Normal,
            ),
            (
                "crabby-security",
                "Crabby Security",
                "Password expires soon",
                "Your password expires in 3 days. Update it to keep access.",
                Urgency::Critical,
            ),
        ];
        let (app_id, app_name, title, body, urgency) = SAMPLES[self.test_counter % SAMPLES.len()];
        self.test_counter = self.test_counter.saturating_add(1);
        let now = self.now();
        let mut new = NewNotification::new(app_id, app_name, title, body)
            .urgency(urgency)
            .action("open", "Open");
        // Test posts are sample data even in real mode:
        // label the source so inbox/history/details never
        // present them as genuine posts.
        new.source = Source::Demo;
        match self.center.post(new, now) {
            Ok(outcome) => {
                self.selected = outcome.id.or(self.selected);
                self.scroll = 0.0;
                let sound = self.sound.play_decision(
                    &outcome.sound,
                    urgency,
                    crabby_notifications::sound::now_ms(),
                );
                match &outcome.delivery {
                    Delivery::Banner => {
                        self.toast = outcome.id;
                        self.status = format!("{app_name}: {title} ({})", sound.label());
                    }
                    Delivery::Silent(why) => {
                        self.toast = None;
                        self.status = format!("Held silently: {why}. It is in the inbox.");
                    }
                    Delivery::Suppressed(why) => {
                        self.toast = None;
                        self.status = format!("Suppressed: {why}. Recorded in history.");
                    }
                }
            }
            Err(e) => self.status = e,
        }
        self.persist();
    }

    fn activate(&mut self, id: &str) {
        // Any activation may mutate the center; the next draw
        // recomputes counts/groups instead of serving stale.
        self.invalidate_derived();
        // Modal first: stale hits (theme/tab/group/accent/
        // refresh) must not act behind an open dialog.
        if self.dialog != Dialog::None && !id.starts_with("dialog-") && !id.starts_with("confirm-")
        {
            return;
        }
        if id == "accent" {
            self.accent = self.accent.next();
            self.status = format!("{} accent", self.accent.name());
            return;
        }
        if id == "refresh" {
            // Force the shared-store fingerprint check now
            // instead of waiting for the periodic tick; demo
            // data is frozen and says so.
            if self.demo {
                self.status = "Demo data is frozen; nothing to refresh.".into();
            } else {
                self.last_store_check = Instant::now() - Duration::from_secs(60);
                if !self.tick() {
                    self.status = "Refreshed: no shared-store changes.".into();
                }
            }
            return;
        }
        let now = self.now();
        if let Some(t) = id.strip_prefix("theme:") {
            if let Some(kind) = chrome::theme_from_str(t) {
                self.kind = kind;
            }
            return;
        }
        if let Some(app_id) = id.strip_prefix("toggle-group:") {
            let app_id = hit_dec(app_id);
            if !self.collapsed_groups.remove(&app_id)
                && self.center.items().iter().any(|n| n.app_id == app_id)
            {
                self.collapsed_groups.insert(app_id);
            }
            return;
        }
        if let Some(t) = id.strip_prefix("tab:") {
            if let Ok(n) = t.parse::<usize>() {
                self.tab = n.min(TABS.len() - 1);
                self.scroll = 0.0;
            }
            return;
        }
        match id {
            "focus:off" => self.set_focus(FocusMode::Off),
            "focus:dnd" => self.set_focus(FocusMode::DoNotDisturb),
            "focus:focus" => self.set_focus(FocusMode::Focus),
            "quiet-toggle" => {
                self.center.quiet_hours.enabled = !self.center.quiet_hours.enabled;
                if self.center.effective_focus() != FocusMode::Off {
                    self.toast = None;
                }
                self.status = format!(
                    "Quiet hours {} ({}).",
                    if self.center.quiet_hours.enabled {
                        "on"
                    } else {
                        "off"
                    },
                    self.center.quiet_hours.label()
                );
                self.persist();
            }
            "send-test" => self.send_test(),
            "mark-all-read" => {
                let n = self.center.mark_all_read();
                self.status = format!("Marked {n} as read.");
                self.persist();
            }
            "clear-all" => {
                self.dialog = Dialog::ClearAll(self.center.items().iter().map(|n| n.id).collect())
            }
            "clear-history" => {
                self.dialog =
                    Dialog::ClearHistory(self.center.history().iter().map(|h| h.id).collect())
            }
            "dialog-close" => self.dialog = Dialog::None,
            "confirm-clear-nocrit" => {
                let Dialog::ClearAll(ids) = &self.dialog else {
                    return;
                };
                let n = self.center.clear_ids(&ids.clone(), now, false);
                self.dialog = Dialog::None;
                self.toast = None;
                self.status = format!("Cleared {n}; critical items kept. See History.");
                self.persist();
            }
            "confirm-clear-all" => {
                let Dialog::ClearAll(ids) = &self.dialog else {
                    return;
                };
                let n = self.center.clear_ids(&ids.clone(), now, true);
                self.dialog = Dialog::None;
                self.toast = None;
                self.selected = None;
                self.status = format!("Cleared {n} notifications. See History.");
                self.persist();
            }
            "confirm-clear-history" => {
                let Dialog::ClearHistory(ids) = &self.dialog else {
                    return;
                };
                let n = self.center.clear_history_ids(&ids.clone());
                self.dialog = Dialog::None;
                self.status = format!("History cleared ({n} entries).");
                self.persist();
            }
            "toast-close" => self.toast = None,
            _ => self.activate_item(id, now),
        }
    }

    fn set_focus(&mut self, mode: FocusMode) {
        self.center.focus = mode;
        self.toast = None;
        self.status = match mode {
            FocusMode::Off => "Focus off: banners show normally.".into(),
            FocusMode::DoNotDisturb => {
                "Do not disturb on: only critical notifications banner.".into()
            }
            FocusMode::Focus => {
                "Focus on: critical and allow-listed apps (Apps tab) banner.".into()
            }
        };
        self.persist();
    }

    fn activate_item(&mut self, id: &str, now: i64) {
        let mut parts = id.splitn(3, ':');
        let (verb, a, b) = (
            parts.next().unwrap_or(""),
            parts.next().unwrap_or(""),
            parts.next().unwrap_or(""),
        );
        match verb {
            "card" => {
                if let Ok(nid) = a.parse::<u64>() {
                    if self.center.get(nid).is_some() {
                        self.selected = Some(nid);
                        self.center.mark_read(nid);
                    }
                }
            }
            "details" | "toast-open" => {
                if let Ok(nid) = a.parse::<u64>() {
                    if self.center.get(nid).is_some() {
                        self.selected = Some(nid);
                        self.dialog = Dialog::Details(nid);
                        self.toast = None;
                    }
                }
            }
            "dismiss" => {
                if let Ok(nid) = a.parse::<u64>() {
                    if self.center.dismiss(nid, now) {
                        self.status = "Dismissed. It is in History.".into();
                        if self.toast == Some(nid) {
                            self.toast = None;
                        }
                        self.persist();
                    }
                }
            }
            "snooze" => {
                if let Ok(nid) = a.parse::<u64>() {
                    match self.center.snooze(nid, 15, now) {
                        Ok(_) => {
                            self.status = "Snoozed for 15 minutes.".into();
                            if self.toast == Some(nid) {
                                self.toast = None;
                            }
                            self.persist();
                        }
                        Err(e) => self.status = e,
                    }
                }
            }
            "action" => {
                if let Ok(nid) = a.parse::<u64>() {
                    match self.center.invoke_action(nid, &hit_dec(b), now) {
                        Ok(action) => {
                            self.status = format!(
                                "Action \"{}\" recorded. App callback is not wired yet.",
                                status_safe(&action.label)
                            );
                        }
                        Err(e) => self.status = e,
                    }
                    if self.toast == Some(nid) {
                        self.toast = None;
                    }
                    self.persist();
                }
            }
            "clear-group" => {
                let n = self.center.clear_group(&hit_dec(a), now);
                self.status = format!("Cleared {n} from that app. See History.");
                self.persist();
            }
            "app-toggle" => {
                // a = percent-encoded app_id, b = field
                let a_owned = hit_dec(a);
                let a = a_owned.as_str();
                if !matches!(
                    b,
                    "allowed" | "banners" | "allow_in_focus" | "keep_history" | "digest" | "sound"
                ) {
                    self.status = format!("Unknown permission field {}.", echo_bounded(b));
                    return;
                }
                if !self.center.can_store_permission(a) {
                    self.status = "Permission table is full; cannot add that app.".into();
                    return;
                }
                let app_name = self
                    .center
                    .permission(a)
                    .map(|p| p.app_name.clone())
                    .unwrap_or_else(|| a.to_string());
                if b == "digest" {
                    let on = !self.center.permission(a).map(|p| p.digest).unwrap_or(true);
                    match self.center.set_app_digest(a, &app_name, on) {
                        Ok(dropped) => {
                            self.status = format!(
                                "{}: Digest {}{}.",
                                status_safe(&app_name),
                                if on { "on" } else { "off" },
                                if dropped > 0 {
                                    format!(" ({dropped} queued dropped)")
                                } else {
                                    String::new()
                                }
                            );
                        }
                        Err(e) => self.status = e,
                    }
                    self.persist();
                    return;
                }
                let perm = self.center.permission_mut(a, &app_name);
                let (label, value) = match b {
                    "allowed" => {
                        perm.allowed = !perm.allowed;
                        ("Allowed", perm.allowed)
                    }
                    "banners" => {
                        perm.banners = !perm.banners;
                        ("Banners", perm.banners)
                    }
                    "allow_in_focus" => {
                        perm.allow_in_focus = !perm.allow_in_focus;
                        ("Banners in Focus", perm.allow_in_focus)
                    }
                    "sound" => {
                        perm.sound = !perm.sound;
                        ("Sound", perm.sound)
                    }
                    _ => {
                        perm.keep_history = !perm.keep_history;
                        ("Keep history", perm.keep_history)
                    }
                };
                self.status = format!(
                    "{}: {label} {}.",
                    status_safe(&app_name),
                    if value { "on" } else { "off" }
                );
                self.persist();
            }
            "digest-flush" => {
                let outcome = self.center.deliver_due_digest(now, true);
                if let Some((_, post)) = outcome.delivered() {
                    if post.delivery.is_banner() {
                        self.toast = post.id;
                    }
                    self.selected = post.id.or(self.selected);
                }
                self.status = outcome.label();
                self.persist();
            }
            "dialog-dismiss" => {
                if let Dialog::Details(nid) = self.dialog {
                    self.center.dismiss(nid, now);
                    self.status = "Dismissed. It is in History.".into();
                    self.persist();
                }
                self.dialog = Dialog::None;
            }
            "dialog-snooze" => {
                if let Dialog::Details(nid) = self.dialog {
                    let mins: i64 = a.parse().unwrap_or(-1);
                    if !(1..=10_080).contains(&mins) {
                        self.status = "Snooze length out of range.".into();
                        return;
                    }
                    match self.center.snooze(nid, mins, now) {
                        Ok(_) => {
                            self.status = format!("Snoozed for {mins} minutes.");
                            self.persist();
                        }
                        Err(e) => self.status = e,
                    }
                }
                self.dialog = Dialog::None;
            }
            "dialog-action" => {
                if let Dialog::Details(nid) = self.dialog {
                    match self.center.invoke_action(nid, &hit_dec(a), now) {
                        Ok(action) => {
                            self.status = format!(
                                "Action \"{}\" recorded. App callback is not wired yet.",
                                status_safe(&action.label)
                            );
                        }
                        Err(e) => self.status = e,
                    }
                    self.persist();
                }
                self.dialog = Dialog::None;
            }
            _ => {}
        }
    }

    fn move_selection(&mut self, delta: i32) {
        let ids: Vec<u64> = self.center.items().iter().map(|n| n.id).collect();
        if ids.is_empty() {
            return;
        }
        let idx = self
            .selected
            .and_then(|s| ids.iter().position(|i| *i == s))
            .unwrap_or(0);
        let next = (idx as i64 + i64::from(delta)).clamp(0, ids.len() as i64 - 1) as usize;
        self.selected = Some(ids[next]);
        self.center.mark_read(ids[next]);
    }
}

// ---------- drawing ----------

fn urgency_color(u: Urgency, pal: &Pal) -> Color {
    // Semantic suite tokens only; info is the shared teal.
    match u {
        Urgency::Low => pal.faint,
        Urgency::Normal => pal.info,
        Urgency::Critical => pal.danger,
    }
}

/// Width a chrome button needs so its label never truncates:
/// measured label plus the density button padding on both
/// sides (the same padding `chrome::button` fits the label
/// inside) plus a small breathing margin for fake-bold.
/// Hardcoding `label + 40` broke as soon as the user's
/// padding slider moved `button_pad_x` past 20px.
fn btn_w(text: &Text, label: &str, size: f32) -> f32 {
    let pad_x = crabby_suite_ui::density::metrics().button_pad_x;
    text.width(label, size) + pad_x * 2.0 + 6.0
}

/// Deterministic per-app avatar color from the app id,
/// drawn from shared semantic tokens (no local hex fork).
fn app_color(app_id: &str, pal: &Pal) -> Color {
    let colors = [
        pal.info, pal.good, pal.warn, pal.danger, pal.accent, pal.muted,
    ];
    let hash: usize = app_id.bytes().map(|b| b as usize).sum();
    colors[hash % colors.len()]
}

#[allow(clippy::too_many_arguments)]
fn avatar(
    text: &Text,
    p: &mut Painter,
    app_id: &str,
    app_name: &str,
    cx: f32,
    cy: f32,
    r: f32,
    pal: &Pal,
) {
    // Suite apps show their shared per-app tile icon (same as
    // the launcher); other apps keep the initial-letter disc.
    if let Some(icon) = crabby_suite_ui::icons::suite_icon_for_app_id(app_id) {
        crabby_suite_ui::icons::draw_app_tile_icon(
            text,
            p,
            icon.glyph,
            None,
            icon.tint(),
            Point::new(cx, cy),
            r * 2.0,
        );
        return;
    }
    p.circle(Point::new(cx, cy), r, app_color(app_id, pal));
    let initial = app_name.chars().next().unwrap_or('?').to_string();
    text.draw_center(p, &initial, cx, cy + r * 0.38, r * 1.05, Color::WHITE, true);
}

fn draw(app: &mut App, text: &Text, fb: &mut Framebuffer, w: f32, h: f32, scale: f32) {
    draw_clipped(app, text, fb, w, h, scale, None)
}

/// Full frame, optionally clipped to a damage rect (hover
/// repaint into the retained framebuffer).
fn draw_clipped(
    app: &mut App,
    text: &Text,
    fb: &mut Framebuffer,
    w: f32,
    h: f32,
    scale: f32,
    clip: Option<Rect>,
) {
    let app_pal = app_palette(app.kind);
    let pal = notifications_pal(app.kind, app.accent);
    if w < breakpoint::COMPACT_W || h < breakpoint::COMPACT_H {
        // Below this, dialog buttons/toggles clip or overlap
        // and hits would be confirmable blind. Draw only an
        // honest resize message, register no hits.
        app.hits.clear();
        let mut p = Painter::new(fb);
        p.set_scale(scale);
        if let Some(c) = clip {
            p.push_clip(c);
        }
        p.rounded_rect_gradient(
            Rect::new(0.0, 0.0, w, h),
            0.0,
            app_pal.bg_top,
            app_pal.bg_bottom,
        );
        text.draw_bold(
            &mut p,
            "Window too small",
            24.0,
            48.0,
            type_token(16.0),
            app_pal.ink,
        );
        text.draw(
            &mut p,
            "Resize to at least 720x520 to use Crabby Notifications.",
            24.0,
            76.0,
            type_token(13.0),
            app_pal.muted,
        );
        if clip.is_some() {
            p.pop_clip();
        }
        return;
    }
    let glass = app.kind == ThemeKind::Glass;
    let l = layout_content(w, h);
    // Fill the derived cache before borrowing counts/groups.
    let counts = app.derived().counts;
    app.hits.clear();
    let mut p = Painter::new(fb);
    p.set_scale(scale);
    if let Some(c) = clip {
        p.push_clip(c);
    }
    p.rounded_rect_gradient(
        Rect::new(0.0, 0.0, w, h),
        0.0,
        app_pal.bg_top,
        app_pal.bg_bottom,
    );
    if let Some(sidebar) = l.sidebar {
        draw_sidebar(app, text, &mut p, &l, sidebar, counts);
    }
    // Header: title/subtitle clamped clear of the command pill.
    let title_max = (l.accent_btn.x() - l.content_x - space_token(24.0)).max(120.0);
    text.draw_bold(
        &mut p,
        &text.fit("Notifications", type_token(24.0), title_max),
        l.content_x,
        40.0,
        type_token(24.0),
        app_pal.ink,
    );
    let subtitle = if app.demo {
        "Demo data - seeded notifications, sample only"
    } else {
        "Inbox, focus modes, history and per-app permissions"
    };
    text.draw(
        &mut p,
        &text.fit(subtitle, type_token(13.0), title_max),
        l.content_x,
        60.0,
        type_token(13.0),
        app_pal.muted,
    );
    draw_command_bar(app, text, &mut p, &l);
    if l.sidebar.is_none() {
        // Collapsed sidebar: tab chips under the header.
        let mut cx = l.content_x;
        for (i, label) in app.locale.tabs().iter().enumerate() {
            let cw = text.width(label, type_token(13.0)) + space_token(36.0);
            let r = Rect::new(cx, 76.0, cw, control_token(36.0));
            let active = app.tab == i;
            if active {
                p.rounded_rect(r, radius_token(18.0), accent_fill(app));
            } else if r.contains(app.hover) && app.dialog == Dialog::None {
                p.rounded_rect(r, radius_token(18.0), app_pal.teal_soft);
            } else {
                p.rounded_rect(r, radius_token(18.0), app_pal.content.with_alpha(255));
                p.border(r, radius_token(18.0), stroke::HAIRLINE, app_pal.line);
            }
            text.draw_center(
                &mut p,
                label,
                r.center().x,
                r.center().y + 5.0,
                type_token(13.0),
                if active {
                    app_pal.on_accent
                } else {
                    app_pal.ink
                },
                active,
            );
            app.hits.push(r, format!("tab:{i}"));
            cx += cw + space_token(8.0);
        }
    }
    match app.tab {
        0 => draw_inbox(
            app,
            text,
            &mut p,
            l.content_x,
            l.content_y,
            l.content_w,
            l.content_h,
            &pal,
            glass,
        ),
        1 => draw_history(
            app,
            text,
            &mut p,
            l.content_x,
            l.content_y,
            l.content_w,
            l.content_h,
            &pal,
            glass,
        ),
        2 => draw_apps(
            app,
            text,
            &mut p,
            l.content_x,
            l.content_y,
            l.content_w,
            l.content_h,
            &pal,
            glass,
        ),
        _ => draw_platform(
            app,
            text,
            &mut p,
            l.content_x,
            l.content_y,
            l.content_w,
            l.content_h,
            &pal,
            glass,
        ),
    }
    if matches!(
        app.ui_state,
        UiState::Empty | UiState::Error | UiState::Loading
    ) {
        draw_state(app, text, &mut p, &l);
    }
    draw_status_bar(app, text, &mut p, &l, &pal);
    draw_toast(app, text, &mut p, &l, &pal);
    draw_dialog(app, text, &mut p, w, h, &pal);
    if clip.is_some() {
        p.pop_clip();
    }
}

fn draw_sidebar(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    l: &Layout,
    sidebar: Rect,
    counts: Counts,
) {
    let app_pal = app_palette(app.kind);
    // Deep navy sidebar in every theme (shared chrome tokens):
    // small 18px crab mark, no tile, coral-active section.
    p.rounded_rect_gradient(sidebar, 0.0, app_pal.chrome, app_pal.chrome_bottom);
    chrome::crab_mark(p, Point::new(34.0, 36.0), icon_token(9.0), accent_fill(app));
    text.draw(
        p,
        "Notifications",
        54.0,
        42.0,
        type_token(17.0),
        Color::WHITE,
    );
    text.draw(
        p,
        "Crabby notification center",
        space_token(28.0),
        72.0,
        type_token(12.5),
        Color::WHITE.with_alpha(ink_alpha::STRONG),
    );
    let white_a = Color::WHITE.with_alpha(ink_alpha::STRONG);
    text.draw(
        p,
        "SECTIONS",
        space_token(28.0),
        112.0,
        type_token(12.0),
        white_a,
    );
    let focus_label = match app.center.effective_focus() {
        FocusMode::Off => "banners on",
        FocusMode::DoNotDisturb => "do not disturb",
        FocusMode::Focus => "focus on",
    };
    let rows: [(String, String); 4] = [
        (
            app.locale.tabs()[0].to_string(),
            if counts.unread > 0 {
                format!("{} unread", counts.unread)
            } else {
                format!("{}", counts.items)
            },
        ),
        (
            app.locale.tabs()[1].to_string(),
            format!("{}", counts.history),
        ),
        (app.locale.tabs()[2].to_string(), format!("{}", counts.apps)),
        (app.locale.tabs()[3].to_string(), focus_label.into()),
    ];
    for (i, (label, count)) in rows.iter().enumerate() {
        let r = l.nav[i];
        let active = app.tab == i;
        let fade = app.hover_fades.fade(
            (0, i),
            !active && r.contains(app.hover) && app.dialog == Dialog::None,
        );
        if active {
            p.rounded_rect(r, radius_token(12.0), accent_fill(app));
        } else if fade > 0.001 {
            p.rounded_rect(r, radius_token(12.0), hover_fill(app_pal.teal_soft, fade));
        }
        let fg = if active {
            app_pal.on_accent
        } else {
            Color::WHITE
        };
        p.circle(Point::new(r.x() + 24.0, r.center().y), 4.0, fg);
        text.draw(
            p,
            label,
            r.x() + space_token(42.0),
            r.center().y + 5.0,
            type_token(14.0),
            fg,
        );
        text.draw_right(
            p,
            count,
            r.right() - space_token(16.0),
            r.center().y + 5.0,
            type_token(13.0),
            if active { fg } else { white_a },
            false,
        );
        app.hits.push(r, format!("tab:{i}"));
    }
    // Honest source/status list pinned to the sidebar foot.
    let store_label = if app.demo {
        "demo seed (sample)"
    } else if app.store_reload_failed {
        "store unreadable - retrying"
    } else if app.store_path.is_some() {
        "shared store"
    } else {
        "session only"
    };
    let sources: [(&str, &str); 4] = [
        ("Store", store_label),
        ("Focus", focus_label),
        ("Linux D-Bus", "opt-in --serve-dbus"),
        ("Win/macOS", "stubs (Platform)"),
    ];
    let base = sidebar.bottom() - space_token(24.0) - sources.len() as f32 * 18.0 - 22.0;
    text.draw(
        p,
        "SOURCES",
        space_token(28.0),
        base,
        type_token(11.5),
        white_a,
    );
    for (i, (label, source)) in sources.iter().enumerate() {
        let ry = base + 20.0 + i as f32 * 18.0;
        p.circle(Point::new(34.0, ry - 4.0), 4.0, app_pal.teal);
        text.draw(
            p,
            &text.fit(
                &format!("{label}: {source}"),
                type_token(11.5),
                sidebar.width() - space_token(56.0),
            ),
            space_token(48.0),
            ry,
            type_token(11.5),
            Color::WHITE,
        );
    }
}

fn draw_command_bar(app: &mut App, text: &Text, p: &mut Painter, l: &Layout) {
    let app_pal = app_palette(app.kind);
    let pill_r = Rect::new(
        l.accent_btn.x() - space_token(8.0),
        16.0,
        l.refresh_btn.right() - l.accent_btn.x() + space_token(16.0),
        control_token(44.0),
    );
    p.rounded_rect(pill_r, radius_token(22.0), app_pal.content.with_alpha(255));
    p.border(pill_r, radius_token(22.0), stroke::HAIRLINE, app_pal.line);
    p.circle(l.accent_btn.center(), 10.0, accent_fill(app));
    p.circle_border(l.accent_btn.center(), 10.0, stroke::RING, app_pal.line);
    app.hits.push(l.accent_btn, "accent");
    for (i, name) in ["Light", "Dark", "Glass"].into_iter().enumerate() {
        let r = l.theme_btns[i];
        let kind = [ThemeKind::Light, ThemeKind::Dark, ThemeKind::Glass][i];
        let active = app.kind == kind;
        let fade = app.hover_fades.fade(
            (1, i),
            !active && r.contains(app.hover) && app.dialog == Dialog::None,
        );
        if active {
            p.rounded_rect(r, r.height() / 2.0, accent_fill(app));
        } else if fade > 0.001 {
            p.rounded_rect(r, r.height() / 2.0, hover_fill(app_pal.teal_soft, fade));
        }
        text.draw_center(
            p,
            name,
            r.center().x,
            r.center().y + 5.0,
            type_token(13.0),
            if active {
                app_pal.on_accent
            } else {
                app_pal.ink
            },
            active,
        );
        app.hits.push(r, format!("theme:{}", name.to_lowercase()));
    }
    let r = l.refresh_btn;
    let fade = app
        .hover_fades
        .fade((1, 16), r.contains(app.hover) && app.dialog == Dialog::None);
    if fade > 0.001 {
        p.rounded_rect(r, r.height() / 2.0, hover_fill(app_pal.teal_soft, fade));
    }
    text.draw_center(
        p,
        "Refresh",
        r.center().x,
        r.center().y + 5.0,
        type_token(13.0),
        app_pal.ink,
        false,
    );
    app.hits.push(r, "refresh");
}

fn draw_status_bar(app: &App, text: &Text, p: &mut Painter, l: &Layout, pal: &Pal) {
    let app_pal = app_palette(app.kind);
    p.rounded_rect(
        l.status_bar,
        radius_token(18.0),
        app_pal.content.with_alpha(255),
    );
    p.border(
        l.status_bar,
        radius_token(18.0),
        stroke::HAIRLINE,
        app_pal.line,
    );
    p.circle(
        Point::new(l.status_bar.x() + 20.0, l.status_bar.center().y),
        4.0,
        accent_fill(app),
    );
    let hint = "Linux D-Bus wired opt-in - see Platform";
    let hint_w = text.width(hint, type_token(12.0));
    let show_hint = l.status_bar.width() > hint_w + 420.0;
    let status_max = if show_hint {
        l.status_bar.width() - hint_w - space_token(64.0)
    } else {
        l.status_bar.width() - space_token(48.0)
    };
    text.draw(
        p,
        &text.fit(&app.status, type_token(12.5), status_max.max(80.0)),
        l.status_bar.x() + space_token(34.0),
        l.status_bar.center().y + 4.5,
        type_token(12.5),
        pal.muted,
    );
    if show_hint {
        text.draw_right(
            p,
            hint,
            l.status_bar.right() - space_token(18.0),
            l.status_bar.center().y + 4.5,
            type_token(12.0),
            pal.faint,
            false,
        );
    }
}

/// Empty/error/loading overlay card (render-only forced;
/// store refresh is synchronous so loading is never claimed
/// live).
fn draw_state(app: &App, text: &Text, p: &mut Painter, l: &Layout) {
    let app_pal = app_palette(app.kind);
    let cx = l.content_x + l.content_w / 2.0;
    let card = Rect::new(
        cx - panel_size::STATE_W / 2.0,
        l.content_y + 120.0,
        panel_size::STATE_W,
        panel_size::STATE_H,
    );
    p.rounded_rect(card, radius_token(18.0), app_pal.content.with_alpha(255));
    p.border(card, radius_token(18.0), stroke::HAIRLINE, app_pal.line);
    chrome::crab_mark(
        p,
        Point::new(card.center().x, card.y() + 52.0),
        icon_token(13.0),
        accent_fill(app),
    );
    let (title, body) = match app.ui_state {
        UiState::Empty => (
            "All caught up",
            "No live notifications are waiting. History and per-app permissions stay in the rail.",
        ),
        UiState::Error => (
            "Notification store could not be read",
            "The shared store could not be merged. Local state is kept and nothing is overwritten; press Refresh and try again.",
        ),
        UiState::Loading => (
            "Refreshing notifications\u{2026}",
            "Merging the shared store and checking expiry, snooze wake-ups and the digest queue.",
        ),
        UiState::Normal | UiState::Dialog => return,
    };
    text.draw_center(
        p,
        title,
        card.center().x,
        card.y() + 104.0,
        type_token(19.0),
        app_pal.ink,
        true,
    );
    for (i, line) in text
        .wrap(body, type_token(13.5), card.width() - space_token(80.0), 3)
        .iter()
        .enumerate()
    {
        text.draw_center(
            p,
            line,
            card.center().x,
            card.y() + 134.0 + i as f32 * 19.0,
            type_token(13.5),
            app_pal.muted,
            false,
        );
    }
    if app.ui_state == UiState::Loading {
        let bar = Rect::new(
            card.center().x - 110.0,
            card.bottom() - 6.0 - space_token(36.0),
            220.0,
            6.0,
        );
        p.rounded_rect(bar, 3.0, app_pal.line);
        p.rounded_rect(
            Rect::new(bar.x(), bar.y(), 88.0, 6.0),
            3.0,
            accent_fill(app),
        );
    }
}

fn toggle(
    text: &Text,
    p: &mut Painter,
    x: f32,
    y: f32,
    on: bool,
    pal: &Pal,
    label: &str,
    label_w: f32,
) -> Rect {
    // Label left, switch right-aligned within label_w.
    let shown = text.fit(label, type_token(12.5), label_w - space_token(56.0));
    text.draw(p, &shown, x, y + 16.0, type_token(12.5), pal.ink);
    let r = Rect::new(x + label_w - 46.0, y, 46.0, control_token(24.0));
    p.rounded_rect(
        r,
        radius_token(12.0),
        if on { pal.accent } else { pal.chip },
    );
    if !on {
        p.border(r, radius_token(12.0), stroke::HAIRLINE, pal.border);
    }
    let knob_x = if on { r.x() + 34.0 } else { r.x() + 12.0 };
    p.circle(Point::new(knob_x, y + 12.0), 9.0, Color::WHITE);
    r
}

/// Look up `nid` through a previously built id->index map,
/// revalidating the indexed slot: if the center was mutated
/// after the index was built (dismiss/remove inline in a
/// card), a stale index misses rather than returning the
/// wrong notification.
fn indexed_notification<'a>(
    items: &'a [Notification],
    index: &std::collections::HashMap<u64, usize>,
    nid: u64,
) -> Option<&'a Notification> {
    index
        .get(&nid)
        .and_then(|&i| items.get(i))
        .filter(|item| item.id == nid)
}

#[allow(clippy::too_many_arguments)]
fn draw_inbox(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    pal: &Pal,
    glass: bool,
) {
    let now = app.now();
    let side_w = if w >= breakpoint::SIDE_PANEL_WIDE_W {
        panel_size::SIDE_W_WIDE
    } else {
        panel_size::SIDE_W
    };
    // ---- left column: focus + summary + actions ----
    let focus_card = Rect::new(x, y, side_w, panel_size::FOCUS_CARD_H);
    chrome::card(p, focus_card, pal, glass);
    chrome::heading(text, p, "Focus", x + space_token(16.0), y + 30.0, pal);
    let effective = app.center.effective_focus();
    let modes = [
        (FocusMode::Off, "Off", "focus:off"),
        (FocusMode::DoNotDisturb, "Do not disturb", "focus:dnd"),
        (FocusMode::Focus, "Focus", "focus:focus"),
    ];
    let mut mx = x + space_token(16.0);
    for (mode, label, id) in modes.iter() {
        let bw = btn_w(text, label, type_token(12.0));
        let r = Rect::new(mx, y + 44.0, bw, control_token(34.0));
        mx += bw + 6.0;
        let style = if app.center.focus == *mode {
            Btn::Accent
        } else {
            Btn::Normal
        };
        chrome::button(
            text,
            p,
            r,
            label,
            style,
            pal,
            r.contains(app.hover),
            type_token(12.0),
        );
        app.hits.push(r, *id);
    }
    let focus_note = match effective {
        FocusMode::Off => "Banners show for every allowed app.",
        FocusMode::DoNotDisturb => {
            "Only critical notifications banner. The rest wait here silently."
        }
        FocusMode::Focus => "Critical plus allow-listed apps banner (set per app in Apps).",
    };
    for (i, line) in text
        .wrap(focus_note, type_token(12.5), side_w - space_token(32.0), 2)
        .iter()
        .enumerate()
    {
        text.draw(
            p,
            line,
            x + space_token(16.0),
            y + 102.0 + i as f32 * 17.0,
            type_token(12.5),
            pal.muted,
        );
    }
    // Quiet hours toggle.
    let qy = y + 140.0;
    let quiet_label = format!("Quiet hours {}", app.center.quiet_hours.label());
    let r = toggle(
        text,
        p,
        x + space_token(16.0),
        qy,
        app.center.quiet_hours.enabled,
        pal,
        &quiet_label,
        side_w - space_token(32.0),
    );
    app.hits.push(r, "quiet-toggle");
    text.draw(
        p,
        "Acts as do not disturb on schedule.",
        x + space_token(16.0),
        qy + 44.0,
        type_token(11.5),
        pal.faint,
    );
    if effective != app.center.focus {
        text.draw(
            p,
            "Quiet hours are active right now.",
            x + space_token(16.0),
            qy + 64.0,
            type_token(11.5),
            pal.warn,
        );
    }
    // Summary counts.
    let sy = y + 216.0 + space_token(12.0);
    let summary = Rect::new(x, sy, side_w, panel_size::SUMMARY_H);
    chrome::card(p, summary, pal, glass);
    chrome::heading(text, p, "Summary", x + space_token(16.0), sy + 30.0, pal);
    let counts = app.derived().counts;
    let rows = [
        ("Unread", counts.unread),
        ("Snoozed", counts.snoozed),
        ("Critical", counts.critical),
        ("In history", counts.history),
    ];
    for (i, (label, value)) in rows.iter().enumerate() {
        let ry = sy + 52.0 + i as f32 * 17.0;
        text.draw(
            p,
            label,
            x + space_token(16.0),
            ry,
            type_token(12.5),
            pal.muted,
        );
        text.draw_right(
            p,
            &value.to_string(),
            x + side_w - space_token(16.0),
            ry,
            type_token(12.5),
            pal.ink,
            true,
        );
    }
    // Actions.
    let ay = sy + 118.0 + space_token(12.0);
    let send = Rect::new(x, ay, side_w, control_token(40.0));
    chrome::button_ex(
        text,
        p,
        send,
        "Send test notification",
        Btn::Accent,
        pal,
        chrome::BtnState {
            hover: send.contains(app.hover),
            pressed: false,
            focused: true,
        },
        type_token(13.5),
    );
    if send.bottom() <= y + h {
        app.hits.push(send, "send-test");
    }
    let half = (side_w - space_token(8.0)) / 2.0;
    let mark = Rect::new(x, ay + 48.0, half, control_token(36.0));
    chrome::button(
        text,
        p,
        mark,
        "Mark all read",
        Btn::Normal,
        pal,
        mark.contains(app.hover),
        type_token(12.5),
    );
    if mark.bottom() <= y + h {
        app.hits.push(mark, "mark-all-read");
    }
    let clear = Rect::new(
        x + half + space_token(8.0),
        ay + 48.0,
        half,
        control_token(36.0),
    );
    chrome::button(
        text,
        p,
        clear,
        "Clear all",
        Btn::Danger,
        pal,
        clear.contains(app.hover),
        type_token(12.5),
    );
    if clear.bottom() <= y + h {
        app.hits.push(clear, "clear-all");
    }
    // Digest card: queued silenced items, policy state and
    // a manual flush. Automatic delivery runs on the tick
    // once focus is off; this button forces it now.
    let dy = ay + 84.0 + space_token(12.0);
    if dy + 150.0 <= y + h {
        let dcard = Rect::new(x, dy, side_w, panel_size::DND_CARD_H);
        chrome::card(p, dcard, pal, glass);
        chrome::heading(
            text,
            p,
            &app.locale.t("digest"),
            x + space_token(16.0),
            dy + 30.0,
            pal,
        );
        let status = app.center.digest_status(now);
        let queued_line = if !status.enabled {
            "Digest is off; silenced items wait in the inbox.".to_string()
        } else if status.queued == 0 {
            "Nothing silenced is waiting for a summary.".to_string()
        } else if status.deferred_by_focus {
            format!(
                "{} silenced waiting; summary delivers when focus ends.",
                status.queued
            )
        } else if status.due {
            format!("{} silenced waiting; summary is due.", status.queued)
        } else {
            format!("{} silenced waiting for the next summary.", status.queued)
        };
        for (i, line) in text
            .wrap(
                &queued_line,
                type_token(12.5),
                side_w - space_token(32.0),
                2,
            )
            .iter()
            .enumerate()
        {
            text.draw(
                p,
                line,
                x + space_token(16.0),
                dy + 56.0 + i as f32 * 17.0,
                type_token(12.5),
                pal.muted,
            );
        }
        let policy_line = format!(
            "Every {} min, or at {} queued. Opt-out in Apps.",
            status.interval_secs / 60,
            status.flush_threshold
        );
        text.draw(
            p,
            &text.fit(&policy_line, type_token(11.5), side_w - space_token(32.0)),
            x + space_token(16.0),
            dy + 94.0,
            type_token(11.5),
            pal.faint,
        );
        let flush = Rect::new(
            x + space_token(16.0),
            dy + 104.0,
            side_w - space_token(32.0),
            control_token(34.0),
        );
        chrome::button(
            text,
            p,
            flush,
            &app.locale.t("show_digest_now"),
            if status.queued > 0 {
                Btn::Accent
            } else {
                Btn::Normal
            },
            pal,
            flush.contains(app.hover),
            type_token(12.5),
        );
        if flush.bottom() <= y + h {
            app.hits.push(flush, "digest-flush");
        }
    }

    // ---- right column: grouped list ----
    let lx = x + side_w + space_token(16.0);
    let lw = w - side_w - space_token(16.0);
    if app.center.items().is_empty() {
        let r = Rect::new(lx, y, lw, panel_size::EMPTY_CARD_H);
        chrome::card(p, r, pal, glass);
        // Drawn bell: dome, clapper, slash-free (empty, not muted).
        let c = Point::new(lx + lw / 2.0, y + 62.0);
        p.circle(c, 26.0, pal.chip);
        p.circle_border(c, 26.0, stroke::RING, pal.border);
        p.rounded_rect(
            Rect::new(c.x - 11.0, c.y - 14.0, 22.0, 24.0),
            radius_token(10.0),
            pal.muted,
        );
        p.fill_rect(Rect::new(c.x - 15.0, c.y + 8.0, 30.0, 4.0), pal.muted);
        p.circle(Point::new(c.x, c.y + 18.0), 4.0, pal.muted);
        text.draw_center(
            p,
            "All caught up",
            lx + lw / 2.0,
            y + 122.0,
            type_token(16.0),
            pal.ink,
            true,
        );
        text.draw_center(
            p,
            "No live notifications. Send a test, or check History.",
            lx + lw / 2.0,
            y + 146.0,
            type_token(12.5),
            pal.muted,
            false,
        );
        return;
    }
    // Cached groups, taken out for the frame so hover
    // repaints neither rescan nor reallocate them; restored
    // below before the scrollbar.
    app.derived();
    let groups = app
        .derived
        .as_mut()
        .map(|d| std::mem::take(&mut d.groups))
        .unwrap_or_default();
    // Measure total height for scroll clamping.
    let card_h = panel_size::INBOX_CARD_H;
    let group_h = control_token(34.0);
    let total: f32 = groups
        .iter()
        .map(|g| {
            let shown = g
                .visible_ids(app.collapsed_groups.contains(&g.app_id))
                .len();
            group_h
                + shown as f32 * (card_h + space_token(8.0))
                + if shown < g.notification_ids.len() {
                    24.0
                } else {
                    0.0
                }
                + space_token(10.0)
        })
        .sum();
    app.scroll = app.scroll.clamp(0.0, (total - h).max(0.0));
    p.push_clip(Rect::new(lx - 4.0, y - 4.0, lw + 8.0, h + 8.0));
    // Live-item index by id, built lazily on the first
    // visible card: a linear `center.get` plus a full clone
    // per shown id (visible or not) made every repaint
    // quadratic in the inbox size.
    let mut item_index: Option<std::collections::HashMap<u64, usize>> = None;
    let mut cy = y - app.scroll;
    for group in &groups {
        if cy + group_h > y - 4.0 && cy < y + h {
            avatar(
                text,
                p,
                &group.app_id,
                &group.app_name,
                lx + 13.0,
                cy + 15.0,
                icon_token(13.0),
                pal,
            );
            let clear_w0 = btn_w(text, "Clear", type_token(12.0));
            let fitted_name = text.fit(
                &group.app_name,
                type_token(14.0),
                (lw - clear_w0 - space_token(220.0)).max(60.0),
            );
            text.draw_bold(
                p,
                &fitted_name,
                lx + space_token(34.0),
                cy + 20.0,
                type_token(14.0),
                pal.ink,
            );
            let count = format!(
                "{} notification{}",
                group.notification_ids.len(),
                if group.notification_ids.len() == 1 {
                    ""
                } else {
                    "s"
                }
            );
            let name_w = text.width(&fitted_name, type_token(14.0));
            text.draw(
                p,
                &count,
                lx + space_token(42.0) + name_w,
                cy + 20.0,
                type_token(12.0),
                pal.faint,
            );
            if group.unread > 0 {
                p.circle(
                    Point::new(
                        lx + 50.0 + name_w + text.width(&count, type_token(12.0)),
                        cy + 15.0,
                    ),
                    4.0,
                    pal.accent,
                );
            }
            // Collapse/expand chevron on the group header,
            // left of the Clear button (sized to its label).
            let clear_w = btn_w(text, "Clear", type_token(12.0));
            let collapsed = app.collapsed_groups.contains(&group.app_id);
            if group.notification_ids.len() > 1 {
                let chev = Rect::new(
                    lx + lw - clear_w - 28.0 - space_token(8.0),
                    cy + 2.0,
                    28.0,
                    28.0,
                );
                let c = chev.center();
                let ink = pal.muted;
                if collapsed {
                    p.line(
                        Point::new(c.x - 3.0, c.y - 5.0),
                        Point::new(c.x + 4.0, c.y),
                        stroke::EMPHASIS,
                        ink,
                    );
                    p.line(
                        Point::new(c.x + 4.0, c.y),
                        Point::new(c.x - 3.0, c.y + 5.0),
                        stroke::EMPHASIS,
                        ink,
                    );
                } else {
                    p.line(
                        Point::new(c.x - 5.0, c.y - 3.0),
                        Point::new(c.x, c.y + 4.0),
                        stroke::EMPHASIS,
                        ink,
                    );
                    p.line(
                        Point::new(c.x, c.y + 4.0),
                        Point::new(c.x + 5.0, c.y - 3.0),
                        stroke::EMPHASIS,
                        ink,
                    );
                }
                if chev.y() >= y - 4.0 && chev.bottom() <= y + h + 4.0 {
                    app.hits
                        .push(chev, format!("toggle-group:{}", hit_enc(&group.app_id)));
                }
            }
            let clear_r = Rect::new(lx + lw - clear_w, cy + 2.0, clear_w, control_token(28.0));
            chrome::button(
                text,
                p,
                clear_r,
                "Clear",
                Btn::Ghost,
                pal,
                clear_r.contains(app.hover),
                type_token(12.0),
            );
            if clear_r.y() >= y - 4.0 && clear_r.y() + 28.0 <= y + h + 4.0 {
                app.hits
                    .push(clear_r, format!("clear-group:{}", hit_enc(&group.app_id)));
            }
        }
        cy += group_h;
        let collapsed = app.collapsed_groups.contains(&group.app_id);
        let shown_ids: &[u64] = group.visible_ids(collapsed);
        for nid in shown_ids {
            if cy + card_h > y - 4.0 && cy < y + h {
                let index = item_index.get_or_insert_with(|| {
                    let mut map = std::collections::HashMap::new();
                    for (i, item) in app.center.items().iter().enumerate() {
                        map.entry(item.id).or_insert(i);
                    }
                    map
                });
                // Revalidate the indexed id (see
                // `indexed_notification`): a stale index must
                // miss rather than draw the wrong card.
                let Some(n) = indexed_notification(app.center.items(), index, *nid).cloned() else {
                    cy += card_h + space_token(8.0);
                    continue;
                };
                draw_notification_card(
                    app,
                    text,
                    p,
                    &n,
                    lx,
                    cy,
                    lw,
                    card_h,
                    pal,
                    glass,
                    now,
                    y,
                    y + h,
                );
            }
            cy += card_h + space_token(8.0);
        }
        if collapsed && group.notification_ids.len() > 1 {
            let raw_label = format!("+{} more from {}", group.hidden_count(true), group.app_name);
            let label = text.fit(
                &raw_label,
                type_token(11.5),
                (lw - space_token(64.0)).max(60.0),
            );
            let pill_w = (text.width(&label, type_token(11.5)) + space_token(28.0))
                .min(lw - space_token(18.0));
            let pill = Rect::new(
                lx + space_token(18.0),
                cy - 4.0,
                pill_w,
                control_token(22.0),
            );
            if pill.y() < y + h {
                p.rounded_rect(pill, radius_token(11.0), pal.chip);
                p.border(pill, radius_token(11.0), stroke::HAIRLINE, pal.border);
                text.draw_center(
                    p,
                    &label,
                    pill.center().x,
                    pill.y() + 15.5,
                    type_token(11.5),
                    pal.muted,
                    false,
                );
                if pill.y() >= y - 4.0 && pill.bottom() <= y + h + 4.0 {
                    app.hits
                        .push(pill, format!("toggle-group:{}", hit_enc(&group.app_id)));
                }
            }
            cy += 24.0;
        }
        cy += space_token(10.0);
    }
    p.pop_clip();
    if let Some(d) = app.derived.as_mut() {
        d.groups = groups;
    }
    // Scrollbar.
    if total > h {
        let track = Rect::new(lx + lw + 2.0, y, 5.0, h);
        p.rounded_rect(track, 2.5, pal.chip);
        let thumb_h = (h * h / total).max(40.0);
        let thumb_y = y + (h - thumb_h) * (app.scroll / (total - h).max(1.0));
        p.rounded_rect(Rect::new(track.x(), thumb_y, 5.0, thumb_h), 2.5, pal.faint);
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_notification_card(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    n: &Notification,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    pal: &Pal,
    glass: bool,
    now: i64,
    view_top: f32,
    view_bottom: f32,
) {
    // Clipped rows must not register invisible hits.
    let hit_visible = |r: Rect| r.y() >= view_top - 4.0 && r.bottom() <= view_bottom + 4.0;
    let r = Rect::new(x, y, w, h);
    chrome::card(p, r, pal, glass);
    if app.selected == Some(n.id) {
        // Teal-soft selected wash + accent edge (shared tokens).
        p.rounded_rect(r, radius_token(10.0), pal.selected);
        p.rounded_rect(Rect::new(x, y + 10.0, 3.0, h - 20.0), 1.5, pal.accent);
        p.border(r, radius_token(10.0), stroke::EMPHASIS, pal.accent);
    }
    // Urgency stripe.
    p.rounded_rect(
        Rect::new(x, y + 10.0, 5.0, h - 20.0),
        2.5,
        urgency_color(n.urgency, pal),
    );
    let tx = x + space_token(18.0);
    let snoozed = n.is_snoozed(now);
    // Title row: title left, urgency chip + time right.
    let time_label = if snoozed {
        format!(
            "Snoozed {}",
            future_label(now, n.snoozed_until_unix.unwrap_or(now))
        )
    } else {
        relative_label(now, n.created_unix)
    };
    let chip_label = n.urgency.label();
    let chip_w = text.width(chip_label, type_token(11.0)) + space_token(16.0);
    let time_w = text.width(&time_label, type_token(11.5));
    let title_max = w - space_token(36.0) - chip_w - time_w - space_token(24.0);
    let title = text.fit(&n.title, type_token(14.5), title_max);
    text.draw_bold(
        p,
        &title,
        tx,
        y + 26.0,
        type_token(14.5),
        if n.read { pal.muted } else { pal.ink },
    );
    if !n.read {
        p.circle(Point::new(tx - 8.0, y + 21.0), 3.5, pal.accent);
    }
    let chip_r = Rect::new(
        x + w - space_token(14.0) - chip_w,
        y + 12.0,
        chip_w,
        control_token(20.0),
    );
    p.rounded_rect(
        chip_r,
        radius_token(10.0),
        urgency_color(n.urgency, pal).with_alpha(wash_alpha::STATUS),
    );
    text.draw_center(
        p,
        chip_label,
        chip_r.x() + chip_w / 2.0,
        y + 26.0,
        type_token(11.0),
        urgency_color(n.urgency, pal),
        true,
    );
    text.draw_right(
        p,
        &time_label,
        chip_r.x() - space_token(10.0),
        y + 26.0,
        type_token(11.5),
        pal.faint,
        false,
    );
    // Body, two lines max.
    let body_lines = text.wrap(&n.body, type_token(12.5), w - space_token(36.0), 2);
    for (i, line) in body_lines.iter().enumerate() {
        text.draw(
            p,
            line,
            tx,
            y + 47.0 + i as f32 * 15.0,
            type_token(12.5),
            pal.muted,
        );
    }
    // Footer: actions left, Details/Snooze/Dismiss right.
    // Measure the right cluster first so the inline actions
    // get the remaining budget instead of a fixed cap that
    // truncated long labels.
    let fy = y + h - 42.0;
    let right_labels = [
        ("Dismiss", format!("dismiss:{}", n.id)),
        ("Snooze 15m", format!("snooze:{}", n.id)),
        ("Details", format!("details:{}", n.id)),
    ];
    let right_w: f32 = right_labels
        .iter()
        .map(|(label, _)| btn_w(text, label, type_token(12.0)) + space_token(8.0))
        .sum();
    let actions_right = x + w - space_token(14.0) - right_w - space_token(12.0);
    let mut bx = tx;
    for action in n.actions.iter().take(2) {
        let bw = btn_w(text, &action.label, type_token(12.0)).min((actions_right - bx).max(0.0));
        if bw < 48.0 {
            break;
        }
        let br = Rect::new(bx, fy, bw, control_token(30.0));
        chrome::button(
            text,
            p,
            br,
            &action.label,
            Btn::Selected,
            pal,
            br.contains(app.hover),
            type_token(12.0),
        );
        if hit_visible(br) {
            app.hits
                .push(br, format!("action:{}:{}", n.id, hit_enc(&action.id)));
        }
        bx += bw + space_token(8.0);
    }
    if let Some(key) = &n.group_key {
        let thread = format!("Thread: {key}");
        if bx + 2.0 + text.width(&thread, type_token(11.5)) <= actions_right {
            text.draw(p, &thread, bx + 2.0, fy + 19.0, type_token(11.5), pal.faint);
        }
    }
    let mut rx = x + w - space_token(14.0);
    for (label, id) in right_labels {
        let bw = btn_w(text, label, type_token(12.0));
        rx -= bw;
        let br = Rect::new(rx, fy, bw, control_token(30.0));
        let style = if label == "Dismiss" {
            Btn::Danger
        } else {
            Btn::Normal
        };
        chrome::button(
            text,
            p,
            br,
            label,
            style,
            pal,
            br.contains(app.hover),
            type_token(12.0),
        );
        if hit_visible(br) {
            app.hits.push(br, id);
        }
        rx -= space_token(8.0);
    }
    // Whole card selects (registered last in draw order would
    // win hits, so register first next frame is impossible;
    // instead the card hit is only added when the click misses
    // buttons because Hits prefers the last pushed. Push the
    // card rect now and re-push buttons is wasteful; the title
    // area hit below covers selection.)
    let title_hit = Rect::new(x, y, w, 36.0);
    if hit_visible(title_hit) {
        app.hits.push(title_hit, format!("card:{}", n.id));
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_history(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    pal: &Pal,
    glass: bool,
) {
    let now = app.now();
    chrome::heading(text, p, "Closed notifications", x, y + 16.0, pal);
    let note = "Dismissed, expired, cleared and suppressed items land here. \
                Apps can opt out of history in the Apps tab.";
    text.draw(
        p,
        &text.fit(note, type_token(12.5), w - space_token(190.0)),
        x,
        y + 38.0,
        type_token(12.5),
        pal.muted,
    );
    let clear_w = btn_w(text, "Clear history", type_token(12.5)).max(150.0);
    let clear = Rect::new(x + w - clear_w, y, clear_w, control_token(34.0));
    chrome::button(
        text,
        p,
        clear,
        "Clear history",
        Btn::Danger,
        pal,
        clear.contains(app.hover),
        type_token(12.5),
    );
    app.hits.push(clear, "clear-history");
    let list_y = y + 54.0;
    let list_h = h - 54.0;
    if app.center.history().is_empty() {
        let r = Rect::new(x, list_y, w, 120.0);
        chrome::card(p, r, pal, glass);
        text.draw_center(
            p,
            "No history yet",
            x + w / 2.0,
            list_y + 54.0,
            type_token(15.0),
            pal.ink,
            true,
        );
        text.draw_center(
            p,
            "Closed notifications will appear here with the reason they closed.",
            x + w / 2.0,
            list_y + 78.0,
            type_token(12.5),
            pal.muted,
            false,
        );
        return;
    }
    let row_h = row_pitch::HISTORY_ROW_H;
    let total = app.center.history().len() as f32 * (row_h + space_token(row_pitch::GAP));
    app.scroll = app.scroll.clamp(0.0, (total - list_h).max(0.0));
    p.push_clip(Rect::new(x - 4.0, list_y - 4.0, w + 8.0, list_h + 8.0));
    let mut cy = list_y - app.scroll;
    for idx in 0..app.center.history().len() {
        let entry = &app.center.history()[idx];
        if cy + row_h > list_y - 4.0 && cy < list_y + list_h {
            let r = Rect::new(x, cy, w, row_h);
            chrome::card(p, r, pal, glass);
            p.rounded_rect(
                Rect::new(x, cy + 9.0, 5.0, row_h - 18.0),
                2.5,
                urgency_color(entry.urgency, pal),
            );
            avatar(
                text,
                p,
                &entry.app_id,
                &entry.app_name,
                x + 34.0,
                cy + row_h / 2.0,
                icon_token(15.0),
                pal,
            );
            let reason = text.fit(&entry.reason.label(), type_token(11.5), 200.0);
            let reason_w = text.width(&reason, type_token(11.5)) + space_token(20.0);
            let title = text.fit(
                &entry.title,
                type_token(14.0),
                w - space_token(220.0) - reason_w,
            );
            text.draw_bold(
                p,
                &title,
                x + space_token(60.0),
                cy + 25.0,
                type_token(14.0),
                pal.ink,
            );
            let sub = format!(
                "{}  ·  {}  ·  closed {}",
                entry.app_name,
                entry.source.label(),
                relative_label(now, entry.closed_unix)
            );
            text.draw(
                p,
                &text.fit(&sub, type_token(12.0), w - space_token(220.0) - reason_w),
                x + space_token(60.0),
                cy + 45.0,
                type_token(12.0),
                pal.muted,
            );
            let chip = Rect::new(
                x + w - space_token(14.0) - reason_w,
                cy + 17.0,
                reason_w,
                control_token(24.0),
            );
            p.rounded_rect(chip, radius_token(12.0), pal.chip);
            text.draw_center(
                p,
                &reason,
                chip.x() + reason_w / 2.0,
                cy + 33.0,
                type_token(11.5),
                pal.muted,
                false,
            );
        }
        cy += row_h + space_token(row_pitch::GAP);
    }
    p.pop_clip();
}

#[allow(clippy::too_many_arguments)]
fn draw_apps(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    pal: &Pal,
    glass: bool,
) {
    chrome::heading(text, p, "Per-app permissions", x, y + 16.0, pal);
    // Demo/render never plays, but its Apps note shows the
    // product copy, not the demo kill switch.
    let note = if app.demo || app.sound.enabled() {
        "Unknown apps are allowed on first post and appear here. Blocked apps \
         are recorded in History. Sound on plays a chime (or the sender's theme \
         sound); sound off banners silently."
    } else {
        "Unknown apps are allowed on first post and appear here. Blocked apps \
         are recorded in History. Sound is disabled (--no-sound or environment)."
    };
    text.draw(
        p,
        &text.fit(note, type_token(12.5), w),
        x,
        y + 38.0,
        type_token(12.5),
        pal.muted,
    );
    let list_y = y + 54.0;
    let list_h = h - 54.0;
    // Column headers for the six toggles.
    let cols = [
        app.locale.t("allowed"),
        app.locale.t("banners"),
        app.locale.t("in_focus"),
        app.locale.t("keep_history"),
        app.locale.t("digest"),
        app.locale.t("sound"),
    ];
    let col_w = 96.0;
    let cols_x = x + w - col_w * 6.0 - space_token(8.0);
    for (i, label) in cols.iter().enumerate() {
        text.draw_right(
            p,
            label.as_ref(),
            cols_x + (i as f32 + 1.0) * col_w - space_token(14.0),
            list_y + 14.0,
            type_token(12.0),
            pal.faint,
            true,
        );
    }
    let rows_y = list_y + 24.0;
    let row_h = row_pitch::PERMISSION_ROW_H;
    let total = app.center.permissions.len() as f32 * (row_h + space_token(row_pitch::GAP));
    app.scroll = app.scroll.clamp(0.0, (total - (list_h - 24.0)).max(0.0));
    p.push_clip(Rect::new(x - 4.0, rows_y - 4.0, w + 8.0, list_h - 20.0));
    let mut cy = rows_y - app.scroll;
    for idx in 0..app.center.permissions.len() {
        let perm = &app.center.permissions[idx];
        if cy + row_h > rows_y - 4.0 && cy < rows_y + list_h {
            let r = Rect::new(x, cy, w, row_h);
            chrome::card(p, r, pal, glass);
            avatar(
                text,
                p,
                &perm.app_id,
                &perm.app_name,
                x + 34.0,
                cy + row_h / 2.0,
                icon_token(16.0),
                pal,
            );
            let name = text.fit(
                &perm.app_name,
                type_token(14.5),
                cols_x - x - space_token(76.0),
            );
            text.draw_bold(
                p,
                &name,
                x + space_token(62.0),
                cy + 28.0,
                type_token(14.5),
                pal.ink,
            );
            text.draw(
                p,
                &text.fit(
                    &perm.app_id,
                    type_token(11.5),
                    (cols_x - x - space_token(76.0)).max(40.0),
                ),
                x + space_token(62.0),
                cy + 48.0,
                type_token(11.5),
                pal.faint,
            );
            let values = [
                ("allowed", perm.allowed),
                ("banners", perm.banners),
                ("allow_in_focus", perm.allow_in_focus),
                ("keep_history", perm.keep_history),
                ("digest", perm.digest),
                ("sound", perm.sound),
            ];
            for (i, (field, on)) in values.iter().enumerate() {
                let tx = cols_x + i as f32 * col_w;
                // Switch only (label is the column header).
                let sr = Rect::new(tx + col_w - 60.0, cy + 19.0, 46.0, control_token(24.0));
                p.rounded_rect(
                    sr,
                    radius_token(12.0),
                    if *on { pal.accent } else { pal.chip },
                );
                if !on {
                    p.border(sr, radius_token(12.0), stroke::HAIRLINE, pal.border);
                }
                let knob_x = if *on { sr.x() + 34.0 } else { sr.x() + 12.0 };
                p.circle(Point::new(knob_x, cy + 31.0), 9.0, Color::WHITE);
                if sr.y() >= rows_y - 4.0 && sr.y() + 24.0 <= rows_y + list_h {
                    app.hits.push(
                        sr,
                        format!("app-toggle:{}:{}", hit_enc(&perm.app_id), field),
                    );
                }
            }
        }
        cy += row_h + space_token(row_pitch::GAP);
    }
    p.pop_clip();
    if app.center.permissions.is_empty() {
        text.draw(
            p,
            "No apps have posted yet.",
            x,
            rows_y + 24.0,
            type_token(13.0),
            pal.muted,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_platform(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    x: f32,
    y: f32,
    w: f32,
    _h: f32,
    pal: &Pal,
    glass: bool,
) {
    chrome::heading(text, p, "Platform bridges", x, y + 16.0, pal);
    let note = "Honest status: Linux D-Bus is wired opt-in (--serve-dbus owns the name \
                politely; GUI and server centers not merged yet). Windows/macOS are stubs.";
    text.draw(
        p,
        &text.fit(note, type_token(12.5), w),
        x,
        y + 38.0,
        type_token(12.5),
        pal.muted,
    );
    let mut cy = y + 54.0;
    for bridge in all_bridges() {
        if cy > y + _h {
            break;
        }
        let summary_lines = text.wrap(bridge.summary, type_token(12.5), w - space_token(36.0), 2);
        let card_h = 140.0 + summary_lines.len() as f32 * 17.0;
        let r = Rect::new(x, cy, w, card_h);
        chrome::card(p, r, pal, glass);
        text.draw_bold(
            p,
            bridge.platform,
            x + space_token(18.0),
            cy + 30.0,
            type_token(16.0),
            pal.ink,
        );
        let mech_x = x
            + space_token(18.0)
            + text.width(bridge.platform, type_token(16.0))
            + space_token(12.0);
        text.draw(
            p,
            bridge.mechanism,
            mech_x,
            cy + 30.0,
            type_token(12.5),
            pal.muted,
        );
        // Stub chip, top right.
        let label = bridge.status.label();
        let cw = text.width(label, type_token(11.0)) + space_token(20.0);
        let chip = Rect::new(
            x + w - space_token(16.0) - cw,
            cy + 14.0,
            cw,
            control_token(24.0),
        );
        p.rounded_rect(
            chip,
            radius_token(12.0),
            pal.warn.with_alpha(wash_alpha::WARN_CHIP),
        );
        p.border(
            chip,
            radius_token(12.0),
            stroke::HAIRLINE,
            pal.warn.with_alpha(border_alpha::CHIP),
        );
        text.draw_center(
            p,
            label,
            chip.x() + cw / 2.0,
            cy + 30.0,
            type_token(11.0),
            pal.warn,
            true,
        );
        for (i, line) in summary_lines.iter().enumerate() {
            text.draw(
                p,
                line,
                x + space_token(18.0),
                cy + 56.0 + i as f32 * 17.0,
                type_token(12.5),
                pal.muted,
            );
        }
        // Next steps, two columns.
        let steps_y = cy + 72.0 + summary_lines.len() as f32 * 17.0;
        text.draw_bold(
            p,
            "Next steps",
            x + space_token(18.0),
            steps_y,
            type_token(12.0),
            pal.ink,
        );
        let col_w = (w - space_token(48.0)) / 2.0;
        for (i, step) in bridge.next_steps.iter().enumerate() {
            let sx = x + space_token(18.0) + (i % 2) as f32 * (col_w + space_token(12.0));
            let sy = steps_y + 22.0 + (i / 2) as f32 * 20.0;
            p.circle(Point::new(sx + 4.0, sy - 4.0), 2.5, pal.accent);
            text.draw(
                p,
                &text.fit(step, type_token(12.0), col_w - space_token(18.0)),
                sx + space_token(14.0),
                sy,
                type_token(12.0),
                pal.muted,
            );
        }
        cy += card_h + space_token(12.0);
    }
    let _ = app;
}

/// Banner toast, top-right. Opaque navy in every theme so it
/// reads over any content, like an OS banner.
fn draw_toast(app: &mut App, text: &Text, p: &mut Painter, l: &Layout, pal: &Pal) {
    if app.dialog != Dialog::None || app.tab != 0 {
        return;
    }
    let Some(n) = app.toast.and_then(|id| app.center.get(id).cloned()) else {
        return;
    };
    if !app.toast_eligible(&n) {
        return;
    }
    let tw = dialog::TOAST.width.min(l.content_w);
    let th = dialog::TOAST.height;
    let x = l.content_x + l.content_w - tw;
    let y = l.content_y + space_token(8.0);
    let r = Rect::new(x, y, tw, th);
    p.shadow(
        r,
        radius_token(14.0),
        elevation::TOAST.offset(),
        elevation::TOAST.blur,
        Color::BLACK.with_alpha(shadow_alpha::TOAST),
    );
    // Opaque navy sidebar token in every theme.
    let app_pal = app_palette(app.kind);
    p.rounded_rect(r, radius_token(14.0), app_pal.sidebar.with_alpha(255));
    p.border(r, radius_token(14.0), stroke::SOFT, app_pal.accent);
    avatar(
        text,
        p,
        &n.app_id,
        &n.app_name,
        x + 30.0,
        y + 32.0,
        icon_token(16.0),
        pal,
    );
    let app_label = text.fit(
        &n.app_name.to_ascii_uppercase(),
        type_token(10.5),
        tw - space_token(120.0),
    );
    text.draw_bold(
        p,
        &app_label,
        x + space_token(56.0),
        y + 24.0,
        type_token(10.5),
        app_pal.accent,
    );
    text.draw_right(
        p,
        "now",
        x + tw - space_token(42.0),
        y + 24.0,
        type_token(11.0),
        Color::WHITE.with_alpha(ink_alpha::FAINT),
        false,
    );
    // Close X (drawn lines, no emoji/glyph font reliance).
    let cx = x + tw - 22.0;
    let cy = y + 20.0;
    p.line(
        Point::new(cx - 5.0, cy - 5.0),
        Point::new(cx + 5.0, cy + 5.0),
        stroke::FOCUS,
        Color::WHITE.with_alpha(ink_alpha::STRONG),
    );
    p.line(
        Point::new(cx + 5.0, cy - 5.0),
        Point::new(cx - 5.0, cy + 5.0),
        stroke::FOCUS,
        Color::WHITE.with_alpha(ink_alpha::STRONG),
    );
    app.hits
        .push(Rect::new(cx - 12.0, cy - 12.0, 24.0, 24.0), "toast-close");
    let title = text.fit(&n.title, type_token(14.5), tw - space_token(72.0));
    text.draw_bold(
        p,
        &title,
        x + space_token(56.0),
        y + 46.0,
        type_token(14.5),
        Color::WHITE,
    );
    let body = text.fit(&n.body, type_token(12.5), tw - space_token(72.0));
    text.draw(
        p,
        &body,
        x + space_token(56.0),
        y + 66.0,
        type_token(12.5),
        Color::WHITE.with_alpha(ink_alpha::BODY),
    );
    // Footer actions.
    let fy = y + th - 42.0;
    let mut bx = x + space_token(16.0);
    if let Some(action) = n.actions.first() {
        // Reserve room for Open + Snooze; a long hostile
        // action label must not overlap them.
        let bw =
            btn_w(text, &action.label, type_token(12.0)).min((tw - space_token(240.0)).max(0.0));
        let br = Rect::new(bx, fy, bw, control_token(28.0));
        chrome::button(
            text,
            p,
            br,
            &action.label,
            Btn::Accent,
            pal,
            br.contains(app.hover),
            type_token(12.0),
        );
        app.hits
            .push(br, format!("action:{}:{}", n.id, hit_enc(&action.id)));
        bx += bw + space_token(8.0);
    }
    let open = Rect::new(
        bx,
        fy,
        btn_w(text, "Open", type_token(12.0)),
        control_token(28.0),
    );
    chrome::button(
        text,
        p,
        open,
        "Open",
        Btn::Normal,
        pal,
        open.contains(app.hover),
        type_token(12.0),
    );
    app.hits.push(open, format!("toast-open:{}", n.id));
    let snooze_label = "Snooze";
    let sw = btn_w(text, snooze_label, type_token(12.0));
    let sr = Rect::new(x + tw - space_token(16.0) - sw, fy, sw, control_token(28.0));
    chrome::button(
        text,
        p,
        sr,
        snooze_label,
        Btn::Normal,
        pal,
        sr.contains(app.hover),
        type_token(12.0),
    );
    app.hits.push(sr, format!("snooze:{}", n.id));
}

/// Modal dialog. Always opaque (paper surface), including in
/// Glass, per the suite rule: glass chrome only.
fn draw_dialog(app: &mut App, text: &Text, p: &mut Painter, w: f32, h: f32, pal: &Pal) {
    if app.dialog == Dialog::None {
        return;
    }
    p.fill_rect(
        Rect::new(0.0, 0.0, w, h),
        Color::BLACK.with_alpha(scrim_alpha::LIGHT_STRONG),
    );
    // Only dialog controls are clickable: drop earlier hits.
    app.hits.clear();
    let now = app.now();
    match &app.dialog.clone() {
        Dialog::Details(nid) => {
            let Some(n) = app.center.get(*nid).cloned() else {
                return;
            };
            let dw = dialog::DETAILS
                .width
                .min(w - space_token(dialog::EDGE_MARGIN));
            let dh = dialog::DETAILS.height;
            let x = (w - dw) / 2.0;
            let y = (h - dh) / 2.0;
            let r = Rect::new(x, y, dw, dh);
            p.shadow(
                r,
                radius_token(16.0),
                elevation::CARD.offset(),
                elevation::CARD.blur,
                Color::BLACK.with_alpha(shadow_alpha::CARD),
            );
            p.rounded_rect(
                r,
                radius_token(16.0),
                app_palette(app.kind).content.with_alpha(255),
            );
            p.border(r, radius_token(16.0), stroke::HAIRLINE, pal.border);
            avatar(
                text,
                p,
                &n.app_id,
                &n.app_name,
                x + 38.0,
                y + 40.0,
                icon_token(19.0),
                pal,
            );
            let title = text.fit(&n.title, type_token(17.0), dw - space_token(110.0));
            text.draw_bold(
                p,
                &title,
                x + space_token(70.0),
                y + 38.0,
                type_token(17.0),
                pal.ink,
            );
            let sub = format!(
                "{}  ·  {}  ·  {}",
                n.app_name,
                n.urgency.label(),
                relative_label(now, n.created_unix)
            );
            text.draw(
                p,
                &text.fit(&sub, type_token(12.5), dw - space_token(110.0)),
                x + space_token(70.0),
                y + 60.0,
                type_token(12.5),
                pal.muted,
            );
            let body_lines = text.wrap(&n.body, type_token(13.5), dw - space_token(56.0), 4);
            for (i, line) in body_lines.iter().enumerate() {
                text.draw(
                    p,
                    line,
                    x + space_token(28.0),
                    y + 98.0 + i as f32 * 19.0,
                    type_token(13.5),
                    pal.ink,
                );
            }
            // Metadata rows.
            let meta = [
                ("Source", n.source.label().to_string()),
                (
                    "Category",
                    n.category.clone().unwrap_or_else(|| "none".into()),
                ),
                (
                    "Expires",
                    match n.expires_unix {
                        Some(t) if n.urgency != Urgency::Critical => future_label(now, t),
                        _ => "never (critical or persistent)".into(),
                    },
                ),
                ("Sound", n.sound.label()),
                (
                    "State",
                    if n.is_snoozed(now) {
                        format!(
                            "snoozed {}",
                            future_label(now, n.snoozed_until_unix.unwrap_or(now))
                        )
                    } else if n.read {
                        "read".into()
                    } else {
                        "unread".into()
                    },
                ),
            ];
            let my = y + 98.0 + body_lines.len() as f32 * 19.0 + 22.0;
            for (i, (label, value)) in meta.iter().enumerate() {
                let ry = my + i as f32 * 22.0;
                text.draw(
                    p,
                    label,
                    x + space_token(28.0),
                    ry,
                    type_token(12.5),
                    pal.faint,
                );
                text.draw(
                    p,
                    &text.fit(value, type_token(12.5), dw - space_token(156.0)),
                    x + space_token(128.0),
                    ry,
                    type_token(12.5),
                    pal.ink,
                );
            }
            // Action buttons row.
            let ay = y + dh - 104.0;
            let mut bx = x + space_token(28.0);
            for action in n.actions.iter().take(3) {
                let bw = btn_w(text, &action.label, type_token(12.5))
                    .min(240.0)
                    .min((x + dw - space_token(28.0) - bx).max(0.0));
                if bw < 48.0 {
                    break;
                }
                let br = Rect::new(bx, ay, bw, control_token(34.0));
                chrome::button(
                    text,
                    p,
                    br,
                    &action.label,
                    Btn::Selected,
                    pal,
                    br.contains(app.hover),
                    type_token(12.5),
                );
                app.hits
                    .push(br, format!("dialog-action:{}", hit_enc(&action.id)));
                bx += bw + space_token(8.0);
            }
            if n.actions.is_empty() {
                text.draw(
                    p,
                    "No actions on this notification.",
                    x + space_token(28.0),
                    ay + 22.0,
                    type_token(12.5),
                    pal.faint,
                );
            }
            // Bottom row: snooze options, dismiss, close.
            let by = y + dh - 54.0;
            let mut bx = x + space_token(28.0);
            for (label, id) in [
                ("Snooze 15m", "dialog-snooze:15"),
                ("Snooze 1h", "dialog-snooze:60"),
            ] {
                let bw = btn_w(text, label, type_token(12.5));
                let br = Rect::new(bx, by, bw, control_token(36.0));
                chrome::button(
                    text,
                    p,
                    br,
                    label,
                    Btn::Normal,
                    pal,
                    br.contains(app.hover),
                    type_token(12.5),
                );
                app.hits.push(br, id);
                bx += bw + space_token(8.0);
            }
            let close_w = btn_w(text, "Close", type_token(12.5)).max(92.0);
            let dismiss_w = btn_w(text, "Dismiss", type_token(12.5)).max(104.0);
            let dismiss_r = Rect::new(
                x + dw - space_token(28.0) - close_w - space_token(8.0) - dismiss_w,
                by,
                dismiss_w,
                control_token(36.0),
            );
            chrome::button(
                text,
                p,
                dismiss_r,
                "Dismiss",
                Btn::Danger,
                pal,
                dismiss_r.contains(app.hover),
                type_token(12.5),
            );
            app.hits.push(dismiss_r, "dialog-dismiss");
            let close_r = Rect::new(
                x + dw - space_token(28.0) - close_w,
                by,
                close_w,
                control_token(36.0),
            );
            chrome::button(
                text,
                p,
                close_r,
                "Close",
                Btn::Accent,
                pal,
                close_r.contains(app.hover),
                type_token(12.5),
            );
            app.hits.push(close_r, "dialog-close");
        }
        Dialog::ClearAll(ids) => {
            // Id set + one pass: the vec membership scan per
            // item (twice) was items x ids per dialog frame.
            let id_set: std::collections::HashSet<u64> = ids.iter().copied().collect();
            let (mut critical, mut total) = (0usize, 0usize);
            for n in app.center.items() {
                if id_set.contains(&n.id) {
                    total += 1;
                    if n.urgency == Urgency::Critical {
                        critical += 1;
                    }
                }
            }
            confirm_dialog(
                app,
                text,
                p,
                w,
                h,
                pal,
                "Clear all notifications?",
                &format!(
                    "{total} live notifications will move to History. \
                     {critical} critical item(s) can be kept."
                ),
                &[
                    ("Keep critical", "confirm-clear-nocrit", Btn::Accent),
                    ("Clear everything", "confirm-clear-all", Btn::Danger),
                    ("Cancel", "dialog-close", Btn::Normal),
                ],
            );
        }
        Dialog::ClearHistory(ids) => {
            let id_set: std::collections::HashSet<u64> = ids.iter().copied().collect();
            let total = app
                .center
                .history()
                .iter()
                .filter(|h| id_set.contains(&h.id))
                .count();
            confirm_dialog(
                app,
                text,
                p,
                w,
                h,
                pal,
                "Clear history?",
                &format!("{total} history entries will be deleted permanently."),
                &[
                    ("Clear history", "confirm-clear-history", Btn::Danger),
                    ("Cancel", "dialog-close", Btn::Normal),
                ],
            );
        }
        Dialog::None => {}
    }
}

#[allow(clippy::too_many_arguments)]
fn confirm_dialog(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    w: f32,
    h: f32,
    pal: &Pal,
    title: &str,
    body: &str,
    buttons: &[(&str, &str, Btn)],
) {
    let dw = dialog::CONFIRM_SM
        .width
        .min(w - space_token(dialog::EDGE_MARGIN));
    let dh = dialog::CONFIRM_SM.height;
    let x = (w - dw) / 2.0;
    let y = (h - dh) / 2.0;
    let r = Rect::new(x, y, dw, dh);
    p.shadow(
        r,
        radius_token(16.0),
        elevation::CARD.offset(),
        elevation::CARD.blur,
        Color::BLACK.with_alpha(shadow_alpha::CARD),
    );
    p.rounded_rect(
        r,
        radius_token(16.0),
        app_palette(app.kind).content.with_alpha(255),
    );
    p.border(r, radius_token(16.0), stroke::HAIRLINE, pal.border);
    chrome::crab_mark(
        p,
        Point::new(x + 36.0, y + 40.0),
        icon_token(14.0),
        pal.accent,
    );
    text.draw_bold(
        p,
        title,
        x + space_token(64.0),
        y + 46.0,
        type_token(16.5),
        pal.ink,
    );
    for (i, line) in text
        .wrap(body, type_token(13.0), dw - space_token(56.0), 3)
        .iter()
        .enumerate()
    {
        text.draw(
            p,
            line,
            x + space_token(28.0),
            y + 84.0 + i as f32 * 19.0,
            type_token(13.0),
            pal.muted,
        );
    }
    let by = y + dh - 38.0 - space_token(20.0);
    let mut bx = x + dw - space_token(28.0);
    for (label, id, style) in buttons.iter().rev() {
        let bw = btn_w(text, label, type_token(12.5));
        bx -= bw;
        let br = Rect::new(bx, by, bw, control_token(38.0));
        chrome::button(
            text,
            p,
            br,
            label,
            *style,
            pal,
            br.contains(app.hover),
            type_token(12.5),
        );
        app.hits.push(br, *id);
        bx -= space_token(8.0);
    }
}

/// Drive the frozen demo app into a named screenshot state.
/// Unknown names (and None) leave the demo untouched. Each
/// state goes through the same fields/actions the window
/// uses, so the render cannot show a state the app cannot
/// reach. The canonical suite shot already covers the demo
/// Inbox with its banner toast; these cover the surfaces it
/// does not: History, per-app permissions, and Do Not
/// Disturb holding a new arrival silently.
fn apply_render_state(app: &mut App, state: Option<&str>) {
    match state {
        Some("history") => {
            // Demo seed closes items by expiry, dismissal and
            // action, so the reason chips differ per row.
            app.tab = 1;
            app.toast = None;
            app.scroll = 0.0;
            app.status = "History: closed notifications keep the reason they closed.".into();
        }
        Some("apps") => {
            app.tab = 2;
            app.toast = None;
            app.scroll = 0.0;
            // Tighten two rows through the real toggle path so
            // the shot shows more than the all-allowed default:
            // Store blocked outright, Backup bannerless. The
            // Calendar row keeps its seeded allow-in-Focus.
            app.activate("app-toggle:crabby-store:allowed");
            app.activate("app-toggle:crabby-backup:banners");
            app.activate("app-toggle:crabby-backup:sound");
            app.status = "Per-app permissions: Store blocked, Backup banners and sound off.".into();
        }
        Some("dnd") => {
            app.tab = 0;
            app.scroll = 0.0;
            // Real activation paths: Do Not Disturb on, quiet
            // hours on, then a test arrival, which the model
            // holds silently instead of bannering (critical
            // items still would). Status is send_test's own.
            app.activate("focus:dnd");
            app.activate("quiet-toggle");
            app.send_test();
        }
        _ => {}
    }
}

// ---------- args + main ----------

struct Args {
    serve_dbus: bool,
    theme: Option<ThemeKind>,
    render: Option<String>,
    demo: bool,
    help: bool,
    tab: Option<usize>,
    store: Option<PathBuf>,
    focus: Option<FocusMode>,
    dialog: Option<String>,
    locale: Option<Locale>,
    post: Option<PostArgs>,
    summary: bool,
    digest: Option<String>,
    digest_interval: Option<i64>,
    digest_threshold: Option<usize>,
    digest_max_age: Option<i64>,
    digest_opt: Option<(String, bool)>,
    sound_opt: Option<(String, bool)>,
    no_sound: bool,
    sound_volume: Option<u8>,
    sound_device: Option<String>,
    sound_test: Option<Urgency>,
    sound_test_name: Option<String>,
    digest_daemon: bool,
    digest_once: bool,
    digest_poll_secs: Option<u64>,
    digest_dry_run: bool,
    dump_a11y: bool,
    offset_min: Option<i32>,
    tz_name: Option<String>,
}

#[derive(Default)]
struct PostArgs {
    app_id: String,
    app_name: Option<String>,
    title: String,
    body: String,
    urgency: Option<Urgency>,
    group: Option<String>,
    category: Option<String>,
}

fn parse_args(args: Vec<String>) -> Result<Args, String> {
    let mut a = Args {
        serve_dbus: false,
        theme: None,
        render: None,
        demo: false,
        help: false,
        tab: None,
        store: None,
        focus: None,
        dialog: None,
        locale: None,
        post: None,
        summary: false,
        digest: None,
        digest_interval: None,
        digest_threshold: None,
        digest_max_age: None,
        digest_opt: None,
        sound_opt: None,
        no_sound: false,
        sound_volume: None,
        sound_device: None,
        sound_test: None,
        sound_test_name: None,
        digest_daemon: false,
        digest_once: false,
        digest_poll_secs: None,
        digest_dry_run: false,
        dump_a11y: false,
        offset_min: None,
        tz_name: None,
    };
    // Bounded argv: count and per-argument length caps, and
    // error messages never echo a hostile value wholesale.
    fn echo(v: &str) -> String {
        let capped: String = v.chars().take(64).collect();
        if v.chars().count() > 64 {
            format!("{capped:?}...")
        } else {
            format!("{capped:?}")
        }
    }
    fn flag(inline: &Option<String>, name: &str) -> Result<(), String> {
        match inline {
            Some(v) => Err(format!("{name} takes no value, got {}", echo(v))),
            None => Ok(()),
        }
    }
    fn dup(seen: bool, name: &str) -> Result<(), String> {
        foundation::text::reject_duplicate(seen, name)
    }
    let mut seen_post_fields: Vec<&'static str> = Vec::new();
    // Sub-fields alone must not silently become a --post
    // (writing to the real store): --post itself is required,
    // in any position, mirroring --sound-name/--sound-test.
    let mut post_explicit = false;
    let mut count = 0usize;
    let mut it = args.into_iter().peekable();
    while let Some(arg) = it.next() {
        count += 1;
        if count > 64 {
            return Err("too many arguments (try --help)".into());
        }
        if arg.len() > 16_384 {
            return Err("argument too long".into());
        }
        let (key, inline) = match arg.split_once('=') {
            Some((k, v)) => (k.to_string(), Some(v.to_string())),
            None => (arg.clone(), None),
        };
        let value = |it: &mut std::iter::Peekable<std::vec::IntoIter<String>>,
                     name: &str,
                     neg: bool|
         -> Result<String, String> {
            let v = match &inline {
                Some(v) => v.clone(),
                None => match it.peek() {
                    Some(n)
                        if !n.starts_with('-')
                            || n.as_str() == "-"
                            || (neg
                                && n.len() > 1
                                && n[1..].chars().all(|c| c.is_ascii_digit())) =>
                    {
                        it.next().unwrap()
                    }
                    _ => return Err(format!("{name} needs a value")),
                },
            };
            if v.is_empty() {
                return Err(format!("{name} needs a non-empty value"));
            }
            if v.len() > 16_384 {
                return Err(format!("{name} value too long"));
            }
            Ok(v)
        };
        // Post sub-fields: each at most once.
        macro_rules! post_field {
            ($name:literal) => {{
                dup(seen_post_fields.contains(&$name), $name)?;
                seen_post_fields.push($name);
                value(&mut it, $name, false)?
            }};
        }
        match key.as_str() {
            "--help" | "-h" => {
                flag(&inline, "--help")?;
                dup(a.help, "--help")?;
                a.help = true;
            }
            "--serve-dbus" => {
                flag(&inline, "--serve-dbus")?;
                dup(a.serve_dbus, "--serve-dbus")?;
                a.serve_dbus = true;
            }
            "--demo" => {
                flag(&inline, "--demo")?;
                dup(a.demo, "--demo")?;
                a.demo = true;
            }
            "--summary" => {
                flag(&inline, "--summary")?;
                dup(a.summary, "--summary")?;
                a.summary = true;
            }
            "--dump-a11y" => {
                flag(&inline, "--dump-a11y")?;
                dup(a.dump_a11y, "--dump-a11y")?;
                a.dump_a11y = true;
            }
            "--post" => {
                flag(&inline, "--post")?;
                dup(post_explicit, "--post")?;
                post_explicit = true;
                a.post.get_or_insert_with(PostArgs::default);
            }
            "--digest" => {
                dup(a.digest.is_some(), "--digest")?;
                let v = value(&mut it, "--digest", false)?.to_ascii_lowercase();
                match v.as_str() {
                    "status" | "flush" | "on" | "off" => a.digest = Some(v),
                    _ => {
                        return Err(format!(
                            "unknown digest action {} (status|flush|on|off)",
                            echo(&v)
                        ))
                    }
                }
            }
            "--digest-interval" => {
                dup(a.digest_interval.is_some(), "--digest-interval")?;
                let v = value(&mut it, "--digest-interval", false)?;
                let n: i64 = v
                    .parse()
                    .map_err(|_| format!("--digest-interval needs seconds, got {}", echo(&v)))?;
                if !(60..=7 * 24 * 3600).contains(&n) {
                    return Err(format!(
                        "--digest-interval out of range 60..=604800, got {n}"
                    ));
                }
                a.digest_interval = Some(n);
            }
            "--digest-threshold" => {
                dup(a.digest_threshold.is_some(), "--digest-threshold")?;
                let v = value(&mut it, "--digest-threshold", false)?;
                let n: usize = v
                    .parse()
                    .map_err(|_| format!("--digest-threshold needs a count, got {}", echo(&v)))?;
                if !(1..=500).contains(&n) {
                    return Err(format!("--digest-threshold out of range 1..=500, got {n}"));
                }
                a.digest_threshold = Some(n);
            }
            "--digest-max-age" => {
                dup(a.digest_max_age.is_some(), "--digest-max-age")?;
                let v = value(&mut it, "--digest-max-age", false)?;
                let n: i64 = v
                    .parse()
                    .map_err(|_| format!("--digest-max-age needs seconds, got {}", echo(&v)))?;
                if !(3600..=30 * 24 * 3600).contains(&n) {
                    return Err(format!(
                        "--digest-max-age out of range 3600..=2592000, got {n}"
                    ));
                }
                a.digest_max_age = Some(n);
            }
            "--digest-opt-out" | "--digest-opt-in" => {
                dup(a.digest_opt.is_some(), "--digest-opt-out/--digest-opt-in")?;
                let v = value(&mut it, key.as_str(), false)?;
                a.digest_opt = Some((v, key == "--digest-opt-in"));
            }
            "--sound-off" | "--sound-on" => {
                dup(a.sound_opt.is_some(), "--sound-off/--sound-on")?;
                let v = value(&mut it, &key, false)?;
                a.sound_opt = Some((v, key == "--sound-on"));
            }
            "--no-sound" => {
                flag(&inline, "--no-sound")?;
                dup(a.no_sound, "--no-sound")?;
                a.no_sound = true;
            }
            "--sound-volume" => {
                dup(a.sound_volume.is_some(), "--sound-volume")?;
                let v = value(&mut it, "--sound-volume", false)?;
                let n: u8 = v
                    .parse()
                    .map_err(|_| format!("--sound-volume needs 0..=100, got {}", echo(&v)))?;
                if n > 100 {
                    return Err(format!("--sound-volume needs 0..=100, got {n}"));
                }
                a.sound_volume = Some(n);
            }
            "--sound-device" => {
                dup(a.sound_device.is_some(), "--sound-device")?;
                let v = value(&mut it, "--sound-device", false)?;
                if !crabby_notifications::valid_output_device(&v) {
                    return Err(format!(
                        "--sound-device needs an output device name like \
                         alsa_output.pci-0000_00_1f.3.analog-stereo or hw:0,0, got {}",
                        echo(&v)
                    ));
                }
                a.sound_device = Some(v);
            }
            "--sound-test" => {
                dup(a.sound_test.is_some(), "--sound-test")?;
                let v = value(&mut it, "--sound-test", false)?;
                a.sound_test = Some(match v.to_ascii_lowercase().as_str() {
                    "low" => Urgency::Low,
                    "normal" => Urgency::Normal,
                    "critical" => Urgency::Critical,
                    _ => {
                        return Err(format!(
                            "--sound-test needs low|normal|critical, got {}",
                            echo(&v)
                        ))
                    }
                });
            }
            "--sound-name" => {
                dup(a.sound_test_name.is_some(), "--sound-name")?;
                let v = value(&mut it, "--sound-name", false)?;
                if !crabby_notifications::valid_sound_name(&v) {
                    return Err(format!(
                        "--sound-name needs a theme sound name like bell or \
                         message-new-instant, got {}",
                        echo(&v)
                    ));
                }
                a.sound_test_name = Some(v);
            }
            "--digest-daemon" => {
                flag(&inline, "--digest-daemon")?;
                dup(a.digest_daemon, "--digest-daemon")?;
                a.digest_daemon = true;
            }
            "--digest-once" => {
                flag(&inline, "--digest-once")?;
                dup(a.digest_once, "--digest-once")?;
                a.digest_once = true;
            }
            "--digest-dry-run" => {
                flag(&inline, "--digest-dry-run")?;
                dup(a.digest_dry_run, "--digest-dry-run")?;
                a.digest_dry_run = true;
            }
            "--digest-poll-secs" => {
                dup(a.digest_poll_secs.is_some(), "--digest-poll-secs")?;
                let v = value(&mut it, "--digest-poll-secs", false)?;
                let n: u64 = v
                    .parse()
                    .map_err(|_| format!("--digest-poll-secs needs seconds, got {}", echo(&v)))?;
                if !(crabby_notifications::MIN_DIGEST_POLL_SECS
                    ..=crabby_notifications::MAX_DIGEST_POLL_SECS)
                    .contains(&n)
                {
                    return Err(format!(
                        "--digest-poll-secs out of range {}..={}, got {n}",
                        crabby_notifications::MIN_DIGEST_POLL_SECS,
                        crabby_notifications::MAX_DIGEST_POLL_SECS
                    ));
                }
                a.digest_poll_secs = Some(n);
            }
            "--theme" => {
                dup(a.theme.is_some(), "--theme")?;
                let v = value(&mut it, "--theme", false)?;
                a.theme = Some(
                    chrome::theme_from_str(&v)
                        .ok_or_else(|| format!("unknown theme {} (light|dark|glass)", echo(&v)))?,
                );
            }
            "--render" => {
                dup(a.render.is_some(), "--render")?;
                a.render = Some(value(&mut it, "--render", false)?);
            }
            "--tab" => {
                dup(a.tab.is_some(), "--tab")?;
                let v = value(&mut it, "--tab", false)?;
                a.tab = Some(match v.to_ascii_lowercase().as_str() {
                    "inbox" => 0,
                    "history" => 1,
                    "apps" => 2,
                    "platform" => 3,
                    _ => return Err(format!("unknown tab {}", echo(&v))),
                });
            }
            "--store" => {
                dup(a.store.is_some(), "--store")?;
                a.store = Some(PathBuf::from(value(&mut it, "--store", false)?));
            }
            "--focus" => {
                dup(a.focus.is_some(), "--focus")?;
                let v = value(&mut it, "--focus", false)?;
                a.focus = Some(
                    FocusMode::parse(&v)
                        .ok_or_else(|| format!("unknown focus {} (off|dnd|focus)", echo(&v)))?,
                );
            }
            "--dialog" => {
                dup(a.dialog.is_some(), "--dialog")?;
                let v = value(&mut it, "--dialog", false)?;
                match v.to_ascii_lowercase().as_str() {
                    "details" | "clear" => a.dialog = Some(v.to_ascii_lowercase()),
                    _ => return Err(format!("unknown dialog {} (details|clear)", echo(&v))),
                }
            }
            "--locale" => {
                dup(a.locale.is_some(), "--locale")?;
                let v = value(&mut it, "--locale", false)?;
                a.locale = Some(
                    Locale::parse(&v)
                        .ok_or_else(|| format!("unknown locale {} (en|fr|de|es)", echo(&v)))?,
                );
            }
            "--offset-min" => {
                dup(a.offset_min.is_some(), "--offset-min")?;
                let v = value(&mut it, "--offset-min", true)?;
                let n: i32 = v
                    .parse()
                    .map_err(|_| format!("--offset-min needs minutes, got {}", echo(&v)))?;
                if !(-840..=840).contains(&n) {
                    return Err(format!("--offset-min out of range -840..=840, got {n}"));
                }
                a.offset_min = Some(n);
            }
            "--tz" => {
                dup(a.tz_name.is_some(), "--tz")?;
                let v = value(&mut it, "--tz", false)?;
                if !crabby_notifications::valid_zone_name(&v) {
                    return Err(format!(
                        "--tz needs a zone name like America/New_York, got {}",
                        echo(&v)
                    ));
                }
                a.tz_name = Some(v);
            }
            "--app-id" => {
                let v = post_field!("--app-id");
                a.post.get_or_insert_with(PostArgs::default).app_id = v;
            }
            "--app-name" => {
                let v = post_field!("--app-name");
                a.post.get_or_insert_with(PostArgs::default).app_name = Some(v);
            }
            "--title" => {
                let v = post_field!("--title");
                a.post.get_or_insert_with(PostArgs::default).title = v;
            }
            "--body" => {
                let v = post_field!("--body");
                a.post.get_or_insert_with(PostArgs::default).body = v;
            }
            "--urgency" => {
                let v = post_field!("--urgency");
                a.post.get_or_insert_with(PostArgs::default).urgency = Some(
                    Urgency::parse(&v).ok_or_else(|| format!("unknown urgency {}", echo(&v)))?,
                );
            }
            "--group" => {
                let v = post_field!("--group");
                a.post.get_or_insert_with(PostArgs::default).group = Some(v);
            }
            "--category" => {
                let v = post_field!("--category");
                a.post.get_or_insert_with(PostArgs::default).category = Some(v);
            }
            other => return Err(format!("unknown argument {} (try --help)", echo(other))),
        }
    }
    if !seen_post_fields.is_empty() && !post_explicit {
        return Err(format!("{} need --post", seen_post_fields.join("/")));
    }
    if a.help && count > 1 {
        return Err("--help cannot be combined with other arguments".into());
    }
    let digest_policy_flags =
        a.digest_interval.is_some() || a.digest_threshold.is_some() || a.digest_max_age.is_some();
    let digest_mode = a.digest.is_some() || digest_policy_flags || a.digest_opt.is_some();
    if digest_mode
        && (a.post.is_some()
            || a.summary
            || a.serve_dbus
            || a.demo
            || a.render.is_some()
            || a.dump_a11y)
    {
        return Err(
            "--digest modes cannot be combined with --post/--summary/--serve-dbus/--demo/--render/--dump-a11y"
                .into(),
        );
    }
    if digest_policy_flags && matches!(a.digest.as_deref(), Some("status" | "flush")) {
        return Err(
            "--digest-interval/--digest-threshold/--digest-max-age need --digest on|off or no --digest action"
                .into(),
        );
    }
    if (a.digest_daemon || a.digest_once)
        && (digest_mode
            || a.post.is_some()
            || a.summary
            || a.serve_dbus
            || a.demo
            || a.render.is_some()
            || a.dump_a11y)
    {
        return Err(
            "--digest-daemon/--digest-once cannot be combined with --digest/--post/--summary/--serve-dbus/--demo/--render/--dump-a11y"
                .into(),
        );
    }
    if a.digest_daemon && a.digest_once {
        return Err("--digest-daemon and --digest-once cannot be combined".into());
    }
    if a.digest_dry_run && !a.digest_once {
        return Err("--digest-dry-run needs --digest-once".into());
    }
    if a.digest_poll_secs.is_some() && !a.digest_daemon {
        return Err("--digest-poll-secs needs --digest-daemon".into());
    }
    if a.digest_opt.is_some() && (a.digest.is_some() || digest_policy_flags) {
        return Err(
            "--digest-opt-out/--digest-opt-in cannot be combined with other --digest flags".into(),
        );
    }
    if a.sound_opt.is_some()
        && (digest_mode
            || a.digest_daemon
            || a.digest_once
            || a.post.is_some()
            || a.summary
            || a.serve_dbus
            || a.demo
            || a.render.is_some()
            || a.dump_a11y
            || a.sound_test.is_some())
    {
        return Err(
            "--sound-off/--sound-on cannot be combined with --digest/--post/--summary/--serve-dbus/--demo/--render/--dump-a11y/--sound-test"
                .into(),
        );
    }
    if a.sound_test_name.is_some() && a.sound_test.is_none() {
        return Err("--sound-name needs --sound-test".into());
    }
    if a.sound_test.is_some()
        && (digest_mode
            || a.digest_daemon
            || a.digest_once
            || a.post.is_some()
            || a.summary
            || a.serve_dbus
            || a.demo
            || a.render.is_some()
            || a.dump_a11y)
    {
        return Err(
            "--sound-test cannot be combined with --digest/--post/--summary/--serve-dbus/--demo/--render/--dump-a11y"
                .into(),
        );
    }
    // Primary modes are exclusive: dispatch order must never
    // silently pick a different (sometimes destructive) mode,
    // e.g. --demo --post writing to the real store or
    // --demo --dump-a11y printing real titles. --demo+--render
    // is the one sanctioned pair (render is demo state).
    let primary_modes = [
        ("--serve-dbus", a.serve_dbus),
        ("--post", a.post.is_some()),
        ("--summary", a.summary),
        ("--dump-a11y", a.dump_a11y),
        ("--render", a.render.is_some()),
    ];
    let chosen: Vec<&str> = primary_modes
        .iter()
        .filter(|(_, on)| *on)
        .map(|(name, _)| *name)
        .collect();
    if chosen.len() > 1 {
        return Err(format!(
            "{} cannot be combined; pick one mode",
            chosen.join(" and ")
        ));
    }
    if a.demo && (a.serve_dbus || a.post.is_some() || a.summary || a.dump_a11y) {
        return Err(
            "--demo cannot be combined with --serve-dbus/--post/--summary/--dump-a11y".into(),
        );
    }
    // GUI-only modifiers must not be silently ignored by
    // headless modes.
    let gui_modifiers = a.tab.is_some()
        || a.dialog.is_some()
        || a.theme.is_some()
        || (a.locale.is_some() && !a.dump_a11y);
    let non_gui = a.serve_dbus
        || a.post.is_some()
        || a.summary
        || a.dump_a11y
        || digest_mode
        || a.digest_daemon
        || a.digest_once
        || a.sound_opt.is_some()
        || a.sound_test.is_some();
    if gui_modifiers && non_gui {
        return Err(
            "--tab/--dialog/--theme/--locale are GUI modifiers and cannot be combined with headless modes"
                .into(),
        );
    }
    if a.focus.is_some()
        && (digest_mode
            || a.digest_daemon
            || a.digest_once
            || a.sound_test.is_some()
            || a.sound_opt.is_some())
    {
        return Err("--focus cannot be combined with --digest/--sound modes".into());
    }
    if a.tz_name.is_some() && a.offset_min.is_some() {
        return Err("--tz and --offset-min are mutually exclusive".into());
    }
    if a.focus.is_some() && (a.serve_dbus || a.post.is_some() || a.summary || a.dump_a11y) {
        return Err(
            "--focus sets the GUI start mode and cannot be combined with --serve-dbus/--post/--summary/--dump-a11y"
                .into(),
        );
    }
    if (a.sound_volume.is_some() || a.sound_device.is_some())
        && (a.no_sound
            || digest_mode
            || a.digest_daemon
            || a.digest_once
            || a.summary
            || a.sound_opt.is_some()
            || a.demo
            || a.render.is_some()
            || a.dump_a11y)
    {
        return Err(
            "--sound-volume/--sound-device cannot be combined with --no-sound/--digest/--summary/--sound-off/--sound-on/--demo/--render/--dump-a11y"
                .into(),
        );
    }
    Ok(a)
}

/// Effective volume/device settings: environment base
/// (`CRABBY_NOTIFICATIONS_SOUND_VOLUME` / `_DEVICE`),
/// overridden field-by-field by `--sound-volume` /
/// `--sound-device`.
fn sound_settings(args: &Args) -> crabby_notifications::SoundSettings {
    let mut settings = crabby_notifications::SoundSettings::from_env();
    if let Some(volume) = args.sound_volume {
        settings.volume_percent = volume;
    }
    if let Some(device) = &args.sound_device {
        settings.output_device = Some(device.clone());
    }
    settings
}

fn check_render_destination(path: &std::path::Path) -> Result<(), String> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "refusing symlinked/non-regular render destination {}",
                path.display()
            ));
        }
    }
    let mut cur = path.parent();
    while let Some(dir) = cur {
        if dir.as_os_str().is_empty() {
            break;
        }
        match std::fs::symlink_metadata(dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    let canonical = std::fs::canonicalize(dir).unwrap_or_default();
                    let exempt = matches!(dir.to_str(), Some("/tmp" | "/var" | "/etc"))
                        && canonical
                            .to_str()
                            .map(|c| c.starts_with("/private/"))
                            .unwrap_or(false);
                    if !exempt {
                        return Err(format!(
                            "refusing symlinked render parent {}",
                            dir.display()
                        ));
                    }
                } else if !meta.is_dir() {
                    return Err(format!(
                        "render parent is not a directory: {}",
                        dir.display()
                    ));
                }
            }
            Err(_) => {}
        }
        cur = dir.parent();
    }
    Ok(())
}

fn write_render_png(path: &str, png: &[u8]) -> Result<(), String> {
    use std::io::Write;
    let dest = std::path::Path::new(path);
    check_render_destination(dest)?;
    if let Some(parent) = dest.parent() {
        if !parent.as_os_str().is_empty() {
            // Level by level: create_dir_all through a
            // symlinked ancestor creates dirs in the target
            // before any recheck can refuse.
            let mut cur = std::path::PathBuf::new();
            for comp in parent.components() {
                cur.push(comp);
                match std::fs::symlink_metadata(&cur) {
                    Ok(m) if m.file_type().is_symlink() => {
                        check_render_destination(dest)?;
                        if !cur.is_dir() {
                            return Err(format!(
                                "refusing symlinked render parent {}",
                                cur.display()
                            ));
                        }
                    }
                    Ok(m) if !m.is_dir() => {
                        return Err(format!(
                            "render parent is not a directory: {}",
                            cur.display()
                        ));
                    }
                    Ok(_) => {}
                    Err(_) => {
                        std::fs::create_dir(&cur)
                            .map_err(|e| format!("create render parent: {e}"))?;
                        let m = std::fs::symlink_metadata(&cur)
                            .map_err(|e| format!("create render parent: {e}"))?;
                        if m.file_type().is_symlink() || !m.is_dir() {
                            return Err(format!(
                                "refusing symlinked render parent {}",
                                cur.display()
                            ));
                        }
                    }
                }
            }
            check_render_destination(dest)?;
        }
    }
    // Write through a no-follow handle verified regular with
    // a single link: check-then-write by path could be
    // swapped for a symlink (or pre-planted as a hardlink)
    // and truncate a victim file.
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let flags = 0o400000 | 0o4000; // O_NOFOLLOW | O_NONBLOCK
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let flags = 0x0100 | 0x0004;
        opts.custom_flags(flags);
    }
    let mut file = opts
        .open(dest)
        .map_err(|e| format!("write screenshot png: {e}"))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("write screenshot png: {e}"))?;
    if !meta.is_file() {
        return Err(format!(
            "refusing non-regular render destination {}",
            dest.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.nlink() != 1 {
            return Err(format!(
                "refusing hardlinked render destination {}",
                dest.display()
            ));
        }
    }
    #[cfg(unix)]
    {
        // Existing file may be world-readable; screenshots
        // can carry notification titles. Tighten before write.
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("write screenshot png: {e}"))?;
    }
    file.set_len(0)
        .and_then(|()| file.write_all(png))
        .map_err(|e| format!("write screenshot png: {e}"))
}

fn utf8_args<I: Iterator<Item = std::ffi::OsString>>(args: I) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for a in args {
        if out.len() >= 128 {
            return Err("too many arguments (try --help)".into());
        }
        if a.len() > 16_384 {
            return Err("argument too long".into());
        }
        out.push(
            a.into_string()
                .map_err(|_| "argument is not valid UTF-8".to_string())?,
        );
    }
    Ok(out)
}

const HELP: &str = "\
Crabby Notifications - notification center with focus modes

Usage: crabby-notifications [--theme light|dark|glass] [--demo]
                            [--store PATH] [--focus off|dnd|focus]
                            [--tab inbox|history|apps|platform]
                            [--dialog details|clear]
                            [--render out.png]
                            [--serve-dbus]

  --theme <name>   Start in Light, Dark or Glass (default: light;
                   env CRABBY_NOTIFICATIONS_THEME works too)
  --demo           Seeded demo notifications (labelled)
  --store <path>   Persist inbox/history/permissions to this file
                   (env CRABBY_NOTIFICATIONS_STORE works too)
  --focus <mode>   Start with focus mode off, dnd or focus
  --tab <name>     Start on inbox, history, apps or platform
  --dialog <name>  Open the details or clear-all dialog (QA)
  --render <path>  Render one frame headlessly to a PNG and exit
                   (demo state; env CRABBY_NOTIFICATIONS_RENDER;
                   env CRABBY_NOTIFICATIONS_RENDER_STATE=
                   history|apps|dnd picks a screenshot state;
                   CRABBY_NOTIFICATIONS_RENDER_SIZE=WxH sizes it,
                   CRABBY_NOTIFICATIONS_STATE=
                   empty|error|loading|dialog forces that
                   render-only UI state,
                   CRABBY_NOTIFICATIONS_ACCENT=coral|teal|navy
                   picks the accent token)
  --serve-dbus     Serve org.freedesktop.Notifications on the
                   session bus (headless; Ctrl-C stops). Owns
                   the name politely: if another daemon has it,
                   exits instead of stealing it. ActionInvoked
                   is emitted when actions are invoked through
                   the server API; this headless mode logs
                   Notify/close/expire events.
  --post --app-id ID --title T [--app-name N] [--body B]
                   [--urgency low|normal|critical] [--group K]
                   Post into the shared store (default path or
                   --store) and exit; prints id + delivery.
  --summary        Print store counts (no bodies) and exit
  --digest status  Print digest queue/policy counts (no titles)
  --digest flush   Deliver the queued digest summary into the
                   store now and exit (prints counts + delivery)
  --digest on|off  Enable/disable the digest in the store;
                   combine with --digest-interval <secs>
                   (60..=604800), --digest-threshold <n>
                   (1..=500), --digest-max-age <secs>
                   (3600..=2592000), or give those alone to
                   retune the current policy
  --digest-opt-out <app-id>
                   Keep an app's silenced items out of the
                   digest (drops its queued entries)
  --digest-opt-in <app-id>
                   Include an app in the digest again
  --sound-off <app-id>
                   Record sound off for an app (future posts
                   banner silently, critical included)
  --sound-on <app-id>
                   Allow sound for an app again (future posts
                   play a chime or the sender's theme sound)
  --no-sound       Never play notification sound in this
                   process (GUI, --serve-dbus, --post);
                   env CRABBY_NOTIFICATIONS_SOUND=off too
  --sound-volume <0..=100>
                   Notification sound volume percent
                   (GUI, --serve-dbus, --post, --sound-test;
                   env CRABBY_NOTIFICATIONS_SOUND_VOLUME;
                   0 is silence). Default 100
  --sound-device <name>
                   Output device for notification sound,
                   e.g. alsa_output...analog-stereo or
                   hw:0,0 (env
                   CRABBY_NOTIFICATIONS_SOUND_DEVICE).
                   Default: player default output;
                   unsupported on macOS/Windows players
  --sound-test <low|normal|critical>
                   Play the notification chime once and exit
                   (audition; combine with --sound-name NAME
                   to try a freedesktop theme sound instead,
                   falling back to the chime if unresolvable)
  --digest-once    One headless digest tick (expire/wake, then
                   deliver if due; never force-flushes) and
                   exit; for cron/systemd timers. A missing
                   store creates nothing. Combine with
                   --digest-dry-run to report without writing
  --digest-daemon  Headless digest daemon: tick on the poll
                   interval (default 60s, --digest-poll-secs
                   5..=3600), waking early for a due digest,
                   so summaries deliver while the GUI is
                   closed. Single-instance per store; Ctrl-C
                   stops. Counts-only logging
  --dump-a11y      Print semantic accessibility tree and exit
  --locale <name>  Chrome locale en|fr|de|es (content untranslated)
  --tz <name>      Timezone for quiet hours/focus schedules,
                   e.g. America/New_York (host zoneinfo;
                   DST-aware). Default: env TZ, else
                   /etc/localtime, else a fixed offset.
  --offset-min <n> Fixed local UTC offset in minutes for
                   quiet hours/focus schedules (mutually
                   exclusive with --tz; env
                   CRABBY_TZ_OFFSET_SECS also pins a fixed
                   offset, else system date, else UTC)
  --help           This text

GUI, --serve-dbus and --post share one store file (writers
serialize on an advisory <store>.lock and external writes
are three-way merged, never clobbered; see
docs/NOTIFICATIONS.md).
Windows toast and macOS bridges are designed
stubs with tested payload conversion; see the Platform tab.
";

/// `--serve-dbus`: headless freedesktop notification server.
#[cfg(unix)]
fn run_serve_dbus(
    store: Option<PathBuf>,
    clock: LocalClock,
    no_sound: bool,
    settings: crabby_notifications::SoundSettings,
) -> i32 {
    use crabby_notifications::dbus_server::transport;
    // Stdin commands stand in for UI clicks in headless mode, so
    // ActionInvoked is reachable end to end without the GUI.
    // Bounded channel: a flooding stdin blocks its reader
    // thread instead of queueing unbounded lines in memory.
    let (tx, rx) = std::sync::mpsc::sync_channel::<String>(64);
    std::thread::spawn(move || {
        use std::io::{BufRead, Read};
        // Bounded line reads: a hostile stdin cannot force an
        // unbounded allocation with one endless line.
        let mut reader = std::io::stdin().lock();
        loop {
            let mut line = String::new();
            match reader.by_ref().take(4097).read_line(&mut line) {
                Ok(0) => break,
                Ok(_) => {
                    if line.len() > 4096 {
                        // Drain the rest of the overlong line.
                        let mut sink = String::new();
                        let mut drained = 0usize;
                        while !line.ends_with('\n') && drained <= 1_048_576 {
                            drained += 4096;
                            sink.clear();
                            match reader.by_ref().take(4096).read_line(&mut sink) {
                                Ok(0) => break,
                                Ok(_) => line = sink.clone(),
                                Err(_) => break,
                            }
                        }
                        if tx.send("__overlong__".to_string()).is_err() {
                            break;
                        }
                    } else if tx.send(line).is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });
    let store = match store {
        Some(s) => Some(s),
        None => match crabby_notifications::default_store_path_checked() {
            Ok(s) => s,
            Err(e) => {
                eprintln!("crabby-notifications: {e}");
                return 1;
            }
        },
    };
    let Some(store) = store else {
        eprintln!(
            "crabby-notifications: no shared store path (set --store, CRABBY_NOTIFICATIONS_STORE, or an absolute XDG_DATA_HOME/HOME)"
        );
        return 1;
    };
    // StoreSync, not load-once/save-blindly: GUI/--post writes
    // during our lifetime are merged in, and a corrupt newer
    // store stops the server instead of being overwritten.
    let (mut center, mut sync) = match crabby_notifications::StoreSync::open(&store) {
        Ok(opened) => opened,
        Err(e) => {
            eprintln!("crabby-notifications: refusing to overwrite unreadable store: {e}");
            return 1;
        }
    };
    center.set_clock(crabby_notifications::now_unix(), &clock);
    let mut server = crabby_notifications::NotificationServer::new(center).with_sound(
        crabby_notifications::SoundEngine::new_with_settings(no_sound, settings),
    );
    // Own the bus name only after the store is validated and
    // open: briefly owning it while unable to serve loses
    // notifications sent in that window.
    let mut conn = match transport::connect_and_own() {
        Ok(conn) => conn,
        Err(e) => {
            eprintln!("crabby-notifications: {e}");
            return 1;
        }
    };
    println!(
        "serving org.freedesktop.Notifications as {} (Ctrl-C stops)",
        conn.unique_name()
    );
    println!("stdin commands: action <id> <action-key> | dismiss <id>");
    loop {
        // Reload-before-serve: pick up external writes (new
        // posts, permission/focus changes, dismissals) before
        // handling the next call, so delivery decisions and
        // ids are based on current state, not startup state.
        match sync.reload_if_changed(&mut server.center) {
            Ok(true) => server.retain_live(),
            Ok(false) => {}
            Err(e) => {
                eprintln!(
                    "crabby-notifications: shared store unreadable ({e}); stopping rather than overwriting it"
                );
                return 1;
            }
        }
        // Bounded stdin work per iteration so a flooding
        // producer cannot starve D-Bus replies/expiry.
        for _ in 0..16 {
            let Ok(line) = rx.try_recv() else { break };
            let parts: Vec<&str> = line.split_whitespace().collect();
            let now = crabby_notifications::now_unix();
            let result = match parts.as_slice() {
                ["action", id, key] => id
                    .parse::<u64>()
                    .map_err(|_| "bad id".to_string())
                    .and_then(|id| server.invoke_action(id, key, now)),
                ["dismiss", id] => id
                    .parse::<u64>()
                    .map_err(|_| "bad id".to_string())
                    .and_then(|id| {
                        if server.dismiss(id, now) {
                            Ok(())
                        } else {
                            Err(format!("no live notification {id}"))
                        }
                    }),
                [] => Ok(()),
                ["__overlong__"] => Err("command line too long".to_string()),
                _ => Err("unknown command (action <id> <key> | dismiss <id>)".to_string()),
            };
            let mutated = result.is_ok() && !parts.is_empty();
            if let Err(e) = result {
                eprintln!("crabby-notifications: {e}");
            }
            for line in server.event_log.drain(..) {
                println!("{line}");
            }
            if mutated {
                if let Err(e) = sync.save(&mut server.center) {
                    eprintln!(
                        "crabby-notifications: could not save store ({e}); stopping rather than overwriting it"
                    );
                    return 1;
                }
                server.retain_live();
            }
            // Flush queued signals promptly, not on next bus call.
            if let Err(e) = server.flush_signals_with(|signal| {
                conn.send_signal(
                    "/org/freedesktop/Notifications",
                    "org.freedesktop.Notifications",
                    signal.member,
                    &signal.args,
                )
                .map_err(|e| e.to_string())
            }) {
                eprintln!("crabby-notifications: signal send failed: {e}");
                return 1;
            }
        }
        let now = crabby_notifications::now_unix();
        server.center.set_clock(now, &clock);
        match transport::serve_once(
            &mut server,
            &mut conn,
            std::time::Duration::from_millis(500),
            now,
        ) {
            Ok(mutated) => {
                // Only persist on actual mutation (read-only
                // calls like GetCapabilities never save), and
                // merge-before-save so a concurrent GUI/--post
                // write is never clobbered by this center.
                if mutated {
                    if let Err(e) = sync.save(&mut server.center) {
                        eprintln!(
                            "crabby-notifications: could not save store ({e}); stopping rather than overwriting it"
                        );
                        return 1;
                    }
                    server.retain_live();
                }
                for line in server.event_log.drain(..) {
                    println!("{line}");
                }
            }
            Err(e) => {
                eprintln!("crabby-notifications: {e}");
                return 1;
            }
        }
    }
}

#[cfg(not(unix))]
fn run_serve_dbus(
    store: Option<PathBuf>,
    clock: LocalClock,
    no_sound: bool,
    settings: crabby_notifications::SoundSettings,
) -> i32 {
    let _ = (clock, no_sound, settings);
    eprintln!("crabby-notifications: --serve-dbus is Linux/Unix only");
    1
}

/// Environment equivalents resolved once, early: the env
/// render path participates in mode exclusivity exactly like
/// `--render` (consulting it only after the headless modes
/// dispatched let `--post` write to the real store while a
/// render was requested), and invalid theme/render-state
/// values error instead of silently falling back.
struct ResolvedEnv {
    theme: ThemeKind,
    render: Option<String>,
    render_state: Option<String>,
}

fn resolve_env(
    args: &Args,
    theme_env: Option<String>,
    render_env: Option<String>,
    render_state_env: Option<String>,
) -> Result<ResolvedEnv, String> {
    let env_render = render_env.filter(|v| !v.trim().is_empty());
    if let Some(path) = &env_render {
        if path.len() > 16_384 {
            return Err("CRABBY_NOTIFICATIONS_RENDER value too long".into());
        }
    }
    // CLI --render wins over the env path; exclusivity for
    // the CLI form was already checked in parse_args. The
    // env form must refuse the same combinations (demo is
    // the one sanctioned pair, as with --render).
    if args.render.is_none() && env_render.is_some() {
        let conflicts: Vec<&str> = [
            ("--serve-dbus", args.serve_dbus),
            ("--post", args.post.is_some()),
            ("--summary", args.summary),
            ("--dump-a11y", args.dump_a11y),
            (
                "--digest",
                args.digest.is_some()
                    || args.digest_interval.is_some()
                    || args.digest_threshold.is_some()
                    || args.digest_max_age.is_some()
                    || args.digest_opt.is_some(),
            ),
            ("--digest-daemon", args.digest_daemon),
            ("--digest-once", args.digest_once),
            ("--sound-off/--sound-on", args.sound_opt.is_some()),
            ("--sound-test", args.sound_test.is_some()),
            ("--sound-volume", args.sound_volume.is_some()),
            ("--sound-device", args.sound_device.is_some()),
        ]
        .iter()
        .filter(|(_, on)| *on)
        .map(|(name, _)| *name)
        .collect();
        if !conflicts.is_empty() {
            return Err(format!(
                "CRABBY_NOTIFICATIONS_RENDER cannot be combined with {}; pick one mode",
                conflicts.join(" and ")
            ));
        }
    }
    let render = args.render.clone().or(env_render);
    // Render state only takes effect with a render: set
    // without one it cannot apply, and an unknown value is
    // an error either way, not a silent demo.
    let render_state = match render_state_env.filter(|v| !v.trim().is_empty()) {
        Some(state) if render.is_none() => {
            return Err(format!(
                "CRABBY_NOTIFICATIONS_RENDER_STATE {} needs --render or CRABBY_NOTIFICATIONS_RENDER",
                echo_bounded(&state)
            ));
        }
        Some(state) => {
            let normalized = state.to_ascii_lowercase();
            match normalized.as_str() {
                "history" | "apps" | "dnd" => Some(normalized),
                _ => {
                    return Err(format!(
                        "unknown CRABBY_NOTIFICATIONS_RENDER_STATE {} (history|apps|dnd)",
                        echo_bounded(&state)
                    ))
                }
            }
        }
        _ => None,
    };
    // Theme only takes effect on the GUI/render path; an
    // invalid env value there errors instead of silently
    // starting Light. CLI --theme overrides the env value.
    let headless = args.serve_dbus
        || args.post.is_some()
        || args.summary
        || args.dump_a11y
        || args.digest.is_some()
        || args.digest_interval.is_some()
        || args.digest_threshold.is_some()
        || args.digest_max_age.is_some()
        || args.digest_opt.is_some()
        || args.digest_daemon
        || args.digest_once
        || args.sound_opt.is_some()
        || args.sound_test.is_some();
    let theme = match args.theme {
        Some(kind) => kind,
        None if headless => ThemeKind::Light,
        None => match theme_env.filter(|v| !v.trim().is_empty()) {
            None => ThemeKind::Light,
            Some(value) => {
                if value.len() > 16 {
                    return Err("unknown CRABBY_NOTIFICATIONS_THEME (light|dark|glass)".into());
                }
                chrome::theme_from_str(&value).ok_or_else(|| {
                    format!(
                        "unknown CRABBY_NOTIFICATIONS_THEME {} (light|dark|glass)",
                        echo_bounded(&value)
                    )
                })?
            }
        },
    };
    Ok(ResolvedEnv {
        theme,
        render,
        render_state,
    })
}

/// Physical framebuffer geometry for a logical window size
/// and scale factor: each dimension at most 16384 and the
/// total at most 64M pixels, whatever the window/scale claim
/// (non-finite/non-positive scale falls back to 1). Returns
/// `(physical_w, physical_h, effective_scale)`; drawing with
/// the effective scale keeps the logical mapping inside the
/// clamped buffer instead of allocating/presenting an
/// unbounded frame.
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

fn main() {
    platform::enable_dpi_awareness();
    crabby_suite_ui::load_and_publish_density();
    let argv = match utf8_args(std::env::args_os().skip(1)) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("crabby-notifications: {e}");
            std::process::exit(2);
        }
    };
    let args = match parse_args(argv) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("crabby-notifications: {e}");
            std::process::exit(2);
        }
    };
    if args.help {
        print!("{HELP}");
        return;
    }
    // Consult env render/theme/render-state before any mode
    // dispatches, so env render exclusivity and invalid env
    // values fail before a headless mode can act.
    fn env_utf8(name: &str) -> Result<Option<String>, String> {
        match std::env::var(name) {
            Ok(v) if v.len() > 16_384 => {
                Err(format!("{name} value too long; refusing to ignore it"))
            }
            Ok(v) => Ok(Some(v)),
            Err(std::env::VarError::NotPresent) => Ok(None),
            Err(std::env::VarError::NotUnicode(_)) => {
                Err(format!("{name} is not valid UTF-8; refusing to ignore it"))
            }
        }
    }
    let env_values = (|| {
        Ok::<_, String>((
            env_utf8("CRABBY_NOTIFICATIONS_THEME")?,
            env_utf8("CRABBY_NOTIFICATIONS_RENDER")?,
            env_utf8("CRABBY_NOTIFICATIONS_RENDER_STATE")?,
        ))
    })();
    let (env_theme, env_render, env_render_state) = match env_values {
        Ok(v) => v,
        Err(e) => {
            eprintln!("crabby-notifications: {e}");
            std::process::exit(2);
        }
    };
    let resolved = match resolve_env(&args, env_theme, env_render, env_render_state) {
        Ok(resolved) => resolved,
        Err(e) => {
            eprintln!("crabby-notifications: {e}");
            std::process::exit(2);
        }
    };
    // Strict UI env: accent is gui-or-render; state/size are
    // render-only and must not fabricate a screenshot state
    // or size in the live app.
    let env_accent = match env_accent(std::env::var_os("CRABBY_NOTIFICATIONS_ACCENT")) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("crabby-notifications: {e}");
            std::process::exit(2);
        }
    };
    let env_state = match env_ui_state(std::env::var_os("CRABBY_NOTIFICATIONS_STATE")) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("crabby-notifications: {e}");
            std::process::exit(2);
        }
    };
    let env_size = match env_render_size(std::env::var_os("CRABBY_NOTIFICATIONS_RENDER_SIZE")) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("crabby-notifications: {e}");
            std::process::exit(2);
        }
    };
    if resolved.render.is_none() && (env_state.is_some() || env_size.is_some()) {
        eprintln!(
            "crabby-notifications: CRABBY_NOTIFICATIONS_STATE/RENDER_SIZE require --render: \
             they must not fabricate a screenshot state/size in the live app"
        );
        std::process::exit(2);
    }
    let clock = match crabby_notifications::discover_local_clock(
        args.offset_min,
        args.tz_name.as_deref(),
    ) {
        Ok(clock) => clock,
        Err(e) => {
            eprintln!("crabby-notifications: {e}");
            std::process::exit(2);
        }
    };
    // Explicit --store/env wins everywhere, serve included.
    let explicit_store: Option<PathBuf> = match args.store.clone() {
        Some(p) => Some(p),
        None => match std::env::var_os("CRABBY_NOTIFICATIONS_STORE") {
            Some(p) if p.is_empty() => {
                eprintln!(
                    "crabby-notifications: CRABBY_NOTIFICATIONS_STORE is set but empty; refusing to fall back to the default store"
                );
                std::process::exit(2);
            }
            Some(p) => Some(PathBuf::from(p)),
            None => None,
        },
    };
    if args.serve_dbus {
        std::process::exit(run_serve_dbus(
            explicit_store.clone(),
            clock,
            args.no_sound,
            sound_settings(&args),
        ));
    }
    // Otherwise the absolute-XDG default, or None
    // (session-only GUI). Demo/render/sound-test never touch
    // the store, so a bad default-store env must not block
    // them: only resolve the default when a mode needs it.
    let needs_store = !(args.demo || resolved.render.is_some() || args.sound_test.is_some());
    let shared_store: Option<PathBuf> = explicit_store.or_else(|| {
        if !needs_store {
            return None;
        }
        match crabby_notifications::default_store_path_checked() {
            Ok(p) => p,
            Err(e) => {
                eprintln!("crabby-notifications: {e}");
                std::process::exit(2);
            }
        }
    });
    let require_store = |shared: &Option<PathBuf>| -> PathBuf {
        match shared {
            Some(p) => p.clone(),
            None => {
                eprintln!(
                    "crabby-notifications: no shared store path (set --store, CRABBY_NOTIFICATIONS_STORE, or an absolute XDG_DATA_HOME/HOME)"
                );
                std::process::exit(2);
            }
        }
    };
    if let Some(urgency) = args.sound_test {
        let mut engine = crabby_notifications::SoundEngine::new_with_settings(
            args.no_sound,
            sound_settings(&args),
        );
        let outcome = engine.play_test(
            args.sound_test_name.as_deref(),
            urgency,
            crabby_notifications::sound::now_ms(),
            true,
        );
        println!("{}", outcome.label());
        if matches!(outcome, crabby_notifications::SoundOutcome::Played { .. }) {
            return;
        }
        std::process::exit(1);
    }
    if let Some(post) = &args.post {
        if post.app_id.is_empty() || post.title.is_empty() {
            eprintln!("crabby-notifications: --post needs --app-id and --title");
            std::process::exit(2);
        }
        let mut new = NewNotification::new(
            &post.app_id,
            post.app_name.as_deref().unwrap_or(&post.app_id),
            &post.title,
            &post.body,
        );
        if let Some(u) = post.urgency {
            new.urgency = u;
        }
        if let Some(g) = &post.group {
            new = new.group(g);
        }
        if let Some(c) = &post.category {
            new = new.category(c);
        }
        match crabby_notifications::post_to_store_with_clock(
            &require_store(&shared_store),
            new,
            crabby_notifications::now_unix(),
            &clock,
        ) {
            Ok(out) => {
                // A one-shot poster plays its own sound
                // decision before exiting (blocking, bounded);
                // silent decisions and --no-sound stay silent.
                let mut engine = crabby_notifications::SoundEngine::new_with_settings(
                    args.no_sound,
                    sound_settings(&args),
                );
                let sound = match &out.sound {
                    crabby_notifications::SoundDecision::Play(name) => engine.play_test(
                        name.as_deref(),
                        post.urgency.unwrap_or(Urgency::Normal),
                        crabby_notifications::sound::now_ms(),
                        true,
                    ),
                    crabby_notifications::SoundDecision::Silent(why) => {
                        crabby_notifications::SoundOutcome::Silent(why.clone())
                    }
                };
                println!(
                    "id={} delivery={} replaced={} sound={}",
                    out.id
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| "none".into()),
                    out.delivery.label(),
                    out.replaced,
                    sound.label()
                );
                return;
            }
            Err(e) => {
                eprintln!("crabby-notifications: {e}");
                std::process::exit(1);
            }
        }
    }
    if args.summary {
        match crabby_notifications::store_summary_line_with_clock(
            &require_store(&shared_store),
            crabby_notifications::now_unix(),
            &clock,
        ) {
            Ok(line) => {
                println!("{line}");
                return;
            }
            Err(e) => {
                eprintln!("crabby-notifications: {e}");
                std::process::exit(1);
            }
        }
    }
    if let Some((app_id, enabled)) = &args.sound_opt {
        let store = require_store(&shared_store);
        match crabby_notifications::set_app_sound_in_store(
            &store,
            app_id,
            *enabled,
            crabby_notifications::now_unix(),
            &clock,
        ) {
            Ok(()) => {
                println!(
                    "sound_{}={} (applies to future posts)",
                    if *enabled { "on" } else { "off" },
                    echo_bounded(app_id)
                );
                return;
            }
            Err(e) => {
                eprintln!("crabby-notifications: {e}");
                std::process::exit(1);
            }
        }
    }
    if args.digest.is_some()
        || args.digest_interval.is_some()
        || args.digest_threshold.is_some()
        || args.digest_max_age.is_some()
        || args.digest_opt.is_some()
    {
        let store = require_store(&shared_store);
        let now = crabby_notifications::now_unix();
        let result: Result<String, String> = (|| {
            if let Some((app_id, enabled)) = &args.digest_opt {
                let dropped = crabby_notifications::set_app_digest_in_store(
                    &store, app_id, *enabled, now, &clock,
                )?;
                return Ok(format!(
                    "digest_opt_{}={} dropped={dropped}",
                    if *enabled { "in" } else { "out" },
                    echo_bounded(app_id)
                ));
            }
            match args.digest.as_deref() {
                Some("flush") => {
                    let outcome = crabby_notifications::flush_digest_in_store(&store, now, &clock)?;
                    Ok(match outcome.delivered() {
                        Some((summary, post)) => format!(
                            "digest_flushed={} digest_critical={} id={} delivery={}",
                            summary.total,
                            summary.critical,
                            post.id
                                .map(|v| v.to_string())
                                .unwrap_or_else(|| "none".into()),
                            post.delivery.label()
                        ),
                        None => outcome.label(),
                    })
                }
                Some("status") => {
                    Ok(crabby_notifications::digest_status_in_store(&store, now, &clock)?.line())
                }
                action => {
                    // on/off and/or policy retune: start from
                    // the stored policy, apply what was given.
                    let mut policy = crabby_notifications::digest_status_in_store(
                        &store, now, &clock,
                    )
                    .map(|st| crabby_notifications::DigestPolicy {
                        enabled: st.enabled,
                        interval_secs: st.interval_secs,
                        flush_threshold: st.flush_threshold,
                        max_age_secs: st.max_age_secs,
                    })?;
                    if let Some(action) = action {
                        policy.enabled = action == "on";
                    }
                    if let Some(n) = args.digest_interval {
                        policy.interval_secs = n;
                    }
                    if let Some(n) = args.digest_threshold {
                        policy.flush_threshold = n;
                    }
                    if let Some(n) = args.digest_max_age {
                        policy.max_age_secs = n;
                    }
                    crabby_notifications::set_digest_policy_in_store(&store, policy, now, &clock)?;
                    Ok(crabby_notifications::digest_status_in_store(&store, now, &clock)?.line())
                }
            }
        })();
        match result {
            Ok(line) => {
                println!("{line}");
                return;
            }
            Err(e) => {
                eprintln!("crabby-notifications: {e}");
                std::process::exit(1);
            }
        }
    }
    if args.digest_once {
        let store = require_store(&shared_store);
        match crabby_notifications::digest_tick_in_store(
            &store,
            crabby_notifications::now_unix(),
            &clock,
            args.digest_dry_run,
        ) {
            Ok(tick) => {
                println!("{}", tick.line());
                return;
            }
            Err(e) => {
                eprintln!("crabby-notifications: {e}");
                std::process::exit(1);
            }
        }
    }
    if args.digest_daemon {
        let store = require_store(&shared_store);
        let offset_min = args.offset_min;
        let tz_name = args.tz_name.clone();
        let result = crabby_notifications::run_digest_daemon(
            &store,
            args.digest_poll_secs
                .unwrap_or(crabby_notifications::DEFAULT_DIGEST_POLL_SECS),
            || crabby_notifications::discover_local_clock(offset_min, tz_name.as_deref()),
            |line| println!("{line}"),
        );
        if let Err(e) = result {
            eprintln!("crabby-notifications: {e}");
            std::process::exit(1);
        }
        return;
    }
    if args.dump_a11y {
        let shared_store = require_store(&shared_store);
        let mut center = match crabby_notifications::load_if_present(&shared_store) {
            Ok(center) => center.unwrap_or_default(),
            Err(e) => {
                eprintln!("crabby-notifications: {e}");
                std::process::exit(1);
            }
        };
        center.set_clock(crabby_notifications::now_unix(), &clock);
        center.expire_due(crabby_notifications::now_unix());
        for line in crabby_notifications::inbox_lines(
            &center,
            crabby_notifications::now_unix(),
            args.locale.unwrap_or(Locale::En),
        ) {
            println!("{line}");
        }
        return;
    }
    let kind = resolved.theme;
    let render = resolved.render.clone();
    let demo = args.demo || render.is_some();
    // GUI shares the default store with --post/--serve-dbus
    // unless demo/render (seeded, never persisted).
    let store = if demo { None } else { shared_store.clone() };
    // Demo/render stay deterministic (frozen clock at UTC-5)
    // unless the user explicitly pinned an offset or zone.
    let app_clock = if demo && args.offset_min.is_none() && args.tz_name.is_none() {
        LocalClock::FixedOffsetMin(-300)
    } else {
        clock
    };
    let mut app = App::new(kind, demo, store, args.focus, app_clock, args.no_sound);
    // Shared appearance.accent seeds; per-app env wins.
    app.accent = env_accent.unwrap_or_else(load_shared_accent);
    if let Some(state) = env_state {
        app.ui_state = state;
    }
    app.sound.set_settings(sound_settings(&args));
    if let Some(locale) = args.locale {
        app.locale = locale;
    }
    if let Some(tab) = args.tab {
        app.tab = tab;
    }
    if let Some(dialog) = &args.dialog {
        app.dialog = match dialog.as_str() {
            "details" => app
                .center
                .items()
                .iter()
                .find(|n| n.urgency == Urgency::Critical)
                .or_else(|| app.center.items().first())
                .map(|n| Dialog::Details(n.id))
                .unwrap_or(Dialog::None),
            _ => Dialog::ClearAll(app.center.items().iter().map(|n| n.id).collect()),
        };
        app.toast = None;
    }
    if render.is_some() {
        apply_render_state(&mut app, resolved.render_state.as_deref());
        if app.ui_state == UiState::Dialog {
            // Arm the real clear-all confirmation for visual
            // QA; never clears anything. Refuse to render a
            // dialog that is not there.
            if app.center.items().is_empty() {
                eprintln!(
                    "crabby-notifications: CRABBY_NOTIFICATIONS_STATE=dialog needs a live notification to confirm clearing"
                );
                std::process::exit(1);
            }
            app.dialog = Dialog::ClearAll(app.center.items().iter().map(|n| n.id).collect());
            app.toast = None;
        }
    }
    let text = Text::load();

    if let Some(path) = render {
        let (w, h) = env_size.unwrap_or((1280u32, 820u32));
        let mut fb = Framebuffer::new(w, h);
        draw(&mut app, &text, &mut fb, w as f32, h as f32, 1.0);
        let png = encode_png_argb(fb.pixels(), w, h);
        if let Err(e) = write_render_png(&path, &png) {
            eprintln!("crabby-notifications: {e}");
            std::process::exit(2);
        }
        println!("rendered {} ({w}x{h})", echo_bounded(&path));
        return;
    }

    let config = WindowConfig {
        title: "Crabby Notifications".into(),
        width: 1180,
        height: 780,
    };
    let mut window = match create_window(&config) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("crabby-notifications: {e}");
            std::process::exit(1);
        }
    };
    let (mut w, mut h) = window.size();
    // Shared frame pacing + damage: hover moves repaint/
    // present only the damaged region into a retained
    // framebuffer; everything else is a full frame. Pending
    // flags live outside the loop (see PendingRedraw) so a
    // coalesced hover can never lose a full redraw. The
    // 250ms tick cap keeps store merge, expiry, snooze
    // wake-ups and digest delivery live without the old
    // full repaint + fresh framebuffer per mouse move.
    let mut pacer = chrome::motion::frame_pacer();
    pacer.request_redraw();
    let mut damage = DamageSet::new();
    let mut fb = Framebuffer::new(1, 1);
    let mut pending = PendingRedraw::default();
    pending.request_full();
    let mut hover_last_tick = Instant::now();
    let mut hover_prev = app.hover;
    loop {
        let hover_dt = hover_last_tick.elapsed();
        hover_last_tick = Instant::now();
        if app.hover_fades.tick(hover_dt.as_secs_f32()) {
            for pt in [hover_prev, app.hover] {
                damage.add_rect(DamageRect::new(
                    (pt.x - 280.0) as i32,
                    (pt.y - 48.0) as i32,
                    560,
                    96,
                ));
            }
            pending.invalidate_region();
        }
        let mut wait = pacer
            .wait_duration(Instant::now())
            .unwrap_or(TICK_WAKEUP_CAP)
            .min(TICK_WAKEUP_CAP);
        if app.hover_fades.animating() {
            wait = wait.min(chrome::motion::FRAME_INTERVAL);
        }
        match window.next_event(wait) {
            Some(Event::Close) => break,
            Some(Event::Resize { width, height }) => {
                w = width;
                h = height;
                pending.request_full();
            }
            Some(Event::MouseMove { x, y, .. }) => {
                let old = app.hover;
                hover_prev = old;
                app.hover = Point::new(x as f32, y as f32);
                // Hover damage is suppressed under a modal
                // dialog: a clipped repaint must never paint
                // content hover over it.
                if app.dialog == Dialog::None {
                    for pt in [old, app.hover] {
                        damage.add_rect(DamageRect::new(
                            (pt.x - 280.0) as i32,
                            (pt.y - 48.0) as i32,
                            560,
                            96,
                        ));
                    }
                    pending.invalidate_region();
                }
            }
            Some(Event::MouseDown {
                x,
                y,
                button: MouseButton::Left,
                ..
            }) => {
                app.click(Point::new(x as f32, y as f32));
                pending.request_full();
            }
            Some(Event::Wheel { delta_y, .. }) => {
                if app.dialog == Dialog::None {
                    app.scroll = (app.scroll + delta_y * 42.0).max(0.0);
                    pending.request_full();
                }
            }
            Some(Event::Key {
                key, pressed: true, ..
            }) => {
                match key {
                    PKey::Escape => {
                        if app.dialog != Dialog::None {
                            app.dialog = Dialog::None;
                        } else {
                            app.toast = None;
                        }
                    }
                    PKey::Tab
                        if w >= breakpoint::COMPACT_W as u32
                            && h >= breakpoint::COMPACT_H as u32 =>
                    {
                        if app.dialog == Dialog::None {
                            app.tab = (app.tab + 1) % TABS.len();
                            app.scroll = 0.0;
                        }
                    }
                    PKey::Down
                        if app.dialog == Dialog::None
                            && app.tab == 0
                            && w >= breakpoint::COMPACT_W as u32
                            && h >= breakpoint::COMPACT_H as u32 =>
                    {
                        app.move_selection(1)
                    }
                    PKey::Up
                        if app.dialog == Dialog::None
                            && app.tab == 0
                            && w >= breakpoint::COMPACT_W as u32
                            && h >= breakpoint::COMPACT_H as u32 =>
                    {
                        app.move_selection(-1)
                    }
                    PKey::Delete | PKey::Backspace
                        if w >= breakpoint::COMPACT_W as u32
                            && h >= breakpoint::COMPACT_H as u32
                            && app.tab == 0 =>
                    {
                        if app.dialog == Dialog::None {
                            if let Some(id) = app.selected {
                                app.activate(&format!("dismiss:{id}"));
                            }
                        }
                    }
                    PKey::Enter
                        if w >= breakpoint::COMPACT_W as u32
                            && h >= breakpoint::COMPACT_H as u32
                            && app.tab == 0 =>
                    {
                        if app.dialog == Dialog::None {
                            if let Some(id) = app.selected {
                                app.dialog = Dialog::Details(id);
                            }
                        }
                    }
                    _ => {}
                }
                app.invalidate_derived();
                pending.request_full();
            }
            _ => {}
        }
        if app.tick() {
            pending.request_full();
        }
        if pending.dirty {
            pacer.request_redraw();
        }
        if pacer.take_due(Instant::now()) && pending.dirty {
            let (pw, ph, scale) = framebuffer_geometry(w, h, window.scale_factor());
            if fb.width() != pw || fb.height() != ph {
                fb.resize(pw, ph);
                pending.full = true;
            }
            if pending.full || damage.is_empty() {
                draw(&mut app, &text, &mut fb, w as f32, h as f32, scale);
                window.present(fb.pixels(), pw, ph);
            } else if let Some(b) = damage.bounding_rect() {
                let clip = Rect::new(
                    b.x.max(0) as f32,
                    b.y.max(0) as f32,
                    b.w.max(0) as f32,
                    b.h.max(0) as f32,
                );
                draw_clipped(
                    &mut app,
                    &text,
                    &mut fb,
                    w as f32,
                    h as f32,
                    scale,
                    Some(clip),
                );
                let region = DamageRect::new(
                    (b.x as f32 * scale) as i32,
                    (b.y as f32 * scale) as i32,
                    (b.w as f32 * scale).ceil() as i32,
                    (b.h as f32 * scale).ceil() as i32,
                );
                match region.to_present_region(pw, ph) {
                    Some(r) => window.present_region(fb.pixels(), pw, ph, r),
                    None => window.present(fb.pixels(), pw, ph),
                }
            }
            damage.clear();
            pending.clear_after_present();
        }
    }
    app.persist();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn demo() -> App {
        App::new(
            ThemeKind::Light,
            true,
            None,
            None,
            LocalClock::FixedOffsetMin(-300),
            true,
        )
    }

    #[test]
    fn render_states_drive_real_demo_fields() {
        // History: seeded closed items with distinct reasons.
        let mut app = demo();
        apply_render_state(&mut app, Some("history"));
        assert_eq!(app.tab, 1);
        assert!(app.toast.is_none());
        let reasons: std::collections::HashSet<String> = app
            .center
            .history()
            .iter()
            .map(|e| e.reason.label())
            .collect();
        assert!(
            app.center.history().len() >= 3 && reasons.len() >= 3,
            "history {:?}",
            app.center.history()
        );

        // Apps: Store blocked, Backup bannerless, Calendar
        // keeps its seeded allow-in-Focus.
        let mut app = demo();
        apply_render_state(&mut app, Some("apps"));
        assert_eq!(app.tab, 2);
        assert!(app.toast.is_none());
        assert!(!app.center.permission("crabby-store").unwrap().allowed);
        let backup = app.center.permission("crabby-backup").unwrap();
        assert!(backup.allowed && !backup.banners);
        assert!(
            app.center
                .permission("crabby-calendar")
                .unwrap()
                .allow_in_focus
        );

        // DND: focus + quiet hours on, and the test arrival is
        // held silently in the inbox instead of bannering.
        let mut app = demo();
        let before = app.center.items().len();
        apply_render_state(&mut app, Some("dnd"));
        assert_eq!(app.tab, 0);
        assert_eq!(app.center.focus, FocusMode::DoNotDisturb);
        assert!(app.center.quiet_hours.enabled);
        assert!(app.toast.is_none());
        assert_eq!(app.center.items().len(), before + 1);
        assert!(app.status.contains("Held silently"), "{}", app.status);

        // Unknown names and None are inert.
        let mut app = demo();
        let (tab, toast, items) = (app.tab, app.toast, app.center.items().len());
        apply_render_state(&mut app, Some("no-such-state"));
        apply_render_state(&mut app, None);
        assert_eq!(app.tab, tab);
        assert_eq!(app.toast, toast);
        assert_eq!(app.center.items().len(), items);
        assert_eq!(app.center.focus, FocusMode::Off);
    }

    #[test]
    fn strict_args_offset_utf8_render_guard() {
        let p = |v: &[&str]| parse_args(v.iter().map(|s| s.to_string()).collect());
        assert!(p(&["--offset-min", "-300"]).is_ok());
        assert!(p(&["--tz", "America/New_York"]).is_ok());
        assert!(p(&["--tz=Europe/London"]).is_ok());
        assert!(p(&["--post", "--app-id", "a", "--title", "t"]).is_ok());
        for bad in [
            vec!["--demo", "--demo"],
            vec!["--summary=x"],
            vec!["--post", "--post"],
            vec!["--title", "a", "--title", "b"],
            vec!["--store", "a", "--store", "b"],
            vec!["--render", "--demo"],
            vec!["--render="],
            vec!["--offset-min", "9999"],
            vec!["--tz", "../../etc/passwd"],
            vec!["--tz", "/etc/passwd"],
            vec!["--tz", "America/New_York", "--tz", "UTC"],
            vec!["--tz"],
            vec!["--help", "--demo"],
            vec!["--bogus"],
        ] {
            assert!(p(&bad).is_err(), "{bad:?}");
        }
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            assert!(utf8_args([std::ffi::OsString::from_vec(vec![0xff])].into_iter()).is_err());
            let base = std::env::temp_dir().join(format!(
                "crabby-notifications-render-{}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&base);
            std::fs::create_dir_all(base.join("real")).unwrap();
            std::fs::write(base.join("real/victim.png"), b"keep").unwrap();
            std::os::unix::fs::symlink(base.join("real/victim.png"), base.join("link.png"))
                .unwrap();
            std::os::unix::fs::symlink(base.join("real"), base.join("linkdir")).unwrap();
            assert!(write_render_png(base.join("link.png").to_str().unwrap(), b"x").is_err());
            assert!(
                write_render_png(base.join("linkdir/new.png").to_str().unwrap(), b"x").is_err()
            );
            assert_eq!(
                std::fs::read(base.join("real/victim.png")).unwrap(),
                b"keep"
            );
            let _ = std::fs::remove_dir_all(&base);
        }
    }

    #[test]
    fn sound_cli_parse() {
        let p = |v: &[&str]| parse_args(v.iter().map(|s| s.to_string()).collect());
        assert!(p(&["--no-sound"]).unwrap().no_sound);
        assert!(p(&["--no-sound", "--serve-dbus"]).is_ok());
        assert_eq!(
            p(&["--sound-test", "critical"]).unwrap().sound_test,
            Some(Urgency::Critical)
        );
        assert_eq!(
            p(&["--sound-test=low", "--sound-name", "bell"])
                .unwrap()
                .sound_test_name
                .as_deref(),
            Some("bell")
        );
        for bad in [
            vec!["--no-sound", "--no-sound"],
            vec!["--no-sound=x"],
            vec!["--sound-test"],
            vec!["--sound-test", "loud"],
            vec!["--sound-test", "normal", "--sound-test", "low"],
            vec!["--sound-name", "bell"],
            vec!["--sound-test", "normal", "--sound-name", "../etc/passwd"],
            vec!["--sound-test", "normal", "--sound-name", "Bell"],
            vec!["--sound-test", "normal", "--demo"],
            vec!["--sound-test", "normal", "--serve-dbus"],
            vec!["--sound-test", "normal", "--sound-off", "mail"],
        ] {
            assert!(p(&bad).is_err(), "{bad:?}");
        }
        // Demo apps never play, whatever the flags say.
        assert!(!demo().sound.enabled());
    }

    #[test]
    fn chief1141_sound_volume_device_cli_parse() {
        let p = |v: &[&str]| parse_args(v.iter().map(|s| s.to_string()).collect());
        let a = p(&["--sound-volume", "40", "--sound-device", "hw:1,0"]).unwrap();
        assert_eq!(a.sound_volume, Some(40));
        assert_eq!(a.sound_device.as_deref(), Some("hw:1,0"));
        // CLI overrides env base field-by-field.
        let settings = sound_settings(&a);
        assert_eq!(settings.volume_percent, 40);
        assert_eq!(settings.output_device.as_deref(), Some("hw:1,0"));
        assert_eq!(p(&["--sound-volume=0"]).unwrap().sound_volume, Some(0));
        assert_eq!(
            p(&["--sound-volume", "100"]).unwrap().sound_volume,
            Some(100)
        );
        assert!(p(&["--sound-volume", "50", "--serve-dbus"]).is_ok());
        assert!(p(&["--sound-volume", "50", "--sound-test", "low"]).is_ok());
        assert!(p(&["--sound-device", "alsa_output.test.analog-stereo"]).is_ok());
        for bad in [
            vec!["--sound-volume"],
            vec!["--sound-volume", "101"],
            vec!["--sound-volume", "-1"],
            vec!["--sound-volume", "loud"],
            vec!["--sound-volume", "50%"],
            vec!["--sound-volume", "50", "--sound-volume", "60"],
            vec!["--sound-device"],
            vec!["--sound-device", "-D"],
            vec!["--sound-device", "sink name"],
            vec!["--sound-device", "/dev/dsp"],
            vec!["--sound-device", "hw:0", "--sound-device", "hw:1"],
            vec!["--sound-volume", "50", "--no-sound"],
            vec!["--sound-device", "hw:0", "--demo"],
            vec!["--sound-volume", "50", "--render", "x.png"],
            vec!["--sound-volume", "50", "--sound-off", "mail"],
        ] {
            assert!(p(&bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn digest_cli_parse_and_gui_flush_and_optout_toggle() {
        let p = |v: &[&str]| parse_args(v.iter().map(|s| s.to_string()).collect());
        assert_eq!(
            p(&["--digest", "status"]).unwrap().digest.as_deref(),
            Some("status")
        );
        assert!(p(&["--digest", "flush"]).is_ok());
        assert!(p(&["--digest", "on", "--digest-interval", "1800"]).is_ok());
        assert!(p(&["--digest-threshold", "5"]).is_ok());
        assert!(p(&["--digest-opt-out", "mail"]).is_ok());
        assert_eq!(
            p(&["--sound-off", "mail"]).unwrap().sound_opt,
            Some(("mail".into(), false))
        );
        assert!(p(&["--sound-on", "mail"]).is_ok());
        assert!(p(&["--sound-off", "mail", "--sound-on", "mail"]).is_err());
        assert!(p(&["--sound-off", "mail", "--digest", "status"]).is_err());
        assert!(p(&["--sound-off", "mail", "--demo"]).is_err());
        assert!(p(&["--digest-once"]).is_ok());
        assert!(p(&["--digest-once", "--digest-dry-run"]).is_ok());
        assert!(p(&["--digest-daemon", "--digest-poll-secs", "30"]).is_ok());
        for bad in [
            vec!["--digest", "later"],
            vec!["--digest", "status", "--digest-interval", "1800"],
            vec!["--digest", "flush", "--summary"],
            vec!["--digest-interval", "30"],
            vec!["--digest-threshold", "0"],
            vec!["--digest-max-age", "60"],
            vec!["--digest-opt-out", "mail", "--digest", "off"],
            vec!["--digest", "on", "--digest", "off"],
            vec!["--digest-daemon", "--digest-once"],
            vec!["--digest-daemon", "--digest-dry-run"],
            vec!["--digest-dry-run"],
            vec!["--digest-poll-secs", "30"],
            vec!["--digest-daemon", "--digest-poll-secs", "1"],
            vec!["--digest-daemon", "--digest-poll-secs", "99999"],
            vec!["--digest-once", "--digest", "flush"],
            vec!["--digest-once", "--summary"],
            vec!["--digest-daemon", "--digest-daemon"],
        ] {
            assert!(p(&bad).is_err(), "{bad:?}");
        }
        // GUI: silenced item queues, Apps digest toggle drops
        // it, manual flush delivers the rest as a summary.
        let mut app = demo();
        app.demo = false;
        app.frozen_now = Some(DEMO_NOW_UNIX);
        app.center = Center::default();
        app.center.focus = FocusMode::DoNotDisturb;
        app.center
            .post(
                NewNotification::new("mail", "Mail", "One", ""),
                DEMO_NOW_UNIX,
            )
            .unwrap();
        app.center
            .post(
                NewNotification::new("chat", "Chat", "Two", ""),
                DEMO_NOW_UNIX,
            )
            .unwrap();
        assert_eq!(app.center.digest.len(), 2);
        app.activate("app-toggle:mail:digest");
        assert!(!app.center.permission("mail").unwrap().digest);
        assert_eq!(app.center.digest.len(), 1);
        assert!(app.status.contains("Digest off"), "{}", app.status);
        app.activate("digest-flush");
        assert!(app.center.digest.is_empty());
        assert!(app
            .center
            .items()
            .iter()
            .any(|n| n.app_id == crabby_notifications::DIGEST_APP_ID));
        assert!(app.status.contains("digest delivered"), "{}", app.status);
    }

    #[test]
    fn shared_store_reload_retries_after_failure() {
        let dir = std::env::temp_dir().join(format!(
            "crabby-notifications-reload-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store = dir.join("notifications.crabby");
        crabby_notifications::save(&Center::default(), &store).unwrap();
        let mut app = App::new(
            ThemeKind::Light,
            false,
            Some(store.clone()),
            None,
            LocalClock::FixedOffsetMin(-300),
            true,
        );
        // External writer corrupts the store; reload fails
        // closed and the sync fingerprint must NOT advance, so
        // the next tick retries instead of consuming the change.
        std::fs::write(&store, "not a store").unwrap();
        app.tick();
        assert!(app.store_reload_failed);
        // Persist must not clobber the unreadable store.
        app.persist();
        assert_eq!(std::fs::read_to_string(&store).unwrap(), "not a store");
        // Writer repairs it with a marker notification; the
        // retry reloads it.
        let mut center = Center::default();
        center
            .post(
                NewNotification::new("app", "App", "Marker", "body"),
                crabby_notifications::now_unix(),
            )
            .unwrap();
        crabby_notifications::save(&center, &store).unwrap();
        app.tick();
        assert!(!app.store_reload_failed);
        assert_eq!(app.center.items().len(), 1);
        assert_eq!(app.center.items()[0].title, "Marker");
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn depth_gui_tick_merges_external_and_keeps_unsaved_edits() {
        let dir =
            std::env::temp_dir().join(format!("crabby-notifications-merge-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store = dir.join("notifications.crabby");
        let mut seed = Center::default();
        seed.post(
            NewNotification::new("mail", "Mail", "Seed", "b"),
            crabby_notifications::now_unix(),
        )
        .unwrap();
        crabby_notifications::save(&seed, &store).unwrap();
        let mut app = App::new(
            ThemeKind::Light,
            false,
            Some(store.clone()),
            Some(FocusMode::Focus),
            LocalClock::FixedOffsetMin(-300),
            true,
        );
        // Unsaved local edit (card click marks read, no persist).
        assert!(app.center.mark_read(1));
        app.selected = Some(1);
        // External --post lands while the GUI is open.
        crabby_notifications::post_to_store(
            &store,
            NewNotification::new("cal", "Cal", "External", "b"),
            crabby_notifications::now_unix(),
        )
        .unwrap();
        app.tick();
        assert_eq!(app.center.items().len(), 2, "external post merged in");
        assert!(
            app.center.get(1).unwrap().read,
            "unsaved edit survived tick"
        );
        assert_eq!(
            app.center.focus,
            FocusMode::Focus,
            "focus override survived"
        );
        // Persisting now must not clobber the external post.
        app.persist();
        let on_disk = crabby_notifications::load(&store).unwrap();
        assert_eq!(on_disk.items().len(), 2);
        assert!(on_disk.items().iter().any(|n| n.title == "External"));
        // External dismissal of the selected item prunes selection.
        let mut external = crabby_notifications::load(&store).unwrap();
        assert!(external.dismiss(1, crabby_notifications::now_unix()));
        crabby_notifications::save(&external, &store).unwrap();
        app.tick();
        assert!(app.center.get(1).is_none());
        assert_ne!(app.selected, Some(1));
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod third_pass_tests {
    use super::*;

    fn parse(argv: &[&str]) -> Result<Args, String> {
        parse_args(argv.iter().map(|s| s.to_string()).collect())
    }

    #[test]
    fn primary_modes_are_exclusive() {
        for argv in [
            vec!["--demo", "--post", "--app-id", "x", "--title", "t"],
            vec!["--demo", "--dump-a11y"],
            vec![
                "--render", "out.png", "--post", "--app-id", "x", "--title", "t",
            ],
            vec!["--serve-dbus", "--summary"],
            vec!["--summary", "--dump-a11y"],
            vec!["--tz", "America/New_York", "--offset-min", "-300"],
        ] {
            assert!(parse(&argv).is_err(), "{argv:?}");
        }
        assert!(parse(&["--demo", "--render", "out.png"]).is_ok());
        assert!(parse(&["--demo"]).is_ok());
    }

    #[test]
    fn colon_ids_hit_the_right_target() {
        let mut app = App::new(
            ThemeKind::Light,
            true,
            None,
            None,
            LocalClock::FixedOffsetMin(-300),
            true,
        );
        app.center.clear_all(app.now(), true);
        let now = app.now();
        let mut new = NewNotification::new("a:b", "A B", "Hi", "body");
        new = new.action("open", "Open").action("open:evil", "Evil");
        let id = app.center.post(new, now).unwrap().id.unwrap();
        app.dialog = Dialog::Details(id);
        app.activate(&format!("dialog-action:{}", hit_enc("open:evil")));
        let hist = &app.center.history()[0];
        assert_eq!(
            hist.reason,
            crabby_notifications::CloseReason::ActionInvoked("open:evil".into())
        );
        // clear-group with colon app id clears only that group.
        app.center
            .post(NewNotification::new("a:b", "A B", "one", ""), now)
            .unwrap();
        app.center
            .post(NewNotification::new("a", "A", "two", ""), now)
            .unwrap();
        app.activate(&format!("clear-group:{}", hit_enc("a:b")));
        assert!(app.center.items().iter().all(|n| n.app_id == "a"));
        assert_eq!(app.center.items().len(), 1);
    }

    #[test]
    fn modal_dialog_blocks_stale_hits_and_forged_ids() {
        let mut app = App::new(
            ThemeKind::Light,
            true,
            None,
            None,
            LocalClock::FixedOffsetMin(-300),
            true,
        );
        let id = app.center.items()[0].id;
        app.dialog = Dialog::Details(id);
        app.activate("tab:2");
        assert_eq!(app.tab, 0);
        app.activate("theme:dark");
        assert!(matches!(app.kind, ThemeKind::Light));
        app.dialog = Dialog::None;
        app.selected = Some(id);
        app.activate("details:999999999");
        assert_eq!(app.selected, Some(id));
        assert!(matches!(app.dialog, Dialog::None));
        app.activate("toggle-group:no-such-app");
        assert!(app.collapsed_groups.is_empty());
        app.dialog = Dialog::Details(id);
        app.activate("dialog-snooze:999999999");
        assert!(matches!(app.dialog, Dialog::Details(_)));
        assert!(status_safe("a\u{202e}b\nc")
            .chars()
            .all(|c| !c.is_control()));
        assert!(utf8_args((0..200).map(|_| std::ffi::OsString::from("x"))).is_err());
    }

    #[test]
    fn render_refuses_hardlink() {
        let dir =
            std::env::temp_dir().join(format!("crabby-notif-render-third-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let victim = dir.join("victim.png");
        std::fs::write(&victim, b"keep").unwrap();
        let link = dir.join("link.png");
        std::fs::hard_link(&victim, &link).unwrap();
        assert!(write_render_png(link.to_str().unwrap(), b"x").is_err());
        assert_eq!(std::fs::read(&victim).unwrap(), b"keep");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod resume_main_tests {
    use super::*;

    fn parse(argv: &[&str]) -> Result<Args, String> {
        parse_args(argv.iter().map(|s| s.to_string()).collect())
    }

    #[test]
    fn post_subfields_require_explicit_post() {
        // Sub-fields alone must not become a store-writing post.
        for argv in [
            vec!["--app-id", "mail", "--title", "Hi"],
            vec!["--title", "Hi"],
            vec!["--urgency", "critical"],
            vec!["--summary", "--title", "Hi"],
        ] {
            let err = parse(&argv).err().expect("must refuse");
            assert!(err.contains("need --post"), "{argv:?} {err}");
        }
        // --post in any position satisfies the requirement.
        assert!(parse(&["--post", "--app-id", "mail", "--title", "Hi"]).is_ok());
        assert!(parse(&["--app-id", "mail", "--post", "--title", "Hi"]).is_ok());
        assert!(parse(&["--post", "--post"]).is_err());
    }

    #[test]
    fn env_render_exclusivity_and_invalid_env_values() {
        let render = || Some("out.png".to_string());
        // Env render conflicts with headless modes exactly
        // like --render; demo remains the sanctioned pair.
        for argv in [
            vec!["--post", "--app-id", "mail", "--title", "Hi"],
            vec!["--summary"],
            vec!["--serve-dbus"],
            vec!["--dump-a11y"],
            vec!["--digest", "status"],
            vec!["--digest-daemon"],
            vec!["--sound-test", "low"],
            vec!["--sound-volume", "50"],
        ] {
            let args = parse(&argv).unwrap();
            assert!(
                resolve_env(&args, None, render(), None).is_err(),
                "{argv:?}"
            );
        }
        let args = parse(&["--demo"]).unwrap();
        let resolved = resolve_env(&args, None, render(), Some("history".into())).unwrap();
        assert_eq!(resolved.render.as_deref(), Some("out.png"));
        assert_eq!(resolved.render_state.as_deref(), Some("history"));
        // CLI --render wins over the env path.
        let args = parse(&["--render", "cli.png"]).unwrap();
        let resolved = resolve_env(&args, None, render(), None).unwrap();
        assert_eq!(resolved.render.as_deref(), Some("cli.png"));
        // Invalid render-state / theme error instead of a
        // silent demo/Light fallback.
        let args = parse(&["--demo"]).unwrap();
        assert!(resolve_env(&args, None, render(), Some("bogus".into())).is_err());
        assert!(resolve_env(&args, Some("bogus".into()), None, None).is_err());
        assert!(resolve_env(&args, Some("dark".into()), None, None).is_ok());
        // CLI theme overrides an invalid env theme; headless
        // modes do not consult the theme at all.
        let args = parse(&["--theme", "dark"]).unwrap();
        assert!(resolve_env(&args, Some("bogus".into()), None, None).is_ok());
        let args = parse(&["--summary"]).unwrap();
        assert!(resolve_env(&args, Some("bogus".into()), None, None).is_ok());
        // Empty env values are unset.
        let args = parse(&[]).unwrap();
        let resolved =
            resolve_env(&args, Some("  ".into()), Some("  ".into()), Some("".into())).unwrap();
        assert!(resolved.render.is_none() && resolved.render_state.is_none());
        // Render state without a render cannot apply: error.
        assert!(resolve_env(&args, None, None, Some("history".into())).is_err());
    }

    #[test]
    fn dialog_pruned_when_item_expires_on_tick() {
        // Session-only (no store): expiry on tick must close a
        // details dialog pointing at the expired item.
        let mut app = App::new(
            ThemeKind::Light,
            false,
            None,
            None,
            LocalClock::FixedOffsetMin(-300),
            true,
        );
        let now = app.now();
        let mut expiring = NewNotification::new("mail", "Mail", "Old", "b");
        expiring.expires_in_secs = Some(60);
        let id = app.center.post(expiring, now - 3600).unwrap().id.unwrap();
        app.dialog = Dialog::Details(id);
        app.selected = Some(id);
        app.toast = Some(id);
        app.tick();
        assert!(app.dialog == Dialog::None);
        assert_ne!(app.selected, Some(id));
        assert_eq!(app.toast, None);
        assert!(app.center.get(id).is_none());
    }

    #[test]
    fn framebuffer_geometry_caps_dimensions_pixels_and_scale() {
        assert_eq!(framebuffer_geometry(1180, 780, 1.0), (1180, 780, 1.0));
        assert_eq!(framebuffer_geometry(1180, 780, 2.0), (2360, 1560, 2.0));
        for (w, h, scale) in [
            (u32::MAX, u32::MAX, 1.0),
            (100_000, 100_000, 4.0),
            (1180, 780, f32::INFINITY),
            (1180, 780, f32::NAN),
            (1180, 780, -2.0),
            (0, 0, 0.0),
        ] {
            let (pw, ph, scale) = framebuffer_geometry(w, h, scale);
            assert!((1..=16384).contains(&pw), "{w}x{h} -> {pw}x{ph}");
            assert!((1..=16384).contains(&ph), "{w}x{h} -> {pw}x{ph}");
            assert!(u64::from(pw) * u64::from(ph) <= 64 * 1024 * 1024);
            assert!(scale.is_finite() && scale > 0.0);
        }
    }
}

#[cfg(test)]
mod fifth_pass_tests {
    use super::*;

    #[test]
    fn gui_modifiers_refused_with_headless_modes() {
        for argv in [
            vec!["--digest", "flush", "--focus", "dnd"],
            vec!["--summary", "--tab", "history"],
            vec!["--sound-test", "critical", "--dialog", "clear"],
            vec!["--post", "--app-id", "x", "--title", "t", "--theme", "dark"],
        ] {
            let argv: Vec<String> = argv.into_iter().map(str::to_string).collect();
            assert!(parse_args(argv).is_err());
        }
    }

    #[test]
    fn confirm_clear_only_clears_snapshot_ids() {
        let mut app = App::new(
            ThemeKind::Light,
            true,
            None,
            None,
            LocalClock::FixedOffsetMin(-300),
            true,
        );
        let before = app.center.items().len();
        app.activate("clear-all");
        // A new arrival after the dialog opened is not cleared.
        app.center
            .post(
                NewNotification::new("late", "Late", "Unseen", ""),
                app.now(),
            )
            .unwrap();
        app.activate("confirm-clear-all");
        assert_eq!(app.center.items().len(), 1);
        assert_eq!(app.center.items()[0].app_id, "late");
        assert!(before > 1);
        // Confirm with no matching dialog does nothing.
        app.activate("confirm-clear-all");
        assert_eq!(app.center.items().len(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn render_refuses_symlinked_ancestor_of_missing_dir() {
        let base =
            std::env::temp_dir().join(format!("crabby-notify-render5-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("real")).unwrap();
        std::os::unix::fs::symlink(base.join("real"), base.join("link")).unwrap();
        let dest = base.join("link/new/out.png");
        assert!(write_render_png(dest.to_str().unwrap(), b"png").is_err());
        assert!(
            !base.join("real/new").exists(),
            "no dir created through link"
        );
        let _ = std::fs::remove_dir_all(&base);
    }
}

#[cfg(test)]
mod notifications_ui_tests {
    use super::*;

    #[test]
    fn accent_state_and_render_size_strict() {
        assert_eq!(AccentChoice::from_name("coral"), Some(AccentChoice::Coral));
        assert_eq!(AccentChoice::from_name("amber"), None);
        assert_eq!(
            AccentChoice::Coral.next().next().next(),
            AccentChoice::Coral
        );
        assert_eq!(parse_render_size("2560x1440"), Some((2560, 1440)));
        assert_eq!(parse_render_size("1366x768"), Some((1366, 768)));
        for bad in [
            "999x768", "1366x719", "3841x768", "1366", "x768", "1366x", "13a6x768", "",
        ] {
            assert_eq!(parse_render_size(bad), None, "{bad}");
        }
        assert!(env_accent(Some("".into())).is_err());
        assert!(env_ui_state(Some("bogus".into())).is_err());
        assert_eq!(
            env_ui_state(Some("dialog".into())).unwrap(),
            Some(UiState::Dialog)
        );
        assert!(env_render_size(Some("10x10".into())).is_err());
    }

    #[test]
    fn shared_palette_mapping_all_themes() {
        for kind in [ThemeKind::Light, ThemeKind::Dark, ThemeKind::Glass] {
            let app = app_palette(kind);
            let pal = notifications_pal(kind, AccentChoice::Coral);
            assert_eq!(pal.accent, app.accent);
            assert_eq!(pal.accent_ink, app.accent_ink);
            assert_eq!(pal.ink, app.ink);
            assert_eq!(pal.border, app.line);
            assert_eq!(pal.selected, app.teal_soft);
            // Navy accent ink is palette ink, never the sidebar.
            let navy = notifications_pal(kind, AccentChoice::Navy);
            assert_eq!(navy.accent, app.sidebar);
            assert_eq!(navy.accent_ink, app.ink);
            let teal = notifications_pal(kind, AccentChoice::Teal);
            assert_eq!(teal.accent, app.teal);
            // Rail stays deep navy in every theme.
            assert!(app.chrome.r < 80 && app.chrome.g < 110 && app.chrome.b < 140);
        }
    }

    #[test]
    fn layout_caps_content_rail_and_collapse() {
        let desktop = layout_content(2560.0, 1440.0);
        assert!(desktop.sidebar.is_some());
        assert!(desktop.content_w <= 1720.0);
        assert!(desktop.content_x >= 232.0);
        assert!(desktop.refresh_btn.right() <= desktop.content_x + desktop.content_w + 0.5);
        assert!(desktop.content_y + desktop.content_h <= desktop.status_bar.y());
        let laptop = layout_content(1366.0, 768.0);
        assert!(laptop.sidebar.is_some());
        assert!(laptop.content_w > 1000.0);
        assert!(laptop.status_bar.bottom() <= 768.0);
        assert!(laptop.content_y + laptop.content_h <= laptop.status_bar.y());
        for r in laptop.nav {
            assert!(r.right() <= 300.0);
        }
        let narrow = layout_content(900.0, 640.0);
        assert!(narrow.sidebar.is_none());
        assert!(narrow.content_w <= 900.0);
        assert!(narrow.content_y > desktop.content_y);
    }

    #[test]
    fn full_redraw_survives_coalesced_hover_damage() {
        let mut pending = PendingRedraw::default();
        pending.invalidate_region();
        assert!(pending.dirty && !pending.full);
        pending.request_full();
        pending.invalidate_region();
        assert!(pending.dirty && pending.full);
        pending.clear_after_present();
        assert!(!pending.dirty && !pending.full);
    }

    #[test]
    fn derived_cache_invalidation() {
        let mut app = App::new(
            ThemeKind::Light,
            true,
            None,
            None,
            LocalClock::FixedOffsetMin(-300),
            true,
        );
        let before = app.derived().counts;
        assert!(before.items > 0);
        assert_eq!(
            app.derived()
                .groups
                .iter()
                .map(|g| g.notification_ids.len())
                .sum::<usize>(),
            before.items
        );
        // Activation invalidates: a test post is visible in
        // the very next derived read, not after the TTL.
        app.activate("send-test");
        let after = app.derived().counts;
        assert_eq!(after.items, before.items + 1);
        // Accent cycling is a real activation too.
        app.activate("accent");
        assert_eq!(app.accent, AccentChoice::Teal);
    }
    #[test]
    fn hover_fade_fill_scales_alpha_and_map_ticks() {
        let color = Color::WHITE.with_alpha(200);
        assert_eq!(hover_fill(color, 0.0).a, 0);
        assert_eq!(hover_fill(color, 0.5).a, 100);
        assert_eq!(hover_fill(color, 1.0), color);
        let map = HoverFades::new(false);
        assert_eq!(map.fade((0, 0), true), 0.0);
        assert!(map.tick(0.05));
        let value = map.value((0, 0));
        assert!(value > 0.0 && value < 1.0, "mid-fade value {value}");
        let reduced = HoverFades::new(true);
        assert_eq!(reduced.fade((1, 16), true), 1.0);
        assert!(!reduced.animating());
    }
    #[test]
    fn shadow_alpha_levels_pinned() {
        assert_eq!(shadow_alpha::TOAST, 70);
        assert_eq!(shadow_alpha::CARD, 80);
    }

    #[test]
    fn scrim_wash_alpha_levels_pinned() {
        assert_eq!(wash_alpha::STATUS, 30);
        assert_eq!(wash_alpha::WARN_CHIP, 32);
        assert_eq!(scrim_alpha::LIGHT_STRONG, 96);
    }

    #[test]
    fn type_token_identity_and_token_equality() {
        use crabby_suite_ui::type_scale as ts;
        // Nominal sizes preserved exactly (token + offset).
        for nominal in [
            11.0, 12.0, 13.0, 13.5, 14.0, 15.0, 16.0, 17.0, 26.0, 32.0, 40.0,
        ] {
            assert_eq!(type_token(nominal), nominal);
        }
        // Exact token sizes name their token.
        assert_eq!(type_token(11.0), ts::MICRO);
        assert_eq!(type_token(12.0), ts::CAPTION);
        assert_eq!(type_token(13.5), ts::BODY_SM);
        assert_eq!(type_token(14.0), ts::BODY);
        assert_eq!(type_token(16.0), ts::TITLE);
        assert_eq!(type_token(32.0), ts::DISPLAY);
        // Invalid sizes fail closed.
        assert_eq!(type_token(f32::NAN), 0.0);
        assert_eq!(type_token(0.0), 0.0);
        assert_eq!(type_token(-12.0), 0.0);
    }

    #[test]
    fn space_token_offset_preserves_nominal_and_scales() {
        // Notifications call sites use the per-app copy of the
        // shared `space.*` token-plus-offset helper.
        assert_eq!(
            super::space_token(16.0),
            crabby_suite_ui::space_token_with(crabby_suite_ui::density_metrics(), 16.0)
        );
        // The padding slider clamps to 60..=160, so build
        // the 200%/50% equivalents by scaling the space
        // tokens of the default metrics directly.
        let at = |factor: f32| {
            let mut m = crabby_suite_ui::UiDensity::default().metrics();
            m.space_xs *= factor;
            m.space_sm *= factor;
            m.space_md *= factor;
            m.space_lg *= factor;
            m.space_xl *= factor;
            m
        };
        // Default density: pixel-identical to the literals.
        for nominal in [8.0, 12.0, 16.0, 18.0, 24.0, 28.0, 48.0] {
            assert_eq!(crabby_suite_ui::space_token_with(at(1.0), nominal), nominal);
        }
        // Padding scales token and offset together.
        assert_eq!(crabby_suite_ui::space_token_with(at(2.0), 16.0), 32.0);
        assert_eq!(crabby_suite_ui::space_token_with(at(2.0), 18.0), 36.0);
        assert_eq!(crabby_suite_ui::space_token_with(at(0.5), 16.0), 8.0);
        assert_eq!(crabby_suite_ui::space_token_with(at(1.0), f32::NAN), 0.0);
        assert_eq!(crabby_suite_ui::space_token_with(at(1.0), 0.0), 0.0);
        assert_eq!(crabby_suite_ui::space_token_with(at(1.0), -8.0), 0.0);
    }

    #[test]
    fn border_ink_alpha_levels_pinned() {
        assert_eq!(ink_alpha::STRONG, 200);
        assert_eq!(border_alpha::CHIP, 150);
        assert_eq!(ink_alpha::FAINT, 160);
        assert_eq!(ink_alpha::BODY, 205);
    }

    #[test]
    fn radius_token_offset_preserves_nominal_and_scales() {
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
        for (level, offset_y, blur) in [(elevation::TOAST, 5.0, 14.0), (elevation::CARD, 6.0, 18.0)]
        {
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
        for nominal in [9.0, 13.0, 14.0, 15.0, 16.0, 19.0] {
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
        assert_eq!(stroke::SOFT, 1.4);
        assert_eq!(stroke::RING, 1.5);
        assert_eq!(stroke::EMPHASIS, 1.8);
        assert_eq!(stroke::FOCUS, 2.0);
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
        assert_eq!(content::STANDARD, 1720.0);
    }
}

#[cfg(test)]
mod breakpoint_token_tests {
    use super::breakpoint;

    #[test]
    fn breakpoint_levels_pinned() {
        // Shared layout.breakpoint.* levels pin the exact
        // thresholds this app compared against before
        // adoption; nominal logical pixels.
        assert_eq!(breakpoint::SIDEBAR_W, 1100.0);
        assert_eq!(breakpoint::COMPACT_W, 720.0);
        assert_eq!(breakpoint::COMPACT_H, 520.0);
        assert_eq!(breakpoint::SIDE_PANEL_WIDE_W, 1400.0);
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
        assert_eq!(dialog::DETAILS.width, 580.0);
        assert_eq!(dialog::DETAILS.height, 416.0);
        assert_eq!(dialog::CONFIRM_SM.width, 520.0);
        assert_eq!(dialog::CONFIRM_SM.height, 212.0);
        assert_eq!(dialog::TOAST.width, 384.0);
        assert_eq!(dialog::TOAST.height, 114.0);
        assert_eq!(dialog::EDGE_MARGIN, 48.0);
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
        assert_eq!(panel_size::SIDE_W, 292.0);
        assert_eq!(panel_size::SIDE_W_WIDE, 340.0);
        assert_eq!(panel_size::FOCUS_CARD_H, 216.0);
        assert_eq!(panel_size::SUMMARY_H, 118.0);
        assert_eq!(panel_size::DND_CARD_H, 150.0);
        assert_eq!(panel_size::EMPTY_CARD_H, 180.0);
        assert_eq!(panel_size::INBOX_CARD_H, 108.0);
        assert_eq!(panel_size::STATE_W, 600.0);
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
        assert_eq!(row_pitch::NAV, 48.0);
        assert_eq!(row_pitch::HISTORY_ROW_H, 58.0);
        assert_eq!(row_pitch::PERMISSION_ROW_H, 62.0);
        assert_eq!(row_pitch::GAP, 8.0);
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
        for nominal in [232.0, 300.0] {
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
        for nominal in [
            20.0, 22.0, 24.0, 28.0, 30.0, 34.0, 36.0, 38.0, 40.0, 42.0, 44.0,
        ] {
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
mod chief1011_tests {
    use super::*;

    #[test]
    fn chief1011_indexed_notification_revalidates_stale_index() {
        // The draw-path index is revalidated against the live
        // items: a fresh index resolves, an index built before
        // a removal/reorder misses instead of returning the
        // wrong card, and an out-of-range slot misses.
        let app = App::new(
            ThemeKind::Light,
            true,
            None,
            None,
            LocalClock::FixedOffsetMin(-300),
            true,
        );
        let items: Vec<Notification> = app.center.items().to_vec();
        assert!(items.len() >= 2, "demo seed too small");
        let index: std::collections::HashMap<u64, usize> =
            items.iter().enumerate().map(|(i, n)| (n.id, i)).collect();
        for n in &items {
            assert_eq!(
                indexed_notification(&items, &index, n.id).map(|x| x.id),
                Some(n.id)
            );
        }
        assert!(indexed_notification(&items, &index, u64::MAX).is_none());
        // Mutated after indexing: first item removed, every
        // later slot now holds a different notification.
        let shifted = &items[1..];
        for n in shifted {
            // Every shifted slot holds the *next* notification
            // (or is out of range), so a revalidated lookup
            // misses outright -- never the wrong card.
            assert!(
                indexed_notification(shifted, &index, n.id).is_none(),
                "stale index returned the wrong card for {}",
                n.id
            );
        }
        assert!(indexed_notification(shifted, &index, items[0].id).is_none());
        // Forged out-of-range slot.
        let mut forged = index.clone();
        forged.insert(items[0].id, usize::MAX);
        assert!(indexed_notification(&items, &forged, items[0].id).is_none());
    }
}
