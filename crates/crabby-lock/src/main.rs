//! Crabby Lock — lock-screen preview on the Crabby UI engine
//! (own platform/render/text/theme crates, no frameworks, no new
//! dependencies, no emojis: icons are drawn vector shapes).
//!
//!   crabby-lock [--theme light|dark|glass] [--demo]
//!               [--auth=unix-chkpwd]
//!               [--state locked|pin|password|error|lockout|unlocked]
//!               [--offset-min N] [--now UNIX]
//!   crabby-lock --render out.png   (headless screenshot, demo)
//! Env equivalents: CRABBY_LOCK_THEME / CRABBY_LOCK_RENDER.
//! CRABBY_LOCK_RENDER_SIZE=2560x1440 sizes the render frame;
//! CRABBY_LOCK_STATE=empty|error|loading|dialog forces that
//! render-only UI state for screenshot QA (never live);
//! CRABBY_LOCK_ACCENT=coral|teal|navy picks the accent token.
//!
//! SECURITY: this window does not lock the session or grab
//! input. Live mode (the default) shows real feeds — `/etc/passwd`
//! users, sysfs battery, /proc network, Crabby Shell notification
//! history, MPRIS media — each labelled with its source; sample
//! data appears only in `--demo`/`--render`, labelled as sample.
//! Without `--auth`, the authenticator is the unavailable-backend
//! stub and unlock fails closed; typed characters are discarded
//! and only entry length is tracked. With the explicit
//! `--auth=unix-chkpwd` opt-in, typed characters enter a capped
//! secure buffer (wiped on clear/switch/submit) and are verified
//! for the current user only via `/usr/sbin/unix_chkpwd`. The
//! "Request system lock" action asks logind to lock; the system
//! owns the real lock surface. See docs/LOCK_SCREEN.md.

use crabby_suite_ui::chrome;
use crabby_suite_ui::{
    border_alpha, breakpoint, content, control_token, dialog, elevation, hover_fill, icon_token,
    ink_alpha, panel_size, radius_token, row_pitch, scrim_alpha, shadow_alpha, sidebar_token,
    space_token, stroke, type_token, wash_alpha, HoverFades,
};

use std::time::{Duration, Instant};

use chrome::{Btn, Hits, Pal, Text};
use crabby_lock::encode_png_argb;
use crabby_lock::live::{
    discover_users, mpris_control, mpris_refresh, mpris_set_volume, read_battery, read_network,
    read_notifications, request_system_lock, session_bus, Connection, MprisPlayer,
    UnixChkpwdAuthenticator,
};
use crabby_lock::model::{
    caps_lock_hint, format_media_time, load_family_gate, preview_notification, relative_age,
    shake_offset_ms, AccessibilitySettings, AutoLockPolicy, BatteryState, BatteryStatus,
    ConfiguredMethods, CredentialKind, DemoAuthenticator, EntryFeedback, FamilyGate,
    LockController, LockNotification, LockPhase, MediaSession, NetworkKind, NetworkStatus,
    NotificationPreview, NotificationPrivacy, PlaybackState, SubmitResult,
    UnavailableAuthenticator, UserAccount, SHAKE_DURATION_MS,
};
use crabby_lock::persist::{default_path, LockPrefs};
use crabby_lock::shell::sanitize_redacted;
use crabby_suite_ui::{app_palette, app_palette_with_accent, load_shared_accent, AccentChoice};

/// Enforced idle seconds -> policy minutes (lock7):
/// checked conversion, clamped to the 1..=480 policy
/// range; a forged huge/negative value can neither
/// overflow, wrap, nor truncate into a smaller timeout.
/// 0 stays the caller's "never" case (handled there);
/// here it maps to the 1-minute floor if reached.
/// Sanitised, capped label for hostile display strings
/// (lock8): user names/hints, media metadata, feed sources
/// and status text reach the physical lock screen, so they
/// get the same bidi/control/invisible stripping and char
/// cap the shell tree and notification previews already
/// apply — never a raw draw of an unbounded string.
/// `fallback` stands in when nothing printable remains.
fn display_text(raw: &str, max_chars: usize, fallback: &str) -> String {
    // Redact-before-cap (depth2): sanitise wide, redact
    // secret-shaped values, then cap — a secret straddling
    // the cap is never drawn in part.
    let clean = sanitize_redacted(raw, max_chars);
    if clean.is_empty() {
        fallback.to_string()
    } else {
        clean
    }
}

/// Media byline from sanitised parts (lock8): empty or
/// all-hostile artist/album values drop out instead of
/// leaving a dangling separator, and each part is capped
/// before joining so a hostile megabyte tag is never
/// cloned whole into a format string every frame.
fn media_byline(artist: &str, album: &str) -> String {
    let parts: Vec<String> = [display_text(artist, 48, ""), display_text(album, 48, "")]
        .into_iter()
        .filter(|p| !p.is_empty())
        .collect();
    if parts.is_empty() {
        "Unknown artist".to_string()
    } else {
        parts.join(" · ")
    }
}

/// Switch-user chips shown (lock8): at most four, always
/// including the selected account — the person unlocking
/// must see their own chip selected even when they sit
/// past the first four rows (chkpwd preselection included).
fn switch_user_indices(user_count: usize, selected: usize) -> Vec<usize> {
    if user_count <= 4 {
        return (0..user_count).collect();
    }
    if selected < 4 || selected >= user_count {
        return (0..4).collect();
    }
    vec![0, 1, 2, selected]
}

/// Sidebar battery label (lock8): a forged >100% reading
/// is unknown, not a fact, and a missing percent is only
/// "AC" when there is genuinely no battery.
fn sidebar_battery_label(battery: &BatteryStatus) -> String {
    match (battery.state, battery.percent) {
        (BatteryState::NoBattery, _) => "AC".to_string(),
        (_, Some(p)) if p <= 100 => format!("{p}%"),
        _ => "unknown".to_string(),
    }
}

fn enforced_idle_minutes(secs: i64) -> Option<u32> {
    let mins = secs.checked_add(59).map(|v| v / 60).unwrap_or(i64::MAX);
    Some(mins.clamp(1, 480) as u32)
}

/// Family-limits gate from `CRABBY_FAMILY_GATE_FILE`, when set:
/// `(gate, load_error)`. An explicitly configured file that
/// fails to load is a printed warning plus a recorded error
/// the controller fails closed on (corrupt-state block) —
/// never silently "no gate", and never a crash.
fn family_gate_from_env() -> (Option<FamilyGate>, Option<String>) {
    family_gate_from_path(std::env::var_os("CRABBY_FAMILY_GATE_FILE"))
}

/// Refresh-time reload without re-printing the warning
/// every feed cycle.
fn family_gate_from_env_quiet() -> (Option<FamilyGate>, Option<String>) {
    family_gate_from_path_quiet(std::env::var_os("CRABBY_FAMILY_GATE_FILE"), false)
}

/// Pure core: an explicitly configured gate path is honoured
/// even when it is not valid UTF-8 (`env::var` would error
/// and silently disable the gate -- fail-open). Only an unset
/// unset value means "no gate"; present-but-empty
/// fails closed (lock6).
fn family_gate_from_path(
    configured: Option<std::ffi::OsString>,
) -> (Option<FamilyGate>, Option<String>) {
    family_gate_from_path_quiet(configured, true)
}

fn family_gate_from_path_quiet(
    configured: Option<std::ffi::OsString>,
    warn: bool,
) -> (Option<FamilyGate>, Option<String>) {
    let Some(path) = configured else {
        return (None, None);
    };
    if path.is_empty() {
        // Present-but-empty explicit config (lock6) is
        // invalid, not "no gate": fail closed like a
        // corrupt file rather than silently disabling
        // family limits.
        if warn {
            eprintln!("crabby-lock: warning: CRABBY_FAMILY_GATE_FILE is empty; failing closed");
        }
        return (None, Some("family gate path is empty".into()));
    }
    let path = std::path::PathBuf::from(path);
    if !path.is_absolute() {
        // Relative env path resolves against cwd (lock4):
        // a planted gate in an attacker-influenced cwd must
        // not load; fail closed like a corrupt file.
        if warn {
            eprintln!(
                "crabby-lock: warning: family gate path {path:?} is not absolute; failing closed"
            );
        }
        return (None, Some("family gate path is not absolute".into()));
    }
    match load_family_gate(&path) {
        Ok(gate) => (Some(gate), None),
        Err(e) => {
            if warn {
                eprintln!(
                    "crabby-lock: warning: family gate file {path:?} failed to load: {e}; \
                     failing closed"
                );
            }
            (None, Some(e.to_string()))
        }
    }
}
use crabby_lock::time::{
    civil_from_unix, discover_offset_min, format_countdown, format_date_long, format_time,
    OffsetSource,
};
use foundation::{Color, Point, Rect};
use platform::{create_window, Event, Key as PKey, Modifiers, MouseButton, WindowConfig};
use render::framebuffer::{DamageRect, DamageSet};
use render::{Framebuffer, Painter};
use ui::ThemeKind;

const DEMO_NOW_UNIX: i64 = 1_797_372_330; // Tue 2026-12-15 17:05:30 at UTC-5

struct TimeSource {
    base_unix: i64,
    start: Instant,
    frozen: bool,
}

impl TimeSource {
    fn real() -> Self {
        Self {
            base_unix: crabby_lock::now_unix(),
            start: Instant::now(),
            frozen: false,
        }
    }
    fn frozen(unix_secs: i64) -> Self {
        Self {
            base_unix: unix_secs,
            start: Instant::now(),
            frozen: true,
        }
    }
    fn now_unix(&self) -> i64 {
        if self.frozen {
            self.base_unix
        } else {
            self.base_unix
                .saturating_add(self.start.elapsed().as_secs() as i64)
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
enum SeedState {
    Locked,
    Pin,
    Password,
    Lockout,
    Error,
    Unlocked,
}

// ---------- shared design tokens (no local palette fork) ----------
// Every surface/ink/accent resolves from the shared
// `AppPalette` (`color.*`, bridged into `Pal` for the chrome
// helpers) plus suite `Pal` semantic tokens;
// density/FramePacer/DamageSet are picked up, not forked.
// AccentChoice, load_shared_accent (shared
// `appearance.accent`) and app_palette_with_accent are
// shared crabby-suite-ui tokens, not a per-app copy;
// the per-app CRABBY_<APP>_ACCENT env still wins.

/// `motion.*` adoption: the only transition animation in
/// this app is the credential shake, whose duration is
/// the shared `motion.duration.slow` token plus a 40ms
/// offset (`SHAKE_DURATION_MS` in the model, exactly
/// the previous 360ms); sidebar/command hover fades
/// via the shared suite-ui `HoverFades` / `hover_fill`
/// helper (`motion.hover-in` 120ms / `motion.hover-out`
/// 180ms; reduced motion snaps; slot category 0 =
/// sidebar sections, 1 = command-bar elements — theme
/// buttons 0..2, refresh 16), chrome only, and the
/// event-loop wait is
/// capped at `motion.frame-interval` while a fade is
/// animating. The event-loop sleep cap below remains
/// a wakeup bound — how
/// long the loop may sleep before rechecking tick/
/// expiry state with no following event — not a
/// transition duration, so it stays a named local
/// constant rather than borrowing a motion token
/// with the wrong meaning.
const TICK_WAKEUP_CAP: Duration = Duration::from_millis(250);

/// Render-only forced UI state (feed refresh is synchronous,
/// so loading never claims async progress in the live app;
/// dialog arms the real unlocked card for visual QA and
/// never unlocks anything).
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
fn lock_pal(kind: ThemeKind, accent: AccentChoice) -> Pal {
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
/// its full frame (e.g. the unlocked dialog, a lockout
/// countdown, or an entry-idle wipe).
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
                .map_err(|_| "CRABBY_LOCK_ACCENT is not valid UTF-8".to_string())?;
            AccentChoice::from_name(&v)
                .map(Some)
                .ok_or_else(|| "unknown CRABBY_LOCK_ACCENT (coral|teal|navy)".to_string())
        }
    }
}

fn env_ui_state(raw: Option<std::ffi::OsString>) -> Result<Option<UiState>, String> {
    match raw {
        None => Ok(None),
        Some(v) => {
            let v = v
                .into_string()
                .map_err(|_| "CRABBY_LOCK_STATE is not valid UTF-8".to_string())?;
            match v.as_str() {
                "empty" => Ok(Some(UiState::Empty)),
                "error" => Ok(Some(UiState::Error)),
                "loading" => Ok(Some(UiState::Loading)),
                "dialog" => Ok(Some(UiState::Dialog)),
                _ => Err("unknown CRABBY_LOCK_STATE (empty|error|loading|dialog)".to_string()),
            }
        }
    }
}

fn parse_render_size(s: &str) -> Option<(u32, u32)> {
    let (w, h) = s.split_once('x')?;
    // Canonical decimal only (depth2, parity with argv
    // numbers): no leading zeros, no unbounded digit runs.
    let canonical = |v: &str| {
        !v.is_empty()
            && v.len() <= 4
            && v.bytes().all(|b| b.is_ascii_digit())
            && (v == "0" || !v.starts_with('0'))
    };
    if !canonical(w) || !canonical(h) {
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
                .map_err(|_| "CRABBY_LOCK_RENDER_SIZE is not valid UTF-8".to_string())?;
            parse_render_size(&v).map(Some).ok_or_else(|| {
                "invalid CRABBY_LOCK_RENDER_SIZE (WxH, 1000x720..3840x2160)".to_string()
            })
        }
    }
}

/// Frame geometry shared by draw and tests: deep navy sidebar
/// (density `sidebar_w`, 232 at 100%) on wide windows,
/// collapsing away below 1100px; content capped at 1720 and
/// centred on desktop widths, full-frame on laptop widths;
/// panel height capped so the PIN pad and unlock button do
/// not drift apart on tall displays.
struct Layout {
    sidebar: Option<Rect>,
    nav: [Rect; 4],
    content_x: f32,
    content_w: f32,
    accent_btn: Rect,
    theme_btns: [Rect; 3],
    refresh_btn: Rect,
    status_bar: Rect,
    panel_y: f32,
    panel_h: f32,
}

fn layout_content(w: f32, h: f32) -> Layout {
    // Forged/degenerate geometry (depth2): NaN/inf/negative
    // or absurd sizes clamp to a finite frame instead of
    // propagating inf into rects, hits and damage.
    let w = if w.is_finite() {
        w.clamp(0.0, 16384.0)
    } else {
        0.0
    };
    let h = if h.is_finite() {
        h.clamp(0.0, 16384.0)
    } else {
        0.0
    };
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
    let status_bar = Rect::new(
        content_x,
        (h - 36.0 - space_token(12.0)).max(0.0),
        content_w,
        36.0,
    );
    let avail_h = (h - 68.0 - space_token(12.0) - 36.0 - space_token(12.0)).max(420.0);
    let panel_h = avail_h.min(panel_size::PANEL_MAX_H);
    let panel_y = 68.0 + (avail_h - panel_h) / 2.0;
    Layout {
        sidebar,
        nav,
        content_x,
        content_w,
        accent_btn,
        theme_btns,
        refresh_btn,
        status_bar,
        panel_y,
        panel_h,
    }
}

struct App {
    kind: ThemeKind,
    accent: AccentChoice,
    ui_state: UiState,
    hover: Point,
    /// Per-element sidebar/command hover fades via
    /// the shared suite-ui `HoverFades` (`motion.hover-in`
    /// 120ms / `motion.hover-out` 180ms; reduced motion
    /// snaps). Chrome only, never content/credential
    /// surfaces.
    hover_fades: HoverFades,
    hits: Hits,
    status: String,
    demo: bool,
    /// Opt-in `--auth=unix-chkpwd` real verification (live only).
    auth_chkpwd: bool,
    current_user: Option<String>,
    users_source: String,
    notifications_source: String,
    media_source: String,
    battery_source: String,
    network_source: String,
    time: TimeSource,
    offset_min: i32,
    offset_source: OffsetSource,
    hour12: bool,
    controller: LockController,
    notifications: Vec<LockNotification>,
    media: Option<MediaSession>,
    mpris_bus: Option<String>,
    dbus: Option<Connection>,
    last_feed_refresh: Instant,
    last_media_refresh: Instant,
    battery: BatteryStatus,
    network: NetworkStatus,
    policy: AutoLockPolicy,
    a11y: AccessibilitySettings,
    reject_demo: bool,
    last_media_tick: i64,
    caps_lock: bool,
    shake_started: Option<Instant>,
    /// Auto-lock policy/accessibility prefs file (live mode
    /// only; demo/render never load or save it).
    prefs_path: Option<std::path::PathBuf>,
    /// Last loaded/persisted prefs, updated only by a change
    /// made while unlocked (or in demo, which never saves).
    /// Accessibility changes at a live locked screen diverge
    /// from this snapshot for the session only: they are
    /// never merged into it, so neither Close nor a later
    /// authorized change to a different field can persist
    /// an unauthenticated person's toggles.
    prefs_authorized: LockPrefs,
    /// Authorized snapshot awaiting a successful save
    /// (set on an authorized change, cleared on save).
    /// `persist_prefs` writes only this, never live state.
    prefs_pending: Option<LockPrefs>,
    /// Entry idle wipe (lock6): (entry len, since) — a
    /// typed credential left unattended is wiped after
    /// 60 s unchanged instead of parking for a passerby.
    entry_idle: Option<(usize, Instant)>,
    /// Enforced Settings policy currently in force: its
    /// fields (idle/suspend/privacy/media) refuse toggles
    /// and never ratify into prefs (lock6).
    enforced_policy: bool,
    /// Bumped whenever the notification feed is replaced, so
    /// the preview cache below can never serve stale rows.
    feed_generation: u64,
    /// Sanitised notification previews cached per
    /// (feed generation, privacy): previewing re-runs the
    /// sensitivity classifier + display sanitiser, which a
    /// hover-damage repaint must not redo every frame.
    preview_cache: Option<(u64, NotificationPrivacy, Vec<NotificationPreview>)>,
    /// Geometry of the unlocked dialog as last drawn
    /// (lock8): settings hits are reachable post-unlock
    /// only where they are actually visible, never through
    /// the modal dialog covering them.
    dialog_rect: Option<Rect>,
    /// Press-release activation (depth2): the hit id armed
    /// on MouseDown and when. Activation happens only on a
    /// MouseUp over the same target; drag-off, chord,
    /// focus/resize and stale presses cancel.
    pressed: Option<(String, Instant)>,
    /// Two-step confirm for the system-lock (power) action
    /// (depth2): (armed at, generation). A second activation
    /// executes only after a dwell, before expiry, and only
    /// if no transition bumped the generation meanwhile.
    power_confirm: Option<(Instant, u64)>,
    /// Bumped on every hit-invalidating transition; binds
    /// press/power-confirm state to the frame that armed it.
    generation: u64,
}

impl App {
    fn new(
        kind: ThemeKind,
        demo: bool,
        auth_chkpwd: bool,
        offset_min: i32,
        offset_source: OffsetSource,
        frozen_now: Option<i64>,
        seed: SeedState,
        prefs_path: Option<std::path::PathBuf>,
    ) -> Self {
        let time = match frozen_now {
            Some(t) => TimeSource::frozen(t),
            None if demo => TimeSource::frozen(DEMO_NOW_UNIX),
            None => TimeSource::real(),
        };
        let now = time.now_unix();
        // Demo/render: labelled sample data. Live: real feeds,
        // honest empty states when a source is absent.
        let sample_user = |id: &str, name: &str, hint: &str, signed: bool| {
            let mut u = UserAccount::new(id, name, hint, signed);
            u.sample = true;
            u
        };
        let (
            users,
            users_source,
            current_user,
            notifications,
            notifications_source,
            media,
            media_source,
            battery,
            battery_source,
            network,
            network_source,
        ) = if demo {
            (
                vec![
                    sample_user(
                        "roshan",
                        "Roshan Kumar Singh",
                        "Signed in · 3 apps running",
                        true,
                    ),
                    sample_user("guest", "Guest", "Not signed in", false),
                    sample_user("family", "Family", "Signed in · paused", true),
                ],
                "Sample users (demo)".to_string(),
                None,
                vec![
                    LockNotification {
                        id: 1,
                        app: "Mail".into(),
                        title: "Design review moved to Thursday".into(),
                        body: "The review now starts at 10:30 in room 4.".into(),
                        at_unix: now - 12 * 60,
                        sensitive: false,
                    },
                    LockNotification {
                        id: 2,
                        app: "Messages".into(),
                        title: "Alex".into(),
                        body: "Running 10 minutes late, start without me.".into(),
                        at_unix: now - 47 * 60,
                        sensitive: false,
                    },
                    LockNotification {
                        id: 3,
                        app: "Calendar".into(),
                        title: "Dentist appointment tomorrow".into(),
                        body: "9:00 AM, bring your insurance card.".into(),
                        at_unix: now - 3 * 3600,
                        sensitive: false,
                    },
                ],
                "Sample notifications (demo)".to_string(),
                Some(MediaSession {
                    title: "Midnight City Lights".into(),
                    artist: "The Paper Cranes".into(),
                    album: "Northbound".into(),
                    state: PlaybackState::Playing,
                    position_secs: 84,
                    duration_secs: 214,
                    volume: Some(60),
                    can_next: true,
                    can_previous: true,
                    can_play_pause: true,
                    can_control: true,
                }),
                "Sample media (demo)".to_string(),
                BatteryStatus::new(82, BatteryState::Discharging, Some(215)),
                "Sample battery (demo)".to_string(),
                NetworkStatus {
                    kind: NetworkKind::Wifi,
                    ssid: Some("HomeNet".into()),
                    signal_bars: 3,
                    vpn_active: true,
                },
                "Sample network (demo)".to_string(),
            )
        } else {
            let (users, users_source, current_user) = discover_users();
            let (notifications, notifications_source) = read_notifications();
            let (battery, battery_source) = read_battery();
            let (network, network_source) = read_network();
            (
                users,
                users_source,
                current_user,
                notifications,
                notifications_source,
                None,
                "MPRIS: checking session bus".to_string(),
                battery,
                battery_source,
                network,
                network_source,
            )
        };
        // One enforced-policy snapshot for the whole surface:
        // loading it twice (policy fields, then lockout) let
        // a file swapped between loads pair fields from two
        // different policies, and configured_methods was
        // never applied at all — the PIN pad/password toggle
        // was offered whatever Settings had configured.
        // Demo/render is labelled sample data only (lock4):
        // real enforced policy must not leak into (or be
        // disclosed by) a shared render.
        let enforced = if demo {
            crabby_auth::lock_policy::EnforcedLockPolicy::default()
        } else {
            crabby_auth::lock_policy::load_enforced()
        };
        let methods =
            ConfiguredMethods::from_tokens(enforced.configured_methods.iter().map(String::as_str));
        let mut controller = LockController::new(
            users,
            if demo {
                CredentialKind::Pin
            } else if auth_chkpwd {
                CredentialKind::Password
            } else {
                methods.preferred_kind().unwrap_or(CredentialKind::Password)
            },
        );
        if !demo {
            // Live surface enforces configured methods on
            // entry, kind switching and submit. Demo stays
            // unrestricted: it is a labelled simulation that
            // verifies nothing.
            controller.set_configured_methods(methods);
        }
        if auth_chkpwd && !demo {
            controller.enable_secure_entry();
            // Preselect the only verifiable user (lock4):
            // typing for someone else only to be refused at
            // submit wastes the secret and misleads status.
            if let Some(current) = &current_user {
                if let Some(i) = controller.users.iter().position(|u| &u.id == current) {
                    controller.select_user(i);
                }
            }
        }
        let status = if demo {
            "Demo auth stub: any entry is accepted. This does not lock your session.".into()
        } else if let Some(reason) = controller.method_refusal() {
            // No collectable method (or chkpwd's password is
            // not configured): say so instead of presenting
            // a field no backend may check.
            format!("{reason} This window did not lock your session.")
        } else if auth_chkpwd {
            match &current_user {
                Some(user)
                    if controller
                        .current_user()
                        .is_some_and(|u| &u.id == user) =>
                {
                    format!(
                        "unix_chkpwd auth for current user {user} only. This window did not lock your session."
                    )
                }
                Some(user) => format!(
                    "unix_chkpwd auth requested but current user {user} is not selectable; entry is refused and unlock fails closed."
                ),
                None => "unix_chkpwd auth requested but the current user is unknown; unlock fails closed.".into(),
            }
        } else if controller.users.is_empty() {
            "Live feeds: no login users found in /etc/passwd. No auth backend; unlock fails closed."
                .into()
        } else {
            "Live feeds. No auth backend wired; unlock fails closed (see the auth option).".into()
        };
        let mut app = Self {
            kind,
            accent: AccentChoice::Coral,
            ui_state: UiState::Normal,
            hover: Point::new(-10.0, -10.0),
            hover_fades: HoverFades::new(crabby_suite_ui::SuiteA11y::load().reduced_motion()),
            hits: Hits::default(),
            status,
            demo,
            auth_chkpwd: auth_chkpwd && !demo,
            current_user,
            users_source,
            notifications_source,
            media_source,
            battery_source,
            network_source,
            time,
            offset_min,
            offset_source,
            hour12: true,
            controller,
            notifications,
            media,
            mpris_bus: None,
            dbus: None,
            last_feed_refresh: Instant::now(),
            last_media_refresh: Instant::now(),
            battery,
            network,
            policy: if demo {
                AutoLockPolicy::default()
            } else {
                // Enforce the shell lock policy file (Settings):
                // idle/lock-on-sleep/preview/media come from the
                // same file shell.lock_policy_* writes; missing
                // or forged file = restrictive defaults. A
                // present policy file is re-applied after
                // apply_prefs() below so local prefs cannot
                // weaken it.
                AutoLockPolicy {
                    idle_minutes: if enforced.idle_timeout_secs == 0 {
                        None
                    } else {
                        enforced_idle_minutes(enforced.idle_timeout_secs)
                    },
                    lock_on_suspend: enforced.lock_on_sleep,
                    privacy: enforced.preview_mode.notification_privacy(),
                    show_media_controls: enforced.media_controls_on_lock,
                    ..AutoLockPolicy::default()
                }
            },
            a11y: AccessibilitySettings::default(),
            reject_demo: false,
            last_media_tick: now,
            caps_lock: false,
            shake_started: None,
            prefs_path: if demo { None } else { prefs_path },
            prefs_authorized: LockPrefs::default(),
            prefs_pending: None,
            entry_idle: None,
            enforced_policy: enforced.from_file,
            feed_generation: 0,
            preview_cache: None,
            dialog_rect: None,
            pressed: None,
            power_confirm: None,
            generation: 0,
        };
        if !app.demo {
            app.refresh_media();
        }
        app.apply_prefs();
        if !app.demo {
            // Demo/render never loads the real family gate
            // (lock4): its reason must not leak into sample
            // surfaces or block a demo unlock.
            let (family_gate, family_gate_error) = family_gate_from_env();
            match family_gate_error {
                Some(error) => app
                    .controller
                    .set_family_gate_load_error(Some(error), offset_min),
                None => app.controller.set_family_gate(family_gate, offset_min),
            }
        }
        // Lockout backoff from the enforced policy file. When a
        // Settings policy file is actually present it also wins
        // over the local prefs apply_prefs() just loaded for the
        // enforced fields (idle/lock-on-sleep/preview/media);
        // prefs still supply accessibility and the remaining
        // policy fields. No policy file = prefs/defaults stand.
        // Same snapshot as above, never a second load.
        if enforced.from_file {
            app.policy.idle_minutes = if enforced.idle_timeout_secs == 0 {
                None
            } else {
                enforced_idle_minutes(enforced.idle_timeout_secs)
            };
            app.policy.lock_on_suspend = enforced.lock_on_sleep;
            app.policy.privacy = enforced.preview_mode.notification_privacy();
            app.policy.show_media_controls = enforced.media_controls_on_lock;
        }
        app.controller.set_lockout_policy(enforced.lockout_policy());
        // Media collected before prefs/enforced policy were
        // applied must not linger under a hide-media policy
        // (lock8): player identity/metadata is media data.
        app.purge_hidden_media();
        if let Some(reason) = app.controller.family_blocked_reason(now) {
            // Gate reason is file-derived text (depth2):
            // sanitise/redact/cap before retaining it in
            // status/announcement state.
            let reason = sanitize_redacted(&reason, 160);
            app.status = format!("Family limits: {reason}");
            app.controller.announcement =
                format!("{reason} This window does not lock your session.");
        }
        app.seed(seed, now);
        app
    }

    /// Load persisted auto-lock policy + accessibility.
    /// Deserialize is fail-safe (corrupt values keep safe
    /// defaults, never weaken locking); auth behaviour is
    /// unchanged.
    fn apply_prefs(&mut self) {
        let Some(path) = &self.prefs_path else {
            return;
        };
        let prefs = LockPrefs::load_from(path);
        self.policy = prefs.policy;
        self.a11y = prefs.accessibility;
        self.prefs_authorized = prefs;
    }

    fn persist_prefs(&mut self) {
        // Defense in depth: demo never loads/saves prefs,
        // and a live locked screen never writes them -- not
        // even on Close. Only a snapshot captured from a
        // change made while unlocked is ever written, and
        // that write happens at change time while still
        // unlocked; a pending snapshot left by a failed
        // save is retried only while unlocked, never
        // flushed by an unauthenticated Close.
        if self.demo || self.controller.phase == LockPhase::Locked {
            return;
        }
        let Some(prefs) = self.prefs_pending.clone() else {
            return;
        };
        let Some(path) = self.prefs_path.clone() else {
            return;
        };
        match prefs.save_to(&path) {
            Ok(()) => self.prefs_pending = None,
            Err(e) => {
                self.status = format!("Could not save lock preferences: {e}");
            }
        }
    }

    /// Drop live media state while policy hides it (lock8):
    /// retaining title/artist/bus under a hide-media policy
    /// leaves metadata in UI state and lets a later
    /// re-enable act on a stale player. Demo sample media
    /// is labelled simulation and survives its toggle.
    fn purge_hidden_media(&mut self) {
        if !self.demo && !self.policy.show_media_controls {
            self.media = None;
            self.mpris_bus = None;
            self.media_source = "MPRIS: hidden by policy".into();
        }
    }

    /// Hits describe the last drawn frame only (lock8):
    /// after a transition that moves/removes controls
    /// (phase, user, kind, feed identity, resize) the stale
    /// registry must not stay clickable until the next
    /// pacer frame rebuilds it.
    fn invalidate_hits(&mut self) {
        self.hits.clear();
        self.dialog_rect = None;
        // Transition (depth2): armed press/power-confirm
        // state belongs to the old frame/identity and must
        // not execute against the new one.
        self.pressed = None;
        self.power_confirm = None;
        self.generation = self.generation.wrapping_add(1);
    }

    /// Focus loss / resize (depth2): a typed credential and
    /// any armed press/confirm do not survive the surface
    /// losing focus or changing geometry under the typist.
    fn surface_transition_wipe(&mut self) {
        self.controller.entry_clear();
        self.entry_idle = None;
        self.shake_started = None;
        self.caps_lock = false;
        self.invalidate_hits();
    }

    fn seed(&mut self, seed: SeedState, now: i64) {
        match seed {
            SeedState::Locked => {}
            SeedState::Pin => {
                for c in "1234".chars() {
                    self.controller.entry_push(c);
                }
                // Entry goes through the controller gates: a
                // live password-only policy refuses the seed
                // PIN, and the announcement must not claim an
                // entry that was never collected.
                if !self.controller.entry.is_empty() {
                    self.controller.announcement =
                        "PIN entered. Press Unlock, or Backspace to correct.".into();
                }
            }
            SeedState::Password => {
                self.controller.entry_set_kind(CredentialKind::Password);
                for c in "password".chars() {
                    self.controller.entry_push(c);
                }
                if !self.controller.entry.is_empty() {
                    self.controller.announcement =
                        "Password entered. Press Unlock, or Backspace to correct.".into();
                }
            }
            SeedState::Lockout => {
                self.reject_demo = true;
                let mut auth =
                    DemoAuthenticator::new(true, "Demo stub: accepts any entry, verifies nothing");
                for i in 0..4 {
                    for c in "1234".chars() {
                        self.controller.entry_push(c);
                    }
                    self.controller.submit(&mut auth, now - 4 + i);
                }
                // 4th failure at now-1: 5 s lockout, 4 s remaining.
                self.status =
                    "Demo lockout preview: entry is throttled after repeated failures.".into();
            }
            SeedState::Error => {
                self.reject_demo = true;
                let mut auth =
                    DemoAuthenticator::new(true, "Demo stub: accepts any entry, verifies nothing");
                for c in "1234".chars() {
                    self.controller.entry_push(c);
                }
                self.controller.submit(&mut auth, now);
                self.caps_lock = true;
                self.shake_started = Instant::now().checked_sub(Duration::from_millis(30));
                self.status = "Incorrect PIN (demo). Nothing was verified; try again.".into();
            }
            SeedState::Unlocked => {
                for c in "1234".chars() {
                    self.controller.entry_push(c);
                }
                let mut auth =
                    DemoAuthenticator::new(false, "Demo stub: accepts any entry, verifies nothing");
                self.controller.submit(&mut auth, now);
            }
        }
    }

    /// Advance time-based state; returns true when anything
    /// visible changed and a full redraw is due (entry wipe,
    /// media progress, feed refresh). The clock/lockout
    /// second roll is tracked by the caller.
    fn tick(&mut self) -> bool {
        let mut changed = false;
        if self
            .power_confirm
            .is_some_and(|(armed, _)| armed.elapsed() > Duration::from_secs(6))
        {
            self.power_confirm = None;
            self.status = "System lock confirmation expired; nothing was sent.".into();
            changed = true;
        }
        // Entry idle wipe (lock6).
        let entry_len = self.controller.entry.len();
        if entry_len == 0 {
            self.entry_idle = None;
        } else {
            match self.entry_idle {
                Some((len, since)) if len == entry_len => {
                    if since.elapsed() >= Duration::from_secs(60) {
                        self.controller.entry_clear();
                        self.entry_idle = None;
                        self.shake_started = None;
                        self.status =
                            "Entry cleared after 60 seconds idle; nothing was submitted.".into();
                        // The announcement must not keep
                        // claiming an entry that was wiped.
                        self.controller.announcement =
                            "Entry cleared after idle. Type to enter again.".into();
                        changed = true;
                    }
                }
                _ => self.entry_idle = Some((entry_len, Instant::now())),
            }
        }
        let now = self.time.now_unix();
        if now > self.last_media_tick {
            if let Some(media) = &mut self.media {
                media.tick(now - self.last_media_tick);
                changed = true;
            }
            self.last_media_tick = now;
        }
        if !self.demo {
            if self.last_media_refresh.elapsed() >= Duration::from_secs(2) {
                self.refresh_media();
                changed = true;
            }
            if self.last_feed_refresh.elapsed() >= Duration::from_secs(5) {
                self.refresh_feeds();
                changed = true;
            }
        }
        changed
    }

    /// Sanitised previews for the first three notifications,
    /// cached per (feed generation, privacy). Privacy is in
    /// the key so tightening it can never serve a preview
    /// computed under a looser setting.
    fn cached_previews(&mut self) -> Vec<NotificationPreview> {
        let key = (self.feed_generation, self.policy.privacy);
        if let Some((gen, privacy, previews)) = &self.preview_cache {
            if (*gen, *privacy) == key {
                return previews.clone();
            }
        }
        let previews: Vec<NotificationPreview> = self
            .notifications
            .iter()
            .take(3)
            .map(|n| preview_notification(n, self.policy.privacy))
            .collect();
        self.preview_cache = Some((key.0, key.1, previews.clone()));
        previews
    }

    /// Re-read the file-based live feeds, preserving the selected
    /// user by id. Demo data is never refreshed from the OS.
    fn refresh_feeds(&mut self) {
        self.last_feed_refresh = Instant::now();
        // Transition snapshot (lock8): identity/phase/kind/
        // privacy changes below must clear UI residue
        // (idle timer, shake, caps simulation, stale hits,
        // looser-privacy previews), not just the entry.
        let before = (
            self.controller.phase,
            self.controller.selected,
            self.controller.entry.kind(),
            self.controller.entry.len(),
            self.policy.privacy,
            self.policy.show_media_controls,
        );
        let (users, users_source, current_user) = discover_users();
        self.users_source = users_source;
        if self.current_user != current_user {
            // Auth identity changed under a typed secret
            // (lock4): wipe it; submit would refuse anyway.
            self.controller.entry_clear();
        }
        self.current_user = current_user;
        // Enforced policy / family gate / methods are not
        // startup snapshots (lock4): a Settings change
        // while the window is open must take effect.
        // Unchanged values are no-ops (no entry wipe).
        let enforced = crabby_auth::lock_policy::load_enforced();
        self.enforced_policy = enforced.from_file;
        let methods =
            ConfiguredMethods::from_tokens(enforced.configured_methods.iter().map(String::as_str));
        if self.controller.configured_methods() != Some(methods) {
            self.controller.set_configured_methods(methods);
        }
        // Install through the sanitising setter (depth-2)
        // only on an actual change: it wipes the entry and
        // relocks, so an unchanged enforced policy must be
        // a no-op, and the comparison is against the
        // sanitised form the setter stores.
        let want = enforced.lockout_policy();
        let cap = want.max_secs.clamp(5, 86_400);
        let cur = self.controller.policy;
        if cur.free_attempts != want.free_attempts.min(20)
            || cur.base_secs != want.base_secs.clamp(5, cap)
            || cur.max_secs != cap
        {
            self.controller.set_lockout_policy(want);
        }
        if enforced.from_file {
            self.policy.idle_minutes = if enforced.idle_timeout_secs == 0 {
                None
            } else {
                enforced_idle_minutes(enforced.idle_timeout_secs)
            };
            self.policy.lock_on_suspend = enforced.lock_on_sleep;
            self.policy.privacy = enforced.preview_mode.notification_privacy();
            self.policy.show_media_controls = enforced.media_controls_on_lock;
        } else {
            // Enforced file gone/corrupt (lock5): its fields
            // must not stay in force indefinitely — revert
            // them to the authorized prefs values.
            let auth = self.prefs_authorized.policy;
            self.policy.idle_minutes = auth.idle_minutes;
            self.policy.lock_on_suspend = auth.lock_on_suspend;
            self.policy.privacy = auth.privacy;
            self.policy.show_media_controls = auth.show_media_controls;
        }
        let (family_gate, family_gate_error) = family_gate_from_env_quiet();
        let gate_changed = match &family_gate_error {
            Some(error) => self.controller.family_gate_error() != Some(error.as_str()),
            None => {
                self.controller.family_gate_error().is_some()
                    || self.controller.family_gate() != family_gate.as_ref()
            }
        };
        if gate_changed {
            match family_gate_error {
                Some(error) => self
                    .controller
                    .set_family_gate_load_error(Some(error), self.offset_min),
                None => self
                    .controller
                    .set_family_gate(family_gate, self.offset_min),
            }
        }
        // Always reconcile full rows; if the selected
        // identity vanished, the controller clears the
        // typed secret and relocks instead of transferring
        // them to whoever is now first.
        self.controller.reconcile_users(users);
        let (notifications, source) = read_notifications();
        self.notifications = notifications;
        self.feed_generation = self.feed_generation.wrapping_add(1);
        // The feed was replaced (lock8): previews of the
        // old rows are secret residue, especially when the
        // new feed is empty or privacy now hides content
        // and cached_previews would never run to replace
        // them. Drop them; the next draw recomputes.
        self.preview_cache = None;
        self.notifications_source = source;
        let (battery, source) = read_battery();
        self.battery = battery;
        self.battery_source = source;
        let (network, source) = read_network();
        self.network = network;
        self.network_source = source;
        self.purge_hidden_media();
        if !before.5 && self.policy.show_media_controls && self.media.is_none() {
            self.media_source = "MPRIS: checking session bus".into();
            if let Some(t) = Instant::now().checked_sub(Duration::from_secs(2)) {
                self.last_media_refresh = t;
            }
        }
        let after = (
            self.controller.phase,
            self.controller.selected,
            self.controller.entry.kind(),
            self.controller.entry.len(),
            self.policy.privacy,
            self.policy.show_media_controls,
        );
        if after != before {
            self.entry_idle = None;
            if after.0 != before.0 || after.1 != before.1 || after.2 != before.2 {
                self.shake_started = None;
                self.caps_lock = false;
                self.invalidate_hits();
            }
        }
    }

    /// Re-read the MPRIS player on the session bus. Absence is an
    /// honest empty state, not sample media.
    fn refresh_media(&mut self) {
        self.last_media_refresh = Instant::now();
        // Hidden by policy (lock8): do not collect or retain
        // player metadata at all in live mode.
        if !self.demo && !self.policy.show_media_controls {
            self.purge_hidden_media();
            return;
        }
        let bus_before = self.mpris_bus.clone();
        if self.dbus.is_none() {
            match session_bus() {
                Ok(conn) => self.dbus = Some(conn),
                Err(e) => {
                    self.media = None;
                    self.mpris_bus = None;
                    self.media_source = sanitize_redacted(&format!("MPRIS unavailable: {e}"), 160);
                    if bus_before.is_some() {
                        self.invalidate_hits();
                    }
                    return;
                }
            }
        }
        let conn = self.dbus.as_mut().expect("just connected");
        match mpris_refresh(conn) {
            Ok(Some(player)) => {
                // Bus names are player-chosen strings: cap
                // and sanitise before they become a label.
                self.media_source = format!(
                    "MPRIS: {}",
                    display_text(
                        player
                            .bus_name
                            .strip_prefix("org.mpris.MediaPlayer2.")
                            .unwrap_or(&player.bus_name),
                        64,
                        "player"
                    )
                );
                self.mpris_bus = Some(player.bus_name);
                self.media = Some(player.session);
            }
            Ok(None) => {
                self.media = None;
                self.mpris_bus = None;
                self.media_source = "MPRIS: no media player on the session bus".into();
            }
            Err(e) => {
                self.dbus = None;
                self.media = None;
                self.mpris_bus = None;
                self.media_source = sanitize_redacted(&format!("MPRIS unavailable: {e}"), 160);
            }
        }
        // Player identity changed (lock8): transport hits
        // from the last frame must not act on the new (or
        // vanished) player before a redraw.
        if self.mpris_bus != bus_before {
            self.invalidate_hits();
        }
    }

    fn media_control(&mut self, method: &str) {
        // Policy + capability gates (lock6): a stale hit
        // from before an enforced-policy refresh, or a
        // demo player that cannot skip, must not act.
        if !self.policy.show_media_controls {
            self.status = "Media controls are turned off by policy.".into();
            return;
        }
        if let Some(media) = &self.media {
            let capable = media.can_control
                && match method {
                    "PlayPause" => media.can_play_pause,
                    "Next" => media.can_next,
                    "Previous" => media.can_previous,
                    _ => false,
                };
            if !capable {
                self.status = "This player does not offer that control.".into();
                return;
            }
        }
        if self.demo {
            if let Some(media) = &mut self.media {
                match method {
                    "PlayPause" => media.toggle(),
                    "Next" => {
                        media.next();
                    }
                    "Previous" => {
                        media.previous();
                    }
                    _ => {}
                }
            }
            return;
        }
        let Some(session) = self.media.clone() else {
            self.status = "No MPRIS player to control.".into();
            return;
        };
        let (Some(conn), Some(bus)) = (&mut self.dbus, self.mpris_bus.clone()) else {
            self.status = "No MPRIS player to control.".into();
            return;
        };
        match mpris_control(
            conn,
            &MprisPlayer {
                bus_name: bus,
                session,
            },
            method,
        ) {
            Ok(()) => {
                self.status = format!("Sent {method} to the MPRIS player.");
                self.refresh_media();
            }
            Err(e) => self.status = sanitize_redacted(&format!("MPRIS {method} failed: {e}"), 160),
        }
    }

    fn media_volume(&mut self, delta: i32) {
        if !self.policy.show_media_controls {
            self.status = "Media controls are turned off by policy.".into();
            return;
        }
        if self.media.as_ref().is_some_and(|m| !m.can_control) {
            self.status = "This player does not offer volume control.".into();
            return;
        }
        // A forged >100% volume is unknown (lock8), not a
        // base to step from: stepping would jump to 100%.
        let Some(current) = self
            .media
            .as_ref()
            .and_then(|m| m.volume)
            .filter(|v| *v <= 100)
        else {
            self.status = "This player does not report a volume.".into();
            return;
        };
        let next = (current as i32 + delta).clamp(0, 100) as u8;
        if self.demo {
            if let Some(media) = &mut self.media {
                media.set_volume(next as i32);
            }
            return;
        }
        let Some(session) = self.media.clone() else {
            self.status = "No MPRIS player to control.".into();
            return;
        };
        let (Some(conn), Some(bus)) = (&mut self.dbus, self.mpris_bus.clone()) else {
            self.status = "No MPRIS player to control.".into();
            return;
        };
        match mpris_set_volume(
            conn,
            &MprisPlayer {
                bus_name: bus,
                session,
            },
            next,
        ) {
            Ok(()) => {
                self.status = format!("MPRIS volume request sent ({next}%).");
                self.refresh_media();
            }
            Err(e) => self.status = sanitize_redacted(&format!("MPRIS volume failed: {e}"), 160),
        }
    }

    /// Hit id activatable at `pt` under the modal gates, or
    /// None. Shared by press and release so both ends of a
    /// click are judged against the same rules.
    fn clickable_id(&self, pt: Point) -> Option<String> {
        let id = self.hits.hit(pt)?.to_string();
        // The unlocked dialog is modal: hits registered
        // for the panels beneath it must not activate
        // (policy toggles behind it would persist).
        // Post-unlock settings must be reachable (lock4):
        // policy/a11y/theme/lock-request hits are the
        // settings surface the unlocked state exists for;
        // entry/user/unlock hits stay modal-blocked.
        let settings_id = matches!(
            id.as_str(),
            "relock"
                | "lock-request"
                | "privacy-cycle"
                | "idle-prev"
                | "idle-next"
                | "toggle-suspend"
                | "toggle-lid"
                | "grace-cycle"
                | "toggle-media"
                | "toggle-switching"
                | "a11y-large"
                | "a11y-contrast"
                | "a11y-motion"
                | "a11y-announce"
                | "accent"
                | "refresh"
        ) || id.starts_with("theme:");
        if self.controller.phase != LockPhase::Locked && !settings_id {
            return None;
        }
        // Modal geometry (lock8): a settings control
        // covered by the unlocked dialog is not visible,
        // so a click through the dialog must not toggle
        // it; settings outside the dialog stay reachable.
        // `relock` is the dialog's own button, exempt only
        // inside the dialog rect that contains it.
        if self.controller.phase != LockPhase::Locked
            && id != "relock"
            && self.dialog_rect.is_some_and(|r| r.contains(pt))
        {
            return None;
        }
        if id == "relock"
            && self.controller.phase != LockPhase::Locked
            && self.dialog_rect.is_some_and(|r| !r.contains(pt))
        {
            // A stale/forged relock hit outside the drawn
            // dialog must not act as the dialog button.
            return None;
        }
        Some(id)
    }

    /// MouseDown (depth2): arm only, never activate. A
    /// chorded press (ctrl/alt/meta) arms nothing.
    fn press(&mut self, pt: Point, modifiers: Modifiers) {
        self.pressed = None;
        if modifiers.ctrl || modifiers.alt || modifiers.meta {
            return;
        }
        if let Some(id) = self.clickable_id(pt) {
            self.pressed = Some((id, Instant::now()));
        }
    }

    /// MouseUp (depth2): activate only when press and
    /// release land on the same target, unchorded, and the
    /// press is not stale. Drag-off cancels.
    fn release(&mut self, pt: Point, modifiers: Modifiers) {
        let Some((id, at)) = self.pressed.take() else {
            return;
        };
        if modifiers.ctrl || modifiers.alt || modifiers.meta {
            return;
        }
        if at.elapsed() > Duration::from_secs(10) {
            return;
        }
        if self.clickable_id(pt).as_deref() == Some(id.as_str()) {
            self.activate(&id);
        }
    }

    /// Press+release at one point (tests / synthetic clicks).
    fn click(&mut self, pt: Point) {
        self.press(pt, Modifiers::NONE);
        self.release(pt, Modifiers::NONE);
    }

    /// Route a text/paste event (lock4): an overlong paste
    /// must never truncate into a different credential
    /// that then submits and burns a lockout attempt.
    fn handle_text(&mut self, text: &str) {
        if self.controller.phase != LockPhase::Locked {
            return;
        }
        // Typing is activity (lock8): the idle timer is
        // keyed by entry length, so backspace-and-retype at
        // the same length must not inherit the old deadline
        // and wipe a credential being actively edited.
        if !text.is_empty() {
            self.entry_idle = None;
        }
        if self.auth_chkpwd {
            let selected = self.controller.current_user().map(|u| u.id.as_str());
            if selected != self.current_user.as_deref() {
                self.status = "Entry refused: unix_chkpwd can only verify the current user.".into();
                return;
            }
        }
        let max = self.controller.entry.kind().max_len();
        // Count only past capacity (lock7): an overlong
        // paste is refused whole, never truncated at a
        // fixed 1024 into a different credential.
        let count = text.chars().take(max + 2).count();
        if count > 1 && self.controller.entry.len() + count > max {
            self.controller.entry_clear();
            self.status =
                format!("Entry too long (max {max} characters); entry cleared, nothing submitted.");
            return;
        }
        let now = self.time.now_unix();
        // Multi-character text is a paste: route it through
        // the atomic model path (depth-2) so no partial
        // paste can ever be submitted as a different
        // credential.
        if count > 1 {
            if !self.controller.entry_push_str_at(text, now) {
                self.status =
                    "Entry contained a character that cannot be entered; entry cleared, nothing submitted."
                        .into();
            }
            return;
        }
        for c in text.chars().take(max) {
            if !self.controller.entry_push_at(c, now) {
                // A refused character must not silently
                // transform the credential (lock5): paste
                // "12-34" becoming PIN 1234, or a password
                // losing a refused character, submits a
                // different secret and burns an attempt.
                // Clear and say so; single keystrokes that
                // are refused (lockout, unconfigured kind)
                // just report.
                if count > 1 {
                    self.controller.entry_clear();
                    self.status =
                        "Entry contained a character that cannot be entered; entry cleared, nothing submitted."
                            .into();
                } else if matches!(
                    self.controller.feedback(now),
                    EntryFeedback::LockedOut { .. }
                ) {
                    self.status = "Entry refused while locked out.".into();
                } else if let Some(reason) = self.controller.family_blocked_reason(now) {
                    self.status = format!(
                        "Entry refused: family limits ({}).",
                        sanitize_redacted(&reason, 120)
                    );
                } else if let Some(reason) = self.controller.method_refusal() {
                    self.status = format!("Entry refused: {reason}");
                } else if self.controller.current_user().is_none() {
                    self.status = "Entry refused: no user selected.".into();
                } else {
                    self.status = "Entry refused for the selected user.".into();
                }
                return;
            }
        }
    }

    fn submit(&mut self) {
        // Submit is activity (lock8): a too-short entry
        // retained for correction gets a fresh idle window,
        // and a cleared entry leaves no stale timer behind.
        self.entry_idle = None;
        let now = self.time.now_unix();
        let result = if self.demo {
            let mut auth = DemoAuthenticator::new(
                self.reject_demo,
                "Demo stub: accepts any entry, verifies nothing",
            );
            self.controller.submit(&mut auth, now)
        } else if self.auth_chkpwd {
            // unix_chkpwd can only verify the invoking user.
            let selected = self.controller.current_user().map(|u| u.id.clone());
            match (&self.current_user, &selected) {
                (Some(current), Some(selected)) if current == selected => {
                    let mut auth = UnixChkpwdAuthenticator::new(current.clone());
                    self.controller.submit_secure(&mut auth, now)
                }
                _ => {
                    self.controller.entry_clear();
                    self.status = format!(
                        "Refused: unix_chkpwd can only verify the current user ({}), not {}. Entry wiped.",
                        self.current_user.as_deref().unwrap_or("unknown"),
                        selected.as_deref().unwrap_or("none selected")
                    );
                    return;
                }
            }
        } else {
            let mut auth = UnavailableAuthenticator::new("No authentication backend wired (stub)");
            self.controller.submit(&mut auth, now)
        };
        if matches!(result, SubmitResult::Rejected { .. }) {
            self.shake_started = Some(Instant::now());
        }
        self.status = match result {
            SubmitResult::AcceptedDemo => {
                "Demo unlock accepted. Nothing was verified and no session was locked.".into()
            }
            SubmitResult::Accepted => {
                "Verified by unix_chkpwd for the current user. This window did not lock your session.".into()
            }
            SubmitResult::Rejected {
                failures,
                lockout_secs,
            } => {
                if lockout_secs > 0 {
                    format!(
                        "Incorrect entry ({failures} failures). Locked out for {}.",
                        format_countdown(lockout_secs)
                    )
                } else {
                    format!("Incorrect entry ({failures} failures). Try again.")
                }
            }
            SubmitResult::BackendUnavailable => {
                if self.auth_chkpwd {
                    "Unlock unavailable: unix_chkpwd helper missing or failed; failing closed.".into()
                } else {
                    "Unlock unavailable: no authentication backend is wired up (stub).".into()
                }
            }
            SubmitResult::LockedOut { remaining_secs } => {
                format!(
                    "Too many attempts. Try again in {}.",
                    format_countdown(remaining_secs)
                )
            }
            SubmitResult::EntryTooShort => format!(
                "Enter at least {} characters first.",
                self.controller.entry.kind().min_len()
            ),
            SubmitResult::NoUserSelected => "No user selected.".into(),
            SubmitResult::AlreadyUnlockedDemo => {
                "Already unlocked. This window does not lock your session.".into()
            }
            SubmitResult::FamilyBlocked { reason } => {
                format!("Family limits: {}", sanitize_redacted(&reason, 160))
            }
            SubmitResult::MethodNotConfigured => self
                .controller
                .method_refusal()
                .unwrap_or("That sign-in method is not configured.")
                .to_string(),
        };
    }

    fn activate(&mut self, id: &str) {
        // Persist only when the click actually changed the
        // persisted state. A refused policy click while
        // locked (or an unknown a11y id) changes nothing, and
        // rewriting the prefs file then would clobber an
        // external change with stale in-memory state.
        let before = (self.policy, self.a11y);
        // Transition snapshot (lock8) for UI residue below.
        let state_before = (
            self.controller.phase,
            self.controller.selected,
            self.controller.entry.kind(),
            self.controller.entry.len(),
        );
        if id != "lock-request" {
            // Intervening action (depth2): an armed power
            // confirm does not survive other interactions.
            self.power_confirm = None;
        }
        self.activate_inner(id);
        // Clear-on-transition (lock8): entry edits restart
        // the idle window; phase/user/kind changes drop the
        // shake, caps simulation and stale hits so none of
        // them carry to the next person or field. Privacy
        // changes drop previews computed under the old
        // setting immediately, not at next draw.
        let state_after = (
            self.controller.phase,
            self.controller.selected,
            self.controller.entry.kind(),
            self.controller.entry.len(),
        );
        if state_after != state_before {
            self.entry_idle = None;
            if state_after.0 != state_before.0
                || state_after.1 != state_before.1
                || state_after.2 != state_before.2
            {
                // A rejected submit sets the shake for the
                // same user/field; only identity/phase/kind
                // transitions clear it.
                self.shake_started = None;
                self.caps_lock = false;
                self.invalidate_hits();
            }
        }
        if self.policy.privacy != before.0.privacy {
            self.preview_cache = None;
        }
        if self.policy.show_media_controls != before.0.show_media_controls {
            self.purge_hidden_media();
            if self.policy.show_media_controls && !self.demo && self.media.is_none() {
                // Re-enabled after a purge: say checking,
                // not the stale hidden label, and refresh
                // on the next tick instead of in 2 s.
                self.media_source = "MPRIS: checking session bus".into();
                if let Some(t) = Instant::now().checked_sub(Duration::from_secs(2)) {
                    self.last_media_refresh = t;
                }
            }
        }
        if (self.policy, self.a11y) != before
            && !self.demo
            && self.controller.phase != LockPhase::Locked
        {
            // Authorized change: merge only this change's
            // delta into the authorized snapshot. Policy
            // cannot change while locked, so a changed
            // policy is wholly authorized; accessibility
            // merges field by field so an earlier locked
            // (session-only) toggle of another field stays
            // out of the snapshot. A locked change merges
            // nothing and sets no pending snapshot, so
            // Close has nothing unauthenticated to flush.
            if self.policy != before.0 {
                // Field by field, like accessibility (lock5):
                // self.policy may carry enforced Settings
                // values diverging from prefs; copying it
                // whole ratified them into prefs, where they
                // survived removal of the enforced file.
                let (was, now) = (before.0, self.policy);
                let auth = &mut self.prefs_authorized.policy;
                if now.idle_minutes != was.idle_minutes {
                    auth.idle_minutes = now.idle_minutes;
                }
                if now.lock_on_suspend != was.lock_on_suspend {
                    auth.lock_on_suspend = now.lock_on_suspend;
                }
                if now.lock_on_lid_close != was.lock_on_lid_close {
                    auth.lock_on_lid_close = now.lock_on_lid_close;
                }
                if now.grace_secs != was.grace_secs {
                    auth.grace_secs = now.grace_secs;
                }
                if now.privacy != was.privacy {
                    auth.privacy = now.privacy;
                }
                if now.show_media_controls != was.show_media_controls {
                    auth.show_media_controls = now.show_media_controls;
                }
                if now.allow_user_switching != was.allow_user_switching {
                    auth.allow_user_switching = now.allow_user_switching;
                }
            }
            let (was, now) = (before.1, self.a11y);
            let auth = &mut self.prefs_authorized.accessibility;
            if now.large_text != was.large_text {
                auth.large_text = now.large_text;
            }
            if now.high_contrast != was.high_contrast {
                auth.high_contrast = now.high_contrast;
            }
            if now.reduce_motion != was.reduce_motion {
                auth.reduce_motion = now.reduce_motion;
            }
            if now.announcements != was.announcements {
                auth.announcements = now.announcements;
            }
            if now.focus_credential_first != was.focus_credential_first {
                auth.focus_credential_first = now.focus_credential_first;
            }
            self.prefs_pending = Some(self.prefs_authorized.clone());
            self.persist_prefs();
        }
    }

    fn activate_inner(&mut self, id: &str) {
        // Policy controls are settings, not lock-screen
        // actions: an unauthenticated person at a live locked
        // screen must not weaken privacy/idle/suspend policy
        // (and persist it). Demo and post-unlock may.
        let policy_id = matches!(
            id,
            "privacy-cycle"
                | "idle-prev"
                | "idle-next"
                | "toggle-suspend"
                | "toggle-lid"
                | "grace-cycle"
                | "toggle-media"
                | "toggle-switching"
        );
        if policy_id && !self.demo && self.controller.phase == LockPhase::Locked {
            self.status = "Lock settings cannot be changed while locked.".into();
            return;
        }
        // Enforced fields (lock6): toggling one must not
        // persist the weakened value into prefs, where it
        // would survive removal of the enforced file.
        if self.enforced_policy
            && !self.demo
            && matches!(
                id,
                "privacy-cycle" | "idle-prev" | "idle-next" | "toggle-suspend" | "toggle-media"
            )
        {
            self.status = "That setting is enforced by Settings policy.".into();
            return;
        }
        if id == "accent" {
            self.accent = self.accent.next();
            self.status = format!("{} accent", self.accent.name());
            return;
        }
        if id == "refresh" {
            if self.demo {
                self.status = "Demo: sample feeds are frozen; nothing was refreshed.".into();
            } else {
                self.refresh_feeds();
                self.refresh_media();
                self.status = "Feeds refreshed.".into();
            }
            return;
        }
        if let Some(name) = id.strip_prefix("theme:") {
            if let Some(k) = chrome::theme_from_str(name) {
                self.kind = k;
                self.status = format!("{} theme", chrome::theme_name(k));
            }
            return;
        }
        if let Some(d) = id.strip_prefix("pin:") {
            // Same gate as keyboard text: no entry after the
            // demo unlock (or while not locked). PIN-pad ids
            // also only act in PIN mode: a stale/forged hit
            // must not type digits into a password field
            // (secure buffer included).
            if self.controller.phase != LockPhase::Locked
                || self.controller.entry.kind() != CredentialKind::Pin
            {
                return;
            }
            match d {
                "back" => {
                    let now = self.time.now_unix();
                    self.controller.entry_backspace_at(now);
                }
                "clear" => self.controller.entry_clear(),
                // Exact single digit only (lock8): a forged
                // "pin:12" must not silently enter "1", and
                // "pin:x" must not probe the entry gates.
                _ if d.len() == 1 && d.as_bytes()[0].is_ascii_digit() => {
                    let c = d.chars().next().expect("single digit");
                    let now = self.time.now_unix();
                    if !self.controller.entry_push_at(c, now) {
                        // Refusal parity with keyboard text:
                        // say why, never fail silently.
                        if matches!(
                            self.controller.feedback(now),
                            EntryFeedback::LockedOut { .. }
                        ) {
                            self.status = "Entry refused while locked out.".into();
                        } else if let Some(reason) = self.controller.family_blocked_reason(now) {
                            self.status = format!(
                                "Entry refused: family limits ({}).",
                                sanitize_redacted(&reason, 120)
                            );
                        } else if let Some(reason) = self.controller.method_refusal() {
                            self.status = format!("Entry refused: {reason}");
                        } else if self.controller.current_user().is_none() {
                            self.status = "Entry refused: no user selected.".into();
                        } else {
                            self.status = "Entry refused for the selected user.".into();
                        }
                    }
                }
                _ => {}
            }
            return;
        }
        if let Some(n) = id.strip_prefix("user:") {
            if let Ok(i) = n.parse::<usize>() {
                if self.policy.allow_user_switching && self.controller.select_user(i) {
                    // Sanitised, capped, and positionally
                    // disambiguated (lock8): duplicate or
                    // all-hostile names must not announce
                    // identically or inject bidi into status.
                    let name = self
                        .controller
                        .current_user()
                        .map(|u| display_text(&u.display_name, 48, ""))
                        .unwrap_or_default();
                    self.status = if name.is_empty() {
                        format!(
                            "Switched to user {}. Entry cleared; lockout counters are per user.",
                            i + 1
                        )
                    } else {
                        format!(
                            "Switched to {name} (user {}). Entry cleared; lockout counters are per user.",
                            i + 1
                        )
                    };
                }
            }
            return;
        }
        match id {
            "unlock" => self.submit(),
            "relock" => {
                self.controller.relock();
                self.status = if self.demo {
                    "Locked preview. Demo stub only; no session was locked.".into()
                } else {
                    "Locked. This window does not lock your session.".into()
                };
            }
            "lock-request" => {
                // Power action (depth2): two-step confirm
                // with dwell + generation binding. First
                // activation only arms; a second executes
                // only after 350ms (not a double-click), within
                // 6s, and with no intervening transition.
                match self.power_confirm {
                    Some((armed, gen)) if gen == self.generation => {
                        if armed.elapsed() < Duration::from_millis(350) {
                            self.status =
                                "Confirm system lock: release and click again to confirm.".into();
                        } else if armed.elapsed() > Duration::from_secs(6) {
                            self.power_confirm = Some((Instant::now(), self.generation));
                            self.status =
                                "Confirm system lock: click again within 6 seconds.".into();
                        } else {
                            self.power_confirm = None;
                            self.status = if self.demo {
                                "Demo: logind lock request not sent. Run live to request a system lock."
                                    .into()
                            } else {
                                match request_system_lock() {
                                    Ok(msg) => sanitize_redacted(&msg, 160),
                                    Err(e) => sanitize_redacted(&e, 160),
                                }
                            };
                        }
                    }
                    _ => {
                        self.power_confirm = Some((Instant::now(), self.generation));
                        self.status = "Confirm system lock: click again within 6 seconds.".into();
                    }
                }
            }
            "kind-toggle" if self.auth_chkpwd => {
                self.status = match self.controller.method_refusal() {
                    Some(reason) => reason.to_string(),
                    None => {
                        "Password entry only in unix_chkpwd mode; PIN entry is disabled.".into()
                    }
                };
            }
            "kind-toggle" => {
                let next = self.controller.entry.kind().other();
                if self.controller.method_allowed(next) {
                    self.controller.entry_set_kind(next);
                    self.controller.announcement =
                        format!("{} entry. Type to enter.", next.label());
                } else if let Some(reason) = self
                    .controller
                    .configured_methods()
                    .and_then(|m| m.refusal(next))
                {
                    self.status = reason.to_string();
                }
            }
            "hour12" => self.hour12 = !self.hour12,
            "caps-toggle" => {
                self.caps_lock = !self.caps_lock;
                self.status = if self.caps_lock {
                    "Caps Lock simulation on (preview does not sense the keyboard).".into()
                } else {
                    "Caps Lock simulation off.".into()
                };
            }
            "reject-toggle" => {
                self.reject_demo = !self.reject_demo;
                self.status = if self.reject_demo {
                    "Demo stub will reject entries, to preview lockout.".into()
                } else {
                    "Demo stub will accept any entry. It verifies nothing.".into()
                };
            }
            "privacy-cycle" => {
                self.policy.privacy = self.policy.privacy.next();
                self.status = format!("Notifications: {}.", self.policy.privacy.label());
            }
            "media-prev" => self.media_control("Previous"),
            "media-play" => self.media_control("PlayPause"),
            "media-next" => self.media_control("Next"),
            "vol-down" => self.media_volume(-10),
            "vol-up" => self.media_volume(10),
            "idle-prev" => self.policy.cycle_idle(false),
            "idle-next" => self.policy.cycle_idle(true),
            "toggle-suspend" => self.policy.lock_on_suspend = !self.policy.lock_on_suspend,
            "toggle-lid" => self.policy.lock_on_lid_close = !self.policy.lock_on_lid_close,
            "grace-cycle" => self.policy.cycle_grace(),
            "toggle-media" => self.policy.show_media_controls = !self.policy.show_media_controls,
            "toggle-switching" => {
                self.policy.allow_user_switching = !self.policy.allow_user_switching
            }
            "a11y-large" => self.a11y.large_text = !self.a11y.large_text,
            "a11y-contrast" => self.a11y.high_contrast = !self.a11y.high_contrast,
            "a11y-motion" => self.a11y.reduce_motion = !self.a11y.reduce_motion,
            "a11y-announce" => self.a11y.announcements = !self.a11y.announcements,
            _ => {}
        }
    }
}

// ---------- drawing ----------

/// Rich OS-style hero backdrop inside the main panel: a soft
/// vertical gradient wash, two translucent glow orbs (Crabby
/// orange + teal), concentric horizon arcs and a fine dot
/// field. Drawn after the card, before any text, at low alpha
/// so contrast of the clock/avatar/field is preserved in
/// Light, Dark and Glass. Pure painter shapes, no images.
/// Exact row hits (depth2): register a hit only when the
/// control rect lies fully inside its card/frame bounds.
/// A control clipped by a short/narrow panel must not stay
/// clickable where it is not visibly drawn.
fn push_hit_inside(app: &mut App, rect: Rect, id: impl Into<String>, bounds: Rect) {
    if rect.x() >= bounds.x() - 0.5
        && rect.y() >= bounds.y() - 0.5
        && rect.right() <= bounds.right() + 0.5
        && rect.bottom() <= bounds.bottom() + 0.5
    {
        app.hits.push(rect, id.into());
    }
}

fn draw_hero(p: &mut Painter, card: Rect, pal: &Pal, glass: bool) {
    let inset = Rect::new(
        card.x() + 1.0,
        card.y() + 1.0,
        card.width() - 2.0,
        card.height() - 2.0,
    );
    p.push_clip(inset);
    if !glass {
        p.rounded_rect_gradient(
            inset,
            radius_token(14.0),
            pal.surface2.with_alpha(wash_alpha::SURFACE),
            pal.surface0.with_alpha(wash_alpha::TINT_STRONG),
        );
    }
    let (x, y, w, h) = (card.x(), card.y(), card.width(), card.height());
    // Glow orbs.
    for (cx, cy, r, color, alpha) in [
        (x + w * 0.92, y + h * 0.06, 190.0, pal.accent, 15u8),
        (x + w * 0.92, y + h * 0.06, 120.0, pal.accent, 18),
        (x + w * 0.04, y + h * 0.30, 170.0, pal.info, 13),
        (x + w * 0.50, y + h * 1.02, 260.0, pal.sidebar, 15),
    ] {
        p.circle(Point::new(cx, cy), r, color.with_alpha(alpha));
    }
    // Concentric arcs sweeping from the bottom centre.
    for (r, alpha) in [(300.0, 46u8), (380.0, 34), (470.0, 24)] {
        p.circle_border(
            Point::new(x + w / 2.0, y + h + 120.0),
            r,
            stroke::SOFT,
            pal.accent.with_alpha(alpha),
        );
    }
    // Fine dot field in the top corners (wallpaper texture),
    // clear of the clock and of the switch-user row below.
    for row in 0..5 {
        for col in 0..7 {
            let dx = x + space_token(24.0) + col as f32 * 16.0;
            let dy = y + 56.0 + row as f32 * 16.0;
            p.circle(Point::new(dx, dy), 1.6, pal.ink.with_alpha(26));
            p.circle(
                Point::new(x + w - space_token(24.0) - col as f32 * 16.0, dy),
                1.6,
                pal.ink.with_alpha(26),
            );
        }
    }
    // Accent keyline along the top edge.
    p.fill_rect(
        Rect::new(x + space_token(24.0), y + 1.0, w - space_token(48.0), 2.0),
        pal.accent.with_alpha(border_alpha::KEYLINE),
    );
    p.pop_clip();
}

/// Caps-Lock chip inside the credential field (right end).
/// Amber and explicit when on; a faint outline otherwise so
/// the simulation toggle is discoverable. Returns its rect
/// for hit registration. The preview cannot read the real
/// Caps Lock state everywhere, so clicking toggles a labelled
/// simulation rather than pretending to sense the keyboard.
fn draw_caps_chip(text: &Text, p: &mut Painter, field: Rect, caps_on: bool, pal: &Pal) -> Rect {
    let chip = Rect::new(
        field.right() - 68.0,
        field.y() + 11.0,
        56.0,
        control_token(26.0),
    );
    if caps_on {
        p.rounded_rect(
            chip,
            radius_token(8.0),
            pal.warn.with_alpha(wash_alpha::WARN),
        );
        p.border(chip, radius_token(8.0), stroke::SOFT, pal.warn);
        text.draw_center(
            p,
            "CAPS",
            chip.x() + 28.0,
            chip.y() + 18.0,
            type_token(11.5),
            pal.warn,
            true,
        );
    } else {
        p.border(
            chip,
            radius_token(8.0),
            stroke::HAIRLINE,
            pal.border.with_alpha(border_alpha::CHIP),
        );
        text.draw_center(
            p,
            "caps",
            chip.x() + 28.0,
            chip.y() + 18.0,
            type_token(11.5),
            pal.faint,
            false,
        );
    }
    chip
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
    let mut pal = lock_pal(app.kind, app.accent);
    if app.a11y.high_contrast {
        pal.muted = pal.ink;
        pal.faint = pal.muted;
        pal.border = pal.ink.with_alpha(border_alpha::STANDARD);
    }
    let glass = app.kind == ThemeKind::Glass;
    let l = layout_content(w, h);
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
        draw_sidebar(app, text, &mut p, &l, sidebar);
    }
    // Header: title/subtitle clamped clear of the command pill.
    let title_max = (l.accent_btn.x() - l.content_x - space_token(24.0)).max(120.0);
    text.draw_bold(
        &mut p,
        &text.fit("Lock", type_token(24.0), title_max),
        l.content_x,
        40.0,
        type_token(24.0),
        app_pal.ink,
    );
    let subtitle = if app.demo {
        "Lock screen demo - sample data, not a secure session lock"
    } else if app.auth_chkpwd {
        "Live feeds - unix_chkpwd auth, not a secure session lock"
    } else {
        "Live feeds - not a secure session lock"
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
    let left_w = if l.content_w >= breakpoint::CONTENT_WIDE_W {
        panel_size::CREDENTIAL_W
    } else {
        (l.content_w * 0.46).clamp(panel_size::CREDENTIAL_W_MIN, panel_size::CREDENTIAL_W_MAX)
    };
    draw_lock_panel(
        app,
        text,
        &mut p,
        l.content_x,
        l.panel_y,
        left_w,
        l.panel_h,
        &pal,
        glass,
    );
    let rx = l.content_x + left_w + space_token(16.0);
    let rw = l.content_x + l.content_w - rx;
    draw_side_cards(app, text, &mut p, rx, l.panel_y, rw, l.panel_h, &pal, glass);
    if matches!(
        app.ui_state,
        UiState::Empty | UiState::Error | UiState::Loading
    ) {
        draw_state(app, text, &mut p, &l);
        // Overlay is modal (depth2): controls drawn beneath
        // the state card must not stay clickable through it.
        // The card itself has no actions (cancel-only by
        // construction: nothing to activate).
        app.hits.clear();
    }
    if app.controller.phase != LockPhase::Locked || app.ui_state == UiState::Dialog {
        draw_unlocked_dialog(app, text, &mut p, w, h, &pal);
    } else {
        app.dialog_rect = None;
    }
    draw_status_bar(app, text, &mut p, &l, &pal);
    if clip.is_some() {
        p.pop_clip();
    }
}

fn draw_sidebar(app: &mut App, text: &Text, p: &mut Painter, l: &Layout, sidebar: Rect) {
    let app_pal = app_palette(app.kind);
    // Deep navy sidebar in every theme (shared chrome tokens):
    // small 18px crab mark, no tile, coral-active section.
    p.rounded_rect_gradient(sidebar, 0.0, app_pal.chrome, app_pal.chrome_bottom);
    chrome::crab_mark(p, Point::new(34.0, 36.0), icon_token(9.0), accent_fill(app));
    text.draw(p, "Lock", 54.0, 42.0, type_token(17.0), Color::WHITE);
    text.draw(
        p,
        "Crabby lock screen",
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
    let media_label = if !app.policy.show_media_controls {
        "hidden by policy".to_string()
    } else if app.media.is_some() {
        "playing session".to_string()
    } else {
        "no player".to_string()
    };
    let rows: [(&str, String, bool); 4] = [
        (
            "Lock screen",
            if app.demo {
                "demo".into()
            } else {
                "live".into()
            },
            true,
        ),
        (
            "Notifications",
            format!("{}", app.notifications.len()),
            false,
        ),
        ("Media", media_label, false),
        ("System status", sidebar_battery_label(&app.battery), false),
    ];
    for (i, (label, count, active)) in rows.iter().enumerate() {
        let r = l.nav[i];
        let fade = app.hover_fades.fade(
            (0, i),
            !*active && r.contains(app.hover) && app.controller.phase == LockPhase::Locked,
        );
        if *active {
            p.rounded_rect(r, radius_token(12.0), accent_fill(app));
        } else if fade > 0.001 {
            p.rounded_rect(r, radius_token(12.0), hover_fill(app_pal.teal_soft, fade));
        }
        let fg = if *active {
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
            if *active { fg } else { white_a },
            false,
        );
    }
    // Feed sources pinned to the sidebar foot: honest labels,
    // always visible. Media source stays hidden when policy
    // hides media (the player identity is media data too).
    let sources: [(&str, &str); 5] = [
        ("Users", app.users_source.as_str()),
        ("Notifications", app.notifications_source.as_str()),
        (
            "Media",
            if app.policy.show_media_controls {
                app.media_source.as_str()
            } else {
                "hidden by policy"
            },
        ),
        ("Battery", app.battery_source.as_str()),
        ("Network", app.network_source.as_str()),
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
                &format!("{label}: {}", display_text(source, 80, "unknown")),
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
    push_hit_inside(
        app,
        l.accent_btn,
        "accent",
        Rect::new(l.content_x, 0.0, l.content_w, 68.0),
    );
    for (i, name) in ["Light", "Dark", "Glass"].into_iter().enumerate() {
        let r = l.theme_btns[i];
        let kind = [ThemeKind::Light, ThemeKind::Dark, ThemeKind::Glass][i];
        let active = app.kind == kind;
        let fade = app.hover_fades.fade(
            (1, i),
            !active && r.contains(app.hover) && app.controller.phase == LockPhase::Locked,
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
        push_hit_inside(
            app,
            r,
            format!("theme:{}", name.to_lowercase()),
            Rect::new(l.content_x, 0.0, l.content_w, 68.0),
        );
    }
    let r = l.refresh_btn;
    let fade = app.hover_fades.fade(
        (1, 16),
        r.contains(app.hover) && app.controller.phase == LockPhase::Locked,
    );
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
    push_hit_inside(
        app,
        r,
        "refresh",
        Rect::new(l.content_x, 0.0, l.content_w, 68.0),
    );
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
    let hint = if app.demo {
        "Demo: sample data, does not lock your session"
    } else {
        "Does not lock your session (logind request available)"
    };
    let hint_w = text.width(hint, type_token(12.0));
    let show_hint = l.status_bar.width() > hint_w + 420.0;
    let status_max = if show_hint {
        l.status_bar.width() - hint_w - space_token(64.0)
    } else {
        l.status_bar.width() - space_token(48.0)
    };
    text.draw(
        p,
        &text.fit(
            &display_text(&app.status, 200, ""),
            type_token(12.5),
            status_max.max(80.0),
        ),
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
/// feed refresh is synchronous so loading is never claimed
/// live).
fn draw_state(app: &App, text: &Text, p: &mut Painter, l: &Layout) {
    let app_pal = app_palette(app.kind);
    let cx = l.content_x + l.content_w / 2.0;
    let card = Rect::new(
        cx - panel_size::STATE_W / 2.0,
        l.panel_y + 120.0,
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
            "No notifications or media",
            "Nothing is waiting on this lock screen. Users, battery and network sources stay listed in the rail.",
        ),
        UiState::Error => (
            "Lock feeds could not be read",
            "A feed source could not be enumerated. Its honest status stays in the source list; press Refresh and try again.",
        ),
        UiState::Loading => (
            "Refreshing lock feeds\u{2026}",
            "Reading users, notifications, media, battery and network. Unlock stays available while feeds refresh.",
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

#[allow(clippy::too_many_arguments)]
fn draw_lock_panel(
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
    let card = Rect::new(x, y, w, h);
    chrome::card(p, card, pal, glass);
    draw_hero(p, card, pal, glass);
    let ts = app.a11y.text_scale();
    // Compact scaling: the panel was laid out for ~708px of
    // height; laptop panels compress offsets/sizes instead
    // of overlapping the PIN pad with the unlock button, and
    // tall desktop panels centre the block.
    let sc = (h / 708.0).clamp(0.80, 1.30);
    let top = ((h - 708.0 * sc) / 2.0).max(0.0);
    let yy = |v: f32| y + top + v * sc;
    let cx = x + w / 2.0;
    // Preview chip, top-left.
    let chip_label = if app.demo {
        "DEMO AUTH STUB"
    } else if app.auth_chkpwd {
        "UNIX_CHKPWD AUTH"
    } else {
        "LIVE FEEDS"
    };
    let cw = text.width(chip_label, type_token(11.5)) + space_token(24.0);
    let chip = Rect::new(x + space_token(18.0), yy(14.0), cw, control_token(24.0));
    p.rounded_rect(
        chip,
        radius_token(11.0),
        pal.accent.with_alpha(wash_alpha::TINT),
    );
    p.border(
        chip,
        radius_token(11.0),
        stroke::HAIRLINE,
        pal.accent.with_alpha(border_alpha::CHIP),
    );
    text.draw_center(
        p,
        chip_label,
        chip.x() + cw / 2.0,
        yy(30.0),
        type_token(11.5),
        pal.accent_ink,
        true,
    );
    // 12/24h toggle, top-right.
    let toggle = Rect::new(
        x + w - space_token(18.0) - 94.0,
        yy(12.0),
        94.0,
        control_token(28.0),
    );
    chrome::button(
        text,
        p,
        toggle,
        if app.hour12 { "12-hour" } else { "24-hour" },
        Btn::Normal,
        pal,
        toggle.contains(app.hover),
        type_token(12.0),
    );
    push_hit_inside(app, toggle, "hour12", card);

    // Clock and date.
    let now = app.time.now_unix();
    let local = civil_from_unix(now, app.offset_min);
    text.draw_center(
        p,
        &format_time(&local, app.hour12, false),
        cx,
        yy(82.0),
        type_token(58.0) * sc * ts,
        pal.ink,
        true,
    );
    text.draw_center(
        p,
        &format_date_long(&local),
        cx,
        yy(110.0),
        type_token(16.0) * ts,
        pal.muted,
        false,
    );
    text.draw_center(
        p,
        &format!("Local time ({})", app.offset_source.label()),
        cx,
        yy(128.0),
        type_token(11.5),
        pal.faint,
        false,
    );

    // Avatar, name, hint.
    let user = app.controller.current_user().cloned();
    if let Some(user) = &user {
        let center = Point::new(cx, yy(172.0));
        p.circle(center, 42.0 * sc, pal.accent.with_alpha(wash_alpha::TINT));
        p.circle(center, 36.0 * sc, pal.accent);
        p.circle_border(
            center,
            36.0 * sc,
            stroke::FOCUS,
            Color::WHITE.with_alpha(border_alpha::RING),
        );
        p.circle_border(
            center,
            42.0 * sc,
            stroke::FINE,
            pal.accent.with_alpha(border_alpha::RING_SOFT),
        );
        text.draw_center(
            p,
            &display_text(&user.initials(), 4, "?"),
            cx,
            yy(182.0),
            type_token(23.0),
            pal.on_accent,
            true,
        );
        text.draw_center(
            p,
            &text.fit(
                &display_text(
                    &user.display_name,
                    48,
                    &format!("User {}", app.controller.selected + 1),
                ),
                type_token(21.0) * ts,
                (w - space_token(48.0)).max(80.0),
            ),
            cx,
            yy(226.0),
            type_token(21.0) * ts,
            pal.ink,
            true,
        );
        text.draw_center(
            p,
            &text.fit(
                &display_text(&user.session_hint, 80, ""),
                type_token(12.5),
                (w - space_token(48.0)).max(80.0),
            ),
            cx,
            yy(246.0),
            type_token(12.5),
            pal.muted,
            false,
        );
    }

    // Credential field (opaque in every theme), danger-red
    // border + brief shake after a rejected entry.
    let feedback = app.controller.feedback(now);
    let shake = app
        .shake_started
        .map(|t| shake_offset_ms(t.elapsed().as_millis() as u64, app.a11y.reduce_motion))
        .unwrap_or(0.0);
    let field = Rect::new(
        cx - 180.0 + shake,
        yy(258.0),
        360.0,
        control_token(48.0) * sc,
    );
    p.shadow(
        field,
        radius_token(10.0),
        elevation::FIELD.offset(),
        elevation::FIELD.blur,
        Color::BLACK.with_alpha(shadow_alpha::FLOATING),
    );
    p.rounded_rect(field, radius_token(10.0), pal.paper);
    let field_border = match feedback {
        EntryFeedback::WrongEntry { .. } | EntryFeedback::LockedOut { .. } => pal.danger,
        EntryFeedback::Ready => pal.accent,
    };
    p.border(field, radius_token(10.0), stroke::EMPHASIS, field_border);
    // Lock mark: shackle + body.
    let lx = field.x() + 26.0;
    let ly = field.y() + 24.0;
    p.circle_border(Point::new(lx, ly - 5.0), 7.0, stroke::CHECK, pal.muted);
    p.rounded_rect(Rect::new(lx - 9.0, ly - 5.0, 18.0, 15.0), 3.0, pal.muted);
    p.circle(Point::new(lx, ly + 2.0), 2.6, pal.paper);
    let entry_kind = app.controller.entry.kind();
    let entry_empty = app.controller.entry.is_empty();
    let entry_len = app.controller.entry.len();
    if entry_empty {
        text.draw_center(
            p,
            &if app.controller.current_user().is_none() {
                "No user available".to_string()
            } else if app.controller.method_refusal().is_some() {
                "Sign-in unavailable".to_string()
            } else {
                format!("Enter {}", entry_kind.label())
            },
            cx + 14.0,
            field.y() + 31.0,
            type_token(16.0),
            pal.faint,
            false,
        );
    } else {
        // Masked dots are drawn shapes: the UI font has no
        // bullet glyph, and shapes scale cleanly.
        let dots = entry_len.min(24);
        let spacing = 18.0;
        let start = cx + 14.0 - (dots as f32 - 1.0) * spacing / 2.0;
        for i in 0..dots {
            p.circle(
                Point::new(start + i as f32 * spacing, field.y() + 24.0),
                5.5,
                pal.ink,
            );
        }
    }
    let caps_chip = draw_caps_chip(text, p, field, app.caps_lock, pal);
    push_hit_inside(app, caps_chip, "caps-toggle", card);
    // Kind switch + demo reject toggle. The switch is only
    // offered when the other kind is actually configured
    // (demo is unrestricted); otherwise the label states
    // the configured method instead of inviting entry the
    // policy would refuse.
    let kind_btn = Rect::new(cx - 180.0, yy(318.0), 176.0, control_token(34.0));
    if app.controller.method_allowed(entry_kind.other()) && !app.auth_chkpwd {
        chrome::button(
            text,
            p,
            kind_btn,
            &format!("Use {} instead", entry_kind.other().label()),
            Btn::Normal,
            pal,
            kind_btn.contains(app.hover),
            type_token(13.0),
        );
        push_hit_inside(app, kind_btn, "kind-toggle", card);
    } else {
        let label = match app.controller.configured_methods() {
            Some(m) if !m.any_collectable() => "No sign-in method configured".to_string(),
            _ if app.auth_chkpwd => "Password entry only (unix_chkpwd)".to_string(),
            _ => format!("Sign-in method: {} only", entry_kind.label()),
        };
        text.draw_center(
            p,
            &label,
            kind_btn.x() + kind_btn.width() / 2.0,
            kind_btn.y() + 22.0,
            type_token(13.0),
            pal.faint,
            false,
        );
    }
    if app.demo {
        let r = Rect::new(cx + 4.0, yy(318.0), 176.0, control_token(34.0));
        chrome::button(
            text,
            p,
            r,
            if app.reject_demo {
                "Simulate reject: On"
            } else {
                "Simulate reject: Off"
            },
            if app.reject_demo {
                Btn::Selected
            } else {
                Btn::Normal
            },
            pal,
            r.contains(app.hover),
            type_token(13.0),
        );
        push_hit_inside(app, r, "reject-toggle", card);
    } else {
        text.draw(
            p,
            if app.auth_chkpwd {
                "Backend: unix_chkpwd (current user)"
            } else {
                "Auth backend: none (fails closed)"
            },
            cx + 12.0,
            yy(340.0),
            type_token(12.5),
            pal.faint,
        );
    }
    // Announcement line (screen-reader text, shown when enabled).
    if app.a11y.announcements {
        let announcement = match caps_lock_hint(app.caps_lock, entry_kind) {
            Some(hint) => format!(
                "{} · {hint}.",
                display_text(&app.controller.announcement, 160, "")
            ),
            None => display_text(&app.controller.announcement, 160, ""),
        };
        let msg = text.fit(&announcement, type_token(13.0) * ts, w - space_token(48.0));
        let (color, bold) = match feedback {
            EntryFeedback::Ready => (pal.muted, false),
            _ => (pal.danger, true),
        };
        text.draw_center(p, &msg, cx, yy(372.0), type_token(13.0) * ts, color, bold);
    }

    // PIN pad or password keyboard hint.
    let pad_y = yy(380.0);
    if entry_kind == CredentialKind::Pin {
        let labels = [
            "1", "2", "3", "4", "5", "6", "7", "8", "9", "Clear", "0", "Back",
        ];
        let bw = 104.0;
        let bh = 42.0 * sc;
        let gap = 8.0;
        let start_x = cx - (bw * 3.0 + gap * 2.0) / 2.0;
        for (i, label) in labels.iter().enumerate() {
            let col = (i % 3) as f32;
            let row = (i / 3) as f32;
            let r = Rect::new(start_x + col * (bw + gap), pad_y + row * (bh + gap), bw, bh);
            let style = if *label == "Clear" || *label == "Back" {
                Btn::Op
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
                type_token(17.0),
            );
            let id = match *label {
                "Clear" => "pin:clear".to_string(),
                "Back" => "pin:back".to_string(),
                d => format!("pin:{d}"),
            };
            push_hit_inside(app, r, id, card);
        }
    } else {
        let panel = Rect::new(
            cx - panel_size::PIN_PANEL_W / 2.0,
            pad_y,
            panel_size::PIN_PANEL_W,
            188.0 * sc,
        );
        p.rounded_rect(panel, radius_token(10.0), pal.chip);
        p.border(panel, radius_token(10.0), stroke::HAIRLINE, pal.border);
        let lines: [&str; 7] = if app.auth_chkpwd {
            [
                "Type your password on the keyboard.",
                "Characters are masked and held in a",
                "secure buffer, wiped on submit,",
                "clear, user switch and exit.",
                "",
                "Verified by unix_chkpwd (current",
                "user only). Escape clears.",
            ]
        } else {
            [
                "Type your password on the keyboard.",
                "Characters are masked and",
                "discarded immediately:",
                "only the entry length is tracked.",
                "",
                "Backspace corrects, Enter submits,",
                "Escape clears the entry.",
            ]
        };
        for (i, line) in lines.iter().enumerate() {
            text.draw_center(
                p,
                line,
                cx,
                pad_y + (42.0 + i as f32 * 22.0) * sc,
                type_token(13.5),
                pal.muted,
                false,
            );
        }
    }

    // Unlock button, with lockout countdown when throttled.
    let remaining = app.controller.current_lockout().remaining_secs(now);
    let unlock = Rect::new(
        cx - panel_size::PIN_PANEL_W / 2.0,
        yy(584.0),
        panel_size::PIN_PANEL_W,
        46.0 * sc,
    );
    if remaining > 0 {
        p.rounded_rect(unlock, radius_token(9.0), pal.chip);
        p.border(unlock, radius_token(9.0), stroke::FINE, pal.border);
        text.draw_center(
            p,
            &format!("Try again in {}", format_countdown(remaining)),
            cx,
            unlock.y() + 29.0,
            type_token(15.0),
            pal.muted,
            true,
        );
    } else {
        chrome::button_ex(
            text,
            p,
            unlock,
            "Unlock",
            Btn::Accent,
            pal,
            chrome::BtnState {
                hover: unlock.contains(app.hover),
                pressed: false,
                focused: true,
            },
            type_token(16.0),
        );
        push_hit_inside(app, unlock, "unlock", card);
    }

    // User switching row. Content-fit (depth2): on a short
    // panel the row would paint and hit outside the card;
    // omit it (Tab switching still works) instead.
    let uy = yy(708.0 - 68.0);
    if uy + control_token(34.0) > y + h {
        return;
    }
    text.draw(
        p,
        "Switch user",
        x + space_token(28.0),
        uy + 22.0,
        type_token(13.0),
        pal.muted,
    );
    let mut ux = x + space_token(120.0);
    // Chips are capped and panel-bounded (lock8): a hostile
    // long first name must not push chips (and their hits)
    // over the side cards, and the selected account is
    // always among the shown chips.
    let chip_indices = switch_user_indices(app.controller.users.len(), app.controller.selected);
    let chip_budget = ((w
        - space_token(120.0)
        - space_token(28.0)
        - space_token(8.0) * chip_indices.len().saturating_sub(1) as f32)
        / chip_indices.len().max(1) as f32)
        .max(64.0);
    for i in chip_indices {
        let u = &app.controller.users[i];
        let clean = display_text(&u.display_name, 48, "");
        let first = clean.split_whitespace().next().unwrap_or("");
        let label_owned = if first.is_empty() {
            format!("User {}", i + 1)
        } else if u.sample && w >= breakpoint::LABEL_W {
            format!("{first} (sample)")
        } else {
            first.to_string()
        };
        let bw = (text.width(&label_owned, type_token(13.0)) + space_token(42.0)).min(chip_budget);
        if ux + bw > x + w - space_token(20.0) {
            break;
        }
        let label = text.fit(
            &label_owned,
            type_token(13.0),
            (bw - space_token(38.0)).max(20.0),
        );
        let r = Rect::new(ux, uy, bw, control_token(34.0));
        let selected = i == app.controller.selected;
        let style = if selected {
            chrome::Btn::Selected
        } else if app.policy.allow_user_switching {
            chrome::Btn::Normal
        } else {
            chrome::Btn::Disabled
        };
        chrome::button_surface(
            p,
            r,
            style,
            pal,
            chrome::BtnState {
                hover: r.contains(app.hover),
                ..Default::default()
            },
        );
        // Avatar dot inside the chip, label left-aligned after it.
        p.circle(
            Point::new(ux + 16.0, uy + 17.0),
            9.0,
            app_palette(app.kind).sidebar.with_alpha(255),
        );
        text.draw_center(
            p,
            &display_text(&u.initials(), 4, "?"),
            ux + 16.0,
            uy + 21.0,
            type_token(8.5),
            Color::WHITE,
            true,
        );
        text.draw(
            p,
            &label,
            ux + space_token(30.0),
            uy + 22.0,
            type_token(13.0),
            if app.policy.allow_user_switching || selected {
                pal.ink
            } else {
                pal.faint
            },
        );
        if app.policy.allow_user_switching && !selected {
            push_hit_inside(app, r, format!("user:{i}"), card);
        }
        ux += bw + space_token(8.0);
    }
    text.draw_center(
        p,
        &text.fit(
            &format!(
                "{} · {}",
                display_text(&app.users_source, 80, "unknown"),
                if app.auth_chkpwd {
                    "secure buffer wiped on submit/clear"
                } else {
                    "typed characters are never stored"
                }
            ),
            type_token(11.5),
            w - space_token(32.0),
        ),
        cx,
        yy(708.0 - 14.0),
        type_token(11.5),
        pal.faint,
        false,
    );
}

#[allow(clippy::too_many_arguments)]
fn draw_side_cards(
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
    let now = app.time.now_unix();
    // Compact scaling matches the lock panel (708px design
    // height): card heights and row pitches compress on
    // laptop panels instead of overlapping policy/a11y rows.
    let sc = (h / 708.0).clamp(0.80, 1.30);
    // Notifications.
    let notif_h = 204.0 * sc;
    let card = Rect::new(x, y, w, notif_h);
    chrome::card(p, card, pal, glass);
    chrome::heading(
        text,
        p,
        "Notifications",
        x + space_token(20.0),
        y + 30.0,
        pal,
    );
    let priv_label = app.policy.privacy.label();
    let pw = text.width(priv_label, type_token(12.5)) + space_token(68.0);
    let priv_btn = Rect::new(
        x + w - space_token(20.0) - pw,
        y + 12.0,
        pw,
        control_token(32.0),
    );
    text.draw(
        p,
        &text.fit(
            &format!(
                "{} waiting · {}",
                app.notifications.len(),
                display_text(&app.notifications_source, 80, "unknown")
            ),
            type_token(12.0),
            (priv_btn.x() - (x + space_token(156.0)) - space_token(12.0)).max(40.0),
        ),
        x + space_token(156.0),
        y + 30.0,
        type_token(12.0),
        pal.faint,
    );
    chrome::button(
        text,
        p,
        priv_btn,
        priv_label,
        Btn::Normal,
        pal,
        priv_btn.contains(app.hover),
        type_token(12.5),
    );
    push_hit_inside(app, priv_btn, "privacy-cycle", card);
    if app.policy.privacy == NotificationPrivacy::HideAll {
        text.draw_center(
            p,
            &format!(
                "{} notifications hidden by privacy setting",
                app.notifications.len()
            ),
            x + w / 2.0,
            y + 112.0,
            type_token(15.0),
            pal.muted,
            false,
        );
        text.draw_center(
            p,
            "Unlock to see them. Counts only are exposed to agents.",
            x + w / 2.0,
            y + 136.0,
            type_token(12.5),
            pal.faint,
            false,
        );
    } else if app.notifications.is_empty() {
        text.draw_center(
            p,
            if app.demo {
                "No sample notifications."
            } else if app.notifications_source.contains("unavailable")
                || app.notifications_source.contains("unreadable")
            {
                "Notifications could not be read (see source)."
            } else {
                "No unread notifications in Crabby Shell history."
            },
            x + w / 2.0,
            y + 112.0,
            type_token(14.0),
            pal.muted,
            false,
        );
    } else {
        let previews = app.cached_previews();
        let mut ry = y + 54.0 * sc;
        for (n, preview) in app.notifications.iter().take(3).zip(previews.iter()) {
            let row = Rect::new(
                x + space_token(16.0),
                ry,
                w - space_token(32.0),
                control_token(44.0) * sc,
            );
            p.rounded_rect(row, radius_token(8.0), pal.chip);
            // App tile with initial.
            let tile = Rect::new(row.x() + space_token(9.0), ry + 7.0, 30.0, 30.0);
            p.rounded_rect(
                tile,
                radius_token(7.0),
                app_palette(app.kind).sidebar.with_alpha(255),
            );
            let initial = preview
                .app
                .as_deref()
                .and_then(|a| a.chars().next())
                .map(|c| c.to_string())
                .unwrap_or_default();
            text.draw_center(
                p,
                &initial,
                tile.x() + 15.0,
                ry + 28.0,
                type_token(14.0),
                Color::WHITE,
                true,
            );
            let title = preview.title.clone().unwrap_or_default();
            text.draw_bold(
                p,
                &text.fit(&title, type_token(13.5), (w - space_token(220.0)).max(40.0)),
                row.x() + space_token(52.0),
                ry + 20.0,
                type_token(13.5),
                pal.ink,
            );
            let sub = match &preview.body {
                Some(body) => body.clone(),
                None => "Content hidden on lock screen".to_string(),
            };
            text.draw(
                p,
                &text.fit(&sub, type_token(12.0), (w - space_token(220.0)).max(40.0)),
                row.x() + space_token(52.0),
                ry + 38.0,
                type_token(12.0),
                pal.muted,
            );
            text.draw_right(
                p,
                &relative_age(n.at_unix, now),
                row.x() + row.width() - space_token(14.0),
                ry + 20.0,
                type_token(11.5),
                pal.faint,
                false,
            );
            if let Some(app_name) = &preview.app {
                text.draw_right(
                    p,
                    &text.fit(app_name, type_token(11.5), space_token(180.0)),
                    row.x() + row.width() - space_token(14.0),
                    ry + 38.0,
                    type_token(11.5),
                    pal.faint,
                    false,
                );
            }
            ry += row_pitch::PREVIEW * sc;
        }
    }

    // Media.
    let media_y = y + notif_h + space_token(12.0);
    let media_h = 144.0 * sc;
    let card = Rect::new(x, media_y, w, media_h);
    chrome::card(p, card, pal, glass);
    chrome::heading(text, p, "Media", x + space_token(20.0), media_y + 28.0, pal);
    // The player identity is media data too (lock5): when
    // policy hides media controls it must not leak which
    // app is playing.
    let media_source_owned = if app.policy.show_media_controls {
        display_text(&app.media_source, 80, "unknown")
    } else {
        "hidden by policy".to_string()
    };
    let media_source_label = media_source_owned.as_str();
    text.draw_right(
        p,
        &text.fit(media_source_label, type_token(11.5), w - space_token(160.0)),
        x + w - space_token(20.0),
        media_y + 28.0,
        type_token(11.5),
        pal.faint,
        false,
    );
    if !app.policy.show_media_controls {
        text.draw(
            p,
            "Media controls are hidden by policy.",
            x + space_token(20.0),
            media_y + 62.0,
            type_token(13.5),
            pal.muted,
        );
    } else if app.media.is_none() {
        text.draw(
            p,
            if app.media_source.contains("unavailable") {
                "Media source unavailable (see source label above)."
            } else {
                "No media player found. Start a player and it will appear here (MPRIS)."
            },
            x + space_token(20.0),
            media_y + 68.0,
            type_token(13.5),
            pal.muted,
        );
    } else if let Some(media) = app.media.clone() {
        // Album tile with drawn note.
        let tile = Rect::new(x + space_token(20.0), media_y + 42.0, 62.0, 62.0);
        p.rounded_rect(
            tile,
            radius_token(10.0),
            app_palette(app.kind).sidebar.with_alpha(255),
        );
        p.circle(
            Point::new(tile.x() + 26.0, tile.y() + 46.0),
            7.0,
            pal.accent,
        );
        p.line(
            Point::new(tile.x() + 33.0, tile.y() + 46.0),
            Point::new(tile.x() + 33.0, tile.y() + 20.0),
            stroke::DISPLAY,
            pal.accent,
        );
        p.line(
            Point::new(tile.x() + 33.0, tile.y() + 20.0),
            Point::new(tile.x() + 46.0, tile.y() + 26.0),
            stroke::DISPLAY,
            pal.accent,
        );
        text.draw_bold(
            p,
            &text.fit(
                &display_text(&media.title, 80, "Untitled track"),
                type_token(16.0),
                (w - space_token(360.0)).max(40.0),
            ),
            x + space_token(100.0),
            media_y + 62.0,
            type_token(16.0),
            pal.ink,
        );
        text.draw(
            p,
            &text.fit(
                &media_byline(&media.artist, &media.album),
                type_token(13.0),
                (w - space_token(360.0)).max(40.0),
            ),
            x + space_token(100.0),
            media_y + 84.0,
            type_token(13.0),
            pal.muted,
        );
        // Progress.
        let bar = Rect::new(
            x + space_token(100.0),
            media_y + 94.0,
            w - space_token(100.0) - space_token(190.0),
            7.0,
        );
        p.rounded_rect(bar, 3.5, pal.chip);
        let frac = media.progress();
        if frac > 0.0 {
            p.rounded_rect(
                Rect::new(bar.x(), bar.y(), (bar.width() * frac).max(7.0), 7.0),
                3.5,
                pal.accent,
            );
        }
        text.draw(
            p,
            &format!(
                "{} / {}",
                format_media_time(media.position_secs),
                format_media_time(media.duration_secs)
            ),
            x + space_token(100.0),
            media_y + 120.0,
            type_token(12.0),
            pal.faint,
        );
        // Transport controls (drawn shapes).
        let controls_y = media_y + 48.0;
        let mut bx = x + w - space_token(20.0) - 52.0 * 3.0 - space_token(16.0);
        for (id, kind) in [("media-prev", 0), ("media-play", 1), ("media-next", 2)] {
            let r = Rect::new(bx, controls_y, 52.0, control_token(44.0));
            chrome::button(
                text,
                p,
                r,
                "",
                Btn::Normal,
                pal,
                r.contains(app.hover),
                type_token(14.0),
            );
            let c = Point::new(bx + 26.0, controls_y + 22.0);
            match kind {
                0 => {
                    p.fill_rect(Rect::new(c.x - 13.0, c.y - 9.0, 3.5, 18.0), pal.ink);
                    triangle(p, c.x + 2.0, c.y, 11.0, true, pal.ink);
                }
                2 => {
                    triangle(p, c.x - 2.0, c.y, 11.0, false, pal.ink);
                    p.fill_rect(Rect::new(c.x + 10.0, c.y - 9.0, 3.5, 18.0), pal.ink);
                }
                _ => {
                    if media.state == PlaybackState::Playing {
                        p.fill_rect(Rect::new(c.x - 9.0, c.y - 10.0, 6.0, 20.0), pal.accent);
                        p.fill_rect(Rect::new(c.x + 3.0, c.y - 10.0, 6.0, 20.0), pal.accent);
                    } else {
                        triangle(p, c.x + 1.0, c.y, 12.0, false, pal.accent);
                    }
                }
            }
            push_hit_inside(app, r, id, card);
            bx += 52.0 + space_token(8.0);
        }
        // Volume.
        let vy = media_y + 102.0;
        let plus = Rect::new(
            x + w - space_token(20.0) - 38.0,
            vy,
            38.0,
            control_token(32.0),
        );
        let minus = Rect::new(
            x + w - space_token(20.0) - 126.0,
            vy,
            38.0,
            control_token(32.0),
        );
        chrome::button(
            text,
            p,
            minus,
            "-",
            Btn::Normal,
            pal,
            minus.contains(app.hover),
            type_token(15.0),
        );
        chrome::button(
            text,
            p,
            plus,
            "",
            Btn::Normal,
            pal,
            plus.contains(app.hover),
            type_token(15.0),
        );
        // Plus drawn as shapes: the button font fit drops it.
        let pc = Point::new(plus.x() + plus.width() / 2.0, plus.y() + 16.0);
        p.line(
            Point::new(pc.x - 6.0, pc.y),
            Point::new(pc.x + 6.0, pc.y),
            stroke::GLYPH_BOLD,
            pal.ink,
        );
        p.line(
            Point::new(pc.x, pc.y - 6.0),
            Point::new(pc.x, pc.y + 6.0),
            stroke::GLYPH_BOLD,
            pal.ink,
        );
        push_hit_inside(app, minus, "vol-down", card);
        push_hit_inside(app, plus, "vol-up", card);
        text.draw_center(
            p,
            &match media.volume {
                Some(v) if v <= 100 => format!("{v}%"),
                _ => "--".into(),
            },
            x + w - space_token(20.0) - 63.0,
            vy + 21.0,
            type_token(13.0),
            pal.muted,
            true,
        );
        text.draw_right(
            p,
            "Volume",
            x + w - space_token(20.0) - 134.0,
            vy + 21.0,
            type_token(12.0),
            pal.faint,
            false,
        );
    }

    // Status + policy + accessibility.
    let sy = media_y + media_h + space_token(12.0);
    let sh = y + h - sy;
    let card = Rect::new(x, sy, w, sh);
    chrome::card(p, card, pal, glass);
    let col_w = (w - space_token(56.0)) / 2.0;
    chrome::heading(
        text,
        p,
        "System status",
        x + space_token(20.0),
        sy + 30.0,
        pal,
    );
    // Battery bar + label.
    let by = sy + 52.0 * sc;
    let batt = Rect::new(x + space_token(20.0), by, 64.0, 26.0);
    p.border(batt, radius_token(5.0), stroke::GLYPH, pal.muted);
    p.fill_rect(Rect::new(batt.x() + 66.0, by + 7.0, 4.0, 12.0), pal.muted);
    let fill_w = 60.0 * app.battery.percent.filter(|v| *v <= 100).unwrap_or(0) as f32 / 100.0;
    let fill_color = if app.battery.is_low() {
        pal.danger
    } else if app.battery.state == BatteryState::Charging {
        pal.good
    } else {
        pal.accent
    };
    if fill_w > 0.0 {
        p.rounded_rect(
            Rect::new(
                batt.x() + 2.0,
                by + 2.0,
                fill_w.max(2.0),
                control_token(22.0),
            ),
            radius_token(4.0),
            fill_color,
        );
    }
    text.draw(
        p,
        &text.fit(
            &app.battery.label(),
            type_token(13.0),
            col_w - space_token(90.0),
        ),
        x + space_token(100.0),
        by + 18.0,
        type_token(13.0),
        pal.ink,
    );
    // Network: signal bars + label.
    let ny = by + 52.0 * sc;
    for i in 0..4 {
        let bh = 6.0 + i as f32 * 5.0;
        let on = app.network.kind == NetworkKind::Wifi && i < app.network.signal_bars;
        p.rounded_rect(
            Rect::new(
                x + space_token(20.0) + i as f32 * 11.0,
                ny + 24.0 - bh,
                7.0,
                bh,
            ),
            2.0,
            if on { pal.accent } else { pal.chip },
        );
    }
    text.draw(
        p,
        &text.fit(
            &app.network.label(),
            type_token(13.0),
            col_w - space_token(80.0),
        ),
        x + space_token(72.0),
        ny + 18.0,
        type_token(13.0),
        pal.ink,
    );
    text.draw(
        p,
        &text.fit(
            &format!(
                "Battery: {}",
                display_text(&app.battery_source, 80, "unknown")
            ),
            type_token(11.5),
            col_w - space_token(8.0),
        ),
        x + space_token(20.0),
        ny + 54.0 * sc,
        type_token(11.5),
        pal.faint,
    );
    text.draw(
        p,
        &text.fit(
            &format!(
                "Network: {}",
                display_text(&app.network_source, 80, "unknown")
            ),
            type_token(11.5),
            col_w - space_token(8.0),
        ),
        x + space_token(20.0),
        ny + 72.0 * sc,
        type_token(11.5),
        pal.faint,
    );
    // Explicit logind lock request (request-only; the system
    // owns the real lock surface).
    let lock_btn = Rect::new(
        x + space_token(20.0),
        ny + 84.0 * sc,
        col_w - space_token(8.0),
        control_token(34.0),
    );
    chrome::button(
        text,
        p,
        lock_btn,
        if app.power_confirm.is_some() {
            "Confirm system lock"
        } else if app.demo && col_w < 300.0 {
            "Request system lock (demo)"
        } else if app.demo {
            "Request system lock (demo: not sent)"
        } else {
            "Request system lock (logind)"
        },
        Btn::Normal,
        pal,
        lock_btn.contains(app.hover),
        type_token(12.5),
    );
    if lock_btn.right() <= x + w && lock_btn.bottom() <= sy + sh {
        app.hits.push(lock_btn, "lock-request");
    }
    text.draw(
        p,
        "Agent API: read-only, no unlock action.",
        x + space_token(20.0),
        ny + 136.0 * sc,
        type_token(11.5),
        pal.faint,
    );

    // Policy column.
    let px = x + space_token(36.0) + col_w;
    chrome::heading(text, p, "Auto-lock policy", px, sy + 30.0, pal);
    let mut ry = sy + 42.0 * sc;
    // Idle timeout stepper.
    text.draw(
        p,
        "Lock after idle",
        px,
        ry + 21.0,
        type_token(13.0),
        pal.muted,
    );
    let minus = Rect::new(px + col_w - 158.0, ry, 36.0, control_token(32.0));
    let plus = Rect::new(px + col_w - 36.0, ry, 36.0, control_token(32.0));
    chrome::button(
        text,
        p,
        minus,
        "-",
        Btn::Normal,
        pal,
        minus.contains(app.hover),
        type_token(15.0),
    );
    chrome::button(
        text,
        p,
        plus,
        "",
        Btn::Normal,
        pal,
        plus.contains(app.hover),
        type_token(15.0),
    );
    let pc = Point::new(plus.x() + plus.width() / 2.0, plus.y() + 16.0);
    p.line(
        Point::new(pc.x - 6.0, pc.y),
        Point::new(pc.x + 6.0, pc.y),
        stroke::GLYPH_BOLD,
        pal.ink,
    );
    p.line(
        Point::new(pc.x, pc.y - 6.0),
        Point::new(pc.x, pc.y + 6.0),
        stroke::GLYPH_BOLD,
        pal.ink,
    );
    if plus.right() <= x + w && plus.bottom() <= sy + sh {
        app.hits.push(minus, "idle-prev");
        app.hits.push(plus, "idle-next");
    }
    text.draw_center(
        p,
        &app.policy.idle_label(),
        px + col_w - 79.0,
        ry + 21.0,
        type_token(13.0),
        pal.ink,
        true,
    );
    ry += row_pitch::POLICY * sc;
    for (label, on, id) in [
        (
            "Lock on suspend",
            app.policy.lock_on_suspend,
            "toggle-suspend",
        ),
        (
            "Lock on lid close",
            app.policy.lock_on_lid_close,
            "toggle-lid",
        ),
        (
            "Show media controls",
            app.policy.show_media_controls,
            "toggle-media",
        ),
        (
            "Allow user switching",
            app.policy.allow_user_switching,
            "toggle-switching",
        ),
    ] {
        text.draw(p, label, px, ry + 20.0, type_token(13.0), pal.muted);
        draw_switch(
            app,
            p,
            Rect::new(px + col_w - 52.0, ry + 2.0, 52.0, control_token(28.0)),
            on,
            pal,
        );
        let switch_rect = Rect::new(px + col_w - 52.0, ry + 2.0, 52.0, control_token(28.0));
        if switch_rect.right() <= x + w && switch_rect.bottom() <= sy + sh {
            app.hits.push(switch_rect, id);
        }
        ry += row_pitch::TOGGLE * sc;
    }
    text.draw(
        p,
        "Require credential",
        px,
        ry + 21.0,
        type_token(13.0),
        pal.muted,
    );
    let grace_label = app.policy.grace_label();
    let gw = text.width(&grace_label, type_token(12.5)) + space_token(68.0);
    let grace = Rect::new(px + col_w - gw, ry, gw, control_token(32.0));
    chrome::button(
        text,
        p,
        grace,
        &grace_label,
        Btn::Normal,
        pal,
        grace.contains(app.hover),
        type_token(12.5),
    );
    if grace.right() <= x + w && grace.bottom() <= sy + sh {
        app.hits.push(grace, "grace-cycle");
    }

    // Accessibility row across the bottom of the card.
    let ay = sy + sh - 70.0 * sc;
    p.fill_rect(
        Rect::new(
            x + space_token(20.0),
            ay - space_token(14.0),
            w - space_token(40.0),
            1.0,
        ),
        pal.border,
    );
    chrome::heading(
        text,
        p,
        "Accessibility",
        x + space_token(20.0),
        ay + 12.0,
        pal,
    );
    text.draw_right(
        p,
        "Focus starts on the credential field",
        x + w - space_token(20.0),
        ay + 12.0,
        type_token(12.0),
        pal.faint,
        false,
    );
    let mut ax = x + space_token(20.0);
    let a11y_pad = if w < breakpoint::NARROW_W {
        space_token(28.0)
    } else {
        space_token(64.0)
    };
    for (label, on, id) in [
        ("Large text", app.a11y.large_text, "a11y-large"),
        ("High contrast", app.a11y.high_contrast, "a11y-contrast"),
        ("Reduce motion", app.a11y.reduce_motion, "a11y-motion"),
        ("Announcements", app.a11y.announcements, "a11y-announce"),
    ] {
        let bw = text.width(label, type_token(12.5)) + a11y_pad;
        let r = Rect::new(ax, ay + 22.0, bw, control_token(34.0));
        if r.right() > x + w - space_token(12.0) || r.bottom() > sy + sh {
            // Exact row hits (depth2): a button that does
            // not fit the card is neither drawn nor hit.
            ax += bw + space_token(10.0);
            continue;
        }
        // Surface + centred label directly: chrome::button's
        // internal fit truncates these labels at laptop widths
        // even though the measured width fits.
        chrome::button_surface(
            p,
            r,
            if on { Btn::Selected } else { Btn::Normal },
            pal,
            chrome::BtnState {
                hover: r.contains(app.hover),
                ..Default::default()
            },
        );
        text.draw_center(
            p,
            label,
            r.center().x,
            r.center().y + 4.5,
            type_token(12.5),
            if on { pal.accent_ink } else { pal.ink },
            on,
        );
        app.hits.push(r, id);
        ax += bw + space_token(10.0);
    }
}

fn draw_switch(app: &App, p: &mut Painter, r: Rect, on: bool, pal: &Pal) {
    let _ = app;
    p.rounded_rect(
        r,
        radius_token(14.0),
        if on { pal.accent } else { pal.chip },
    );
    p.border(r, radius_token(14.0), stroke::HAIRLINE, pal.border);
    let knob_x = if on {
        r.x() + r.width() - 14.0
    } else {
        r.x() + 14.0
    };
    p.circle(Point::new(knob_x, r.y() + 14.0), 10.0, Color::WHITE);
}

/// Filled triangle pointing left or right, centered at (cx, cy).
fn triangle(p: &mut Painter, cx: f32, cy: f32, half: f32, left: bool, color: Color) {
    let dir = if left { -1.0 } else { 1.0 };
    let steps = 14;
    for i in 0..steps {
        let t = i as f32 / steps as f32;
        let x = cx - dir * half + dir * 2.0 * half * t;
        let hh = half * (1.0 - t);
        p.line(
            Point::new(x, cy - hh),
            Point::new(x, cy + hh),
            2.0 * half / steps as f32 + 0.6,
            color,
        );
    }
}

/// Opaque dialog (suite rule: dialogs never use glass).
fn draw_unlocked_dialog(app: &mut App, text: &Text, p: &mut Painter, w: f32, h: f32, pal: &Pal) {
    p.fill_rect(
        Rect::new(0.0, 0.0, w, h),
        Color::BLACK.with_alpha(scrim_alpha::LIGHT),
    );
    // Content-fit (depth2): both dimensions clamp inside
    // the frame; a clipped dialog keeps its one action
    // (Lock again) fully inside and drops body lines that
    // no longer fit instead of painting/hitting off-frame.
    let w = if w.is_finite() { w.max(0.0) } else { 0.0 };
    let h = if h.is_finite() { h.max(0.0) } else { 0.0 };
    let dw = dialog::UNLOCKED
        .width
        .min((w - space_token(dialog::EDGE_MARGIN)).max(0.0));
    let dh = dialog::UNLOCKED
        .height
        .min((h - space_token(dialog::EDGE_MARGIN)).max(0.0));
    let r = Rect::new(((w - dw) / 2.0).max(0.0), ((h - dh) / 2.0).max(0.0), dw, dh);
    app.dialog_rect = Some(r);
    p.shadow(
        r,
        radius_token(14.0),
        elevation::CARD_SM.offset(),
        elevation::CARD_SM.blur,
        Color::BLACK.with_alpha(shadow_alpha::CARD),
    );
    p.rounded_rect(
        r,
        radius_token(14.0),
        app_palette(app.kind).sidebar.with_alpha(255),
    );
    p.border(r, radius_token(14.0), stroke::GLYPH, pal.accent);
    chrome::crab_mark(
        p,
        Point::new(r.x() + 52.0, r.y() + 58.0),
        icon_token(13.0),
        pal.accent,
    );
    let verified = app.controller.phase == LockPhase::UnlockedVerified;
    text.draw_bold(
        p,
        &text.fit(
            if verified {
                "Verified by unix_chkpwd"
            } else {
                "Demo unlock accepted"
            },
            type_token(20.0),
            (dw - space_token(112.0)).max(40.0),
        ),
        r.x() + space_token(96.0),
        r.y() + 52.0,
        type_token(20.0),
        Color::WHITE,
    );
    let lines: [&str; 7] = if verified {
        [
            "The system unix_chkpwd helper verified the",
            "current user. The secure buffer was wiped.",
            "This window did not lock your session, so",
            "there is no compositor lock to release.",
            "",
            "Use Request system lock for a real logind",
            "lock. See docs/LOCK_SCREEN.md.",
        ]
    } else {
        [
            "The demo stub accepted the entry without verifying",
            "anything. No session was locked, no credential was",
            "checked, and nothing was stored.",
            "",
            "A real unlock must come from the OS authentication",
            "stack (PAM, Winlogon, loginwindow). See",
            "docs/LOCK_SCREEN.md.",
        ]
    };
    for (i, line) in lines.iter().enumerate() {
        let ly = r.y() + 82.0 + i as f32 * 20.0;
        if ly > r.bottom() - 42.0 - space_token(24.0) {
            break;
        }
        text.draw(
            p,
            &text.fit(line, type_token(13.5), (dw - space_token(112.0)).max(40.0)),
            r.x() + space_token(96.0),
            ly,
            type_token(13.5),
            Color::WHITE.with_alpha(ink_alpha::BODY),
        );
    }
    let relock_w = 150.0f32.min((dw - space_token(32.0)).max(0.0));
    let relock = Rect::new(
        r.x() + dw - space_token(16.0) - relock_w,
        (r.y() + dh - 42.0 - space_token(16.0)).max(r.y()),
        relock_w,
        control_token(42.0).min(dh.max(0.0)),
    );
    // Opaque accent button on the navy dialog.
    p.rounded_rect(relock, radius_token(9.0), pal.accent);
    text.draw_center(
        p,
        "Lock again",
        relock.x() + relock_w / 2.0,
        relock.y() + 27.0,
        type_token(15.0),
        pal.on_accent,
        true,
    );
    if relock_w >= 80.0 && relock.height() >= 24.0 {
        app.hits.push(relock, "relock");
    }
}

// ---------- args + main ----------

struct Args {
    theme: Option<ThemeKind>,
    render: Option<std::path::PathBuf>,
    demo: bool,
    auth_chkpwd: bool,
    help: bool,
    state: SeedState,
    offset_min: Option<i32>,
    now: Option<i64>,
    prefs: Option<String>,
}

fn parse_args(args: Vec<String>) -> Result<Args, String> {
    let mut a = Args {
        theme: None,
        render: None,
        demo: false,
        auth_chkpwd: false,
        help: false,
        state: SeedState::Locked,
        offset_min: None,
        now: None,
        prefs: None,
    };
    let mut seen_state = false;
    let mut seen_demo = false;
    let mut count = 0usize;
    let mut it = args.into_iter().peekable();
    // Boolean flags take no inline value; value flags refuse repeats,
    // empty values, and flag-shaped values (a following --flag is a
    // missing value, not a path/theme/state).
    fn flag(inline: &Option<String>, name: &str) -> Result<(), String> {
        match inline {
            Some(_) => Err(format!("{name} takes no value")),
            None => Ok(()),
        }
    }
    fn dup(seen: bool, name: &str) -> Result<(), String> {
        foundation::text::reject_duplicate(seen, name)
    }
    // Canonical decimal only (proof17): no `+` sign, no
    // leading zeros, no negative zero -- one spelling per
    // value, whether inline (`--now=1`) or separate.
    fn canonical_number(v: &str) -> bool {
        let digits = v.strip_prefix('-').unwrap_or(v);
        !digits.is_empty()
            && digits.chars().all(|c| c.is_ascii_digit())
            && ((digits == "0" && !v.starts_with('-')) || !digits.starts_with('0'))
    }
    while let Some(arg) = it.next() {
        count += 1;
        if count > 32 {
            return Err("too many arguments".into());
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
            // Inline values get the same strictness as
            // separate ones (proof17): `--render=--demo`
            // is a missing value, not a flag-shaped path.
            // A lone `-` and a negative number for the
            // numeric flags stay accepted, as separate.
            if v.starts_with('-')
                && v != "-"
                && !(neg && v.len() > 1 && v[1..].chars().all(|c| c.is_ascii_digit()))
            {
                return Err(format!("{name} needs a value"));
            }
            Ok(v)
        };
        match key.as_str() {
            "--help" | "-h" => {
                flag(&inline, "--help")?;
                dup(a.help, "--help")?;
                a.help = true;
            }
            "--demo" => {
                flag(&inline, "--demo")?;
                dup(seen_demo, "--demo")?;
                seen_demo = true;
                a.demo = true;
            }
            "--auth" => {
                dup(a.auth_chkpwd, "--auth")?;
                let v = value(&mut it, "--auth", false)?;
                if v != "unix-chkpwd" {
                    return Err("unknown auth backend (only unix-chkpwd)".into());
                }
                a.auth_chkpwd = true;
            }
            "--theme" => {
                dup(a.theme.is_some(), "--theme")?;
                let v = value(&mut it, "--theme", false)?;
                // Canonical spelling only (depth2): no
                // case-folded aliases for explicit config.
                a.theme = Some(match v.as_str() {
                    "light" => ThemeKind::Light,
                    "dark" => ThemeKind::Dark,
                    "glass" => ThemeKind::Glass,
                    _ => return Err("unknown theme (light|dark|glass)".into()),
                });
            }
            "--render" => {
                dup(a.render.is_some(), "--render")?;
                a.render = Some(std::path::PathBuf::from(value(&mut it, "--render", false)?));
            }
            "--state" => {
                dup(seen_state, "--state")?;
                seen_state = true;
                let v = value(&mut it, "--state", false)?;
                // Documented lowercase state names only
                // (proof17): no case-folded aliases.
                a.state = match v.as_str() {
                    "locked" => SeedState::Locked,
                    "pin" => SeedState::Pin,
                    "password" => SeedState::Password,
                    "lockout" => SeedState::Lockout,
                    "error" => SeedState::Error,
                    "unlocked" => SeedState::Unlocked,
                    _ => return Err("unknown state".into()),
                };
                a.demo = true;
            }
            "--offset-min" => {
                dup(a.offset_min.is_some(), "--offset-min")?;
                let v = value(&mut it, "--offset-min", true)?;
                if !canonical_number(&v) {
                    return Err("--offset-min needs minutes".into());
                }
                let n: i32 = v
                    .parse()
                    .map_err(|_| "--offset-min needs minutes".to_string())?;
                if !(-720..=840).contains(&n) {
                    return Err("--offset-min out of range -720..=840".into());
                }
                a.offset_min = Some(n);
            }
            "--prefs" => {
                dup(a.prefs.is_some(), "--prefs")?;
                let v = value(&mut it, "--prefs", false)?;
                // Absolute only (lock6, parity with env):
                // a relative/whitespace prefs path resolving
                // against cwd (or silently falling through
                // to defaults) is explicit-config fail-open.
                if v.trim().is_empty() || !std::path::Path::new(&v).is_absolute() {
                    return Err("--prefs must be an absolute path".into());
                }
                a.prefs = Some(v);
            }
            "--now" => {
                dup(a.now.is_some(), "--now")?;
                let v = value(&mut it, "--now", true)?;
                if !canonical_number(&v) {
                    return Err("--now needs Unix seconds".into());
                }
                let n: i64 = v
                    .parse()
                    .map_err(|_| "--now needs Unix seconds".to_string())?;
                // Bounded so civil-date conversion and seed
                // arithmetic stay in range: an i64::MAX freeze
                // time is a panic path, not a QA clock.
                if !(0..=253_402_300_799).contains(&n) {
                    return Err("--now out of range 0..=253402300799".into());
                }
                a.now = Some(n);
            }
            _ => return Err("unknown argument (try --help)".into()),
        }
    }
    if a.help && count > 1 {
        return Err("--help cannot be combined with other arguments".into());
    }
    if a.auth_chkpwd && (a.demo || a.render.is_some()) {
        return Err("--auth=unix-chkpwd cannot be combined with --demo/--state/--render".into());
    }
    if a.auth_chkpwd && a.now.is_some() {
        // A frozen clock would freeze family-gate evaluation
        // and lockout timing against the real backend.
        return Err("--now cannot be combined with --auth=unix-chkpwd".into());
    }
    if !a.demo && a.render.is_none() && a.now.is_some() {
        // Frozen clock in live mode (lock6) freezes
        // family-gate/lockout timing even without real
        // auth; --now is a demo/QA clock only.
        return Err("--now requires --demo/--state/--render".into());
    }
    if !a.demo && a.render.is_none() && a.offset_min.is_some() {
        return Err("--offset-min requires --demo/--state/--render".into());
    }
    if a.auth_chkpwd && a.offset_min.is_some() {
        // An explicit offset likewise shifts family-gate
        // evaluation (allowed hours/days) against the real
        // backend; only the discovered system offset stands.
        return Err("--offset-min cannot be combined with --auth=unix-chkpwd".into());
    }
    Ok(a)
}

const HELP: &str = "\
Crabby Lock — live lock-screen feeds (not a secure session lock)

Usage: crabby-lock [--theme light|dark|glass] [--demo]
                   [--auth=unix-chkpwd]
                   [--state locked|pin|password|error|lockout|unlocked]
                   [--offset-min N] [--now UNIX]
                   [--render out.png]

  --theme <name>   Start in Light, Dark or Glass (default: light;
                   env CRABBY_LOCK_THEME works too)
  --demo           Frozen clock, labelled sample data and demo
                   auth stub (accepts any entry, verifies
                   nothing; Simulate reject previews lockout)
  --auth=unix-chkpwd
                   Opt-in real verification of the CURRENT user
                   only via /usr/sbin/unix_chkpwd. Typed
                   characters enter a capped secure buffer,
                   wiped on submit/clear/switch/exit. Refused
                   for any other selected user. Cannot combine
                   with --demo/--state/--render, --now,
                   --offset-min or CRABBY_TZ_OFFSET_SECS.
  --state <name>   Seed a preview state (implies --demo)
  --offset-min <n> Local UTC offset in minutes (default: env
                   CRABBY_TZ_OFFSET_SECS, else system date, else UTC)
  --now <unix>     Freeze the clock at this Unix time (QA)
  --prefs <path>   Auto-lock policy/accessibility prefs file
                   (env CRABBY_LOCK_PREFS; default: Crabby
                   config directory; live mode only)
  --render <path>  Render one frame headlessly to a PNG and exit
                   (demo state; env CRABBY_LOCK_RENDER too;
                   CRABBY_LOCK_RENDER_SIZE=WxH sizes it,
                   CRABBY_LOCK_STATE=empty|error|loading|dialog
                   forces that render-only state,
                   CRABBY_LOCK_ACCENT=coral|teal|navy picks
                   the accent token)
  --help           This text

Live mode shows real feeds with source labels: /etc/passwd
users, /sys/class/power_supply battery, /proc network, Crabby
Shell notification history and MPRIS media. Sample data appears
only in demo/render. The Request system lock button asks logind
to lock (request-only; the system owns the lock surface).
Security: this window does not lock your session or grab input.
Without --auth, unlock fails closed and typed characters are
discarded (length only). See docs/LOCK_SCREEN.md.
";

/// Refuse a render destination that would be written through a symlink:
/// the destination file itself and every existing parent component must
/// be plain (macOS canonical /tmp, /var, /etc links exempt).
fn check_render_destination(path: &std::path::Path) -> Result<(), String> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err("refusing symlinked/non-regular render destination".into());
        }
        // Hardlink alias (lock4): truncating/renaming over
        // one name must not clobber the other.
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if meta.nlink() > 1 {
                return Err("refusing hardlinked render destination".into());
            }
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
                        return Err("refusing symlinked render parent".into());
                    }
                } else if !meta.is_dir() {
                    return Err("render parent is not a directory".into());
                }
            }
            // A missing component must not stop the walk: a
            // symlinked ancestor above it would otherwise be
            // missed until create_dir_all had already created
            // directories inside the link target.
            Err(_) => {}
        }
        cur = dir.parent();
    }
    Ok(())
}

fn write_render_png(dest: &std::path::Path, png: &[u8]) -> Result<(), String> {
    check_render_destination(dest)?;
    let parent = match dest.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => {
            std::fs::create_dir_all(parent).map_err(|e| format!("create render parent: {e}"))?;
            check_render_destination(dest)?;
            parent.to_path_buf()
        }
        _ => std::path::PathBuf::from("."),
    };
    // Atomic temp+rename (lock4): a failed write must not
    // destroy the previous render, and the destination is
    // never truncated through a swapped link. Temp is
    // create_new in the destination directory.
    use std::io::Write;
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let mut last_err = String::new();
    for attempt in 0..16u32 {
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp = parent.join(format!(
            ".crabby-lock-render.tmp-{}-{seq}-{attempt}",
            std::process::id()
        ));
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
            // Preserve an existing destination's mode
            // (lock5): replacing a 0600 placeholder must
            // not widen it to umask-default 0644.
            let mode = std::fs::metadata(dest)
                .map(|m| m.mode() & 0o777)
                .unwrap_or(0o644);
            options.mode(mode);
        }
        match options.open(&tmp) {
            Ok(mut file) => {
                let result = file
                    .write_all(png)
                    .and_then(|()| file.sync_all())
                    .map_err(|e| format!("write screenshot png: {e}"));
                drop(file);
                if let Err(e) = result {
                    let _ = std::fs::remove_file(&tmp);
                    return Err(e);
                }
                if let Err(e) = check_render_destination(dest) {
                    let _ = std::fs::remove_file(&tmp);
                    return Err(e);
                }
                if let Err(e) = std::fs::rename(&tmp, dest) {
                    let _ = std::fs::remove_file(&tmp);
                    return Err(format!("write screenshot png: {e}"));
                }
                return Ok(());
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                last_err = format!("write screenshot png: {e}");
                continue;
            }
            Err(e) => return Err(format!("write screenshot png: {e}")),
        }
    }
    Err(last_err)
}

/// `CRABBY_LOCK_RENDER` as a path: a non-UTF-8 value is a
/// real destination, not an unset variable (`env::var`
/// would error and silently drop the render request).
/// Only unset/empty means no render, as before.
fn render_path_from_env(
    v: Option<std::ffi::OsString>,
) -> Result<Option<std::path::PathBuf>, String> {
    // Relative env path = cwd-relative truncation target
    // (lock4); explicit CLI --render may stay relative.
    if v.as_ref()
        .is_some_and(|v| v.to_str().is_some_and(|s| !s.is_empty() && s.trim() != s))
    {
        return Err("CRABBY_LOCK_RENDER must be an absolute path".into());
    }
    match v.filter(|v| !v.is_empty()).map(std::path::PathBuf::from) {
        Some(p) if !p.is_absolute() => Err("CRABBY_LOCK_RENDER must be an absolute path".into()),
        other => Ok(other),
    }
}

/// `CRABBY_LOCK_PREFS` as a path, same non-UTF-8 rule.
/// Whitespace-only UTF-8 stays unset, as before; a
/// non-UTF-8 value is a path, never whitespace-trimmed.
fn prefs_path_from_env(
    v: Option<std::ffi::OsString>,
) -> Result<Option<std::path::PathBuf>, String> {
    if v.as_ref().is_some_and(|v| {
        v.to_str()
            .is_some_and(|s| !s.trim().is_empty() && s.trim() != s)
    }) {
        return Err("CRABBY_LOCK_PREFS must be an absolute path".into());
    }
    match v
        .filter(|v| !v.is_empty() && v.to_str().map_or(true, |s| !s.trim().is_empty()))
        .map(std::path::PathBuf::from)
    {
        Some(p) if !p.is_absolute() => Err("CRABBY_LOCK_PREFS must be an absolute path".into()),
        other => Ok(other),
    }
}

/// Whether the offset env override must be refused:
/// `--auth=unix-chkpwd` with a non-empty
/// `CRABBY_TZ_OFFSET_SECS` (the override
/// `discover_offset_min` would honour) shifts family-gate
/// evaluation against the real backend, like `--now` /
/// `--offset-min`. The value is never echoed.
fn auth_offset_env_refused(auth_chkpwd: bool, v: Option<&std::ffi::OsStr>) -> bool {
    // Any presence, even empty (lock5): a present-but-empty
    // value is invalid explicit config to offset discovery
    // and yields UTC instead of the system offset.
    auth_chkpwd && v.is_some()
}

/// Physical framebuffer geometry for a logical window size
/// and platform scale factor. A non-finite or non-positive
/// scale is not a scale (fall back to 1.0); the effective
/// scale is capped so each physical dimension is at most
/// 16384 and the total is at most 64M pixels, whatever
/// the window/scale claim. Returns
/// `(physical_w, physical_h, effective_scale)`; drawing
/// with the effective scale keeps the logical mapping
/// inside the clamped buffer.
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

/// `CRABBY_LOCK_THEME`: unset = none; present must name a
/// theme (non-UTF-8/empty/unknown is an error, lock6).
fn theme_from_env(v: Option<std::ffi::OsString>) -> Result<Option<ThemeKind>, String> {
    match v {
        None => Ok(None),
        Some(v) => match v.to_str() {
            Some("light") => Ok(Some(ThemeKind::Light)),
            Some("dark") => Ok(Some(ThemeKind::Dark)),
            Some("glass") => Ok(Some(ThemeKind::Glass)),
            _ => Err("CRABBY_LOCK_THEME must be light|dark|glass".to_string()),
        },
    }
}

fn main() {
    platform::enable_dpi_awareness();
    crabby_suite_ui::load_and_publish_density();
    let argv = match utf8_args(std::env::args_os().skip(1)) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("crabby-lock: {e}");
            std::process::exit(2);
        }
    };
    let args = match parse_args(argv) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("crabby-lock: {e}");
            std::process::exit(2);
        }
    };
    if args.help {
        print!("{HELP}");
        return;
    }
    // Present-but-invalid theme env is explicit-config
    // error (lock6), validated even when --theme wins.
    let env_theme = match theme_from_env(std::env::var_os("CRABBY_LOCK_THEME")) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("crabby-lock: {e}");
            std::process::exit(2);
        }
    };
    let kind = args.theme.or(env_theme).unwrap_or(ThemeKind::Light);
    let render = match args.render.clone() {
        Some(p) => Some(p),
        None => match render_path_from_env(std::env::var_os("CRABBY_LOCK_RENDER")) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("crabby-lock: {e}");
                std::process::exit(2);
            }
        },
    };
    let env_accent = match env_accent(std::env::var_os("CRABBY_LOCK_ACCENT")) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("crabby-lock: {e}");
            std::process::exit(2);
        }
    };
    let env_state = match env_ui_state(std::env::var_os("CRABBY_LOCK_STATE")) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("crabby-lock: {e}");
            std::process::exit(2);
        }
    };
    let env_size = match env_render_size(std::env::var_os("CRABBY_LOCK_RENDER_SIZE")) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("crabby-lock: {e}");
            std::process::exit(2);
        }
    };
    if render.is_none() && (env_state.is_some() || env_size.is_some()) {
        eprintln!(
            "crabby-lock: CRABBY_LOCK_STATE/RENDER_SIZE require --render: \
             they force screenshot-QA states and must never fake a live lock screen"
        );
        std::process::exit(2);
    }
    let demo = args.demo || render.is_some();
    if args.auth_chkpwd && demo {
        eprintln!("crabby-lock: --auth=unix-chkpwd cannot be combined with --demo/--render");
        std::process::exit(2);
    }
    if auth_offset_env_refused(
        args.auth_chkpwd,
        std::env::var_os("CRABBY_TZ_OFFSET_SECS").as_deref(),
    ) {
        eprintln!("crabby-lock: CRABBY_TZ_OFFSET_SECS cannot be combined with --auth=unix-chkpwd");
        std::process::exit(2);
    }
    let (offset_min, offset_source) = match args.offset_min {
        Some(n) => (n, OffsetSource::Explicit),
        None if demo => (-300, OffsetSource::Explicit),
        None => discover_offset_min(),
    };
    let prefs_path = if demo {
        None
    } else {
        args.prefs
            .clone()
            .filter(|v| !v.trim().is_empty())
            .map(std::path::PathBuf::from)
            .or_else(
                || match prefs_path_from_env(std::env::var_os("CRABBY_LOCK_PREFS")) {
                    Ok(p) => p,
                    Err(e) => {
                        eprintln!("crabby-lock: {e}");
                        std::process::exit(2);
                    }
                },
            )
            .or_else(default_path)
    };
    let mut app = App::new(
        kind,
        demo,
        args.auth_chkpwd,
        offset_min,
        offset_source,
        args.now,
        args.state,
        prefs_path,
    );
    // Shared appearance.accent seeds; per-app env wins.
    app.accent = env_accent.unwrap_or_else(load_shared_accent);
    if let Some(state) = env_state {
        app.ui_state = state;
    }
    let text = Text::load();

    if let Some(path) = render {
        let (w, h) = env_size.unwrap_or((1280, 820));
        let mut fb = Framebuffer::new(w, h);
        draw(&mut app, &text, &mut fb, w as f32, h as f32, 1.0);
        let png = encode_png_argb(fb.pixels(), w, h);
        if let Err(e) = write_render_png(&path, &png) {
            eprintln!("crabby-lock: {e}");
            std::process::exit(2);
        }
        println!("rendered {path:?} ({w}x{h})");
        return;
    }

    let config = WindowConfig {
        title: "Crabby Lock".into(),
        width: 1280,
        height: 820,
    };
    let mut window = match create_window(&config) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("crabby-lock: {e}");
            std::process::exit(1);
        }
    };
    window.set_min_size(900, 640);
    let (mut w, mut h) = window.size();
    // Shared frame pacing + damage: hover moves repaint/
    // present only the damaged region into a retained
    // framebuffer; everything else is a full frame. Pending
    // flags live outside the loop (see PendingRedraw) so a
    // coalesced hover can never lose a full redraw. The
    // 250ms tick cap keeps the clock, lockout countdown,
    // shake, entry-idle wipe and feed refresh live without
    // the old full repaint every tick.
    let mut pacer = chrome::motion::frame_pacer();
    pacer.request_redraw();
    let mut damage = DamageSet::new();
    let mut fb = Framebuffer::new(1, 1);
    let mut pending = PendingRedraw::default();
    pending.request_full();
    let mut last_second = app.time.now_unix();
    let mut hover_last_tick = Instant::now();
    let mut hover_prev = app.hover;
    loop {
        // Advance hover fades; while animating damage the
        // neighbourhood around the old/new pointer (same
        // rect as MouseMove, same modal gate) and cap the
        // wait at the frame interval.
        let hover_animating = app
            .hover_fades
            .tick(hover_last_tick.elapsed().as_secs_f32());
        hover_last_tick = Instant::now();
        if hover_animating && app.controller.phase == LockPhase::Locked {
            for pt in [hover_prev, app.hover] {
                damage.add_rect(DamageRect::new(
                    (pt.x - 280.0).clamp(-32768.0, 32768.0) as i32,
                    (pt.y - 48.0).clamp(-32768.0, 32768.0) as i32,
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
        if hover_animating {
            wait = wait.min(chrome::motion::FRAME_INTERVAL);
        }
        match window.next_event(wait) {
            Some(Event::Close) => {
                app.persist_prefs();
                break;
            }
            Some(Event::Resize { width, height }) => {
                if width != w || height != h {
                    w = width;
                    h = height;
                    // Geometry transition (depth2): hit
                    // geometry is for the old size and a
                    // typed credential does not survive the
                    // surface changing under the typist.
                    app.surface_transition_wipe();
                }
                pending.request_full();
            }
            Some(Event::Focus(false)) => {
                // Focus loss (depth2): wipe the entry and
                // cancel armed press/confirm state.
                app.surface_transition_wipe();
                pending.request_full();
            }
            Some(Event::PointerLeave) => {
                app.pressed = None;
            }
            Some(Event::ScaleChanged { .. }) => {
                app.pressed = None;
                app.power_confirm = None;
                pending.request_full();
            }
            Some(Event::MouseMove { x, y, .. }) => {
                let old = app.hover;
                hover_prev = old;
                app.hover = Point::new(x as f32, y as f32);
                // Hover damage is suppressed under the modal
                // unlocked dialog: a clipped repaint must
                // never paint panel hover over it.
                if app.controller.phase == LockPhase::Locked {
                    for pt in [old, app.hover] {
                        damage.add_rect(DamageRect::new(
                            (pt.x - 280.0).clamp(-32768.0, 32768.0) as i32,
                            (pt.y - 48.0).clamp(-32768.0, 32768.0) as i32,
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
                modifiers,
            }) => {
                // Press arms only (depth2); release on the
                // same target activates.
                app.press(Point::new(x as f32, y as f32), modifiers);
                pending.request_full();
            }
            Some(Event::MouseUp {
                x,
                y,
                button: MouseButton::Left,
                modifiers,
            }) => {
                app.release(Point::new(x as f32, y as f32), modifiers);
                pending.request_full();
            }
            Some(Event::MouseDown { .. }) | Some(Event::MouseUp { .. }) => {
                // Non-left buttons never arm or activate.
                app.pressed = None;
            }
            Some(Event::Wheel { .. }) => {
                // No scrollable surface: wheel deltas (finite
                // or forged) move nothing and arm nothing.
            }
            Some(Event::Text(s)) => {
                app.handle_text(&s);
                pending.request_full();
            }
            Some(Event::Key {
                key,
                pressed: true,
                modifiers,
            }) => {
                // Chord guard (depth2): Ctrl/Alt/Meta chords
                // (Ctrl+Enter, Alt+Tab, Cmd+Escape…) are not
                // lock-screen keys and must not submit,
                // switch user or clear/relock.
                if !(modifiers.ctrl || modifiers.alt || modifiers.meta) {
                    match key {
                        PKey::Backspace => {
                            if app.controller.phase == LockPhase::Locked {
                                app.controller.entry_backspace();
                                // Editing activity (lock8): same-
                                // length retype gets a fresh idle
                                // window, not the old deadline.
                                app.entry_idle = None;
                            }
                        }
                        PKey::Enter => {
                            if app.controller.phase == LockPhase::Locked {
                                app.submit();
                            }
                        }
                        PKey::Escape => {
                            if app.controller.phase != LockPhase::Locked {
                                app.activate("relock");
                            } else {
                                let had_entry = !app.controller.entry.is_empty();
                                app.controller.entry_clear();
                                app.entry_idle = None;
                                app.shake_started = None;
                                app.pressed = None;
                                app.power_confirm = None;
                                if had_entry {
                                    app.controller.announcement =
                                        "Entry cleared. Type to enter again.".into();
                                    app.status = "Entry cleared; nothing was submitted.".into();
                                }
                            }
                        }
                        PKey::Tab => {
                            if app.controller.phase == LockPhase::Locked
                                && app.policy.allow_user_switching
                                && !app.controller.users.is_empty()
                            {
                                // Shift+Tab steps backwards (exact
                                // direction, not forward alias).
                                let len = app.controller.users.len();
                                let next = if modifiers.shift {
                                    (app.controller.selected % len + len - 1) % len
                                } else {
                                    app.controller.selected.saturating_add(1) % len
                                };
                                app.activate(&format!("user:{next}"));
                            }
                        }
                        _ => {}
                    }
                }
                pending.request_full();
            }
            _ => {}
        }
        if app.tick() {
            pending.request_full();
        }
        // Clock, media progress and lockout countdown move
        // with the second; the shake animates sub-second.
        let now = app.time.now_unix();
        if now != last_second {
            last_second = now;
            pending.request_full();
        }
        if app
            .shake_started
            .is_some_and(|t| t.elapsed() < Duration::from_millis(SHAKE_DURATION_MS + 240))
        {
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
}
#[cfg(test)]
mod lock_ui_tests {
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
            let pal = lock_pal(kind, AccentChoice::Coral);
            assert_eq!(pal.accent, app.accent);
            assert_eq!(pal.accent_ink, app.accent_ink);
            assert_eq!(pal.ink, app.ink);
            assert_eq!(pal.border, app.line);
            assert_eq!(pal.selected, app.teal_soft);
            // Navy accent ink is palette ink, never the sidebar.
            let navy = lock_pal(kind, AccentChoice::Navy);
            assert_eq!(navy.accent, app.sidebar);
            assert_eq!(navy.accent_ink, app.ink);
            let teal = lock_pal(kind, AccentChoice::Teal);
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
        assert!(desktop.panel_h <= 980.0);
        assert!(desktop.panel_y + desktop.panel_h <= desktop.status_bar.y());
        let laptop = layout_content(1366.0, 768.0);
        assert!(laptop.sidebar.is_some());
        assert!(laptop.content_w > 1000.0);
        assert!(laptop.status_bar.bottom() <= 768.0);
        assert!(laptop.panel_y + laptop.panel_h <= laptop.status_bar.y());
        for r in laptop.nav {
            assert!(r.right() <= 300.0);
        }
        let narrow = layout_content(900.0, 640.0);
        assert!(narrow.sidebar.is_none());
        assert!(narrow.content_w <= 900.0);
    }

    #[test]
    fn full_redraw_survives_coalesced_hover_damage() {
        let mut pending = PendingRedraw::default();
        pending.invalidate_region();
        assert!(pending.dirty && !pending.full);
        pending.request_full();
        pending.invalidate_region();
        assert!(
            pending.dirty && pending.full,
            "hover must not downgrade full"
        );
        pending.clear_after_present();
        assert!(!pending.dirty && !pending.full);
    }

    #[test]
    fn preview_cache_invalidation() {
        use crabby_lock::time::OffsetSource;
        let mut app = App::new(
            ThemeKind::Dark,
            true,
            false,
            -300,
            OffsetSource::Explicit,
            None,
            SeedState::Locked,
            None,
        );
        let first = app.cached_previews();
        assert_eq!(first.len(), 3);
        assert!(app.preview_cache.is_some());
        // Privacy tightening must not serve looser previews.
        app.policy.privacy = NotificationPrivacy::HideAll;
        let hidden = app.cached_previews();
        assert!(hidden.iter().all(|p| p.title.is_none() && p.body.is_none()));
        // Feed replacement bumps the generation key.
        app.feed_generation = app.feed_generation.wrapping_add(1);
        let _ = app.cached_previews();
        assert_eq!(
            app.preview_cache.as_ref().map(|(gen, _, _)| *gen),
            Some(app.feed_generation)
        );
    }
}

#[cfg(test)]
mod args_tests {
    use super::{check_render_destination, parse_args};
    fn p(v: &[&str]) -> Result<super::Args, String> {
        parse_args(v.iter().map(|s| s.to_string()).collect())
    }
    #[test]
    fn strict_args() {
        assert!(p(&[]).is_ok());
        assert!(p(&["--demo", "--theme", "dark", "--render", "x.png"]).is_ok());
        assert!(p(&["--state", "pin"]).is_ok());
        assert!(p(&["--auth=unix-chkpwd"]).is_ok());
        assert!(p(&["--auth", "unix-chkpwd"]).is_ok());
        assert!(p(&["--demo", "--offset-min", "-300", "--now", "0"]).is_ok());
        for bad in [
            vec!["--theme", "dark", "--theme", "light"],
            vec!["--render", "a.png", "--render", "b.png"],
            vec!["--demo", "--demo"],
            vec!["--state", "locked", "--state", "pin"],
            vec!["--help", "--demo"],
            vec!["--demo=x"],
            vec!["--render", "--demo"],
            vec!["--render="],
            vec!["--theme="],
            vec!["--offset-min", "9999"],
            vec!["--now", "-1"],
            vec!["--now", "253402300800"],
            vec!["--now", "9223372036854775807"],
            vec!["--state", "locked", "--demo", "--demo"],
            vec!["--bogus"],
            vec!["--prefs", "a", "--prefs", "b"],
            vec!["--auth=pam"],
            vec!["--auth=unix-chkpwd", "--demo"],
            vec!["--auth=unix-chkpwd", "--render", "x.png"],
            vec!["--auth=unix-chkpwd", "--auth=unix-chkpwd"],
        ] {
            assert!(p(&bad).is_err(), "{bad:?}");
        }
    }
    #[test]
    fn symlinked_render_destination_refused() {
        let base =
            std::env::temp_dir().join(format!("crabby-lock-render-guard-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("real")).unwrap();
        std::fs::write(base.join("real/victim.png"), b"keep").unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(base.join("real/victim.png"), base.join("link.png"))
                .unwrap();
            std::os::unix::fs::symlink(base.join("real"), base.join("linkdir")).unwrap();
            assert!(check_render_destination(&base.join("link.png")).is_err());
            assert!(check_render_destination(&base.join("linkdir/new.png")).is_err());
            // A not-yet-created subdirectory must not stop the
            // ancestor walk before the symlinked component.
            assert!(
                check_render_destination(&base.join("linkdir/newsub/new.png")).is_err(),
                "symlinked ancestor above a missing directory still refuses"
            );
            assert_eq!(
                std::fs::read(base.join("real/victim.png")).unwrap(),
                b"keep"
            );
        }
        assert!(check_render_destination(&base.join("real/new.png")).is_ok());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn pin_pad_cannot_enter_after_demo_unlock() {
        use super::{App, SeedState};
        use crabby_lock::time::OffsetSource;
        let mut app = App::new(
            ui::ThemeKind::Light,
            true,
            false,
            -300,
            OffsetSource::Explicit,
            None,
            SeedState::Unlocked,
            None,
        );
        app.activate("pin:1");
        assert_eq!(app.controller.entry.len(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn family_gate_non_utf8_path_fails_closed_not_open() {
        use std::os::unix::ffi::OsStringExt;
        let path = std::ffi::OsString::from_vec(b"/nonexistent/gate-\xff".to_vec());
        let (gate, error) = super::family_gate_from_path(Some(path));
        assert!(gate.is_none());
        assert!(error.is_some(), "configured gate must not vanish");
        let (gate, error) = super::family_gate_from_path(None);
        assert!(gate.is_none() && error.is_none());
    }

    #[test]
    fn prefs_load_apply_save_live_only() {
        use super::{App, SeedState, DEMO_NOW_UNIX};
        use crabby_lock::model::NotificationPrivacy;
        use crabby_lock::persist::LockPrefs;
        use crabby_lock::time::OffsetSource;
        let dir =
            std::env::temp_dir().join(format!("crabby-lock-prefs-main-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("lock-prefs.txt");
        let mut prefs = LockPrefs::default();
        prefs.policy.idle_minutes = Some(5);
        prefs.policy.privacy = NotificationPrivacy::HideAll;
        prefs.accessibility.large_text = true;
        prefs.save_to(&path).unwrap();
        let mut app = App::new(
            ui::ThemeKind::Light,
            false,
            false,
            0,
            OffsetSource::Explicit,
            Some(DEMO_NOW_UNIX),
            SeedState::Locked,
            Some(path.clone()),
        );
        assert_eq!(app.policy.idle_minutes, Some(5));
        assert_eq!(app.policy.privacy, NotificationPrivacy::HideAll);
        assert!(app.a11y.large_text);
        // Policy changes require unlock in live mode.
        app.controller.phase = crabby_lock::model::LockPhase::UnlockedVerified;
        app.activate("toggle-suspend");
        let saved = LockPrefs::load_from(&path);
        assert_eq!(saved.policy.lock_on_suspend, app.policy.lock_on_suspend);
        assert_eq!(saved.policy.idle_minutes, Some(5));
        let demo_app = App::new(
            ui::ThemeKind::Light,
            true,
            false,
            -300,
            OffsetSource::Explicit,
            None,
            SeedState::Locked,
            Some(path.clone()),
        );
        assert!(demo_app.prefs_path.is_none());
        assert!(!demo_app.a11y.large_text);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn kind_toggle_and_pin_pad_refuse_unconfigured_method() {
        use super::{App, SeedState};
        use crabby_lock::model::{ConfiguredMethods, CredentialKind};
        let mut app = App::new(
            ui::ThemeKind::Light,
            true,
            false,
            -300,
            crabby_lock::time::OffsetSource::Explicit,
            None,
            SeedState::Locked,
            None,
        );
        // Simulate the live enforced policy: password only.
        app.controller
            .set_configured_methods(ConfiguredMethods::from_tokens(["password"]));
        assert_eq!(app.controller.entry.kind(), CredentialKind::Password);
        app.activate("kind-toggle");
        assert_eq!(app.controller.entry.kind(), CredentialKind::Password);
        assert!(app.status.contains("PIN entry is not configured"));
        app.activate("pin:1");
        assert_eq!(app.controller.entry.len(), 0);
    }
}

/// Collect argv as UTF-8 strings. `std::env::args()` panics
/// (rc101) on a non-UTF8 argument; a usage error is the honest
/// refusal, so collect via `args_os` and convert explicitly.
fn utf8_args<I: Iterator<Item = std::ffi::OsString>>(args: I) -> Result<Vec<String>, String> {
    args.map(|a| {
        a.into_string()
            .map_err(|_| "argument is not valid UTF-8".to_string())
    })
    .collect()
}

#[cfg(test)]
mod utf8_args_tests {
    use super::utf8_args;
    use std::ffi::OsString;

    #[test]
    fn valid_utf8_args_pass_through() {
        let got = utf8_args([OsString::from("--help"), OsString::from("x")].into_iter()).unwrap();
        assert_eq!(got, vec!["--help".to_string(), "x".to_string()]);
    }

    #[cfg(unix)]
    #[test]
    fn non_utf8_arg_refused_not_panicked() {
        use std::os::unix::ffi::OsStringExt;
        let bad = OsString::from_vec(vec![0xff, 0xfe]);
        assert!(utf8_args([OsString::from("ok"), bad].into_iter()).is_err());
    }
}

#[cfg(test)]
mod proof5_args_tests {
    use super::parse_args;
    #[test]
    fn proof5_chkpwd_refuses_frozen_clock() {
        let args = vec![
            "--auth=unix-chkpwd".to_string(),
            "--now".to_string(),
            "1000".to_string(),
        ];
        assert!(parse_args(args).is_err(), "frozen clock in real auth mode");
    }
}
#[cfg(test)]
mod proof5_policy_tests {
    #[test]
    fn proof5_locked_live_policy_controls_refuse() {
        use super::{App, SeedState, DEMO_NOW_UNIX};
        use crabby_lock::time::OffsetSource;
        let mut app = App::new(
            ui::ThemeKind::Light,
            false,
            false,
            0,
            OffsetSource::Explicit,
            Some(DEMO_NOW_UNIX),
            SeedState::Locked,
            None,
        );
        let before = app.policy.clone();
        for id in [
            "privacy-cycle",
            "idle-next",
            "toggle-suspend",
            "toggle-lid",
            "grace-cycle",
            "toggle-switching",
        ] {
            app.activate(id);
        }
        // Privacy starts at the enforced policy value (HideAll
        // restrictive default when no Settings policy file is
        // present); locked controls must not move it.
        assert_eq!(app.policy.privacy, before.privacy);
        assert_eq!(app.policy.idle_minutes, before.idle_minutes);
        assert_eq!(app.policy.lock_on_suspend, before.lock_on_suspend);
        assert_eq!(app.policy.lock_on_lid_close, before.lock_on_lid_close);
        assert_eq!(app.policy.grace_secs, before.grace_secs);
        assert_eq!(app.policy.allow_user_switching, before.allow_user_switching);
    }
}

#[cfg(test)]
mod proof5_tests {
    #[test]
    fn proof5_refused_policy_click_does_not_rewrite_prefs() {
        use super::{App, SeedState, DEMO_NOW_UNIX};
        use crabby_lock::persist::LockPrefs;
        use crabby_lock::time::OffsetSource;
        let dir =
            std::env::temp_dir().join(format!("crabby-lock-proof5-prefs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("lock-prefs.txt");
        LockPrefs::default().save_to(&path).unwrap();
        let mut app = App::new(
            ui::ThemeKind::Light,
            false,
            false,
            0,
            OffsetSource::Explicit,
            Some(DEMO_NOW_UNIX),
            SeedState::Locked,
            Some(path.clone()),
        );
        // External change after startup; a refused click while
        // locked must not overwrite it with stale in-memory prefs.
        let mut external = LockPrefs::default();
        external.policy.idle_minutes = Some(7);
        external.save_to(&path).unwrap();
        let before = std::fs::read(&path).unwrap();
        app.activate("privacy-cycle");
        assert_eq!(
            std::fs::read(&path).unwrap(),
            before,
            "refused click rewrote prefs"
        );
        // An unknown a11y id is likewise not a prefs change.
        app.activate("a11y-bogus");
        assert_eq!(std::fs::read(&path).unwrap(), before);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod proof17_tests {
    fn p(v: &[&str]) -> Result<super::Args, String> {
        super::parse_args(v.iter().map(|s| s.to_string()).collect())
    }

    #[test]
    fn proof17_args_refuse_inline_flag_values_and_noncanonical_numbers() {
        // Canonical forms stay accepted.
        for good in [
            vec!["--render=x.png"],
            vec!["--demo", "--offset-min=60"],
            vec!["--demo", "--offset-min=-60"],
            vec!["--demo", "--offset-min=0"],
            vec!["--demo", "--now=1"],
            vec!["--state=locked"],
        ] {
            assert!(p(&good).is_ok(), "canonical {good:?} refused");
        }
        // Inline values get the same strictness as separate
        // ones: a flag-shaped render path is a missing
        // value, numbers are canonical decimal (no sign
        // padding, leading zeros or negative zero), and
        // state names are the documented lowercase forms.
        let mut accepted = Vec::new();
        for bad in [
            vec!["--render=--demo"],
            vec!["--offset-min=+60"],
            vec!["--offset-min=060"],
            vec!["--offset-min=-0"],
            vec!["--now=0001"],
            vec!["--state=LOCKED"],
        ] {
            if p(&bad).is_ok() {
                accepted.push(bad);
            }
        }
        assert!(
            accepted.is_empty(),
            "non-canonical args accepted: {accepted:?}"
        );
    }
}

#[cfg(test)]
mod proof23_tests {
    #[test]
    fn proof23_offset_below_minus_twelve_hours_refused() {
        let p = |v: &[&str]| super::parse_args(v.iter().map(|s| s.to_string()).collect());
        assert!(p(&["--offset-min", "-800"]).is_err());
        assert!(p(&["--demo", "--offset-min", "-720"]).is_ok());
        assert!(p(&["--demo", "--offset-min", "840"]).is_ok());
    }
}

#[cfg(test)]
mod audit_fix_tests {
    fn p(v: &[&str]) -> Result<super::Args, String> {
        super::parse_args(v.iter().map(|s| s.to_string()).collect())
    }

    #[test]
    fn cli_errors_never_echo_supplied_values() {
        // A mistyped secret on the command line must not be
        // reflected into stderr/logs by the usage error.
        let secret = "s3cr3t-sentinel";
        for bad in [
            vec![secret],
            vec!["--theme", secret],
            vec!["--auth", secret],
            vec!["--state", secret],
            vec!["--offset-min", secret],
            vec!["--offset-min", "9999"],
            vec!["--now", secret],
            vec!["--now", "253402300800"],
        ] {
            let err = p(&bad).err().expect("must refuse");
            assert!(!err.contains(secret), "{bad:?} echoed value: {err}");
            assert!(!err.contains("9999"), "{bad:?} echoed value: {err}");
            assert!(!err.contains("253402300800"), "{bad:?} echoed value: {err}");
        }
        let inline = format!("--demo={secret}");
        let err = p(&[inline.as_str()]).err().expect("must refuse");
        assert!(!err.contains(secret), "inline value echoed: {err}");
    }

    #[test]
    fn auth_refuses_offset_min_and_env_override() {
        assert!(p(&["--auth=unix-chkpwd", "--offset-min", "60"]).is_err());
        assert!(p(&["--offset-min=60", "--auth=unix-chkpwd"]).is_err());
        assert!(p(&["--auth=unix-chkpwd"]).is_ok());
        assert!(p(&["--demo", "--offset-min", "60"]).is_ok());
        // Lock6: frozen clock/offset refused in live mode.
        assert!(p(&["--offset-min", "60"]).is_err());
        assert!(p(&["--now", "0"]).is_err());
        use std::ffi::OsStr;
        assert!(super::auth_offset_env_refused(
            true,
            Some(OsStr::new("3600"))
        ));
        assert!(super::auth_offset_env_refused(true, Some(OsStr::new(""))));
        assert!(!super::auth_offset_env_refused(true, None));
        assert!(!super::auth_offset_env_refused(
            false,
            Some(OsStr::new("3600"))
        ));
    }

    #[cfg(unix)]
    #[test]
    fn env_render_and_prefs_paths_honour_non_utf8() {
        use std::os::unix::ffi::OsStringExt;
        let render = std::ffi::OsString::from_vec(b"/tmp/out-\xff.png".to_vec());
        assert_eq!(
            super::render_path_from_env(Some(render.clone())),
            Ok(Some(std::path::PathBuf::from(render)))
        );
        assert_eq!(super::render_path_from_env(Some("".into())), Ok(None));
        assert_eq!(super::render_path_from_env(None), Ok(None));
        assert!(super::render_path_from_env(Some("rel.png".into())).is_err());
        let prefs = std::ffi::OsString::from_vec(b"/tmp/prefs-\xff.txt".to_vec());
        assert_eq!(
            super::prefs_path_from_env(Some(prefs.clone())),
            Ok(Some(std::path::PathBuf::from(prefs)))
        );
        assert_eq!(super::prefs_path_from_env(Some("  ".into())), Ok(None));
        assert_eq!(super::prefs_path_from_env(None), Ok(None));
        assert!(super::prefs_path_from_env(Some("rel.txt".into())).is_err());
    }

    #[test]
    fn framebuffer_geometry_validates_scale_and_clamps() {
        assert_eq!(
            super::framebuffer_geometry(1280, 820, 2.0),
            (2560, 1640, 2.0)
        );
        for bad in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY, 0.0, -2.0] {
            assert_eq!(
                super::framebuffer_geometry(1280, 820, bad),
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
            let (pw, ph, eff) = super::framebuffer_geometry(w, h, scale);
            assert!((1..=16384).contains(&pw), "{w}x{h}@{scale} -> {pw}x{ph}");
            assert!((1..=16384).contains(&ph), "{w}x{h}@{scale} -> {pw}x{ph}");
            assert!(
                u64::from(pw) * u64::from(ph) <= 64 * 1024 * 1024,
                "{w}x{h}@{scale} -> {pw}x{ph} over pixel cap"
            );
            assert!(eff.is_finite() && eff > 0.0, "effective scale {eff}");
        }
    }

    #[test]
    fn locked_a11y_change_never_persists_on_close_or_later_change() {
        use super::{App, SeedState, DEMO_NOW_UNIX};
        use crabby_lock::model::LockPhase;
        use crabby_lock::persist::LockPrefs;
        use crabby_lock::time::OffsetSource;
        let dir =
            std::env::temp_dir().join(format!("crabby-lock-audit-prefs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("lock-prefs.txt");
        LockPrefs::default().save_to(&path).unwrap();
        let before = std::fs::read(&path).unwrap();
        let mut app = App::new(
            ui::ThemeKind::Light,
            false,
            false,
            0,
            OffsetSource::Explicit,
            Some(DEMO_NOW_UNIX),
            SeedState::Locked,
            Some(path.clone()),
        );
        // Unauthenticated toggles apply to the session...
        app.activate("a11y-announce");
        app.activate("a11y-contrast");
        assert!(!app.a11y.announcements && app.a11y.high_contrast);
        // ...but Close (persist_prefs while locked) writes
        // nothing.
        app.persist_prefs();
        assert_eq!(std::fs::read(&path).unwrap(), before);
        // An authorized change to a different field persists
        // that field only; the locked toggles are not
        // ratified by it.
        app.controller.phase = LockPhase::UnlockedVerified;
        app.activate("a11y-large");
        let saved = LockPrefs::load_from(&path);
        assert!(saved.accessibility.large_text, "authorized change lost");
        assert!(
            saved.accessibility.announcements,
            "locked announcements-off persisted"
        );
        assert!(
            !saved.accessibility.high_contrast,
            "locked contrast persisted"
        );
        // Relock, toggle again, Close: still nothing new.
        app.controller.phase = LockPhase::Locked;
        app.activate("a11y-motion");
        let before_close = std::fs::read(&path).unwrap();
        app.persist_prefs();
        assert_eq!(std::fs::read(&path).unwrap(), before_close);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod lock4_tests {
    #[test]
    fn overlong_paste_clears_never_truncates() {
        use super::{App, SeedState};
        use crabby_lock::time::OffsetSource;
        let mut app = App::new(
            ui::ThemeKind::Light,
            true,
            false,
            -300,
            OffsetSource::Explicit,
            None,
            SeedState::Password,
            None,
        );
        app.handle_text(&"x".repeat(200));
        assert_eq!(app.controller.entry.len(), 0);
        assert!(app.status.contains("too long"));
        app.handle_text("hunter2");
        assert_eq!(app.controller.entry.len(), 7);
    }

    #[cfg(unix)]
    #[test]
    fn render_refuses_hardlink_and_writes_atomically() {
        let dir = std::env::temp_dir().join(format!("crabby-lock-render4-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let victim = dir.join("victim.txt");
        std::fs::write(&victim, b"keep").unwrap();
        let dest = dir.join("out.png");
        std::fs::hard_link(&victim, &dest).unwrap();
        assert!(super::write_render_png(&dest, b"png").is_err());
        assert_eq!(std::fs::read(&victim).unwrap(), b"keep");
        std::fs::remove_file(&dest).unwrap();
        super::write_render_png(&dest, b"png").unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), b"png");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod lock6_tests {
    #[test]
    fn explicit_config_fails_closed() {
        let p = |v: &[&str]| super::parse_args(v.iter().map(|s| s.to_string()).collect());
        assert!(p(&["--prefs", "relative/prefs.txt"]).is_err());
        assert!(p(&["--prefs", "   "]).is_err());
        assert!(p(&["--prefs", "/tmp/prefs.txt"]).is_ok());
        assert!(super::theme_from_env(Some("bogus".into())).is_err());
        assert!(super::theme_from_env(Some("".into())).is_err());
        assert!(super::theme_from_env(None).unwrap().is_none());
        let (gate, err) =
            super::family_gate_from_path_quiet(Some(std::ffi::OsString::new()), false);
        assert!(
            gate.is_none() && err.is_some(),
            "empty gate path fails closed"
        );
    }
    #[test]
    fn hover_fade_fill_alpha_and_slot_behaviour() {
        // hover_fill scales alpha only.
        assert_eq!(super::hover_fill(super::Color::WHITE, 1.0).a, 255);
        assert_eq!(super::hover_fill(super::Color::WHITE, 0.5).a, 128);
        assert_eq!(super::hover_fill(super::Color::WHITE, 0.0).a, 0);
        // A partial tick lands strictly between rest and full.
        let fades = super::HoverFades::new(false);
        assert_eq!(fades.fade((0, 1), true), 0.0);
        assert!(fades.tick(0.016));
        let v = fades.fade((0, 1), true);
        assert!(v > 0.0 && v < 1.0, "{v}");
        // Reduced motion snaps straight to full.
        let reduced = super::HoverFades::new(true);
        assert_eq!(reduced.fade((1, 0), true), 1.0);
    }

    #[test]
    fn shadow_alpha_levels_pinned() {
        assert_eq!(super::shadow_alpha::FLOATING, 36);
        assert_eq!(super::shadow_alpha::CARD, 80);
    }

    #[test]
    fn scrim_wash_alpha_levels_pinned() {
        assert_eq!(super::wash_alpha::SURFACE, 120);
        assert_eq!(super::wash_alpha::TINT_STRONG, 40);
        assert_eq!(super::wash_alpha::WARN, 46);
        assert_eq!(super::wash_alpha::TINT, 36);
        assert_eq!(super::scrim_alpha::LIGHT, 90);
    }

    #[test]
    fn type_token_identity_and_token_equality() {
        use crabby_suite_ui::type_scale as ts;
        // Nominal sizes preserved exactly (token + offset).
        for nominal in [
            11.0, 12.0, 13.0, 13.5, 14.0, 15.0, 16.0, 17.0, 26.0, 32.0, 40.0,
        ] {
            assert_eq!(super::type_token(nominal), nominal);
        }
        // Exact token sizes name their token.
        assert_eq!(super::type_token(11.0), ts::MICRO);
        assert_eq!(super::type_token(12.0), ts::CAPTION);
        assert_eq!(super::type_token(13.5), ts::BODY_SM);
        assert_eq!(super::type_token(14.0), ts::BODY);
        assert_eq!(super::type_token(16.0), ts::TITLE);
        assert_eq!(super::type_token(32.0), ts::DISPLAY);
        // Invalid sizes fail closed.
        assert_eq!(super::type_token(f32::NAN), 0.0);
        assert_eq!(super::type_token(0.0), 0.0);
        assert_eq!(super::type_token(-12.0), 0.0);
    }

    #[test]
    fn space_token_offset_preserves_nominal_and_scales() {
        // Lock call sites use the per-app copy of the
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
        assert_eq!(super::border_alpha::KEYLINE, 170);
        assert_eq!(super::border_alpha::CHIP, 150);
        assert_eq!(super::border_alpha::STANDARD, 160);
        assert_eq!(super::ink_alpha::STRONG, 200);
        assert_eq!(super::border_alpha::RING, 200);
        assert_eq!(super::border_alpha::RING_SOFT, 120);
        assert_eq!(super::ink_alpha::BODY, 205);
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
        for (level, offset_y, blur) in [
            (elevation::FIELD, 3.0, 8.0),
            (elevation::CARD_SM, 6.0, 16.0),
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
        for nominal in [9.0, 13.0] {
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
        assert_eq!(stroke::GLYPH, 1.6);
        assert_eq!(stroke::EMPHASIS, 1.8);
        assert_eq!(stroke::FOCUS, 2.0);
        assert_eq!(stroke::GLYPH_BOLD, 2.2);
        assert_eq!(stroke::CHECK, 2.4);
        assert_eq!(stroke::DISPLAY, 3.0);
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
        assert_eq!(breakpoint::CONTENT_WIDE_W, 1200.0);
        assert_eq!(breakpoint::LABEL_W, 520.0);
        assert_eq!(breakpoint::NARROW_W, 640.0);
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
        assert_eq!(dialog::UNLOCKED.width, 520.0);
        assert_eq!(dialog::UNLOCKED.height, 248.0);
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
        assert_eq!(panel_size::PANEL_MAX_H, 980.0);
        assert_eq!(panel_size::CREDENTIAL_W, 560.0);
        assert_eq!(panel_size::CREDENTIAL_W_MIN, 420.0);
        assert_eq!(panel_size::CREDENTIAL_W_MAX, 540.0);
        assert_eq!(panel_size::PIN_PANEL_W, 328.0);
        assert_eq!(panel_size::STATE_H, 220.0);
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
        assert_eq!(row_pitch::PREVIEW, 50.0);
        assert_eq!(row_pitch::POLICY, 36.0);
        assert_eq!(row_pitch::TOGGLE, 32.0);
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
        for nominal in [22.0, 24.0, 26.0, 28.0, 32.0, 34.0, 36.0, 42.0, 44.0, 48.0] {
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
mod lock8_tests {
    use super::*;

    fn demo_app(seed: SeedState) -> App {
        App::new(
            ThemeKind::Light,
            true,
            false,
            -300,
            OffsetSource::Explicit,
            None,
            seed,
            None,
        )
    }

    #[test]
    fn display_text_sanitises_caps_and_falls_back() {
        assert_eq!(display_text("Al\u{202e}ice\u{200b}", 48, "?"), "Alice");
        assert_eq!(display_text("\u{202e}\u{200b}", 48, "User 1"), "User 1");
        assert_eq!(display_text(&"x".repeat(200), 10, "?").chars().count(), 10);
        assert_eq!(media_byline("\u{202e}", ""), "Unknown artist");
        assert_eq!(media_byline("Artist", "\u{200b}"), "Artist");
        assert_eq!(media_byline("Artist", "Album"), "Artist · Album");
    }

    #[test]
    fn switch_chips_always_include_selected() {
        assert_eq!(switch_user_indices(3, 2), vec![0, 1, 2]);
        assert_eq!(switch_user_indices(9, 1), vec![0, 1, 2, 3]);
        assert_eq!(switch_user_indices(9, 7), vec![0, 1, 2, 7]);
        assert_eq!(switch_user_indices(0, 0), Vec::<usize>::new());
    }

    #[test]
    fn sidebar_battery_label_is_honest_for_forged_values() {
        let forged = BatteryStatus {
            percent: Some(150),
            state: BatteryState::Discharging,
            minutes_remaining: None,
        };
        assert_eq!(sidebar_battery_label(&forged), "unknown");
        let ac = BatteryStatus {
            percent: None,
            state: BatteryState::NoBattery,
            minutes_remaining: None,
        };
        assert_eq!(sidebar_battery_label(&ac), "AC");
        let unknown = BatteryStatus {
            percent: None,
            state: BatteryState::Unknown,
            minutes_remaining: None,
        };
        assert_eq!(sidebar_battery_label(&unknown), "unknown");
    }

    #[test]
    fn entry_editing_resets_idle_deadline() {
        let mut app = demo_app(SeedState::Locked);
        app.activate("pin:1");
        app.activate("pin:2");
        let old = Instant::now()
            .checked_sub(Duration::from_secs(61))
            .unwrap_or_else(Instant::now);
        app.entry_idle = Some((2, old));
        // Backspace is activity: the old deadline must not
        // wipe the entry being edited.
        app.activate("pin:back");
        assert!(app.entry_idle.is_none());
        app.entry_idle = Some((2, old));
        app.handle_text("3");
        assert_eq!(app.controller.entry.len(), 2);
        assert!(app.entry_idle.is_none());
        assert!(!app.tick());
        assert_eq!(app.controller.entry.len(), 2);
    }

    #[test]
    fn user_switch_clears_caps_shake_hits_and_sanitises_status() {
        let mut app = demo_app(SeedState::Locked);
        app.controller.users[1].display_name = "Guest\u{202e}X".into();
        app.caps_lock = true;
        app.shake_started = Some(Instant::now());
        app.hits.push(Rect::new(0.0, 0.0, 50.0, 50.0), "unlock");
        app.activate("user:1");
        assert!(!app.caps_lock);
        assert!(app.shake_started.is_none());
        assert!(app.hits.is_empty(), "stale hits survived user switch");
        assert!(app.status.contains("(user 2)"), "{}", app.status);
        assert!(!app.status.contains('\u{202e}'));
    }

    #[test]
    fn privacy_cycle_drops_cached_previews_immediately() {
        let mut app = demo_app(SeedState::Locked);
        let _ = app.cached_previews();
        assert!(app.preview_cache.is_some());
        app.activate("privacy-cycle");
        assert!(
            app.preview_cache.is_none(),
            "previews under the old privacy setting retained"
        );
    }

    #[test]
    fn settings_click_through_unlocked_dialog_is_blocked() {
        let mut app = demo_app(SeedState::Unlocked);
        app.dialog_rect = Some(Rect::new(100.0, 100.0, 300.0, 200.0));
        app.hits
            .push(Rect::new(150.0, 150.0, 80.0, 32.0), "privacy-cycle");
        let before = app.policy.privacy;
        app.click(Point::new(160.0, 160.0));
        assert_eq!(app.policy.privacy, before, "click through dialog toggled");
        // The same control outside the dialog stays reachable.
        app.hits.clear();
        app.hits
            .push(Rect::new(500.0, 150.0, 80.0, 32.0), "privacy-cycle");
        app.click(Point::new(510.0, 160.0));
        assert_ne!(app.policy.privacy, before);
    }

    #[test]
    fn forged_pin_ids_enter_nothing() {
        let mut app = demo_app(SeedState::Locked);
        app.activate("pin:12");
        app.activate("pin:x");
        app.activate("pin:");
        assert_eq!(app.controller.entry.len(), 0);
        app.activate("pin:1");
        assert_eq!(app.controller.entry.len(), 1);
    }

    #[test]
    fn unlock_transition_clears_hits_and_caps() {
        let mut app = demo_app(SeedState::Pin);
        app.caps_lock = true;
        app.hits.push(Rect::new(0.0, 0.0, 50.0, 50.0), "pin:1");
        app.activate("unlock");
        assert_ne!(app.controller.phase, LockPhase::Locked);
        assert!(app.hits.is_empty());
        assert!(!app.caps_lock);
    }

    #[test]
    fn hidden_media_is_purged_in_live_mode() {
        let mut app = demo_app(SeedState::Locked);
        app.demo = false;
        app.policy.show_media_controls = false;
        app.mpris_bus = Some("org.mpris.MediaPlayer2.secret".into());
        app.refresh_media();
        assert!(app.media.is_none());
        assert!(app.mpris_bus.is_none());
    }
}

#[cfg(test)]
mod depth2_tests {
    use super::*;

    fn demo_app(seed: SeedState) -> App {
        App::new(
            ThemeKind::Light,
            true,
            false,
            -300,
            OffsetSource::Explicit,
            None,
            seed,
            None,
        )
    }

    #[test]
    fn press_release_same_target_only() {
        let mut app = demo_app(SeedState::Locked);
        app.hits.push(Rect::new(0.0, 0.0, 50.0, 50.0), "pin:1");
        app.hits.push(Rect::new(100.0, 0.0, 50.0, 50.0), "pin:2");
        // Press alone enters nothing.
        app.press(Point::new(10.0, 10.0), Modifiers::NONE);
        assert_eq!(app.controller.entry.len(), 0);
        // Drag-off release on another target cancels.
        app.release(Point::new(110.0, 10.0), Modifiers::NONE);
        assert_eq!(app.controller.entry.len(), 0);
        // Same-target release activates exactly once.
        app.press(Point::new(10.0, 10.0), Modifiers::NONE);
        app.release(Point::new(20.0, 20.0), Modifiers::NONE);
        assert_eq!(app.controller.entry.len(), 1);
        // Chorded press/release never activates.
        let chord = Modifiers {
            ctrl: true,
            ..Modifiers::NONE
        };
        app.press(Point::new(10.0, 10.0), chord);
        app.release(Point::new(10.0, 10.0), Modifiers::NONE);
        assert_eq!(app.controller.entry.len(), 1);
        app.press(Point::new(10.0, 10.0), Modifiers::NONE);
        app.release(Point::new(10.0, 10.0), chord);
        assert_eq!(app.controller.entry.len(), 1);
        // Stale press does not activate.
        app.pressed = Some((
            "pin:1".into(),
            Instant::now()
                .checked_sub(Duration::from_secs(11))
                .unwrap_or_else(Instant::now),
        ));
        app.release(Point::new(10.0, 10.0), Modifiers::NONE);
        assert_eq!(app.controller.entry.len(), 1);
    }

    #[test]
    fn power_confirm_dwell_generation_and_intervening_action() {
        let mut app = demo_app(SeedState::Locked);
        // First activation only arms.
        app.activate("lock-request");
        assert!(app.power_confirm.is_some());
        assert!(app.status.contains("Confirm system lock"), "{}", app.status);
        // Immediate second activation is inside the dwell:
        // still armed, not executed.
        app.activate("lock-request");
        assert!(app.power_confirm.is_some());
        assert!(!app.status.contains("not sent"), "{}", app.status);
        // After dwell, same generation: executes (demo: not sent).
        app.power_confirm = Some((
            Instant::now()
                .checked_sub(Duration::from_millis(400))
                .unwrap_or_else(Instant::now),
            app.generation,
        ));
        app.activate("lock-request");
        assert!(app.power_confirm.is_none());
        assert!(app.status.contains("not sent"), "{}", app.status);
        // Generation bump (transition) disarms.
        app.activate("lock-request");
        assert!(app.power_confirm.is_some());
        app.invalidate_hits();
        assert!(app.power_confirm.is_none());
        // Intervening action disarms.
        app.activate("lock-request");
        app.activate("hour12");
        assert!(app.power_confirm.is_none());
        // Expired confirm re-arms instead of executing.
        app.power_confirm = Some((
            Instant::now()
                .checked_sub(Duration::from_secs(7))
                .unwrap_or_else(Instant::now),
            app.generation,
        ));
        app.activate("lock-request");
        assert!(app.power_confirm.is_some());
        assert!(!app.status.contains("not sent"), "{}", app.status);
        // Tick expires an armed confirm honestly.
        app.power_confirm = Some((
            Instant::now()
                .checked_sub(Duration::from_secs(7))
                .unwrap_or_else(Instant::now),
            app.generation,
        ));
        assert!(app.tick());
        assert!(app.power_confirm.is_none());
        assert!(app.status.contains("expired"), "{}", app.status);
    }

    #[test]
    fn focus_resize_wipe_entry_and_armed_state() {
        let mut app = demo_app(SeedState::Pin);
        assert!(!app.controller.entry.is_empty());
        app.caps_lock = true;
        app.pressed = Some(("unlock".into(), Instant::now()));
        app.power_confirm = Some((Instant::now(), app.generation));
        app.surface_transition_wipe();
        assert!(app.controller.entry.is_empty());
        assert!(!app.caps_lock);
        assert!(app.pressed.is_none());
        assert!(app.power_confirm.is_none());
        assert!(app.hits.is_empty());
    }

    #[test]
    fn env_and_argv_canonical_and_never_echo_values() {
        assert_eq!(parse_render_size("01000x0720"), None);
        assert_eq!(parse_render_size("10000x720"), None);
        assert_eq!(parse_render_size("1000x720"), Some((1000, 720)));
        for err in [
            env_accent(Some("secretvalue".into())).unwrap_err(),
            env_ui_state(Some("secretvalue".into())).unwrap_err(),
            env_render_size(Some("secretvalue".into())).unwrap_err(),
            theme_from_env(Some("Dark".into())).unwrap_err(),
        ] {
            assert!(!err.contains("secretvalue"), "{err}");
        }
        assert!(parse_args(vec!["--theme".into(), "Dark".into()]).is_err());
        assert!(parse_args(vec!["--theme".into(), "dark".into()]).is_ok());
        assert!(parse_args(vec!["--demo".into(); 33]).is_err());
        assert!(render_path_from_env(Some("/tmp/x.png ".into())).is_err());
        assert!(prefs_path_from_env(Some(" /tmp/x".into())).is_err());
    }

    #[test]
    fn layout_degenerate_geometry_stays_finite() {
        for (w, h) in [
            (f32::NAN, f32::NAN),
            (f32::INFINITY, -50.0),
            (-100.0, 1.0e30),
            (0.0, 0.0),
        ] {
            let l = layout_content(w, h);
            for v in [
                l.content_x,
                l.content_w,
                l.panel_y,
                l.panel_h,
                l.status_bar.x(),
                l.status_bar.y(),
                l.refresh_btn.x(),
            ] {
                assert!(v.is_finite(), "{w}x{h} -> {v}");
            }
            assert!(l.nav.iter().all(|r| r.width() >= 0.0));
        }
    }

    #[test]
    fn display_text_redacts_before_cap() {
        let out = display_text("note password=hunter2hunter2", 20, "");
        assert!(!out.contains("hunter"), "{out}");
        assert_eq!(display_text("Secret Track", 48, "?"), "Secret Track");
        // Residuals: physical display uses the same strong
        // engine as the agent facade, not exact-key matching.
        for (text, secret) in [
            ("db_password=hunter2pw", "hunter2pw"),
            ("x-api-key: abcdef123456", "abcdef123456"),
            ("Cookie: session=abcdef123456", "abcdef123456"),
            ("passphrase = correct horse", "correct horse"),
            ("//alice:hunter2pw@example.com", "hunter2pw"),
        ] {
            let out = display_text(text, 48, "?");
            assert!(!out.contains(secret), "{text} -> {out}");
        }
    }
}
