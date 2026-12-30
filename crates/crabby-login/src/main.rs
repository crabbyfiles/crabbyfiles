//! Crabby Login — greeter / login-screen preview on the Crabby
//! UI engine (own platform/render/text/theme crates, no
//! frameworks, no new dependencies, no emojis: icons are drawn
//! vector shapes).
//!
//!   crabby-login [--theme light|dark|glass] [--demo] [--real]
//!                [--greetd]
//!                [--state greeter|password|pin|error|lockout|power|signed-in]
//!                [--offset-min N] [--now UNIX]
//!   crabby-login --render out.png   (headless screenshot, demo)
//! Env equivalents: CRABBY_LOGIN_THEME / CRABBY_LOGIN_RENDER.
//!
//! SECURITY: by default this is a preview that does not log you
//! in: the authenticator is the unavailable-backend stub and
//! sign-in fails closed, typed characters are discarded (length
//! only), and power actions are planned/confirmed, never
//! executed. `--demo` uses a labelled stub and sample data.
//! `--greetd` is the real greeter mode (requires `GREETD_SOCK`,
//! refused honestly when absent): typed answers live in a wiped
//! secure buffer, PAM prompts are relayed from greetd, and on
//! success the selected session's `Exec` argv is handed to
//! greetd `start_session`; confirmed power actions go to logind.
//! Users/sessions come from a real `/etc/passwd` + XDG session
//! readout unless `--demo` (or an empty readout) selects the
//! labelled sample data, which greetd mode refuses to use.
//! Live accessibility toggles launch allowlisted tools and
//! keyboard changes apply via `setxkbmap`; demo is model-only.
//! See docs/LOGIN_SCREEN.md.

use crabby_suite_ui::chrome;
use crabby_suite_ui::{
    border_alpha, breakpoint, content, control_token, dialog, elevation, hover_fill, icon_token,
    ink_alpha, panel_size, radius_token, row_pitch, scrim_alpha, shadow_alpha, sidebar_token,
    space_token, stroke, type_token, wash_alpha, HoverFades,
};

use std::time::{Duration, Instant};

use chrome::{Btn, Hits, Pal, Text};
use crabby_auth::greetd::AuthMessageKind;
use crabby_login::discover::{discover_sessions, discover_users};
use crabby_login::encode_png_argb;
use crabby_login::live::{
    apply_keyboard, build_session_env, logind_power, parse_exec_argv, resolve_program_for_user,
    system_offset_min, validate_greetd_sock_shape, A11yLauncher, A11yTool, GreetdSession,
    GreetdStep, GreetdStream,
};
use crabby_login::model::{
    caps_lock_hint, load_family_gate, sample_sessions, sample_users, shake_offset_ms,
    AccessibilitySettings, CredentialKind, DemoAuthenticator, EntryFeedback, FamilyGate,
    GreeterController, GreeterPhase, LocalePicker, PowerAction, PowerMenu, PowerPhase,
    SubmitResult, UnavailableAuthenticator, SHAKE_DURATION_MS,
};
use crabby_login::persist::{default_path, GreeterPrefs, PrefsLoadStatus};
use crabby_login::shell::{sanitize_identity_display, sanitize_redacted};
use crabby_suite_ui::{app_palette, app_palette_with_accent, load_shared_accent, AccentChoice};

/// Family-limits gate from `CRABBY_FAMILY_GATE_FILE`, when set:
/// `(gate, load_error)`. An explicitly configured file that
/// fails to load is a printed warning plus a recorded error
/// the controller fails closed on (corrupt-state block) —
/// never silently "no gate", and never a crash.
fn family_gate_from_env() -> (Option<FamilyGate>, Option<String>) {
    family_gate_from_path(std::env::var_os("CRABBY_FAMILY_GATE_FILE"))
}

/// Pure core: an explicitly configured gate path is honoured
/// even when it is not valid UTF-8 (`env::var` would error
/// and silently disable the gate -- fail-open). Only an unset
/// means "no gate"; set-but-empty fails closed (login5).
fn family_gate_from_path(
    configured: Option<std::ffi::OsString>,
) -> (Option<FamilyGate>, Option<String>) {
    let Some(path) = configured else {
        return (None, None);
    };
    if path.is_empty() {
        return (
            None,
            Some("CRABBY_FAMILY_GATE_FILE is set but empty".into()),
        );
    }
    if path.len() > 4096 {
        // Oversize configured path: fail closed by name,
        // never hand an unbounded path to the loader.
        eprintln!(
            "crabby-login: warning: CRABBY_FAMILY_GATE_FILE path is oversize; failing closed"
        );
        return (
            None,
            Some("CRABBY_FAMILY_GATE_FILE path is oversize".into()),
        );
    }
    let path = std::path::PathBuf::from(path);
    match load_family_gate(&path) {
        Ok(gate) => (Some(gate), None),
        Err(e) => {
            eprintln!(
                "crabby-login: warning: the configured family gate file failed to load: {}; \
                 failing closed",
                clean(&e.to_string(), 160)
            );
            (None, Some(clean(&e.to_string(), 160)))
        }
    }
}
use crabby_login::time::{
    civil_from_unix, discover_offset_min, format_countdown, format_date_long, format_time,
    OffsetSource,
};
use foundation::{Color, Point, Rect};
use platform::{create_window, Event, Key as PKey, MouseButton, WindowConfig};
use render::framebuffer::{DamageRect, DamageSet};
use render::{Framebuffer, Painter};
use ui::ThemeKind;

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
/// `motion.*` adoption: the only transition animation in
/// this app is the credential shake, whose duration is
/// the shared `motion.duration.slow` token plus a 40ms
/// offset (`SHAKE_DURATION_MS` in the model, exactly
/// the previous 360ms); sidebar/command hover fades
/// via the shared suite-ui `HoverFades` / `hover_fill`
/// helper (`motion.hover-in` 120ms / `motion.hover-out`
/// 180ms; reduced motion snaps; slot category 0 =
/// sidebar sections, 1 = command-bar theme buttons
/// 0..2), chrome only, and the event-loop wait is
/// capped at `motion.frame-interval` while a fade is
/// animating. The event-loop sleep cap below remains
/// a wakeup bound — how
/// long the loop may sleep before rechecking tick/
/// expiry state with no following event — not a
/// transition duration, so it stays a named local
/// constant rather than borrowing a motion token
/// with the wrong meaning.
const TICK_WAKEUP_CAP: Duration = Duration::from_millis(250);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum UiState {
    Normal,
    Empty,
    Error,
    Loading,
    Dialog,
}
fn login_pal(kind: ThemeKind, accent: AccentChoice) -> Pal {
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
/// Content column cap: centred at desktop, full-frame laptop.
fn content_layout(w: f32) -> (f32, f32) {
    let cw = w.min(content::STANDARD);
    ((w - cw) / 2.0, cw)
}
/// Pending redraw flags hoisted outside the event loop: hover
/// damage can never downgrade a pending full redraw, and a
/// click/key coalescing inside one pacer interval cannot lose
/// its full frame (e.g. an opened power dialog / lockout).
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
            if v.len() > 64 {
                return Err("unknown CRABBY_LOGIN_ACCENT (coral|teal|navy)".into());
            }
            let v = v
                .into_string()
                .map_err(|_| "CRABBY_LOGIN_ACCENT is not valid UTF-8".to_string())?;
            AccentChoice::from_name(&v).map(Some).ok_or_else(|| {
                // Never echo the env value: it can carry anything.
                "unknown CRABBY_LOGIN_ACCENT (coral|teal|navy)".to_string()
            })
        }
    }
}
fn env_ui_state(raw: Option<std::ffi::OsString>) -> Result<Option<UiState>, String> {
    match raw {
        None => Ok(None),
        Some(v) => {
            if v.len() > 64 {
                return Err("unknown CRABBY_LOGIN_STATE (empty|error|loading|dialog)".into());
            }
            let v = v
                .into_string()
                .map_err(|_| "CRABBY_LOGIN_STATE is not valid UTF-8".to_string())?;
            match v.as_str() {
                "empty" => Ok(Some(UiState::Empty)),
                "error" => Ok(Some(UiState::Error)),
                "loading" => Ok(Some(UiState::Loading)),
                "dialog" => Ok(Some(UiState::Dialog)),
                _ => Err("unknown CRABBY_LOGIN_STATE (empty|error|loading|dialog)".to_string()),
            }
        }
    }
}
/// Exact theme spelling only: a case-folded alias is not
/// the documented name (argv, env and hit ids agree).
fn theme_exact(name: &str) -> Option<ThemeKind> {
    match name {
        "light" => Some(ThemeKind::Light),
        "dark" => Some(ThemeKind::Dark),
        "glass" => Some(ThemeKind::Glass),
        _ => None,
    }
}

fn parse_render_size(s: &str) -> Option<(u32, u32)> {
    // Canonical `WxH` only, bounded before scanning: the
    // longest in-range spelling is "3840x2160".
    if s.len() > 9 {
        return None;
    }
    let (w, h) = s.split_once('x')?;
    if w.is_empty()
        || h.is_empty()
        || w.starts_with('0')
        || h.starts_with('0')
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

/// Sanitise wide, secret-redact, then cap a display string
/// (user/session names, sources, announcements, status,
/// error text) before it reaches the screen or stderr:
/// control/bidi/format-spoof characters from passwd/desktop
/// files or a PAM message must not spoof the greeter, a
/// secret straddling the cap leaks no prefix, shrinkage
/// cannot pull a second secret into view, and no string is
/// echoed unbounded. Renderer fit/wrap only ever narrow
/// this already-redacted text; composites below are built
/// from pre-cleaned parts and never re-cleaned at a wider
/// cap (re-clean expansion).
/// Prefix retained PAM info/error notices to the status
/// that follows them (login7): acknowledging a notice to
/// greetd must not erase it before a frame is drawn.
fn with_notices(notices: &[String], status: String) -> String {
    if notices.is_empty() {
        status
    } else {
        format!("{} {status}", notices.join(" "))
    }
}

fn clean(text: &str, max_chars: usize) -> String {
    sanitize_redacted(text, max_chars)
}

/// Username/session-id half of a locally rendered row: the
/// identity is deliberately shown to the person at the
/// keyboard, but secret shapes in a forged field still
/// redact before the cap.
fn clean_identity(text: &str, max_chars: usize) -> String {
    sanitize_identity_display(text, max_chars)
}

/// `username (sample) - hint` from pre-cleaned parts.
fn user_sub_line(username: &str, sample: bool, hint: &str) -> String {
    format!(
        "{}{} - {}",
        clean_identity(username, 48),
        if sample { " (sample)" } else { "" },
        clean(hint, 48)
    )
}

/// Wipe a `String` copy of a visible PAM answer after drawing.
fn wipe_string(value: &mut String) {
    // SAFETY: overwriting the bytes in place with ASCII zeroes
    // keeps the buffer valid UTF-8; length is unchanged.
    for byte in unsafe { value.as_bytes_mut() } {
        *byte = 0;
    }
    value.clear();
}

/// How long a PAM prompt (or a typed-but-unsubmitted greetd
/// entry) may sit idle before the conversation is cancelled
/// and the secure buffer wiped.
const PROMPT_IDLE_TIMEOUT: Duration = Duration::from_secs(120);

/// Minimum dwell before a power confirmation can be
/// accepted: the second click of a double-click that opened
/// the dialog (or a queued release over the confirm button)
/// must not confirm an action that was never seen.
const POWER_CONFIRM_DWELL: Duration = Duration::from_millis(300);

fn confirm_dwell_elapsed(armed_at: Option<Instant>, now: Instant) -> bool {
    // No arm time (forged/legacy dialog) never confirms.
    armed_at.is_some_and(|t| now.duration_since(t) >= POWER_CONFIRM_DWELL)
}

/// Chord guard: modified keys must not masquerade as the
/// plain greeter keys. Ctrl/Alt/Meta+Enter never submits,
/// Alt+Escape never cancels, Ctrl+Backspace never edits.
/// Shift+Backspace stays editing (shift is part of typing);
/// Tab keeps its two documented forms (plain/shift cycles
/// users, Ctrl/Ctrl+Shift cycles sessions), never Alt/Meta.
fn chord_allows(key: PKey, modifiers: platform::Modifiers) -> bool {
    let no_chord = !modifiers.ctrl && !modifiers.alt && !modifiers.meta;
    match key {
        PKey::Tab => !modifiers.alt && !modifiers.meta,
        PKey::Backspace => no_chord,
        PKey::Enter | PKey::Escape => no_chord && !modifiers.shift,
        _ => false,
    }
}

/// A mouse press bound to the app state generation it
/// started in. Any intervening activation, submit, entry
/// edit, conversation step or tick transition bumps the
/// generation, so a release cannot fire a target from a
/// previous dialog/state (e.g. confirm of a reopened power
/// dialog) even when the hit id is the same.
struct Press {
    id: String,
    generation: u64,
}

fn release_activates(pressed: Option<&Press>, released: Option<&str>, generation: u64) -> bool {
    match (pressed, released) {
        (Some(p), Some(id)) => p.id == id && p.generation == generation,
        _ => false,
    }
}

fn mouse_modifiers_clean(modifiers: platform::Modifiers) -> bool {
    !modifiers.ctrl && !modifiers.alt && !modifiers.meta && !modifiers.shift
}

/// True when `rect` lies fully inside `container` (finite
/// geometry only): a control clipped by its card/dialog/
/// window registers no hit, so invisible or spilled parts
/// never steal clicks from what is actually drawn on top.
/// For the power dialog this is cancel-only when confirm
/// is the clipped button.
fn rect_inside(rect: Rect, container: Rect) -> bool {
    let eps = 0.5;
    rect.x().is_finite()
        && rect.y().is_finite()
        && rect.width() > 0.0
        && rect.height() > 0.0
        && rect.x() >= container.x() - eps
        && rect.y() >= container.y() - eps
        && rect.right() <= container.right() + eps
        && rect.bottom() <= container.bottom() + eps
}

fn rect_intersect(a: Rect, b: Rect) -> Rect {
    let x = a.x().max(b.x());
    let y = a.y().max(b.y());
    Rect::new(
        x,
        y,
        (a.right().min(b.right()) - x).max(0.0),
        (a.bottom().min(b.bottom()) - y).max(0.0),
    )
}

fn push_hit(hits: &mut Hits, rect: Rect, id: impl Into<String>, container: Rect) {
    if rect_inside(rect, container) {
        hits.push(rect, id);
    }
}

/// Clock source. Frozen only for demo/render QA (`--now`,
/// `--state`, `--demo`); otherwise the wall clock is read
/// fresh on every call, so an NTP step or manual clock change
/// is honoured by the family gate, lockout, display and
/// power-confirm expiry instead of a startup+monotonic
/// approximation drifting away from civil time.
struct TimeSource {
    frozen: Option<i64>,
}

impl TimeSource {
    fn real() -> Self {
        Self { frozen: None }
    }
    fn frozen(unix_secs: i64) -> Self {
        Self {
            frozen: Some(unix_secs),
        }
    }
    fn now_unix(&self) -> i64 {
        resolve_now(self.frozen, crabby_login::now_unix())
    }
}

/// Pure core of `TimeSource::now_unix` (testable without
/// waiting for the wall clock to move).
fn resolve_now(frozen: Option<i64>, wall_unix: i64) -> i64 {
    frozen.unwrap_or(wall_unix)
}

#[derive(Clone, Copy, PartialEq)]
enum SeedState {
    Greeter,
    Password,
    Pin,
    Lockout,
    Error,
    Power,
    SignedIn,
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
    /// Real greeter mode (`--greetd`): PAM via greetd, session
    /// start, logind power. Never combined with demo/render.
    greetd: bool,
    // UnixStream on Unix; on non-Unix a stub stream whose
    // connect_env always refuses (greetd is Unix-only).
    greetd_session: Option<GreetdSession<GreetdStream>>,
    /// Outstanding PAM prompt kind awaiting an answer.
    prompt: Option<AuthMessageKind>,
    /// Idle deadline for the outstanding prompt / typed entry.
    prompt_deadline: Option<Instant>,
    /// User/session/locale/keyboard the in-progress greetd
    /// conversation was begun for; a change mid-prompt cancels
    /// it, and session start re-checks the binding.
    pending_auth: Option<PendingAuth>,
    /// When the preview "planned, not executed" power dialog
    /// auto-expires (the confirming phase uses the model's
    /// own deadline).
    power_planned_deadline: Option<Instant>,
    /// Last entry keystroke, for idle wiping of a typed but
    /// unsubmitted greetd entry.
    last_entry_input: Option<Instant>,
    a11y_launcher: A11yLauncher,
    should_exit: bool,
    time: TimeSource,
    offset_min: i32,
    offset_source: OffsetSource,
    hour12: bool,
    controller: GreeterController,
    locale: LocalePicker,
    a11y: AccessibilitySettings,
    power: PowerMenu,
    reject_demo: bool,
    /// Simulated Caps Lock state (labelled in the UI; the
    /// preview does not sense the real keyboard state).
    caps_lock: bool,
    /// When the last entry was rejected, for the shake.
    shake_started: Option<Instant>,
    /// Remembered-choices prefs file (live mode only; demo and
    /// render never load or save it). Non-credential choices
    /// only — see persist module security note.
    prefs_path: Option<std::path::PathBuf>,
    prefs_dirty: bool,
    /// Prefs as applied at startup (or last saved): only
    /// fields changed since this baseline are written back,
    /// merged over a fresh reload, so an external edit to
    /// another field is never clobbered (login3).
    prefs_baseline: GreeterPrefs,
    /// Prefs on disk were corrupt/untrusted at load or last
    /// reload: never overwrite them silently (login4).
    prefs_blocked: bool,
    /// Last live-state refresh (gate/policy/offset/readout).
    last_refresh: Option<Instant>,
    enter_down: bool,
    last_submit: Option<Instant>,
    real_readout: bool,
    /// State generation for press/release binding: bumped
    /// by every activation, submit, entry edit, greetd step
    /// and tick transition (see `Press`).
    state_generation: u64,
    /// When the live power confirmation was armed, for the
    /// confirm dwell; `None` never confirms.
    power_armed_at: Option<Instant>,
}

/// Binding for an in-progress greetd conversation. The
/// session `Exec` line is part of the binding (revalidated
/// at session start, not just the session id): an `Exec`
/// can embed tokens, so the copy is never cloned, never
/// debugged, and wipes itself on drop.
struct PendingAuth {
    username: String,
    uid: u32,
    session_id: String,
    session_exec: String,
    locale_code: String,
    keyboard_code: String,
}

impl Drop for PendingAuth {
    fn drop(&mut self) {
        wipe_string(&mut self.username);
        wipe_string(&mut self.session_exec);
    }
}

/// Merge desired prefs over the on-disk prefs, field by
/// field: a field is taken from `desired` only when it
/// changed since `baseline`; otherwise the on-disk value
/// (possibly externally edited) wins.
fn pick<T: PartialEq + Clone>(baseline: T, on_disk: T, desired: T) -> T {
    if desired != baseline {
        desired
    } else {
        on_disk
    }
}
fn merge_prefs(
    baseline: &GreeterPrefs,
    on_disk: &GreeterPrefs,
    desired: &GreeterPrefs,
) -> GreeterPrefs {
    GreeterPrefs {
        last_user: if desired.last_user != baseline.last_user {
            desired.last_user.clone()
        } else {
            on_disk.last_user.clone()
        },
        last_session: if desired.last_session != baseline.last_session {
            desired.last_session.clone()
        } else {
            on_disk.last_session.clone()
        },
        locale_code: if desired.locale_code != baseline.locale_code {
            desired.locale_code.clone()
        } else {
            on_disk.locale_code.clone()
        },
        keyboard_code: if desired.keyboard_code != baseline.keyboard_code {
            desired.keyboard_code.clone()
        } else {
            on_disk.keyboard_code.clone()
        },
        // Per-toggle merge (login6): toggling one must not
        // clobber an external change to another.
        accessibility: AccessibilitySettings {
            large_text: pick(
                baseline.accessibility.large_text,
                on_disk.accessibility.large_text,
                desired.accessibility.large_text,
            ),
            high_contrast: pick(
                baseline.accessibility.high_contrast,
                on_disk.accessibility.high_contrast,
                desired.accessibility.high_contrast,
            ),
            reduce_motion: pick(
                baseline.accessibility.reduce_motion,
                on_disk.accessibility.reduce_motion,
                desired.accessibility.reduce_motion,
            ),
            announcements: pick(
                baseline.accessibility.announcements,
                on_disk.accessibility.announcements,
                desired.accessibility.announcements,
            ),
            screen_reader: pick(
                baseline.accessibility.screen_reader,
                on_disk.accessibility.screen_reader,
                desired.accessibility.screen_reader,
            ),
            on_screen_keyboard: pick(
                baseline.accessibility.on_screen_keyboard,
                on_disk.accessibility.on_screen_keyboard,
                desired.accessibility.on_screen_keyboard,
            ),
            magnifier: pick(
                baseline.accessibility.magnifier,
                on_disk.accessibility.magnifier,
                desired.accessibility.magnifier,
            ),
        },
    }
}

impl App {
    fn new(
        kind: ThemeKind,
        demo: bool,
        greetd: bool,
        real: bool,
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
        // Real readout unless demo; empty readout falls back to
        // labelled sample data, and the source line says so.
        let (users, users_source, sessions, sessions_source) = if demo && !real {
            (
                sample_users(),
                "Sample users (demo)".to_string(),
                sample_sessions(),
                "Sample sessions (demo)".to_string(),
            )
        } else {
            let (mut users, ulabel) = discover_users();
            let users_source = if users.is_empty() {
                users = sample_users();
                format!("{ulabel} - sample users shown")
            } else {
                ulabel
            };
            let (mut sessions, slabel) = discover_sessions();
            let sessions_source = if sessions.is_empty() {
                sessions = sample_sessions();
                format!("{slabel} - sample sessions shown")
            } else {
                slabel
            };
            (users, users_source, sessions, sessions_source)
        };
        let locale = ["LC_ALL", "LC_MESSAGES", "LANG"]
            .iter()
            // A locale tag is short; a megabyte env value is
            // refused by length before it is copied/scanned.
            .filter_map(|k| std::env::var_os(k))
            .filter(|v| v.len() <= 64)
            .filter_map(|v| v.into_string().ok())
            .find(|v| !v.trim().is_empty())
            .map(|l| LocalePicker::from_lang(&l))
            .unwrap_or_default();
        let mut app = Self {
            kind,
            accent: AccentChoice::Coral,
            ui_state: UiState::Normal,
            hover: Point::new(-10.0, -10.0),
            hover_fades: HoverFades::new(crabby_suite_ui::SuiteA11y::load().reduced_motion()),
            hits: Hits::default(),
            status: if demo {
                "Preview only: does not log you in. Demo stub accepts any entry.".into()
            } else if greetd {
                "greetd mode: sign-in relays PAM prompts from greetd and starts the selected session.".into()
            } else {
                "Preview only: does not log you in. No auth backend wired; sign-in fails closed."
                    .into()
            },
            demo,
            greetd: greetd && !demo,
            greetd_session: None,
            prompt: None,
            prompt_deadline: None,
            pending_auth: None,
            power_planned_deadline: None,
            last_entry_input: None,
            a11y_launcher: A11yLauncher::new(),
            should_exit: false,
            time,
            offset_min,
            offset_source,
            hour12: true,
            controller: GreeterController::new(users, sessions, users_source, sessions_source),
            locale,
            a11y: AccessibilitySettings::default(),
            power: PowerMenu {
                phase: PowerPhase::Idle,
                // Unknown, not 1: we do not query logind for other
                // sessions, so no count is claimed (the dialog
                // says so instead of warning about a made-up 1).
                other_sessions: 0,
                confirm_deadline_unix: None,
                other_sessions_at_request: None,
            },
            reject_demo: false,
            caps_lock: false,
            shake_started: None,
            prefs_path: if demo { None } else { prefs_path },
            prefs_dirty: false,
            prefs_baseline: GreeterPrefs::default(),
            prefs_blocked: false,
            last_refresh: None,
            enter_down: false,
            last_submit: None,
            real_readout: real,
            state_generation: 0,
            power_armed_at: None,
        };
        app.apply_prefs();
        app.prefs_baseline = app.desired_prefs();
        let (family_gate, family_gate_error) = family_gate_from_env();
        match family_gate_error {
            Some(error) => app
                .controller
                .set_family_gate_load_error(Some(error), offset_min),
            None => app.controller.set_family_gate(family_gate, offset_min),
        }
        // Lockout backoff + configured methods from the shell
        // lock policy file (fail-closed defaults when absent).
        // This never signs anyone in: no auth backend is wired.
        app.controller.policy = crabby_auth::lock_policy::load_enforced().lockout_policy();
        if let Some(reason) = app.controller.family_blocked_reason(now) {
            app.status = format!("Family limits: {reason}");
            app.controller.announcement = format!("{reason}");
        }
        if app.greetd {
            app.controller.enable_secure_entry();
            let sample_user = app
                .controller
                .current_user()
                .map(|u| u.sample)
                .unwrap_or(true);
            let sample_session = app
                .controller
                .current_session()
                .map(|s| s.is_sample())
                .unwrap_or(true);
            if sample_user || sample_session {
                let sample_note = "greetd mode: sample users/sessions cannot log in; real /etc/passwd and session files are required.";
                app.status = if app.status.contains("Family limits") {
                    format!("{} {sample_note}", app.status)
                } else {
                    sample_note.into()
                };
            }
        }
        // Seed states are demo/render QA only: a seeded
        // entry/phase must never desync the secure buffer
        // or fake a sign-in in the real greeter.
        if !app.greetd {
            app.seed(seed, now);
        }
        app
    }

    /// Honest mode label for status lines.
    fn mode_prefix(&self) -> &'static str {
        if self.greetd {
            "greetd mode: sign-in relays PAM prompts from greetd."
        } else if self.demo {
            "Preview only: does not log you in (demo)."
        } else {
            "Preview only: does not log you in."
        }
    }

    /// The prefs this app would write now.
    fn desired_prefs(&self) -> GreeterPrefs {
        GreeterPrefs {
            last_user: self.controller.current_user().map(|u| u.username.clone()),
            last_session: self.controller.current_session().map(|s| s.id.clone()),
            locale_code: Some(self.locale.locale().code.to_string()),
            keyboard_code: Some(self.locale.keyboard().code.to_string()),
            accessibility: self.a11y,
        }
    }

    /// Load remembered choices and apply them, validated
    /// against the discovered user/session lists and the
    /// known locale/keyboard codes. A remembered user/session
    /// that no longer exists falls back to the first entry
    /// and says so; auth behaviour is unchanged (preview
    /// authenticator still fails closed / demo stub labelled).
    fn apply_prefs(&mut self) {
        let Some(path) = &self.prefs_path else {
            return;
        };
        let (prefs, load_status) = GreeterPrefs::load_from_with_status(path);
        let mut notes = Vec::new();
        match load_status {
            PrefsLoadStatus::Loaded | PrefsLoadStatus::Missing => {}
            other => {
                self.prefs_blocked = true;
                notes.push(format!(
                    "remembered choices not loaded ({other:?}); defaults used and the file will not be overwritten"
                ));
            }
        }
        if prefs.remembered_user_missing(&self.controller.users) {
            notes.push("remembered user no longer exists".to_string());
        }
        if prefs.remembered_session_missing(&self.controller.sessions) {
            notes.push("remembered session no longer exists".to_string());
        }
        self.controller.selected_user = prefs.user_index(&self.controller.users);
        self.controller.selected_session = prefs.session_index(&self.controller.sessions);
        let remembered = prefs.locale_picker();
        if prefs.locale_code.is_some() {
            self.locale.locale = remembered.locale;
        }
        if prefs.keyboard_code.is_some() {
            self.locale.keyboard = remembered.keyboard;
        }
        self.a11y = prefs.accessibility;
        // Remembered keyboard/a11y must actually apply at
        // startup, not just render ON (proof18): a label
        // showing `de` over a `us` XKB layout makes password
        // entry fail toward lockout, and a screen-reader
        // toggle shown on with no reader running is
        // false-ready. Failures roll the toggle/layout back
        // and are reported in status.
        if !self.demo {
            if prefs.keyboard_code.is_some() {
                match apply_keyboard(self.locale.keyboard().code) {
                    Ok(msg) => notes.push(clean(&msg, 200)),
                    Err(e) => {
                        if e.starts_with("APPLIED_UNVERIFIED:") {
                            notes.push(format!(
                                "remembered keyboard applied but unverified: {}",
                                clean(&e, 200)
                            ));
                        } else {
                            self.locale.keyboard = 0;
                            notes.push(format!(
                                "remembered keyboard not applied: {}",
                                clean(&e, 200)
                            ));
                        }
                    }
                }
            }
            for (tool, on, label) in [
                (
                    A11yTool::ScreenReader,
                    self.a11y.screen_reader,
                    "screen reader",
                ),
                (
                    A11yTool::OnScreenKeyboard,
                    self.a11y.on_screen_keyboard,
                    "on-screen keyboard",
                ),
                (A11yTool::Magnifier, self.a11y.magnifier, "magnifier"),
            ] {
                if on {
                    match self.a11y_launcher.set(tool, true) {
                        Ok(msg) => notes.push(clean(&msg, 200)),
                        Err(e) => {
                            match tool {
                                A11yTool::ScreenReader => self.a11y.screen_reader = false,
                                A11yTool::OnScreenKeyboard => self.a11y.on_screen_keyboard = false,
                                A11yTool::Magnifier => self.a11y.magnifier = false,
                            }
                            notes.push(format!(
                                "remembered {label} not applied: {}",
                                clean(&e, 200)
                            ));
                        }
                    }
                }
            }
        }
        if !notes.is_empty() {
            // Mode-aware: in greetd mode this must not claim
            // "preview only / does not log you in".
            self.status = format!("{} {}.", self.mode_prefix(), notes.join("; "));
        }
    }

    /// Save remembered choices after an explicit change
    /// (user/session/locale/keyboard/accessibility). Never
    /// saves on a plain close with no change, so a missing
    /// remembered user is not silently overwritten.
    fn persist_prefs(&mut self) {
        if self.demo || !self.prefs_dirty {
            return;
        }
        let Some(path) = self.prefs_path.clone() else {
            return;
        };
        // Reload-merge: only fields changed since the baseline
        // are written, over whatever is on disk now, so an
        // external change to another field (or a remembered
        // user we merely fell back from) is not clobbered.
        if self.prefs_blocked {
            self.status =
                "Remembered choices were not saved: the prefs file is corrupt or untrusted.".into();
            return;
        }
        let desired = self.desired_prefs();
        let (on_disk, disk_status) = GreeterPrefs::load_from_with_status(&path);
        if !matches!(
            disk_status,
            PrefsLoadStatus::Loaded | PrefsLoadStatus::Missing
        ) {
            self.prefs_blocked = true;
            self.status =
                "Remembered choices were not saved: the prefs file became corrupt or untrusted."
                    .into();
            return;
        }
        let merged = merge_prefs(&self.prefs_baseline, &on_disk, &desired);
        if merged == on_disk {
            self.prefs_baseline = desired;
            self.prefs_dirty = false;
            return;
        }
        match merged.save_to(&path) {
            Ok(()) => {
                self.prefs_baseline = desired;
                self.prefs_dirty = false;
            }
            Err(e) => {
                self.status = format!(
                    "Could not save remembered choices: {}",
                    clean(&e.to_string(), 160)
                );
            }
        }
    }

    fn seed(&mut self, seed: SeedState, now: i64) {
        match seed {
            SeedState::Greeter => {}
            SeedState::Password => {
                for c in "password".chars() {
                    self.controller.entry.push(c);
                }
                self.controller.announcement =
                    "Password entered. Press Sign in, or Backspace to correct.".into();
            }
            SeedState::Pin => {
                self.controller.entry.set_kind(CredentialKind::Pin);
                for c in "1234".chars() {
                    self.controller.entry.push(c);
                }
                self.controller.announcement =
                    "PIN entered. Press Sign in, or Backspace to correct.".into();
            }
            SeedState::Lockout => {
                self.reject_demo = true;
                let mut auth = DemoAuthenticator::new(
                    true,
                    "Preview only: does not log you in (demo stub, verifies nothing)",
                );
                for i in 0..4 {
                    for c in "password".chars() {
                        self.controller.entry.push(c);
                    }
                    self.controller.submit(&mut auth, now - 4 + i);
                }
                self.status =
                    "Demo lockout preview: entry is throttled after repeated failures.".into();
            }
            SeedState::Error => {
                self.reject_demo = true;
                let mut auth = DemoAuthenticator::new(
                    true,
                    "Preview only: does not log you in (demo stub, verifies nothing)",
                );
                for c in "password".chars() {
                    self.controller.entry.push(c);
                }
                self.controller.submit(&mut auth, now);
                self.caps_lock = true;
                self.shake_started = Instant::now().checked_sub(Duration::from_millis(30));
                self.status = "Incorrect password (demo). Nothing was verified; try again.".into();
            }
            SeedState::Power => {
                self.power.request_at(PowerAction::ShutDown, now);
                self.arm_power_confirm();
                self.status =
                    "Power actions are planned and confirmed, never executed here.".into();
            }
            SeedState::SignedIn => {
                for c in "password".chars() {
                    self.controller.entry.push(c);
                }
                let mut auth = DemoAuthenticator::new(
                    false,
                    "Preview only: does not log you in (demo stub, verifies nothing)",
                );
                self.controller.submit(&mut auth, now);
            }
        }
    }

    fn bump_generation(&mut self) {
        self.state_generation = self.state_generation.wrapping_add(1);
    }

    /// Arm the confirm dwell for a just-opened power dialog.
    fn arm_power_confirm(&mut self) {
        self.power_armed_at = Some(Instant::now());
        self.bump_generation();
    }

    /// Wipe the entry and forget when it was typed, so no
    /// idle-clock residue survives a submit/cancel/switch.
    fn clear_entry_state(&mut self) {
        self.controller.entry_clear();
        self.last_entry_input = None;
        self.bump_generation();
    }

    fn click(&mut self, pt: Point) {
        if let Some(id) = self.hits.hit(pt).map(str::to_string) {
            self.activate(&id);
        }
    }

    fn submit(&mut self) {
        self.bump_generation();
        let now_i = Instant::now();
        if self
            .last_submit
            .is_some_and(|t| now_i.duration_since(t) < Duration::from_millis(400))
        {
            // Honest feedback, entry kept (login6, Remy):
            // a silently swallowed Enter reads as a hang.
            self.status = "Please wait a moment before signing in again.".into();
            self.controller.announcement = self.status.clone();
            return;
        }
        self.last_submit = Some(now_i);
        // The entry is consumed by this submit (or wiped by
        // the greetd path); its idle clock must not survive.
        self.last_entry_input = None;
        if self.greetd {
            self.greetd_submit();
            return;
        }
        let now = self.time.now_unix();
        let result = if self.demo {
            let mut auth = DemoAuthenticator::new(
                self.reject_demo,
                "Preview only: does not log you in (demo stub, verifies nothing)",
            );
            self.controller.submit(&mut auth, now)
        } else {
            let mut auth = UnavailableAuthenticator::new(
                "Preview only: does not log you in (no auth backend wired)",
            );
            self.controller.submit(&mut auth, now)
        };
        if matches!(result, SubmitResult::Rejected { .. }) {
            self.shake_started = Some(Instant::now());
        }
        self.status = match result {
            SubmitResult::AcceptedDemo => {
                "Preview only: does not log you in. Demo stub accepted the entry.".into()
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
                "Preview only: does not log you in. No authentication backend is wired (stub)."
                    .into()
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
            SubmitResult::NoSessionSelected => "No desktop session available.".into(),
            SubmitResult::AlreadySignedInDemo => {
                "Already signed in (demo). Preview only: does not log you in.".into()
            }
            SubmitResult::FamilyBlocked { reason } => format!("Family limits: {reason}"),
            SubmitResult::InvalidIdentity => {
                "Selected identity is invalid or duplicated; sign-in refused.".into()
            }
            SubmitResult::EntryBindingMismatch => {
                "Entry was typed for a different user or session and was cleared.".into()
            }
        };
    }

    /// Cancel any in-progress greetd conversation (user/session
    /// switch, Escape, exit). The secure buffer is wiped.
    /// Cancel any in-progress greetd conversation (user/session
    /// switch, Escape, power, settings change, idle, exit).
    /// The secure buffer is wiped and the prompt forgotten
    /// before the cancel is sent. The socket is kept only on
    /// an exact `Cancelled` step: any other reply (or an
    /// error) means the stream state is unknown, so it is
    /// dropped and the next attempt reconnects.
    fn cancel_greetd(&mut self, reason: &str) {
        self.bump_generation();
        self.clear_entry_state();
        self.prompt = None;
        self.prompt_deadline = None;
        self.pending_auth = None;
        self.last_entry_input = None;
        let Some(session) = &mut self.greetd_session else {
            return;
        };
        if !session.is_active() {
            return;
        }
        match session.cancel() {
            Ok(GreetdStep::Cancelled) => {
                self.status = format!("greetd conversation cancelled ({reason}).");
            }
            Ok(_) => {
                self.greetd_session = None;
                self.status = format!(
                    "greetd cancel ({reason}) got an unexpected reply; connection dropped."
                );
            }
            Err(e) => {
                self.greetd_session = None;
                self.status = format!(
                    "greetd cancel failed ({reason}): {}; connection dropped.",
                    clean(&e, 160)
                );
            }
        }
    }

    /// Best-effort cancel, then drop the socket: used on
    /// answer/start errors so greetd is not left holding an
    /// authenticated-but-abandoned conversation (login3).
    fn drop_greetd_with_cancel(&mut self) {
        self.bump_generation();
        self.clear_entry_state();
        self.prompt = None;
        self.prompt_deadline = None;
        self.pending_auth = None;
        if let Some(session) = &mut self.greetd_session {
            if session.is_active() {
                let _ = session.cancel();
            }
        }
        self.greetd_session = None;
    }

    /// Per-frame housekeeping: prompt idle deadline (cancel +
    /// wipe), typed-entry idle wipe, and power-dialog
    /// auto-expiry. Called from the event loop every frame.
    /// Accepted entry input refreshes both idle clocks: the
    /// PAM prompt deadline is an idle deadline, not an
    /// absolute one (login4).
    fn note_entry_input(&mut self) {
        self.bump_generation();
        let now = Instant::now();
        self.last_entry_input = Some(now);
        if self.prompt.is_some() {
            self.prompt_deadline = Some(now.checked_add(PROMPT_IDLE_TIMEOUT).unwrap_or(now));
        }
    }

    /// Push one entry character with honest refusal feedback
    /// (full / not accepted / blocked), never echoing it.
    fn push_entry(&mut self, c: char) {
        let before = self.controller.entry.len();
        let now = self.time.now_unix();
        if self.controller.entry_push_at(c, now) {
            self.note_entry_input();
        } else if self.controller.entry.len() < before {
            self.status = "Entry refused and wiped: sign-in is currently blocked.".into();
            self.controller.announcement = self.status.clone();
        } else {
            self.status = "Character not accepted (entry full or not allowed).".into();
            self.controller.announcement = self.status.clone();
        }
    }

    /// Atomic paste (login5): validate whole, refuse
    /// excess/controls whole, roll back on refusal. One
    /// trailing newline is a paste artefact and is dropped.
    fn push_text(&mut self, text: &str) {
        self.bump_generation();
        let body = text
            .strip_suffix("\r\n")
            .or_else(|| text.strip_suffix('\n'))
            .unwrap_or(text);
        if body.is_empty() {
            self.status = "Nothing pasted: the text was empty.".into();
            self.controller.announcement = self.status.clone();
            return;
        }
        if body.chars().count() > 256
            || body
                .chars()
                .any(|c| c.is_control() || crabby_auth::is_format_spoof(c))
        {
            self.status =
                "Pasted text refused whole: too long or contains controls; nothing entered.".into();
            self.controller.announcement = self.status.clone();
            return;
        }
        let before = self.controller.entry.len();
        for c in body.chars() {
            let len_before = self.controller.entry.len();
            self.push_entry(c);
            if self.controller.entry.len() != len_before + 1 {
                // A blocked target wipes the pre-existing
                // entry too; say so instead of claiming the
                // field is untouched.
                let wiped_existing = self.controller.entry.len() < before;
                while self.controller.entry.len() > before {
                    self.controller.entry_backspace();
                }
                self.status = if wiped_existing {
                    "Pasted text refused and the existing entry was wiped: sign-in is currently blocked."
                        .into()
                } else {
                    "Pasted text refused whole: a character was not accepted; nothing entered."
                        .into()
                };
                self.controller.announcement = self.status.clone();
                return;
            }
        }
    }

    /// Reload family gate, lock policy, system offset and the
    /// user/session readout (login4): a greeter running for
    /// days must not keep startup gate/policy/offset or a
    /// stale readout. Greetd/live only; demo stays frozen.
    /// Selection is preserved by identity; a vanished or
    /// changed selection cancels/wipes rather than starting
    /// something the user did not pick.
    fn refresh_live_state(&mut self, force: bool) {
        if self.demo {
            return;
        }
        let now_i = Instant::now();
        if !force
            && self
                .last_refresh
                .is_some_and(|t| now_i.duration_since(t) < Duration::from_secs(30))
        {
            return;
        }
        self.last_refresh = Some(now_i);
        if self.greetd {
            let (offset, source) = system_offset_min();
            self.offset_min = offset;
            self.offset_source = source;
        }
        let (gate, gate_error) = family_gate_from_env();
        match gate_error {
            Some(error) => self
                .controller
                .set_family_gate_load_error(Some(error), self.offset_min),
            None => self.controller.set_family_gate(gate, self.offset_min),
        }
        self.controller.policy = crabby_auth::lock_policy::load_enforced().lockout_policy();
        if !self.greetd {
            return;
        }
        // Rediscover only when idle (no prompt, no typed
        // entry): swapping the readout under a typed secret
        // is exactly the binding hazard entry binding guards,
        // and greetd_submit forces a refresh before begin.
        if self.prompt.is_some() || self.controller.entry.len() > 0 {
            return;
        }
        let prev_user = self
            .controller
            .current_user()
            .map(|u| (u.username.clone(), u.uid, u.sample));
        let prev_session = self
            .controller
            .current_session()
            .map(|x| (x.id.clone(), x.exec.clone(), x.is_sample()));
        let (mut users, ulabel) = discover_users();
        let users_source = if users.is_empty() {
            users = sample_users();
            format!("{ulabel} - sample users shown")
        } else {
            ulabel
        };
        let (mut sessions, slabel) = discover_sessions();
        let sessions_source = if sessions.is_empty() {
            sessions = sample_sessions();
            format!("{slabel} - sample sessions shown")
        } else {
            slabel
        };
        self.controller.users = users;
        self.controller.sessions = sessions;
        self.controller.users_source = users_source;
        self.controller.sessions_source = sessions_source;
        let mut changed = false;
        // Identity includes the sample flag: a real user
        // replaced by a sample namesake (or vice versa) is a
        // different sign-in target, not a preserved selection.
        if let Some((name, uid, sample)) = &prev_user {
            match self
                .controller
                .users
                .iter()
                .position(|u| &u.username == name && u.uid == *uid && u.sample == *sample)
            {
                Some(i) => self.controller.selected_user = i,
                None => {
                    self.controller.selected_user = 0;
                    changed = true;
                }
            }
        }
        if let Some((id, exec, sample)) = &prev_session {
            match self
                .controller
                .sessions
                .iter()
                .position(|x| &x.id == id && &x.exec == exec && x.is_sample() == *sample)
            {
                Some(i) => self.controller.selected_session = i,
                None => {
                    self.controller.selected_session = 0;
                    changed = true;
                }
            }
        }
        // A selection left out of range by an earlier empty
        // readout recovers to the first entry instead of
        // sticking at "no user selected" forever.
        if self.controller.selected_user >= self.controller.users.len()
            && !self.controller.users.is_empty()
        {
            self.controller.selected_user = 0;
            changed = true;
        }
        if self.controller.selected_session >= self.controller.sessions.len()
            && !self.controller.sessions.is_empty()
        {
            self.controller.selected_session = 0;
            changed = true;
        }
        if changed {
            self.bump_generation();
            self.clear_entry_state();
            self.status =
                "Selected user/session changed on disk; selection reset, entry wiped.".into();
        }
    }

    fn tick(&mut self) {
        self.refresh_live_state(false);
        let now = Instant::now();
        if self.greetd && self.prompt.is_some() && self.prompt_deadline.is_some_and(|d| now >= d) {
            self.cancel_greetd("prompt idle timeout");
            self.status = "PAM prompt timed out; conversation cancelled and entry wiped.".into();
            self.controller.announcement = "Prompt timed out. Press Sign in to retry.".into();
        } else if self.greetd && self.prompt.is_some() {
            // The target became blocked mid-prompt (family
            // limits boundary, readout/sample change): cancel
            // now rather than letting the user type a secret
            // into a conversation that can only be refused.
            if let Some(reason) = self.controller.greetd_blocked_reason(self.time.now_unix()) {
                self.cancel_greetd("sign-in blocked during PAM prompt");
                self.status = format!("Sign-in blocked: {reason}. Entry wiped.");
                self.controller.announcement = self.status.clone();
            }
        } else if self.prompt.is_none()
            && self.controller.entry.len() > 0
            && self
                .last_entry_input
                .is_some_and(|t| now.duration_since(t) >= PROMPT_IDLE_TIMEOUT)
        {
            // Every mode, not just greetd: a typed entry
            // (even a length-only preview one, and a PIN)
            // must not sit in the field indefinitely.
            self.clear_entry_state();
            self.status = "Typed entry wiped after idle timeout.".into();
            self.controller.announcement = self.status.clone();
        }
        // Power dialog auto-expires in the loop, not only on a
        // confirm click minutes later.
        if self.power.phase != PowerPhase::Idle {
            let expired = match self.power.phase {
                PowerPhase::Confirming(_) => self.power.confirmation_expired(self.time.now_unix()),
                PowerPhase::PlannedNotExecuted(_) => {
                    self.power_planned_deadline.is_some_and(|d| now >= d)
                }
                PowerPhase::Idle => false,
            };
            if expired {
                self.power.cancel();
                self.power_planned_deadline = None;
                self.power_armed_at = None;
                self.bump_generation();
                self.status = "Power confirmation expired; nothing was planned or executed.".into();
            }
        }
    }

    fn greetd_submit(&mut self) {
        if self.prompt.is_none() {
            self.refresh_live_state(true);
        }
        let now = self.time.now_unix();
        // Answering an outstanding PAM prompt.
        if let Some(kind) = self.prompt {
            // A missing secure entry must never become an empty
            // answer: refuse and cancel the conversation.
            if matches!(kind, AuthMessageKind::Secret | AuthMessageKind::Visible)
                && self.controller.secure_entry().is_none()
            {
                self.cancel_greetd("secure entry unavailable");
                self.status =
                    "Refused: secure entry buffer unavailable; conversation cancelled.".into();
                return;
            }
            let Some(session) = &mut self.greetd_session else {
                self.prompt = None;
                self.prompt_deadline = None;
                self.pending_auth = None;
                self.clear_entry_state();
                self.status = "greetd connection lost; press Sign in to retry.".into();
                return;
            };
            // Take the secure entry out of the controller borrow:
            // answer_* wipes it.
            let mut entry = self
                .controller
                .secure_entry_mut()
                .map(|e| std::mem::take(e))
                .unwrap_or_default();
            let result = match kind {
                AuthMessageKind::Secret => session.answer_secret(&mut entry),
                AuthMessageKind::Visible => session.answer_visible(&mut entry),
                AuthMessageKind::Info | AuthMessageKind::Error => session.answer_none(),
            };
            entry.clear();
            self.clear_entry_state();
            self.prompt = None;
            self.prompt_deadline = None;
            match result {
                Ok(step) => self.handle_greetd_step(step),
                Err(e) => {
                    // Cancel before dropping: greetd must not be
                    // left holding the conversation.
                    self.drop_greetd_with_cancel();
                    self.status = format!(
                        "greetd answer failed: {}. Press Sign in to retry.",
                        clean(&e, 160)
                    );
                }
            }
            return;
        }
        // Starting a new conversation: validate everything that
        // can fail before the user types a password.
        let Some(user) = self.controller.current_user().cloned() else {
            self.clear_entry_state();
            self.status = "No user selected.".into();
            return;
        };
        if user.sample {
            self.clear_entry_state();
            self.status =
                "Refused: sample users cannot log in via greetd. Real /etc/passwd users are required."
                    .into();
            return;
        }
        let Some(session_info) = self.controller.current_session().cloned() else {
            self.clear_entry_state();
            self.status = "No desktop session selected.".into();
            return;
        };
        if session_info.is_sample() {
            self.clear_entry_state();
            self.status =
                "Refused: sample sessions cannot be started. A real session .desktop file is required."
                    .into();
            return;
        }
        if let Err(e) = parse_exec_argv(&session_info.exec)
            .and_then(|argv| resolve_program_for_user(&argv, Some(user.uid)))
        {
            self.clear_entry_state();
            self.status = format!(
                "Refused: selected session cannot be started: {}",
                clean(&e, 200)
            );
            return;
        }
        if let Some(reason) = self.controller.greetd_blocked_reason(now) {
            self.clear_entry_state();
            self.status = format!("Family limits: {reason}");
            self.controller.announcement = reason.into();
            return;
        }
        let remaining = self.controller.current_lockout().remaining_secs(now);
        if remaining > 0 {
            self.clear_entry_state();
            self.status = format!(
                "Too many attempts. Try again in {}.",
                format_countdown(remaining)
            );
            return;
        }
        if self.greetd_session.is_none() {
            match GreetdSession::connect_env() {
                Ok(session) => self.greetd_session = Some(session),
                Err(e) => {
                    self.clear_entry_state();
                    self.status = format!("greetd unavailable: {}", clean(&e, 200));
                    return;
                }
            }
        }
        // Anything typed before the first prompt is not an answer
        // to anything; wipe it rather than sending it as one.
        self.clear_entry_state();
        self.pending_auth = Some(PendingAuth {
            username: user.username.clone(),
            uid: user.uid,
            session_id: session_info.id.clone(),
            session_exec: session_info.exec.clone(),
            locale_code: self.locale.locale().code.to_string(),
            keyboard_code: self.locale.keyboard().code.to_string(),
        });
        let session = self.greetd_session.as_mut().expect("connected above");
        match session.begin(&user.username) {
            Ok(step) => self.handle_greetd_step(step),
            Err(e) => {
                self.drop_greetd_with_cancel();
                self.status = format!("greetd create_session failed: {}", clean(&e, 200));
            }
        }
    }

    fn handle_greetd_step(&mut self, step: GreetdStep) {
        self.bump_generation();
        let mut step = step;
        let mut notices: Vec<String> = Vec::new();
        // Info/error prompts are shown, then acknowledged; loop
        // (bounded by the conversation prompt cap) to the next
        // real prompt or outcome.
        for _ in 0..40 {
            match step {
                GreetdStep::Prompt { kind, message } => {
                    let message = if message.is_empty() {
                        match kind {
                            AuthMessageKind::Secret => "Password:".into(),
                            AuthMessageKind::Visible => "Answer:".into(),
                            _ => String::new(),
                        }
                    } else {
                        message
                    };
                    let message = clean(&message, 240);
                    self.controller.announcement = message.clone();
                    match kind {
                        AuthMessageKind::Info | AuthMessageKind::Error => {
                            // Retain, don't just set status:
                            // the loop continues synchronously
                            // and the next step would overwrite
                            // it before any frame (login7).
                            if notices.len() < 4 && !message.is_empty() {
                                notices.push(format!("greetd/PAM: {message}"));
                            } else if !message.is_empty() && notices.len() == 4 {
                                // Cap is honest: further PAM
                                // notices are marked omitted,
                                // never silently dropped.
                                notices.push("(further PAM notices omitted)".into());
                            }
                            self.status = notices.join(" ");
                            let Some(session) = &mut self.greetd_session else {
                                return;
                            };
                            match session.answer_none() {
                                Ok(next) => step = next,
                                Err(e) => {
                                    self.drop_greetd_with_cancel();
                                    self.status = with_notices(
                                        &notices,
                                        format!(
                                            "greetd acknowledgement failed: {}",
                                            clean(&e, 200)
                                        ),
                                    );
                                    return;
                                }
                            }
                        }
                        AuthMessageKind::Secret | AuthMessageKind::Visible => {
                            self.prompt = Some(kind);
                            self.prompt_deadline = Some(
                                Instant::now()
                                    .checked_add(PROMPT_IDLE_TIMEOUT)
                                    .unwrap_or_else(Instant::now),
                            );
                            self.clear_entry_state();
                            if !notices.is_empty() {
                                self.controller.announcement =
                                    format!("{} {message}", notices.join(" "));
                            }
                            self.status = with_notices(
                                &notices,
                                if kind == AuthMessageKind::Secret {
                                    "greetd/PAM secret prompt: type your answer and press Sign in."
                                        .into()
                                } else {
                                    // Plain exposure warning
                                    // (login7): visible means
                                    // shown on screen.
                                    "greetd/PAM visible prompt: your answer will be shown on screen as you type. Press Sign in when done."
                                        .into()
                                },
                            );
                            return;
                        }
                    }
                }
                GreetdStep::Authenticated => {
                    // Re-check family limits with a fresh
                    // timestamp before starting the session:
                    // the PAM prompt may have stayed open
                    // across a bedtime/screen-time boundary
                    // that began after the pre-auth check.
                    if let Some(reason) =
                        self.controller.greetd_blocked_reason(self.time.now_unix())
                    {
                        self.cancel_greetd("family limits at session start");
                        self.clear_entry_state();
                        self.prompt = None;
                        self.status = with_notices(&notices, format!("Family limits: {reason}"));
                        self.controller.announcement = reason.into();
                        return;
                    }
                    // Binding re-check: the conversation must
                    // still be for the user/session/locale/
                    // keyboard it was begun for. (Changes
                    // mid-prompt already cancel; this is the
                    // defence in depth at session start.)
                    let binding_ok = match (
                        &self.pending_auth,
                        self.controller.current_user(),
                        self.controller.current_session(),
                    ) {
                        (Some(pending), Some(user), Some(session)) => {
                            pending.username == user.username
                                && pending.uid == user.uid
                                && !user.sample
                                && pending.session_id == session.id
                                && pending.session_exec == session.exec
                                && !session.is_sample()
                                && pending.locale_code == self.locale.locale().code
                                && pending.keyboard_code == self.locale.keyboard().code
                        }
                        _ => false,
                    };
                    if !binding_ok {
                        self.cancel_greetd("selection changed during authentication");
                        self.status = with_notices(
                            &notices,
                            "Selection changed during authentication; conversation cancelled."
                                .into(),
                        );
                        return;
                    }
                    let auth_uid = self.pending_auth.as_ref().map(|p| p.uid);
                    let Some(session_info) = self.controller.current_session().cloned() else {
                        self.cancel_greetd("no session selected after authentication");
                        return;
                    };
                    let cmd = match parse_exec_argv(&session_info.exec)
                        .and_then(|argv| resolve_program_for_user(&argv, auth_uid))
                    {
                        Ok(cmd) => cmd,
                        Err(e) => {
                            self.cancel_greetd("session Exec refused after authentication");
                            self.status = with_notices(
                                &notices,
                                format!("Authenticated, but session refused: {}", clean(&e, 200)),
                            );
                            return;
                        }
                    };
                    let env = build_session_env(self.locale.locale().code, session_info.kind);
                    let Some(session) = &mut self.greetd_session else {
                        self.status = "greetd connection lost after authentication.".into();
                        return;
                    };
                    match session.start(&cmd, &env) {
                        Ok(next) => step = next,
                        Err(e) => {
                            self.drop_greetd_with_cancel();
                            self.status = with_notices(
                                &notices,
                                format!("greetd start_session failed: {}", clean(&e, 200)),
                            );
                            return;
                        }
                    }
                }
                GreetdStep::Started => {
                    // Success is recorded only now: an
                    // authenticated conversation whose session
                    // start then failed must not clear the
                    // lockout counters.
                    if let Some(pending) = self.pending_auth.take() {
                        self.controller.note_auth_success(&pending.username);
                    }
                    self.prompt = None;
                    self.prompt_deadline = None;
                    self.clear_entry_state();
                    self.status = with_notices(
                        &notices,
                        "Session started by greetd. Exiting the greeter.".into(),
                    );
                    self.controller.announcement = "Session started.".into();
                    self.should_exit = true;
                    return;
                }
                GreetdStep::AuthFailed { description } => {
                    let mut username = self
                        .pending_auth
                        .take()
                        .map(|p| p.username.clone())
                        .or_else(|| self.controller.current_user().map(|u| u.username.clone()))
                        .unwrap_or_default();
                    // Fresh wall time at the failure, not the
                    // timestamp from when the prompt was opened.
                    let (failures, lockout_secs) = self
                        .controller
                        .note_auth_failure(&username, self.time.now_unix());
                    wipe_string(&mut username);
                    self.shake_started = Some(Instant::now());
                    self.prompt = None;
                    self.prompt_deadline = None;
                    self.clear_entry_state();
                    self.status = with_notices(
                        &notices,
                        if lockout_secs > 0 {
                            format!(
                                "Authentication failed ({failures} failures). Try again in {}.",
                                format_countdown(lockout_secs)
                            )
                        } else if description.is_empty() {
                            format!("Authentication failed ({failures} failures). Try again.")
                        } else {
                            format!(
                                "{} ({failures} failures). Try again.",
                                clean(&description, 200)
                            )
                        },
                    );
                    self.controller.announcement = "Authentication failed.".into();
                    return;
                }
                GreetdStep::Failed { description } => {
                    self.prompt = None;
                    self.prompt_deadline = None;
                    self.pending_auth = None;
                    self.clear_entry_state();
                    // Stream may be desynced; reconnect on retry.
                    self.greetd_session = None;
                    self.status = with_notices(
                        &notices,
                        format!(
                            "greetd failed: {}. Press Sign in to retry.",
                            clean(&description, 200)
                        ),
                    );
                    return;
                }
                GreetdStep::Cancelled => {
                    self.prompt = None;
                    self.prompt_deadline = None;
                    self.pending_auth = None;
                    self.clear_entry_state();
                    self.status = with_notices(&notices, "greetd conversation cancelled.".into());
                    return;
                }
            }
        }
        self.cancel_greetd("too many PAM messages");
        self.status = with_notices(
            &notices,
            "greetd conversation exceeded the message cap; cancelled.".into(),
        );
    }

    fn activate(&mut self, id: &str) {
        // Persist only when the click actually changed the
        // persisted state (proof15, mirroring crabby-lock):
        // a modal-blocked or invalid/out-of-range id changes
        // nothing, and rewriting the prefs file then would
        // clobber an external change with stale in-memory
        // choices.
        let before = (
            self.controller.selected_user,
            self.controller.selected_session,
            self.locale,
            self.a11y,
        );
        self.activate_inner(id);
        let after = (
            self.controller.selected_user,
            self.controller.selected_session,
            self.locale,
            self.a11y,
        );
        if after != before {
            self.prefs_dirty = true;
            self.persist_prefs();
        }
    }

    fn activate_inner(&mut self, id: &str) {
        self.bump_generation();
        // The power confirmation is modal: while it is up,
        // only its own buttons act. Underlying user/session/
        // sign-in/locale/keyboard/a11y/power hits must not
        // cancel or retarget the greetd conversation, switch
        // the pending action, or start PAM behind the dialog.
        if self.power.phase != PowerPhase::Idle
            && !matches!(id, "power-confirm" | "power-cancel" | "power-ok")
        {
            return;
        }
        // The signed-in (demo) dialog is modal too: only its
        // own "Back to greeter" acts; underlying hits must not
        // switch user/session or change settings behind it.
        if self.controller.phase == GreeterPhase::SignedInDemo && id != "signout" {
            return;
        }
        // Locale/keyboard/accessibility/theme changes mid-PAM-
        // prompt cancel the conversation first (login3): the
        // prompt was issued under the old layout/language, and
        // answering it after a layout switch is how passwords
        // get typed wrong toward lockout. The entry is wiped
        // by the cancel; the change itself then applies.
        // Only locale/keyboard changes cancel a PAM prompt:
        // theme/a11y/hour-format are exactly what a user may
        // need mid-prompt (OSK, reader, large text) and do
        // not change how the answer is encoded (login4).
        let settings_change = matches!(id, "locale-prev" | "locale-next" | "kb-prev" | "kb-next");
        if settings_change && self.greetd && self.prompt.is_some() {
            self.cancel_greetd("settings change during PAM prompt");
        }
        if id == "accent-cycle" {
            self.accent = self.accent.next();
            self.status = format!("Accent: {}", self.accent.name());
            return;
        }
        if let Some(name) = id.strip_prefix("theme:") {
            match theme_exact(name) {
                Some(k) => {
                    self.kind = k;
                    self.status = format!("{} theme", chrome::theme_name(k));
                }
                None => self.status = "Unknown theme; nothing changed.".into(),
            }
            return;
        }
        if let Some(d) = id.strip_prefix("pin:") {
            // Same gate as keyboard text: no entry after the
            // demo sign-in or under a power dialog.
            if self.controller.phase != GreeterPhase::Greeter
                || self.power.phase != PowerPhase::Idle
            {
                return;
            }
            // The pad exists only in PIN kind, and only
            // single ASCII digits enter: a stale/forged
            // `pin:x` / `pin:12` hit must not type into a
            // password field or smuggle a multi-char entry.
            if self.controller.entry.kind() != CredentialKind::Pin {
                return;
            }
            match d {
                "back" => {
                    if self.controller.entry_backspace() {
                        self.note_entry_input();
                    }
                }
                "clear" => {
                    self.clear_entry_state();
                    self.status = "Entry cleared.".into();
                }
                _ => {
                    let mut chars = d.chars();
                    if let (Some(c), None) = (chars.next(), chars.next()) {
                        if c.is_ascii_digit() {
                            self.push_entry(c);
                        }
                    }
                }
            }
            return;
        }
        if let Some(n) = id.strip_prefix("user:") {
            if let Some(i) = canonical_index(n) {
                if i >= self.controller.users.len() {
                    return;
                }
                if self.greetd && (i != self.controller.selected_user || self.prompt.is_some()) {
                    self.cancel_greetd("user switch");
                }
                let same = i == self.controller.selected_user;
                if self.controller.select_user(i) || same {
                    self.last_entry_input = None;
                    if same {
                        self.clear_entry_state();
                    }
                    self.status = format!(
                        "Selected {}. Entry cleared; lockout counters are per user.",
                        clean(
                            self.controller
                                .current_user()
                                .map(|u| u.display_name.as_str())
                                .unwrap_or(""),
                            64
                        )
                    );
                }
            }
            return;
        }
        if let Some(n) = id.strip_prefix("session:") {
            if let Some(i) = canonical_index(n) {
                if i >= self.controller.sessions.len() {
                    return;
                }
                if self.greetd && (i != self.controller.selected_session || self.prompt.is_some()) {
                    self.cancel_greetd("session switch");
                }
                let same = i == self.controller.selected_session;
                if self.controller.select_session(i) || same {
                    self.last_entry_input = None;
                    if same {
                        self.clear_entry_state();
                    }
                    let s = self.controller.current_session();
                    self.status = format!(
                        "Session: {} ({}){}",
                        clean(s.map(|s| s.name.as_str()).unwrap_or(""), 64),
                        s.map(|s| s.kind.label()).unwrap_or(""),
                        if s.map(|s| s.is_sample()).unwrap_or(false) {
                            " - sample, not a real desktop file"
                        } else {
                            ""
                        }
                    );
                }
            }
            return;
        }
        if let Some(a) = id.strip_prefix("power:") {
            let action = match a {
                "sleep" => Some(PowerAction::Sleep),
                "restart" => Some(PowerAction::Restart),
                "shutdown" => Some(PowerAction::ShutDown),
                _ => None,
            };
            if action.is_none() {
                self.status = "Unknown power action; nothing planned.".into();
            }
            if let Some(action) = action {
                // Opening power cancels any PAM conversation
                // and wipes the entry first: a secret must not
                // sit in the buffer behind a power dialog, and
                // confirming must not race an outstanding prompt.
                let had_prompt = self.prompt.is_some()
                    || self
                        .greetd_session
                        .as_ref()
                        .is_some_and(|session| session.is_active());
                if self.greetd && had_prompt {
                    self.cancel_greetd("power action requested");
                } else {
                    self.clear_entry_state();
                }
                self.power_planned_deadline = None;
                // Deadline-bound confirmation: a stale dialog
                // must not be confirmable minutes later.
                self.power.request_at(action, self.time.now_unix());
                self.arm_power_confirm();
                let cancelled_note = if had_prompt {
                    " PAM conversation cancelled and entry wiped."
                } else {
                    ""
                };
                self.status = if self.greetd {
                    format!(
                        "{}: confirmation required. Confirming asks logind to {}.{}",
                        action.label(),
                        action.label().to_lowercase(),
                        cancelled_note
                    )
                } else {
                    format!(
                        "{}: confirmation required. Nothing will be executed.",
                        action.label()
                    )
                };
            }
            return;
        }
        match id {
            "signin" => self.submit(),
            "signout" => {
                if self.controller.phase != GreeterPhase::SignedInDemo {
                    return;
                }
                self.controller.sign_out_demo();
                self.last_entry_input = None;
                self.status = "Back at the greeter preview. No session was started.".into();
            }
            "kind-set:password" | "kind-set:pin" => {
                if self.greetd {
                    self.status =
                        "greetd mode: PAM decides what to ask; entry kind is not switchable."
                            .into();
                    return;
                }
                let next = if id.ends_with("pin") {
                    CredentialKind::Pin
                } else {
                    CredentialKind::Password
                };
                if next != self.controller.entry.kind() {
                    self.controller.entry_set_kind(next);
                    self.last_entry_input = None;
                    self.controller.announcement =
                        format!("{} entry. Type to enter.", next.label());
                }
            }
            "kind-toggle" => {
                if self.greetd {
                    self.status =
                        "greetd mode: PAM decides what to ask; entry kind is not switchable."
                            .into();
                    return;
                }
                let next = self.controller.entry.kind().other();
                self.controller.entry_set_kind(next);
                self.last_entry_input = None;
                self.controller.announcement = format!("{} entry. Type to enter.", next.label());
            }
            "hour12" => self.hour12 = !self.hour12,
            "caps-toggle" => {
                if self.greetd {
                    // No simulation in the real greeter: a fake
                    // Caps state over a real PAM prompt misleads.
                    self.caps_lock = false;
                    self.status =
                        "Caps Lock simulation is disabled in greetd mode; check your keyboard."
                            .into();
                    return;
                }
                self.caps_lock = !self.caps_lock;
                self.status = if self.caps_lock {
                    "Caps Lock simulation on (preview does not sense the keyboard).".into()
                } else {
                    "Caps Lock simulation off.".into()
                };
            }
            "reject-toggle" => {
                if !self.demo {
                    return;
                }
                self.reject_demo = !self.reject_demo;
                self.status = if self.reject_demo {
                    "Demo stub will reject entries, to preview lockout.".into()
                } else {
                    "Demo stub will accept any entry. It verifies nothing.".into()
                };
            }
            "locale-prev" => {
                self.locale.cycle_locale(false);
                self.status = if self.demo {
                    format!(
                        "Language model: {} ({}). Demo: not applied.",
                        self.locale.locale().name,
                        self.locale.locale().code
                    )
                } else if self.greetd {
                    format!(
                        "Language: {} ({}). Passed as LANG to the session greetd starts.",
                        self.locale.locale().name,
                        self.locale.locale().code
                    )
                } else {
                    format!(
                        "Language: {} ({}). For the next session{}; not applied to this preview process.",
                        self.locale.locale().name,
                        self.locale.locale().code,
                        if self.prefs_path.is_some() { " (stored)" } else { " (not stored: no prefs file)" }
                    )
                };
            }
            "locale-next" => {
                self.locale.cycle_locale(true);
                self.status = if self.demo {
                    format!(
                        "Language model: {} ({}). Demo: not applied.",
                        self.locale.locale().name,
                        self.locale.locale().code
                    )
                } else if self.greetd {
                    format!(
                        "Language: {} ({}). Passed as LANG to the session greetd starts.",
                        self.locale.locale().name,
                        self.locale.locale().code
                    )
                } else {
                    format!(
                        "Language: {} ({}). For the next session{}; not applied to this preview process.",
                        self.locale.locale().name,
                        self.locale.locale().code,
                        if self.prefs_path.is_some() { " (stored)" } else { " (not stored: no prefs file)" }
                    )
                };
            }
            "kb-prev" => {
                let prev_keyboard = self.locale.keyboard;
                self.locale.cycle_keyboard(false);
                self.status = if self.demo {
                    format!(
                        "Keyboard model: {} ({}). Demo: layout not applied.",
                        self.locale.keyboard().name,
                        self.locale.keyboard().code
                    )
                } else {
                    match apply_keyboard(self.locale.keyboard().code) {
                        Ok(msg) => clean(&msg, 240),
                        Err(e) => {
                            let failed = self.locale.keyboard();
                            if let Some(rest) = e.strip_prefix("APPLIED_UNVERIFIED: ") {
                                // Layout may already be in
                                // effect: keep it selected,
                                // say unverified (login4).
                                format!(
                                    "Keyboard {} ({}) applied but unverified: {}",
                                    failed.name,
                                    failed.code,
                                    clean(rest, 200)
                                )
                            } else {
                                let msg = format!(
                                    "Keyboard {} ({}) not applied: {}",
                                    failed.name,
                                    failed.code,
                                    clean(&e, 200)
                                );
                                self.locale.keyboard = prev_keyboard;
                                msg
                            }
                        }
                    }
                };
            }
            "kb-next" => {
                let prev_keyboard = self.locale.keyboard;
                self.locale.cycle_keyboard(true);
                self.status = if self.demo {
                    format!(
                        "Keyboard model: {} ({}). Demo: layout not applied.",
                        self.locale.keyboard().name,
                        self.locale.keyboard().code
                    )
                } else {
                    match apply_keyboard(self.locale.keyboard().code) {
                        Ok(msg) => clean(&msg, 240),
                        Err(e) => {
                            let failed = self.locale.keyboard();
                            if let Some(rest) = e.strip_prefix("APPLIED_UNVERIFIED: ") {
                                // Layout may already be in
                                // effect: keep it selected,
                                // say unverified (login4).
                                format!(
                                    "Keyboard {} ({}) applied but unverified: {}",
                                    failed.name,
                                    failed.code,
                                    clean(rest, 200)
                                )
                            } else {
                                let msg = format!(
                                    "Keyboard {} ({}) not applied: {}",
                                    failed.name,
                                    failed.code,
                                    clean(&e, 200)
                                );
                                self.locale.keyboard = prev_keyboard;
                                msg
                            }
                        }
                    }
                };
            }
            "a11y-large" => self.a11y.large_text = !self.a11y.large_text,
            "a11y-contrast" => self.a11y.high_contrast = !self.a11y.high_contrast,
            "a11y-motion" => self.a11y.reduce_motion = !self.a11y.reduce_motion,
            "a11y-announce" => self.a11y.announcements = !self.a11y.announcements,
            "a11y-reader" => {
                let prev = self.a11y.screen_reader;
                self.a11y.screen_reader = !prev;
                if self.demo {
                    self.status =
                        "Screen reader toggle is a model only in demo; no reader is started."
                            .into();
                } else {
                    match self
                        .a11y_launcher
                        .set(A11yTool::ScreenReader, self.a11y.screen_reader)
                    {
                        Ok(msg) => self.status = clean(&msg, 240),
                        Err(e) => {
                            // Roll back to the previous flag: a
                            // failed stop means it is still on.
                            self.a11y.screen_reader = prev;
                            self.status = clean(&e, 240);
                        }
                    }
                }
            }
            "a11y-osk" => {
                let prev = self.a11y.on_screen_keyboard;
                self.a11y.on_screen_keyboard = !prev;
                if self.demo {
                    self.status = "On-screen keyboard toggle is a model only in demo.".into();
                } else {
                    match self
                        .a11y_launcher
                        .set(A11yTool::OnScreenKeyboard, self.a11y.on_screen_keyboard)
                    {
                        Ok(msg) => self.status = clean(&msg, 240),
                        Err(e) => {
                            self.a11y.on_screen_keyboard = prev;
                            self.status = clean(&e, 240);
                        }
                    }
                }
            }
            "a11y-magnifier" => {
                let prev = self.a11y.magnifier;
                self.a11y.magnifier = !prev;
                if self.demo {
                    self.status = "Magnifier toggle is a model only in demo.".into();
                } else {
                    match self
                        .a11y_launcher
                        .set(A11yTool::Magnifier, self.a11y.magnifier)
                    {
                        Ok(msg) => self.status = clean(&msg, 240),
                        Err(e) => {
                            if !e.starts_with("APPLIED_UNVERIFIED:") {
                                self.a11y.magnifier = prev;
                            }
                            self.status = clean(&e, 240);
                        }
                    }
                }
            }
            "power-cancel" => {
                // A stale hit after expiry must not rewrite
                // status (or anything) for a dialog that is
                // no longer up.
                if self.power.phase == PowerPhase::Idle {
                    return;
                }
                self.power.cancel();
                self.power_planned_deadline = None;
                self.power_armed_at = None;
                self.status = "Power action cancelled. Nothing was executed.".into();
            }
            "power-confirm" => {
                if !matches!(self.power.phase, PowerPhase::Confirming(_)) {
                    return;
                }
                // Confirm dwell: an unexpired dialog that was
                // only just armed cannot be confirmed yet
                // (double-click / queued release). An expired
                // dialog falls through to the expiry refusal
                // below so its status stays honest.
                if !self.power.confirmation_expired(self.time.now_unix())
                    && !confirm_dwell_elapsed(self.power_armed_at, Instant::now())
                {
                    self.status =
                        "Review the power action before confirming, or Escape to cancel.".into();
                    return;
                }
                self.power_armed_at = None;
                // Defence in depth: confirming power also
                // cancels/wipes any conversation that somehow
                // started behind the dialog.
                if self.greetd
                    && (self.prompt.is_some()
                        || self
                            .greetd_session
                            .as_ref()
                            .is_some_and(|session| session.is_active()))
                {
                    self.cancel_greetd("power action confirmed");
                } else {
                    self.clear_entry_state();
                }
                let action = match self.power.phase {
                    PowerPhase::Confirming(a) => Some(a),
                    _ => None,
                };
                if let Some(plan) = self.power.confirm_at(self.time.now_unix()) {
                    if self.greetd {
                        // Real execution path: logind, interactive=false.
                        self.power.cancel();
                        self.status = match action {
                            Some(action) => match logind_power(action) {
                                Ok(msg) => clean(&msg, 240),
                                Err(e) => clean(&e, 240),
                            },
                            None => "Power action lost; nothing was executed.".into(),
                        };
                    } else {
                        self.power_planned_deadline =
                            Some(Instant::now() + Duration::from_secs(30));
                        self.status = format!("Planned, not executed: {plan}");
                    }
                } else {
                    self.status =
                        "Power confirmation expired; nothing was planned or executed.".into();
                }
            }
            "power-ok" => {
                if !matches!(self.power.phase, PowerPhase::PlannedNotExecuted(_)) {
                    return;
                }
                self.power.cancel();
                self.power_planned_deadline = None;
                self.power_armed_at = None;
                self.status = "Preview only: no power action was executed.".into();
            }
            _ => {}
        }
    }
}

// ---------- drawing ----------

/// Start index of a `visible`-row window that contains
/// `selected` (sessions/users beyond the first page stay
/// reachable and visibly selected, login3).
fn window_start(len: usize, selected: usize, visible: usize) -> usize {
    if len <= visible || visible == 0 {
        return 0;
    }
    let selected = selected.min(len - 1);
    selected.saturating_sub(visible / 2).min(len - visible)
}

/// Canonical hit-id index: one spelling per target, so
/// `user:+1` / `user:01` cannot alias a visible row through
/// a stale or forged hit id.
fn canonical_index(text: &str) -> Option<usize> {
    foundation::text::canonical_usize_option(text)
}

/// Hover damage must cover the whole row/button the pointer
/// left or entered, however wide: a fixed box around the
/// pointer leaves stale hover fill at the edges of wide
/// user/session rows. Full-width strips at the old/new y.
fn hover_damage_rects(width: u32, points: [Point; 2]) -> Vec<DamageRect> {
    points
        .iter()
        .map(|pt| {
            DamageRect::new(
                0,
                (pt.y - 48.0) as i32,
                width.min(i32::MAX as u32) as i32,
                96,
            )
        })
        .collect()
}

/// PIN-pad button height that fits `available` px for four
/// rows (40px at full size, compressed rather than letting
/// the pad slide under the sign-in options row, whose hits
/// would steal the last pad row). `None` when even a
/// compressed pad cannot fit: keyboard entry still works.
fn pin_pad_button_h(available: f32) -> Option<f32> {
    let bh = ((available - 21.0) / 4.0).min(40.0);
    (bh >= 24.0).then_some(bh)
}

/// Sign-in options widths shrunk proportionally to fit the
/// panel, so no option button (or its hit) spills outside
/// the card under the side cards.
fn options_widths(panel_w: f32) -> [f32; 3] {
    let base = [104.0f32, 72.0, 196.0];
    let avail = (panel_w - 32.0).max(120.0);
    let total: f32 = base.iter().sum::<f32>() + 16.0;
    if total <= avail {
        return base;
    }
    let scale = (avail - 16.0) / base.iter().sum::<f32>();
    [base[0] * scale, base[1] * scale, base[2] * scale]
}

/// Dots shown for an entry and whether it overflows them.
/// Overflow is a bare `+`, never the exact remaining count:
/// the field must not disclose the exact entry length.
fn entry_dots(len: usize) -> (usize, bool) {
    (len.min(16), len > 16)
}

/// Rich OS-style hero backdrop inside the main panel: a soft
/// vertical gradient wash, two translucent glow orbs (Crabby
/// orange + teal), concentric horizon arcs and a fine dot
/// field. Drawn after the card, before any text, at low alpha
/// so contrast of the clock/avatar/field is preserved in
/// Light, Dark and Glass. Pure painter shapes, no images.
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
    // Fine dot field in the top corners (wallpaper texture).
    for row in 0..5 {
        for col in 0..9 {
            let dx = x + space_token(22.0) + col as f32 * 16.0;
            let dy = y + h - 34.0 - row as f32 * 16.0;
            p.circle(Point::new(dx, dy), 1.6, pal.ink.with_alpha(26));
            p.circle(
                Point::new(x + w - space_token(22.0) - col as f32 * 16.0, dy),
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
    draw_caps_chip_label(
        text,
        p,
        field,
        caps_on,
        pal,
        if caps_on { "CAPS" } else { "caps" },
    )
}
fn draw_caps_chip_label(
    text: &Text,
    p: &mut Painter,
    field: Rect,
    caps_on: bool,
    pal: &Pal,
    label: &str,
) -> Rect {
    let chip = Rect::new(
        field.right() - 64.0,
        field.y() + 11.0,
        52.0,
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
            label,
            chip.x() + 26.0,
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
            label,
            chip.x() + 26.0,
            chip.y() + 18.0,
            type_token(11.5),
            pal.faint,
            false,
        );
    }
    chip
}

fn draw(app: &mut App, text: &Text, fb: &mut Framebuffer, w: f32, h: f32, scale: f32) {
    draw_clipped(app, text, fb, w, h, scale, None);
}

fn draw_clipped(
    app: &mut App,
    text: &Text,
    fb: &mut Framebuffer,
    w: f32,
    h: f32,
    scale: f32,
    clip: Option<Rect>,
) {
    let mut pal = login_pal(app.kind, app.accent);
    if app.a11y.high_contrast {
        pal.muted = pal.ink;
        pal.faint = pal.muted;
        pal.border = pal.ink.with_alpha(border_alpha::STANDARD);
    }
    let glass = app.kind == ThemeKind::Glass;
    app.hits.clear();
    // A modal dialog (or render-QA overlay) suppresses
    // hover on everything behind it: a hovered-looking
    // button under a scrim is a wrong-target invitation.
    let modal = app.power.phase != PowerPhase::Idle
        || app.controller.phase == GreeterPhase::SignedInDemo
        || (app.ui_state != UiState::Normal && app.ui_state != UiState::Dialog);
    let saved_hover = app.hover;
    if modal {
        app.hover = Point::new(-10.0, -10.0);
    }
    let mut p = Painter::new(fb);
    p.set_scale(if scale.is_finite() && scale > 0.0 {
        scale
    } else {
        1.0
    });
    if let Some(c) = clip {
        p.push_clip(c);
    }
    // Background geometry is clamped finite/bounded even
    // when the window size is hostile; the too-small guard
    // below then decides layout. Painting the background
    // also overwrites any retained visible-answer pixels.
    let bg_w = if w.is_finite() {
        w.clamp(0.0, 8192.0)
    } else {
        0.0
    };
    let bg_h = if h.is_finite() {
        h.clamp(0.0, 8192.0)
    } else {
        0.0
    };
    chrome::draw_background(&mut p, bg_w, bg_h, app.kind, &pal);
    if !w.is_finite() || !h.is_finite() || w < 640.0 || h < 480.0 {
        // Too small for the greeter layout: say so instead
        // of painting overlapping controls whose hits spill
        // outside their cards. No hits are registered.
        text.draw_center(
            &mut p,
            "Window too small for the greeter.",
            (w.max(0.0)) / 2.0,
            (h.max(0.0)) / 2.0,
            type_token(14.0),
            pal.ink,
            true,
        );
        if clip.is_some() {
            p.pop_clip();
        }
        app.hover = saved_hover;
        return;
    }
    // Deep navy sidebar (shared sidebar token, every theme):
    // small 18px crab mark, no tile, mode + honest source.
    let sidebar_w = if w >= breakpoint::SIDEBAR_W {
        sidebar_token(264.0)
    } else {
        0.0
    };
    if sidebar_w > 0.0 {
        let sidebar = Rect::new(0.0, 0.0, sidebar_w, h);
        if glass {
            p.glass_panel(sidebar, 0.0, pal.sidebar, 7.0);
        } else {
            p.fill_rect(sidebar, pal.sidebar);
        }
        chrome::crab_mark(
            &mut p,
            Point::new(34.0, 36.0),
            icon_token(9.0),
            accent_fill(app),
        );
        text.draw_bold(
            &mut p,
            "Crabby Login",
            56.0,
            42.0,
            type_token(17.0),
            Color::WHITE,
        );
        text.draw(
            &mut p,
            if app.greetd {
                "greetd greeter"
            } else if app.demo {
                "Greeter demo"
            } else {
                "Greeter preview"
            },
            56.0,
            62.0,
            type_token(12.0),
            pal.on_chrome_muted,
        );
        // Section rows: Sign in is the live surface (coral
        // active); the rest name the side-card sections.
        let sections = [
            "Sign in",
            "Users",
            "Desktop session",
            "Language & keyboard",
            "Accessibility",
            "Power",
        ];
        for (i, label) in sections.iter().enumerate() {
            let row = Rect::new(
                space_token(14.0),
                96.0 + i as f32 * row_pitch::NAV_COMPACT,
                sidebar_w - space_token(28.0),
                control_token(36.0),
            );
            // Section rows are labels for the side cards,
            // not buttons: no hover fill implying a click
            // target that does nothing.
            let fade = app.hover_fades.fade((0, i), false);
            if i == 0 {
                p.rounded_rect(
                    row,
                    radius_token(10.0),
                    Color::WHITE.with_alpha(wash_alpha::SIDEBAR),
                );
                p.fill_rect(Rect::new(row.x(), row.y() + 8.0, 3.0, 20.0), pal.accent);
            } else if fade > 0.001 {
                p.rounded_rect(
                    row,
                    radius_token(10.0),
                    hover_fill(Color::WHITE.with_alpha(wash_alpha::SIDEBAR), fade),
                );
            }
            text.draw_bold(
                &mut p,
                label,
                row.x() + space_token(16.0),
                row.y() + 23.0,
                type_token(13.5),
                if i == 0 {
                    Color::WHITE
                } else {
                    pal.on_chrome_muted
                },
            );
        }
        let foot = [
            if app.greetd {
                "PAM via greetd"
            } else {
                "Does not log you in"
            },
            if app.demo {
                "Sample data labelled"
            } else {
                "Real readout"
            },
            "Answers never stored here",
        ];
        for (i, line) in foot.iter().enumerate() {
            text.draw(
                &mut p,
                line,
                space_token(22.0),
                h - 84.0 + i as f32 * 20.0,
                type_token(11.5),
                pal.on_chrome_muted,
            );
        }
    }
    let (cx0, cw) = content_layout(w - sidebar_w);
    let x0 = sidebar_w + cx0;
    // Header + command pill: accent dot | Light/Dark/Glass.
    text.draw_bold(
        &mut p,
        "Welcome",
        x0 + space_token(20.0),
        42.0,
        type_token(22.0),
        pal.ink,
    );
    text.draw(
        &mut p,
        if app.greetd {
            "PAM sign-in, starts your session"
        } else if app.demo && app.real_readout {
            "Real readout, does not log you in"
        } else if app.demo {
            "Sample data, does not log you in"
        } else {
            "Preview only: does not log you in"
        },
        x0 + space_token(20.0),
        64.0,
        type_token(12.5),
        pal.muted,
    );
    draw_command_bar(app, text, &mut p, x0 + cw - space_token(20.0), &pal);
    let cy = 84.0;
    let ch = (h - cy - space_token(12.0) - 32.0 - space_token(12.0)).max(200.0);
    let avail = cw - space_token(32.0);
    let left_w = panel_size::CREDENTIAL_W
        .min((avail * 0.44).max(300.0))
        .min((avail - 220.0).max(160.0));
    draw_greeter_panel(
        app,
        text,
        &mut p,
        x0 + space_token(16.0),
        cy,
        left_w,
        ch,
        &pal,
        glass,
    );
    let rx = x0 + space_token(16.0) + left_w + space_token(16.0);
    let rw = (x0 + cw - space_token(16.0) - rx).max(120.0);
    draw_side_cards(app, text, &mut p, rx, cy, rw, ch, &pal, glass);
    if app.ui_state != UiState::Normal && app.ui_state != UiState::Dialog {
        // The overlay covers the whole window: underlying
        // hits must not stay clickable through it.
        app.hits.clear();
        draw_state_overlay(app, text, &mut p, w, h, &pal);
    }
    if app.controller.phase == GreeterPhase::SignedInDemo {
        app.hits.clear();
        draw_signed_in_dialog(app, text, &mut p, w, h, &pal);
    }
    if app.power.phase != PowerPhase::Idle {
        app.hits.clear();
        draw_power_dialog(app, text, &mut p, w, h, &pal);
    }
    // Footer status pill.
    let pill = Rect::new(
        x0 + space_token(16.0),
        h - 32.0 - space_token(12.0),
        cw - space_token(32.0),
        control_token(32.0),
    );
    p.rounded_rect(pill, radius_token(16.0), pal.sidebar);
    p.circle(
        Point::new(pill.x() + 18.0, pill.y() + 16.0),
        4.0,
        pal.accent,
    );
    text.draw(
        &mut p,
        &text.fit(
            &clean(&app.status, 240),
            type_token(12.0),
            pill.width() - space_token(320.0),
        ),
        pill.x() + space_token(30.0),
        pill.y() + 20.0,
        type_token(12.0),
        Color::WHITE,
    );
    text.draw_right(
        &mut p,
        if app.greetd {
            "greetd mode: real sign-in"
        } else {
            "Preview only: does not log you in"
        },
        pill.right() - space_token(16.0),
        pill.y() + 20.0,
        type_token(12.0),
        pal.on_chrome_muted,
        false,
    );
    if clip.is_some() {
        p.pop_clip();
    }
    app.hover = saved_hover;
}

/// Command pill: accent dot (cycles coral/teal/navy) |
/// Light/Dark/Glass segmented control. Right-aligned at `right`.
fn draw_command_bar(app: &mut App, text: &Text, p: &mut Painter, right: f32, pal: &Pal) {
    let pill_w = 320.0;
    let pill = Rect::new(right - pill_w, 20.0, pill_w, control_token(40.0));
    p.rounded_rect(pill, radius_token(20.0), pal.sidebar);
    let dot = Rect::new(pill.x() + space_token(8.0), pill.y() + 8.0, 24.0, 24.0);
    p.circle(
        Point::new(dot.x() + 12.0, dot.y() + 12.0),
        9.0,
        accent_fill(app),
    );
    p.circle_border(
        Point::new(dot.x() + 12.0, dot.y() + 12.0),
        9.0,
        stroke::FINE,
        Color::WHITE.with_alpha(border_alpha::STANDARD),
    );
    push_hit(&mut app.hits, dot, "accent-cycle", pill);
    let labels = [
        ("Light", ThemeKind::Light),
        ("Dark", ThemeKind::Dark),
        ("Glass", ThemeKind::Glass),
    ];
    let seg_w = 84.0;
    for (i, (label, kind)) in labels.iter().enumerate() {
        let r = Rect::new(
            pill.x() + space_token(44.0) + i as f32 * (seg_w + 4.0),
            pill.y() + 6.0,
            seg_w,
            control_token(28.0),
        );
        // As in the sidebar: no instant hover fill existed;
        // fade in the active row's white wash on the pill.
        let fade = app.hover_fades.fade(
            (1, i),
            app.kind != *kind
                && r.contains(app.hover)
                && app.power.phase == PowerPhase::Idle
                && app.controller.phase != GreeterPhase::SignedInDemo,
        );
        if app.kind == *kind {
            p.rounded_rect(r, radius_token(14.0), pal.accent);
        } else if fade > 0.001 {
            p.rounded_rect(
                r,
                radius_token(14.0),
                hover_fill(Color::WHITE.with_alpha(wash_alpha::SIDEBAR), fade),
            );
        }
        text.draw_center(
            p,
            label,
            r.x() + seg_w / 2.0,
            r.y() + 19.0,
            type_token(12.5),
            if app.kind == *kind {
                pal.on_accent
            } else {
                pal.on_chrome_muted
            },
            app.kind == *kind,
        );
        push_hit(
            &mut app.hits,
            r,
            format!("theme:{}", label.to_lowercase()),
            pill,
        );
    }
}

/// Render-only forced state card (empty/error/loading QA;
/// loading never claims async progress in the live greeter).
fn draw_state_overlay(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32, pal: &Pal) {
    let (title, body) = match app.ui_state {
        UiState::Empty => ("No users found", "The readout returned no sign-in users."),
        UiState::Error => (
            "Sign-in unavailable",
            "The authentication backend refused the request.",
        ),
        UiState::Loading => ("Loading greeter", "Reading users and sessions."),
        _ => return,
    };
    p.fill_rect(
        Rect::new(0.0, 0.0, w, h),
        Color::BLACK.with_alpha(scrim_alpha::SOFT),
    );
    let card = Rect::new(
        (w - panel_size::STATE_COMPACT_W) / 2.0,
        (h - panel_size::STATE_COMPACT_H) / 2.0,
        panel_size::STATE_COMPACT_W,
        panel_size::STATE_COMPACT_H,
    );
    p.rounded_rect(card, radius_token(16.0), pal.paper);
    p.border(card, radius_token(16.0), stroke::FINE, pal.border);
    chrome::crab_mark(
        p,
        Point::new(card.x() + 40.0, card.y() + 44.0),
        icon_token(9.0),
        pal.accent,
    );
    text.draw_bold(
        p,
        title,
        card.x() + space_token(66.0),
        card.y() + 50.0,
        type_token(18.0),
        pal.ink,
    );
    text.draw(
        p,
        body,
        card.x() + space_token(66.0),
        card.y() + 80.0,
        type_token(13.0),
        pal.muted,
    );
    text.draw(
        p,
        "Render QA state - labelled, not live data.",
        card.x() + space_token(66.0),
        card.y() + 160.0,
        type_token(11.5),
        pal.faint,
    );
}

#[allow(clippy::too_many_arguments)]
fn draw_greeter_panel(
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
    let cx = x + w / 2.0;
    let chip_label = if app.demo {
        "DEMO AUTH STUB"
    } else if app.greetd {
        "GREETD / PAM"
    } else {
        "PREVIEW ONLY"
    };
    let cw = text.width(chip_label, type_token(11.0)) + space_token(18.0);
    let chip = Rect::new(x + space_token(14.0), y + 12.0, cw, control_token(22.0));
    p.rounded_rect(
        chip,
        radius_token(11.0),
        pal.accent.with_alpha(wash_alpha::TINT),
    );
    p.border(
        chip,
        radius_token(11.0),
        stroke::HAIRLINE,
        pal.accent_ink.with_alpha(border_alpha::CHIP),
    );
    text.draw_center(
        p,
        chip_label,
        chip.x() + cw / 2.0,
        y + 27.0,
        type_token(11.0),
        pal.accent_ink,
        true,
    );
    let toggle = Rect::new(
        x + w - space_token(14.0) - 84.0,
        y + 10.0,
        84.0,
        control_token(26.0),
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
    push_hit(&mut app.hits, toggle, "hour12", card);

    let now = app.time.now_unix();
    let local = civil_from_unix(now, app.offset_min);
    text.draw_center(
        p,
        &format_time(&local, app.hour12, false),
        cx,
        y + 82.0,
        type_token(54.0) * ts,
        pal.ink,
        true,
    );
    text.draw_center(
        p,
        &format_date_long(&local),
        cx,
        y + 108.0,
        type_token(15.5) * ts,
        pal.muted,
        false,
    );
    text.draw_center(
        p,
        &format!("Local time ({})", app.offset_source.label()),
        cx,
        y + 126.0,
        type_token(11.5),
        pal.faint,
        false,
    );

    if let Some(user) = app.controller.current_user().cloned() {
        let center = Point::new(cx, y + 166.0);
        // Layered avatar: soft halo, accent disc, white ring.
        p.circle(center, 40.0, pal.accent.with_alpha(wash_alpha::TINT));
        p.circle(center, 34.0, pal.accent);
        p.circle_border(
            center,
            34.0,
            stroke::FOCUS,
            Color::WHITE.with_alpha(border_alpha::RING),
        );
        p.circle_border(
            center,
            40.0,
            stroke::FINE,
            pal.accent.with_alpha(border_alpha::RING_SOFT),
        );
        text.draw_center(
            p,
            &clean(&user.initials(), 4),
            cx,
            y + 176.0,
            type_token(22.0),
            Color::WHITE,
            true,
        );
        text.draw_center(
            p,
            &clean(&user.display_name, 64),
            cx,
            y + 218.0,
            type_token(21.0) * ts,
            pal.ink,
            true,
        );
        let sub = user_sub_line(&user.username, user.sample, &user.hint);
        text.draw_center(
            p,
            &text.fit(&sub, type_token(12.5), w - space_token(40.0)),
            cx,
            y + 238.0,
            type_token(12.5),
            pal.muted,
            false,
        );
    }

    // Credential field: opaque in every theme. Border turns
    // danger-red after a rejected entry; the field shakes
    // briefly (suppressed by Reduce motion).
    let feedback = app.controller.feedback(now);
    let shake = app
        .shake_started
        .map(|t| shake_offset_ms(t.elapsed().as_millis() as u64, app.a11y.reduce_motion))
        .unwrap_or(0.0);
    let field_w = 360.0f32.min((w - 32.0).max(140.0));
    let field = Rect::new(
        cx - field_w / 2.0 + shake,
        y + 252.0,
        field_w,
        control_token(48.0),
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
        EntryFeedback::Ready => pal.accent_ink,
    };
    p.border(field, radius_token(10.0), stroke::EMPHASIS, field_border);
    let lx = field.x() + 26.0;
    let ly = field.y() + 24.0;
    p.circle_border(Point::new(lx, ly - 5.0), 7.0, stroke::CHECK, pal.muted);
    p.rounded_rect(Rect::new(lx - 9.0, ly - 5.0, 18.0, 15.0), 3.0, pal.muted);
    p.circle(Point::new(lx, ly + 2.0), 2.6, pal.paper);
    let entry = &app.controller.entry;
    let visible_answer = if app.prompt == Some(AuthMessageKind::Visible) {
        app.controller
            .secure_entry()
            .map(|e| e.as_str().to_string())
            .filter(|t| !t.is_empty())
    } else {
        None
    };
    if let Some(visible) = &visible_answer {
        let _ = visible;
        // Visible PAM prompt: the answer is shown, by
        // definition. The fitted copy is wiped after drawing
        // instead of being dropped with the answer in it.
        let mut fitted = text.fit(visible, type_token(16.0), (field_w - 110.0).max(40.0));
        text.draw_center(
            p,
            &fitted,
            cx + 14.0,
            field.y() + 31.0,
            type_token(16.0),
            pal.ink,
            false,
        );
        wipe_string(&mut fitted);
        if let Some(mut v) = visible_answer {
            wipe_string(&mut v);
        }
    } else if entry.is_empty() {
        text.draw_center(
            p,
            &match app.prompt {
                Some(AuthMessageKind::Secret) => "Enter answer".to_string(),
                Some(AuthMessageKind::Visible) => "Type answer".to_string(),
                _ => format!("Enter {}", entry.kind().label().to_lowercase()),
            },
            cx + 14.0,
            field.y() + 31.0,
            type_token(16.0),
            pal.faint,
            false,
        );
    } else {
        let (dots, overflow) = entry_dots(entry.len());
        let spacing = if dots > 1 {
            18.0f32.min((field_w - 110.0).max(40.0) / (dots as f32 - 1.0))
        } else {
            18.0
        };
        let start = cx + 8.0 - (dots as f32 - 1.0) * spacing / 2.0;
        for i in 0..dots {
            p.circle(
                Point::new(start + i as f32 * spacing, field.y() + 24.0),
                5.5,
                pal.ink,
            );
        }
        if overflow {
            text.draw(
                p,
                "+",
                start + dots as f32 * spacing,
                field.y() + 29.0,
                type_token(12.0),
                pal.muted,
            );
        }
    }

    if app.greetd {
        // Real Caps state is not sensed (login5): say so
        // instead of an inert simulation chip.
        let _ = draw_caps_chip_label(text, p, field, false, pal, "caps?");
    } else {
        let caps_chip = draw_caps_chip(text, p, field, app.caps_lock, pal);
        push_hit(&mut app.hits, caps_chip, "caps-toggle", card);
    }
    let kind_btn = Rect::new(
        cx - field_w / 2.0,
        y + 314.0,
        (field_w / 2.0 - 10.0).max(90.0),
        control_token(32.0),
    );
    chrome::button(
        text,
        p,
        kind_btn,
        &format!("Use {} instead", entry.kind().other().label()),
        Btn::Normal,
        pal,
        kind_btn.contains(app.hover),
        type_token(13.0),
    );
    push_hit(&mut app.hits, kind_btn, "kind-toggle", card);
    if app.demo {
        let r = Rect::new(
            cx + 10.0,
            y + 314.0,
            (field_w / 2.0 - 10.0).max(90.0),
            control_token(32.0),
        );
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
        push_hit(&mut app.hits, r, "reject-toggle", card);
    } else {
        text.draw(
            p,
            if app.greetd {
                "Auth: greetd / PAM"
            } else {
                "Auth backend: none (stub)"
            },
            cx + 12.0,
            y + 335.0,
            type_token(12.5),
            pal.faint,
        );
    }

    // PAM prompt always shown (login5), announcements
    // setting or not; wrapped to two lines.
    if app.a11y.announcements || app.prompt.is_some() {
        let announcement = match caps_lock_hint(app.caps_lock && !app.greetd, entry.kind()) {
            Some(hint) => format!("{} · {hint}.", app.controller.announcement),
            None => app.controller.announcement.clone(),
        };
        let announcement = clean(&announcement, 240);
        let (color, bold) = match feedback {
            EntryFeedback::Ready => (pal.muted, false),
            _ => (pal.danger, true),
        };
        for (i, line) in text
            .wrap(
                &announcement,
                type_token(12.5) * ts,
                (w - space_token(48.0)).max(80.0),
                2,
            )
            .iter()
            .enumerate()
        {
            text.draw_center(
                p,
                line,
                cx,
                y + 358.0 + i as f32 * 16.0,
                type_token(12.5) * ts,
                color,
                bold,
            );
        }
    }

    let pad_y = y + 378.0;
    // The pad must end above the sign-in options row
    // (y + h - 146): compress it, or omit it when the
    // panel is too short, rather than letting the options
    // hits steal its last row.
    let pin_bh = pin_pad_button_h((y + h - 146.0 - 8.0) - pad_y);
    if entry.kind() == CredentialKind::Pin && pin_bh.is_none() {
        text.draw_center(
            p,
            "Type your PIN on the keyboard.",
            cx,
            pad_y + 32.0,
            type_token(13.5),
            pal.muted,
            false,
        );
    } else if entry.kind() == CredentialKind::Pin {
        let labels = [
            "1", "2", "3", "4", "5", "6", "7", "8", "9", "Clear", "0", "Back",
        ];
        let (bw, bh, gap) = (
            104.0f32.min((w - 46.0).max(180.0) / 3.0),
            pin_bh.unwrap_or(40.0),
            7.0,
        );
        let start_x = cx - (bw * 3.0 + gap * 2.0) / 2.0;
        for (i, label) in labels.iter().enumerate() {
            let r = Rect::new(
                start_x + (i % 3) as f32 * (bw + gap),
                pad_y + (i / 3) as f32 * (bh + gap),
                bw,
                bh,
            );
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
            push_hit(&mut app.hits, r, id, card);
        }
    } else {
        let panel_h = (h - 146.0 - 378.0 - space_token(12.0)).clamp(60.0, 181.0);
        let panel = Rect::new(
            cx - panel_size::PIN_PANEL_W / 2.0,
            pad_y,
            panel_size::PIN_PANEL_W,
            panel_h,
        );
        p.rounded_rect(panel, radius_token(10.0), pal.chip);
        p.border(panel, radius_token(10.0), stroke::HAIRLINE, pal.border);
        let session_name = app
            .controller
            .current_session()
            .map(|s| format!("{} ({})", clean(&s.name, 64), s.kind.label()))
            .unwrap_or_else(|| "none".into());
        let lines: [String; 8] = if app.greetd {
            [
                "Press Sign in; greetd/PAM will prompt.".into(),
                "Answers are held in a secure buffer,".into(),
                "wiped on submit, switch and cancel,".into(),
                "and relayed only to greetd.".into(),
                String::new(),
                format!("Session: {session_name}"),
                "Enter answers, Escape cancels the".into(),
                "conversation, Tab user, Ctrl+Tab session.".into(),
            ]
        } else {
            [
                "Type your password on the keyboard.".to_string(),
                "Characters are masked and, in this".into(),
                "preview, discarded immediately:".into(),
                "only the entry length is tracked.".into(),
                String::new(),
                format!("Session: {session_name}"),
                "Backspace corrects, Enter signs in,".into(),
                "Escape clears, Tab switches user.".into(),
            ]
        };
        for (i, line) in lines
            .iter()
            .take(((panel_h - 16.0) / 20.0) as usize)
            .enumerate()
        {
            text.draw_center(
                p,
                &text.fit(line, type_token(13.5), 308.0),
                cx,
                pad_y + 32.0 + i as f32 * 20.0,
                type_token(13.5),
                pal.muted,
                false,
            );
        }
    }

    // Sign-in options row (Windows-familiar): password / PIN
    // switch the entry kind; biometrics are honestly marked
    // not wired instead of implying they work.
    {
        let oy = y + h - 146.0;
        let options: [(&str, Option<&str>, bool); 3] = [
            (
                "Password",
                Some("kind-set:password"),
                entry.kind() == CredentialKind::Password,
            ),
            (
                "PIN",
                Some("kind-set:pin"),
                entry.kind() == CredentialKind::Pin,
            ),
            ("Face / fingerprint: not wired", None, false),
        ];
        let widths = options_widths(w);
        let total: f32 = widths.iter().sum::<f32>() + space_token(16.0);
        let mut ox = cx - total / 2.0;
        for (i, (label, id, selected)) in options.iter().enumerate() {
            let r = Rect::new(ox, oy, widths[i], control_token(34.0));
            chrome::button(
                text,
                p,
                r,
                label,
                if *selected {
                    Btn::Selected
                } else {
                    Btn::Normal
                },
                pal,
                r.contains(app.hover) && id.is_some(),
                type_token(12.5),
            );
            if let Some(id) = id {
                push_hit(&mut app.hits, r, *id, card);
            }
            ox += widths[i] + space_token(8.0);
        }
    }
    let remaining = app.controller.current_lockout().remaining_secs(now);
    let signin_w = panel_size::PIN_PANEL_W.min((w - 32.0).max(140.0));
    let signin = Rect::new(
        cx - signin_w / 2.0,
        y + h - 104.0,
        signin_w,
        control_token(46.0),
    );
    if remaining > 0 {
        p.rounded_rect(signin, radius_token(9.0), pal.chip);
        p.border(signin, radius_token(9.0), stroke::FINE, pal.border);
        text.draw_center(
            p,
            &format!("Try again in {}", format_countdown(remaining)),
            cx,
            signin.y() + 29.0,
            type_token(15.0),
            pal.muted,
            true,
        );
    } else {
        chrome::button_ex(
            text,
            p,
            signin,
            "Sign in",
            Btn::Accent,
            pal,
            chrome::BtnState {
                hover: signin.contains(app.hover),
                pressed: false,
                focused: app.power.phase == PowerPhase::Idle
                    && app.controller.phase == GreeterPhase::Greeter,
            },
            type_token(16.0),
        );
        push_hit(&mut app.hits, signin, "signin", card);
    }
    text.draw_center(
        p,
        &text.fit(
            &clean(&app.controller.users_source, 120),
            type_token(11.5),
            w - space_token(32.0),
        ),
        cx,
        y + h - 40.0,
        type_token(11.5),
        pal.faint,
        false,
    );
    text.draw_center(
        p,
        if app.greetd {
            "Answers go only to greetd; buffer wiped on submit/cancel."
        } else {
            "Typed characters are never stored in this preview."
        },
        cx,
        y + h - 18.0,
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
    // Users.
    let users_h = if h < breakpoint::SHORT_H {
        164.0
    } else {
        196.0
    };
    let users_card = Rect::new(x, y, w, users_h);
    chrome::card(p, users_card, pal, glass);
    chrome::heading(text, p, "Users", x + space_token(16.0), y + 28.0, pal);
    text.draw_right(
        p,
        &text.fit(
            &clean(&app.controller.users_source, 120),
            type_token(11.5),
            w - space_token(140.0),
        ),
        x + w - space_token(16.0),
        y + 28.0,
        type_token(11.5),
        pal.faint,
        false,
    );
    let mut ry = y + 42.0;
    let user_start = window_start(app.controller.users.len(), app.controller.selected_user, 3);
    for (i, u) in app
        .controller
        .users
        .iter()
        .enumerate()
        .skip(user_start)
        .take(3)
    {
        let row = Rect::new(
            x + space_token(12.0),
            ry,
            w - space_token(24.0),
            if h < breakpoint::SHORT_H {
                control_token(36.0)
            } else {
                control_token(44.0)
            },
        );
        let selected = i == app.controller.selected_user;
        if selected {
            chrome::card_selected(p, row, pal, glass);
        } else {
            chrome::list_row(p, row, pal, row.contains(app.hover), false);
        }
        p.circle(Point::new(row.x() + 26.0, ry + 22.0), 15.0, pal.sidebar);
        text.draw_center(
            p,
            &clean(&u.initials(), 4),
            row.x() + 26.0,
            ry + 27.0,
            type_token(11.0),
            Color::WHITE,
            true,
        );
        text.draw_bold(
            p,
            &text.fit(
                &clean(&u.display_name, 64),
                type_token(14.5),
                w - space_token(160.0),
            ),
            row.x() + space_token(52.0),
            ry + 20.0,
            type_token(14.5),
            pal.ink,
        );
        text.draw(
            p,
            &text.fit(
                &user_sub_line(&u.username, u.sample, &u.hint),
                type_token(12.0),
                w - space_token(160.0),
            ),
            row.x() + space_token(52.0),
            ry + 37.0,
            type_token(12.0),
            pal.muted,
        );
        if selected {
            text.draw_right(
                p,
                "Selected",
                row.x() + row.width() - space_token(14.0),
                ry + 27.0,
                type_token(12.0),
                pal.accent_ink,
                true,
            );
        }
        push_hit(&mut app.hits, row, format!("user:{i}"), users_card);
        ry += if h < breakpoint::SHORT_H {
            row_pitch::USER_COMPACT
        } else {
            row_pitch::USER
        };
    }
    if app.controller.users.len() > 3 {
        text.draw(
            p,
            &format!(
                "Showing {}-{} of {} users (Tab cycles)",
                user_start + 1,
                (user_start + 3).min(app.controller.users.len()),
                app.controller.users.len()
            ),
            x + space_token(16.0),
            y + users_h - 8.0,
            type_token(11.5),
            pal.faint,
        );
    }

    // Sessions.
    let sy = y + users_h + space_token(12.0);
    let sessions_h = if h < breakpoint::SHORT_H {
        156.0
    } else {
        188.0
    };
    let sessions_card = Rect::new(x, sy, w, sessions_h);
    chrome::card(p, sessions_card, pal, glass);
    chrome::heading(
        text,
        p,
        "Desktop session",
        x + space_token(16.0),
        sy + 28.0,
        pal,
    );
    text.draw_right(
        p,
        &text.fit(
            &clean(&app.controller.sessions_source, 120),
            type_token(11.5),
            w - space_token(220.0),
        ),
        x + w - space_token(16.0),
        sy + 28.0,
        type_token(11.5),
        pal.faint,
        false,
    );
    let mut ry = sy + 42.0;
    let session_start = window_start(
        app.controller.sessions.len(),
        app.controller.selected_session,
        3,
    );
    for (i, s) in app
        .controller
        .sessions
        .iter()
        .enumerate()
        .skip(session_start)
        .take(3)
    {
        let row = Rect::new(
            x + space_token(12.0),
            ry,
            w - space_token(24.0),
            if h < breakpoint::SHORT_H {
                control_token(36.0)
            } else {
                control_token(44.0)
            },
        );
        let selected = i == app.controller.selected_session;
        if selected {
            chrome::card_selected(p, row, pal, glass);
        } else {
            chrome::list_row(p, row, pal, row.contains(app.hover), false);
        }
        p.border(
            row,
            radius_token(8.0),
            if selected {
                stroke::GLYPH
            } else {
                stroke::HAIRLINE
            },
            if selected { pal.accent_ink } else { pal.border },
        );
        // Monitor glyph: screen + stand.
        let mx = row.x() + space_token(16.0);
        p.border(
            Rect::new(mx, ry + 8.0, 26.0, 17.0),
            3.0,
            stroke::EMPHASIS,
            if selected { pal.accent_ink } else { pal.muted },
        );
        p.line(
            Point::new(mx + 13.0, ry + 25.0),
            Point::new(mx + 13.0, ry + 30.0),
            stroke::FOCUS,
            pal.muted,
        );
        text.draw_bold(
            p,
            &text.fit(
                &clean(&s.name, 64),
                type_token(14.0),
                w - space_token(260.0),
            ),
            row.x() + space_token(54.0),
            ry + 23.0,
            type_token(14.0),
            pal.ink,
        );
        let right = if s.is_sample() {
            format!("{} - sample", s.kind.label())
        } else {
            format!("{} - {}", s.kind.label(), clean_identity(&s.id, 48))
        };
        text.draw_right(
            p,
            &text.fit(&right, type_token(12.0), (w - space_token(260.0)).max(0.0)),
            row.x() + row.width() - space_token(14.0),
            ry + 23.0,
            type_token(12.0),
            pal.muted,
            false,
        );
        push_hit(&mut app.hits, row, format!("session:{i}"), sessions_card);
        ry += if h < breakpoint::SHORT_H {
            row_pitch::SESSION_COMPACT
        } else {
            row_pitch::SESSION
        };
    }

    if app.controller.sessions.len() > 3 {
        text.draw(
            p,
            &format!(
                "Showing {}-{} of {} sessions (Ctrl+Tab cycles)",
                session_start + 1,
                (session_start + 3).min(app.controller.sessions.len()),
                app.controller.sessions.len()
            ),
            x + space_token(16.0),
            sy + sessions_h - 10.0,
            type_token(11.5),
            pal.faint,
        );
    }

    // Language/keyboard + accessibility + power.
    let by = sy + sessions_h + space_token(12.0);
    let bh = y + h - by;
    let bottom_card = Rect::new(x, by, w, bh);
    chrome::card(p, bottom_card, pal, glass);
    let col_w = (w - space_token(48.0)) / 2.0;
    chrome::heading(
        text,
        p,
        "Language and keyboard",
        x + space_token(16.0),
        by + 28.0,
        pal,
    );
    // Globe glyph.
    let g = Point::new(
        x + space_token(16.0)
            + text.width("Language and keyboard", type_token(13.5))
            + space_token(30.0),
        by + 22.0,
    );
    p.circle_border(g, 8.0, stroke::GLYPH, pal.muted);
    p.line(
        Point::new(g.x - 8.0, g.y),
        Point::new(g.x + 8.0, g.y),
        stroke::FINE,
        pal.muted,
    );
    p.line(
        Point::new(g.x, g.y - 8.0),
        Point::new(g.x, g.y + 8.0),
        stroke::FINE,
        pal.muted,
    );

    let stepper = |app: &mut App,
                   p: &mut Painter,
                   label: &str,
                   value: String,
                   row_y: f32,
                   prev: &str,
                   next: &str| {
        text.draw(
            p,
            label,
            x + space_token(16.0),
            row_y + 21.0,
            type_token(13.0),
            pal.muted,
        );
        let minus = Rect::new(
            x + space_token(16.0) + col_w - 150.0,
            row_y,
            34.0,
            control_token(30.0),
        );
        let plus = Rect::new(
            x + space_token(16.0) + col_w - 34.0,
            row_y,
            34.0,
            control_token(30.0),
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
            "+",
            Btn::Normal,
            pal,
            plus.contains(app.hover),
            type_token(15.0),
        );
        push_hit(&mut app.hits, minus, prev, bottom_card);
        push_hit(&mut app.hits, plus, next, bottom_card);
        text.draw_center(
            p,
            &text.fit(&value, type_token(12.5), 76.0),
            x + space_token(16.0) + col_w - 75.0,
            row_y + 20.0,
            type_token(12.5),
            pal.ink,
            true,
        );
    };
    stepper(
        app,
        p,
        "Language",
        app.locale.locale().name.to_string(),
        by + 44.0,
        "locale-prev",
        "locale-next",
    );
    stepper(
        app,
        p,
        "Keyboard",
        app.locale.keyboard().name.to_string(),
        by + 84.0,
        "kb-prev",
        "kb-next",
    );
    let notes = [
        format!("Locale: {}", app.locale.locale().code),
        format!("Layout: {}", app.locale.keyboard().code),
        if app.demo {
            "Demo: model only, not applied.".into()
        } else if app.greetd {
            "Keyboard applies via setxkbmap;".into()
        } else {
            "Keyboard applies via setxkbmap".into()
        },
        if app.demo {
            String::new()
        } else if app.greetd {
            "language is passed to the session.".into()
        } else {
            "on explicit change (live mode).".into()
        },
    ];
    for (i, line) in notes
        .iter()
        .take(if bh < 330.0 { 2 } else { 4 })
        .enumerate()
    {
        text.draw(
            p,
            line,
            x + space_token(16.0),
            by + 140.0 + i as f32 * 19.0,
            type_token(12.0),
            pal.faint,
        );
    }

    // Accessibility column.
    let ax = x + space_token(32.0) + col_w;
    chrome::heading(text, p, "Accessibility", ax, by + 28.0, pal);
    let toggles: [(&str, bool, &str); 7] = [
        ("Large text", app.a11y.large_text, "a11y-large"),
        ("High contrast", app.a11y.high_contrast, "a11y-contrast"),
        ("Reduce motion", app.a11y.reduce_motion, "a11y-motion"),
        ("Announcements", app.a11y.announcements, "a11y-announce"),
        ("Screen reader", app.a11y.screen_reader, "a11y-reader"),
        ("On-screen kbd", app.a11y.on_screen_keyboard, "a11y-osk"),
        ("Magnifier", app.a11y.magnifier, "a11y-magnifier"),
    ];
    let bw = (col_w - space_token(8.0)) / 2.0;
    for (i, (label, on, id)) in toggles.iter().enumerate() {
        let r = Rect::new(
            ax + (i % 2) as f32 * (bw + space_token(8.0)),
            by + 44.0 + (i / 2) as f32 * 40.0,
            bw,
            control_token(32.0),
        );
        chrome::button(
            text,
            p,
            r,
            label,
            if *on { Btn::Selected } else { Btn::Normal },
            pal,
            r.contains(app.hover),
            type_token(12.0),
        );
        push_hit(&mut app.hits, r, *id, bottom_card);
    }
    if bh >= 330.0 {
        text.draw(
            p,
            if app.demo {
                "Reader / keyboard / magnifier are model toggles (demo)."
            } else {
                "Reader / keyboard / magnifier launch real tools."
            },
            ax,
            by + 44.0 + 4.0 * 40.0 + 14.0,
            type_token(11.5),
            pal.faint,
        );
    }

    // Power row.
    let py = by + bh - 78.0;
    p.fill_rect(
        Rect::new(
            x + space_token(16.0),
            py - space_token(12.0),
            w - space_token(32.0),
            1.0,
        ),
        pal.border,
    );
    // Power glyph: ring + stem.
    let pc = Point::new(x + 26.0, py + 20.0);
    p.circle_border(pc, 10.0, stroke::GLYPH_BOLD, pal.danger);
    p.line(
        Point::new(pc.x, pc.y - 14.0),
        Point::new(pc.x, pc.y - 2.0),
        stroke::GLYPH_HEAVY,
        pal.danger,
    );
    text.draw_bold(
        p,
        "Power",
        x + space_token(46.0),
        py + 25.0,
        type_token(13.5),
        pal.ink,
    );
    text.draw(
        p,
        if app.greetd {
            "Confirm, then logind executes"
        } else {
            "Plan + confirm, never executed here"
        },
        x + space_token(46.0),
        py + 43.0,
        type_token(11.5),
        pal.faint,
    );
    // Buttons shrink to the card instead of spilling left
    // over the Power label / outside the card at narrow
    // widths (their hits would follow them out).
    let power_bw = 118.0f32.min(((w - space_token(32.0)) / 3.0 - space_token(8.0)).max(40.0));
    let mut bx = x + w - space_token(16.0) - power_bw * 3.0 - space_token(16.0);
    for (label, id) in [
        ("Sleep", "power:sleep"),
        ("Restart", "power:restart"),
        ("Shut down", "power:shutdown"),
    ] {
        let r = Rect::new(bx, py, power_bw, control_token(42.0));
        chrome::button(
            text,
            p,
            r,
            label,
            Btn::Danger,
            pal,
            r.contains(app.hover),
            type_token(13.5),
        );
        push_hit(&mut app.hits, r, id, bottom_card);
        bx += power_bw + space_token(8.0);
    }
}

/// Opaque dialog (suite rule: dialogs never use glass).
fn opaque_dialog(p: &mut Painter, w: f32, h: f32, dw: f32, dh: f32, pal: &Pal) -> Rect {
    p.fill_rect(
        Rect::new(0.0, 0.0, w, h),
        Color::BLACK.with_alpha(scrim_alpha::LIGHT),
    );
    let r = Rect::new((w - dw) / 2.0, (h - dh) / 2.0, dw, dh);
    p.shadow(
        r,
        radius_token(14.0),
        elevation::CARD_SM.offset(),
        elevation::CARD_SM.blur,
        Color::BLACK.with_alpha(shadow_alpha::CARD),
    );
    p.rounded_rect(r, radius_token(14.0), pal.sidebar.with_alpha(255));
    p.border(r, radius_token(14.0), stroke::GLYPH, pal.accent);
    r
}

#[allow(clippy::too_many_arguments)]
fn dialog_button(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    r: Rect,
    label: &str,
    accent: bool,
    id: &str,
    pal: &Pal,
    container: Rect,
) {
    if accent {
        p.rounded_rect(r, radius_token(9.0), pal.accent);
        text.draw_center(
            p,
            label,
            r.x() + r.width() / 2.0,
            r.y() + 27.0,
            type_token(14.5),
            Color::WHITE,
            true,
        );
    } else {
        p.rounded_rect(
            r,
            radius_token(9.0),
            Color::WHITE.with_alpha(wash_alpha::CARD),
        );
        p.border(
            r,
            radius_token(9.0),
            stroke::HAIRLINE,
            Color::WHITE.with_alpha(border_alpha::GLASS),
        );
        text.draw_center(
            p,
            label,
            r.x() + r.width() / 2.0,
            r.y() + 27.0,
            type_token(14.5),
            Color::WHITE,
            false,
        );
    }
    // Clipped dialog button registers no hit: when the
    // confirm button is clipped by the dialog/window the
    // dialog is cancel-only (Escape also cancels).
    push_hit(&mut app.hits, r, id, container);
}

fn draw_signed_in_dialog(app: &mut App, text: &Text, p: &mut Painter, w: f32, h: f32, pal: &Pal) {
    let dw = dialog::STANDARD
        .width
        .min((w - space_token(dialog::EDGE_MARGIN)).max(200.0));
    let r = opaque_dialog(p, w, h, dw, dialog::STANDARD.height, pal);
    chrome::crab_mark(
        p,
        Point::new(r.x() + 52.0, r.y() + 58.0),
        icon_token(9.0),
        pal.accent,
    );
    text.draw_bold(
        p,
        "Preview only: does not log you in",
        r.x() + space_token(96.0),
        r.y() + 52.0,
        type_token(19.0),
        Color::WHITE,
    );
    let user = clean(
        app.controller
            .current_user()
            .map(|u| u.display_name.as_str())
            .unwrap_or_default(),
        64,
    );
    let session = app
        .controller
        .current_session()
        .map(|s| format!("{} ({})", clean(&s.name, 64), s.kind.label()))
        .unwrap_or_default();
    let lines = [
        "The demo stub accepted the entry without verifying".to_string(),
        "anything. No credential was checked, nothing was".into(),
        "stored, and no session was started.".into(),
        String::new(),
        format!("Would sign in: {user}"),
        format!("Would start: {session}"),
        "Real login needs greetd/PAM, Winlogon or".into(),
        "loginwindow. See docs/LOGIN_SCREEN.md.".into(),
    ];
    for (i, line) in lines.iter().enumerate() {
        text.draw(
            p,
            &text.fit(line, type_token(13.5), dw - space_token(120.0)),
            r.x() + space_token(96.0),
            r.y() + 82.0 + i as f32 * 20.0,
            type_token(13.5),
            Color::WHITE.with_alpha(ink_alpha::BODY),
        );
    }
    let btn = Rect::new(
        r.x() + dw - space_token(16.0) - 170.0,
        r.y() + 300.0 - 42.0 - space_token(16.0),
        170.0,
        control_token(42.0),
    );
    let dialog_clip = rect_intersect(r, Rect::new(0.0, 0.0, w, h));
    dialog_button(
        app,
        text,
        p,
        btn,
        "Back to greeter",
        true,
        "signout",
        pal,
        dialog_clip,
    );
}

fn draw_power_dialog(app: &mut App, text: &Text, p: &mut Painter, w: f32, h: f32, pal: &Pal) {
    let dw = dialog::POWER
        .width
        .min((w - space_token(dialog::EDGE_MARGIN)).max(200.0));
    let r = opaque_dialog(p, w, h, dw, dialog::POWER.height, pal);
    let (action, confirming) = match app.power.phase {
        PowerPhase::Confirming(a) => (a, true),
        PowerPhase::PlannedNotExecuted(a) => (a, false),
        PowerPhase::Idle => return,
    };
    // Power glyph in a ring.
    let pc = Point::new(r.x() + 52.0, r.y() + 54.0);
    p.circle_border(pc, 17.0, stroke::DISPLAY, pal.accent);
    p.line(
        Point::new(pc.x, pc.y - 23.0),
        Point::new(pc.x, pc.y - 4.0),
        stroke::DISPLAY_BOLD,
        pal.accent,
    );
    let title = if confirming {
        format!("{} this computer?", action.label())
    } else {
        format!("{} planned - not executed", action.label())
    };
    text.draw_bold(
        p,
        &title,
        r.x() + space_token(96.0),
        r.y() + 52.0,
        type_token(19.0),
        Color::WHITE,
    );
    let mut lines: Vec<String> = Vec::new();
    if confirming {
        if app.greetd {
            lines.push("Confirming asks logind to do this now".into());
            lines.push("(interactive=false). A refusal is".into());
            lines.push("reported, not hidden.".into());
        } else {
            lines.push("This preview will only record the plan.".into());
            lines.push("It cannot sleep, restart or shut down".into());
            lines.push("anything - there is no execution path.".into());
        }
        lines.push("Other signed-in sessions: not queried;".into());
        lines.push("this greeter claims no count for them.".into());
        if let Some(warning) = app.power.warning() {
            lines.push(String::new());
            for l in text.wrap(
                &clean(&warning, 240),
                type_token(13.5),
                dw - space_token(120.0),
                3,
            ) {
                lines.push(l);
            }
        }
        lines.push(String::new());
        lines.push("Production plan:".into());
        for l in text.wrap(action.plan(), type_token(12.5), dw - space_token(120.0), 3) {
            lines.push(l);
        }
    } else {
        lines.push("Confirmed in the model, deliberately not".into());
        lines.push("executed. A real greeter would now hand".into());
        lines.push("off to logind / Winlogon / loginwindow.".into());
        lines.push(String::new());
        for l in text.wrap(action.plan(), type_token(12.5), dw - space_token(120.0), 3) {
            lines.push(l);
        }
    }
    for (i, line) in lines.iter().take(11).enumerate() {
        text.draw(
            p,
            line,
            r.x() + space_token(96.0),
            r.y() + 82.0 + i as f32 * 20.0,
            type_token(13.5),
            Color::WHITE.with_alpha(ink_alpha::BODY),
        );
    }
    let by = r.y() + 344.0 - 42.0 - space_token(16.0);
    let dialog_clip = rect_intersect(r, Rect::new(0.0, 0.0, w, h));
    if confirming {
        let cancel = Rect::new(
            r.x() + dw - space_token(16.0) - 150.0 - space_token(12.0) - 170.0,
            by,
            150.0,
            control_token(42.0),
        );
        dialog_button(
            app,
            text,
            p,
            cancel,
            "Cancel",
            false,
            "power-cancel",
            pal,
            dialog_clip,
        );
        let confirm = Rect::new(
            r.x() + dw - space_token(16.0) - 170.0,
            by,
            170.0,
            control_token(42.0),
        );
        dialog_button(
            app,
            text,
            p,
            confirm,
            action.confirm_label(),
            true,
            "power-confirm",
            pal,
            dialog_clip,
        );
    } else {
        let ok = Rect::new(
            r.x() + dw - space_token(16.0) - 150.0,
            by,
            150.0,
            control_token(42.0),
        );
        dialog_button(app, text, p, ok, "OK", true, "power-ok", pal, dialog_clip);
    }
}

// ---------- args + main ----------

struct Args {
    theme: Option<ThemeKind>,
    render: Option<String>,
    demo: bool,
    greetd: bool,
    real: bool,
    help: bool,
    state: SeedState,
    offset_min: Option<i32>,
    now: Option<i64>,
    prefs: Option<String>,
}

fn check_path_value(name: &str, v: &str) -> Result<(), String> {
    if v == "-" || v.starts_with('-') {
        return Err(format!("{name} needs a real path, not a flag-shaped value"));
    }
    if v.trim().is_empty() || v.trim() != v {
        return Err(format!("{name} needs a non-blank, unpadded path"));
    }
    if v.len() > 4096 || v.chars().any(|c| c.is_control()) {
        return Err(format!("{name} path is oversize or contains controls"));
    }
    Ok(())
}

fn parse_args(args: Vec<String>) -> Result<Args, String> {
    let mut a = Args {
        theme: None,
        render: None,
        demo: false,
        greetd: false,
        help: false,
        real: false,
        state: SeedState::Greeter,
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
            // Never echo the value: argv can carry anything.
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
        // Bounded argv: the documented flags need at most a
        // dozen tokens, and no value (path included) exceeds
        // the path cap. Refuse hostile bulk by name.
        if count > 32 {
            return Err("too many arguments (try --help)".into());
        }
        if arg.len() > 4096 {
            return Err("argument is oversize (try --help)".into());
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
            "--greetd" => {
                flag(&inline, "--greetd")?;
                dup(a.greetd, "--greetd")?;
                a.greetd = true;
            }
            "--real" => {
                flag(&inline, "--real")?;
                dup(a.real, "--real")?;
                a.real = true;
            }
            "--theme" => {
                dup(a.theme.is_some(), "--theme")?;
                let v = value(&mut it, "--theme", false)?;
                a.theme = Some(
                    theme_exact(&v)
                        .ok_or_else(|| "unknown theme (light|dark|glass)".to_string())?,
                );
            }
            "--render" => {
                dup(a.render.is_some(), "--render")?;
                let v = value(&mut it, "--render", false)?;
                check_path_value("--render", &v)?;
                a.render = Some(v);
            }
            "--state" => {
                dup(seen_state, "--state")?;
                seen_state = true;
                let v = value(&mut it, "--state", false)?;
                // Documented lowercase state names only
                // (proof17): no case-folded aliases.
                a.state =
                    match v.as_str() {
                        "greeter" => SeedState::Greeter,
                        "password" => SeedState::Password,
                        "pin" => SeedState::Pin,
                        "lockout" => SeedState::Lockout,
                        "error" => SeedState::Error,
                        "power" => SeedState::Power,
                        "signed-in" => SeedState::SignedIn,
                        _ => return Err(
                            "unknown state (greeter|password|pin|error|lockout|power|signed-in)"
                                .into(),
                        ),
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
                check_path_value("--prefs", &v)?;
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
            _other => return Err("unknown argument (try --help)".into()),
        }
    }
    if a.help && count > 1 {
        return Err("--help cannot be combined with other arguments".into());
    }
    if a.greetd && a.real {
        return Err(
            "--real cannot be combined with --greetd (greetd always uses the real readout)".into(),
        );
    }
    if a.greetd && (a.demo || a.render.is_some()) {
        return Err("--greetd cannot be combined with --demo/--state/--render".into());
    }
    if a.greetd && a.offset_min.is_some() {
        // The greeter's civil time must come from the system,
        // not an argv override (login3).
        return Err("--offset-min cannot be combined with --greetd".into());
    }
    if a.prefs.is_some() && (a.demo || a.render.is_some()) {
        // Explicit prefs are live-mode only; silently ignoring
        // them in demo/render is false-ready.
        return Err("--prefs cannot be combined with --demo/--state/--render".into());
    }
    if a.now.is_some() && !a.demo && a.render.is_none() {
        // A frozen clock outside demo/render would freeze the
        // family gate, lockout and power deadlines in a live
        // preview; --state implies demo and is covered.
        return Err("--now requires --demo, --state or --render".into());
    }
    if a.greetd && a.now.is_some() {
        // A frozen clock would freeze family-gate evaluation,
        // lockout timing, and power-confirm deadlines in the
        // real greeter.
        return Err("--now cannot be combined with --greetd".into());
    }
    Ok(a)
}

const HELP: &str = "\
Crabby Login - greeter (preview by default; --greetd logs you in)

Usage: crabby-login [--theme light|dark|glass] [--demo] [--real]
                    [--greetd]
                    [--state greeter|password|pin|error|lockout|power|signed-in]
                    [--offset-min N] [--now UNIX]
                    [--render out.png]

  --theme <name>   Start in Light, Dark or Glass (default: light;
                   env CRABBY_LOGIN_THEME works too)
  --demo           Frozen clock, sample users/sessions and the
                   labelled demo auth stub (accepts any entry,
                   verifies nothing; Simulate reject previews
                   lockout). Accessibility/keyboard are model-only.
  --greetd         Real greeter mode. Requires GREETD_SOCK
                   (shape-checked and connected at startup;
                   refused honestly when absent/invalid).
                   Window Close is ignored. Relays PAM
                   prompts from greetd, answers from a wiped
                   secure buffer, starts the selected session
                   via greetd, and sends confirmed power actions
                   to logind. Cannot combine with
                   --demo/--state/--render.
  --real           Force the real /etc/passwd + XDG session
                   readout even with --demo/--render
  --state <name>   Seed a preview state (implies --demo)
  --offset-min <n> Local UTC offset in minutes (default: env
                   CRABBY_TZ_OFFSET_SECS, else system date, else
                   UTC; refused with --greetd, where the system
                   offset is always used and the env is ignored)
  --now <unix>     Freeze the clock at this Unix time (QA;
                   requires --demo, --state or --render)
  --prefs <path>   Remembered user/session/locale/keyboard/
                   accessibility file (env CRABBY_LOGIN_PREFS;
                   default: Crabby config directory; live
                   mode only, refused with demo/render)
  --render <path>  Render one frame headlessly to a PNG and exit
                   (demo state; env CRABBY_LOGIN_RENDER too).
                   Destination must not exist (never clobbers);
                   with --real it can contain real display names
  --help           This text

Security: without --greetd this window does not log you in,
start a session, verify any credential, or execute power
actions; typed characters are discarded (length only) and
sign-in fails closed. In live mode, accessibility toggles
launch allowlisted tools (orca, onboard/squeekboard, magnifier
via gsettings) and keyboard changes apply via setxkbmap with
read-back. See docs/LOGIN_SCREEN.md.
";

/// Refuse a render destination that would be written through a symlink:
/// the destination file itself and every existing parent component must
/// be plain (macOS canonical /tmp, /var, /etc links exempt).
fn check_render_destination(path: &std::path::Path) -> Result<(), String> {
    // Depth cap: a render path is a screenshot destination,
    // not an arbitrary deep tree to create.
    if path.components().count() > 64 {
        return Err("refusing render destination: path is too deep".into());
    }
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err("refusing symlinked/non-regular render destination".into());
        }
        // Documented never-clobber, refused here by name
        // rather than as a generic open failure later.
        return Err("refusing existing render destination (never clobbers)".into());
    }
    let mut cur = path.parent();
    let mut missing = 0usize;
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
            // missed until directories had already been created
            // inside the link target. Creation depth is capped.
            Err(_) => {
                missing += 1;
                if missing > 8 {
                    return Err(
                        "refusing render destination: too many missing parent directories".into(),
                    );
                }
            }
        }
        cur = dir.parent();
    }
    Ok(())
}

/// Create missing render parent directories one component at
/// a time, mode 0700 on Unix, re-checking each component is
/// not a symlink as we go. (Std-only: no openat/dirfd, so a
/// same-user race swapping a component between check and
/// create is narrowed, not eliminated; the destination file
/// itself is opened O_NOFOLLOW|create_new.)
fn create_render_parents(parent: &std::path::Path) -> Result<(), String> {
    let mut missing: Vec<std::path::PathBuf> = Vec::new();
    let mut cur = Some(parent);
    while let Some(dir) = cur {
        if dir.as_os_str().is_empty() || dir.exists() {
            break;
        }
        missing.push(dir.to_path_buf());
        cur = dir.parent();
    }
    for dir in missing.iter().rev() {
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        match builder.create(dir) {
            Ok(()) => {}
            // Lost a race with a concurrent creator: accept
            // only if it is now a real directory (checked
            // again by check_render_destination afterwards).
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => {
                return Err(format!(
                    "create render parent: {}",
                    clean(&e.to_string(), 160)
                ))
            }
        }
        if let Ok(meta) = std::fs::symlink_metadata(dir) {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err("refusing symlinked render parent".into());
            }
        }
    }
    Ok(())
}

fn write_render_png(path: &str, png: &[u8]) -> Result<(), String> {
    let dest = std::path::Path::new(path);
    check_render_destination(dest)?;
    if let Some(parent) = dest.parent() {
        if !parent.as_os_str().is_empty() {
            create_render_parents(parent)?;
            check_render_destination(dest)?;
        }
    }
    // Open with O_NOFOLLOW on Unix so a destination swapped
    // for a symlink after the check above is refused at open
    // instead of written through.
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true); // never clobber/hardlink-truncate existing file
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let flags = 0o400000;
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let flags = 0x0100;
        options.custom_flags(flags).mode(0o600);
    }
    use std::io::Write;
    let mut file = options
        .open(dest)
        .map_err(|e| format!("write screenshot png: {}", clean(&e.to_string(), 160)))?;
    // A partial file must not survive a failed write: it
    // would look like a finished screenshot.
    if let Err(e) = file.write_all(png).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = std::fs::remove_file(dest);
        return Err(format!(
            "write screenshot png: {}",
            clean(&e.to_string(), 160)
        ));
    }
    Ok(())
}

/// Read an env var strictly: unset is `None`; set-but-non-UTF8
/// or set-but-blank is an error (never silently ignored, and
/// the value is never echoed).
fn env_string(name: &str) -> Result<Option<String>, String> {
    match std::env::var_os(name) {
        None => Ok(None),
        Some(v) if v.len() > 4096 => Err(format!("{name} is set but oversize")),
        Some(v) => match v.into_string() {
            Ok(v) if !v.trim().is_empty() => Ok(Some(v)),
            Ok(_) => Err(format!("{name} is set but blank")),
            Err(_) => Err(format!("{name} is set but not valid UTF-8")),
        },
    }
}

/// Framebuffer pixel cap for the window loop: a hostile or
/// corrupt window size/scale must not force an unbounded
/// allocation every frame. Dimensions are clamped
/// proportionally; the buffer itself is reused across frames
/// at the same size.
const MAX_FB_PIXELS: u64 = 16_777_216; // 4096x4096

fn capped_fb_size(w: u32, h: u32, scale: f32) -> (u32, u32) {
    let scale = if scale.is_finite() && scale > 0.0 {
        scale.min(4.0)
    } else {
        1.0
    };
    let mut pw = ((w as f32 * scale) as u32).max(1);
    let mut ph = ((h as f32 * scale) as u32).max(1);
    while u64::from(pw) * u64::from(ph) > MAX_FB_PIXELS {
        pw = (pw / 2).max(1);
        ph = (ph / 2).max(1);
        if pw == 1 && ph == 1 {
            break;
        }
    }
    (pw, ph)
}

fn main() {
    platform::enable_dpi_awareness();
    let argv = match utf8_args(std::env::args_os().skip(1)) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("crabby-login: {}", clean(&e, 200));
            std::process::exit(2);
        }
    };
    let args = match parse_args(argv) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("crabby-login: {}", clean(&e, 200));
            std::process::exit(2);
        }
    };
    if args.help {
        print!("{HELP}");
        return;
    }
    // Set-but-invalid env is an error, not a silent default.
    let env_or_exit = |name: &str| match env_string(name) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("crabby-login: {}", clean(&e, 200));
            std::process::exit(2);
        }
    };
    // Set-but-invalid env errors even when CLI overrides it
    // (login5), and env paths get CLI path validation.
    let env_theme = env_or_exit("CRABBY_LOGIN_THEME").map(|v| {
        theme_exact(&v).unwrap_or_else(|| {
            eprintln!("crabby-login: CRABBY_LOGIN_THEME is set but is not light|dark|glass");
            std::process::exit(2);
        })
    });
    crabby_suite_ui::load_and_publish_density();
    let kind = args.theme.or(env_theme).unwrap_or(ThemeKind::Light);
    let accent = match env_accent(std::env::var_os("CRABBY_LOGIN_ACCENT")) {
        // Shared appearance.accent seeds; per-app env wins.
        Ok(v) => v.unwrap_or_else(load_shared_accent),
        Err(e) => {
            eprintln!("crabby-login: {}", clean(&e, 200));
            std::process::exit(2);
        }
    };
    let ui_state = match env_ui_state(std::env::var_os("CRABBY_LOGIN_STATE")) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("crabby-login: {}", clean(&e, 200));
            std::process::exit(2);
        }
    };
    let render_size = match std::env::var_os("CRABBY_LOGIN_RENDER_SIZE") {
        None => None,
        Some(v) => match (v.len() <= 9)
            .then(|| v.into_string().ok())
            .flatten()
            .and_then(|v| parse_render_size(&v))
        {
            Some(sz) => Some(sz),
            None => {
                eprintln!(
                    "crabby-login: CRABBY_LOGIN_RENDER_SIZE is not WxH in 1000x720..3840x2160"
                );
                std::process::exit(2);
            }
        },
    };
    let env_render = env_or_exit("CRABBY_LOGIN_RENDER").map(|v| {
        if let Err(e) = check_path_value("CRABBY_LOGIN_RENDER", &v) {
            eprintln!("crabby-login: {}", clean(&e, 200));
            std::process::exit(2);
        }
        v
    });
    let render = args.render.clone().or(env_render);
    if args.prefs.is_some() && render.is_some() {
        eprintln!("crabby-login: --prefs cannot be combined with --demo/--state/--render");
        std::process::exit(2);
    }
    if (ui_state.is_some() || render_size.is_some()) && render.is_none() {
        eprintln!("crabby-login: CRABBY_LOGIN_STATE/RENDER_SIZE are render-only");
        std::process::exit(2);
    }
    let demo = args.demo || render.is_some();
    if args.greetd && demo {
        eprintln!("crabby-login: --greetd cannot be combined with --demo/--render");
        std::process::exit(2);
    }
    // greetd socket: shape-validated, then actually connected
    // at startup (no session begun) so a dead/planted socket
    // is refused now, not after the user types a password.
    let mut greetd_session = None;
    if args.greetd {
        if let Err(e) = validate_greetd_sock_shape(std::env::var_os("GREETD_SOCK").as_deref()) {
            eprintln!("crabby-login: {}", clean(&e, 200));
            std::process::exit(2);
        }
        match GreetdSession::connect_env() {
            Ok(session) => greetd_session = Some(session),
            Err(e) => {
                eprintln!(
                    "crabby-login: greetd socket check failed: {}",
                    clean(&e, 200)
                );
                std::process::exit(2);
            }
        }
    }
    let (offset_min, offset_source) = if args.greetd {
        // System offset only: --offset-min is refused with
        // --greetd and CRABBY_TZ_OFFSET_SECS is ignored.
        system_offset_min()
    } else {
        match args.offset_min {
            Some(n) => (n, OffsetSource::Explicit),
            None if demo => (-300, OffsetSource::Explicit),
            None => {
                // A set-but-invalid offset env is an error in
                // live preview, not a silent UTC fallback.
                if let Some(v) = env_or_exit("CRABBY_TZ_OFFSET_SECS") {
                    if crabby_login::time::parse_env_offset_secs(&v).is_none() {
                        eprintln!(
                            "crabby-login: CRABBY_TZ_OFFSET_SECS is set but invalid or out of range"
                        );
                        std::process::exit(2);
                    }
                }
                discover_offset_min()
            }
        }
    };
    let env_prefs = env_or_exit("CRABBY_LOGIN_PREFS").map(|v| {
        if let Err(e) = check_path_value("CRABBY_LOGIN_PREFS", &v) {
            eprintln!("crabby-login: {}", clean(&e, 200));
            std::process::exit(2);
        }
        v
    });
    let prefs_path = if demo {
        if env_prefs.is_some() {
            eprintln!("crabby-login: warning: CRABBY_LOGIN_PREFS is ignored in demo/render mode");
        }
        None
    } else {
        args.prefs
            .clone()
            .or(env_prefs)
            .map(std::path::PathBuf::from)
            .or_else(default_path)
    };
    let mut app = App::new(
        kind,
        demo,
        args.greetd,
        args.real,
        offset_min,
        offset_source,
        args.now,
        args.state,
        prefs_path,
    );
    app.accent = accent;
    if let Some(st) = ui_state {
        app.ui_state = st;
        if st == UiState::Dialog
            && app.power.phase == PowerPhase::Idle
            && app.controller.phase != GreeterPhase::SignedInDemo
        {
            app.power
                .request_at(PowerAction::ShutDown, app.time.now_unix());
            app.arm_power_confirm();
        }
    }
    if args.greetd {
        app.greetd_session = greetd_session;
        // Append, never replace: sample/prefs/family warnings
        // already in the status must survive (login4).
        app.status = format!(
            "{} Socket verified at startup.",
            app.status.trim_end_matches('.')
        );
    }
    let text = Text::load();

    if let Some(path) = render {
        let (w, h) = render_size.unwrap_or((1280, 820));
        let mut fb = Framebuffer::new(w, h);
        draw(&mut app, &text, &mut fb, w as f32, h as f32, 1.0);
        let png = encode_png_argb(fb.pixels(), w, h);
        if let Err(e) = write_render_png(&path, &png) {
            eprintln!("crabby-login: {}", clean(&e, 240));
            std::process::exit(2);
        }
        // No raw path echo.
        println!("rendered screenshot ({w}x{h})");
        return;
    }

    let config = WindowConfig {
        title: if args.greetd {
            "Crabby Login (greetd)".into()
        } else {
            "Crabby Login (preview - does not log you in)".into()
        },
        width: 1280,
        height: 820,
    };
    let mut window = match create_window(&config) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("crabby-login: {}", clean(&e.to_string(), 200));
            std::process::exit(1);
        }
    };
    let (mut w, mut h) = window.size();
    // Shared frame pacing + damage: hover moves repaint/
    // present only the damaged region into a retained
    // framebuffer; everything else is a full frame. Pending
    // flags live outside the loop (see PendingRedraw) so a
    // coalesced hover can never lose a dialog/lockout frame.
    // The 250ms tick cap keeps clock/lockout/power expiry and
    // PAM prompt deadlines live without full repaints.
    let mut pacer = chrome::motion::frame_pacer();
    pacer.request_redraw();
    let mut damage = DamageSet::new();
    let mut fb: Option<Framebuffer> = None;
    let mut pending = PendingRedraw::default();
    pending.request_full();
    let mut last_clock_sec = app.time.now_unix();
    let mut hover_last_tick = Instant::now();
    let mut hover_prev = app.hover;
    // Press/release target: activation happens on release
    // over the same hit in the same state generation, so
    // pressing a button (above all power-confirm) and
    // dragging off it cancels instead of firing on
    // mouse-down, and a press from a previous dialog/state
    // cannot fire the same-named hit of the next one.
    let mut pressed: Option<Press> = None;
    loop {
        let generation_before_tick = app.state_generation;
        app.tick();
        if app.state_generation != generation_before_tick {
            // Tick transition (prompt/entry idle wipe, power
            // expiry, readout change): repaint fully now so
            // no visible-answer/dialog pixels linger in the
            // retained framebuffer until the clock rolls.
            pending.request_full();
        }
        // Advance hover fades; while animating damage the
        // neighbourhood around the old/new pointer (same
        // rect as MouseMove, same modal gate) and cap the
        // wait at the frame interval.
        let hover_animating = app
            .hover_fades
            .tick(hover_last_tick.elapsed().as_secs_f32());
        hover_last_tick = Instant::now();
        if hover_animating
            && app.power.phase == PowerPhase::Idle
            && app.controller.phase != GreeterPhase::SignedInDemo
        {
            for rect in hover_damage_rects(w, [hover_prev, app.hover]) {
                damage.add_rect(rect);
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
                // A greeter must not be closable out from under
                // greetd: Close is ignored in greetd mode
                // (except once the session has Started, when
                // should_exit already ends the loop).
                if app.greetd && !app.should_exit {
                    app.status =
                        "Close ignored in greetd mode; sign in or use the power menu.".into();
                } else {
                    app.persist_prefs();
                    break;
                }
            }
            Some(Event::Resize { width, height }) => {
                w = width;
                h = height;
                fb = None;
                // Hits describe the old geometry until the
                // next draw; a click landing before it must
                // not hit a target that has moved.
                app.hits.clear();
                pressed = None;
                pending.request_full();
            }
            Some(Event::Focus(false)) => {
                // A release missed while unfocused must not
                // leave Enter (or a press) stuck down, and
                // hover must not paint a target the pointer
                // has left. The entry itself is kept: an
                // on-screen keyboard / reader taking focus
                // mid-entry is legitimate, and the idle
                // wipe still bounds it.
                app.enter_down = false;
                app.hover = Point::new(-10.0, -10.0);
                pressed = None;
                pending.request_full();
            }
            Some(Event::MouseMove { x, y, .. }) => {
                let old = app.hover;
                hover_prev = old;
                app.hover = Point::new(x as f32, y as f32);
                if app.power.phase == PowerPhase::Idle
                    && app.controller.phase != GreeterPhase::SignedInDemo
                {
                    for rect in hover_damage_rects(w, [old, app.hover]) {
                        damage.add_rect(rect);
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
                pressed = if mouse_modifiers_clean(modifiers) {
                    app.hits
                        .hit(Point::new(x as f32, y as f32))
                        .map(|id| Press {
                            id: id.to_string(),
                            generation: app.state_generation,
                        })
                } else {
                    None
                };
            }
            Some(Event::MouseUp {
                x,
                y,
                button: MouseButton::Left,
                modifiers,
            }) => {
                let released = app.hits.hit(Point::new(x as f32, y as f32));
                if mouse_modifiers_clean(modifiers)
                    && release_activates(pressed.as_ref(), released, app.state_generation)
                {
                    app.click(Point::new(x as f32, y as f32));
                }
                pressed = None;
                pending.request_full();
            }
            Some(Event::Text(s)) => {
                // Intervening text input invalidates a held
                // press: releasing over sign-in/user after
                // typing must not submit/wipe what was typed.
                pressed = None;
                let mut s = s;
                if app.controller.phase == GreeterPhase::Greeter
                    && app.power.phase == PowerPhase::Idle
                {
                    app.push_text(&s);
                }
                wipe_string(&mut s);
                pending.request_full();
            }
            Some(Event::Key {
                key: PKey::Enter,
                pressed: false,
                ..
            }) => {
                app.enter_down = false;
            }
            Some(Event::Key {
                key,
                pressed: true,
                modifiers,
            }) => {
                // Intervening key input invalidates a held
                // mouse press (generation binding at the
                // input layer).
                pressed = None;
                pending.request_full();
                match key {
                    PKey::Backspace if chord_allows(key, modifiers) => {
                        if app.power.phase == PowerPhase::Idle
                            && app.controller.phase == GreeterPhase::Greeter
                        {
                            if app.controller.entry_backspace() {
                                app.note_entry_input();
                            }
                        }
                    }
                    PKey::Enter if chord_allows(key, modifiers) => {
                        if !app.enter_down {
                            app.enter_down = true;
                            if matches!(app.power.phase, PowerPhase::PlannedNotExecuted(_)) {
                                // Planned dialog: Enter is OK, not a
                                // false expiry (login6).
                                app.activate("power-ok");
                            } else if app.power.phase != PowerPhase::Idle {
                                // Enter must never confirm a power
                                // action: it is the sign-in key, and
                                // a stray/repeated Enter behind the
                                // dialog would shut the machine down.
                                app.status =
                                    "Use the confirm button to proceed, or Escape to cancel."
                                        .into();
                            } else if app.controller.phase == GreeterPhase::Greeter {
                                app.submit();
                            }
                        }
                    }
                    PKey::Escape if chord_allows(key, modifiers) => {
                        if app.power.phase != PowerPhase::Idle {
                            app.activate("power-cancel");
                        } else if app.greetd && app.prompt.is_some() {
                            app.cancel_greetd("Escape");
                        } else if app.controller.phase == GreeterPhase::SignedInDemo {
                            app.activate("signout");
                        } else {
                            app.clear_entry_state();
                            app.status = "Entry cleared.".into();
                        }
                    }
                    PKey::Tab if chord_allows(key, modifiers) => {
                        if app.power.phase == PowerPhase::Idle
                            && app.controller.phase == GreeterPhase::Greeter
                        {
                            if modifiers.ctrl {
                                // Ctrl+Tab cycles sessions (all of
                                // them, not just the visible three).
                                let len = app.controller.sessions.len().max(1);
                                let next = if modifiers.shift {
                                    (app.controller.selected_session + len - 1) % len
                                } else {
                                    (app.controller.selected_session + 1) % len
                                };
                                app.activate(&format!("session:{next}"));
                            } else {
                                let len = app.controller.users.len().max(1);
                                let next = if modifiers.shift {
                                    (app.controller.selected_user + len - 1) % len
                                } else {
                                    (app.controller.selected_user + 1) % len
                                };
                                app.activate(&format!("user:{next}"));
                            }
                        }
                    }
                    _ => {}
                }
            }
            _ => {}
        }
        let generation_before_tick = app.state_generation;
        app.tick();
        if app.state_generation != generation_before_tick {
            pending.request_full();
        }
        // Any non-hover event above may have changed state;
        // hover-only damage is already queued. Conservatively
        // request full when the clock second rolls (clock,
        // lockout countdown, expiry) - tick() itself is cheap
        // and refresh_live_state is 30s-cached.
        let now_sec = app.time.now_unix();
        if now_sec != last_clock_sec {
            last_clock_sec = now_sec;
            pending.request_full();
        }
        // The shake animates sub-second (shared
        // `motion.duration.slow` + offset, see
        // SHAKE_DURATION_MS); without this the field would
        // freeze at its first offset until the next event.
        // Window matches the lock screen's: animation plus
        // a 240ms settle margin.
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
            let scale = window.scale_factor();
            let (pw, ph) = capped_fb_size(w, h, scale);
            let frame = fb.get_or_insert_with(|| Framebuffer::new(pw, ph));
            if frame.width() != pw || frame.height() != ph {
                *frame = Framebuffer::new(pw, ph);
                pending.full = true;
            }
            let effective_scale = if w > 0 { pw as f32 / w as f32 } else { 1.0 };
            if pending.full || damage.is_empty() {
                draw(&mut app, &text, frame, w as f32, h as f32, effective_scale);
                window.present(frame.pixels(), pw, ph);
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
                    frame,
                    w as f32,
                    h as f32,
                    effective_scale,
                    Some(clip),
                );
                let region = DamageRect::new(
                    (b.x as f32 * effective_scale) as i32,
                    (b.y as f32 * effective_scale) as i32,
                    (b.w as f32 * effective_scale).ceil() as i32,
                    (b.h as f32 * effective_scale).ceil() as i32,
                );
                match region.to_present_region(pw, ph) {
                    Some(r) => window.present_region(frame.pixels(), pw, ph, r),
                    None => window.present(frame.pixels(), pw, ph),
                }
            }
            damage.clear();
            pending.clear_after_present();
        }
        if app.should_exit {
            // greetd started the session; the greeter exits.
            app.persist_prefs();
            break;
        }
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
        assert!(p(&["--state", "password"]).is_ok());
        assert!(p(&["--demo", "--offset-min", "-300", "--now", "0"]).is_ok());
        for bad in [
            vec!["--theme", "dark", "--theme", "light"],
            vec!["--render", "a.png", "--render", "b.png"],
            vec!["--demo", "--demo"],
            vec!["--state", "greeter", "--state", "password"],
            vec!["--help", "--demo"],
            vec!["--demo=x"],
            vec!["--render", "--demo"],
            vec!["--render="],
            vec!["--theme="],
            vec!["--offset-min", "9999"],
            vec!["--now", "-1"],
            vec!["--now", "253402300800"],
            vec!["--now", "9223372036854775807"],
            vec!["--state", "greeter", "--demo", "--demo"],
            vec!["--bogus"],
            vec!["--prefs", "a", "--prefs", "b"],
            vec!["--prefs", "--demo"],
        ] {
            assert!(p(&bad).is_err(), "{bad:?}");
        }
        assert!(p(&["--prefs", "x.txt"]).is_ok());
        assert!(p(&["--greetd"]).is_ok());
        for bad in [
            vec!["--greetd", "--demo"],
            vec!["--greetd", "--render", "x.png"],
            vec!["--greetd", "--greetd"],
            vec!["--greetd=x"],
        ] {
            assert!(p(&bad).is_err(), "{bad:?}");
        }
    }
    #[test]
    fn symlinked_render_destination_refused() {
        let base =
            std::env::temp_dir().join(format!("crabby-login-render-guard-{}", std::process::id()));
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
    fn power_confirmation_expires_in_the_binary() {
        use super::{App, SeedState};
        use crabby_login::model::PowerPhase;
        use crabby_login::time::OffsetSource;
        let mut app = App::new(
            ui::ThemeKind::Light,
            true,
            false,
            false,
            -300,
            OffsetSource::Explicit,
            None,
            SeedState::Greeter,
            None,
        );
        app.activate("power:shutdown");
        assert!(matches!(app.power.phase, PowerPhase::Confirming(_)));
        assert!(
            app.power.confirm_deadline_unix.is_some(),
            "binary must set the confirmation deadline"
        );
        // Simulate the dialog sitting past its deadline.
        app.power.confirm_deadline_unix = Some(app.time.now_unix() - 1);
        app.activate("power-confirm");
        assert_eq!(
            app.power.phase,
            PowerPhase::Idle,
            "stale dialog plans nothing"
        );
        assert!(app.status.contains("expired"), "{}", app.status);
    }

    #[test]
    fn pin_pad_cannot_enter_after_demo_sign_in() {
        use super::{App, SeedState};
        use crabby_login::time::OffsetSource;
        let mut app = App::new(
            ui::ThemeKind::Light,
            true,
            false,
            false,
            -300,
            OffsetSource::Explicit,
            None,
            SeedState::SignedIn,
            None,
        );
        app.activate("pin:1");
        assert_eq!(app.controller.entry.len(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn family_gate_non_utf8_path_fails_closed_not_open() {
        use std::os::unix::ffi::OsStringExt;
        // A configured but non-UTF-8 (and nonexistent) gate
        // path must be a load error that fails closed, never
        // silently "no gate".
        let path = std::ffi::OsString::from_vec(b"/nonexistent/gate-\xff".to_vec());
        let (gate, error) = super::family_gate_from_path(Some(path));
        assert!(gate.is_none());
        assert!(error.is_some(), "configured gate must not vanish");
        let (gate, error) = super::family_gate_from_path(None);
        assert!(gate.is_none() && error.is_none());
        let (gate, error) = super::family_gate_from_path(Some(std::ffi::OsString::new()));
        assert!(
            gate.is_none() && error.is_some(),
            "set-but-empty gate fails closed (login5)"
        );
    }

    #[test]
    fn prefs_load_apply_save_live_only() {
        use super::{App, SeedState, DEMO_NOW_UNIX};
        use crabby_login::persist::GreeterPrefs;
        use crabby_login::time::OffsetSource;
        let dir =
            std::env::temp_dir().join(format!("crabby-login-prefs-main-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        std::fs::set_permissions(
            &dir,
            <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o700),
        )
        .unwrap();
        let path = dir.join("login-prefs.txt");
        let mut prefs = GreeterPrefs::default();
        prefs.last_user = Some("ghost-user".into());
        prefs.last_session = Some("no-such-session".into());
        prefs.locale_code = Some("es_ES.UTF-8".into());
        prefs.accessibility.large_text = true;
        prefs.save_to(&path).unwrap();
        let mut app = App::new(
            ui::ThemeKind::Light,
            false,
            false,
            false,
            0,
            OffsetSource::Explicit,
            Some(DEMO_NOW_UNIX),
            SeedState::Greeter,
            Some(path.clone()),
        );
        assert_eq!(app.controller.selected_user, 0);
        assert_eq!(app.locale.locale().code, "es_ES.UTF-8");
        assert!(app.a11y.large_text);
        assert!(app.status.contains("remembered user"), "{}", app.status);
        app.activate("a11y-contrast");
        let saved = GreeterPrefs::load_from(&path);
        assert!(saved.accessibility.high_contrast);
        // Reload-merge (login3): changing only accessibility
        // must not overwrite the remembered user we merely
        // fell back from.
        assert_eq!(saved.last_user.as_deref(), Some("ghost-user"));
        let demo_app = App::new(
            ui::ThemeKind::Light,
            true,
            false,
            false,
            -300,
            OffsetSource::Explicit,
            None,
            SeedState::Greeter,
            Some(path.clone()),
        );
        assert!(demo_app.prefs_path.is_none());
        assert!(!demo_app.a11y.large_text);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// Collect argv as UTF-8 strings. `std::env::args()` panics
/// (rc101) on a non-UTF8 argument; a usage error is the honest
/// refusal, so collect via `args_os` and convert explicitly.
fn utf8_args<I: Iterator<Item = std::ffi::OsString>>(args: I) -> Result<Vec<String>, String> {
    // Bounded before copying: the same caps parse_args
    // enforces (32 tokens, 4096 bytes each), applied while
    // collecting so hostile argv bulk is never materialised
    // as an unbounded Vec<String> first.
    let mut out = Vec::new();
    for a in args {
        if out.len() >= 32 {
            return Err("too many arguments (try --help)".into());
        }
        if a.len() > 4096 {
            return Err("argument is oversize (try --help)".into());
        }
        out.push(
            a.into_string()
                .map_err(|_| "argument is not valid UTF-8".to_string())?,
        );
    }
    Ok(out)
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
    fn proof5_greetd_refuses_frozen_clock() {
        let args = vec![
            "--greetd".to_string(),
            "--now".to_string(),
            "1000".to_string(),
        ];
        assert!(
            parse_args(args).is_err(),
            "frozen clock in real greeter mode"
        );
    }
}

#[cfg(test)]
mod proof6_tests {
    use super::{App, SeedState};
    use crabby_login::model::PowerPhase;
    use crabby_login::time::OffsetSource;

    #[test]
    fn proof6_power_dialog_is_modal_for_activate() {
        let mut app = App::new(
            ui::ThemeKind::Light,
            true,
            false,
            false,
            -300,
            OffsetSource::Explicit,
            None,
            SeedState::Greeter,
            None,
        );
        let user0 = app.controller.selected_user;
        let session0 = app.controller.selected_session;
        app.activate("power:shutdown");
        assert!(matches!(app.power.phase, PowerPhase::Confirming(_)));
        for id in [
            "user:1",
            "session:1",
            "signin",
            "kb-next",
            "power:sleep",
            "a11y-large",
            "locale-next",
        ] {
            app.activate(id);
        }
        assert_eq!(
            app.controller.selected_user, user0,
            "user switched under dialog"
        );
        assert_eq!(app.controller.selected_session, session0);
        assert!(
            matches!(app.power.phase, PowerPhase::Confirming(a) if format!("{a:?}").contains("ShutDown")),
            "pending action replaced: {:?}",
            app.power.phase
        );
        // Cancel still works, then normal activation resumes.
        app.activate("power-cancel");
        assert_eq!(app.power.phase, PowerPhase::Idle);
    }
}

#[cfg(test)]
mod proof15_tests {
    #[test]
    fn proof15_modal_blocked_or_invalid_activate_does_not_rewrite_prefs() {
        // Mirror lock proof5: an activation that changes
        // nothing (blocked by the modal power dialog, or an
        // invalid/out-of-range id) must not rewrite the
        // prefs file with stale in-memory choices.
        use super::{App, SeedState, DEMO_NOW_UNIX};
        use crabby_login::persist::GreeterPrefs;
        use crabby_login::time::OffsetSource;
        let dir =
            std::env::temp_dir().join(format!("crabby-login-proof15-prefs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        std::fs::set_permissions(
            &dir,
            <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o700),
        )
        .unwrap();
        let path = dir.join("login-prefs.txt");
        GreeterPrefs::default().save_to(&path).unwrap();
        let mut app = App::new(
            ui::ThemeKind::Light,
            false,
            false,
            false,
            0,
            OffsetSource::Explicit,
            Some(DEMO_NOW_UNIX),
            SeedState::Greeter,
            Some(path.clone()),
        );
        // External change after startup.
        let mut external = GreeterPrefs::default();
        external.last_user = Some("external-user".into());
        external.save_to(&path).unwrap();
        let before = std::fs::read(&path).unwrap();
        // Modal-blocked prefs-relevant ids.
        app.activate("power:shutdown");
        for id in ["user:1", "session:1", "a11y-large", "locale-next"] {
            app.activate(id);
        }
        assert_eq!(
            std::fs::read(&path).unwrap(),
            before,
            "modal-blocked activate rewrote prefs"
        );
        app.activate("power-cancel");
        // Invalid / out-of-range prefs-relevant ids.
        for id in ["user:999", "session:999", "a11y-bogus", "locale-bogus"] {
            app.activate(id);
            assert_eq!(
                std::fs::read(&path).unwrap(),
                before,
                "invalid activate {id} rewrote prefs"
            );
        }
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
            vec!["--offset-min=60"],
            vec!["--offset-min=-60"],
            vec!["--offset-min=0"],
            vec!["--demo", "--now=1"],
            vec!["--state=greeter"],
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
            vec!["--state=GREETER"],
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
mod proof18_tests {
    use super::{App, SeedState, DEMO_NOW_UNIX};
    use crabby_login::persist::GreeterPrefs;
    use crabby_login::time::OffsetSource;

    fn app_with_prefs(tag: &str, prefs: GreeterPrefs) -> (App, std::path::PathBuf) {
        let dir =
            std::env::temp_dir().join(format!("crabby-login-proof18-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        std::fs::set_permissions(
            &dir,
            <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o700),
        )
        .unwrap();
        let path = dir.join("login-prefs.txt");
        prefs.save_to(&path).unwrap();
        let app = App::new(
            ui::ThemeKind::Light,
            false,
            false,
            false,
            0,
            OffsetSource::Explicit,
            Some(DEMO_NOW_UNIX),
            SeedState::Greeter,
            Some(path.clone()),
        );
        (app, path)
    }

    #[test]
    fn proof18_remembered_a11y_not_shown_on_unless_applied() {
        let mut prefs = GreeterPrefs::default();
        prefs.accessibility.screen_reader = true;
        prefs.keyboard_code = Some("de".into());
        let (app, _path) = app_with_prefs("startup", prefs);
        assert!(
            !app.a11y.screen_reader || app.status.contains("launched"),
            "remembered screen reader shown on but never launched: {}",
            app.status
        );
        assert!(
            app.locale.keyboard().code != "de" || app.status.contains("applied"),
            "remembered keyboard shown but never applied: {}",
            app.status
        );
    }

    #[test]
    fn proof18_keyboard_cycle_failed_apply_rolls_back_unpersisted() {
        let (mut app, path) = app_with_prefs("kb", GreeterPrefs::default());
        let before_code = app.locale.keyboard().code;
        let before_file = std::fs::read(&path).unwrap();
        app.activate("kb-next");
        if app.status.contains("not applied") {
            assert_eq!(
                app.locale.keyboard().code,
                before_code,
                "failed layout kept in UI: {}",
                app.status
            );
            assert_eq!(
                std::fs::read(&path).unwrap(),
                before_file,
                "failed layout persisted"
            );
        }
    }
}

#[cfg(test)]
mod proof23_tests {
    #[test]
    fn proof23_offset_below_minus_twelve_hours_refused() {
        let p = |v: &[&str]| super::parse_args(v.iter().map(|s| s.to_string()).collect());
        assert!(p(&["--offset-min", "-800"]).is_err());
        assert!(p(&["--offset-min", "-720"]).is_ok());
        assert!(p(&["--offset-min", "840"]).is_ok());
    }
}

#[cfg(test)]
mod login3_tests {
    use super::*;
    use crabby_login::time::OffsetSource;

    fn p(v: &[&str]) -> Result<Args, String> {
        parse_args(v.iter().map(|s| s.to_string()).collect())
    }
    fn demo_app() -> App {
        App::new(
            ThemeKind::Light,
            true,
            false,
            false,
            -300,
            OffsetSource::Explicit,
            None,
            SeedState::Greeter,
            None,
        )
    }

    #[test]
    fn login3_args_refusals_and_no_echo() {
        // --offset-min / --now / --prefs mode refusals.
        assert!(p(&["--greetd", "--offset-min", "60"]).is_err());
        assert!(p(&["--now", "1000"]).is_err());
        assert!(p(&["--demo", "--now", "1000"]).is_ok());
        assert!(p(&["--render", "x.png", "--now", "1000"]).is_ok());
        assert!(p(&["--state", "greeter", "--now", "1000"]).is_ok());
        assert!(p(&["--demo", "--prefs", "x.txt"]).is_err());
        assert!(p(&["--render", "x.png", "--prefs", "x.txt"]).is_err());
        assert!(p(&["--prefs", "   "]).is_err());
        assert!(p(&["--prefs", "x.txt"]).is_ok());
        // Errors never echo raw argv values.
        for bad in [
            vec!["--theme", "secret-theme-value"],
            vec!["--bogus-secret-value"],
            vec!["--demo=secret-value"],
            vec!["--state", "secret-state"],
        ] {
            let err = match p(&bad) {
                Ok(_) => panic!("{bad:?} accepted"),
                Err(e) => e,
            };
            assert!(!err.contains("secret"), "{bad:?} echoed: {err}");
        }
    }

    #[test]
    fn login3_time_source_reads_wall_fresh() {
        assert_eq!(resolve_now(None, 12345), 12345);
        assert_eq!(resolve_now(Some(999), 12345), 999);
        let real = TimeSource::real();
        let before = crabby_login::now_unix();
        let got = real.now_unix();
        let after = crabby_login::now_unix();
        assert!((before..=after).contains(&got));
    }

    #[test]
    fn login3_power_cancels_and_wipes_entry() {
        let mut app = demo_app();
        for c in "password".chars() {
            app.controller.entry.push(c);
        }
        assert!(app.controller.entry.len() > 0);
        app.activate("power:shutdown");
        assert_eq!(app.controller.entry.len(), 0, "entry survived power open");
        assert!(matches!(app.power.phase, PowerPhase::Confirming(_)));
        // Auto-expire in tick, not only on confirm.
        app.power.confirm_deadline_unix = Some(app.time.now_unix() - 1);
        app.tick();
        assert_eq!(app.power.phase, PowerPhase::Idle);
        assert!(app.status.contains("expired"), "{}", app.status);
        assert_eq!(app.power.other_sessions, 0, "hardcoded other_sessions");
    }

    #[test]
    fn login3_signed_in_dialog_is_modal() {
        let mut app = App::new(
            ThemeKind::Light,
            true,
            false,
            false,
            -300,
            OffsetSource::Explicit,
            None,
            SeedState::SignedIn,
            None,
        );
        assert_eq!(app.controller.phase, GreeterPhase::SignedInDemo);
        let user0 = app.controller.selected_user;
        let locale0 = app.locale;
        for id in [
            "user:1",
            "session:1",
            "locale-next",
            "a11y-large",
            "power:sleep",
        ] {
            app.activate(id);
        }
        assert_eq!(app.controller.selected_user, user0);
        assert_eq!(app.locale, locale0);
        assert_eq!(app.power.phase, PowerPhase::Idle);
        app.activate("signout");
        assert_eq!(app.controller.phase, GreeterPhase::Greeter);
    }

    #[test]
    fn login3_caps_simulation_disabled_in_greetd() {
        let mut app = demo_app();
        app.greetd = true;
        app.activate("caps-toggle");
        assert!(!app.caps_lock);
        assert!(app.status.contains("disabled in greetd"), "{}", app.status);
    }

    #[test]
    fn login3_prompt_idle_deadline_cancels_and_wipes() {
        let mut app = demo_app();
        app.greetd = true;
        app.controller.enable_secure_entry();
        app.prompt = Some(AuthMessageKind::Secret);
        app.prompt_deadline = Some(Instant::now() - Duration::from_secs(1));
        for c in "hunter2".chars() {
            app.controller.entry.push(c);
        }
        app.tick();
        assert!(app.prompt.is_none());
        assert_eq!(app.controller.entry.len(), 0);
        assert!(app.status.contains("timed out"), "{}", app.status);
    }

    #[test]
    fn login3_settings_change_mid_prompt_cancels() {
        let mut app = demo_app();
        app.greetd = true;
        app.controller.enable_secure_entry();
        app.prompt = Some(AuthMessageKind::Secret);
        app.prompt_deadline = Some(Instant::now() + Duration::from_secs(60));
        for c in "hunter2".chars() {
            app.controller.entry.push(c);
        }
        app.activate("locale-next");
        assert!(app.prompt.is_none(), "prompt survived locale change");
        assert_eq!(app.controller.entry.len(), 0);
    }

    #[test]
    fn login3_merge_prefs_only_changed_fields() {
        let mut baseline = GreeterPrefs::default();
        baseline.last_user = Some("alice".into());
        baseline.locale_code = Some("en_US.UTF-8".into());
        let mut on_disk = baseline.clone();
        on_disk.last_user = Some("external".into());
        on_disk.last_session = Some("external-session".into());
        let mut desired = baseline.clone();
        desired.locale_code = Some("de_DE.UTF-8".into());
        let merged = merge_prefs(&baseline, &on_disk, &desired);
        assert_eq!(merged.last_user.as_deref(), Some("external"));
        assert_eq!(merged.last_session.as_deref(), Some("external-session"));
        assert_eq!(merged.locale_code.as_deref(), Some("de_DE.UTF-8"));
    }

    #[test]
    fn login3_window_start_and_fb_cap() {
        assert_eq!(window_start(2, 1, 3), 0);
        assert_eq!(window_start(10, 0, 3), 0);
        assert_eq!(window_start(10, 5, 3), 4);
        assert_eq!(window_start(10, 9, 3), 7);
        assert_eq!(window_start(10, 99, 3), 7);
        let (pw, ph) = capped_fb_size(100_000, 100_000, 4.0);
        assert!(u64::from(pw) * u64::from(ph) <= MAX_FB_PIXELS);
        assert_eq!(capped_fb_size(1280, 820, 1.0), (1280, 820));
        assert_eq!(capped_fb_size(0, 0, f32::NAN), (1, 1));
    }

    #[test]
    fn login3_render_parents_created_private_and_depth_capped() {
        let base =
            std::env::temp_dir().join(format!("crabby-login-login3-render-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        #[cfg(unix)]
        std::fs::set_permissions(
            &base,
            <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o700),
        )
        .unwrap();
        let dest = base.join("a/b/out.png");
        write_render_png(dest.to_str().unwrap(), b"png-bytes").unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), b"png-bytes");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(base.join("a"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o700, "created parent not 0700");
        }
        // Too many missing components refused.
        let deep = base.join("1/2/3/4/5/6/7/8/9/out.png");
        assert!(check_render_destination(&deep).is_err());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn login3_env_string_strict() {
        // env_string reads the process env; use a name nobody
        // sets for the unset case. Set-but-invalid paths are
        // covered by construction (blank/non-UTF8 branches).
        assert_eq!(env_string("CRABBY_LOGIN_TEST_UNSET_XYZ").unwrap(), None);
    }

    #[test]
    fn login4_args_refuse_greetd_real_and_dash_paths() {
        assert!(parse_args(vec!["--greetd".into(), "--real".into()]).is_err());
        assert!(parse_args(vec!["--render".into(), "-".into()]).is_err());
        assert!(parse_args(vec!["--prefs=-".into()]).is_err());
    }
}

#[cfg(test)]
mod login5_tests {
    use super::{check_path_value, App, SeedState};
    use crabby_login::time::OffsetSource;

    fn demo_app() -> App {
        App::new(
            ui::ThemeKind::Light,
            true,
            false,
            false,
            -300,
            OffsetSource::Explicit,
            None,
            SeedState::Greeter,
            None,
        )
    }

    #[test]
    fn login5_paste_is_atomic() {
        let mut app = demo_app();
        app.push_text("secret\n");
        assert_eq!(app.controller.entry.len(), 6);
        app.controller.entry_clear();
        app.push_text("abc\tdef");
        assert_eq!(
            app.controller.entry.len(),
            0,
            "embedded tab transformed entry"
        );
        app.push_text(&"x".repeat(257));
        assert_eq!(app.controller.entry.len(), 0, "excess silently truncated");
        app.controller
            .entry_set_kind(crabby_login::model::CredentialKind::Pin);
        app.push_text("12a4");
        assert_eq!(app.controller.entry.len(), 0, "partial PIN inserted");
    }

    #[test]
    fn login5_env_path_shapes_refused() {
        for bad in ["-", "--demo", " padded.png", "padded.png "] {
            assert!(
                check_path_value("CRABBY_LOGIN_RENDER", bad).is_err(),
                "{bad:?}"
            );
        }
        assert!(check_path_value("CRABBY_LOGIN_RENDER", "out.png").is_ok());
    }
}

#[cfg(test)]
mod login6_tests {
    use super::*;
    #[test]
    fn login6_debounce_feedback_and_merge_per_toggle() {
        let mut app = App::new(
            ui::ThemeKind::Light,
            true,
            false,
            false,
            -300,
            crabby_login::time::OffsetSource::Explicit,
            None,
            SeedState::Greeter,
            None,
        );
        app.push_text("secret1");
        app.last_submit = Some(Instant::now());
        app.submit();
        assert!(app.status.contains("wait"), "{}", app.status);
        assert_eq!(app.controller.entry.len(), 7, "debounce consumed entry");
        let baseline = GreeterPrefs::default();
        let mut on_disk = baseline.clone();
        on_disk.accessibility.magnifier = true;
        let mut desired = baseline.clone();
        desired.accessibility.large_text = true;
        let merged = merge_prefs(&baseline, &on_disk, &desired);
        assert!(merged.accessibility.large_text && merged.accessibility.magnifier);
    }
}

#[cfg(test)]
mod login7_tests {
    use super::*;
    #[test]
    fn login7_notices_retained_in_status() {
        assert_eq!(
            with_notices(
                &["greetd/PAM: password expired".to_string()],
                "prompt".into()
            ),
            "greetd/PAM: password expired prompt"
        );
        assert_eq!(with_notices(&[], "prompt".into()), "prompt");
    }
}

#[cfg(test)]
mod ui_overhaul_tests {
    use super::*;
    #[test]
    fn accent_state_size_strict() {
        assert_eq!(AccentChoice::from_name("coral"), Some(AccentChoice::Coral));
        assert_eq!(AccentChoice::from_name("amber"), None);
        assert_eq!(
            AccentChoice::Coral.next().next().next(),
            AccentChoice::Coral
        );
        assert!(env_accent(Some("teal".into())).unwrap().is_some());
        assert!(env_accent(Some("bogus".into())).is_err());
        assert_eq!(
            env_ui_state(Some("dialog".into())).unwrap(),
            Some(UiState::Dialog)
        );
        assert!(env_ui_state(Some("bogus".into())).is_err());
        assert_eq!(parse_render_size("2560x1440"), Some((2560, 1440)));
        assert_eq!(parse_render_size("999x768"), None);
        assert_eq!(parse_render_size("1366x9999"), None);
        assert_eq!(parse_render_size("1366"), None);
    }
    #[test]
    fn shared_palette_mapping_all_themes() {
        for kind in [ThemeKind::Light, ThemeKind::Dark, ThemeKind::Glass] {
            let app = app_palette(kind);
            let pal = login_pal(kind, AccentChoice::Coral);
            assert_eq!(pal.accent, app.accent);
            assert_eq!(pal.sidebar, app.sidebar);
            assert_eq!(pal.ink, app.ink);
            let navy = login_pal(kind, AccentChoice::Navy);
            assert_eq!(navy.accent, app.sidebar);
            assert_eq!(navy.accent_ink, app.ink);
            let teal = login_pal(kind, AccentChoice::Teal);
            assert_eq!(teal.accent, app.teal);
        }
    }
    #[test]
    fn layout_cap_and_laptop() {
        assert_eq!(
            content_layout(2560.0 - 264.0),
            ((2296.0 - 1720.0) / 2.0, 1720.0)
        );
        assert_eq!(content_layout(1102.0), (0.0, 1102.0));
    }
    #[test]
    fn full_redraw_survives_coalesced_hover_damage() {
        let mut pending = PendingRedraw::default();
        pending.request_full();
        pending.invalidate_region();
        assert!(pending.dirty && pending.full);
        pending.clear_after_present();
        assert!(!pending.dirty && !pending.full);
        pending.invalidate_region();
        assert!(pending.dirty && !pending.full);
    }
    #[test]
    fn hover_fade_fill_alpha_and_slot_behaviour() {
        // hover_fill scales alpha only.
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
        assert_eq!(shadow_alpha::FLOATING, 36);
        assert_eq!(shadow_alpha::CARD, 80);
    }

    #[test]
    fn scrim_wash_alpha_levels_pinned() {
        assert_eq!(wash_alpha::SURFACE, 120);
        assert_eq!(wash_alpha::TINT_STRONG, 40);
        assert_eq!(wash_alpha::WARN, 46);
        assert_eq!(wash_alpha::SIDEBAR, 26);
        assert_eq!(scrim_alpha::SOFT, 70);
        assert_eq!(wash_alpha::TINT, 36);
        assert_eq!(scrim_alpha::LIGHT, 90);
        assert_eq!(wash_alpha::CARD, 22);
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
        // Login call sites use the per-app copy of the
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
        assert_eq!(border_alpha::KEYLINE, 170);
        assert_eq!(border_alpha::CHIP, 150);
        assert_eq!(border_alpha::STANDARD, 160);
        assert_eq!(border_alpha::RING, 200);
        assert_eq!(border_alpha::RING_SOFT, 120);
        assert_eq!(border_alpha::GLASS, 60);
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
        assert_eq!(stroke::GLYPH, 1.6);
        assert_eq!(stroke::EMPHASIS, 1.8);
        assert_eq!(stroke::FOCUS, 2.0);
        assert_eq!(stroke::GLYPH_BOLD, 2.2);
        assert_eq!(stroke::CHECK, 2.4);
        assert_eq!(stroke::GLYPH_HEAVY, 2.6);
        assert_eq!(stroke::DISPLAY, 3.0);
        assert_eq!(stroke::DISPLAY_BOLD, 4.0);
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
        assert_eq!(breakpoint::SHORT_H, 720.0);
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
        assert_eq!(dialog::STANDARD.width, 560.0);
        assert_eq!(dialog::STANDARD.height, 300.0);
        assert_eq!(dialog::POWER.height, 344.0);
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
        assert_eq!(panel_size::CREDENTIAL_W, 560.0);
        assert_eq!(panel_size::STATE_COMPACT_W, 460.0);
        assert_eq!(panel_size::STATE_COMPACT_H, 200.0);
        assert_eq!(panel_size::PIN_PANEL_W, 328.0);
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
        assert_eq!(row_pitch::NAV_COMPACT, 44.0);
        assert_eq!(row_pitch::USER, 50.0);
        assert_eq!(row_pitch::USER_COMPACT, 40.0);
        assert_eq!(row_pitch::SESSION, 40.0);
        assert_eq!(row_pitch::SESSION_COMPACT, 36.0);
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
        for nominal in [264.0] {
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
            22.0, 26.0, 28.0, 30.0, 32.0, 34.0, 36.0, 40.0, 42.0, 44.0, 46.0, 48.0,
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
mod login8_tests {
    use super::*;
    fn demo_app() -> App {
        App::new(
            ThemeKind::Light,
            true,
            false,
            false,
            -300,
            crabby_login::time::OffsetSource::Explicit,
            None,
            SeedState::Greeter,
            None,
        )
    }

    #[test]
    fn login8_env_errors_never_echo_values() {
        let err = env_accent(Some("secret-accent".into())).unwrap_err();
        assert!(!err.contains("secret"), "{err}");
        let err = env_ui_state(Some("secret-state".into())).unwrap_err();
        assert!(!err.contains("secret"), "{err}");
    }

    #[test]
    fn login8_canonical_ids_and_pin_gate() {
        assert_eq!(canonical_index("0"), Some(0));
        assert_eq!(canonical_index("12"), Some(12));
        for bad in ["", "+1", "01", " 1", "1 ", "-1", "99999999999999999999"] {
            assert_eq!(canonical_index(bad), None, "{bad:?}");
        }
        let mut app = demo_app();
        app.push_text("secret1");
        // Aliased user id must not reselect (and wipe) the row.
        app.activate("user:00");
        assert_eq!(app.controller.entry.len(), 7);
        app.activate("user:+0");
        assert_eq!(app.controller.entry.len(), 7);
        // PIN pad ids do not type into a password field.
        app.activate("pin:1");
        assert_eq!(app.controller.entry.len(), 7);
        app.controller.entry_set_kind(CredentialKind::Pin);
        for bad in ["pin:12", "pin:x", "pin:", "pin:-"] {
            app.activate(bad);
            assert_eq!(app.controller.entry.len(), 0, "{bad} entered");
        }
        app.activate("pin:1");
        assert_eq!(app.controller.entry.len(), 1);
        app.activate("pin:clear");
        assert_eq!(app.controller.entry.len(), 0);
        assert!(app.last_entry_input.is_none());
    }

    #[test]
    fn login8_preview_entry_idle_wipes_and_empty_paste_is_honest() {
        let mut app = demo_app();
        app.push_text("");
        assert!(app.status.contains("Nothing pasted"), "{}", app.status);
        app.push_text("secret1");
        app.last_entry_input = Some(Instant::now() - PROMPT_IDLE_TIMEOUT);
        app.tick();
        assert_eq!(app.controller.entry.len(), 0, "preview entry sat forever");
        assert!(app.status.contains("idle timeout"), "{}", app.status);
        assert!(app.last_entry_input.is_none());
    }

    #[test]
    fn login8_stale_power_hits_do_nothing() {
        let mut app = demo_app();
        app.push_text("secret1");
        let status = app.status.clone();
        for id in ["power-confirm", "power-ok", "power-cancel"] {
            app.activate(id);
            assert_eq!(app.controller.entry.len(), 7, "{id} wiped entry");
            assert_eq!(app.status, status, "{id} rewrote status");
            assert_eq!(app.power.phase, PowerPhase::Idle);
        }
    }

    #[test]
    fn login8_blocked_prompt_cancels_in_tick() {
        let mut app = demo_app();
        app.greetd = true;
        app.controller.enable_secure_entry();
        app.prompt = Some(AuthMessageKind::Secret);
        app.prompt_deadline = Some(Instant::now() + Duration::from_secs(60));
        // Sample users cannot sign in via greetd: the prompt
        // is cancelled now, not after a secret is typed.
        app.tick();
        assert!(app.prompt.is_none());
        assert!(app.status.contains("blocked"), "{}", app.status);
    }

    #[test]
    fn login8_geometry_helpers() {
        // Hover damage spans the full row width.
        let rects = hover_damage_rects(1280, [Point::new(10.0, 100.0), Point::new(1200.0, 300.0)]);
        assert!(rects.iter().all(|r| r.x == 0 && r.w == 1280));
        // PIN pad compresses to fit above the options row and
        // is omitted when it cannot.
        assert_eq!(pin_pad_button_h(188.0), Some(40.0));
        let bh = pin_pad_button_h(148.0).unwrap();
        assert!(bh * 4.0 + 21.0 <= 148.0);
        assert_eq!(pin_pad_button_h(100.0), None);
        // Options fit the panel at narrow widths.
        for w in [240.0f32, 309.0, 420.0, 800.0] {
            let widths = options_widths(w);
            assert!(widths.iter().sum::<f32>() + 16.0 <= (w - 32.0).max(120.0) + 0.01);
        }
        assert_eq!(entry_dots(3), (3, false));
        assert_eq!(entry_dots(16), (16, false));
        assert_eq!(entry_dots(40), (16, true));
    }

    #[test]
    fn login8_args_bounded_and_render_never_clobbers() {
        let many: Vec<String> = (0..33).map(|_| "--demo".to_string()).collect();
        assert!(parse_args(many).is_err());
        assert!(parse_args(vec!["x".repeat(4097)]).is_err());
        let dir = std::env::temp_dir().join(format!("crabby-login-login8-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let existing = dir.join("out.png");
        std::fs::write(&existing, b"keep").unwrap();
        assert!(check_render_destination(&existing).is_err());
        assert_eq!(std::fs::read(&existing).unwrap(), b"keep");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn login8_greetd_never_seeded() {
        let app = App::new(
            ThemeKind::Light,
            false,
            true,
            false,
            0,
            crabby_login::time::OffsetSource::Explicit,
            None,
            SeedState::SignedIn,
            None,
        );
        assert_eq!(app.controller.phase, GreeterPhase::Greeter);
        assert_eq!(app.controller.entry.len(), 0);
    }
}

#[cfg(test)]
mod login9_tests {
    use super::*;
    fn demo_app() -> App {
        App::new(
            ThemeKind::Light,
            true,
            false,
            false,
            -300,
            crabby_login::time::OffsetSource::Explicit,
            None,
            SeedState::Greeter,
            None,
        )
    }

    #[test]
    fn login9_power_confirm_dwell() {
        let mut app = demo_app();
        app.activate("power:shutdown");
        assert!(matches!(app.power.phase, PowerPhase::Confirming(_)));
        // Immediate confirm (double-click second click) is
        // refused by the dwell; the dialog stays up.
        app.activate("power-confirm");
        assert!(
            matches!(app.power.phase, PowerPhase::Confirming(_)),
            "confirm inside dwell planned: {:?}",
            app.power.phase
        );
        assert!(app.status.contains("Review"), "{}", app.status);
        // Past the dwell, confirm plans (preview).
        app.power_armed_at = Some(Instant::now() - POWER_CONFIRM_DWELL);
        app.activate("power-confirm");
        assert!(matches!(app.power.phase, PowerPhase::PlannedNotExecuted(_)));
        assert!(app.power_armed_at.is_none());
        // A forged dialog with no arm time never confirms.
        let mut app = demo_app();
        app.power
            .request_at(PowerAction::ShutDown, app.time.now_unix());
        app.activate("power-confirm");
        assert!(matches!(app.power.phase, PowerPhase::Confirming(_)));
        // Cancel is never dwell-gated.
        app.activate("power-cancel");
        assert_eq!(app.power.phase, PowerPhase::Idle);
    }

    #[test]
    fn login9_press_release_generation_binding() {
        let press = Press {
            id: "power-confirm".into(),
            generation: 7,
        };
        assert!(release_activates(Some(&press), Some("power-confirm"), 7));
        // Same id, later generation (reopened dialog): inert.
        assert!(!release_activates(Some(&press), Some("power-confirm"), 8));
        assert!(!release_activates(Some(&press), Some("power-cancel"), 7));
        assert!(!release_activates(None, Some("power-confirm"), 7));
        assert!(!release_activates(Some(&press), None, 7));
        // Intervening activation bumps the app generation.
        let mut app = demo_app();
        let generation = app.state_generation;
        app.activate("hour12");
        assert_ne!(app.state_generation, generation);
    }

    #[test]
    fn login9_chord_guards() {
        let mods = |shift, ctrl, alt, meta| platform::Modifiers {
            shift,
            ctrl,
            alt,
            meta,
        };
        let none = mods(false, false, false, false);
        assert!(chord_allows(PKey::Enter, none));
        assert!(chord_allows(PKey::Escape, none));
        assert!(chord_allows(
            PKey::Backspace,
            mods(true, false, false, false)
        ));
        for m in [
            mods(false, true, false, false),
            mods(false, false, true, false),
            mods(false, false, false, true),
            mods(true, false, false, false),
        ] {
            assert!(!chord_allows(PKey::Enter, m), "{m:?} Enter");
            assert!(!chord_allows(PKey::Escape, m), "{m:?} Escape");
        }
        assert!(!chord_allows(
            PKey::Backspace,
            mods(false, true, false, false)
        ));
        // Tab: plain/shift and Ctrl/Ctrl+Shift only.
        assert!(chord_allows(PKey::Tab, none));
        assert!(chord_allows(PKey::Tab, mods(true, false, false, false)));
        assert!(chord_allows(PKey::Tab, mods(false, true, false, false)));
        assert!(chord_allows(PKey::Tab, mods(true, true, false, false)));
        assert!(!chord_allows(PKey::Tab, mods(false, false, true, false)));
        assert!(!chord_allows(PKey::Tab, mods(false, false, false, true)));
        assert!(!chord_allows(PKey::Char('a'), none));
        assert!(mouse_modifiers_clean(none));
        assert!(!mouse_modifiers_clean(mods(true, false, false, false)));
        assert!(!mouse_modifiers_clean(mods(false, true, false, false)));
    }

    #[test]
    fn login9_clipped_hits_register_nothing() {
        let dialog = Rect::new(100.0, 100.0, 560.0, 344.0);
        let window = Rect::new(0.0, 0.0, 640.0, 480.0);
        let clip = rect_intersect(dialog, window);
        let cancel = Rect::new(292.0, 386.0, 150.0, 42.0);
        let confirm = Rect::new(454.0, 386.0, 170.0, 42.0);
        assert!(rect_inside(cancel, clip));
        assert!(rect_inside(confirm, clip));
        // Confirm spilling past the dialog/window edge is
        // clipped (cancel-only); cancel inside still works.
        let spilled = Rect::new(500.0, 386.0, 170.0, 42.0);
        assert!(!rect_inside(spilled, clip));
        assert!(!rect_inside(Rect::new(0.0, 0.0, f32::NAN, 10.0), clip));
        assert!(!rect_inside(Rect::new(0.0, 0.0, 0.0, 10.0), clip));
    }

    #[test]
    fn login9_env_argv_render_caps_and_exact_theme() {
        // Exact theme spelling in argv and hit ids.
        assert!(parse_args(vec!["--theme".into(), "dark".into()]).is_ok());
        assert!(parse_args(vec!["--theme".into(), "Dark".into()]).is_err());
        assert!(parse_args(vec!["--theme=DARK".into()]).is_err());
        let mut app = demo_app();
        app.activate("theme:Dark");
        assert!(app.status.contains("Unknown theme"), "{}", app.status);
        // Canonical render size only.
        assert_eq!(parse_render_size("1280x820"), Some((1280, 820)));
        assert_eq!(parse_render_size("01280x820"), None);
        assert_eq!(parse_render_size("1280x0820"), None);
        assert_eq!(parse_render_size(&"1".repeat(100)), None);
        // argv collection is capped before copying.
        let many: Vec<std::ffi::OsString> = (0..33)
            .map(|_| std::ffi::OsString::from("--demo"))
            .collect();
        assert!(utf8_args(many.into_iter()).is_err());
        let big = vec![std::ffi::OsString::from("x".repeat(4097))];
        assert!(utf8_args(big.into_iter()).is_err());
        // Oversize env values refuse by name, never echo.
        assert!(env_accent(Some("x".repeat(65).into())).is_err());
        assert!(env_ui_state(Some("x".repeat(65).into())).is_err());
        let (gate, error) = family_gate_from_path(Some(std::ffi::OsString::from("x".repeat(4097))));
        assert!(gate.is_none() && error.is_some());
    }
}

#[cfg(test)]
mod login_residual_main_tests {
    use super::*;

    #[test]
    fn residual_clean_redacts_before_cap_and_reclean_is_idempotent() {
        // Status/announcement cap straddle.
        let status = format!("{} alice:hunter2x@example.com", "A".repeat(230));
        let out = clean(&status, 240);
        assert!(!out.contains("alice") && !out.contains("hunter"), "{out}");
        // Shrinkage: long secret pulls a second secret in.
        let status = format!("password={} alice:hunter2x@example.com", "x".repeat(1900));
        let out = clean(&status, 240);
        assert!(!out.contains("alice") && !out.contains("hunter"), "{out}");
        // Re-clean at render cap is idempotent. The
        // foundation consumes a password value to its
        // delimiter and the marker-tail guard distrusts
        // the marker, so the instruction suffix after the
        // credential is over-redacted (fail closed).
        let once = clean("password=hunter2x. Enter your password.", 240);
        assert_eq!(clean(&once, 240), once);
        assert!(!once.contains("hunter2x"), "{once}");
        // Local identity row: user@domain shown, hint secret gone.
        let sub = user_sub_line("alice@example.com", false, "token=hunter2x");
        assert!(sub.contains("alice@example.com"), "{sub}");
        assert!(!sub.contains("hunter2x"), "{sub}");
        let sub = user_sub_line("alice:hunter2x@example.com", false, "hint");
        assert!(!sub.contains("hunter2x"), "{sub}");
    }
}
