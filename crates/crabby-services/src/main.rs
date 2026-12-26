//! Crabby Services — standalone service manager on the Crabby UI
//! engine (own platform/render/text/theme crates, no frameworks, no
//! new dependencies). Lists systemd services (SysV init fallback;
//! Windows SCM via advapi32 FFI, macOS via launchctl; unverified on hardware), with
//! search, state filters, a detail pane and start/stop/restart/
//! enable/disable behind an opaque confirmation dialog. Privilege
//! failures are reported honestly; nothing runs through sudo.
//!
//!   crabby-services [--theme light|dark|glass]
//!   crabby-services --render out.png [--demo] [--confirm-dialog]
//!   crabby-services --once | --json
//! Env equivalents: CRABBY_SERVICES_THEME, CRABBY_SERVICES_RENDER,
//! CRABBY_SERVICES_LOCALE. CRABBY_SERVICES_RENDER_SIZE=2560x1440
//! sizes the render frame; CRABBY_SERVICES_STATE=empty|error|
//! loading forces that state in-frame (render only; refresh is
//! synchronous, so loading never claims async progress live);
//! CRABBY_SERVICES_ACCENT=coral|teal|navy picks the accent token
//! (command-pill dot cycles it live). All strict-validated.

use std::cell::RefCell;
use std::collections::HashMap;
use std::time::{Duration, Instant};

use crabby_services::*;
use crabby_suite_ui::chrome as suite;
use crabby_suite_ui::{
    app_palette, app_palette_with_accent, load_shared_accent, scrim_alpha, shadow_alpha,
    sidebar_token, wash_alpha, AccentChoice,
};
use crabby_suite_ui::{
    content, control_token, dialog, elevation, hover_fill, icon_token, panel_size, radius_token,
    row_pitch, row_pitch_token, stroke, HoverFades,
};
use crabby_text::{AlphaBitmap, Font};
use foundation::{Color, Point, Rect};
use platform::{create_window, Event, Key, MouseButton, WindowConfig};
use render::framebuffer::{DamageRect, DamageSet};
use render::{Framebuffer, Painter};
use ui::{Theme, ThemeKind};

// ---------- shared design tokens (no local palette fork) ----------
// Every surface/ink/accent resolves from the shared
// `AppPalette` (`color.*`) plus suite `Pal` semantic tokens;
// density/FramePacer/DamageSet are picked up, not forked.
// AccentChoice, load_shared_accent (shared
// `appearance.accent`) and app_palette_with_accent are
// shared crabby-suite-ui tokens, not a per-app copy;
// the per-app CRABBY_<APP>_ACCENT env still wins.

/// `motion.*` adoption: sidebar/command hover now
/// fades via the shared suite-ui `HoverFades` /
/// `hover_fill` helper (`motion.hover-in` 120ms /
/// `motion.hover-out` 180ms; reduced motion snaps;
/// slot category 0 = sidebar filters, 1 = command-bar
/// theme buttons 0..2 and refresh at 16). The event-loop sleep
/// cap below remains a wakeup bound — how long the
/// loop may sleep before rechecking tick/expiry state
/// with no following event — not a transition
/// duration, so it stays a named local constant rather
/// than borrowing a motion token with the wrong
/// meaning; while a fade animates the wait is
/// additionally capped at the frame interval
/// (`motion.frame-interval`).
const TICK_WAKEUP_CAP: Duration = Duration::from_millis(1000);

/// Render-only forced UI state (refresh is synchronous, so
/// loading never claims async progress in the live app).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum UiState {
    Normal,
    Empty,
    Error,
    Loading,
}

/// Map shared `AppPalette` onto engine `Theme` roles so every
/// surface/dialog recolours from one token change.
fn services_theme(kind: ThemeKind, accent: AccentChoice) -> Theme {
    let pal = app_palette_with_accent(kind, accent);
    let suite_pal = suite::palette(kind);
    let (accent_fill, accent_ink) = (pal.accent, pal.accent_ink);
    let mut t = suite::theme_for(kind);
    t.background = pal.bg_bottom;
    t.surface = pal.sidebar;
    t.content = pal.card;
    t.control = pal.teal_soft;
    t.control_hover = pal.teal_soft;
    t.control_pressed = pal.teal_soft;
    t.surface_hover = pal.teal_soft;
    t.surface_selected = pal.teal_soft;
    t.border = pal.line;
    t.text = pal.ink;
    t.text_muted = pal.muted;
    t.text_faint = pal.muted;
    t.accent = accent_ink;
    t.accent_hover = accent_fill;
    t.accent_pressed = accent_fill;
    t.accent_text = pal.on_accent;
    t.focus_ring = suite_pal.focus;
    t.divider = pal.line;
    t.shadow = pal.shadow;
    t.danger = suite_pal.danger;
    t
}

/// Semantic status ink from shared suite tokens; accent choice
/// never overrides severity colours.
fn good(app: &App) -> Color {
    suite::palette(app.theme.kind).good
}
fn warn(app: &App) -> Color {
    suite::palette(app.theme.kind).warn
}
fn info(app: &App) -> Color {
    suite::palette(app.theme.kind).info
}
fn accent_fill(app: &App) -> Color {
    app_palette_with_accent(app.theme.kind, app.accent).accent
}
fn accent_ink(app: &App) -> Color {
    app_palette_with_accent(app.theme.kind, app.accent).accent_ink
}
/// Density-scaled (was const 42.0 at 100%).
fn row_h() -> f32 {
    row_pitch_token(row_pitch::SERVICE)
}
/// Density-scaled (was const 34.0 at 100%).
fn header_h() -> f32 {
    34.0 * crabby_suite_ui::current_density()
        .ui()
        .max(crabby_suite_ui::current_density().text())
}

/// An armed confirmation expires: a dialog left open must not
/// execute minutes later against a state the user no longer sees.
const CONFIRM_EXPIRY: Duration = Duration::from_secs(120);
/// Smallest window in which the full confirmation (title,
/// consequence, exact command, both buttons) is legible. Below
/// this, confirming is refused rather than guessed at.
const DIALOG_MIN_W: f32 = 468.0;
const DIALOG_MIN_H: f32 = 336.0;

fn dialog_fits(w: f32, h: f32) -> bool {
    w >= DIALOG_MIN_W && h >= DIALOG_MIN_H
}

fn pending_expired(armed_at: Option<Instant>, now: Instant) -> bool {
    armed_at.is_some_and(|t| now.duration_since(t) >= CONFIRM_EXPIRY)
}

/// Exact-text gate for the confirmation dialog: every field must
/// be showable in full at the current dialog width, or confirming
/// is refused. `width(text, size)` measures rendered text; the
/// geometry mirrors `draw_confirm_dialog`/`dialog_layout`
/// (panel capped at 540 wide, 24px padding, title offset for the
/// warning triangle, consequence wrapped to at most 3 lines,
/// command inset padding). Truncating the exact command or the
/// consequence with an ellipsis and still executing would break
/// the dialog's whole promise.
fn confirm_text_fits(pending: &PendingAction, w: f32, width: &dyn Fn(&str, f32) -> f32) -> bool {
    // Non-finite/negative measurements fail closed: NaN
    // comparisons are all false and would pass every field.
    let width = &|s: &str, size: f32| {
        let v = width(s, size);
        if v.is_finite() && v >= 0.0 {
            v
        } else {
            f32::INFINITY
        }
    };
    if !w.is_finite() {
        return false;
    }
    let dw = dialog::CONFIRM_LG.width.min(w - dialog::EDGE_MARGIN);
    let inner_w = dw - 48.0;
    if inner_w <= 0.0 {
        return false;
    }
    let title = format!("{} {}?", pending.action.label(), pending.service_id);
    if width(&title, 19.0) > inner_w - 44.0 {
        return false;
    }
    if width(&pending.command, 13.0) > inner_w - 24.0 {
        return false;
    }
    if width(&pending.undo_note, 13.0) > inner_w {
        return false;
    }
    // The administrator note is drawn under the undo line;
    // it must fit too (checked whether or not it will show).
    if width("Administrator approval may be required.", 12.0) > inner_w {
        return false;
    }
    // Button labels must fit their fixed buttons (150/110px
    // minus padding), or the exact action is truncated.
    let confirm_label = format!("{} service", pending.action.label());
    if width(&confirm_label, 14.0) > 134.0 || width("Cancel", 14.0) > 94.0 {
        return false;
    }
    // Consequence: greedy word wrap (as drawn) must finish in
    // 3 lines with no single word wider than the panel.
    let space_w = width(" ", 14.0);
    let mut lines = 1usize;
    let mut cur_w = 0.0f32;
    for word in pending.consequence.split_whitespace() {
        let word_w = width(word, 14.0);
        if word_w > inner_w {
            return false;
        }
        let trial = if cur_w == 0.0 {
            word_w
        } else {
            cur_w + space_w + word_w
        };
        if trial <= inner_w {
            cur_w = trial;
        } else {
            lines += 1;
            if lines > 3 {
                return false;
            }
            cur_w = word_w;
        }
    }
    true
}

/// Env vars are parsed exactly once, strictly: present but empty,
/// non-UTF-8, or invalid is a usage error, never silently ignored
/// (a typo'd theme/locale/render path must not fall back quietly).
fn env_render_path(raw: Option<std::ffi::OsString>) -> Result<Option<String>, String> {
    match raw {
        None => Ok(None),
        Some(v) => {
            let v = v
                .into_string()
                .map_err(|_| "CRABBY_SERVICES_RENDER is not valid UTF-8".to_string())?;
            if v.is_empty() {
                return Err("CRABBY_SERVICES_RENDER is set but empty".into());
            }
            Ok(Some(v))
        }
    }
}

fn env_theme(raw: Option<std::ffi::OsString>) -> Result<Option<ThemeChoice>, String> {
    match raw {
        None => Ok(None),
        Some(v) => {
            let v = v
                .into_string()
                .map_err(|_| "CRABBY_SERVICES_THEME is not valid UTF-8".to_string())?;
            parse_theme(&v)
                .map(Some)
                .ok_or_else(|| format!("unknown CRABBY_SERVICES_THEME {v:?} (light|dark|glass)"))
        }
    }
}

fn env_locale(raw: Option<std::ffi::OsString>) -> Result<Option<Locale>, String> {
    match raw {
        None => Ok(None),
        Some(v) => {
            let v = v
                .into_string()
                .map_err(|_| "CRABBY_SERVICES_LOCALE is not valid UTF-8".to_string())?;
            parse_locale(&v)
                .map(Some)
                .ok_or_else(|| format!("unknown CRABBY_SERVICES_LOCALE {v:?} (en|fr|de|es)"))
        }
    }
}

fn env_accent(raw: Option<std::ffi::OsString>) -> Result<Option<AccentChoice>, String> {
    match raw {
        None => Ok(None),
        Some(v) => {
            let v = v
                .into_string()
                .map_err(|_| "CRABBY_SERVICES_ACCENT is not valid UTF-8".to_string())?;
            AccentChoice::from_name(&v)
                .map(Some)
                .ok_or_else(|| format!("unknown CRABBY_SERVICES_ACCENT {v:?} (coral|teal|navy)"))
        }
    }
}

fn env_ui_state(raw: Option<std::ffi::OsString>) -> Result<Option<UiState>, String> {
    match raw {
        None => Ok(None),
        Some(v) => {
            let v = v
                .into_string()
                .map_err(|_| "CRABBY_SERVICES_STATE is not valid UTF-8".to_string())?;
            match v.as_str() {
                "empty" => Ok(Some(UiState::Empty)),
                "error" => Ok(Some(UiState::Error)),
                "loading" => Ok(Some(UiState::Loading)),
                _ => Err(format!(
                    "unknown CRABBY_SERVICES_STATE {v:?} (empty|error|loading)"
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
                .map_err(|_| "CRABBY_SERVICES_RENDER_SIZE is not valid UTF-8".to_string())?;
            parse_render_size(&v).map(Some).ok_or_else(|| {
                format!("invalid CRABBY_SERVICES_RENDER_SIZE {v:?} (WxH, 1000x720..3840x2160)")
            })
        }
    }
}

/// One-shot stdout through a locked handle: a broken pipe (the
/// consumer closed early, e.g. `| head`) is a quiet exit, not a
/// `println!` panic. Returns `Some(exit_code)` when the caller
/// must stop: 0 for EPIPE, 1 for other write failures.
fn emit_stdout(text: &str) -> Option<i32> {
    use std::io::Write as _;
    let stdout = std::io::stdout();
    let mut lock = stdout.lock();
    match lock.write_all(text.as_bytes()).and_then(|()| lock.flush()) {
        Ok(()) => None,
        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => Some(0),
        Err(e) => {
            eprintln!("crabby-services: could not write to stdout: {e}");
            Some(1)
        }
    }
}

/// launchd identity keys contain `/` (`system/<label>`,
/// `gui/<uid>/<label>`), which the prefs grammar (a valid service
/// id) rejects, so a macOS selection never persisted. Encode
/// with a v2 marker and escapes (`:c` colon, `:s` slash) so the
/// encoding is injective: the old replace-`/`-with-`:` form
/// decoded a bare id `crabby-launchd:system:com.example` into a
/// different service, and a label containing `:` was ambiguous.
/// Bare ids without `/`/`:` or a marker prefix pass through.
fn encode_selected_for_prefs(selected: Option<&str>) -> Option<String> {
    let selected = selected?;
    let needs = selected.contains('/')
        || selected.contains(':')
        || selected.starts_with("crabby-sel2:")
        || selected.starts_with("crabby-launchd:");
    if !needs {
        return Some(selected.to_string());
    }
    let mut out = String::from("crabby-sel2:");
    for c in selected.chars() {
        match c {
            ':' => out.push_str(":c"),
            '/' => out.push_str(":s"),
            _ => out.push(c),
        }
    }
    // Prefs grammar caps ids at 255 bytes; an over-long
    // selection is not persisted rather than truncated into
    // a different service.
    (out.len() <= 255).then_some(out)
}

fn decode_selected_from_prefs(selected: Option<&str>) -> Option<String> {
    let selected = selected?;
    if let Some(rest) = selected.strip_prefix("crabby-sel2:") {
        let mut out = String::new();
        let mut chars = rest.chars();
        while let Some(c) = chars.next() {
            if c == ':' {
                match chars.next() {
                    Some('c') => out.push(':'),
                    Some('s') => out.push('/'),
                    _ => return None,
                }
            } else {
                out.push(c);
            }
        }
        return Some(out);
    }
    // Legacy marker: only the exact shapes the old encoder
    // produced from a launchd key decode; anything else is a
    // bare id that happens to carry the prefix.
    if let Some(rest) = selected.strip_prefix("crabby-launchd:") {
        let legacy = rest
            .strip_prefix("system:")
            .is_some_and(|label| !label.is_empty() && !label.contains(':'))
            || rest
                .strip_prefix("gui:")
                .and_then(|r| r.split_once(':'))
                .is_some_and(|(uid, label)| {
                    !uid.is_empty()
                        && uid.bytes().all(|b| b.is_ascii_digit())
                        && !label.is_empty()
                        && !label.contains(':')
                });
        if legacy {
            return Some(rest.replace(':', "/"));
        }
    }
    Some(selected.to_string())
}

/// Mode conflicts are refused, never silently prioritised: demo
/// data must not be exported as real, a screenshot state must not
/// mutate/control the real list, and one-shot modes must not
/// swallow --render. `env_render` is CRABBY_SERVICES_RENDER.
fn validate_mode_args(args: &Args, env_render: bool) -> Result<(), String> {
    // At most one one-shot output mode, whichever combination:
    // silently prioritising (say) --json over --detail would
    // report a different thing than the user asked for.
    let one_shot: Vec<&str> = [
        (args.once, "--once"),
        (args.json, "--json"),
        (args.export_csv, "--export-csv"),
        (args.detail.is_some(), "--detail"),
    ]
    .iter()
    .filter(|(on, _)| *on)
    .map(|(_, name)| *name)
    .collect();
    if one_shot.len() > 1 {
        return Err(format!(
            "{} cannot be combined: pick one output mode",
            one_shot.join(" and ")
        ));
    }
    let render = args.render.is_some() || env_render;
    let render_name = if args.render.is_some() {
        "--render"
    } else {
        "--render (CRABBY_SERVICES_RENDER)"
    };
    if let Some(state) = &args.state {
        if !matches!(
            state.as_str(),
            "dependencies" | "no-matches" | "failed" | "offline"
        ) {
            return Err(format!("unknown --state {state:?}"));
        }
        if !args.demo && !render {
            return Err(format!(
                "--state {state} requires --demo or --render: it fabricates a                  screenshot state and must not alter or control real services"
            ));
        }
    }
    if args.demo {
        for (on, name) in [
            (args.json, "--json"),
            (args.once, "--once"),
            (args.export_csv, "--export-csv"),
            (args.detail.is_some(), "--detail"),
        ] {
            if on {
                return Err(format!(
                    "--demo cannot be combined with {name}: demo services must                      not be reported as real system state"
                ));
            }
        }
    }
    if render {
        for (on, name) in [
            (args.once, "--once"),
            (args.json, "--json"),
            (args.export_csv, "--export-csv"),
            (args.detail.is_some(), "--detail"),
        ] {
            if on {
                return Err(format!(
                    "{render_name} cannot be combined with {name}: pick one output mode"
                ));
            }
        }
    }
    if args.confirm_dialog && !render {
        return Err("--confirm-dialog requires --render".into());
    }
    Ok(())
}

/// A source note that means discovery failed or degraded (empty/
/// partial/state-unknown list), as opposed to an authoritative
/// listing that merely happens to be empty.
fn discovery_failure(source_note: &str) -> Option<&str> {
    let lower = source_note.to_ascii_lowercase();
    ["failed", "unavailable", "not wired up", "partial listing"]
        .iter()
        .any(|m| lower.contains(m))
        .then_some(source_note)
}

// ---------- text (same glyph-cache approach as the explorer/shell) ----------
struct Text {
    font: Option<Font>,
    cache: RefCell<HashMap<(char, u32), (AlphaBitmap, f32)>>,
}
impl Text {
    fn load() -> Self {
        // Shared density/scale/text settings (Shell/Explorer
        // Settings) drive this app's text, buttons and rows.
        static DENSITY_ONCE: std::sync::Once = std::sync::Once::new();
        DENSITY_ONCE.call_once(|| {
            crabby_suite_ui::load_and_publish_density();
        });
        Self {
            font: crabby_text::load_ui_font(),
            cache: RefCell::new(HashMap::new()),
        }
    }
    fn available(&self) -> bool {
        self.font.is_some()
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
            if cache.len() > 4096 {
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
    fn draw_right(
        &self,
        p: &mut Painter,
        s: &str,
        right: f32,
        baseline: f32,
        size: f32,
        color: Color,
    ) {
        self.draw(p, s, right - self.width(s, size), baseline, size, color);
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
        // Linear, bounded scan: re-measuring the growing prefix per
        // char is quadratic on long dependency lists/descriptions.
        let ellipsis_w = self.width("\u{2026}", size);
        let mut out = String::new();
        let mut w = 0.0f32;
        let mut truncated = false;
        for ch in s.chars().take(4096) {
            let mut buf = [0u8; 4];
            let cw = self.width(ch.encode_utf8(&mut buf), size);
            if w + cw > max {
                truncated = true;
                break;
            }
            w += cw;
            out.push(ch);
        }
        if !truncated && s.chars().nth(4096).is_some() {
            truncated = true;
        }
        if truncated {
            while w + ellipsis_w > max && out.pop().is_some() {
                // Recompute only on the (short) visible prefix.
                w = self.width(&out, size);
            }
            out.push('\u{2026}');
        }
        out
    }
    fn wrap(&self, s: &str, size: f32, max: f32, max_lines: usize) -> Vec<String> {
        let mut lines: Vec<String> = Vec::new();
        let mut cur = String::new();
        let mut cur_w = 0.0f32;
        let space_w = self.width(" ", size);
        for word in s.split_whitespace().take(1024) {
            let word_w = self.width(word, size);
            let trial_w = if cur.is_empty() {
                word_w
            } else {
                cur_w + space_w + word_w
            };
            if trial_w <= max || cur.is_empty() {
                if !cur.is_empty() {
                    cur.push(' ');
                }
                cur.push_str(word);
                cur_w = trial_w;
            } else {
                lines.push(std::mem::take(&mut cur));
                cur = word.to_string();
                cur_w = word_w;
                if lines.len() == max_lines {
                    break;
                }
            }
        }
        if lines.len() < max_lines && !cur.is_empty() {
            lines.push(cur);
        }
        if let Some(last) = lines.last_mut() {
            *last = self.fit(last, size, max);
        }
        lines
    }
}

// ---------- app state ----------
/// Derived view data cached between frames: counts and the
/// visible-row indices, keyed by (services generation, query,
/// filter). Previously counts + filter scan ran every frame.
struct Derived {
    generation: u64,
    query: String,
    filter: StateFilter,
    counts: Counts,
    disabled: usize,
    visible: Vec<usize>,
}

struct App {
    theme: Theme,
    accent: AccentChoice,
    ui_state: UiState,
    /// Cached once: is_elevated reads /proc on Linux and was
    /// called every frame (and again per dialog frame).
    elevated: bool,
    generation: u64,
    derived: RefCell<Option<Derived>>,
    services: Vec<Service>,
    backend: Backend,
    source_note: String,
    query: String,
    filter: StateFilter,
    selected: Option<String>,
    detail: Option<ServiceDetail>,
    detail_error: Option<String>,
    scroll: usize,
    hover: Point,
    /// Per-element sidebar/command hover fades via
    /// the shared suite-ui `HoverFades` (`motion.hover-in`
    /// 120ms / `motion.hover-out` 180ms; reduced motion
    /// snaps).
    hover_fades: HoverFades,
    status: String,
    gate: ConfirmationGate,
    /// When the pending confirmation was armed (expiry).
    pending_since: Option<Instant>,
    /// Enter is currently held down (key-repeat suppression).
    enter_down: bool,
    /// Armed while Enter was held: Enter repeats must not confirm
    /// until the key is released and pressed again.
    enter_suppressed: bool,
    demo: bool,
    locale: Locale,
    focus_action: Option<usize>,
    /// Theme to write to prefs: the persisted choice, updated
    /// only by an explicit theme-button click. A CLI/env theme
    /// for this run must not leak into prefs on a later save.
    theme_choice: Option<ThemeChoice>,
    /// Locale to write to prefs (same rule as `theme_choice`).
    saved_locale: Locale,
    /// A save_prefs failure has been surfaced in the status line;
    /// do not re-report it on every keystroke/selection.
    persist_error_shown: bool,
    no_persist: bool,
    /// Confirmation expired while waiting for input: the next
    /// click/key/text/wheel was aimed at the dialog and must
    /// be swallowed, not fall through to the UI beneath.
    swallow_next_input: bool,
    /// Render-only dialog QA override (demo gate refuses demo
    /// units; this is never confirmable, process exits after).
    render_dialog: Option<PendingAction>,
}

impl App {
    fn new(theme: Theme, demo: bool, theme_choice: Option<ThemeChoice>) -> Self {
        let prefs = if demo { Prefs::default() } else { load_prefs() };
        let mut app = Self {
            theme,
            accent: AccentChoice::Coral,
            ui_state: UiState::Normal,
            elevated: is_elevated(),
            generation: 0,
            derived: RefCell::new(None),
            services: Vec::new(),
            backend: Backend::native(),
            source_note: String::new(),
            query: prefs.query.clone(),
            filter: prefs.filter,
            selected: decode_selected_from_prefs(prefs.selected.as_deref()),
            detail: None,
            detail_error: None,
            scroll: 0,
            hover: Point::new(-100.0, -100.0),
            hover_fades: HoverFades::new(crabby_suite_ui::SuiteA11y::load().reduced_motion()),
            status: String::new(),
            gate: ConfirmationGate::new(),
            pending_since: None,
            enter_down: false,
            enter_suppressed: false,
            demo,
            locale: prefs.locale,
            focus_action: None,
            theme_choice,
            saved_locale: prefs.locale,
            persist_error_shown: false,
            no_persist: true,
            swallow_next_input: false,
            render_dialog: None,
        };
        app.refresh();
        if app.selected.is_none() {
            if let Some(first) = app.visible().first() {
                let key = first.identity_key();
                app.select(&key);
            }
        }
        app
    }

    fn refresh(&mut self) {
        self.generation = self.generation.wrapping_add(1);
        if self.demo {
            self.services = demo_services();
            sort_services(&mut self.services);
            self.backend = Backend::Systemd;
            self.source_note = "demo data (not real services)".into();
            self.detail = None;
            return;
        }
        let d = discover();
        self.services = d.services;
        self.backend = d.backend;
        self.source_note = d.source_note;
        if let Some(key) = &self.selected {
            if !self.services.iter().any(|s| &s.identity_key() == key) {
                self.selected = None;
                self.detail = None;
                self.gate.cancel();
            }
        }
        let n = self.visible().len();
        self.scroll = self.scroll.min(n.saturating_sub(1));
        if let Some(svc) = self.selected_service().cloned() {
            match service_detail_for(&svc) {
                Ok(d) => {
                    self.detail = Some(d);
                    self.detail_error = None;
                }
                Err(e) => {
                    self.detail = None;
                    self.detail_error = Some(e);
                }
            }
        }
        self.sync_pending_tracking();
    }

    /// Honest refresh outcome: a degraded discovery is not
    /// "Refreshed", and demo data is labelled as such.
    fn refresh_status(&self) -> String {
        if self.demo {
            return "Refreshed demo data (not real services)".into();
        }
        match discovery_failure(&self.source_note) {
            Some(note) => {
                format!("Refresh degraded: {note} \u{2014} list may be incomplete or state unknown")
            }
            None => format!(
                "Refreshed: {} services ({})",
                self.services.len(),
                self.source_note
            ),
        }
    }

    fn sync_pending_tracking(&mut self) {
        if self.gate.pending().is_none() {
            self.pending_since = None;
            // Keep suppression until Enter is released: clearing
            // it on confirm let a held Enter's auto-repeat
            // immediately re-arm the same action.
            if !self.enter_down {
                self.enter_suppressed = false;
            }
        }
    }

    /// Expire an armed confirmation older than CONFIRM_EXPIRY.
    /// Returns true when one was dropped.
    fn expire_pending(&mut self, now: Instant) -> bool {
        if self.gate.pending().is_some() && pending_expired(self.pending_since, now) {
            self.gate.cancel();
            self.sync_pending_tracking();
            self.status = format!(
                "Confirmation expired after {} seconds; no change was made \u{2014} request the action again",
                CONFIRM_EXPIRY.as_secs()
            );
            true
        } else {
            false
        }
    }

    fn cancel_pending(&mut self) {
        self.gate.cancel();
        self.sync_pending_tracking();
        self.status = "Cancelled; no change was made".into();
    }

    fn persist(&mut self) {
        if self.demo || self.no_persist {
            return;
        }
        match save_prefs(&Prefs {
            theme: self.theme_choice,
            filter: self.filter,
            query: self.query.clone(),
            selected: encode_selected_for_prefs(self.selected.as_deref()),
            locale: self.saved_locale,
        }) {
            Ok(()) => self.persist_error_shown = false,
            Err(e) => {
                if !self.persist_error_shown {
                    self.persist_error_shown = true;
                    self.status = format!("Could not save preferences: {e}");
                }
            }
        }
    }
    fn ensure_derived(&self) {
        let stale = {
            let d = self.derived.borrow();
            d.as_ref().is_none_or(|d| {
                d.generation != self.generation || d.query != self.query || d.filter != self.filter
            })
        };
        if stale {
            let visible = filter_services(&self.services, &self.query, self.filter)
                .iter()
                .map(|svc| {
                    self.services
                        .iter()
                        .position(|s| std::ptr::eq(s, *svc))
                        .unwrap_or(0)
                })
                .collect();
            *self.derived.borrow_mut() = Some(Derived {
                generation: self.generation,
                query: self.query.clone(),
                filter: self.filter,
                counts: counts(&self.services),
                disabled: self
                    .services
                    .iter()
                    .filter(|s| StateFilter::Disabled.matches(s))
                    .count(),
                visible,
            });
        }
    }

    fn counts(&self) -> Counts {
        self.ensure_derived();
        self.derived.borrow().as_ref().unwrap().counts
    }

    fn visible(&self) -> Vec<&Service> {
        self.ensure_derived();
        let d = self.derived.borrow();
        d.as_ref()
            .unwrap()
            .visible
            .iter()
            .filter_map(|&i| self.services.get(i))
            .collect()
    }

    fn filter_count(&self, filter: StateFilter) -> usize {
        let c = self.counts();
        match filter {
            StateFilter::All => c.total,
            StateFilter::Running => c.running,
            StateFilter::Stopped => c.stopped,
            StateFilter::Failed => c.failed,
            StateFilter::Enabled => c.enabled,
            StateFilter::Disabled => {
                self.ensure_derived();
                self.derived.borrow().as_ref().unwrap().disabled
            }
        }
    }

    fn selected_service(&self) -> Option<&Service> {
        // Selection is by identity key, not bare id: same-label
        // launchd jobs in system vs gui domains are distinct rows.
        let key = self.selected.as_ref()?;
        self.services.iter().find(|s| &s.identity_key() == key)
    }

    fn select(&mut self, key: &str) {
        if self.selected.as_deref() != Some(key) {
            self.gate.cancel();
            self.sync_pending_tracking();
        }
        self.selected = Some(key.to_string());
        let id = self
            .selected_service()
            .map(|s| s.id.clone())
            .unwrap_or_else(|| key.to_string());
        let id = id.as_str();
        self.detail_error = None;
        self.detail = if self.demo {
            Some(ServiceDetail {
                id: id.to_string(),
                requires: vec!["demo-network".into()],
                wants: vec!["demo-logging".into()],
                after: vec!["demo-network".into(), "demo-filesystem".into()],
                conflicts: vec!["demo-shutdown".into()],
                exec_start: "/usr/lib/demo/service --foreground".into(),
                fragment_path: format!("/usr/lib/systemd/system/{id}.service (demo)"),
                ..Default::default()
            })
        } else {
            match self
                .selected_service()
                .cloned()
                .map(|svc| service_detail_for(&svc))
            {
                Some(Ok(d)) => Some(d),
                Some(Err(e)) => {
                    self.detail_error = Some(e);
                    None
                }
                None => None,
            }
        };
        self.persist();
    }

    fn move_selection(&mut self, delta: i32, page: usize) {
        let vis = self.visible();
        if vis.is_empty() {
            return;
        }
        let cur = self
            .selected
            .as_ref()
            .and_then(|key| vis.iter().position(|s| &s.identity_key() == key))
            .unwrap_or(0) as i32;
        let next = (cur + delta).clamp(0, vis.len() as i32 - 1) as usize;
        let key = vis[next].identity_key();
        self.select(&key);
        if next < self.scroll {
            self.scroll = next;
        } else if next >= self.scroll + page {
            self.scroll = next + 1 - page;
        }
    }

    /// First step of every control action: arm the confirmation
    /// dialog. Nothing executes here.
    fn request(&mut self, action: Action) {
        if self.demo {
            self.status =
                "Demo data: actions are disabled and nothing was changed on this system".into();
            return;
        }
        let Some(svc) = self.selected_service().cloned() else {
            self.status = "Select a service first".into();
            return;
        };
        match self.gate.request(&svc, action) {
            Ok(_) => {
                self.pending_since = Some(Instant::now());
                // Armed by (or during) a held Enter: its auto-repeat
                // must not confirm. Release + fresh press required.
                self.enter_suppressed = self.enter_down;
                self.status.clear();
            }
            Err(e) => self.status = e,
        }
    }

    fn confirm(&mut self, text: &Text, w: f32, h: f32) {
        if self.expire_pending(Instant::now()) || self.gate.pending().is_none() {
            return;
        }
        if !text.available() {
            // No font: the dialog renders without any text.
            // Confirming blind is refused.
            self.status = "Text rendering is unavailable, so the confirmation cannot be shown; \
                 nothing was executed \u{2014} press Escape to cancel"
                .into();
            return;
        }
        if !dialog_fits(w, h) {
            self.status = format!(
                "Window too small to show the full confirmation (need at least {}x{}); \
                 enlarge it or press Escape \u{2014} nothing was executed",
                DIALOG_MIN_W as u32, DIALOG_MIN_H as u32
            );
            return;
        }
        let exact = self
            .gate
            .pending()
            .is_some_and(|p| confirm_text_fits(p, w, &|s, size| text.width(s, size)));
        if !exact {
            self.status = "Confirmation text is too long to show exactly; \
                 nothing was executed \u{2014} press Escape to cancel"
                .into();
            return;
        }
        // Bind to the current incarnation: if the selected
        // service changed state/startup/pid since arming, the
        // gate refuses instead of acting on the new one.
        let result = match self.selected_service().cloned() {
            Some(current) => self.gate.confirm_current(self.backend, &current),
            None => Err("Selected service is no longer present; nothing was executed".into()),
        };
        self.sync_pending_tracking();
        self.status = match result {
            Ok(msg) => msg,
            Err(e) => e,
        };
        self.refresh();
        if !self.demo {
            if let Some(note) = discovery_failure(&self.source_note) {
                self.status = format!("{} (refresh degraded: {note})", self.status);
            }
        }
    }
}

// ---------- layout_content (shared by draw + click) ----------
struct Layout {
    accent_btn: Rect,
    theme_btns: [Rect; 3],
    refresh_btn: Rect,
    sidebar: Rect,
    nav: [Rect; 6],
    content: Rect,
    cards: [Rect; 4],
    search: Rect,
    table: Rect,
    detail: Rect,
    action_btns: [Rect; 7],
    status_bar: Rect,
}

fn layout_content(w: f32, h: f32) -> Layout {
    // Deep navy sidebar (sidebar_token(264), 264 at 100%
    // density) + content capped at 1720 and centred
    // on desktop widths; full-frame on laptop widths.
    let sidebar_w = sidebar_token(264.0);
    let sidebar = Rect::new(0.0, 0.0, sidebar_w, h);
    let mut nav = [Rect::ZERO; 6];
    for i in 0..6 {
        nav[i] = Rect::new(
            16.0,
            124.0 + i as f32 * row_pitch::NAV_WIDE,
            sidebar_w - 32.0,
            control_token(48.0),
        );
    }
    let avail = (w - sidebar_w - 48.0).max(320.0);
    let cw = avail.min(content::STANDARD);
    let cx = sidebar_w + 24.0 + (avail - cw) / 2.0;
    let content = Rect::new(cx, 88.0, cw, (h - 88.0 - 60.0).max(120.0));
    let refresh_btn = Rect::new(content.right() - 92.0, 20.0, 92.0, control_token(36.0));
    let tx = refresh_btn.x() - 12.0 - 192.0;
    let theme_btns = [
        Rect::new(tx, 20.0, 64.0, control_token(36.0)),
        Rect::new(tx + 64.0, 20.0, 64.0, control_token(36.0)),
        Rect::new(tx + 128.0, 20.0, 64.0, control_token(36.0)),
    ];
    let accent_btn = Rect::new(tx - 48.0, 20.0, 36.0, 36.0);
    let card_h = panel_size::STAT_H;
    let card_w = (cw - 36.0) / 4.0;
    let cards = [
        Rect::new(cx, content.y(), card_w, card_h),
        Rect::new(cx + (card_w + 12.0), content.y(), card_w, card_h),
        Rect::new(cx + (card_w + 12.0) * 2.0, content.y(), card_w, card_h),
        Rect::new(cx + (card_w + 12.0) * 3.0, content.y(), card_w, card_h),
    ];
    let search = Rect::new(
        cx,
        content.y() + card_h + 14.0,
        360.0_f32.min(cw),
        control_token(38.0),
    );
    let main_y = search.bottom() + 14.0;
    let status_bar = Rect::new(cx, h - 48.0, cw, 36.0);
    let main_h = (status_bar.y() - 12.0 - main_y).max(80.0);
    let detail_w = panel_size::DETAIL_W.min(cw * 0.42);
    let table = Rect::new(cx, main_y, (cw - detail_w - 16.0).max(160.0), main_h);
    let detail = Rect::new(table.right() + 16.0, main_y, detail_w, main_h);
    let bw = (detail_w - 36.0) / 2.0;
    let bh = 40.0;
    let by = detail.bottom() - 16.0 - bh * 4.0 - 30.0;
    let bx = detail.x() + 16.0;
    let action_btns = [
        Rect::new(bx, by, bw, bh),
        Rect::new(bx + bw + 12.0, by, bw, bh),
        Rect::new(bx, by + bh + 10.0, bw, bh),
        Rect::new(bx + bw + 12.0, by + bh + 10.0, bw, bh),
        Rect::new(bx, by + (bh + 10.0) * 2.0, bw, bh),
        Rect::new(bx + bw + 12.0, by + (bh + 10.0) * 2.0, bw, bh),
        Rect::new(bx, by + (bh + 10.0) * 3.0, detail_w - 32.0, bh),
    ];
    Layout {
        accent_btn,
        theme_btns,
        refresh_btn,
        sidebar,
        nav,
        content,
        cards,
        search,
        table,
        detail,
        action_btns,
        status_bar,
    }
}

fn dialog_layout(w: f32, h: f32) -> (Rect, Rect, Rect) {
    let dw = dialog::CONFIRM_LG.width.min(w - dialog::EDGE_MARGIN);
    // Tall enough for a 3-line consequence plus undo and
    // administrator lines above the button row.
    let dh = dialog::CONFIRM_LG.height;
    let panel = Rect::new((w - dw) / 2.0, (h - dh) / 2.0, dw, dh);
    let confirm = Rect::new(
        panel.right() - 24.0 - 150.0,
        panel.bottom() - 24.0 - 42.0,
        150.0,
        control_token(42.0),
    );
    let cancel = Rect::new(
        confirm.x() - 12.0 - 110.0,
        confirm.y(),
        110.0,
        control_token(42.0),
    );
    (panel, cancel, confirm)
}

fn page_size(l: &Layout) -> usize {
    (((l.table.height() - header_h()) / row_h()).floor() as usize).max(1)
}

// ---------- drawing ----------
fn panel(app: &App, p: &mut Painter, r: Rect, radius: f32) {
    let t = &app.theme;
    if t.is_glass() {
        p.shadow(
            r,
            radius,
            elevation::CARD.offset(),
            elevation::CARD.blur,
            Color::BLACK.with_alpha(shadow_alpha::CARD_STRONG),
        );
        p.glass_panel(r, radius, t.content, 6.0);
    } else {
        p.rounded_rect(r, radius, t.content);
    }
    p.border(r, radius, stroke::HAIRLINE, t.border);
}

fn state_color(app: &App, state: ServiceState) -> Color {
    match state {
        ServiceState::Running => good(app),
        ServiceState::Failed => app.theme.danger,
        ServiceState::Starting | ServiceState::Stopping => warn(app),
        ServiceState::Exited => info(app),
        ServiceState::Paused => warn(app),
        _ => app.theme.text_faint,
    }
}

/// Small vector glyphs for the action buttons (no emoji, no font icons).
fn action_icon(p: &mut Painter, action: Action, cx: f32, cy: f32, color: Color) {
    match action {
        Action::Start => p.polygon(
            &[
                Point::new(cx - 4.0, cy - 6.0),
                Point::new(cx - 4.0, cy + 6.0),
                Point::new(cx + 6.0, cy),
            ],
            color,
        ),
        Action::Stop => p.rounded_rect(Rect::new(cx - 5.0, cy - 5.0, 10.0, 10.0), 2.0, color),
        Action::Restart => {
            // Circular arrow: arc segments + arrowhead.
            let mut prev: Option<Point> = None;
            for i in 0..=10 {
                let a = -0.6 + i as f32 / 10.0 * 4.6;
                let pt = Point::new(cx + a.cos() * 6.0, cy + a.sin() * 6.0);
                if let Some(prev) = prev {
                    p.line(prev, pt, stroke::FOCUS, color);
                }
                prev = Some(pt);
            }
            p.polygon(
                &[
                    Point::new(cx + 8.0, cy - 7.0),
                    Point::new(cx + 2.0, cy - 8.0),
                    Point::new(cx + 5.0, cy - 2.0),
                ],
                color,
            );
        }
        Action::Pause => {
            p.rounded_rect(Rect::new(cx - 6.0, cy - 6.0, 4.5, 12.0), 1.5, color);
            p.rounded_rect(Rect::new(cx + 1.5, cy - 6.0, 4.5, 12.0), 1.5, color);
        }
        Action::Resume => p.polygon(
            &[
                Point::new(cx - 4.0, cy - 6.0),
                Point::new(cx - 4.0, cy + 6.0),
                Point::new(cx + 6.0, cy),
            ],
            color,
        ),
        Action::Enable => {
            p.line(
                Point::new(cx - 6.0, cy),
                Point::new(cx - 2.0, cy + 5.0),
                stroke::CHECK,
                color,
            );
            p.line(
                Point::new(cx - 2.0, cy + 5.0),
                Point::new(cx + 7.0, cy - 6.0),
                stroke::CHECK,
                color,
            );
        }
        Action::Disable => {
            p.line(
                Point::new(cx - 5.0, cy - 5.0),
                Point::new(cx + 5.0, cy + 5.0),
                stroke::CHECK,
                color,
            );
            p.line(
                Point::new(cx + 5.0, cy - 5.0),
                Point::new(cx - 5.0, cy + 5.0),
                stroke::CHECK,
                color,
            );
        }
    }
}

fn draw(app: &App, text: &Text, fb: &mut Framebuffer, w: f32, h: f32, scale: f32) {
    draw_clipped(app, text, fb, w, h, scale, None)
}

/// Full frame, optionally clipped to a damage rect (hover
/// repaint into the retained framebuffer).
fn draw_clipped(
    app: &App,
    text: &Text,
    fb: &mut Framebuffer,
    w: f32,
    h: f32,
    scale: f32,
    clip: Option<Rect>,
) {
    let t = &app.theme;
    let pal = app_palette(t.kind);
    let l = layout_content(w, h);
    let mut p = Painter::new(fb);
    p.set_scale(scale);
    if let Some(c) = clip {
        p.push_clip(c);
    }
    p.rounded_rect_gradient(Rect::new(0.0, 0.0, w, h), 0.0, pal.bg_top, pal.bg_bottom);

    // Deep navy sidebar in every theme (shared chrome tokens):
    // small 18px crab mark, no tile, coral-active filters.
    p.rounded_rect_gradient(l.sidebar, 0.0, pal.chrome, pal.chrome_bottom);
    suite::crab_mark(
        &mut p,
        Point::new(34.0, 36.0),
        icon_token(9.0),
        accent_fill(app),
    );
    text.draw(&mut p, "Services", 54.0, 42.0, 17.0, Color::WHITE);
    text.draw(
        &mut p,
        "Crabby service manager",
        28.0,
        72.0,
        12.5,
        Color::WHITE.with_alpha(200),
    );
    draw_sidebar(app, text, &mut p, &l);

    let c = app.counts();
    let privilege = if app.elevated {
        "running as root"
    } else {
        "not elevated: control may need administrator approval"
    };
    let sub = format!(
        "{} services  \u{b7}  {}  \u{b7}  {}",
        c.total, app.source_note, privilege
    );
    let title_max = (l.accent_btn.x() - l.content.x() - 24.0).max(80.0);
    text.draw(
        &mut p,
        &text.fit("Crabby Services", 26.0, title_max),
        l.content.x(),
        44.0,
        26.0,
        pal.ink,
    );
    text.draw(
        &mut p,
        &text.fit(&sub, 13.0, title_max),
        l.content.x(),
        66.0,
        13.0,
        pal.muted,
    );
    if app.demo {
        let bw = text.width("DEMO DATA", 11.5) + 20.0;
        let badge = Rect::new(
            l.content.x() + text.width(&text.fit(&sub, 13.0, title_max), 13.0) + 14.0,
            50.0,
            bw,
            control_token(22.0),
        );
        if badge.right() < l.accent_btn.x() - 8.0 {
            p.rounded_rect(
                badge,
                radius_token(11.0),
                warn(app).with_alpha(wash_alpha::BADGE),
            );
            p.border(
                badge,
                radius_token(11.0),
                stroke::HAIRLINE,
                warn(app).with_alpha(180),
            );
            text.draw_center(
                &mut p,
                "DEMO DATA",
                badge.center().x,
                badge.center().y + 4.0,
                11.5,
                warn(app),
            );
        }
    }
    draw_command_bar(app, text, &mut p, &l);

    draw_cards(app, text, &mut p, &l, &c);

    // Search pill.
    let sr = l.search;
    p.rounded_rect(sr, radius_token(19.0), pal.card);
    p.border(sr, radius_token(19.0), stroke::HAIRLINE, pal.line);
    p.circle_border(
        Point::new(sr.x() + 20.0, sr.center().y - 2.0),
        6.0,
        stroke::EMPHASIS,
        t.text_faint,
    );
    p.line(
        Point::new(sr.x() + 24.5, sr.center().y + 2.5),
        Point::new(sr.x() + 29.0, sr.center().y + 7.0),
        stroke::EMPHASIS,
        t.text_faint,
    );
    if app.query.is_empty() {
        text.draw(
            &mut p,
            labels(app.locale).search,
            sr.x() + 38.0,
            sr.center().y + 5.0,
            14.0,
            t.text_faint,
        );
    } else {
        text.draw(
            &mut p,
            &text.fit(&app.query, 14.0, sr.width() - 52.0),
            sr.x() + 38.0,
            sr.center().y + 5.0,
            14.0,
            t.text,
        );
    }
    // Active filter summary beside search.
    text.draw(
        &mut p,
        &format!(
            "{} \u{b7} {} shown",
            app.filter.label(),
            app.visible().len()
        ),
        sr.right() + 16.0,
        sr.center().y + 5.0,
        13.0,
        accent_ink(app),
    );

    let vis = app.visible();
    draw_table(app, text, &mut p, &l, &vis);
    draw_detail(app, text, &mut p, &l);
    if app.ui_state != UiState::Normal {
        draw_state(app, text, &mut p, &l);
    }
    draw_status_bar(app, text, &mut p, &l, vis.len());

    if let Some(pending) = app.gate.pending().or(app.render_dialog.as_ref()) {
        draw_confirm_dialog(app, text, &mut p, w, h, pending);
    }
}

fn draw_command_bar(app: &App, text: &Text, p: &mut Painter, l: &Layout) {
    let pal = app_palette(app.theme.kind);
    let pill_r = Rect::new(
        l.accent_btn.x() - 8.0,
        16.0,
        l.refresh_btn.right() - l.accent_btn.x() + 16.0,
        control_token(44.0),
    );
    p.rounded_rect(pill_r, radius_token(22.0), pal.card);
    p.border(pill_r, radius_token(22.0), stroke::HAIRLINE, pal.line);
    p.circle(l.accent_btn.center(), 10.0, accent_fill(app));
    p.circle_border(l.accent_btn.center(), 10.0, stroke::RING, pal.line);
    for (i, name) in ["Light", "Dark", "Glass"].into_iter().enumerate() {
        let r = l.theme_btns[i];
        let active = app.theme.kind == [ThemeKind::Light, ThemeKind::Dark, ThemeKind::Glass][i];
        let fade = app.hover_fades.fade(
            (1, i),
            !active && r.contains(app.hover) && app.gate.pending().is_none(),
        );
        if active {
            p.rounded_rect(r, r.height() / 2.0, accent_fill(app));
        } else if fade > 0.001 {
            p.rounded_rect(r, r.height() / 2.0, hover_fill(pal.teal_soft, fade));
        }
        text.draw_center(
            p,
            name,
            r.center().x,
            r.center().y + 5.0,
            13.0,
            if active { pal.on_accent } else { pal.ink },
        );
    }
    let r = l.refresh_btn;
    let fade = app.hover_fades.fade(
        (1, 16),
        r.contains(app.hover) && app.gate.pending().is_none(),
    );
    if fade > 0.001 {
        p.rounded_rect(r, r.height() / 2.0, hover_fill(pal.teal_soft, fade));
    }
    text.draw_center(
        p,
        "Refresh",
        r.center().x,
        r.center().y + 5.0,
        13.0,
        pal.ink,
    );
}

fn draw_sidebar(app: &App, text: &Text, p: &mut Painter, l: &Layout) {
    let pal = app_palette(app.theme.kind);
    let white_a = Color::WHITE.with_alpha(200);
    text.draw(p, "FILTERS", 28.0, 112.0, 12.0, white_a);
    for (i, filter) in StateFilter::ALL.iter().enumerate() {
        let r = l.nav[i];
        let active = app.filter == *filter;
        let fade = app.hover_fades.fade(
            (0, i),
            !active && r.contains(app.hover) && app.gate.pending().is_none(),
        );
        if active {
            p.rounded_rect(r, radius_token(12.0), accent_fill(app));
        } else if fade > 0.001 {
            p.rounded_rect(r, radius_token(12.0), hover_fill(pal.teal_soft, fade));
        }
        let fg = if active { pal.on_accent } else { Color::WHITE };
        let dot = match filter {
            StateFilter::Running => good(app),
            StateFilter::Failed => app.theme.danger,
            StateFilter::Enabled => info(app),
            _ => white_a,
        };
        p.circle(
            Point::new(r.x() + 24.0, r.center().y),
            4.5,
            if active { fg } else { dot },
        );
        text.draw(
            p,
            filter.label(),
            r.x() + 42.0,
            r.center().y + 5.0,
            14.0,
            fg,
        );
        text.draw_right(
            p,
            &app.filter_count(*filter).to_string(),
            r.right() - 16.0,
            r.center().y + 5.0,
            13.0,
            if active { fg } else { white_a },
        );
    }
    // Backend mini-list pinned to the sidebar foot.
    let base = l.sidebar.bottom() - 92.0;
    text.draw(p, "BACKEND", 28.0, base, 11.5, white_a);
    p.circle(
        Point::new(34.0, base + 18.0),
        4.5,
        if discovery_failure(&app.source_note).is_some() {
            warn(app)
        } else {
            good(app)
        },
    );
    text.draw(
        p,
        &text.fit(app.backend.label(), 13.0, 200.0),
        48.0,
        base + 22.0,
        13.0,
        Color::WHITE,
    );
    text.draw(
        p,
        &text.fit(
            if app.elevated {
                "running as root"
            } else {
                "not elevated"
            },
            12.0,
            220.0,
        ),
        28.0,
        base + 44.0,
        12.0,
        white_a,
    );
    text.draw(
        p,
        "Actions always ask first",
        28.0,
        base + 64.0,
        12.0,
        white_a,
    );
}

/// Empty/error/loading overlay card (render-only forced;
/// error Refresh is the real refresh click target in pill).
fn draw_state(app: &App, text: &Text, p: &mut Painter, l: &Layout) {
    let pal = app_palette(app.theme.kind);
    let card = Rect::new(
        l.content.center().x - panel_size::STATE_W / 2.0,
        300.0,
        panel_size::STATE_W,
        panel_size::STATE_H,
    );
    p.rounded_rect(card, radius_token(18.0), pal.content.with_alpha(255));
    p.border(card, radius_token(18.0), stroke::HAIRLINE, pal.line);
    suite::crab_mark(
        p,
        Point::new(card.center().x, card.y() + 52.0),
        icon_token(13.0),
        accent_fill(app),
    );
    let (title, body) = match app.ui_state {
        UiState::Empty => (
            "No services to show",
            "Nothing was discovered on this machine yet. Check the service backend, then press Refresh.",
        ),
        UiState::Error => (
            "Service discovery could not be read",
            "The backend could not be enumerated. Check it is available, then press Refresh to try again.",
        ),
        UiState::Loading => (
            "Discovering services\u{2026}",
            "Reading service state from the backend. Large unit lists can take a moment.",
        ),
        UiState::Normal => return,
    };
    text.draw_center(p, title, card.center().x, card.y() + 104.0, 19.0, pal.ink);
    for (i, line) in text
        .wrap(body, 13.5, card.width() - 80.0, 3)
        .iter()
        .enumerate()
    {
        text.draw_center(
            p,
            line,
            card.center().x,
            card.y() + 134.0 + i as f32 * 19.0,
            13.5,
            pal.muted,
        );
    }
    if app.ui_state == UiState::Loading {
        let bar = Rect::new(card.center().x - 110.0, card.bottom() - 42.0, 220.0, 6.0);
        p.rounded_rect(bar, 3.0, pal.line);
        p.rounded_rect(
            Rect::new(bar.x(), bar.y(), 88.0, 6.0),
            3.0,
            accent_fill(app),
        );
    }
}

fn draw_status_bar(app: &App, text: &Text, p: &mut Painter, l: &Layout, shown: usize) {
    let t = &app.theme;
    let pal = app_palette(t.kind);
    p.rounded_rect(l.status_bar, radius_token(18.0), pal.card);
    p.border(l.status_bar, radius_token(18.0), stroke::HAIRLINE, pal.line);
    let hint = if app.status.is_empty() {
        format!(
            "{shown} of {} services shown  \u{b7}  type to search  \u{b7}  Up/Down select  \u{b7}  F5 refresh  \u{b7}  actions always ask first",
            app.services.len()
        )
    } else {
        app.status.clone()
    };
    let is_error = !app.status.is_empty()
        && [
            "Could not",
            "privileges",
            "expired",
            "too small",
            "too long to show exactly",
            "Could not save preferences",
            "degraded",
            "failed",
            "Release Enter",
        ]
        .iter()
        .any(|m| app.status.contains(m));
    p.circle(
        Point::new(l.status_bar.x() + 20.0, l.status_bar.center().y),
        4.0,
        if is_error { t.danger } else { accent_fill(app) },
    );
    text.draw(
        p,
        &text.fit(&hint, 13.0, l.status_bar.width() - 48.0),
        l.status_bar.x() + 34.0,
        l.status_bar.center().y + 5.0,
        13.0,
        if is_error { t.danger } else { pal.muted },
    );
}

fn draw_cards(app: &App, text: &Text, p: &mut Painter, l: &Layout, c: &Counts) {
    let t = &app.theme;
    let cards = [
        (
            labels(app.locale).running,
            c.running,
            good(app),
            format!("of {} services", c.total),
        ),
        (
            labels(app.locale).stopped,
            c.stopped,
            t.text_faint,
            "inactive or exited".to_string(),
        ),
        (
            labels(app.locale).failed,
            c.failed,
            t.danger,
            if c.failed == 0 {
                "none failed".into()
            } else {
                "needs attention".into()
            },
        ),
        (
            labels(app.locale).enabled_boot,
            c.enabled,
            info(app),
            "start automatically".to_string(),
        ),
    ];
    for (i, (label, value, color, sub)) in cards.iter().enumerate() {
        let r = l.cards[i];
        panel(app, p, r, t.radius_lg);
        p.circle(Point::new(r.x() + 22.0, r.y() + 22.0), 5.0, *color);
        text.draw(p, label, r.x() + 36.0, r.y() + 27.0, 12.0, t.text_muted);
        text.draw(
            p,
            &value.to_string(),
            r.x() + 16.0,
            r.y() + 62.0,
            30.0,
            t.text,
        );
        let num_w = text.width(&value.to_string(), 30.0);
        text.draw(
            p,
            sub,
            r.x() + 24.0 + num_w,
            r.y() + 62.0,
            12.0,
            t.text_muted,
        );
    }
}

fn draw_table(app: &App, text: &Text, p: &mut Painter, l: &Layout, vis: &[&Service]) {
    let t = &app.theme;
    panel(app, p, l.table, t.radius_lg);
    let pill_w = 96.0;
    let pill_x = l.table.right() - 16.0 - 84.0 - pill_w;
    let startup_r = l.table.right() - 16.0;
    let name_x = l.table.x() + 16.0;
    let name_w = pill_x - name_x - 16.0;

    let hy = l.table.y() + header_h() / 2.0 + 5.0;
    text.draw(
        p,
        labels(app.locale).service,
        name_x,
        hy,
        13.0,
        t.text_muted,
    );
    text.draw(
        p,
        labels(app.locale).status,
        pill_x + 4.0,
        hy,
        13.0,
        t.text_muted,
    );
    text.draw_right(p, "Startup", startup_r, hy, 13.0, t.text_muted);
    p.line(
        Point::new(l.table.x() + 12.0, l.table.y() + header_h()),
        Point::new(l.table.right() - 12.0, l.table.y() + header_h()),
        stroke::HAIRLINE,
        t.border,
    );

    if vis.is_empty() {
        let msg = if app.services.is_empty() {
            text.fit(&app.source_note, 14.0, l.table.width() - 48.0)
        } else {
            "No services match your search and filter.".to_string()
        };
        text.draw_center(
            p,
            &msg,
            l.table.center().x,
            l.table.y() + header_h() + 48.0,
            14.0,
            t.text_muted,
        );
        return;
    }

    let page = page_size(l);
    let rows_y = l.table.y() + header_h();
    p.push_clip(Rect::new(
        l.table.x() + 1.0,
        rows_y,
        l.table.width() - 2.0,
        l.table.height() - header_h() - 4.0,
    ));
    for (i, svc) in vis.iter().skip(app.scroll).take(page).enumerate() {
        let idx = app.scroll + i;
        let r = Rect::new(
            l.table.x() + 6.0,
            rows_y + 4.0 + i as f32 * row_h(),
            l.table.width() - 12.0,
            row_h() - 2.0,
        );
        let selected = app.selected.as_deref() == Some(svc.identity_key().as_str());
        let _ = idx;
        if selected {
            p.rounded_rect(r, radius_token(8.0), app_palette(t.kind).teal_soft);
            p.rounded_rect(
                Rect::new(r.x(), r.y() + 6.0, 3.0, r.height() - 12.0),
                1.5,
                accent_fill(app),
            );
        } else if r.contains(app.hover) {
            p.rounded_rect(
                r,
                radius_token(8.0),
                app_palette(t.kind)
                    .teal_soft
                    .with_alpha(wash_alpha::SURFACE),
            );
        }

        let color = state_color(app, svc.state);
        p.circle(Point::new(name_x + 4.0, r.y() + 15.0), 4.0, color);
        text.draw(
            p,
            &text.fit(&svc.name, 14.0, name_w - 18.0),
            name_x + 16.0,
            r.y() + 20.0,
            14.0,
            t.text,
        );
        if !svc.description.is_empty() {
            text.draw(
                p,
                &text.fit(&svc.description, 12.0, name_w - 18.0),
                name_x + 16.0,
                r.y() + 36.0,
                12.0,
                t.text_faint,
            );
        }

        // Status pill.
        let pill = Rect::new(pill_x, r.center().y - 12.0, pill_w, control_token(24.0));
        p.rounded_rect(
            pill,
            radius_token(12.0),
            color.with_alpha(if t.is_dark() {
                wash_alpha::HOVER_STRONG
            } else {
                wash_alpha::TINT
            }),
        );
        p.circle(Point::new(pill.x() + 14.0, pill.center().y), 3.5, color);
        text.draw(
            p,
            svc.state.label(),
            pill.x() + 24.0,
            pill.center().y + 5.0,
            13.0,
            t.text,
        );

        text.draw_right(
            p,
            svc.startup.label(),
            startup_r,
            r.center().y + 5.0,
            13.0,
            if svc.startup.is_enabled() {
                t.text
            } else {
                t.text_muted
            },
        );
    }
    p.pop_clip();

    if vis.len() > page {
        let track = Rect::new(
            l.table.right() - 8.0,
            rows_y + 6.0,
            4.0,
            l.table.height() - header_h() - 12.0,
        );
        p.rounded_rect(track, 2.0, t.border.with_alpha(wash_alpha::TRACK));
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

fn state_guidance(state: ServiceState) -> &'static str {
    match state {
        ServiceState::Running | ServiceState::Starting => {
            "Running now. Stop, restart and disable ask for confirmation first and may need administrator approval."
        }
        ServiceState::Unknown => {
            "State unknown; this listing cannot prove it is stopped. Refresh before controlling it."
        }
        ServiceState::Paused => {
            "Paused (frozen). Resume or stop ask for confirmation first."
        }
        ServiceState::Failed => {
            "Failed. Start/restart ask for confirmation first; check the journal for the cause."
        }
        ServiceState::Stopping => "Stopping now; refresh before controlling it.",
        ServiceState::Stopped | ServiceState::Exited => {
            "Not running. Start and enable ask for confirmation first and may need administrator approval."
        }
    }
}

fn draw_detail(app: &App, text: &Text, p: &mut Painter, l: &Layout) {
    let t = &app.theme;
    panel(app, p, l.detail, t.radius_lg);
    let x = l.detail.x() + 16.0;
    let inner_w = l.detail.width() - 32.0;

    let Some(svc) = app.selected_service() else {
        text.draw(
            p,
            labels(app.locale).no_selection,
            x,
            l.detail.y() + 36.0,
            16.0,
            t.text,
        );
        text.draw(
            p,
            "Select a service to see its details and controls.",
            x,
            l.detail.y() + 60.0,
            13.0,
            t.text_muted,
        );
        return;
    };

    let color = state_color(app, svc.state);
    p.circle(Point::new(x + 5.0, l.detail.y() + 27.0), 5.0, color);
    text.draw(
        p,
        &text.fit(&svc.name, 19.0, inner_w - 20.0),
        x + 18.0,
        l.detail.y() + 34.0,
        19.0,
        t.text,
    );
    text.draw(
        p,
        &text.fit(&svc.id, 12.0, inner_w),
        x,
        l.detail.y() + 54.0,
        12.0,
        t.text_faint,
    );
    let mut y = l.detail.y() + 78.0;
    if !svc.description.is_empty() {
        for line in text.wrap(&svc.description, 13.0, inner_w, 2) {
            text.draw(p, &line, x, y, 13.0, t.text_muted);
            y += 18.0;
        }
        y += 4.0;
    }
    p.line(
        Point::new(x, y),
        Point::new(l.detail.right() - 16.0, y),
        stroke::HAIRLINE,
        t.border,
    );
    y += 24.0;

    let d = app.detail.as_ref();
    let mut fields: Vec<(&str, String)> = vec![
        (
            "Status",
            format!(
                "{} ({}/{})",
                svc.state.label(),
                svc.active_state,
                svc.sub_state
            ),
        ),
        ("Startup", svc.startup.label().to_string()),
        (
            "Load state",
            if svc.load_state.is_empty() {
                "—".into()
            } else {
                svc.load_state.clone()
            },
        ),
        (
            "Source",
            if app.demo {
                "demo data (not a real service)".to_string()
            } else {
                svc.backend.label().to_string()
            },
        ),
    ];
    if let Some(d) = d {
        if let Some(pid) = d.main_pid {
            fields.push(("Main PID", pid.to_string()));
        }
        if let Some(mem) = d.memory_current {
            fields.push(("Memory", human_bytes(mem)));
        }
        if let Some(tasks) = d.tasks_current {
            fields.push(("Tasks", tasks.to_string()));
        }
        if let Some(n) = d.n_restarts {
            if n > 0 {
                fields.push(("Restarts", n.to_string()));
            }
        }
        if !d.active_since.is_empty() && svc.state.is_running() {
            fields.push(("Active since", d.active_since.clone()));
        }
        if !d.exec_start.is_empty() {
            fields.push(("Exec", d.exec_start.clone()));
        }
        if !d.fragment_path.is_empty() {
            fields.push(("Unit file", d.fragment_path.clone()));
        }
        let dep = |v: &[String]| {
            if v.is_empty() {
                "—".to_string()
            } else {
                v.join(", ")
            }
        };
        let mut at = 4.min(fields.len());
        for (label, v) in [
            ("Requires", &d.requires),
            ("Wants", &d.wants),
            ("After", &d.after),
            ("Conflicts", &d.conflicts),
        ] {
            if !v.is_empty() {
                fields.insert(at, (label, dep(v)));
                at += 1;
            }
        }
    }
    let btn_top = l.action_btns[0].y();
    for (label, value) in &fields {
        if y > btn_top - 30.0 {
            break;
        }
        text.draw(p, label, x, y, 13.0, t.text_muted);
        let value = text.fit(value, 13.0, inner_w - 108.0);
        text.draw_right(p, &value, l.detail.right() - 16.0, y, 13.0, t.text);
        y += 18.0;
    }

    if let Some(err) = &app.detail_error {
        if y < btn_top - 30.0 {
            let msg = text.fit(&format!("Detail unavailable: {err}"), 12.0, inner_w);
            text.draw(p, &msg, x, y, 12.0, t.text_muted);
            y += 18.0;
        }
    }
    // Guidance fills the detail column and sets expectations:
    // every control below asks first, nothing runs silently.
    if y < btn_top - 44.0 {
        p.line(
            Point::new(x, y + 2.0),
            Point::new(l.detail.right() - 16.0, y + 2.0),
            stroke::HAIRLINE,
            t.border,
        );
        let note = if app.demo {
            "Demo data: controls show the confirmation flow only and never touch a real service."
        } else {
            state_guidance(svc.state)
        };
        for (i, line) in text.wrap(note, 12.0, inner_w, 2).iter().enumerate() {
            text.draw(p, line, x, y + 22.0 + i as f32 * 16.0, 12.0, t.text_muted);
        }
    }

    // Action buttons, disabled with reason when unavailable.
    for (i, action) in Action::ALL.iter().enumerate() {
        let r = l.action_btns[i];
        let available = action.availability(svc).is_ok();
        let destructive = matches!(action, Action::Stop | Action::Disable);
        let fill = if !available {
            if t.is_glass() {
                Color::WHITE.with_alpha(wash_alpha::GLASS)
            } else {
                t.control.with_alpha(wash_alpha::CONTROL)
            }
        } else if destructive {
            // Tinted fill + danger ink: suite danger is a pale
            // ink token in Dark/Glass, white-on-pink otherwise.
            t.danger.with_alpha(if t.is_dark() {
                wash_alpha::BADGE
            } else {
                wash_alpha::TINT_STRONG
            })
        } else if r.contains(app.hover) {
            t.control_hover
        } else {
            t.control
        };
        p.rounded_rect(r, radius_token(10.0), fill);
        if app.focus_action == Some(i) {
            p.border(r, radius_token(10.0), stroke::STRONG, accent_fill(app));
        }
        if !(destructive && available) {
            p.border(
                r,
                radius_token(10.0),
                stroke::HAIRLINE,
                t.border.with_alpha(if available { 255 } else { 110 }),
            );
        }
        let fg = if destructive && available {
            t.danger
        } else if available {
            t.text
        } else {
            t.text_faint
        };
        let label_w = text.width(action.label(), 14.0);
        let start_x = r.center().x - (label_w + 24.0) / 2.0;
        action_icon(p, *action, start_x + 7.0, r.center().y, fg);
        text.draw(
            p,
            action.label(),
            start_x + 24.0,
            r.center().y + 5.0,
            14.0,
            fg,
        );
    }
}

/// Opaque confirmation dialog: even in Glass the panel is fully
/// opaque (`dialog_surface`) so the table never bleeds through.
fn draw_confirm_dialog(
    app: &App,
    text: &Text,
    p: &mut Painter,
    w: f32,
    h: f32,
    pending: &PendingAction,
) {
    let t = &app.theme;
    p.fill_rect(
        Rect::new(0.0, 0.0, w, h),
        Color::BLACK.with_alpha(scrim_alpha::STRONG),
    );
    let (panel_r, cancel, confirm) = dialog_layout(w, h);
    p.shadow(
        panel_r,
        radius_token(16.0),
        elevation::DIALOG_SM.offset(),
        elevation::DIALOG_SM.blur,
        Color::BLACK.with_alpha(shadow_alpha::DIALOG),
    );
    p.rounded_rect(
        panel_r,
        radius_token(16.0),
        app_palette(t.kind).content.with_alpha(255),
    );
    p.border(
        panel_r,
        radius_token(16.0),
        stroke::HAIRLINE,
        t.border.with_alpha(255),
    );
    let fits = dialog_fits(w, h) && confirm_text_fits(pending, w, &|s, size| text.width(s, size));
    if !fits {
        text.draw_center(
            p,
            &text.fit(
                if dialog_fits(w, h) {
                    "Confirmation text too long to show exactly: press Escape to cancel"
                } else {
                    "Window too small: enlarge to confirm, or press Escape to cancel"
                },
                13.0,
                w - 24.0,
            ),
            w / 2.0,
            24.0,
            13.0,
            Color::WHITE,
        );
    }

    let x = panel_r.x() + 24.0;
    let inner_w = panel_r.width() - 48.0;
    // Warning triangle (vector).
    let cx = x + 14.0;
    let cy = panel_r.y() + 38.0;
    p.polygon(
        &[
            Point::new(cx, cy - 14.0),
            Point::new(cx - 15.0, cy + 12.0),
            Point::new(cx + 15.0, cy + 12.0),
        ],
        warn(app),
    );
    p.line(
        Point::new(cx, cy - 4.0),
        Point::new(cx, cy + 4.0),
        stroke::GLYPH_HEAVY,
        app_palette(t.kind).ink,
    );
    p.circle(Point::new(cx, cy + 8.0), 1.6, app_palette(t.kind).ink);

    let title = format!("{} {}?", pending.action.label(), pending.service_id);
    text.draw(
        p,
        &text.fit(&title, 19.0, inner_w - 44.0),
        x + 42.0,
        panel_r.y() + 46.0,
        19.0,
        t.text,
    );

    let mut y = panel_r.y() + 82.0;
    for line in text.wrap(&pending.consequence, 14.0, inner_w, 3) {
        text.draw(p, &line, x, y, 14.0, t.text_muted);
        y += 20.0;
    }
    y += 8.0;
    // Exact command, in an opaque inset.
    let cmd_r = Rect::new(x, y, inner_w, control_token(38.0));
    p.rounded_rect(
        cmd_r,
        radius_token(8.0),
        app_palette(t.kind).bg_bottom.with_alpha(255),
    );
    p.border(
        cmd_r,
        radius_token(8.0),
        stroke::HAIRLINE,
        t.border.with_alpha(255),
    );
    text.draw(
        p,
        &text.fit(&pending.command, 13.0, inner_w - 24.0),
        x + 12.0,
        cmd_r.center().y + 5.0,
        13.0,
        t.text,
    );
    y = cmd_r.bottom() + 28.0;
    text.draw(
        p,
        &text.fit(&pending.undo_note, 13.0, inner_w),
        x,
        y,
        13.0,
        t.text_faint,
    );
    if !app.elevated {
        text.draw(
            p,
            "Administrator approval may be required.",
            x,
            y + 20.0,
            12.0,
            t.text_faint,
        );
    }

    p.rounded_rect(
        cancel,
        radius_token(10.0),
        if cancel.contains(app.hover) {
            t.control_hover.with_alpha(255)
        } else {
            app_palette(t.kind).bg_bottom.with_alpha(255)
        },
    );
    p.border(
        cancel,
        radius_token(10.0),
        stroke::HAIRLINE,
        t.border.with_alpha(255),
    );
    text.draw_center(
        p,
        "Cancel",
        cancel.center().x,
        cancel.center().y + 5.0,
        14.0,
        t.text,
    );

    let destructive = matches!(
        pending.action,
        Action::Stop | Action::Disable | Action::Restart
    );
    p.rounded_rect(
        confirm,
        radius_token(10.0),
        if !fits {
            t.text_faint
        } else if destructive {
            t.danger.with_alpha(if t.is_dark() {
                wash_alpha::BADGE
            } else {
                wash_alpha::TINT_STRONG
            })
        } else {
            accent_fill(app)
        },
    );
    text.draw_center(
        p,
        &format!("{} service", pending.action.label()),
        confirm.center().x,
        confirm.center().y + 5.0,
        14.0,
        if destructive && fits {
            t.danger
        } else {
            app_palette(t.kind).on_accent
        },
    );
}

// ---------- input ----------
fn click(app: &mut App, text: &Text, x: f32, y: f32, w: f32, h: f32) {
    let pt = Point::new(x, y);
    // A click that lands after expiry was aimed at the dialog:
    // consume it instead of falling through to the UI beneath.
    if app.expire_pending(Instant::now()) {
        return;
    }
    if app.gate.pending().is_some() {
        let (_, cancel, confirm) = dialog_layout(w, h);
        if confirm.contains(pt) {
            app.confirm(text, w, h);
        } else if cancel.contains(pt) {
            app.cancel_pending();
        }
        return;
    }
    let l = layout_content(w, h);
    // Action buttons are drawn last (topmost): in a small
    // window they overlap the chips/search area, and the
    // visible button must be the one that receives the click.
    for (i, action) in Action::ALL.iter().enumerate() {
        if l.action_btns[i].contains(pt) {
            app.request(*action);
            return;
        }
    }
    if l.accent_btn.contains(pt) {
        app.accent = app.accent.next();
        app.theme = services_theme(app.theme.kind, app.accent);
        app.status = format!("Accent: {}", app.accent.name());
        return;
    }
    for (i, kind) in [ThemeKind::Light, ThemeKind::Dark, ThemeKind::Glass]
        .iter()
        .enumerate()
    {
        if l.theme_btns[i].contains(pt) {
            app.theme = services_theme(*kind, app.accent);
            // An explicit click is the one theme change that
            // persists (CLI/env themes do not).
            app.theme_choice = Some(match kind {
                ThemeKind::Light => ThemeChoice::Light,
                ThemeKind::Dark => ThemeChoice::Dark,
                ThemeKind::Glass => ThemeChoice::Glass,
            });
            app.persist();
            return;
        }
    }
    if l.refresh_btn.contains(pt) {
        app.refresh();
        app.status = app.refresh_status();
        return;
    }
    for (i, filter) in StateFilter::ALL.iter().enumerate() {
        if l.nav[i].contains(pt) {
            app.filter = *filter;
            app.scroll = 0;
            app.persist();
            return;
        }
    }
    if l.table.contains(pt) && y > l.table.y() + header_h() {
        let idx = app.scroll
            + ((y - l.table.y() - header_h() - 4.0) / row_h())
                .floor()
                .max(0.0) as usize;
        // Blank strip below the last drawn row must not select
        // the first (invisible) row of the next page.
        if idx >= app.scroll + page_size(&l) {
            return;
        }
        let vis = app.visible();
        if let Some(svc) = vis.get(idx) {
            let key = svc.identity_key();
            app.select(&key);
        }
    }
}

fn theme_from(choice: ThemeChoice) -> Theme {
    services_theme(
        match choice {
            ThemeChoice::Light => ThemeKind::Light,
            ThemeChoice::Dark => ThemeKind::Dark,
            ThemeChoice::Glass => ThemeKind::Glass,
        },
        AccentChoice::Coral,
    )
}

/// Pending redraw flags hoisted outside the event loop: hover
/// damage can never downgrade a pending full redraw, and a
/// click/key coalescing inside one pacer interval cannot lose
/// its full frame (e.g. an opened confirmation dialog).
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

/// Returns the process exit code. JSON/CSV consumers must be able
/// to tell a failed/degraded discovery from an authoritative
/// empty list: data still goes to stdout (parseable), the failure
/// goes to stderr, and the exit code is non-zero.
fn print_once(json: bool) -> i32 {
    let d = discover();
    let mut out = String::new();
    if json {
        out.push_str(&services_json(&d.services));
        out.push('\n');
    } else {
        let c = counts(&d.services);
        out.push_str(&format!(
            "Crabby Services \u{2014} {} \u{b7} {} services \u{b7} {} running \u{b7} {} stopped \u{b7} {} failed \u{b7} {} enabled\n",
            d.source_note, c.total, c.running, c.stopped, c.failed, c.enabled
        ));
        out.push_str(&format!(
            "{:<36} {:<10} {:<10} {}\n",
            "SERVICE", "STATUS", "STARTUP", "DESCRIPTION"
        ));
        for s in d.services.iter().take(40) {
            out.push_str(&format!(
                "{:<36.36} {:<10} {:<10} {:.60}\n",
                s.id,
                s.state.label(),
                s.startup.label(),
                s.description
            ));
        }
        if d.services.len() > 40 {
            out.push_str(&format!("\u{2026} {} services total\n", d.services.len()));
        }
    }
    if let Some(code) = emit_stdout(&out) {
        return code;
    }
    // --once mirrors --json/--export-csv: a degraded discovery is
    // not a successful listing, even though the table printed.
    if let Some(note) = discovery_failure(&d.source_note) {
        eprintln!(
            "crabby-services: discovery failed or degraded: {note}; \
             {} above may be empty or incomplete",
            if json { "JSON" } else { "table" }
        );
        return 1;
    }
    0
}

fn render_png(
    app: &mut App,
    text: &Text,
    path: &str,
    confirm_dialog: bool,
    size: (u32, u32),
) -> i32 {
    if confirm_dialog && !text.available() {
        eprintln!(
            "crabby-services: --confirm-dialog render needs text rendering, which is unavailable; \
             not rendering a blank-text dialog"
        );
        return 1;
    }
    if confirm_dialog {
        // Arm (never execute) a Stop on the first running service so
        // the opaque dialog is part of visual QA.
        if let Some(svc) = app.services.iter().find(|s| s.state.is_running()).cloned() {
            app.select(&svc.identity_key());
            if app.demo {
                // Demo gate refuses demo units; render-only QA
                // override, never confirmable (process exits).
                app.render_dialog = Some(PendingAction {
                    backend: svc.backend,
                    launchd_domain: None,
                    action: Action::Stop,
                    service_id: svc.id.clone(),
                    command: format!("systemctl stop {}", svc.id),
                    consequence: format!("{} will stop now (demo).", svc.id),
                    undo_note: format!("Undo: start {}", svc.id),
                    armed_state: svc.state,
                    armed_startup: svc.startup,
                    armed_main_pid: svc.main_pid,
                });
            } else {
                app.request(Action::Stop);
            }
        }
        if app.gate.pending().is_none() && app.render_dialog.is_none() {
            // No dialog was armed (nothing running, or the arm was
            // refused): a render without it must not claim success.
            eprintln!(
                "crabby-services: --confirm-dialog could not arm a confirmation{}; \
                 not rendering a dialog that is not there",
                if app.status.is_empty() {
                    " (no running service to stop)".to_string()
                } else {
                    format!(": {}", app.status)
                }
            );
            return 1;
        }
    }
    let (w, h) = size;
    let mut fb = Framebuffer::new(w, h);
    draw(app, text, &mut fb, w as f32, h as f32, 1.0);
    let png = encode_png_argb(fb.pixels(), w, h);
    if let Err(e) = write_render_png(path, &png) {
        eprintln!("{e}");
        return 1;
    }
    emit_stdout(&format!("rendered {path} ({w}x{h})\n")).unwrap_or(0)
}

fn main() {
    let argv = match utf8_args(std::env::args_os().skip(1)) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("crabby-services: {e}");
            std::process::exit(2);
        }
    };
    let args = match parse_args(argv.into_iter()) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("crabby-services: {e}");
            std::process::exit(2);
        }
    };
    if args.help {
        std::process::exit(emit_stdout(HELP).unwrap_or(0));
    }
    // Parse env exactly once, strictly: present-but-empty,
    // non-UTF-8, or invalid is a usage error (exit 2).
    let env_render = match env_render_path(std::env::var_os("CRABBY_SERVICES_RENDER")) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("crabby-services: {e}");
            std::process::exit(2);
        }
    };
    let env_theme_choice = match env_theme(std::env::var_os("CRABBY_SERVICES_THEME")) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("crabby-services: {e}");
            std::process::exit(2);
        }
    };
    let env_locale_choice = match env_locale(std::env::var_os("CRABBY_SERVICES_LOCALE")) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("crabby-services: {e}");
            std::process::exit(2);
        }
    };
    let env_accent_choice = match env_accent(std::env::var_os("CRABBY_SERVICES_ACCENT")) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("crabby-services: {e}");
            std::process::exit(2);
        }
    };
    let env_state = match env_ui_state(std::env::var_os("CRABBY_SERVICES_STATE")) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("crabby-services: {e}");
            std::process::exit(2);
        }
    };
    let env_size = match env_render_size(std::env::var_os("CRABBY_SERVICES_RENDER_SIZE")) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("crabby-services: {e}");
            std::process::exit(2);
        }
    };
    if (env_state.is_some() || env_size.is_some()) && args.render.is_none() && env_render.is_none()
    {
        eprintln!(
            "crabby-services: CRABBY_SERVICES_STATE/RENDER_SIZE require --render: \
             they fabricate a screenshot state/size"
        );
        std::process::exit(2);
    }
    if let Err(e) = validate_mode_args(&args, env_render.is_some()) {
        eprintln!("crabby-services: {e}");
        std::process::exit(2);
    }
    if args.json {
        std::process::exit(print_once(true));
    }
    if args.once {
        std::process::exit(print_once(false));
    }
    if args.export_csv {
        let d = discover();
        if let Some(code) = emit_stdout(&export_csv(&d.services)) {
            std::process::exit(code);
        }
        if let Some(note) = discovery_failure(&d.source_note) {
            eprintln!(
                "crabby-services: discovery failed or degraded: {note}; \
                 CSV above may be empty or incomplete"
            );
            std::process::exit(1);
        }
        return;
    }
    if let Some(id) = &args.detail {
        let d = discover();
        // Resolve through the discovered row so launchd jobs
        // keep their exact domain; a bare label present in
        // both domains is ambiguous, never a guess.
        let matches: Vec<&Service> = d.services.iter().filter(|s| &s.id == id).collect();
        let degraded = discovery_failure(&d.source_note);
        let detail_result = match matches.as_slice() {
            [svc] => service_detail_for(svc),
            // Absence in a degraded listing is unproven: the
            // backend fallback could pick the wrong domain.
            [] if degraded.is_some() => Err(format!(
                "{id:?} not found in a degraded listing ({}); absence is unproven",
                degraded.as_deref().unwrap_or_default()
            )),
            [] => service_detail(d.backend, id),
            _ => Err(format!(
                "{id:?} matches {} discovered services (same label in multiple domains); \
                 pick the exact job from the service list",
                matches.len()
            )),
        };
        match detail_result {
            Ok(det) => {
                let out = format!(
                    "{} \u{2014} {}\nstate {}/{} startup {} exec {}\nrequires: {}\nwants: {}\nafter: {}\nbefore: {}\nconflicts: {}\n",
                    det.id,
                    det.description,
                    det.active_state,
                    det.sub_state,
                    det.unit_file_state,
                    det.exec_start,
                    det.requires.join(", "),
                    det.wants.join(", "),
                    det.after.join(", "),
                    det.before.join(", "),
                    det.conflicts.join(", ")
                );
                if let Some(code) = emit_stdout(&out) {
                    std::process::exit(code);
                }
                if let Some(note) = degraded {
                    eprintln!(
                        "crabby-services: discovery degraded: {note}; detail above may be incomplete"
                    );
                    std::process::exit(1);
                }
                std::process::exit(0);
            }
            Err(e) => {
                eprintln!("crabby-services: {e}");
                std::process::exit(1);
            }
        }
    }
    // Effective theme for this run vs the persisted choice are
    // different things: CLI/env/default must not be written back
    // to prefs by a later unrelated save. Only the prefs value
    // (or an explicit theme-button click) persists.
    let persisted_theme = if args.demo { None } else { load_prefs().theme };
    let choice = args
        .theme
        .or(env_theme_choice)
        .or(persisted_theme)
        .unwrap_or(ThemeChoice::Glass);
    let mut app = App::new(theme_from(choice), args.demo, persisted_theme);
    // Shared appearance.accent seeds; per-app env wins.
    let accent = env_accent_choice.unwrap_or_else(load_shared_accent);
    app.accent = accent;
    app.theme = services_theme(app.theme.kind, accent);
    if let Some(state) = env_state {
        app.ui_state = state;
    }
    app.no_persist = args.demo || args.render.is_some() || env_render.is_some();
    if let Some(loc) = args.locale.or(env_locale_choice) {
        // Run-only override; persist() writes saved_locale.
        app.locale = loc;
    }
    match args.state.as_deref() {
        Some("no-matches") => {
            app.query = "zzz-no-such-service".into();
        }
        Some("failed") => {
            app.filter = StateFilter::Failed;
        }
        Some("dependencies") => {
            app.focus_action = Some(0);
            if let Some(svc) = app.services.iter().find(|s| s.state.is_running()).cloned() {
                app.select(&svc.identity_key());
            }
        }
        Some("offline") => {
            for svc in app.services.iter_mut() {
                svc.state = ServiceState::Unknown;
                svc.load_state = "unit-file".into();
                svc.active_state = "unknown".into();
                svc.sub_state = "offline".into();
                svc.main_pid = None;
            }
            app.source_note = "demo offline unit-file listing (state unknown)".into();
            app.generation = app.generation.wrapping_add(1);
        }
        Some(other) => {
            eprintln!("crabby-services: unknown --state {other:?}");
            std::process::exit(2);
        }
        None => {}
    }
    let text = Text::load();

    if let Some(path) = args.render.clone().or(env_render) {
        std::process::exit(render_png(
            &mut app,
            &text,
            &path,
            args.confirm_dialog,
            env_size.unwrap_or((1366, 768)),
        ));
    }

    let config = WindowConfig {
        title: "Crabby Services".into(),
        width: 1100,
        height: 720,
    };
    let mut window = match create_window(&config) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("crabby-services: {e}");
            std::process::exit(1);
        }
    };
    let (mut w, mut h) = window.size();
    // Shared frame pacing + damage: hover moves repaint/present
    // only the damaged region into a retained framebuffer;
    // everything else is a full frame. Pending flags live
    // outside the loop (see PendingRedraw). 1s tick keeps
    // confirmation expiry live (was a 200ms full repaint with a
    // fresh framebuffer every iteration).
    let mut pacer = suite::motion::frame_pacer();
    pacer.request_redraw();
    let mut damage = DamageSet::new();
    let mut retained: Option<Framebuffer> = None;
    let mut pending = PendingRedraw::default();
    pending.request_full();
    let mut hover_last_tick = Instant::now();
    let mut hover_prev = app.hover;
    loop {
        if app.expire_pending(Instant::now()) {
            app.swallow_next_input = true;
            pending.request_full();
        }
        // Advance hover fades; while one animates,
        // repaint around the previous/current hover
        // points (same damage rect as MouseMove) and
        // cap the wait at the frame interval below.
        // invalidate_region never downgrades a pending
        // full redraw.
        let hover_now = Instant::now();
        let hover_dt = hover_now.duration_since(hover_last_tick).as_secs_f32();
        hover_last_tick = hover_now;
        if app.hover_fades.tick(hover_dt) {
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
            wait = wait.min(suite::motion::FRAME_INTERVAL);
        }
        match window.next_event(wait) {
            Some(Event::Close) => break,
            Some(Event::Resize { width, height }) => {
                w = width;
                h = height;
                retained = None;
                pending.request_full();
            }
            Some(Event::MouseMove { x, y, .. }) => {
                let old = app.hover;
                hover_prev = old;
                app.hover = Point::new(x as f32, y as f32);
                if app.gate.pending().is_none() {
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
                if app.swallow_next_input {
                    app.swallow_next_input = false;
                } else {
                    click(&mut app, &text, x as f32, y as f32, w as f32, h as f32);
                    pending.request_full();
                }
            }
            Some(Event::Wheel { delta_y, .. }) => {
                if app.swallow_next_input {
                    app.swallow_next_input = false;
                } else if !app.expire_pending(Instant::now()) && app.gate.pending().is_none() {
                    let page = page_size(&layout_content(w as f32, h as f32));
                    let n = app.visible().len();
                    let max_scroll = n.saturating_sub(page);
                    let step = (delta_y * 3.0).round() as i32;
                    app.scroll = (app.scroll as i32 + step).clamp(0, max_scroll as i32) as usize;
                    pending.request_full();
                }
            }
            Some(Event::Text(s)) => {
                if app.swallow_next_input {
                    app.swallow_next_input = false;
                } else if !app.expire_pending(Instant::now()) && app.gate.pending().is_none() {
                    // Cap before appending: a huge text event
                    // must not allocate into the query whole.
                    let room = 200usize.saturating_sub(app.query.chars().count());
                    app.query.extend(s.chars().take(room));
                    app.scroll = 0;
                    app.persist();
                    pending.request_full();
                }
            }
            Some(Event::Key {
                key: Key::Enter,
                pressed: false,
                ..
            }) => {
                app.enter_down = false;
                app.enter_suppressed = false;
            }
            Some(Event::Key {
                key,
                pressed: true,
                modifiers,
            }) => {
                if key == Key::Enter {
                    app.enter_down = true;
                }
                if app.swallow_next_input {
                    app.swallow_next_input = false;
                    // consumed: aimed at the expired dialog
                } else
                // A keypress after expiry was aimed at the
                // dialog: consume it, do not fall through to
                // search/selection/action handling beneath.
                if app.expire_pending(Instant::now()) {
                    // consumed
                } else if app.gate.pending().is_some() {
                    match key {
                        Key::Enter if app.enter_suppressed => {
                            app.status = "Release Enter, then press it again to confirm".into();
                        }
                        Key::Enter => app.confirm(&text, w as f32, h as f32),
                        Key::Escape => app.cancel_pending(),
                        _ => {}
                    }
                } else {
                    let page = page_size(&layout_content(w as f32, h as f32));
                    match key {
                        Key::Escape => {
                            app.query.clear();
                            app.filter = StateFilter::All;
                            app.scroll = 0;
                            app.persist();
                        }
                        Key::Backspace => {
                            app.query.pop();
                            app.scroll = 0;
                            app.persist();
                        }
                        Key::Down => app.move_selection(1, page),
                        Key::Up => app.move_selection(-1, page),
                        Key::PageDown => app.move_selection(page as i32, page),
                        Key::PageUp => app.move_selection(-(page as i32), page),
                        Key::Tab => {
                            let n = Action::ALL.len();
                            app.focus_action = Some(match app.focus_action {
                                None => 0,
                                Some(i) => (i + 1) % n,
                            });
                            if let Some(i) = app.focus_action {
                                app.status = format!("Focused action: {} (Enter to request, confirmation still required)", Action::ALL[i].label());
                            }
                        }
                        Key::Enter | Key::Space => {
                            if key == Key::Enter && app.enter_suppressed {
                                app.status = "Release Enter, then press it again to request".into();
                            } else if let Some(i) = app.focus_action {
                                app.request(Action::ALL[i]);
                            }
                        }
                        Key::F(5) => {
                            app.refresh();
                            app.status = app.refresh_status();
                        }
                        Key::Char('r') if modifiers.primary() => {
                            app.refresh();
                            app.status = app.refresh_status();
                        }
                        _ => {}
                    }
                }
                pending.request_full();
            }
            _ => {}
        }
        if pending.dirty {
            pacer.request_redraw();
        }
        if pacer.take_due(Instant::now()) && pending.dirty {
            let scale = window.scale_factor();
            let scale = if scale.is_finite() {
                scale.clamp(0.25, 4.0)
            } else {
                1.0
            };
            let (pw, ph) = (
                ((w as f32 * scale) as u32).clamp(1, 8192),
                ((h as f32 * scale) as u32).clamp(1, 8192),
            );
            let fb = retained.get_or_insert_with(|| Framebuffer::new(pw, ph));
            if fb.width() != pw || fb.height() != ph {
                *fb = Framebuffer::new(pw, ph);
                pending.full = true;
            }
            if pending.full || damage.is_empty() {
                draw(&app, &text, fb, w as f32, h as f32, scale);
                window.present(fb.pixels(), pw, ph);
            } else if let Some(b) = damage.bounding_rect() {
                let clip = Rect::new(
                    b.x.max(0) as f32,
                    b.y.max(0) as f32,
                    b.w.max(0) as f32,
                    b.h.max(0) as f32,
                );
                draw_clipped(&app, &text, fb, w as f32, h as f32, scale, Some(clip));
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
mod services3_resume1_tests {
    use super::*;

    fn args(v: &[&str]) -> Args {
        parse_args(v.iter().map(|s| s.to_string())).unwrap()
    }

    #[test]
    fn state_requires_demo_or_render() {
        assert!(validate_mode_args(&args(&["--state", "offline"]), false).is_err());
        assert!(validate_mode_args(&args(&["--state", "failed"]), false).is_err());
        assert!(validate_mode_args(&args(&["--demo", "--state", "offline"]), false).is_ok());
        assert!(
            validate_mode_args(&args(&["--render", "x.png", "--state", "offline"]), false).is_ok()
        );
        // Env render counts as render.
        assert!(validate_mode_args(&args(&["--state", "offline"]), true).is_ok());
        assert!(validate_mode_args(&args(&["--demo", "--state", "bogus"]), false).is_err());
    }

    #[test]
    fn demo_and_render_mode_conflicts_refused() {
        for v in [
            vec!["--demo", "--json"],
            vec!["--demo", "--once"],
            vec!["--demo", "--export-csv"],
            vec!["--demo", "--detail", "x.service"],
            vec!["--render", "x.png", "--once"],
            vec!["--render", "x.png", "--json"],
            vec!["--render", "x.png", "--export-csv"],
            vec!["--confirm-dialog"],
        ] {
            assert!(validate_mode_args(&args(&v), false).is_err(), "{v:?}");
        }
        // Env render + --json is a conflict too, not silent priority.
        assert!(validate_mode_args(&args(&["--json"]), true).is_err());
        for v in [
            vec!["--demo"],
            vec!["--demo", "--render", "x.png", "--confirm-dialog"],
            vec!["--json"],
            vec!["--once"],
            vec![],
        ] {
            assert!(validate_mode_args(&args(&v), false).is_ok(), "{v:?}");
        }
    }

    #[test]
    fn discovery_failure_notes_classified() {
        for note in [
            "SCM enumeration failed: access denied",
            "launchctl enumeration failed: boom",
            "systemctl unavailable; listing /etc/init.d scripts (state unknown)",
            "systemctl unavailable and no /etc/init.d scripts found",
            "systemctl unavailable; 12 unit files on disk, state unknown",
            "macOS launchd via launchctl; partial listing: gui failed",
            "Foo enumeration is not wired up on this platform",
        ] {
            assert!(discovery_failure(note).is_some(), "{note}");
        }
        for note in [
            "systemd via systemctl",
            "Windows Service Control Manager via advapi32 FFI (unverified on hardware)",
            "demo data (not real services)",
        ] {
            assert!(discovery_failure(note).is_none(), "{note}");
        }
    }

    #[test]
    fn confirmation_expiry_and_dialog_minimum() {
        let t0 = Instant::now();
        assert!(!pending_expired(None, t0));
        assert!(!pending_expired(Some(t0), t0 + Duration::from_secs(119)));
        assert!(pending_expired(Some(t0), t0 + Duration::from_secs(120)));
        assert!(dialog_fits(DIALOG_MIN_W, DIALOG_MIN_H));
        assert!(dialog_fits(1180.0, 760.0));
        assert!(!dialog_fits(DIALOG_MIN_W - 1.0, DIALOG_MIN_H));
        assert!(!dialog_fits(DIALOG_MIN_W, DIALOG_MIN_H - 1.0));
        assert!(!dialog_fits(320.0, 240.0));
    }
}

#[cfg(test)]
mod services4_resume1_tests {
    use super::*;

    fn pending(id: &str, command: &str, consequence: &str, undo: &str) -> PendingAction {
        PendingAction {
            backend: Backend::Systemd,
            launchd_domain: None,
            action: Action::Stop,
            service_id: id.to_string(),
            command: command.to_string(),
            consequence: consequence.to_string(),
            undo_note: undo.to_string(),
            armed_state: ServiceState::Running,
            armed_startup: Startup::Automatic,
            armed_main_pid: Some(42),
        }
    }

    #[test]
    fn confirm_text_must_fit_exactly() {
        // Fake monospace measure: 0.5em per char.
        let width = |s: &str, size: f32| s.chars().count() as f32 * size * 0.5;
        let ok = pending(
            "cron.service",
            "systemctl stop cron.service",
            "cron.service will stop now.",
            "Undo: start cron.service",
        );
        assert!(confirm_text_fits(&ok, 1180.0, &width));
        assert!(confirm_text_fits(&ok, DIALOG_MIN_W, &width));
        // Long command truncates at every width (panel caps at 540).
        let long_cmd = pending(
            "cron.service",
            &format!("systemctl stop {}", "x".repeat(200)),
            "Stops.",
            "Undo: start cron.service",
        );
        assert!(!confirm_text_fits(&long_cmd, 1180.0, &width));
        // Long title / undo refuse too.
        let long_id = pending(&"x".repeat(80), "cmd", "Stops.", "Undo");
        assert!(!confirm_text_fits(&long_id, 1180.0, &width));
        let long_undo = pending("a.service", "cmd", "Stops.", &"u".repeat(200));
        assert!(!confirm_text_fits(&long_undo, 1180.0, &width));
        // Consequence needing a 4th wrapped line, or one huge word.
        let wordy = pending(
            "a.service",
            "cmd",
            &"word ".repeat(80),
            "Undo: start a.service",
        );
        assert!(!confirm_text_fits(&wordy, 1180.0, &width));
        let huge_word = pending("a.service", "cmd", &"x".repeat(200), "Undo");
        assert!(!confirm_text_fits(&huge_word, 1180.0, &width));
    }

    #[test]
    fn one_shot_modes_are_exclusive() {
        let args = |v: &[&str]| parse_args(v.iter().map(|s| s.to_string())).unwrap();
        for v in [
            vec!["--once", "--json"],
            vec!["--once", "--export-csv"],
            vec!["--once", "--detail", "x.service"],
            vec!["--json", "--export-csv"],
            vec!["--json", "--detail", "x.service"],
            vec!["--export-csv", "--detail", "x.service"],
        ] {
            assert!(validate_mode_args(&args(&v), false).is_err(), "{v:?}");
        }
        for v in [
            vec!["--once"],
            vec!["--json"],
            vec!["--export-csv"],
            vec!["--detail", "x.service"],
        ] {
            assert!(validate_mode_args(&args(&v), false).is_ok(), "{v:?}");
        }
    }

    #[test]
    fn env_vars_present_but_invalid_refused() {
        use std::ffi::OsString;
        assert_eq!(env_render_path(None).unwrap(), None);
        assert_eq!(
            env_render_path(Some(OsString::from("out.png"))).unwrap(),
            Some("out.png".to_string())
        );
        assert!(env_render_path(Some(OsString::new())).is_err());
        assert_eq!(env_theme(None).unwrap(), None);
        assert_eq!(
            env_theme(Some(OsString::from("dark"))).unwrap(),
            Some(ThemeChoice::Dark)
        );
        assert!(env_theme(Some(OsString::new())).is_err());
        assert!(env_theme(Some(OsString::from("neon"))).is_err());
        assert_eq!(env_locale(None).unwrap(), None);
        assert!(env_locale(Some(OsString::new())).is_err());
        assert!(env_locale(Some(OsString::from("xx"))).is_err());
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt as _;
            let bad = OsString::from_vec(vec![0xff, 0xfe]);
            assert!(env_render_path(Some(bad.clone())).is_err());
            assert!(env_theme(Some(bad.clone())).is_err());
            assert!(env_locale(Some(bad)).is_err());
        }
    }

    #[test]
    fn launchd_selected_round_trips_through_prefs_encoding() {
        for key in ["system/com.apple.sshd", "gui/501/com.example.agent"] {
            let encoded = encode_selected_for_prefs(Some(key)).unwrap();
            assert!(!encoded.contains('/'), "{encoded}");
            assert_eq!(
                decode_selected_from_prefs(Some(&encoded)).as_deref(),
                Some(key)
            );
        }
        // Bare ids pass through both ways; None stays None.
        assert_eq!(
            encode_selected_for_prefs(Some("cron.service")).as_deref(),
            Some("cron.service")
        );
        assert_eq!(
            decode_selected_from_prefs(Some("cron.service")).as_deref(),
            Some("cron.service")
        );
        assert_eq!(encode_selected_for_prefs(None), None);
        assert_eq!(decode_selected_from_prefs(None), None);
    }
}

#[cfg(test)]
mod services5_resume1_tests {
    use super::*;

    #[test]
    fn selected_encoding_injective_and_legacy() {
        for key in [
            "system/com.example:daemon",
            "gui/501/com.example.agent",
            "crabby-launchd:system:com.example",
            "crabby-sel2:system:com.example",
            "plain:colon.service",
        ] {
            let encoded = encode_selected_for_prefs(Some(key)).unwrap();
            assert!(!encoded.contains('/'), "{encoded}");
            assert_eq!(
                decode_selected_from_prefs(Some(&encoded)).as_deref(),
                Some(key),
                "{key}"
            );
        }
        // Legacy shapes still decode; non-legacy prefix is bare.
        assert_eq!(
            decode_selected_from_prefs(Some("crabby-launchd:system:com.example")).as_deref(),
            Some("system/com.example")
        );
        assert_eq!(
            decode_selected_from_prefs(Some("crabby-launchd:gui:501:com.example")).as_deref(),
            Some("gui/501/com.example")
        );
        assert_eq!(
            decode_selected_from_prefs(Some("crabby-launchd:not-a-domain")).as_deref(),
            Some("crabby-launchd:not-a-domain")
        );
    }

    #[test]
    fn dialog_geometry_admin_note_above_buttons() {
        let (panel, _cancel, confirm) = dialog_layout(1180.0, 760.0);
        // Worst case: 3 consequence lines, command, undo, admin.
        let admin_baseline = panel.y() + 82.0 + 3.0 * 20.0 + 8.0 + 38.0 + 28.0 + 20.0;
        assert!(
            admin_baseline < confirm.y(),
            "{admin_baseline} !< {}",
            confirm.y()
        );
    }
}

#[cfg(test)]
mod services6_tests {
    use super::*;

    fn pending() -> PendingAction {
        PendingAction {
            backend: Backend::Systemd,
            launchd_domain: None,
            action: Action::Stop,
            service_id: "cron.service".into(),
            command: "systemctl stop cron.service".into(),
            consequence: "Stops cron.".into(),
            undo_note: "Start it again.".into(),
            armed_state: ServiceState::Running,
            armed_startup: Startup::Enabled,
            armed_main_pid: Some(1),
        }
    }

    #[test]
    fn confirm_gate_fails_closed_on_nan_and_label_overflow() {
        let p = pending();
        assert!(confirm_text_fits(&p, 800.0, &|s, _| s.len() as f32 * 4.0));
        assert!(!confirm_text_fits(&p, 800.0, &|_, _| f32::NAN));
        assert!(!confirm_text_fits(&p, 800.0, &|_, _| -1.0));
        // Only the button label overflows.
        assert!(!confirm_text_fits(&p, 800.0, &|s, _| {
            if s == "Stop service" {
                200.0
            } else {
                s.len() as f32 * 4.0
            }
        }));
    }

    #[test]
    fn guidance_is_state_specific() {
        assert!(state_guidance(ServiceState::Unknown).contains("cannot prove"));
        assert!(state_guidance(ServiceState::Paused).contains("Paused"));
        assert!(state_guidance(ServiceState::Failed).contains("Failed"));
        assert!(state_guidance(ServiceState::Stopped).contains("Not running"));
    }
}

#[cfg(test)]
mod services_ui_tests {
    use super::*;

    #[test]
    fn accent_and_render_size_strict() {
        for (name, accent) in [
            ("coral", AccentChoice::Coral),
            ("teal", AccentChoice::Teal),
            ("navy", AccentChoice::Navy),
        ] {
            assert_eq!(AccentChoice::from_name(name), Some(accent));
            assert_eq!(accent.name(), name);
        }
        assert_eq!(AccentChoice::from_name("amber"), None);
        assert_eq!(
            AccentChoice::Coral.next().next().next(),
            AccentChoice::Coral
        );
        assert_eq!(parse_render_size("2560x1440"), Some((2560, 1440)));
        assert_eq!(parse_render_size("1366x768"), Some((1366, 768)));
        for bad in [
            "999x768", "1366x719", "3841x768", "1366", "x768", "1366x", "13a6x768",
        ] {
            assert_eq!(parse_render_size(bad), None, "{bad}");
        }
        use std::ffi::OsString;
        assert!(env_accent(Some(OsString::new())).is_err());
        assert!(env_ui_state(Some(OsString::from("bogus"))).is_err());
        assert_eq!(
            env_ui_state(Some(OsString::from("empty"))).unwrap(),
            Some(UiState::Empty)
        );
        assert!(env_render_size(Some(OsString::from("10x10"))).is_err());
    }

    #[test]
    fn shared_palette_theme_mapping() {
        for kind in [ThemeKind::Light, ThemeKind::Dark, ThemeKind::Glass] {
            let pal = app_palette(kind);
            let t = services_theme(kind, AccentChoice::Coral);
            assert_eq!(t.content, pal.card);
            assert_eq!(t.text, pal.ink);
            assert_eq!(t.border, pal.line);
            assert_eq!(t.accent, pal.accent_ink);
            assert_eq!(t.accent_hover, pal.accent);
            // Navy ink is palette ink, never the sidebar colour.
            let navy = services_theme(kind, AccentChoice::Navy);
            assert_eq!(navy.accent, pal.ink);
            assert_eq!(navy.accent_hover, pal.sidebar);
        }
    }

    #[test]
    fn layout_caps_content_and_fits_laptop() {
        let l = layout_content(2560.0, 1440.0);
        assert!(l.content.width() <= 1720.0);
        assert_eq!(l.sidebar.width(), 264.0);
        assert!(l.accent_btn.x() > l.content.x());
        assert!(l.refresh_btn.right() <= l.content.right() + 0.5);
        assert!(l.status_bar.bottom() <= 1440.0);
        for nav in l.nav {
            assert!(nav.right() <= l.sidebar.right());
        }
        let l = layout_content(1366.0, 768.0);
        assert!(l.content.width() > 1000.0);
        assert!(l.table.right() < l.detail.x());
        assert!(l.detail.right() <= 1366.0);
        assert!(l.status_bar.bottom() <= 768.0);
        assert!(l.action_btns[6].bottom() <= l.detail.bottom());
    }

    #[test]
    fn full_redraw_survives_coalesced_hover_damage() {
        let mut pending = PendingRedraw::default();
        pending.invalidate_region();
        pending.request_full();
        assert!(pending.dirty && pending.full);
        pending.clear_after_present();
        assert!(!pending.dirty && !pending.full);
        pending.invalidate_region();
        assert!(pending.dirty && !pending.full);
        pending.request_full();
        pending.invalidate_region();
        assert!(pending.full, "hover must not downgrade full");
    }

    #[test]
    fn derived_cache_invalidation() {
        let mut app = App::new(theme_from(ThemeChoice::Dark), true, None);
        let total = app.counts().total;
        assert!(total > 0);
        assert_eq!(app.visible().len(), total);
        app.filter = StateFilter::Failed;
        assert_eq!(app.visible().len(), app.counts().failed);
        app.filter = StateFilter::All;
        app.query = "zzz-no-such-service".into();
        assert!(app.visible().is_empty());
        app.query.clear();
        app.generation = app.generation.wrapping_add(1);
        assert_eq!(app.visible().len(), total);
    }

    #[test]
    fn hover_fade_fill_alpha_and_slot_behaviour() {
        // hover_fill scales alpha only.
        let c = Color::rgba(10, 20, 30, 200);
        assert_eq!(hover_fill(c, 0.0).a, 0);
        assert_eq!(hover_fill(c, 0.5).a, 100);
        assert_eq!(hover_fill(c, 1.0), c);
        // Slot fade via the shared helper: partial tick
        // lands strictly between 0 and 1.
        let mut app = App::new(theme_from(ThemeChoice::Dark), true, None);
        app.hover_fades = HoverFades::new(false);
        assert_eq!(app.hover_fades.fade((0, 1), true), 0.0);
        assert!(app.hover_fades.tick(0.06));
        let mid = app.hover_fades.fade((0, 1), true);
        assert!(mid > 0.0 && mid < 1.0, "{mid}");
        // A different slot is independent.
        assert_eq!(app.hover_fades.fade((1, 16), false), 0.0);
        // Reduced motion snaps straight to settled.
        app.hover_fades = HoverFades::new(true);
        assert_eq!(app.hover_fades.fade((0, 1), true), 1.0);
        assert!(!app.hover_fades.animating());
    }

    #[test]
    fn shadow_alpha_levels_pinned() {
        assert_eq!(shadow_alpha::CARD_STRONG, 90);
        assert_eq!(shadow_alpha::DIALOG, 140);
    }

    #[test]
    fn scrim_wash_alpha_levels_pinned() {
        assert_eq!(wash_alpha::BADGE, 64);
        assert_eq!(wash_alpha::SURFACE, 120);
        assert_eq!(wash_alpha::HOVER_STRONG, 52);
        assert_eq!(wash_alpha::TINT, 36);
        assert_eq!(wash_alpha::TRACK, 90);
        assert_eq!(wash_alpha::GLASS, 16);
        assert_eq!(wash_alpha::CONTROL, 110);
        assert_eq!(wash_alpha::TINT_STRONG, 40);
        assert_eq!(scrim_alpha::STRONG, 150);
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
            (elevation::CARD, 6.0, 18.0),
            (elevation::DIALOG_SM, 10.0, 24.0),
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
        assert_eq!(stroke::RING, 1.5);
        assert_eq!(stroke::EMPHASIS, 1.8);
        assert_eq!(stroke::FOCUS, 2.0);
        assert_eq!(stroke::CHECK, 2.4);
        assert_eq!(stroke::STRONG, 2.5);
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
        assert_eq!(content::STANDARD, 1720.0);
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
        assert_eq!(dialog::CONFIRM_LG.width, 540.0);
        assert_eq!(dialog::CONFIRM_LG.height, 320.0);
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
        assert_eq!(panel_size::STAT_H, 86.0);
        assert_eq!(panel_size::DETAIL_W, 368.0);
        assert_eq!(panel_size::STATE_W, 600.0);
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
        assert_eq!(row_pitch::NAV_WIDE, 54.0);
        assert_eq!(row_pitch::SERVICE, 42.0);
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
        for nominal in [22.0, 24.0, 36.0, 38.0, 42.0, 44.0, 48.0] {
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
