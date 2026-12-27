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
    app_palette, app_palette_with_accent, border_alpha, ink_alpha, load_shared_accent, scrim_alpha,
    shadow_alpha, sidebar_token, space_token, type_token, wash_alpha, AccentChoice,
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
/// Minimum dwell between arming and confirming: the second
/// click of a double-click (or a queued Enter) that armed the
/// dialog must not also confirm it before it was ever seen.
const CONFIRM_DWELL: Duration = Duration::from_millis(300);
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
    // Bounded measurement: hostile field lengths fail closed
    // instead of being measured whole on every frame.
    if [
        &pending.service_id,
        &pending.command,
        &pending.consequence,
        &pending.undo_note,
    ]
    .iter()
    .any(|t| t.chars().any(|c| c.is_control() || is_format_char(c)))
    {
        return false;
    }
    if pending.service_id.chars().count() > 512
        || pending.command.chars().count() > 2048
        || pending.consequence.chars().count() > 2048
        || pending.undo_note.chars().count() > 1024
    {
        return false;
    }
    let dw = dialog::CONFIRM_LG
        .width
        .min(w - space_token(dialog::EDGE_MARGIN));
    let inner_w = dw - space_token(48.0);
    if inner_w <= 0.0 {
        return false;
    }
    let title = format!("{} {}?", pending.action.label(), pending.service_id);
    if width(&title, type_token(19.0)) > inner_w - 44.0 {
        return false;
    }
    if width(&pending.command, type_token(13.0)) > inner_w - space_token(24.0) {
        return false;
    }
    if width(&pending.undo_note, type_token(13.0)) > inner_w {
        return false;
    }
    // The administrator note is drawn under the undo line;
    // it must fit too (checked whether or not it will show).
    if width("Administrator approval may be required.", type_token(12.0)) > inner_w {
        return false;
    }
    // Button labels must fit their fixed buttons (150/110px
    // minus padding), or the exact action is truncated.
    let confirm_label = format!("{} service", pending.action.label());
    if width(&confirm_label, type_token(14.0)) > 134.0 || width("Cancel", type_token(14.0)) > 94.0 {
        return false;
    }
    // Consequence: greedy word wrap (as drawn) must finish in
    // 3 lines with no single word wider than the panel.
    let space_w = width(" ", type_token(14.0));
    let mut lines = 1usize;
    let mut cur_w = 0.0f32;
    for (n_words, word) in pending.consequence.split_whitespace().enumerate() {
        if n_words >= 512 {
            return false;
        }
        let word_w = width(word, type_token(14.0));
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

/// Whole-dialog gate: exact text *and* vertical geometry at
/// the current density. Width-only fitting let scaled text /
/// button heights overlap the administrator note or buttons
/// while still confirmable (clipped confirmation).
fn confirm_dialog_fits(
    pending: &PendingAction,
    w: f32,
    h: f32,
    width: &dyn Fn(&str, f32) -> f32,
) -> bool {
    if !dialog_fits(w, h) || !confirm_text_fits(pending, w, width) {
        return false;
    }
    let scale = crabby_suite_ui::current_density().text();
    if !scale.is_finite() || scale <= 0.0 || 19.0 * scale > 46.0 || 14.0 * scale > 23.0 {
        return false;
    }
    let (panel, cancel, confirm) = dialog_layout(w, h);
    // Worst case: 3 consequence lines, then command inset,
    // undo and administrator lines, all above the buttons.
    let content_bottom = panel.y()
        + 82.0
        + 3.0 * 20.0
        + space_token(8.0)
        + control_token(38.0)
        + space_token(28.0)
        + 20.0;
    cancel.x() >= panel.x()
        && confirm.right() <= panel.right()
        && confirm.y() >= content_bottom + 4.0
        && confirm.bottom() <= panel.bottom()
        && cancel.bottom() <= panel.bottom()
        && panel.bottom() <= h
        && panel.x() >= 0.0
}

/// Renderer-equality gate: the exact strings the dialog will
/// paint (`Text::fit`/`Text::wrap`, which redact and truncate)
/// must equal the pending fields word-for-word. The width-only
/// gate above approximates the renderer; this checks the
/// renderer itself, so a fit/wrap change cannot silently start
/// truncating the exact command while confirming stays live.
fn confirm_text_fits_rendered(pending: &PendingAction, w: f32, text: &Text) -> bool {
    if !w.is_finite() || pending_has_secret(pending) {
        return false;
    }
    let dw = dialog::CONFIRM_LG
        .width
        .min(w - space_token(dialog::EDGE_MARGIN));
    let inner_w = dw - space_token(48.0);
    if inner_w <= 0.0 {
        return false;
    }
    let title = format!("{} {}?", pending.action.label(), pending.service_id);
    if text.fit(&title, type_token(19.0), inner_w - 44.0) != title {
        return false;
    }
    if text.fit(
        &pending.command,
        type_token(13.0),
        inner_w - space_token(24.0),
    ) != pending.command
    {
        return false;
    }
    if text.fit(&pending.undo_note, type_token(13.0), inner_w) != pending.undo_note {
        return false;
    }
    if text.fit(
        "Administrator approval may be required.",
        type_token(12.0),
        inner_w,
    ) != "Administrator approval may be required."
    {
        return false;
    }
    let confirm_label = format!("{} service", pending.action.label());
    if text.fit(&confirm_label, type_token(14.0), 134.0) != confirm_label
        || text.fit("Cancel", type_token(14.0), 94.0) != "Cancel"
    {
        return false;
    }
    // Consequence wrap: at most 3 lines, every word preserved
    // in order, no truncation marker injected.
    let lines = text.wrap(&pending.consequence, type_token(14.0), inner_w, 3);
    if lines.len() > 3 {
        return false;
    }
    let shown: Vec<&str> = lines.iter().flat_map(|l| l.split_whitespace()).collect();
    let want: Vec<&str> = pending.consequence.split_whitespace().collect();
    shown == want
}

/// Whole-dialog gate against the real renderer (see
/// [`confirm_text_fits_rendered`]).
fn confirm_dialog_fits_rendered(pending: &PendingAction, w: f32, h: f32, text: &Text) -> bool {
    confirm_dialog_fits(pending, w, h, &|s, size| text.width(s, size))
        && confirm_text_fits_rendered(pending, w, text)
}

/// A pending action whose fields carry a credential-looking
/// value can never be shown exactly (the dialog redacts), so
/// it is cancel-only rather than confirmable blind. The same
/// holds for control/format/bidi characters: the renderer
/// would show a different string than the one that executes
/// (invisible reordering, line spoofing), so exact-text
/// confirmation is impossible and it is cancel-only too.
fn pending_has_secret(pending: &PendingAction) -> bool {
    let unshowable =
        |t: &str| contains_secret(t) || t.chars().any(|c| c.is_control() || is_format_char(c));
    unshowable(&pending.service_id)
        || unshowable(&pending.command)
        || unshowable(&pending.consequence)
        || unshowable(&pending.undo_note)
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
            if v.len() > 4096 || v.chars().any(|c| c.is_control() || is_format_char(c)) {
                return Err("CRABBY_SERVICES_RENDER is too long or contains controls".into());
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
            parse_theme(&v).map(Some).ok_or_else(|| {
                format!(
                    "unknown CRABBY_SERVICES_THEME {:?} (light|dark|glass)",
                    terminal_line(&v, 64)
                )
            })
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
            parse_locale(&v).map(Some).ok_or_else(|| {
                format!(
                    "unknown CRABBY_SERVICES_LOCALE {:?} (en|fr|de|es)",
                    terminal_line(&v, 64)
                )
            })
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
            AccentChoice::from_name(&v).map(Some).ok_or_else(|| {
                format!(
                    "unknown CRABBY_SERVICES_ACCENT {:?} (coral|teal|navy)",
                    terminal_line(&v, 64)
                )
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
                .map_err(|_| "CRABBY_SERVICES_STATE is not valid UTF-8".to_string())?;
            match v.as_str() {
                "empty" => Ok(Some(UiState::Empty)),
                "error" => Ok(Some(UiState::Error)),
                "loading" => Ok(Some(UiState::Loading)),
                _ => Err(format!(
                    "unknown CRABBY_SERVICES_STATE {:?} (empty|error|loading)",
                    terminal_line(&v, 64)
                )),
            }
        }
    }
}

fn parse_render_size(s: &str) -> Option<(u32, u32)> {
    // Canonical WxH only: no leading zeros, no padding, bounded
    // length ("01000x0720" is a typo, not a size).
    if s.len() > 9 {
        return None;
    }
    let (w, h) = s.split_once('x')?;
    if (w.len() > 1 && w.starts_with('0')) || (h.len() > 1 && h.starts_with('0')) {
        return None;
    }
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
                format!(
                    "invalid CRABBY_SERVICES_RENDER_SIZE {:?} (WxH, 1000x720..3840x2160)",
                    terminal_line(&v, 64)
                )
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
    if selected.is_empty()
        || contains_secret(selected)
        || selected
            .chars()
            .any(|c| c.is_control() || is_format_char(c))
    {
        // A credential-shaped (or control/format-laden)
        // selection is never written to prefs at rest.
        return None;
    }
    let needs = selected.contains('/')
        || selected.contains(':')
        || selected.starts_with("crabby-sel2:")
        || selected.starts_with("crabby-launchd:");
    if !needs {
        // Same 255-byte prefs cap as the encoded form: a bare
        // over-long id must not be handed to the prefs writer
        // to be silently dropped (or, worse, truncated).
        return (selected.len() <= 255).then(|| selected.to_string());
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
    if selected.is_empty() {
        // An empty selection is no selection: Some("") blocked
        // the first-row auto-select and matched no service.
        return None;
    }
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
        return (!out.is_empty()).then_some(out);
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
            return Err(format!("unknown --state {:?}", terminal_line(state, 64)));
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

/// Credential redaction for every display/status/dialog/
/// terminal sink this binary owns, delegated to the shared
/// library pipeline (`crabby-redact` foundation via
/// `redact_display_text`): one engine for GUI and library,
/// redact-before-cap. Bare `Digest <token>` (no params) is
/// supplemented here, as the foundation judges Digest only
/// in param context.
#[cfg(test)]
fn redact_secrets(text: &str) -> String {
    redact_secrets_prefix(text, usize::MAX).0
}

fn redact_secrets_prefix(text: &str, max_chars: usize) -> (String, bool) {
    let mut window = String::new();
    let mut more = false;
    let mut window_chars = 0usize;
    for c in text.chars() {
        if window_chars >= max_chars {
            more = true;
            break;
        }
        window_chars += 1;
        window.push(c);
    }
    // Bare Digest scheme values: every occurrence, any case.
    let mut staged = String::with_capacity(window.len());
    {
        let lower = window.to_ascii_lowercase();
        let mut cursor = 0usize;
        while let Some(rel) = lower[cursor..].find("digest ") {
            let pos = cursor + rel;
            let after = &window[pos + 7..];
            let tok_end = after.find(char::is_whitespace).unwrap_or(after.len());
            let tok = &after[..tok_end];
            if !tok.is_empty() && !tok.contains('=') && tok.chars().any(|c| c.is_ascii_digit()) {
                staged.push_str(&window[cursor..pos]);
                staged.push_str("Digest [redacted]");
                cursor = pos + 7 + tok_end;
            } else {
                staged.push_str(&window[cursor..pos + 7]);
                cursor = pos + 7;
            }
        }
        staged.push_str(&window[cursor..]);
    }
    // Space-separated sensitive keys the foundation treats
    // as prose (`pass <value>`, `sid <value>`).
    {
        let toks: Vec<&str> = staged.split_whitespace().collect();
        let mut out: Vec<String> = Vec::new();
        let mut redact_next = false;
        for tok in &toks {
            if redact_next {
                // `pass = value`: separator is not the value.
                // Separator runs (`==`, `:=`, `=>`) likewise.
                if !tok.is_empty()
                    && tok.chars().all(|c| matches!(c, '=' | ':' | '>'))
                    && tok.contains(['=', ':'])
                {
                    out.push(tok.to_string());
                    continue;
                }
                out.push("[redacted]".to_string());
                redact_next = false;
                continue;
            }
            let key = tok
                .trim_start_matches('-')
                .trim_end_matches([':', '='])
                .to_ascii_lowercase();
            if matches!(
                key.as_str(),
                "pass"
                    | "pwd"
                    | "sid"
                    | "api-key"
                    | "x-api-key"
                    | "session_id"
                    | "master_key"
                    | "signing-key"
                    | "masterkey"
                    | "pw"
                    | "jwt"
                    | "sig"
                    | "mfa"
                    | "cert"
                    | "csrf"
                    | "xsrf"
                    | "code"
                    | "totp"
                    | "otp"
                    | "pin"
                    | "phpsessid"
                    | "jsessionid"
                    | "backupcode"
            ) || crabby_services::unitfiles::glued_secret_key(&key)
            {
                redact_next = true;
            }
            out.push(tok.to_string());
        }
        staged = out.join(" ");
    }
    // Quoted multiword credential values: every occurrence,
    // either quote kind, redact whole span. Single forward
    // pass over `=` positions, checking the key suffix
    // behind each: re-searching all four keys from the
    // cursor each iteration rescanned to end-of-window for
    // absent keys (repeated unclosed `password="a ` was
    // quadratic in the bounded window).
    {
        let mut out = String::with_capacity(staged.len());
        let lower = staged.to_ascii_lowercase();
        let mut cursor = 0usize;
        while cursor < staged.len() {
            let Some(rel) = lower[cursor..].find('=') else {
                break;
            };
            let eq = cursor + rel;
            let after = eq + 1;
            // `ends_with`, not a fixed-offset slice: multibyte
            // text before `=` (e.g. "ééééa=") made
            // `&lower[eq - key.len()..eq]` panic off-boundary.
            let is_key = ["password", "passphrase", "token", "secret"]
                .iter()
                .any(|key| lower[..eq].ends_with(key));
            if !is_key {
                out.push_str(&staged[cursor..after]);
                cursor = after;
                continue;
            }
            let quote = staged[after..]
                .chars()
                .next()
                .filter(|c| matches!(c, '"' | '\''));
            match quote.and_then(|q| staged[after + 1..].find(q)) {
                Some(end) => {
                    out.push_str(&staged[cursor..after]);
                    out.push_str("[redacted]");
                    cursor = after + 1 + end + 1;
                }
                None => {
                    out.push_str(&staged[cursor..after]);
                    cursor = after;
                }
            }
        }
        out.push_str(&staged[cursor..]);
        staged = out;
    }
    // A planted bearer marker is not itself a credential,
    // and bearer prose is not either -- but only with a
    // benign tail: the rest is still judged, and anything
    // credential-shaped is normalised to the bracket
    // marker for the shared pass and the spelling restored
    // after. Never early-return the whole staged string
    // unchecked. One benign-tail judgement for both forms:
    // no `=`, no digit, no foundation secret, no glued
    // key token (`mysid hunter` in the tail), and no local
    // contains-secret shape (slash / percent forms now
    // included there).
    let benign_bearer_tail = |rest: &str| {
        !rest.contains('=')
            && !rest.chars().any(|c| c.is_ascii_digit())
            && !crabby_redact::contains_secret(rest)
            && !rest
                .split_whitespace()
                .any(crabby_services::unitfiles::glued_secret_key)
            && !contains_secret(rest)
    };
    if staged.to_ascii_lowercase().starts_with("bearer of ")
        && benign_bearer_tail(&staged["bearer of ".len()..])
    {
        return (staged, more);
    }
    let bearer_marker = staged
        .to_ascii_lowercase()
        .starts_with("bearer <redacted> ");
    if bearer_marker {
        if benign_bearer_tail(&staged["bearer <redacted> ".len()..]) {
            return (staged, more);
        }
        staged = format!("bearer [redacted]{}", &staged["bearer <redacted>".len()..]);
    }
    let cap = max_chars.saturating_add(8192);
    let mut redacted = redact_display_text(&staged, cap);
    if bearer_marker
        && redacted
            .to_ascii_lowercase()
            .starts_with("bearer [redacted]")
    {
        redacted = format!(
            "bearer <redacted>{}",
            &redacted["bearer [redacted]".len()..]
        );
    }
    (redacted, more)
}

fn contains_secret(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    // Percent-encoded separators / key letters judge decoded
    // (`mysid%3Ahunter2`, `mys%69d%2Fhunter2`), twice so a
    // double-encoded separator (`mysid%252Fhunter2`) judges
    // as the separator it encodes: the loops below need a
    // literal separator, and the encoded form returned false
    // before asking them.
    let decoded = crabby_services::unitfiles::percent_decode_once(
        &crabby_services::unitfiles::percent_decode_once(&lower),
    );
    // Separator key + value segment pairs judge through the
    // redactor's own exact/glued key list, so this gate
    // cannot diverge from what redaction removes
    // (`api/hunter2`, `user/hunter2`, `auth/hunter2`,
    // `session/hunter2`, `key/hunter2`, `refresh/hunter2`,
    // `private/hunter2`, `bearer/hunter2`, `cookie/hunter2`,
    // `nonce/hunter2` all redact; backslash, `%5C` and
    // double-encoded forms likewise, and a benign assignment
    // cannot shield the pair behind `,`/`&`/`|`). Benign
    // pairs (`theme/dark`, `docs/guide`,
    // `password-reset/guide`) judge clean.
    if crabby_services::unitfiles::separator_pair_secret(&decoded) {
        return true;
    }
    // Valid service/launchd identity keys are not secrets.
    if !text.contains(['=', '@', ' '])
        && text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/' | ':'))
        && ![
            "password",
            "token",
            "secret",
            "credential",
            "ghp_",
            "gho_",
            "github_pat_",
            "sk-",
            "akia",
            "sid",
            "csrf",
            "xsrf",
            "backupcode",
            "pass",
            "totp",
            "otp",
            "pin",
            "pwd",
            "code",
            "phpsessid",
            "jsessionid",
            "pw",
            "jwt",
            "sig",
            "mfa",
            "cert",
        ]
        .iter()
        .any(|w| text.to_ascii_lowercase().contains(w))
        && !crabby_services::unitfiles::glued_secret_key(text)
    {
        return false;
    }
    // Foundation gate (total on multibyte hostile input;
    // planted-marker shielding included), plus bare Digest.
    if crabby_redact::contains_secret(text) {
        return true;
    }
    // Bare short-key shapes the identity early-return above
    // must not wave through and the foundation may judge as
    // identity/path (`backupcode:hunter2`, `pass:hunter2`,
    // `totp:hunter2`, `backupcode/hunter2`): a denylisted
    // key at a word boundary, a `:`/`/`/`=` separator, and
    // an alphanumeric value is secret-shaped. A mere
    // substring (`shipping:8080`, `code.service`) is not.
    for word in [
        "backupcode",
        "phpsessid",
        "jsessionid",
        "pass",
        "totp",
        "otp",
        "pin",
        "pwd",
        "code",
        "sid",
        "csrf",
        "xsrf",
        "pw",
        "jwt",
        "sig",
        "mfa",
        "cert",
    ] {
        let mut from = 0usize;
        while let Some(rel) = decoded[from..].find(word) {
            let pos = from + rel;
            let boundary = pos == 0
                || !decoded[..pos]
                    .chars()
                    .next_back()
                    .is_some_and(|c| c.is_ascii_alphanumeric());
            let after = &decoded[pos + word.len()..];
            if boundary
                && after.starts_with([':', '/', '='])
                && after[1..]
                    .trim_start_matches('/')
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_alphanumeric())
            {
                return true;
            }
            from = pos + word.len();
        }
    }
    // Glued compounds (`mysid:hunter2`, `mypw=hunter2`,
    // `mysid/hunter2`): an alphanumeric segment the shared
    // glued rule calls a credential key, a `:`/`=`/`/`
    // separator, and an alphanumeric value is secret-shaped
    // even though no denylisted word sits at a word
    // boundary. The slash form was asymmetric with the
    // pinned exact `backupcode/hunter2` above.
    {
        let bytes = decoded.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes[i].is_ascii_alphanumeric() {
                let start = i;
                while i < bytes.len() && bytes[i].is_ascii_alphanumeric() {
                    i += 1;
                }
                if crabby_services::unitfiles::glued_secret_key(&decoded[start..i])
                    && i < bytes.len()
                    && matches!(bytes[i], b':' | b'=' | b'/')
                    && decoded[i + 1..]
                        .trim_start_matches('/')
                        .bytes()
                        .next()
                        .is_some_and(|b| b.is_ascii_alphanumeric())
                {
                    return true;
                }
            } else {
                i += 1;
            }
        }
    }
    let mut cursor = 0usize;
    while let Some(rel) = lower[cursor..].find("digest ") {
        let pos = cursor + rel;
        let after = &text[pos + 7..];
        let tok = after.split_whitespace().next().unwrap_or("");
        if !tok.is_empty() && !tok.contains('=') && tok.chars().any(|c| c.is_ascii_digit()) {
            return true;
        }
        cursor = pos + 7;
    }
    // Planted marker in credential position is secret-shaped
    // for persist/confirm gates even when clean.
    lower.contains("[redacted]")
        && [
            "password",
            "token",
            "secret",
            "bearer",
            "authorization",
            "cookie",
            "session",
        ]
        .iter()
        .any(|k| lower.contains(k))
}

fn clean_stored(text: &str, cap: usize) -> String {
    let (redacted, more) = redact_secrets_prefix(text, cap.saturating_add(8192));
    let mut out = String::new();
    let mut truncated = more;
    let mut n = 0usize;
    for c in redacted.chars() {
        if n >= cap {
            truncated = true;
            break;
        }
        n += 1;
        out.push(if c.is_control() || is_format_char(c) {
            ' '
        } else {
            c
        });
    }
    if truncated && cap > 0 {
        out.push('\u{2026}');
    }
    out
}

/// Plain-text output (--once/--detail/stderr notes) carries
/// backend-supplied strings: a description or error containing
/// ESC/newline/bidi controls could spoof rows or drive the
/// terminal. Replace controls/format chars, cap by chars with
/// an honest ellipsis marker.
fn terminal_line(s: &str, cap: usize) -> String {
    // Redact before capping: a value straddling the cap must
    // not leave its visible half behind.
    let (redacted, more) = redact_secrets_prefix(s, cap.saturating_add(8192));
    let mut out = String::new();
    let mut n = 0usize;
    let mut truncated = more;
    for c in redacted.chars() {
        if n >= cap {
            truncated = true;
            break;
        }
        n += 1;
        out.push(if c.is_control() || is_format_char(c) {
            '\u{fffd}'
        } else {
            c
        });
    }
    if truncated {
        out.push('\u{2026}');
    }
    out
}

fn is_format_char(c: char) -> bool {
    matches!(c,
        '\u{00ad}' | '\u{061c}' | '\u{180e}' | '\u{200b}'..='\u{200f}'
        | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2064}'
        | '\u{2066}'..='\u{206f}' | '\u{feff}')
}

/// Search-box input: pasted control/bidi/format chars would
/// make the displayed query differ from the matched query
/// (and persist into prefs). Keep only printable text.
fn sanitize_query_text(s: &str, room: usize) -> String {
    s.chars()
        .filter(|c| !c.is_control() && !is_format_char(*c))
        .take(room)
        .collect()
}

/// Join a detail list for --detail, capped with the remainder
/// named rather than silently dropped or printed unbounded.
fn join_capped(v: &[String], cap: usize) -> String {
    let shown: Vec<String> = v.iter().take(cap).map(|s| terminal_line(s, 256)).collect();
    if v.len() > cap {
        format!("{} \u{2026} (+{} more)", shown.join(", "), v.len() - cap)
    } else {
        shown.join(", ")
    }
}

/// Effective first visible row: scroll may exceed the last
/// full page after a refresh shrinks the list; draw, click
/// and wheel must all agree on the same clamped start or a
/// click selects a row other than the one drawn there.
fn clamped_scroll(scroll: usize, n: usize, page: usize) -> usize {
    scroll.min(n.saturating_sub(page.max(1)))
}

fn wheel_scroll(scroll: usize, delta_y: f32, n: usize, page: usize) -> usize {
    if !delta_y.is_finite() {
        return clamped_scroll(scroll, n, page);
    }
    let max_scroll = n.saturating_sub(page.max(1)).min(i64::MAX as usize) as i64;
    let step = (delta_y * 3.0).round().clamp(-1e9, 1e9) as i64;
    let base = clamped_scroll(scroll, n, page).min(i64::MAX as usize) as i64;
    base.saturating_add(step).clamp(0, max_scroll) as usize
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
        if s.len() > 65_536 {
            // Fail closed: measuring a hostile string whole is
            // unbounded work; every real label is far shorter.
            return f32::INFINITY;
        }
        let size = size * crabby_suite_ui::current_density().text();
        self.font
            .as_ref()
            .map(|f| f.measure(s, size))
            .unwrap_or(s.chars().count() as f32 * size * 0.55)
    }
    fn draw(&self, p: &mut Painter, s: &str, x: f32, baseline: f32, size: f32, color: Color) {
        let size = size * crabby_suite_ui::current_density().text();
        if !size.is_finite() || size <= 0.0 || !x.is_finite() || !baseline.is_finite() {
            return;
        }
        let Some(font) = &self.font else { return };
        let k = p.scale();
        let k = if k.is_finite() && k > 0.0 { k } else { 1.0 };
        let ds = size * k;
        let mut pen = x;
        // Last-resort sink guard: even an un-fitted caller
        // cannot paint a credential. fit()/wrap() already
        // redact; this is idempotent on their output.
        let (redacted, _) = redact_secrets_prefix(s, 4096 + 8192);
        // Bounded glyph work per call: callers fit() first, but
        // a hostile un-fitted string must not rasterize forever.
        for ch in redacted.chars().take(4096) {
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
        // No room (or a NaN budget, whose comparisons would
        // pass everything) shows nothing, not the full string
        // or an ellipsis wider than the budget.
        if !max.is_finite() || max <= 0.0 || !size.is_finite() || size <= 0.0 {
            return String::new();
        }
        // Redact before any truncation (a secret straddling
        // the fit cap must not leave a visible half), bounded
        // so a hostile string is never scanned whole per frame.
        let (redacted, more) = redact_secrets_prefix(s, 8192);
        let s = redacted.as_str();
        // Linear, bounded scan: re-measuring the growing prefix per
        // char is quadratic on long dependency lists/descriptions.
        let ellipsis_w = self.width("\u{2026}", size);
        let mut out = String::new();
        let mut widths: Vec<f32> = Vec::new();
        let mut w = 0.0f32;
        let mut truncated = more;
        for ch in s.chars().take(4096) {
            let mut buf = [0u8; 4];
            let cw = self.width(ch.encode_utf8(&mut buf), size);
            if !cw.is_finite() || w + cw > max {
                truncated = true;
                break;
            }
            w += cw;
            widths.push(cw);
            out.push(ch);
        }
        if !truncated && s.chars().nth(4096).is_some() {
            truncated = true;
        }
        if truncated {
            if ellipsis_w > max {
                return String::new();
            }
            // Pop by tracked widths: recomputing width(&out)
            // per pop is quadratic on zero-width-char strings.
            while w + ellipsis_w > max {
                match widths.pop() {
                    Some(cw) => {
                        w -= cw;
                        out.pop();
                    }
                    None => break,
                }
            }
            out.push('\u{2026}');
        }
        out
    }
    fn wrap(&self, s: &str, size: f32, max: f32, max_lines: usize) -> Vec<String> {
        if max_lines == 0 || !max.is_finite() || max <= 0.0 || !size.is_finite() || size <= 0.0 {
            return Vec::new();
        }
        let (redacted, more) = redact_secrets_prefix(s, 8192);
        let s = redacted.as_str();
        let mut lines: Vec<String> = Vec::new();
        let mut cur = String::new();
        let mut cur_w = 0.0f32;
        let space_w = self.width(" ", size);
        let mut truncated = more;
        let mut words = s.split_whitespace();
        for raw_word in words.by_ref().take(1024) {
            // Cap a single hostile word before measuring or
            // copying it whole; fit() marks the truncation.
            let word_owned;
            let word = if raw_word.chars().count() > 512 {
                truncated = true;
                word_owned = raw_word.chars().take(512).collect::<String>();
                word_owned.as_str()
            } else {
                raw_word
            };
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
            } else if lines.len() + 1 >= max_lines {
                // No room for this word: mark truncation
                // instead of silently dropping the tail.
                truncated = true;
                break;
            } else {
                lines.push(std::mem::take(&mut cur));
                cur = word.to_string();
                cur_w = word_w;
            }
        }
        if words.next().is_some() {
            truncated = true;
        }
        if lines.len() < max_lines && !cur.is_empty() {
            lines.push(cur);
        } else if !cur.is_empty() && lines.len() >= max_lines {
            truncated = true;
        }
        // Every line is fitted: a single word wider than the
        // panel previously overflowed on all but the last line.
        for line in &mut lines {
            *line = self.fit(line, size, max);
        }
        if truncated {
            if let Some(last) = lines.last_mut() {
                let base = last.strip_suffix('\u{2026}').unwrap_or(last).to_string();
                *last = self.fit(&format!("{base}\u{2026}"), size, max);
                if !last.is_empty() && !last.ends_with('\u{2026}') {
                    // fit() ate the marker to make room; force
                    // an honest truncation sign if any room.
                    let room = self.fit(&base, size, max * 0.9);
                    *last = format!("{room}\u{2026}");
                }
            }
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
    selected: Option<String>,
    selected_idx: Option<usize>,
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
    /// Cached `discovery_failure(&source_note).is_some()`:
    /// the lowercase scan ran per sidebar/status frame.
    source_failed: bool,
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
    /// Severity tracked at assignment, not sniffed from
    /// substrings at draw time (new error wordings silently
    /// rendered as info; info containing "failed" as error).
    status_is_error: bool,
    gate: ConfirmationGate,
    /// When the pending confirmation was armed (expiry).
    pending_since: Option<Instant>,
    /// Generation + identity the pending action was armed
    /// against: a refresh/selection change since arming must
    /// not let the dialog act on a different incarnation.
    pending_generation: u64,
    pending_key: Option<String>,
    /// Backend the pending action was armed against.
    pending_backend: Option<Backend>,
    /// Monotonic epoch bumped on every arm: press targets
    /// carry it, so a press aimed at a previous dialog (or at
    /// an action button before this dialog existed) can never
    /// activate the current one.
    pending_epoch: u64,
    /// Space held / armed-while-held, mirroring Enter: a held
    /// Space's auto-repeat must not re-request after cancel.
    space_down: bool,
    space_suppressed: bool,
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

fn demo_detail(id: &str) -> ServiceDetail {
    ServiceDetail {
        id: id.to_string(),
        requires: vec!["demo-network".into()],
        wants: vec!["demo-logging".into()],
        after: vec!["demo-network".into(), "demo-filesystem".into()],
        conflicts: vec!["demo-shutdown".into()],
        exec_start: "/usr/lib/demo/service --foreground".into(),
        fragment_path: format!("/usr/lib/systemd/system/{id}.service (demo)"),
        ..Default::default()
    }
}

/// Whether a fresh discovery still shows the exact armed
/// incarnation: same backend (discovery-level and row-level),
/// same identity key, and state/startup/pid matching the
/// armed fingerprint. A degraded discovery proves nothing,
/// so it never matches.
fn rediscovered_match(pending: &PendingAction, key: &str, d: &Discovery) -> bool {
    d.backend == pending.backend
        && discovery_failure(&d.source_note).is_none()
        && d.services
            .iter()
            .any(|svc| svc.identity_key() == key && pending.matches_service(svc))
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
            source_failed: false,
            query: prefs.query.clone(),
            filter: prefs.filter,
            selected: decode_selected_from_prefs(prefs.selected.as_deref()),
            detail: None,
            detail_error: None,
            scroll: 0,
            hover: Point::new(-100.0, -100.0),
            hover_fades: HoverFades::new(crabby_suite_ui::SuiteA11y::load().reduced_motion()),
            status: String::new(),
            status_is_error: false,
            gate: ConfirmationGate::new(),
            pending_since: None,
            pending_generation: 0,
            pending_key: None,
            pending_backend: None,
            pending_epoch: 0,
            space_down: false,
            space_suppressed: false,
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

    fn set_status(&mut self, msg: String, is_error: bool) {
        // Redacted + capped at rest: errors embed backend
        // strings (exec lines, paths) that may carry secrets,
        // and the status outlives the frame that produced it.
        self.status = clean_stored(&msg, 512);
        self.status_is_error = is_error;
    }

    fn refresh(&mut self) {
        // Any refresh cancels a pending confirmation: the
        // dialog described the pre-refresh incarnation, and
        // the refreshed list is a new generation of evidence.
        // (Confirm re-discovers separately without refreshing
        // the list first; see `confirm`.)
        if self.gate.pending().is_some() {
            self.gate.cancel();
            self.sync_pending_tracking();
        }
        self.generation = self.generation.wrapping_add(1);
        if self.demo {
            self.services = demo_services();
            sort_services(&mut self.services);
            self.backend = Backend::Systemd;
            self.source_note = "demo data (not real services)".into();
            self.source_failed = false;
            self.detail_error = None;
            if let Some(key) = &self.selected {
                if !self.services.iter().any(|s| &s.identity_key() == key) {
                    self.selected = None;
                    self.gate.cancel();
                }
            }
            let n = self.visible().len();
            self.scroll = self.scroll.min(n.saturating_sub(1));
            // Reload the demo detail like the real path: it
            // was dropped on every demo refresh, so the pane
            // silently lost deps/exec until reselection.
            self.detail = self.selected_service().map(|svc| demo_detail(&svc.id));
            self.sync_pending_tracking();
            return;
        }
        let d = discover();
        self.services = d.services;
        self.backend = d.backend;
        self.source_note = clean_stored(&d.source_note, 512);
        self.source_failed = discovery_failure(&self.source_note).is_some();
        if let Some(key) = &self.selected {
            if !self.services.iter().any(|s| &s.identity_key() == key) {
                self.selected = None;
                self.detail = None;
                self.detail_error = None;
                self.gate.cancel();
            }
        }
        if self.selected.is_none() {
            // No selection: a previous service's detail/error
            // must not linger under the empty pane.
            self.detail = None;
            self.detail_error = None;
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
                    self.detail_error = Some(clean_stored(&e, 512));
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
        match self.source_failed.then_some(self.source_note.as_str()) {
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
            self.pending_key = None;
            self.pending_backend = None;
            if !self.space_down {
                self.space_suppressed = false;
            }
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
        // Fail closed: a pending action whose arm time was
        // lost must not stay confirmable forever.
        if self.gate.pending().is_some()
            && (self.pending_since.is_none() || pending_expired(self.pending_since, now))
        {
            self.gate.cancel();
            self.sync_pending_tracking();
            self.set_status(
                format!(
                    "Confirmation expired after {} seconds; no change was made \u{2014} request the action again",
                    CONFIRM_EXPIRY.as_secs()
                ),
                true,
            );
            true
        } else {
            false
        }
    }

    fn cancel_pending(&mut self) {
        self.gate.cancel();
        self.sync_pending_tracking();
        self.set_status("Cancelled; no change was made".into(), false);
    }

    fn persist(&mut self) {
        if self.demo || self.no_persist {
            return;
        }
        match save_prefs(&Prefs {
            theme: self.theme_choice,
            filter: self.filter,
            // A credential-looking search string is not written
            // to prefs at rest; the live query still matches.
            query: if contains_secret(&self.query) {
                String::new()
            } else {
                self.query.clone()
            },
            selected: encode_selected_for_prefs(self.selected.as_deref()),
            locale: self.saved_locale,
        }) {
            Ok(()) => self.note_persist_success(),
            Err(e) => {
                if !self.persist_error_shown {
                    self.persist_error_shown = true;
                    self.set_status(format!("Could not save preferences: {e}"), true);
                }
            }
        }
    }
    fn note_persist_success(&mut self) {
        if self.persist_error_shown {
            self.persist_error_shown = false;
            // A later successful save must not leave the
            // stale failure in the status bar.
            if self.status.starts_with("Could not save preferences") {
                self.set_status(String::new(), false);
            }
        }
    }

    fn ensure_derived(&self) {
        let stale = {
            let d = self.derived.borrow();
            d.as_ref().is_none_or(|d| {
                d.generation != self.generation
                    || d.query != self.query
                    || d.filter != self.filter
                    || d.selected != self.selected
            })
        };
        if stale {
            // Index by pointer offset into the same slice
            // (filter_services returns refs into it): the old
            // per-row position() scan was O(n^2) on a large
            // list and unwrap_or(0) would alias row 0.
            let base = self.services.as_ptr() as usize;
            let stride = std::mem::size_of::<Service>();
            let visible = filter_services(&self.services, &self.query, self.filter)
                .iter()
                .filter_map(|svc| {
                    let off = (*svc as *const Service as usize).checked_sub(base)?;
                    if stride == 0 || off % stride != 0 {
                        return None;
                    }
                    let idx = off / stride;
                    self.services
                        .get(idx)
                        .is_some_and(|s| std::ptr::eq(s, *svc))
                        .then_some(idx)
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
                selected: self.selected.clone(),
                selected_idx: self.selected.as_ref().and_then(|key| {
                    self.services
                        .iter()
                        .position(|svc| svc.identity_matches(key))
                }),
            });
        }
    }

    fn counts(&self) -> Counts {
        self.ensure_derived();
        self.derived.borrow().as_ref().unwrap().counts
    }

    fn visible_len(&self) -> usize {
        self.ensure_derived();
        self.derived.borrow().as_ref().unwrap().visible.len()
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
        // Index cached in Derived: no per-frame linear scan.
        self.selected.as_ref()?;
        self.ensure_derived();
        let idx = self.derived.borrow().as_ref().unwrap().selected_idx?;
        self.services.get(idx)
    }

    fn select(&mut self, key: &str) {
        if self.selected.as_deref() == Some(key) && self.detail.is_some() {
            // Reselecting the same row (click, PageDown at the
            // end, held Down) must not re-run the detail query
            // or re-save prefs (fsync) on every repeat.
            return;
        }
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
            Some(demo_detail(id))
        } else {
            match self
                .selected_service()
                .cloned()
                .map(|svc| service_detail_for(&svc))
            {
                Some(Ok(d)) => Some(d),
                Some(Err(e)) => {
                    self.detail_error = Some(clean_stored(&e, 512));
                    None
                }
                None => None,
            }
        };
        if let Some(i) = self
            .focus_action
            .filter(|_| self.status.starts_with("Focused action:"))
        {
            // The focused-action status must name the service
            // it would now act on, not the previous selection.
            if let Some(action) = Action::ALL.get(i) {
                self.set_status(
                    format!(
                        "Focused action: {} on {} (Enter to request, confirmation still required)",
                        action.label(),
                        id
                    ),
                    false,
                );
            }
        }
        self.persist();
    }

    fn move_selection(&mut self, delta: i32, page: usize) {
        let vis = self.visible();
        if vis.is_empty() {
            return;
        }
        let page = page.max(1);
        let cur = self
            .selected
            .as_ref()
            .and_then(|key| vis.iter().position(|s| &s.identity_key() == key));
        let next = match cur {
            Some(cur) => (cur as i64 + delta as i64).clamp(0, vis.len() as i64 - 1) as usize,
            // Selection hidden by search/filter: Down lands on
            // the first visible row, Up on the last, instead
            // of treating the hidden row as index 0 and
            // skipping the first visible service.
            None if delta < 0 => vis.len() - 1,
            None => 0,
        };
        if cur != Some(next) {
            let key = vis[next].identity_key();
            self.select(&key);
        }
        if next < self.scroll {
            self.scroll = next;
        } else if next >= self.scroll.saturating_add(page) {
            self.scroll = next + 1 - page;
        }
    }

    /// First step of every control action: arm the confirmation
    /// dialog. Nothing executes here.
    fn request(&mut self, action: Action) {
        if self.demo {
            self.set_status(
                "Demo data: actions are disabled and nothing was changed on this system".into(),
                true,
            );
            return;
        }
        let Some(svc) = self.selected_service().cloned() else {
            self.set_status("Select a service first".into(), true);
            return;
        };
        match self.gate.request(&svc, action) {
            Ok(_) => {
                self.pending_since = Some(Instant::now());
                self.pending_generation = self.generation;
                self.pending_key = self.selected.clone();
                self.pending_backend = Some(self.backend);
                self.pending_epoch = self.pending_epoch.wrapping_add(1);
                // Armed by (or during) a held Enter/Space: its
                // auto-repeat must not confirm or re-request.
                // Release + fresh press required.
                self.enter_suppressed = self.enter_down;
                self.space_suppressed = self.space_down;
                self.set_status(String::new(), false);
            }
            Err(e) => self.set_status(e, true),
        }
    }

    fn confirm(&mut self, text: &Text, w: f32, h: f32) {
        if self.expire_pending(Instant::now()) || self.gate.pending().is_none() {
            return;
        }
        if self
            .pending_since
            .is_some_and(|t| t.elapsed() < CONFIRM_DWELL)
        {
            self.set_status(
                "Confirmation just opened; review it, then confirm again".into(),
                true,
            );
            return;
        }
        let bound = self.pending_generation == self.generation
            && self.pending_backend == Some(self.backend)
            && self
                .gate
                .pending()
                .is_some_and(|p| Some(p.backend) == self.pending_backend)
            && self.pending_key.is_some()
            && self.pending_key == self.selected
            && self
                .gate
                .pending()
                .zip(self.selected_service())
                .is_some_and(|(p, svc)| p.service_id == svc.id);
        if !bound {
            self.gate.cancel();
            self.sync_pending_tracking();
            self.set_status(
                "Service changed since the confirmation was opened; nothing was executed".into(),
                true,
            );
            return;
        }
        if self.gate.pending().is_some_and(pending_has_secret) {
            // Cancel-only: the exact command cannot be shown
            // without exposing the credential it contains.
            self.set_status(
                "Confirmation contains a credential-looking value that cannot be shown exactly; nothing was executed \u{2014} press Escape to cancel"
                    .into(),
                true,
            );
            return;
        }
        if !text.available() {
            // No font: the dialog renders without any text.
            // Confirming blind is refused.
            self.set_status(
                "Text rendering is unavailable, so the confirmation cannot be shown; \
                 nothing was executed \u{2014} press Escape to cancel"
                    .into(),
                true,
            );
            return;
        }
        if !dialog_fits(w, h) {
            self.set_status(
                format!(
                    "Window too small to show the full confirmation (need at least {}x{}); \
                     enlarge it or press Escape \u{2014} nothing was executed",
                    DIALOG_MIN_W as u32, DIALOG_MIN_H as u32
                ),
                true,
            );
            return;
        }
        let exact = self
            .gate
            .pending()
            .is_some_and(|p| confirm_dialog_fits_rendered(p, w, h, text));
        if !exact {
            self.set_status(
                "Confirmation text is too long to show exactly; \
                 nothing was executed \u{2014} press Escape to cancel"
                    .into(),
                true,
            );
            return;
        }
        // Re-discover at confirm time: the in-memory list is
        // only as fresh as the last refresh, and the unit may
        // have exited/restarted (new pid) since arming without
        // any refresh. Compare identity/backend/state/startup/
        // pid against the armed fingerprint; any drift (or a
        // degraded re-discovery that cannot prove identity)
        // cancels instead of executing.
        if !self.demo {
            let d = discover();
            let fresh = self
                .gate
                .pending()
                .zip(self.pending_key.as_deref())
                .and_then(|(pending, key)| {
                    rediscovered_match(pending, key, &d).then(|| {
                        d.services
                            .iter()
                            .find(|svc| svc.identity_key() == key)
                            .cloned()
                    })
                });
            match fresh {
                Some(Some(current)) => {
                    // Execute against the freshly discovered
                    // incarnation, not the stale list row.
                    let result = self.gate.confirm_current(self.backend, &current);
                    self.sync_pending_tracking();
                    let is_error = result.is_err();
                    self.set_status(
                        match result {
                            Ok(msg) => msg,
                            Err(e) => e,
                        },
                        is_error,
                    );
                    self.refresh();
                    if let Some(note) = self.source_failed.then_some(self.source_note.as_str()) {
                        let msg = format!("{} (refresh degraded: {note})", self.status);
                        self.set_status(msg, true);
                    }
                    return;
                }
                _ => {
                    self.gate.cancel();
                    self.sync_pending_tracking();
                    self.set_status(
                        "Service changed or could not be re-verified since the confirmation was opened; nothing was executed \u{2014} refresh and request the action again"
                            .into(),
                        true,
                    );
                    return;
                }
            }
        }
        // Bind to the current incarnation: if the selected
        // service changed state/startup/pid since arming, the
        // gate refuses instead of acting on the new one.
        let result = match self.selected_service().cloned() {
            Some(current) => self.gate.confirm_current(self.backend, &current),
            None => {
                // Vanished target: disarm, do not leave a
                // confirmable dialog for a service that is gone.
                self.gate.cancel();
                Err("Selected service is no longer present; nothing was executed".into())
            }
        };
        self.sync_pending_tracking();
        let is_error = result.is_err();
        self.set_status(
            match result {
                Ok(msg) => msg,
                Err(e) => e,
            },
            is_error,
        );
        self.refresh();
        if !self.demo {
            if let Some(note) = self.source_failed.then_some(self.source_note.as_str()) {
                let msg = format!("{} (refresh degraded: {note})", self.status);
                self.set_status(msg, true);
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
            space_token(16.0),
            124.0 + i as f32 * row_pitch::NAV_WIDE,
            sidebar_w - space_token(32.0),
            control_token(48.0),
        );
    }
    let avail = (w - sidebar_w - space_token(48.0)).max(320.0);
    let cw = avail.min(content::STANDARD);
    let cx = sidebar_w + space_token(24.0) + (avail - cw) / 2.0;
    let content = Rect::new(cx, 88.0, cw, (h - 88.0 - 60.0).max(120.0));
    let refresh_btn = Rect::new(content.right() - 92.0, 20.0, 92.0, control_token(36.0));
    let tx = refresh_btn.x() - space_token(12.0) - 192.0;
    let theme_btns = [
        Rect::new(tx, 20.0, 64.0, control_token(36.0)),
        Rect::new(tx + 64.0, 20.0, 64.0, control_token(36.0)),
        Rect::new(tx + 128.0, 20.0, 64.0, control_token(36.0)),
    ];
    let accent_btn = Rect::new(tx - 36.0 - space_token(12.0), 20.0, 36.0, 36.0);
    let card_h = panel_size::STAT_H;
    let card_w = (cw - space_token(36.0)) / 4.0;
    let cards = [
        Rect::new(cx, content.y(), card_w, card_h),
        Rect::new(
            cx + (card_w + space_token(12.0)),
            content.y(),
            card_w,
            card_h,
        ),
        Rect::new(
            cx + (card_w + space_token(12.0)) * 2.0,
            content.y(),
            card_w,
            card_h,
        ),
        Rect::new(
            cx + (card_w + space_token(12.0)) * 3.0,
            content.y(),
            card_w,
            card_h,
        ),
    ];
    let search = Rect::new(
        cx,
        content.y() + card_h + space_token(14.0),
        360.0_f32.min(cw),
        control_token(38.0),
    );
    let main_y = search.bottom() + space_token(14.0);
    let status_bar = Rect::new(cx, h - 48.0, cw, 36.0);
    let main_h = (status_bar.y() - space_token(12.0) - main_y).max(80.0);
    let detail_w = panel_size::DETAIL_W.min(cw * 0.42);
    let table = Rect::new(
        cx,
        main_y,
        (cw - detail_w - space_token(16.0)).max(160.0),
        main_h,
    );
    let detail = Rect::new(table.right() + space_token(16.0), main_y, detail_w, main_h);
    let bw = (detail_w - space_token(36.0)) / 2.0;
    let bh = 40.0;
    let by = detail.bottom() - space_token(16.0) - bh * 4.0 - space_token(30.0);
    let bx = detail.x() + space_token(16.0);
    let action_btns = [
        Rect::new(bx, by, bw, bh),
        Rect::new(bx + bw + space_token(12.0), by, bw, bh),
        Rect::new(bx, by + bh + space_token(10.0), bw, bh),
        Rect::new(
            bx + bw + space_token(12.0),
            by + bh + space_token(10.0),
            bw,
            bh,
        ),
        Rect::new(bx, by + (bh + space_token(10.0)) * 2.0, bw, bh),
        Rect::new(
            bx + bw + space_token(12.0),
            by + (bh + space_token(10.0)) * 2.0,
            bw,
            bh,
        ),
        Rect::new(
            bx,
            by + (bh + space_token(10.0)) * 3.0,
            detail_w - space_token(32.0),
            bh,
        ),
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
    let dw = dialog::CONFIRM_LG
        .width
        .min(w - space_token(dialog::EDGE_MARGIN))
        .max(0.0);
    // Tall enough for a 3-line consequence plus undo and
    // administrator lines above the button row; clamped to
    // the window so Cancel stays on-screen in a tiny window
    // (confirming is still refused below DIALOG_MIN_*).
    let dh = dialog::CONFIRM_LG.height.min(h.max(0.0));
    let panel = Rect::new((w - dw) / 2.0, (h - dh) / 2.0, dw, dh);
    let confirm = Rect::new(
        panel.right() - space_token(24.0) - 150.0,
        panel.bottom() - space_token(24.0) - control_token(42.0),
        150.0,
        control_token(42.0),
    );
    let cancel = Rect::new(
        confirm.x() - space_token(12.0) - 110.0,
        confirm.y(),
        110.0,
        control_token(42.0),
    );
    (panel, cancel, confirm)
}

fn page_size(l: &Layout) -> usize {
    let rows = (l.table.height() - header_h()) / row_h();
    if rows.is_finite() && rows > 0.0 {
        (rows.floor() as usize).max(1)
    } else {
        1
    }
}

/// Rects a hover/fade repaint must cover: the full table row
/// (not just +-280px around the pointer, which left stale
/// row-highlight ends), sidebar nav, command pill, action
/// buttons, and the dialog buttons while armed.
fn hover_damage_rects(w: f32, h: f32, dialog_open: bool) -> Vec<Rect> {
    let l = layout_content(w, h);
    let mut rects = vec![
        l.table,
        Rect::new(
            l.nav[0].x(),
            l.nav[0].y(),
            l.nav[0].width(),
            l.nav[5].bottom() - l.nav[0].y(),
        ),
        Rect::new(
            l.accent_btn.x() - space_token(8.0),
            16.0,
            l.refresh_btn.right() - l.accent_btn.x() + space_token(16.0),
            control_token(44.0),
        ),
        Rect::new(
            l.action_btns[0].x(),
            l.action_btns[0].y(),
            l.detail.width(),
            l.action_btns[6].bottom() - l.action_btns[0].y(),
        ),
    ];
    if dialog_open {
        let (_, cancel, confirm) = dialog_layout(w, h);
        rects.push(cancel);
        rects.push(confirm);
    }
    rects
}

/// Clamp a damage rect to the window before i32 conversion:
/// layout rects extend past tiny/NaN windows and must not
/// become huge or negative damage.
fn damage_rect_clamped(r: Rect, w: f32, h: f32) -> Option<DamageRect> {
    if !w.is_finite() || !h.is_finite() || w <= 0.0 || h <= 0.0 {
        return None;
    }
    let x0 = r.x().floor().clamp(0.0, w);
    let y0 = r.y().floor().clamp(0.0, h);
    let x1 = r.right().ceil().clamp(0.0, w);
    let y1 = r.bottom().ceil().clamp(0.0, h);
    if !(x1 > x0 && y1 > y0) {
        return None;
    }
    Some(DamageRect::new(
        x0 as i32,
        y0 as i32,
        (x1 - x0) as i32,
        (y1 - y0) as i32,
    ))
}

fn add_hover_damage(damage: &mut DamageSet, w: f32, h: f32, dialog_open: bool) {
    for r in hover_damage_rects(w, h, dialog_open) {
        if let Some(d) = damage_rect_clamped(r, w, h) {
            damage.add_rect(d);
        }
    }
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
    text.draw(
        &mut p,
        "Services",
        54.0,
        42.0,
        type_token(17.0),
        Color::WHITE,
    );
    text.draw(
        &mut p,
        "Crabby service manager",
        28.0,
        72.0,
        type_token(12.5),
        Color::WHITE.with_alpha(ink_alpha::STRONG),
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
    let title_max = (l.accent_btn.x() - l.content.x() - space_token(24.0)).max(80.0);
    text.draw(
        &mut p,
        &text.fit("Crabby Services", type_token(26.0), title_max),
        l.content.x(),
        44.0,
        type_token(26.0),
        pal.ink,
    );
    text.draw(
        &mut p,
        &text.fit(&sub, type_token(13.0), title_max),
        l.content.x(),
        66.0,
        type_token(13.0),
        pal.muted,
    );
    if app.demo {
        let bw = text.width("DEMO DATA", type_token(11.5)) + 20.0;
        let badge = Rect::new(
            l.content.x()
                + text.width(
                    &text.fit(&sub, type_token(13.0), title_max),
                    type_token(13.0),
                )
                + 14.0,
            50.0,
            bw,
            control_token(22.0),
        );
        if badge.right() < l.accent_btn.x() - space_token(8.0) {
            p.rounded_rect(
                badge,
                radius_token(11.0),
                warn(app).with_alpha(wash_alpha::BADGE),
            );
            p.border(
                badge,
                radius_token(11.0),
                stroke::HAIRLINE,
                warn(app).with_alpha(border_alpha::BADGE),
            );
            text.draw_center(
                &mut p,
                "DEMO DATA",
                badge.center().x,
                badge.center().y + 4.0,
                type_token(11.5),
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
            type_token(14.0),
            t.text_faint,
        );
    } else {
        text.draw(
            &mut p,
            &text.fit(&app.query, type_token(14.0), sr.width() - 52.0),
            sr.x() + 38.0,
            sr.center().y + 5.0,
            type_token(14.0),
            t.text,
        );
    }
    // Active filter summary beside search, fitted to the
    // content edge so a narrow window does not paint it
    // across the detail pane.
    let summary = format!("{} \u{b7} {} shown", app.filter.label(), app.visible_len());
    let summary_x = sr.right() + space_token(16.0);
    text.draw(
        &mut p,
        &text.fit(&summary, type_token(13.0), l.content.right() - summary_x),
        summary_x,
        sr.center().y + 5.0,
        type_token(13.0),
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
        l.accent_btn.x() - space_token(8.0),
        16.0,
        l.refresh_btn.right() - l.accent_btn.x() + space_token(16.0),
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
            type_token(13.0),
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
        type_token(13.0),
        pal.ink,
    );
}

fn draw_sidebar(app: &App, text: &Text, p: &mut Painter, l: &Layout) {
    let pal = app_palette(app.theme.kind);
    let white_a = Color::WHITE.with_alpha(ink_alpha::STRONG);
    text.draw(p, "FILTERS", 28.0, 112.0, type_token(12.0), white_a);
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
            type_token(14.0),
            fg,
        );
        text.draw_right(
            p,
            &app.filter_count(*filter).to_string(),
            r.right() - space_token(16.0),
            r.center().y + 5.0,
            type_token(13.0),
            if active { fg } else { white_a },
        );
    }
    // Backend mini-list pinned to the sidebar foot.
    let base = l.sidebar.bottom() - 92.0;
    text.draw(p, "BACKEND", 28.0, base, type_token(11.5), white_a);
    p.circle(
        Point::new(34.0, base + 18.0),
        4.5,
        if app.source_failed {
            warn(app)
        } else {
            good(app)
        },
    );
    text.draw(
        p,
        &text.fit(app.backend.label(), type_token(13.0), 200.0),
        48.0,
        base + 22.0,
        type_token(13.0),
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
            type_token(12.0),
            220.0,
        ),
        28.0,
        base + 44.0,
        type_token(12.0),
        white_a,
    );
    text.draw(
        p,
        "Actions always ask first",
        28.0,
        base + 64.0,
        type_token(12.0),
        white_a,
    );
}

/// Empty/error/loading overlay card (render-only forced;
/// error Refresh is the real refresh click target in pill).
fn state_card_rect(l: &Layout) -> Rect {
    Rect::new(
        l.content.center().x - panel_size::STATE_W / 2.0,
        300.0,
        panel_size::STATE_W,
        panel_size::STATE_H,
    )
}

fn draw_state(app: &App, text: &Text, p: &mut Painter, l: &Layout) {
    let pal = app_palette(app.theme.kind);
    let card = state_card_rect(l);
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
    text.draw_center(
        p,
        title,
        card.center().x,
        card.y() + 104.0,
        type_token(19.0),
        pal.ink,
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
    let is_error = !app.status.is_empty() && app.status_is_error;
    p.circle(
        Point::new(l.status_bar.x() + 20.0, l.status_bar.center().y),
        4.0,
        if is_error { t.danger } else { accent_fill(app) },
    );
    text.draw(
        p,
        &text.fit(
            &hint,
            type_token(13.0),
            l.status_bar.width() - space_token(48.0),
        ),
        l.status_bar.x() + 34.0,
        l.status_bar.center().y + 5.0,
        type_token(13.0),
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
        text.draw(
            p,
            &text.fit(label, type_token(12.0), r.width() - space_token(44.0)),
            r.x() + space_token(36.0),
            r.y() + 27.0,
            type_token(12.0),
            t.text_muted,
        );
        text.draw(
            p,
            &value.to_string(),
            r.x() + space_token(16.0),
            r.y() + 62.0,
            type_token(30.0),
            t.text,
        );
        let num_w = text.width(&value.to_string(), type_token(30.0));
        text.draw(
            p,
            &text.fit(
                sub,
                type_token(12.0),
                r.right() - space_token(8.0) - (r.x() + space_token(24.0) + num_w),
            ),
            r.x() + space_token(24.0) + num_w,
            r.y() + 62.0,
            type_token(12.0),
            t.text_muted,
        );
    }
}

fn draw_table(app: &App, text: &Text, p: &mut Painter, l: &Layout, vis: &[&Service]) {
    let t = &app.theme;
    panel(app, p, l.table, t.radius_lg);
    let pill_w = 96.0;
    let pill_x = l.table.right() - space_token(16.0) - 84.0 - pill_w;
    let startup_r = l.table.right() - space_token(16.0);
    let name_x = l.table.x() + space_token(16.0);
    let name_w = pill_x - name_x - 16.0;

    let hy = l.table.y() + header_h() / 2.0 + 5.0;
    text.draw(
        p,
        labels(app.locale).service,
        name_x,
        hy,
        type_token(13.0),
        t.text_muted,
    );
    text.draw(
        p,
        labels(app.locale).status,
        pill_x + 4.0,
        hy,
        type_token(13.0),
        t.text_muted,
    );
    text.draw_right(p, "Startup", startup_r, hy, type_token(13.0), t.text_muted);
    p.line(
        Point::new(l.table.x() + space_token(12.0), l.table.y() + header_h()),
        Point::new(
            l.table.right() - space_token(12.0),
            l.table.y() + header_h(),
        ),
        stroke::HAIRLINE,
        t.border,
    );

    if vis.is_empty() {
        let msg = if app.services.is_empty() {
            // Distinguish failed discovery from an authoritative
            // empty list; never render a blank explanation.
            let raw = if let Some(note) = app.source_failed.then_some(app.source_note.as_str()) {
                format!("Discovery failed or degraded: {note}")
            } else if app.source_note.trim().is_empty() {
                "No services discovered.".to_string()
            } else {
                app.source_note.clone()
            };
            text.fit(&raw, type_token(14.0), l.table.width() - space_token(48.0))
        } else if !app.query.is_empty() {
            "No services match your search and filter.".to_string()
        } else {
            "No services in this filter.".to_string()
        };
        text.draw_center(
            p,
            &msg,
            l.table.center().x,
            l.table.y() + header_h() + 48.0,
            type_token(14.0),
            t.text_muted,
        );
        return;
    }

    let page = page_size(l);
    let start = clamped_scroll(app.scroll, vis.len(), page);
    let rows_y = l.table.y() + header_h();
    p.push_clip(Rect::new(
        l.table.x() + 1.0,
        rows_y,
        l.table.width() - 2.0,
        l.table.height() - header_h() - 4.0,
    ));
    for (i, svc) in vis.iter().skip(start).take(page).enumerate() {
        let idx = start + i;
        let r = Rect::new(
            l.table.x() + 6.0,
            rows_y + 4.0 + i as f32 * row_h(),
            l.table.width() - space_token(12.0),
            row_h() - 2.0,
        );
        let selected = app
            .selected
            .as_deref()
            .is_some_and(|k| svc.identity_matches(k));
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
            &text.fit(&svc.name, type_token(14.0), name_w - 18.0),
            name_x + 16.0,
            r.y() + 20.0,
            type_token(14.0),
            t.text,
        );
        if !svc.description.is_empty() {
            text.draw(
                p,
                &text.fit(&svc.description, type_token(12.0), name_w - 18.0),
                name_x + 16.0,
                r.y() + 36.0,
                type_token(12.0),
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
            pill.x() + space_token(24.0),
            pill.center().y + 5.0,
            type_token(13.0),
            t.text,
        );

        text.draw_right(
            p,
            svc.startup.label(),
            startup_r,
            r.center().y + 5.0,
            type_token(13.0),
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
            l.table.right() - space_token(8.0),
            rows_y + 6.0,
            4.0,
            l.table.height() - header_h() - 12.0,
        );
        p.rounded_rect(track, 2.0, t.border.with_alpha(wash_alpha::TRACK));
        let thumb_h = (track.height() * page as f32 / vis.len() as f32).max(28.0);
        let max_scroll = vis.len() - page;
        let frac = start.min(max_scroll) as f32 / max_scroll as f32;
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

/// Dependency list for display: capped before joining, so a
/// hostile unit with 100k deps is not joined whole per frame;
/// the remainder is named, not silently dropped.
fn join_display_capped(v: &[String], cap: usize) -> String {
    if v.is_empty() {
        return "\u{2014}".to_string();
    }
    // Per-entry redaction/control-strip/cap: joining raw
    // entries let one credential-shaped or control-laden
    // dependency ride into the detail pane (fit() downstream
    // is a second line of defence, not the only one).
    let shown: Vec<String> = v.iter().take(cap).map(|s| terminal_line(s, 256)).collect();
    if v.len() > cap {
        format!("{} \u{2026} (+{} more)", shown.join(", "), v.len() - cap)
    } else {
        shown.join(", ")
    }
}

fn draw_detail(app: &App, text: &Text, p: &mut Painter, l: &Layout) {
    let t = &app.theme;
    panel(app, p, l.detail, t.radius_lg);
    let x = l.detail.x() + space_token(16.0);
    let inner_w = l.detail.width() - space_token(32.0);

    let Some(svc) = app.selected_service() else {
        text.draw(
            p,
            &text.fit(labels(app.locale).no_selection, type_token(16.0), inner_w),
            x,
            l.detail.y() + 36.0,
            type_token(16.0),
            t.text,
        );
        text.draw(
            p,
            &text.fit(
                "Select a service to see its details and controls.",
                type_token(13.0),
                inner_w,
            ),
            x,
            l.detail.y() + 60.0,
            type_token(13.0),
            t.text_muted,
        );
        return;
    };

    let color = state_color(app, svc.state);
    p.circle(Point::new(x + 5.0, l.detail.y() + 27.0), 5.0, color);
    text.draw(
        p,
        &text.fit(&svc.name, type_token(19.0), inner_w - 20.0),
        x + 18.0,
        l.detail.y() + 34.0,
        type_token(19.0),
        t.text,
    );
    text.draw(
        p,
        &text.fit(&svc.id, type_token(12.0), inner_w),
        x,
        l.detail.y() + 54.0,
        type_token(12.0),
        t.text_faint,
    );
    let mut y = l.detail.y() + 78.0;
    if !svc.description.is_empty() {
        for line in text.wrap(&svc.description, type_token(13.0), inner_w, 2) {
            text.draw(p, &line, x, y, type_token(13.0), t.text_muted);
            y += 18.0;
        }
        y += 4.0;
    }
    p.line(
        Point::new(x, y),
        Point::new(l.detail.right() - space_token(16.0), y),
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
        let dep = |v: &[String]| join_display_capped(v, 64);
        let mut at = 4.min(fields.len());
        for (label, v) in [
            ("Requires", &d.requires),
            ("Requisite", &d.requisite),
            ("BindsTo", &d.binds_to),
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
    let mut hidden_fields = 0usize;
    for (idx, (label, value)) in fields.iter().enumerate() {
        if y > btn_top - 30.0 {
            hidden_fields = fields.len() - idx;
            break;
        }
        text.draw(p, label, x, y, type_token(13.0), t.text_muted);
        let value = text.fit(value, type_token(13.0), inner_w - 108.0);
        text.draw_right(
            p,
            &value,
            l.detail.right() - space_token(16.0),
            y,
            type_token(13.0),
            t.text,
        );
        y += 18.0;
    }

    // A detail error with no room to render is hidden content
    // too; count it in the note below instead of dropping it.
    if app.detail_error.is_some() && y >= btn_top - 30.0 {
        hidden_fields += 1;
    }
    if hidden_fields > 0 {
        // Fields that do not fit are named as hidden, not
        // silently dropped (deps/exec were unreachable at
        // common window heights with no sign they existed).
        let ty = y.min(btn_top - 10.0);
        if ty > l.detail.y() + 90.0 {
            text.draw(
                p,
                &text.fit(
                    &format!(
                        "\u{2026} {hidden_fields} more detail field{} not shown (enlarge window)",
                        if hidden_fields == 1 { "" } else { "s" }
                    ),
                    type_token(12.0),
                    inner_w,
                ),
                x,
                ty,
                type_token(12.0),
                t.text_faint,
            );
            y = ty + 18.0;
        }
    }
    if let Some(err) = &app.detail_error {
        if y < btn_top - 30.0 {
            let msg = text.fit(
                &format!("Detail unavailable: {err}"),
                type_token(12.0),
                inner_w,
            );
            text.draw(p, &msg, x, y, type_token(12.0), t.text_muted);
            y += 18.0;
        }
    }
    // Guidance fills the detail column and sets expectations:
    // every control below asks first, nothing runs silently.
    if y < btn_top - 44.0 {
        p.line(
            Point::new(x, y + 2.0),
            Point::new(l.detail.right() - space_token(16.0), y + 2.0),
            stroke::HAIRLINE,
            t.border,
        );
        let note = if app.demo {
            "Demo data: controls show the confirmation flow only and never touch a real service."
        } else {
            state_guidance(svc.state)
        };
        for (i, line) in text
            .wrap(note, type_token(12.0), inner_w, 2)
            .iter()
            .enumerate()
        {
            text.draw(
                p,
                line,
                x,
                y + 22.0 + i as f32 * 16.0,
                type_token(12.0),
                t.text_muted,
            );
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
                t.border.with_alpha(if available {
                    255
                } else {
                    border_alpha::DISABLED
                }),
            );
        }
        let fg = if destructive && available {
            t.danger
        } else if available {
            t.text
        } else {
            t.text_faint
        };
        let label = text.fit(action.label(), type_token(14.0), r.width() - 36.0);
        let label_w = text.width(&label, type_token(14.0));
        let start_x = r.center().x - (label_w + 24.0) / 2.0;
        action_icon(p, *action, start_x + 7.0, r.center().y, fg);
        text.draw(
            p,
            &label,
            start_x + 24.0,
            r.center().y + 5.0,
            type_token(14.0),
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
    let secret = pending_has_secret(pending);
    let fits = !secret && confirm_dialog_fits_rendered(pending, w, h, text);
    if !fits {
        text.draw_center(
            p,
            &text.fit(
                if secret {
                    "Confirmation contains a credential that cannot be shown exactly: press Escape to cancel"
                } else if dialog_fits(w, h) {
                    "Confirmation text too long to show exactly: press Escape to cancel"
                } else {
                    "Window too small: enlarge to confirm, or press Escape to cancel"
                },
                type_token(13.0),
                w - 24.0,
            ),
            w / 2.0,
            24.0,
            type_token(13.0),
            Color::WHITE,
        );
    }

    let x = panel_r.x() + space_token(24.0);
    let inner_w = panel_r.width() - space_token(48.0);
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
        &text.fit(&title, type_token(19.0), inner_w - 44.0),
        x + 42.0,
        panel_r.y() + 46.0,
        type_token(19.0),
        t.text,
    );

    let mut y = panel_r.y() + 82.0;
    for line in text.wrap(&pending.consequence, type_token(14.0), inner_w, 3) {
        text.draw(p, &line, x, y, type_token(14.0), t.text_muted);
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
        &text.fit(
            &pending.command,
            type_token(13.0),
            inner_w - space_token(24.0),
        ),
        x + space_token(12.0),
        cmd_r.center().y + 5.0,
        type_token(13.0),
        t.text,
    );
    y = cmd_r.bottom() + space_token(28.0);
    text.draw(
        p,
        &text.fit(&pending.undo_note, type_token(13.0), inner_w),
        x,
        y,
        type_token(13.0),
        t.text_faint,
    );
    if !app.elevated {
        text.draw(
            p,
            "Administrator approval may be required.",
            x,
            y + 20.0,
            type_token(12.0),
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
        type_token(14.0),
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
        type_token(14.0),
        if destructive && fits {
            t.danger
        } else {
            app_palette(t.kind).on_accent
        },
    );
}

// ---------- input ----------
/// A press target, captured on MouseDown and re-derived on
/// MouseUp: activation requires press *and* release on the
/// same target, so dragging off a button (or a dialog opening
/// under the pointer between press and release) never fires.
#[derive(Clone, PartialEq, Eq, Debug)]
enum ClickTarget {
    /// Bound to the exact dialog incarnation: epoch +
    /// generation + identity key at press time must still
    /// match at release, so a press begun before this dialog
    /// armed (or against a previous one) never confirms it.
    DialogConfirm {
        epoch: u64,
        generation: u64,
        key: Option<String>,
    },
    DialogCancel {
        epoch: u64,
        generation: u64,
        key: Option<String>,
    },
    /// Bound to the selection/generation/epoch at press time:
    /// a selection or refresh change between press and
    /// release must not arm an action on a different service.
    Action {
        index: usize,
        epoch: u64,
        generation: u64,
        key: Option<String>,
    },
    Accent,
    Theme(usize),
    Refresh,
    Nav(usize),
    Row(String),
}

fn release_activates(pressed: Option<&ClickTarget>, released: Option<&ClickTarget>) -> bool {
    pressed.is_some() && pressed == released
}

/// A dialog-confirm press must *begin* after the dwell has
/// elapsed: pressing during the dwell and releasing after it
/// (or a press queued before the dialog was seen) is not a
/// reviewed confirmation.
fn press_after_dwell(
    target: &ClickTarget,
    press_time: Instant,
    pending_since: Option<Instant>,
) -> bool {
    match target {
        ClickTarget::DialogConfirm { .. } => {
            pending_since.is_some_and(|t| press_time.duration_since(t) >= CONFIRM_DWELL)
        }
        _ => true,
    }
}

/// Whether a recorded press is still aimed at the current
/// UI state. Any pending/selection/generation change since
/// the press invalidates it; the event loop clears stale
/// presses instead of letting them activate on release.
fn press_still_current(app: &App, target: &ClickTarget) -> bool {
    match target {
        ClickTarget::DialogConfirm {
            epoch,
            generation,
            key,
        }
        | ClickTarget::DialogCancel {
            epoch,
            generation,
            key,
        } => {
            app.gate.pending().is_some()
                && *epoch == app.pending_epoch
                && *generation == app.generation
                && *generation == app.pending_generation
                && key == &app.pending_key
                && key == &app.selected
        }
        ClickTarget::Action {
            epoch,
            generation,
            key,
            ..
        } => {
            app.gate.pending().is_none()
                && *epoch == app.pending_epoch
                && *generation == app.generation
                && key == &app.selected
        }
        _ => true,
    }
}

/// Focus/pointer leaving mid-gesture clears hover only.
/// Held Enter/Space suppression is *not* cleared: the key
/// may still be physically held (its release happens
/// outside the window and is never seen), and clearing
/// suppression here let the returning auto-repeat confirm
/// or re-request. Suppression clears on the actual key
/// release event.
fn note_focus_or_pointer_leave(app: &mut App) {
    app.hover = Point::new(-100.0, -100.0);
}

/// Exact hit test mirroring draw order (topmost first) and
/// drawn rects: row gaps, the scrollbar strip and table
/// margins are not row hits.
fn target_at(app: &App, x: f32, y: f32, w: f32, h: f32) -> Option<ClickTarget> {
    if !x.is_finite() || !y.is_finite() {
        return None;
    }
    let pt = Point::new(x, y);
    if app.gate.pending().is_some() {
        let (_, cancel, confirm) = dialog_layout(w, h);
        if confirm.contains(pt) {
            return Some(ClickTarget::DialogConfirm {
                epoch: app.pending_epoch,
                generation: app.generation,
                key: app.pending_key.clone(),
            });
        }
        if cancel.contains(pt) {
            return Some(ClickTarget::DialogCancel {
                epoch: app.pending_epoch,
                generation: app.generation,
                key: app.pending_key.clone(),
            });
        }
        return None;
    }
    let l = layout_content(w, h);
    // Forced-state overlay card is drawn over the content;
    // clicks must not fall through it to controls beneath.
    if app.ui_state != UiState::Normal && state_card_rect(&l).contains(pt) {
        return None;
    }
    // Action buttons are drawn last (topmost): in a small
    // window they overlap the chips/search area, and the
    // visible button must be the one that receives the click.
    // Buttons are only drawn with a selection; without one
    // this area is empty detail pane and must not be an
    // invisible click target.
    if app.selected_service().is_some() {
        for i in 0..Action::ALL.len() {
            if l.action_btns[i].contains(pt) {
                return Some(ClickTarget::Action {
                    index: i,
                    epoch: app.pending_epoch,
                    generation: app.generation,
                    key: app.selected.clone(),
                });
            }
        }
    }
    if l.accent_btn.contains(pt) {
        return Some(ClickTarget::Accent);
    }
    for i in 0..3 {
        if l.theme_btns[i].contains(pt) {
            return Some(ClickTarget::Theme(i));
        }
    }
    if l.refresh_btn.contains(pt) {
        return Some(ClickTarget::Refresh);
    }
    for i in 0..StateFilter::ALL.len() {
        if l.nav[i].contains(pt) {
            return Some(ClickTarget::Nav(i));
        }
    }
    if l.table.contains(pt) {
        let page = page_size(&l);
        let vis = app.visible();
        // Same clamped start draw_table used, so the clicked
        // row is the row drawn under the pointer.
        let start = clamped_scroll(app.scroll, vis.len(), page);
        let rows_y = l.table.y() + header_h();
        for i in 0..page {
            let r = Rect::new(
                l.table.x() + 6.0,
                rows_y + 4.0 + i as f32 * row_h(),
                l.table.width() - space_token(12.0),
                row_h() - 2.0,
            );
            if r.contains(pt) {
                return vis
                    .get(start + i)
                    .map(|svc| ClickTarget::Row(svc.identity_key()));
            }
        }
    }
    None
}

fn activate(app: &mut App, text: &Text, target: ClickTarget, w: f32, h: f32) {
    match target {
        ClickTarget::DialogConfirm { .. } => app.confirm(text, w, h),
        ClickTarget::DialogCancel { .. } => app.cancel_pending(),
        ClickTarget::Action { index, .. } => {
            if let Some(action) = Action::ALL.get(index) {
                app.request(*action);
            }
        }
        ClickTarget::Accent => {
            app.accent = app.accent.next();
            app.theme = services_theme(app.theme.kind, app.accent);
            app.set_status(format!("Accent: {}", app.accent.name()), false);
        }
        ClickTarget::Theme(i) => {
            let kind = [ThemeKind::Light, ThemeKind::Dark, ThemeKind::Glass][i];
            app.theme = services_theme(kind, app.accent);
            // An explicit click is the one theme change that
            // persists (CLI/env themes do not).
            app.theme_choice = Some(match kind {
                ThemeKind::Light => ThemeChoice::Light,
                ThemeKind::Dark => ThemeChoice::Dark,
                ThemeKind::Glass => ThemeChoice::Glass,
            });
            app.persist();
        }
        ClickTarget::Refresh => {
            app.refresh();
            let degraded = !app.demo && app.source_failed;
            let msg = app.refresh_status();
            app.set_status(msg, degraded);
        }
        ClickTarget::Nav(i) => {
            if let Some(filter) = StateFilter::ALL.get(i) {
                app.filter = *filter;
                app.scroll = 0;
                app.persist();
            }
        }
        ClickTarget::Row(key) => {
            // The row must still exist at release time.
            if app.services.iter().any(|svc| svc.identity_key() == key) {
                app.select(&key);
            }
        }
    }
}

/// Press+release at one point (synthetic click for tests;
/// the live loop records press and release separately).
#[cfg(test)]
fn click(app: &mut App, text: &Text, x: f32, y: f32, w: f32, h: f32) {
    // A click that lands after expiry was aimed at the dialog:
    // consume it instead of falling through to the UI beneath.
    if app.expire_pending(Instant::now()) {
        return;
    }
    if let Some(target) = target_at(app, x, y, w, h) {
        activate(app, text, target, w, h);
    }
}

/// Chord guard: plain keys only for navigation/activation.
/// Ctrl/Cmd/Alt+Enter must not confirm, Alt+Escape must not
/// cancel, Cmd+Backspace must not edit the search, etc.
/// Shift+Tab (reverse focus) and Ctrl/Cmd+R (refresh, no
/// Alt/Shift) are the only modified keys honoured.
fn chord_allows(key: Key, modifiers: platform::Modifiers) -> bool {
    let plain = !modifiers.ctrl && !modifiers.alt && !modifiers.meta;
    match key {
        Key::Tab => plain,
        Key::Char('r') => modifiers.primary() && !modifiers.alt && !modifiers.shift,
        _ => plain && !modifiers.shift,
    }
}

fn mouse_modifiers_clean(modifiers: platform::Modifiers) -> bool {
    !modifiers.ctrl && !modifiers.alt && !modifiers.meta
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
            terminal_line(&d.source_note, 256),
            c.total,
            c.running,
            c.stopped,
            c.failed,
            c.enabled
        ));
        out.push_str(&format!(
            "{:<36} {:<10} {:<10} {}\n",
            "SERVICE", "STATUS", "STARTUP", "DESCRIPTION"
        ));
        for s in d.services.iter().take(40) {
            out.push_str(&format!(
                "{:<36} {:<10} {:<10} {}\n",
                terminal_line(&s.id, 36),
                s.state.label(),
                s.startup.label(),
                terminal_line(&s.description, 60)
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
            "crabby-services: discovery failed or degraded: {}; \
             {} above may be empty or incomplete",
            terminal_line(note, 256),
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
                    format!(": {}", terminal_line(&app.status, 256))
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
        eprintln!("{}", terminal_line(&e, 512));
        return 1;
    }
    emit_stdout(&format!(
        "rendered {} ({w}x{h})\n",
        terminal_line(path, 256)
    ))
    .unwrap_or(0)
}

fn main() {
    let argv = match utf8_args(std::env::args_os().skip(1)) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("crabby-services: {}", terminal_line(&e, 256));
            std::process::exit(2);
        }
    };
    // Strict argv caps before parsing: no unbounded argument
    // (or argument count) reaches the parser or an echo.
    if argv.len() > 64 || argv.iter().any(|a| a.len() > 4096) {
        eprintln!("crabby-services: too many or too long arguments");
        std::process::exit(2);
    }
    let args = match parse_args(argv.into_iter()) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("crabby-services: {}", terminal_line(&e, 256));
            std::process::exit(2);
        }
    };
    if args
        .render
        .as_deref()
        .is_some_and(|p| p.is_empty() || p.chars().any(|c| c.is_control() || is_format_char(c)))
        || args.detail.as_deref().is_some_and(|d| {
            d.len() > 512 || d.chars().any(|c| c.is_control() || is_format_char(c))
        })
        || args.state.as_deref().is_some_and(|st| st.len() > 64)
    {
        eprintln!("crabby-services: invalid argument value (too long or contains controls)");
        std::process::exit(2);
    }
    if args.help {
        std::process::exit(emit_stdout(HELP).unwrap_or(0));
    }
    // Parse env exactly once, strictly: present-but-empty,
    // non-UTF-8, or invalid is a usage error (exit 2).
    let env_render = match env_render_path(std::env::var_os("CRABBY_SERVICES_RENDER")) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("crabby-services: {}", terminal_line(&e, 256));
            std::process::exit(2);
        }
    };
    let env_theme_choice = match env_theme(std::env::var_os("CRABBY_SERVICES_THEME")) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("crabby-services: {}", terminal_line(&e, 256));
            std::process::exit(2);
        }
    };
    let env_locale_choice = match env_locale(std::env::var_os("CRABBY_SERVICES_LOCALE")) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("crabby-services: {}", terminal_line(&e, 256));
            std::process::exit(2);
        }
    };
    let env_accent_choice = match env_accent(std::env::var_os("CRABBY_SERVICES_ACCENT")) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("crabby-services: {}", terminal_line(&e, 256));
            std::process::exit(2);
        }
    };
    let env_state = match env_ui_state(std::env::var_os("CRABBY_SERVICES_STATE")) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("crabby-services: {}", terminal_line(&e, 256));
            std::process::exit(2);
        }
    };
    let env_size = match env_render_size(std::env::var_os("CRABBY_SERVICES_RENDER_SIZE")) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("crabby-services: {}", terminal_line(&e, 256));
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
        eprintln!("crabby-services: {}", terminal_line(&e, 256));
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
                "crabby-services: discovery failed or degraded: {}; \
                 CSV above may be empty or incomplete",
                terminal_line(note, 256)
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
                "{:?} not found in a degraded listing ({}); absence is unproven",
                terminal_line(id, 128),
                terminal_line(degraded.as_deref().unwrap_or_default(), 256)
            )),
            [] => service_detail(d.backend, id),
            _ => Err(format!(
                "{:?} matches {} discovered services (same label in multiple domains); \
                 pick the exact job from the service list",
                terminal_line(id, 128),
                matches.len()
            )),
        };
        match detail_result {
            Ok(det) => {
                let out = format!(
                    "{} \u{2014} {}\nstate {}/{} startup {} exec {}\nrequires: {}\nwants: {}\nafter: {}\nbefore: {}\nconflicts: {}\n",
                    terminal_line(&det.id, 256),
                    terminal_line(&det.description, 512),
                    terminal_line(&det.active_state, 64),
                    terminal_line(&det.sub_state, 64),
                    terminal_line(&det.unit_file_state, 64),
                    terminal_line(&det.exec_start, 1024),
                    join_capped(&det.requires, 64),
                    join_capped(&det.wants, 64),
                    join_capped(&det.after, 64),
                    join_capped(&det.before, 64),
                    join_capped(&det.conflicts, 64)
                );
                if let Some(code) = emit_stdout(&out) {
                    std::process::exit(code);
                }
                if let Some(note) = degraded {
                    eprintln!(
                        "crabby-services: discovery degraded: {}; detail above may be incomplete",
                        terminal_line(note, 256)
                    );
                    std::process::exit(1);
                }
                std::process::exit(0);
            }
            Err(e) => {
                eprintln!("crabby-services: {}", terminal_line(&e, 512));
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
            app.source_failed = false;
            app.generation = app.generation.wrapping_add(1);
        }
        Some(other) => {
            eprintln!(
                "crabby-services: unknown --state {:?}",
                terminal_line(other, 64)
            );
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
            eprintln!("crabby-services: {}", terminal_line(&e.to_string(), 256));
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
    let mut pressed_target: Option<(ClickTarget, Instant)> = None;
    loop {
        if pressed_target
            .as_ref()
            .is_some_and(|(t, _)| !press_still_current(&app, t))
        {
            pressed_target = None;
        }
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
            // Cover every fading element, not just the last
            // two pointer points: a fast A->B->C move left
            // A's fade stuck at a stale alpha.
            add_hover_damage(
                &mut damage,
                w as f32,
                h as f32,
                app.gate.pending().is_some(),
            );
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
                pressed_target = None;
                pending.request_full();
            }
            Some(Event::PointerLeave) | Some(Event::Focus(false)) => {
                // No stuck hover or press state when the
                // pointer/focus leaves mid-gesture — but held
                // Enter/Space suppression survives (see
                // note_focus_or_pointer_leave).
                note_focus_or_pointer_leave(&mut app);
                pressed_target = None;
                add_hover_damage(
                    &mut damage,
                    w as f32,
                    h as f32,
                    app.gate.pending().is_some(),
                );
                pending.invalidate_region();
            }
            Some(Event::MouseMove { x, y, .. }) => {
                app.hover = Point::new(x as f32, y as f32);
                // Also while the dialog is armed: its Cancel
                // hover fill otherwise never repainted.
                add_hover_damage(
                    &mut damage,
                    w as f32,
                    h as f32,
                    app.gate.pending().is_some(),
                );
                pending.invalidate_region();
            }
            Some(Event::MouseDown {
                x,
                y,
                button: MouseButton::Left,
                modifiers,
            }) => {
                // Press only records the target; activation is
                // on release over the same target. Modified
                // clicks (Ctrl/Cmd/Alt) never activate.
                pressed_target = None;
                if app.swallow_next_input {
                    app.swallow_next_input = false;
                } else if mouse_modifiers_clean(modifiers) && !app.expire_pending(Instant::now()) {
                    pressed_target = target_at(&app, x as f32, y as f32, w as f32, h as f32)
                        .map(|t| (t, Instant::now()));
                }
            }
            Some(Event::MouseDown { .. }) => {
                pressed_target = None;
            }
            Some(Event::MouseUp {
                x,
                y,
                button: MouseButton::Left,
                modifiers,
            }) => {
                let pressed = pressed_target.take();
                if app.swallow_next_input {
                    app.swallow_next_input = false;
                } else if mouse_modifiers_clean(modifiers) && !app.expire_pending(Instant::now()) {
                    let released = target_at(&app, x as f32, y as f32, w as f32, h as f32);
                    let (pressed_target_ref, press_time) = match &pressed {
                        Some((t, at)) => (Some(t), Some(*at)),
                        None => (None, None),
                    };
                    if release_activates(pressed_target_ref, released.as_ref())
                        && pressed_target_ref.is_some_and(|t| press_still_current(&app, t))
                        && released.as_ref().is_some_and(|t| {
                            press_time.is_some_and(|at| press_after_dwell(t, at, app.pending_since))
                        })
                    {
                        if let Some(target) = released {
                            activate(&mut app, &text, target, w as f32, h as f32);
                        }
                    }
                    pending.request_full();
                }
            }
            Some(Event::MouseUp { .. }) => {
                pressed_target = None;
            }
            Some(Event::Wheel {
                delta_y, modifiers, ..
            }) => {
                pressed_target = None;
                if app.swallow_next_input {
                    app.swallow_next_input = false;
                } else if mouse_modifiers_clean(modifiers)
                    && !app.expire_pending(Instant::now())
                    && app.gate.pending().is_none()
                {
                    let page = page_size(&layout_content(w as f32, h as f32));
                    let n = app.visible_len();
                    app.scroll = wheel_scroll(app.scroll, delta_y, n, page);
                    pending.request_full();
                }
            }
            Some(Event::Text(s)) => {
                pressed_target = None;
                if app.swallow_next_input {
                    app.swallow_next_input = false;
                } else if !app.expire_pending(Instant::now()) && app.gate.pending().is_none() {
                    // Cap before appending: a huge text event
                    // must not allocate into the query whole;
                    // control/format chars are dropped so the
                    // shown query is the matched query.
                    let room = 200usize.saturating_sub(app.query.chars().count());
                    let added = sanitize_query_text(&s, room);
                    if !added.is_empty() {
                        app.query.push_str(&added);
                        app.scroll = 0;
                        app.persist();
                    }
                    pending.request_full();
                }
            }
            Some(Event::Key {
                key: Key::Space,
                pressed: false,
                ..
            }) => {
                app.space_down = false;
                app.space_suppressed = false;
            }
            Some(Event::Key {
                key: Key::Enter,
                pressed: false,
                ..
            }) => {
                app.enter_down = false;
                app.enter_suppressed = false;
                // A release is not an activating input aimed
                // at the expired dialog; the next press is a
                // fresh, deliberate one.
                app.swallow_next_input = false;
            }
            Some(Event::Key {
                key,
                pressed: true,
                modifiers,
            }) => {
                // A keyboard change invalidates any recorded
                // mouse press (selection/pending may move).
                pressed_target = None;
                if key == Key::Enter {
                    app.enter_down = true;
                }
                if key == Key::Space {
                    app.space_down = true;
                }
                let chord_ok = chord_allows(key, modifiers);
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
                        _ if !chord_ok => {}
                        Key::Enter if app.enter_suppressed => {
                            app.set_status(
                                "Release Enter, then press it again to confirm".into(),
                                true,
                            );
                        }
                        Key::Enter => app.confirm(&text, w as f32, h as f32),
                        Key::Escape => app.cancel_pending(),
                        _ => {}
                    }
                } else {
                    let page = page_size(&layout_content(w as f32, h as f32));
                    match key {
                        _ if !chord_ok => {}
                        Key::Escape => {
                            app.query.clear();
                            app.filter = StateFilter::All;
                            app.scroll = 0;
                            app.focus_action = None;
                            app.persist();
                        }
                        Key::Backspace => {
                            app.query.pop();
                            app.scroll = 0;
                            app.persist();
                        }
                        Key::Down => app.move_selection(1, page),
                        Key::Up => app.move_selection(-1, page),
                        Key::PageDown => {
                            app.move_selection(page.min(i32::MAX as usize) as i32, page)
                        }
                        Key::PageUp => {
                            app.move_selection(-(page.min(i32::MAX as usize) as i32), page)
                        }
                        Key::Delete => {
                            // Search-safe Delete: edits the query
                            // only, never a service. (No text
                            // cursor model, so it clears.)
                            if !app.query.is_empty() {
                                app.query.clear();
                                app.scroll = 0;
                                app.persist();
                            }
                        }
                        Key::Tab => {
                            let n = Action::ALL.len();
                            app.focus_action = Some(match app.focus_action {
                                None => 0,
                                Some(i) if modifiers.shift => (i + n - 1) % n,
                                Some(i) => (i + 1) % n,
                            });
                            if let Some(i) = app.focus_action {
                                let target = app
                                    .selected_service()
                                    .map(|svc| svc.id.clone())
                                    .unwrap_or_else(|| "no service".into());
                                app.set_status(
                                    format!(
                                        "Focused action: {} on {} (Enter to request, confirmation still required)",
                                        Action::ALL[i].label(),
                                        target
                                    ),
                                    false,
                                );
                            }
                        }
                        Key::Enter | Key::Space => {
                            if key == Key::Space && app.space_suppressed {
                                app.set_status(
                                    "Release Space, then press it again to request".into(),
                                    true,
                                );
                            } else if key == Key::Enter && app.enter_suppressed {
                                app.set_status(
                                    "Release Enter, then press it again to request".into(),
                                    true,
                                );
                            } else if let Some(i) = app.focus_action {
                                app.request(Action::ALL[i]);
                            }
                        }
                        Key::F(5) => {
                            app.refresh();
                            let degraded = !app.demo && app.source_failed;
                            let msg = app.refresh_status();
                            app.set_status(msg, degraded);
                        }
                        Key::Char('r') if modifiers.primary() => {
                            app.refresh();
                            let degraded = !app.demo && app.source_failed;
                            let msg = app.refresh_status();
                            app.set_status(msg, degraded);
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
        assert_eq!(app.visible_len(), total);
        app.filter = StateFilter::Failed;
        assert_eq!(app.visible_len(), app.counts().failed);
        app.filter = StateFilter::All;
        app.query = "zzz-no-such-service".into();
        assert!(app.visible().is_empty());
        app.query.clear();
        app.generation = app.generation.wrapping_add(1);
        assert_eq!(app.visible_len(), total);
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
    fn type_token_offset_preserves_nominal() {
        use crabby_suite_ui::type_scale as ts;
        // Pixel-identical to the literals at every density:
        // type_token returns the nominal size (density scaling
        // happens inside Text::width/draw).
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
        // Invalid sizes fail closed to zero.
        assert_eq!(type_token(f32::NAN), 0.0);
        assert_eq!(type_token(f32::INFINITY), 0.0);
        assert_eq!(type_token(0.0), 0.0);
        assert_eq!(type_token(-13.0), 0.0);
    }

    #[test]
    fn space_token_offset_preserves_nominal_and_scales() {
        // Padding slider clamps at 60..=160, so build the
        // 200%/50% equivalents by scaling the space tokens
        // of the default metrics directly.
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
        // Padding-200 equivalent doubles, 50 halves, token
        // and offset together.
        assert_eq!(crabby_suite_ui::space_token_with(at(2.0), 18.0), 36.0);
        assert_eq!(crabby_suite_ui::space_token_with(at(2.0), 48.0), 96.0);
        assert_eq!(crabby_suite_ui::space_token_with(at(0.5), 18.0), 9.0);
        assert_eq!(crabby_suite_ui::space_token_with(at(0.5), 48.0), 24.0);
        assert_eq!(crabby_suite_ui::space_token_with(at(1.0), 0.0), 0.0);
        assert_eq!(crabby_suite_ui::space_token_with(at(1.0), -8.0), 0.0);
        assert_eq!(crabby_suite_ui::space_token_with(at(1.0), f32::NAN), 0.0);
    }

    #[test]
    fn border_ink_alpha_levels_pinned() {
        assert_eq!(ink_alpha::STRONG, 200);
        assert_eq!(border_alpha::BADGE, 180);
        assert_eq!(border_alpha::DISABLED, 110);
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

#[cfg(test)]
mod services_audit_tests {
    use super::*;

    fn text() -> Text {
        Text {
            font: None,
            cache: RefCell::new(HashMap::new()),
        }
    }

    #[test]
    fn fit_and_wrap_fail_closed_and_mark_truncation() {
        let t = text();
        assert_eq!(t.fit("hello", 10.0, f32::NAN), "");
        assert_eq!(t.fit("hello", 10.0, -5.0), "");
        assert_eq!(t.fit("hello", 10.0, 1.0), "");
        assert!(t.wrap("one two", 10.0, 40.0, 0).is_empty());
        assert!(t.wrap("one two", 10.0, f32::NAN, 2).is_empty());
        // Dropped tail is marked, not silent.
        let lines = t.wrap("one two three four", 10.0, 40.0, 2);
        assert_eq!(lines.len(), 2);
        assert!(lines[1].ends_with('\u{2026}'), "{lines:?}");
        // A word wider than the panel is fitted on every line.
        let lines = t.wrap("abcdefghij kl", 10.0, 30.0, 3);
        assert!(lines.iter().all(|l| t.width(l, 10.0) <= 30.0), "{lines:?}");
        assert!(lines[0].ends_with('\u{2026}'), "{lines:?}");
        // Exact fit gains no spurious ellipsis.
        assert_eq!(
            t.wrap("one two", 10.0, 40.0, 1),
            vec!["one two".to_string()]
        );
    }

    #[test]
    fn terminal_and_query_sanitizers_strip_controls() {
        let out = terminal_line("a\u{1b}[31m\nb\u{202e}c", 100);
        assert!(!out.contains('\u{1b}') && !out.contains('\n') && !out.contains('\u{202e}'));
        assert_eq!(terminal_line("abcdef", 3), "abc\u{2026}");
        assert_eq!(sanitize_query_text("a\nb\u{200b}c", 10), "abc");
        assert_eq!(sanitize_query_text("abc", 1), "a");
        let joined = join_capped(&["a\nb".into(), "c".into(), "d".into()], 2);
        assert!(
            joined.contains("+1 more") && !joined.contains('\n'),
            "{joined}"
        );
    }

    #[test]
    fn selected_encoding_empty_and_overlong_refused() {
        assert_eq!(encode_selected_for_prefs(Some("")), None);
        assert_eq!(encode_selected_for_prefs(Some(&"a".repeat(300))), None);
        assert_eq!(decode_selected_from_prefs(Some("")), None);
        assert_eq!(decode_selected_from_prefs(Some("crabby-sel2:")), None);
    }

    #[test]
    fn scroll_clamp_and_wheel_hostile_delta() {
        assert_eq!(clamped_scroll(99, 10, 3), 7);
        assert_eq!(clamped_scroll(2, 10, 3), 2);
        assert_eq!(clamped_scroll(5, 0, 3), 0);
        assert_eq!(wheel_scroll(99, f32::NAN, 10, 3), 7);
        assert_eq!(wheel_scroll(0, f32::INFINITY, 10, 3), 0);
        assert_eq!(wheel_scroll(0, 1e9, 10, 3), 7);
        assert_eq!(wheel_scroll(7, -1e9, 10, 3), 0);
    }

    #[test]
    fn demo_refresh_keeps_detail_and_clears_stale_error() {
        let mut app = App::new(theme_from(ThemeChoice::Dark), true, None);
        assert!(app.detail.is_some());
        app.detail_error = Some("stale".into());
        app.refresh();
        assert!(app.detail.is_some(), "demo detail dropped on refresh");
        assert!(app.detail_error.is_none());
        app.selected = None;
        app.detail_error = Some("stale".into());
        app.refresh();
        assert!(app.detail.is_none() && app.detail_error.is_none());
    }

    #[test]
    fn invisible_action_buttons_are_not_click_targets() {
        let mut app = App::new(theme_from(ThemeChoice::Dark), true, None);
        app.selected = None;
        app.detail = None;
        app.set_status("keep".into(), false);
        let l = layout_content(1100.0, 720.0);
        let c = l.action_btns[0].center();
        click(&mut app, &text(), c.x, c.y, 1100.0, 720.0);
        assert_eq!(app.status, "keep");
        assert!(app.gate.pending().is_none());
        // With a selection the same button is live (demo refusal).
        let mut app = App::new(theme_from(ThemeChoice::Dark), true, None);
        click(&mut app, &text(), c.x, c.y, 1100.0, 720.0);
        assert!(app.status.contains("Demo data") && app.status_is_error);
    }

    #[test]
    fn move_selection_from_hidden_selection_lands_on_edge_row() {
        let mut app = App::new(theme_from(ThemeChoice::Dark), true, None);
        app.filter = StateFilter::Running;
        let first = app.visible().first().unwrap().identity_key();
        let last = app.visible().last().unwrap().identity_key();
        let hidden = app
            .services
            .iter()
            .find(|s| s.state == ServiceState::Failed)
            .unwrap()
            .identity_key();
        app.selected = Some(hidden.clone());
        app.move_selection(1, 10);
        assert_eq!(app.selected.as_deref(), Some(first.as_str()));
        app.selected = Some(hidden);
        app.move_selection(-1, 10);
        assert_eq!(app.selected.as_deref(), Some(last.as_str()));
    }

    #[test]
    fn reselect_same_row_is_noop() {
        let mut app = App::new(theme_from(ThemeChoice::Dark), true, None);
        let key = app.selected.clone().unwrap();
        app.detail = Some(demo_detail("sentinel"));
        app.set_status("keep".into(), false);
        app.select(&key);
        assert_eq!(app.detail.as_ref().unwrap().id, "sentinel");
        assert_eq!(app.status, "keep");
    }

    #[test]
    fn pending_without_arm_time_expires_closed() {
        let mut app = App::new(theme_from(ThemeChoice::Dark), true, None);
        let key = app
            .services
            .iter()
            .find(|s| s.state.is_running())
            .unwrap()
            .identity_key();
        app.select(&key);
        app.demo = false;
        for svc in &mut app.services {
            svc.load_state = "loaded".into();
        }
        app.request(Action::Stop);
        assert!(app.gate.pending().is_some());
        app.pending_since = None;
        assert!(app.expire_pending(Instant::now()));
        assert!(app.gate.pending().is_none() && app.status_is_error);
    }

    #[test]
    fn status_severity_tracked_and_persist_recovery_clears() {
        let mut app = App::new(theme_from(ThemeChoice::Dark), true, None);
        app.set_status("0 failed services".into(), false);
        assert!(!app.status_is_error);
        app.persist_error_shown = true;
        app.set_status("Could not save preferences: boom".into(), true);
        app.note_persist_success();
        assert!(app.status.is_empty() && !app.status_is_error);
        assert!(!app.persist_error_shown);
    }

    #[test]
    fn hover_damage_covers_table_and_dialog_buttons() {
        let rects = hover_damage_rects(1100.0, 720.0, true);
        let l = layout_content(1100.0, 720.0);
        assert!(rects.iter().any(|r| r.width() >= l.table.width()));
        let (_, cancel, confirm) = dialog_layout(1100.0, 720.0);
        for btn in [cancel, confirm] {
            assert!(
                rects.iter().any(|r| r.x() == btn.x()
                    && r.y() == btn.y()
                    && r.width() == btn.width()
                    && r.height() == btn.height()),
                "dialog button not in hover damage"
            );
        }
        let (panel, cancel, _) = dialog_layout(320.0, 240.0);
        assert!(panel.width() >= 0.0 && panel.bottom() <= 240.0);
        assert!(cancel.bottom() <= 240.0);
    }

    #[test]
    fn derived_visible_indices_match_filter() {
        let mut app = App::new(theme_from(ThemeChoice::Dark), true, None);
        app.query = "demo".into();
        let got: Vec<String> = app.visible().iter().map(|s| s.id.clone()).collect();
        let want: Vec<String> = filter_services(&app.services, "demo", StateFilter::All)
            .iter()
            .map(|s| s.id.clone())
            .collect();
        assert_eq!(got, want);
        assert!(!got.is_empty());
    }
}

#[cfg(test)]
mod services_depth2_tests {
    use super::*;

    fn text() -> Text {
        Text {
            font: None,
            cache: RefCell::new(HashMap::new()),
        }
    }

    #[test]
    fn redact_auth_schemes_and_bearer_equals() {
        for (input, secret) in [
            ("Authorization: Basic dXNlcjpwYXNz", "dXNlcjpwYXNz"),
            ("Authorization: Bearer abc123.token-xyz", "abc123"),
            ("Bearer abc123token", "abc123token"),
            ("bearer=abc123token", "abc123token"),
            ("--bearer abc123token", "abc123token"),
            (
                "Authorization: Digest username=\"u1\", response=\"abc123\", nonce=\"n1\"",
                "abc123",
            ),
        ] {
            let out = redact_secrets(input);
            assert!(!out.contains(secret), "{input} -> {out}");
            assert!(out.contains("[redacted]"), "{input} -> {out}");
        }
        // Prose is not a credential.
        assert_eq!(redact_secrets("bearer of news"), "bearer of news");
        assert_eq!(redact_secrets("monkey=banana"), "monkey=banana");
        assert_eq!(redact_secrets("author=alice"), "author=alice");
    }

    #[test]
    fn redact_quoted_escaped_percent_and_fullwidth_keys() {
        for input in [
            "\"password\": \"hunter2\"",
            "'api_key'='hunter2'",
            "\\\"password\\\":\\\"hunter2\\\"",
            "password=\\\"hunter 2\\\"",
            "pass%77ord=hunter2",
            "%70assword=hunter2",
            "pass%2577ord=hunter2",
            "password%3Dhunter2",
            "api%2dkey=hunter2",
            "--password hunter2",
            "--api-key=\"hunter 2\"",
            "ｐａｓｓｗｏｒｄ＝hunter2",
            "https://user:hunter2@example.com/x",
            "Cookie: session=abc123; theme=dark",
            "token: hunter2",
        ] {
            let out = redact_secrets(input);
            assert!(
                !out.contains("hunter") && !out.contains("abc123"),
                "{input} -> {out}"
            );
        }
    }

    #[test]
    fn redact_before_cap_straddling_secret() {
        // Value straddles the terminal cap: no visible half.
        let input = format!("{} password=hunter2secret", "a".repeat(20));
        let out = terminal_line(&input, 28);
        assert!(!out.contains("hunt"), "{out}");
        // Same for pixel-fit truncation.
        let fitted = text().fit("svc password=hunter2secret", 10.0, 70.0);
        assert!(!fitted.contains("hunt"), "{fitted}");
        let wrapped = text().wrap("svc password=hunter2secret tail", 10.0, 60.0, 2);
        assert!(wrapped.iter().all(|l| !l.contains("hunt")), "{wrapped:?}");
        // Token shapes.
        assert!(
            !redact_secrets("jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sigpart").contains("eyJ")
        );
    }

    #[test]
    fn status_stored_redacted_and_capped() {
        let mut app = App::new(theme_from(ThemeChoice::Dark), true, None);
        app.set_status(format!("failed: --token=abc123 {}", "x".repeat(900)), true);
        assert!(!app.status.contains("abc123"), "{}", app.status);
        assert!(app.status.chars().count() <= 513);
        assert!(!contains_secret("ordinary status"));
        assert!(contains_secret("password=hunter2"));
    }

    fn pending(command: &str) -> PendingAction {
        PendingAction {
            backend: Backend::Systemd,
            launchd_domain: None,
            action: Action::Stop,
            service_id: "demo.service".into(),
            command: command.into(),
            consequence: "It will stop.".into(),
            undo_note: "Undo: start it.".into(),
            armed_state: ServiceState::Running,
            armed_startup: Startup::Enabled,
            armed_main_pid: None,
        }
    }

    #[test]
    fn secret_pending_is_cancel_only_and_dialog_vertical_gate() {
        assert!(pending_has_secret(&pending(
            "systemctl stop x --password=hunter2"
        )));
        assert!(!pending_has_secret(&pending("systemctl stop demo.service")));
        let width = |s: &str, _size: f32| s.len() as f32 * 4.0;
        assert!(confirm_dialog_fits(
            &pending("systemctl stop demo.service"),
            1180.0,
            760.0,
            &width
        ));
        assert!(!confirm_dialog_fits(
            &pending("systemctl stop demo.service"),
            1180.0,
            300.0,
            &width
        ));
        assert!(!confirm_dialog_fits(
            &pending(&"x".repeat(3000)),
            1180.0,
            760.0,
            &width
        ));
    }

    #[test]
    fn confirm_dwell_and_generation_binding() {
        let mut app = App::new(theme_from(ThemeChoice::Dark), true, None);
        let key = app
            .services
            .iter()
            .find(|s| s.state.is_running())
            .unwrap()
            .identity_key();
        app.select(&key);
        app.demo = false;
        for svc in &mut app.services {
            svc.load_state = "loaded".into();
        }
        app.request(Action::Stop);
        assert!(app.gate.pending().is_some());
        // Immediate confirm is refused by the dwell gate.
        app.confirm(&text(), 1180.0, 760.0);
        assert!(app.gate.pending().is_some());
        assert!(app.status.contains("review"), "{}", app.status);
        // A refresh generation change disarms instead of acting.
        app.pending_since = Some(Instant::now() - Duration::from_secs(2));
        app.generation = app.generation.wrapping_add(1);
        app.confirm(&text(), 1180.0, 760.0);
        assert!(app.gate.pending().is_none());
        assert!(app.status.contains("changed"), "{}", app.status);
    }

    #[test]
    fn press_release_same_target_and_exact_row_hits() {
        let a = ClickTarget::Row("a".into());
        let b = ClickTarget::Row("b".into());
        assert!(release_activates(Some(&a), Some(&a)));
        assert!(!release_activates(Some(&a), Some(&b)));
        assert!(!release_activates(None, Some(&a)));
        let confirm_t = ClickTarget::DialogConfirm {
            epoch: 1,
            generation: 2,
            key: Some("a.service".into()),
        };
        let cancel_t = ClickTarget::DialogCancel {
            epoch: 1,
            generation: 2,
            key: Some("a.service".into()),
        };
        assert!(!release_activates(Some(&confirm_t), Some(&cancel_t)));
        // Same button, different epoch (previous dialog): no.
        let stale_t = ClickTarget::DialogConfirm {
            epoch: 0,
            generation: 2,
            key: Some("a.service".into()),
        };
        assert!(!release_activates(Some(&stale_t), Some(&confirm_t)));
        let app = App::new(theme_from(ThemeChoice::Dark), true, None);
        let l = layout_content(1100.0, 720.0);
        let rows_y = l.table.y() + header_h();
        let x = l.table.x() + 40.0;
        assert!(matches!(
            target_at(&app, x, rows_y + 10.0, 1100.0, 720.0),
            Some(ClickTarget::Row(_))
        ));
        // Gap between drawn rows and the scrollbar strip miss.
        assert_eq!(
            target_at(&app, x, rows_y + 4.0 + row_h() - 1.0, 1100.0, 720.0),
            None
        );
        assert_eq!(
            target_at(&app, l.table.right() - 3.0, rows_y + 10.0, 1100.0, 720.0),
            None
        );
        assert_eq!(target_at(&app, f32::NAN, 10.0, 1100.0, 720.0), None);
    }

    #[test]
    fn chord_guards_block_masquerading_keys() {
        let mods = |shift, ctrl, alt, meta| platform::Modifiers {
            shift,
            ctrl,
            alt,
            meta,
        };
        assert!(chord_allows(Key::Enter, mods(false, false, false, false)));
        assert!(!chord_allows(Key::Enter, mods(false, true, false, false)));
        assert!(!chord_allows(Key::Enter, mods(false, false, false, true)));
        assert!(!chord_allows(Key::Escape, mods(false, false, true, false)));
        assert!(!chord_allows(
            Key::Backspace,
            mods(false, false, false, true)
        ));
        assert!(!chord_allows(Key::Delete, mods(false, true, false, false)));
        assert!(chord_allows(Key::Delete, mods(false, false, false, false)));
        assert!(chord_allows(Key::Tab, mods(true, false, false, false)));
        assert!(!chord_allows(Key::Tab, mods(false, true, false, false)));
        assert!(chord_allows(
            Key::Char('r'),
            mods(false, true, false, false)
        ));
        assert!(!chord_allows(
            Key::Char('r'),
            mods(true, true, false, false)
        ));
        assert!(!chord_allows(
            Key::Char('r'),
            mods(false, true, true, false)
        ));
        assert!(!mouse_modifiers_clean(mods(false, true, false, false)));
        assert!(mouse_modifiers_clean(mods(true, false, false, false)));
    }

    #[test]
    fn env_and_render_size_strict_caps() {
        assert!(env_render_path(Some(std::ffi::OsString::from("x".repeat(5000)))).is_err());
        assert!(env_render_path(Some(std::ffi::OsString::from("a\nb.png"))).is_err());
        let err = env_theme(Some(std::ffi::OsString::from("token=abc123"))).unwrap_err();
        assert!(!err.contains("abc123"), "{err}");
        assert_eq!(parse_render_size("1366x768"), Some((1366, 768)));
        assert_eq!(parse_render_size("01366x768"), None);
        assert_eq!(parse_render_size("1366x0768"), None);
        assert_eq!(parse_render_size("1366x768 "), None);
    }

    #[test]
    fn join_and_damage_caps() {
        let v: Vec<String> = (0..100).map(|i| format!("dep{i}")).collect();
        let joined = join_display_capped(&v, 64);
        assert!(joined.contains("+36 more"), "{joined}");
        assert!(!joined.contains("dep99"));
        assert_eq!(join_display_capped(&[], 64), "\u{2014}");
        let d = damage_rect_clamped(Rect::new(-50.0, -50.0, 5000.0, 5000.0), 800.0, 600.0).unwrap();
        assert_eq!((d.x, d.y, d.w, d.h), (0, 0, 800, 600));
        assert!(damage_rect_clamped(Rect::new(0.0, 0.0, 10.0, 10.0), f32::NAN, 600.0).is_none());
    }
}

#[cfg(test)]
mod services_residuals_tests {
    use super::*;

    fn text() -> Text {
        Text {
            font: None,
            cache: RefCell::new(HashMap::new()),
        }
    }

    fn pending_with(command: &str) -> PendingAction {
        PendingAction {
            backend: Backend::Systemd,
            launchd_domain: None,
            action: Action::Stop,
            service_id: "demo.service".into(),
            command: command.into(),
            consequence: "It will stop now.".into(),
            undo_note: "Undo: start it.".into(),
            armed_state: ServiceState::Running,
            armed_startup: Startup::Enabled,
            armed_main_pid: Some(42),
        }
    }

    #[test]
    fn space_separated_sensitive_keys_all_redacted() {
        for key in [
            "api_key",
            "access_token",
            "client_secret",
            "private_key",
            "passphrase",
            "credential",
            "session",
            "otp",
            "pwd",
            "pass",
            "Api-Key",
            "X-Api-Key",
            "session_id",
            "sid",
            "passcode",
            "pin",
            "totp",
            "signature",
            "master_key",
            "signing-key",
            "masterKey",
        ] {
            for input in [
                format!("{key} hunter2secret"),
                format!("{key}=hunter2secret"),
                format!("--{key} hunter2secret"),
            ] {
                let out = redact_secrets(&input);
                assert!(!out.contains("hunter2secret"), "{input} -> {out}");
            }
        }
        // Ordinary words ending in "key" stay prose.
        assert_eq!(redact_secrets("monkey=banana"), "monkey=banana");
    }

    #[test]
    fn multiword_and_authorization_and_delimiter_tails() {
        for (input, secret) in [
            ("password=correct horse battery", "horse"),
            ("password correct horse battery", "battery"),
            ("passphrase: correct horse battery", "horse"),
            (
                "Authorization: Hawk id=\"a1\", mac=\"hunter2secret\"",
                "hunter2secret",
            ),
            (
                "Authorization: AWS4-HMAC-SHA256 Credential=AKID, Signature=hunter2secret",
                "hunter2secret",
            ),
            ("Authorization: CustomScheme hunter2secret tail", "tail"),
            ("token=abc123,def456", "def456"),
            ("token=abc123;def456", "def456"),
            ("token=abc123&def456", "def456"),
            ("token=abc123)def456", "def456"),
            ("token=\"abc123\",def456", "def456"),
            ("password=<hunter2secret>", "hunter2secret"),
            ("password=>hunter2secret", "hunter2secret"),
            ("password => hunter2secret", "hunter2secret"),
            ("password\nhunter2secret", "hunter2secret"),
            ("password\u{00a0}hunter2secret", "hunter2secret"),
            ("password=\nhunter2secret", "hunter2secret"),
            ("password=\u{00a0}hunter2secret", "hunter2secret"),
            ("password%253Dhunter2secret", "hunter2secret"),
            ("password%25253Dhunter2secret", "hunter2secret"),
            ("token%253Ahunter2secret", "hunter2secret"),
        ] {
            let out = redact_secrets(input);
            assert!(!out.contains(secret), "{input:?} -> {out}");
            assert!(out.contains("[redacted]"), "{input:?} -> {out}");
        }
        // Scheme word is kept, credentials are not.
        let out = redact_secrets("Authorization: Bearer abc123token");
        assert!(out.starts_with("Authorization: Bearer "), "{out}");
        assert!(!out.contains("abc123token"), "{out}");
    }

    #[test]
    fn tail_safe_prefix_no_shrinkage_leak() {
        // The pinned shape: a long redacted value shrinks the
        // output, pulling a later URL password into the cap
        // window if the scan window is too narrow.
        let input = format!(
            "password={} https://user:{}@host",
            "A".repeat(800),
            "Z".repeat(300)
        );
        for out in [clean_stored(&input, 512), terminal_line(&input, 512)] {
            assert!(!out.contains('Z'), "leaked: {out}");
            assert!(out.chars().count() <= 513, "{}", out.chars().count());
        }
        // Unterminated userinfo beyond the scan window is
        // dropped whole, not shown up to the boundary.
        let input = format!("https://user:{}@host", "Z".repeat(20_000));
        for out in [clean_stored(&input, 512), terminal_line(&input, 512)] {
            assert!(!out.contains('Z'), "leaked: {out}");
        }
        // contains_secret scans the whole given input.
        let far = format!("{} password=hunter2secret", "x ".repeat(6000));
        assert!(contains_secret(&far));
    }

    #[test]
    fn join_display_and_persist_selected_gates() {
        let v = vec![
            "password=hunter2secret".to_string(),
            "evil\nline".to_string(),
            "y".repeat(400),
        ];
        let joined = join_display_capped(&v, 64);
        assert!(!joined.contains("hunter2secret"), "{joined}");
        assert!(!joined.contains('\n'), "{joined}");
        assert!(joined.chars().count() < 400, "per-entry cap: {joined}");
        assert_eq!(encode_selected_for_prefs(Some("password=hunter2")), None);
        assert_eq!(encode_selected_for_prefs(Some("token=abc123")), None);
        assert_eq!(
            encode_selected_for_prefs(Some("cron.service")).as_deref(),
            Some("cron.service")
        );
    }

    #[test]
    fn pending_control_format_bidi_cancel_only() {
        for bad in ["\u{202e}", "\u{200b}", "\n", "\u{1b}", "\u{2066}"] {
            let p = pending_with(&format!("systemctl stop demo{bad}.service"));
            assert!(pending_has_secret(&p), "{bad:?}");
            assert!(
                !confirm_text_fits(&p, 1180.0, &|s, _| s.len() as f32),
                "{bad:?}"
            );
            assert!(!confirm_text_fits_rendered(&p, 1180.0, &text()), "{bad:?}");
        }
        let ok = pending_with("systemctl stop demo.service");
        assert!(!pending_has_secret(&ok));
        assert!(confirm_text_fits_rendered(&ok, 1180.0, &text()));
        // Renderer equality: a command the renderer would
        // truncate does not fit, however the width gate votes.
        let long = pending_with(&format!("systemctl stop {}", "x".repeat(200)));
        assert!(!confirm_text_fits_rendered(&long, 1180.0, &text()));
    }

    #[test]
    fn press_epoch_dwell_and_current_binding() {
        let mut app = App::new(theme_from(ThemeChoice::Dark), true, None);
        let key = app
            .services
            .iter()
            .find(|s| s.state.is_running())
            .unwrap()
            .identity_key();
        app.select(&key);
        app.demo = false;
        for svc in &mut app.services {
            svc.load_state = "loaded".into();
        }
        app.request(Action::Stop);
        assert!(app.gate.pending().is_some());
        let (_, _, confirm_r) = dialog_layout(1180.0, 760.0);
        let c = confirm_r.center();
        let target = target_at(&app, c.x, c.y, 1180.0, 760.0).unwrap();
        assert!(matches!(target, ClickTarget::DialogConfirm { .. }));
        assert!(press_still_current(&app, &target));
        // Press begun during the dwell never confirms.
        let armed = app.pending_since.unwrap();
        assert!(!press_after_dwell(&target, armed, Some(armed)));
        assert!(press_after_dwell(
            &target,
            armed + CONFIRM_DWELL,
            Some(armed)
        ));
        // Selection/generation/pending changes stale the press.
        let mut moved = App::new(theme_from(ThemeChoice::Dark), true, None);
        moved.pending_epoch = app.pending_epoch;
        assert!(!press_still_current(&moved, &target));
        app.generation = app.generation.wrapping_add(1);
        assert!(!press_still_current(&app, &target));
        // Any refresh cancels the pending dialog.
        app.demo = true;
        app.refresh();
        assert!(app.gate.pending().is_none());
        assert!(app.pending_key.is_none() && app.pending_backend.is_none());
    }

    #[test]
    fn held_suppression_survives_focus_leave() {
        let mut app = App::new(theme_from(ThemeChoice::Dark), true, None);
        app.enter_down = true;
        app.enter_suppressed = true;
        app.space_down = true;
        app.space_suppressed = true;
        note_focus_or_pointer_leave(&mut app);
        assert!(app.enter_suppressed && app.space_suppressed);
        assert!(app.enter_down && app.space_down);
    }

    #[test]
    fn rediscovery_match_requires_exact_incarnation() {
        let p = pending_with("systemctl stop demo.service");
        let mut svc = demo_services()
            .into_iter()
            .find(|s| s.state.is_running())
            .unwrap();
        svc.id = "demo.service".into();
        svc.backend = Backend::Systemd;
        svc.state = ServiceState::Running;
        svc.startup = Startup::Enabled;
        svc.main_pid = Some(42);
        let mk = |services: Vec<Service>, note: &str| Discovery {
            captured_at: 0,
            services,
            backend: Backend::Systemd,
            source_note: note.into(),
        };
        assert!(rediscovered_match(
            &p,
            "demo.service",
            &mk(vec![svc.clone()], "systemd")
        ));
        // Pid drift (restarted incarnation) refuses.
        let mut drifted = svc.clone();
        drifted.main_pid = Some(43);
        assert!(!rediscovered_match(
            &p,
            "demo.service",
            &mk(vec![drifted], "systemd")
        ));
        // State drift, absence, and degraded discovery refuse.
        let mut stopped = svc.clone();
        stopped.state = ServiceState::Stopped;
        assert!(!rediscovered_match(
            &p,
            "demo.service",
            &mk(vec![stopped], "systemd")
        ));
        assert!(!rediscovered_match(
            &p,
            "demo.service",
            &mk(vec![], "systemd")
        ));
        assert!(!rediscovered_match(
            &p,
            "demo.service",
            &mk(vec![svc], "systemd failed")
        ));
    }

    #[test]
    fn residuals2_marker_digest_proxy_shapes() {
        for input in [
            "Bearer [redacted] ZQXW9876/tail",
            "session=[redacted] ZQXW9876/tail",
            "Proxy-Authorization: Basic ZQXW9876",
            "Proxy-Authorization: Negotiate ZQXW9876",
            "Digest username: ZQXW9876, realm: r1, nonce: n1",
            "username=ZQXW9876, realm=r1, nonce=n1",
            "Authentication-Info: nextnonce=ZQXW9876",
            "WWW-Authenticate: Digest realm=ZQXW9876, nonce=n1",
        ] {
            let out = redact_secrets(input);
            assert!(!out.contains("ZQXW9876"), "{input} -> {out}");
            assert!(contains_secret(input), "{input}");
        }
        assert!(contains_secret("Bearer [redacted] ZQXW9876/tail"));
        assert!(!contains_secret("ordinary status text"));
    }
}

#[cfg(test)]
mod services_migration_residual_tests {
    use super::*;
    #[test]
    fn contains_secret_multibyte_total_and_bare_digest() {
        assert!(contains_secret("token=\u{e9}abc123"));
        assert!(!redact_secrets("Digest abc123token").contains("abc123token"));
        assert!(contains_secret("Digest abc123token"));
        assert_eq!(
            discovery_failure("discovery failed: x"),
            Some("discovery failed: x")
        );
        assert_eq!(discovery_failure("systemd"), None);
    }
}

#[cfg(test)]
mod remy_1910_main_tests {
    use super::*;
    #[test]
    fn supplement_pins() {
        assert!(!redact_secrets("bearer <redacted> password=hunter2").contains("hunter2"));
        assert!(redact_secrets("bearer <redacted> news").contains("news"));
        let out = redact_secrets("password=\"correct horse\" token='battery staple'");
        assert!(
            !out.contains("correct") && !out.contains("battery"),
            "{out}"
        );
        let out = redact_secrets("Digest abc123 Digest def456");
        assert!(!out.contains("abc123") && !out.contains("def456"), "{out}");
        assert!(!redact_secrets("DIGEST abc123").contains("abc123"));
        assert!(!redact_secrets("pass = hunter2").contains("hunter2"));
        assert!(contains_secret("ghp_abc123token"));
        assert!(contains_secret("sid:hunter2"));
    }

    #[test]
    fn remy_1923_contains_secret_and_separator_pins() {
        for input in [
            "backupcode:hunter2",
            "pass:hunter2",
            "totp:hunter2",
            "backupcode/hunter2",
            "otp:hunter2",
            "pin:hunter2",
            "pwd:hunter2",
            "code:hunter2",
        ] {
            assert!(contains_secret(input), "{input}");
        }
        assert!(!contains_secret("example.service"));
        assert!(!contains_secret("example.com:8080"));
        assert!(!contains_secret("shipping:8080"));
        assert!(!contains_secret("code.service"));
        for input in [
            "pass == hunter2",
            "sid := hunter2",
            "pass => hunter2",
            "bearer abc123 csrf hunter",
            "token:123456",
            "sid:123456",
            "password:123456",
            "mysid=hunter2",
        ] {
            let out = redact_secrets(input);
            assert!(
                !out.contains("hunter") && !out.contains("123456"),
                "{input:?} -> {out:?}"
            );
        }
        assert_eq!(
            redact_secrets("bearer <redacted> news"),
            "bearer <redacted> news"
        );
    }

    #[test]
    fn remy_1934_glued_contains_and_bearer_pins() {
        for input in [
            "mysid:hunter2",
            "dbpass:hunter2",
            "appcode:hunter2",
            "mypw:hunter2",
            "myjwt:hunter2",
            "mysig:hunter2",
            "mymfa:hunter2",
            "mycert:hunter2",
            "pw:hunter2",
            "jwt:hunter2",
            "sig:hunter2",
            "mfa:hunter2",
            "cert:hunter2",
            "mysid=hunter2",
            "mypw=hunter2",
        ] {
            assert!(contains_secret(input), "{input}");
        }
        assert!(!contains_secret("example.com:8080"));
        assert!(!contains_secret("shipping:8080"));
        assert!(!contains_secret("code.service"));
        for input in [
            "mysid hunter2",
            "dbpass hunter2",
            "mypw hunter2",
            "mysid == hunter2",
            "pass === hunter2",
            "pass:=hunter2",
        ] {
            let out = redact_secrets(input);
            assert!(!out.contains("hunter2"), "{input:?} -> {out:?}");
        }
        // Bearer planted-marker tail with glued key + value.
        let marker = ["bearer <", "redacted> mysid hunter"].concat();
        let out = redact_secrets(&marker);
        assert!(!out.contains("hunter"), "{marker:?} -> {out:?}");
        let benign = ["bearer <", "redacted> news"].concat();
        assert_eq!(redact_secrets(&benign), benign);
    }

    #[test]
    fn redact_secrets_multibyte_before_equals_does_not_panic() {
        // Remy post-merge review of #1952: fixed-offset slice
        // before `=` panicked off char boundary on multibyte
        // prefixes. Must survive and still redact real keys.
        // No panic; exact output is another stage's fail-closed
        // call, so only pin survival + prefix.
        assert!(redact_secrets("ééééa=").starts_with("ééééa="));
        assert_eq!(
            redact_secrets("éé password=\"hunter2\""),
            "éé password=[redacted]"
        );
    }

    #[test]
    fn remy_1941_slash_percent_contains_and_redact_pins() {
        for input in [
            "mysid/hunter2",
            "dbpass/hunter2",
            "appcode/hunter2",
            "mypw/hunter2",
            "mysid//hunter2",
            "https://host/mysid/hunter2",
            "mysid%3Ahunter2",
            "mys%69d%3Ahunter2",
            "https://host/x?mysid%3Ahunter2",
            "mysid%2Fhunter2",
            "mys%69d%2Fhunter2",
            "sid%3Ahunter2",
            "sid/hunter2",
        ] {
            assert!(contains_secret(input), "{input}");
            let out = redact_secrets(input);
            assert!(!out.contains("hunter2"), "{input:?} -> {out:?}");
        }
        for input in [
            "https://host/theme/dark",
            "theme/dark",
            "theme%2Fdark",
            "theme%3Adark",
            "example.com:8080",
            "shipping:8080",
            "code.service",
        ] {
            assert!(!contains_secret(input), "{input}");
        }
        let out = redact_secrets("https://host/theme/dark");
        assert!(out.contains("theme/dark"), "{out}");
        // Bearer tail slash form is judged, benign tail kept.
        let marker = ["bearer <", "redacted> mysid/hunter"].concat();
        let out = redact_secrets(&marker);
        assert!(!out.contains("hunter"), "{marker:?} -> {out:?}");
        let benign = ["bearer <", "redacted> news"].concat();
        assert_eq!(redact_secrets(&benign), benign);
        // Quoted supplement stays linear on repeated unclosed
        // values and still redacts closed spans.
        let big = "password=\"a ".repeat(2000);
        let out = redact_secrets(&big);
        assert!(out.len() <= big.len() + 64, "{}", out.len());
        let out = redact_secrets("password=\"hunter two\" token='hunter three'");
        assert!(!out.contains("hunter"), "{out}");
    }
}

#[cfg(test)]
mod remy_1952_main_tests {
    use super::*;
    #[test]
    fn remy_1952_contains_secret_exact_slash_keys_and_separator_pins() {
        // Exact-key slash forms the redactor already redacts
        // must also judge secret here (no divergence).
        for input in [
            "api/hunter2",
            "user/hunter2",
            "auth/hunter2",
            "session/hunter2",
            "key/hunter2",
            "refresh/hunter2",
            "private/hunter2",
            "bearer/hunter2",
            "cookie/hunter2",
            "nonce/hunter2",
            // Backslash / percent / double-encoded separators.
            "mysid\\hunter2",
            "api\\hunter2",
            "https://host\\mysid\\hunter2",
            "mysid%5Chunter2",
            "mysid%252Fhunter2",
            "api%252Fhunter2",
            // Benign assignment shielding a slash credential.
            "theme=dark,mysid/hunter2",
            "theme=dark&mysid/hunter2",
            "theme=dark|mysid/hunter2",
        ] {
            assert!(contains_secret(input), "{input}");
            let out = redact_secrets(input);
            assert!(!out.contains("hunter2"), "{input:?} -> {out:?}");
        }
        // Planted marker + exact key shielding the follower.
        for input in [
            "sid%3A[redacted] hunter2",
            "password%3A[redacted] hunter2",
            "api%3A[redacted] hunter2",
            "sid%2F[redacted] hunter2",
            "sid/[redacted] hunter2",
            "password/[redacted] hunter2",
            "token/[redacted] hunter2",
        ] {
            let out = redact_secrets(input);
            assert!(!out.contains("hunter2"), "{input:?} -> {out:?}");
        }
        // Benign neighbours survive and judge clean.
        for input in [
            "theme/dark",
            "docs/guide",
            "password-reset/guide",
            "theme\\dark",
            "theme%252Fdark",
        ] {
            assert!(!contains_secret(input), "{input}");
            assert!(redact_secrets(input).contains(input), "{input}");
        }
    }
}
