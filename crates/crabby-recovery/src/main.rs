//! Crabby Recovery — standalone app on the Crabby UI engine (own
//! platform/render/text/theme crates, no frameworks, no new
//! dependencies, no emojis: icons are drawn vectors, dialogs opaque).
//!
//!   crabby-recovery [--theme light|dark|glass] [--section points|backup|startup|reset|drive]
//!   crabby-recovery --render /abs/out.png [--demo] [--dialog create|drive|reset]
//!   crabby-recovery --once | --json | --export-csv [--demo]
//!   crabby-recovery --boot-status[-json] [--cmdline-file path]
//! Env equivalents: CRABBY_RECOVERY_THEME, CRABBY_RECOVERY_RENDER
//! (absolute .png), CRABBY_RECOVERY_LOCALE, CRABBY_CMDLINE_FILE.
//! CRABBY_RECOVERY_RENDER_SIZE=2560x1440|1366x768 sizes the frame;
//! CRABBY_RECOVERY_STATE=empty|error|loading forces that state
//! in-frame (render only; refresh is synchronous, so loading
//! never claims async progress live); CRABBY_RECOVERY_ACCENT=
//! coral|teal|navy picks the accent token (command-pill dot
//! cycles it live). All strict-validated in every mode.
//! Invalid env values and mode conflicts are usage errors (exit 2);
//! --dialog requires a render.
//!
//! Scanning is read-only. Restore / reset / drive writes are
//! disabled; creating a point stops at a gated plan (see lib docs).

use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap};
use std::time::{Duration, Instant};

use crabby_recovery::*;
use crabby_suite_ui::chrome as suite;
use crabby_suite_ui::{
    app_palette, app_palette_with_accent, load_shared_accent, scrim_alpha, shadow_alpha,
    sidebar_token, wash_alpha, A11yKey, A11yKeyOutcome, AccentChoice, HitMeta, Hits, SuiteA11y,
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
/// slot category 0 = sidebar sections, 1 = command-bar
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
/// section/dialog recolours from one token change.
fn recovery_theme(kind: ThemeKind, accent: AccentChoice) -> Theme {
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

/// Every string the GUI draws passes through here (via
/// Text::width/draw/fit/wrap): scan-derived labels, details,
/// paths and status text must not smuggle control/format
/// characters (bidi overrides, zero-width, escapes) into the
/// window, and a hostile megabyte-long label is capped
/// before it is measured or rasterised.
fn gui_clean(s: &str) -> String {
    sanitize_text(&redact_secret_text(
        &s.chars().take(4096).collect::<String>(),
    ))
}

/// Sanitized, capped echo of a path/value in terminal output:
/// a hostile path must not inject escapes or flood stderr.
fn echo_capped(s: &str) -> String {
    let clean = sanitize_text(&redact_secret_text(
        &s.chars().take(256).collect::<String>(),
    ));
    if s.chars().count() > 256 {
        format!("{clean}…")
    } else {
        clean
    }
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
    fn has_font(&self) -> bool {
        self.font.is_some()
    }
    fn width(&self, s: &str, size: f32) -> f32 {
        let size = size * crabby_suite_ui::current_density().text();
        let s = gui_clean(s);
        self.font
            .as_ref()
            .map(|f| f.measure(&s, size))
            .unwrap_or(s.len() as f32 * size * 0.55)
    }
    fn draw(&self, p: &mut Painter, s: &str, x: f32, baseline: f32, size: f32, color: Color) {
        let size = size * crabby_suite_ui::current_density().text();
        let Some(font) = &self.font else { return };
        let s = gui_clean(s);
        let k = p.scale();
        let ds = size * k;
        let mut pen = x;
        for ch in s.chars().take(4096) {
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
        let s = &gui_clean(s);
        // Incremental width with a char ceiling: re-measuring a
        // growing prefix per char is O(n^2) on a hostile label
        // (e.g. hundreds of thousands of zero-width chars).
        let ellipsis_w = self.width("…", size);
        let mut out = String::new();
        let mut w = 0.0f32;
        for ch in s.chars().take(512) {
            let cw = self.width(&ch.to_string(), size);
            if w + cw > max {
                if w + ellipsis_w > max {
                    while !out.is_empty() && w + ellipsis_w > max {
                        let removed = out.pop().unwrap();
                        w -= self.width(&removed.to_string(), size);
                    }
                }
                out.push('…');
                return out;
            }
            w += cw;
            out.push(ch);
        }
        if s.chars().count() > 512 {
            out.push('…');
        }
        out
    }
    fn wrap(&self, s: &str, size: f32, max_w: f32, max_lines: usize) -> Vec<String> {
        let s = &gui_clean(s);
        let mut lines: Vec<String> = Vec::new();
        let mut cur = String::new();
        for word in s.split_whitespace().take(256) {
            let word: String = word.chars().take(256).collect();
            let cand = if cur.is_empty() {
                word.clone()
            } else {
                format!("{cur} {word}")
            };
            if self.width(&cand, size) <= max_w || cur.is_empty() {
                cur = cand;
            } else {
                lines.push(cur);
                if lines.len() >= max_lines {
                    return lines;
                }
                cur = word;
            }
        }
        if !cur.is_empty() && lines.len() < max_lines {
            lines.push(cur);
        }
        lines
    }
    fn draw_wrapped(
        &self,
        p: &mut Painter,
        s: &str,
        x: f32,
        top_baseline: f32,
        size: f32,
        max_w: f32,
        max_lines: usize,
        color: Color,
    ) -> f32 {
        let lines = self.wrap(s, size, max_w, max_lines);
        for (i, line) in lines.iter().enumerate() {
            self.draw(
                p,
                line,
                x,
                top_baseline + i as f32 * (size + 5.0),
                size,
                color,
            );
        }
        top_baseline + lines.len() as f32 * (size + 5.0)
    }
}

// ---------- app state ----------
#[derive(Clone, PartialEq)]
enum Dialog {
    Create,
    Drive,
    Reset(String),
}

#[derive(Clone, Copy, PartialEq)]
enum Field {
    Label,
    Phrase,
    Admin,
}

/// Derived view data cached between frames: readiness,
/// retention proposal and the (static-candidate) drive plan
/// were recomputed on every frame. Invalidated on refresh
/// and once a minute (age thresholds), never per frame.
struct Derived {
    score: u32,
    reasons: Vec<String>,
    retention: Vec<RetentionDecision>,
    drive_plan: RecoveryDrivePlan,
    computed_unix: i64,
}
impl Derived {
    fn compute(state: &RecoveryState, now: i64) -> Self {
        let (score, reasons) = state.readiness(now);
        Self {
            score,
            reasons,
            retention: plan_retention(&state.points, &RetentionPolicy::default(), now),
            drive_plan: plan_recovery_drive(&DriveCandidate {
                label: String::new(),
                size_bytes: 0,
                removable: false,
                is_system_disk: false,
                filesystem: String::new(),
            }),
            computed_unix: now,
        }
    }
}

struct App {
    theme: Theme,
    accent: AccentChoice,
    ui_state: UiState,
    derived: Derived,
    state: RecoveryState,
    section: Section,
    selected: Option<String>,
    scroll: usize,
    hover: Point,
    /// Per-element sidebar/command hover fades via
    /// the shared suite-ui `HoverFades` (`motion.hover-in`
    /// 120ms / `motion.hover-out` 180ms; reduced motion
    /// snaps).
    hover_fades: HoverFades,
    status: String,
    audit: AuditLog,
    dialog: Option<Dialog>,
    create_label: String,
    create_phrase: String,
    create_admin: bool,
    /// When the current confirmation (phrase and/or admin
    /// acknowledgement) began; it expires after
    /// CONFIRM_TTL so a phrase typed long ago, for a state
    /// of the machine that may have changed, cannot be
    /// reviewed as if fresh.
    create_confirm_since: Option<Instant>,
    focus: Field,
    /// Review outcome plus the gate verdict at review time
    /// (the confirmation is consumed by reviewing, so the
    /// live gates no longer describe this result).
    dialog_result: Option<(String, bool)>,
    locale: Locale,
    a11y: SuiteA11y,
    /// User actually changed theme/section in the GUI (vs an
    /// ephemeral CLI/env override at launch): only then is
    /// the new value persisted on close.
    theme_changed_by_user: bool,
    section_changed_by_user: bool,
}

/// A typed confirmation is fresh for two minutes.
const CONFIRM_TTL: Duration = Duration::from_secs(120);

impl App {
    fn new(theme: Theme, demo: bool, section: Section, locale: Locale) -> Self {
        let state = if demo {
            sample_state(now_unix())
        } else {
            scan_system()
        };
        let selected = state.points.first().map(|p| p.id.clone());
        let mut audit = AuditLog::new();
        let perms: BTreeSet<Permission> = [Permission::Read].into_iter().collect();
        let _ = agent_dispatch(
            &state,
            Actor::Human,
            &perms,
            &AgentRequest::new("recovery.summary"),
            &mut audit,
        );
        let derived = Derived::compute(&state, now_unix());
        Self {
            theme,
            accent: AccentChoice::Coral,
            ui_state: UiState::Normal,
            derived,
            status: tr(
                locale,
                if demo {
                    I18nKey::SampleData
                } else {
                    I18nKey::ReadOnlyScan
                },
            )
            .into(),
            state,
            section,
            selected,
            scroll: 0,
            hover: Point::new(-100.0, -100.0),
            hover_fades: HoverFades::new(crabby_suite_ui::SuiteA11y::load().reduced_motion()),
            audit,
            dialog: None,
            create_label: String::new(),
            create_phrase: String::new(),
            create_admin: false,
            create_confirm_since: None,
            focus: Field::Label,
            dialog_result: None,
            locale,
            a11y: SuiteA11y::load(),
            theme_changed_by_user: false,
            section_changed_by_user: false,
        }
    }

    /// Confirmation is bound to the reviewed action: any
    /// rescan, label edit or dialog reopen voids the typed
    /// phrase and admin acknowledgement (provider re-pick on
    /// refresh must not inherit a phrase typed for another).
    fn clear_create_confirmation(&mut self) {
        self.create_phrase.clear();
        self.create_admin = false;
        self.create_confirm_since = None;
        self.dialog_result = None;
    }

    /// Track confirmation age: the TTL clock starts at the
    /// first confirming input (phrase char or admin tick)
    /// and stops when both are cleared.
    fn touch_create_confirmation(&mut self) {
        if self.create_phrase.is_empty() && !self.create_admin {
            self.create_confirm_since = None;
        } else if self.create_confirm_since.is_none() {
            self.create_confirm_since = Some(Instant::now());
        }
    }

    /// Expire a stale confirmation. Called on the event
    /// loop's timer tick and before reviewing, so expiry
    /// does not depend on further input.
    fn expire_create_confirmation(&mut self) -> bool {
        self.expire_create_confirmation_at(Instant::now())
    }

    fn expire_create_confirmation_at(&mut self, now: Instant) -> bool {
        let stale = self
            .create_confirm_since
            .map(|since| now.duration_since(since) > CONFIRM_TTL)
            .unwrap_or(false);
        if stale {
            self.clear_create_confirmation();
            self.status =
                "Create confirmation expired; type the phrase and acknowledge again.".into();
        }
        stale
    }

    /// Any gate input change voids a previous review result.
    fn toggle_create_admin(&mut self) {
        self.create_admin = !self.create_admin;
        self.touch_create_confirmation();
        self.dialog_result = None;
    }

    /// Closing any dialog (Cancel, Close, Escape, click
    /// outside) clears the create confirmation: reopening
    /// never inherits a phrase/admin tick from before.
    fn close_dialog(&mut self) {
        self.dialog = None;
        self.clear_create_confirmation();
    }

    fn open_create_dialog(&mut self) {
        self.clear_create_confirmation();
        self.dialog = Some(Dialog::Create);
        self.focus = Field::Label;
    }

    fn refresh(&mut self) {
        // Modal: refresh (button, F5, Ctrl-R, AT) is blocked
        // behind any dialog, so the state a confirmation was
        // typed against cannot change under it.
        if self.dialog.is_some() {
            return;
        }
        self.clear_create_confirmation();
        if self.state.sample_data {
            self.status = "Sample data (--demo): refresh keeps the sample set.".into();
            return;
        }
        self.state = scan_system();
        self.derived = Derived::compute(&self.state, now_unix());
        if self
            .selected
            .as_ref()
            .map(|id| self.state.point(id).is_none())
            .unwrap_or(true)
        {
            self.selected = self.state.points.first().map(|p| p.id.clone());
        }
        self.scroll = 0;
        self.audit.record(
            Actor::Human,
            "recovery.scan",
            "",
            "ok",
            "Read-only rescan from the GUI.",
        );
        self.status = format!(
            "Rescanned: {} provider(s), {} restore point(s). No commands were run.",
            self.state.providers.len(),
            self.state.points.len()
        );
    }

    /// Age-based derived data (readiness/retention) refreshes
    /// at most once a minute; returns true when it changed so
    /// the loop can request a full redraw.
    fn maybe_refresh_derived(&mut self) -> bool {
        let now = now_unix();
        if now.saturating_sub(self.derived.computed_unix) >= 60 {
            self.derived = Derived::compute(&self.state, now);
            true
        } else {
            false
        }
    }

    fn selected_point(&self) -> Option<&RestorePoint> {
        self.selected.as_deref().and_then(|id| self.state.point(id))
    }

    fn move_selection_page(&mut self, delta: i32, page: usize) {
        let page = page.max(1);
        if self.state.points.is_empty() {
            return;
        }
        let cur = self
            .selected
            .as_ref()
            .and_then(|id| self.state.points.iter().position(|p| &p.id == id))
            .unwrap_or(0)
            .min(i32::MAX as usize) as i32;
        let last = (self.state.points.len() - 1).min(i32::MAX as usize) as i32;
        let next = cur.saturating_add(delta).clamp(0, last) as usize;
        self.selected = Some(self.state.points[next].id.clone());
        if next < self.scroll {
            self.scroll = next;
        } else if next >= self.scroll + page {
            self.scroll = next + 1 - page;
        }
    }

    fn create_provider_id(&self) -> String {
        self.state
            .providers
            .iter()
            .find(|p| p.status.is_usable())
            .or_else(|| self.state.providers.first())
            .map(|p| p.id().to_string())
            .unwrap_or_else(|| "timeshift".into())
    }

    fn review_create_plan(&mut self) {
        if self.expire_create_confirmation() {
            self.dialog_result = Some((self.status.clone(), false));
            return;
        }
        let perms: BTreeSet<Permission> =
            [Permission::Read, Permission::Plan].into_iter().collect();
        let mut req = AgentRequest::new("recovery.plan_create");
        req.target = format!("provider:{}", self.create_provider_id());
        req.label = self.create_label.clone();
        req.admin_acknowledged = self.create_admin;
        req.typed_phrase = Some(self.create_phrase.clone());
        let gates_passed = plan_create_point(
            &self.state,
            &self.create_provider_id(),
            &self.create_label,
            self.create_admin,
            Some(&self.create_phrase),
        )
        .gates_passed();
        let resp = agent_dispatch(&self.state, Actor::Human, &perms, &req, &mut self.audit);
        self.dialog_result = Some((resp.message.clone(), gates_passed));
        self.status = resp.message;
        // Consumed: one confirmation reviews once. Re-review
        // needs the phrase typed and admin ticked again; the
        // result above stays until a gate input changes.
        self.create_phrase.clear();
        self.create_admin = false;
        self.create_confirm_since = None;
    }

    fn request_restore(&mut self) {
        let perms: BTreeSet<Permission> =
            [Permission::Read, Permission::Plan].into_iter().collect();
        let mut req = AgentRequest::new("recovery.restore");
        req.target = self.selected.clone().unwrap_or_default();
        let resp = agent_dispatch(&self.state, Actor::Human, &perms, &req, &mut self.audit);
        self.status = resp.message;
    }

    fn open_reset_dialog(&mut self, reset_id: &str) {
        let perms: BTreeSet<Permission> =
            [Permission::Read, Permission::Plan].into_iter().collect();
        let mut req = AgentRequest::new("recovery.reset");
        req.target = format!("reset:{reset_id}");
        let resp = agent_dispatch(&self.state, Actor::Human, &perms, &req, &mut self.audit);
        self.status = resp.message;
        self.clear_create_confirmation();
        self.dialog = Some(Dialog::Reset(reset_id.to_string()));
    }

    fn open_drive_dialog(&mut self) {
        let perms: BTreeSet<Permission> =
            [Permission::Read, Permission::Plan].into_iter().collect();
        let resp = agent_dispatch(
            &self.state,
            Actor::Human,
            &perms,
            &AgentRequest::new("recovery.plan_drive"),
            &mut self.audit,
        );
        self.status = resp.message;
        self.clear_create_confirmation();
        self.dialog = Some(Dialog::Drive);
    }
}

// ---------- layout ----------
struct Layout {
    accent_btn: Rect,
    theme_btns: [Rect; 3],
    refresh_btn: Rect,
    sidebar: Rect,
    nav: [Rect; 5],
    content: Rect,
    status_bar: Rect,
    primary_btn: Rect,
    secondary_btn: Rect,
}

fn layout_content(w: f32, h: f32) -> Layout {
    // Deep navy sidebar (sidebar_token(264), 264 at 100%
    // density) + content capped at 1720 and centred
    // on desktop widths; full-frame on laptop widths.
    let sidebar_w = sidebar_token(264.0);
    let sidebar = Rect::new(0.0, 0.0, sidebar_w, h);
    let mut nav = [Rect::ZERO; 5];
    for i in 0..5 {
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
    let status_bar = Rect::new(cx, h - 48.0, cw, 36.0);
    let primary_btn = Rect::new(
        status_bar.right() - 204.0,
        status_bar.y(),
        196.0,
        control_token(36.0),
    );
    let secondary_btn = Rect::new(
        primary_btn.x() - 12.0 - 168.0,
        status_bar.y(),
        168.0,
        control_token(36.0),
    );
    Layout {
        accent_btn,
        theme_btns,
        refresh_btn,
        sidebar,
        nav,
        content,
        status_bar,
        primary_btn,
        secondary_btn,
    }
}

fn cards_row(content: Rect) -> [Rect; 3] {
    let gap = 12.0;
    let w = (content.width() - gap * 2.0) / 3.0;
    [
        Rect::new(content.x(), content.y(), w, panel_size::CARD_H),
        Rect::new(content.x() + w + gap, content.y(), w, panel_size::CARD_H),
        Rect::new(
            content.x() + (w + gap) * 2.0,
            content.y(),
            w,
            panel_size::CARD_H,
        ),
    ]
}

fn points_table(content: Rect) -> Rect {
    Rect::new(
        content.x(),
        content.y() + 118.0,
        content.width(),
        content.height() - 118.0 - 96.0,
    )
}

fn detail_panel(content: Rect) -> Rect {
    Rect::new(
        content.x(),
        content.bottom() - panel_size::DETAIL_H_SM,
        content.width(),
        panel_size::DETAIL_H_SM,
    )
}

/// Density-scaled (was const 46.0 at 100%).
fn row_h() -> f32 {
    row_pitch_token(row_pitch::POINT)
}
/// Density-scaled (was const 36.0 at 100%).
fn table_header_h() -> f32 {
    36.0 * crabby_suite_ui::current_density()
        .ui()
        .max(crabby_suite_ui::current_density().text())
}

fn visible_rows(table: Rect) -> usize {
    (((table.height() - table_header_h() - 8.0) / row_h()).floor() as usize).max(1)
}

fn list_row(content: Rect, i: usize, top: f32, row_h: f32) -> Rect {
    Rect::new(
        content.x(),
        top + i as f32 * (row_h + row_pitch::LIST_GAP),
        content.width(),
        row_h,
    )
}

// ---------- drawing helpers ----------
fn panel(app: &App, p: &mut Painter, r: Rect, radius: f32) {
    let pal = app_palette(app.theme.kind);
    if app.theme.is_glass() {
        p.shadow(
            r,
            radius,
            elevation::CARD.offset(),
            elevation::CARD.blur,
            pal.shadow,
        );
        p.glass_panel(r, radius, pal.card, 6.0);
    } else {
        p.rounded_rect(r, radius, pal.card);
    }
    p.border(r, radius, stroke::HAIRLINE, pal.line);
}

fn chip(
    app: &App,
    text: &Text,
    p: &mut Painter,
    label: &str,
    right: f32,
    cy: f32,
    color: Color,
) -> f32 {
    let w = text.width(label, 11.5) + 18.0;
    let r = Rect::new(right - w, cy - 11.0, w, control_token(22.0));
    p.rounded_rect(
        r,
        radius_token(11.0),
        color.with_alpha(if app.theme.is_glass() {
            wash_alpha::BADGE
        } else {
            wash_alpha::TINT
        }),
    );
    p.border(
        r,
        radius_token(11.0),
        stroke::HAIRLINE,
        color.with_alpha(140),
    );
    text.draw_center(p, label, r.center().x, cy + 4.0, 11.5, color);
    r.x()
}

fn button(app: &App, text: &Text, p: &mut Painter, r: Rect, label: &str, style: ButtonStyle) {
    let pal = app_palette(app.theme.kind);
    let hovered =
        style != ButtonStyle::DangerDisabled && r.contains(app.hover) && app.dialog.is_none();
    // Primary follows the accent token; danger-disabled is a
    // tinted fill with danger ink (suite danger is a pale ink
    // token in Dark/Glass — white-on-pink would be illegible).
    let (fill, ink) = match style {
        ButtonStyle::Primary => (accent_fill(app), pal.on_accent),
        ButtonStyle::Normal => (if hovered { pal.teal_soft } else { pal.card }, pal.ink),
        ButtonStyle::DangerDisabled => (
            app.theme.danger.with_alpha(if app.theme.is_glass() {
                wash_alpha::BADGE
            } else {
                wash_alpha::TINT
            }),
            app.theme.danger,
        ),
    };
    p.rounded_rect(r, r.height() / 2.0, fill);
    p.border(r, r.height() / 2.0, stroke::HAIRLINE, pal.line);
    text.draw_center(p, label, r.center().x, r.center().y + 5.0, 13.5, ink);
}

#[derive(Clone, Copy, PartialEq)]
enum ButtonStyle {
    Primary,
    Normal,
    DangerDisabled,
}

fn status_color(app: &App, status: ProviderStatus) -> Color {
    match status {
        ProviderStatus::Available => good(app),
        ProviderStatus::NotConfigured => warn(app),
        ProviderStatus::PermissionDenied => app.theme.danger,
        ProviderStatus::Stub => info(app),
        _ => app.theme.text_faint,
    }
}

fn backup_color(app: &App, state: BackupState) -> Color {
    match state {
        BackupState::Healthy => good(app),
        BackupState::Stale => warn(app),
        BackupState::NeverRun => app.theme.danger,
        BackupState::Unknown => info(app),
        BackupState::NotConfigured => app.theme.text_faint,
    }
}

/// Vector section icons (no emoji, no glyph fonts).
fn draw_icon(p: &mut Painter, section: Section, cx: f32, cy: f32, color: Color) {
    match section {
        Section::Points => {
            // Clock with a rollback arrowhead.
            p.circle_border(Point::new(cx, cy), 9.0, stroke::FOCUS, color);
            p.line(
                Point::new(cx, cy),
                Point::new(cx, cy - 5.5),
                stroke::FOCUS,
                color,
            );
            p.line(
                Point::new(cx, cy),
                Point::new(cx + 4.0, cy + 2.0),
                stroke::FOCUS,
                color,
            );
            p.polygon(
                &[
                    Point::new(cx - 11.0, cy - 7.0),
                    Point::new(cx - 5.0, cy - 8.5),
                    Point::new(cx - 8.0, cy - 2.5),
                ],
                color,
            );
        }
        Section::Backup => {
            // Shield + check.
            p.polygon(
                &[
                    Point::new(cx, cy - 10.0),
                    Point::new(cx + 8.0, cy - 6.0),
                    Point::new(cx + 8.0, cy + 2.0),
                    Point::new(cx, cy + 10.0),
                    Point::new(cx - 8.0, cy + 2.0),
                    Point::new(cx - 8.0, cy - 6.0),
                ],
                color.with_alpha(wash_alpha::ICON),
            );
            p.line(
                Point::new(cx - 8.0, cy - 6.0),
                Point::new(cx, cy - 10.0),
                stroke::FOCUS,
                color,
            );
            p.line(
                Point::new(cx, cy - 10.0),
                Point::new(cx + 8.0, cy - 6.0),
                stroke::FOCUS,
                color,
            );
            p.line(
                Point::new(cx + 8.0, cy - 6.0),
                Point::new(cx + 8.0, cy + 2.0),
                stroke::FOCUS,
                color,
            );
            p.line(
                Point::new(cx + 8.0, cy + 2.0),
                Point::new(cx, cy + 10.0),
                stroke::FOCUS,
                color,
            );
            p.line(
                Point::new(cx, cy + 10.0),
                Point::new(cx - 8.0, cy + 2.0),
                stroke::FOCUS,
                color,
            );
            p.line(
                Point::new(cx - 8.0, cy + 2.0),
                Point::new(cx - 8.0, cy - 6.0),
                stroke::FOCUS,
                color,
            );
            p.line(
                Point::new(cx - 3.5, cy),
                Point::new(cx - 1.0, cy + 3.0),
                stroke::FOCUS,
                color,
            );
            p.line(
                Point::new(cx - 1.0, cy + 3.0),
                Point::new(cx + 4.0, cy - 3.0),
                stroke::FOCUS,
                color,
            );
        }
        Section::Startup => {
            // Power symbol.
            p.circle_border(Point::new(cx, cy + 1.0), 8.0, stroke::FOCUS, color);
            p.line(
                Point::new(cx, cy - 10.0),
                Point::new(cx, cy - 1.0),
                stroke::CHECK,
                color,
            );
        }
        Section::Reset => {
            // Warning triangle.
            p.polygon(
                &[
                    Point::new(cx, cy - 10.0),
                    Point::new(cx + 10.0, cy + 8.0),
                    Point::new(cx - 10.0, cy + 8.0),
                ],
                color.with_alpha(wash_alpha::ICON),
            );
            p.line(
                Point::new(cx, cy - 10.0),
                Point::new(cx + 10.0, cy + 8.0),
                stroke::FOCUS,
                color,
            );
            p.line(
                Point::new(cx + 10.0, cy + 8.0),
                Point::new(cx - 10.0, cy + 8.0),
                stroke::FOCUS,
                color,
            );
            p.line(
                Point::new(cx - 10.0, cy + 8.0),
                Point::new(cx, cy - 10.0),
                stroke::FOCUS,
                color,
            );
            p.line(
                Point::new(cx, cy - 3.0),
                Point::new(cx, cy + 3.0),
                stroke::GLYPH_BOLD,
                color,
            );
            p.circle(Point::new(cx, cy + 6.0), 1.4, color);
        }
        Section::Drive => {
            // USB stick.
            p.rounded_rect(
                Rect::new(cx - 5.0, cy - 2.0, 10.0, 12.0),
                2.0,
                color.with_alpha(wash_alpha::ICON),
            );
            p.border(
                Rect::new(cx - 5.0, cy - 2.0, 10.0, 12.0),
                2.0,
                stroke::FOCUS,
                color,
            );
            p.border(
                Rect::new(cx - 4.0, cy - 10.0, 8.0, 8.0),
                1.0,
                stroke::FOCUS,
                color,
            );
            p.circle(Point::new(cx, cy + 4.0), 2.0, color);
        }
    }
}

fn draw_check(p: &mut Painter, cx: f32, cy: f32, passed: bool, ok: Color, bad: Color) {
    if passed {
        p.line(
            Point::new(cx - 5.0, cy),
            Point::new(cx - 1.5, cy + 4.0),
            stroke::GLYPH_BOLD,
            ok,
        );
        p.line(
            Point::new(cx - 1.5, cy + 4.0),
            Point::new(cx + 5.5, cy - 4.5),
            stroke::GLYPH_BOLD,
            ok,
        );
    } else {
        p.line(
            Point::new(cx - 4.0, cy - 4.0),
            Point::new(cx + 4.0, cy + 4.0),
            stroke::GLYPH_BOLD,
            bad,
        );
        p.line(
            Point::new(cx + 4.0, cy - 4.0),
            Point::new(cx - 4.0, cy + 4.0),
            stroke::GLYPH_BOLD,
            bad,
        );
    }
}

// ---------- drawing: frame ----------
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
    // small 18px crab mark, no tile, coral-active sections.
    p.rounded_rect_gradient(l.sidebar, 0.0, pal.chrome, pal.chrome_bottom);
    suite::crab_mark(
        &mut p,
        Point::new(34.0, 36.0),
        icon_token(9.0),
        accent_fill(app),
    );
    text.draw(&mut p, "Recovery", 54.0, 42.0, 17.0, Color::WHITE);
    text.draw(
        &mut p,
        "Crabby restore & repair",
        28.0,
        72.0,
        12.5,
        Color::WHITE.with_alpha(200),
    );
    draw_sidebar(app, text, &mut p, &l);

    let score = app.derived.score;
    let sub = format!(
        "{}  \u{b7}  {} restore point(s)  \u{b7}  readiness {}% ({})  \u{b7}  destructive actions disabled",
        app.state.platform.label(),
        app.state.points.len(),
        score,
        RecoveryState::readiness_label(score)
    );
    let title_max = (l.accent_btn.x() - l.content.x() - 24.0).max(80.0);
    text.draw(
        &mut p,
        &text.fit(tr(app.locale, section_key(app.section)), 26.0, title_max),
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
    if app.state.sample_data {
        let bw = text.width("SAMPLE DATA", 11.5) + 20.0;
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
                "SAMPLE DATA",
                badge.center().x,
                badge.center().y + 4.0,
                11.5,
                warn(app),
            );
        }
    }
    draw_command_bar(app, text, &mut p, &l);

    match app.section {
        Section::Points => draw_points(app, text, &mut p, &l),
        Section::Backup => draw_backup(app, text, &mut p, &l),
        Section::Startup => draw_startup(app, text, &mut p, &l),
        Section::Reset => draw_reset(app, text, &mut p, &l),
        Section::Drive => draw_drive(app, text, &mut p, &l),
    }
    if app.ui_state != UiState::Normal {
        draw_state(app, text, &mut p, &l);
    }
    draw_status_bar(app, text, &mut p, &l);

    if app.dialog.is_some() {
        draw_dialog(app, text, &mut p, w, h);
    }
    app.a11y.draw_focus_ring(&mut p, &suite::palette(t.kind));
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
            !active && r.contains(app.hover) && app.dialog.is_none(),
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
    let fade = app
        .hover_fades
        .fade((1, 16), r.contains(app.hover) && app.dialog.is_none());
    if fade > 0.001 {
        p.rounded_rect(r, r.height() / 2.0, hover_fill(pal.teal_soft, fade));
    }
    text.draw_center(
        p,
        tr(app.locale, I18nKey::Refresh),
        r.center().x,
        r.center().y + 5.0,
        13.0,
        pal.ink,
    );
}

/// Empty/error/loading overlay card (render-only forced;
/// error Refresh is the real refresh click target in pill).
fn draw_state(app: &App, text: &Text, p: &mut Painter, l: &Layout) {
    let pal = app_palette(app.theme.kind);
    let card = Rect::new(
        l.content.center().x - panel_size::STATE_W / 2.0,
        260.0,
        panel_size::STATE_W,
        panel_size::STATE_H,
    );
    // Opaque: pal.card is a translucent overlay and the table
    // behind would bleed through the state text.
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
            "No restore points to show",
            "Nothing was found on this machine yet. Set up Timeshift or Snapper, then press Refresh.",
        ),
        UiState::Error => (
            "Recovery scan could not be read",
            "Providers could not be scanned. Check they are available, then press Refresh to try again.",
        ),
        UiState::Loading => (
            "Scanning recovery providers\u{2026}",
            "Reading restore points and backup status. Large snapshot stores can take a moment.",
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
        // Indeterminate bar (render QA only; live refresh is
        // synchronous and never shows this).
        let bar = Rect::new(card.center().x - 110.0, card.bottom() - 42.0, 220.0, 6.0);
        p.rounded_rect(bar, 3.0, pal.line);
        p.rounded_rect(
            Rect::new(bar.x(), bar.y(), 88.0, 6.0),
            3.0,
            accent_fill(app),
        );
    }
}

fn section_key(section: Section) -> I18nKey {
    match section {
        Section::Points => I18nKey::Points,
        Section::Backup => I18nKey::Backup,
        Section::Startup => I18nKey::Startup,
        Section::Reset => I18nKey::Reset,
        Section::Drive => I18nKey::Drive,
    }
}

/// Semantic hits for keyboard/AT: nav, theme, refresh, status_bar.
/// Activation reuses click() at the rect centre, so pointer,
/// keyboard and AT cannot drift apart.
fn build_hits(app: &App, w: f32, h: f32) -> (Hits, Vec<(String, Rect)>) {
    // Modal: no background semantic hits (refresh, nav,
    // theme, status_bar) are exposed to keyboard/AT while a
    // dialog is open.
    if app.dialog.is_some() {
        return (Hits::default(), Vec::new());
    }
    let l = layout_content(w, h);
    let mut hits = Hits::default();
    let mut rects = Vec::new();
    let push = |hits: &mut Hits,
                rects: &mut Vec<(String, Rect)>,
                r: Rect,
                id: &str,
                label: &str,
                selected: bool| {
        hits.push_semantic(r, id, HitMeta::button(label.to_string()).selected(selected));
        rects.push((id.to_string(), r));
    };
    for (i, section) in Section::ALL.iter().enumerate() {
        push(
            &mut hits,
            &mut rects,
            l.nav[i],
            &format!("nav:{i}"),
            tr(app.locale, section_key(*section)),
            app.section == *section,
        );
    }
    push(
        &mut hits,
        &mut rects,
        l.accent_btn,
        "accent",
        "Accent",
        false,
    );
    for (i, name) in ["Light", "Dark", "Glass"].iter().enumerate() {
        push(
            &mut hits,
            &mut rects,
            l.theme_btns[i],
            &format!("theme:{i}"),
            name,
            app.theme.kind == [ThemeKind::Light, ThemeKind::Dark, ThemeKind::Glass][i],
        );
    }
    push(
        &mut hits,
        &mut rects,
        l.refresh_btn,
        "refresh",
        tr(app.locale, I18nKey::Refresh),
        false,
    );
    // Footer hits mirror draw_status_bar per section: no invisible
    // secondary button, labels match what is on screen.
    let (primary, secondary) = match app.section {
        Section::Points => (I18nKey::CreatePoint, Some(I18nKey::RestoreSelected)),
        Section::Drive => (I18nKey::PlanDrive, Some(I18nKey::WriteDrive)),
        Section::Reset => (I18nKey::ResetDisabled, None),
        _ => (I18nKey::CreatePoint, None),
    };
    push(
        &mut hits,
        &mut rects,
        l.primary_btn,
        "primary",
        tr(app.locale, primary),
        false,
    );
    if let Some(secondary) = secondary {
        push(
            &mut hits,
            &mut rects,
            l.secondary_btn,
            "secondary",
            tr(app.locale, secondary),
            false,
        );
    }
    (hits, rects)
}

fn draw_sidebar(app: &App, text: &Text, p: &mut Painter, l: &Layout) {
    let pal = app_palette(app.theme.kind);
    let white_a = Color::WHITE.with_alpha(200);
    text.draw(p, "SECTIONS", 28.0, 112.0, 12.0, white_a);
    for (i, section) in Section::ALL.iter().enumerate() {
        let r = l.nav[i];
        let active = app.section == *section;
        let fade = app.hover_fades.fade(
            (0, i),
            !active && r.contains(app.hover) && app.dialog.is_none(),
        );
        if active {
            p.rounded_rect(r, radius_token(12.0), accent_fill(app));
        } else if fade > 0.001 {
            p.rounded_rect(r, radius_token(12.0), hover_fill(pal.teal_soft, fade));
        }
        let fg = if active { pal.on_accent } else { Color::WHITE };
        draw_icon(p, *section, r.x() + 26.0, r.center().y, fg);
        let label = tr(app.locale, section_key(*section));
        let label_max = if *section == Section::Reset {
            r.width() - 48.0 - (text.width(tr(app.locale, I18nKey::Disabled), 11.5) + 26.0)
        } else {
            r.width() - 50.0
        };
        text.draw(
            p,
            &text.fit(label, 14.0, label_max),
            r.x() + 48.0,
            r.center().y + 5.0,
            14.0,
            fg,
        );
        if *section == Section::Reset {
            chip(
                app,
                text,
                p,
                tr(app.locale, I18nKey::Disabled),
                r.right() - 8.0,
                r.center().y,
                if active {
                    pal.on_accent
                } else {
                    app.theme.danger
                },
            );
        }
    }

    // Providers mini-list pinned to the sidebar foot.
    let base =
        l.sidebar.bottom() - 16.0 - app.state.providers.len() as f32 * row_pitch::PROVIDER - 28.0;
    text.draw(
        p,
        tr(app.locale, I18nKey::Providers),
        28.0,
        base,
        11.5,
        white_a,
    );
    for (i, provider) in app.state.providers.iter().enumerate() {
        let y = base + 22.0 + i as f32 * row_pitch::PROVIDER;
        p.circle(
            Point::new(34.0, y - 4.0),
            4.5,
            status_color(app, provider.status),
        );
        let status_w = text.width(provider.status.label(), 11.5);
        let name_max = (248.0 - status_w - 10.0) - 48.0;
        text.draw(
            p,
            &text.fit(
                if provider.kind == ProviderKind::Btrfs {
                    "Btrfs"
                } else {
                    provider.name()
                },
                13.0,
                name_max.max(40.0),
            ),
            48.0,
            y,
            13.0,
            Color::WHITE,
        );
        text.draw_right(p, provider.status.label(), 248.0, y, 11.5, white_a);
    }
}

fn meter(app: &App, p: &mut Painter, r: Rect, pct: f32, fill: Color) {
    p.rounded_rect(r, r.height() / 2.0, app.theme.control_hover);
    // NaN/inf percents render as empty, never NaN geometry.
    let pct = if pct.is_finite() {
        pct.clamp(0.0, 100.0)
    } else {
        0.0
    };
    let w = (r.width() * (pct / 100.0)).max(if pct > 0.0 { r.height() } else { 0.0 });
    if w > 0.0 {
        p.rounded_rect(
            Rect::new(r.x(), r.y(), w.min(r.width()), r.height()),
            r.height() / 2.0,
            fill,
        );
    }
}

/// Titled checklist panel used to close out sections with the
/// verifiable facts behind a score or a gate.
fn checklist_panel(
    app: &App,
    text: &Text,
    p: &mut Painter,
    r: Rect,
    title: &str,
    items: &[(bool, String)],
) {
    let t = &app.theme;
    panel(app, p, r, t.radius_lg);
    text.draw(p, title, r.x() + 20.0, r.y() + 32.0, 15.0, t.text);
    let mut y = r.y() + 60.0;
    for (ok, item) in items {
        if y > r.bottom() - 14.0 {
            break;
        }
        draw_check(p, r.x() + 30.0, y - 4.0, *ok, good(app), warn(app));
        let lines = text.wrap(item, 13.0, r.width() - 84.0, 2);
        for (i, line) in lines.iter().enumerate() {
            text.draw(
                p,
                line,
                r.x() + 52.0,
                y + i as f32 * 18.0,
                13.0,
                t.text_muted,
            );
        }
        y += lines.len() as f32 * 18.0 + 10.0;
    }
    if r.bottom() - y > 44.0 {
        text.draw(
            p,
            "Every action here is audited; destructive actions are denied and logged.",
            r.x() + 20.0,
            r.bottom() - 20.0,
            12.0,
            t.text_faint,
        );
    }
}

fn draw_points(app: &App, text: &Text, p: &mut Painter, l: &Layout) {
    let t = &app.theme;
    let now = now_unix();
    let cards = cards_row(l.content);
    let (score, reasons) = (app.derived.score, &app.derived.reasons);

    // Readiness card.
    let r = cards[0];
    panel(app, p, r, t.radius_lg);
    text.draw(
        p,
        "READINESS",
        r.x() + 16.0,
        r.y() + 26.0,
        12.0,
        t.text_muted,
    );
    text.draw(
        p,
        &format!("{score}%"),
        r.x() + 16.0,
        r.y() + 62.0,
        30.0,
        t.text,
    );
    text.draw(
        p,
        RecoveryState::readiness_label(score),
        r.x() + 16.0 + text.width(&format!("{score}%"), 30.0) + 12.0,
        r.y() + 62.0,
        14.0,
        if score >= 55 { good(app) } else { warn(app) },
    );
    meter(
        app,
        p,
        Rect::new(r.x() + 16.0, r.bottom() - 24.0, r.width() - 32.0, 8.0),
        score as f32,
        if score >= 55 { good(app) } else { warn(app) },
    );

    // Points card.
    let r = cards[1];
    panel(app, p, r, t.radius_lg);
    text.draw(
        p,
        "RESTORE POINTS",
        r.x() + 16.0,
        r.y() + 26.0,
        12.0,
        t.text_muted,
    );
    text.draw(
        p,
        &app.state.points.len().to_string(),
        r.x() + 16.0,
        r.y() + 62.0,
        30.0,
        t.text,
    );
    let latest = match app.state.latest_point() {
        Some(pt) => match pt.created_unix {
            Some(ts) => format!("latest {}", format_age(now, ts)),
            None => "latest date unknown".into(),
        },
        None => "none found on this machine".into(),
    };
    text.draw(p, &latest, r.x() + 16.0, r.y() + 86.0, 12.5, t.text_muted);

    // Backup card.
    let r = cards[2];
    panel(app, p, r, t.radius_lg);
    text.draw(p, "BACKUP", r.x() + 16.0, r.y() + 26.0, 12.0, t.text_muted);
    let best = app
        .state
        .backups
        .iter()
        .find(|b| b.state == BackupState::Healthy)
        .or_else(|| app.state.backups.first());
    match best {
        Some(b) => {
            p.circle(
                Point::new(r.x() + 22.0, r.y() + 52.0),
                6.0,
                backup_color(app, b.state),
            );
            text.draw(p, b.state.label(), r.x() + 38.0, r.y() + 60.0, 20.0, t.text);
            text.draw(
                p,
                &text.fit(&b.detail, 12.5, r.width() - 32.0),
                r.x() + 16.0,
                r.y() + 86.0,
                12.5,
                t.text_muted,
            );
        }
        None => {
            text.draw(p, "Unknown", r.x() + 16.0, r.y() + 60.0, 20.0, t.text);
        }
    }

    // Table.
    let table = points_table(l.content);
    panel(app, p, table, t.radius_lg);
    let hy = table.y() + table_header_h() / 2.0 + 5.0;
    let label_x = table.x() + 44.0;
    let provider_x = table.x() + table.width() * 0.44;
    let created_x = table.x() + table.width() * 0.60;
    text.draw(p, "Restore point", label_x, hy, 13.0, t.text_muted);
    text.draw(p, "Provider", provider_x, hy, 13.0, t.text_muted);
    text.draw(p, "Created", created_x, hy, 13.0, t.text_muted);
    text.draw_right(p, "Kind", table.right() - 96.0, hy, 13.0, t.text_muted);
    text.draw_right(p, "Size", table.right() - 20.0, hy, 13.0, t.text_muted);
    p.line(
        Point::new(table.x() + 12.0, table.y() + table_header_h()),
        Point::new(table.right() - 12.0, table.y() + table_header_h()),
        stroke::HAIRLINE,
        t.border,
    );

    if app.state.points.is_empty() {
        let cx = table.center().x;
        draw_icon(p, Section::Points, cx, table.y() + 92.0, t.text_faint);
        text.draw_center(
            p,
            "No restore points found",
            cx,
            table.y() + 132.0,
            16.0,
            t.text,
        );
        let detail = app
            .state
            .providers
            .iter()
            .map(|pr| format!("{}: {}", pr.name(), pr.detail))
            .collect::<Vec<_>>()
            .join("  ");
        let lines = text.wrap(&detail, 13.0, table.width() - 160.0, 3);
        for (i, line) in lines.iter().enumerate() {
            text.draw_center(
                p,
                line,
                cx,
                table.y() + 158.0 + i as f32 * 19.0,
                13.0,
                t.text_muted,
            );
        }
        text.draw_center(
            p,
            "Nothing is invented: set up Timeshift or Snapper, then Refresh.",
            cx,
            table.y() + 158.0 + lines.len() as f32 * 19.0 + 8.0,
            13.0,
            t.text_faint,
        );
    } else {
        let page = visible_rows(table);
        p.push_clip(Rect::new(
            table.x() + 1.0,
            table.y() + table_header_h(),
            table.width() - 2.0,
            table.height() - table_header_h() - 4.0,
        ));
        for (i, point) in app
            .state
            .points
            .iter()
            .skip(app.scroll)
            .take(page)
            .enumerate()
        {
            let _idx = app.scroll + i;
            let r = Rect::new(
                table.x() + 6.0,
                table.y() + table_header_h() + 4.0 + i as f32 * row_h(),
                table.width() - 12.0,
                row_h() - 2.0,
            );
            let selected = app.selected.as_deref() == Some(point.id.as_str());
            if selected {
                p.rounded_rect(r, radius_token(10.0), app_palette(t.kind).teal_soft);
                p.rounded_rect(
                    Rect::new(r.x(), r.y() + 6.0, 4.0, r.height() - 12.0),
                    2.0,
                    accent_fill(app),
                );
            } else if r.contains(app.hover) && app.dialog.is_none() {
                p.rounded_rect(r, radius_token(10.0), app_palette(t.kind).teal_soft);
            }
            let base = r.center().y + 5.0;
            p.circle(
                Point::new(table.x() + 26.0, r.center().y),
                4.5,
                if point.verified { good(app) } else { warn(app) },
            );
            text.draw(
                p,
                &text.fit(&point.label, 14.0, provider_x - label_x - 16.0),
                label_x,
                base,
                14.0,
                t.text,
            );
            let provider_name = app
                .state
                .provider(&point.provider_id)
                .map(|pr| pr.name())
                .unwrap_or(&point.provider_id);
            text.draw(p, provider_name, provider_x, base, 13.0, t.text_muted);
            let chip_w = text.width(point.kind.label(), 11.5) + 18.0;
            let created_max = (table.right() - 96.0 - chip_w - 12.0) - created_x;
            text.draw(
                p,
                &text.fit(&point.created_label, 13.0, created_max.max(60.0)),
                created_x,
                base,
                13.0,
                t.text_muted,
            );
            chip(
                app,
                text,
                p,
                point.kind.label(),
                table.right() - 96.0,
                r.center().y,
                info(app),
            );
            let size = point
                .size_bytes
                .map(format_bytes)
                .unwrap_or_else(|| "—".into());
            text.draw_right(p, &size, table.right() - 20.0, base, 13.0, t.text);
        }
        p.pop_clip();
        if app.state.points.len() > page {
            let track = Rect::new(
                table.right() - 8.0,
                table.y() + table_header_h() + 6.0,
                4.0,
                table.height() - table_header_h() - 12.0,
            );
            p.rounded_rect(track, 2.0, t.border.with_alpha(wash_alpha::TRACK));
            let thumb_h = (track.height() * page as f32 / app.state.points.len() as f32).max(28.0);
            let max_scroll = app.state.points.len() - page;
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

    if !app.state.points.is_empty() {
        let strip_y = table.bottom() - 68.0;
        let rows_end = table.y()
            + table_header_h()
            + 4.0
            + app.state.points.len().min(visible_rows(table)) as f32 * row_h();
        if strip_y > rows_end + 8.0 {
            p.line(
                Point::new(table.x() + 12.0, strip_y),
                Point::new(table.right() - 12.0, strip_y),
                stroke::HAIRLINE,
                t.border,
            );
            text.draw(
                p,
                "WHY THIS SCORE",
                table.x() + 20.0,
                strip_y + 26.0,
                11.5,
                t.text_faint,
            );
            text.draw_wrapped(
                p,
                &reasons.join("  \u{b7}  "),
                table.x() + 20.0,
                strip_y + 50.0,
                12.5,
                table.width() - 40.0,
                1,
                t.text_muted,
            );
        }
    }

    // Detail panel.
    let detail = detail_panel(l.content);
    panel(app, p, detail, t.radius_lg);
    match app.selected_point() {
        Some(point) => {
            text.draw(
                p,
                &text.fit(&point.label, 14.5, detail.width() - 220.0),
                detail.x() + 16.0,
                detail.y() + 28.0,
                14.5,
                t.text,
            );
            chip(
                app,
                text,
                p,
                if point.verified {
                    "Verified on disk"
                } else if app.state.sample_data {
                    "Sample data"
                } else {
                    "Unverified"
                },
                detail.right() - 16.0,
                detail.y() + 22.0,
                if point.verified { good(app) } else { warn(app) },
            );
            text.draw_wrapped(
                p,
                &format!("{}  ·  {}", point.id, point.description),
                detail.x() + 16.0,
                detail.y() + 50.0,
                12.5,
                detail.width() - 32.0,
                1,
                t.text_muted,
            );
            // Retention proposal for this point (planning only:
            // this build never deletes a restore point).
            if let Some(d) = app
                .derived
                .retention
                .iter()
                .find(|d| d.point_id == point.id)
            {
                text.draw(
                    p,
                    &text.fit(
                        &format!(
                            "Retention plan: {} - {} (proposal only, nothing is deleted)",
                            if d.keep { "keep" } else { "prune candidate" },
                            d.reason
                        ),
                        12.0,
                        detail.width() - 32.0,
                    ),
                    detail.x() + 16.0,
                    detail.y() + 70.0,
                    12.0,
                    t.text_faint,
                );
            }
        }
        None => {
            text.draw(
                p,
                "Select a restore point to see its details. Restoring is disabled in this build; the provider's own flow stays authoritative.",
                detail.x() + 16.0,
                detail.y() + 34.0,
                13.0,
                t.text_muted,
            );
            let notes = app.state.notes.join(" ");
            text.draw(
                p,
                &text.fit(&notes, 12.5, detail.width() - 32.0),
                detail.x() + 16.0,
                detail.y() + 58.0,
                12.5,
                t.text_faint,
            );
        }
    }
}

fn section_header(app: &App, text: &Text, p: &mut Painter, content: Rect, _title: &str, sub: &str) {
    // Section name is the content title in the frame header;
    // here only the explanatory subtitle (no duplicate title).
    text.draw(
        p,
        &text.fit(sub, 13.0, content.width()),
        content.x(),
        content.y() + 24.0,
        13.0,
        app.theme.text_muted,
    );
}

fn draw_backup(app: &App, text: &Text, p: &mut Painter, l: &Layout) {
    let t = &app.theme;
    section_header(
        app,
        text,
        p,
        l.content,
        "Backup status",
        "Derived only from readable snapshot stores. Unknown means unknown, never a guess.",
    );
    let top = l.content.y() + 72.0;
    for (i, backup) in app.state.backups.iter().enumerate() {
        let r = list_row(l.content, i, top, row_pitch::LIST_BACKUP_H);
        if r.bottom() > l.content.bottom() {
            break;
        }
        panel(app, p, r, t.radius_lg);
        let provider = app.state.provider(&backup.provider_id);
        draw_icon(
            p,
            Section::Backup,
            r.x() + 34.0,
            r.center().y,
            backup_color(app, backup.state),
        );
        text.draw(
            p,
            provider.map(|pr| pr.name()).unwrap_or(&backup.provider_id),
            r.x() + 64.0,
            r.y() + 32.0,
            15.5,
            t.text,
        );
        chip(
            app,
            text,
            p,
            backup.state.label(),
            r.right() - 16.0,
            r.y() + 26.0,
            backup_color(app, backup.state),
        );
        let last = match backup.last_backup_unix {
            Some(ts) => format!(
                "Last point {} ({})",
                format_unix_utc(ts),
                format_age(now_unix(), ts)
            ),
            None => "No backup point recorded".into(),
        };
        let dest = backup
            .destination
            .as_deref()
            .map(|d| format!("  ·  {d}"))
            .unwrap_or_default();
        text.draw(
            p,
            &text.fit(&format!("{last}{dest}"), 13.0, r.width() - 96.0),
            r.x() + 64.0,
            r.y() + 56.0,
            13.0,
            t.text_muted,
        );
        text.draw(
            p,
            &text.fit(&backup.detail, 12.5, r.width() - 96.0),
            r.x() + 64.0,
            r.y() + 78.0,
            12.5,
            t.text_faint,
        );
    }

    let rows_bottom =
        top + app.state.backups.len() as f32 * (row_pitch::LIST_BACKUP_H + row_pitch::LIST_GAP);
    if l.content.bottom() - rows_bottom > 120.0 {
        let (score, reasons) = (app.derived.score, &app.derived.reasons);
        // Structured checks, not string prefixes: a stale or
        // future-dated reason must not render as a green check.
        let now = now_unix();
        let fresh_verified = app
            .state
            .points
            .iter()
            .filter(|p| p.verified)
            .filter_map(|p| p.created_unix)
            .any(|t| {
                crabby_recovery::sane_point_time(t, now) && now.saturating_sub(t) <= 7 * 86_400
            });
        let items: Vec<(bool, String)> = vec![
            (
                app.state.usable_providers() > 0,
                "A snapshot provider is available.".into(),
            ),
            (
                app.state.points.iter().any(|p| p.verified),
                "A verified restore point exists.".into(),
            ),
            (
                fresh_verified,
                "The latest verified point is within 7 days.".into(),
            ),
            (
                app.state
                    .backups
                    .iter()
                    .any(|b| b.state == BackupState::Healthy),
                "A backup is confirmed up to date.".into(),
            ),
        ];
        let _ = &reasons;
        checklist_panel(
            app,
            text,
            p,
            Rect::new(
                l.content.x(),
                rows_bottom + 4.0,
                l.content.width(),
                l.content.bottom() - rows_bottom - 4.0,
            ),
            &format!(
                "Readiness {}% \u{2014} {}",
                score,
                RecoveryState::readiness_label(score)
            ),
            &items,
        );
    }
}

fn draw_startup(app: &App, text: &Text, p: &mut Painter, l: &Layout) {
    let t = &app.theme;
    section_header(
        app,
        text,
        p,
        l.content,
        "Startup repair & boot options",
        "Information only: these paths run in firmware or the OS recovery environment, never from here.",
    );
    let top = l.content.y() + 72.0;
    for (i, opt) in app.state.boot_options.iter().enumerate() {
        let r = list_row(l.content, i, top, row_pitch::LIST_STARTUP_H);
        if r.bottom() > l.content.bottom() {
            break;
        }
        panel(app, p, r, t.radius_lg);
        draw_icon(p, Section::Startup, r.x() + 34.0, r.center().y, info(app));
        text.draw(p, &opt.title, r.x() + 64.0, r.y() + 30.0, 15.5, t.text);
        chip(
            app,
            text,
            p,
            opt.availability.label(),
            r.right() - 16.0,
            r.y() + 24.0,
            info(app),
        );
        let mut detail = opt.detail.clone();
        if let Some(reference) = &opt.reference {
            detail = format!("{detail}  Reference: {reference}");
        }
        text.draw_wrapped(
            p,
            &detail,
            r.x() + 64.0,
            r.y() + 54.0,
            12.5,
            r.width() - 96.0,
            2,
            t.text_muted,
        );
    }
}

fn draw_reset(app: &App, text: &Text, p: &mut Painter, l: &Layout) {
    let t = &app.theme;
    section_header(
        app,
        text,
        p,
        l.content,
        "System reset",
        "Every reset path is disabled in Crabby Recovery. This page explains the options; it cannot run them.",
    );
    // Warning banner.
    let banner = Rect::new(
        l.content.x(),
        l.content.y() + 68.0,
        l.content.width(),
        panel_size::BANNER_H,
    );
    p.rounded_rect(
        banner,
        t.radius_lg,
        t.danger.with_alpha(if t.is_glass() {
            wash_alpha::HOVER_STRONG
        } else {
            wash_alpha::CHIP
        }),
    );
    p.border(
        banner,
        t.radius_lg,
        stroke::HAIRLINE,
        t.danger.with_alpha(150),
    );
    draw_icon(
        p,
        Section::Reset,
        banner.x() + 32.0,
        banner.center().y,
        t.danger,
    );
    text.draw_wrapped(
        p,
        "Dangerous and disabled: reset erases apps, settings and possibly every file. Verify a backup first, then use the OS vendor flow.",
        banner.x() + 60.0,
        banner.y() + 24.0,
        13.0,
        banner.width() - 84.0,
        2,
        t.text,
    );
    let top = banner.bottom() + 14.0;
    for (i, opt) in app.state.reset_options.iter().enumerate() {
        let r = list_row(l.content, i, top, row_pitch::LIST_RESET_H);
        if r.bottom() > l.content.bottom() {
            break;
        }
        panel(app, p, r, t.radius_lg);
        draw_icon(p, Section::Reset, r.x() + 34.0, r.y() + 36.0, t.danger);
        text.draw(
            p,
            &text.fit(&opt.title, 15.5, r.width() - 320.0),
            r.x() + 64.0,
            r.y() + 32.0,
            15.5,
            t.text,
        );
        let mut right = r.right() - 16.0;
        right = chip(app, text, p, "DISABLED", right, r.y() + 26.0, t.danger) - 8.0;
        right = chip(
            app,
            text,
            p,
            opt.danger.label(),
            right,
            r.y() + 26.0,
            warn(app),
        ) - 8.0;
        chip(
            app,
            text,
            p,
            if opt.keeps_files {
                "Keeps files"
            } else {
                "Erases files"
            },
            right,
            r.y() + 26.0,
            if opt.keeps_files { info(app) } else { t.danger },
        );
        text.draw_wrapped(
            p,
            &opt.detail,
            r.x() + 64.0,
            r.y() + 58.0,
            12.5,
            r.width() - 240.0,
            2,
            t.text_muted,
        );
        let btn = Rect::new(
            r.right() - 156.0,
            r.bottom() - 48.0,
            140.0,
            control_token(34.0),
        );
        button(
            app,
            text,
            p,
            btn,
            "Why disabled?",
            ButtonStyle::DangerDisabled,
        );
    }

    let rows_bottom = top
        + app.state.reset_options.len() as f32 * (row_pitch::LIST_RESET_H + row_pitch::LIST_GAP);
    if l.content.bottom() - rows_bottom > 110.0 {
        checklist_panel(
            app,
            text,
            p,
            Rect::new(
                l.content.x(),
                rows_bottom + 4.0,
                l.content.width(),
                l.content.bottom() - rows_bottom - 4.0,
            ),
            "Before any reset (vendor flow)",
            &[
                (
                    app.state.usable_providers() > 0
                        && app.state.points.iter().filter(|p| p.verified).filter_map(|p| p.created_unix).any(|t| {
                            crabby_recovery::sane_point_time(t, now_unix())
                                && now_unix().saturating_sub(t) <= 7 * 86_400
                        }),
                    "A snapshot provider is available and its latest verified point is recent.".into(),
                ),
                (
                    app.state
                        .backups
                        .iter()
                        .any(|b| b.state == BackupState::Healthy),
                    "A backup is confirmed up to date, not just scheduled.".into(),
                ),
                (
                    false,
                    "A recovery drive exists and has been test-booted (creation is disabled here).".into(),
                ),
                (
                    false,
                    "Account keys, licences and 2FA recovery codes are stored outside this machine.".into(),
                ),
            ],
        );
    }
}

fn draw_drive(app: &App, text: &Text, p: &mut Painter, l: &Layout) {
    let t = &app.theme;
    section_header(
        app,
        text,
        p,
        l.content,
        "Recovery drive",
        "Creator model: requirements, validation and steps. Writing to a device is disabled in this build.",
    );
    let top = l.content.y() + 72.0;
    let left_w = (l.content.width() - 12.0) * 0.56;
    let left = Rect::new(l.content.x(), top, left_w, l.content.height() - 72.0);
    let right = Rect::new(
        l.content.x() + left_w + 12.0,
        top,
        l.content.width() - left_w - 12.0,
        l.content.height() - 72.0,
    );
    panel(app, p, left, t.radius_lg);
    draw_icon(
        p,
        Section::Drive,
        left.x() + 34.0,
        left.y() + 38.0,
        info(app),
    );
    text.draw(p, "Plan", left.x() + 64.0, left.y() + 46.0, 16.0, t.text);
    let plan = &app.derived.drive_plan;
    let rows = [
        ("Minimum size", format_bytes(plan.required_bytes)),
        ("Target filesystem", plan.target_filesystem.clone()),
        ("Candidate device", "None identified".into()),
        ("Writable", "No — disabled".into()),
    ];
    for (i, (k, v)) in rows.iter().enumerate() {
        let y = left.y() + 86.0 + i as f32 * row_pitch::PLAN;
        text.draw(p, k, left.x() + 20.0, y, 13.0, t.text_muted);
        text.draw(
            p,
            &text.fit(v, 13.0, left.width() - 190.0),
            left.x() + 170.0,
            y,
            13.0,
            t.text,
        );
    }
    text.draw(
        p,
        "STEPS",
        left.x() + 20.0,
        left.y() + 238.0,
        11.5,
        t.text_faint,
    );
    for (i, step) in plan.steps.iter().enumerate() {
        let y = left.y() + 264.0 + i as f32 * row_pitch::STEP;
        p.circle(
            Point::new(left.x() + 30.0, y - 4.0),
            10.0,
            info(app).with_alpha(wash_alpha::ICON),
        );
        text.draw_center(p, &(i + 1).to_string(), left.x() + 30.0, y, 12.0, info(app));
        text.draw_wrapped(
            p,
            step,
            left.x() + 52.0,
            y,
            12.5,
            left.width() - 76.0,
            2,
            t.text_muted,
        );
    }

    panel(app, p, right, t.radius_lg);
    text.draw(
        p,
        "Blockers",
        right.x() + 20.0,
        right.y() + 36.0,
        16.0,
        t.text,
    );
    chip(
        app,
        text,
        p,
        "WRITE DISABLED",
        right.right() - 16.0,
        right.y() + 30.0,
        t.danger,
    );
    let mut y = right.y() + 70.0;
    for blocker in &plan.blockers {
        draw_check(p, right.x() + 28.0, y - 4.0, false, good(app), t.danger);
        let lines = text.wrap(blocker, 12.5, right.width() - 76.0, 3);
        for (i, line) in lines.iter().enumerate() {
            text.draw(
                p,
                line,
                right.x() + 48.0,
                y + i as f32 * 17.0,
                12.5,
                t.text_muted,
            );
        }
        y += lines.len() as f32 * 17.0 + 16.0;
    }
    y += 6.0;
    let after = text.draw_wrapped(
        p,
        &plan.blocked_reason,
        right.x() + 20.0,
        y,
        12.5,
        right.width() - 40.0,
        5,
        t.text_faint,
    );
    let mut hy = after + 22.0;
    text.draw(
        p,
        "A PRIVILEGED HELPER MUST PROVE",
        right.x() + 20.0,
        hy,
        11.5,
        t.text_faint,
    );
    hy += 28.0;
    for item in [
        "Target device identity (serial + size) matches what the user confirmed.",
        "Target is not the system disk and holds no mounted system volume.",
        "Written image checksums verify before the drive is called ready.",
    ] {
        draw_check(p, right.x() + 28.0, hy - 4.0, false, good(app), warn(app));
        let lines = text.wrap(item, 12.5, right.width() - 76.0, 2);
        for (i, line) in lines.iter().enumerate() {
            text.draw(
                p,
                line,
                right.x() + 48.0,
                hy + i as f32 * 17.0,
                12.5,
                t.text_muted,
            );
        }
        hy += lines.len() as f32 * 17.0 + 14.0;
    }
    let vy = left.y() + 452.0;
    if vy + 90.0 < left.bottom() {
        text.draw(
            p,
            "VALIDATION RULES",
            left.x() + 20.0,
            vy,
            11.5,
            t.text_faint,
        );
        for (i, rule) in [
            "Removable media only; the system disk is always rejected.",
            "At least 8.0 GiB; unidentified devices are never planned against.",
            "Model-ready still means not writable until a helper exists.",
        ]
        .iter()
        .enumerate()
        {
            text.draw_wrapped(
                p,
                rule,
                left.x() + 20.0,
                vy + 26.0 + i as f32 * 24.0,
                12.5,
                left.width() - 40.0,
                1,
                t.text_muted,
            );
        }
    }
}

fn draw_status_bar(app: &App, text: &Text, p: &mut Painter, l: &Layout) {
    let t = &app.theme;
    let pal = app_palette(t.kind);
    p.rounded_rect(l.status_bar, radius_token(16.0), pal.card);
    p.border(l.status_bar, radius_token(16.0), stroke::HAIRLINE, pal.line);
    p.circle(
        Point::new(l.status_bar.x() + 18.0, l.status_bar.center().y),
        4.0,
        accent_fill(app),
    );
    let status = format!(
        "{}  ·  audit: {} entr{}",
        app.status,
        app.audit.entries().len(),
        if app.audit.entries().len() == 1 {
            "y"
        } else {
            "ies"
        }
    );
    text.draw(
        p,
        &text.fit(
            &status,
            12.5,
            (l.secondary_btn.x() - l.status_bar.x() - 46.0).max(60.0),
        ),
        l.status_bar.x() + 30.0,
        l.status_bar.center().y + 4.0,
        12.5,
        t.text_muted,
    );
    match app.section {
        Section::Points => {
            button(
                app,
                text,
                p,
                l.secondary_btn,
                tr(app.locale, I18nKey::RestoreSelected),
                ButtonStyle::DangerDisabled,
            );
            button(
                app,
                text,
                p,
                l.primary_btn,
                tr(app.locale, I18nKey::CreatePoint),
                ButtonStyle::Primary,
            );
        }
        Section::Drive => {
            button(
                app,
                text,
                p,
                l.secondary_btn,
                tr(app.locale, I18nKey::WriteDrive),
                ButtonStyle::DangerDisabled,
            );
            button(
                app,
                text,
                p,
                l.primary_btn,
                tr(app.locale, I18nKey::PlanDrive),
                ButtonStyle::Primary,
            );
        }
        Section::Reset => {
            button(
                app,
                text,
                p,
                l.primary_btn,
                tr(app.locale, I18nKey::ResetDisabled),
                ButtonStyle::DangerDisabled,
            );
        }
        _ => {
            button(
                app,
                text,
                p,
                l.primary_btn,
                tr(app.locale, I18nKey::CreatePoint),
                ButtonStyle::Primary,
            );
        }
    }
}

// ---------- dialogs (always opaque) ----------
fn dialog_rect(w: f32, h: f32, dw: f32, dh: f32) -> Rect {
    Rect::new((w - dw) / 2.0, (h - dh) / 2.0, dw, dh)
}

struct DialogLayout {
    rect: Rect,
    close_btn: Rect,
    primary_btn: Rect,
    label_field: Rect,
    phrase_field: Rect,
    admin_box: Rect,
}

fn dialog_layout(app: &App, w: f32, h: f32) -> DialogLayout {
    let dh = match app.dialog {
        Some(Dialog::Create) => dialog::CREATE.height,
        Some(Dialog::Drive) => dialog::DRIVE.height,
        _ => dialog::RESET.height,
    };
    let rect = dialog_rect(w, h, dialog::CREATE.width, dh);
    let primary_btn = Rect::new(
        rect.right() - 24.0 - 170.0,
        rect.bottom() - 60.0,
        170.0,
        control_token(38.0),
    );
    let close_btn = Rect::new(
        primary_btn.x() - 12.0 - 110.0,
        rect.bottom() - 60.0,
        110.0,
        control_token(38.0),
    );
    DialogLayout {
        rect,
        close_btn,
        primary_btn,
        label_field: Rect::new(
            rect.x() + 24.0,
            rect.y() + 118.0,
            rect.width() - 48.0,
            control_token(40.0),
        ),
        phrase_field: Rect::new(
            rect.x() + 24.0,
            rect.y() + 196.0,
            rect.width() - 48.0,
            control_token(40.0),
        ),
        admin_box: Rect::new(rect.x() + 24.0, rect.y() + 252.0, 22.0, 22.0),
    }
}

fn draw_field(
    app: &App,
    text: &Text,
    p: &mut Painter,
    r: Rect,
    value: &str,
    placeholder: &str,
    focused: bool,
) {
    let t = &app.theme;
    // Opaque field fill even in Glass.
    let fill = app_palette(t.kind).bg_bottom.with_alpha(255);
    p.rounded_rect(r, radius_token(9.0), fill);
    p.border(
        r,
        radius_token(9.0),
        if focused {
            stroke::FOCUS
        } else {
            stroke::HAIRLINE
        },
        if focused {
            accent_ink(app)
        } else {
            t.border.with_alpha(255)
        },
    );
    if value.is_empty() {
        text.draw(
            p,
            &text.fit(placeholder, 13.5, r.width() - 24.0),
            r.x() + 12.0,
            r.center().y + 5.0,
            13.5,
            t.text_faint,
        );
    } else {
        text.draw(
            p,
            &text.fit(value, 13.5, r.width() - 24.0),
            r.x() + 12.0,
            r.center().y + 5.0,
            13.5,
            t.text,
        );
    }
}

fn draw_dialog(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    let t = &app.theme;
    let dl = dialog_layout(app, w, h);
    let r = dl.rect;
    p.fill_rect(
        Rect::new(0.0, 0.0, w, h),
        Color::BLACK.with_alpha(scrim_alpha::MEDIUM_STRONG),
    );
    p.shadow(
        r,
        radius_token(16.0),
        elevation::DIALOG.offset(),
        elevation::DIALOG.blur,
        Color::BLACK.with_alpha(shadow_alpha::DIALOG_STRONG),
    );
    // Opaque dialog surface in every theme (Glass included).
    p.rounded_rect(
        r,
        radius_token(16.0),
        app_palette(t.kind).content.with_alpha(255),
    );
    p.border(
        r,
        radius_token(16.0),
        stroke::HAIRLINE,
        t.border.with_alpha(255),
    );

    match &app.dialog {
        Some(Dialog::Create) => {
            draw_icon(
                p,
                Section::Points,
                r.x() + 40.0,
                r.y() + 42.0,
                accent_ink(app),
            );
            text.draw(
                p,
                "Create restore point",
                r.x() + 68.0,
                r.y() + 40.0,
                19.0,
                t.text,
            );
            let provider_id = app.create_provider_id();
            let provider_name = app
                .state
                .provider(&provider_id)
                .map(|pr| pr.name().to_string())
                .unwrap_or(provider_id.clone());
            text.draw(
                p,
                &format!("Provider: {provider_name}  ·  gated plan, execution disabled"),
                r.x() + 68.0,
                r.y() + 64.0,
                12.5,
                t.text_muted,
            );
            text.draw(p, "LABEL", r.x() + 24.0, r.y() + 104.0, 11.5, t.text_faint);
            draw_field(
                app,
                text,
                p,
                dl.label_field,
                &app.create_label,
                "e.g. Before driver update",
                app.focus == Field::Label,
            );
            text.draw(
                p,
                &format!("TYPE \"{CREATE_PHRASE}\" TO CONFIRM"),
                r.x() + 24.0,
                r.y() + 182.0,
                11.5,
                t.text_faint,
            );
            draw_field(
                app,
                text,
                p,
                dl.phrase_field,
                &app.create_phrase,
                CREATE_PHRASE,
                app.focus == Field::Phrase,
            );
            // Admin acknowledgement checkbox.
            let bx = dl.admin_box;
            p.rounded_rect(
                bx,
                radius_token(6.0),
                if app.create_admin {
                    accent_fill(app)
                } else {
                    app_palette(t.kind).bg_bottom.with_alpha(255)
                },
            );
            p.border(
                bx,
                radius_token(6.0),
                if app.focus == Field::Admin {
                    stroke::STRONG
                } else {
                    stroke::HAIRLINE
                },
                if app.focus == Field::Admin || app.create_admin {
                    accent_ink(app)
                } else {
                    t.border.with_alpha(255)
                },
            );
            if app.create_admin {
                draw_check(
                    p,
                    bx.center().x,
                    bx.center().y,
                    true,
                    app_palette(t.kind).on_accent,
                    app_palette(t.kind).on_accent,
                );
            }
            text.draw(
                p,
                "I understand creating a point needs admin rights",
                bx.right() + 12.0,
                bx.center().y + 5.0,
                13.0,
                t.text,
            );
            // Live gate checks.
            let plan = plan_create_point(
                &app.state,
                &provider_id,
                &app.create_label,
                app.create_admin,
                Some(&app.create_phrase),
            );
            let mut y = r.y() + 308.0;
            for check in &plan.checks {
                draw_check(p, r.x() + 36.0, y - 4.0, check.passed, good(app), t.danger);
                text.draw(p, &check.name, r.x() + 56.0, y, 13.0, t.text);
                let detail_x = r.x() + 56.0 + text.width(&check.name, 13.0) + 16.0;
                text.draw(
                    p,
                    &text.fit(&check.detail, 12.0, (r.right() - 24.0 - detail_x).max(60.0)),
                    detail_x,
                    y,
                    12.0,
                    t.text_muted,
                );
                y += 24.0;
            }
            y += 4.0;
            let cmd = Rect::new(r.x() + 24.0, y, r.width() - 48.0, control_token(36.0));
            p.rounded_rect(
                cmd,
                radius_token(8.0),
                app_palette(t.kind).bg_bottom.with_alpha(255),
            );
            p.border(
                cmd,
                radius_token(8.0),
                stroke::HAIRLINE,
                t.border.with_alpha(255),
            );
            text.draw(
                p,
                &text.fit(&plan.command_preview, 12.0, cmd.width() - 24.0),
                cmd.x() + 12.0,
                cmd.center().y + 4.0,
                12.0,
                t.text_muted,
            );
            if let Some((result, gates_passed)) = &app.dialog_result {
                text.draw_wrapped(
                    p,
                    result,
                    r.x() + 24.0,
                    cmd.bottom() + 24.0,
                    12.0,
                    r.width() - 48.0,
                    2,
                    if *gates_passed { warn(app) } else { t.danger },
                );
            }
            button(app, text, p, dl.close_btn, "Cancel", ButtonStyle::Normal);
            button(
                app,
                text,
                p,
                dl.primary_btn,
                "Review plan",
                ButtonStyle::Primary,
            );
        }
        Some(Dialog::Drive) => {
            draw_icon(p, Section::Drive, r.x() + 40.0, r.y() + 42.0, info(app));
            text.draw(
                p,
                "Recovery drive plan",
                r.x() + 68.0,
                r.y() + 40.0,
                19.0,
                t.text,
            );
            text.draw(
                p,
                "Model only: no device is written, formatted or erased.",
                r.x() + 68.0,
                r.y() + 64.0,
                12.5,
                t.text_muted,
            );
            let plan = &app.derived.drive_plan;
            let mut y = r.y() + 104.0;
            text.draw(p, "BLOCKERS", r.x() + 24.0, y, 11.5, t.text_faint);
            y += 26.0;
            for blocker in &plan.blockers {
                draw_check(p, r.x() + 36.0, y - 4.0, false, good(app), t.danger);
                let lines = text.wrap(blocker, 12.5, r.width() - 104.0, 2);
                for (i, line) in lines.iter().enumerate() {
                    text.draw(
                        p,
                        line,
                        r.x() + 56.0,
                        y + i as f32 * 17.0,
                        12.5,
                        t.text_muted,
                    );
                }
                y += lines.len() as f32 * 17.0 + 12.0;
            }
            y += 8.0;
            text.draw(
                p,
                "STEPS (REVIEW ONLY)",
                r.x() + 24.0,
                y,
                11.5,
                t.text_faint,
            );
            y += 26.0;
            for (i, step) in plan.steps.iter().enumerate() {
                text.draw(p, &format!("{}.", i + 1), r.x() + 24.0, y, 12.5, info(app));
                text.draw(
                    p,
                    &text.fit(step, 12.5, r.width() - 96.0),
                    r.x() + 52.0,
                    y,
                    12.5,
                    t.text_muted,
                );
                y += 24.0;
            }
            text.draw_wrapped(
                p,
                &plan.blocked_reason,
                r.x() + 24.0,
                y + 10.0,
                12.5,
                r.width() - 48.0,
                3,
                warn(app),
            );
            button(app, text, p, dl.close_btn, "Close", ButtonStyle::Normal);
            button(
                app,
                text,
                p,
                dl.primary_btn,
                "Write drive (disabled)",
                ButtonStyle::DangerDisabled,
            );
        }
        Some(Dialog::Reset(reset_id)) => {
            draw_icon(p, Section::Reset, r.x() + 40.0, r.y() + 42.0, t.danger);
            let opt = app.state.reset_options.iter().find(|o| &o.id == reset_id);
            text.draw(
                p,
                opt.map(|o| o.title.as_str()).unwrap_or("System reset"),
                r.x() + 68.0,
                r.y() + 40.0,
                19.0,
                t.text,
            );
            text.draw(
                p,
                "Disabled in Crabby Recovery",
                r.x() + 68.0,
                r.y() + 64.0,
                12.5,
                t.danger,
            );
            let mut y = r.y() + 104.0;
            if let Some(opt) = opt {
                chip(
                    app,
                    text,
                    p,
                    opt.danger.label(),
                    r.x() + 150.0,
                    y,
                    warn(app),
                );
                chip(
                    app,
                    text,
                    p,
                    if opt.keeps_files {
                        "Keeps files"
                    } else {
                        "Erases files"
                    },
                    r.x() + 300.0,
                    y,
                    if opt.keeps_files { info(app) } else { t.danger },
                );
                y += 36.0;
                y = text.draw_wrapped(
                    p,
                    &opt.detail,
                    r.x() + 24.0,
                    y,
                    13.0,
                    r.width() - 48.0,
                    4,
                    t.text_muted,
                );
                y += 14.0;
                text.draw_wrapped(
                    p,
                    &opt.gate_reason,
                    r.x() + 24.0,
                    y,
                    13.0,
                    r.width() - 48.0,
                    4,
                    t.text,
                );
            }
            button(app, text, p, dl.close_btn, "Close", ButtonStyle::Normal);
            button(
                app,
                text,
                p,
                dl.primary_btn,
                tr(app.locale, I18nKey::ResetDisabled),
                ButtonStyle::DangerDisabled,
            );
        }
        None => {}
    }
}

// ---------- input ----------
fn click(app: &mut App, x: f32, y: f32, w: f32, h: f32) {
    let pt = Point::new(x, y);
    if app.dialog.is_some() {
        let dl = dialog_layout(app, w, h);
        match &app.dialog {
            Some(Dialog::Create) => {
                if dl.label_field.contains(pt) {
                    app.focus = Field::Label;
                } else if dl.phrase_field.contains(pt) {
                    app.focus = Field::Phrase;
                } else if dl.admin_box.contains(pt)
                    || Rect::new(
                        dl.admin_box.x(),
                        dl.admin_box.y() - 4.0,
                        420.0,
                        control_token(30.0),
                    )
                    .contains(pt)
                {
                    app.toggle_create_admin();
                } else if dl.primary_btn.contains(pt) {
                    app.review_create_plan();
                } else if dl.close_btn.contains(pt) || !dl.rect.contains(pt) {
                    app.close_dialog();
                }
            }
            Some(Dialog::Drive) => {
                if dl.primary_btn.contains(pt) {
                    let perms: BTreeSet<Permission> =
                        [Permission::Read, Permission::Plan].into_iter().collect();
                    let resp = agent_dispatch(
                        &app.state,
                        Actor::Human,
                        &perms,
                        &AgentRequest::new("recovery.write_drive"),
                        &mut app.audit,
                    );
                    app.status = resp.message;
                } else if dl.close_btn.contains(pt) || !dl.rect.contains(pt) {
                    app.close_dialog();
                }
            }
            Some(Dialog::Reset(_)) => {
                if dl.close_btn.contains(pt) || !dl.rect.contains(pt) {
                    app.close_dialog();
                } else if dl.primary_btn.contains(pt) {
                    app.status =
                        "Reset is disabled in Crabby Recovery and will not run from here.".into();
                }
            }
            None => {}
        }
        return;
    }

    let l = layout_content(w, h);
    if l.accent_btn.contains(pt) {
        app.accent = app.accent.next();
        app.theme = recovery_theme(app.theme.kind, app.accent);
        app.status = format!("Accent: {}", app.accent.name());
        return;
    }
    for (i, kind) in [ThemeKind::Light, ThemeKind::Dark, ThemeKind::Glass]
        .iter()
        .enumerate()
    {
        if l.theme_btns[i].contains(pt) {
            app.theme_changed_by_user = true;
            app.theme = recovery_theme(*kind, app.accent);
            return;
        }
    }
    if l.refresh_btn.contains(pt) {
        app.refresh();
        return;
    }
    for (i, section) in Section::ALL.iter().enumerate() {
        if l.nav[i].contains(pt) {
            app.section = *section;
            app.section_changed_by_user = true;
            return;
        }
    }
    // Footer buttons.
    if l.primary_btn.contains(pt) {
        match app.section {
            Section::Drive => app.open_drive_dialog(),
            Section::Reset => {
                if let Some(first) = app.state.reset_options.first() {
                    let id = first.id.clone();
                    app.open_reset_dialog(&id);
                }
            }
            _ => app.open_create_dialog(),
        }
        return;
    }
    if l.secondary_btn.contains(pt) {
        match app.section {
            Section::Points => app.request_restore(),
            Section::Drive => {
                let perms: BTreeSet<Permission> =
                    [Permission::Read, Permission::Plan].into_iter().collect();
                let resp = agent_dispatch(
                    &app.state,
                    Actor::Human,
                    &perms,
                    &AgentRequest::new("recovery.write_drive"),
                    &mut app.audit,
                );
                app.status = resp.message;
            }
            _ => {}
        }
        return;
    }
    // Section content.
    match app.section {
        Section::Points => {
            let table = points_table(l.content);
            let rows_top = table.y() + table_header_h() + 4.0;
            if pt.x >= table.x() && pt.x <= table.right() && pt.y >= rows_top {
                let idx = app
                    .scroll
                    .saturating_add(((pt.y - rows_top) / row_h()).floor().max(0.0) as usize);
                if idx < app.scroll + visible_rows(table) {
                    if let Some(point) = app.state.points.get(idx) {
                        app.selected = Some(point.id.clone());
                    }
                }
            }
        }
        Section::Reset => {
            let banner_bottom = l.content.y() + 68.0 + panel_size::BANNER_H;
            let top = banner_bottom + 14.0;
            for (i, opt) in app.state.reset_options.iter().enumerate() {
                let r = list_row(l.content, i, top, row_pitch::LIST_RESET_H);
                // Same bound as drawing: rows past the
                // content bottom are invisible and must not
                // be clickable through the status_bar.
                if r.bottom() > l.content.bottom() || !l.content.contains(pt) {
                    break;
                }
                let btn = Rect::new(
                    r.right() - 156.0,
                    r.bottom() - 48.0,
                    140.0,
                    control_token(34.0),
                );
                if btn.contains(pt) || r.contains(pt) {
                    let id = opt.id.clone();
                    app.open_reset_dialog(&id);
                    return;
                }
            }
        }
        Section::Drive => {
            // Whole section click opens the plan dialog via status_bar too;
            // content click is a no-op to avoid surprises.
        }
        _ => {}
    }
}

/// Merge a close-save against the prefs currently on
/// disk: only fields the user actually changed in the GUI
/// overwrite, so a concurrent instance's known-key change
/// (and the system-derived locale, which has no GUI
/// changer and must never be manufactured into a pref)
/// survives this instance closing.
fn merge_close_prefs(
    startup: &Prefs,
    current: &Prefs,
    app_theme: ThemeChoice,
    app_section: Section,
    theme_changed: bool,
    section_changed: bool,
    theme_ephemeral: bool,
    section_ephemeral: bool,
) -> Prefs {
    Prefs {
        theme: if theme_changed || !theme_ephemeral && app_theme != startup.theme {
            app_theme
        } else {
            current.theme
        },
        section: if section_changed || !section_ephemeral && app_section != startup.section {
            app_section
        } else {
            current.section
        },
        locale: current.locale,
        extra: current.extra.clone(),
    }
}

fn theme_from(choice: ThemeChoice) -> Theme {
    recovery_theme(
        match choice {
            ThemeChoice::Light => ThemeKind::Light,
            ThemeChoice::Dark => ThemeKind::Dark,
            ThemeChoice::Glass => ThemeKind::Glass,
        },
        AccentChoice::Coral,
    )
}

fn parse_render_size(v: &str) -> Option<(u32, u32)> {
    let (a, b) = v.split_once('x')?;
    let w: u32 = a.parse().ok()?;
    let h: u32 = b.parse().ok()?;
    if (1000..=3840).contains(&w) && (720..=2160).contains(&h) {
        Some((w, h))
    } else {
        None
    }
}

/// Pending redraw flags hoisted outside the event loop: a
/// click/key coalescing with hover damage inside one frame
/// interval must not lose its full redraw (cleared only
/// after a present).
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

/// stderr twin of write_stdout: a closed/full stderr must
/// not panic over the intended exit code.
fn write_stderr(text: &str) {
    use std::io::Write;
    let mut err = std::io::stderr().lock();
    let _ = err.write_all(text.as_bytes());
    let _ = err.flush();
}

fn write_stdout(text: &str) {
    use std::io::Write;
    let mut out = std::io::stdout().lock();
    if out.write_all(text.as_bytes()).is_err() || out.flush().is_err() {
        // Broken pipe etc.: quiet nonzero, never a panic.
        std::process::exit(1);
    }
}

fn print_once(state: &RecoveryState) {
    write_stdout(&render_once(state));
}

/// One-shot report text. Every interpolated string is
/// sanitized (including nominally-static provider/platform/
/// status names) and capped, so scan-derived text cannot
/// inject terminal escapes or flood the output.
fn render_once(state: &RecoveryState) -> String {
    use std::fmt::Write as _;
    let clean = |v: &str| {
        echo_capped(&sanitize_text(&redact_secret_text(
            &v.chars().take(1024).collect::<String>(),
        )))
    };
    let now = now_unix();
    let (score, reasons) = state.readiness(now);
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Crabby Recovery \u{2014} {} \u{b7} readiness {}% ({}){}",
        clean(state.platform.label()),
        score,
        clean(RecoveryState::readiness_label(score)),
        if state.sample_data {
            " \u{b7} SAMPLE DATA"
        } else {
            ""
        }
    );
    for reason in &reasons {
        let _ = writeln!(out, "  - {}", clean(reason));
    }
    let _ = writeln!(out, "Providers:");
    for p in state.providers.iter().take(1024) {
        let _ = writeln!(
            out,
            "  {:<28} {:<16} {}",
            clean(p.name()),
            clean(p.status.label()),
            clean(&p.detail)
        );
    }
    let _ = writeln!(out, "Restore points ({}):", state.points.len());
    for point in state.points.iter().take(1024) {
        let _ = writeln!(
            out,
            "  {:<34} {:<16} {:<22} {}",
            clean(&point.label),
            clean(&point.provider_id),
            clean(&point.created_label),
            point
                .size_bytes
                .map(format_bytes)
                .unwrap_or_else(|| "-".into())
        );
    }
    let _ = writeln!(out, "Backups:");
    for b in state.backups.iter().take(1024) {
        let dest = b
            .destination
            .as_deref()
            .map(|d| format!(" ({})", clean(d)))
            .unwrap_or_default();
        let _ = writeln!(
            out,
            "  {:<16} {:<16} {}{}",
            clean(&b.provider_id),
            clean(b.state.label()),
            clean(&b.detail),
            dest
        );
    }
    let _ = writeln!(out, "Reset options (all disabled):");
    for r in state.reset_options.iter().take(1024) {
        let _ = writeln!(out, "  {:<40} {}", clean(&r.title), clean(r.danger.label()));
    }
    if state.providers.len() > 1024
        || state.points.len() > 1024
        || state.backups.len() > 1024
        || state.reset_options.len() > 1024
    {
        let _ = writeln!(
            out,
            "  ... and more (report capped at 1024 entries per section)"
        );
    }
    let _ = writeln!(
        out,
        "Destructive actions are disabled; create stops at a gated plan."
    );
    out
}

/// Refuse a render destination that would be written through a symlink:
/// the destination file itself and every existing parent component must
/// be plain (macOS canonical /tmp, /var, /etc links exempt).
#[cfg(unix)]
fn current_uid() -> u32 {
    // Effective UID, never real UID or $HOME's owner:
    // both are spoofable/mismatched under setuid or a
    // redirected HOME and would pass foreign-owned
    // render destinations.
    extern "C" {
        fn geteuid() -> u32;
    }
    // SAFETY: geteuid takes no arguments and cannot fail.
    unsafe { geteuid() }
}

fn check_render_destination(path: &std::path::Path) -> Result<bool, String> {
    // Absolute only: a relative destination resolves under
    // whatever cwd the app was launched from, so a flag/env
    // typo could truncate a same-named file there.
    if !path.is_absolute() {
        return Err(format!(
            "render destination must be an absolute .png path: {}",
            echo_capped(&path.display().to_string())
        ));
    }
    if path
        .components()
        .any(|c| c == std::path::Component::ParentDir)
    {
        return Err(format!(
            "render destination must not contain '..': {}",
            echo_capped(&path.display().to_string())
        ));
    }
    // Metadata errors are distinguished: only NotFound means
    // "does not exist yet". Permission/IO errors refuse with
    // their own message instead of being read as absence
    // (which would let create/truncate proceed blind).
    let exists = match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(format!(
                    "refusing symlinked/non-regular render destination {}",
                    echo_capped(&path.display().to_string())
                ));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if meta.nlink() > 1 {
                    return Err(format!(
                        "refusing hard-linked render destination {}",
                        echo_capped(&path.display().to_string())
                    ));
                }
                // Foreign-owned or group/world-accessible
                // destination: truncating it would leave the
                // screenshot readable/replaceable by others.
                if meta.uid() != current_uid() {
                    return Err(format!(
                        "refusing render destination not owned by the current user: {}",
                        echo_capped(&path.display().to_string())
                    ));
                }
            }
            true
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => {
            return Err(format!(
                "cannot inspect render destination {}: {e}",
                echo_capped(&path.display().to_string())
            ))
        }
    };
    #[cfg(unix)]
    if let Some(parent) = path.parent() {
        use std::os::unix::fs::MetadataExt;
        if let Ok(meta) = std::fs::metadata(parent) {
            if meta.is_dir() && (meta.uid() != current_uid() || meta.mode() & 0o002 != 0) {
                // /tmp-style sticky world-writable parents are
                // the standard screenshot location; sticky bit
                // prevents replacement by others.
                if meta.mode() & 0o1000 == 0 {
                    return Err(format!(
                        "refusing render parent not owned by the current user or world-writable: {}",
                        echo_capped(&parent.display().to_string())
                    ));
                }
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
                    let exempt = cfg!(target_os = "macos")
                        && matches!(dir.to_str(), Some("/tmp" | "/var" | "/etc"))
                        && canonical
                            .to_str()
                            .map(|c| c.starts_with("/private/"))
                            .unwrap_or(false);
                    if !exempt {
                        return Err(format!(
                            "refusing symlinked render parent {}",
                            echo_capped(&dir.display().to_string())
                        ));
                    }
                } else if !meta.is_dir() {
                    return Err(format!(
                        "render parent is not a directory: {}",
                        echo_capped(&dir.display().to_string())
                    ));
                }
            }
            // Missing component: keep walking existing ancestors
            // so a symlinked grandparent is refused before
            // create_dir_all creates anything inside its target.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(format!(
                    "cannot inspect render parent {}: {e}",
                    echo_capped(&dir.display().to_string())
                ))
            }
        }
        cur = dir.parent();
    }
    Ok(exists)
}

fn write_render_png(path: &str, png: &[u8]) -> Result<(), String> {
    if png.is_empty() {
        return Err("render produced an empty PNG; refusing to report success".into());
    }
    let dest = std::path::Path::new(path);
    // Render truncates its destination: require a .png name so
    // an env/flag typo cannot overwrite an arbitrary config.
    if dest
        .extension()
        .map(|e| !e.eq_ignore_ascii_case("png"))
        .unwrap_or(true)
    {
        return Err("render destination must end in .png".into());
    }
    // All validation (absolute, .png, symlink/hardlink/
    // non-regular, parent components) happens before the
    // destination is created or truncated.
    check_render_destination(dest)?;
    if let Some(parent) = dest.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| format!("create render parent: {e}"))?;
        }
    }
    check_render_destination(dest)?;
    // Atomic: unique 0600 temp in the same directory +
    // fsync + rename + parent fsync. A crash/disk-full
    // mid-write never destroys the previous PNG or leaves a
    // partial file at the destination, and success is not
    // reported for a directory entry that may vanish.
    use std::io::Write;
    let parent = dest.parent().unwrap_or_else(|| std::path::Path::new("/"));
    // Short fixed temp name with a nonce: embedding the
    // destination stem broke valid long filenames
    // (ENAMETOOLONG) and pid+attempt alone was
    // pre-plantable to exhaust every attempt.
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut temp_path = None;
    let mut file = None;
    for attempt in 0..64u32 {
        let candidate = parent.join(format!(
            ".crabby-render-{}-{nonce}-{attempt}.tmp",
            std::process::id()
        ));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&candidate) {
            Ok(f) => {
                temp_path = Some(candidate);
                file = Some(f);
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("write screenshot png: {e}")),
        }
    }
    let (temp_path, mut file) = match (temp_path, file) {
        (Some(t), Some(f)) => (t, f),
        _ => return Err("write screenshot png: could not create temp file".into()),
    };
    let cleanup = |temp: &std::path::Path| {
        let _ = std::fs::remove_file(temp);
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(e) = file.set_permissions(std::fs::Permissions::from_mode(0o600)) {
            cleanup(&temp_path);
            return Err(format!("write screenshot png: {e}"));
        }
    }
    if let Err(e) = file.write_all(png).and_then(|_| file.sync_all()) {
        cleanup(&temp_path);
        return Err(format!("write screenshot png: {e}"));
    }
    drop(file);
    // Re-validate destination identity immediately before
    // rename (symlink/hardlink/owner/mode planted meanwhile).
    if let Err(e) = check_render_destination(dest) {
        cleanup(&temp_path);
        return Err(e);
    }
    if let Err(e) = std::fs::rename(&temp_path, dest) {
        cleanup(&temp_path);
        return Err(format!("write screenshot png: {e}"));
    }
    #[cfg(unix)]
    {
        if let Ok(dir) = std::fs::File::open(parent) {
            let _ = dir.sync_all();
        }
    }
    Ok(())
}

fn render_png(app: &App, text: &Text, path: &str, size: Option<(u32, u32)>) {
    if !text.has_font() {
        write_stderr("crabby-recovery: no UI font available; refusing to render unlabelled UI\n");
        std::process::exit(1);
    }
    let (w, h) = size.unwrap_or((1180, 800));
    let mut fb = Framebuffer::new(w, h);
    draw(app, text, &mut fb, w as f32, h as f32, 1.0);
    let png = encode_png_argb(fb.pixels(), w, h);
    if let Err(e) = write_render_png(path, &png) {
        write_stderr(&format!("crabby-recovery: {}\n", echo_capped(&e)));
        // I/O failure is exit 1; 2 is reserved for usage.
        std::process::exit(1);
    }
    write_stdout(&format!("rendered {} ({w}x{h})\n", echo_capped(path)));
}

/// Validated environment overrides. An invalid env value is a
/// usage error (exit 2), never a silent fallback: a typo'd
/// CRABBY_RECOVERY_THEME=banana must not quietly launch with
/// the persisted theme, and an empty/relative render env must
/// not become a GUI launch or a cwd-relative truncation.
#[derive(Default)]
struct EnvOverrides {
    render: Option<String>,
    theme: Option<ThemeChoice>,
    locale: Option<Locale>,
    cmdline_file: Option<String>,
    accent: Option<AccentChoice>,
    ui_state: Option<UiState>,
    render_size: Option<(u32, u32)>,
}

fn env_string(name: &str, v: Option<std::ffi::OsString>) -> Result<Option<String>, String> {
    match v {
        None => Ok(None),
        Some(v) => match v.into_string() {
            Ok(s) if !s.is_empty() && s.len() <= 4096 => Ok(Some(s)),
            _ => Err(format!(
                "{name} is empty, too long, or not UTF-8 (try --help)"
            )),
        },
    }
}

fn validate_render_path(path: &str) -> Result<(), String> {
    let p = std::path::Path::new(path);
    if !p.is_absolute()
        || p.components().any(|c| c == std::path::Component::ParentDir)
        || sanitize_text(path) != path
        || p.extension()
            .map(|e| !e.eq_ignore_ascii_case("png"))
            .unwrap_or(true)
    {
        return Err(format!(
            "render destination must be an absolute .png path: {} (try --help)",
            echo_capped(path)
        ));
    }
    Ok(())
}

/// Mode conflicts that parse_args cannot see because one side
/// comes from the environment, plus --dialog's render
/// requirement. CLI-vs-CLI conflicts are parse_args' job;
/// every refusal here exits 2 in main.
fn validate_modes_and_env(
    args: &Args,
    render_env: Option<std::ffi::OsString>,
    theme_env: Option<std::ffi::OsString>,
    locale_env: Option<std::ffi::OsString>,
    cmdline_env: Option<std::ffi::OsString>,
    prefs_env_invalid: bool,
    accent_env: Option<std::ffi::OsString>,
    state_env: Option<std::ffi::OsString>,
    size_env: Option<std::ffi::OsString>,
) -> Result<EnvOverrides, String> {
    // --help is never blocked by environment state.
    if args.help {
        return Ok(EnvOverrides::default());
    }
    let rendering = args.render.is_some() || render_env.is_some();
    let one_shot = args.boot_status || args.export_csv || args.once || args.json;
    if prefs_env_invalid && !rendering && !one_shot && !args.demo {
        return Err(
            "CRABBY_RECOVERY_PREFS must be an absolute path ending in /prefs.txt (try --help)"
                .into(),
        );
    }
    let mut env = EnvOverrides::default();
    // Theme/locale env only matter to GUI/render; cmdline env
    // only to --boot-status. Irrelevant env must not block a
    // mode that never consumes it, and a consumed-but-invalid
    // value still errors in its mode.
    let theme_env = if one_shot { None } else { theme_env };
    let locale_env = if one_shot { None } else { locale_env };
    let cmdline_env = if args.boot_status { cmdline_env } else { None };
    if let Some(v) = env_string("CRABBY_RECOVERY_THEME", theme_env)? {
        env.theme = Some(parse_theme(&v).ok_or_else(|| {
            format!(
                "CRABBY_RECOVERY_THEME is not light|dark|glass: {} (try --help)",
                echo_capped(&v)
            )
        })?);
    }
    if let Some(v) = env_string("CRABBY_RECOVERY_LOCALE", locale_env)? {
        env.locale = Some(Locale::parse(&v).ok_or_else(|| {
            format!(
                "CRABBY_RECOVERY_LOCALE is not en|fr|de|es: {} (try --help)",
                echo_capped(&v)
            )
        })?);
    }
    env.cmdline_file = env_string("CRABBY_CMDLINE_FILE", cmdline_env)?;
    if let Some(v) = env_string("CRABBY_RECOVERY_RENDER", render_env)? {
        validate_render_path(&v)?;
        // The render env is a mode: beside a one-shot CLI
        // mode it would be silently dropped by dispatch.
        if args.help || args.boot_status || args.export_csv || args.once || args.json {
            return Err(
                "CRABBY_RECOVERY_RENDER cannot be combined with --help/--boot-status/--export-csv/--once/--json (try --help)"
                    .into(),
            );
        }
        env.render = Some(v);
    }
    if let Some(path) = &args.render {
        validate_render_path(path)?;
        if let Some(env_path) = &env.render {
            if env_path != path {
                return Err(
                    "CRABBY_RECOVERY_RENDER and --render name different destinations (try --help)"
                        .into(),
                );
            }
        }
    }
    if let Some(v) = env_string("CRABBY_RECOVERY_ACCENT", accent_env)? {
        env.accent = Some(AccentChoice::from_name(&v).ok_or_else(|| {
            format!(
                "CRABBY_RECOVERY_ACCENT is not coral|teal|navy: {} (try --help)",
                echo_capped(&v)
            )
        })?);
    }
    if let Some(v) = env_string("CRABBY_RECOVERY_STATE", state_env)? {
        if !rendering {
            return Err("CRABBY_RECOVERY_STATE requires --render (try --help)".into());
        }
        env.ui_state = Some(match v.as_str() {
            "empty" => UiState::Empty,
            "error" => UiState::Error,
            "loading" => UiState::Loading,
            _ => {
                return Err(format!(
                    "CRABBY_RECOVERY_STATE is not empty|error|loading: {} (try --help)",
                    echo_capped(&v)
                ))
            }
        });
    }
    if let Some(v) = env_string("CRABBY_RECOVERY_RENDER_SIZE", size_env)? {
        if !rendering {
            return Err("CRABBY_RECOVERY_RENDER_SIZE requires --render (try --help)".into());
        }
        env.render_size = Some(parse_render_size(&v).ok_or_else(|| {
            format!(
                "CRABBY_RECOVERY_RENDER_SIZE must be WxH within 1000x720..3840x2160: {} (try --help)",
                echo_capped(&v)
            )
        })?);
    }
    // --dialog is a screenshot/QA affordance: it requires a
    // render (CLI or env), never a bare GUI launch with a
    // pre-opened dialog.
    if args.dialog.is_some() && args.render.is_none() && env.render.is_none() {
        return Err("--dialog requires --render (try --help)".into());
    }
    Ok(env)
}

fn main() {
    let argv = match utf8_args(std::env::args_os().skip(1)) {
        Ok(a) => a,
        Err(e) => {
            write_stderr(&format!("crabby-recovery: {e}\n"));
            std::process::exit(2);
        }
    };
    let args = match parse_args(argv.into_iter()) {
        Ok(a) => a,
        Err(e) => {
            write_stderr(&format!("crabby-recovery: {}\n", echo_capped(&e)));
            std::process::exit(2);
        }
    };
    let env = match validate_modes_and_env(
        &args,
        std::env::var_os("CRABBY_RECOVERY_RENDER"),
        std::env::var_os("CRABBY_RECOVERY_THEME"),
        std::env::var_os("CRABBY_RECOVERY_LOCALE"),
        std::env::var_os("CRABBY_CMDLINE_FILE"),
        std::env::var_os("CRABBY_RECOVERY_PREFS").is_some() && Prefs::path().is_none(),
        std::env::var_os("CRABBY_RECOVERY_ACCENT"),
        std::env::var_os("CRABBY_RECOVERY_STATE"),
        std::env::var_os("CRABBY_RECOVERY_RENDER_SIZE"),
    ) {
        Ok(env) => env,
        Err(e) => {
            write_stderr(&format!("crabby-recovery: {}\n", echo_capped(&e)));
            std::process::exit(2);
        }
    };
    if args.help {
        write_stdout(HELP);
        return;
    }
    if args.boot_status {
        let path = args
            .cmdline_file
            .clone()
            .or_else(|| env.cmdline_file.clone())
            .unwrap_or_else(|| "/proc/cmdline".to_string());
        // Lossy UTF-8: a hostile/non-UTF8 command line must classify
        // (or fail closed), never panic.
        let status = match boot_mode::read_cmdline_file(std::path::Path::new(&path)) {
            Ok(bytes) => boot_status_from_cmdline(&String::from_utf8_lossy(&bytes)),
            // Path echo is sanitized and capped: it may come
            // from the environment and contain escapes.
            Err(e) => boot_status_unknown(&format!(
                "cannot read {}: {}",
                echo_capped(&path),
                echo_capped(&e.to_string())
            )),
        };
        if args.boot_status_json {
            write_stdout(&status.render_json());
        } else {
            write_stdout(&status.render_text());
        }
        std::process::exit(status.mode.exit_code());
    }
    if args.export_csv {
        let state = if args.demo {
            sample_state(now_unix())
        } else {
            scan_system()
        };
        write_stdout(&export_inventory_csv(&state));
        return;
    }
    if args.once || args.json {
        let state = if args.demo {
            sample_state(now_unix())
        } else {
            scan_system()
        };
        if args.json {
            let mut audit = AuditLog::new();
            let perms: BTreeSet<Permission> = [Permission::Read].into_iter().collect();
            let resp = agent_dispatch(
                &state,
                Actor::Agent,
                &perms,
                &AgentRequest::new("recovery.summary"),
                &mut audit,
            );
            write_stdout(&format!("{}\n", resp.data.to_string()));
        } else {
            print_once(&state);
        }
        return;
    }
    // --render is hermetic: saved prefs never change a screenshot;
    // explicit --theme/--section/--locale (or theme env) still win.
    let rendering = args.render.is_some() || env.render.is_some();
    // Render and demo are hermetic: real prefs never change
    // a screenshot or a QA session (demo already never saved).
    let prefs = if rendering || args.demo {
        Prefs::default()
    } else {
        Prefs::load()
    };
    // Ephemeral launch overrides: persisted on close only if
    // the user actually changed that setting in the GUI.
    let theme_ephemeral = args.theme.is_some() || env.theme.is_some();
    let section_ephemeral = args.section.is_some();
    let _locale_ephemeral = args.locale.is_some() || env.locale.is_some();
    let choice = args.theme.or(env.theme).unwrap_or(prefs.theme);
    // HELP precedence: CLI, persisted pref, Crabby env,
    // system locale. Persisted En is indistinguishable from
    // the default, so env/system fill only that case; an
    // explicit non-En pref stays authoritative.
    let locale = args.locale.unwrap_or_else(|| {
        if prefs.locale != Locale::En {
            prefs.locale
        } else {
            env.locale.unwrap_or_else(Locale::from_system_env)
        }
    });
    let mut app = App::new(
        theme_from(choice),
        args.demo,
        args.section.unwrap_or(prefs.section),
        locale,
    );
    // Shared appearance.accent seeds; per-app env wins.
    let accent = env.accent.unwrap_or_else(load_shared_accent);
    app.accent = accent;
    app.theme = recovery_theme(app.theme.kind, accent);
    if let Some(state) = env.ui_state {
        app.ui_state = state;
        app.status = match state {
            UiState::Empty => "No restore points found.".into(),
            UiState::Error => "Recovery scan could not be read.".into(),
            UiState::Loading => "Scanning recovery providers\u{2026}".into(),
            UiState::Normal => app.status.clone(),
        };
    }
    if let Some(dialog) = &args.dialog {
        match dialog.as_str() {
            "create" => {
                app.open_create_dialog();
                // QA prefill so the gate list is legible in screenshots;
                // the phrase is deliberately left for the user to type.
                if app.create_label.is_empty() {
                    app.create_label = "Before driver update".into();
                }
                // Admin acknowledgement is never pre-checked:
                // a QA screenshot path must not mint consent.
                app.create_admin = false;
                app.focus = Field::Phrase;
            }
            "drive" => app.dialog = Some(Dialog::Drive),
            "reset" => match app.state.reset_options.first() {
                Some(first) => app.dialog = Some(Dialog::Reset(first.id.clone())),
                None => {
                    write_stderr("crabby-recovery: --dialog reset but no reset options exist\n");
                    std::process::exit(1);
                }
            },
            other => {
                write_stderr(&format!(
                    "crabby-recovery: unknown --dialog {}\n",
                    echo_capped(other)
                ));
                std::process::exit(2);
            }
        }
    }
    let text = Text::load();

    if let Some(path) = args.render.clone().or_else(|| env.render.clone()) {
        render_png(&app, &text, &path, env.render_size);
        return;
    }

    if !text.has_font() {
        write_stderr("crabby-recovery: no UI font available; refusing to show unlabelled UI\n");
        std::process::exit(1);
    }
    let config = WindowConfig {
        title: "Crabby Recovery".into(),
        width: 1180,
        height: 800,
    };
    let mut window = match create_window(&config) {
        Ok(w) => w,
        Err(e) => {
            write_stderr(&format!(
                "crabby-recovery: {}\n",
                echo_capped(&e.to_string())
            ));
            std::process::exit(1);
        }
    };
    let (mut w, mut h) = window.size();
    // Shared frame pacing + damage: hover moves repaint/present
    // only the damaged region into a retained framebuffer;
    // everything else is a full frame. Pending flags live
    // outside the loop (see PendingRedraw). 1s tick keeps
    // confirmation expiry + derived-cache ageing live (was a
    // 250ms full repaint).
    let mut pacer = suite::motion::frame_pacer();
    pacer.request_redraw();
    let mut damage = DamageSet::new();
    let mut retained: Option<Framebuffer> = None;
    let mut pending = PendingRedraw::default();
    pending.request_full();
    let mut hover_last_tick = Instant::now();
    let mut hover_prev = app.hover;
    loop {
        if app.expire_create_confirmation() {
            pending.request_full();
        }
        if app.maybe_refresh_derived() {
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
            Some(Event::Close) => {
                app.clear_create_confirmation();
                // Demo is a QA session: it never writes prefs.
                if !args.demo {
                    let current = Prefs::load();
                    let to_save = merge_close_prefs(
                        &prefs,
                        &current,
                        match app.theme.kind {
                            ThemeKind::Light => ThemeChoice::Light,
                            ThemeKind::Dark => ThemeChoice::Dark,
                            ThemeKind::Glass => ThemeChoice::Glass,
                        },
                        app.section,
                        app.theme_changed_by_user,
                        app.section_changed_by_user,
                        theme_ephemeral,
                        section_ephemeral,
                    );
                    if to_save != current {
                        if let Err(e) = to_save.save() {
                            write_stderr(&format!(
                                "crabby-recovery: could not save preferences: {}
",
                                echo_capped(&e)
                            ));
                            std::process::exit(1);
                        }
                    }
                }
                break;
            }
            Some(Event::Resize { width, height }) => {
                w = width;
                h = height;
                retained = None;
                // Keep scroll/selection inside the new page.
                let page = visible_rows(points_table(layout_content(w as f32, h as f32).content));
                app.scroll = app.scroll.min(app.state.points.len().saturating_sub(page));
                pending.request_full();
            }
            Some(Event::MouseMove { x, y, .. }) => {
                let old = app.hover;
                hover_prev = old;
                app.hover = Point::new(x as f32, y as f32);
                if app.dialog.is_none() {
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
                click(&mut app, x as f32, y as f32, w as f32, h as f32);
                pending.request_full();
            }
            Some(Event::Wheel { delta_y, .. }) => {
                if app.section == Section::Points && app.dialog.is_none() {
                    let page =
                        visible_rows(points_table(layout_content(w as f32, h as f32).content));
                    let max_scroll = app.state.points.len().saturating_sub(page);
                    let step = (delta_y * 3.0).round() as i32;
                    let cur = app.scroll.min(i32::MAX as usize) as i32;
                    let max = max_scroll.min(i32::MAX as usize) as i32;
                    app.scroll = cur.saturating_add(step).clamp(0, max) as usize;
                    pending.request_full();
                }
            }
            Some(Event::Text(s)) => {
                if matches!(app.dialog, Some(Dialog::Create)) {
                    let room = |cur: &String| 256usize.saturating_sub(cur.chars().count());
                    match app.focus {
                        Field::Label => {
                            let take = room(&app.create_label);
                            app.create_label.extend(s.chars().take(take));
                            // Label changed after confirming:
                            // phrase/admin no longer bind.
                            app.create_phrase.clear();
                            app.create_admin = false;
                            app.create_confirm_since = None;
                        }
                        Field::Phrase => {
                            let take = room(&app.create_phrase);
                            app.create_phrase.extend(s.chars().take(take));
                            app.touch_create_confirmation();
                        }
                        Field::Admin => {}
                    }
                    app.dialog_result = None;
                    pending.request_full();
                }
            }
            Some(Event::Key {
                key,
                pressed: true,
                modifiers,
            }) => {
                let mut acted = true;
                match key {
                    Key::Escape => {
                        if app.dialog.is_some() {
                            app.close_dialog();
                        }
                    }
                    Key::Tab => {
                        if matches!(app.dialog, Some(Dialog::Create)) {
                            app.focus = match (app.focus, modifiers.shift) {
                                (Field::Label, false) => Field::Phrase,
                                (Field::Phrase, false) => Field::Admin,
                                (Field::Admin, false) => Field::Label,
                                (Field::Label, true) => Field::Admin,
                                (Field::Admin, true) => Field::Phrase,
                                (Field::Phrase, true) => Field::Label,
                            };
                        } else if app.dialog.is_none() {
                            let (hits, _) = build_hits(&app, w as f32, h as f32);
                            app.a11y.sync_hits(&hits);
                            let key = if modifiers.shift {
                                A11yKey::ShiftTab
                            } else {
                                A11yKey::Tab
                            };
                            let _ = app.a11y.handle_key(key);
                        }
                    }
                    Key::Backspace => {
                        if matches!(app.dialog, Some(Dialog::Create)) {
                            match app.focus {
                                Field::Label => {
                                    app.create_label.pop();
                                    app.create_phrase.clear();
                                    app.create_admin = false;
                                    app.create_confirm_since = None;
                                }
                                Field::Phrase => {
                                    app.create_phrase.pop();
                                    app.touch_create_confirmation();
                                }
                                Field::Admin => {}
                            }
                            app.dialog_result = None;
                        }
                    }
                    Key::Char(' ')
                        if matches!(app.dialog, Some(Dialog::Create))
                            && app.focus == Field::Admin =>
                    {
                        app.toggle_create_admin();
                    }
                    Key::Enter => {
                        if matches!(app.dialog, Some(Dialog::Create)) {
                            match app.focus {
                                Field::Label => app.focus = Field::Phrase,
                                Field::Admin => app.toggle_create_admin(),
                                Field::Phrase => app.review_create_plan(),
                            }
                        } else if app.dialog.is_none() {
                            if let A11yKeyOutcome::Activate(id) =
                                app.a11y.handle_key(A11yKey::Enter)
                            {
                                let (_, rects) = build_hits(&app, w as f32, h as f32);
                                if let Some((_, r)) = rects.iter().find(|(i, _)| *i == id) {
                                    let c = r.center();
                                    click(&mut app, c.x, c.y, w as f32, h as f32);
                                }
                            }
                        }
                    }
                    Key::Down => {
                        if app.dialog.is_none() {
                            app.section = Section::Points;
                            app.section_changed_by_user = true;
                            let page = visible_rows(points_table(
                                layout_content(w as f32, h as f32).content,
                            ));
                            app.move_selection_page(1, page);
                        }
                    }
                    Key::Up => {
                        if app.dialog.is_none() {
                            app.section = Section::Points;
                            app.section_changed_by_user = true;
                            let page = visible_rows(points_table(
                                layout_content(w as f32, h as f32).content,
                            ));
                            app.move_selection_page(-1, page);
                        }
                    }
                    Key::F(5) => app.refresh(),
                    Key::Char('r') if modifiers.primary() => app.refresh(),
                    Key::Char(c @ '1'..='5') => {
                        if app.dialog.is_none() {
                            app.section = Section::ALL[(c as usize) - ('1' as usize)];
                            app.section_changed_by_user = true;
                        }
                    }
                    _ => acted = false,
                }
                if acted {
                    pending.request_full();
                }
            }
            _ => {}
        }
        if pending.dirty {
            pacer.request_redraw();
        }
        if pacer.take_due(Instant::now()) && pending.dirty {
            let (hits, _) = build_hits(&app, w as f32, h as f32);
            app.a11y.sync_hits(&hits);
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
mod render_dest_tests {
    use super::check_render_destination;
    #[test]
    fn symlinked_destination_and_parent_refused() {
        let base = std::env::temp_dir().join(format!("crabby-render-guard-{}", std::process::id()));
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
            assert_eq!(
                std::fs::read(base.join("real/victim.png")).unwrap(),
                b"keep"
            );
        }
        assert!(check_render_destination(&base.join("real/new.png")).is_ok());
        assert!(check_render_destination(&base.join("real/victim.png")).is_ok());
        let _ = std::fs::remove_dir_all(&base);
    }
}

/// Collect argv as UTF-8 strings. `std::env::args()` panics
/// (rc101) on a non-UTF8 argument; a usage error is the honest
/// refusal, so collect via `args_os` and convert explicitly.
fn utf8_args<I: Iterator<Item = std::ffi::OsString>>(args: I) -> Result<Vec<String>, String> {
    // Count/length caps before collecting: unbounded argv must
    // not be retained (and echoed) whole.
    let mut out = Vec::new();
    for a in args {
        if out.len() >= 64 {
            return Err("too many arguments".to_string());
        }
        if a.len() > 4096 {
            return Err("argument too long".to_string());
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
mod hardening_tests {
    use super::*;

    fn demo_app() -> App {
        App::new(
            theme_from(ThemeChoice::Glass),
            true,
            Section::Points,
            Locale::En,
        )
    }

    #[test]
    fn confirmation_cleared_on_cancel_reopen_and_consumed_by_review() {
        let mut app = demo_app();
        app.open_create_dialog();
        app.create_label = "x".into();
        app.create_phrase = CREATE_PHRASE.into();
        app.create_admin = true;
        app.touch_create_confirmation();
        app.dialog_result = Some(("old".into(), true));
        // Cancel/close clears phrase, admin, TTL and result.
        app.close_dialog();
        assert!(app.dialog.is_none());
        assert!(app.create_phrase.is_empty() && !app.create_admin);
        assert!(app.create_confirm_since.is_none() && app.dialog_result.is_none());
        // Reopen starts clean even if fields were set behind it.
        app.create_phrase = CREATE_PHRASE.into();
        app.create_admin = true;
        app.open_create_dialog();
        assert!(app.create_phrase.is_empty() && !app.create_admin);
        // Review consumes the confirmation but keeps its result.
        app.create_phrase = CREATE_PHRASE.into();
        app.create_admin = true;
        app.touch_create_confirmation();
        app.review_create_plan();
        assert!(app.create_phrase.is_empty() && !app.create_admin);
        assert!(app.create_confirm_since.is_none());
        assert!(app.dialog_result.is_some());
        // A gate change invalidates the stored result.
        app.toggle_create_admin();
        assert!(app.dialog_result.is_none() && app.create_admin);
    }

    #[test]
    fn confirmation_ttl_expiry_and_modal_refresh_block() {
        let mut app = demo_app();
        app.open_create_dialog();
        app.create_phrase = CREATE_PHRASE.into();
        app.touch_create_confirmation();
        let since = app.create_confirm_since.unwrap();
        assert!(!app.expire_create_confirmation_at(since + CONFIRM_TTL - Duration::from_secs(1)));
        assert!(app.expire_create_confirmation_at(since + CONFIRM_TTL + Duration::from_secs(1)));
        assert!(app.create_phrase.is_empty());
        // Refresh is blocked behind the modal dialog.
        app.status = "marker".into();
        app.refresh();
        assert_eq!(app.status, "marker");
        // No background semantic hits while modal.
        let (_, rects) = build_hits(&app, 1180.0, 800.0);
        assert!(rects.is_empty());
        app.close_dialog();
        let (_, rects) = build_hits(&app, 1180.0, 800.0);
        assert!(!rects.is_empty());
    }

    #[test]
    fn dialog_requires_render_and_env_conflicts_are_usage_errors() {
        let os = |s: &str| Some(std::ffi::OsString::from(s));
        let mut args = Args::default();
        args.dialog = Some("create".into());
        assert!(
            validate_modes_and_env(&args, None, None, None, None, false, None, None, None).is_err()
        );
        args.render = Some("/tmp/x.png".into());
        assert!(
            validate_modes_and_env(&args, None, None, None, None, false, None, None, None).is_ok()
        );
        // Relative render (CLI or env) refuses.
        args.render = Some("rel/x.png".into());
        assert!(
            validate_modes_and_env(&args, None, None, None, None, false, None, None, None).is_err()
        );
        let mut once = Args::default();
        once.once = true;
        assert!(validate_modes_and_env(
            &once,
            os("/tmp/x.png"),
            None,
            None,
            None,
            false,
            None,
            None,
            None
        )
        .is_err());
        // Invalid env values refuse instead of falling back.
        let gui = Args::default();
        assert!(validate_modes_and_env(
            &gui,
            None,
            os("banana"),
            None,
            None,
            false,
            None,
            None,
            None
        )
        .is_err());
        assert!(
            validate_modes_and_env(&gui, None, None, os("xx"), None, false, None, None, None)
                .is_err()
        );
        assert!(
            validate_modes_and_env(&gui, os(""), None, None, None, false, None, None, None)
                .is_err()
        );
        // Cmdline env is irrelevant outside --boot-status: it
        // must not block a GUI launch, but errors in its mode.
        assert!(
            validate_modes_and_env(&gui, None, None, None, os(""), false, None, None, None).is_ok()
        );
        let mut boot = Args::default();
        boot.boot_status = true;
        assert!(
            validate_modes_and_env(&boot, None, None, None, os(""), false, None, None, None)
                .is_err()
        );
        // --help is never blocked by env state.
        let mut help = Args::default();
        help.help = true;
        assert!(validate_modes_and_env(
            &help,
            os(""),
            os("banana"),
            None,
            None,
            true,
            None,
            None,
            None
        )
        .is_ok());
        assert!(
            validate_modes_and_env(&gui, None, None, None, None, true, None, None, None).is_err()
        );
        let env = validate_modes_and_env(
            &gui,
            None,
            os("dark"),
            os("fr"),
            None,
            false,
            None,
            None,
            None,
        )
        .unwrap();
        assert_eq!(env.theme, Some(ThemeChoice::Dark));
        assert_eq!(env.locale, Some(Locale::Fr));
    }

    #[test]
    fn render_absolute_0600_hardlink_and_metadata_errors() {
        assert!(write_render_png("rel/out.png", b"png").is_err());
        let base = std::env::temp_dir().join(format!("crabby-render-hard-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let dest = base.join("out.png");
        write_render_png(dest.to_str().unwrap(), b"png-bytes").unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), b"png-bytes");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&dest).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
            // Hard-linked destination refuses, alias untouched
            // (no truncate-before-validate).
            let alias = base.join("alias.png");
            std::fs::hard_link(&dest, &alias).unwrap();
            assert!(write_render_png(dest.to_str().unwrap(), b"new").is_err());
            assert_eq!(std::fs::read(&alias).unwrap(), b"png-bytes");
            std::fs::remove_file(&alias).unwrap();
            // Symlinked destination refuses.
            let link = base.join("link.png");
            std::os::unix::fs::symlink(&dest, &link).unwrap();
            assert!(write_render_png(link.to_str().unwrap(), b"new").is_err());
            assert_eq!(std::fs::read(&dest).unwrap(), b"png-bytes");
        }
        // Parent component is a file: metadata error is
        // distinguished, not read as "missing".
        let err = check_render_destination(&dest.join("child.png")).unwrap_err();
        assert!(
            err.contains("cannot inspect") || err.contains("not a directory"),
            "{err}"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn gui_and_once_strings_sanitized_demo_marked() {
        assert!(!gui_clean("a\u{1b}[31m\u{202e}b").contains('\u{1b}'));
        assert!(!gui_clean("a\u{202e}b").contains('\u{202e}'));
        let capped = echo_capped(&format!("/tmp/{}\u{1b}[31m", "x".repeat(1000)));
        assert!(!capped.contains('\u{1b}') && capped.chars().count() < 300);
        let mut state = sample_state(now_unix());
        state.providers[0].detail = "evil\u{1b}[31m detail".into();
        if let Some(point) = state.points.first_mut() {
            point.label = "label\u{202e}evil".into();
        }
        let text = render_once(&state);
        assert!(text.contains("SAMPLE DATA"), "{text}");
        assert!(
            !text.contains('\u{1b}') && !text.contains('\u{202e}'),
            "{text}"
        );
        // Demo markers in CSV and JSON summary data.
        assert!(export_inventory_csv(&state).contains("sample_data"));
        let mut audit = AuditLog::new();
        let perms: BTreeSet<Permission> = [Permission::Read].into_iter().collect();
        let resp = agent_dispatch(
            &state,
            Actor::Agent,
            &perms,
            &AgentRequest::new("recovery.summary"),
            &mut audit,
        );
        assert!(
            resp.data.to_string().contains("\"sample_data\":true"),
            "{}",
            resp.data.to_string()
        );
    }
}

#[cfg(test)]
mod recovery5_tests {
    use super::*;
    #[test]
    fn demo_ignores_invalid_prefs_env() {
        let mut args = Args::default();
        args.demo = true;
        assert!(
            validate_modes_and_env(&args, None, None, None, None, true, None, None, None).is_ok()
        );
        args.demo = false;
        assert!(
            validate_modes_and_env(&args, None, None, None, None, true, None, None, None).is_err()
        );
    }
}

#[cfg(test)]
mod recovery6_tests {
    use super::*;

    #[test]
    fn close_merge_locale_and_concurrent_known_keys() {
        let startup = Prefs::default();
        let mut current = Prefs::default();
        current.section = Section::Reset;
        current.locale = Locale::Fr;
        // This instance changed only theme; concurrent
        // section/locale changes survive, and the
        // system-derived locale is never manufactured.
        let merged = merge_close_prefs(
            &startup,
            &current,
            ThemeChoice::Dark,
            Section::Points,
            true,
            false,
            false,
            false,
        );
        assert_eq!(merged.theme, ThemeChoice::Dark);
        assert_eq!(merged.section, Section::Reset);
        assert_eq!(merged.locale, Locale::Fr);
        let merged = merge_close_prefs(
            &startup,
            &startup,
            ThemeChoice::Glass,
            Section::Points,
            false,
            false,
            false,
            false,
        );
        assert_eq!(merged, startup);
    }

    #[test]
    fn selection_page_and_admin_ttl() {
        let mut app = App::new(
            theme_from(ThemeChoice::Light),
            true,
            Section::Points,
            Locale::En,
        );
        app.selected = Some(app.state.points[0].id.clone());
        for _ in 0..4 {
            app.move_selection_page(1, 4);
        }
        assert_eq!(app.scroll, 1);
        app.create_admin = true;
        app.create_confirm_since = Some(Instant::now() - CONFIRM_TTL - Duration::from_secs(1));
        app.toggle_create_admin();
        assert!(!app.create_admin);
        assert!(app.create_confirm_since.is_none());
    }

    #[test]
    fn render_long_filename() {
        let base = std::env::temp_dir().join(format!("crabby-render6-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let dest = base.join(format!("{}.png", "a".repeat(240)));
        write_render_png(dest.to_str().unwrap(), b"png").unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), b"png");
        let _ = std::fs::remove_dir_all(&base);
    }
}

#[cfg(test)]
mod recovery7_tests {
    use super::*;
    #[test]
    fn once_and_gui_text_redacted() {
        let mut state = sample_state(now_unix());
        state.points[0].label = "password = hunter2".into();
        state.providers[0].detail = "Authorization: Basic aHVudGVyMg==".into();
        let out = render_once(&state);
        assert!(!out.contains("hunter2"), "{out}");
        assert!(!gui_clean("token=hunter2").contains("hunter2"));
    }
}

#[cfg(test)]
mod recovery_ui_tests {
    use super::*;

    #[test]
    fn accent_and_render_size_strict() {
        assert_eq!(AccentChoice::from_name("coral"), Some(AccentChoice::Coral));
        assert_eq!(AccentChoice::from_name("teal"), Some(AccentChoice::Teal));
        assert_eq!(AccentChoice::from_name("navy"), Some(AccentChoice::Navy));
        assert_eq!(AccentChoice::from_name("amber"), None);
        assert_eq!(
            AccentChoice::Coral.next().next().next(),
            AccentChoice::Coral
        );
        assert_eq!(parse_render_size("2560x1440"), Some((2560, 1440)));
        assert_eq!(parse_render_size("1366x768"), Some((1366, 768)));
        assert_eq!(parse_render_size("999x768"), None);
        assert_eq!(parse_render_size("2560"), None);
        assert_eq!(parse_render_size("2560x1440x2"), None);
    }

    #[test]
    fn shared_palette_theme_mapping() {
        for kind in [ThemeKind::Light, ThemeKind::Dark, ThemeKind::Glass] {
            let t = recovery_theme(kind, AccentChoice::Coral);
            let pal = app_palette(kind);
            assert_eq!(t.content, pal.card);
            assert_eq!(t.text, pal.ink);
            assert_eq!(t.border, pal.line);
            assert_eq!(t.accent, pal.accent_ink);
            assert_eq!(t.accent_hover, pal.accent);
        }
        // Navy accent ink is palette ink, never the sidebar colour.
        let pal = app_palette(ThemeKind::Dark);
        assert_eq!(AccentChoice::Navy.tokens(&pal).1, pal.ink);
    }

    #[test]
    fn layout_caps_content_and_fits_laptop() {
        let d = layout_content(2560.0, 1440.0);
        assert!(d.content.width() <= 1720.0);
        assert!(d.content.x() > 264.0);
        assert!(d.refresh_btn.right() <= d.content.right() + 0.5);
        assert!(d.accent_btn.x() > d.content.x());
        assert!(d.content.bottom() <= d.status_bar.y());
        assert!(d.nav[4].bottom() < d.sidebar.bottom() - 120.0);
        let l = layout_content(1366.0, 768.0);
        assert!(l.content.right() <= 1366.0);
        assert!(l.content.width() > 900.0);
        assert!(l.status_bar.right() <= 1366.0);
        assert!(l.primary_btn.right() <= l.status_bar.right());
    }

    #[test]
    fn full_redraw_survives_coalesced_hover_damage() {
        let mut pending = PendingRedraw::default();
        pending.invalidate_region(); // hover, pacer not due
        pending.request_full(); // click coalesces in same interval
        assert!(pending.dirty && pending.full);
        pending.clear_after_present();
        assert!(!pending.dirty && !pending.full);
        pending.invalidate_region(); // hover alone stays clipped
        assert!(pending.dirty && !pending.full);
        pending.request_full();
        pending.invalidate_region(); // hover must not downgrade full
        assert!(pending.full);
    }

    #[test]
    fn derived_cache_invalidation() {
        let mut app = App::new(
            theme_from(ThemeChoice::Dark),
            true,
            Section::Points,
            Locale::En,
        );
        // Sample data scores nothing, cached at construction.
        assert_eq!(app.derived.score, 0);
        assert!(!app.maybe_refresh_derived());
        app.derived.computed_unix -= 61;
        assert!(app.maybe_refresh_derived());
        assert!(!app.maybe_refresh_derived());
    }

    #[test]
    fn hover_fade_fill_alpha_and_slot_behaviour() {
        // hover_fill scales alpha only.
        let c = Color::rgba(10, 20, 30, 200);
        assert_eq!(hover_fill(c, 0.0).a, 0);
        assert_eq!(hover_fill(c, 0.5).a, 100);
        assert_eq!(hover_fill(c, 1.0), c);
        // Slot fade via the app helper: partial tick
        // lands strictly between 0 and 1.
        let mut app = App::new(
            theme_from(ThemeChoice::Dark),
            true,
            Section::Points,
            Locale::En,
        );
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
        assert_eq!(shadow_alpha::DIALOG_STRONG, 160);
    }

    #[test]
    fn scrim_wash_alpha_levels_pinned() {
        assert_eq!(wash_alpha::BADGE, 64);
        assert_eq!(wash_alpha::TINT, 36);
        assert_eq!(wash_alpha::ICON, 48);
        assert_eq!(wash_alpha::TRACK, 90);
        assert_eq!(wash_alpha::HOVER_STRONG, 52);
        assert_eq!(wash_alpha::CHIP, 28);
        assert_eq!(scrim_alpha::MEDIUM_STRONG, 130);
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
        assert_eq!(stroke::FOCUS, 2.0);
        assert_eq!(stroke::GLYPH_BOLD, 2.2);
        assert_eq!(stroke::CHECK, 2.4);
        assert_eq!(stroke::STRONG, 2.5);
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
        assert_eq!(dialog::CREATE.width, 580.0);
        assert_eq!(dialog::CREATE.height, 600.0);
        assert_eq!(dialog::DRIVE.height, 520.0);
        assert_eq!(dialog::RESET.height, 420.0);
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
        assert_eq!(panel_size::CARD_H, 104.0);
        assert_eq!(panel_size::DETAIL_H_SM, 84.0);
        assert_eq!(panel_size::BANNER_H, 56.0);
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
        assert_eq!(row_pitch::POINT, 46.0);
        assert_eq!(row_pitch::PROVIDER, 34.0);
        assert_eq!(row_pitch::PLAN, 34.0);
        assert_eq!(row_pitch::STEP, 44.0);
        assert_eq!(row_pitch::LIST_GAP, 10.0);
        assert_eq!(row_pitch::LIST_BACKUP_H, 92.0);
        assert_eq!(row_pitch::LIST_STARTUP_H, 84.0);
        assert_eq!(row_pitch::LIST_RESET_H, 104.0);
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
        for nominal in [22.0, 30.0, 34.0, 36.0, 38.0, 40.0, 44.0, 48.0] {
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
