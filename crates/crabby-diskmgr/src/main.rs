//! Crabby Disk Management - standalone app on the Crabby UI engine
//! (own platform/render/text/theme crates, no frameworks, no new
//! dependencies). Disks, partitions and mounted volumes with
//! capacity/free bars, a graphical partition map, and guarded
//! actions: mount/unmount via udisksctl after confirmation, while
//! format/create/delete/resize are DANGEROUS-labelled, typed-
//! confirmation-gated, and disabled (never executed) in this build.
//!
//!   crabby-diskmgr [--theme light|dark|glass]
//!   crabby-diskmgr --render out.png   (headless screenshot)
//!   crabby-diskmgr --once | --json | --actions <id>
//! Env equivalents: CRABBY_DISKMGR_THEME, CRABBY_DISKMGR_RENDER.
//! CRABBY_DISKMGR_RENDER_DIALOG=format|delete|unmount opens that
//! confirmation dialog in the rendered frame (visual QA).
//! CRABBY_DISKMGR_RENDER_SIZE=2560x1440|1366x768 sizes the frame;
//! CRABBY_DISKMGR_RENDER_STATE=empty|error|loading forces that
//! state in-frame; CRABBY_DISKMGR_ACCENT=coral|teal|navy|amber
//! picks the accent token (header dot cycles it live).

use std::cell::RefCell;
use std::collections::HashMap;
use std::time::{Duration, Instant};

use crabby_diskmgr::*;
use crabby_suite_ui::chrome as suite;
use crabby_suite_ui::{
    content, control_token, dialog, elevation, hover_fill, icon_token, panel_size, radius_token,
    row_pitch, row_pitch_token, scrim_alpha, shadow_alpha, sidebar_token, stroke, wash_alpha,
    HoverFades,
};
use crabby_text::{AlphaBitmap, Font};
use foundation::{Color, Point, Rect};
use platform::{create_window, Event, Key, MouseButton, WindowConfig};
use render::{Framebuffer, Painter};
use ui::{Theme, ThemeKind};

// ---------- design tokens (unified Crabby: navy / coral / teal) ----------
// Thin field mapping over the shared suite-ui palette
// (`app_palette` + chrome `Pal`); no per-app colour copy.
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
    fn name(self) -> &'static str {
        match self {
            Self::Coral => "coral",
            Self::Teal => "teal",
            Self::Navy => "navy",
            Self::Amber => "amber",
        }
    }
    /// Shared `appearance.accent` family this choice maps to;
    /// Amber is this app's extra cycle stop with no shared
    /// family, so it keeps its local warn token.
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
#[derive(Clone, Copy)]
struct Tokens {
    bg_top: Color,
    bg_bottom: Color,
    chrome: Color,
    panel: Color,
    panel2: Color,
    ink: Color,
    muted: Color,
    faint: Color,
    border: Color,
    accent: Color,
    accent_ink: Color,
    accent_soft: Color,
    teal: Color,
    navy: Color,
    warn: Color,
    danger: Color,
    good: Color,
    track: Color,
}
fn tokens(kind: ThemeKind, accent: AccentChoice) -> Tokens {
    // Shared suite-ui palette is the single owner: surfaces/ink/
    // teal from `app_palette`, semantic/faint/track tokens from
    // the chrome `Pal` it derives from. No per-app hex copy.
    let app = crabby_suite_ui::app_palette(kind);
    let pal = suite::palette(kind);
    // Coral/teal/navy resolve through the shared
    // app_palette_with_accent; Amber (no shared family)
    // keeps the semantic warn token.
    let (a_fill, a_ink) = match accent.shared() {
        Some(shared) => {
            let accented = crabby_suite_ui::app_palette_with_accent(kind, shared);
            (accented.accent, accented.accent_ink)
        }
        None => (pal.warn, pal.warn),
    };
    Tokens {
        bg_top: app.bg_top,
        bg_bottom: app.bg_bottom,
        chrome: app.chrome,
        panel: app.card,
        panel2: app.content,
        ink: app.ink,
        muted: app.muted,
        faint: pal.faint,
        border: app.line,
        accent: a_fill,
        accent_ink: a_ink,
        accent_soft: app.teal_soft,
        teal: app.teal,
        navy: app.chrome_bottom,
        warn: pal.warn,
        danger: pal.danger,
        good: pal.good,
        track: pal.chip,
    }
}
fn segment_colors(tk: &Tokens) -> [Color; 6] {
    [tk.accent, tk.teal, tk.navy, tk.warn, tk.good, tk.danger]
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum UiState {
    Ready,
    Loading,
    Empty,
    Error,
}
fn parse_render_size(v: &str) -> Option<(u32, u32)> {
    let (a, b) = v.split_once('x')?;
    let (w, h): (u32, u32) = (a.parse().ok()?, b.parse().ok()?);
    ((900..=3840).contains(&w) && (600..=2160).contains(&h)).then_some((w, h))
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
    /// Greedy word wrap to `max` width; returns at most `max_lines`.
    fn wrap(&self, s: &str, size: f32, max: f32, max_lines: usize) -> Vec<String> {
        let mut lines = Vec::new();
        let mut cur = String::new();
        for word in s.split_whitespace() {
            let trial = if cur.is_empty() {
                word.to_string()
            } else {
                format!("{cur} {word}")
            };
            if self.width(&trial, size) > max && !cur.is_empty() {
                lines.push(cur);
                cur = word.to_string();
                if lines.len() >= max_lines {
                    return lines;
                }
            } else {
                cur = trial;
            }
        }
        if !cur.is_empty() && lines.len() < max_lines {
            lines.push(cur);
        }
        lines
    }
}

// ---------- vector icons (no emoji, no bitmap assets) ----------

/// Hard-drive glyph: rounded chassis, centered platter ring with
/// spindle + actuator arm, activity LEDs along the bottom edge.
/// (Centered platter: an off-center ring read as a magnifier.)
fn draw_disk_icon(p: &mut Painter, cx: f32, cy: f32, r: f32, color: Color, bg: Color) {
    let body = Rect::new(cx - r * 1.08, cy - r * 0.80, r * 2.16, r * 1.60);
    p.rounded_rect_gradient(body, r * 0.30, color.lerp(Color::WHITE, 0.14), color);
    p.circle_border(
        Point::new(cx - r * 0.34, cy - r * 0.10),
        r * 0.42,
        stroke::FOCUS,
        bg,
    );
    p.circle(Point::new(cx - r * 0.34, cy - r * 0.10), r * 0.11, bg);
    // Bay slots right of the platter (no diagonal: that read as a
    // magnifier handle at list size).
    for i in 0..3 {
        let ly = cy - r * 0.38 + i as f32 * r * 0.30;
        p.line(
            Point::new(cx + r * 0.28, ly),
            Point::new(cx + r * 0.78, ly),
            stroke::FOCUS,
            bg.with_alpha(210),
        );
    }
    p.circle(Point::new(cx - r * 0.72, cy + r * 0.56), r * 0.10, bg);
    p.circle(
        Point::new(cx - r * 0.42, cy + r * 0.56),
        r * 0.10,
        bg.with_alpha(150),
    );
}

/// Warning triangle with exclamation mark.
fn draw_warning_icon(p: &mut Painter, cx: f32, cy: f32, r: f32, color: Color, fg: Color) {
    let tri = [
        Point::new(cx, cy - r),
        Point::new(cx + r * 0.95, cy + r * 0.78),
        Point::new(cx - r * 0.95, cy + r * 0.78),
    ];
    p.polygon(&tri, color);
    p.rounded_rect(Rect::new(cx - 1.6, cy - r * 0.34, 3.2, r * 0.62), 1.6, fg);
    p.circle(Point::new(cx, cy + r * 0.48), 2.0, fg);
}

/// Padlock for disabled destructive buttons.
fn draw_lock_icon(p: &mut Painter, cx: f32, cy: f32, color: Color) {
    p.circle_border(Point::new(cx, cy - 3.0), 5.0, stroke::FOCUS, color);
    p.rounded_rect(Rect::new(cx - 7.0, cy - 3.0, 14.0, 11.0), 2.5, color);
}

// ---------- app state ----------

struct Dialog {
    kind: ActionKind,
    target_id: String,
    descriptor: ActionDescriptor,
    typed: String,
    /// Identity captured when the dialog opened; execution
    /// refuses if the device/state drifted since.
    identity: Option<TargetIdentity>,
}

struct App {
    theme: Theme,
    /// GUI chrome locale (en/fr/de/es), persisted in DiskPrefs.
    /// Data (device names, labels, mount points) is never
    /// translated; only chrome strings go through the catalog.
    locale: String,
    mgr: DiskManager,
    selected_disk: Option<String>,
    selected_part: Option<String>,
    hover: Point,
    /// Per-element sidebar/command hover fades (shared
    /// suite-ui `HoverFades`; reduced motion snaps).
    /// Chrome only, never content/credential surfaces.
    hover_fades: HoverFades,
    status: String,
    dialog: Option<Dialog>,
    io: IoTracker,
    last_io: Instant,
    vol_sort: VolumeSort,
    accent: AccentChoice,
    state: UiState,
    /// Perf caches: partition map + sorted volume order are
    /// snapshot-derived and were rebuilt every frame; cache and
    /// invalidate on refresh/selection/sort change only.
    map_cache: std::cell::RefCell<Option<(String, Vec<MapSegment>)>>,
    vol_cache: std::cell::RefCell<Option<(VolumeSort, Vec<usize>)>>,
    cap_cache: std::cell::Cell<Option<CapacitySummary>>,
}

/// Pure selection revalidation (see `App::revalidate_selection`).
fn revalidate_selection(
    snapshot: &DiskSnapshot,
    selected_disk: &mut Option<String>,
    selected_part: &mut Option<String>,
) {
    let disk_ok = selected_disk
        .as_ref()
        .is_some_and(|n| snapshot.find_disk(n).is_some());
    if !disk_ok {
        *selected_disk = snapshot.disks.first().map(|d| d.name.clone());
        *selected_part = snapshot
            .disks
            .first()
            .and_then(|d| d.partitions.first())
            .map(|p| p.name.clone());
        return;
    }
    let disk_name = selected_disk.clone().unwrap_or_default();
    let part_ok = selected_part.as_ref().is_some_and(|p| {
        snapshot
            .find_partition(p)
            .is_some_and(|(disk, _)| disk.name == disk_name)
    });
    if !part_ok {
        *selected_part = snapshot
            .find_disk(&disk_name)
            .and_then(|d| d.partitions.first())
            .map(|p| p.name.clone());
    }
}

/// Row index for a click in a list area, or `None` when the
/// click is below the visible rows (or in the gap under a row):
/// rows past `max_rows` are not drawn, so they must not be
/// selectable by clicking where they would have been.
fn visible_row_index(
    y: f32,
    area_y: f32,
    area_height: f32,
    start_offset: f32,
    row_h: f32,
    row_gap: f32,
    reserved_height: f32,
) -> Option<usize> {
    if row_h <= 0.0 || !y.is_finite() {
        return None;
    }
    let max_rows = (((area_height - reserved_height) / row_h).floor() as usize).max(1);
    let rel = y - area_y - start_offset;
    if rel < 0.0 {
        return None;
    }
    let idx = (rel / row_h).floor();
    if idx < 0.0 || idx as usize >= max_rows {
        return None;
    }
    if rel - idx * row_h >= row_h - row_gap {
        return None;
    }
    Some(idx as usize)
}

impl App {
    fn new(theme: Theme, locale: &str) -> Self {
        let locale = normalize_locale(locale).to_string();
        let mgr = DiskManager::new();
        let selected_disk = mgr.snapshot.disks.first().map(|d| d.name.clone());
        let selected_part = mgr
            .snapshot
            .disks
            .first()
            .and_then(|d| d.partitions.first())
            .map(|p| p.name.clone());
        let status = if mgr.snapshot.note.is_empty() {
            label(&locale, "status_initial").to_string()
        } else {
            mgr.snapshot.note.clone()
        };
        let mut io = IoTracker::new();
        io.update(&sample_disk_io(), 1.0);
        Self {
            theme,
            locale,
            mgr,
            selected_disk,
            selected_part,
            hover: Point::new(-100.0, -100.0),
            hover_fades: HoverFades::new(crabby_suite_ui::SuiteA11y::load().reduced_motion()),
            status,
            dialog: None,
            io,
            last_io: Instant::now(),
            vol_sort: VolumeSort::UsedPct,
            // Shared appearance.accent seeds; per-app env wins.
            accent: std::env::var("CRABBY_DISKMGR_ACCENT")
                .ok()
                .and_then(|v| AccentChoice::parse(&v))
                .unwrap_or_else(
                    || AccentChoice::from_shared(crabby_suite_ui::load_shared_accent()),
                ),
            state: UiState::Ready,
            map_cache: std::cell::RefCell::new(None),
            vol_cache: std::cell::RefCell::new(None),
            cap_cache: std::cell::Cell::new(None),
        }
    }

    fn tk(&self) -> Tokens {
        tokens(self.theme.kind, self.accent)
    }
    fn l(&self, key: &str) -> &'static str {
        label(&self.locale, key)
    }
    fn lf(&self, key: &str, args: &[(&str, &str)]) -> String {
        label_filled(&self.locale, key, args)
    }
    /// Cycle en -> fr -> de -> es, persist, and announce in the
    /// new locale. An open dialog keeps its target/typed text:
    /// typed confirmation is the exact target id in every locale.
    /// Persist theme/locale/selection; failure is reported in
    /// the status line, never silently swallowed.
    fn persist_prefs(&mut self) -> bool {
        let mut prefs = DiskPrefs::load();
        prefs.locale = self.locale.clone();
        prefs.theme = match self.theme.kind {
            ThemeKind::Light => "light",
            ThemeKind::Dark => "dark",
            ThemeKind::Glass => "glass",
        }
        .into();
        prefs.selected_disk = self.selected_disk.clone();
        match prefs.save() {
            Ok(()) => true,
            Err(e) => {
                self.status = format!("preferences not saved: {e}");
                false
            }
        }
    }

    fn cycle_locale(&mut self) {
        self.locale = next_locale(&self.locale).to_string();
        if self.persist_prefs() {
            self.status = format!("{}: {}", self.l("language"), self.locale.to_uppercase());
        }
    }

    fn disk(&self) -> Option<&Disk> {
        let name = self.selected_disk.as_ref()?;
        self.mgr.snapshot.find_disk(name)
    }

    fn partition(&self) -> Option<&Partition> {
        let name = self.selected_part.as_ref()?;
        self.mgr.snapshot.find_partition(name).map(|(_, p)| p)
    }

    /// Target for status_bar actions: selected partition, else the
    /// whole disk (partition-less devices act as one volume).
    fn action_target(&self) -> Option<String> {
        if let Some(p) = &self.selected_part {
            // The partition must belong to the displayed disk: a
            // same-named partition elsewhere (or a stale selection
            // after refresh) must not become the action target.
            if let Some((disk, _)) = self.mgr.snapshot.find_partition(p) {
                if self.selected_disk.as_deref() == Some(disk.name.as_str()) {
                    return Some(p.clone());
                }
            }
        }
        self.selected_disk.clone()
    }

    fn select_disk(&mut self, name: &str) {
        self.selected_disk = Some(name.to_string());
        self.persist_prefs();
        self.selected_part = self
            .mgr
            .snapshot
            .find_disk(name)
            .and_then(|d| d.partitions.first())
            .map(|p| p.name.clone());
        self.dialog = None;
    }

    fn sample_io(&mut self) {
        let dt = self.last_io.elapsed().as_secs_f32().max(0.05);
        self.io.update(&sample_disk_io(), dt);
        self.last_io = Instant::now();
    }

    /// Revalidate disk+partition selection against the current
    /// snapshot (after refresh and after a confirmed action,
    /// whose execution re-samples): a vanished disk falls back
    /// to the first disk, and a partition that vanished or moved
    /// to another disk falls back to the selected disk's first
    /// partition — never a stale target.
    fn revalidate_selection(&mut self) {
        revalidate_selection(
            &self.mgr.snapshot,
            &mut self.selected_disk,
            &mut self.selected_part,
        );
    }

    fn invalidate_caches(&self) {
        *self.map_cache.borrow_mut() = None;
        *self.vol_cache.borrow_mut() = None;
        self.cap_cache.set(None);
    }
    fn refresh(&mut self) {
        self.invalidate_caches();
        // A confirmation dialog is bound to the snapshot it was
        // opened against; refreshing replaces that snapshot, so
        // the dialog (and its typed confirmation) is invalidated
        // rather than carried onto possibly different devices.
        self.dialog = None;
        self.mgr.refresh();
        self.sample_io();
        self.revalidate_selection();
        self.status = self.l("refreshed").into();
    }

    /// Open the confirmation dialog for an action, or explain in
    /// the status line why it is denied for this target.
    fn request_action(&mut self, kind: ActionKind) {
        let Some(target) = self.action_target() else {
            self.status = self.l("select_first").into();
            return;
        };
        let actions = match self.mgr.actions_for(&target) {
            Ok(a) => a,
            Err(e) => {
                self.status = e.to_string();
                return;
            }
        };
        let Some(descriptor) = actions.into_iter().find(|a| a.kind == kind) else {
            self.status = self.lf(
                "does_not_apply",
                &[
                    ("action", action_label(&self.locale, kind)),
                    ("target", &target),
                ],
            );
            return;
        };
        if let Permission::Denied(why) = &descriptor.permission {
            self.status = self.lf(
                "refused",
                &[("action", action_label(&self.locale, kind)), ("why", why)],
            );
            self.mgr
                .audit
                .record("gui", kind.id(), &target, "refused", why);
            return;
        }
        // Identity capture failure refuses the dialog instead
        // of silently downgrading to an unbound confirmation.
        let identity = match capture_target_identity(&self.mgr.snapshot, &target) {
            Ok(id) => Some(id),
            Err(e) => {
                self.status = e.to_string();
                self.mgr
                    .audit
                    .record("gui", kind.id(), &target, "refused", &e.to_string());
                return;
            }
        };
        self.dialog = Some(Dialog {
            kind,
            target_id: target,
            descriptor,
            typed: String::new(),
            identity,
        });
    }

    fn dialog_ready(&self) -> bool {
        match &self.dialog {
            None => false,
            Some(d) => {
                if d.kind == ActionKind::ChangeLabel {
                    !d.typed.trim().is_empty()
                } else {
                    !d.descriptor.requires_typed_confirmation || d.typed == d.target_id
                }
            }
        }
    }

    fn confirm_dialog(&mut self) {
        if !self.dialog_ready() {
            return;
        }
        let Some(d) = self.dialog.take() else { return };
        let mut req = ActionRequest::new(d.kind, &d.target_id, "gui");
        req.confirmed = true;
        req.expected_identity = d.identity.clone();
        if d.descriptor.requires_typed_confirmation {
            req.typed_confirmation = Some(d.typed.clone());
        }
        if d.kind == ActionKind::ChangeLabel {
            req.new_label = Some(d.typed.clone());
        }
        self.status = match self.mgr.execute(&req) {
            Ok(msg) => msg,
            Err(e) => format!(
                "{} {}: {e}",
                action_label(&self.locale, d.kind),
                d.target_id
            ),
        };
        // execute() re-samples the snapshot; revalidate both the
        // disk and partition selection against it, so a vanished
        // or moved partition never stays the action target.
        self.revalidate_selection();
    }

    fn move_disk_selection(&mut self, delta: i32) {
        let disks = &self.mgr.snapshot.disks;
        if disks.is_empty() {
            return;
        }
        let cur = self
            .selected_disk
            .as_ref()
            .and_then(|n| disks.iter().position(|d| &d.name == n))
            .unwrap_or(0) as i32;
        let next = (cur + delta).clamp(0, disks.len() as i32 - 1) as usize;
        let name = disks[next].name.clone();
        self.select_disk(&name);
    }
}

// ---------- localised enum labels ----------
// Library `label()` strings stay English for CLI/JSON/agent
// surfaces; the GUI maps the same enums through the catalog.

fn action_label(locale: &str, kind: ActionKind) -> &'static str {
    label(
        locale,
        match kind {
            ActionKind::Refresh => "action_refresh",
            ActionKind::Mount => "action_mount",
            ActionKind::Unmount => "action_unmount",
            ActionKind::CheckFilesystem => "action_check_filesystem",
            ActionKind::ChangeLabel => "action_change_label",
            ActionKind::Format => "action_format",
            ActionKind::CreatePartition => "action_create_partition",
            ActionKind::DeletePartition => "action_delete_partition",
            ActionKind::ResizePartition => "action_resize_partition",
        },
    )
}
fn risk_label(locale: &str, risk: Risk) -> &'static str {
    label(
        locale,
        match risk {
            Risk::ReadOnly => "risk_readonly",
            Risk::Safe => "risk_safe",
            Risk::Caution => "risk_caution",
            Risk::Destructive => "risk_destructive",
        },
    )
}
fn permission_label(locale: &str, perm: &Permission) -> String {
    match perm {
        Permission::Allowed => label(locale, "perm_allowed").into(),
        Permission::RequiresConfirmation => label(locale, "perm_confirm").into(),
        Permission::Denied(why) => label_filled(locale, "perm_denied", &[("why", why)]),
        Permission::NotImplemented(why) => {
            // The one library reason the GUI can name exactly;
            // other reasons stay as the library wrote them.
            let why =
                if why == "destructive actions are disabled by default in Crabby Disk Management" {
                    label(locale, "perm_disabled_why")
                } else {
                    why.as_str()
                };
            label_filled(locale, "perm_notimpl", &[("why", why)])
        }
    }
}
fn kind_label(locale: &str, kind: DiskKind) -> &'static str {
    label(
        locale,
        match kind {
            DiskKind::Physical => "kind_physical",
            DiskKind::Virtual => "kind_virtual",
            DiskKind::PersistentMemory => "kind_pmem",
            DiskKind::DeviceMapper => "kind_devmapper",
            DiskKind::Loop => "kind_loop",
            DiskKind::Unknown => "kind_unknown",
        },
    )
}
fn media_label_loc(locale: &str, disk: &Disk) -> &'static str {
    label(
        locale,
        match disk.rotational {
            Some(true) => "media_hdd",
            Some(false) => "media_ssd",
            None => "media_unknown",
        },
    )
}
fn health_short_loc(locale: &str, health: &Health) -> &'static str {
    label(
        locale,
        match health {
            Health::Unknown(_) => "health_unknown_short",
            Health::Signals(s) if s.attention().is_some() => "health_attention_short",
            Health::Signals(_) => "health_signals_short",
        },
    )
}
fn sort_label_loc(locale: &str, sort: VolumeSort) -> &'static str {
    label(
        locale,
        match sort {
            VolumeSort::UsedPct => "sort_used_pct",
            VolumeSort::Total => "sort_size",
            VolumeSort::Free => "sort_free",
            VolumeSort::MountPoint => "sort_mount",
        },
    )
}

// ---------- layout_content (shared by draw + click) ----------

struct Layout {
    theme_btns: [Rect; 3],
    locale_btn: Rect,
    accent_btn: Rect,
    refresh_btn: Rect,
    header_pill: Rect,
    cards: [Rect; 4],
    disk_list: Rect,
    detail: Rect,
    map_bar: Rect,
    part_rows: Rect,
    volumes: Rect,
    mount_btn: Rect,
    check_btn: Rect,
    label_btn: Rect,
    format_btn: Rect,
    delete_btn: Rect,
    status_bar: Rect,
}

/// Density-scaled (was const 58.0 at 100%).
fn disk_row_h() -> f32 {
    row_pitch_token(row_pitch::DISK)
}
/// Density-scaled (was const 36.0 at 100%).
fn part_row_h() -> f32 {
    row_pitch_token(row_pitch::PARTITION)
}

fn layout_content(w: f32, h: f32) -> Layout {
    // Content column caps at 1680 and centers on desktop widths;
    // laptop widths use the full frame. Density metrics drive gaps.
    let m = crabby_suite_ui::density_metrics();
    let content_w = w.min(content::COMPACT);
    let ox = (w - content_w) / 2.0;
    let pad = (content_w * 0.02).clamp(16.0, 32.0);
    let gap = m.card_gap.max(12.0);
    // Command pill (right of header): locale | accent dot | theme | refresh.
    let pill_h = control_token(40.0);
    let refresh_btn = Rect::new(
        ox + content_w - pad - 104.0,
        14.0,
        96.0,
        control_token(32.0),
    );
    let tx = refresh_btn.x() - 8.0 - 62.0 * 3.0;
    let theme_btns = [
        Rect::new(tx, 14.0, 62.0, control_token(32.0)),
        Rect::new(tx + 62.0, 14.0, 62.0, control_token(32.0)),
        Rect::new(tx + 124.0, 14.0, 62.0, control_token(32.0)),
    ];
    let accent_btn = Rect::new(tx - 8.0 - 32.0, 14.0, 32.0, 32.0);
    let locale_btn = Rect::new(accent_btn.x() - 8.0 - 52.0, 14.0, 52.0, control_token(32.0));
    let header_pill = Rect::new(
        locale_btn.x() - 8.0,
        10.0,
        refresh_btn.right() + 8.0 - (locale_btn.x() - 8.0),
        pill_h,
    );
    let card_y = 76.0;
    let card_h = panel_size::STAT_H_LG;
    let card_w = (content_w - pad * 2.0 - gap * 3.0) / 4.0;
    let cards = [
        Rect::new(ox + pad, card_y, card_w, card_h),
        Rect::new(ox + pad + (card_w + gap), card_y, card_w, card_h),
        Rect::new(ox + pad + (card_w + gap) * 2.0, card_y, card_w, card_h),
        Rect::new(ox + pad + (card_w + gap) * 3.0, card_y, card_w, card_h),
    ];
    let main_y = card_y + card_h + gap;
    let status_bar_h = 88.0;
    let main_h = (h - main_y - status_bar_h - gap).max(220.0);
    let sidebar_w = (content_w * 0.24).clamp(sidebar_token(272.0), sidebar_token(384.0));
    let disk_list = Rect::new(ox + pad, main_y, sidebar_w, main_h);
    let detail = Rect::new(
        disk_list.right() + gap,
        main_y,
        ox + content_w - pad - disk_list.right() - gap,
        main_h,
    );
    let map_bar = Rect::new(
        detail.x() + 20.0,
        detail.y() + 104.0,
        detail.width() - 40.0,
        control_token(panel_size::MAP_BAR_H),
    );
    let volumes_h = (main_h * 0.30).clamp(panel_size::VOLUMES_H_MIN, panel_size::VOLUMES_H_MAX);
    let volumes = Rect::new(
        detail.x() + 20.0,
        detail.bottom() - volumes_h - 16.0,
        detail.width() - 40.0,
        volumes_h,
    );
    let part_rows = Rect::new(
        detail.x() + 20.0,
        map_bar.bottom() + 30.0,
        detail.width() - 40.0,
        (volumes.y() - 12.0) - (map_bar.bottom() + 30.0),
    );
    let status_bar = Rect::new(
        ox + pad,
        h - status_bar_h - 8.0,
        content_w - pad * 2.0,
        status_bar_h,
    );
    let delete_btn = Rect::new(
        status_bar.right() - 164.0,
        status_bar.bottom() - 46.0,
        164.0,
        control_token(40.0),
    );
    let format_btn = Rect::new(
        delete_btn.x() - 10.0 - 128.0,
        status_bar.bottom() - 46.0,
        128.0,
        control_token(40.0),
    );
    let mount_btn = Rect::new(
        format_btn.x() - 10.0 - 132.0,
        status_bar.bottom() - 46.0,
        132.0,
        control_token(40.0),
    );
    let label_btn = Rect::new(
        mount_btn.x() - 10.0 - 112.0,
        status_bar.bottom() - 46.0,
        112.0,
        control_token(40.0),
    );
    let check_btn = Rect::new(
        label_btn.x() - 10.0 - 112.0,
        status_bar.bottom() - 46.0,
        112.0,
        control_token(40.0),
    );
    Layout {
        theme_btns,
        locale_btn,
        accent_btn,
        refresh_btn,
        header_pill,
        cards,
        disk_list,
        detail,
        map_bar,
        part_rows,
        volumes,
        mount_btn,
        check_btn,
        label_btn,
        format_btn,
        delete_btn,
        status_bar,
    }
}

fn dialog_rect(w: f32, h: f32) -> Rect {
    let (dw, dh) = (dialog::DESTRUCTIVE.width, dialog::DESTRUCTIVE.height);
    Rect::new((w - dw) / 2.0, (h - dh) / 2.0, dw, dh)
}

fn dialog_buttons(w: f32, h: f32) -> (Rect, Rect) {
    let d = dialog_rect(w, h);
    let confirm = Rect::new(
        d.right() - 24.0 - 190.0,
        d.bottom() - 24.0 - 40.0,
        190.0,
        control_token(40.0),
    );
    let cancel = Rect::new(
        confirm.x() - 12.0 - 110.0,
        confirm.y(),
        110.0,
        control_token(40.0),
    );
    (cancel, confirm)
}

// ---------- drawing ----------

fn panel(app: &App, p: &mut Painter, r: Rect, radius: f32) {
    let tk = app.tk();
    if app.theme.is_glass() {
        p.shadow(
            r,
            radius,
            elevation::CARD.offset(),
            elevation::CARD.blur,
            Color::BLACK.with_alpha(shadow_alpha::CARD),
        );
        p.glass_panel(r, radius, tk.panel, 6.0);
    } else {
        p.shadow(
            r,
            radius,
            elevation::RESTING.offset(),
            elevation::RESTING.blur,
            Color::BLACK.with_alpha(shadow_alpha::RESTING),
        );
        p.rounded_rect(r, radius, tk.panel);
    }
    p.border(r, radius, stroke::HAIRLINE, tk.border);
}
fn usage_bar(p: &mut Painter, r: Rect, usage: &Usage, tk: &Tokens) {
    p.rounded_rect(r, r.height() / 2.0, tk.panel2);
    let fill = match usage.pressure() {
        Pressure::Normal => tk.teal,
        Pressure::Warning => tk.warn,
        Pressure::Critical => tk.danger,
    };
    let w =
        (r.width() * (usage.used_pct().clamp(0.0, 100.0) / 100.0)).max(if usage.used_pct() > 0.0 {
            r.height()
        } else {
            0.0
        });
    if w > 0.0 {
        // Clip fill inside the rounded track.
        p.push_clip(Rect::new(r.x(), r.y(), w.min(r.width()), r.height()));
        p.rounded_rect(
            Rect::new(r.x(), r.y(), w.min(r.width()), r.height()),
            r.height() / 2.0,
            fill,
        );
        p.pop_clip();
    }
}

fn badge(text: &Text, p: &mut Painter, x: f32, cy: f32, label: &str, fg: Color, bg: Color) -> f32 {
    let w = text.width(label, 11.0) + 14.0;
    let r = Rect::new(x, cy - 10.0, w, control_token(20.0));
    p.rounded_rect(r, radius_token(10.0), bg);
    text.draw_center(p, label, r.center().x, cy + 4.0, 11.0, fg);
    x + w + 6.0
}

fn draw(app: &App, text: &Text, fb: &mut Framebuffer, w: f32, h: f32, scale: f32) {
    let t = &app.theme;
    let tk = app.tk();
    let l = layout_content(w, h);
    let mut p = Painter::new(fb);
    p.set_scale(scale);
    let snap = &app.mgr.snapshot;

    p.rounded_rect_gradient(Rect::new(0.0, 0.0, w, h), 0.0, tk.bg_top, tk.bg_bottom);
    // Header: small 18px crab mark (no tile), title/subtitle,
    // command pill toolbar on the right.
    let sub = app.lf(
        "subtitle",
        &[
            ("disks", &snap.disks.len().to_string()),
            ("parts", &snap.partition_count().to_string()),
            ("vols", &snap.mounted_volume_count().to_string()),
            ("cap", &human_bytes(snap.total_capacity_bytes())),
        ],
    );
    let hx = l.cards[0].x();
    suite::crab_mark(
        &mut p,
        Point::new(hx + 9.0, 31.0),
        icon_token(9.0),
        tk.accent_ink,
    );
    text.draw(&mut p, app.l("window_title"), hx + 28.0, 30.0, 19.0, tk.ink);
    text.draw(
        &mut p,
        &text.fit(&sub, 12.5, (l.header_pill.x() - hx - 44.0).max(40.0)),
        hx + 28.0,
        50.0,
        12.5,
        tk.muted,
    );
    // Command pill
    p.shadow(
        l.header_pill,
        radius_token(20.0),
        elevation::PILL.offset(),
        elevation::PILL.blur,
        Color::BLACK.with_alpha(shadow_alpha::FLOATING),
    );
    if t.is_glass() {
        p.glass_panel(l.header_pill, radius_token(20.0), tk.chrome, 6.0);
    } else {
        p.rounded_rect(l.header_pill, radius_token(20.0), tk.chrome);
    }
    p.border(
        l.header_pill,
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
            12.5,
            Color::WHITE,
        );
    };
    pill_btn(
        &mut p,
        l.locale_btn,
        &app.locale.to_uppercase(),
        false,
        (1, 16),
    );
    // Accent token dot (click cycles coral/teal/navy/amber)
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
        pill_btn(&mut p, l.theme_btns[i], label, t.kind == *kind, (1, i));
    }
    pill_btn(&mut p, l.refresh_btn, app.l("refresh"), false, (1, 17));

    draw_cards(app, text, &mut p, &l);
    draw_disk_list(app, text, &mut p, &l);
    draw_detail(app, text, &mut p, &l);
    draw_status_bar(app, text, &mut p, &l);
    if app.state != UiState::Ready {
        draw_state(app, text, &mut p, &l);
    }
    if app.dialog.is_some() {
        draw_dialog(app, text, &mut p, w, h);
    }
}

fn draw_state(app: &App, text: &Text, p: &mut Painter, l: &Layout) {
    let tk = app.tk();
    let r = l.detail;
    p.rounded_rect(r, radius_token(16.0), tk.bg_bottom);
    p.border(r, radius_token(16.0), stroke::HAIRLINE, tk.border);
    let (title, body) = match app.state {
        UiState::Loading => (
            "Scanning disks…",
            "Reading partition tables and mounted volumes.",
        ),
        UiState::Empty => (
            "No disks found",
            "Attach a drive or check permissions, then Refresh.",
        ),
        UiState::Error => (
            "Could not read disks",
            if app.status.is_empty() {
                "The disk inventory failed. Refresh to retry."
            } else {
                &app.status
            },
        ),
        UiState::Ready => return,
    };
    if app.state == UiState::Loading {
        for i in 0..3 {
            p.circle(
                Point::new(r.center().x - 18.0 + i as f32 * 18.0, r.center().y - 44.0),
                5.0,
                if i == 1 { tk.accent } else { tk.track },
            );
        }
    } else {
        draw_disk_icon(
            p,
            r.center().x,
            r.center().y - 44.0,
            icon_token(20.0),
            tk.faint,
            tk.panel,
        );
    }
    text.draw_center(p, title, r.center().x, r.center().y + 2.0, 18.0, tk.ink);
    text.draw_center(
        p,
        &text.fit(body, 13.0, r.width() - 80.0),
        r.center().x,
        r.center().y + 26.0,
        13.0,
        tk.muted,
    );
    let btn = Rect::new(
        r.center().x - 64.0,
        r.center().y + 44.0,
        128.0,
        control_token(38.0),
    );
    p.rounded_rect(btn, radius_token(19.0), tk.accent);
    text.draw_center(
        p,
        app.l("refresh"),
        btn.center().x,
        btn.center().y + 5.0,
        13.0,
        Color::WHITE,
    );
}
fn draw_cards(app: &App, text: &Text, p: &mut Painter, l: &Layout) {
    let tk = app.tk();
    let snap = &app.mgr.snapshot;

    // Capacity card.
    let r = l.cards[0];
    panel(app, p, r, radius_token(16.0));
    p.rounded_rect(
        Rect::new(r.x() + 16.0, r.y() - 1.5, 22.0, 3.0),
        1.5,
        tk.accent,
    );
    text.draw(
        p,
        app.l("total_capacity"),
        r.x() + 16.0,
        r.y() + 26.0,
        12.0,
        tk.muted,
    );
    text.draw(
        p,
        &human_bytes(snap.total_capacity_bytes()),
        r.x() + 16.0,
        r.y() + 62.0,
        30.0,
        tk.ink,
    );
    text.draw(
        p,
        &text.fit(
            &app.lf("across_disks", &[("n", &snap.disks.len().to_string())]),
            12.0,
            r.width() - 32.0,
        ),
        r.x() + 16.0,
        r.y() + 86.0,
        12.0,
        tk.muted,
    );

    // Mounted volumes + root free.
    let r = l.cards[1];
    panel(app, p, r, radius_token(16.0));
    p.rounded_rect(
        Rect::new(r.x() + 16.0, r.y() - 1.5, 22.0, 3.0),
        1.5,
        tk.accent,
    );
    text.draw(
        p,
        app.l("mounted_volumes"),
        r.x() + 16.0,
        r.y() + 26.0,
        12.0,
        tk.muted,
    );
    text.draw(
        p,
        &snap.mounted_volume_count().to_string(),
        r.x() + 16.0,
        r.y() + 62.0,
        30.0,
        tk.ink,
    );
    let root_line = match snap.usage_at("/") {
        Some(u) => app.lf(
            "root_free",
            &[
                ("free", &human_bytes(u.available_bytes)),
                ("total", &human_bytes(u.total_bytes)),
                ("pct", &format!("{:.0}", u.used_pct())),
            ],
        ),
        None => app.l("root_unavailable").into(),
    };
    text.draw(p, &root_line, r.x() + 16.0, r.y() + 86.0, 12.0, tk.muted);
    if let Some(u) = snap.usage_at("/") {
        usage_bar(
            p,
            Rect::new(
                r.x() + r.width() * 0.52,
                r.y() + 34.0,
                r.width() * 0.40,
                10.0,
            ),
            &u,
            &tk,
        );
    }

    // Partitions + unallocated.
    let r = l.cards[2];
    panel(app, p, r, radius_token(16.0));
    p.rounded_rect(
        Rect::new(r.x() + 16.0, r.y() - 1.5, 22.0, 3.0),
        1.5,
        tk.accent,
    );
    text.draw(
        p,
        app.l("partitions"),
        r.x() + 16.0,
        r.y() + 26.0,
        12.0,
        tk.muted,
    );
    text.draw(
        p,
        &snap.partition_count().to_string(),
        r.x() + 16.0,
        r.y() + 62.0,
        30.0,
        tk.ink,
    );
    let unalloc: u64 = snap
        .disks
        .iter()
        .filter(|d| !d.partitions.is_empty())
        .fold(0u64, |a, d| a.saturating_add(d.unallocated_bytes()));
    text.draw(
        p,
        &text.fit(
            &app.lf("unallocated", &[("size", &human_bytes(unalloc))]),
            12.0,
            r.width() - 32.0,
        ),
        r.x() + 16.0,
        r.y() + 86.0,
        12.0,
        tk.muted,
    );

    // Disk I/O + drive-health card: live I/O rates/history plus
    // real kernel health signals from sysfs, labelled as such.
    // No SMART verdict is claimed (health logs need privileged
    // ioctls this tool does not perform).
    let r = l.cards[3];
    panel(app, p, r, radius_token(16.0));
    p.rounded_rect(
        Rect::new(r.x() + 16.0, r.y() - 1.5, 22.0, 3.0),
        1.5,
        tk.accent,
    );
    text.draw(
        p,
        app.l("disk_io_health"),
        r.x() + 16.0,
        r.y() + 26.0,
        12.0,
        tk.muted,
    );
    let disks = &app.mgr.snapshot.disks;
    let attention = disks.iter().find(|d| d.health.needs_attention());
    let with_signals = disks
        .iter()
        .filter(|d| matches!(d.health, Health::Signals(_)))
        .count();
    text.draw(
        p,
        &format!(
            "{} / {}",
            human_rate(app.io.total_read_bps()),
            human_rate(app.io.total_write_bps())
        ),
        r.x() + 16.0,
        r.y() + 58.0,
        21.0,
        tk.ink,
    );
    let health_line = if let Some(d) = attention {
        app.lf(
            "health_attention",
            &[("name", &d.name), ("detail", &d.health.label())],
        )
    } else if with_signals > 0 {
        app.lf("health_signals", &[("n", &with_signals.to_string())])
    } else {
        app.l("health_unknown_line").to_string()
    };
    text.draw(
        p,
        &text.fit(&health_line, 12.0, r.width() - 32.0),
        r.x() + 16.0,
        r.y() + 80.0,
        12.0,
        tk.muted,
    );
    // Warning triangle only when something actually needs
    // attention (or nothing could be read) — not for the normal
    // "kernel signals, no SMART verdict" state.
    if attention.is_some() || with_signals == 0 {
        draw_warning_icon(
            p,
            r.right() - 30.0,
            r.y() + 42.0,
            icon_token(15.0),
            tk.warn,
            Color::WHITE,
        );
    }
    // Dual sparkline (read orange, write blue), peak-scaled.
    let g = Rect::new(r.x() + 16.0, r.bottom() - 14.0, r.width() - 32.0, 6.0);
    p.line(
        Point::new(g.x(), g.bottom()),
        Point::new(g.right(), g.bottom()),
        stroke::HAIRLINE,
        tk.border,
    );
    for (hist, color) in [
        (app.io.read_history.scaled_pct(), app.tk().accent),
        (app.io.write_history.scaled_pct(), tk.teal),
    ] {
        if hist.len() < 2 {
            continue;
        }
        let n = hist.len();
        let pt = |i: usize| {
            Point::new(
                g.x() + g.width() * i as f32 / (n - 1).max(1) as f32,
                g.bottom() - hist[i].clamp(0.0, 100.0) / 100.0 * g.height(),
            )
        };
        for i in 1..n {
            p.line(pt(i - 1), pt(i), stroke::EMPHASIS, color);
        }
    }
}

fn draw_disk_list(app: &App, text: &Text, p: &mut Painter, l: &Layout) {
    let tk = app.tk();
    panel(app, p, l.disk_list, radius_token(16.0));
    text.draw(
        p,
        &app.l("disks").to_uppercase(),
        l.disk_list.x() + 16.0,
        l.disk_list.y() + 26.0,
        12.0,
        tk.muted,
    );
    let disks = &app.mgr.snapshot.disks;
    if disks.is_empty() {
        let msg = if app.mgr.snapshot.note.is_empty() {
            app.l("no_disks")
        } else {
            &app.mgr.snapshot.note
        };
        for (i, line) in text
            .wrap(msg, 13.0, l.disk_list.width() - 32.0, 6)
            .iter()
            .enumerate()
        {
            text.draw(
                p,
                line,
                l.disk_list.x() + 16.0,
                l.disk_list.y() + 54.0 + i as f32 * 19.0,
                13.0,
                tk.muted,
            );
        }
        return;
    }
    let max_rows = (((l.disk_list.height() - 44.0) / disk_row_h()).floor() as usize).max(1);
    p.push_clip(Rect::new(
        l.disk_list.x() + 1.0,
        l.disk_list.y() + 36.0,
        l.disk_list.width() - 2.0,
        l.disk_list.height() - 40.0,
    ));
    for (i, disk) in disks.iter().take(max_rows).enumerate() {
        let r = Rect::new(
            l.disk_list.x() + 8.0,
            l.disk_list.y() + 38.0 + i as f32 * disk_row_h(),
            l.disk_list.width() - 16.0,
            disk_row_h() - 4.0,
        );
        let selected = app.selected_disk.as_deref() == Some(disk.name.as_str());
        let fade = app
            .hover_fades
            .fade((0, i), !selected && r.contains(app.hover));
        p.rounded_rect(
            r,
            radius_token(12.0),
            if selected {
                tk.panel2
            } else {
                tk.panel2.with_alpha(wash_alpha::SURFACE)
            },
        );
        if !selected && fade > 0.001 {
            // Fade the full hover fill over the resting wash;
            // a settled fade is the old opaque hover colour.
            p.rounded_rect(r, radius_token(12.0), hover_fill(tk.panel2, fade));
        }
        if selected {
            p.border(r, radius_token(12.0), stroke::HAIRLINE, tk.accent_ink);
            p.rounded_rect(
                Rect::new(r.x() + 3.0, r.y() + 8.0, 3.0, r.height() - 16.0),
                1.5,
                tk.accent,
            );
        }
        let icon_color = if selected { app.tk().accent } else { tk.muted };
        draw_disk_icon(
            p,
            r.x() + 26.0,
            r.center().y,
            icon_token(15.0),
            icon_color,
            tk.panel,
        );
        let tx = r.x() + 52.0;
        let title = text.fit(&disk.display_name(), 14.0, r.right() - tx - 70.0);
        text.draw(p, &title, tx, r.y() + 22.0, 14.0, tk.ink);
        text.draw_right(
            p,
            &human_bytes(disk.size_bytes),
            r.right() - 12.0,
            r.y() + 22.0,
            14.0,
            tk.ink,
        );
        let mut meta = format!(
            "{}  ·  {}",
            kind_label(&app.locale, disk.kind),
            disk.device_path()
        );
        if disk.partitions.len() > 1 {
            meta.push_str(&format!(
                "  ·  {}",
                app.lf(
                    "partition_count",
                    &[("n", &disk.partitions.len().to_string())]
                )
            ));
        } else if disk.partitions.len() == 1 {
            meta.push_str(&format!("  ·  {}", app.l("partition_one")));
        }
        text.draw(
            p,
            &text.fit(&meta, 12.0, r.right() - tx - 30.0),
            tx,
            r.y() + 42.0,
            12.0,
            tk.muted,
        );
        // Badges at the right of the meta line would collide with
        // long paths; put state dots instead: green mounted,
        // amber read-only, grey idle.
        let dot = if disk.read_only {
            tk.warn
        } else if disk.is_mounted() {
            tk.good
        } else {
            tk.faint
        };
        p.circle(Point::new(r.right() - 16.0, r.y() + 38.0), 4.0, dot);
        // Capacity share bar (mounted usage when known, else partition share)
        let share = disk
            .usage
            .map(|u| u.used_pct() / 100.0)
            .unwrap_or_else(|| {
                let parts: u64 = disk.partitions.iter().map(|x| x.size_bytes).sum();
                if disk.size_bytes > 0 {
                    parts as f32 / disk.size_bytes as f32
                } else {
                    0.0
                }
            })
            .clamp(0.0, 1.0);
        let bar = Rect::new(tx, r.bottom() - 7.0, (r.right() - tx - 14.0).max(10.0), 3.0);
        p.rounded_rect(bar, 1.5, tk.track);
        if share > 0.0 {
            p.rounded_rect(
                Rect::new(bar.x(), bar.y(), (bar.width() * share).max(3.0), 3.0),
                1.5,
                if selected { tk.accent } else { tk.teal },
            );
        }
    }
    p.pop_clip();
    if disks.len() > max_rows {
        text.draw(
            p,
            &app.lf(
                "more_disks",
                &[("n", &(disks.len() - max_rows).to_string())],
            ),
            l.disk_list.x() + 16.0,
            l.disk_list.bottom() - 12.0,
            12.0,
            tk.faint,
        );
    }
}

fn segment_color(i: usize, is_unallocated: bool, app: &App) -> Color {
    if is_unallocated {
        app.tk().track
    } else {
        segment_colors(&app.tk())[i % 6]
    }
}

fn draw_detail(app: &App, text: &Text, p: &mut Painter, l: &Layout) {
    let tk = app.tk();
    panel(app, p, l.detail, radius_token(16.0));
    let Some(disk) = app.disk() else {
        text.draw_center(
            p,
            app.l("select_disk"),
            l.detail.center().x,
            l.detail.center().y,
            14.0,
            tk.muted,
        );
        return;
    };
    let x = l.detail.x() + 18.0;
    text.draw(
        p,
        &text.fit(&disk.display_name(), 19.0, l.detail.width() - 220.0),
        x,
        l.detail.y() + 32.0,
        19.0,
        tk.ink,
    );
    text.draw_right(
        p,
        &human_bytes(disk.size_bytes),
        l.detail.right() - 18.0,
        l.detail.y() + 32.0,
        19.0,
        tk.ink,
    );
    let mut meta = format!(
        "{}  ·  {}  ·  {}",
        kind_label(&app.locale, disk.kind),
        disk.device_path(),
        media_label_loc(&app.locale, disk)
    );
    if let Some(v) = &disk.vendor {
        if !v.starts_with("0x") {
            meta.push_str(&format!("  ·  {v}"));
        }
    }
    text.draw(
        p,
        &text.fit(&meta, 13.0, l.detail.width() - 36.0),
        x,
        l.detail.y() + 54.0,
        13.0,
        tk.muted,
    );
    // Badges: removable / read-only / system / health.
    let mut bx = x;
    let by = l.detail.y() + 74.0;
    if disk.removable {
        bx = badge(text, p, bx, by, app.l("removable"), tk.ink, tk.panel2);
    }
    if disk.read_only {
        bx = badge(text, p, bx, by, app.l("read_only"), Color::WHITE, tk.warn);
    }
    if disk.has_system_mount() {
        bx = badge(
            text,
            p,
            bx,
            by,
            app.l("system_disk"),
            Color::WHITE,
            tk.danger,
        );
    }
    let _ = badge(
        text,
        p,
        bx,
        by,
        &app.lf(
            "health",
            &[("v", health_short_loc(&app.locale, &disk.health))],
        ),
        tk.accent_ink,
        tk.accent_soft,
    );

    // Graphical partition map.
    let segs = {
        let mut c = app.map_cache.borrow_mut();
        if c.as_ref().map(|(n, _)| n.as_str()) != Some(disk.name.as_str()) {
            *c = Some((disk.name.clone(), partition_map(disk)));
        }
        c.as_ref().unwrap().1.clone()
    };
    let bar = l.map_bar;
    p.rounded_rect(bar, radius_token(10.0), tk.panel2);
    let mut sx = bar.x();
    for (i, seg) in segs.iter().enumerate() {
        let sw = bar.width() * seg.fraction;
        let r = Rect::new(
            sx + 1.0,
            bar.y() + 1.0,
            (sw - 2.0).max(2.0),
            bar.height() - 2.0,
        );
        let is_unalloc = seg.partition.is_none();
        let selected =
            seg.partition.is_some() && app.selected_part.as_deref() == seg.partition.as_deref();
        let seg_col = segment_color(i, is_unalloc, app);
        p.rounded_rect_gradient(
            r,
            radius_token(8.0),
            seg_col.lerp(tk.navy, 0.18).lerp(Color::WHITE, 0.08),
            seg_col.lerp(Color::BLACK, 0.16),
        );
        p.fill_rect(
            Rect::new(r.x() + 8.0, r.y() + 1.0, (r.width() - 16.0).max(0.0), 1.0),
            Color::WHITE.with_alpha(90),
        );
        if selected {
            p.border(r, radius_token(8.0), stroke::STRONG, Color::WHITE);
            p.border(
                Rect::new(r.x() - 2.0, r.y() - 2.0, r.width() + 4.0, r.height() + 4.0),
                radius_token(10.0),
                stroke::RING,
                app.tk().accent,
            );
        }
        if sw > 74.0 {
            let fg = if is_unalloc { tk.muted } else { Color::WHITE };
            text.draw(
                p,
                &text.fit(&seg.label, 13.0, sw - 140.0),
                r.x() + 16.0,
                r.center().y - 2.0,
                13.0,
                fg,
            );
            text.draw(
                p,
                if is_unalloc {
                    "unallocated"
                } else {
                    "partition"
                },
                r.x() + 16.0,
                r.center().y + 16.0,
                11.0,
                fg.with_alpha(190),
            );
            text.draw_right(
                p,
                &human_bytes(seg.size_bytes),
                r.right() - 16.0,
                r.center().y + 5.0,
                14.0,
                fg,
            );
        } else if sw > 34.0 {
            let fg = if is_unalloc { tk.muted } else { Color::WHITE };
            text.draw_center(
                p,
                &text.fit(&seg.label, 11.0, sw - 6.0),
                r.center().x,
                r.center().y + 4.0,
                11.0,
                fg,
            );
        }
        sx += sw;
    }
    p.border(bar, radius_token(10.0), stroke::HAIRLINE, tk.border);

    draw_partition_rows(app, text, p, l, disk);
    draw_insights(app, text, p, l, disk);
    draw_volumes(app, text, p, l);
}

fn draw_insights(app: &App, text: &Text, p: &mut Painter, l: &Layout, disk: &Disk) {
    let tk = app.tk();
    // Fill tall detail panes with honest summary tiles instead of dead space.
    let rows_used = 26.0 + (disk.partitions.len().max(1) as f32) * part_row_h() + 14.0;
    let y = l.part_rows.y() + rows_used;
    let avail = l.part_rows.bottom() - y;
    if avail < 58.0 {
        return;
    }
    let used: u64 = disk
        .partitions
        .iter()
        .filter_map(|x| x.usage)
        .map(|u| u.used_bytes())
        .sum();
    let free: u64 = disk
        .partitions
        .iter()
        .filter_map(|x| x.usage)
        .map(|u| u.available_bytes)
        .sum();
    let tiles = [
        (
            "USED (MOUNTED)",
            if used > 0 {
                human_bytes(used)
            } else {
                "—".into()
            },
            tk.accent,
        ),
        (
            "FREE (MOUNTED)",
            if free > 0 {
                human_bytes(free)
            } else {
                "—".into()
            },
            tk.teal,
        ),
        (
            "UNALLOCATED",
            human_bytes(disk.unallocated_bytes()),
            tk.navy,
        ),
        (
            "HEALTH",
            health_short_loc(&app.locale, &disk.health).to_string(),
            tk.warn,
        ),
    ];
    let gap = 12.0;
    let tw = (l.part_rows.width() - gap * 3.0) / 4.0;
    let th = avail.min(84.0);
    for (i, (label, value, color)) in tiles.iter().enumerate() {
        let r = Rect::new(l.part_rows.x() + i as f32 * (tw + gap), y, tw, th);
        p.rounded_rect(r, radius_token(14.0), tk.panel2);
        p.border(r, radius_token(14.0), stroke::HAIRLINE, tk.border);
        p.circle(Point::new(r.x() + 18.0, r.y() + 20.0), 4.0, *color);
        text.draw(p, label, r.x() + 30.0, r.y() + 24.0, 11.0, tk.muted);
        text.draw(
            p,
            &text.fit(value, 20.0, tw - 32.0),
            r.x() + 16.0,
            r.y() + 58.0,
            20.0,
            tk.ink,
        );
    }
    if avail > 190.0 {
        let mix: Vec<String> = filesystem_mix(&app.mgr.snapshot)
            .iter()
            .take(3)
            .map(|(fs, n, _)| format!("{fs} ×{n}"))
            .collect();
        let tiles2 = [
            (
                "FILESYSTEMS",
                if mix.is_empty() {
                    "—".into()
                } else {
                    mix.join(" · ")
                },
                tk.teal,
            ),
            (
                "DISK I/O",
                format!(
                    "{} / {}",
                    human_rate(app.io.total_read_bps()),
                    human_rate(app.io.total_write_bps())
                ),
                tk.accent,
            ),
            (
                "MOUNTED VOLUMES",
                app.mgr.snapshot.mounted_volume_count().to_string(),
                tk.navy,
            ),
            ("DESTRUCTIVE ACTIONS", "Disabled".into(), tk.danger),
        ];
        for (i, (label, value, color)) in tiles2.iter().enumerate() {
            let r = Rect::new(
                l.part_rows.x() + i as f32 * (tw + gap),
                y + th + gap,
                tw,
                th,
            );
            p.rounded_rect(r, radius_token(14.0), tk.panel2);
            p.border(r, radius_token(14.0), stroke::HAIRLINE, tk.border);
            p.circle(Point::new(r.x() + 18.0, r.y() + 20.0), 4.0, *color);
            text.draw(p, label, r.x() + 30.0, r.y() + 24.0, 11.0, tk.muted);
            text.draw(
                p,
                &text.fit(value, 17.0, tw - 32.0),
                r.x() + 16.0,
                r.y() + 58.0,
                17.0,
                tk.ink,
            );
        }
    }
}
fn draw_partition_rows(app: &App, text: &Text, p: &mut Painter, l: &Layout, disk: &Disk) {
    let tk = app.tk();
    let area = l.part_rows;
    // Column layout inside the rows area.
    let name_x = area.x() + 14.0;
    let fs_x = area.x() + area.width() * 0.30;
    let size_r = area.x() + area.width() * 0.46;
    let bar_x = area.x() + area.width() * 0.49;
    let bar_w = area.width() * 0.20;
    let free_r = area.x() + area.width() * 0.82;
    let mount_x = area.x() + area.width() * 0.84;

    let hy = area.y() + 14.0;
    for (label, x, right, max_w) in [
        (app.l("col_partition"), name_x, false, fs_x - name_x - 8.0),
        (
            app.l("col_filesystem"),
            fs_x,
            false,
            size_r - fs_x - text.width("150 GiB", 13.0) - 8.0,
        ),
        (app.l("col_size"), size_r, true, area.width() * 0.16),
        (app.l("col_used"), bar_x, false, bar_w),
        (app.l("col_free"), free_r, true, area.width() * 0.16),
        (
            app.l("col_mount"),
            mount_x,
            false,
            area.right() - mount_x - 8.0,
        ),
    ] {
        let label = text.fit(label, 12.0, max_w.max(24.0));
        if right {
            text.draw_right(p, &label, x, hy, 12.0, tk.muted);
        } else {
            text.draw(p, &label, x, hy, 12.0, tk.muted);
        }
    }
    p.line(
        Point::new(area.x() + 6.0, area.y() + 22.0),
        Point::new(area.right() - 6.0, area.y() + 22.0),
        stroke::HAIRLINE,
        tk.border,
    );

    // Rows: partitions, or one whole-device row when there is no
    // partition table.
    struct Row {
        name: String,
        fs: String,
        size: u64,
        usage: Option<Usage>,
        mount: String,
        selectable: Option<String>,
        color_idx: usize,
    }
    let rows: Vec<Row> = if disk.partitions.is_empty() {
        vec![Row {
            name: disk.display_name(),
            fs: disk
                .filesystem
                .clone()
                .unwrap_or_else(|| app.l("unknown").into()),
            size: disk.size_bytes,
            usage: disk.usage,
            mount: if disk.mount_points.is_empty() {
                app.l("not_mounted").into()
            } else {
                display_mounts(&disk.mount_points)
            },
            selectable: None,
            color_idx: 0,
        }]
    } else {
        disk.partitions
            .iter()
            .enumerate()
            .map(|(i, part)| Row {
                name: part.display_name(),
                fs: part
                    .filesystem
                    .clone()
                    .unwrap_or_else(|| app.l("unknown").into()),
                size: part.size_bytes,
                usage: part.usage,
                mount: if part.mount_points.is_empty() {
                    app.l("not_mounted").into()
                } else {
                    short_mounts(&part.mount_points)
                },
                selectable: Some(part.name.clone()),
                color_idx: i,
            })
            .collect()
    };

    let max_rows = (((area.height() - 28.0) / part_row_h()).floor() as usize).max(1);
    for (i, row) in rows.iter().take(max_rows).enumerate() {
        let r = Rect::new(
            area.x() + 4.0,
            area.y() + 26.0 + i as f32 * part_row_h(),
            area.width() - 8.0,
            part_row_h() - 3.0,
        );
        let selected =
            row.selectable.is_some() && app.selected_part.as_deref() == row.selectable.as_deref();
        p.rounded_rect(
            r,
            radius_token(10.0),
            if selected {
                tk.panel2
            } else if r.contains(app.hover) {
                tk.panel2
            } else {
                tk.panel2.with_alpha(wash_alpha::PANEL_RESTING)
            },
        );
        if selected {
            p.border(r, radius_token(10.0), stroke::HAIRLINE, tk.accent_ink);
        }
        let base = r.center().y + 5.0;
        p.rounded_rect(
            Rect::new(name_x - 2.0, r.center().y - 7.0, 14.0, 14.0),
            radius_token(4.0),
            segment_colors(&app.tk())[row.color_idx % 6],
        );
        text.draw(
            p,
            &text.fit(&row.name, 14.0, fs_x - name_x - 26.0),
            name_x + 20.0,
            base,
            14.0,
            tk.ink,
        );
        text.draw(p, &row.fs, fs_x, base, 13.0, tk.muted);
        text.draw_right(p, &human_bytes(row.size), size_r, base, 13.0, tk.ink);
        match &row.usage {
            Some(u) => {
                usage_bar(p, Rect::new(bar_x, r.center().y - 5.0, bar_w, 10.0), u, &tk);
                text.draw(
                    p,
                    &format!("{:.0}%", u.used_pct()),
                    bar_x + bar_w + 8.0,
                    base,
                    12.0,
                    tk.muted,
                );
                text.draw_right(
                    p,
                    &human_bytes(u.available_bytes),
                    free_r,
                    base,
                    13.0,
                    tk.ink,
                );
            }
            None => {
                text.draw(p, "-", bar_x, base, 13.0, tk.faint);
                text.draw_right(p, "-", free_r, base, 13.0, tk.faint);
            }
        }
        text.draw(
            p,
            &text.fit(&row.mount, 13.0, area.right() - mount_x - 10.0),
            mount_x,
            base,
            13.0,
            if row.mount == app.l("not_mounted") {
                tk.faint
            } else {
                tk.ink
            },
        );
    }
    if rows.len() > max_rows {
        text.draw(
            p,
            &app.lf(
                "more_partitions",
                &[("n", &(rows.len() - max_rows).to_string())],
            ),
            name_x,
            area.bottom() - 4.0,
            12.0,
            tk.faint,
        );
    }
}

fn draw_volumes(app: &App, text: &Text, p: &mut Painter, l: &Layout) {
    let tk = app.tk();
    let area = l.volumes;
    p.line(
        Point::new(area.x(), area.y()),
        Point::new(area.right(), area.y()),
        stroke::HAIRLINE,
        tk.border,
    );
    text.draw(
        p,
        app.l("mounted_volumes"),
        area.x(),
        area.y() + 20.0,
        12.0,
        tk.muted,
    );
    let cap = match app.cap_cache.get() {
        Some(c) => c,
        None => {
            let c = capacity_summary(&app.mgr.snapshot);
            app.cap_cache.set(Some(c));
            c
        }
    };
    text.draw_right(
        p,
        &app.lf(
            "sort_line",
            &[
                ("used", &human_bytes(cap.used_bytes)),
                ("total", &human_bytes(cap.total_bytes)),
                ("pct", &format!("{:.0}", cap.used_pct())),
                ("sort", sort_label_loc(&app.locale, app.vol_sort)),
            ],
        ),
        area.right(),
        area.y() + 20.0,
        12.0,
        tk.faint,
    );
    // Root first, then largest first: the volumes a user is
    // looking for, not every small tmpfs.
    let vols: Vec<&Volume> = {
        let mut c = app.vol_cache.borrow_mut();
        if c.as_ref().map(|(s, _)| *s) != Some(app.vol_sort) {
            let mut idx: Vec<usize> = (0..app.mgr.snapshot.volumes.len()).collect();
            let mut refs: Vec<&Volume> =
                idx.iter().map(|&i| &app.mgr.snapshot.volumes[i]).collect();
            sort_volumes(
                &mut refs,
                app.vol_sort,
                app.vol_sort != VolumeSort::MountPoint,
            );
            let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
            refs.retain(|v| seen.insert(v.source.as_str()));
            idx = refs
                .iter()
                .map(|v| {
                    app.mgr
                        .snapshot
                        .volumes
                        .iter()
                        .position(|x| std::ptr::eq(x, *v))
                        .unwrap_or(0)
                })
                .collect();
            *c = Some((app.vol_sort, idx));
        }
        c.as_ref()
            .unwrap()
            .1
            .iter()
            .map(|&i| &app.mgr.snapshot.volumes[i])
            .collect()
    };
    let max_rows = (((area.height() - 64.0) / 20.0).floor() as usize).clamp(4, 16);
    for (i, v) in vols.iter().take(max_rows).enumerate() {
        let y = area.y() + 42.0 + i as f32 * 20.0;
        let label = format!(
            "{}  ({}, {})",
            escape_mount_display(&v.mount_point),
            escape_mount_display(&v.source),
            v.filesystem
        );
        text.draw(
            p,
            &text.fit(&label, 13.0, area.width() * 0.55),
            area.x(),
            y,
            13.0,
            tk.ink,
        );
        if let Some(u) = &v.usage {
            usage_bar(
                p,
                Rect::new(
                    area.x() + area.width() * 0.57,
                    y - 9.0,
                    area.width() * 0.11,
                    9.0,
                ),
                u,
                &tk,
            );
            text.draw_right(
                p,
                &app.lf(
                    "free_of",
                    &[
                        ("free", &human_bytes(u.available_bytes)),
                        ("total", &human_bytes(u.total_bytes)),
                        ("pct", &format!("{:.0}", u.used_pct())),
                    ],
                ),
                area.right(),
                y,
                12.0,
                tk.muted,
            );
        } else {
            text.draw_right(
                p,
                app.l("usage_unavailable"),
                area.right(),
                y,
                12.0,
                tk.faint,
            );
        }
    }
    if vols.len() > max_rows {
        text.draw(
            p,
            &app.lf(
                "more_volumes",
                &[(
                    "n",
                    &app.mgr
                        .snapshot
                        .volumes
                        .len()
                        .saturating_sub(max_rows)
                        .to_string(),
                )],
            ),
            area.x(),
            area.y() + 42.0 + max_rows as f32 * 20.0,
            12.0,
            tk.faint,
        );
    }
    if vols.is_empty() {
        text.draw(
            p,
            app.l("no_volumes"),
            area.x(),
            area.y() + 42.0,
            13.0,
            tk.muted,
        );
    }
}

fn draw_status_bar(app: &App, text: &Text, p: &mut Painter, l: &Layout) {
    let tk = app.tk();
    let f = l.status_bar;
    let pill = Rect::new(
        l.check_btn.x() - 10.0,
        f.bottom() - 52.0,
        l.delete_btn.right() + 10.0 - (l.check_btn.x() - 10.0),
        52.0,
    );
    p.shadow(
        pill,
        radius_token(26.0),
        elevation::PILL.offset(),
        elevation::PILL.blur,
        Color::BLACK.with_alpha(shadow_alpha::FLOATING),
    );
    p.rounded_rect(pill, radius_token(26.0), tk.chrome);
    p.border(pill, radius_token(26.0), stroke::HAIRLINE, tk.border);
    let detail = match (app.disk(), app.partition()) {
        (Some(d), Some(part)) => format!(
            "{} {} {}  ·  {}  ·  {}{}  ·  {}{}",
            part.display_name(),
            app.l("on_disk"),
            d.name,
            human_bytes(part.size_bytes),
            part.filesystem
                .as_deref()
                .unwrap_or_else(|| app.l("filesystem_unknown")),
            part.label
                .as_ref()
                .map(|l| format!("  ·  {} {l}", app.l("label_word")))
                .unwrap_or_default(),
            if part.mount_points.is_empty() {
                app.l("not_mounted").to_string()
            } else {
                app.lf(
                    "mounted_at",
                    &[("pts", &display_mounts(&part.mount_points))],
                )
            },
            part.usage
                .map(|u| format!(
                    "  ·  {}",
                    app.lf(
                        "free_used",
                        &[
                            ("free", &human_bytes(u.available_bytes)),
                            ("pct", &format!("{:.0}", u.used_pct())),
                        ],
                    )
                ))
                .unwrap_or_default(),
        ),
        (Some(d), None) => format!(
            "{}  ·  {}  ·  {}  ·  {}",
            d.display_name(),
            human_bytes(d.size_bytes),
            kind_label(&app.locale, d.kind),
            d.health.label()
        ),
        _ => app.l("no_disk_selected").into(),
    };
    text.draw(
        p,
        &text.fit(&detail, 13.0, f.width()),
        f.x(),
        f.y() + 18.0,
        13.0,
        tk.muted,
    );
    text.draw(
        p,
        &text.fit(&app.status, 13.0, l.check_btn.x() - f.x() - 16.0),
        f.x(),
        f.bottom() - 18.0,
        13.0,
        tk.faint,
    );

    // Mount/Unmount (contextual, runnable) + destructive pair
    // (outlined danger with a lock: gated and disabled).
    let target_mounted = app
        .partition()
        .map(|p| p.is_mounted())
        .or_else(|| {
            app.disk()
                .map(|d| d.is_mounted() && d.partitions.is_empty())
        })
        .unwrap_or(false);
    let mb = l.mount_btn;
    p.rounded_rect(
        mb,
        radius_token(20.0),
        if mb.contains(app.hover) {
            tk.panel2
        } else {
            tk.panel2
        },
    );
    p.border(mb, radius_token(20.0), stroke::HAIRLINE, tk.border);
    text.draw_center(
        p,
        &text.fit(
            if target_mounted {
                app.l("unmount_btn")
            } else {
                app.l("mount_btn")
            },
            14.0,
            mb.width() - 16.0,
        ),
        mb.center().x,
        mb.center().y + 5.0,
        14.0,
        tk.ink,
    );
    for (btn, label) in [
        (l.check_btn, app.l("check_btn")),
        (l.label_btn, app.l("label_btn")),
    ] {
        p.rounded_rect(
            btn,
            radius_token(10.0),
            if btn.contains(app.hover) {
                tk.panel2
            } else {
                tk.panel2
            },
        );
        p.border(btn, radius_token(10.0), stroke::HAIRLINE, tk.border);
        text.draw_center(
            p,
            &text.fit(label, 14.0, btn.width() - 16.0),
            btn.center().x,
            btn.center().y + 5.0,
            14.0,
            tk.ink,
        );
    }
    for (btn, label) in [
        (l.format_btn, app.l("format_btn")),
        (l.delete_btn, app.l("delete_btn")),
    ] {
        p.rounded_rect(
            btn,
            radius_token(10.0),
            if btn.contains(app.hover) {
                tk.danger.with_alpha(wash_alpha::HOVER_TINT)
            } else {
                tk.panel2
            },
        );
        p.border(
            btn,
            radius_token(10.0),
            stroke::HAIRLINE,
            tk.danger.with_alpha(170),
        );
        draw_lock_icon(
            p,
            btn.x() + 20.0,
            btn.center().y - 2.0,
            tk.danger.with_alpha(200),
        );
        text.draw_center(
            p,
            &text.fit(label, 14.0, btn.width() - 44.0),
            btn.center().x + 10.0,
            btn.center().y + 5.0,
            14.0,
            tk.danger,
        );
    }
}

/// Confirmation dialog. Always opaque, even in Glass: chrome may be
/// glass, but a data-destruction prompt must be unmistakable.
fn draw_dialog(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    let tk = app.tk();
    let Some(d) = &app.dialog else { return };
    p.rounded_rect(
        Rect::new(0.0, 0.0, w, h),
        0.0,
        Color::BLACK.with_alpha(scrim_alpha::STRONG),
    );
    let r = dialog_rect(w, h);
    let destructive = d.kind.is_destructive();
    // Opaque content surface from the shared palette.
    let surface = tk.panel2;
    let ink = tk.ink;
    let muted = tk.muted;
    p.shadow(
        r,
        radius_token(16.0),
        elevation::DIALOG.offset(),
        elevation::DIALOG.blur,
        Color::BLACK.with_alpha(shadow_alpha::DIALOG_STRONG),
    );
    p.rounded_rect(r, radius_token(16.0), surface);
    p.border(
        r,
        radius_token(16.0),
        stroke::FOCUS,
        if destructive { tk.danger } else { tk.border },
    );

    let x = r.x() + 28.0;
    if destructive {
        draw_warning_icon(
            p,
            x + 16.0,
            r.y() + 44.0,
            icon_token(17.0),
            tk.danger,
            Color::WHITE,
        );
    } else {
        draw_disk_icon(
            p,
            x + 16.0,
            r.y() + 44.0,
            icon_token(16.0),
            app.tk().accent,
            Color::WHITE,
        );
    }
    let title = if destructive {
        format!(
            "{} {} - {}",
            action_label(&app.locale, d.kind),
            d.target_id,
            app.l("dangerous")
        )
    } else {
        format!("{} {}?", action_label(&app.locale, d.kind), d.target_id)
    };
    text.draw(p, &title, x + 48.0, r.y() + 52.0, 20.0, ink);

    let explanation = {
        let target = if d.target_id.starts_with('/') {
            d.target_id.clone()
        } else {
            format!("/dev/{}", d.target_id)
        };
        match d.kind {
            ActionKind::Format
            | ActionKind::CreatePartition
            | ActionKind::DeletePartition
            | ActionKind::ResizePartition => app.lf(
                "expl_destructive",
                &[
                    ("action", action_label(&app.locale, d.kind)),
                    ("target", &d.target_id),
                ],
            ),
            ActionKind::Mount => app.lf("expl_mount", &[("target", &target)]),
            ActionKind::Unmount => app.lf("expl_unmount", &[("target", &target)]),
            ActionKind::CheckFilesystem => app.lf("expl_check", &[("target", &target)]),
            ActionKind::ChangeLabel => app.lf("expl_label", &[("target", &target)]),
            ActionKind::Refresh => d.descriptor.explanation.clone(),
        }
    };
    let mut y = r.y() + 86.0;
    for line in text.wrap(&explanation, 14.0, r.width() - 56.0, 4) {
        text.draw(p, &line, x, y, 14.0, muted);
        y += 20.0;
    }
    y += 6.0;
    let risk_line = format!(
        "{}: {}  ·  {}: {}",
        app.l("risk"),
        risk_label(&app.locale, d.descriptor.risk),
        app.l("permission"),
        permission_label(&app.locale, &d.descriptor.permission)
    );
    for line in text.wrap(&risk_line, 13.0, r.width() - 56.0, 3) {
        text.draw(
            p,
            &line,
            x,
            y,
            13.0,
            if destructive { tk.danger } else { muted },
        );
        y += 19.0;
    }

    if d.descriptor.requires_typed_confirmation || d.kind == ActionKind::ChangeLabel {
        y += 10.0;
        text.draw(
            p,
            &if d.kind == ActionKind::ChangeLabel {
                app.l("new_label").to_string()
            } else {
                app.lf("type_exactly", &[("id", &d.target_id)])
            },
            x,
            y,
            14.0,
            ink,
        );
        let input = Rect::new(x, y + 12.0, r.width() - 56.0, control_token(42.0));
        p.rounded_rect(input, radius_token(10.0), surface);
        p.border(
            input,
            radius_token(10.0),
            stroke::RING,
            if d.typed == d.target_id
                || (d.kind == ActionKind::ChangeLabel && !d.typed.trim().is_empty())
            {
                tk.good
            } else {
                tk.danger.with_alpha(160)
            },
        );
        if d.typed.is_empty() {
            text.draw(
                p,
                &d.target_id,
                input.x() + 14.0,
                input.center().y + 5.0,
                15.0,
                muted.with_alpha(140),
            );
        } else {
            text.draw(
                p,
                &d.typed,
                input.x() + 14.0,
                input.center().y + 5.0,
                15.0,
                ink,
            );
            let caret_x = input.x() + 14.0 + text.width(&d.typed, 15.0) + 2.0;
            p.line(
                Point::new(caret_x, input.center().y - 9.0),
                Point::new(caret_x, input.center().y + 9.0),
                stroke::GLYPH,
                ink,
            );
        }
        for (i, line) in text
            .wrap(
                if d.kind == ActionKind::ChangeLabel {
                    app.l("setlabel_note")
                } else {
                    app.l("disabled_note")
                },
                12.5,
                r.width() - 56.0,
                2,
            )
            .iter()
            .enumerate()
        {
            text.draw(
                p,
                line,
                x,
                input.bottom() + 24.0 + i as f32 * 17.0,
                12.5,
                muted,
            );
        }
    }

    let (cancel, confirm) = dialog_buttons(w, h);
    p.rounded_rect(cancel, radius_token(10.0), surface);
    p.border(
        cancel,
        radius_token(10.0),
        stroke::HAIRLINE,
        muted.with_alpha(160),
    );
    text.draw_center(
        p,
        app.l("cancel"),
        cancel.center().x,
        cancel.center().y + 5.0,
        14.0,
        ink,
    );
    let ready = app.dialog_ready();
    let confirm_bg = if destructive {
        tk.danger
            .with_alpha(if ready { 255 } else { wash_alpha::DISABLED })
    } else if ready {
        app.tk().accent
    } else {
        app.tk().accent.with_alpha(wash_alpha::DISABLED)
    };
    p.rounded_rect(confirm, radius_token(10.0), confirm_bg);
    let confirm_label = if destructive {
        format!(
            "{} {}",
            action_label(&app.locale, d.kind),
            app.l("disabled_suffix")
        )
    } else {
        action_label(&app.locale, d.kind).to_string()
    };
    text.draw_center(
        p,
        &confirm_label,
        confirm.center().x,
        confirm.center().y + 5.0,
        14.0,
        Color::WHITE,
    );
}

// ---------- input ----------

fn click(app: &mut App, x: f32, y: f32, w: f32, h: f32) {
    let pt = Point::new(x, y);
    // Dialog captures all clicks while open.
    if app.dialog.is_some() {
        let (cancel, confirm) = dialog_buttons(w, h);
        if cancel.contains(pt) {
            app.dialog = None;
            app.status = app.l("cancelled").into();
        } else if confirm.contains(pt) {
            app.confirm_dialog();
        }
        return;
    }
    let l = layout_content(w, h);
    for (i, kind) in [ThemeKind::Light, ThemeKind::Dark, ThemeKind::Glass]
        .iter()
        .enumerate()
    {
        if l.theme_btns[i].contains(pt) {
            app.theme = match kind {
                ThemeKind::Light => suite::theme_for(ThemeKind::Light),
                ThemeKind::Dark => suite::theme_for(ThemeKind::Dark),
                ThemeKind::Glass => suite::theme_for(ThemeKind::Glass),
            };
            app.persist_prefs();
            return;
        }
    }
    if app.state != UiState::Ready {
        let l2 = layout_content(w, h);
        let btn = Rect::new(
            l2.detail.center().x - 64.0,
            l2.detail.center().y + 44.0,
            128.0,
            control_token(38.0),
        );
        if btn.contains(pt) {
            app.state = UiState::Ready;
            app.refresh();
        }
        return;
    }
    if l.accent_btn.contains(pt) {
        app.accent = app.accent.next();
        app.status = format!("accent: {}", app.accent.name());
        return;
    }
    if l.refresh_btn.contains(pt) {
        app.refresh();
        return;
    }
    if l.locale_btn.contains(pt) {
        app.cycle_locale();
        return;
    }
    if l.mount_btn.contains(pt) {
        let mounted = app
            .partition()
            .map(|p| p.is_mounted())
            .or_else(|| {
                app.disk()
                    .map(|d| d.is_mounted() && d.partitions.is_empty())
            })
            .unwrap_or(false);
        app.request_action(if mounted {
            ActionKind::Unmount
        } else {
            ActionKind::Mount
        });
        return;
    }
    if l.check_btn.contains(pt) {
        app.request_action(ActionKind::CheckFilesystem);
        return;
    }
    if l.label_btn.contains(pt) {
        app.request_action(ActionKind::ChangeLabel);
        return;
    }
    if l.format_btn.contains(pt) {
        app.request_action(ActionKind::Format);
        return;
    }
    if l.delete_btn.contains(pt) {
        app.request_action(ActionKind::DeletePartition);
        return;
    }
    if l.volumes.contains(pt) && y < l.volumes.y() + 28.0 {
        app.vol_sort = app.vol_sort.next();
        app.status = app.lf(
            "volumes_sorted",
            &[("sort", sort_label_loc(&app.locale, app.vol_sort))],
        );
        return;
    }
    // Disk list rows (visible rows only: clicks below them
    // select nothing).
    if l.disk_list.contains(pt) && y > l.disk_list.y() + 36.0 {
        if let Some(idx) = visible_row_index(
            y,
            l.disk_list.y(),
            l.disk_list.height(),
            38.0,
            disk_row_h(),
            4.0,
            44.0,
        ) {
            if let Some(disk) = app.mgr.snapshot.disks.get(idx) {
                let name = disk.name.clone();
                app.select_disk(&name);
            }
        }
        return;
    }
    // Partition map segments.
    if l.map_bar.contains(pt) {
        if let Some(disk) = app.disk().cloned() {
            let segs = partition_map(&disk);
            let mut sx = l.map_bar.x();
            for seg in &segs {
                let sw = l.map_bar.width() * seg.fraction;
                if x >= sx && x < sx + sw {
                    if let Some(part) = &seg.partition {
                        app.selected_part = Some(part.clone());
                    }
                    return;
                }
                sx += sw;
            }
        }
        return;
    }
    // Partition rows (visible rows only).
    if l.part_rows.contains(pt) && y > l.part_rows.y() + 26.0 {
        if let Some(idx) = visible_row_index(
            y,
            l.part_rows.y(),
            l.part_rows.height(),
            26.0,
            part_row_h(),
            3.0,
            28.0,
        ) {
            if let Some(disk) = app.disk() {
                if let Some(part) = disk.partitions.get(idx) {
                    app.selected_part = Some(part.name.clone());
                }
            }
        }
    }
}

fn hover_zone(app: &App, w: f32, h: f32) -> u32 {
    let l = layout_content(w, h);
    let pt = app.hover;
    let rects = [
        l.locale_btn,
        l.accent_btn,
        l.refresh_btn,
        l.theme_btns[0],
        l.theme_btns[1],
        l.theme_btns[2],
        l.mount_btn,
        l.check_btn,
        l.label_btn,
        l.format_btn,
        l.delete_btn,
        l.disk_list,
        l.part_rows,
        l.map_bar,
        l.volumes,
    ];
    rects
        .iter()
        .position(|r| r.contains(pt))
        .map(|i| i as u32 + 1)
        .unwrap_or(0)
}
fn theme_from(choice: ThemeChoice) -> Theme {
    match choice {
        ThemeChoice::Light => suite::theme_for(ThemeKind::Light),
        ThemeChoice::Dark => suite::theme_for(ThemeKind::Dark),
        ThemeChoice::Glass => suite::theme_for(ThemeKind::Glass),
    }
}

fn short_mounts(mounts: &[String]) -> String {
    // Escaped for display: tab/newline in a mount point must not
    // break the row or the terminal line it is printed on.
    if mounts.len() <= 3 {
        display_mounts(mounts)
    } else {
        format!(
            "{}, +{} more",
            display_mounts(&mounts[..3]),
            mounts.len() - 3
        )
    }
}

fn print_once(snap: &DiskSnapshot) {
    println!(
        "Crabby Disk Management - {} disks, {} partitions, {} mounted volumes, {} total capacity",
        snap.disks.len(),
        snap.partition_count(),
        snap.mounted_volume_count(),
        human_bytes(snap.total_capacity_bytes())
    );
    if !snap.note.is_empty() {
        println!("{}", snap.note);
    }
    for w in &snap.warnings {
        println!("warning: {w}");
    }
    for disk in &snap.disks {
        println!(
            "\n{}  {}  {}  {}{}{}  health: {}",
            disk.device_path(),
            disk.display_name(),
            disk.kind.label(),
            human_bytes(disk.size_bytes),
            if disk.removable { "  removable" } else { "" },
            if disk.read_only { "  read-only" } else { "" },
            disk.health.short_label(),
        );
        if disk.partitions.is_empty() {
            println!(
                "  (no partition table){}{}",
                disk.filesystem
                    .as_ref()
                    .map(|f| format!("  {f}"))
                    .unwrap_or_default(),
                if disk.mount_points.is_empty() {
                    String::new()
                } else {
                    format!("  mounted at {}", short_mounts(&disk.mount_points))
                }
            );
            if let Some(u) = &disk.usage {
                println!(
                    "  {} used of {} ({:.0}%), {} free",
                    human_bytes(u.used_bytes()),
                    human_bytes(u.total_bytes),
                    u.used_pct(),
                    human_bytes(u.available_bytes)
                );
            }
        }
        for part in &disk.partitions {
            println!(
                "  {:<14} {:>10}  {:<10} {:<18} {}",
                part.name,
                human_bytes(part.size_bytes),
                part.filesystem.as_deref().unwrap_or("unknown"),
                part.label.as_deref().unwrap_or("-"),
                if part.mount_points.is_empty() {
                    "not mounted".to_string()
                } else {
                    short_mounts(&part.mount_points)
                },
            );
            if let Some(u) = &part.usage {
                println!(
                    "  {:<14} {} used of {} ({:.0}%), {} free",
                    "",
                    human_bytes(u.used_bytes()),
                    human_bytes(u.total_bytes),
                    u.used_pct(),
                    human_bytes(u.available_bytes)
                );
            }
        }
        let unalloc = disk.unallocated_bytes();
        if !disk.partitions.is_empty() && unalloc > 4 * 1024 * 1024 {
            println!("  unallocated: {}", human_bytes(unalloc));
        }
    }
    println!("\nMounted volumes:");
    for v in &snap.volumes {
        println!(
            "  {:<28} {:<22} {:<10} {}",
            escape_mount_display(&v.mount_point),
            escape_mount_display(&v.source),
            v.filesystem,
            v.usage
                .map(|u| format!(
                    "{} free of {} ({:.0}% used)",
                    human_bytes(u.available_bytes),
                    human_bytes(u.total_bytes),
                    u.used_pct()
                ))
                .unwrap_or_else(|| "usage unavailable".into()),
        );
    }
    let cap = capacity_summary(snap);
    println!(
        "\nCapacity (deduped by source): {} used of {} ({:.0}%), {} available across {} volumes{}",
        human_bytes(cap.used_bytes),
        human_bytes(cap.total_bytes),
        cap.used_pct(),
        human_bytes(cap.available_bytes),
        cap.volumes,
        if cap.warning + cap.critical > 0 {
            format!(" · {} warning, {} critical", cap.warning, cap.critical)
        } else {
            String::new()
        }
    );
    let mix: Vec<String> = filesystem_mix(snap)
        .iter()
        .map(|(fs, n, b)| format!("{fs} x{n} ({})", human_bytes(*b)))
        .collect();
    if !mix.is_empty() {
        println!("Filesystems: {}", mix.join(", "));
    }
    let mut io = IoTracker::new();
    io.update(&sample_disk_io(), 1.0);
    std::thread::sleep(Duration::from_millis(300));
    io.update(&sample_disk_io(), 0.3);
    println!(
        "Disk I/O: read {} write {} (whole disks; /proc/diskstats)",
        human_rate(io.total_read_bps()),
        human_rate(io.total_write_bps())
    );
    println!(
        "\nSafety: format/create/delete/resize are disabled and never execute; \
         mount/unmount/check/label go through udisks2 (polkit decides) and refuse system mounts where relevant."
    );
}

fn render_png(app: &mut App, text: &Text, path: &str) {
    // Optional visual-QA hook: open a confirmation dialog in-frame.
    if let Ok(which) = std::env::var("CRABBY_DISKMGR_RENDER_DIALOG") {
        let kind = match which.as_str() {
            "format" => Some(ActionKind::Format),
            "delete" => Some(ActionKind::DeletePartition),
            "unmount" => Some(ActionKind::Unmount),
            "mount" => Some(ActionKind::Mount),
            "" => None,
            _ => {
                eprintln!(
                    "crabby-diskmgr: CRABBY_DISKMGR_RENDER_DIALOG value is not a known dialog"
                );
                std::process::exit(2);
            }
        };
        if let Some(kind) = kind {
            // For the dialog shot prefer a target the action can
            // actually be described for (not a denied system mount).
            if app.dialog.is_none() {
                app.request_action(kind);
            }
            if app.dialog.is_none() {
                // Fall back: pick the first partition the action is
                // not denied for, so the dialog itself is QA-able.
                let candidates: Vec<(String, String)> = app
                    .mgr
                    .snapshot
                    .disks
                    .iter()
                    .flat_map(|d| {
                        d.partitions
                            .iter()
                            .map(|p| (d.name.clone(), p.name.clone()))
                            .collect::<Vec<_>>()
                    })
                    .collect();
                for (disk_name, part_name) in candidates {
                    app.select_disk(&disk_name);
                    app.selected_part = Some(part_name);
                    app.request_action(kind);
                    if app.dialog.is_some() {
                        break;
                    }
                }
            }
            // Show the typed-confirmation state mid-entry.
            if let Some(d) = &mut app.dialog {
                if d.descriptor.requires_typed_confirmation {
                    d.typed = d.target_id.clone();
                }
            }
        }
    }
    for _ in 0..12 {
        std::thread::sleep(Duration::from_millis(70));
        app.sample_io();
    }
    if let Ok(v) = std::env::var("CRABBY_DISKMGR_RENDER_STATE") {
        app.state = match v.as_str() {
            "empty" => UiState::Empty,
            "error" => UiState::Error,
            "loading" => UiState::Loading,
            "" => UiState::Ready,
            _ => {
                eprintln!("crabby-diskmgr: CRABBY_DISKMGR_RENDER_STATE value is not a known state");
                std::process::exit(2);
            }
        };
        if app.state == UiState::Error && app.status.is_empty() {
            app.status = "inventory read failed (render QA)".into();
        }
    }
    let (w, h) = match std::env::var("CRABBY_DISKMGR_RENDER_SIZE") {
        Ok(v) if !v.is_empty() => parse_render_size(&v).unwrap_or_else(|| {
            eprintln!(
                "crabby-diskmgr: CRABBY_DISKMGR_RENDER_SIZE must be WxH within 900x600..3840x2160"
            );
            std::process::exit(2);
        }),
        _ => (1180, 760),
    };
    let mut fb = Framebuffer::new(w, h);
    draw(app, text, &mut fb, w as f32, h as f32, 1.0);
    let png = encode_png_argb(fb.pixels(), w, h);
    if let Err(e) = write_render_png(path, &png) {
        eprintln!("{e}");
        std::process::exit(1);
    }
    println!("rendered {path} ({w}x{h})");
}

fn main() {
    let argv = match utf8_args(std::env::args_os().skip(1)) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("crabby-diskmgr: {e}");
            std::process::exit(2);
        }
    };
    let args = match parse_args(argv.into_iter()) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("crabby-diskmgr: {e}");
            std::process::exit(2);
        }
    };
    // Env render is a primary mode too; an empty value is
    // ignored (unset), a non-empty one conflicts with any CLI
    // primary mode instead of being silently dropped or winning.
    // Set-but-invalid (non-UTF8) env is an error, not a silent
    // GUI launch the operator did not ask for.
    let env_render = match std::env::var("CRABBY_DISKMGR_RENDER") {
        Ok(v) if !v.is_empty() => Some(v),
        Ok(_) => None,
        Err(std::env::VarError::NotPresent) => None,
        Err(_) => {
            eprintln!("crabby-diskmgr: CRABBY_DISKMGR_RENDER is set but not valid UTF-8");
            std::process::exit(2);
        }
    };
    if let Some(path) = &env_render {
        if path.len() > 8192 {
            eprintln!("crabby-diskmgr: CRABBY_DISKMGR_RENDER value is oversized");
            std::process::exit(2);
        }
        if args.help
            || args.once
            || args.json
            || args.fstab
            || args.render.is_some()
            || args.table_for.is_some()
            || args.actions_for.is_some()
        {
            eprintln!(
                "crabby-diskmgr: CRABBY_DISKMGR_RENDER conflicts with the \
                 command-line primary mode; give only one"
            );
            std::process::exit(2);
        }
    }
    // Env theme is validated in every mode, not only GUI.
    if let Ok(v) = std::env::var("CRABBY_DISKMGR_THEME") {
        if !v.is_empty() && parse_theme(&v).is_none() {
            eprintln!("crabby-diskmgr: CRABBY_DISKMGR_THEME value is not a known theme");
            std::process::exit(2);
        }
    } else if std::env::var_os("CRABBY_DISKMGR_THEME").is_some() {
        eprintln!("crabby-diskmgr: CRABBY_DISKMGR_THEME is set but not valid UTF-8");
        std::process::exit(2);
    }
    if (args.once
        || args.json
        || args.fstab
        || args.table_for.is_some()
        || args.actions_for.is_some())
        && (args.theme.is_some() || args.locale.is_some())
    {
        eprintln!(
            "crabby-diskmgr: --theme/--locale do not apply to one-shot modes; refusing to ignore them"
        );
        std::process::exit(2);
    }
    if args.help {
        print!("{HELP}");
        return;
    }
    if args.fstab {
        let entries = match read_fstab_checked() {
            Ok(e) => e,
            Err(e) => {
                eprintln!("crabby-diskmgr: {e}");
                std::process::exit(1);
            }
        };
        for e in entries {
            println!(
                "{} {} {} {} dump={} pass={}",
                e.spec,
                e.mount_point,
                e.fs_type,
                e.options.join(","),
                e.dump,
                e.pass
            );
        }
        return;
    }
    if let Some(path) = &args.table_for {
        match probe_partition_table(path) {
            Ok(t) => {
                println!(
                    "{} table{} header_crc={:?} entries_crc={:?}",
                    t.kind,
                    t.disk_guid
                        .as_ref()
                        .map(|g| format!(" {g}"))
                        .unwrap_or_default(),
                    t.header_crc_ok,
                    t.entries_crc_ok
                );
                for w in &t.warnings {
                    println!("warning: {w}");
                }
                for p in &t.partitions {
                    println!(
                        "#{} {} {} LBA {}..{} ({} sectors){}",
                        p.index,
                        p.type_name,
                        p.name,
                        p.first_lba,
                        p.last_lba,
                        p.sectors(),
                        if p.bootable { " bootable" } else { "" }
                    );
                }
            }
            Err(e) => {
                eprintln!("crabby-diskmgr: {e}");
                std::process::exit(1);
            }
        }
        return;
    }
    if args.once || args.json || args.actions_for.is_some() {
        let mgr = DiskManager::new();
        if args.json {
            println!("{}", snapshot_to_json(&mgr.snapshot));
        } else if let Some(id) = &args.actions_for {
            match mgr.actions_for(id) {
                Ok(actions) => println!("{}", actions_to_json(&actions)),
                Err(e) => {
                    eprintln!("crabby-diskmgr: {e}");
                    std::process::exit(1);
                }
            }
        } else {
            print_once(&mgr.snapshot);
        }
        return;
    }

    let mut prefs = DiskPrefs::load();
    if let Some(loc) = &args.locale {
        prefs.locale = loc.clone();
    }
    let choice = args
        .theme
        .or_else(|| {
            std::env::var("CRABBY_DISKMGR_THEME")
                .ok()
                .and_then(|v| parse_theme(&v))
        })
        .or_else(|| parse_theme(&prefs.theme))
        .unwrap_or(ThemeChoice::Glass);
    prefs.theme = match choice {
        ThemeChoice::Light => "light",
        ThemeChoice::Dark => "dark",
        ThemeChoice::Glass => "glass",
    }
    .into();
    let mut app = App::new(theme_from(choice), &prefs.locale);
    if let Some(sel) = &prefs.selected_disk {
        if app.mgr.snapshot.disks.iter().any(|d| &d.name == sel) {
            app.select_disk(sel);
        }
    }
    prefs.selected_disk = app.selected_disk.clone();
    // One-off --theme/--locale modifiers are not persisted as
    // the new defaults.
    if args.theme.is_some() {
        prefs.theme = DiskPrefs::load().theme;
    }
    if args.locale.is_some() {
        prefs.locale = DiskPrefs::load().locale;
    }
    // Headless renders stay hermetic: never mutate real prefs.
    if args.render.is_none() && env_render.is_none() {
        if let Err(e) = prefs.save() {
            eprintln!("crabby-diskmgr: preferences not saved: {e}");
        }
    }
    let text = Text::load();

    if let Some(path) = args.render.clone().or(env_render) {
        render_png(&mut app, &text, &path);
        return;
    }

    let config = WindowConfig {
        title: label(&app.locale, "window_title").into(),
        width: 1100,
        height: 720,
    };
    let mut window = match create_window(&config) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("crabby-diskmgr: {e}");
            std::process::exit(1);
        }
    };
    let (mut w, mut h) = window.size();
    let mut hover_last_tick = Instant::now();
    let mut hover_prev = app.hover;
    loop {
        let mut dirty = true;
        // Advance hover fades; while animating cap the wait
        // at the frame interval (repaint forced below).
        let hover_animating = app
            .hover_fades
            .tick(hover_last_tick.elapsed().as_secs_f32());
        hover_last_tick = Instant::now();
        let wait = if hover_animating {
            suite::motion::FRAME_INTERVAL
        } else {
            TICK_WAKEUP_CAP
        };
        match window.next_event(wait) {
            Some(Event::Close) => break,
            Some(Event::Resize { width, height }) => {
                w = width;
                h = height;
            }
            Some(Event::MouseMove { x, y, .. }) => {
                // Damage-only redraw: repaint only when the hovered
                // control/row actually changes, not per mouse pixel.
                let old = hover_zone(&app, w as f32, h as f32);
                hover_prev = app.hover;
                app.hover = Point::new(x as f32, y as f32);
                dirty = hover_zone(&app, w as f32, h as f32) != old;
            }
            Some(Event::MouseDown {
                x,
                y,
                button: MouseButton::Left,
                ..
            }) => click(&mut app, x as f32, y as f32, w as f32, h as f32),
            Some(Event::Text(s)) => {
                if let Some(d) = &mut app.dialog {
                    if d.descriptor.requires_typed_confirmation || d.kind == ActionKind::ChangeLabel
                    {
                        for c in s.chars().filter(|c| !c.is_control()) {
                            if d.typed.chars().count() < 256 {
                                d.typed.push(c);
                            }
                        }
                    }
                } else {
                    dirty = false;
                }
            }
            Some(Event::Key {
                key,
                pressed: true,
                modifiers,
            }) => match key {
                Key::Escape => {
                    if app.dialog.is_some() {
                        app.dialog = None;
                        app.status = app.l("cancelled").into();
                    } else {
                        dirty = false;
                    }
                }
                Key::Backspace => {
                    if let Some(d) = &mut app.dialog {
                        d.typed.pop();
                    } else {
                        dirty = false;
                    }
                }
                Key::Enter => {
                    if app.dialog.is_some() {
                        app.confirm_dialog();
                    } else {
                        dirty = false;
                    }
                }
                Key::Down if app.dialog.is_none() => app.move_disk_selection(1),
                Key::Up if app.dialog.is_none() => app.move_disk_selection(-1),
                Key::Delete if app.dialog.is_none() => {
                    app.request_action(ActionKind::DeletePartition)
                }
                Key::F(5) => app.refresh(),
                Key::Char('r') if modifiers.primary() => app.refresh(),
                _ => dirty = false,
            },
            _ => {}
        }
        if app.last_io.elapsed() >= Duration::from_secs(1) && app.dialog.is_none() {
            app.sample_io();
            dirty = true;
        }
        if hover_animating {
            // MouseMove only dirties on a hover_zone change; a
            // running fade must still repaint every frame
            // (full-frame dirty here, no DamageSet).
            let _ = hover_prev;
            dirty = true;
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
mod audit_disk3_gui_tests {
    use super::*;

    #[test]
    fn clicks_below_visible_rows_select_nothing() {
        // Disk list geometry: rows start at +38, height 54+4 gap
        // (row_h 58), area 44 reserved: height 38+3*58+44 = 256
        // shows exactly 3 rows.
        let idx = |y: f32| visible_row_index(y, 0.0, 256.0, 38.0, 58.0, 4.0, 44.0);
        assert_eq!(idx(38.0), Some(0));
        assert_eq!(idx(38.0 + 53.0), Some(0));
        assert_eq!(idx(38.0 + 55.0), None, "gap under row 0");
        assert_eq!(idx(38.0 + 2.0 * 58.0 + 10.0), Some(2));
        // Row 3 would start here but is not drawn.
        assert_eq!(idx(38.0 + 3.0 * 58.0 + 10.0), None);
        assert_eq!(idx(250.0), None);
        assert_eq!(idx(10.0), None);
        // Partition rows: start +26, row_h 36, gap 3, reserved 28.
        let pidx = |y: f32| visible_row_index(y, 100.0, 28.0 + 2.0 * 36.0, 26.0, 36.0, 3.0, 28.0);
        assert_eq!(pidx(126.0), Some(0));
        assert_eq!(pidx(126.0 + 36.0 + 5.0), Some(1));
        assert_eq!(pidx(126.0 + 2.0 * 36.0 + 5.0), None);
    }

    #[test]
    fn tokens_accent_and_render_size() {
        for kind in [ThemeKind::Light, ThemeKind::Dark, ThemeKind::Glass] {
            let tk = tokens(kind, AccentChoice::Coral);
            assert_ne!(tk.accent, tk.teal);
            let app = crabby_suite_ui::app_palette(kind);
            assert_eq!(tk.bg_top, app.bg_top);
            assert_eq!(tk.ink, app.ink);
            assert_eq!(tk.teal, app.teal);
            assert_eq!(tk.danger, suite::palette(kind).danger);
            assert_eq!(segment_colors(&tk).len(), 6);
        }
        assert_eq!(AccentChoice::parse("teal"), Some(AccentChoice::Teal));
        assert_eq!(AccentChoice::parse("bogus"), None);
        assert_eq!(
            AccentChoice::Coral.next().next().next().next(),
            AccentChoice::Coral
        );
        assert_eq!(parse_render_size("2560x1440"), Some((2560, 1440)));
        assert_eq!(parse_render_size("1366x768"), Some((1366, 768)));
        assert_eq!(parse_render_size("10x10"), None);
        assert_eq!(parse_render_size("2560"), None);
    }
    #[test]
    fn layout_fits_laptop_and_desktop() {
        for (w, h) in [(1366.0, 768.0), (2560.0, 1440.0), (1180.0, 760.0)] {
            let l = layout_content(w, h);
            for r in [
                l.header_pill,
                l.cards[0],
                l.cards[3],
                l.disk_list,
                l.detail,
                l.status_bar,
                l.delete_btn,
            ] {
                assert!(r.x() >= 0.0 && r.right() <= w + 0.5, "{w}x{h} {r:?}");
                assert!(r.y() >= 0.0 && r.bottom() <= h + 0.5, "{w}x{h} {r:?}");
            }
            assert!(l.detail.width() > l.disk_list.width());
        }
    }
    #[test]
    fn selection_revalidated_after_snapshot_change() {
        let mk_disk = |name: &str, parts: &[&str]| Disk {
            name: name.into(),
            kind: DiskKind::Physical,
            model: None,
            vendor: None,
            mapper_name: None,
            size_bytes: 1 << 30,
            removable: false,
            read_only: false,
            rotational: None,
            partitions: parts
                .iter()
                .map(|p| Partition {
                    name: p.to_string(),
                    parent: name.into(),
                    ..Default::default()
                })
                .collect(),
            mount_points: Vec::new(),
            filesystem: None,
            usage: None,
            label: None,
            uuid: None,
            health: Health::Unknown("fixture".into()),
        };
        let snap = DiskSnapshot {
            disks: vec![mk_disk("sda", &["sda1", "sda2"]), mk_disk("sdb", &["sdb1"])],
            ..Default::default()
        };
        // Valid selection kept.
        let (mut d, mut p) = (Some("sda".into()), Some("sda2".into()));
        revalidate_selection(&snap, &mut d, &mut p);
        assert_eq!((d.as_deref(), p.as_deref()), (Some("sda"), Some("sda2")));
        // Partition vanished/moved to another disk: reset to the
        // selected disk's first partition, never the stale name.
        let (mut d, mut p) = (Some("sda".into()), Some("sdb1".into()));
        revalidate_selection(&snap, &mut d, &mut p);
        assert_eq!((d.as_deref(), p.as_deref()), (Some("sda"), Some("sda1")));
        let (mut d, mut p) = (Some("sda".into()), Some("gone1".into()));
        revalidate_selection(&snap, &mut d, &mut p);
        assert_eq!(p.as_deref(), Some("sda1"));
        // Disk vanished: first disk + its first partition.
        let (mut d, mut p) = (Some("sdz".into()), Some("sdz1".into()));
        revalidate_selection(&snap, &mut d, &mut p);
        assert_eq!((d.as_deref(), p.as_deref()), (Some("sda"), Some("sda1")));
        // Empty snapshot: no selection.
        let (mut d, mut p) = (Some("sda".into()), Some("sda1".into()));
        revalidate_selection(&DiskSnapshot::default(), &mut d, &mut p);
        assert_eq!((d, p), (None, None));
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
        assert_eq!(shadow_alpha::DIALOG_STRONG, 160);
    }

    #[test]
    fn scrim_wash_alpha_levels_pinned() {
        assert_eq!(wash_alpha::SURFACE, 120);
        assert_eq!(wash_alpha::PANEL_RESTING, 90);
        assert_eq!(wash_alpha::HOVER_TINT, 30);
        assert_eq!(scrim_alpha::STRONG, 150);
        assert_eq!(wash_alpha::DISABLED, 90);
    }

    #[test]
    fn radius_token_offset_preserves_nominal_and_scales() {
        // Disk call sites resolve to the shared suite-ui helper.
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
        for nominal in [9.0, 15.0, 16.0, 17.0, 20.0] {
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
        assert_eq!(stroke::GLYPH, 1.6);
        assert_eq!(stroke::EMPHASIS, 1.8);
        assert_eq!(stroke::FOCUS, 2.0);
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
        assert_eq!(dialog::DESTRUCTIVE.width, 540.0);
        assert_eq!(dialog::DESTRUCTIVE.height, 360.0);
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
        assert_eq!(panel_size::STAT_H_LG, 96.0);
        assert_eq!(panel_size::MAP_BAR_H, 48.0);
        assert_eq!(panel_size::VOLUMES_H_MIN, 104.0);
        assert_eq!(panel_size::VOLUMES_H_MAX, 380.0);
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
        assert_eq!(row_pitch::DISK, 58.0);
        assert_eq!(row_pitch::PARTITION, 36.0);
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
        for nominal in [272.0, 384.0] {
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
        for nominal in [20.0, 32.0, 38.0, 40.0, 42.0, 48.0] {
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
