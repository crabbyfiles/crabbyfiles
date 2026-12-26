//! Crabby Launcher — suite app registry and customizable Start
//! menu on the Crabby UI engine (own platform/render/text/theme
//! crates, no frameworks, no new dependencies, no emojis: icons
//! are drawn vector glyphs).
//!
//!   crabby-launcher [--theme light|dark|glass]
//!                   [--style windows|linux|crabby] [--demo]
//!                   [--store PATH] [--query TEXT]
//!   crabby-launcher --render out.png   (headless screenshot)
//! Env equivalents: CRABBY_LAUNCHER_THEME / _STYLE / _RENDER /
//! _STORE. CRABBY_LAUNCHER_RENDER_SIZE=2560x1440 sizes the
//! render frame; CRABBY_LAUNCHER_STATE=empty|error|loading|
//! dialog forces that render-only UI state for screenshot QA
//! (never live; dialog arms the launch confirmation and never
//! launches); CRABBY_LAUNCHER_ACCENT=coral|teal|navy picks the
//! accent token.
//!
//! The Start style defaults to the host convention (Windows on
//! Windows, Linux elsewhere); the Crabby crab style is an
//! explicit choice. All three are switchable live in the window
//! and share the same registry, search and sections. Launching
//! spawns argv directly, never through a shell; in demo mode
//! launches are dry runs and say so.

use crabby_suite_ui::chrome;
use crabby_suite_ui::{
    breakpoint, content, control_token, dialog, elevation, hover_fill, icon_token, panel_size,
    radius_token, row_pitch, scrim_alpha, shadow_alpha, sidebar_token, stroke, wash_alpha,
    HoverFades,
};

use std::path::PathBuf;
use std::time::{Duration, Instant};

use chrome::{Btn, Hits, Pal, Text};
use crabby_launcher::discover::{
    demo_discovered_fixtures, discover_desktop_apps, discover_start_menu_apps,
};
use crabby_launcher::launch::{
    execute, live_process_names, plan_for, running_ids_from_process_names,
};
use crabby_launcher::persist::{
    default_store_path, load_prefs, save_prefs, LauncherPrefs, StartStyle,
};
use crabby_launcher::registry::{AppEntry, AppSource, Category, IconGlyph, Registry};
use crabby_launcher::start::StartLayout;
use crabby_launcher::{encode_png_argb, now_unix};
use crabby_suite_ui::{app_palette, app_palette_with_accent, load_shared_accent, AccentChoice};
use foundation::{Color, Point, Rect};
use platform::{create_window, Event, Key as PKey, MouseButton, WindowConfig};
use render::framebuffer::{DamageRect, DamageSet};
use render::{Framebuffer, Painter};
use ui::ThemeKind;

const DEMO_NOW_UNIX: i64 = 1_797_372_330; // Tue 2026-12-15 17:05:30 at UTC-5
const TASKBAR_H: f32 = panel_size::TASKBAR_H;
const DETAIL_H: f32 = panel_size::DETAIL_STRIP_H;

// ---------- shared design tokens (no local palette fork) ----------
// Every surface/ink/accent resolves from the shared
// `AppPalette` (`color.*`, bridged into `Pal` for the chrome
// helpers) plus suite `Pal` semantic tokens;
// density/FramePacer/DamageSet are picked up, not forked.
// AccentChoice, load_shared_accent (shared
// `appearance.accent`) and app_palette_with_accent are
// shared crabby-suite-ui tokens, not a per-app copy;
// the per-app CRABBY_<APP>_ACCENT env still wins.

/// `motion.*` adoption: sidebar/command-bar hover fades
/// via the shared suite-ui `HoverFades` / `hover_fill`
/// helper (`motion.hover-in` 120ms / `motion.hover-out`
/// 180ms; reduced motion snaps; slot category 0 =
/// sidebar sections, 1 = command-bar elements — theme
/// buttons 0..2, refresh 16), ticked by the event
/// loop, which caps its wait at the frame interval
/// while a fade animates. The event-loop sleep cap
/// below remains a wakeup bound — how long the loop
/// may sleep before rechecking tick/expiry state with
/// no following event — not a transition duration, so
/// it stays a named local constant rather than
/// borrowing a motion token with the wrong meaning.
const TICK_WAKEUP_CAP: Duration = Duration::from_millis(250);

/// Render-only forced UI state (discovery/refresh is
/// synchronous, so loading never claims async progress in the
/// live app; dialog arms the launch confirmation for visual
/// QA and never launches anything).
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
fn launcher_pal(kind: ThemeKind, accent: AccentChoice) -> Pal {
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
/// its full frame.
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
                .map_err(|_| "CRABBY_LAUNCHER_ACCENT is not valid UTF-8".to_string())?;
            AccentChoice::from_name(&v)
                .map(Some)
                .ok_or_else(|| format!("unknown CRABBY_LAUNCHER_ACCENT {v:?} (coral|teal|navy)"))
        }
    }
}

fn env_ui_state(raw: Option<std::ffi::OsString>) -> Result<Option<UiState>, String> {
    match raw {
        None => Ok(None),
        Some(v) => {
            let v = v
                .into_string()
                .map_err(|_| "CRABBY_LAUNCHER_STATE is not valid UTF-8".to_string())?;
            match v.as_str() {
                "empty" => Ok(Some(UiState::Empty)),
                "error" => Ok(Some(UiState::Error)),
                "loading" => Ok(Some(UiState::Loading)),
                "dialog" => Ok(Some(UiState::Dialog)),
                _ => Err(format!(
                    "unknown CRABBY_LAUNCHER_STATE {v:?} (empty|error|loading|dialog)"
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
                .map_err(|_| "CRABBY_LAUNCHER_RENDER_SIZE is not valid UTF-8".to_string())?;
            parse_render_size(&v).map(Some).ok_or_else(|| {
                format!("invalid CRABBY_LAUNCHER_RENDER_SIZE {v:?} (WxH, 1000x720..3840x2160)")
            })
        }
    }
}

/// Frame geometry shared by draw and tests: deep navy sidebar
/// (density `sidebar_w`, 232 at 100%) on wide windows,
/// collapsing to a section chip row below 1100px; content
/// capped at 1720 and centred on desktop widths, full-frame
/// on laptop widths.
struct Layout {
    sidebar: Option<Rect>,
    content_x: f32,
    content_w: f32,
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
    let avail = (w - sidebar_w - 48.0).max(320.0);
    let content_w = avail.min(content::STANDARD);
    let content_x = sidebar_w + 24.0 + (avail - content_w) / 2.0;
    let refresh_btn = Rect::new(
        content_x + content_w - 84.0,
        20.0,
        84.0,
        control_token(36.0),
    );
    let tx = refresh_btn.x() - 12.0 - 192.0;
    let theme_btns = [
        Rect::new(tx, 20.0, 64.0, control_token(36.0)),
        Rect::new(tx + 64.0, 20.0, 64.0, control_token(36.0)),
        Rect::new(tx + 128.0, 20.0, 64.0, control_token(36.0)),
    ];
    let accent_btn = Rect::new(tx - 48.0, 20.0, 36.0, 36.0);
    let status_bar = Rect::new(content_x, h - 48.0, content_w, 36.0);
    Layout {
        sidebar,
        content_x,
        content_w,
        accent_btn,
        theme_btns,
        refresh_btn,
        status_bar,
    }
}

/// Which section of the registry the menu is showing. Search
/// text overrides the section in every style.
#[derive(Clone, Copy, PartialEq)]
enum Section {
    Home,
    Pinned,
    Recent,
    Frequent,
    Cat(Category),
}

impl Section {
    fn label(self) -> String {
        match self {
            Section::Home => "Home".into(),
            Section::Pinned => "Pinned".into(),
            Section::Recent => "Recent".into(),
            Section::Frequent => "Frequent".into(),
            Section::Cat(c) => c.label().into(),
        }
    }
    fn id(self) -> String {
        match self {
            Section::Home => "section:home".into(),
            Section::Pinned => "section:pinned".into(),
            Section::Recent => "section:recent".into(),
            Section::Frequent => "section:frequent".into(),
            Section::Cat(c) => format!("section:cat:{}", c.label()),
        }
    }
}

struct App {
    kind: ThemeKind,
    style: StartStyle,
    hover: Point,
    /// Per-element sidebar/command-bar hover fades via
    /// the shared suite-ui `HoverFades` (`motion.hover-in`
    /// 120ms / `motion.hover-out` 180ms; reduced motion
    /// snaps).
    hover_fades: HoverFades,
    hits: Hits,
    status: String,
    demo: bool,
    registry: Registry,
    query: String,
    section: Section,
    selected: Option<String>,
    menu_open: bool,
    /// Pin-group layout loaded from prefs; carried through
    /// every save so groups are never erased by a snapshot.
    layout: StartLayout,
    store_path: Option<PathBuf>,
    discovered_note: String,
    /// App ids in on-screen order from the last draw, for
    /// arrow-key navigation.
    visible: Vec<String>,
    /// App ids believed running: probed from live processes at
    /// startup (Linux /proc; other platforms start empty) plus
    /// everything launched from this session.
    running: std::collections::HashSet<String>,
    accent: AccentChoice,
    ui_state: UiState,
    /// Bumped on every registry/query mutation; the derived
    /// cache (sorted/pinned/recent/frequent/suggested/
    /// discovered lists, category counts, filtered entries)
    /// is rebuilt only when it changes, never per frame.
    generation: u64,
    derived: Option<Derived>,
}

/// Registry lists derived once per generation instead of
/// re-sorting/re-searching/re-counting on every repaint
/// (hover damage included).
struct Derived {
    generation: u64,
    pinned: Vec<AppEntry>,
    all: Vec<AppEntry>,
    suggested: Vec<AppEntry>,
    discovered: Vec<AppEntry>,
    frequent: Vec<AppEntry>,
    categories: Vec<(Category, usize)>,
    recent_n: usize,
    frequent_n: usize,
    filtered_key: (String, String),
    filtered: Vec<AppEntry>,
}

impl App {
    fn new(kind: ThemeKind, style: StartStyle, demo: bool, store_path: Option<PathBuf>) -> Self {
        let mut registry = Registry::with_suite();
        let discovered_note;
        if demo {
            let fixtures = demo_discovered_fixtures();
            let n = registry.add_discovered(fixtures);
            // Seeded usage so Recent/Frequent/Recommended have
            // honest demo content, labelled DEMO DATA.
            for (id, launches, ago) in [
                ("suite:files", 42, 3_600),
                ("suite:terminal", 31, 7_200),
                ("suite:browser", 27, 1_800),
                ("suite:text-editor", 19, 86_400),
                ("suite:clock", 12, 900),
                ("suite:notes", 9, 172_800),
                ("suite:media", 7, 259_200),
                ("desktop:firefox", 5, 5_400),
            ] {
                for _ in 0..launches {
                    registry.record_launch(id, DEMO_NOW_UNIX - ago);
                }
            }
            if !registry.is_pinned("desktop:firefox") {
                registry.toggle_pin("desktop:firefox");
            }
            discovered_note = format!("{n} demo discovered fixtures");
        } else {
            let desktop = discover_desktop_apps();
            let menu = discover_start_menu_apps();
            let (dn, mn) = (desktop.len(), menu.len());
            registry.add_discovered(desktop);
            registry.add_discovered(menu);
            discovered_note = format!("{dn} .desktop + {mn} Start Menu discovered");
        }
        let running = if demo {
            // Seeded so screenshot QA shows the running dot;
            // demo status text already labels all data as demo.
            ["suite:files", "suite:terminal", "suite:browser"]
                .into_iter()
                .map(str::to_string)
                .collect()
        } else {
            running_ids_from_process_names(registry.apps.iter(), &live_process_names())
        };
        let mut app = Self {
            kind,
            style,
            hover: Point::new(-10.0, -10.0),
            hover_fades: HoverFades::new(crabby_suite_ui::SuiteA11y::load().reduced_motion()),
            hits: Hits::default(),
            status: String::new(),
            demo,
            registry,
            query: String::new(),
            section: Section::Home,
            selected: Some("suite:files".into()),
            menu_open: true,
            layout: StartLayout::new(),
            store_path,
            discovered_note,
            visible: Vec::new(),
            running,
            accent: AccentChoice::Coral,
            ui_state: UiState::Normal,
            generation: 0,
            derived: None,
        };
        if demo {
            app.status =
                "Demo data: seeded usage and discovered fixtures. Launches are dry runs.".into();
        } else if let Some(path) = &app.store_path.clone() {
            match load_prefs(path) {
                Ok(prefs) => {
                    app.style = prefs.style;
                    prefs.apply_to(&mut app.registry);
                    app.layout = prefs.layout.clone();
                    // Groups only hold still-pinned apps.
                    let pinned = app.registry.pinned.clone();
                    app.layout.prune(&pinned);
                    app.status = format!(
                        "Loaded pins, usage and Start style from {}. {}",
                        path.display(),
                        app.discovered_note
                    );
                }
                Err(_) => {
                    app.status = format!(
                        "Fresh profile. {} Pins and usage will be saved.",
                        app.discovered_note
                    );
                }
            }
        } else {
            app.status = format!(
                "{}. Pins and usage are session-only (no config directory found).",
                app.discovered_note
            );
        }
        app
    }

    fn persist(&mut self) {
        if self.demo {
            return;
        }
        if let Some(path) = &self.store_path {
            let prefs = LauncherPrefs::from_registry_with_layout(
                self.style,
                &self.registry,
                self.layout.clone(),
            );
            if let Err(e) = save_prefs(&prefs, path) {
                self.status = format!("Could not save launcher prefs: {e}");
            }
        }
    }

    fn now(&self) -> i64 {
        if self.demo {
            DEMO_NOW_UNIX
        } else {
            now_unix()
        }
    }

    fn invalidate_derived(&mut self) {
        self.generation = self.generation.wrapping_add(1);
    }

    /// Fill the derived cache if the generation moved. The
    /// filtered list is keyed by (query, section) inside the
    /// generation, so typing re-searches once, not per frame.
    fn derived(&mut self) -> &Derived {
        let key = (self.query.clone(), self.section.id());
        let stale = match &self.derived {
            Some(d) => d.generation != self.generation || d.filtered_key != key,
            None => true,
        };
        if stale {
            let now = self.now();
            let filtered: Vec<AppEntry> = if !self.query.trim().is_empty() {
                let cat = match self.section {
                    Section::Cat(c) => Some(c),
                    _ => None,
                };
                // Explicit clock: demo renders stay frozen and
                // frecency ranking is deterministic.
                self.registry
                    .search_at(&self.query, cat, now)
                    .into_iter()
                    .cloned()
                    .collect()
            } else {
                match self.section {
                    Section::Home => self.registry.all_sorted(),
                    Section::Pinned => self.registry.pinned_apps(),
                    Section::Recent => self.registry.recent(48),
                    Section::Frequent => self.registry.frequent(48),
                    Section::Cat(c) => self.registry.by_category(c),
                }
                .into_iter()
                .cloned()
                .collect()
            };
            let mut suggested: Vec<AppEntry> = self
                .registry
                .suggested(4, now)
                .into_iter()
                .cloned()
                .collect();
            if suggested.is_empty() {
                suggested = self.registry.recent(4).into_iter().cloned().collect();
            }
            self.derived = Some(Derived {
                generation: self.generation,
                pinned: self.registry.pinned_apps().into_iter().cloned().collect(),
                all: self.registry.all_sorted().into_iter().cloned().collect(),
                suggested,
                discovered: self
                    .registry
                    .all_sorted()
                    .into_iter()
                    .filter(|a| a.source != AppSource::Suite)
                    .cloned()
                    .collect(),
                frequent: self.registry.frequent(8).into_iter().cloned().collect(),
                categories: self.registry.categories_present(),
                recent_n: self.registry.recent(48).len(),
                frequent_n: self.registry.frequent(48).len(),
                filtered_key: key,
                filtered,
            });
        }
        self.derived.as_ref().unwrap()
    }

    /// Entries for the current section / search, cloned for draw.
    fn section_entries(&mut self) -> Vec<AppEntry> {
        self.derived().filtered.clone()
    }

    /// Command-pill Refresh: re-discover installed apps and
    /// re-probe running processes. Demo data is frozen and
    /// says so instead of pretending to refresh.
    fn refresh(&mut self) {
        if self.demo {
            self.status =
                "Demo data is frozen; Refresh re-discovers installed apps in live mode.".into();
            return;
        }
        let desktop = discover_desktop_apps();
        let menu = discover_start_menu_apps();
        let (dn, mn) = (desktop.len(), menu.len());
        let added = self.registry.add_discovered(desktop) + self.registry.add_discovered(menu);
        self.discovered_note = format!("{dn} .desktop + {mn} Start Menu discovered");
        let probed =
            running_ids_from_process_names(self.registry.apps.iter(), &live_process_names());
        self.running.extend(probed);
        self.invalidate_derived();
        self.status = format!(
            "Refreshed: {} apps in the registry ({added} newly discovered). {}",
            self.registry.apps.len(),
            self.discovered_note
        );
    }

    fn click(&mut self, pt: Point) {
        let Some(id) = self.hits.hit(pt).map(str::to_string) else {
            return;
        };
        self.activate(&id);
    }

    fn activate(&mut self, id: &str) {
        if id == "accent" {
            self.accent = self.accent.next();
            self.status = format!("{} accent", self.accent.name());
            return;
        }
        if id == "refresh" {
            self.refresh();
            return;
        }
        if let Some(name) = id.strip_prefix("theme:") {
            if let Some(k) = chrome::theme_from_str(name) {
                self.kind = k;
                self.status = format!("{} theme", chrome::theme_name(k));
            }
            return;
        }
        if let Some(slug) = id.strip_prefix("style:") {
            if let Some(style) = StartStyle::from_slug(slug) {
                self.style = style;
                self.menu_open = true;
                self.status = format!("{} Start style: {}", style.label(), style.description());
                self.persist();
            }
            return;
        }
        if id == "start-toggle" {
            self.menu_open = !self.menu_open;
            self.status = if self.menu_open {
                format!("{} Start menu open.", self.style.label())
            } else {
                "Start menu closed. Press the Start button to reopen.".into()
            };
            return;
        }
        if let Some(rest) = id.strip_prefix("section:") {
            self.section = match rest {
                "home" => Section::Home,
                "pinned" => Section::Pinned,
                "recent" => Section::Recent,
                "frequent" => Section::Frequent,
                other => match other.strip_prefix("cat:").and_then(Category::from_label) {
                    Some(c) => Section::Cat(c),
                    None => self.section,
                },
            };
            self.menu_open = true;
            return;
        }
        if let Some(app_id) = id.strip_prefix("pin:") {
            self.selected = Some(app_id.to_string());
            let pinned = self.registry.toggle_pin(app_id);
            let name = self
                .registry
                .get(app_id)
                .map(|a| a.name.clone())
                .unwrap_or_default();
            self.status = if pinned {
                format!("Pinned {name} to Start.")
            } else {
                format!("Unpinned {name} from Start.")
            };
            self.persist();
            self.invalidate_derived();
            return;
        }
        if let Some(app_id) = id.strip_prefix("app:") {
            self.selected = Some(app_id.to_string());
            return;
        }
        match id {
            "launch" => self.launch_selected(),
            "pin-toggle" => {
                if let Some(app_id) = self.selected.clone() {
                    let pinned = self.registry.toggle_pin(&app_id);
                    let name = self
                        .registry
                        .get(&app_id)
                        .map(|a| a.name.clone())
                        .unwrap_or_default();
                    self.status = if pinned {
                        format!("Pinned {name} to Start.")
                    } else {
                        format!("Unpinned {name} from Start.")
                    };
                    self.persist();
                }
            }
            "clear-query" => {
                self.query.clear();
            }
            _ => {}
        }
        self.invalidate_derived();
    }

    fn launch_selected(&mut self) {
        let Some(app_id) = self.selected.clone() else {
            self.status = "Select an app first.".into();
            return;
        };
        let Some(app) = self.registry.get(&app_id).cloned() else {
            self.status = "Selected app is no longer in the registry.".into();
            return;
        };
        match plan_for(&app, &[]) {
            Ok(plan) => {
                if self.demo {
                    self.running.insert(app_id.clone());
                    self.registry.record_launch(&app_id, self.now());
                    self.status = format!(
                        "Demo dry run: would launch {} (argv, no shell).",
                        plan.display()
                    );
                } else {
                    match execute(&plan) {
                        Ok(outcome) => {
                            self.running.insert(app_id.clone());
                            self.registry.record_launch(&app_id, self.now());
                            self.status = format!(
                                "Launched {}: {} (pid {}).",
                                app.name,
                                outcome.how,
                                outcome.pid.map(|p| p.to_string()).unwrap_or_default()
                            );
                            self.persist();
                        }
                        Err(e) => {
                            self.status = e;
                        }
                    }
                }
            }
            Err(e) => {
                self.status = e;
            }
        }
        self.invalidate_derived();
    }

    fn move_selection(&mut self, delta: i32) {
        // (selection only; no derived invalidation)
        if self.visible.is_empty() {
            return;
        }
        let cur = self
            .selected
            .as_ref()
            .and_then(|s| self.visible.iter().position(|v| v == s))
            .unwrap_or(0) as i32;
        let next = (cur + delta).clamp(0, self.visible.len() as i32 - 1) as usize;
        self.selected = Some(self.visible[next].clone());
    }
}

// ---------- icons (shared suite-ui glyphs, never emojis) ----------

/// App icon: category-tinted rounded square with a white glyph
/// from `crabby_suite_ui::icons`. Discovered apps without a
/// glyph show their initial letter.
fn draw_app_icon(text: &Text, p: &mut Painter, app: &AppEntry, center: Point, size: f32) {
    let (tint, initial) = if app.source == AppSource::Suite {
        (
            crabby_suite_ui::icons::category_tint(app.category.label()),
            None,
        )
    } else if app.icon == IconGlyph::Generic {
        (
            crabby_suite_ui::icons::DISCOVERED_TINT,
            app.name.chars().next(),
        )
    } else {
        (crabby_suite_ui::icons::DISCOVERED_TINT, None)
    };
    crabby_suite_ui::icons::draw_app_tile_icon(text, p, app.icon, initial, tint, center, size);
}

/// A proper pushpin, drawn from primitives (cap, trapezoid
/// body, collar, needle) so it reads as a pin at badge size
/// instead of the funnel-like outline glyph. `s` is the
/// half-height of the glyph.
fn draw_pin_glyph(p: &mut Painter, c: Point, s: f32, color: Color) {
    // Cap bar.
    p.rounded_rect(
        Rect::new(c.x - 0.58 * s, c.y - 1.02 * s, 1.16 * s, 0.42 * s),
        0.18 * s,
        color,
    );
    // Tapered body.
    p.polygon(
        &[
            Point::new(c.x - 0.78 * s, c.y - 0.52 * s),
            Point::new(c.x + 0.78 * s, c.y - 0.52 * s),
            Point::new(c.x + 0.34 * s, c.y + 0.30 * s),
            Point::new(c.x - 0.34 * s, c.y + 0.30 * s),
        ],
        color,
    );
    // Collar where the needle leaves the body.
    p.rounded_rect(
        Rect::new(c.x - 0.36 * s, c.y + 0.30 * s, 0.72 * s, 0.24 * s),
        0.10 * s,
        color,
    );
    // Needle.
    p.line(
        Point::new(c.x, c.y + 0.54 * s),
        Point::new(c.x, c.y + 1.08 * s),
        (0.24 * s).max(1.5),
        color,
    );
}

/// Width of the pinned pill ("pin glyph + Pinned") at the
/// current text scale; rows reserve this much room so the pill
/// never overlaps the name/description.
fn pinned_pill_w(text: &Text) -> f32 {
    text.width("Pinned", 11.0) + 36.0
}

/// Pin toggle anchored to the top-right inside `anchor` (a tile
/// or row rect): a crab-orange "Pinned" pill when pinned (a
/// round orange badge on narrow tiles, where a pill would cover
/// the icon), a quiet outline pin button otherwise. Hit id
/// `pin:<id>` is pushed after the tile/row hit so it wins.
fn draw_pin_button(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    entry: &AppEntry,
    anchor: Rect,
    pal: &Pal,
    labelled: bool,
) {
    let pinned = app.registry.is_pinned(&entry.id);
    let right = anchor.x() + anchor.width() - 7.0;
    let top = anchor.y() + 7.0;
    let r = if pinned && labelled {
        // Roomy tile/row: labelled pill, unmistakable at a glance.
        let w = pinned_pill_w(text);
        let r = Rect::new(right - w, top, w, control_token(23.0));
        p.shadow(
            r,
            radius_token(11.5),
            elevation::GLOW.offset(),
            elevation::GLOW.blur,
            pal.accent.with_alpha(shadow_alpha::GLOW),
        );
        p.rounded_rect(r, radius_token(11.5), pal.accent);
        p.border(
            r,
            radius_token(11.5),
            stroke::HAIRLINE,
            Color::WHITE.with_alpha(90),
        );
        draw_pin_glyph(
            p,
            Point::new(r.x() + 14.0, r.y() + 11.5),
            6.5,
            pal.on_accent,
        );
        text.draw_bold(p, "Pinned", r.x() + 24.0, r.y() + 15.5, 11.0, pal.on_accent);
        r
    } else if pinned {
        // Narrow tile: filled orange badge with a white pin.
        let r = Rect::new(right - 27.0, top, 27.0, 27.0);
        let c = Point::new(r.x() + 13.5, r.y() + 13.5);
        p.shadow(
            r,
            radius_token(13.5),
            elevation::GLOW.offset(),
            elevation::GLOW.blur,
            pal.accent.with_alpha(shadow_alpha::GLOW),
        );
        p.circle(c, 13.5, pal.accent);
        p.circle_border(c, 13.5, stroke::HAIRLINE, Color::WHITE.with_alpha(90));
        draw_pin_glyph(p, c, 7.5, pal.on_accent);
        r
    } else {
        // Unpinned: quiet circular button, fills on hover.
        let r = Rect::new(right - 25.0, top, 25.0, 25.0);
        let c = Point::new(r.x() + 12.5, r.y() + 12.5);
        let hover = r.inflate(3.0).contains(app.hover);
        p.circle(c, 12.5, if hover { pal.card_sel } else { pal.key });
        p.circle_border(c, 12.5, stroke::HAIRLINE, pal.border);
        draw_pin_glyph(p, c, 7.6, if hover { pal.ink } else { pal.muted });
        r
    };
    // Slightly generous hit target; still inside the tile/row.
    app.hits.push(r.inflate(3.0), format!("pin:{}", entry.id));
}

/// Running indicator: green dot with a paper ring so it reads
/// on Light, Dark and Glass alike.
fn draw_running_dot(p: &mut Painter, c: Point, pal: &Pal) {
    p.circle(c, 5.0, pal.paper);
    p.circle(c, 3.6, pal.good);
}

// ---------- drawing ----------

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
    let app_pal = app_palette(app.kind);
    let pal = launcher_pal(app.kind, app.accent);
    if w < breakpoint::COMPACT_W || h < breakpoint::COMPACT_H {
        app.hits.clear();
        app.visible.clear();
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
        text.draw_bold(&mut p, "Window too small", 24.0, 48.0, 16.0, app_pal.ink);
        text.draw(
            &mut p,
            "Resize to at least 720x520 to use Crabby Launcher.",
            24.0,
            76.0,
            13.0,
            app_pal.muted,
        );
        if clip.is_some() {
            p.pop_clip();
        }
        return;
    }
    let glass = app.kind == ThemeKind::Glass;
    let l = layout_content(w, h);
    // Fill derived cache before draw borrows counts/lists.
    let _ = app.derived().all.len();
    app.hits.clear();
    app.visible.clear();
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
        draw_sidebar(app, text, &mut p, sidebar, &pal);
    }
    // Header: title/subtitle clamped clear of the command pill.
    let title_max = (l.accent_btn.x() - l.content_x - 24.0).max(120.0);
    text.draw_bold(
        &mut p,
        &text.fit("Launcher", 24.0, title_max),
        l.content_x,
        40.0,
        24.0,
        app_pal.ink,
    );
    let subtitle = if app.demo {
        "Demo data - seeded registry, launches are dry runs"
    } else {
        "Suite registry, pinned, recent, frequent and search"
    };
    text.draw(
        &mut p,
        &text.fit(subtitle, 13.0, title_max),
        l.content_x,
        60.0,
        13.0,
        app_pal.muted,
    );
    draw_command_bar(app, text, &mut p, &l);
    draw_toolbar(app, text, &mut p, l.content_x, l.content_w, 76.0, &pal);
    // Section navigation lives in the navy sidebar on wide
    // windows; collapsed windows keep the pill row.
    let cy = if l.sidebar.is_some() {
        128.0
    } else {
        draw_section_nav(app, text, &mut p, l.content_x, l.content_w, 124.0, &pal);
        170.0
    };
    let detail_y = l.status_bar.y() - 12.0 - TASKBAR_H - 10.0 - DETAIL_H;
    let content_h = (detail_y - 12.0 - cy).max(160.0);
    if app.menu_open {
        let searching = !app.query.trim().is_empty();
        if searching || app.section != Section::Home {
            draw_filtered(
                app,
                text,
                &mut p,
                l.content_x,
                cy,
                l.content_w,
                content_h,
                &pal,
                glass,
                l.sidebar.is_some(),
            );
        } else {
            match app.style {
                StartStyle::Windows => draw_windows_home(
                    app,
                    text,
                    &mut p,
                    l.content_x,
                    cy,
                    l.content_w,
                    content_h,
                    &pal,
                    glass,
                ),
                StartStyle::Linux => draw_linux_home(
                    app,
                    text,
                    &mut p,
                    l.content_x,
                    cy,
                    l.content_w,
                    content_h,
                    &pal,
                    glass,
                    l.sidebar.is_some(),
                ),
                StartStyle::Crabby => draw_crabby_home(
                    app,
                    text,
                    &mut p,
                    l.content_x,
                    cy,
                    l.content_w,
                    content_h,
                    &pal,
                    glass,
                ),
            }
        }
    } else {
        draw_closed(
            app,
            text,
            &mut p,
            l.content_x,
            cy,
            l.content_w,
            content_h,
            &pal,
            glass,
        );
    }
    if matches!(
        app.ui_state,
        UiState::Empty | UiState::Error | UiState::Loading
    ) {
        draw_state(app, text, &mut p, &l, cy);
    }
    draw_detail(
        app,
        text,
        &mut p,
        l.content_x,
        l.content_w,
        detail_y,
        &pal,
        glass,
    );
    draw_taskbar(
        app,
        text,
        &mut p,
        l.content_x,
        l.content_w,
        detail_y + DETAIL_H + 10.0,
        &pal,
    );
    draw_status_bar(app, text, &mut p, &l, &pal);
    if app.ui_state == UiState::Dialog {
        draw_dialog(app, text, &mut p, w, h, &pal);
    }
    if clip.is_some() {
        p.pop_clip();
    }
}

/// Deep navy sidebar in every theme (shared chrome tokens):
/// small 18px crab mark, no tile, coral-active sections with
/// counts, honest source list pinned to the sidebar foot. This
/// is the section navigation for all three Start styles.
fn draw_sidebar(app: &mut App, text: &Text, p: &mut Painter, sidebar: Rect, pal: &Pal) {
    let app_pal = app_palette(app.kind);
    p.rounded_rect_gradient(sidebar, 0.0, app_pal.chrome, app_pal.chrome_bottom);
    chrome::crab_mark(p, Point::new(34.0, 36.0), icon_token(9.0), accent_fill(app));
    text.draw(p, "Launcher", 54.0, 42.0, 17.0, Color::WHITE);
    text.draw(
        p,
        "Crabby Start menu",
        28.0,
        72.0,
        12.5,
        Color::WHITE.with_alpha(200),
    );
    let white_a = Color::WHITE.with_alpha(200);
    text.draw(p, "SECTIONS", 28.0, 112.0, 12.0, white_a);
    let (total, pinned_n, recent_n, frequent_n, categories) = {
        let d = app.derived();
        (
            d.all.len(),
            d.pinned.len(),
            d.recent_n,
            d.frequent_n,
            d.categories.clone(),
        )
    };
    let mut rows: Vec<(Section, usize)> = vec![
        (Section::Home, total),
        (Section::Pinned, pinned_n),
        (Section::Recent, recent_n),
        (Section::Frequent, frequent_n),
    ];
    for (cat, n) in categories {
        rows.push((Section::Cat(cat), n));
    }
    // Source list pinned to the foot; section rows stop above it.
    let sources: [(&str, String); 3] = [
        (
            "Registry",
            if app.demo {
                "demo seed (sample)".into()
            } else {
                app.discovered_note.clone()
            },
        ),
        ("Style", format!("{} Start", app.style.label())),
        (
            "Launch",
            if app.demo {
                "dry run (argv)".into()
            } else {
                "argv, no shell".into()
            },
        ),
    ];
    let foot_base = sidebar.bottom() - 24.0 - sources.len() as f32 * 18.0 - 22.0;
    let mut cy = 124.0;
    for (i, (section, count)) in rows.iter().enumerate() {
        if i == 4 {
            cy += 6.0;
            p.fill_rect(
                Rect::new(28.0, cy, sidebar.width() - 56.0, 1.0),
                Color::WHITE.with_alpha(45),
            );
            cy += 10.0;
            text.draw(p, "CATEGORIES", 28.0, cy + 12.0, 10.5, white_a);
            cy += 22.0;
        }
        let r = Rect::new(16.0, cy, sidebar.width() - 32.0, control_token(40.0));
        if r.bottom() > foot_base - 12.0 {
            break;
        }
        let active = *section == app.section && app.query.trim().is_empty();
        let fade = app.hover_fades.fade(
            (0, i),
            !active && r.contains(app.hover) && app.ui_state != UiState::Dialog,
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
        p.circle(Point::new(r.x() + 22.0, r.center().y), 4.0, fg);
        text.draw(
            p,
            &text.fit(&section.label(), 14.0, r.width() - 84.0),
            r.x() + 40.0,
            r.center().y + 5.0,
            14.0,
            fg,
        );
        text.draw_right(
            p,
            &count.to_string(),
            r.right() - 16.0,
            r.center().y + 5.0,
            13.0,
            if active { fg } else { white_a },
            false,
        );
        app.hits.push(r, section.id());
        cy += row_pitch::SECTION;
    }
    text.draw(p, "SOURCES", 28.0, foot_base, 11.5, white_a);
    for (i, (label, source)) in sources.iter().enumerate() {
        let ry = foot_base + 20.0 + i as f32 * 18.0;
        p.circle(Point::new(34.0, ry - 4.0), 4.0, app_pal.teal);
        text.draw(
            p,
            &text.fit(&format!("{label}: {source}"), 11.5, sidebar.width() - 56.0),
            48.0,
            ry,
            11.5,
            Color::WHITE,
        );
    }
    let _ = pal;
}

fn draw_command_bar(app: &mut App, text: &Text, p: &mut Painter, l: &Layout) {
    let app_pal = app_palette(app.kind);
    let pill_r = Rect::new(
        l.accent_btn.x() - 8.0,
        16.0,
        l.refresh_btn.right() - l.accent_btn.x() + 16.0,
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
            !active && r.contains(app.hover) && app.ui_state != UiState::Dialog,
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
            13.0,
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
    let fade = app.hover_fades.fade(
        (1, 16),
        r.contains(app.hover) && app.ui_state != UiState::Dialog,
    );
    if fade > 0.001 {
        p.rounded_rect(r, r.height() / 2.0, hover_fill(app_pal.teal_soft, fade));
    }
    text.draw_center(
        p,
        "Refresh",
        r.center().x,
        r.center().y + 5.0,
        13.0,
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
    let hint = "Type to search  \u{b7}  Enter launch  \u{b7}  F1/F2/F3 Start style";
    let hint_w = text.width(hint, 12.0);
    let show_hint = l.status_bar.width() > hint_w + 420.0;
    let status_max = if show_hint {
        l.status_bar.width() - hint_w - 64.0
    } else {
        l.status_bar.width() - 48.0
    };
    text.draw(
        p,
        &text.fit(&app.status, 12.5, status_max.max(80.0)),
        l.status_bar.x() + 34.0,
        l.status_bar.center().y + 4.5,
        12.5,
        pal.muted,
    );
    if show_hint {
        text.draw_right(
            p,
            hint,
            l.status_bar.right() - 18.0,
            l.status_bar.center().y + 4.5,
            12.0,
            pal.faint,
            false,
        );
    }
}

/// Empty/error/loading overlay card (render-only forced;
/// discovery is synchronous so loading is never claimed live).
fn draw_state(app: &App, text: &Text, p: &mut Painter, l: &Layout, cy: f32) {
    let app_pal = app_palette(app.kind);
    let cx = l.content_x + l.content_w / 2.0;
    let card = Rect::new(
        cx - panel_size::STATE_W / 2.0,
        cy + 90.0,
        panel_size::STATE_W,
        panel_size::STATE_H,
    );
    p.shadow(
        card,
        radius_token(18.0),
        elevation::CARD.offset(),
        elevation::CARD.blur,
        app_pal.shadow,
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
            "No apps to show",
            "The registry is empty. Press Refresh to re-discover installed apps, or clear the search.",
        ),
        UiState::Error => (
            "Discovery could not be read",
            "Installed-app discovery failed. The suite registry is kept and nothing is overwritten; press Refresh and try again.",
        ),
        UiState::Loading => (
            "Discovering apps\u{2026}",
            "Scanning installed apps and probing running processes.",
        ),
        UiState::Normal | UiState::Dialog => return,
    };
    text.draw_center(
        p,
        title,
        card.center().x,
        card.y() + 104.0,
        19.0,
        app_pal.ink,
        true,
    );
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
            app_pal.muted,
            false,
        );
    }
    if app.ui_state == UiState::Loading {
        let bar = Rect::new(card.center().x - 110.0, card.bottom() - 42.0, 220.0, 6.0);
        p.rounded_rect(bar, 3.0, app_pal.line);
        p.rounded_rect(
            Rect::new(bar.x(), bar.y(), 88.0, 6.0),
            3.0,
            accent_fill(app),
        );
    }
}

/// Launch-confirmation dialog (render-only forced for
/// screenshot QA; it never launches). Opaque navy-tokenized
/// card over a dimmed frame, exact argv shown.
fn draw_dialog(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32, pal: &Pal) {
    let app_pal = app_palette(app.kind);
    p.fill_rect(
        Rect::new(0.0, 0.0, w, h),
        Color::BLACK.with_alpha(scrim_alpha::MEDIUM),
    );
    let card = Rect::new(
        w / 2.0 - dialog::LAUNCH.width / 2.0,
        h / 2.0 - dialog::LAUNCH.height / 2.0,
        dialog::LAUNCH.width,
        dialog::LAUNCH.height,
    );
    p.shadow(
        card,
        radius_token(18.0),
        elevation::FLOATING.offset(),
        elevation::FLOATING.blur,
        app_pal.shadow,
    );
    p.rounded_rect(card, radius_token(18.0), app_pal.sidebar.with_alpha(255));
    p.border(card, radius_token(18.0), stroke::HAIRLINE, app_pal.line);
    chrome::crab_mark(
        p,
        Point::new(card.x() + 42.0, card.y() + 44.0),
        icon_token(9.0),
        accent_fill(app),
    );
    let entry = app.selected.as_ref().and_then(|id| app.registry.get(id));
    let (name, cmd) = match entry {
        Some(e) => (
            e.name.clone(),
            if e.argv.is_empty() {
                "no launch target".to_string()
            } else {
                e.command_line()
            },
        ),
        None => ("the selected app".into(), String::new()),
    };
    text.draw_bold(
        p,
        &text.fit(&format!("Launch {name}?"), 19.0, card.width() - 110.0),
        card.x() + 68.0,
        card.y() + 50.0,
        19.0,
        Color::WHITE,
    );
    let body = if app.demo {
        "Demo dry run: this would spawn the exact argv below, never through a shell. Nothing is launched from this dialog."
    } else {
        "This spawns the exact argv below directly, never through a shell."
    };
    for (i, line) in text
        .wrap(body, 13.5, card.width() - 64.0, 3)
        .iter()
        .enumerate()
    {
        text.draw(
            p,
            line,
            card.x() + 32.0,
            card.y() + 88.0 + i as f32 * 20.0,
            13.5,
            Color::WHITE.with_alpha(210),
        );
    }
    if !cmd.is_empty() {
        let cmd_r = Rect::new(
            card.x() + 32.0,
            card.y() + 152.0,
            card.width() - 64.0,
            control_token(36.0),
        );
        p.rounded_rect(
            cmd_r,
            radius_token(10.0),
            Color::WHITE.with_alpha(wash_alpha::HOVER),
        );
        text.draw(
            p,
            &text.fit(&cmd, 12.5, cmd_r.width() - 24.0),
            cmd_r.x() + 12.0,
            cmd_r.y() + 23.0,
            12.5,
            Color::WHITE,
        );
    }
    let cancel = Rect::new(
        card.right() - 252.0,
        card.bottom() - 58.0,
        104.0,
        control_token(38.0),
    );
    let confirm = Rect::new(
        card.right() - 136.0,
        card.bottom() - 58.0,
        104.0,
        control_token(38.0),
    );
    p.rounded_rect(
        cancel,
        radius_token(19.0),
        Color::WHITE.with_alpha(wash_alpha::CHIP),
    );
    text.draw_center(
        p,
        "Cancel",
        cancel.center().x,
        cancel.center().y + 5.0,
        13.5,
        Color::WHITE,
        false,
    );
    p.rounded_rect(confirm, radius_token(19.0), accent_fill(app));
    text.draw_center(
        p,
        "Launch",
        confirm.center().x,
        confirm.center().y + 5.0,
        13.5,
        app_pal.on_accent,
        true,
    );
    let _ = pal;
}

fn draw_toolbar(app: &mut App, text: &Text, p: &mut Painter, x: f32, w: f32, y: f32, pal: &Pal) {
    // Search field (always focused: typing goes here).
    let field_w = (w - 3.0 * 108.0 - 190.0).clamp(260.0, 520.0);
    let field = Rect::new(x, y, field_w, control_token(40.0));
    p.rounded_rect(field, radius_token(10.0), pal.field);
    p.border(field, radius_token(10.0), stroke::GLYPH, pal.accent_ink);
    crabby_suite_ui::icons::draw_glyph(
        p,
        IconGlyph::Search,
        Point::new(field.x() + 22.0, y + 20.0),
        icon_token(9.0),
        pal.muted,
    );
    if app.query.is_empty() {
        text.draw(
            p,
            "Search apps, keywords, categories",
            field.x() + 42.0,
            y + 26.0,
            14.0,
            pal.faint,
        );
    } else {
        let shown = text.fit(&app.query, 14.5, field.width() - 92.0);
        text.draw(p, &shown, field.x() + 42.0, y + 26.0, 14.5, pal.ink);
        let clear = Rect::new(
            field.x() + field.width() - 38.0,
            y + 6.0,
            30.0,
            control_token(28.0),
        );
        chrome::button(
            text,
            p,
            clear,
            "x",
            Btn::Ghost,
            pal,
            clear.contains(app.hover),
            14.0,
        );
        app.hits.push(clear, "clear-query");
    }
    // Start style switcher.
    let label = "Start style";
    let switch_w = 3.0 * 104.0 + 16.0;
    let sx = x + w - switch_w;
    text.draw_right(p, label, sx - 14.0, y + 26.0, 13.0, pal.muted, true);
    for (i, style) in StartStyle::ALL.iter().enumerate() {
        let r = Rect::new(sx + i as f32 * 108.0, y, 104.0, control_token(40.0));
        let active = *style == app.style;
        if active {
            p.rounded_rect(r, radius_token(8.0), pal.accent);
        } else {
            p.rounded_rect(
                r,
                radius_token(8.0),
                if r.contains(app.hover) {
                    pal.card_sel
                } else {
                    pal.key
                },
            );
            p.border(r, radius_token(8.0), stroke::HAIRLINE, pal.border);
        }
        // Mini Start glyph inside the button, left of the label.
        draw_start_glyph(
            p,
            *style,
            Point::new(r.x() + 19.0, y + 20.0),
            8.0,
            if active {
                pal.on_accent
            } else {
                pal.accent_ink
            },
        );
        text.draw_bold(
            p,
            style.label(),
            r.x() + 36.0,
            y + 25.0,
            14.0,
            if active { pal.on_accent } else { pal.ink },
        );
        app.hits.push(r, format!("style:{}", style.slug()));
    }
    let mut after_field = field.x() + field.width() + 14.0;
    if app.demo {
        let label = "DEMO DATA";
        let cw = text.width(label, 11.0) + 18.0;
        let r = Rect::new(after_field, y + 8.0, cw, control_token(24.0));
        p.rounded_rect(
            r,
            radius_token(12.0),
            pal.accent.with_alpha(wash_alpha::TINT),
        );
        p.border(
            r,
            radius_token(12.0),
            stroke::HAIRLINE,
            pal.accent.with_alpha(140),
        );
        text.draw_center(
            p,
            label,
            r.x() + cw / 2.0,
            y + 24.0,
            11.0,
            pal.accent_ink,
            true,
        );
        after_field += cw + 16.0;
    }
    // Registry count, right-aligned ahead of the style switcher
    // (it used to share the section chip row and squeeze it).
    // Falls back to the short form rather than truncating.
    let count_right = sx - 14.0 - text.width(label, 13.0) - 20.0;
    let count_full = format!(
        "{} apps \u{b7} {}",
        app.registry.apps.len(),
        app.discovered_note
    );
    let count_short = format!("{} apps", app.registry.apps.len());
    let count = if after_field + text.width(&count_full, 12.0) <= count_right {
        Some(count_full)
    } else if after_field + text.width(&count_short, 12.0) <= count_right {
        Some(count_short)
    } else {
        None
    };
    if let Some(count) = count {
        text.draw_right(p, &count, count_right, y + 25.0, 12.0, pal.faint, false);
    }
}

fn sections(app: &mut App) -> Vec<Section> {
    let mut out = vec![
        Section::Home,
        Section::Pinned,
        Section::Recent,
        Section::Frequent,
    ];
    for (cat, _) in app.derived().categories.clone() {
        out.push(Section::Cat(cat));
    }
    out
}

/// Section nav pills for the styles without a sidebar
/// (Windows/Crabby). Drawn directly rather than through the
/// shared button so labels are never fitted/truncated inside
/// density button padding: each pill is exactly its full label
/// plus 18px padding a side. The app count lives in the
/// toolbar, so the row has the full width; at narrow widths or
/// large text scales the last categories fold away and stay
/// reachable by Tab cycling (and search).
fn draw_section_nav(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    x: f32,
    w: f32,
    y: f32,
    pal: &Pal,
) {
    let mut cx = x;
    for section in sections(app) {
        let label = section.label();
        let bw = text.width(&label, 13.0) + 36.0;
        if cx + bw > x + w {
            break;
        }
        let r = Rect::new(cx, y, bw, control_token(34.0));
        let active = section == app.section && app.query.trim().is_empty();
        if active {
            p.shadow(
                r,
                radius_token(17.0),
                elevation::ACCENT.offset(),
                elevation::ACCENT.blur,
                pal.accent.with_alpha(shadow_alpha::GLOW_SOFT),
            );
            p.rounded_rect(r, radius_token(17.0), pal.accent);
        } else {
            p.rounded_rect(
                r,
                radius_token(17.0),
                if r.contains(app.hover) {
                    pal.card_sel
                } else {
                    pal.key
                },
            );
            p.border(r, radius_token(17.0), stroke::HAIRLINE, pal.border);
        }
        text.draw_center(
            p,
            &label,
            r.x() + bw / 2.0,
            y + 21.5,
            13.0,
            if active { pal.on_accent } else { pal.ink },
            active,
        );
        app.hits.push(r, section.id());
        cx += bw + 8.0;
    }
}

/// One app tile in a grid. Registers the hit and visible order.
#[allow(clippy::too_many_arguments)]
fn draw_tile(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    entry: &AppEntry,
    r: Rect,
    pal: &Pal,
    glass: bool,
) {
    let selected = app.selected.as_deref() == Some(entry.id.as_str());
    let hover = r.contains(app.hover);
    if glass {
        p.glass_panel(
            r,
            radius_token(10.0),
            if selected { pal.card_sel } else { pal.card },
            7.0,
        );
    } else {
        p.rounded_rect(
            r,
            radius_token(10.0),
            if selected || hover {
                pal.card_sel
            } else {
                pal.card
            },
        );
    }
    p.border(
        r,
        radius_token(10.0),
        if selected {
            stroke::EMPHASIS
        } else {
            stroke::HAIRLINE
        },
        if selected { pal.accent_ink } else { pal.border },
    );
    // Icon sits a little low so the pin pill/badge in the
    // top-right corner never covers it.
    let icon_cy = r.y() + r.height() * 0.44;
    draw_app_icon(
        text,
        p,
        entry,
        Point::new(r.x() + r.width() / 2.0, icon_cy),
        if r.height() >= 100.0 {
            icon_token(42.0)
        } else {
            icon_token(38.0)
        },
    );
    let name = text.fit(&entry.name, 12.5, r.width() - 12.0);
    let mut name_y = (icon_cy + 40.0).min(r.y() + r.height() - 12.0);
    if !entry.launchable {
        name_y = name_y.min(r.y() + r.height() - 24.0);
    }
    text.draw_center(
        p,
        &name,
        r.x() + r.width() / 2.0,
        name_y,
        12.5,
        pal.ink,
        selected,
    );
    if app.running.contains(&entry.id) {
        draw_running_dot(p, Point::new(r.x() + 12.0, r.y() + 12.0), pal);
    }
    if !entry.launchable {
        text.draw_center(
            p,
            "not launchable",
            r.x() + r.width() / 2.0,
            r.y() + r.height() - 7.0,
            10.0,
            pal.warn,
            false,
        );
    }
    app.hits.push(r, format!("app:{}", entry.id));
    app.visible.push(entry.id.clone());
    // Labelled pill only where the tile is big enough that it
    // cannot cover the icon; smaller tiles get the round badge.
    let labelled = r.width() >= 155.0 && r.height() >= 100.0;
    draw_pin_button(app, text, p, entry, r, pal, labelled);
}

/// Grid of tiles; returns how many were shown (rest are counted
/// in a "+n more" note by the caller).
#[allow(clippy::too_many_arguments)]
fn draw_grid(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    entries: &[AppEntry],
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    cols: usize,
    pal: &Pal,
    glass: bool,
) -> usize {
    let gap = 12.0;
    let tile_w = (w - gap * (cols as f32 - 1.0)) / cols as f32;
    // Large grids get taller, roomier tiles (fewer, bigger
    // targets like a real Start surface); small fixed-height
    // grids (pinned/frequent bands) keep their two rows.
    let target_h = if h > 300.0 {
        104.0
    } else if h > 150.0 {
        84.0
    } else {
        94.0
    };
    let rows = ((h + gap) / target_h).floor().max(1.0) as usize;
    let tile_h = ((h - gap * (rows as f32 - 1.0)) / rows as f32)
        .clamp(panel_size::TILE_H_MIN, panel_size::TILE_H_MAX);
    let mut shown = 0;
    for (i, entry) in entries.iter().enumerate() {
        let col = i % cols;
        let row = i / cols;
        if row >= rows {
            break;
        }
        let r = Rect::new(
            x + col as f32 * (tile_w + gap),
            y + row as f32 * (tile_h + gap),
            tile_w,
            tile_h,
        );
        draw_tile(app, text, p, entry, r, pal, glass);
        shown += 1;
    }
    shown
}

/// Compact list row (icon, name, description).
#[allow(clippy::too_many_arguments)]
fn draw_row(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    entry: &AppEntry,
    r: Rect,
    pal: &Pal,
    show_desc: bool,
) {
    let selected = app.selected.as_deref() == Some(entry.id.as_str());
    chrome::list_row(p, r, pal, r.contains(app.hover), selected);
    draw_app_icon(
        text,
        p,
        entry,
        Point::new(r.x() + 24.0, r.y() + r.height() / 2.0),
        icon_token(32.0),
    );
    // Reserve room for the pin pill/button so text never slides
    // underneath it.
    let pin_reserve = if app.registry.is_pinned(&entry.id) {
        pinned_pill_w(text) + 20.0
    } else {
        44.0
    };
    let text_w = (r.width() - 48.0 - pin_reserve).max(40.0);
    text.draw_bold(
        p,
        &text.fit(&entry.name, 13.5, text_w),
        r.x() + 48.0,
        r.y()
            + if show_desc {
                20.0
            } else {
                r.height() / 2.0 + 5.0
            },
        13.5,
        pal.ink,
    );
    if show_desc {
        text.draw(
            p,
            &text.fit(&entry.description, 11.5, text_w),
            r.x() + 48.0,
            r.y() + 38.0,
            11.5,
            pal.muted,
        );
    }
    if app.running.contains(&entry.id) {
        draw_running_dot(
            p,
            Point::new(r.x() + 38.0, r.y() + r.height() / 2.0 + 13.0),
            pal,
        );
    }
    app.hits.push(r, format!("app:{}", entry.id));
    app.visible.push(entry.id.clone());
    // Anchor so the pill/button sits vertically centred in the row.
    let anchor = Rect::new(
        r.x(),
        r.y() + (r.height() - 24.0) / 2.0 - 7.0,
        r.width(),
        r.height(),
    );
    draw_pin_button(app, text, p, entry, anchor, pal, true);
}

fn more_note(text: &Text, p: &mut Painter, shown: usize, total: usize, x: f32, y: f32, pal: &Pal) {
    if total > shown {
        text.draw(
            p,
            &format!(
                "+{} more - search or pick a category to narrow down",
                total - shown
            ),
            x,
            y,
            12.0,
            pal.faint,
        );
    }
}

#[allow(clippy::too_many_arguments)]
#[allow(clippy::too_many_arguments)]
fn draw_filtered(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    pal: &Pal,
    glass: bool,
    sidebar: bool,
) {
    // Linux style keeps its category sidebar while filtering,
    // unless the unified navy sidebar already is that sidebar.
    let (gx, gw) = if app.style == StartStyle::Linux && !sidebar {
        let linux_w = sidebar_token(216.0);
        draw_linux_sidebar(app, text, p, x, y, linux_w, h, pal, glass);
        (x + linux_w + 16.0, w - linux_w - 16.0)
    } else {
        (x, w)
    };
    let entries = app.section_entries();
    // Keep the selection inside the filtered set so Enter and
    // the detail strip always act on a visible result.
    if !entries.is_empty() && !entries.iter().any(|e| Some(&e.id) == app.selected.as_ref()) {
        app.selected = Some(entries[0].id.clone());
    }
    let panel = Rect::new(gx, y, gw, h);
    chrome::card(p, panel, pal, glass);
    let title = if app.query.trim().is_empty() {
        format!("{} ({})", app.section.label(), entries.len())
    } else {
        format!("Results for \"{}\" ({})", app.query.trim(), entries.len())
    };
    chrome::heading(text, p, &title, gx + 16.0, y + 26.0, pal);
    if entries.is_empty() {
        let msg = if app.query.trim().is_empty() {
            "Nothing here yet. Launch an app and it will appear in Recent and Frequent."
        } else {
            "No apps match. Try a shorter search or another category."
        };
        text.draw(p, msg, gx + 16.0, y + 60.0, 13.5, pal.muted);
        return;
    }
    // Column count from a target tile width so long names
    // ("Lock Screen (Preview)") fit instead of truncating.
    let cols = ((gw / 172.0).floor() as usize).clamp(4, 7);
    let shown = draw_grid(
        app,
        text,
        p,
        &entries,
        gx + 16.0,
        y + 42.0,
        gw - 32.0,
        h - 72.0,
        cols,
        pal,
        glass,
    );
    more_note(text, p, shown, entries.len(), gx + 16.0, y + h - 12.0, pal);
}

#[allow(clippy::too_many_arguments)]
fn draw_windows_home(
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
    let left_w = w * 0.60;
    let panel = Rect::new(x, y, left_w, h);
    chrome::card(p, panel, pal, glass);
    chrome::heading(text, p, "Pinned", x + 18.0, y + 28.0, pal);
    text.draw_right(
        p,
        "All apps >",
        x + left_w - 18.0,
        y + 28.0,
        12.5,
        pal.muted,
        false,
    );
    let pinned: Vec<AppEntry> = app.derived().pinned.clone();
    let grid_h = 84.0 * 2.0 + 10.0;
    let shown = draw_grid(
        app,
        text,
        p,
        &pinned,
        x + 18.0,
        y + 42.0,
        left_w - 36.0,
        grid_h,
        6,
        pal,
        glass,
    );
    more_note(
        text,
        p,
        shown,
        pinned.len(),
        x + 18.0,
        y + 42.0 + grid_h + 16.0,
        pal,
    );

    let rec_y = y + 42.0 + grid_h + 34.0;
    chrome::heading(text, p, "Recommended", x + 18.0, rec_y, pal);
    text.draw_right(
        p,
        "By frecency (recent + frequent)",
        x + left_w - 18.0,
        rec_y,
        12.0,
        pal.faint,
        false,
    );
    // Recommended is frecency-ranked (frequency x recency decay),
    // excluding pinned apps; falls back to plain recency when the
    // user has only ever launched pinned apps.
    let recent: Vec<AppEntry> = app.derived().suggested.clone();
    if recent.is_empty() {
        text.draw(
            p,
            "Apps you launch will be recommended here.",
            x + 18.0,
            rec_y + 30.0,
            13.0,
            pal.muted,
        );
    }
    let mut rows_bottom = rec_y + 12.0;
    for (i, entry) in recent.iter().enumerate() {
        let r = Rect::new(
            x + 12.0,
            rec_y + 12.0 + i as f32 * row_pitch::APP,
            left_w - 24.0,
            control_token(46.0),
        );
        if r.y() + 46.0 > y + h - 6.0 {
            break;
        }
        draw_row(app, text, p, entry, r, pal, true);
        rows_bottom = r.y() + row_pitch::APP;
    }
    // Fill the rest of the panel with discovered (non-suite)
    // apps instead of leaving it blank when few apps qualify
    // as Recommended. Labelled for what they are.
    let discovered: Vec<AppEntry> = app.derived().discovered.clone();
    let disc_y = rows_bottom + 14.0;
    if !discovered.is_empty() && disc_y + 60.0 <= y + h - 6.0 {
        chrome::heading(text, p, "Discovered apps", x + 18.0, disc_y, pal);
        text.draw_right(
            p,
            &app.discovered_note.clone(),
            x + left_w - 18.0,
            disc_y,
            12.0,
            pal.faint,
            false,
        );
        for (i, entry) in discovered.iter().enumerate() {
            let r = Rect::new(
                x + 12.0,
                disc_y + 12.0 + i as f32 * row_pitch::APP,
                left_w - 24.0,
                control_token(46.0),
            );
            if r.y() + 46.0 > y + h - 2.0 {
                break;
            }
            draw_row(app, text, p, entry, r, pal, true);
        }
    }

    // All apps alphabetical list.
    let rx = x + left_w + 16.0;
    let rw = x + w - rx;
    let rpanel = Rect::new(rx, y, rw, h);
    chrome::card(p, rpanel, pal, glass);
    chrome::heading(text, p, "All apps", rx + 18.0, y + 28.0, pal);
    let all: Vec<AppEntry> = app.derived().all.clone();
    let row_h = control_token(row_pitch::ALL_APPS);
    let max_rows = ((h - 96.0) / row_h).floor().max(1.0) as usize;
    for (i, entry) in all.iter().take(max_rows).enumerate() {
        let r = Rect::new(
            rx + 10.0,
            y + 42.0 + i as f32 * row_h,
            rw - 20.0,
            row_h - 2.0,
        );
        draw_row(app, text, p, entry, r, pal, false);
    }
    // Note sits directly under the list, not pinned to the
    // panel bottom with a blank gap between.
    more_note(
        text,
        p,
        max_rows.min(all.len()),
        all.len(),
        rx + 18.0,
        (y + 42.0 + max_rows.min(all.len()) as f32 * row_h + 18.0).min(y + h - 14.0),
        pal,
    );
}

#[allow(clippy::too_many_arguments)]
fn draw_linux_sidebar(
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
    let panel = Rect::new(x, y, w, h);
    if glass {
        p.glass_panel(panel, radius_token(10.0), pal.sidebar, 7.0);
        p.border(panel, radius_token(10.0), stroke::HAIRLINE, pal.border);
    } else {
        p.rounded_rect(panel, radius_token(10.0), pal.sidebar);
    }
    let ink = pal.on_chrome;
    let muted = pal.on_chrome_muted;
    let mut cy = y + 14.0;
    let counts: Vec<(Section, usize)> = {
        let mut v = vec![
            (Section::Home, app.registry.apps.len()),
            (Section::Pinned, app.derived().pinned.len()),
            (Section::Recent, app.derived().recent_n),
            (Section::Frequent, app.derived().frequent_n),
        ];
        for (cat, n) in app.derived().categories.clone() {
            v.push((Section::Cat(cat), n));
        }
        v
    };
    for (i, (section, count)) in counts.iter().enumerate() {
        if i == 4 {
            cy += 8.0;
            p.fill_rect(
                Rect::new(x + 14.0, cy, w - 28.0, 1.0),
                Color::WHITE.with_alpha(45),
            );
            cy += 10.0;
            text.draw(p, "CATEGORIES", x + 16.0, cy + 12.0, 10.5, muted);
            cy += 22.0;
        }
        let r = Rect::new(x + 8.0, cy, w - 16.0, control_token(34.0));
        if r.y() + 34.0 > y + h - 6.0 {
            break;
        }
        let active = *section == app.section && app.query.trim().is_empty();
        if active {
            p.rounded_rect(r, radius_token(9.0), pal.accent);
        } else if r.contains(app.hover) {
            p.rounded_rect(
                r,
                radius_token(9.0),
                Color::WHITE.with_alpha(wash_alpha::HOVER),
            );
        }
        text.draw_bold(
            p,
            &section.label(),
            r.x() + 14.0,
            cy + 22.0,
            13.5,
            if active { pal.on_accent } else { ink },
        );
        text.draw_right(
            p,
            &count.to_string(),
            r.x() + r.width() - 14.0,
            cy + 22.0,
            12.0,
            if active {
                pal.on_accent.with_alpha(210)
            } else {
                muted
            },
            false,
        );
        app.hits.push(r, section.id());
        cy += row_pitch::SECTION_COMPACT;
    }
}

#[allow(clippy::too_many_arguments)]
#[allow(clippy::too_many_arguments)]
fn draw_linux_home(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    pal: &Pal,
    glass: bool,
    sidebar: bool,
) {
    // With the unified navy sidebar present it is the sidebar;
    // collapsed windows keep the in-content Linux sidebar.
    let (gx, gw) = if sidebar {
        (x, w)
    } else {
        let linux_w = sidebar_token(216.0);
        draw_linux_sidebar(app, text, p, x, y, linux_w, h, pal, glass);
        (x + linux_w + 16.0, w - linux_w - 16.0)
    };
    chrome::heading(text, p, "All apps", gx, y + 20.0, pal);
    text.draw_right(
        p,
        "Orange Pinned pill = pinned to Start \u{b7} green dot = running",
        x + w,
        y + 20.0,
        12.0,
        pal.faint,
        false,
    );
    let all: Vec<AppEntry> = app.derived().all.clone();
    let shown = draw_grid(
        app,
        text,
        p,
        &all,
        gx,
        y + 36.0,
        gw,
        h - 62.0,
        6,
        pal,
        glass,
    );
    more_note(text, p, shown, all.len(), gx, y + h - 4.0, pal);
}

#[allow(clippy::too_many_arguments)]
fn draw_crabby_home(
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
    // Hero band: big crab mark, suite counts.
    let hero = Rect::new(x, y, w, panel_size::HERO_H_SM);
    p.rounded_rect_gradient(hero, radius_token(12.0), pal.chrome, pal.chrome_bottom);
    p.border(
        hero,
        radius_token(12.0),
        stroke::HAIRLINE,
        pal.accent.with_alpha(160),
    );
    chrome::crab_mark(
        p,
        Point::new(x + 58.0, y + 44.0),
        icon_token(13.0),
        pal.accent,
    );
    text.draw_bold(p, "Crabby Start", x + 92.0, y + 40.0, 24.0, Color::WHITE);
    let suite_n = app
        .registry
        .apps
        .iter()
        .filter(|a| a.source == AppSource::Suite)
        .count();
    let sub = format!(
        "{suite_n} Crabby suite apps · {} total in the registry · {}",
        app.registry.apps.len(),
        app.discovered_note
    );
    text.draw(
        p,
        &sub,
        x + 92.0,
        y + 64.0,
        13.0,
        Color::WHITE.with_alpha(190),
    );
    text.draw_right(
        p,
        "Pure Rust · own engine · no shell launches",
        x + w - 20.0,
        y + 64.0,
        12.0,
        Color::WHITE.with_alpha(150),
        false,
    );

    let py = y + 100.0;
    chrome::heading(text, p, "Pinned", x, py + 16.0, pal);
    let pinned: Vec<AppEntry> = app.derived().pinned.clone();
    // Adaptive: shrink the pinned grid so Frequent still
    // fits at laptop height instead of leaving a blank band.
    let grid_h = (h - 270.0).clamp(124.0, 196.0);
    let shown = draw_grid(
        app,
        text,
        p,
        &pinned,
        x,
        py + 28.0,
        w,
        grid_h,
        8,
        pal,
        glass,
    );
    more_note(
        text,
        p,
        shown,
        pinned.len(),
        x,
        py + 28.0 + grid_h + 16.0,
        pal,
    );

    let fy = py + 28.0 + grid_h + 30.0;
    if fy + 100.0 <= y + h {
        chrome::heading(text, p, "Frequent", x, fy + 16.0, pal);
        let frequent: Vec<AppEntry> = app.derived().frequent.clone();
        if frequent.is_empty() {
            text.draw(
                p,
                "Apps you launch often will gather here.",
                x,
                fy + 46.0,
                13.0,
                pal.muted,
            );
        } else {
            draw_grid(
                app,
                text,
                p,
                &frequent,
                x,
                fy + 28.0,
                w,
                96.0,
                8,
                pal,
                glass,
            );
        }
    }
    // Desktop heights: fill the remaining band with the full
    // registry instead of leaving it blank.
    let ay = fy + 28.0 + 96.0 + 22.0;
    if y + h - ay > 170.0 {
        chrome::heading(text, p, "All apps", x, ay + 16.0, pal);
        let all: Vec<AppEntry> = app.derived().all.clone();
        let shown = draw_grid(
            app,
            text,
            p,
            &all,
            x,
            ay + 28.0,
            w,
            y + h - ay - 52.0,
            8,
            pal,
            glass,
        );
        more_note(text, p, shown, all.len(), x, y + h - 6.0, pal);
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_closed(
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
    let panel = Rect::new(x, y, w, h);
    chrome::card(p, panel, pal, glass);
    chrome::crab_mark(
        p,
        Point::new(x + w / 2.0, y + h / 2.0 - 56.0),
        icon_token(18.0),
        pal.accent,
    );
    text.draw_center(
        p,
        "Start menu closed",
        x + w / 2.0,
        y + h / 2.0 + 28.0,
        20.0,
        pal.ink,
        true,
    );
    text.draw_center(
        p,
        &format!(
            "Press the {} Start button on the taskbar below to reopen it.",
            app.style.label()
        ),
        x + w / 2.0,
        y + h / 2.0 + 54.0,
        13.5,
        pal.muted,
        false,
    );
}

#[allow(clippy::too_many_arguments)]
fn draw_detail(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    x: f32,
    w: f32,
    y: f32,
    pal: &Pal,
    glass: bool,
) {
    let panel = Rect::new(x, y, w, DETAIL_H);
    chrome::card(p, panel, pal, glass);
    let Some(entry) = app
        .selected
        .as_ref()
        .and_then(|id| app.registry.get(id).cloned())
    else {
        text.draw(
            p,
            "Select an app to see its details.",
            x + 18.0,
            y + 40.0,
            14.0,
            pal.muted,
        );
        return;
    };
    draw_app_icon(
        text,
        p,
        &entry,
        Point::new(x + 32.0, y + DETAIL_H / 2.0),
        icon_token(44.0),
    );
    // Buttons are sized from their labels with roomy padding so
    // they never truncate, whatever the density sliders say.
    // The button just says "Launch": demo honesty lives in the
    // DEMO DATA pill, the status bar, and the dry-run note on
    // the command line below.
    let pinned = app.registry.is_pinned(&entry.id);
    let pin_label = if pinned { "Unpin" } else { "Pin to Start" };
    let launch_w = text.width("Launch", 13.5) + 68.0;
    let pin_w = text.width(pin_label, 13.0) + 60.0;
    let launch_r = Rect::new(
        x + w - 16.0 - launch_w,
        y + 13.0,
        launch_w,
        control_token(40.0),
    );
    let pin_r = Rect::new(
        launch_r.x() - 12.0 - pin_w,
        y + 13.0,
        pin_w,
        control_token(40.0),
    );
    let cmd = if entry.argv.is_empty() {
        "no launch target".to_string()
    } else if app.demo {
        format!("{} \u{b7} dry run", entry.command_line())
    } else {
        entry.command_line()
    };
    let cmd_w = text.width(&cmd, 12.0).min(260.0);
    let tx = x + 68.0;
    let text_w = (pin_r.x() - 20.0 - cmd_w - 20.0 - tx).max(120.0);
    let title = format!(
        "{}  ·  {}  ·  {}",
        entry.name,
        entry.category.label(),
        entry.source.label()
    );
    text.draw_bold(
        p,
        &text.fit(&title, 15.0, text_w),
        tx,
        y + 27.0,
        15.0,
        pal.ink,
    );
    let detail = if entry.note.is_empty() {
        entry.description.clone()
    } else {
        format!(
            "{}. {}",
            entry.description.trim_end_matches('.'),
            entry.note
        )
    };
    text.draw(
        p,
        &text.fit(&detail, 12.5, text_w),
        tx,
        y + 47.0,
        12.5,
        pal.muted,
    );
    text.draw_right(
        p,
        &text.fit(&cmd, 12.0, cmd_w),
        pin_r.x() - 20.0,
        y + 40.0,
        12.0,
        pal.faint,
        false,
    );
    chrome::button(
        text,
        p,
        pin_r,
        pin_label,
        Btn::Normal,
        pal,
        pin_r.contains(app.hover),
        13.0,
    );
    app.hits.push(pin_r, "pin-toggle");
    chrome::button(
        text,
        p,
        launch_r,
        "Launch",
        if entry.launchable {
            Btn::Accent
        } else {
            Btn::Disabled
        },
        pal,
        launch_r.contains(app.hover),
        13.5,
    );
    app.hits.push(launch_r, "launch");
}

/// The Start button glyph for a style: Windows four panes,
/// Linux app grid, Crabby crab mark.
fn draw_start_glyph(p: &mut Painter, style: StartStyle, c: Point, s: f32, color: Color) {
    match style {
        StartStyle::Windows => {
            let cell = s * 0.82;
            let gap = s * 0.22;
            for row in 0..2 {
                for col in 0..2 {
                    p.rounded_rect(
                        Rect::new(
                            c.x - cell - gap / 2.0 + col as f32 * (cell + gap),
                            c.y - cell - gap / 2.0 + row as f32 * (cell + gap),
                            cell,
                            cell,
                        ),
                        1.5,
                        color,
                    );
                }
            }
        }
        StartStyle::Linux => {
            for row in 0..3 {
                for col in 0..3 {
                    p.circle(
                        Point::new(
                            c.x + (col as f32 - 1.0) * s * 0.72,
                            c.y + (row as f32 - 1.0) * s * 0.72,
                        ),
                        s * 0.26,
                        color,
                    );
                }
            }
        }
        StartStyle::Crabby => chrome::crab_mark(p, c, s * 0.95, color),
    }
}

fn draw_taskbar(app: &mut App, text: &Text, p: &mut Painter, x: f32, w: f32, y: f32, pal: &Pal) {
    // Navy taskbar preview strip inside the content column,
    // accent rule on top, rounded corners clipped by radius.
    let bar = Rect::new(x, y, w, TASKBAR_H);
    p.rounded_rect_gradient(bar, radius_token(14.0), pal.chrome, pal.chrome_bottom);
    p.fill_rect(Rect::new(x + 14.0, y, w - 28.0, 2.0), pal.accent);
    // Start button: glyph follows the chosen style.
    let start = Rect::new(x + 12.0, y + 7.0, 132.0, TASKBAR_H - 14.0);
    p.rounded_rect(
        start,
        radius_token(9.0),
        if app.menu_open {
            pal.accent
        } else if start.contains(app.hover) {
            Color::WHITE.with_alpha(wash_alpha::TINT)
        } else {
            Color::WHITE.with_alpha(wash_alpha::RESTING)
        },
    );
    draw_start_glyph(
        p,
        app.style,
        Point::new(start.x() + 26.0, y + TASKBAR_H / 2.0),
        10.0,
        if app.menu_open {
            pal.on_accent
        } else {
            Color::WHITE
        },
    );
    text.draw_bold(
        p,
        "Start",
        start.x() + 48.0,
        y + TASKBAR_H / 2.0 + 6.0,
        15.0,
        if app.menu_open {
            pal.on_accent
        } else {
            Color::WHITE
        },
    );
    app.hits.push(start, "start-toggle");
    // Pinned mini-icons, as on a real taskbar.
    let pinned: Vec<AppEntry> = app.derived().pinned.clone();
    let mut cx = start.x() + start.width() + 22.0;
    for entry in pinned.iter().take(10) {
        if cx + 38.0 > x + w - 190.0 {
            break;
        }
        let r = Rect::new(cx, y + 8.0, 38.0, TASKBAR_H - 16.0);
        if r.contains(app.hover) {
            p.rounded_rect(
                r,
                radius_token(8.0),
                Color::WHITE.with_alpha(wash_alpha::HOVER_TINT),
            );
        }
        draw_app_icon(
            text,
            p,
            entry,
            Point::new(cx + 19.0, y + TASKBAR_H / 2.0),
            icon_token(30.0),
        );
        app.hits.push(r, format!("app:{}", entry.id));
        cx += 44.0;
    }
    let right = if app.demo {
        "Taskbar preview · Tue 5:05 PM".to_string()
    } else {
        "Taskbar preview".to_string()
    };
    text.draw_right(
        p,
        &right,
        x + w - 16.0,
        y + TASKBAR_H / 2.0 + 5.0,
        12.5,
        Color::WHITE.with_alpha(180),
        false,
    );
}

// ---------- args + main ----------

struct Args {
    theme: Option<ThemeKind>,
    style: Option<StartStyle>,
    render: Option<String>,
    demo: bool,
    help: bool,
    store: Option<PathBuf>,
    query: Option<String>,
    section: Option<Section>,
    closed: bool,
}

fn parse_args(args: Vec<String>) -> Result<Args, String> {
    let mut a = Args {
        theme: None,
        style: None,
        render: None,
        demo: false,
        help: false,
        store: None,
        query: None,
        section: None,
        closed: false,
    };
    let mut count = 0usize;
    let mut it = args.into_iter().peekable();
    fn flag(inline: &Option<String>, name: &str) -> Result<(), String> {
        match inline {
            Some(v) => Err(format!("{name} takes no value, got {v:?}")),
            None => Ok(()),
        }
    }
    fn dup(seen: bool, name: &str) -> Result<(), String> {
        if seen {
            Err(format!("{name} given more than once"))
        } else {
            Ok(())
        }
    }
    while let Some(arg) = it.next() {
        count += 1;
        let (key, inline) = match arg.split_once('=') {
            Some((k, v)) => (k.to_string(), Some(v.to_string())),
            None => (arg.clone(), None),
        };
        let value = |it: &mut std::iter::Peekable<std::vec::IntoIter<String>>,
                     name: &str|
         -> Result<String, String> {
            let v = match &inline {
                Some(v) => v.clone(),
                None => match it.peek() {
                    Some(n) if !n.starts_with('-') || n.as_str() == "-" => it.next().unwrap(),
                    _ => return Err(format!("{name} needs a value")),
                },
            };
            if v.is_empty() {
                return Err(format!("{name} needs a non-empty value"));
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
                dup(a.demo, "--demo")?;
                a.demo = true;
            }
            "--closed" => {
                flag(&inline, "--closed")?;
                dup(a.closed, "--closed")?;
                a.closed = true;
            }
            "--theme" => {
                dup(a.theme.is_some(), "--theme")?;
                let v = value(&mut it, "--theme")?;
                a.theme = Some(
                    chrome::theme_from_str(&v)
                        .ok_or_else(|| format!("unknown theme {v:?} (light|dark|glass)"))?,
                );
            }
            "--style" => {
                dup(a.style.is_some(), "--style")?;
                let v = value(&mut it, "--style")?;
                a.style = Some(
                    StartStyle::from_slug(&v)
                        .ok_or_else(|| format!("unknown style {v:?} (windows|linux|crabby)"))?,
                );
            }
            "--render" => {
                dup(a.render.is_some(), "--render")?;
                let v = value(&mut it, "--render")?;
                if v.chars().any(char::is_control) {
                    return Err(format!("invalid --render {v:?} (control characters)"));
                }
                a.render = Some(v);
            }
            "--store" => {
                dup(a.store.is_some(), "--store")?;
                let v = value(&mut it, "--store")?;
                if v.chars().any(char::is_control) {
                    return Err(format!("invalid --store {v:?} (control characters)"));
                }
                a.store = Some(PathBuf::from(v));
            }
            "--query" => {
                dup(a.query.is_some(), "--query")?;
                let v = value(&mut it, "--query")?;
                if v.chars().count() > 256
                    || v.chars().any(|c| {
                        c.is_control()
                            || matches!(c, '\u{061c}' | '\u{200e}'..='\u{200f}'
                                | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
                                | '\u{feff}')
                    })
                {
                    return Err("--query must be at most 256 characters with no control or \
                         bidi/format-spoof characters"
                        .into());
                }
                a.query = Some(v);
            }
            "--section" => {
                dup(a.section.is_some(), "--section")?;
                let v = value(&mut it, "--section")?;
                // Exact tokens / exact Category labels only
                // (proof172): lowercasing made documented
                // CATEGORY labels unreachable and case-folded
                // the built-in sections.
                a.section = Some(match v.as_str() {
                    "home" => Section::Home,
                    "pinned" => Section::Pinned,
                    "recent" => Section::Recent,
                    "frequent" => Section::Frequent,
                    _ => Category::from_label(&v)
                        .map(Section::Cat)
                        .ok_or_else(|| format!("unknown section {v:?}"))?,
                });
            }
            other => return Err(format!("unknown argument {other:?} (try --help)")),
        }
    }
    if a.help && count > 1 {
        return Err("--help cannot be combined with other arguments".into());
    }
    Ok(a)
}

fn check_render_destination(path: &std::path::Path) -> Result<(), String> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        #[cfg(unix)]
        let hardlinked = {
            use std::os::unix::fs::MetadataExt;
            meta.nlink() > 1
        };
        #[cfg(not(unix))]
        let hardlinked = false;
        if meta.file_type().is_symlink() || !meta.is_file() || hardlinked {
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
            Err(_) => break,
        }
        cur = dir.parent();
    }
    Ok(())
}

fn write_render_png(path: &str, png: &[u8]) -> Result<(), String> {
    let dest = std::path::Path::new(path);
    check_render_destination(dest)?;
    if let Some(parent) = dest.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| format!("create render parent: {e}"))?;
            check_render_destination(dest)?;
        }
    }
    std::fs::write(dest, png).map_err(|e| format!("write screenshot png: {e}"))
}

fn utf8_args<I: Iterator<Item = std::ffi::OsString>>(args: I) -> Result<Vec<String>, String> {
    args.map(|a| {
        a.into_string()
            .map_err(|_| "argument is not valid UTF-8".to_string())
    })
    .collect()
}

const HELP: &str = "\
Crabby Launcher — suite registry and customizable Start menu

Usage: crabby-launcher [--theme light|dark|glass]
                       [--style windows|linux|crabby] [--demo]
                       [--store PATH] [--query TEXT]
                       [--section home|pinned|recent|frequent|CATEGORY]
                       [--closed] [--render out.png]

  --theme <name>   Start in Light, Dark or Glass (default: light;
                   env CRABBY_LAUNCHER_THEME works too)
  --style <name>   Start style (default: host convention, Windows
                   on Windows, Linux elsewhere; Crabby is opt-in;
                   env CRABBY_LAUNCHER_STYLE works too)
  --demo           Seeded demo registry (labelled); launches are
                   dry runs that show the exact argv
  --store <path>   Persist style, pins, pin groups and usage
                   to this file (env CRABBY_LAUNCHER_STORE
                   too; default: Crabby config directory)
  --query <text>   Start with this search text
  --section <name> Start on this section
  --closed         Start with the menu closed (taskbar only)
  --render <path>  Render one frame headlessly to a PNG and exit
                   (demo state; env CRABBY_LAUNCHER_RENDER too;
                   CRABBY_LAUNCHER_RENDER_SIZE=WxH sizes it,
                   CRABBY_LAUNCHER_STATE=empty|error|loading|
                   dialog forces that render-only state,
                   CRABBY_LAUNCHER_ACCENT=coral|teal|navy
                   picks the accent)
  --help           This text

Keys: type to search, Enter launches the selection, arrows move,
Esc clears the search, F1/F2/F3 switch the Start style.

Pin/unpin: click the pin on any tile or row (or in the detail
bar). A green dot marks running apps: probed from live
processes at startup on Linux, plus apps launched from this
session (on Windows/macOS the dot is session-launched only).

Honest limits: binary .lnk shortcuts are parsed for their
target, but only plain local programs launch from here (other
targets show why not); URL shortcuts open through the OS handler.
";

fn main() {
    platform::enable_dpi_awareness();
    let argv = match utf8_args(std::env::args_os().skip(1)) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("crabby-launcher: {e}");
            std::process::exit(2);
        }
    };
    let args = match parse_args(argv) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("crabby-launcher: {e}");
            std::process::exit(2);
        }
    };
    if args.help {
        print!("{HELP}");
        return;
    }
    crabby_suite_ui::load_and_publish_density();
    let env_accent = match env_accent(std::env::var_os("CRABBY_LAUNCHER_ACCENT")) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("crabby-launcher: {e}");
            std::process::exit(2);
        }
    };
    let env_state = match env_ui_state(std::env::var_os("CRABBY_LAUNCHER_STATE")) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("crabby-launcher: {e}");
            std::process::exit(2);
        }
    };
    let env_size = match env_render_size(std::env::var_os("CRABBY_LAUNCHER_RENDER_SIZE")) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("crabby-launcher: {e}");
            std::process::exit(2);
        }
    };
    let kind = args
        .theme
        .or_else(|| {
            std::env::var("CRABBY_LAUNCHER_THEME")
                .ok()
                .and_then(|v| chrome::theme_from_str(&v))
        })
        .unwrap_or(ThemeKind::Light);
    let style = args
        .style
        .or_else(|| {
            std::env::var("CRABBY_LAUNCHER_STYLE")
                .ok()
                .and_then(|v| StartStyle::from_slug(&v))
        })
        .unwrap_or_else(StartStyle::host_default);
    let render = args.render.clone().or_else(|| {
        std::env::var("CRABBY_LAUNCHER_RENDER")
            .ok()
            .filter(|v| !v.is_empty() && !v.chars().any(char::is_control))
    });
    let demo = args.demo || render.is_some();
    let store = if demo {
        None
    } else {
        args.store
            .clone()
            .or_else(|| {
                std::env::var_os("CRABBY_LAUNCHER_STORE")
                    .map(PathBuf::from)
                    .filter(|p| !p.as_os_str().is_empty())
            })
            .or_else(default_store_path)
    };
    if render.is_none() && (env_state.is_some() || env_size.is_some()) {
        eprintln!(
            "crabby-launcher: CRABBY_LAUNCHER_STATE/RENDER_SIZE require --render: \
             they are screenshot-QA only and never apply live"
        );
        std::process::exit(2);
    }
    let mut app = App::new(kind, style, demo, store);
    // Shared appearance.accent seeds; per-app env wins.
    app.accent = env_accent.unwrap_or_else(load_shared_accent);
    if let Some(state) = env_state {
        app.ui_state = state;
    }
    if let Some(q) = &args.query {
        app.query = q.clone();
    }
    if let Some(section) = args.section {
        app.section = section;
    }
    if args.closed {
        app.menu_open = false;
    }
    let text = Text::load();

    if let Some(path) = render {
        let (w, h) = env_size.unwrap_or((1280, 820));
        let mut fb = Framebuffer::new(w, h);
        draw(&mut app, &text, &mut fb, w as f32, h as f32, 1.0);
        let png = encode_png_argb(fb.pixels(), w, h);
        if let Err(e) = write_render_png(&path, &png) {
            eprintln!("crabby-launcher: {e}");
            std::process::exit(2);
        }
        println!("rendered {path} ({w}x{h})");
        return;
    }

    let config = WindowConfig {
        title: "Crabby Launcher".into(),
        width: 1180,
        height: 780,
    };
    let mut window = match create_window(&config) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("crabby-launcher: {e}");
            std::process::exit(1);
        }
    };
    let (mut w, mut h) = window.size();
    // Shared frame pacing + damage: hover moves repaint/
    // present only the damaged region into a retained
    // framebuffer; everything else is a full frame. Pending
    // flags live outside the loop (see PendingRedraw) so a
    // coalesced hover can never lose a full redraw. No idle
    // tick is needed: nothing in the launcher changes on a
    // timer, so the wait is pacer-driven only.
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
                if app.ui_state != UiState::Dialog {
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
            Some(Event::Text(s)) => {
                for c in s.chars() {
                    if !c.is_control() && app.query.len() < 64 {
                        app.query.push(c);
                        app.menu_open = true;
                    }
                }
                app.invalidate_derived();
                pending.request_full();
            }
            Some(Event::Key {
                key, pressed: true, ..
            }) => {
                match key {
                    PKey::Backspace => {
                        app.query.pop();
                    }
                    PKey::Enter => app.launch_selected(),
                    PKey::Escape => {
                        if !app.query.is_empty() {
                            app.query.clear();
                        } else {
                            app.menu_open = false;
                        }
                    }
                    PKey::Left | PKey::Up => app.move_selection(-1),
                    PKey::Right | PKey::Down => app.move_selection(1),
                    PKey::F(1) => app.activate("style:windows"),
                    PKey::F(2) => app.activate("style:linux"),
                    PKey::F(3) => app.activate("style:crabby"),
                    PKey::Tab => {
                        let all = sections(&mut app);
                        let cur = all.iter().position(|s| *s == app.section).unwrap_or(0);
                        app.section = all[(cur + 1) % all.len()];
                        app.menu_open = true;
                    }
                    _ => {}
                }
                app.invalidate_derived();
                pending.request_full();
            }
            _ => {}
        }
        if pending.dirty {
            pacer.request_redraw();
        }
        if pacer.take_due(Instant::now()) && pending.dirty {
            let scale = window.scale_factor();
            let (pw, ph) = (
                ((w as f32 * scale) as u32).max(1),
                ((h as f32 * scale) as u32).max(1),
            );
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
mod args_tests {
    use super::*;

    #[test]
    fn strict_args_utf8_render_guard() {
        let p = |v: &[&str]| parse_args(v.iter().map(|s| s.to_string()).collect());
        assert!(p(&["--demo", "--query", "clock"]).is_ok());
        assert!(p(&["--query", "bad\nquery"]).is_err());
        assert!(p(&["--query", &"x".repeat(257)]).is_err());
        assert!(p(&["--query=-clock"]).is_ok());
        for bad in [
            vec!["--demo", "--demo"],
            vec!["--closed=x"],
            vec!["--store", "a", "--store", "b"],
            vec!["--render", "--demo"],
            vec!["--render="],
            vec!["--help", "--demo"],
            vec!["--bogus"],
        ] {
            assert!(p(&bad).is_err(), "{bad:?}");
        }
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            assert!(utf8_args([std::ffi::OsString::from_vec(vec![0xff])].into_iter()).is_err());
            let base =
                std::env::temp_dir().join(format!("crabby-launcher-render-{}", std::process::id()));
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
            // A hard link to another file is not a safe render
            // destination either: writing would truncate it.
            std::fs::hard_link(base.join("real/victim.png"), base.join("hard.png")).unwrap();
            assert!(write_render_png(base.join("hard.png").to_str().unwrap(), b"x").is_err());
            assert_eq!(
                std::fs::read(base.join("real/victim.png")).unwrap(),
                b"keep"
            );
            let _ = std::fs::remove_dir_all(&base);
        }
    }

    #[test]
    fn proof172_section_exact_and_query_no_bidi_spoof() {
        let p = |v: &[&str]| parse_args(v.iter().map(|s| s.to_string()).collect());
        for ok in [
            "home",
            "pinned",
            "recent",
            "frequent",
            "Productivity",
            "Internet",
        ] {
            assert!(p(&["--section", ok]).is_ok(), "{ok}");
        }
        for bad in [
            "HOME",
            "Home",
            "productivity",
            "PRODUCTIVITY",
            " home",
            "home ",
        ] {
            assert!(p(&["--section", bad]).is_err(), "{bad:?}");
        }
        for bad in [
            "a\u{202e}b",
            "a\u{2066}b",
            "a\u{200f}b",
            "a\u{feff}b",
            "a\u{2028}b",
        ] {
            assert!(p(&["--query", bad]).is_err(), "query {bad:?}");
        }
        assert!(p(&["--query", "clock"]).is_ok());
        assert!(p(&["--render", "out\n.png"]).is_err());
        assert!(p(&["--store", "a\tb"]).is_err());
    }

    #[test]
    fn accent_state_size_env_strict() {
        let os = |v: &str| Some(std::ffi::OsString::from(v));
        assert_eq!(env_accent(None).unwrap(), None);
        assert_eq!(env_accent(os("teal")).unwrap(), Some(AccentChoice::Teal));
        assert!(env_accent(os("pink")).is_err());
        assert!(env_accent(os("")).is_err());
        assert_eq!(env_ui_state(os("dialog")).unwrap(), Some(UiState::Dialog));
        assert!(env_ui_state(os("bogus")).is_err());
        assert_eq!(
            env_render_size(os("2560x1440")).unwrap(),
            Some((2560, 1440))
        );
        assert_eq!(env_render_size(os("1366x768")).unwrap(), Some((1366, 768)));
        for bad in [
            "999x720",
            "3841x720",
            "1000x719",
            "1000x2161",
            "10x",
            "x10",
            "1.5x2",
            "-5x5",
            "",
        ] {
            assert!(env_render_size(os(bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn shared_palette_mapping_all_themes() {
        for kind in [ThemeKind::Light, ThemeKind::Dark, ThemeKind::Glass] {
            let app = app_palette(kind);
            let coral = launcher_pal(kind, AccentChoice::Coral);
            assert_eq!(coral.accent, app.accent);
            assert_eq!(coral.accent_ink, app.accent_ink);
            assert_eq!(coral.sidebar, app.sidebar);
            assert_eq!(coral.chrome, app.chrome);
            // Navy accent ink is palette ink, never sidebar colour.
            let navy = launcher_pal(kind, AccentChoice::Navy);
            assert_eq!(navy.accent, app.sidebar);
            assert_eq!(navy.accent_ink, app.ink);
            assert_ne!(navy.accent_ink, app.sidebar);
            let teal = launcher_pal(kind, AccentChoice::Teal);
            assert_eq!(teal.accent, app.teal);
            // Semantic tokens survive every accent.
            assert_eq!(coral.good, teal.good);
            assert_eq!(coral.warn, navy.warn);
            assert_eq!(coral.danger, teal.danger);
        }
    }

    #[test]
    fn layout_cap_laptop_collapse() {
        let desktop = layout_content(2560.0, 1440.0);
        assert!(desktop.sidebar.is_some());
        assert_eq!(desktop.content_w, 1720.0);
        assert!(desktop.content_x > desktop.sidebar.unwrap().width());
        assert!(desktop.accent_btn.x() > desktop.content_x);
        assert!(desktop.refresh_btn.right() <= desktop.content_x + desktop.content_w + 0.5);
        let laptop = layout_content(1366.0, 768.0);
        assert!(laptop.sidebar.is_some());
        assert!(laptop.content_w < 1720.0);
        assert!(laptop.status_bar.bottom() <= 768.0);
        let narrow = layout_content(1000.0, 720.0);
        assert!(narrow.sidebar.is_none());
        assert!(narrow.content_x < 100.0);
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
        pending.request_full();
        assert!(pending.full);
    }

    #[test]
    fn derived_cache_invalidation() {
        let mut app = App::new(ThemeKind::Light, StartStyle::Crabby, true, None);
        let total = app.derived().all.len();
        assert!(total > 0);
        let gen = app.derived().generation;
        // Same generation: no rebuild.
        assert_eq!(app.derived().generation, gen);
        app.query = "clock".into();
        let filtered = app.section_entries();
        assert!(!filtered.is_empty());
        assert!(filtered[0].name.to_lowercase().contains("clock"));
        app.invalidate_derived();
        assert_ne!(app.derived().generation, gen);
        // Pin toggle flows through activate invalidation.
        let before = app.derived().pinned.len();
        app.activate("pin:suite:clock");
        let after = app.derived().pinned.len();
        assert_ne!(before, after);
    }
    #[test]
    fn hover_fade_fill_scales_alpha_and_map_ticks() {
        let color = Color::WHITE.with_alpha(200);
        assert_eq!(hover_fill(color, 0.0).a, 0);
        assert_eq!(hover_fill(color, 0.5).a, 100);
        assert_eq!(hover_fill(color, 1.0), color);
        let fades = HoverFades::new(false);
        assert_eq!(fades.fade((0, 0), true), 0.0);
        assert!(fades.tick(0.05));
        let value = fades.value((0, 0));
        assert!(value > 0.0 && value < 1.0, "mid-fade value {value}");
        let reduced = HoverFades::new(true);
        assert_eq!(reduced.fade((1, 16), true), 1.0);
        assert!(!reduced.animating());
    }
    #[test]
    fn shadow_alpha_levels_pinned() {
        assert_eq!(shadow_alpha::GLOW_SOFT, 64);
        assert_eq!(shadow_alpha::GLOW, 70);
    }

    #[test]
    fn scrim_wash_alpha_levels_pinned() {
        assert_eq!(scrim_alpha::MEDIUM, 120);
        assert_eq!(wash_alpha::HOVER, 24);
        assert_eq!(wash_alpha::CHIP, 28);
        assert_eq!(wash_alpha::TINT, 36);
        assert_eq!(wash_alpha::RESTING, 20);
        assert_eq!(wash_alpha::HOVER_TINT, 30);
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
            (elevation::GLOW, 1.5, 4.0),
            (elevation::ACCENT, 2.0, 5.0),
            (elevation::CARD, 6.0, 18.0),
            (elevation::FLOATING, 8.0, 22.0),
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
        for nominal in [9.0, 13.0, 18.0, 30.0, 32.0, 38.0, 42.0, 44.0] {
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
        assert_eq!(dialog::LAUNCH.width, 560.0);
        assert_eq!(dialog::LAUNCH.height, 260.0);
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
        assert_eq!(panel_size::DETAIL_STRIP_H, 66.0);
        assert_eq!(panel_size::TASKBAR_H, 50.0);
        assert_eq!(panel_size::HERO_H_SM, 84.0);
        assert_eq!(panel_size::TILE_H_MIN, 72.0);
        assert_eq!(panel_size::TILE_H_MAX, 112.0);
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
        assert_eq!(row_pitch::APP, 48.0);
        assert_eq!(row_pitch::ALL_APPS, 35.0);
        assert_eq!(row_pitch::SECTION, 44.0);
        assert_eq!(row_pitch::SECTION_COMPACT, 38.0);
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
        for nominal in [216.0, 232.0, 300.0] {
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
        for nominal in [23.0, 24.0, 28.0, 34.0, 35.0, 36.0, 38.0, 40.0, 44.0, 46.0] {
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
