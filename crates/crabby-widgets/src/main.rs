//! Crabby Widgets — a widget board/dashboard on the Crabby UI
//! engine (own platform/render/text/theme crates, no
//! frameworks, no new dependencies, no emojis: icons are
//! drawn vector shapes).
//!
//!   crabby-widgets [--theme light|dark|glass] [--demo]
//!                  [--store PATH] [--session-only]
//!                  [--notes-store PATH] [--clock-store PATH]
//!                  [--calendar-ics PATH] [--offset-min N]
//!                  [--now UNIX] [--edit]
//!                  [--view board|add|configure|confirm]
//!   crabby-widgets --render out.png   (headless screenshot)
//!     CRABBY_WIDGETS_RENDER_SIZE=<w>x<h> sizes a --render,
//!     strict (junk/out-of-range exits 2); unset is 1280x880.
//!     Unified teal-glass UI (`crabby_suite_ui::app_palette`)
//!     with a command-pill header (Edit/Add pills +
//!     Light/Dark/Glass segmented, hit ids
//!     `theme:light|dark|glass`, as before) and a floating
//!     status pill.
//! Env equivalents: CRABBY_WIDGETS_THEME / _RENDER / _STORE /
//! _NOTES_STORE / _CLOCK_STORE / _CALENDAR_ICS. With --render,
//! CRABBY_WIDGETS_RENDER_STATE=empty|calendar-next-month|
//! configure-notes drives the frozen demo board into those
//! screenshot states (see `apply_render_state`). Without
//! --store the board persists in the Crabby config directory
//! (see `persist::default_store_path`); sibling suite files
//! are read-only and only when a path is given.
//!
//! Weather is Open-Meteo current conditions (no API key;
//! geocode + forecast over the foundation TLS client, stale
//! cache labelled stale). Media is MPRIS over the D-Bus
//! session bus with capability-gated transport controls.
//! Both refresh on worker threads via the refresh scheduler
//! (weather 30m, media 2s); demo/render never fetches or
//! touches the bus and labels both cards not-fetched.
//! Honest limits, labelled in the window: no hourly
//! forecast/alerts are fetched; Windows SMTC / macOS
//! MediaRemote are not implemented; system, battery and
//! network readouts are real on Linux (/proc, /sys) and
//! labelled unavailable elsewhere; times use a fixed UTC
//! offset (no DST database).

use crabby_suite_ui::chrome::{
    parse_render_size, theme_segment_rects, write_render_png, DamagePresenter, PresentDecision,
};
use crabby_suite_ui::{app_palette, chrome};
mod view;

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

use chrome::{Btn, HitMeta, Hits, Pal, Text, CRAB};
use crabby_widgets::media::{
    MediaCommand, MediaProvider, MediaState, MprisProvider, TransportAction,
};
use crabby_widgets::model::{
    Board, TodoItem, WidgetConfig, WidgetKind, BOARD_COLUMNS, MAX_LOCATION_CHARS, MAX_NOTE_CHARS,
    MAX_TITLE_CHARS, MAX_TODO_CHARS,
};
use crabby_widgets::scheduler::{Freshness, RefreshScheduler};
use crabby_widgets::suite_data::{load_suite_data, SuiteData, SuitePaths};
use crabby_widgets::system::{cpu_busy_percent, read_snapshot, CpuTimes, SystemSnapshot};
use crabby_widgets::time::{discover_offset_min, OffsetSource};
use crabby_widgets::weather::{OpenMeteoProvider, WeatherProvider, WeatherState};
use crabby_widgets::{
    default_store_path, encode_png_argb, load_board_or_recover, save_board, BoardLoad,
};
use foundation::{Color, Point, Rect};
use platform::{create_window, Event, Key as PKey, MouseButton, WindowConfig};
use render::{Framebuffer, Painter};
use ui::ThemeKind;

const DEMO_NOW_UNIX: i64 = 1_797_372_330; // Tue 2026-12-15 17:05:30 at UTC-5
const BOARD_PAD: f32 = 16.0;
const GAP: f32 = 14.0;
const ROW_H: f32 = 169.0;

/// Unified teal-glass palette: the shared `app_palette`
/// tokens bridged into the chrome `Pal` the helpers (and
/// `view::draw_card`) take, so the board cards get the same
/// surfaces as the overhauled apps with no per-app fork.
/// Widgets carries no `SuiteA11y`, so there is no
/// high-contrast/reduced-transparency override to preserve —
/// the pre-overhaul surface likewise resolved plain
/// `chrome::palette(kind)`; this is exactly `app_pal`'s
/// no-override result, via the shared bridge (mirrors
/// Installer).
fn widgets_palette(kind: ThemeKind) -> Pal {
    Pal::from_app_palette(&app_palette(kind), &chrome::palette(kind))
}

/// Command-pill header / floating-status geometry, shared
/// by draw and tests. The board column caps and centres on
/// very wide windows instead of stretching cards across
/// 2560px; on narrow/short windows every rect stays inside
/// the window (text is fitted, never spilled).
const HEADER_H: f32 = 56.0;
const COMMAND_H: f32 = 46.0;
const STATUS_RESERVE: f32 = 44.0;
const CONTENT_MAX_W: f32 = 1880.0;

fn content_column(w: f32) -> (f32, f32) {
    let width = (w - BOARD_PAD * 2.0).clamp(0.0, CONTENT_MAX_W);
    ((w - width) / 2.0, width)
}

fn board_area(w: f32, h: f32) -> Rect {
    let (x, width) = content_column(w);
    let y = HEADER_H + COMMAND_H;
    Rect::new(x, y, width, (h - y - STATUS_RESERVE).max(0.0))
}

/// Edit/Add command-pill rects in the row under the header,
/// aligned to the (capped, centred) board column.
fn command_pill_rects(w: f32) -> [Rect; 2] {
    let (x, _) = content_column(w);
    let y = HEADER_H + 6.0;
    [
        Rect::new(x, y, 124.0, 34.0),
        Rect::new(x + 134.0, y, 118.0, 34.0),
    ]
}

/// Floating status-pill rect: centred, width capped to the
/// window, always fully inside it.
fn status_pill_rect(w: f32, h: f32, desired_w: f32) -> Rect {
    let pill_w = desired_w
        .min((w - 32.0).max(0.0))
        .max(320.0_f32.min((w - 16.0).max(0.0)));
    let pill_h = 30.0;
    Rect::new(
        (w - pill_w) / 2.0,
        (h - pill_h - 7.0).max(0.0),
        pill_w,
        pill_h,
    )
}

#[derive(Clone, Copy, PartialEq)]
enum Dialog {
    None,
    Add,
    Configure(u64),
    ConfirmRemove(u64),
}

#[derive(Clone, Copy, PartialEq)]
enum Field {
    Title,
    Location,
    Note,
    Todo,
}

struct App {
    kind: ThemeKind,
    hover: Point,
    hits: Hits,
    status: String,
    demo: bool,
    frozen_now: Option<i64>,
    offset_min: i32,
    offset_source: OffsetSource,
    board: Board,
    store_path: Option<PathBuf>,
    edit_mode: bool,
    selected: Option<u64>,
    dialog: Dialog,
    draft: WidgetConfig,
    draft_todo: String,
    focus: Option<Field>,
    calendar_month_offset: i32,
    scroll: f32,
    snapshot: SystemSnapshot,
    prev_cpu: Option<CpuTimes>,
    cpu_percent: Option<f32>,
    last_snapshot: Instant,
    suite_paths: SuitePaths,
    suite: SuiteData,
    last_suite_refresh: Instant,
    /// Board-level refresh scheduling (weather 30m via
    /// Open-Meteo, media 2s via MPRIS, plus the local
    /// readouts). Worker threads report back over channels
    /// so network/D-Bus latency never blocks the window.
    scheduler: RefreshScheduler,
    weather_provider: Arc<OpenMeteoProvider>,
    media_provider: Arc<MprisProvider>,
    weather_states: HashMap<u64, WeatherState>,
    media_state: MediaState,
    weather_tx: mpsc::Sender<(u64, WeatherState)>,
    weather_rx: mpsc::Receiver<(u64, WeatherState)>,
    media_tx: mpsc::Sender<MediaState>,
    media_rx: mpsc::Receiver<MediaState>,
    command_tx: mpsc::Sender<Result<String, String>>,
    command_rx: mpsc::Receiver<Result<String, String>>,
    weather_inflight: HashSet<u64>,
    weather_forced: HashSet<u64>,
    media_inflight: bool,
    command_inflight: bool,
}

impl App {
    fn new(
        kind: ThemeKind,
        demo: bool,
        offset_min: i32,
        offset_source: OffsetSource,
        store_path: Option<PathBuf>,
        frozen_now: Option<i64>,
        suite_paths: SuitePaths,
    ) -> Self {
        let mut board = Board::starter();
        let status: String;
        if demo {
            seed_demo(&mut board);
            status = "Demo board: frozen clock and seeded notes; system readouts are live; weather/media not fetched.".into();
        } else if let Some(path) = &store_path {
            match load_board_or_recover(path, crabby_widgets::now_unix()) {
                BoardLoad::Loaded(loaded) => {
                    board = loaded;
                    status = format!("Board loaded from {}.", path.display());
                }
                BoardLoad::Fresh(fresh) => {
                    board = fresh;
                    status = format!(
                        "No board store yet; changes will be saved to {}.",
                        path.display()
                    );
                }
                BoardLoad::Recovered {
                    board: fresh,
                    quarantined_to,
                    error,
                } => {
                    board = fresh;
                    status = match quarantined_to {
                        Some(q) => format!(
                            "Board store was unreadable ({error}); original kept at {}, started fresh.",
                            q.display()
                        ),
                        None => format!(
                            "Board store was unreadable ({error}) and could not be moved aside; started fresh."
                        ),
                    };
                }
            }
        } else {
            status =
                "Board changes are not saved this session (--session-only or no config directory)."
                    .into();
        }
        let selected = board.widgets.first().map(|w| w.id);
        let (weather_tx, weather_rx) = mpsc::channel();
        let (media_tx, media_rx) = mpsc::channel();
        let (command_tx, command_rx) = mpsc::channel();
        let mut scheduler = RefreshScheduler::new();
        scheduler.max_per_tick = 8;
        scheduler.sync_board(&board);
        let mut app = Self {
            kind,
            hover: Point::new(-10.0, -10.0),
            hits: Hits::default(),
            status,
            demo,
            frozen_now: if demo {
                Some(frozen_now.unwrap_or(DEMO_NOW_UNIX))
            } else {
                frozen_now
            },
            offset_min,
            offset_source,
            board,
            store_path: if demo { None } else { store_path },
            edit_mode: false,
            selected,
            dialog: Dialog::None,
            draft: WidgetConfig::default(),
            draft_todo: String::new(),
            focus: None,
            calendar_month_offset: 0,
            scroll: 0.0,
            snapshot: SystemSnapshot::default(),
            prev_cpu: None,
            cpu_percent: None,
            last_snapshot: Instant::now() - Duration::from_secs(2),
            suite: SuiteData::default(),
            suite_paths,
            last_suite_refresh: Instant::now(),
            scheduler,
            weather_provider: Arc::new(OpenMeteoProvider::new()),
            media_provider: Arc::new(MprisProvider::new()),
            weather_states: HashMap::new(),
            media_state: if demo {
                MediaState::demo()
            } else {
                MediaState::Loading
            },
            weather_tx,
            weather_rx,
            media_tx,
            media_rx,
            command_tx,
            command_rx,
            weather_inflight: HashSet::new(),
            weather_forced: HashSet::new(),
            media_inflight: false,
            command_inflight: false,
        };
        app.suite = load_suite_data(&app.suite_paths, app.now_unix(), app.offset_min);
        app.refresh_snapshot(true);
        app
    }

    fn now_unix(&self) -> i64 {
        self.frozen_now.unwrap_or_else(crabby_widgets::now_unix)
    }

    /// Re-read /proc + /sys. With `double_sample`, take two CPU
    /// samples a short interval apart so a real busy percentage
    /// exists immediately (used at startup and for renders).
    fn refresh_snapshot(&mut self, double_sample: bool) {
        if double_sample {
            let first = read_snapshot();
            std::thread::sleep(Duration::from_millis(120));
            let second = read_snapshot();
            self.cpu_percent = match (first.cpu_times, second.cpu_times) {
                (Some(a), Some(b)) => cpu_busy_percent(&a, &b),
                _ => None,
            };
            self.prev_cpu = second.cpu_times;
            self.snapshot = second;
        } else {
            let snap = read_snapshot();
            if let (Some(prev), Some(now)) = (self.prev_cpu, snap.cpu_times) {
                if let Some(v) = cpu_busy_percent(&prev, &now) {
                    self.cpu_percent = Some(v);
                }
            }
            self.prev_cpu = snap.cpu_times;
            self.snapshot = snap;
        }
        self.last_snapshot = Instant::now();
    }

    /// Refresh live readouts; returns whether anything
    /// changed (so the window can skip redraws). The refresh
    /// scheduler decides what is due (weather 30m, media 2s,
    /// local readouts at their cadences, failures backing
    /// off); weather/media run on worker threads.
    fn tick(&mut self) -> bool {
        let mut changed = false;
        if self.last_snapshot.elapsed() >= Duration::from_secs(1) {
            self.refresh_snapshot(false);
            changed = true;
        }
        // Sibling suite data (notes/clock/calendar) is
        // re-read periodically so edits in those apps show
        // up without restarting the board.
        if self.last_suite_refresh.elapsed() >= Duration::from_secs(30) {
            self.suite = load_suite_data(&self.suite_paths, self.now_unix(), self.offset_min);
            self.last_suite_refresh = Instant::now();
            changed = true;
        }
        if self.demo {
            // Demo/render never fetches weather or touches
            // the session bus.
            return changed;
        }
        // Prune per-widget weather state to live board ids:
        // add/remove cycles otherwise leak entries forever.
        let live: HashSet<u64> = self.board.widgets.iter().map(|w| w.id).collect();
        self.weather_states.retain(|id, _| live.contains(id));
        self.weather_forced.retain(|id| live.contains(id));
        self.weather_inflight.retain(|id| live.contains(id));
        // Collect worker results.
        while let Ok((wid, state)) = self.weather_rx.try_recv() {
            self.weather_inflight.remove(&wid);
            if !live.contains(&wid) {
                continue;
            }
            let now = crabby_widgets::now_unix();
            if state.refresh_ok() {
                self.scheduler.record_success(wid, now);
            } else {
                let reason = state
                    .failure_reason()
                    .unwrap_or_else(|| "fetch failed".into());
                self.scheduler.record_failure(wid, now, &reason);
                self.status = format!("Weather update failed: {reason}");
            }
            self.weather_states.insert(wid, state);
            changed = true;
        }
        while let Ok(state) = self.media_rx.try_recv() {
            self.media_inflight = false;
            let now = crabby_widgets::now_unix();
            for w in &self.board.widgets {
                if w.kind == WidgetKind::Media {
                    self.scheduler.record_success(w.id, now);
                }
            }
            self.media_state = state;
            changed = true;
        }
        while let Ok(result) = self.command_rx.try_recv() {
            self.command_inflight = false;
            self.status = match result {
                Ok(msg) => msg,
                Err(e) => e,
            };
            // Poll soon so the card reflects the command.
            let media_ids: Vec<u64> = self
                .board
                .widgets
                .iter()
                .filter(|w| w.kind == WidgetKind::Media)
                .map(|w| w.id)
                .collect();
            for id in media_ids {
                self.scheduler.force_due(id);
            }
            changed = true;
        }
        // Spawn whatever the scheduler says is due.
        self.scheduler.sync_board(&self.board);
        let now = crabby_widgets::now_unix();
        for wid in self.scheduler.due(now) {
            let Some(widget) = self.board.get(wid).cloned() else {
                continue;
            };
            match widget.kind {
                WidgetKind::Weather => {
                    let location = widget.config.location.trim().to_string();
                    if location.is_empty() {
                        self.weather_states.insert(wid, WeatherState::no_place());
                        self.scheduler.record_success(wid, now);
                        changed = true;
                    } else if !self.weather_inflight.contains(&wid) {
                        self.spawn_weather(wid, location);
                        changed = true;
                    }
                }
                WidgetKind::Media => {
                    if !self.media_inflight {
                        self.spawn_media();
                        changed = true;
                    }
                }
                // Local readouts are refreshed by the loops
                // above at or inside their intervals.
                _ => {
                    self.scheduler.record_success(wid, now);
                }
            }
        }
        changed
    }

    fn spawn_weather(&mut self, wid: u64, location: String) {
        let forced = self.weather_forced.remove(&wid);
        self.weather_inflight.insert(wid);
        // Keep showing a previous reading (labelled by age)
        // while refreshing; only a first fetch is Loading.
        let has_reading = self
            .weather_states
            .get(&wid)
            .is_some_and(|s| s.reading().is_some());
        if !has_reading {
            self.weather_states.insert(
                wid,
                WeatherState::Loading {
                    location: location.clone(),
                },
            );
        }
        let provider = Arc::clone(&self.weather_provider);
        let tx = self.weather_tx.clone();
        std::thread::spawn(move || {
            let now = crabby_widgets::now_unix();
            let state = if forced {
                provider.fetch_forced(&location, now)
            } else {
                provider.fetch(&location, now)
            };
            let _ = tx.send((wid, state));
        });
    }

    fn spawn_media(&mut self) {
        self.media_inflight = true;
        if self.media_state.session().is_none() {
            self.media_state = MediaState::Loading;
        }
        let provider = Arc::clone(&self.media_provider);
        let tx = self.media_tx.clone();
        std::thread::spawn(move || {
            let _ = tx.send(provider.current());
        });
    }

    /// Send a transport command to the current MPRIS
    /// session on a worker thread; the result lands in the
    /// status bar and triggers a re-poll.
    fn media_command(&mut self, command: MediaCommand) {
        // One transport command in flight: click/key-repeat
        // spam must not spawn unbounded threads/sends.
        if self.command_inflight {
            self.status = "Media command already in flight.".into();
            return;
        }
        if self.demo {
            self.status = "Demo board: media controls are disabled and no session was read.".into();
            return;
        }
        let Some(session) = self.media_state.session().cloned() else {
            self.status = "No media session: nothing to control.".into();
            return;
        };
        if !command.allowed_on(&session) {
            self.status = format!(
                "{} is not available: {} does not advertise it.",
                command.label(),
                session.source
            );
            return;
        }
        self.status = format!("{} → {}", command.label(), session.source);
        self.command_inflight = true;
        let provider = Arc::clone(&self.media_provider);
        let tx = self.command_tx.clone();
        std::thread::spawn(move || {
            let result = provider
                .command(&session, command)
                .map(|_| format!("{} sent to {}.", command.label(), session.source));
            let _ = tx.send(result);
        });
    }

    fn persist(&mut self) {
        if let Some(path) = &self.store_path.clone() {
            if let Err(e) = save_board(&self.board, path) {
                self.status = format!("Could not save board: {e}");
            }
        }
    }

    fn weather_state(&self, widget_id: u64) -> WeatherState {
        let location = self
            .board
            .get(widget_id)
            .map(|w| w.config.location.clone())
            .unwrap_or_default();
        if self.demo {
            return WeatherState::demo(&location);
        }
        if location.trim().is_empty() {
            return WeatherState::no_place();
        }
        self.weather_states
            .get(&widget_id)
            .cloned()
            .unwrap_or(WeatherState::Loading { location })
    }

    fn media_state(&self) -> MediaState {
        if self.demo {
            MediaState::demo()
        } else {
            self.media_state.clone()
        }
    }

    fn selected_kind(&self) -> Option<WidgetKind> {
        self.selected
            .and_then(|id| self.board.get(id))
            .map(|w| w.kind)
    }

    /// Scheduler freshness + footer label for one widget.
    fn freshness_for(&self, widget_id: u64, kind: WidgetKind) -> (Freshness, String) {
        if self.demo {
            return match kind {
                WidgetKind::Weather => (Freshness::Static, "Demo · not fetched".into()),
                WidgetKind::Media => (Freshness::Static, "Demo · not read".into()),
                WidgetKind::Clock | WidgetKind::System => (Freshness::Fresh, "Live".into()),
                _ => (Freshness::Fresh, "Demo board".into()),
            };
        }
        match kind {
            WidgetKind::Weather => {
                let state = self.weather_state(widget_id);
                match &state {
                    WeatherState::Reading(r) => (
                        Freshness::Fresh,
                        r.freshness_label(crabby_widgets::now_unix()),
                    ),
                    WeatherState::Stale { reading, .. } => {
                        let label = reading.freshness_label(crabby_widgets::now_unix());
                        let label = if label.starts_with("Stale") {
                            label
                        } else {
                            format!("Stale · {label}")
                        };
                        (Freshness::Error, label)
                    }
                    WeatherState::Unavailable { .. } => (Freshness::Error, "Update failed".into()),
                    WeatherState::Loading { .. } => (Freshness::Stale, "Fetching…".into()),
                    WeatherState::NotConnected { .. } => (Freshness::Static, "No place set".into()),
                }
            }
            WidgetKind::Media => match &self.media_state {
                MediaState::Session(_) => (Freshness::Fresh, "Live · MPRIS".into()),
                MediaState::Loading => (Freshness::Stale, "Looking…".into()),
                MediaState::NotConnected { .. } => (Freshness::Static, "No session".into()),
            },
            _ => {
                let freshness = self
                    .scheduler
                    .freshness(widget_id, crabby_widgets::now_unix());
                let label = match freshness {
                    Freshness::Fresh if kind.refresh_interval_secs() == Some(1) => {
                        "Live".to_string()
                    }
                    other => other.label().to_string(),
                };
                (freshness, label)
            }
        }
    }

    fn click(&mut self, pt: Point) {
        let Some(id) = self.hits.hit(pt).map(str::to_string) else {
            if self.dialog == Dialog::None {
                self.selected = None;
            }
            self.focus = None;
            return;
        };
        self.activate(&id);
    }

    fn activate(&mut self, id: &str) {
        // Modal dialogs block the board underneath: hits for
        // covered cards/controls remain registered (drawn
        // before the dialog), so activation must refuse
        // anything that is not a dialog control.
        if self.dialog != Dialog::None
            && !matches!(
                id,
                "dialog-close" | "config-save" | "confirm-remove" | "todo-add"
            )
            && !id.starts_with("add:")
            && !id.starts_with("field:")
            && !id.starts_with("toggle:")
        {
            return;
        }
        if let Some(name) = id.strip_prefix("theme:") {
            if let Some(k) = chrome::theme_from_str(name) {
                self.kind = k;
                self.status = format!("{} theme", chrome::theme_name(k));
            }
            return;
        }
        match id {
            // Unscoped transport ids (kept for compatibility):
            // routed through the same capability-gated,
            // demo-guarded async command path as the
            // widget-scoped ids, instead of a synchronous
            // ungated send on the UI thread.
            "media-prev" | "media-play" | "media-next" => {
                let action = match id {
                    "media-prev" => TransportAction::Previous,
                    "media-next" => TransportAction::Next,
                    _ => TransportAction::PlayPause,
                };
                self.media_command(MediaCommand::from(action));
            }
            "edit-toggle" => {
                self.edit_mode = !self.edit_mode;
                self.status = if self.edit_mode {
                    "Edit mode: move, resize, configure or remove widgets; Add widget for more."
                        .into()
                } else {
                    "Edit mode off.".into()
                };
                return;
            }
            "add-open" => {
                self.dialog = Dialog::Add;
                self.focus = None;
                return;
            }
            "dialog-close" => {
                self.dialog = Dialog::None;
                self.focus = None;
                return;
            }
            "confirm-remove" => {
                if let Dialog::ConfirmRemove(wid) = self.dialog {
                    match self.board.remove(wid) {
                        Ok(removed) => {
                            self.status = format!("Removed {} widget.", removed.kind.title());
                            if self.selected == Some(wid) {
                                self.selected = self.board.widgets.first().map(|w| w.id);
                            }
                            self.persist();
                        }
                        Err(e) => self.status = e,
                    }
                }
                self.dialog = Dialog::None;
                return;
            }
            "config-save" => {
                self.save_draft();
                return;
            }
            "todo-add" => {
                let text = self.draft_todo.trim().to_string();
                if !text.is_empty() && self.draft.todos.len() < 24 {
                    self.draft.todos.push(TodoItem { text, done: false });
                    self.draft_todo.clear();
                    self.focus = Some(Field::Todo);
                } else if !text.is_empty() {
                    self.status = "To-do list is full (24); remove one first.".into();
                }
                return;
            }
            _ => {}
        }
        if let Some(kind_id) = id.strip_prefix("add:") {
            if let Some(kind) = WidgetKind::from_id(kind_id) {
                match self.board.add(kind) {
                    Ok(wid) => {
                        self.selected = Some(wid);
                        self.edit_mode = true;
                        self.status =
                            format!("Added {} widget at the end of the board.", kind.title());
                        self.persist();
                    }
                    Err(e) => self.status = e,
                }
                self.dialog = Dialog::None;
            }
            return;
        }
        if let Some(field) = id.strip_prefix("field:") {
            self.focus = match field {
                "title" => Some(Field::Title),
                "location" => Some(Field::Location),
                "note" => Some(Field::Note),
                "todo" => Some(Field::Todo),
                _ => None,
            };
            return;
        }
        if let Some(toggle) = id.strip_prefix("toggle:") {
            match toggle {
                "hour12" => self.draft.hour12 = !self.draft.hour12,
                "seconds" => self.draft.show_seconds = !self.draft.show_seconds,
                "celsius" => self.draft.units_celsius = !self.draft.units_celsius,
                _ => {}
            }
            self.focus = None;
            return;
        }
        // Progress-bar seek: "media-seekpos:<id>:<permille>".
        if let Some(rest) = id.strip_prefix("media-seekpos:") {
            if let Some((wid, permille)) = rest.split_once(':') {
                if let (Ok(wid), Ok(permille)) = (wid.parse::<u64>(), permille.parse::<u32>()) {
                    self.selected = Some(wid);
                    if let Some(session) = self.media_state.session() {
                        if let Some(dur) = session.duration_secs {
                            let target = dur * (permille.min(1000) as f64) / 1000.0;
                            self.media_command(MediaCommand::SetPosition(target));
                        }
                    }
                }
            }
            return;
        }
        // Widget-scoped actions: "<verb>:<id>".
        if let Some((verb, rest)) = id.split_once(':') {
            if verb == "todo-toggle" {
                if let Some((wid, idx)) = rest.split_once(':') {
                    if let (Ok(wid), Ok(idx)) = (wid.parse::<u64>(), idx.parse::<usize>()) {
                        if let Some(w) = self.board.get_mut(wid) {
                            if let Some(todo) = w.config.todos.get_mut(idx) {
                                todo.done = !todo.done;
                                let state = if todo.done { "done" } else { "reopened" };
                                self.status = format!("To-do {state}: {}", todo.text);
                            }
                        }
                        self.selected = Some(wid);
                        self.persist();
                    }
                }
                return;
            }
            let Ok(wid) = rest.parse::<u64>() else {
                return;
            };
            match verb {
                "card" => {
                    self.selected = Some(wid);
                    self.focus = None;
                }
                "w-move-left" | "w-move-right" => {
                    let delta = if verb == "w-move-left" { -1 } else { 1 };
                    match self.board.move_by(wid, delta) {
                        Ok(index) => {
                            self.selected = Some(wid);
                            self.status = format!("Widget moved to position {}.", index + 1);
                            self.persist();
                        }
                        Err(e) => self.status = e,
                    }
                }
                "w-size" => {
                    if let Some(w) = self.board.get(wid) {
                        let next = w.size.next();
                        let _ = self.board.resize(wid, next);
                        self.selected = Some(wid);
                        self.status = format!("Widget resized to {}.", next.label());
                        self.persist();
                    }
                }
                "w-duplicate" => match self.board.duplicate(wid) {
                    Ok(new_id) => {
                        self.selected = Some(new_id);
                        self.status = "Widget duplicated with its settings; board saved.".into();
                        self.persist();
                    }
                    Err(e) => self.status = e,
                },
                "w-remove" => {
                    self.dialog = Dialog::ConfirmRemove(wid);
                    self.focus = None;
                }
                "w-config" | "w-place" => self.open_configure(wid),
                "w-refresh" => {
                    self.selected = Some(wid);
                    if self.demo {
                        self.status =
                            "Demo board: weather is not fetched in demo/render mode.".into();
                    } else {
                        self.weather_forced.insert(wid);
                        self.scheduler.force_due(wid);
                        self.status = "Refreshing weather from Open-Meteo…".into();
                    }
                }
                "media-playpause" => {
                    self.selected = Some(wid);
                    self.media_command(MediaCommand::PlayPause);
                }
                "media-next" => {
                    self.selected = Some(wid);
                    self.media_command(MediaCommand::Next);
                }
                "media-prev" => {
                    self.selected = Some(wid);
                    self.media_command(MediaCommand::Previous);
                }
                "media-stop" => {
                    self.selected = Some(wid);
                    self.media_command(MediaCommand::Stop);
                }
                "media-seek-back" => {
                    self.selected = Some(wid);
                    self.media_command(MediaCommand::SeekBy(-10.0));
                }
                "media-seek-fwd" => {
                    self.selected = Some(wid);
                    self.media_command(MediaCommand::SeekBy(10.0));
                }
                "w-units" => {
                    if let Some(w) = self.board.get_mut(wid) {
                        w.config.units_celsius = !w.config.units_celsius;
                        self.status = format!(
                            "Weather units: {}.",
                            if w.config.units_celsius {
                                "Celsius"
                            } else {
                                "Fahrenheit"
                            }
                        );
                    }
                    self.selected = Some(wid);
                    self.persist();
                }
                "cal-prev" => {
                    // Clamp to +-100 years: repeated clicks
                    // must not overflow i32.
                    self.calendar_month_offset = self
                        .calendar_month_offset
                        .saturating_sub(1)
                        .clamp(-1200, 1200);
                    self.selected = Some(wid);
                }
                "cal-next" => {
                    self.calendar_month_offset = self
                        .calendar_month_offset
                        .saturating_add(1)
                        .clamp(-1200, 1200);
                    self.selected = Some(wid);
                }
                "cal-today" => {
                    self.calendar_month_offset = 0;
                    self.selected = Some(wid);
                }
                _ => {}
            }
        }
    }

    fn open_configure(&mut self, wid: u64) {
        if let Some(w) = self.board.get(wid) {
            self.draft = w.config.clone();
            self.draft_todo.clear();
            self.selected = Some(wid);
            self.dialog = Dialog::Configure(wid);
            self.focus = Some(Field::Title);
        }
    }

    fn save_draft(&mut self) {
        if let Dialog::Configure(wid) = self.dialog {
            // A typed-but-not-added to-do is kept, not dropped.
            let pending = self.draft_todo.trim().to_string();
            let pending_dropped = !pending.is_empty() && self.draft.todos.len() >= 24;
            if !pending.is_empty() && self.draft.todos.len() < 24 {
                self.draft.todos.push(TodoItem {
                    text: pending,
                    done: false,
                });
                self.draft_todo.clear();
            }
            let is_weather = self
                .board
                .get(wid)
                .is_some_and(|w| w.kind == WidgetKind::Weather);
            match self.board.configure(wid, self.draft.clone()) {
                Ok(_) => {
                    self.status = if pending_dropped {
                        "Widget configuration saved; pending to-do dropped (list full, 24).".into()
                    } else {
                        "Widget configuration saved.".into()
                    };
                    if is_weather && !self.demo {
                        // New place: drop the old reading and
                        // fetch now instead of in 30 minutes.
                        self.weather_states.remove(&wid);
                        self.weather_forced.insert(wid);
                        self.scheduler.force_due(wid);
                    }
                    self.persist();
                }
                Err(e) => self.status = e,
            }
        }
        self.dialog = Dialog::None;
        self.focus = None;
    }

    fn type_text(&mut self, s: &str) {
        let Some(field) = self.focus else { return };
        // Per-field model caps while typing: a single 280
        // cap let title/location/to-do text be silently
        // truncated by configure on save. Count once and
        // stop at the cap: recounting per input char made
        // a hostile paste quadratic, and scanning past the
        // cap is unbounded work for no effect.
        let (target, cap) = match field {
            Field::Title => (&mut self.draft.title, MAX_TITLE_CHARS),
            Field::Location => (&mut self.draft.location, MAX_LOCATION_CHARS),
            Field::Note => (&mut self.draft.note, MAX_NOTE_CHARS),
            Field::Todo => (&mut self.draft_todo, MAX_TODO_CHARS),
        };
        let mut count = target.chars().take(cap).count();
        if count >= cap {
            return;
        }
        for c in s.chars() {
            if c.is_control() {
                continue;
            }
            target.push(c);
            count += 1;
            if count >= cap {
                break;
            }
        }
    }

    fn backspace(&mut self) {
        let Some(field) = self.focus else { return };
        match field {
            Field::Title => {
                self.draft.title.pop();
            }
            Field::Location => {
                self.draft.location.pop();
            }
            Field::Note => {
                self.draft.note.pop();
            }
            Field::Todo => {
                self.draft_todo.pop();
            }
        }
    }
}

/// Demo board: starter layout, seeded notes/to-dos and a
/// weather place, all labelled demo in the window. System,
/// battery and network cards still show live readouts;
/// weather/media are labelled not-fetched/not-read and no
/// network or D-Bus call is made.
fn seed_demo(board: &mut Board) {
    for w in &mut board.widgets {
        match w.kind {
            WidgetKind::Notes => {
                w.config.note = "Board review before the suite demo.".into();
                w.config.todos = vec![
                    TodoItem {
                        text: "Check widget board in all themes".into(),
                        done: true,
                    },
                    TodoItem {
                        text: "Check Open-Meteo weather".into(),
                        done: false,
                    },
                    TodoItem {
                        text: "Play something via MPRIS".into(),
                        done: false,
                    },
                ];
            }
            WidgetKind::Weather => {
                w.config.location = "Bethlehem, PA".into();
                w.config.units_celsius = false;
            }
            _ => {}
        }
    }
}

// ---------- drawing ----------

fn draw(app: &mut App, text: &Text, fb: &mut Framebuffer, w: f32, h: f32, scale: f32) {
    let pal = widgets_palette(app.kind);
    app.hits.clear();
    let mut p = Painter::new(fb);
    p.set_scale(scale);
    // Teal-glass background: AppPalette gradient, with teal/
    // crab glows under the translucent Glass cards.
    p.rounded_rect_gradient(Rect::new(0.0, 0.0, w, h), 0.0, pal.bg_top, pal.bg_bottom);
    if app.kind == ThemeKind::Glass {
        p.circle(
            Point::new(w * 0.86, h * 0.10),
            190.0,
            pal.info.with_alpha(16),
        );
        p.circle(Point::new(w * 0.06, h * 0.94), 150.0, CRAB.with_alpha(12));
    }
    draw_header(app, text, &mut p, w, &pal);
    draw_command_row(app, text, &mut p, w, &pal);

    let area = board_area(w, h);
    let layout = app.board.layout(BOARD_COLUMNS);
    let rows = layout
        .iter()
        .map(|pl| pl.row + pl.row_span)
        .max()
        .unwrap_or(0);
    let content_h = rows as f32 * ROW_H + rows.saturating_sub(1) as f32 * GAP;
    let max_scroll = (content_h - area.height()).max(0.0);
    app.scroll = app.scroll.clamp(0.0, max_scroll);
    let col_w = (area.width() - GAP * (BOARD_COLUMNS - 1) as f32) / BOARD_COLUMNS as f32;

    if app.board.widgets.is_empty() {
        let msg = text.fit(
            "The board is empty. Use Add widget to place your first widget.",
            15.0,
            (area.width() - 32.0).max(0.0),
        );
        text.draw_center(
            &mut p,
            &msg,
            area.center().x,
            area.y() + area.height() / 2.0,
            15.0,
            pal.muted,
            false,
        );
    }

    let board_hit_mark = app.hits.mark();
    p.push_clip(area);
    for placement in &layout {
        let Some(widget) = app.board.get(placement.id).cloned() else {
            continue;
        };
        let rect = Rect::new(
            area.x() + placement.col as f32 * (col_w + GAP),
            area.y() + placement.row as f32 * (ROW_H + GAP) - app.scroll,
            col_w * placement.col_span as f32 + GAP * (placement.col_span - 1) as f32,
            ROW_H * placement.row_span as f32 + GAP * (placement.row_span - 1) as f32,
        );
        if rect.y() + rect.height() < area.y() || rect.y() > area.y() + area.height() {
            continue;
        }
        let weather = app.weather_state(widget.id);
        let media = app.media_state();
        let (freshness, freshness_label) = app.freshness_for(widget.id, widget.kind);
        let ctx = view::CardCtx {
            now_unix: app.now_unix(),
            offset_min: app.offset_min,
            offset_label: app.offset_source.label().to_string(),
            snapshot: &app.snapshot,
            cpu_percent: app.cpu_percent,
            weather: &weather,
            media: &media,
            demo: app.demo,
            freshness,
            freshness_label,
            calendar_month_offset: app.calendar_month_offset,
            suite: &app.suite,
            edit_mode: app.edit_mode,
            selected: app.selected == Some(widget.id),
            hover: app.hover,
        };
        view::draw_card(
            text,
            &mut p,
            rect,
            &widget,
            &ctx,
            app.kind,
            &pal,
            &mut app.hits,
        );
    }
    p.pop_clip();
    // Card hits are clipped to the board area exactly like
    // their drawing; title/toolbar hits (pushed earlier) and
    // dialog hits (pushed later) are unaffected.
    app.hits.clip_from(board_hit_mark, area);
    if max_scroll > 0.0 {
        // Scrollbar thumb just right of the (capped) board.
        let sx = (area.right() + 5.0).min(w - 9.0).max(0.0);
        let track = Rect::new(sx, area.y(), 4.0, area.height());
        p.rounded_rect(track, 2.0, pal.border.with_alpha(120));
        let thumb_h = (area.height() * area.height() / content_h)
            .max(36.0)
            .min(area.height());
        let thumb_y = area.y() + (area.height() - thumb_h) * (app.scroll / max_scroll);
        p.rounded_rect(
            Rect::new(sx, thumb_y, 4.0, thumb_h),
            2.0,
            pal.info.with_alpha(190),
        );
    }

    match app.dialog {
        Dialog::None => {}
        Dialog::Add => draw_add_dialog(app, text, &mut p, w, h, &pal),
        Dialog::Configure(wid) => draw_configure_dialog(app, text, &mut p, w, h, wid, &pal),
        Dialog::ConfirmRemove(wid) => draw_confirm_dialog(app, text, &mut p, w, h, wid, &pal),
    }

    let right = if app.demo {
        "Demo board · live system readout"
    } else if app.store_path.is_some() {
        "Board saved to store file"
    } else {
        "Not saved this session"
    };
    draw_status_pill(app, text, &mut p, w, h, right, &pal);
}

/// Command-pill header: navy-teal chrome gradient, small
/// crab logo tile, title/subtitle, and the Light/Dark/Glass
/// segmented control. Hit ids/roles match the old shared
/// titlebar exactly (`theme:light|dark|glass`, RadioButton,
/// selected/checked, group "Theme") and register first, as
/// before, so hit/Tab order is unchanged.
fn draw_header(app: &mut App, text: &Text, p: &mut Painter, w: f32, pal: &Pal) {
    p.rounded_rect_gradient(
        Rect::new(0.0, 0.0, w, HEADER_H),
        0.0,
        pal.chrome,
        pal.chrome_bottom,
    );
    p.fill_rect(
        Rect::new(0.0, HEADER_H - 1.0, w, 1.0),
        pal.info.with_alpha(90),
    );
    let tile = Rect::new(BOARD_PAD, (HEADER_H - 34.0) / 2.0, 34.0, 34.0);
    p.rounded_rect(tile, 9.0, pal.accent);
    chrome::crab_mark(
        p,
        Point::new(tile.center().x, tile.center().y + 1.0),
        9.5,
        Color::WHITE,
    );
    let segs = theme_segment_rects(w, HEADER_H, BOARD_PAD);
    let title_x = tile.right() + 12.0;
    let title_max = (segs[0].x() - title_x - 18.0).max(0.0);
    text.draw_bold(
        p,
        &text.fit("Crabby Widgets", 17.0, title_max),
        title_x,
        HEADER_H / 2.0 - 3.0,
        17.0,
        pal.on_chrome,
    );
    text.draw(
        p,
        &text.fit(
            "Widget board: clock, calendar, weather, system and more",
            11.5,
            title_max,
        ),
        title_x,
        HEADER_H / 2.0 + 14.0,
        11.5,
        pal.on_chrome_muted,
    );
    let track = Rect::new(
        segs[0].x() - 3.0,
        segs[0].y() - 3.0,
        segs[2].right() - segs[0].x() + 6.0,
        segs[0].height() + 6.0,
    );
    p.rounded_rect(track, track.height() / 2.0, Color::WHITE.with_alpha(10));
    p.border(
        track,
        track.height() / 2.0,
        1.0,
        Color::WHITE.with_alpha(28),
    );
    for (r, (label, kind)) in segs.iter().zip([
        ("Light", ThemeKind::Light),
        ("Dark", ThemeKind::Dark),
        ("Glass", ThemeKind::Glass),
    ]) {
        let active = app.kind == kind;
        if active {
            p.rounded_rect(*r, r.height() / 2.0, pal.accent);
        } else if r.contains(app.hover) {
            p.rounded_rect(*r, r.height() / 2.0, Color::WHITE.with_alpha(30));
        }
        text.draw_center(
            p,
            label,
            r.center().x,
            r.center().y + 4.5,
            12.5,
            if active {
                pal.on_accent
            } else {
                pal.on_chrome_muted
            },
            active,
        );
        app.hits.push_semantic(
            *r,
            format!("theme:{}", label.to_ascii_lowercase()),
            HitMeta::button(format!("{label} theme"))
                .role(ui::Role::RadioButton)
                .selected(active)
                .checked(active)
                .group("Theme"),
        );
    }
}

/// One command pill on the content surface: coral when
/// active, glass card at rest, teal wash on hover. Label
/// fitted, never spilled.
fn command_pill(
    text: &Text,
    p: &mut Painter,
    r: Rect,
    label: &str,
    active: bool,
    hover: bool,
    pal: &Pal,
) {
    let rad = r.height() / 2.0;
    if active {
        p.rounded_rect(r, rad, pal.accent);
    } else {
        p.rounded_rect(r, rad, if hover { pal.hover } else { pal.card });
        p.border(
            r,
            rad,
            1.0,
            if hover {
                pal.info.with_alpha(150)
            } else {
                pal.border
            },
        );
    }
    let fitted = text.fit(label, 13.5, (r.width() - 20.0).max(0.0));
    text.draw_center(
        p,
        &fitted,
        r.center().x,
        r.center().y + 4.5,
        13.5,
        if active { pal.on_accent } else { pal.ink },
        active,
    );
}

/// Floating status pill over the background at the bottom:
/// teal dot + status left, board-source note right, both
/// fitted inside the pill. No hit regions (as the old
/// status bar), so focus order is unchanged.
fn draw_status_pill(
    app: &App,
    text: &Text,
    p: &mut Painter,
    w: f32,
    h: f32,
    right: &str,
    pal: &Pal,
) {
    let size = 12.0;
    let desired = text.width(&app.status, size) + text.width(right, size) + 84.0;
    let pill = status_pill_rect(w, h, desired);
    let pill_w = pill.width();
    p.shadow(
        pill,
        pill.height() / 2.0,
        Point::new(0.0, 3.0),
        10.0,
        pal.shadow,
    );
    // Opaque chrome fill: the pill floats over the board's
    // lower edge but status text must stay readable in Glass.
    p.rounded_rect(
        pill,
        pill.height() / 2.0,
        pal.chrome_bottom.blend_over(pal.bg_bottom.with_alpha(255)),
    );
    p.border(pill, pill.height() / 2.0, 1.0, pal.info.with_alpha(80));
    p.circle(Point::new(pill.x() + 18.0, pill.center().y), 3.5, pal.info);
    let baseline = pill.center().y + 4.0;
    let right_fit = text.fit(right, size, (pill_w - 240.0).max(0.0));
    let right_w = text.width(&right_fit, size);
    let left_fit = text.fit(&app.status, size, (pill_w - right_w - 76.0).max(0.0));
    text.draw(p, &left_fit, pill.x() + 30.0, baseline, size, pal.on_chrome);
    text.draw_right(
        p,
        &right_fit,
        pill.right() - 18.0,
        baseline,
        size,
        pal.on_chrome_muted,
        false,
    );
}

/// Command-pill row under the header: Edit/Add pills
/// (hit ids `edit-toggle`/`add-open`, plain hits as before,
/// registered after the theme segments and before the
/// cards), board counts fitted to the space left, and the
/// demo pill at the column's right edge.
fn draw_command_row(app: &mut App, text: &Text, p: &mut Painter, w: f32, pal: &Pal) {
    let [edit_r, add_r] = command_pill_rects(w);
    command_pill(
        text,
        p,
        edit_r,
        if app.edit_mode {
            "Done editing"
        } else {
            "Edit board"
        },
        app.edit_mode,
        edit_r.contains(app.hover),
        pal,
    );
    app.hits.push(edit_r, "edit-toggle");
    command_pill(
        text,
        p,
        add_r,
        "Add widget",
        false,
        add_r.contains(app.hover),
        pal,
    );
    app.hits.push(add_r, "add-open");
    let (col_x, col_w) = content_column(w);
    let col_right = col_x + col_w;
    let demo_w = if app.demo {
        text.width("DEMO BOARD", 11.0) + 18.0
    } else {
        0.0
    };
    let text_x = add_r.right() + 16.0;
    let text_max = (col_right - demo_w - 12.0 - text_x).max(0.0);
    let y = edit_r.y() + 22.0;
    let count = format!(
        "{} widgets · {} columns",
        app.board.widgets.len(),
        BOARD_COLUMNS
    );
    let count_fit = text.fit(&count, 12.5, text_max);
    text.draw(p, &count_fit, text_x, y, 12.5, pal.muted);
    let live = app
        .board
        .widgets
        .iter()
        .filter(|wd| wd.kind.refresh_interval_secs().is_some())
        .count();
    let sources = format!("{live} data sources · layout saved per board");
    let sources_x = text_x + text.width(&count_fit, 12.5) + 18.0;
    let sources_max = (col_right - demo_w - 12.0 - sources_x).max(0.0);
    // Only when it fits whole: a clipped fragment of the
    // secondary note reads as a layout bug on narrow windows.
    if text.width(&sources, 12.5) <= sources_max {
        text.draw(p, &sources, sources_x, y, 12.5, pal.faint);
    }
    if app.demo {
        let r = Rect::new(col_right - demo_w, edit_r.y() + 6.0, demo_w, 22.0);
        p.rounded_rect(r, 11.0, pal.accent_soft);
        p.border(r, 11.0, 1.0, CRAB.with_alpha(140));
        text.draw_center(
            p,
            "DEMO BOARD",
            r.center().x,
            r.y() + 15.0,
            11.0,
            pal.accent_ink,
            true,
        );
    }
}

/// Dimmed backdrop + opaque dialog panel (dialogs stay opaque
/// in every theme, Glass included).
fn dialog_panel(p: &mut Painter, w: f32, h: f32, dw: f32, dh: f32, pal: &Pal) -> Rect {
    p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::BLACK.with_alpha(96));
    let r = Rect::new((w - dw) / 2.0, (h - dh) / 2.0, dw, dh);
    p.shadow(r, 16.0, Point::new(0.0, 5.0), 14.0, pal.shadow);
    p.rounded_rect(r, 16.0, pal.paper);
    p.border(r, 16.0, 1.2, pal.info.with_alpha(120));
    r
}

fn draw_add_dialog(app: &mut App, text: &Text, p: &mut Painter, w: f32, h: f32, pal: &Pal) {
    let (dw, dh) = (
        640.0f32.min((w - 32.0).max(0.0)),
        592.0f32.min((h - 32.0).max(0.0)),
    );
    let r = dialog_panel(p, w, h, dw, dh, pal);
    chrome::heading(text, p, "Add a widget", r.x() + 22.0, r.y() + 36.0, pal);
    let sub = text.fit(
        "Data sources are labelled honestly; unavailable says why.",
        12.5,
        (dw - 44.0).max(0.0),
    );
    text.draw(p, &sub, r.x() + 22.0, r.y() + 58.0, 12.5, pal.muted);
    // Rows compress on short windows so all kinds + Close
    // stay inside the panel instead of spilling past it.
    let rows_top = 72.0;
    let avail = (dh - rows_top - 60.0).max(0.0);
    let step = (avail / WidgetKind::ALL.len() as f32).min(58.0);
    let row_h = (step - 4.0).max(24.0);
    let mut y = r.y() + rows_top;
    for kind in WidgetKind::ALL {
        let row = Rect::new(r.x() + 16.0, y, dw - 32.0, row_h);
        chrome::list_row(p, row, pal, row.contains(app.hover), false);
        view::draw_icon(
            p,
            kind,
            Point::new(row.x() + 24.0, row.y() + row_h / 2.0),
            pal.info,
            pal,
        );
        text.draw_bold(
            p,
            kind.title(),
            row.x() + 48.0,
            row.y()
                + if row_h >= 44.0 {
                    23.0
                } else {
                    row_h / 2.0 + 5.0
                },
            14.0,
            pal.ink,
        );
        if row_h >= 44.0 {
            let desc = text.fit(kind.description(), 12.0, (dw - 220.0).max(0.0));
            text.draw(p, &desc, row.x() + 48.0, row.y() + 42.0, 12.0, pal.muted);
        }
        let source = text.fit(kind.data_source(), 11.0, (dw - 340.0).clamp(0.0, 170.0));
        text.draw_right(
            p,
            &source,
            row.x() + dw - 128.0,
            row.y() + 23.0,
            11.0,
            pal.faint,
            false,
        );
        let add_r = Rect::new(
            row.x() + dw - 116.0,
            row.y() + (row_h - 32.0).max(0.0) / 2.0,
            72.0,
            32.0_f32.min(row_h),
        );
        chrome::button(
            text,
            p,
            add_r,
            "Add",
            Btn::Accent,
            pal,
            add_r.contains(app.hover),
            13.0,
        );
        app.hits.push(add_r, format!("add:{}", kind.id()));
        y += step;
    }
    let close_r = Rect::new(r.x() + dw - 122.0, r.y() + dh - 52.0, 100.0, 36.0);
    chrome::button(
        text,
        p,
        close_r,
        "Close",
        Btn::Normal,
        pal,
        close_r.contains(app.hover),
        13.5,
    );
    app.hits.push(close_r, "dialog-close");
}

fn field_row(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    r: Rect,
    label: &str,
    value: &str,
    placeholder: &str,
    field: Field,
    id: &str,
    pal: &Pal,
) {
    text.draw(p, label, r.x(), r.y() + 14.0, 12.5, pal.muted);
    let field_r = Rect::new(r.x(), r.y() + 20.0, r.width(), 38.0);
    let focused = app.focus == Some(field);
    p.rounded_rect(field_r, 9.0, pal.field);
    p.border(
        field_r,
        9.0,
        if focused { 1.8 } else { 1.0 },
        if focused { pal.info } else { pal.border },
    );
    let shown = if value.is_empty() { placeholder } else { value };
    let shown = text.fit(shown, 14.0, r.width() - 52.0);
    text.draw(
        p,
        &shown,
        field_r.x() + 12.0,
        field_r.y() + 24.0,
        14.0,
        if value.is_empty() { pal.faint } else { pal.ink },
    );
    if focused {
        let cx = field_r.x() + 14.0 + text.width(&shown, 14.0);
        p.fill_rect(Rect::new(cx, field_r.y() + 9.0, 2.0, 20.0), pal.info);
    }
    app.hits.push(field_r, id);
}

fn toggle_row(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    r: Rect,
    label: &str,
    on_label: &str,
    off_label: &str,
    on: bool,
    id: &str,
    pal: &Pal,
) {
    text.draw(p, label, r.x(), r.y() + 20.0, 13.0, pal.ink);
    let bw = 112.0;
    for (i, (label2, active)) in [(on_label, on), (off_label, !on)].iter().enumerate() {
        let br = Rect::new(
            r.x() + r.width() - bw * 2.0 - 6.0 + i as f32 * (bw + 6.0),
            r.y(),
            bw,
            30.0,
        );
        chrome::button(
            text,
            p,
            br,
            label2,
            if *active { Btn::Accent } else { Btn::Normal },
            pal,
            br.contains(app.hover),
            12.5,
        );
        if !active {
            app.hits.push(br, id);
        }
    }
}

fn draw_configure_dialog(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    w: f32,
    h: f32,
    wid: u64,
    pal: &Pal,
) {
    let Some(widget) = app.board.get(wid).cloned() else {
        return;
    };
    let dh: f32 = match widget.kind {
        WidgetKind::Notes => 500.0,
        WidgetKind::Clock => 450.0,
        WidgetKind::Weather => 440.0,
        _ => 390.0,
    };
    let (dw, dh) = (
        560.0f32.min((w - 32.0).max(0.0)),
        dh.min((h - 32.0).max(0.0)),
    );
    let r = dialog_panel(p, w, h, dw, dh, pal);
    chrome::heading(
        text,
        p,
        &format!("Configure {}", widget.kind.title()),
        r.x() + 22.0,
        r.y() + 36.0,
        pal,
    );
    let source = text.fit(widget.kind.data_source(), 12.0, dw - 44.0);
    text.draw(p, &source, r.x() + 22.0, r.y() + 58.0, 12.0, pal.muted);

    let inner = Rect::new(r.x() + 22.0, r.y() + 76.0, dw - 44.0, dh - 160.0);
    let mut y = inner.y();
    let draft = app.draft.clone();
    field_row(
        app,
        text,
        p,
        Rect::new(inner.x(), y, inner.width(), 58.0),
        "Card title (blank = default)",
        &draft.title,
        widget.kind.title(),
        Field::Title,
        "field:title",
        pal,
    );
    y += 72.0;
    match widget.kind {
        WidgetKind::Clock => {
            toggle_row(
                app,
                text,
                p,
                Rect::new(inner.x(), y, inner.width(), 30.0),
                "Time format",
                "12-hour",
                "24-hour",
                draft.hour12,
                "toggle:hour12",
                pal,
            );
            y += 44.0;
            toggle_row(
                app,
                text,
                p,
                Rect::new(inner.x(), y, inner.width(), 30.0),
                "Seconds",
                "Show",
                "Hide",
                draft.show_seconds,
                "toggle:seconds",
                pal,
            );
            y += 44.0;
            let note = format!(
                "Offset {} ({}). Fixed offset: daylight saving is not applied.",
                crabby_widgets::format_offset(app.offset_min),
                app.offset_source.label()
            );
            for line in text.wrap(&note, 12.0, inner.width(), 2) {
                text.draw(p, &line, inner.x(), y + 14.0, 12.0, pal.muted);
                y += 17.0;
            }
        }
        WidgetKind::Weather => {
            field_row(
                app,
                text,
                p,
                Rect::new(inner.x(), y, inner.width(), 58.0),
                "Place",
                &draft.location,
                "City, region",
                Field::Location,
                "field:location",
                pal,
            );
            y += 72.0;
            toggle_row(
                app,
                text,
                p,
                Rect::new(inner.x(), y, inner.width(), 30.0),
                "Units",
                "Celsius",
                "Fahrenheit",
                draft.units_celsius,
                "toggle:celsius",
                pal,
            );
            y += 52.0;
            for line in text.wrap(
                "Current conditions come from Open-Meteo (no API key): \
                 the place is geocoded, then temperature, condition, \
                 humidity and wind refresh every 30 minutes. A failed \
                 refresh shows the cached reading labelled stale.",
                12.0,
                inner.width(),
                4,
            ) {
                text.draw(p, &line, inner.x(), y + 14.0, 12.0, pal.muted);
                y += 17.0;
            }
        }
        WidgetKind::Notes => {
            field_row(
                app,
                text,
                p,
                Rect::new(inner.x(), y, inner.width(), 58.0),
                "Note",
                &draft.note,
                "A short note for this card",
                Field::Note,
                "field:note",
                pal,
            );
            y += 72.0;
            // To-do entry + add button.
            let todo_value = app.draft_todo.clone();
            field_row(
                app,
                text,
                p,
                Rect::new(inner.x(), y, inner.width() - 104.0, 58.0),
                "New to-do",
                &todo_value,
                "What needs doing?",
                Field::Todo,
                "field:todo",
                pal,
            );
            let add_r = Rect::new(inner.x() + inner.width() - 92.0, y + 20.0, 92.0, 38.0);
            chrome::button(
                text,
                p,
                add_r,
                "Add to-do",
                Btn::Normal,
                pal,
                add_r.contains(app.hover),
                12.5,
            );
            app.hits.push(add_r, "todo-add");
            y += 74.0;
            let summary = format!(
                "{} to-dos on this card ({} done). Tick them on the board.",
                draft.todos.len(),
                draft.todos.iter().filter(|t| t.done).count()
            );
            text.draw(p, &summary, inner.x(), y + 14.0, 12.0, pal.muted);
        }
        WidgetKind::Media => {
            for line in text.wrap(
                "Now-playing comes from MPRIS players on the D-Bus \
                 session bus (Linux), polled every 2 seconds; transport \
                 controls follow each player's advertised capabilities. \
                 Keys with the card selected: Space play/pause, Left/Right \
                 seek 10s, n next, p previous, s stop. Windows SMTC and \
                 macOS MediaRemote are not implemented.",
                12.0,
                inner.width(),
                6,
            ) {
                text.draw(p, &line, inner.x(), y + 14.0, 12.0, pal.muted);
                y += 17.0;
            }
        }
        _ => {
            let note = match widget.kind {
                WidgetKind::System => {
                    "Read live from /proc on Linux (CPU, memory, load, uptime). \
                     Nothing to configure yet."
                }
                WidgetKind::Battery => {
                    "Read live from /sys/class/power_supply on Linux. \
                     Nothing to configure yet."
                }
                WidgetKind::Network => {
                    "Read live from /proc/net/dev on Linux; totals since boot. \
                     Nothing to configure yet."
                }
                _ => "Nothing to configure yet.",
            };
            for line in text.wrap(note, 12.0, inner.width(), 3) {
                text.draw(p, &line, inner.x(), y + 14.0, 12.0, pal.muted);
                y += 17.0;
            }
        }
    }

    let save_r = Rect::new(r.x() + dw - 242.0, r.y() + dh - 58.0, 104.0, 38.0);
    chrome::button(
        text,
        p,
        save_r,
        "Save",
        Btn::Accent,
        pal,
        save_r.contains(app.hover),
        14.0,
    );
    app.hits.push(save_r, "config-save");
    let cancel_r = Rect::new(r.x() + dw - 126.0, r.y() + dh - 58.0, 104.0, 38.0);
    chrome::button(
        text,
        p,
        cancel_r,
        "Cancel",
        Btn::Normal,
        pal,
        cancel_r.contains(app.hover),
        14.0,
    );
    app.hits.push(cancel_r, "dialog-close");
}

fn draw_confirm_dialog(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    w: f32,
    h: f32,
    wid: u64,
    pal: &Pal,
) {
    let (dw, dh) = (
        480.0f32.min((w - 32.0).max(0.0)),
        220.0f32.min((h - 32.0).max(0.0)),
    );
    let r = dialog_panel(p, w, h, dw, dh, pal);
    let title = app
        .board
        .get(wid)
        .map(|widget| widget.display_title().to_string())
        .unwrap_or_else(|| "widget".into());
    chrome::heading(text, p, "Remove widget?", r.x() + 22.0, r.y() + 38.0, pal);
    let body = format!(
        "Remove the {title} widget from the board? Its configuration \
         (including any notes and to-dos) goes with it. You can add \
         a fresh one from Add widget."
    );
    for (i, line) in text.wrap(&body, 13.0, dw - 44.0, 4).iter().enumerate() {
        text.draw(
            p,
            line,
            r.x() + 22.0,
            r.y() + 68.0 + i as f32 * 18.0,
            13.0,
            pal.muted,
        );
    }
    let remove_r = Rect::new(r.x() + dw - 242.0, r.y() + dh - 58.0, 104.0, 38.0);
    chrome::button(
        text,
        p,
        remove_r,
        "Remove",
        Btn::Danger,
        pal,
        remove_r.contains(app.hover),
        14.0,
    );
    app.hits.push(remove_r, "confirm-remove");
    let cancel_r = Rect::new(r.x() + dw - 126.0, r.y() + dh - 58.0, 104.0, 38.0);
    chrome::button(
        text,
        p,
        cancel_r,
        "Cancel",
        Btn::Normal,
        pal,
        cancel_r.contains(app.hover),
        14.0,
    );
    app.hits.push(cancel_r, "dialog-close");
}

/// Drive the frozen demo board into a named screenshot state.
/// Unknown names leave the demo untouched. Each state goes
/// through the same fields/actions the window uses, so the
/// render cannot show a state the app cannot reach. The
/// board / edit / add / weather-configure / remove-confirm
/// states already have gallery shots under `shell/widgets`;
/// these are the uncovered ones.
fn apply_render_state(app: &mut App, state: Option<&str>) {
    match state {
        Some("empty") => {
            // Remove every widget through the model, the same
            // path the remove confirmation ends in.
            let ids: Vec<u64> = app.board.widgets.iter().map(|w| w.id).collect();
            for id in ids {
                let _ = app.board.remove(id);
            }
            app.selected = None;
            app.dialog = Dialog::None;
            app.focus = None;
            app.edit_mode = false;
            app.status = "The board is empty. Add widget places your first widget.".into();
        }
        Some("calendar-next-month") => {
            if let Some(id) = app
                .board
                .widgets
                .iter()
                .find(|w| w.kind == WidgetKind::Calendar)
                .map(|w| w.id)
            {
                app.activate(&format!("cal-next:{id}"));
            }
            app.status = "Calendar showing next month; Today returns to the current month.".into();
        }
        Some("configure-notes") => {
            if let Some(id) = app
                .board
                .widgets
                .iter()
                .find(|w| w.kind == WidgetKind::Notes)
                .map(|w| w.id)
            {
                app.open_configure(id);
                // A typed-but-not-added to-do, focused, as a
                // user mid-entry would leave it.
                app.focus = Some(Field::Todo);
                app.type_text("Review the widget gallery");
            }
            app.status = "Configuring Notes and to-do: note, to-dos and card title.".into();
        }
        _ => {}
    }
}

// ---------- args + main ----------

struct Args {
    theme: Option<ThemeKind>,
    render: Option<String>,
    demo: bool,
    help: bool,
    edit: bool,
    view: Option<String>,
    store: Option<PathBuf>,
    session_only: bool,
    notes_store: Option<PathBuf>,
    clock_store: Option<PathBuf>,
    calendar_ics: Option<PathBuf>,
    offset_min: Option<i32>,
    now: Option<i64>,
}

fn parse_args(args: Vec<String>) -> Result<Args, String> {
    let mut a = Args {
        theme: None,
        render: None,
        demo: false,
        help: false,
        edit: false,
        view: None,
        store: None,
        session_only: false,
        notes_store: None,
        clock_store: None,
        calendar_ics: None,
        offset_min: None,
        now: None,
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
        foundation::text::reject_duplicate(seen, name)
    }
    while let Some(arg) = it.next() {
        count += 1;
        let (key, inline) = match arg.split_once('=') {
            Some((k, v)) => (k.to_string(), Some(v.to_string())),
            None => (arg.clone(), None),
        };
        // `neg` allows a following negative number (offset/now).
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
            "--edit" => {
                flag(&inline, "--edit")?;
                dup(a.edit, "--edit")?;
                a.edit = true;
            }
            "--session-only" => {
                flag(&inline, "--session-only")?;
                dup(a.session_only, "--session-only")?;
                a.session_only = true;
            }
            "--theme" => {
                dup(a.theme.is_some(), "--theme")?;
                let v = value(&mut it, "--theme", false)?;
                a.theme = Some(
                    chrome::theme_from_str(&v)
                        .ok_or_else(|| format!("unknown theme {v:?} (light|dark|glass)"))?,
                );
            }
            "--render" => {
                dup(a.render.is_some(), "--render")?;
                a.render = Some(value(&mut it, "--render", false)?);
            }
            "--view" => {
                dup(a.view.is_some(), "--view")?;
                let v = value(&mut it, "--view", false)?;
                match v.as_str() {
                    "board" | "add" | "configure" | "confirm" => a.view = Some(v),
                    _ => return Err(format!("unknown view {v:?}")),
                }
            }
            "--store" => {
                dup(a.store.is_some(), "--store")?;
                a.store = Some(PathBuf::from(value(&mut it, "--store", false)?));
            }
            "--notes-store" => {
                dup(a.notes_store.is_some(), "--notes-store")?;
                a.notes_store = Some(PathBuf::from(value(&mut it, "--notes-store", false)?));
            }
            "--clock-store" => {
                dup(a.clock_store.is_some(), "--clock-store")?;
                a.clock_store = Some(PathBuf::from(value(&mut it, "--clock-store", false)?));
            }
            "--calendar-ics" => {
                dup(a.calendar_ics.is_some(), "--calendar-ics")?;
                a.calendar_ics = Some(PathBuf::from(value(&mut it, "--calendar-ics", false)?));
            }
            "--offset-min" => {
                dup(a.offset_min.is_some(), "--offset-min")?;
                let v = value(&mut it, "--offset-min", true)?;
                let n: i32 = v
                    .parse()
                    .map_err(|_| format!("--offset-min needs minutes, got {v:?}"))?;
                if !(-840..=840).contains(&n) {
                    return Err(format!("--offset-min out of range -840..=840, got {n}"));
                }
                a.offset_min = Some(n);
            }
            "--now" => {
                dup(a.now.is_some(), "--now")?;
                let v = value(&mut it, "--now", true)?;
                let n: i64 = v
                    .parse()
                    .map_err(|_| format!("--now needs Unix seconds, got {v:?}"))?;
                if !(0..=253_402_300_799).contains(&n) {
                    return Err(format!("--now out of range 0..=253402300799, got {n}"));
                }
                a.now = Some(n);
            }
            other => return Err(format!("unknown argument {other:?} (try --help)")),
        }
    }
    if a.help && count > 1 {
        return Err("--help cannot be combined with other arguments".into());
    }
    Ok(a)
}

fn utf8_args<I: Iterator<Item = std::ffi::OsString>>(args: I) -> Result<Vec<String>, String> {
    args.map(|a| {
        a.into_string()
            .map_err(|_| "argument is not valid UTF-8".to_string())
    })
    .collect()
}

const HELP: &str = "\
Crabby Widgets — widget board/dashboard

Usage: crabby-widgets [--theme light|dark|glass] [--demo]
                      [--store PATH] [--session-only]
                      [--notes-store PATH] [--clock-store PATH]
                      [--calendar-ics PATH] [--offset-min N]
                      [--now UNIX] [--edit]
                      [--view board|add|configure|confirm]
                      [--render out.png]

  --theme <name>   Start in Light, Dark or Glass (default: light;
                   env CRABBY_WIDGETS_THEME works too)
  --demo           Frozen demo clock with seeded notes (labelled);
                   system/battery/network readouts stay live
  --store <path>   Persist the board as JSON to this local file
                   (env CRABBY_WIDGETS_STORE works too; default:
                   the Crabby config directory, so the shell
                   desktop and launcher open the same board)
  --session-only   Do not load or save any board file
  --notes-store <path>
                   Read recent Crabby Notes titles from its
                   store file (read-only; env
                   CRABBY_WIDGETS_NOTES_STORE works too)
  --clock-store <path>
                   Read the next Crabby Clock alarm from its
                   alarms file (read-only; env
                   CRABBY_WIDGETS_CLOCK_STORE works too)
  --calendar-ics <path>
                   Read upcoming events from an ICS file, e.g.
                   a Crabby Calendar export (read-only;
                   recurring series are counted, not expanded;
                   env CRABBY_WIDGETS_CALENDAR_ICS works too)
  --offset-min <n> Local UTC offset in minutes (default: env
                   CRABBY_TZ_OFFSET_SECS, else system date, else UTC)
  --now <unix>     Freeze the clock at this Unix time (QA)
  --edit           Start in edit mode (move/resize/remove controls)
  --view <name>    Start on board, the add picker, a configure
                   dialog, or a remove confirmation (QA)
  --render <path>  Render one frame headlessly to a PNG and exit
                   (demo state; env CRABBY_WIDGETS_RENDER too;
                   env CRABBY_WIDGETS_RENDER_STATE=empty|
                   calendar-next-month|configure-notes renders
                   those states for screenshots;
                   CRABBY_WIDGETS_RENDER_SIZE=<w>x<h> sets the
                   logical size, strict 640-5120 x 480-2880,
                   junk exits 2; unset is 1280x880)
  --help           This text

Weather: Open-Meteo current conditions for the configured
place (no API key), refreshed every 30 minutes; stale cache
is labelled stale. Media: MPRIS players on the D-Bus session
bus (Linux), polled every 2 seconds, with transport controls;
keys with the media card selected: Space, Left/Right, n, p, s.
Demo/render never fetches weather or reads the media session.

Honest limits: no hourly forecast/alerts are fetched; Windows
SMTC / macOS MediaRemote are not implemented. System, battery
and network readouts are real on Linux (/proc, /sys) and
labelled unavailable elsewhere. Times use a fixed UTC offset
(no DST database).
";

fn main() {
    platform::enable_dpi_awareness();
    let argv = match utf8_args(std::env::args_os().skip(1)) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("crabby-widgets: {e}");
            std::process::exit(2);
        }
    };
    let args = match parse_args(argv) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("crabby-widgets: {e}");
            std::process::exit(2);
        }
    };
    if args.help {
        print!("{HELP}");
        return;
    }
    let kind = args
        .theme
        .or_else(|| {
            std::env::var("CRABBY_WIDGETS_THEME")
                .ok()
                .and_then(|v| chrome::theme_from_str(&v))
        })
        .unwrap_or(ThemeKind::Light);
    let render = args.render.clone().or_else(|| {
        std::env::var("CRABBY_WIDGETS_RENDER")
            .ok()
            .filter(|v| !v.trim().is_empty())
    });
    let demo = args.demo || render.is_some();
    let (offset_min, offset_source) = match args.offset_min {
        Some(n) => (n, OffsetSource::Explicit),
        None if demo => (-300, OffsetSource::Explicit),
        None => discover_offset_min(),
    };
    let store = if demo || args.session_only {
        None
    } else {
        args.store
            .clone()
            .or_else(|| std::env::var_os("CRABBY_WIDGETS_STORE").map(PathBuf::from))
            .or_else(default_store_path)
    };
    // Sibling suite sources: explicit flags always count;
    // env vars only outside demo/render so screenshots stay
    // deterministic unless a fixture is named on purpose.
    let env_path = |name: &str| {
        if demo {
            None
        } else {
            std::env::var_os(name).map(PathBuf::from)
        }
    };
    let suite_paths = SuitePaths {
        notes_store: args
            .notes_store
            .clone()
            .or_else(|| env_path("CRABBY_WIDGETS_NOTES_STORE")),
        clock_store: args
            .clock_store
            .clone()
            .or_else(|| env_path("CRABBY_WIDGETS_CLOCK_STORE")),
        calendar_ics: args
            .calendar_ics
            .clone()
            .or_else(|| env_path("CRABBY_WIDGETS_CALENDAR_ICS")),
    };
    let mut app = App::new(
        kind,
        demo,
        offset_min,
        offset_source,
        store,
        args.now,
        suite_paths,
    );
    if args.edit {
        app.edit_mode = true;
    }
    match args.view.as_deref() {
        Some("add") => app.dialog = Dialog::Add,
        Some("configure") => {
            // Configure the weather widget: it exercises place,
            // units and the Open-Meteo source note.
            if let Some(w) = app
                .board
                .widgets
                .iter()
                .find(|w| w.kind == WidgetKind::Weather)
                .map(|w| w.id)
            {
                app.open_configure(w);
            }
        }
        Some("confirm") => {
            if let Some(w) = app
                .board
                .widgets
                .iter()
                .find(|w| w.kind == WidgetKind::Media)
                .map(|w| w.id)
            {
                app.dialog = Dialog::ConfirmRemove(w);
            }
        }
        _ => {}
    }
    if render.is_some() {
        apply_render_state(
            &mut app,
            std::env::var("CRABBY_WIDGETS_RENDER_STATE").ok().as_deref(),
        );
    }
    let text = Text::load();

    if let Some(path) = render {
        // Logical render size (strict env parse, refused
        // junk exits 2; unset keeps the 1280x880 default).
        let (w, h) = match std::env::var_os("CRABBY_WIDGETS_RENDER_SIZE") {
            None => (1280u32, 880u32),
            Some(v) => match v.to_str().and_then(parse_render_size) {
                Some(size) => size,
                None => {
                    eprintln!(
                        "crabby-widgets: CRABBY_WIDGETS_RENDER_SIZE must be <w>x<h> (640-5120 x 480-2880), got {v:?}"
                    );
                    std::process::exit(2);
                }
            },
        };
        let mut fb = Framebuffer::new(w, h);
        draw(&mut app, &text, &mut fb, w as f32, h as f32, 1.0);
        let png = encode_png_argb(fb.pixels(), w, h);
        if let Err(e) = write_render_png(&path, &png) {
            eprintln!("crabby-widgets: {e}");
            std::process::exit(2);
        }
        println!("rendered {path} ({w}x{h})");
        return;
    }

    let config = WindowConfig {
        title: "Crabby Widgets".into(),
        width: 1220,
        height: 840,
    };
    let mut window = match create_window(&config) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("crabby-widgets: {e}");
            std::process::exit(1);
        }
    };
    let (mut w, mut h) = window.size();
    let mut dirty = true;
    // Shared damage presenter: reused buffers hoisted above
    // the loop, identical frames skip present.
    let mut presenter = DamagePresenter::new(w, h);
    let mut last_second = app.now_unix();
    loop {
        match window.next_event(Duration::from_millis(200)) {
            Some(Event::Close) => break,
            Some(Event::Resize { width, height }) => {
                w = width;
                h = height;
                dirty = true;
            }
            Some(Event::MouseMove { x, y, .. }) => {
                app.hover = Point::new(x as f32, y as f32);
                dirty = true;
            }
            Some(Event::MouseDown {
                x,
                y,
                button: MouseButton::Left,
                ..
            }) => {
                app.click(Point::new(x as f32, y as f32));
                dirty = true;
            }
            Some(Event::Wheel { delta_y, .. }) => {
                if app.dialog == Dialog::None {
                    app.scroll = (app.scroll + delta_y * 48.0).max(0.0);
                    dirty = true;
                }
            }
            Some(Event::Text(s)) => {
                if app.dialog != Dialog::None && app.focus.is_some() {
                    app.type_text(&s);
                    dirty = true;
                }
            }
            Some(Event::Key {
                key, pressed: true, ..
            }) => {
                match key {
                    PKey::Backspace if app.focus.is_some() => app.backspace(),
                    PKey::Enter if app.focus == Some(Field::Todo) => {
                        app.activate("todo-add");
                    }
                    PKey::Enter if matches!(app.dialog, Dialog::Configure(_)) => {
                        app.save_draft();
                    }
                    PKey::Escape => {
                        if app.dialog != Dialog::None {
                            app.dialog = Dialog::None;
                            app.focus = None;
                        } else if app.edit_mode {
                            app.edit_mode = false;
                        }
                    }
                    PKey::Space if app.dialog == Dialog::None && app.focus.is_none() => {
                        if app.selected_kind() == Some(WidgetKind::Media) {
                            app.media_command(MediaCommand::PlayPause);
                        }
                    }
                    PKey::Left if app.dialog == Dialog::None && app.focus.is_none() => {
                        if app.selected_kind() == Some(WidgetKind::Media) {
                            app.media_command(MediaCommand::SeekBy(-10.0));
                        }
                    }
                    PKey::Right if app.dialog == Dialog::None && app.focus.is_none() => {
                        if app.selected_kind() == Some(WidgetKind::Media) {
                            app.media_command(MediaCommand::SeekBy(10.0));
                        }
                    }
                    PKey::Char(c) if app.dialog == Dialog::None && app.focus.is_none() => match c {
                        'e' | 'E' => app.activate("edit-toggle"),
                        'a' | 'A' => app.activate("add-open"),
                        'n' | 'N' if app.selected_kind() == Some(WidgetKind::Media) => {
                            app.media_command(MediaCommand::Next)
                        }
                        'p' | 'P' if app.selected_kind() == Some(WidgetKind::Media) => {
                            app.media_command(MediaCommand::Previous)
                        }
                        's' | 'S' if app.selected_kind() == Some(WidgetKind::Media) => {
                            app.media_command(MediaCommand::Stop)
                        }
                        _ => {}
                    },
                    _ => {}
                }
                dirty = true;
            }
            _ => {}
        }
        if app.tick() {
            dirty = true;
        }
        // Clock seconds change with time.
        let second = app.now_unix();
        if second != last_second {
            last_second = second;
            dirty = true;
        }
        if dirty {
            let scale = window.scale_factor();
            let (pw, ph) = ((w as f32 * scale) as u32, (h as f32 * scale) as u32);
            draw(
                &mut app,
                &text,
                presenter.frame(pw, ph),
                w as f32,
                h as f32,
                scale,
            );
            let (decision, pixels) = presenter.finish(pw, ph);
            match decision {
                PresentDecision::Skip => {}
                PresentDecision::Region(x, y, rw, rh) => {
                    window.present_region(pixels, pw, ph, (x, y, rw, rh))
                }
                PresentDecision::Full => window.present(pixels, pw, ph),
            }
            dirty = false;
        }
    }
    app.persist();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crabby_widgets::suite_data::SuitePaths;

    fn demo() -> App {
        App::new(
            ThemeKind::Light,
            true,
            -300,
            OffsetSource::Explicit,
            None,
            None,
            SuitePaths::default(),
        )
    }

    #[test]
    fn render_state_empty_removes_every_widget() {
        let mut app = demo();
        assert_eq!(app.board.widgets.len(), WidgetKind::ALL.len());
        apply_render_state(&mut app, Some("empty"));
        assert!(app.board.widgets.is_empty());
        assert!(app.board.layout(BOARD_COLUMNS).is_empty());
        assert_eq!(app.selected, None);
        assert!(app.dialog == Dialog::None);
        assert!(!app.edit_mode);
    }

    #[test]
    fn render_state_calendar_next_month_navigates_and_selects() {
        let mut app = demo();
        apply_render_state(&mut app, Some("calendar-next-month"));
        assert_eq!(app.calendar_month_offset, 1);
        let selected = app.selected.expect("calendar selected");
        assert_eq!(
            app.board.get(selected).map(|w| w.kind),
            Some(WidgetKind::Calendar)
        );
        // Today returns through the real activation path.
        app.activate(&format!("cal-today:{selected}"));
        assert_eq!(app.calendar_month_offset, 0);
    }

    #[test]
    fn render_state_configure_notes_opens_dialog_with_typed_todo() {
        let mut app = demo();
        apply_render_state(&mut app, Some("configure-notes"));
        let Dialog::Configure(id) = app.dialog else {
            panic!("configure dialog open");
        };
        assert_eq!(app.board.get(id).map(|w| w.kind), Some(WidgetKind::Notes));
        assert!(app.focus == Some(Field::Todo));
        assert_eq!(app.draft_todo, "Review the widget gallery");
        // The seeded demo to-dos are in the draft, unsaved.
        assert_eq!(app.draft.todos.len(), 3);
        // Saving keeps the typed to-do (real save path).
        app.save_draft();
        let notes = app.board.get(id).expect("notes widget");
        assert_eq!(notes.config.todos.len(), 4);
        assert_eq!(notes.config.todos[3].text, "Review the widget gallery");
    }

    #[test]
    fn render_state_unknown_leaves_demo_untouched() {
        let mut app = demo();
        let before = app.board.widgets.len();
        apply_render_state(&mut app, Some("nope"));
        apply_render_state(&mut app, None);
        assert_eq!(app.board.widgets.len(), before);
        assert_eq!(app.calendar_month_offset, 0);
        assert!(app.dialog == Dialog::None);
    }

    #[test]
    fn demo_never_fetches_weather_or_reads_media() {
        let mut app = demo();
        let weather_id = app
            .board
            .widgets
            .iter()
            .find(|w| w.kind == WidgetKind::Weather)
            .unwrap()
            .id;
        let state = app.weather_state(weather_id);
        assert!(state.detail().contains("not fetched in demo"));
        assert!(state.reading().is_none());
        assert!(app.media_state().detail().contains("not read in"));
        assert!(!app.media_state().controls_enabled());
        // Tick spawns nothing in demo.
        app.tick();
        assert!(app.weather_inflight.is_empty());
        assert!(!app.media_inflight);
        // Refresh / transport clicks explain, never fetch.
        app.activate(&format!("w-refresh:{weather_id}"));
        assert!(app.status.contains("not fetched in demo"));
        let media_id = app
            .board
            .widgets
            .iter()
            .find(|w| w.kind == WidgetKind::Media)
            .unwrap()
            .id;
        app.activate(&format!("media-playpause:{media_id}"));
        assert!(app.status.contains("Demo board"));
        let (freshness, label) = app.freshness_for(weather_id, WidgetKind::Weather);
        assert_eq!(freshness, Freshness::Static);
        assert!(label.contains("not fetched"));
    }

    #[test]
    fn palette_tokens_come_from_shared_app_palette() {
        for kind in [ThemeKind::Light, ThemeKind::Dark, ThemeKind::Glass] {
            let ap = app_palette(kind);
            let pal = widgets_palette(kind);
            assert_eq!(pal, Pal::from_app_palette(&ap, &chrome::palette(kind)));
            assert_eq!(pal.chrome, ap.chrome);
            assert_eq!(pal.bg_top, ap.bg_top);
            assert_eq!(pal.bg_bottom, ap.bg_bottom);
            assert_eq!(pal.card, ap.card);
            assert_eq!(pal.ink, ap.ink);
            assert_eq!(pal.border, ap.line);
            assert_eq!(pal.info, ap.teal);
        }
    }

    #[test]
    fn render_size_parse_is_strict() {
        assert_eq!(parse_render_size("1280x800"), Some((1280, 800)));
        assert_eq!(parse_render_size("640x480"), Some((640, 480)));
        assert_eq!(parse_render_size("5120x2880"), Some((5120, 2880)));
        for bad in [
            "",
            "1280",
            "1280x",
            "x800",
            "1280x800x1",
            " 1280x800",
            "1280x800 ",
            "01280x800",
            "1280x0800",
            "+1280x800",
            "-1280x800",
            "1280X800",
            "639x800",
            "5121x800",
            "1280x479",
            "1280x2881",
            "0x0",
            "abcxdef",
            "1280.5x800",
        ] {
            assert_eq!(parse_render_size(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn geometry_caps_centres_and_stays_inside() {
        // Wide: board column caps and centres, pills align to it.
        let area = board_area(2560.0, 1440.0);
        assert_eq!(area.width(), CONTENT_MAX_W);
        assert_eq!(area.x(), (2560.0 - CONTENT_MAX_W) / 2.0);
        assert_eq!(command_pill_rects(2560.0)[0].x(), area.x());
        assert!(area.bottom() <= 1440.0 - STATUS_RESERVE + 0.01);
        // Narrow/short (render minimum) and common sizes:
        // header segments, command pills, board and status
        // pill all stay inside the window, in order.
        for (w, h) in [
            (640.0, 480.0),
            (800.0, 600.0),
            (1280.0, 800.0),
            (1366.0, 768.0),
        ] {
            let segs = theme_segment_rects(w, HEADER_H, BOARD_PAD);
            assert!(segs[0].x() >= 0.0 && segs[2].right() <= w, "{w}x{h}");
            assert!(segs[0].right() <= segs[1].x() && segs[1].right() <= segs[2].x());
            let pills = command_pill_rects(w);
            assert!(pills[0].x() >= 0.0 && pills[1].right() <= w, "{w}x{h}");
            assert!(pills[0].y() >= HEADER_H && pills[0].bottom() <= HEADER_H + COMMAND_H);
            let area = board_area(w, h);
            assert!(
                area.x() >= 0.0 && area.right() <= w && area.bottom() <= h,
                "{w}x{h}"
            );
            assert!(area.y() >= pills[0].bottom());
            let pill = status_pill_rect(w, h, 4000.0);
            assert!(
                pill.x() >= 0.0 && pill.right() <= w && pill.bottom() <= h,
                "{w}x{h}"
            );
            assert!(pill.y() >= area.bottom(), "{w}x{h}");
        }
    }

    #[test]
    fn drawn_header_hit_order_ids_and_roles_preserved() {
        // Theme segments register first (as the old titlebar
        // did), then Edit/Add, then cards: hit/Tab order and
        // the segmented roles are unchanged by the overhaul.
        let mut app = demo();
        app.kind = ThemeKind::Dark;
        let text = Text::load();
        let mut fb = Framebuffer::new(1280, 800);
        draw(&mut app, &text, &mut fb, 1280.0, 800.0, 1.0);
        let entries: Vec<(&str, &HitMeta)> = app.hits.entries().map(|(_, id, m)| (id, m)).collect();
        let ids: Vec<&str> = entries.iter().map(|(id, _)| *id).collect();
        assert_eq!(
            &ids[..5],
            [
                "theme:light",
                "theme:dark",
                "theme:glass",
                "edit-toggle",
                "add-open"
            ]
        );
        for (i, label) in ["Light", "Dark", "Glass"].iter().enumerate() {
            let meta = entries[i].1;
            assert_eq!(meta.label, format!("{label} theme"));
            assert_eq!(meta.role, ui::Role::RadioButton);
            assert_eq!(meta.group.as_deref(), Some("Theme"));
            assert_eq!(meta.selected, *label == "Dark");
            assert_eq!(meta.checked, *label == "Dark");
        }
        // Segmented activation still switches theme in place.
        app.activate("theme:glass");
        assert_eq!(app.kind, ThemeKind::Glass);
        assert_eq!(app.status, "Glass theme");
    }

    #[test]
    fn strict_args_ranges_utf8_render_guard() {
        let p = |v: &[&str]| parse_args(v.iter().map(|s| s.to_string()).collect());
        assert!(p(&["--offset-min", "-300", "--now", "0"]).is_ok());
        assert!(p(&["--offset-min=840"]).is_ok());
        for bad in [
            vec!["--demo", "--demo"],
            vec!["--edit=x"],
            vec!["--session-only=1"],
            vec!["--store", "a", "--store", "b"],
            vec!["--render", "--demo"],
            vec!["--render="],
            vec!["--offset-min", "841"],
            vec!["--offset-min", "-841"],
            vec!["--now", "-1"],
            vec!["--now", "253402300800"],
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
                std::env::temp_dir().join(format!("crabby-widgets-render-{}", std::process::id()));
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
    fn proof2211_type_text_and_calendar_offset_bounded() {
        let mut app = demo();
        app.focus = Some(Field::Todo);
        // Hostile paste: control-char flood then real text.
        // Per-field cap (to-do 96), controls never land.
        app.type_text(&format!(
            "{}hello{}",
            "\u{1}".repeat(100_000),
            "x".repeat(100_000)
        ));
        assert_eq!(app.draft_todo.chars().count(), 96);
        assert!(app.draft_todo.starts_with("hello"));
        // Title caps at its model cap, not 280.
        app.focus = Some(Field::Title);
        app.draft.title.clear();
        app.type_text(&"y".repeat(10_000));
        assert_eq!(app.draft.title.chars().count(), 48);
        // Modal dialog blocks board activation underneath.
        app.dialog = Dialog::Add;
        let before = app.board.widgets.len();
        app.activate("w-remove:1");
        app.activate("todo-toggle:1:0");
        assert_eq!(app.board.widgets.len(), before);
        assert!(app.dialog == Dialog::Add);
        app.activate("dialog-close");
        assert!(app.dialog == Dialog::None);
        // Month navigation saturates/clamps instead of
        // overflowing i32 (debug panic / release wrap).
        let cal = app
            .board
            .widgets
            .iter()
            .find(|w| w.kind == WidgetKind::Calendar)
            .unwrap()
            .id;
        app.calendar_month_offset = i32::MAX;
        app.activate(&format!("cal-next:{cal}"));
        assert!(app.calendar_month_offset <= 1200);
        app.calendar_month_offset = i32::MIN;
        app.activate(&format!("cal-prev:{cal}"));
        assert!(app.calendar_month_offset >= -1200);
    }
}
