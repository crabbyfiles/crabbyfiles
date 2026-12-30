//! Crabby Search — Spotlight-like unified search overlay on
//! the Crabby UI engine (own platform/render/text/theme
//! crates, no frameworks, no new dependencies, no emojis:
//! icons are drawn vector shapes).
//!
//!   crabby-search [--theme light|dark|glass] [--demo]
//!                 [--query TEXT] [--select N] [--store PATH]
//!                 [--scan-root PATH] [--clipboard-store PATH]
//!                 [--saved-searches PATH]
//!                 [--no-clipboard-store] [--no-saved-searches]
//!                 [--index-maintain] [--index-state PATH]
//!   Saved searches: --saved-list / --saved-add NAME QUERY /
//!   --saved-remove NAME / --saved-run NAME run headlessly
//!   against the resolved saved-searches store (canonical
//!   default, --saved-searches PATH, or
//!   CRABBY_SEARCH_SAVED_SEARCHES) and exit. Clipboard
//!   likewise defaults to its canonical store
//!   (CRABBY_CLIPBOARD_STORE honoured); --no-clipboard-store
//!   / --no-saved-searches opt out. Demo/render never touch
//!   the real stores. In the overlay,
//!   Enter on a saved search applies its query (recording
//!   the run), Ctrl+S saves the current query under a name
//!   typed in the search field, Delete removes the selected
//!   saved search after a confirm press.
//!   --index-maintain runs one index-maintenance pass over
//!   the scan roots (executor + planner), prints the plan,
//!   per-root results and the armed next run, then exits.
//!   In the overlay, the same host ticks on the event loop:
//!   native watcher (inotify/ReadDirectoryChangesW/FSEvents, polling fallback) + next_run_at arming (see index_executor).
//!   crabby-search --render out.png   (headless screenshot)
//! Env equivalents: CRABBY_SEARCH_THEME / _RENDER / _QUERY.
//! CRABBY_SEARCH_RENDER_SIZE=2560x1440 sizes the render frame;
//! CRABBY_SEARCH_STATE=empty|error|loading|dialog forces that
//! state in-frame (render only; search is synchronous, so
//! loading never claims async progress live);
//! CRABBY_SEARCH_ACCENT=coral|teal|navy picks the accent token
//! (command-pill dot cycles it live). All strict-validated.
//!
//! Keyboard-first: type to search, Up/Down select, Enter
//! executes, Tab cycles category, Ctrl+1..9 quick-executes,
//! Ctrl+S saves the current query as a saved search,
//! Ctrl+Z undoes, Esc clears then closes. Query-understanding
//! chips (`overlay_chips`) show scope/terms/operators with
//! facet counts, diagnostics with clickable fixes, and
//! zero-result recovery rewrites (click or Alt+1..8). Honest labels:
//! catalog/demo providers say so on every result; Enter acts:
//! calculator/clipboard copy, theme, clear-recents in-overlay,
//! and launch/open/settings/system actions via the validated
//! host plan (spawn chains, trash, new folder; demo dry-runs).

use crabby_suite_ui::chrome;
use crabby_suite_ui::{
    border_alpha, breakpoint, content, control_token, dialog, elevation, hover_fill, icon_token,
    ink_alpha, panel_size, radius_token, row_pitch, row_pitch_token, scrim_alpha, shadow_alpha,
    sidebar_token, space_token, stroke, type_token, wash_alpha, HoverFades,
};

use std::path::PathBuf;
use std::time::{Duration, Instant};

use chrome::{Btn, Hits, Pal, Text};
use crabby_search::index_executor::{manifest_path_for_root, HostTick, IndexHost, ManagedRoot};
use crabby_search::index_maintenance::{MaintenanceConditions, MaintenancePolicy, RootKind};
use crabby_search::model::{relative_time, Category, Engine, History, ScoredItem, SourceStatus};
use crabby_search::overlay_chips::{
    build_overlay_chips, facet_chip_labels, ChipAction, ChipTone, OverlayChip, OverlayChips,
};
use crabby_search::{
    demo_history, demo_providers_with_saved, encode_png_argb,
    live_providers_indexed_with_clipboard_and_saved, live_providers_with_clipboard_and_saved,
    resolve_clipboard_store_path, resolve_saved_searches_path, sanitize_query_text,
    sanitize_terminal_text, AgentApi, AgentPermissions, HostPlan, SavedSearches,
};
use crabby_suite_ui::{app_palette, app_palette_with_accent, load_shared_accent, AccentChoice};
use foundation::{Color, Point, Rect};
use platform::{create_window, Event, Key as PKey, MouseButton, WindowConfig};
use render::framebuffer::{DamageRect, DamageSet};
use render::{Framebuffer, Painter};
use ui::ThemeKind;

const DEMO_NOW_UNIX: i64 = 1_797_372_330;
const CHIPS: [Option<Category>; 8] = [
    None,
    Some(Category::App),
    Some(Category::File),
    Some(Category::Setting),
    Some(Category::Action),
    Some(Category::Calculator),
    Some(Category::Clipboard),
    Some(Category::SavedSearch),
];

// ---------- shared design tokens (no local palette fork) ----------
// Every surface/ink/accent resolves from the shared
// `AppPalette` (`color.*`, bridged into `Pal` for the chrome
// helpers) plus suite `Pal` semantic tokens;
// density/FramePacer/DamageSet are picked up, not forked.
// AccentChoice, load_shared_accent (shared
// `appearance.accent`) and app_palette_with_accent are
// shared crabby-suite-ui tokens, not a per-app copy;
// the per-app CRABBY_<APP>_ACCENT env still wins.

/// `motion.*` adoption: sidebar/command hover now
/// fades via the shared suite-ui `HoverFades` /
/// `hover_fill` helper (`motion.hover-in` 120ms /
/// `motion.hover-out` 180ms; reduced motion snaps;
/// slot category 0 = sidebar categories, 1 = command-bar
/// theme buttons 0..2 and clear at 16). The event-loop sleep
/// cap below remains a wakeup bound — how long the
/// loop may sleep before rechecking tick/expiry state
/// with no following event — not a transition
/// duration, so it stays a named local constant rather
/// than borrowing a motion token with the wrong
/// meaning; while a fade animates the wait is
/// additionally capped at the frame interval
/// (`motion.frame-interval`).
const TICK_WAKEUP_CAP: Duration = Duration::from_millis(250);

/// Render-only forced UI state (search is synchronous, so
/// loading never claims async progress in the live app;
/// dialog arms the real confirmation card for visual QA and
/// never executes).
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
fn search_pal(kind: ThemeKind, accent: AccentChoice) -> Pal {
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

/// Density-scaled result row pitch (was const 60 at 100%).
fn row_pitch() -> f32 {
    row_pitch_token(row_pitch::RESULT)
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

fn env_accent(raw: Option<std::ffi::OsString>) -> Result<Option<AccentChoice>, String> {
    match raw {
        None => Ok(None),
        Some(v) => {
            let v = v
                .into_string()
                .map_err(|_| "CRABBY_SEARCH_ACCENT is not valid UTF-8".to_string())?;
            AccentChoice::from_name(&v)
                .map(Some)
                .ok_or_else(|| format!("unknown CRABBY_SEARCH_ACCENT {v:?} (coral|teal|navy)"))
        }
    }
}

fn env_ui_state(raw: Option<std::ffi::OsString>) -> Result<Option<UiState>, String> {
    match raw {
        None => Ok(None),
        Some(v) => {
            let v = v
                .into_string()
                .map_err(|_| "CRABBY_SEARCH_STATE is not valid UTF-8".to_string())?;
            match v.as_str() {
                "empty" => Ok(Some(UiState::Empty)),
                "error" => Ok(Some(UiState::Error)),
                "loading" => Ok(Some(UiState::Loading)),
                "dialog" => Ok(Some(UiState::Dialog)),
                _ => Err(format!(
                    "unknown CRABBY_SEARCH_STATE {v:?} (empty|error|loading|dialog)"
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
                .map_err(|_| "CRABBY_SEARCH_RENDER_SIZE is not valid UTF-8".to_string())?;
            parse_render_size(&v).map(Some).ok_or_else(|| {
                format!("invalid CRABBY_SEARCH_RENDER_SIZE {v:?} (WxH, 1000x720..3840x2160)")
            })
        }
    }
}

/// Frame geometry shared by draw and tests: deep navy sidebar
/// (sidebar_token(264), 264 at 100% density) on wide windows, collapsing to a category chip row
/// below 980px; content capped at 1720 and centred on
/// desktop widths, full-frame on laptop widths.
struct Layout {
    sidebar: Option<Rect>,
    nav: [Rect; 8],
    content_x: f32,
    content_w: f32,
    accent_btn: Rect,
    theme_btns: [Rect; 3],
    clear_btn: Rect,
    status_bar: Rect,
}

fn layout_content(w: f32, h: f32) -> Layout {
    let sidebar_w = if w >= breakpoint::SIDEBAR_COMPACT_W {
        sidebar_token(264.0)
    } else {
        0.0
    };
    let sidebar = (sidebar_w > 0.0).then(|| Rect::new(0.0, 0.0, sidebar_w, h));
    let mut nav = [Rect::ZERO; 8];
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
    let clear_btn = Rect::new(
        content_x + content_w - 76.0,
        20.0,
        76.0,
        control_token(36.0),
    );
    let tx = clear_btn.x() - space_token(12.0) - 192.0;
    let theme_btns = [
        Rect::new(tx, 20.0, 64.0, control_token(36.0)),
        Rect::new(tx + 64.0, 20.0, 64.0, control_token(36.0)),
        Rect::new(tx + 128.0, 20.0, 64.0, control_token(36.0)),
    ];
    let accent_btn = Rect::new(tx - 36.0 - space_token(12.0), 20.0, 36.0, 36.0);
    let status_bar = Rect::new(content_x, h - 48.0, content_w, 36.0);
    Layout {
        sidebar,
        nav,
        content_x,
        content_w,
        accent_btn,
        theme_btns,
        clear_btn,
        status_bar,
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
    /// snaps).
    hover_fades: HoverFades,
    hits: Hits,
    status: String,
    demo: bool,
    frozen_now: Option<i64>,
    api: AgentApi,
    query: String,
    filter: Option<Category>,
    selected: usize,
    scroll: usize,
    pending_confirm: Option<String>,
    /// Name-entry mode for Ctrl+S: `Some(name being typed)`
    /// while the search field edits the saved-search name
    /// instead of the query (the query is kept aside).
    save_name: Option<String>,
    /// Saved-search name awaiting a second Delete press.
    pending_delete: Option<String>,
    pending_copy: Option<String>,
    can_undo: bool,
    store_path: Option<PathBuf>,
    /// History as loaded (serialized): persist only writes
    /// when it changed, and never when the on-disk file was
    /// foreign/oversized/unreadable (`None` = do not write).
    history_loaded: Option<String>,
    close_requested: bool,
    /// Index maintenance host (watcher + armed timer), live
    /// mode with a scan root / index only; demo never ticks.
    index_host: Option<IndexHost>,
    /// Query-understanding chips + facet labels, cached per
    /// (query, filter, visible result count) so a redraw does
    /// not re-diagnose or re-harvest suggestion titles. A
    /// provider change that keeps all three identical (rare:
    /// clipboard refresh under an unchanged query) refreshes
    /// on the next keystroke.
    chip_cache: Option<ChipCache>,
    /// Actionable chips from the last drawn frame, in
    /// Alt+1.. order, for click/shortcut resolution.
    chip_actions: Vec<ChipAction>,
    /// Draw-path results cache (query, filter, fetched-at,
    /// rows): hover/selection redraws reuse it instead of
    /// re-running the full overlay search every frame. Short
    /// TTL so clipboard/saved-store refresh still lands;
    /// execute/delete always search fresh.
    results_cache: Option<(String, Option<Category>, Instant, Vec<ScoredItem>)>,
    /// Provider notes cache, same TTL reasoning; drawn twice
    /// per frame (strip + preview source) before this.
    provider_cache: Option<(Instant, Vec<(String, SourceStatus, String)>)>,
}

struct ChipCache {
    query: String,
    filter: Option<Category>,
    result_count: usize,
    chips: OverlayChips,
    facets: Vec<(Option<Category>, String, bool)>,
}

impl App {
    fn new(
        kind: ThemeKind,
        demo: bool,
        scan_root: Option<PathBuf>,
        index_cache: Option<Option<PathBuf>>,
        store_path: Option<PathBuf>,
        clipboard_store: Option<PathBuf>,
        saved: SavedSearches,
        query: String,
        select: usize,
    ) -> Self {
        let now = if demo {
            DEMO_NOW_UNIX
        } else {
            crabby_search::now_unix()
        };
        let providers = if demo {
            demo_providers_with_saved(now, saved.clone())
        } else if let Some(cache) = index_cache {
            match live_providers_indexed_with_clipboard_and_saved(
                now,
                scan_root.clone(),
                cache,
                clipboard_store.clone(),
                saved.clone(),
            ) {
                Ok(providers) => providers,
                Err(e) => {
                    eprintln!(
                        "crabby-search: file index failed ({e}); falling back to bounded scan"
                    );
                    live_providers_with_clipboard_and_saved(
                        now,
                        scan_root,
                        clipboard_store.clone(),
                        saved.clone(),
                    )
                }
            }
        } else {
            live_providers_with_clipboard_and_saved(
                now,
                scan_root,
                clipboard_store.clone(),
                saved.clone(),
            )
        };
        let mut engine = Engine::new(providers);
        if demo {
            engine.history = demo_history(now);
        }
        // History load with clobber protection: a foreign,
        // oversized, invalid-UTF-8 or unreadable store file
        // is never overwritten on exit; a missing file is a
        // fresh store. (Demo never persists.)
        let mut history_loaded: Option<String> = None;
        if !demo {
            if let Some(path) = &store_path {
                use std::io::Read;
                match crabby_search::store_paths::open_regular_file(path) {
                    Ok(file) => {
                        let mut bytes = Vec::new();
                        if file
                            .take(4 * 1024 * 1024 + 1)
                            .read_to_end(&mut bytes)
                            .is_ok()
                            && bytes.len() <= 4 * 1024 * 1024
                        {
                            if let Ok(text) = std::str::from_utf8(&bytes) {
                                if bytes.is_empty()
                                    || text.split('\n').next() == Some("# crabby-search history v1")
                                {
                                    engine.history = History::deserialize(text);
                                    history_loaded = Some(engine.history.serialize());
                                }
                            }
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        history_loaded = Some(engine.history.serialize());
                    }
                    Err(_) => {}
                }
            }
        }
        let perms = AgentPermissions {
            can_query: true,
            can_execute: true,
            can_read_clipboard: true,
            can_read_sensitive: true,
            require_confirmation: true,
        };
        let status = if demo {
            "Demo data: fixture files, clipboard and saved searches, seeded recents. Catalogs and calculator are real. Ctrl+S saves the current query (demo: memory only).".into()
        } else if clipboard_store.is_some() {
            "Files are live (bounded scan, or the persistent index with --index/--index-cache). Clipboard entries loaded from the Crabby Clipboard store at startup; sensitive entries are hidden. Enter launches apps, opens files/settings pages and runs system actions via the host backend.".into()
        } else {
            "Files are live (bounded scan, or the persistent index with --index/--index-cache). Clipboard is off (opted out, or no per-user data directory); pass --clipboard-store PATH to show Crabby Clipboard entries. Enter launches apps, opens files/settings pages and runs system actions via the host backend.".into()
        };
        Self {
            kind,
            accent: AccentChoice::Coral,
            ui_state: UiState::Normal,
            hover: Point::new(-10.0, -10.0),
            hover_fades: HoverFades::new(crabby_suite_ui::SuiteA11y::load().reduced_motion()),
            hits: Hits::default(),
            status,
            demo,
            frozen_now: demo.then_some(DEMO_NOW_UNIX),
            api: AgentApi::new(engine, perms).with_saved_searches(saved),
            query: sanitize_query_text(&query),
            filter: None,
            selected: select,
            scroll: 0,
            pending_confirm: None,
            save_name: None,
            pending_delete: None,
            pending_copy: None,
            can_undo: false,
            store_path,
            history_loaded,
            close_requested: false,
            index_host: None,
            chip_cache: None,
            chip_actions: Vec::new(),
            results_cache: None,
            provider_cache: None,
        }
    }

    fn now(&self) -> i64 {
        self.frozen_now.unwrap_or_else(crabby_search::now_unix)
    }

    fn results(&self) -> Vec<ScoredItem> {
        self.api
            .overlay_search(&self.query, self.filter, 60, self.now())
    }

    fn invalidate_results(&mut self) {
        self.results_cache = None;
        self.provider_cache = None;
    }

    /// Results for drawing: cached per (query, filter) for
    /// 750ms so hover damage repaints do not re-search.
    fn cached_results(&mut self) -> Vec<ScoredItem> {
        if let Some((q, f, at, rows)) = &self.results_cache {
            if *q == self.query && *f == self.filter && at.elapsed() < Duration::from_millis(750) {
                return rows.clone();
            }
        }
        let rows = self.results();
        self.results_cache = Some((
            self.query.clone(),
            self.filter,
            Instant::now(),
            rows.clone(),
        ));
        rows
    }

    fn provider_notes(&mut self) -> Vec<(String, SourceStatus, String)> {
        if let Some((at, notes)) = &self.provider_cache {
            if at.elapsed() < Duration::from_millis(750) {
                return notes.clone();
            }
        }
        let notes = self.api.provider_notes();
        self.provider_cache = Some((Instant::now(), notes.clone()));
        notes
    }

    /// Query-understanding chips + facet labels for the
    /// current query state (see `overlay_chips`). Facets are
    /// counted over the unfiltered top-60 so a category
    /// filter does not zero the other chips; counts are
    /// lower bounds (`60+`) when that list is capped.
    fn chips(
        &mut self,
        results: &[ScoredItem],
    ) -> (OverlayChips, Vec<(Option<Category>, String, bool)>) {
        if let Some(cache) = &self.chip_cache {
            if cache.query == self.query
                && cache.filter == self.filter
                && cache.result_count == results.len()
            {
                return (cache.chips.clone(), cache.facets.clone());
            }
        }
        let unfiltered;
        let facet_base: &[ScoredItem] = if self.filter.is_none() {
            results
        } else {
            unfiltered = self.api.overlay_search(&self.query, None, 60, self.now());
            &unfiltered
        };
        let facets = facet_chip_labels(facet_base, facet_base.len() >= 60);
        let titles: Vec<String> = if results.is_empty() && !self.query.trim().is_empty() {
            // Non-clipboard, non-sensitive titles only: clipboard
            // text must never leak into a suggestion chip.
            let scope = crabby_search::parse_query(&self.query).scope;
            self.api.suggestion_titles(scope)
        } else {
            Vec::new()
        };
        let title_refs: Vec<&str> = titles.iter().map(String::as_str).collect();
        let chips = build_overlay_chips(
            &self.query,
            results.len(),
            facet_base.len(),
            self.filter,
            &title_refs,
        );
        self.chip_cache = Some(ChipCache {
            query: self.query.clone(),
            filter: self.filter,
            result_count: results.len(),
            chips: chips.clone(),
            facets: facets.clone(),
        });
        (chips, facets)
    }

    /// Apply actionable chip `index` (Alt+index+1 / click).
    /// Chips only rewrite the query or clear the filter;
    /// they never execute a result.
    fn disarm(&mut self) {
        self.pending_confirm = None;
        self.pending_delete = None;
    }

    fn apply_chip(&mut self, index: usize) {
        let Some(action) = self.chip_actions.get(index).cloned() else {
            return;
        };
        match action {
            ChipAction::ApplyQuery(query) => {
                self.status = format!("Query updated: {query}");
                self.set_query(query);
            }
            ChipAction::ClearFilter => {
                self.filter = None;
                self.selected = 0;
                self.scroll = 0;
                self.disarm();
                self.status = "Showing all categories.".into();
            }
        }
    }

    fn persist(&mut self) {
        if self.demo {
            return;
        }
        // Only write a changed history over a store we
        // actually loaded (or a missing fresh one), through
        // the atomic writer that refuses symlink/non-regular
        // destinations: closing the overlay must never
        // clobber a foreign or truncated file.
        let Some(loaded) = &self.history_loaded else {
            return;
        };
        let current = self.api.history_serialized();
        if current == *loaded {
            return;
        }
        if let Some(path) = &self.store_path {
            if crabby_search::store_paths::atomic_write(path, current.as_bytes(), "history").is_ok()
            {
                self.history_loaded = Some(current);
            }
        }
    }

    fn execute_selected(&mut self) {
        let results = self.results();
        let Some(scored) = results.get(self.selected) else {
            self.status = "Nothing to execute. Try a different search.".into();
            return;
        };
        let id = scored.item.id.clone();
        let destructive = scored.item.action.is_destructive();
        if destructive && self.pending_confirm.as_deref() != Some(id.as_str()) {
            self.pending_confirm = Some(id);
            self.status = "Destructive action: press Enter again to confirm, Esc to cancel.".into();
            return;
        }
        self.pending_confirm = None;
        self.pending_delete = None;
        match self.api.execute(&id, destructive, self.now()) {
            Ok(exec) => {
                // Demo must never touch the real clipboard:
                // fixture/calculator copy is a dry run, like
                // host plans.
                let demo_copy = self.demo && exec.copy_text.is_some();
                if let Some(text) = exec.copy_text {
                    if !self.demo {
                        self.pending_copy = Some(text);
                    }
                }
                if let Some(query) = &exec.apply_query {
                    // Applying a saved search replaces the
                    // query (and clears a Saved-only filter,
                    // which would scope the applied query to
                    // saved searches themselves).
                    let query = query.clone();
                    self.filter = None;
                    self.set_query(query);
                }
                if let Some(theme) = &exec.theme {
                    if let Some(k) = chrome::theme_from_str(theme) {
                        self.kind = k;
                    }
                }
                self.can_undo = exec.undoable;
                self.status = match &exec.host_plan {
                    Some(plan) => {
                        let (status, acted) = run_host_plan(plan, self.demo);
                        // Spotlight behaviour: a plan that really
                        // spawned/changed something closes the
                        // overlay; failures and demo dry-runs
                        // stay open with the honest status.
                        if acted {
                            self.close_requested = true;
                        }
                        status
                    }
                    None if demo_copy => {
                        "Demo dry run: would copy the result; the real clipboard is unchanged."
                            .into()
                    }
                    None => exec.message,
                };
                self.persist();
            }
            Err(e) => self.status = e,
        }
    }

    fn undo(&mut self) {
        match self.api.undo(self.now()) {
            Ok(msg) => {
                self.status = msg;
                self.can_undo = false;
                self.persist();
            }
            Err(e) => self.status = e,
        }
    }

    /// Index-host tick status must not erase a pending
    /// confirmation prompt (destructive action, saved-search
    /// delete, save-name entry): the user is mid-decision
    /// and the prompt is the only thing saying so. The tick
    /// status is dropped; the next tick after the decision
    /// reports normally.
    fn note_index_tick(&mut self, status: String) {
        if self.pending_confirm.is_none()
            && self.pending_delete.is_none()
            && self.save_name.is_none()
        {
            self.status = status;
        }
    }

    /// Ctrl+S: enter name-entry mode for saving the current
    /// query. The field edits the name; the query is kept
    /// aside untouched until Enter saves or Esc cancels.
    fn begin_save_search(&mut self) {
        if self.save_name.is_some() {
            return;
        }
        if self.query.trim().is_empty() {
            self.status =
                "Nothing to save: type a query first, then Ctrl+S names it as a saved search."
                    .into();
            return;
        }
        // Prefill with the query (capped at the store name
        // limit) so Enter alone saves; edit to rename.
        let suggested: String = self.query.trim().chars().take(80).collect();
        self.save_name = Some(suggested);
        self.pending_confirm = None;
        self.pending_delete = None;
        self.status = format!(
            "Save search {:?} as: type a name, Enter saves, Esc cancels.",
            self.query.trim()
        );
    }

    fn confirm_save_search(&mut self) {
        let Some(name) = self.save_name.clone() else {
            return;
        };
        match self
            .api
            .save_saved_search(&name, &self.query.clone(), true, self.now())
        {
            Ok(msg) => {
                self.save_name = None;
                self.can_undo = true;
                self.status = format!("{msg} Browse them with the Saved chip or saved: prefix.");
            }
            // Stay in name-entry mode so the name can be fixed.
            Err(e) => self.status = e,
        }
    }

    fn cancel_save_search(&mut self) {
        if self.save_name.take().is_some() {
            self.status = "Save cancelled; query unchanged.".into();
        }
    }

    /// Delete key on a saved-search row: first press arms,
    /// second press deletes through the agent facade
    /// (confirmation + audit + undo), Esc disarms.
    fn delete_selected_saved(&mut self) {
        let results = self.results();
        let Some(scored) = results.get(self.selected) else {
            return;
        };
        let crabby_search::model::ItemAction::ApplySavedSearch(name) = scored.item.action.clone()
        else {
            self.status = "Delete removes a selected saved search; this row is not one.".into();
            return;
        };
        if self.pending_delete.as_deref() != Some(name.as_str()) {
            self.pending_delete = Some(name.clone());
            self.status = format!(
                "Delete saved search {name:?}? Press Delete again to confirm, Esc to cancel."
            );
            return;
        }
        self.pending_delete = None;
        match self.api.delete_saved_search(&name, true, self.now()) {
            Ok(msg) => {
                self.can_undo = true;
                self.status = format!("{msg} Ctrl+Z restores it.");
            }
            Err(e) => self.status = e,
        }
    }

    fn move_selection(&mut self, delta: i32) {
        let len = self.results().len();
        if len == 0 {
            return;
        }
        self.selected = (self.selected.min(len - 1) as i64 + i64::from(delta))
            .clamp(0, len as i64 - 1) as usize;
        self.pending_confirm = None;
        self.pending_delete = None;
    }

    fn set_query(&mut self, query: String) {
        self.invalidate_results();
        // Every query entry path (typing, paste, chips,
        // saved searches) goes through the same sanitiser:
        // bidi/format/control characters stripped, length
        // capped, so pasted text cannot spoof the field.
        self.query = sanitize_query_text(&query);
        self.selected = 0;
        self.scroll = 0;
        self.pending_confirm = None;
        self.pending_delete = None;
    }

    fn click(&mut self, pt: Point) {
        let Some(id) = self.hits.hit(pt).map(str::to_string) else {
            return;
        };
        // Confirmation dialog is modal for the pointer: only
        // its own buttons act while it is open.
        if (self.pending_confirm.is_some() || self.pending_delete.is_some())
            && id != "execute"
            && id != "cancel-confirm"
        {
            return;
        }
        self.activate(&id);
    }

    fn dialog_open(&self) -> bool {
        self.pending_confirm.is_some() || self.pending_delete.is_some()
    }

    fn activate(&mut self, id: &str) {
        if let Some(name) = id.strip_prefix("theme:") {
            self.disarm();
            if let Some(k) = chrome::theme_from_str(name) {
                self.kind = k;
                self.status = format!("{} theme", chrome::theme_name(k));
            }
            return;
        }
        if let Some(n) = id.strip_prefix("chip:") {
            self.disarm();
            if let Ok(i) = n.parse::<usize>() {
                self.filter = CHIPS.get(i).copied().flatten();
                self.selected = 0;
                self.scroll = 0;
                self.invalidate_results();
            }
            return;
        }
        if let Some(n) = id.strip_prefix("qchip:") {
            if let Ok(i) = n.parse::<usize>() {
                self.apply_chip(i);
            }
            return;
        }
        if let Some(n) = id.strip_prefix("row:") {
            if let Ok(i) = n.parse::<usize>() {
                if self.selected == i {
                    self.execute_selected();
                } else {
                    self.selected = i;
                    self.disarm();
                }
            }
            return;
        }
        match id {
            "execute" => {
                if self.pending_delete.is_some() {
                    self.delete_selected_saved();
                } else {
                    self.execute_selected();
                }
                self.invalidate_results();
            }
            "undo" => {
                self.undo();
                self.invalidate_results();
            }
            "clear-query" => {
                self.filter = None;
                self.set_query(String::new());
            }
            "accent" => {
                self.accent = self.accent.next();
                self.status = format!("Accent: {}", self.accent.name());
            }
            "cancel-confirm" => {
                self.disarm();
                self.status = "Cancelled.".into();
            }
            _ => {}
        }
    }
}

// ---------- icons (drawn, never emoji) ----------

fn category_icon(p: &mut Painter, cat: Category, c: Point, color: Color) {
    let (x, y) = (c.x, c.y);
    match cat {
        Category::App => {
            for (dx, dy) in [(-6.0, -6.0), (2.0, -6.0), (-6.0, 2.0), (2.0, 2.0)] {
                p.rounded_rect(Rect::new(x + dx, y + dy, 6.0, 6.0), 1.5, color);
            }
        }
        Category::File => {
            p.polygon(
                &[
                    Point::new(x - 9.0, y - 5.0),
                    Point::new(x - 3.0, y - 5.0),
                    Point::new(x - 1.0, y - 2.0),
                    Point::new(x + 9.0, y - 2.0),
                    Point::new(x + 9.0, y + 7.0),
                    Point::new(x - 9.0, y + 7.0),
                ],
                color,
            );
        }
        Category::Setting => {
            p.circle_border(c, 7.5, stroke::CHECK, color);
            p.circle(c, 2.6, color);
            for i in 0..4 {
                let a = i as f32 * std::f32::consts::FRAC_PI_2 + 0.4;
                p.line(
                    Point::new(x + a.cos() * 7.0, y + a.sin() * 7.0),
                    Point::new(x + a.cos() * 10.0, y + a.sin() * 10.0),
                    stroke::CHECK,
                    color,
                );
            }
        }
        Category::Action => {
            p.polygon(
                &[
                    Point::new(x + 2.0, y - 10.0),
                    Point::new(x - 6.0, y + 1.0),
                    Point::new(x - 1.0, y + 1.0),
                    Point::new(x - 2.0, y + 10.0),
                    Point::new(x + 6.0, y - 1.0),
                    Point::new(x + 1.0, y - 1.0),
                ],
                color,
            );
        }
        Category::Calculator => {
            p.border(
                Rect::new(x - 7.0, y - 9.0, 14.0, 18.0),
                2.0,
                stroke::FOCUS,
                color,
            );
            p.line(
                Point::new(x - 4.0, y - 5.0),
                Point::new(x + 4.0, y - 5.0),
                stroke::FOCUS,
                color,
            );
            for (dx, dy) in [
                (-4.0, 0.0),
                (0.0, 0.0),
                (4.0, 0.0),
                (-4.0, 5.0),
                (0.0, 5.0),
                (4.0, 5.0),
            ] {
                p.circle(Point::new(x + dx, y + dy), 1.3, color);
            }
        }
        Category::Clipboard => {
            p.border(
                Rect::new(x - 7.0, y - 8.0, 14.0, 17.0),
                2.0,
                stroke::FOCUS,
                color,
            );
            p.rounded_rect(Rect::new(x - 3.5, y - 11.0, 7.0, 5.0), 1.5, color);
            p.line(
                Point::new(x - 4.0, y - 1.0),
                Point::new(x + 4.0, y - 1.0),
                stroke::EMPHASIS,
                color,
            );
            p.line(
                Point::new(x - 4.0, y + 4.0),
                Point::new(x + 2.0, y + 4.0),
                stroke::EMPHASIS,
                color,
            );
        }
        Category::SavedSearch => {
            // Bookmark ribbon.
            p.polygon(
                &[
                    Point::new(x - 6.0, y - 10.0),
                    Point::new(x + 6.0, y - 10.0),
                    Point::new(x + 6.0, y + 10.0),
                    Point::new(x, y + 4.0),
                    Point::new(x - 6.0, y + 10.0),
                ],
                color,
            );
        }
    }
}

fn search_icon(p: &mut Painter, c: Point, color: Color) {
    p.circle_border(
        Point::new(c.x - 2.0, c.y - 2.0),
        8.0,
        stroke::GLYPH_HEAVY,
        color,
    );
    p.line(
        Point::new(c.x + 4.0, c.y + 4.0),
        Point::new(c.x + 10.0, c.y + 10.0),
        stroke::HANDLE,
        color,
    );
}

/// Result icon: suite apps get their shared per-app tile icon
/// (same glyph+tint as the launcher), everything else keeps the
/// category disc glyph.
fn item_icon(
    text: &Text,
    p: &mut Painter,
    item: &crabby_search::model::SearchItem,
    c: Point,
    size: f32,
    pal: &Pal,
    selected: bool,
) {
    if let Some(slug) = item.id.strip_prefix("apps:") {
        if let Some(icon) = crabby_suite_ui::SUITE_ICONS.iter().find(|i| i.slug == slug) {
            crabby_suite_ui::icons::draw_app_tile_icon(
                text,
                p,
                icon.glyph,
                None,
                icon.tint(),
                c,
                size,
            );
            return;
        }
    }
    p.circle(
        c,
        size / 2.0,
        if selected { pal.selected } else { pal.chip },
    );
    category_icon(p, item.category, c, pal.accent_ink);
}

fn status_color(status: SourceStatus, pal: &Pal) -> Color {
    match status {
        SourceStatus::Live => pal.good,
        SourceStatus::Demo => pal.accent_ink,
        SourceStatus::Catalog => pal.warn,
        SourceStatus::NotWired => pal.danger,
    }
}

// ---------- drawing ----------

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
    let pal = search_pal(app.kind, app.accent);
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

    // Results first: sidebar facet counts and the
    // query-understanding chips describe this exact list.
    let results = app.cached_results();
    if app.selected >= results.len() {
        app.selected = results.len().saturating_sub(1);
    }
    let (chips, facets) = app.chips(&results);
    app.chip_actions = chips.actions();
    let notes = app.provider_notes();

    if let Some(sidebar) = l.sidebar {
        draw_sidebar(app, text, &mut p, &l, sidebar, &facets, &notes);
    }

    let x = l.content_x;
    let width = l.content_w;
    // Header: title/subtitle clamped so text never underlaps
    // the command pill.
    let title_max = (l.accent_btn.x() - x - space_token(24.0)).max(80.0);
    text.draw(
        &mut p,
        &text.fit("Crabby Search", type_token(26.0), title_max),
        x,
        44.0,
        type_token(26.0),
        app_pal.ink,
    );
    let sub = "Apps, files, settings, actions, calculator and clipboard in one place";
    text.draw(
        &mut p,
        &text.fit(sub, type_token(13.0), title_max),
        x,
        66.0,
        type_token(13.0),
        app_pal.muted,
    );
    draw_command_bar(app, text, &mut p, &l);

    let mut y = 88.0;
    // Search field (keyboard focus is always here).
    let field = Rect::new(x, y, width, 62.0);
    if glass {
        p.glass_panel(field, radius_token(16.0), pal.field, 7.0);
    } else {
        p.shadow(
            field,
            radius_token(16.0),
            elevation::FIELD.offset(),
            elevation::FIELD.blur,
            app_pal.shadow,
        );
        p.rounded_rect(field, radius_token(16.0), app_pal.content.with_alpha(255));
    }
    p.border(field, radius_token(16.0), stroke::EMPHASIS, pal.accent);
    search_icon(&mut p, Point::new(x + 34.0, y + 31.0), pal.accent_ink);
    // Name-entry mode (Ctrl+S) edits the saved-search name
    // in the same field; the query stays aside and the
    // status line says what Enter/Esc do.
    let save_label;
    let placeholder = app.query.is_empty() && app.save_name.is_none();
    let shown: &str = if let Some(name) = &app.save_name {
        save_label = if name.is_empty() {
            "Name this saved search\u{2026}".to_string()
        } else {
            format!("Save as: {name}")
        };
        &save_label
    } else if placeholder {
        "Search apps, files, settings, actions\u{2026}  try  terminal,  file:report,  saved:,  128*46"
    } else {
        &app.query
    };
    let badge = if app.demo {
        "DEMO DATA"
    } else {
        "LIVE FILE SCAN"
    };
    let badge_w = text.width(badge, type_token(11.0)) + space_token(20.0);
    text.draw(
        &mut p,
        &text.fit(shown, type_token(21.0), width - 110.0 - badge_w),
        x + 64.0,
        y + 39.0,
        type_token(21.0),
        if placeholder { pal.faint } else { pal.ink },
    );
    if !placeholder {
        let qw = text
            .width(shown, type_token(21.0))
            .min(width - 120.0 - badge_w);
        p.fill_rect(Rect::new(x + 66.0 + qw, y + 18.0, 2.0, 26.0), pal.accent);
    }
    let badge_r = Rect::new(
        x + width - badge_w - space_token(14.0),
        y + 19.0,
        badge_w,
        control_token(24.0),
    );
    p.rounded_rect(badge_r, radius_token(12.0), pal.accent_soft);
    p.border(
        badge_r,
        radius_token(12.0),
        stroke::HAIRLINE,
        pal.accent.with_alpha(border_alpha::STANDARD),
    );
    text.draw_center(
        &mut p,
        badge,
        badge_r.x() + badge_w / 2.0,
        y + 35.0,
        type_token(11.0),
        pal.accent_ink,
        true,
    );
    y += 74.0;

    // Provider strip: honest source labels, always visible.
    let strip: Vec<String> = notes
        .iter()
        .map(|(label, status, _)| format!("{label}: {}", status.label().to_lowercase()))
        .collect();
    text.draw(
        &mut p,
        &text.fit(&strip.join("   \u{b7}   "), type_token(12.0), width),
        x + 2.0,
        y + 12.0,
        type_token(12.0),
        pal.muted,
    );
    y += 26.0;

    // Category chips only when the sidebar has collapsed.
    if l.sidebar.is_none() {
        let mut cx = x;
        for (i, chip) in CHIPS.iter().enumerate() {
            let (label, enabled) = facet_label(app, &facets, chip);
            let cw = text.width(&label, type_token(13.0)) + space_token(30.0);
            if cx + cw > x + width {
                break;
            }
            let r = Rect::new(cx, y, cw, control_token(32.0));
            let active = app.filter == *chip;
            if active {
                p.rounded_rect(r, radius_token(16.0), accent_fill(app));
            } else {
                p.rounded_rect(r, radius_token(16.0), pal.chip);
                p.border(r, radius_token(16.0), stroke::HAIRLINE, pal.border);
            }
            text.draw_center(
                &mut p,
                &label,
                cx + cw / 2.0,
                y + 21.0,
                type_token(13.0),
                if active {
                    app_pal.on_accent
                } else if enabled {
                    pal.muted
                } else {
                    pal.disabled_ink
                },
                active,
            );
            app.hits.push(r, format!("chip:{i}"));
            cx += cw + space_token(8.0);
        }
        y += 46.0;
    }

    // Query-understanding row: how the query was parsed, plus
    // diagnostics and clickable fixes. Recovery chips live in
    // the empty-state panel (draw_list) and continue the
    // Alt+numbering after any fix chips here.
    let mut action_index = 0usize;
    if !chips.explanation.is_empty() || !chips.diagnostics.is_empty() {
        let row_chips: Vec<&OverlayChip> = chips
            .explanation
            .iter()
            .chain(chips.diagnostics.iter())
            .collect();
        y += draw_query_chips(
            app,
            text,
            &mut p,
            &row_chips,
            x,
            y,
            width,
            &pal,
            &mut action_index,
        );
        if let Some(headline) = &chips.headline {
            if !chips.diagnostics.is_empty() && !results.is_empty() {
                text.draw(
                    &mut p,
                    &text.fit(headline, type_token(12.5), width),
                    x + 2.0,
                    y + 14.0,
                    type_token(12.5),
                    pal.muted,
                );
                y += 24.0;
            }
        }
    }

    let list_w = (width * 0.545).min(panel_size::LIST_W_MAX);
    let main_h = (l.status_bar.y() - space_token(12.0) - y).max(80.0);
    draw_list(
        app,
        text,
        &mut p,
        &results,
        &chips,
        action_index,
        x,
        y,
        list_w,
        main_h,
        &pal,
        glass,
    );
    draw_preview(
        app,
        text,
        &mut p,
        results.get(app.selected),
        &notes,
        x + list_w + space_token(16.0),
        y,
        width - list_w - space_token(16.0),
        main_h,
        &pal,
        glass,
    );

    draw_status_bar(app, text, &mut p, &l, &pal);
    if app.ui_state != UiState::Normal && app.ui_state != UiState::Dialog {
        draw_state(app, text, &mut p, &l);
    }
    if app.dialog_open() {
        draw_confirm_dialog(app, text, &mut p, w, h, results.get(app.selected), &pal);
    }
}

/// Facet label + enabled for one category chip (plain label
/// on empty query: recents counts would misdescribe).
fn facet_label(
    app: &App,
    facets: &[(Option<Category>, String, bool)],
    chip: &Option<Category>,
) -> (String, bool) {
    if app.query.trim().is_empty() {
        (chip.map(|c| c.label()).unwrap_or("All").to_string(), true)
    } else {
        facets
            .iter()
            .find(|(cat, _, _)| cat == chip)
            .map(|(_, label, enabled)| (label.clone(), *enabled))
            .unwrap_or_else(|| (chip.map(|c| c.label()).unwrap_or("All").to_string(), true))
    }
}

fn draw_sidebar(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    l: &Layout,
    sidebar: Rect,
    facets: &[(Option<Category>, String, bool)],
    notes: &[(String, SourceStatus, String)],
) {
    let app_pal = app_palette(app.kind);
    let pal = search_pal(app.kind, app.accent);
    // Deep navy sidebar in every theme (shared chrome tokens):
    // small 18px crab mark, no tile, coral-active categories.
    p.rounded_rect_gradient(sidebar, 0.0, app_pal.chrome, app_pal.chrome_bottom);
    chrome::crab_mark(p, Point::new(34.0, 36.0), icon_token(9.0), accent_fill(app));
    text.draw(p, "Search", 54.0, 42.0, type_token(17.0), Color::WHITE);
    text.draw(
        p,
        "Crabby unified search",
        space_token(28.0),
        72.0,
        type_token(12.5),
        Color::WHITE.with_alpha(ink_alpha::STRONG),
    );
    let white_a = Color::WHITE.with_alpha(ink_alpha::STRONG);
    text.draw(
        p,
        "CATEGORIES",
        space_token(28.0),
        112.0,
        type_token(12.0),
        white_a,
    );
    for (i, chip) in CHIPS.iter().enumerate() {
        let r = l.nav[i];
        let active = app.filter == *chip;
        let fade = app.hover_fades.fade(
            (0, i),
            !active && r.contains(app.hover) && !app.dialog_open(),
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
        match chip {
            Some(cat) => category_icon(p, *cat, Point::new(r.x() + 26.0, r.center().y), fg),
            None => search_icon(p, Point::new(r.x() + 26.0, r.center().y), fg),
        }
        let (label, enabled) = facet_label(app, facets, chip);
        // Facet labels carry a trailing count ("Files 12",
        // "Files 60+"); show it right-aligned, name plain.
        let (name, count) = match label.rsplit_once(' ') {
            Some((name, count))
                if !app.query.trim().is_empty()
                    && count
                        .trim_end_matches('+')
                        .bytes()
                        .all(|b| b.is_ascii_digit())
                    && !count.is_empty() =>
            {
                (name.to_string(), Some(count.to_string()))
            }
            _ => (label, None),
        };
        text.draw(
            p,
            &text.fit(&name, type_token(14.0), 150.0),
            r.x() + space_token(48.0),
            r.center().y + 5.0,
            type_token(14.0),
            if enabled || active { fg } else { white_a },
        );
        if let Some(count) = count {
            text.draw_right(
                p,
                &count,
                r.right() - space_token(16.0),
                r.center().y + 5.0,
                type_token(13.0),
                if active { fg } else { white_a },
                false,
            );
        }
        app.hits.push(r, format!("chip:{i}"));
    }
    // Provider mini-list pinned to the sidebar foot: honest
    // source status, always visible.
    let shown = notes.len().min(8);
    let base = sidebar.bottom() - space_token(24.0) - shown as f32 * 18.0 - 22.0;
    text.draw(
        p,
        "SOURCES",
        space_token(28.0),
        base,
        type_token(11.5),
        white_a,
    );
    for (i, (label, status, _)) in notes.iter().take(8).enumerate() {
        let ry = base + 20.0 + i as f32 * 18.0;
        p.circle(Point::new(34.0, ry - 4.0), 4.0, status_color(*status, &pal));
        text.draw(
            p,
            &text.fit(
                &format!("{label}: {}", status.label().to_lowercase()),
                type_token(12.0),
                200.0,
            ),
            48.0,
            ry,
            type_token(12.0),
            Color::WHITE,
        );
    }
}

fn draw_command_bar(app: &mut App, text: &Text, p: &mut Painter, l: &Layout) {
    let app_pal = app_palette(app.kind);
    let pill_r = Rect::new(
        l.accent_btn.x() - space_token(8.0),
        16.0,
        l.clear_btn.right() - l.accent_btn.x() + space_token(16.0),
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
            !active && r.contains(app.hover) && !app.dialog_open(),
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
    let r = l.clear_btn;
    let fade = app
        .hover_fades
        .fade((1, 16), r.contains(app.hover) && !app.dialog_open());
    if fade > 0.001 {
        p.rounded_rect(r, r.height() / 2.0, hover_fill(app_pal.teal_soft, fade));
    }
    text.draw_center(
        p,
        "Clear",
        r.center().x,
        r.center().y + 5.0,
        type_token(13.0),
        app_pal.ink,
        false,
    );
    app.hits.push(r, "clear-query");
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
    let hint = "Up/Down select  \u{b7}  Enter run  \u{b7}  Tab category  \u{b7}  Ctrl+S save  \u{b7}  Alt+1-8 fix  \u{b7}  Esc clear/close";
    let hint_w = text.width(hint, type_token(12.0));
    let show_hint = l.status_bar.width() > hint_w + 420.0;
    let status_max = if show_hint {
        l.status_bar.width() - hint_w - 64.0
    } else {
        l.status_bar.width() - space_token(48.0)
    };
    text.draw(
        p,
        &text.fit(&app.status, type_token(12.5), status_max.max(80.0)),
        l.status_bar.x() + 34.0,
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
/// search is synchronous so loading is never claimed live).
fn draw_state(app: &App, text: &Text, p: &mut Painter, l: &Layout) {
    let app_pal = app_palette(app.kind);
    let cx = l.content_x + l.content_w / 2.0;
    let card = Rect::new(
        cx - panel_size::STATE_W / 2.0,
        300.0,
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
            "No results to show",
            "Nothing matched across apps, files, settings and actions. Try fewer letters or a category prefix like file: or saved:.",
        ),
        UiState::Error => (
            "Search sources could not be read",
            "A provider could not be enumerated. Its honest status stays in the source list; press Clear and try again.",
        ),
        UiState::Loading => (
            "Searching\u{2026}",
            "Ranking apps, files, settings, actions and clipboard. Large indexes can take a moment.",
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
        let bar = Rect::new(card.center().x - 110.0, card.bottom() - 42.0, 220.0, 6.0);
        p.rounded_rect(bar, 3.0, app_pal.line);
        p.rounded_rect(
            Rect::new(bar.x(), bar.y(), 88.0, 6.0),
            3.0,
            accent_fill(app),
        );
    }
}

/// Opaque confirmation card for a destructive action or a
/// saved-search delete. Enter/Delete still confirm from the
/// keyboard; the buttons are the pointer path. Never
/// executes by itself.
fn draw_confirm_dialog(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    w: f32,
    h: f32,
    selected: Option<&ScoredItem>,
    pal: &Pal,
) {
    let app_pal = app_palette(app.kind);
    p.fill_rect(
        Rect::new(0.0, 0.0, w, h),
        Color::BLACK.with_alpha(scrim_alpha::LIGHT),
    );
    let dw = dialog::CONFIRM_MD
        .width
        .min(w - space_token(dialog::EDGE_MARGIN));
    let dh = dialog::CONFIRM_MD.height;
    let panel = Rect::new((w - dw) / 2.0, (h - dh) / 2.0, dw, dh);
    p.rounded_rect(panel, radius_token(18.0), app_pal.content.with_alpha(255));
    p.border(panel, radius_token(18.0), stroke::HAIRLINE, app_pal.line);
    let (title, body, verb) = if let Some(name) = &app.pending_delete {
        (
            format!("Delete saved search {name:?}?"),
            "The saved query is removed from the store. Ctrl+Z undoes it.".to_string(),
            "Delete".to_string(),
        )
    } else if let Some(scored) = selected {
        (
            format!("{}?", scored.item.action.verb()),
            format!(
                "{} \u{2014} this is a destructive action{}. Press Enter again or Confirm to run it; Esc cancels.",
                scored.item.title,
                if app.demo { " (demo dry-runs it)" } else { "" }
            ),
            format!("Confirm: {}", scored.item.action.verb().to_lowercase()),
        )
    } else {
        (
            "Confirm?".to_string(),
            "Press Enter again to confirm; Esc cancels.".to_string(),
            "Confirm".to_string(),
        )
    };
    text.draw_bold(
        p,
        &text.fit(&title, type_token(19.0), dw - space_token(48.0)),
        panel.x() + space_token(24.0),
        panel.y() + 44.0,
        type_token(19.0),
        app_pal.ink,
    );
    let mut cy = panel.y() + 76.0;
    for line in text.wrap(&body, type_token(14.0), dw - space_token(48.0), 4) {
        text.draw(
            p,
            &line,
            panel.x() + space_token(24.0),
            cy,
            type_token(14.0),
            app_pal.muted,
        );
        cy += 21.0;
    }
    let confirm = Rect::new(
        panel.right() - space_token(24.0) - 190.0,
        panel.bottom() - space_token(24.0) - 42.0,
        190.0,
        control_token(42.0),
    );
    let cancel = Rect::new(
        confirm.x() - space_token(12.0) - 110.0,
        confirm.y(),
        110.0,
        control_token(42.0),
    );
    chrome::button(
        text,
        p,
        cancel,
        "Cancel",
        Btn::Normal,
        pal,
        cancel.contains(app.hover),
        14.0,
    );
    chrome::button(
        text,
        p,
        confirm,
        &text.fit(&verb, type_token(14.0), 170.0),
        Btn::Danger,
        pal,
        confirm.contains(app.hover),
        14.0,
    );
    app.hits.push(cancel, "cancel-confirm");
    app.hits.push(confirm, "execute");
}

/// Chip colours by tone: (fill, border, ink). Actionable
/// chips (fix/relaxation/suggestion) get the accent outline
/// so they read as buttons; errors/warnings carry their
/// severity colour; the rest stay quiet chrome.
fn chip_colors(tone: ChipTone, pal: &Pal) -> (Color, Color, Color) {
    match tone {
        ChipTone::Scope => (
            pal.accent_soft,
            pal.accent.with_alpha(border_alpha::STANDARD),
            pal.accent_ink,
        ),
        ChipTone::Term | ChipTone::Phrase | ChipTone::Overflow => (pal.chip, pal.border, pal.muted),
        ChipTone::Exclusion => (
            pal.danger.with_alpha(wash_alpha::CHIP),
            pal.danger.with_alpha(border_alpha::CHIP_SOFT),
            pal.danger,
        ),
        ChipTone::Operator => (
            pal.warn.with_alpha(wash_alpha::CHIP),
            pal.warn.with_alpha(border_alpha::CHIP_SOFT),
            pal.warn,
        ),
        ChipTone::Conversion => (
            pal.good.with_alpha(wash_alpha::CHIP),
            pal.good.with_alpha(border_alpha::CHIP_SOFT),
            pal.good,
        ),
        ChipTone::Error => (
            pal.danger.with_alpha(wash_alpha::TINT),
            pal.danger,
            pal.danger,
        ),
        ChipTone::Warning => (pal.warn.with_alpha(wash_alpha::TINT), pal.warn, pal.warn),
        ChipTone::Info => (
            pal.info.with_alpha(wash_alpha::CHIP),
            pal.info.with_alpha(border_alpha::CHIP_SOFT),
            pal.info,
        ),
        ChipTone::Fix | ChipTone::Relaxation | ChipTone::Suggestion => {
            (pal.accent_soft, pal.accent, pal.accent_ink)
        }
    }
}

/// Draw query-understanding chips left-to-right, wrapping to
/// further rows inside `width`. Actionable chips are
/// numbered in display order (`Alt+1` first, continuing
/// across calls via `action_index`), labelled with that
/// number, and registered as `qchip:{index}` hits. Returns
/// the height consumed (0 for no chips).
#[allow(clippy::too_many_arguments)]
fn draw_query_chips(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    chips: &[&OverlayChip],
    x: f32,
    y: f32,
    width: f32,
    pal: &Pal,
    action_index: &mut usize,
) -> f32 {
    if chips.is_empty() {
        return 0.0;
    }
    let chip_h = control_token(26.0);
    let row_gap = space_token(8.0);
    let mut cx = x;
    let mut cy = y;
    for chip in chips {
        let label = if chip.action.is_some() {
            *action_index += 1;
            format!("Alt+{}  {}", action_index, chip.label)
        } else {
            chip.label.clone()
        };
        let label = text.fit(&label, type_token(12.5), width - space_token(28.0));
        let cw = text.width(&label, type_token(12.5)) + space_token(24.0);
        if cx > x && cx + cw > x + width {
            cx = x;
            cy += chip_h + row_gap;
        }
        let r = Rect::new(cx, cy, cw, chip_h);
        let (fill, border, ink) = chip_colors(chip.tone, pal);
        p.rounded_rect(r, chip_h / 2.0, fill);
        p.border(r, chip_h / 2.0, stroke::HAIRLINE, border);
        if chip.action.is_some() && r.contains(app.hover) {
            p.border(r, chip_h / 2.0, stroke::EMPHASIS, pal.focus);
        }
        text.draw_center(
            p,
            &label,
            cx + cw / 2.0,
            cy + 17.5,
            type_token(12.5),
            ink,
            chip.action.is_some(),
        );
        if chip.action.is_some() {
            app.hits.push(r, format!("qchip:{}", *action_index - 1));
        }
        cx += cw + space_token(8.0);
    }
    cy - y + chip_h + space_token(10.0)
}

#[allow(clippy::too_many_arguments)]
fn draw_list(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    results: &[ScoredItem],
    chips: &OverlayChips,
    mut action_index: usize,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    pal: &Pal,
    glass: bool,
) {
    let heading = if results.is_empty() {
        "No results"
    } else if app.query.trim().is_empty() && app.filter.is_none() {
        "Recents and frequents"
    } else {
        "Top results"
    };
    chrome::heading(text, p, heading, x + 2.0, y + 16.0, pal);
    text.draw_right(
        p,
        &format!(
            "{} result{}",
            results.len(),
            if results.len() == 1 { "" } else { "s" }
        ),
        x + w,
        y + 16.0,
        type_token(12.0),
        pal.faint,
        false,
    );
    if results.is_empty() {
        let panel = Rect::new(x, y + 28.0, w, h - 28.0);
        chrome::card(p, panel, pal, glass);
        // Why nothing matched (diagnostic/recovery headline),
        // then clickable widening rewrites, then the generic
        // hint. A clean zero-result query still gets recovery
        // chips; only a query with neither keeps the old text.
        let mut cy = y + 62.0;
        if let Some(headline) = &chips.headline {
            for line in text.wrap(headline, type_token(14.5), w - space_token(44.0), 3) {
                text.draw_bold(
                    p,
                    &line,
                    x + space_token(22.0),
                    cy,
                    type_token(14.5),
                    pal.ink,
                );
                cy += 22.0;
            }
            cy += 6.0;
        }
        if !chips.recovery.is_empty() {
            let recovery: Vec<&OverlayChip> = chips.recovery.iter().collect();
            cy += draw_query_chips(
                app,
                text,
                p,
                &recovery,
                x + space_token(22.0),
                cy - 14.0,
                w - space_token(44.0),
                pal,
                &mut action_index,
            ) + 8.0;
        }
        let hint = if chips.headline.is_some() || !chips.recovery.is_empty() {
            "Click a suggestion or press its Alt+number to apply it. Prefixes scope results: file: clip: app: set: act: saved:, > for actions, = for calculator. Clipboard and saved searches use their canonical stores unless opted out; sensitive entries are always hidden. Ctrl+S saves the current query."
        } else {
            "Nothing matches. Try fewer letters, a category prefix like file: or saved:, > for actions, or a calculation like 128*46. Clipboard and saved searches use their canonical stores unless opted out; sensitive entries are always hidden. Ctrl+S saves the current query."
        };
        for line in text.wrap(hint, type_token(14.0), w - space_token(44.0), 6) {
            if cy > y + h - 24.0 {
                break;
            }
            text.draw(
                p,
                &line,
                x + space_token(22.0),
                cy,
                type_token(14.0),
                pal.muted,
            );
            cy += 21.0;
        }
        return;
    }
    let row_h = row_pitch();
    let visible_rows = ((h - 28.0) / row_h).floor().max(1.0) as usize;
    if app.selected < app.scroll {
        app.scroll = app.selected;
    } else if app.selected >= app.scroll + visible_rows {
        app.scroll = app.selected + 1 - visible_rows;
    }
    let now = app.now();
    let mut cy = y + 28.0;
    for (i, scored) in results
        .iter()
        .enumerate()
        .skip(app.scroll)
        .take(visible_rows)
    {
        let item = &scored.item;
        let r = Rect::new(x, cy, w, row_h - 8.0);
        let selected = i == app.selected;
        if selected {
            // Teal-soft wash + accent edge (shared selection
            // ideology), clipped to the rounded card.
            p.rounded_rect(r, radius_token(12.0), pal.selected);
            p.border(
                r,
                radius_token(12.0),
                stroke::HAIRLINE,
                pal.accent.with_alpha(border_alpha::STANDARD),
            );
            p.rounded_rect(
                Rect::new(r.x(), r.y() + 8.0, 4.0, r.height() - 16.0),
                2.0,
                pal.accent,
            );
        } else {
            chrome::card(p, r, pal, glass);
            if r.contains(app.hover) && !app.dialog_open() {
                p.border(r, radius_token(12.0), stroke::HAIRLINE, pal.border_strong);
            }
        }
        // Quick-select number for the first nine rows.
        if i < 9 {
            text.draw_center(
                p,
                &format!("{}", i + 1),
                x + 18.0,
                cy + 32.0,
                type_token(12.0),
                pal.faint,
                false,
            );
        }
        let disc = Point::new(x + 52.0, cy + 26.0);
        item_icon(text, p, item, disc, icon_token(34.0), pal, selected);
        // Title with matched-letter highlighting.
        let title = text.fit(&item.title, type_token(15.5), w - 300.0);
        draw_highlighted(
            text,
            p,
            &title,
            &scored.matched,
            x + 82.0,
            cy + 24.0,
            type_token(15.5),
            pal,
        );
        let mut subtitle = item.subtitle.clone();
        if scored.uses > 0 {
            subtitle = format!(
                "{subtitle}  ·  used {}x, {}",
                scored.uses,
                relative_time(now, scored.last_used_unix)
            );
        }
        text.draw(
            p,
            &text.fit(&subtitle, type_token(12.0), w - 300.0),
            x + 82.0,
            cy + 43.0,
            type_token(12.0),
            pal.muted,
        );
        // Right: category + honest status; verb on selection.
        let right_x = x + w - space_token(16.0);
        text.draw_right(
            p,
            item.category.singular(),
            right_x,
            cy + 21.0,
            type_token(12.0),
            pal.muted,
            true,
        );
        let status = item.status.label();
        let sw = text.width(status, type_token(11.0));
        p.circle(
            Point::new(right_x - sw - 9.0, cy + 36.0),
            3.5,
            status_color(item.status, pal),
        );
        text.draw_right(
            p,
            status,
            right_x,
            cy + 40.0,
            type_token(11.0),
            status_color(item.status, pal),
            false,
        );
        app.hits.push(r, format!("row:{i}"));
        cy += row_h;
    }
    if results.len() > app.scroll + visible_rows {
        text.draw_center(
            p,
            &format!(
                "{} more below - keep pressing Down",
                results.len() - app.scroll - visible_rows
            ),
            x + w / 2.0,
            y + h - 4.0,
            type_token(11.5),
            pal.faint,
            false,
        );
    }
}

/// Draw a title, matched chars in crab orange bold.
#[allow(clippy::too_many_arguments)]
fn draw_highlighted(
    text: &Text,
    p: &mut Painter,
    title: &str,
    matched: &[usize],
    x: f32,
    baseline: f32,
    size: f32,
    pal: &Pal,
) {
    if matched.is_empty() {
        text.draw_bold(p, title, x, baseline, size, pal.ink);
        return;
    }
    let mut pen = x;
    for (i, ch) in title.chars().enumerate() {
        let s = ch.to_string();
        if matched.contains(&i) {
            text.draw_bold(p, &s, pen, baseline, size, pal.accent_ink);
        } else {
            text.draw_bold(p, &s, pen, baseline, size, pal.ink);
        }
        pen += text.width(&s, size);
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_preview(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    scored: Option<&ScoredItem>,
    notes: &[(String, SourceStatus, String)],
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    pal: &Pal,
    glass: bool,
) {
    let panel = Rect::new(x, y, w, h);
    // Preview paper stays opaque in Glass.
    if glass {
        p.shadow(
            panel,
            radius_token(12.0),
            elevation::RAISED_SM.offset(),
            elevation::RAISED_SM.blur,
            Color::BLACK.with_alpha(shadow_alpha::RAISED),
        );
        p.rounded_rect(panel, radius_token(12.0), pal.paper);
        p.border(panel, radius_token(12.0), stroke::HAIRLINE, pal.border);
    } else {
        chrome::card(p, panel, pal, glass);
    }
    let Some(scored) = scored else {
        text.draw(
            p,
            "Select a result to preview it.",
            x + space_token(22.0),
            y + 42.0,
            type_token(14.0),
            pal.muted,
        );
        return;
    };
    let item = &scored.item;
    // Header: icon disc + heading + chips.
    let disc = Point::new(x + 42.0, y + 44.0);
    item_icon(text, p, item, disc, icon_token(48.0), pal, false);
    let heading = text.fit(&item.preview.heading, type_token(19.0), w - 110.0);
    text.draw_bold(p, &heading, x + 80.0, y + 42.0, type_token(19.0), pal.ink);
    text.draw(
        p,
        &text.fit(&item.subtitle, type_token(12.5), w - 110.0),
        x + 80.0,
        y + 64.0,
        type_token(12.5),
        pal.muted,
    );
    let mut chip_x = x + space_token(22.0);
    chip_x +=
        chrome::chip(text, p, item.category.label(), chip_x, y + 84.0, pal) + space_token(8.0);
    let status = item.status.label();
    let sw = text.width(status, type_token(11.5)) + space_token(18.0);
    p.rounded_rect(
        Rect::new(chip_x, y + 84.0, sw, control_token(22.0)),
        radius_token(11.0),
        status_color(item.status, pal).with_alpha(wash_alpha::STATUS),
    );
    text.draw(
        p,
        status,
        chip_x + 9.0,
        y + 99.5,
        type_token(11.5),
        status_color(item.status, pal),
    );
    chip_x += sw + space_token(8.0);
    if scored.uses > 0 {
        chrome::chip(
            text,
            p,
            &format!("Used {}x", scored.uses),
            chip_x,
            y + 84.0,
            pal,
        );
    }

    // Body.
    let mut cy = y + 140.0;
    for para in &item.preview.body {
        for line in text.wrap(para, type_token(14.0), w - space_token(44.0), 4) {
            if cy > y + h - 210.0 {
                break;
            }
            text.draw(
                p,
                &line,
                x + space_token(22.0),
                cy,
                type_token(14.0),
                pal.ink,
            );
            cy += 20.0;
        }
        cy += 8.0;
    }

    // Provider note: where this result really came from.
    let note = notes
        .iter()
        .find(|(label, _, _)| label == &item.provider)
        .map(|(_, _, note)| note.clone())
        .unwrap_or_default();
    if !note.is_empty() && cy < y + h - 300.0 {
        cy += 10.0;
        chrome::heading(text, p, "Source", x + space_token(22.0), cy, pal);
        cy += 22.0;
        for line in text.wrap(&note, type_token(12.5), w - space_token(44.0), 3) {
            text.draw(
                p,
                &line,
                x + space_token(22.0),
                cy,
                type_token(12.5),
                pal.muted,
            );
            cy += 18.0;
        }
        cy += 6.0;
        let rank_note = if crabby_search::parse_query(&app.query).text.is_empty() {
            if scored.uses > 0 {
                "Ranked by recency and frequency".to_string()
            } else {
                "Suggested".to_string()
            }
        } else {
            format!("Match score: {}", scored.score)
        };
        text.draw(
            p,
            &format!("Provider: {}  ·  {rank_note}", item.provider),
            x + space_token(22.0),
            cy,
            type_token(12.5),
            pal.faint,
        );
    }

    // Metadata.
    let meta_y = y + h - 188.0;
    p.fill_rect(
        Rect::new(
            x + space_token(22.0),
            meta_y - 16.0,
            w - space_token(44.0),
            1.0,
        ),
        pal.border,
    );
    for (i, (label, value)) in item.preview.meta.iter().take(5).enumerate() {
        let ry = meta_y + i as f32 * 23.0;
        text.draw(
            p,
            label,
            x + space_token(22.0),
            ry,
            type_token(12.5),
            pal.faint,
        );
        text.draw_right(
            p,
            &text.fit(value, type_token(12.5), w - 170.0),
            x + w - space_token(22.0),
            ry,
            type_token(12.5),
            pal.muted,
            false,
        );
    }

    // Action button + undo.
    let by = y + h - 62.0;
    let confirming = app.pending_confirm.as_deref() == Some(item.id.as_str());
    let has_host_plan = crabby_search::host_plan(
        &item.action,
        &item.preview.meta,
        &std::env::var("HOME").unwrap_or_default(),
    )
    .is_some();
    let verb = if confirming {
        format!("Confirm: {}", item.action.verb().to_lowercase())
    } else if has_host_plan && app.demo {
        // Demo dry-runs host plans; say so on the button even
        // though the action counts as wired in live mode.
        format!("{}  (Enter dry-runs in demo)", item.action.verb())
    } else if item.action.is_wired() || has_host_plan {
        format!("{}  (Enter)", item.action.verb())
    } else {
        format!("{} - details  (Enter)", item.action.verb())
    };
    let bw = if app.can_undo {
        w - space_token(44.0) - space_token(10.0) - 108.0
    } else {
        w - space_token(44.0)
    };
    let button_r = Rect::new(x + space_token(22.0), by, bw, control_token(42.0));
    chrome::button(
        text,
        p,
        button_r,
        &verb,
        if confirming { Btn::Danger } else { Btn::Accent },
        pal,
        button_r.contains(app.hover),
        14.0,
    );
    app.hits.push(button_r, "execute");
    if app.can_undo {
        let undo_r = Rect::new(
            x + space_token(22.0) + bw + space_token(10.0),
            by,
            108.0,
            control_token(42.0),
        );
        chrome::button(
            text,
            p,
            undo_r,
            "Undo",
            Btn::Normal,
            pal,
            undo_r.contains(app.hover),
            14.0,
        );
        app.hits.push(undo_r, "undo");
    }
}

/// Resolve a bare program name next to this executable first
/// (suite siblings), then PATH. Absolute/relative argv[0]
/// passes through unchanged.
fn is_executable_file(p: &std::path::Path) -> bool {
    let Ok(meta) = std::fs::metadata(p) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn resolve_program(program: &str) -> Option<PathBuf> {
    if program.contains('/') {
        let p = PathBuf::from(program);
        return is_executable_file(&p).then_some(p);
    }
    // Sibling preference is for Crabby suite binaries only:
    // a planted `systemctl`/`gio` beside this executable must
    // not become the system-action program.
    if program.starts_with("crabby-") {
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                let sibling = dir.join(program);
                if is_executable_file(&sibling) {
                    return Some(sibling);
                }
                let sibling_exe = dir.join(format!("{program}.exe"));
                if is_executable_file(&sibling_exe) {
                    return Some(sibling_exe);
                }
            }
        }
    }
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        // Empty/relative PATH entries mean cwd: never resolve
        // a system program from wherever we were launched.
        .filter(|d| d.is_absolute())
        .map(|d| d.join(program))
        .find(|p| is_executable_file(p))
}

/// A trash dir is only emptied when it really is
/// `<home>/.local/share/Trash/{files,info}`: none of the
/// last four components may be a symlink, so a planted
/// `Trash/files -> ~/Documents` cannot turn Empty Trash
/// into recursive deletion outside Trash. (A symlinked
/// home itself stays fine; only the trash tail is checked.)
fn trash_dir_ok(dir: &str) -> bool {
    let path = std::path::Path::new(dir);
    let comps: Vec<String> = path
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    if comps.len() < 5
        || comps[comps.len() - 4] != ".local"
        || comps[comps.len() - 3] != "share"
        || comps[comps.len() - 2] != "Trash"
        || !matches!(comps[comps.len() - 1].as_str(), "files" | "info")
    {
        return false;
    }
    let mut cur = PathBuf::new();
    for (i, comp) in path.components().enumerate() {
        cur.push(comp.as_os_str());
        if i + 4 >= comps.len() {
            match std::fs::symlink_metadata(&cur) {
                Ok(meta) if meta.is_dir() && !meta.file_type().is_symlink() => {}
                _ => return false,
            }
        }
    }
    true
}

/// Poll a just-spawned child for a brief bounded window.
/// `Some(status)` if it already exited (and is reaped),
/// `None` if it is still running when the window closes.
enum ChildCheck {
    Exited(std::process::ExitStatus),
    Running,
    Unknown,
}

fn wait_child_briefly(child: &mut std::process::Child) -> ChildCheck {
    let deadline = std::time::Instant::now() + Duration::from_millis(120);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return ChildCheck::Exited(status),
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    return ChildCheck::Running;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(_) => return ChildCheck::Unknown,
        }
    }
}

/// Execute a validated host plan and report what actually
/// happened. Demo mode dry-runs: seeded fixture items must
/// never spawn real programs or delete a real trash.
/// Returns (status, acted): `acted` is true only when a
/// program really spawned or the filesystem really changed.
fn run_host_plan(plan: &HostPlan, demo: bool) -> (String, bool) {
    if demo {
        return (
            format!(
                "Demo dry run: {} (nothing spawned or changed).",
                plan.describe()
            ),
            false,
        );
    }
    match plan {
        HostPlan::SpawnChain {
            description,
            argv_chain,
        } => {
            let mut tried: Vec<String> = Vec::new();
            let mut failures: Vec<String> = Vec::new();
            for argv in argv_chain {
                let Some(program) = argv.first() else {
                    continue;
                };
                tried.push(program.clone());
                let Some(resolved) = resolve_program(program) else {
                    continue;
                };
                let shown = sanitize_terminal_text(&resolved.display().to_string());
                let mut command = std::process::Command::new(&resolved);
                // Loader/interpreter injection vars must not
                // ride into openers or launched apps.
                for var in [
                    "LD_PRELOAD",
                    "LD_LIBRARY_PATH",
                    "LD_AUDIT",
                    "LD_DEBUG",
                    "LD_PROFILE",
                    "DYLD_INSERT_LIBRARIES",
                    "DYLD_LIBRARY_PATH",
                    "DYLD_FRAMEWORK_PATH",
                    "DYLD_FALLBACK_LIBRARY_PATH",
                    "DYLD_FALLBACK_FRAMEWORK_PATH",
                    "PYTHONPATH",
                    "PYTHONSTARTUP",
                    "PYTHONHOME",
                    "RUBYOPT",
                    "RUBYLIB",
                    "NODE_OPTIONS",
                    "PERL5OPT",
                    "PERL5LIB",
                    "GCONV_PATH",
                    "OPENSSL_CONF",
                    "OPENSSL_ENGINES",
                    "JAVA_TOOL_OPTIONS",
                    "_JAVA_OPTIONS",
                    "BASH_ENV",
                    "ENV",
                ] {
                    command.env_remove(var);
                }
                // Child helpers must not resolve from cwd via
                // empty/relative PATH entries we refused.
                if let Some(path) = std::env::var_os("PATH") {
                    let clean: Vec<_> = std::env::split_paths(&path)
                        .filter(|d| d.is_absolute())
                        .collect();
                    if let Ok(joined) = std::env::join_paths(clean) {
                        command.env("PATH", joined);
                    }
                }
                match command
                    .args(&argv[1..])
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .spawn()
                {
                    Ok(mut child) => {
                        // A program that exits failing within
                        // a brief bounded window did not start
                        // anything: report it and try the next
                        // chain entry instead of claiming
                        // success and closing the overlay. A
                        // quick clean exit (xdg-open, gio) is
                        // a real action; still running after
                        // the window is a started program.
                        match wait_child_briefly(&mut child) {
                            ChildCheck::Exited(status) if status.success() => {
                                return (format!("{description}: {shown} ran successfully."), true);
                            }
                            ChildCheck::Exited(status)
                                if matches!(status.code(), Some(126 | 127)) =>
                            {
                                // 126/127: not executable / not
                                // found -- nothing ran, so the
                                // next chain entry may try.
                                failures.push(format!("{shown} exited with {status}"));
                                continue;
                            }
                            ChildCheck::Exited(status) => {
                                // Any other quick failure may
                                // have performed the action
                                // before failing: running the
                                // next entry would do it twice.
                                return (
                                    format!(
                                        "{description}: {shown} exited with {status}; not trying another opener."
                                    ),
                                    false,
                                );
                            }
                            ChildCheck::Unknown => {
                                // It spawned; do not spawn a
                                // second chain entry on top of
                                // a maybe-running program.
                                return (
                                    format!(
                                        "{description}: started {shown} (pid {}); could not verify it stayed up.",
                                        child.id()
                                    ),
                                    true,
                                );
                            }
                            ChildCheck::Running => {
                                return (
                                    format!("{description}: started {shown} (pid {}).", child.id()),
                                    true,
                                );
                            }
                        }
                    }
                    Err(e) => {
                        // Spawn failure (bad interpreter,
                        // exec format, permissions): the chain
                        // exists for fallbacks, so try the next
                        // entry rather than giving up.
                        failures.push(format!("{shown} failed to start: {e}"));
                        continue;
                    }
                }
            }
            if failures.is_empty() {
                (
                    format!(
                        "{description}: not installed (tried {}); nothing started.",
                        tried.join(", ")
                    ),
                    false,
                )
            } else {
                (
                    format!(
                        "{description}: could not start ({}); nothing started.",
                        failures.join("; ")
                    ),
                    false,
                )
            }
        }
        HostPlan::EmptyTrash { dirs } => {
            let mut removed = 0usize;
            let mut errors = 0usize;
            for dir in dirs {
                if !trash_dir_ok(dir) {
                    // Missing trash is normal; a symlinked or
                    // mis-shaped one is refused, not followed.
                    if std::fs::symlink_metadata(dir).is_ok() {
                        errors += 1;
                    }
                    continue;
                }
                // read_dir/entry failures are errors, not an
                // empty trash: counting them is the difference
                // between "emptied" and a false success.
                let entries = match std::fs::read_dir(dir) {
                    Ok(entries) => entries,
                    Err(_) => {
                        errors += 1;
                        continue;
                    }
                };
                for entry in entries {
                    let entry = match entry {
                        Ok(entry) => entry,
                        Err(_) => {
                            errors += 1;
                            continue;
                        }
                    };
                    let path = entry.path();
                    let result = if path.is_dir() && !path.is_symlink() {
                        std::fs::remove_dir_all(&path)
                    } else {
                        std::fs::remove_file(&path)
                    };
                    match result {
                        Ok(()) => removed += 1,
                        Err(_) => errors += 1,
                    }
                }
            }
            if errors == 0 {
                (
                    format!("Trash emptied: {removed} item(s) permanently deleted."),
                    removed > 0,
                )
            } else {
                (
                    format!(
                        "Trash partially emptied: {removed} deleted, {errors} could not be removed."
                    ),
                    // Partial: stay open so the failure is seen.
                    false,
                )
            }
        }
        HostPlan::CreateFolder { parent } => {
            for n in 0..100 {
                let name = if n == 0 {
                    "New Folder".to_string()
                } else {
                    format!("New Folder {n}")
                };
                let path = PathBuf::from(parent).join(&name);
                match std::fs::create_dir(&path) {
                    Ok(()) => return (format!("Created {}.", path.display()), true),
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(e) => return (format!("Could not create folder in {parent}: {e}"), false),
                }
            }
            (
                format!("Could not create folder in {parent}: too many New Folder names taken."),
                false,
            )
        }
    }
}

/// Display label for a scan root: its file name with
/// terminal-hostile characters stripped (a folder named
/// with ESC/bidi/newline must not inject into the
/// --index-maintain output or the status line).
fn scan_root_label(root: &std::path::Path) -> String {
    root.file_name()
        .map(|n| sanitize_terminal_text(&n.to_string_lossy()))
        .filter(|n| !n.trim().is_empty())
        .unwrap_or_else(|| "root".into())
}

/// Build the index host for the overlay / --index-maintain:
/// scan root (or the home document roots), manifests under
/// the state dir, privacy exclusions on by default.
fn build_index_host(scan_root: Option<PathBuf>, state_dir: PathBuf) -> IndexHost {
    let roots: Vec<PathBuf> = match scan_root {
        Some(root) => vec![root],
        None => crabby_search::providers::home_document_roots(),
    };
    // Distinct roots can share a basename (`~/a/Documents`
    // and `~/b/Documents`): identical labels would make the
    // planner ignore the second root as a duplicate, and
    // identical manifest paths would make them overwrite
    // each other's index. Disambiguate the label and key
    // the manifest filename to the full root path.
    let mut seen_labels: std::collections::HashSet<String> = Default::default();
    let managed: Vec<ManagedRoot> = roots
        .into_iter()
        .map(|root| {
            let base = scan_root_label(&root);
            let mut label = base.clone();
            let mut n = 2;
            while !seen_labels.insert(label.to_ascii_lowercase()) {
                label = format!("{base} ({n})");
                n += 1;
            }
            let manifest = manifest_path_for_root(&state_dir, &label, &root);
            ManagedRoot::open(&label, RootKind::Documents, root, manifest)
        })
        .collect();
    let policy = MaintenancePolicy {
        exclusion_patterns: vec![
            ".git".into(),
            "node_modules".into(),
            "target".into(),
            "*.key".into(),
            "*.pem".into(),
        ],
        ..MaintenancePolicy::default()
    };
    IndexHost::new(managed, policy)
}

/// Resolve the index state dir: explicit --index-state,
/// else $CRABBY_SEARCH_INDEX_STATE, else
/// $XDG_DATA_HOME/crabby-search or
/// ~/.local/share/crabby-search (manifests only). An
/// empty or relative env value is refused outright, not
/// silently anchored under the cwd (or the filesystem
/// root): the operator set it, so honouring a different
/// directory would hide their mistake.
fn resolve_index_state_dir(
    explicit: Option<PathBuf>,
    env_value: Option<std::ffi::OsString>,
) -> Result<PathBuf, String> {
    if let Some(dir) = explicit {
        if !dir.is_absolute() {
            return Err(format!(
                "--index-state must be an absolute path, got {:?}",
                sanitize_terminal_text(&dir.display().to_string())
            ));
        }
        return Ok(dir);
    }
    if let Some(value) = env_value {
        let value = value
            .into_string()
            .map_err(|_| "CRABBY_SEARCH_INDEX_STATE is not valid UTF-8".to_string())?;
        let path = PathBuf::from(&value);
        if value.is_empty() || !path.is_absolute() {
            return Err(format!(
                "CRABBY_SEARCH_INDEX_STATE must be an absolute path, got {:?}",
                sanitize_terminal_text(&value)
            ));
        }
        return Ok(path);
    }
    // Relative env dirs are invalid (XDG spec): never anchor
    // state under a cwd-planted relative path.
    if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
        let p = PathBuf::from(&xdg);
        if p.is_absolute() {
            return Ok(p.join("crabby-search"));
        }
    }
    let home = PathBuf::from(std::env::var("HOME").unwrap_or_default());
    if home.is_absolute() {
        return Ok(home.join(".local/share/crabby-search"));
    }
    // No predictable shared-temp fallback: a pre-planted
    // symlink there would receive index state.
    Err("no absolute per-user data directory (set XDG_DATA_HOME, HOME, or --index-state)".into())
}

fn index_state_dir_or_exit(explicit: Option<PathBuf>) -> PathBuf {
    match resolve_index_state_dir(explicit, std::env::var_os("CRABBY_SEARCH_INDEX_STATE")) {
        Ok(dir) => dir,
        Err(e) => {
            eprintln!("crabby-search: {e}");
            std::process::exit(2);
        }
    }
}

/// Battery discharging, from /sys where present. Unknown
/// (no battery / unreadable) is false: maintenance may run,
/// and the planner's other guards still apply.
fn on_battery() -> bool {
    let Ok(entries) = std::fs::read_dir("/sys/class/power_supply") else {
        return false;
    };
    entries.flatten().any(|entry| {
        // Bounded single-open read: a sysfs status is one
        // word; a pathological entry must not be slurped
        // whole or block maintenance on a special file.
        entry.file_name().to_string_lossy().starts_with("BAT")
            && foundation::fs::read_bytes_bounded(&entry.path().join("status"), 64, true)
                .ok()
                .flatten()
                .map(|b| String::from_utf8_lossy(&b).trim() == "Discharging")
                .unwrap_or(false)
    })
}

fn index_conditions(now: i64) -> MaintenanceConditions {
    MaintenanceConditions {
        now,
        on_battery: on_battery(),
        user_active: false,
        ..MaintenanceConditions::default()
    }
}

// ---------- args + main ----------

struct Args {
    theme: Option<ThemeKind>,
    render: Option<String>,
    demo: bool,
    help: bool,
    query: Option<String>,
    select: usize,
    store: Option<PathBuf>,
    clipboard_store: Option<PathBuf>,
    no_clipboard_store: bool,
    saved_searches: Option<PathBuf>,
    no_saved_searches: bool,
    saved_op: Option<SavedOp>,
    scan_root: Option<PathBuf>,
    index: bool,
    index_cache: Option<PathBuf>,
    index_maintain: bool,
    index_state: Option<PathBuf>,
}

/// Headless saved-search operation (runs against the
/// resolved saved-searches store, prints, exits; no window).
enum SavedOp {
    List,
    Add { name: String, query: String },
    Remove { name: String },
    Run { name: String },
}

fn parse_args() -> Result<Args, String> {
    parse_args_from(std::env::args_os().skip(1))
}

/// Mode combination check shared by argv and env render:
/// --index-maintain does real index work over real roots,
/// so it must never ride along with demo/render (which
/// promise fixture data and no real-store effects), and a
/// render path must name a file.
fn validate_mode(demo: bool, render: Option<&str>, index_maintain: bool) -> Result<(), String> {
    if let Some(path) = render {
        if path.is_empty() {
            return Err("--render needs a non-empty path".into());
        }
    }
    if index_maintain && (demo || render.is_some()) {
        return Err("--index-maintain cannot combine with --demo or --render".into());
    }
    Ok(())
}

fn parse_args_from<I: IntoIterator<Item = std::ffi::OsString>>(
    raw_args: I,
) -> Result<Args, String> {
    // args_os, not args: a non-UTF-8 argument is a usage
    // error, never the panic std::env::args raises.
    let mut argv: Vec<String> = Vec::new();
    for arg in raw_args {
        argv.push(
            arg.into_string()
                .map_err(|_| "arguments must be valid UTF-8".to_string())?,
        );
    }
    let mut a = Args {
        theme: None,
        render: None,
        demo: false,
        help: false,
        query: None,
        select: 0,
        store: None,
        clipboard_store: None,
        no_clipboard_store: false,
        saved_searches: None,
        no_saved_searches: false,
        saved_op: None,
        scan_root: None,
        index: false,
        index_cache: None,
        index_maintain: false,
        index_state: None,
    };
    let mut seen_singletons: std::collections::HashSet<String> = Default::default();
    let mut it = argv.into_iter();
    while let Some(arg) = it.next() {
        let (key, inline) = match arg.split_once('=') {
            Some((k, v)) => (k.to_string(), Some(v.to_string())),
            None => (arg.clone(), None),
        };
        // Boolean flags take no =value: `--demo=false`
        // silently enabling demo (or `--index=false`
        // enabling the index) is the opposite of what the
        // operator wrote.
        let no_value = |name: &str| -> Result<(), String> {
            if inline.is_some() {
                Err(format!("{name} takes no value"))
            } else {
                Ok(())
            }
        };
        let value = |it: &mut std::vec::IntoIter<String>, name: &str| -> Result<String, String> {
            if let Some(v) = &inline {
                return Ok(v.clone());
            }
            match it.next() {
                // `--store --demo` must not persist to a file
                // named `--demo`; use --store=--demo if meant.
                Some(v) if v.starts_with("--") => {
                    Err(format!("{name} needs a value (got flag {v:?})"))
                }
                Some(v) => Ok(v),
                None => Err(format!("{name} needs a value")),
            }
        };
        if matches!(
            key.as_str(),
            "--theme"
                | "--render"
                | "--select"
                | "--store"
                | "--clipboard-store"
                | "--scan-root"
                | "--saved-searches"
                | "--index-cache"
                | "--index-state"
        ) && !seen_singletons.insert(key.clone())
        {
            return Err(format!("duplicate {key}"));
        }
        match key.as_str() {
            "--help" | "-h" => {
                no_value("--help")?;
                a.help = true;
            }
            "--demo" => {
                no_value("--demo")?;
                a.demo = true;
            }
            "--theme" => {
                let v = value(&mut it, "--theme")?;
                a.theme = Some(
                    chrome::theme_from_str(&v)
                        .ok_or_else(|| format!("unknown theme {v:?} (light|dark|glass)"))?,
                );
            }
            "--render" => a.render = Some(value(&mut it, "--render")?),
            "--query" => {
                if a.query.is_some() {
                    return Err("duplicate --query".into());
                }
                a.query = Some(sanitize_query_text(&value(&mut it, "--query")?))
            }
            "--select" => {
                a.select = value(&mut it, "--select")?
                    .parse()
                    .map_err(|_| "--select needs a number".to_string())?
            }
            "--store" => a.store = Some(PathBuf::from(value(&mut it, "--store")?)),
            "--clipboard-store" => {
                a.clipboard_store = Some(PathBuf::from(value(&mut it, "--clipboard-store")?))
            }
            "--no-clipboard-store" => {
                no_value("--no-clipboard-store")?;
                a.no_clipboard_store = true;
            }
            "--no-saved-searches" => {
                no_value("--no-saved-searches")?;
                a.no_saved_searches = true;
            }
            "--scan-root" => a.scan_root = Some(PathBuf::from(value(&mut it, "--scan-root")?)),
            "--saved-searches" => {
                a.saved_searches = Some(PathBuf::from(value(&mut it, "--saved-searches")?))
            }
            "--saved-list" => {
                no_value("--saved-list")?;
                if a.saved_op.is_some() {
                    return Err("only one --saved-* operation at a time".into());
                }
                a.saved_op = Some(SavedOp::List);
            }
            "--saved-add" => {
                if a.saved_op.is_some() {
                    return Err("only one --saved-* operation at a time".into());
                }
                let name = value(&mut it, "--saved-add")?;
                let query = it
                    .next()
                    .filter(|q| !q.starts_with("--"))
                    .ok_or_else(|| "--saved-add needs NAME and QUERY".to_string())?;
                a.saved_op = Some(SavedOp::Add { name, query });
            }
            "--saved-remove" => {
                if a.saved_op.is_some() {
                    return Err("only one --saved-* operation at a time".into());
                }
                let name = value(&mut it, "--saved-remove")?;
                a.saved_op = Some(SavedOp::Remove { name });
            }
            "--saved-run" => {
                if a.saved_op.is_some() {
                    return Err("only one --saved-* operation at a time".into());
                }
                let name = value(&mut it, "--saved-run")?;
                a.saved_op = Some(SavedOp::Run { name });
            }
            "--index" => {
                no_value("--index")?;
                a.index = true;
            }
            "--index-cache" => {
                a.index_cache = Some(PathBuf::from(value(&mut it, "--index-cache")?))
            }
            "--index-maintain" => {
                no_value("--index-maintain")?;
                a.index_maintain = true;
            }
            "--index-state" => {
                a.index_state = Some(PathBuf::from(value(&mut it, "--index-state")?))
            }
            other => return Err(format!("unknown argument {other:?} (try --help)")),
        }
    }
    if a.no_clipboard_store && a.clipboard_store.is_some() {
        return Err("--no-clipboard-store cannot combine with --clipboard-store".into());
    }
    if a.no_saved_searches && a.saved_searches.is_some() {
        return Err("--no-saved-searches cannot combine with --saved-searches".into());
    }
    if a.no_saved_searches && a.saved_op.is_some() {
        return Err("--no-saved-searches cannot combine with --saved-* operations".into());
    }
    validate_mode(a.demo, a.render.as_deref(), a.index_maintain)?;
    Ok(a)
}

const HELP: &str = "\
Crabby Search — Spotlight-like unified search overlay

Usage: crabby-search [--theme light|dark|glass] [--demo]
                     [--query TEXT] [--select N]
                     [--store PATH] [--scan-root PATH]
                     [--clipboard-store PATH | --no-clipboard-store]
                     [--saved-searches PATH | --no-saved-searches]
                     [--saved-list | --saved-add NAME QUERY |
                      --saved-remove NAME | --saved-run NAME]
                     [--index | --index-cache PATH]
                     [--index-maintain] [--index-state PATH]
                     [--render out.png]

  --theme <name>   Start in Light, Dark or Glass (default: light;
                   env CRABBY_SEARCH_THEME works too)
  --demo           Fixture files/clipboard + seeded recents,
                   labelled (render mode implies demo)
  --query <text>   Start with this query (also for screenshots)
  --select <n>     Start with result n selected (screenshots)
  --store <path>   Persist recents/frequents history here
  --clipboard-store <path>
                   Read Crabby Clipboard history from this store
                   file (read-only, refreshes when the store
                   changes; sensitive entries are hidden).
                   Default: the canonical clipboard store
                   ($XDG_DATA_HOME/crabby/clipboard-history.crabby
                   on Linux, ~/Library/Application Support/
                   Crabby/ on macOS, %APPDATA%\\Crabby\\ on
                   Windows), or $CRABBY_CLIPBOARD_STORE.
  --no-clipboard-store
                   Show no clipboard entries
  --saved-searches <path>
                   Store saved searches in this file (created
                   on first save, refreshes when it changes;
                   a foreign file is never overwritten).
                   Default: the canonical saved-searches store
                   (saved-searches.crabby beside the clipboard
                   store above), or
                   $CRABBY_SEARCH_SAVED_SEARCHES.
                   In the overlay: Enter on a saved search
                   applies its query and records the run,
                   Ctrl+S saves the current query under a
                   typed name, Delete removes the selected
                   saved search after a confirm press
  --no-saved-searches
                   Show/store no saved searches
  --saved-list     Print saved searches and exit
  --saved-add <name> <query>
                   Save or replace a named search and exit
  --saved-remove <name>
                   Delete a saved search and exit
  --saved-run <name>
                   Print the saved query, record the run,
                   and exit
  --scan-root <p>  Live-scan this folder instead of home folders
  --index          Use the CrabbyFiles file index (operator +
                   content search: ext: size: modified: path:
                   kind: content:) instead of the bounded scan
  --index-cache <p> Like --index, persisted at <p> and
                   incrementally updated on later runs
  --index-maintain Run one index-maintenance pass over the
                   scan roots, print plan/results/next run,
                   and exit (no window)
  --index-state <p> Directory for index manifests (default:
                   $XDG_DATA_HOME/crabby-search)
  --render <path>  Render one frame headlessly to a PNG and exit
                   (env CRABBY_SEARCH_RENDER works too;
                   CRABBY_SEARCH_RENDER_SIZE=WxH sizes it,
                   CRABBY_SEARCH_STATE=empty|error|loading|dialog
                   forces that state, render only;
                   CRABBY_SEARCH_ACCENT=coral|teal|navy picks
                   the accent, command-pill dot cycles it)
  --help           This text

Type to search. Prefixes scope results: app: file: set: act:
clip: saved:, > for actions, = for calculator (bare math
works too). Up/Down select, Enter runs, Tab cycles
category, Ctrl+1-9 quick-runs, Ctrl+S saves the current
query as a saved search, Delete removes a selected saved
search (confirm press), Ctrl+Z undoes, Esc clears then
closes. The row
under the category chips shows how the query was understood
(scope, terms, phrases, exclusions, operators) with facet
counts on the category chips; a broken operator or an empty
result list offers fix/widening chips - click one or press
its Alt+1..8 number to apply the rewritten query.

Honest limits: apps/settings/system actions are catalogs
whose Enter runs a validated host plan (spawn/open; a missing
program is reported, never faked; demo dry-runs); files are a
bounded live scan of home folders by
default, or the persistent index with --index/--index-cache
(synchronous at startup, capped); index maintenance runs on
the overlay loop with a native watcher (polling fallback) and an armed
next-run timer (--index-maintain for a one-shot pass);
clipboard
entries come from the resolved clipboard store (canonical
default unless opted out) and refresh when the store
changes, with sensitive entries always hidden; saved
searches come from the resolved saved-searches store and
refresh the same way (demo fixture labelled, foreign files
never overwritten, applying one only rewrites the query;
with no usable per-user data directory both stay off and
say so).
";

/// Run one headless saved-search operation. Exit codes:
/// 0 done, 1 refused/not found, 2 usage (handled by caller).
fn run_saved_op(op: &SavedOp, path: &PathBuf) -> i32 {
    let saved = SavedSearches::from_path(path.clone(), crabby_search::now_unix());
    match op {
        SavedOp::List => {
            let entries = saved.list();
            if entries.is_empty() {
                println!("no saved searches ({})", saved.note());
            }
            for entry in entries {
                println!(
                    "{}\t{}\truns={}\tlast_run={}",
                    entry.name, entry.query, entry.run_count, entry.last_run_unix
                );
            }
            0
        }
        SavedOp::Add { name, query } => match saved.save(name, query, crabby_search::now_unix()) {
            Ok((entry, replaced)) => {
                println!(
                    "saved search {:?} {} ({} total)",
                    entry.name,
                    if replaced { "updated" } else { "stored" },
                    saved.len()
                );
                0
            }
            Err(e) => {
                eprintln!("crabby-search: {e}");
                1
            }
        },
        SavedOp::Remove { name } => match saved.delete(name) {
            Ok(true) => {
                println!("saved search {name:?} deleted ({} remain)", saved.len());
                0
            }
            Ok(false) => {
                eprintln!("crabby-search: no saved search named {name:?}");
                1
            }
            Err(e) => {
                eprintln!("crabby-search: {e}");
                1
            }
        },
        SavedOp::Run { name } => match saved.apply(name, crabby_search::now_unix()) {
            Ok(applied) => {
                if let Some(warning) = &applied.warning {
                    eprintln!("crabby-search: {warning}");
                }
                println!("{}", applied.query);
                0
            }
            Err(e) => {
                eprintln!("crabby-search: {e}");
                1
            }
        },
    }
}

/// Initial query from --query, else CRABBY_SEARCH_QUERY,
/// sanitised either way (bidi/format stripped, capped).
fn initial_query(arg_query: Option<&str>, env_query: Option<String>) -> String {
    // Explicit --query "" wins over the env query.
    match arg_query {
        Some(q) => sanitize_query_text(q),
        None => sanitize_query_text(&env_query.unwrap_or_default()),
    }
}

/// Present-but-invalid env is a usage error, never a
/// silent fall-through to live/default behaviour.
fn env_string(name: &str) -> Result<Option<String>, String> {
    match std::env::var_os(name) {
        None => Ok(None),
        Some(v) => v
            .into_string()
            .map(Some)
            .map_err(|_| format!("{name} is not valid UTF-8")),
    }
}

/// Append typed/pasted text to the query through the
/// sanitiser (paste is untrusted: no bidi/format/control,
/// capped at the engine bound).
fn append_query_input(current: &str, input: &str) -> String {
    sanitize_query_text(&format!("{current}{input}"))
}

/// Append typed/pasted text to a saved-search name being
/// entered: same stripping, name-length cap.
fn append_name_input(current: &str, input: &str) -> String {
    sanitize_query_text(&format!("{current}{input}"))
        .chars()
        .take(80)
        .collect()
}

/// Write the rendered PNG. Errors are reported (with the
/// path sanitised for the terminal), never panicked on;
/// an empty path is refused before touching the disk.
fn write_render_png(path: &str, png: &[u8]) -> Result<(), String> {
    if path.is_empty() {
        return Err("--render needs a non-empty path".into());
    }
    let shown = sanitize_terminal_text(path);
    let dest = PathBuf::from(path);
    if !dest
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("png"))
    {
        return Err(format!("--render path must end in .png: {shown}"));
    }
    // Atomic writer refuses symlink/non-regular destinations:
    // render must never write through a planted link.
    crabby_search::store_paths::atomic_write(&dest, png, "render")
        .map_err(|e| format!("could not write {shown}: {e}"))
}

fn main() {
    platform::enable_dpi_awareness();
    // Shared density/scale/text settings (Shell/Explorer
    // sliders), picked up not forked.
    crabby_suite_ui::load_and_publish_density();
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("crabby-search: {e}");
            std::process::exit(2);
        }
    };
    if args.help {
        print!("{HELP}");
        return;
    }
    let env_theme = match env_string("CRABBY_SEARCH_THEME") {
        Ok(v) => v,
        Err(e) => {
            eprintln!("crabby-search: {e}");
            std::process::exit(2);
        }
    };
    if let Some(v) = &env_theme {
        if chrome::theme_from_str(v).is_none() {
            eprintln!(
                "crabby-search: unknown CRABBY_SEARCH_THEME {:?} (light|dark|glass)",
                sanitize_terminal_text(v)
            );
            std::process::exit(2);
        }
    }
    let kind = args
        .theme
        .or_else(|| env_theme.as_deref().and_then(chrome::theme_from_str))
        .unwrap_or(ThemeKind::Light);
    let env_render = match env_string("CRABBY_SEARCH_RENDER") {
        Ok(v) => v,
        Err(e) => {
            eprintln!("crabby-search: {e}");
            std::process::exit(2);
        }
    };
    let render = args.render.clone().or(env_render);
    // Env render counts for the mode rules too: empty
    // CRABBY_SEARCH_RENDER and render+index-maintain are
    // usage errors, not a demo screenshot over real roots.
    if let Err(e) = validate_mode(args.demo, render.as_deref(), args.index_maintain) {
        eprintln!("crabby-search: {e}");
        std::process::exit(2);
    }
    let demo = args.demo || render.is_some();
    // Accent/state/size env, strict, parsed exactly once.
    // State/size fabricate a screenshot frame, so they
    // require render; accent is gui-or-render.
    let env_accent_choice = match env_accent(std::env::var_os("CRABBY_SEARCH_ACCENT")) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("crabby-search: {e}");
            std::process::exit(2);
        }
    };
    let env_state = match env_ui_state(std::env::var_os("CRABBY_SEARCH_STATE")) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("crabby-search: {e}");
            std::process::exit(2);
        }
    };
    let env_size = match env_render_size(std::env::var_os("CRABBY_SEARCH_RENDER_SIZE")) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("crabby-search: {e}");
            std::process::exit(2);
        }
    };
    if render.is_none() && (env_state.is_some() || env_size.is_some()) {
        eprintln!(
            "crabby-search: CRABBY_SEARCH_STATE/RENDER_SIZE require --render: \
             they must not fabricate a screenshot state/size in the live app"
        );
        std::process::exit(2);
    }
    let env_query = match env_string("CRABBY_SEARCH_QUERY") {
        Ok(v) => v,
        Err(e) => {
            eprintln!("crabby-search: {e}");
            std::process::exit(2);
        }
    };
    let query = initial_query(args.query.as_deref(), env_query);
    let store = if demo { None } else { args.store.clone() };
    // Demo/render never touch the real stores; a live launch
    // resolves the canonical defaults unless opted out.
    let clipboard_store = if demo {
        None
    } else {
        resolve_clipboard_store_path(args.clipboard_store.clone(), args.no_clipboard_store)
    };
    let index_cache = if demo {
        None
    } else if let Some(cache) = args.index_cache.clone() {
        Some(Some(cache))
    } else if args.index {
        Some(None)
    } else {
        None
    };
    if let Some(op) = &args.saved_op {
        // Headless saved-search ops never open a window and
        // never mix with demo/render/index maintenance.
        if args.demo || render.is_some() || args.index_maintain {
            eprintln!(
                "crabby-search: --saved-* operations cannot combine with --demo, --render or --index-maintain"
            );
            std::process::exit(2);
        }
        let Some(path) =
            resolve_saved_searches_path(args.saved_searches.clone(), args.no_saved_searches)
        else {
            eprintln!(
                "crabby-search: no saved-searches store (no per-user data directory; \
                 pass --saved-searches PATH or set CRABBY_SEARCH_SAVED_SEARCHES)"
            );
            std::process::exit(2);
        };
        std::process::exit(run_saved_op(op, &path));
    }
    if args.index_maintain {
        let state_dir = index_state_dir_or_exit(args.index_state.clone());
        let mut host = build_index_host(args.scan_root.clone(), state_dir);
        let now = crabby_search::now_unix();
        // First tick is due immediately and runs the pass.
        match host.tick(now, index_conditions(now)) {
            HostTick::Ran {
                summary,
                next_run_at,
            } => {
                println!("{}", sanitize_terminal_text(&summary));
                for root in &host.roots {
                    println!(
                        "  {}: {} entries indexed",
                        sanitize_terminal_text(&root.label),
                        root.manifest.entries.len()
                    );
                }
                match next_run_at {
                    Some(at) => println!("next run armed at {at} (in {}s)", (at - now).max(0)),
                    None => println!("no next run armed"),
                }
                println!("{}", sanitize_terminal_text(&host.status_line(now)));
            }
            other => println!("index maintenance: {other:?}"),
        }
        return;
    }
    let saved = if demo {
        SavedSearches::demo(DEMO_NOW_UNIX)
    } else if let Some(path) =
        resolve_saved_searches_path(args.saved_searches.clone(), args.no_saved_searches)
    {
        SavedSearches::from_path(path, crabby_search::now_unix())
    } else {
        SavedSearches::not_wired(crabby_search::now_unix())
    };
    let mut app = App::new(
        kind,
        demo,
        args.scan_root.clone(),
        index_cache,
        store,
        clipboard_store,
        saved,
        query,
        args.select,
    );
    if !demo && (args.scan_root.is_some() || args.index || args.index_cache.is_some()) {
        let state_dir = index_state_dir_or_exit(args.index_state.clone());
        app.index_host = Some(build_index_host(args.scan_root.clone(), state_dir));
    }
    // Shared appearance.accent seeds; per-app env wins.
    app.accent = env_accent_choice.unwrap_or_else(load_shared_accent);
    if let Some(state) = env_state {
        app.ui_state = state;
    }
    let text = Text::load();

    if let Some(path) = render {
        if app.ui_state == UiState::Dialog {
            // Arm (never execute) the confirmation card on
            // the first destructive result for visual QA.
            let results = app.results();
            match results.iter().position(|r| r.item.action.is_destructive()) {
                Some(i) => {
                    app.selected = i;
                    app.pending_confirm = Some(results[i].item.id.clone());
                    app.status =
                        "Destructive action: press Enter again to confirm, Esc to cancel.".into();
                }
                None => {
                    eprintln!(
                        "crabby-search: CRABBY_SEARCH_STATE=dialog found no destructive \
                         result to arm; not rendering a dialog that is not there"
                    );
                    std::process::exit(1);
                }
            }
        }
        let (w, h) = env_size.unwrap_or((1280, 820));
        let mut fb = Framebuffer::new(w, h);
        draw(&mut app, &text, &mut fb, w as f32, h as f32, 1.0);
        let png = encode_png_argb(fb.pixels(), w, h);
        if let Err(e) = write_render_png(&path, &png) {
            eprintln!("crabby-search: {e}");
            std::process::exit(1);
        }
        println!("rendered {} ({w}x{h})", sanitize_terminal_text(&path));
        return;
    }

    let config = WindowConfig {
        title: "Crabby Search".into(),
        width: 1180,
        height: 780,
    };
    let mut window = match create_window(&config) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("crabby-search: {e}");
            std::process::exit(1);
        }
    };
    // The window must not shrink to a bare title bar
    // (#1333): 640x400 keeps query field and a usable results list on screen; the
    // layout degrades without overlap down to there.
    window.set_min_size(640, 400);
    let (mut w, mut h) = window.size();
    // Shared frame pacing + damage: hover moves repaint/
    // present only the damaged region into a retained
    // framebuffer; everything else is a full frame. Pending
    // flags live outside the loop (see PendingRedraw). The
    // 250ms tick cap keeps the index host watcher/arming
    // live without the old 100ms full-repaint wakeups.
    let mut pacer = chrome::motion::frame_pacer();
    pacer.request_redraw();
    let mut damage = DamageSet::new();
    let mut retained: Option<Framebuffer> = None;
    let mut pending = PendingRedraw::default();
    pending.request_full();
    // Index conditions (battery probe reads /sys) cached 5s
    // instead of per-event/per-tick.
    let mut conditions_cache: Option<(Instant, MaintenanceConditions)> = None;
    let mut hover_last_tick = Instant::now();
    let mut hover_prev = app.hover;
    loop {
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
            wait = wait.min(chrome::motion::FRAME_INTERVAL);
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
                if !app.dialog_open() {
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
                app.move_selection(if delta_y > 0.0 { 1 } else { -1 });
                pending.request_full();
            }
            Some(Event::PasteText(s)) => {
                if let Some(name) = &mut app.save_name {
                    *name = append_name_input(name, &s);
                } else {
                    let q = append_query_input(&app.query, &s);
                    app.set_query(q);
                }
                pending.request_full();
            }
            Some(Event::Text(s)) => {
                if let Some(name) = &mut app.save_name {
                    *name = append_name_input(name, &s);
                } else {
                    let q = append_query_input(&app.query, &s);
                    if q != app.query {
                        app.set_query(q);
                    }
                }
                pending.request_full();
            }
            Some(Event::Key {
                key,
                pressed: true,
                modifiers,
            }) => {
                let primary = modifiers.primary();
                // Name-entry mode owns the field: Enter saves,
                // Esc cancels, Backspace edits the name; other
                // keys do not move selection or execute.
                let key = if app.save_name.is_some() {
                    match key {
                        PKey::Enter => app.confirm_save_search(),
                        PKey::Escape => app.cancel_save_search(),
                        PKey::Backspace => {
                            if let Some(name) = &mut app.save_name {
                                name.pop();
                            }
                        }
                        _ => {}
                    }
                    PKey::Unknown(0)
                } else {
                    key
                };
                match key {
                    PKey::Char(c) if primary && c.eq_ignore_ascii_case(&'s') => {
                        app.begin_save_search()
                    }
                    PKey::Delete => app.delete_selected_saved(),
                    PKey::Char(c) if primary && c.eq_ignore_ascii_case(&'z') => app.undo(),
                    PKey::Char(c) if primary && c.eq_ignore_ascii_case(&'k') => {
                        app.set_query(String::new())
                    }
                    PKey::Char(c) if primary && ('1'..='9').contains(&c) => {
                        app.disarm();
                        app.selected = c as usize - '1' as usize;
                        app.execute_selected();
                    }
                    // Alt+1..8 applies a fix/recovery chip
                    // (query rewrite or clear filter only).
                    PKey::Char(c) if modifiers.alt && ('1'..='8').contains(&c) => {
                        app.apply_chip(c as usize - '1' as usize);
                    }
                    PKey::Backspace => {
                        let mut q = app.query.clone();
                        q.pop();
                        app.set_query(q);
                    }
                    PKey::Enter => app.execute_selected(),
                    PKey::Escape => {
                        if app.pending_confirm.is_some() || app.pending_delete.is_some() {
                            app.pending_confirm = None;
                            app.pending_delete = None;
                            app.status = "Cancelled.".into();
                        } else if !app.query.is_empty() || app.filter.is_some() {
                            app.filter = None;
                            app.set_query(String::new());
                        } else {
                            app.close_requested = true;
                        }
                    }
                    PKey::Tab => {
                        app.disarm();
                        let cur = CHIPS.iter().position(|c| *c == app.filter).unwrap_or(0);
                        let next = if modifiers.shift {
                            (cur + CHIPS.len() - 1) % CHIPS.len()
                        } else {
                            (cur + 1) % CHIPS.len()
                        };
                        app.filter = CHIPS[next];
                        app.selected = 0;
                        app.scroll = 0;
                    }
                    PKey::Down => app.move_selection(1),
                    PKey::Up => app.move_selection(-1),
                    PKey::PageDown => app.move_selection(8),
                    PKey::PageUp => app.move_selection(-8),
                    _ => {}
                }
                pending.request_full();
            }
            _ => {}
        }
        if app.close_requested {
            break;
        }
        // Index host tick on the loop timeout: drains the
        // watcher, runs maintenance when the armed time
        // passes or a change settles, re-arms itself.
        let tick_status = if let Some(host) = &mut app.index_host {
            let now = crabby_search::now_unix();
            let conditions = match &conditions_cache {
                Some((at, c)) if at.elapsed() < Duration::from_secs(5) => {
                    let mut c = *c;
                    c.now = now;
                    c
                }
                _ => {
                    let c = index_conditions(now);
                    conditions_cache = Some((Instant::now(), c));
                    c
                }
            };
            match host.tick(now, conditions) {
                HostTick::Ran { .. } | HostTick::ChangeDetected { .. } => {
                    Some(host.status_line(now))
                }
                HostTick::Armed { .. } => None,
            }
        } else {
            None
        };
        if let Some(status) = tick_status {
            app.note_index_tick(status);
            pending.request_full();
        }
        if let Some(copy) = app.pending_copy.take() {
            // Demo never writes the real clipboard (the
            // execute path already withholds copy text;
            // this guards any other producer).
            if !app.demo {
                window.set_clipboard_text(copy);
            }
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
                draw(&mut app, &text, fb, w as f32, h as f32, scale);
                window.present(fb.pixels(), pw, ph);
            } else if let Some(b) = damage.bounding_rect() {
                let clip = Rect::new(
                    b.x.max(0) as f32,
                    b.y.max(0) as f32,
                    b.w.max(0) as f32,
                    b.h.max(0) as f32,
                );
                draw_clipped(&mut app, &text, fb, w as f32, h as f32, scale, Some(clip));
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
mod search_ui_tests {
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
            let pal = search_pal(kind, AccentChoice::Coral);
            assert_eq!(pal.accent, app.accent);
            assert_eq!(pal.accent_ink, app.accent_ink);
            assert_eq!(pal.ink, app.ink);
            assert_eq!(pal.border, app.line);
            assert_eq!(pal.selected, app.teal_soft);
            // Navy accent ink is palette ink, never the sidebar.
            let navy = search_pal(kind, AccentChoice::Navy);
            assert_eq!(navy.accent, app.sidebar);
            assert_eq!(navy.accent_ink, app.ink);
            let teal = search_pal(kind, AccentChoice::Teal);
            assert_eq!(teal.accent, app.teal);
        }
    }

    #[test]
    fn layout_caps_content_rail_and_collapse() {
        let desktop = layout_content(2560.0, 1440.0);
        assert!(desktop.sidebar.is_some());
        assert!(desktop.content_w <= 1720.0);
        assert!(desktop.content_x >= 264.0);
        assert!(desktop.clear_btn.right() <= desktop.content_x + desktop.content_w + 0.5);
        let laptop = layout_content(1366.0, 768.0);
        assert!(laptop.sidebar.is_some());
        assert!(laptop.content_w > 1000.0);
        assert!(laptop.status_bar.bottom() <= 768.0);
        for r in laptop.nav {
            assert!(r.right() <= 264.0);
        }
        let narrow = layout_content(800.0, 600.0);
        assert!(narrow.sidebar.is_none());
        assert!(narrow.content_w <= 800.0);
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
    fn results_cache_invalidation() {
        let mut app = App::new(
            ThemeKind::Dark,
            true,
            None,
            None,
            None,
            None,
            SavedSearches::demo(DEMO_NOW_UNIX),
            "terminal".into(),
            0,
        );
        let first = app.cached_results();
        assert!(!first.is_empty());
        assert!(app.results_cache.is_some());
        app.set_query("files".into());
        assert!(app.results_cache.is_none(), "query change invalidates");
        let _ = app.cached_results();
        app.invalidate_results();
        assert!(app.results_cache.is_none() && app.provider_cache.is_none());
    }
}

#[cfg(all(test, unix))]
mod resume1_hardening_tests {
    use super::*;

    #[test]
    fn symlinked_trash_dir_refused() {
        let base =
            std::env::temp_dir().join(format!("crabby-search-trash-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let sentinel = base.join("sentinel");
        let trash = base.join("home/.local/share/Trash");
        std::fs::create_dir_all(&sentinel).unwrap();
        std::fs::create_dir_all(&trash).unwrap();
        std::fs::write(sentinel.join("keep.txt"), b"keep").unwrap();
        std::os::unix::fs::symlink(&sentinel, trash.join("files")).unwrap();
        let dir = trash.join("files");
        assert!(!trash_dir_ok(dir.to_str().unwrap()));
        let plan = HostPlan::EmptyTrash {
            dirs: vec![dir.to_string_lossy().into_owned()],
        };
        let (_msg, acted) = run_host_plan(&plan, false);
        assert!(!acted);
        assert!(sentinel.join("keep.txt").exists());
        // A real trash dir is accepted.
        std::fs::remove_file(trash.join("files")).unwrap();
        std::fs::create_dir_all(trash.join("files")).unwrap();
        assert!(trash_dir_ok(trash.join("files").to_str().unwrap()));
        let _ = std::fs::remove_dir_all(&base);
    }
}

#[cfg(test)]
mod resume2_tests {
    use super::*;

    fn parse(argv: &[&str]) -> Result<Args, String> {
        parse_args_from(argv.iter().map(std::ffi::OsString::from))
    }

    fn demo_app(query: &str) -> App {
        App::new(
            ThemeKind::Light,
            true,
            None,
            None,
            None,
            None,
            SavedSearches::demo(DEMO_NOW_UNIX),
            query.to_string(),
            0,
        )
    }

    #[test]
    fn index_maintain_rejected_with_demo_and_render() {
        assert!(parse(&["--demo", "--index-maintain"]).is_err());
        assert!(parse(&["--render", "out.png", "--index-maintain"]).is_err());
        assert!(parse(&["--index-maintain"]).is_ok());
        // Env-render path goes through the same check.
        assert!(validate_mode(false, Some("out.png"), true).is_err());
        assert!(validate_mode(true, None, true).is_err());
        assert!(validate_mode(false, None, true).is_ok());
    }

    #[test]
    fn boolean_flags_reject_inline_values() {
        for argv in [
            &["--demo=false"][..],
            &["--index=false"][..],
            &["--index-maintain=true"][..],
            &["--no-clipboard-store=x"][..],
            &["--no-saved-searches=x"][..],
            &["--saved-list=x"][..],
            &["--help=x"][..],
        ] {
            assert!(parse(argv).is_err(), "{argv:?}");
        }
        assert!(parse(&["--demo"]).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn non_utf8_argument_is_usage_error_not_panic() {
        use std::os::unix::ffi::OsStringExt;
        let bad = std::ffi::OsString::from_vec(vec![b'-', b'-', 0xff, 0xfe]);
        assert!(parse_args_from([bad]).is_err());
        let bad_value = std::ffi::OsString::from_vec(vec![0xff]);
        assert!(parse_args_from([std::ffi::OsString::from("--query"), bad_value]).is_err());
    }

    #[test]
    fn empty_render_path_refused_and_write_errors_reported() {
        assert!(parse(&["--render", ""]).is_err());
        assert!(parse(&["--render="]).is_err());
        assert!(validate_mode(false, Some(""), false).is_err());
        assert!(write_render_png("", b"png").is_err());
        let base =
            std::env::temp_dir().join(format!("crabby-search-render-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        // Writing over a directory is an error, not a panic,
        // and the hostile path is sanitised in the message.
        let dir_path = base.join("dir.png");
        std::fs::create_dir_all(&dir_path).unwrap();
        let err = write_render_png(dir_path.to_str().unwrap(), b"png").unwrap_err();
        assert!(err.contains("could not write"), "{err}");
        assert!(write_render_png(base.join("notes.txt").to_str().unwrap(), b"png").is_err());
        let ok_path = base.join("sub/out.png");
        write_render_png(ok_path.to_str().unwrap(), b"png").unwrap();
        assert_eq!(std::fs::read(&ok_path).unwrap(), b"png");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn index_state_env_empty_or_relative_refused() {
        for bad in ["", "relative/state", "./state"] {
            assert!(
                resolve_index_state_dir(None, Some(bad.into())).is_err(),
                "{bad:?}"
            );
        }
        let abs = if cfg!(windows) {
            "C:\\state"
        } else {
            "/tmp/state"
        };
        assert_eq!(
            resolve_index_state_dir(None, Some(abs.into())).unwrap(),
            PathBuf::from(abs)
        );
        // Explicit relative --index-state is refused too.
        assert!(resolve_index_state_dir(Some(PathBuf::from("rel")), Some("".into())).is_err());
    }

    #[test]
    fn demo_copy_is_dry_run() {
        let mut app = demo_app("128*46");
        app.execute_selected();
        assert!(app.pending_copy.is_none());
        assert!(
            app.status.contains("real clipboard is unchanged"),
            "{}",
            app.status
        );
    }

    #[test]
    fn index_tick_preserves_pending_confirmation() {
        let mut app = demo_app("report");
        app.pending_confirm = Some("actions:empty-trash".into());
        app.status = "Destructive action: press Enter again to confirm, Esc to cancel.".into();
        app.note_index_tick("Index: 3 roots, next run armed.".into());
        assert!(app.status.contains("press Enter again"), "{}", app.status);
        app.pending_confirm = None;
        app.pending_delete = Some("mine".into());
        app.note_index_tick("Index tick.".into());
        assert!(app.status.contains("press Enter again"), "{}", app.status);
        app.pending_delete = None;
        app.note_index_tick("Index tick.".into());
        assert_eq!(app.status, "Index tick.");
    }

    #[cfg(unix)]
    #[test]
    fn spawn_chain_tries_next_and_never_fakes_started() {
        // A quick non-126/127 failure may have performed
        // the action: no fall-through (would do it twice).
        let plan = HostPlan::SpawnChain {
            description: "test".into(),
            argv_chain: vec![vec!["/bin/false".into()], vec!["/bin/true".into()]],
        };
        let (msg, acted) = run_host_plan(&plan, false);
        assert!(!acted, "{msg}");
        assert!(msg.contains("not trying another opener"), "{msg}");
        // 127 (not found) ran nothing: fall through.
        let base127 =
            std::env::temp_dir().join(format!("crabby-search-spawn127-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base127);
        std::fs::create_dir_all(&base127).unwrap();
        let missing = base127.join("missing");
        std::fs::write(&missing, "#!/bin/sh\nexit 127\n").unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&missing, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let plan = HostPlan::SpawnChain {
            description: "test".into(),
            argv_chain: vec![
                vec![missing.to_string_lossy().into_owned()],
                vec!["/bin/true".into()],
            ],
        };
        let (msg, acted) = run_host_plan(&plan, false);
        assert!(acted, "{msg}");
        assert!(msg.contains("/bin/true"), "{msg}");
        let _ = std::fs::remove_dir_all(&base127);
        // All failing: not acted, never "started".
        let plan = HostPlan::SpawnChain {
            description: "test".into(),
            argv_chain: vec![vec!["/bin/false".into()]],
        };
        let (msg, acted) = run_host_plan(&plan, false);
        assert!(!acted, "{msg}");
        assert!(!msg.contains("started /"), "{msg}");
        // Spawn failure (bad interpreter) also falls through.
        let base =
            std::env::temp_dir().join(format!("crabby-search-spawn-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let bad = base.join("bad-interp");
        std::fs::write(&bad, "#!/nonexistent/crabby-interp\nexit 0\n").unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&bad, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let plan = HostPlan::SpawnChain {
            description: "test".into(),
            argv_chain: vec![
                vec![bad.to_string_lossy().into_owned()],
                vec!["/bin/true".into()],
            ],
        };
        let (msg, acted) = run_host_plan(&plan, false);
        assert!(acted, "{msg}");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn empty_trash_read_errors_are_not_false_success() {
        use std::os::unix::fs::PermissionsExt;
        let base = std::env::temp_dir().join(format!(
            "crabby-search-trash-err-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&base);
        let files = base.join("home/.local/share/Trash/files");
        std::fs::create_dir_all(&files).unwrap();
        std::fs::write(files.join("keep.txt"), b"keep").unwrap();
        std::fs::set_permissions(&files, std::fs::Permissions::from_mode(0o000)).unwrap();
        if std::fs::read_dir(&files).is_ok() {
            // Running as root: permissions do not block reads.
            std::fs::set_permissions(&files, std::fs::Permissions::from_mode(0o755)).unwrap();
            let _ = std::fs::remove_dir_all(&base);
            return;
        }
        let plan = HostPlan::EmptyTrash {
            dirs: vec![files.to_string_lossy().into_owned()],
        };
        let (msg, acted) = run_host_plan(&plan, false);
        std::fs::set_permissions(&files, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(!acted, "{msg}");
        assert!(msg.contains("could not be removed"), "{msg}");
        assert!(files.join("keep.txt").exists());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn scan_root_label_and_query_inputs_sanitised() {
        let label = scan_root_label(std::path::Path::new("/tmp/evil\u{1b}[31m\nroot\u{202e}"));
        assert!(!label.chars().any(|c| c.is_control()), "{label:?}");
        assert!(!label.contains('\u{202e}'), "{label:?}");
        // --query, env query, and paste all strip bidi/format
        // and cap.
        let args = parse(&["--query", "rep\u{202e}ort\u{2066}"]).unwrap();
        assert_eq!(args.query.as_deref(), Some("report"));
        assert_eq!(initial_query(None, Some("a\u{202e}b\nc".into())), "abc");
        assert_eq!(append_query_input("rep", "\u{202e}ort\u{7}"), "report");
        let capped = append_query_input("", &"x".repeat(5_000));
        assert_eq!(capped.chars().count(), 1_024);
    }
}

#[cfg(test)]
mod search6_tests {
    use super::*;

    fn parse(argv: &[&str]) -> Result<Args, String> {
        parse_args_from(argv.iter().map(std::ffi::OsString::from))
    }

    #[test]
    fn cli_flag_values_and_duplicates_refused() {
        assert!(parse(&["--store", "--demo"]).is_err());
        assert!(parse(&["--saved-add", "--demo", "q"]).is_err());
        assert!(parse(&["--render", "a.png", "--render", "b.png"]).is_err());
        assert!(parse(&["--store=a", "--store=b"]).is_err());
        assert!(parse(&["--query", "a", "--query", "b"]).is_err());
        // Explicit empty query wins over env.
        assert_eq!(initial_query(Some(""), Some("env".into())), "");
    }

    #[cfg(unix)]
    #[test]
    fn render_symlink_refused_victim_unchanged() {
        let base =
            std::env::temp_dir().join(format!("crabby-search6-render-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let victim = base.join("victim.txt");
        std::fs::write(&victim, b"keep").unwrap();
        std::os::unix::fs::symlink(&victim, base.join("out.png")).unwrap();
        assert!(write_render_png(base.join("out.png").to_str().unwrap(), b"png").is_err());
        assert_eq!(std::fs::read(&victim).unwrap(), b"keep");
        let _ = std::fs::remove_dir_all(&base);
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
        let mut app = App::new(
            ThemeKind::Dark,
            true,
            None,
            None,
            None,
            None,
            SavedSearches::demo(DEMO_NOW_UNIX),
            String::new(),
            0,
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
        assert_eq!(shadow_alpha::RAISED, 60);
    }

    #[test]
    fn scrim_wash_alpha_levels_pinned() {
        assert_eq!(scrim_alpha::LIGHT, 90);
        assert_eq!(wash_alpha::CHIP, 28);
        assert_eq!(wash_alpha::TINT, 36);
        assert_eq!(wash_alpha::STATUS, 30);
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
        assert_eq!(border_alpha::STANDARD, 160);
        assert_eq!(ink_alpha::STRONG, 200);
        assert_eq!(border_alpha::CHIP_SOFT, 120);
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
            (elevation::RAISED_SM, 3.0, 9.0),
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
        for nominal in [9.0, 13.0, 34.0, 48.0] {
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
        assert_eq!(stroke::GLYPH_HEAVY, 2.6);
        assert_eq!(stroke::HANDLE, 2.8);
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
        assert_eq!(breakpoint::SIDEBAR_COMPACT_W, 980.0);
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
        assert_eq!(dialog::CONFIRM_MD.width, 540.0);
        assert_eq!(dialog::CONFIRM_MD.height, 260.0);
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
        assert_eq!(panel_size::LIST_W_MAX, 760.0);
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
        assert_eq!(row_pitch::NAV, 48.0);
        assert_eq!(row_pitch::RESULT, 60.0);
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
        for nominal in [22.0, 24.0, 26.0, 32.0, 36.0, 42.0, 44.0] {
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
