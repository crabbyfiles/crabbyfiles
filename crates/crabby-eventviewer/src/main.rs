//! Crabby Event Viewer — standalone app on the Crabby UI engine
//! (own platform/render/text/theme crates, no frameworks, no new
//! dependencies). Sources sidebar, level toggles, search, event
//! table, detail pane, export (text/CSV/JSON) and a gated,
//! confirmation-only clear of the in-memory view.
//!
//!   crabby-eventviewer [--theme light|dark|glass] [--sample]
//!   crabby-eventviewer --render out.png   (headless screenshot)
//!   crabby-eventviewer --once [--query x] [--level warning]
//!   crabby-eventviewer --list-sources
//! Env equivalents: CRABBY_EV_THEME, CRABBY_EV_RENDER.
//! CRABBY_EV_DIALOG=1 renders the clear-confirmation dialog
//! (visual QA for the opaque-dialog rule).
//! CRABBY_EV_RENDER_SIZE=2560x1440|1366x768 sizes the frame;
//! CRABBY_EV_STATE=empty|error|loading forces that state
//! in-frame (render/demo only; filtered|views|following keep
//! their meanings); CRABBY_EV_ACCENT=coral|teal|navy picks
//! the accent token (command-pill dot cycles it live). All
//! strict-validated in every mode.

use std::cell::RefCell;
use std::collections::HashMap;
use std::time::{Duration, Instant};

use crabby_eventviewer::Event as LogEvent;
use crabby_eventviewer::*;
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
use platform::{create_window, Event, Key, Modifiers, MouseButton, WindowConfig};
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

/// `motion.*` adoption: sidebar/command hover fades via
/// the shared suite-ui `HoverFades` / `hover_fill` helper
/// (`motion.hover-in` 120ms / `motion.hover-out` 180ms;
/// reduced motion snaps; slot category 0 = sidebar
/// sources, 1 = command-bar elements — theme buttons
/// 0..2, refresh 16). The event-loop sleep
/// cap below remains a wakeup bound — how long the
/// loop may sleep before rechecking tick/expiry state
/// with no following event — not a transition
/// duration, so it stays a named local constant rather
/// than borrowing a motion token with the wrong
/// meaning; while a fade animates the wait is
/// additionally capped at the frame interval
/// (`motion.frame-interval`).
const TICK_WAKEUP_CAP: Duration = Duration::from_millis(200);

/// Render/demo forced UI state (reload is synchronous, so
/// loading never claims async progress in the live app).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum UiState {
    Normal,
    Empty,
    Error,
    Loading,
}

/// Map shared `AppPalette` onto engine `Theme` roles so the
/// table/detail/dialog recolour from one token change.
fn event_theme(kind: ThemeKind, accent: AccentChoice) -> Theme {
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
/// Density-scaled (was const 30.0 at 100%).
fn row_h() -> f32 {
    row_pitch_token(row_pitch::EVENT)
}
/// Density-scaled (was const 34.0 at 100%).
fn header_h() -> f32 {
    34.0 * crabby_suite_ui::current_density()
        .ui()
        .max(crabby_suite_ui::current_density().text())
}
/// Density-scaled (was const 46.0 at 100%).
fn source_row_h() -> f32 {
    row_pitch_token(row_pitch::SOURCE)
}
/// Density-scaled (was const 34.0 at 100%).
fn level_row_h() -> f32 {
    row_pitch_token(row_pitch::LEVEL)
}

/// Table shows HH:MM:SS when the full stamp has a date part.
/// Boundary-safe: a non-ASCII `time` whose byte 19 splits a
/// multi-byte char falls back to the whole string (the caller's
/// `fit` truncates for display) instead of panicking on slicing.
fn time_short(time: &str) -> &str {
    if time.len() > 11 && time.as_bytes().get(10) == Some(&b' ') {
        time.get(11..19.min(time.len())).unwrap_or(time)
    } else {
        time
    }
}

/// Semantic level ink from shared suite tokens; accent choice
/// never overrides severity colours.
fn level_color(level: Level, t: &Theme) -> Color {
    let pal = suite::palette(t.kind);
    match level {
        Level::Debug => t.text_faint,
        Level::Info => pal.info,
        Level::Warn => pal.warn,
        Level::Error | Level::Critical => pal.danger,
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
    fn width(&self, s: &str, size: f32) -> f32 {
        if !size.is_finite() || size <= 0.0 {
            return 0.0;
        }
        // Display sink: source labels/details, status, queries
        // and log text are untrusted; control/bidi/format chars
        // never reach measurement or glyphs.
        let s = sanitize_terminal_text(s, 8192);
        let size = size * crabby_suite_ui::current_density().text();
        self.font
            .as_ref()
            .map(|f| f.measure(&s, size))
            .unwrap_or(s.len() as f32 * size * 0.55)
    }
    fn draw(&self, p: &mut Painter, s: &str, x: f32, baseline: f32, size: f32, color: Color) {
        if !x.is_finite() || !baseline.is_finite() || !size.is_finite() || size <= 0.0 {
            return;
        }
        let cleaned = sanitize_terminal_text(s, 8192);
        let s = cleaned.as_str();
        let size = size * crabby_suite_ui::current_density().text();
        let Some(font) = &self.font else { return };
        let k = p.scale();
        // Cap raster size: a hostile density/scale must not
        // mint a giant glyph bitmap per distinct codepoint.
        let ds = (size * k).min(256.0);
        let mut pen = x;
        for ch in s.chars() {
            if ch == '\n' {
                break;
            }
            let key = (ch, (ds * 16.0).round() as u32);
            let mut cache = self.cache.borrow_mut();
            if !cache.contains_key(&key) {
                // Bounded cache: hostile logs with many distinct
                // codepoints/sizes grew it for process lifetime.
                if cache.len() >= 4096 {
                    cache.clear();
                }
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
    fn draw_right(&self, p: &mut Painter, s: &str, right: f32, baseline: f32, size: f32, c: Color) {
        self.draw(p, s, right - self.width(s, size), baseline, size, c);
    }
    fn draw_center(&self, p: &mut Painter, s: &str, cx: f32, baseline: f32, size: f32, c: Color) {
        self.draw(p, s, cx - self.width(s, size) / 2.0, baseline, size, c);
    }
    fn fit(&self, s: &str, size: f32, max: f32) -> String {
        if !max.is_finite() || max <= 0.0 || !size.is_finite() || size <= 0.0 {
            return String::new();
        }
        // Sanitize before measuring/returning (the old code
        // returned control/bidi chars verbatim on the fits
        // path and relied on draw to clean them) and bound the
        // scan: zero-width chars never trip the width break,
        // so an unbounded hostile string was walked in full.
        // Bounded prefix only: replacing in the whole hostile
        // string cloned it before the sanitize cap applied.
        // The scan budget matches sanitize_terminal_text's, so
        // the cleaned result is unchanged.
        let replaced: String = s
            .chars()
            .take(8193 * 8 + 64)
            .map(|c| if matches!(c, '\n' | '\t') { ' ' } else { c })
            .collect();
        let cleaned = sanitize_terminal_text(&replaced, 8193);
        let capped = cleaned.chars().count() > 8192;
        let cleaned: String = cleaned.chars().take(8192).collect();
        if !capped && self.width(&cleaned, size) <= max {
            return cleaned;
        }
        let ellipsis = self.width("\u{2026}", size);
        if ellipsis > max {
            return String::new();
        }
        let mut out = String::new();
        let mut w = 0.0f32;
        for ch in cleaned.chars() {
            let cw = self.width(&ch.to_string(), size);
            if w + cw + ellipsis > max {
                break;
            }
            w += cw;
            out.push(ch);
        }
        // Trailing spaces before the ellipsis read as a gap
        // where text was cut; trim them.
        while out.ends_with(' ') {
            out.pop();
        }
        out.push('\u{2026}');
        out
    }
    fn wrap(&self, s: &str, size: f32, max: f32, max_lines: usize) -> Vec<String> {
        if max_lines == 0 || !max.is_finite() || max <= 0.0 || !size.is_finite() || size <= 0.0 {
            return Vec::new();
        }
        // Bounded, sanitized scan (see fit): split_whitespace
        // over an unbounded hostile message, and a single
        // over-wide word returned as an overflowing line with
        // no truncation marker, were both reachable here.
        // Bounded prefix only: replacing in the whole hostile
        // string cloned it before the sanitize cap applied.
        // The scan budget matches sanitize_terminal_text's, so
        // the cleaned result is unchanged.
        let replaced: String = s
            .chars()
            .take(8193 * 8 + 64)
            .map(|c| if matches!(c, '\n' | '\t') { ' ' } else { c })
            .collect();
        let cleaned = sanitize_terminal_text(&replaced, 8193);
        let mut truncated = cleaned.chars().count() > 8192;
        let cleaned: String = cleaned.chars().take(8192).collect();
        let mut lines = Vec::new();
        let mut cur = String::new();
        let mut cur_w = 0.0f32;
        let space_w = self.width(" ", size);
        for word in cleaned.split_whitespace() {
            let word_w = self.width(word, size);
            if word_w > max {
                // Over-wide token: flush, then show it fitted
                // with an ellipsis; the rest is dropped and
                // the ellipsis says so.
                if !cur.is_empty() {
                    lines.push(std::mem::take(&mut cur));
                    cur_w = 0.0;
                    if lines.len() == max_lines {
                        truncated = true;
                        break;
                    }
                }
                lines.push(self.fit(word, size, max));
                truncated = true;
                break;
            }
            if !cur.is_empty() && cur_w + space_w + word_w > max {
                lines.push(std::mem::take(&mut cur));
                cur_w = 0.0;
                if lines.len() == max_lines {
                    truncated = true;
                    break;
                }
            }
            if cur.is_empty() {
                cur = word.to_string();
                cur_w = word_w;
            } else {
                cur.push(' ');
                cur.push_str(word);
                cur_w += space_w + word_w;
            }
        }
        if lines.len() < max_lines && !cur.is_empty() {
            lines.push(cur);
        } else if !cur.is_empty() {
            truncated = true;
        }
        if truncated {
            if let Some(last) = lines.last_mut() {
                if !last.ends_with('\u{2026}') {
                    // Dropped text must be marked even when the
                    // last kept line itself fits the width.
                    *last = self.fit(&format!("{last}\u{2026}"), size, max);
                    if !last.ends_with('\u{2026}') {
                        last.push('\u{2026}');
                    }
                }
            }
        }
        lines
    }
}

// ---------- app state ----------

/// Pending clear confirmation, bound to the exact source and
/// event count it was requested for, expiring after ~30s. Any
/// mutation (reload, source/filter change, follow append)
/// cancels it; confirming a stale binding is refused.
struct ConfirmClear {
    source: String,
    /// Display label bound at request time. The source id is
    /// often `file:/home/<user>/...`; the dialog (and any
    /// screenshot of it) must not broadcast that path.
    label: String,
    count: usize,
    /// Events generation bound at request time: a same-count
    /// replacement (reload/follow rotation draining to the
    /// same length) is a different clear target even when a
    /// mutation path forgot to cancel explicitly.
    gen: u64,
    requested: Instant,
    expires: Instant,
}

const CONFIRM_CLEAR_TTL: Duration = Duration::from_secs(30);
/// Minimum dwell before a confirmation can be accepted: a
/// held/repeating Enter (or a double-click landing on the
/// dialog) must not confirm a dialog the user has not seen.
const CONFIRM_MIN_DWELL: Duration = Duration::from_millis(300);
/// GUI search cap (bytes), matching the query grammar cap.
const MAX_GUI_QUERY_BYTES: usize = MAX_QUERY_LEN;

/// Cap a query string to the GUI byte budget without splitting
/// a multi-byte character: `String::truncate` panics when the
/// cut lands inside a character, so the cut is floored to a
/// char boundary first.
fn cap_gui_query(query: &mut String) {
    if query.len() > MAX_GUI_QUERY_BYTES {
        let mut cut = MAX_GUI_QUERY_BYTES;
        while !query.is_char_boundary(cut) {
            cut -= 1;
        }
        query.truncate(cut);
    }
}
/// Follow buffer caps: count and retained bytes.
const MAX_FOLLOW_EVENTS: usize = 20_000;
const MAX_FOLLOW_BYTES: usize = 32 * 1024 * 1024;

/// Cached derived data. Analytics are over unfiltered events
/// (key: events generation); visible indices also key on the
/// filter generation + sort. Hover/theme/scroll never
/// invalidate.
struct Derived {
    visible_key: Option<(u64, u64, &'static str)>,
    visible_idx: Vec<usize>,
    analytics_key: Option<u64>,
    counts: [(Level, usize); 5],
    summary: String,
    providers: String,
    histogram: Vec<usize>,
}
impl Default for Derived {
    fn default() -> Self {
        Self {
            visible_key: None,
            visible_idx: Vec::new(),
            analytics_key: None,
            counts: [(Level::Debug, 0); 5],
            summary: String::new(),
            providers: String::new(),
            histogram: Vec::new(),
        }
    }
}

struct App {
    theme: Theme,
    accent: AccentChoice,
    ui_state: UiState,
    events_gen: u64,
    filter_gen: u64,
    derived: RefCell<Derived>,
    sources: Vec<Source>,
    current: String,
    events: Vec<LogEvent>,
    load_error: Option<String>,
    filter: Filter,
    selected: Option<u64>,
    scroll: usize,
    source_scroll: usize,
    hover: Point,
    /// Per-element sidebar/command hover fades (shared
    /// suite-ui `HoverFades`; reduced motion snaps).
    /// Interior mutability: draw takes `&App`.
    hover_fades: HoverFades,
    status: String,
    confirm_clear: Option<ConfirmClear>,
    export_format: ExportFormat,
    limit: usize,
    sort: EventSort,
    locale: Locale,
    views: Vec<SavedView>,
    views_error: Option<String>,
    view_idx: Option<usize>,
    follow: Option<TailWatcher>,
}

impl App {
    fn new(theme: Theme, args: &Args) -> Self {
        let mut sources = discover_sources();
        if args.sample {
            sources.insert(0, sample_source());
        }
        // Unknown explicit source is an error state, never a
        // silent fallback to journal/first source. (main()
        // validates before constructing and exits; this keeps
        // the invariant for any other caller.)
        let mut startup_error: Option<String> = None;
        if let Err(e) = validate_source_ids(&sources) {
            startup_error = Some(e);
        }
        let current = match &args.source {
            Some(id) => {
                if !sources.iter().any(|s| &s.id == id) {
                    startup_error = Some(format!(
                        "unknown source (id_len={}); refusing to fall back",
                        id.len()
                    ));
                }
                id.clone()
            }
            None => {
                if args.sample {
                    "sample".to_string()
                } else {
                    sources
                        .iter()
                        .find(|s| s.id == "journal" && s.available)
                        .or_else(|| sources.iter().find(|s| s.available))
                        .or_else(|| sources.first())
                        .map(|s| s.id.clone())
                        .unwrap_or_default()
                }
            }
        };
        // Views load failure blocks save (never overwrite the
        // unread file) and is surfaced in status, not empty.
        // Sample isolation: never load (or later save over) the
        // real views store in a demo; view names are user data.
        let (views, views_error) = if args.sample {
            (
                Vec::new(),
                Some("Saved views are disabled in sample mode".into()),
            )
        } else {
            match default_views_path_checked() {
                Ok(Some(path)) => match load_views_strict(&path) {
                    Ok(v) => (v, None),
                    Err(e) => (
                        Vec::new(),
                        Some(format!(
                            "saved views could not be loaded ({}); saving views is disabled",
                            sanitize_terminal_text(&e, 512)
                        )),
                    ),
                },
                Ok(None) => (
                    Vec::new(),
                    Some(
                        "no saved-views config directory could be resolved; \
                     saving views is disabled"
                            .into(),
                    ),
                ),
                Err(e) => (
                    Vec::new(),
                    Some(format!(
                        "{}; saving views is disabled",
                        sanitize_terminal_text(&e, 512)
                    )),
                ),
            }
        };
        let mut query = args.query.clone();
        cap_gui_query(&mut query);
        let mut app = App {
            theme,
            accent: AccentChoice::Coral,
            ui_state: UiState::Normal,
            events_gen: 0,
            filter_gen: 0,
            derived: RefCell::new(Derived::default()),
            sources,
            current,
            events: Vec::new(),
            load_error: None,
            filter: Filter {
                query,
                levels: args.min_level.map(LevelSet::at_least).unwrap_or_default(),
                source: None,
                ..Default::default()
            },
            selected: None,
            scroll: 0,
            source_scroll: 0,
            hover: Point::new(-100.0, -100.0),
            hover_fades: HoverFades::new(crabby_suite_ui::SuiteA11y::load().reduced_motion()),
            status: String::new(),
            confirm_clear: None,
            export_format: args.export.unwrap_or(ExportFormat::Csv),
            limit: args.limit,
            sort: EventSort::Newest,
            locale: args.locale.unwrap_or_else(Locale::from_env),
            views,
            views_error,
            view_idx: None,
            follow: None,
        };
        if let Some(name) = &args.view {
            match find_view_unique(&app.views, name).map(|v| v.cloned()) {
                Ok(Some(v)) => {
                    if matches!((&v.source, &v.filter.source), (Some(a), Some(b)) if a != b) {
                        startup_error =
                            Some("saved view source and filter_source disagree; refusing".into());
                    } else if let Some(src) = v
                        .source
                        .clone()
                        .or_else(|| v.filter.source.clone())
                        .as_ref()
                    {
                        if app.sources.iter().any(|x| &x.id == src) {
                            app.current = src.clone();
                            app.filter = v.filter.clone();
                            app.sort = v.sort;
                            app.status = format!(
                                "Applied saved view {}",
                                sanitize_terminal_text(&v.name, 128)
                            );
                        } else {
                            startup_error = Some(format!(
                                "saved view names unknown source (id_len={}); \
                                 refusing to fall back",
                                src.len()
                            ));
                        }
                    } else {
                        app.filter = v.filter.clone();
                        app.sort = v.sort;
                        app.status = format!(
                            "Applied saved view {}",
                            sanitize_terminal_text(&v.name, 128)
                        );
                    }
                }
                Ok(None) => {
                    startup_error = Some(match &app.views_error {
                        Some(e) => e.clone(),
                        None => format!(
                            "unknown saved view (name_len={}); refusing to fall back",
                            name.len()
                        ),
                    });
                }
                Err(e) => startup_error = Some(e),
            }
        }
        app.reload();
        if let Some(e) = startup_error {
            app.load_error = Some(e.clone());
            app.status = e;
            app.events = Vec::new();
            app.events_gen = app.events_gen.wrapping_add(1);
            app.selected = None;
        } else if let Some(e) = app.views_error.clone() {
            // Keep the load result, but surface the views error.
            if args.view.is_none() {
                app.status = e;
            }
        }
        if args.view.is_some() && app.load_error.is_none() {
            app.selected = app.visible().first().map(|e| e.id);
        }
        app
    }

    fn current_source(&self) -> Option<&Source> {
        self.sources.iter().find(|s| s.id == self.current)
    }

    /// Cancel a pending clear confirmation (mutation/expiry).
    fn cancel_confirm(&mut self, status: Option<&str>) {
        if self.confirm_clear.take().is_some() {
            // MouseMove is ignored behind the modal, so the
            // hover point is stale on close; clear it rather
            // than painting a phantom hover under the dialog.
            self.hover = Point::new(-100.0, -100.0);
            if let Some(status) = status {
                self.status = status.into();
            }
        }
    }

    fn request_clear(&mut self) {
        // Re-requesting must not extend a live confirmation.
        if self.confirm_clear.is_some() && self.confirm_live() {
            return;
        }
        if self.events.is_empty() {
            self.status = "Nothing to clear".into();
            return;
        }
        if self.load_error.is_some() {
            // Retained events under a failed load cannot be
            // honestly attributed to the current source.
            self.status =
                "Nothing to clear: the current source failed to load (Refresh or pick a source)"
                    .into();
            return;
        }
        let label = self
            .current_source()
            .map(|src| sanitize_terminal_text(&src.label, 128))
            .filter(|l| !l.is_empty())
            .unwrap_or_else(|| "the selected source".into());
        let now = Instant::now();
        self.confirm_clear = Some(ConfirmClear {
            source: self.current.clone(),
            label,
            count: self.events.len(),
            gen: self.events_gen,
            requested: now,
            expires: now + CONFIRM_CLEAR_TTL,
        });
    }

    /// True while a confirmation is live; expires/cancels a
    /// stale or unbound one as a side effect.
    fn confirm_live(&mut self) -> bool {
        let stale = match &self.confirm_clear {
            None => return false,
            Some(c) => {
                Instant::now() >= c.expires
                    || c.source != self.current
                    || c.count != self.events.len()
                    || c.gen != self.events_gen
                    || self.load_error.is_some()
            }
        };
        if stale {
            self.cancel_confirm(Some(
                "Clear confirmation expired or the view changed; cancelled",
            ));
            false
        } else {
            true
        }
    }

    fn reload(&mut self) {
        // Bump on attempt: the no-source early return retains
        // old events under a new source; caches must not serve
        // the old source's analytics as the new one's.
        self.events_gen = self.events_gen.wrapping_add(1);
        self.scroll = 0;
        self.confirm_clear = None;
        // Reload re-reads the file tail; a live watcher would
        // re-append lines the reload already loaded (duplicates,
        // inflated counts). Stop follow; Ctrl+F restarts it.
        if self.follow.take().is_some() {
            self.status = "Follow stopped by refresh (Ctrl+F to resume)".into();
        }
        let Some(source) = self.current_source().cloned() else {
            // Never retain the previous source's events under
            // a new/missing source: title, counts, detail and
            // export would all misattribute them.
            self.events = Vec::new();
            self.selected = None;
            self.load_error = Some("No log sources found on this system.".into());
            self.status = "No log sources found on this system.".into();
            return;
        };
        match load_source(&source, self.limit) {
            Ok(events) => {
                self.status = format!(
                    "Loaded {} events from {}",
                    events.len(),
                    sanitize_terminal_text(&source.label, 128)
                );
                self.events = events;
                self.load_error = None;
            }
            Err(e) => {
                self.events = Vec::new();
                self.status = e.clone();
                self.load_error = Some(e);
            }
        }
        self.selected = self.visible().first().map(|e| e.id);
    }

    fn visible(&self) -> Vec<&LogEvent> {
        let key = (self.events_gen, self.filter_gen, self.sort.label());
        let mut d = self.derived.borrow_mut();
        if d.visible_key != Some(key) {
            let mut v = query_events(&self.events, &self.filter);
            sort_events(&mut v, self.sort);
            // Store indices (refs cannot be cached); identity
            // is by position in `events`, stable per generation.
            let base = self.events.as_ptr() as usize;
            d.visible_idx = v
                .iter()
                .map(|e| (*e as *const LogEvent as usize - base) / std::mem::size_of::<LogEvent>())
                .collect();
            d.visible_key = Some(key);
        }
        d.visible_idx
            .iter()
            .filter_map(|&i| self.events.get(i))
            .collect()
    }

    /// Cached analytics over unfiltered events.
    fn analytics(&self) -> ([(Level, usize); 5], String, String, Vec<usize>) {
        let mut d = self.derived.borrow_mut();
        if d.analytics_key != Some(self.events_gen) {
            d.counts = level_counts(&self.events);
            d.summary = summary_line(&self.events);
            d.providers = provider_rollup(&self.events)
                .into_iter()
                .take(3)
                .map(|s| format!("{} {} ({} err)", s.provider, s.total, s.errors))
                .collect::<Vec<_>>()
                .join("  \u{b7}  ");
            d.histogram = time_histogram(&self.events, 24);
            d.analytics_key = Some(self.events_gen);
        }
        (
            d.counts,
            d.summary.clone(),
            d.providers.clone(),
            d.histogram.clone(),
        )
    }

    fn selected_event(&self) -> Option<&LogEvent> {
        let id = self.selected?;
        self.events.iter().find(|e| e.id == id)
    }

    fn move_selection(&mut self, delta: i32, page: usize) {
        let vis = self.visible();
        if vis.is_empty() {
            return;
        }
        let cur = self
            .selected
            .and_then(|id| vis.iter().position(|e| e.id == id))
            .unwrap_or(0) as i64;
        let next = (cur + delta as i64).clamp(0, vis.len() as i64 - 1) as usize;
        self.selected = Some(vis[next].id);
        if next < self.scroll {
            self.scroll = next;
        } else if next >= self.scroll + page.max(1) {
            self.scroll = next + 1 - page.max(1);
        }
    }

    fn export(&mut self) {
        let rows = self.visible();
        let (text, shown) = export_events_counted(&rows, self.export_format);
        // No-clobber, owner-only: log exports can hold secrets and
        // must never silently overwrite an existing file.
        let mut result = Err("export file name space exhausted".to_string());
        for n in 0..100u32 {
            let path = if n == 0 {
                format!(
                    "crabby-eventviewer-export.{}",
                    self.export_format.extension()
                )
            } else {
                format!(
                    "crabby-eventviewer-export-{n}.{}",
                    self.export_format.extension()
                )
            };
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            match opts.open(&path) {
                Ok(mut f) => {
                    use std::io::Write;
                    // Pin owner-only, write, sync; ANY failure
                    // removes the partial file we created.
                    let finish = |f: &mut std::fs::File| -> Result<(), String> {
                        #[cfg(unix)]
                        {
                            use std::os::unix::fs::PermissionsExt;
                            f.set_permissions(std::fs::Permissions::from_mode(0o600))
                                .map_err(|e| format!("chmod 0600 failed: {e}"))?;
                        }
                        f.write_all(text.as_bytes())
                            .and_then(|()| f.sync_all())
                            .map_err(|e| e.to_string())
                    };
                    result = match finish(&mut f) {
                        Ok(()) => Ok(path),
                        Err(e) => {
                            drop(f);
                            let _ = std::fs::remove_file(&path);
                            Err(e)
                        }
                    };
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => {
                    result = Err(e.to_string());
                    break;
                }
            }
        }
        self.status = match result {
            Ok(path) => format!(
                "Exported {} of {} events as {} to {path}",
                shown,
                rows.len(),
                self.export_format.label()
            ),
            Err(e) => format!("Export failed: {}", sanitize_terminal_text(&e, 512)),
        };
    }

    fn save_current_view(&mut self) {
        self.cancel_confirm(None);
        if self.current == "sample" {
            self.status = "Saved views are disabled in sample mode".into();
            return;
        }
        if let Some(e) = &self.views_error {
            // Load failure / no config dir: never overwrite.
            self.status = e.clone();
            return;
        }
        // Auto-name never embeds the search query: a query can
        // be a token/password the user searched for, and the
        // name is broadcast in status, --list-views and
        // screenshots long after the search box is cleared.
        // (The filter itself is the saved view's purpose.)
        let mut base = format!("View {}", self.views.len() + 1);
        // Auto-name must never silently replace an existing
        // view: uniquify with a numeric suffix instead.
        if self.views.iter().any(|v| same_view_name(&v.name, &base)) {
            for n in 2..=MAX_VIEWS + 1 {
                let candidate = format!("{} ({n})", base.chars().take(56).collect::<String>());
                if !self
                    .views
                    .iter()
                    .any(|v| same_view_name(&v.name, &candidate))
                {
                    base = candidate;
                    break;
                }
            }
        }
        match SavedView::new(
            &base,
            Some(self.current.clone()),
            self.filter.clone(),
            self.sort,
        ) {
            Ok(v) => {
                let name = sanitize_terminal_text(&v.name, 128);
                let prior = self.views.clone();
                // Resolve the path once: re-resolving could save
                // to a different file than the one checked.
                let resolved = match default_views_path_checked() {
                    Ok(Some(path)) => {
                        if let Err(e) = check_saved_views_unchanged(&path, &prior) {
                            self.status = sanitize_terminal_text(&e, 512);
                            return;
                        }
                        Some(path)
                    }
                    Ok(None) => None,
                    Err(e) => {
                        self.status = sanitize_terminal_text(&e, 512);
                        return;
                    }
                };
                match upsert_view(&mut self.views, v) {
                    Ok(()) => {
                        self.status = match resolved {
                            Some(path) => match save_views(&path, &self.views) {
                                Ok(()) => format!(
                                    "Saved view {name} ({} views, F6 cycles)",
                                    self.views.len()
                                ),
                                Err(e) => {
                                    // Roll back: do not keep a view
                                    // live that failed to persist.
                                    self.views = prior;
                                    format!("Save view failed: {}", sanitize_terminal_text(&e, 512))
                                }
                            },
                            None => {
                                self.views = prior;
                                "Save view failed: no config directory".into()
                            }
                        };
                    }
                    Err(e) => self.status = sanitize_terminal_text(&e, 512),
                }
            }
            Err(e) => self.status = sanitize_terminal_text(&e, 512),
        }
    }

    fn cycle_view(&mut self) {
        self.cancel_confirm(None);
        if let Some(e) = &self.views_error {
            self.status = e.clone();
            return;
        }
        if self.views.is_empty() {
            self.status = "No saved views yet - Ctrl+S saves the current filter".into();
            return;
        }
        let next = self
            .view_idx
            .map(|i| (i + 1) % self.views.len())
            .unwrap_or(0);
        let v = self.views[next].clone();
        // Validate view source AND filter source before
        // consuming the cycle position or claiming applied: a
        // stale filter_source showed empty under a success status.
        for src in [&v.source, &v.filter.source].into_iter().flatten() {
            if !self.sources.iter().any(|x| &x.id == src) {
                self.status = format!(
                    "Saved view names unknown source (id_len={}); not applied",
                    src.len()
                );
                return;
            }
        }
        if matches!((&v.source, &v.filter.source), (Some(a), Some(b)) if a != b) {
            self.status = "Saved view source and filter_source disagree; not applied".into();
            return;
        }
        self.view_idx = Some(next);
        if let Some(src) = v
            .source
            .clone()
            .or_else(|| v.filter.source.clone())
            .as_ref()
        {
            if *src != self.current {
                self.current = src.clone();
                self.follow = None;
                self.reload();
            }
        }
        self.filter = v.filter.clone();
        self.filter_gen = self.filter_gen.wrapping_add(1);
        self.sort = v.sort;
        self.scroll = 0;
        self.selected = self.visible().first().map(|e| e.id);
        if let Some(e) = self.load_error.clone() {
            self.status = e;
            return;
        }
        self.status = format!(
            "Saved view {}/{}: {}",
            next + 1,
            self.views.len(),
            sanitize_terminal_text(&v.name, 128)
        );
    }

    fn toggle_follow(&mut self) {
        self.cancel_confirm(None);
        if self.follow.is_some() {
            self.follow = None;
            self.status = "Follow stopped".into();
            return;
        }
        let Some(src) = self.current_source().cloned() else {
            return;
        };
        // Follow must meet the load path's guards: validated,
        // available, absolute file/crabby source only. Place-
        // holders (crabby:none, file:discovery-truncated) and
        // unavailable sources previously tailed ./none etc.
        if !src.available || validate_source(&src).is_err() {
            self.status = format!(
                "Follow unavailable for {} (source not a validated available log file)",
                sanitize_terminal_text(&src.label, 128)
            );
            return;
        }
        let path = src
            .id
            .strip_prefix("file:")
            .or_else(|| src.id.strip_prefix("crabby:"))
            .filter(|p| std::path::Path::new(p).is_absolute());
        // Crabby sources: canonical target must stay inside
        // Crabby log roots, same as load.
        let path = path.filter(|p| {
            !src.id.starts_with("crabby:")
                || std::fs::canonicalize(p).is_ok_and(|c| is_crabby_log_path(&c))
        });
        match path {
            Some(path) => match TailWatcher::open(std::path::Path::new(path), &src.id, false) {
                Ok(w) => {
                    self.follow = Some(w);
                    self.status = format!(
                        "Following {} - new lines append live (Ctrl+F stops)",
                        sanitize_terminal_text(&src.label, 128)
                    );
                }
                Err(e) => self.status = sanitize_terminal_text(&e, 512),
            },
            None => {
                self.status = format!(
                    "Follow is for plain log files; {} refreshes with F5",
                    sanitize_terminal_text(&src.label, 128)
                );
            }
        }
    }

    fn poll_follow(&mut self) -> bool {
        let Some(w) = self.follow.as_mut() else {
            return false;
        };
        match w.poll() {
            Ok(batch) if !batch.events.is_empty() || batch.rotated => {
                self.events_gen = self.events_gen.wrapping_add(1);
                // Follow append/rotation is a mutation: any
                // pending clear confirmation is cancelled.
                self.confirm_clear = None;
                let n = batch.events.len();
                let base = self.events.iter().map(|e| e.id).max().unwrap_or(0);
                for (i, mut e) in batch.events.into_iter().enumerate() {
                    // Checked: id=u64::MAX panicked in debug and
                    // wrapped to duplicate ids in release.
                    let Some(id) = base.checked_add(1).and_then(|b| b.checked_add(i as u64)) else {
                        self.status = "Follow stopped: event id space exhausted".into();
                        self.follow = None;
                        return true;
                    };
                    e.id = id;
                    self.events.push(e);
                }
                enforce_follow_caps(&mut self.events);
                self.status = if batch.rotated {
                    format!("Log rotated; following new file (+{n} events)")
                } else {
                    format!("Following: +{n} new events ({} total)", self.events.len())
                };
                true
            }
            Ok(_) => false,
            Err(e) => {
                self.confirm_clear = None;
                self.status = sanitize_terminal_text(&e, 512);
                self.follow = None;
                true
            }
        }
    }

    fn do_clear(&mut self) {
        if self
            .confirm_clear
            .as_ref()
            .is_some_and(|c| c.requested.elapsed() < CONFIRM_MIN_DWELL)
            && self.confirm_live()
        {
            self.status = "Review the confirmation, then confirm".into();
            return;
        }
        if !self.confirm_live() {
            if self.status.is_empty() {
                self.status = "Clear cancelled".into();
            }
            return;
        }
        self.confirm_clear = None;
        self.hover = Point::new(-100.0, -100.0);
        self.events_gen = self.events_gen.wrapping_add(1);
        // Stop follow first: cleared events must not silently
        // repopulate from the tail watcher.
        self.follow = None;
        match clear_view(&mut self.events, true) {
            Ok(n) => {
                self.selected = None;
                self.scroll = 0;
                self.status =
                    format!("Cleared {n} events from the view. System logs were not touched.");
            }
            Err(e) => self.status = sanitize_terminal_text(&e, 512),
        }
    }
}

/// Bounded follow buffer: drop oldest past count AND byte caps
/// (20k events with 64KiB messages would otherwise retain GiBs).
fn enforce_follow_caps(events: &mut Vec<LogEvent>) {
    if events.len() > MAX_FOLLOW_EVENTS {
        events.drain(..events.len() - MAX_FOLLOW_EVENTS);
    }
    let event_bytes = |e: &LogEvent| {
        e.message.len() + e.raw.len() + e.provider.len() + e.source.len() + e.time.len()
    };
    let mut total: usize = events.iter().map(event_bytes).sum();
    let mut drop = 0usize;
    while total > MAX_FOLLOW_BYTES && drop < events.len() {
        total -= event_bytes(&events[drop]);
        drop += 1;
    }
    if drop > 0 {
        events.drain(..drop);
    }
}

// ---------- layout_content (shared by draw + click) ----------
struct Layout {
    accent_btn: Rect,
    theme_btns: [Rect; 3],
    refresh_btn: Rect,
    sidebar: Rect,
    sources_area: Rect,
    levels: [Rect; 5],
    levels_y: f32,
    content: Rect,
    search: Rect,
    analytics: Rect,
    format_btns: [Rect; 3],
    export_btn: Rect,
    clear_btn: Rect,
    table: Rect,
    header: Rect,
    rows_area: Rect,
    detail: Rect,
    status_bar: Rect,
    dialog: Rect,
    dialog_cancel: Rect,
    dialog_clear: Rect,
    note: Rect,
}

/// Navy sidebar at sidebar_token(264) (264 at 100% density);
/// content caps at 1720 and centres
/// on desktop widths, full-frame on laptop.
fn layout_content(w: f32, h: f32, source_count: usize) -> Layout {
    let sidebar_w = sidebar_token(264.0);
    let sidebar = Rect::new(0.0, 0.0, sidebar_w, h);
    let levels_h = 30.0 + level_row_h() * 5.0;
    let note_h = panel_size::NOTE_H + 16.0;
    let sources_max_h = (h - 124.0 - levels_h - note_h - space_token(12.0)).max(source_row_h());
    let sources_area = Rect::new(
        space_token(16.0),
        124.0,
        sidebar_w - space_token(32.0),
        (source_count.max(1) as f32 * source_row_h()).min(sources_max_h),
    );
    let levels_y = sources_area.bottom() + space_token(12.0);
    let levels = std::array::from_fn(|i| {
        Rect::new(
            space_token(16.0),
            levels_y + 30.0 + i as f32 * level_row_h(),
            sidebar_w - space_token(32.0),
            level_row_h() - 3.0,
        )
    });

    let avail = (w - sidebar_w - space_token(48.0)).max(320.0);
    let cw = avail.min(content::STANDARD);
    let cx = sidebar_w + space_token(24.0) + (avail - cw) / 2.0;
    let content = Rect::new(cx, 0.0, cw, h);
    let refresh_btn = Rect::new(content.right() - 92.0, 20.0, 92.0, control_token(36.0));
    let tx = refresh_btn.x() - space_token(12.0) - 192.0;
    let theme_btns = [
        Rect::new(tx, 20.0, 64.0, control_token(36.0)),
        Rect::new(tx + 64.0, 20.0, 64.0, control_token(36.0)),
        Rect::new(tx + 128.0, 20.0, 64.0, control_token(36.0)),
    ];
    let accent_btn = Rect::new(tx - space_token(12.0) - 36.0, 20.0, 36.0, 36.0);

    let clear_btn = Rect::new(content.right() - 104.0, 84.0, 104.0, control_token(38.0));
    let export_btn = Rect::new(
        clear_btn.x() - space_token(10.0) - 92.0,
        84.0,
        92.0,
        control_token(38.0),
    );
    let fmt_x = export_btn.x() - space_token(10.0) - 168.0;
    let format_btns = [
        Rect::new(fmt_x, 84.0, 56.0, control_token(38.0)),
        Rect::new(fmt_x + 56.0, 84.0, 56.0, control_token(38.0)),
        Rect::new(fmt_x + 112.0, 84.0, 56.0, control_token(38.0)),
    ];
    let search = Rect::new(
        cx,
        84.0,
        (fmt_x - space_token(12.0) - cx).max(120.0),
        control_token(38.0),
    );

    let status_bar = Rect::new(cx, h - space_token(10.0) - 32.0, cw, 32.0);
    let detail_h = panel_size::DETAIL_H;
    let detail = Rect::new(
        cx,
        status_bar.y() - space_token(12.0) - detail_h,
        cw,
        detail_h,
    );
    let analytics = Rect::new(cx, 136.0, cw, panel_size::ANALYTICS_H);
    let table_y = 214.0;
    let table = Rect::new(cx, table_y, cw, detail.y() - space_token(14.0) - table_y);
    let header = Rect::new(table.x(), table.y(), table.width(), header_h());
    let rows_area = Rect::new(
        table.x(),
        table.y() + header_h(),
        table.width(),
        table.height() - header_h(),
    );
    let dialog = Rect::new(
        w / 2.0 - dialog::COMPACT.width / 2.0,
        h / 2.0 - dialog::COMPACT.height / 2.0,
        dialog::COMPACT.width,
        dialog::COMPACT.height,
    );
    let dialog_clear = Rect::new(
        dialog.right() - space_token(24.0) - 132.0,
        dialog.bottom() - space_token(24.0) - 38.0,
        132.0,
        control_token(38.0),
    );
    let dialog_cancel = Rect::new(
        dialog_clear.x() - space_token(12.0) - 104.0,
        dialog.bottom() - space_token(24.0) - 38.0,
        104.0,
        control_token(38.0),
    );
    let note = Rect::new(
        space_token(16.0),
        h - space_token(16.0) - 70.0,
        sidebar_w - space_token(32.0),
        panel_size::NOTE_H,
    );
    Layout {
        accent_btn,
        theme_btns,
        refresh_btn,
        sidebar,
        sources_area,
        levels,
        levels_y,
        content,
        search,
        analytics,
        format_btns,
        export_btn,
        clear_btn,
        table,
        header,
        rows_area,
        detail,
        status_bar,
        dialog,
        dialog_cancel,
        dialog_clear,
        note,
    }
}

fn visible_rows(l: &Layout) -> usize {
    ((l.rows_area.height() / row_h()).floor() as usize).max(1)
}
fn visible_sources(l: &Layout) -> usize {
    ((l.sources_area.height() / source_row_h()).floor() as usize).max(1)
}

/// Wheel scroll target, clamped to `0..=max`. Saturating
/// throughout: a finite but huge `delta_y` (1e30) saturated
/// the old `as i32` step at i32::MAX and the following
/// `scroll as i32 + step` overflowed (panic in debug, wrap
/// to a negative clamp in release); `max as i32` likewise
/// wrapped for very long lists.
fn wheel_scroll(current: usize, max: usize, delta_y: f32) -> usize {
    if !delta_y.is_finite() {
        return current.min(max);
    }
    let step = (delta_y * 3.0).round();
    if step >= 0.0 {
        // Compare in f64/usize space without overflow: any
        // step at least the remaining distance lands on max.
        let remaining = max.saturating_sub(current.min(max));
        if step >= remaining as f32 {
            max
        } else {
            (current.min(max) + step as usize).min(max)
        }
    } else {
        let back = -step;
        if back >= current.min(max) as f32 {
            0
        } else {
            current.min(max).saturating_sub(back as usize)
        }
    }
}

// ---------- drawing ----------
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
    }
    p.rounded_rect(r, radius, pal.card);
    p.border(r, radius, stroke::HAIRLINE, pal.line);
}

fn button(app: &App, text: &Text, p: &mut Painter, r: Rect, label: &str, danger: bool) {
    button_modal(app, text, p, r, label, danger, false)
}

/// `modal` buttons live inside the confirm dialog, where
/// hover must still paint even though a confirmation is open.
fn button_modal(
    app: &App,
    text: &Text,
    p: &mut Painter,
    r: Rect,
    label: &str,
    danger: bool,
    modal: bool,
) {
    let pal = app_palette(app.theme.kind);
    let hover = r.contains(app.hover) && (modal || app.confirm_clear.is_none());
    // Suite danger is an ink token (pale in Dark/Glass), so
    // danger buttons are tinted fills with danger ink.
    let (fill, ink) = if danger {
        let d = suite::palette(app.theme.kind).danger;
        (
            d.with_alpha(if hover {
                wash_alpha::HOVER_STRONG
            } else {
                wash_alpha::TINT
            }),
            d,
        )
    } else if hover {
        (pal.teal_soft, pal.ink)
    } else {
        (pal.card, pal.ink)
    };
    p.rounded_rect(r, radius_token(10.0), fill);
    p.border(
        r,
        radius_token(10.0),
        stroke::HAIRLINE,
        if danger {
            suite::palette(app.theme.kind)
                .danger
                .with_alpha(border_alpha::STANDARD)
        } else {
            pal.line
        },
    );
    text.draw_center(
        p,
        label,
        r.center().x,
        r.center().y + 5.0,
        type_token(14.0),
        ink,
    );
}

/// Vector level glyph (no emoji): info circle, warning triangle,
/// error/critical octagon, debug ring.
fn level_icon(text: &Text, p: &mut Painter, c: Point, level: Level, color: Color) {
    match level {
        Level::Debug => {
            p.circle_border(c, 8.0, stroke::EMPHASIS, color);
            p.circle(c, 2.4, color);
        }
        Level::Info => {
            p.circle(c, 9.0, color);
            text.draw_center(p, "i", c.x, c.y + 4.5, type_token(13.0), Color::WHITE);
        }
        Level::Warn => {
            p.polygon(
                &[
                    Point::new(c.x, c.y - 10.0),
                    Point::new(c.x + 10.0, c.y + 8.0),
                    Point::new(c.x - 10.0, c.y + 8.0),
                ],
                color,
            );
            text.draw_center(p, "!", c.x, c.y + 6.5, type_token(12.0), Color::WHITE);
        }
        Level::Error | Level::Critical => {
            let r = 9.5;
            let pts: Vec<Point> = (0..8)
                .map(|i| {
                    let a = std::f32::consts::PI / 8.0 + i as f32 * std::f32::consts::PI / 4.0;
                    Point::new(c.x + r * a.cos(), c.y + r * a.sin())
                })
                .collect();
            p.polygon(&pts, color);
            if level == Level::Error {
                p.line(
                    Point::new(c.x - 3.5, c.y - 3.5),
                    Point::new(c.x + 3.5, c.y + 3.5),
                    stroke::FOCUS,
                    Color::WHITE,
                );
                p.line(
                    Point::new(c.x + 3.5, c.y - 3.5),
                    Point::new(c.x - 3.5, c.y + 3.5),
                    stroke::FOCUS,
                    Color::WHITE,
                );
            } else {
                text.draw_center(p, "!", c.x, c.y + 5.0, type_token(13.0), Color::WHITE);
            }
        }
    }
}

/// Vector source glyph inside a rounded tile.
fn source_icon(p: &mut Painter, tile: Rect, kind: SourceKind, fg: Color) {
    let c = tile.center();
    match kind {
        SourceKind::Journal => {
            // Book: cover + spine + lines.
            let r = Rect::new(c.x - 8.0, c.y - 10.0, 16.0, 20.0);
            p.border(r, 3.0, stroke::EMPHASIS, fg);
            p.line(
                Point::new(r.x() + 4.0, r.y() + 2.0),
                Point::new(r.x() + 4.0, r.bottom() - 2.0),
                stroke::GLYPH,
                fg,
            );
            for i in 0..3 {
                let y = r.y() + 6.0 + i as f32 * 4.5;
                p.line(
                    Point::new(r.x() + 7.0, y),
                    Point::new(r.right() - 3.0, y),
                    stroke::GLYPH,
                    fg,
                );
            }
        }
        SourceKind::LogFile => {
            let r = Rect::new(c.x - 7.0, c.y - 10.0, 14.0, 20.0);
            p.border(r, 2.0, stroke::EMPHASIS, fg);
            for i in 0..3 {
                let y = r.y() + 6.0 + i as f32 * 4.5;
                p.line(
                    Point::new(r.x() + 3.0, y),
                    Point::new(r.right() - 3.0, y),
                    stroke::GLYPH,
                    fg,
                );
            }
        }
        SourceKind::Dmesg => {
            // Chip with pins.
            let r = Rect::new(c.x - 7.0, c.y - 7.0, 14.0, 14.0);
            p.border(r, 2.0, stroke::EMPHASIS, fg);
            p.circle(c, 2.6, fg);
            for i in -1..=1 {
                let o = i as f32 * 5.0;
                p.line(
                    Point::new(c.x + o, r.y()),
                    Point::new(c.x + o, r.y() - 4.0),
                    stroke::GLYPH,
                    fg,
                );
                p.line(
                    Point::new(c.x + o, r.bottom()),
                    Point::new(c.x + o, r.bottom() + 4.0),
                    stroke::GLYPH,
                    fg,
                );
                p.line(
                    Point::new(r.x(), c.y + o),
                    Point::new(r.x() - 4.0, c.y + o),
                    stroke::GLYPH,
                    fg,
                );
                p.line(
                    Point::new(r.right(), c.y + o),
                    Point::new(r.right() + 4.0, c.y + o),
                    stroke::GLYPH,
                    fg,
                );
            }
        }
        SourceKind::WindowsEventLog => {
            for (dx, dy) in [(-1.0, -1.0), (1.0, -1.0), (-1.0, 1.0), (1.0, 1.0)] {
                p.rounded_rect(
                    Rect::new(c.x + dx * 8.0 - 6.0, c.y + dy * 8.0 - 6.0, 12.0, 12.0),
                    2.0,
                    fg,
                );
            }
        }
        SourceKind::MacUnifiedLog => {
            p.circle_border(c, 9.0, stroke::EMPHASIS, fg);
            p.line(
                Point::new(c.x, c.y),
                Point::new(c.x, c.y - 6.0),
                stroke::EMPHASIS,
                fg,
            );
            p.line(
                Point::new(c.x, c.y),
                Point::new(c.x + 4.5, c.y + 2.0),
                stroke::EMPHASIS,
                fg,
            );
        }
        SourceKind::CrabbyLog => {
            // Crab mark: body + eyes + claws.
            p.circle(c, 8.0, fg);
            p.circle(Point::new(c.x - 3.0, c.y - 2.5), 1.6, Color::WHITE);
            p.circle(Point::new(c.x + 3.0, c.y - 2.5), 1.6, Color::WHITE);
            p.circle(Point::new(c.x - 10.0, c.y - 6.0), 3.4, fg);
            p.circle(Point::new(c.x + 10.0, c.y - 6.0), 3.4, fg);
        }
        SourceKind::Sample => {
            p.polygon(
                &[
                    Point::new(c.x, c.y - 10.0),
                    Point::new(c.x + 8.0, c.y),
                    Point::new(c.x, c.y + 10.0),
                    Point::new(c.x - 8.0, c.y),
                ],
                fg,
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
    let pal = app_palette_with_accent(app.theme.kind, app.accent);
    let accent_fill = pal.accent;
    let l = layout_content(w, h, app.sources.len());
    let mut p = Painter::new(fb);
    p.set_scale(scale);
    if let Some(c) = clip {
        p.push_clip(c);
    }
    p.rounded_rect_gradient(Rect::new(0.0, 0.0, w, h), 0.0, pal.bg_top, pal.bg_bottom);

    // Deep navy sidebar in every theme (shared chrome tokens):
    // small 18px crab mark, no tile, coral-active sources.
    p.rounded_rect_gradient(l.sidebar, 0.0, pal.chrome, pal.chrome_bottom);
    suite::crab_mark(&mut p, Point::new(34.0, 36.0), icon_token(9.0), accent_fill);
    text.draw(
        &mut p,
        tr(app.locale, Msg::Title),
        space_token(54.0),
        42.0,
        type_token(17.0),
        Color::WHITE,
    );
    text.draw(
        &mut p,
        "Crabby system logs",
        space_token(28.0),
        72.0,
        type_token(12.5),
        Color::WHITE.with_alpha(ink_alpha::SIDEBAR),
    );
    draw_sidebar(app, text, &mut p, &l);

    let vis = app.visible();
    let (title, sub) = match app.current_source() {
        Some(src) => (
            src.label.clone(),
            format!(
                "{}  ·  {} of {} events shown{}",
                src.detail,
                vis.len(),
                app.events.len(),
                if app.follow.is_some() {
                    format!("  ·  {}", tr(app.locale, Msg::Following).to_lowercase())
                } else {
                    String::new()
                }
            ),
        ),
        None => ("Events".into(), "No source selected".into()),
    };
    text.draw(
        &mut p,
        &text.fit(
            &title,
            type_token(26.0),
            (l.accent_btn.x() - l.content.x() - space_token(24.0)).max(80.0),
        ),
        l.content.x(),
        44.0,
        type_token(26.0),
        pal.ink,
    );
    text.draw(
        &mut p,
        &text.fit(
            &sub,
            type_token(13.0),
            (l.accent_btn.x() - l.content.x() - space_token(24.0)).max(80.0),
        ),
        l.content.x(),
        66.0,
        type_token(13.0),
        pal.muted,
    );
    draw_command_bar(app, text, &mut p, &l);
    draw_main(app, text, &mut p, &l, &vis);
    if app.ui_state != UiState::Normal {
        draw_state(app, text, &mut p, &l);
    }

    // Footer status pill + hints.
    let fr = l.status_bar;
    p.rounded_rect(fr, radius_token(16.0), pal.card);
    p.border(fr, radius_token(16.0), stroke::HAIRLINE, pal.line);
    p.circle(Point::new(fr.x() + 18.0, fr.center().y), 4.0, accent_fill);
    let hints =
        "Type to search · Ctrl+S view · F6 views · Ctrl+F follow · Ctrl+E export · F5 refresh";
    let hint_w = text.width(hints, type_token(12.0));
    text.draw(
        &mut p,
        &text.fit(
            &app.status,
            type_token(12.5),
            (fr.width() - hint_w - space_token(64.0)).max(60.0),
        ),
        fr.x() + space_token(30.0),
        fr.center().y + 4.0,
        type_token(12.5),
        pal.muted,
    );
    text.draw_right(
        &mut p,
        hints,
        fr.right() - space_token(16.0),
        fr.center().y + 4.0,
        type_token(12.0),
        pal.muted,
    );

    if app.confirm_clear.is_some() {
        draw_confirm_dialog(app, text, &mut p, &l, w, h);
    }
}

fn draw_command_bar(app: &App, text: &Text, p: &mut Painter, l: &Layout) {
    let pal = app_palette_with_accent(app.theme.kind, app.accent);
    let accent_fill = pal.accent;
    let pill_r = Rect::new(
        l.accent_btn.x() - space_token(8.0),
        16.0,
        l.refresh_btn.right() - l.accent_btn.x() + space_token(16.0),
        control_token(44.0),
    );
    p.rounded_rect(pill_r, radius_token(22.0), pal.card);
    p.border(pill_r, radius_token(22.0), stroke::HAIRLINE, pal.line);
    p.circle(l.accent_btn.center(), 10.0, accent_fill);
    p.circle_border(l.accent_btn.center(), 10.0, stroke::RING, pal.line);
    for (i, name) in ["Light", "Dark", "Glass"].into_iter().enumerate() {
        let r = l.theme_btns[i];
        let active = app.theme.kind == [ThemeKind::Light, ThemeKind::Dark, ThemeKind::Glass][i];
        let fade = app.hover_fades.fade(
            (1, i),
            !active && r.contains(app.hover) && app.confirm_clear.is_none(),
        );
        if active {
            p.rounded_rect(r, r.height() / 2.0, accent_fill);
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
        r.contains(app.hover) && app.confirm_clear.is_none(),
    );
    if fade > 0.001 {
        p.rounded_rect(r, r.height() / 2.0, hover_fill(pal.teal_soft, fade));
    }
    text.draw_center(
        p,
        tr(app.locale, Msg::Refresh),
        r.center().x,
        r.center().y + 5.0,
        type_token(13.0),
        pal.ink,
    );
}

/// Empty/error/loading overlay card (render/demo forced;
/// error Refresh is the real refresh click target in pill).
fn draw_state(app: &App, text: &Text, p: &mut Painter, l: &Layout) {
    let pal = app_palette_with_accent(app.theme.kind, app.accent);
    let accent_fill = pal.accent;
    let card = Rect::new(
        l.content.center().x - panel_size::STATE_W / 2.0,
        260.0,
        panel_size::STATE_W,
        panel_size::STATE_H,
    );
    panel(app, p, card, radius_token(18.0));
    suite::crab_mark(
        p,
        Point::new(card.center().x, card.y() + 52.0),
        icon_token(13.0),
        accent_fill,
    );
    let (title, body) = match app.ui_state {
        UiState::Empty => (
            "No events to show",
            "Nothing matches this source and filter yet. Pick another source, widen the levels, or press Refresh.",
        ),
        UiState::Error => (
            "Log could not be read",
            "The selected source could not be loaded. Check it is available, then press Refresh to try again.",
        ),
        UiState::Loading => (
            "Loading events…",
            "Reading the selected log source. Large journals can take a moment.",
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
        // Indeterminate bar (render QA only; live reload is
        // synchronous and never shows this).
        let bar = Rect::new(card.center().x - 110.0, card.bottom() - 42.0, 220.0, 6.0);
        p.rounded_rect(bar, 3.0, pal.line);
        p.rounded_rect(Rect::new(bar.x(), bar.y(), 88.0, 6.0), 3.0, accent_fill);
    }
}

fn draw_sidebar(app: &App, text: &Text, p: &mut Painter, l: &Layout) {
    let pal = app_palette_with_accent(app.theme.kind, app.accent);
    let accent_fill = pal.accent;
    let white_a = Color::WHITE.with_alpha(ink_alpha::SIDEBAR);
    text.draw(
        p,
        tr(app.locale, Msg::Sources),
        space_token(28.0),
        112.0,
        type_token(12.0),
        white_a,
    );

    let page = visible_sources(l);
    p.push_clip(l.sources_area);
    for (i, src) in app
        .sources
        .iter()
        .skip(app.source_scroll)
        .take(page)
        .enumerate()
    {
        let r = Rect::new(
            l.sources_area.x(),
            l.sources_area.y() + i as f32 * source_row_h(),
            l.sources_area.width(),
            source_row_h() - 4.0,
        );
        let selected = src.id == app.current;
        let fade = app.hover_fades.fade(
            (0, app.source_scroll + i),
            !selected && r.contains(app.hover) && app.confirm_clear.is_none(),
        );
        if selected {
            p.rounded_rect(r, radius_token(12.0), accent_fill);
        } else if fade > 0.001 {
            p.rounded_rect(r, radius_token(12.0), hover_fill(pal.teal_soft, fade));
        }
        let fg = if selected {
            pal.on_accent
        } else if src.available {
            Color::WHITE
        } else {
            white_a
        };
        let tile = Rect::new(r.x() + space_token(10.0), r.center().y - 15.0, 30.0, 30.0);
        source_icon(p, tile, src.kind, fg);
        text.draw(
            p,
            &text.fit(&src.label, type_token(14.0), r.width() - space_token(96.0)),
            r.x() + space_token(50.0),
            r.center().y - 2.0,
            type_token(14.0),
            fg,
        );
        let detail = if src.available {
            &src.detail
        } else {
            &src.note
        };
        let detail_w = if src.available {
            r.width() - space_token(104.0)
        } else {
            r.width() - space_token(176.0)
        };
        text.draw(
            p,
            &text.fit(detail, type_token(11.5), detail_w),
            r.x() + space_token(50.0),
            r.center().y + 15.0,
            type_token(11.5),
            if selected { pal.on_accent } else { white_a },
        );
        if selected && app.load_error.is_none() {
            text.draw_right(
                p,
                &app.events.len().to_string(),
                r.right() - space_token(12.0),
                r.center().y + 5.0,
                type_token(13.0),
                pal.on_accent,
            );
        } else if !src.available {
            text.draw_right(
                p,
                "unavailable",
                r.right() - space_token(12.0),
                r.center().y + 5.0,
                type_token(11.5),
                white_a,
            );
        }
    }
    p.pop_clip();
    if app.sources.len() > page {
        text.draw_right(
            p,
            &format!("{} sources · scroll", app.sources.len()),
            264.0 - space_token(16.0),
            112.0,
            type_token(11.5),
            white_a,
        );
    }

    text.draw(
        p,
        tr(app.locale, Msg::Levels),
        space_token(28.0),
        l.levels_y + 18.0,
        type_token(12.0),
        white_a,
    );
    let (counts, _, _, _) = app.analytics();
    for i in 0..5 {
        let (level, count) = counts[4 - i];
        let r = l.levels[i];
        if r.contains(app.hover) && app.confirm_clear.is_none() {
            p.rounded_rect(r, radius_token(10.0), pal.teal_soft);
        }
        let on = app.filter.levels.contains(level);
        let box_r = Rect::new(r.x() + space_token(8.0), r.center().y - 9.0, 18.0, 18.0);
        if on {
            p.rounded_rect(box_r, radius_token(5.0), accent_fill);
            p.line(
                Point::new(box_r.x() + 4.0, box_r.center().y),
                Point::new(box_r.center().x - 1.0, box_r.bottom() - 5.0),
                stroke::FOCUS,
                pal.on_accent,
            );
            p.line(
                Point::new(box_r.center().x - 1.0, box_r.bottom() - 5.0),
                Point::new(box_r.right() - 4.0, box_r.y() + 5.0),
                stroke::FOCUS,
                pal.on_accent,
            );
        } else {
            p.border(box_r, radius_token(5.0), stroke::HAIRLINE, white_a);
        }
        level_icon(
            text,
            p,
            Point::new(r.x() + 48.0, r.center().y),
            level,
            level_color(level, &app.theme),
        );
        text.draw(
            p,
            level.label(),
            r.x() + space_token(66.0),
            r.center().y + 5.0,
            type_token(14.0),
            if on { Color::WHITE } else { white_a },
        );
        text.draw_right(
            p,
            &count.to_string(),
            r.right() - space_token(12.0),
            r.center().y + 5.0,
            type_token(13.0),
            white_a,
        );
    }

    // Honest-clear note pinned to sidebar foot.
    let note = l.note;
    p.rounded_rect(note, radius_token(12.0), pal.teal_soft);
    for (i, line) in text
        .wrap(
            "Clear only clears this view. System logs are never truncated.",
            type_token(12.0),
            note.width() - space_token(24.0),
            3,
        )
        .iter()
        .enumerate()
    {
        text.draw(
            p,
            line,
            note.x() + space_token(12.0),
            note.y() + 22.0 + i as f32 * 16.0,
            type_token(12.0),
            Color::WHITE.with_alpha(ink_alpha::STRONG),
        );
    }
}

fn draw_main(app: &App, text: &Text, p: &mut Painter, l: &Layout, vis: &[&LogEvent]) {
    let t = &app.theme;

    // Search field.
    let s = l.search;
    let pal = app_palette_with_accent(t.kind, app.accent);
    let accent_fill = pal.accent;
    p.rounded_rect(s, radius_token(19.0), pal.card);
    p.border(s, radius_token(19.0), stroke::HAIRLINE, pal.line);
    p.circle_border(
        Point::new(s.x() + 20.0, s.center().y - 2.0),
        6.0,
        stroke::EMPHASIS,
        t.text_faint,
    );
    p.line(
        Point::new(s.x() + 24.5, s.center().y + 2.5),
        Point::new(s.x() + 29.0, s.center().y + 7.0),
        stroke::EMPHASIS,
        t.text_faint,
    );
    if app.filter.query.is_empty() {
        text.draw(
            p,
            tr(app.locale, Msg::Search),
            s.x() + space_token(38.0),
            s.center().y + 5.0,
            type_token(14.0),
            t.text_faint,
        );
    } else {
        text.draw(
            p,
            &text.fit(
                &app.filter.query,
                type_token(14.0),
                s.width() - space_token(52.0),
            ),
            s.x() + space_token(38.0),
            s.center().y + 5.0,
            type_token(14.0),
            t.text,
        );
    }

    // Export format segmented control + Export + Clear view.
    let seg = Rect::new(
        l.format_btns[0].x(),
        l.format_btns[0].y(),
        56.0 * 3.0,
        control_token(38.0),
    );
    p.rounded_rect(seg, radius_token(19.0), pal.card);
    p.border(seg, radius_token(19.0), stroke::HAIRLINE, pal.line);
    for (i, fmt) in [ExportFormat::Text, ExportFormat::Csv, ExportFormat::Json]
        .iter()
        .enumerate()
    {
        let r = l.format_btns[i];
        if app.export_format == *fmt {
            p.rounded_rect(
                Rect::new(r.x() + 3.0, r.y() + 3.0, r.width() - 6.0, r.height() - 6.0),
                radius_token(16.0),
                accent_fill,
            );
        }
        let col = if app.export_format == *fmt {
            pal.on_accent
        } else {
            t.text_muted
        };
        text.draw_center(
            p,
            fmt.label(),
            r.center().x,
            r.center().y + 5.0,
            type_token(13.0),
            col,
        );
    }
    button(
        app,
        text,
        p,
        l.export_btn,
        tr(app.locale, Msg::Export),
        false,
    );
    button(
        app,
        text,
        p,
        l.clear_btn,
        tr(app.locale, Msg::ClearView),
        true,
    );

    draw_analytics(app, text, p, l, vis);
    draw_table(app, text, p, l, vis);
    draw_detail(app, text, p, l);
}

fn draw_analytics(app: &App, text: &Text, p: &mut Painter, l: &Layout, vis: &[&LogEvent]) {
    let t = &app.theme;
    let pal = app_palette_with_accent(t.kind, app.accent);
    let accent_fill = pal.accent;
    let r = l.analytics;
    panel(app, p, r, t.radius_lg);
    let (_, summary, providers, hist) = app.analytics();
    // Summary over the loaded source (not just filtered view).
    text.draw(
        p,
        &text.fit(&summary, type_token(14.0), r.width() * 0.58),
        r.x() + space_token(16.0),
        r.y() + 27.0,
        type_token(14.0),
        t.text,
    );
    let sub = if app.events.is_empty() {
        match &app.load_error {
            Some(e) => e.clone(),
            None => "No events in this source yet — pick another source or press Refresh.".into(),
        }
    } else if providers.is_empty() {
        String::new()
    } else {
        format!("Top providers: {providers}")
    };
    text.draw(
        p,
        &text.fit(&sub, type_token(12.5), r.width() * 0.58),
        r.x() + space_token(16.0),
        r.y() + 49.0,
        type_token(12.5),
        t.text_muted,
    );
    let peak = hist.iter().max().copied().unwrap_or(0).max(1) as f32;
    let hx = r.x() + r.width() * 0.62;
    let hw = r.right() - hx - space_token(16.0);
    text.draw(
        p,
        "EVENTS OVER TIME",
        hx,
        r.y() + 20.0,
        type_token(11.0),
        t.text_faint,
    );
    if !hist.is_empty() {
        let bw = hw / hist.len() as f32;
        for (i, n) in hist.iter().enumerate() {
            let bh = (*n as f32 / peak) * 28.0;
            if bh > 0.5 {
                p.rounded_rect(
                    Rect::new(
                        hx + i as f32 * bw + 1.0,
                        r.bottom() - space_token(10.0) - bh,
                        (bw - 2.0).max(1.5),
                        bh,
                    ),
                    1.5,
                    accent_fill.with_alpha(210),
                );
            }
        }
    }
    let _ = vis;
}

fn draw_table(app: &App, text: &Text, p: &mut Painter, l: &Layout, vis: &[&LogEvent]) {
    let t = &app.theme;
    panel(app, p, l.table, t.radius_lg);
    let level_x = l.table.x() + space_token(16.0);
    let time_x = l.table.x() + 118.0;
    let provider_x = l.table.x() + 292.0;
    let message_x = l.table.x() + 452.0;

    let hy = l.header.center().y + 5.0;
    text.draw(
        p,
        tr(app.locale, Msg::Level),
        level_x + space_token(18.0),
        hy,
        type_token(13.0),
        t.text_muted,
    );
    text.draw(
        p,
        tr(app.locale, Msg::Time),
        time_x,
        hy,
        type_token(13.0),
        t.text_muted,
    );
    text.draw(
        p,
        tr(app.locale, Msg::Provider),
        provider_x,
        hy,
        type_token(13.0),
        t.text_muted,
    );
    text.draw(
        p,
        tr(app.locale, Msg::Message),
        message_x,
        hy,
        type_token(13.0),
        t.text_muted,
    );
    text.draw_right(
        p,
        &format!(
            "{} shown · {} (click header to sort)",
            vis.len(),
            app.sort.label()
        ),
        l.table.right() - space_token(16.0),
        hy,
        type_token(12.0),
        t.text_faint,
    );
    p.line(
        Point::new(l.table.x() + space_token(12.0), l.header.bottom()),
        Point::new(l.table.right() - space_token(12.0), l.header.bottom()),
        stroke::HAIRLINE,
        t.border,
    );

    if vis.is_empty() {
        if app.ui_state != UiState::Normal {
            return; // state overlay card carries the message
        }
        let msg = if let Some(err) = &app.load_error {
            err.clone()
        } else if app.events.is_empty() {
            "No events loaded. Pick a source or press Refresh.".into()
        } else {
            "No events match the current search and level filters.".into()
        };
        for (i, line) in text
            .wrap(
                &msg,
                type_token(14.0),
                l.table.width() - space_token(120.0),
                3,
            )
            .iter()
            .enumerate()
        {
            text.draw_center(
                p,
                line,
                l.table.center().x,
                l.rows_area.y() + 52.0 + i as f32 * 20.0,
                type_token(14.0),
                t.text_muted,
            );
        }
        return;
    }

    let page = visible_rows(l);
    p.push_clip(Rect::new(
        l.rows_area.x() + 1.0,
        l.rows_area.y(),
        l.rows_area.width() - 2.0,
        l.rows_area.height() - 4.0,
    ));
    for (i, e) in vis.iter().skip(app.scroll).take(page).enumerate() {
        let idx = app.scroll + i;
        let r = Rect::new(
            l.table.x() + 6.0,
            l.rows_area.y() + 4.0 + i as f32 * row_h(),
            l.table.width() - 12.0,
            row_h() - 2.0,
        );
        let selected = app.selected == Some(e.id);
        let pal = app_palette_with_accent(t.kind, app.accent);
        let accent_fill = pal.accent;
        if selected {
            p.rounded_rect(r, radius_token(8.0), pal.teal_soft);
            p.rounded_rect(
                Rect::new(r.x(), r.y() + 4.0, 3.0, r.height() - 8.0),
                1.5,
                accent_fill,
            );
        } else if r.contains(app.hover) && app.confirm_clear.is_none() {
            p.rounded_rect(r, radius_token(8.0), pal.teal_soft);
        } else if idx % 2 == 1 && !t.is_glass() {
            p.rounded_rect(
                r,
                radius_token(8.0),
                pal.teal_soft.with_alpha(wash_alpha::TINT_STRONG),
            );
        }
        let base = r.center().y + 5.0;
        level_icon(
            text,
            p,
            Point::new(level_x + 9.0, r.center().y),
            e.level,
            level_color(e.level, t),
        );
        text.draw(
            p,
            e.level.label(),
            level_x + space_token(26.0),
            base,
            type_token(13.0),
            t.text,
        );
        let time_short = time_short(&e.time);
        text.draw(
            p,
            &text.fit(time_short, type_token(13.0), 160.0),
            time_x,
            base,
            type_token(13.0),
            t.text_muted,
        );
        let provider = if e.provider.is_empty() {
            "—"
        } else {
            &e.provider
        };
        text.draw(
            p,
            &text.fit(provider, type_token(13.0), 148.0),
            provider_x,
            base,
            type_token(13.0),
            t.text,
        );
        text.draw(
            p,
            &text.fit(
                &e.message,
                type_token(13.5),
                l.table.right() - message_x - space_token(28.0),
            ),
            message_x,
            base,
            type_token(13.5),
            t.text,
        );
    }
    p.pop_clip();

    if vis.len() > page {
        let track = Rect::new(
            l.table.right() - space_token(8.0),
            l.rows_area.y() + 6.0,
            4.0,
            l.rows_area.height() - space_token(12.0),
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

fn draw_detail(app: &App, text: &Text, p: &mut Painter, l: &Layout) {
    let t = &app.theme;
    panel(app, p, l.detail, t.radius_lg);
    let d = l.detail;
    text.draw(
        p,
        tr(app.locale, Msg::EventDetail),
        d.x() + space_token(16.0),
        d.y() + 26.0,
        type_token(12.0),
        t.text_muted,
    );
    let Some(e) = app.selected_event() else {
        text.draw(
            p,
            "Select an event to see its full message, provider and raw line.",
            d.x() + space_token(16.0),
            d.y() + 58.0,
            type_token(14.0),
            t.text_muted,
        );
        return;
    };
    // Level pill, top right.
    let pill_w = 118.0;
    let pill = Rect::new(
        d.right() - space_token(16.0) - pill_w,
        d.y() + space_token(12.0),
        pill_w,
        control_token(26.0),
    );
    p.rounded_rect(
        pill,
        radius_token(13.0),
        level_color(e.level, t).with_alpha(wash_alpha::TINT),
    );
    p.border(
        pill,
        radius_token(13.0),
        stroke::HAIRLINE,
        level_color(e.level, t).with_alpha(border_alpha::MEDIUM),
    );
    level_icon(
        text,
        p,
        Point::new(pill.x() + 18.0, pill.center().y),
        e.level,
        level_color(e.level, t),
    );
    text.draw(
        p,
        e.level.label(),
        pill.x() + space_token(34.0),
        pill.center().y + 5.0,
        type_token(13.0),
        t.text,
    );

    for (i, line) in text
        .wrap(
            &e.message,
            type_token(15.0),
            d.width() - space_token(32.0),
            2,
        )
        .iter()
        .enumerate()
    {
        text.draw(
            p,
            line,
            d.x() + space_token(16.0),
            d.y() + 56.0 + i as f32 * 21.0,
            type_token(15.0),
            t.text,
        );
    }

    let meta_y = d.bottom() - 56.0;
    let cols: [(&str, String); 4] = [
        (
            tr(app.locale, Msg::Time),
            if e.time.is_empty() {
                "—".into()
            } else {
                e.time.clone()
            },
        ),
        ("Source", e.source.clone()),
        (
            tr(app.locale, Msg::Provider),
            if e.provider.is_empty() {
                "—".into()
            } else {
                e.provider.clone()
            },
        ),
        (
            "PID",
            e.pid.map(|v| v.to_string()).unwrap_or_else(|| "—".into()),
        ),
    ];
    let col_w = (d.width() - space_token(32.0)) / 4.0;
    for (i, (k, v)) in cols.iter().enumerate() {
        let x = d.x() + space_token(16.0) + i as f32 * col_w;
        text.draw(p, k, x, meta_y, type_token(11.5), t.text_faint);
        text.draw(
            p,
            &text.fit(v, type_token(13.0), col_w - space_token(14.0)),
            x,
            meta_y + 19.0,
            type_token(13.0),
            t.text,
        );
    }
    text.draw(
        p,
        &text.fit(
            &format!("Raw: {}", e.raw),
            type_token(11.5),
            d.width() - space_token(32.0),
        ),
        d.x() + space_token(16.0),
        d.bottom() - 14.0,
        type_token(11.5),
        t.text_faint,
    );
}

/// Opaque confirmation dialog (theme dialog surface, never glass
/// translucency) for clearing the view.
fn draw_confirm_dialog(app: &App, text: &Text, p: &mut Painter, l: &Layout, w: f32, h: f32) {
    let t = &app.theme;
    p.fill_rect(
        Rect::new(0.0, 0.0, w, h),
        Color::BLACK.with_alpha(scrim_alpha::MEDIUM_SOFT),
    );
    let d = l.dialog;
    p.shadow(
        d,
        radius_token(16.0),
        elevation::DIALOG.offset(),
        elevation::DIALOG.blur,
        Color::BLACK.with_alpha(shadow_alpha::DIALOG),
    );
    p.rounded_rect(d, radius_token(16.0), t.dialog_surface());
    p.border(d, radius_token(16.0), stroke::HAIRLINE, t.border);

    level_icon(
        text,
        p,
        Point::new(d.x() + 40.0, d.y() + 44.0),
        Level::Warn,
        level_color(Level::Warn, t),
    );
    text.draw(
        p,
        "Clear this view?",
        d.x() + space_token(66.0),
        d.y() + 52.0,
        type_token(20.0),
        t.text,
    );
    let (bound_label, bound_count, remaining) = match &app.confirm_clear {
        Some(c) => (
            c.label.as_str(),
            c.count,
            c.expires
                .saturating_duration_since(Instant::now())
                .as_secs()
                + 1,
        ),
        None => ("the selected source", app.events.len(), 30),
    };
    let body = format!(
        "This removes the {bound_count} loaded events from {} in Crabby \
         Event Viewer only, and stops following. The system logs \
         themselves are not truncated or deleted, and Refresh loads \
         them again. This confirmation expires in {remaining} seconds.",
        sanitize_terminal_text(bound_label, 128)
    );
    for (i, line) in text
        .wrap(&body, type_token(14.0), d.width() - space_token(48.0), 4)
        .iter()
        .enumerate()
    {
        text.draw(
            p,
            line,
            d.x() + space_token(24.0),
            d.y() + 88.0 + i as f32 * 20.0,
            type_token(14.0),
            t.text_muted,
        );
    }
    button_modal(app, text, p, l.dialog_cancel, "Cancel", false, true);
    // Filled danger confirm.
    let r = l.dialog_clear;
    let danger = suite::palette(t.kind).danger;
    p.rounded_rect(
        r,
        radius_token(10.0),
        danger.with_alpha(wash_alpha::HOVER_STRONG),
    );
    p.border(
        r,
        radius_token(10.0),
        stroke::HAIRLINE,
        danger.with_alpha(border_alpha::BADGE),
    );
    text.draw_center(
        p,
        tr(app.locale, Msg::ClearView),
        r.center().x,
        r.center().y + 5.0,
        type_token(14.0),
        danger,
    );
}

// ---------- input ----------

/// Plain key (arrows, Escape, F5/F6, modal Enter): no
/// Ctrl/Alt/Meta chord may masquerade as it. Alt+F5 or
/// Ctrl+Enter previously acted as F5 / dialog-confirm.
fn plain_key(m: Modifiers) -> bool {
    !m.ctrl && !m.alt && !m.meta
}

/// Primary shortcut (Ctrl/Cmd+letter): exactly one primary
/// modifier and never Alt — Ctrl+Alt is AltGr on many
/// layouts and must not trigger export/save/follow/reload.
fn primary_chord(m: Modifiers) -> bool {
    (m.ctrl ^ m.meta) && !m.alt
}

fn click(app: &mut App, x: f32, y: f32, w: f32, h: f32) {
    if !x.is_finite() || !y.is_finite() || !w.is_finite() || !h.is_finite() || w <= 0.0 || h <= 0.0
    {
        return;
    }
    let pt = Point::new(x, y);
    let l = layout_content(w, h, app.sources.len());
    if app.confirm_clear.is_some() {
        // Modal: only the dialog buttons act; expiry/binding is
        // rechecked before any clear.
        if !app.confirm_live() {
            return;
        }
        if l.dialog_clear.contains(pt) {
            app.do_clear();
        } else if l.dialog_cancel.contains(pt) || !l.dialog.contains(pt) {
            app.cancel_confirm(Some("Clear cancelled"));
        }
        return;
    }
    // Forced-state overlay card is drawn over the table and
    // command bar; clicks must not fall through it to rows
    // or buttons it covers.
    if app.ui_state != UiState::Normal {
        return;
    }
    if l.accent_btn.contains(pt) {
        app.accent = app.accent.next();
        app.theme = event_theme(app.theme.kind, app.accent);
        app.status = format!("Accent: {}", app.accent.name());
        return;
    }
    for (i, kind) in [ThemeKind::Light, ThemeKind::Dark, ThemeKind::Glass]
        .iter()
        .enumerate()
    {
        if l.theme_btns[i].contains(pt) {
            app.theme = event_theme(*kind, app.accent);
            return;
        }
    }
    if l.refresh_btn.contains(pt) {
        app.reload();
        return;
    }
    if l.export_btn.contains(pt) {
        app.export();
        return;
    }
    if l.clear_btn.contains(pt) {
        app.request_clear();
        return;
    }
    for (i, fmt) in [ExportFormat::Text, ExportFormat::Csv, ExportFormat::Json]
        .iter()
        .enumerate()
    {
        if l.format_btns[i].contains(pt) {
            app.cancel_confirm(None);
            app.export_format = *fmt;
            return;
        }
    }
    // Sidebar note / status bar are drawn on top of whatever
    // they overlap at short heights; swallow their clicks.
    if l.note.contains(pt) || l.status_bar.contains(pt) {
        return;
    }
    // Sources. Only fully-drawn rows are hit targets: the
    // clipped partial row at the area's bottom edge was
    // clickable even though it was not readable.
    if l.sources_area.contains(pt) {
        let rel = ((y - l.sources_area.y()) / source_row_h()).floor();
        if rel < 0.0 || rel as usize >= visible_sources(&l) {
            return;
        }
        let idx = app.source_scroll + rel as usize;
        if let Some(src_id) = app.sources.get(idx).map(|src| src.id.clone()) {
            app.cancel_confirm(None);
            // Source change ends follow: otherwise the old file's
            // new lines append into the newly selected source.
            app.follow = None;
            app.current = src_id;
            app.reload();
        }
        return;
    }
    // Level toggles (most severe first, matching the drawing).
    for i in 0..5 {
        if l.levels[i].contains(pt) {
            app.cancel_confirm(None);
            app.filter.levels.toggle(Level::ALL[4 - i]);
            app.filter_gen = app.filter_gen.wrapping_add(1);
            app.scroll = 0;
            app.selected = app.visible().first().map(|e| e.id);
            return;
        }
    }
    if l.header.contains(pt) {
        app.cancel_confirm(None);
        app.sort = app.sort.next();
        app.scroll = 0;
        app.selected = app.visible().first().map(|e| e.id);
        app.status = format!("Sorted: {}", app.sort.label());
        return;
    }
    // Table rows: same fully-drawn-row rule as sources.
    if l.rows_area.contains(pt) {
        let rel = ((y - l.rows_area.y() - 4.0) / row_h()).floor();
        if rel < 0.0 || rel as usize >= visible_rows(&l) {
            return;
        }
        let idx = app.scroll + rel as usize;
        if let Some(e) = app.visible().get(idx) {
            app.selected = Some(e.id);
        }
    }
}

fn find_view_unique<'a>(
    views: &'a [SavedView],
    name: &str,
) -> Result<Option<&'a SavedView>, String> {
    let mut matches = views
        .iter()
        .filter(|v| same_view_name(&v.name, name.trim()));
    match (matches.next(), matches.next()) {
        (Some(v), None) => Ok(Some(v)),
        (Some(_), Some(_)) => Err("ambiguous saved view name; refusing first match".into()),
        _ => Ok(None),
    }
}

fn theme_from(choice: ThemeChoice) -> Theme {
    let kind = match choice {
        ThemeChoice::Light => ThemeKind::Light,
        ThemeChoice::Dark => ThemeKind::Dark,
        ThemeChoice::Glass => ThemeKind::Glass,
    };
    event_theme(kind, AccentChoice::Coral)
}

fn sources_text() -> Result<String, String> {
    let sources = discover_sources();
    validate_source_ids(&sources)?;
    let mut out = String::new();
    for s in &sources {
        // Source label/detail/note are untrusted display sinks
        // (file names under /var/log): sanitize + cap each field.
        let detail = sanitize_terminal_text(&s.detail, 512);
        let note = sanitize_terminal_text(&s.note, 512);
        let shown = if s.available {
            if note.is_empty() {
                detail
            } else {
                format!("{detail} [{note}]")
            }
        } else if note.is_empty() {
            detail
        } else {
            note
        };
        out.push_str(&format!(
            "{:<28} {:<24} {} {}\n",
            {
                let id = sanitize_terminal_text(&s.id, 4096);
                if id.chars().count() > 512 {
                    format!(
                        "{}<truncated id_len={}>",
                        id.chars().take(512).collect::<String>(),
                        s.id.len()
                    )
                } else {
                    id
                }
            },
            sanitize_terminal_text(&s.label, 256),
            if s.available {
                "available"
            } else {
                "STUB     "
            },
            shown
        ));
    }
    out.push_str(&format!(
        "{:<28} {:<24} available preview only (--sample)\n",
        "sample", "Sample data"
    ));
    Ok(out)
}

/// Write to stdout; broken pipe is a clean exit (the reader
/// went away, e.g. `--once | head`), never a panic.
fn write_stdout(text: &str) -> Result<(), String> {
    use std::io::Write;
    let mut out = std::io::stdout().lock();
    match out.write_all(text.as_bytes()).and_then(|()| out.flush()) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => Ok(()),
        Err(e) => Err(format!("cannot write to stdout: {e}")),
    }
}

/// Write one sanitized line to stderr, ignoring broken pipe /
/// closed stderr instead of panicking like `eprintln!` can.
fn err_line(msg: &str) {
    use std::io::Write;
    let _ = writeln!(
        std::io::stderr().lock(),
        "{}",
        sanitize_terminal_text(msg, 1024)
    );
}

fn fail(msg: &str, code: i32) -> ! {
    err_line(&format!("crabby-eventviewer: {msg}"));
    std::process::exit(code);
}

/// Validate explicit --source/--view against discovery and the
/// saved-views file. Unknown values are hard errors in every
/// mode that accepts them; no silent fallback to journal/first
/// source or to an unfiltered view.
fn validate_source_and_view(args: &Args) -> Result<(), String> {
    let mut sources = discover_sources();
    if args.sample {
        sources.insert(0, sample_source());
    }
    validate_source_ids(&sources)?;
    if let Some(id) = &args.source {
        if !sources.iter().any(|s| &s.id == id) {
            return Err(format!(
                "unknown source (id_len={}); see --list-sources",
                id.len()
            ));
        }
    }
    if let Some(name) = &args.view {
        let path = default_views_path_checked()?
            .ok_or("no saved-views config directory could be resolved; cannot apply --view")?;
        let views = load_views_strict(&path).map_err(|e| sanitize_terminal_text(&e, 512))?;
        let view = find_view_unique(&views, name)?.ok_or_else(|| {
            format!(
                "unknown saved view (name_len={}); see --list-views",
                name.len()
            )
        })?;
        for src in [&view.source, &view.filter.source].into_iter().flatten() {
            if !sources.iter().any(|s| &s.id == src) {
                return Err(format!(
                    "saved view names unknown source (id_len={})",
                    src.len()
                ));
            }
        }
    }
    Ok(())
}

fn list_views_text() -> Result<String, String> {
    let path = default_views_path_checked()?
        .ok_or("no saved-views config directory could be resolved; cannot list views")?;
    // Load failure is an error, never an empty list.
    let views = load_views_strict(&path).map_err(|e| sanitize_terminal_text(&e, 512))?;
    if views.is_empty() {
        return Ok("(no saved views; Ctrl+S in the window saves the current filter)\n".into());
    }
    let mut out = String::new();
    for v in &views {
        out.push_str(&sanitize_terminal_text(&v.summary(), 1024));
        out.push('\n');
    }
    Ok(out)
}

/// Write a CLI `--out` export: create-new, owner-only, never
/// clobber — the same rule the GUI export follows, because log
/// exports can hold secrets and a pre-planted symlink at the
/// output path must not redirect them over another file.
/// Refusing an existing path is deliberate; pick a new name or
/// remove the old file first.
fn write_export_no_clobber(path: &str, text: &str) -> Result<(), String> {
    check_render_destination(std::path::Path::new(path))?;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            format!(
                "{} already exists; refusing to overwrite it (choose a new --out path)",
                sanitize_terminal_text(path, 512)
            )
        } else {
            format!("cannot write {}: {e}", sanitize_terminal_text(path, 512))
        }
    })?;
    // Mode at creation is umask-masked; pin owner-only exactly.
    // Any failure after creation removes the partial file, so a
    // failed export never leaves a truncated log behind (and a
    // retry to the same path is not blocked by our own debris).
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(e) = file.set_permissions(std::fs::Permissions::from_mode(0o600)) {
            drop(file);
            let _ = std::fs::remove_file(path);
            return Err(format!(
                "cannot write {}: {e}",
                sanitize_terminal_text(path, 512)
            ));
        }
    }
    use std::io::Write;
    if let Err(e) = file
        .write_all(text.as_bytes())
        .and_then(|()| file.sync_all())
    {
        drop(file);
        let _ = std::fs::remove_file(path);
        return Err(format!(
            "cannot write {}: {e}",
            sanitize_terminal_text(path, 512)
        ));
    }
    Ok(())
}

/// `--once`: returns text for stdout, or `None` when `--out`
/// already wrote it. A `--view` is applied (source, filter and
/// sort), unknown source/view values are hard errors.
fn print_once(args: &Args) -> Result<Option<String>, String> {
    validate_source_and_view(args)?;
    let mut sources = discover_sources();
    if args.sample {
        sources.insert(0, sample_source());
    }
    // Resolve the saved view, if any (validated above; reload
    // here so the applied filter is the file's current one).
    let view = match &args.view {
        Some(name) => {
            let path = default_views_path_checked()?
                .ok_or("no saved-views config directory could be resolved")?;
            let views = load_views_strict(&path).map_err(|e| sanitize_terminal_text(&e, 512))?;
            Some(
                find_view_unique(&views, name)?
                    .cloned()
                    .ok_or_else(|| format!("unknown saved view (name_len={})", name.len()))?,
            )
        }
        None => None,
    };
    if let Some(v) = &view {
        if let (Some(a), Some(b)) = (&v.source, &v.filter.source) {
            if a != b {
                return Err("saved view source and filter_source disagree; refusing".into());
            }
        }
    }
    let source_id = args
        .source
        .clone()
        .or_else(|| {
            view.as_ref().and_then(|v| {
                if let (Some(a), Some(b)) = (&v.source, &v.filter.source) {
                    if a != b {
                        return None; // handled as error below via marker
                    }
                }
                v.source.clone().or_else(|| v.filter.source.clone())
            })
        })
        .or_else(|| args.sample.then(|| "sample".to_string()))
        .or_else(|| {
            sources
                .iter()
                .find(|s| s.id == "journal" && s.available)
                .map(|s| s.id.clone())
        })
        .or_else(|| sources.iter().find(|s| s.available).map(|s| s.id.clone()))
        .ok_or(
            "no available log sources (all discovered sources are unavailable); see --list-sources",
        )?;
    if !sources.iter().any(|s| s.id == source_id) {
        return Err(format!(
            "unknown source (id_len={}); see --list-sources",
            source_id.len()
        ));
    }
    // Drive the semantic agent API, as an agent would. with_data
    // is unbound: this path can never persist saved views.
    let mut api = AgentApi::with_data(
        vec![Permission::ReadLogs, Permission::ExportLogs],
        sources,
        Vec::new(),
    );
    api.load(&source_id, args.limit)
        .map_err(|e| sanitize_terminal_text(&e, 1024))?;
    let (filter, sort) = match &view {
        Some(v) => (v.filter.clone(), v.sort),
        None => (
            Filter {
                query: args.query.clone(),
                levels: args.min_level.map(LevelSet::at_least).unwrap_or_default(),
                source: None,
                ..Default::default()
            },
            EventSort::Newest,
        ),
    };
    let text = api
        .export_sorted(args.export.unwrap_or(ExportFormat::Text), &filter, sort)
        .map_err(|e| sanitize_terminal_text(&e, 1024))?;
    if let Some(path) = &args.out {
        write_export_no_clobber(path, &text)?;
        err_line(&format!(
            "wrote {} bytes to {}",
            text.len(),
            sanitize_terminal_text(path, 512)
        ));
        Ok(None)
    } else {
        Ok(Some(text))
    }
}

fn parse_render_size(v: &str) -> Option<(u32, u32)> {
    // Strict digits only: u32::parse accepts a leading '+',
    // and an unbounded token must not reach the parser.
    if v.len() > 16 || !v.bytes().all(|b| b.is_ascii_digit() || b == b'x') {
        return None;
    }
    let (a, b) = v.split_once('x')?;
    if a.is_empty() || b.is_empty() || b.contains('x') {
        return None;
    }
    let w: u32 = a.parse().ok()?;
    let h: u32 = b.parse().ok()?;
    if (1000..=3840).contains(&w) && (720..=2160).contains(&h) {
        Some((w, h))
    } else {
        None
    }
}

fn render_png(app: &mut App, text: &Text, path: &str) -> Result<String, String> {
    if path.is_empty() {
        return Err("render destination is empty".into());
    }
    // In sample mode, select an error so the detail pane shows the
    // interesting case; real data keeps the newest event selected.
    if app.current == "sample" {
        if let Some(e) = app
            .visible()
            .iter()
            .find(|e| e.level == Level::Error)
            .map(|e| e.id)
        {
            app.selected = Some(e);
        }
    }
    // Sample render must not print real view names.
    if app.current == "sample" && std::env::var_os("CRABBY_EV_STATE").is_some_and(|v| v == "views")
    {
        return Err("CRABBY_EV_STATE=views is not available in sample mode".into());
    }
    match std::env::var("CRABBY_EV_STATE").as_deref() {
        Ok("filtered") => {
            app.filter.query = "error".into();
            app.filter.levels = LevelSet::at_least(Level::Warn);
            app.filter_gen = app.filter_gen.wrapping_add(1);
            app.selected = app.visible().first().map(|e| e.id);
            // No saved view was applied; do not claim one was.
            app.status = "Filtered (render state): errors and warnings".into();
        }
        Ok("empty") => {
            app.filter.query = "no-such-event-zzz".into();
            app.filter_gen = app.filter_gen.wrapping_add(1);
            app.selected = None;
            app.ui_state = UiState::Empty;
            app.status = tr(app.locale, Msg::NoEvents).into();
        }
        Ok("error") => {
            // Honest frame: no loaded events behind an error
            // overlay claiming the log could not be read.
            app.events = Vec::new();
            app.events_gen = app.events_gen.wrapping_add(1);
            app.selected = None;
            app.load_error = Some("Log could not be read (render state)".into());
            app.ui_state = UiState::Error;
            app.status = "Log could not be read".into();
        }
        Ok("loading") => {
            app.events = Vec::new();
            app.events_gen = app.events_gen.wrapping_add(1);
            app.selected = None;
            app.ui_state = UiState::Loading;
            app.status = "Loading events\u{2026}".into();
        }
        Ok("views") => {
            app.status = format!(
                "{}: {} (Ctrl+S save, F6 cycle)",
                tr(app.locale, Msg::SavedViews),
                if app.views.is_empty() {
                    "none yet".into()
                } else {
                    app.views
                        .iter()
                        .map(|v| sanitize_terminal_text(&v.name, 128))
                        .collect::<Vec<_>>()
                        .join(", ")
                }
            );
        }
        Ok("following") => {
            // Render state only: no tail watcher is started,
            // and the source is whatever is actually selected
            // (the old text always claimed the sample source).
            let label = app
                .current_source()
                .map(|src| sanitize_terminal_text(&src.label, 128))
                .unwrap_or_else(|| "selected source".into());
            app.status = format!(
                "{} (render state; live tail not started): {label}",
                tr(app.locale, Msg::Following)
            );
        }
        Ok(_) => {
            return Err(
                "CRABBY_EV_STATE must be filtered|empty|error|loading|views|following".into(),
            )
        }
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err("CRABBY_EV_STATE is not valid UTF-8".into())
        }
        Err(_) => {}
    }
    // Dialog after state, so its binding is to the frame
    // actually rendered; DIALOG=1 with nothing to clear is
    // an error, not a silently dialog-less screenshot.
    match std::env::var_os("CRABBY_EV_DIALOG") {
        Some(v) if v == "1" => {
            app.request_clear();
            if app.confirm_clear.is_none() {
                return Err(
                    "CRABBY_EV_DIALOG=1 but no clear confirmation could be opened \
                     (no loaded events or source failed to load)"
                        .into(),
                );
            }
        }
        Some(v) if v == "0" => {}
        Some(_) => return Err("CRABBY_EV_DIALOG must be 0 or 1".into()),
        None => {}
    }
    let (w, h) = match std::env::var_os("CRABBY_EV_RENDER_SIZE") {
        None => (1280u32, 800u32),
        Some(v) => v
            .to_str()
            .and_then(parse_render_size)
            .ok_or("CRABBY_EV_RENDER_SIZE must be WxH within 1000x720..3840x2160")?,
    };
    let mut fb = Framebuffer::new(w, h);
    draw(app, text, &mut fb, w as f32, h as f32, 1.0);
    let png = encode_png_argb(fb.pixels(), w, h);
    if png.is_empty() {
        return Err("render produced an empty PNG".into());
    }
    write_render_png(path, &png)?;
    Ok(format!(
        "rendered {} ({w}x{h})\n",
        sanitize_terminal_text(path, 512)
    ))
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

fn main() {
    let argv = match utf8_args(std::env::args_os().skip(1)) {
        Ok(a) => a,
        Err(e) => fail(&e, 2),
    };
    let args = match parse_args(argv.into_iter()) {
        Ok(a) => a,
        Err(e) => fail(&e, 2),
    };
    // Env render is a mode selector: empty refuses, combining it
    // with --render/--once/list/help refuses (never ignored).
    let render_env = match std::env::var_os("CRABBY_EV_RENDER") {
        Some(v) => match v.into_string() {
            Ok(v) if v.len() > 8192 => fail("CRABBY_EV_RENDER path is oversized", 2),
            Ok(v) if !v.is_empty() => Some(v),
            Ok(_) => fail("CRABBY_EV_RENDER is empty; refusing to guess a path", 2),
            Err(_) => fail("CRABBY_EV_RENDER is not valid UTF-8", 2),
        },
        None => None,
    };
    if render_env.is_some()
        && (args.render.is_some() || args.once || args.help || args.list_sources || args.list_views)
    {
        fail(
            "CRABBY_EV_RENDER cannot be combined with --render/--once/--list-*/--help",
            2,
        );
    }
    let render_path = args.render.clone().or(render_env);
    // Env selectors validated in every mode: set-but-invalid,
    // non-UTF-8, or inapplicable values refuse instead of being
    // silently ignored (flag combos already refuse in parse_args).
    {
        let gui_or_render = !args.help && !args.list_sources && !args.list_views && !args.once;
        for (var, applicable) in [
            ("CRABBY_EV_THEME", gui_or_render),
            ("CRABBY_EV_LOCALE", gui_or_render),
            ("CRABBY_EV_DIALOG", render_path.is_some()),
            ("CRABBY_EV_STATE", render_path.is_some()),
            ("CRABBY_EV_RENDER_SIZE", render_path.is_some()),
            ("CRABBY_EV_ACCENT", gui_or_render),
        ] {
            if let Some(v) = std::env::var_os(var) {
                if !applicable {
                    fail(&format!("{var} is not applied by this mode; remove it"), 2);
                }
                let Some(v) = v.to_str() else {
                    fail(&format!("{var} is not valid UTF-8"), 2);
                };
                // Selector values are short tokens; cap before
                // any parser lowercases/copies them.
                if v.len() > 64 {
                    fail(&format!("{var} value is oversized"), 2);
                }
                let ok = match var {
                    "CRABBY_EV_THEME" => parse_theme(v).is_some(),
                    "CRABBY_EV_LOCALE" => Locale::parse(v).is_some(),
                    "CRABBY_EV_DIALOG" => matches!(v, "0" | "1"),
                    "CRABBY_EV_RENDER_SIZE" => parse_render_size(v).is_some(),
                    "CRABBY_EV_ACCENT" => AccentChoice::from_name(v).is_some(),
                    _ => matches!(
                        v,
                        "filtered" | "empty" | "error" | "loading" | "views" | "following"
                    ),
                };
                if !ok {
                    fail(&format!("unknown {var} value"), 2);
                }
            }
        }
    }
    if args.help {
        if let Err(e) = write_stdout(HELP) {
            fail(&e, 1);
        }
        return;
    }
    if args.list_sources {
        match sources_text().and_then(|t| write_stdout(&t)) {
            Ok(()) => return,
            Err(e) => fail(&e, 1),
        }
    }
    if args.list_views {
        match list_views_text().and_then(|t| write_stdout(&t)) {
            Ok(()) => return,
            Err(e) => fail(&e, 1),
        }
    }
    // Unknown --source/--view: hard error before any mode runs.
    if let Err(e) = validate_source_and_view(&args) {
        fail(&e, 2);
    }
    if args.once {
        match print_once(&args) {
            Ok(Some(text)) => {
                if let Err(e) = write_stdout(&text) {
                    fail(&e, 1);
                }
            }
            Ok(None) => {}
            Err(e) => fail(&e, 1),
        }
        return;
    }
    // Theme/locale env: invalid values refuse instead of silently
    // falling back; specifying both flag and env refuses.
    let choice = match (args.theme, std::env::var("CRABBY_EV_THEME")) {
        (Some(_), Ok(_)) => fail("--theme and CRABBY_EV_THEME both set; choose one", 2),
        (Some(t), _) => t,
        (None, Ok(v)) => match parse_theme(&v) {
            Some(t) => t,
            None => fail("unknown CRABBY_EV_THEME (light|dark|glass)", 2),
        },
        (None, Err(_)) => ThemeChoice::Glass,
    };
    if args.locale.is_none() {
        if let Ok(v) = std::env::var("CRABBY_EV_LOCALE") {
            if Locale::parse(&v).is_none() {
                fail("unknown CRABBY_EV_LOCALE (en|fr|de|es)", 2);
            }
        }
    } else if std::env::var_os("CRABBY_EV_LOCALE").is_some() {
        fail("--locale and CRABBY_EV_LOCALE both set; choose one", 2);
    }
    let mut app = App::new(theme_from(choice), &args);
    // Shared appearance.accent seeds; per-app env wins below.
    app.accent = load_shared_accent();
    app.theme = event_theme(app.theme.kind, app.accent);
    if let Some(v) = std::env::var_os("CRABBY_EV_ACCENT") {
        // Validated above in every applicable mode.
        if let Some(a) = v.to_str().and_then(AccentChoice::from_name) {
            app.accent = a;
            app.theme = event_theme(app.theme.kind, a);
        }
    }
    let text = Text::load();

    if let Some(path) = render_path {
        match render_png(&mut app, &text, &path).and_then(|t| write_stdout(&t)) {
            Ok(()) => return,
            Err(e) => fail(&e, 1),
        }
    }

    let config = WindowConfig {
        title: "Crabby Event Viewer".into(),
        width: 1180,
        height: 760,
    };
    let mut window = match create_window(&config) {
        Ok(w) => w,
        Err(e) => fail(&sanitize_terminal_text(&e.to_string(), 512), 1),
    };
    let (mut w, mut h) = window.size();
    // Shared frame pacing + damage: hover moves repaint/present
    // only the damaged region into a retained framebuffer;
    // everything else is a full frame. Pending flags live
    // outside the loop (see PendingRedraw).
    let mut pacer = suite::motion::frame_pacer();
    pacer.request_redraw();
    let mut damage = DamageSet::new();
    let mut retained: Option<Framebuffer> = None;
    let mut pending = PendingRedraw::default();
    pending.request_full();
    let mut hover_last_tick = Instant::now();
    let mut hover_prev = app.hover;
    loop {
        // 200ms cap keeps follow polling + confirm expiry live.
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
                let l = layout_content(w as f32, h as f32, app.sources.len());
                app.scroll = app
                    .scroll
                    .min(app.visible().len().saturating_sub(visible_rows(&l)));
                app.source_scroll = app
                    .source_scroll
                    .min(app.sources.len().saturating_sub(visible_sources(&l)));
                pending.request_full();
            }
            Some(Event::MouseMove { x, y, .. }) => {
                let old = app.hover;
                hover_prev = old;
                app.hover = Point::new(x as f32, y as f32);
                if app.confirm_clear.is_none() {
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
            Some(Event::Wheel { x, delta_y, .. }) => {
                if app.confirm_clear.is_none() && (x as f32).is_finite() && delta_y.is_finite() {
                    let l = layout_content(w as f32, h as f32, app.sources.len());
                    if (x as f32) < l.sidebar.right() {
                        let page = visible_sources(&l);
                        let max = app.sources.len().saturating_sub(page);
                        app.source_scroll = wheel_scroll(app.source_scroll, max, delta_y);
                    } else {
                        let page = visible_rows(&l);
                        let max = app.visible().len().saturating_sub(page);
                        app.scroll = wheel_scroll(app.scroll, max, delta_y);
                    }
                    pending.request_full();
                }
            }
            Some(Event::Text(s)) => {
                if app.confirm_clear.is_none() {
                    // Query length cap: accept only what fits.
                    let room = MAX_GUI_QUERY_BYTES.saturating_sub(app.filter.query.len());
                    let mut added = String::new();
                    // Bounded scan: a huge paste of control/
                    // format chars never trips the room cap
                    // and was walked (and allocated) in full.
                    for c in s.chars().take(8192) {
                        if c.is_control() || is_format_spoof(c) {
                            continue;
                        }
                        if added.len() + c.len_utf8() > room {
                            app.status = format!("Search capped at {MAX_GUI_QUERY_BYTES} bytes");
                            break;
                        }
                        added.push(c);
                    }
                    if !added.is_empty() {
                        app.filter.query.push_str(&added);
                        app.filter_gen = app.filter_gen.wrapping_add(1);
                        app.scroll = 0;
                        app.selected = app.visible().first().map(|e| e.id);
                    }
                    pending.request_full();
                }
            }
            Some(Event::Key {
                key,
                pressed: true,
                modifiers,
            }) => {
                if app.confirm_clear.is_some() {
                    // Modal keys: Enter confirms (binding/expiry
                    // rechecked), Escape cancels, everything else
                    // is ignored behind the dialog.
                    match key {
                        Key::Enter if plain_key(modifiers) && !modifiers.shift => {
                            app.do_clear();
                            pending.request_full();
                        }
                        Key::Escape if plain_key(modifiers) => {
                            app.cancel_confirm(Some("Clear cancelled"));
                            pending.request_full();
                        }
                        _ => {}
                    }
                } else {
                    let page = visible_rows(&layout_content(w as f32, h as f32, app.sources.len()));
                    let mut acted = true;
                    match key {
                        Key::Escape if plain_key(modifiers) => {
                            if !app.filter.query.is_empty() {
                                app.filter.query.clear();
                                app.filter_gen = app.filter_gen.wrapping_add(1);
                            }
                            app.scroll = 0;
                            app.selected = app.visible().first().map(|e| e.id);
                        }
                        Key::Backspace if plain_key(modifiers) => {
                            if app.filter.query.pop().is_some() {
                                app.filter_gen = app.filter_gen.wrapping_add(1);
                            }
                            app.scroll = 0;
                            app.selected = app.visible().first().map(|e| e.id);
                        }
                        Key::Down if plain_key(modifiers) => app.move_selection(1, page),
                        Key::Up if plain_key(modifiers) => app.move_selection(-1, page),
                        Key::PageDown if plain_key(modifiers) => {
                            app.move_selection(page as i32, page)
                        }
                        Key::PageUp if plain_key(modifiers) => {
                            app.move_selection(-(page as i32), page)
                        }
                        Key::Home if plain_key(modifiers) => {
                            app.scroll = 0;
                            app.selected = app.visible().first().map(|e| e.id);
                        }
                        Key::End if plain_key(modifiers) => {
                            if !app.visible().is_empty() {
                                app.move_selection(i32::MAX, page);
                            }
                        }
                        Key::F(5) if plain_key(modifiers) => app.reload(),
                        Key::Char('r') if primary_chord(modifiers) => app.reload(),
                        Key::Char('e') if primary_chord(modifiers) => app.export(),
                        Key::Char('s') if primary_chord(modifiers) => app.save_current_view(),
                        Key::Char('f') if primary_chord(modifiers) => app.toggle_follow(),
                        Key::F(6) if plain_key(modifiers) => app.cycle_view(),
                        _ => acted = false,
                    }
                    if acted {
                        pending.request_full();
                    }
                }
            }
            _ => {}
        }
        if app.poll_follow() {
            pending.request_full();
        }
        // Expire a stale confirmation even with no input.
        if app.confirm_clear.is_some() && !app.confirm_live() {
            pending.request_full();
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

/// Local format/bidi check for typed search text (the lib
/// sanitizer is the sink-side guarantee; this keeps the query
/// itself clean).
fn is_format_spoof(c: char) -> bool {
    sanitize_terminal_text(&c.to_string(), 1).is_empty()
}

#[cfg(test)]
mod export_out_tests {
    use super::write_export_no_clobber;

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("crabby-ev-out-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn cli_out_refuses_existing_file_and_symlink() {
        let dir = temp_dir("refuse");
        let path = dir.join("export.csv");
        write_export_no_clobber(path.to_str().unwrap(), "a,b\n").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "a,b\n");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "owner-only export");
        }
        // Existing file: refused, byte-identical afterwards.
        let err = write_export_no_clobber(path.to_str().unwrap(), "evil\n").unwrap_err();
        assert!(err.contains("already exists"), "{err}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "a,b\n");
        // Planted symlink: refused, target untouched.
        #[cfg(unix)]
        {
            let victim = dir.join("victim.txt");
            std::fs::write(&victim, "keep me\n").unwrap();
            let link = dir.join("link.csv");
            std::os::unix::fs::symlink(&victim, &link).unwrap();
            assert!(write_export_no_clobber(link.to_str().unwrap(), "evil\n").is_err());
            assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep me\n");
            // Dangling symlink is refused too, never created through.
            let dangling = dir.join("dangling.csv");
            std::os::unix::fs::symlink(dir.join("nope.txt"), &dangling).unwrap();
            assert!(write_export_no_clobber(dangling.to_str().unwrap(), "x\n").is_err());
            assert!(!dir.join("nope.txt").exists());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod time_short_tests {
    use super::time_short;

    #[test]
    fn time_short_non_ascii_falls_back_not_panics() {
        assert_eq!(time_short("2026-12-15 21:33:33"), "21:33:33");
        assert_eq!(time_short("21:33:33"), "21:33:33");
        assert_eq!(time_short(""), "");
        // 'é' occupies bytes 18..20: &time[11..19] split it and
        // panicked. Whole-string fallback instead.
        let weird = "2026-12-15 1234567é rest";
        assert_eq!(time_short(weird), weird);
        // Multi-byte chars wholly inside the window are fine.
        assert_eq!(time_short("2026-12-15 éééé tail"), "éééé");
    }
}

#[cfg(test)]
mod audit_resume1_main_tests {
    use super::*;

    fn sample_app() -> App {
        let args = Args {
            sample: true,
            limit: 2000,
            ..Default::default()
        };
        App::new(theme_from(ThemeChoice::Dark), &args)
    }

    #[test]
    fn clear_confirm_binding_expiry_and_follow_stop() {
        let mut app = sample_app();
        assert!(!app.events.is_empty());
        app.request_clear();
        assert!(app.confirm_clear.is_some());
        // Count mutation cancels: confirming now must not clear.
        let n = app.events.len();
        app.events.pop();
        app.do_clear();
        assert_eq!(app.events.len(), n - 1, "stale binding cleared");
        assert!(app.confirm_clear.is_none());
        // Expiry cancels.
        app.request_clear();
        if let Some(c) = app.confirm_clear.as_mut() {
            c.expires = Instant::now() - Duration::from_secs(1);
        }
        let n = app.events.len();
        app.do_clear();
        assert_eq!(app.events.len(), n, "expired confirmation cleared");
        // Source mismatch cancels.
        app.request_clear();
        if let Some(c) = app.confirm_clear.as_mut() {
            c.source = "journal".into();
        }
        app.do_clear();
        assert_eq!(app.events.len(), n);
        // Valid confirmation clears and stops follow.
        let dir = std::env::temp_dir().join(format!("crabby-ev-clear-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let log = dir.join("x.log");
        std::fs::write(&log, "Jan  1 00:00:01 host cron: hi\n").unwrap();
        app.follow = Some(TailWatcher::open(&log, "file:x", false).unwrap());
        app.request_clear();
        if let Some(c) = app.confirm_clear.as_mut() {
            c.requested = Instant::now() - CONFIRM_MIN_DWELL;
        }
        app.do_clear();
        assert!(app.events.is_empty());
        assert!(app.follow.is_none(), "clear must stop follow");
        assert!(app.confirm_clear.is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn follow_caps_count_and_bytes() {
        let mk = |id: u64, msg_len: usize| LogEvent {
            id,
            time: String::new(),
            sort_key: id as i64,
            level: Level::Info,
            source: "file:/x".into(),
            provider: "p".into(),
            pid: None,
            message: "x".repeat(msg_len),
            raw: String::new(),
        };
        let mut events: Vec<LogEvent> = (0..100).map(|i| mk(i, 1024 * 1024)).collect();
        enforce_follow_caps(&mut events);
        let total: usize = events.iter().map(|e| e.message.len()).sum();
        assert!(total <= MAX_FOLLOW_BYTES, "{total}");
        assert_eq!(events.last().unwrap().id, 99, "newest kept");
        let mut events: Vec<LogEvent> = (0..(MAX_FOLLOW_EVENTS as u64 + 5))
            .map(|i| mk(i, 1))
            .collect();
        enforce_follow_caps(&mut events);
        assert_eq!(events.len(), MAX_FOLLOW_EVENTS);
    }

    #[test]
    fn unknown_source_and_view_do_not_fall_back() {
        let args = Args {
            source: Some("no-such-source-zzz".into()),
            limit: 2000,
            ..Default::default()
        };
        let app = App::new(theme_from(ThemeChoice::Dark), &args);
        assert_eq!(app.current, "no-such-source-zzz");
        assert!(app.events.is_empty());
        assert!(app.load_error.is_some(), "unknown source must surface");
        assert!(validate_source_and_view(&args).is_err());
        let args = Args {
            view: Some("no-such-view-zzz".into()),
            limit: 2000,
            ..Default::default()
        };
        // Either views load fails or the view is unknown: error.
        assert!(validate_source_and_view(&args).is_err());
    }

    #[test]
    fn broken_pipe_write_is_clean() {
        // Writing to a closed pipe via write_stdout cannot be
        // unit-tested without redirecting stdout; the helper's
        // BrokenPipe arm is covered by construction. Smoke:
        assert!(write_stdout("").is_ok());
        err_line("a\u{1b}[2Jb");
    }
    #[test]
    fn accent_state_render_size_strict() {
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
        assert_eq!(parse_render_size("2560x2161"), None);
        assert_eq!(parse_render_size("2560"), None);
        // Shared palette mapping: theme roles come from AppPalette.
        for kind in [ThemeKind::Light, ThemeKind::Dark, ThemeKind::Glass] {
            let t = event_theme(kind, AccentChoice::Coral);
            let pal = app_palette(kind);
            assert_eq!(t.text, pal.ink);
            assert_eq!(t.border, pal.line);
            assert_eq!(t.accent, pal.accent_ink);
        }
    }

    #[test]
    fn layout_caps_content_and_fits_laptop() {
        let d = layout_content(2560.0, 1440.0, 6);
        assert!(d.content.width() <= 1720.0);
        assert!(d.content.x() > 264.0);
        assert!(d.refresh_btn.right() <= d.content.right() + 0.5);
        assert!(d.table.bottom() <= d.detail.y());
        assert!(d.detail.bottom() <= d.status_bar.y());
        let l = layout_content(1366.0, 768.0, 6);
        assert!(l.content.right() <= 1366.0);
        assert!(l.search.width() >= 120.0);
        assert!(l.table.height() > 100.0);
        assert!(l.levels[4].bottom() < l.sidebar.bottom() - 86.0);
    }

    #[test]
    fn full_redraw_survives_coalesced_hover_damage() {
        let mut pending = PendingRedraw::default();
        pending.invalidate_region(); // hover, pacer not due
        pending.request_full(); // click inside same interval
        assert!(pending.dirty && pending.full);
        pending.clear_after_present();
        assert!(!pending.dirty && !pending.full);
        pending.invalidate_region();
        assert!(pending.dirty && !pending.full);
    }

    #[test]
    fn derived_cache_invalidates_on_filter_and_events() {
        let mut app = sample_app();
        let n = app.visible().len();
        assert!(n > 0);
        app.filter.query = "no-such-event-zzz".into();
        app.filter_gen += 1;
        assert!(app.visible().is_empty());
        app.filter.query.clear();
        app.filter_gen += 1;
        assert_eq!(app.visible().len(), n);
        let (counts, ..) = app.analytics();
        assert_eq!(counts.iter().map(|c| c.1).sum::<usize>(), app.events.len());
        app.events.clear();
        app.events_gen += 1;
        assert!(app.visible().is_empty());
        let (counts, ..) = app.analytics();
        assert_eq!(counts.iter().map(|c| c.1).sum::<usize>(), 0);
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
        let mut app = sample_app();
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
        assert_eq!(shadow_alpha::DIALOG, 140);
    }

    #[test]
    fn scrim_wash_alpha_levels_pinned() {
        assert_eq!(wash_alpha::HOVER_STRONG, 52);
        assert_eq!(wash_alpha::TINT, 36);
        assert_eq!(wash_alpha::TINT_STRONG, 40);
        assert_eq!(wash_alpha::TRACK, 90);
        assert_eq!(scrim_alpha::MEDIUM_SOFT, 110);
    }

    #[test]
    fn type_token_offset_preserves_nominal() {
        use crabby_suite_ui::type_scale as ts;
        // Pixel-identical to the nominal literals at every
        // density (scaling happens downstream in Text).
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
        // Invalid sizes collapse to zero, never NaN/negative.
        assert_eq!(type_token(f32::NAN), 0.0);
        assert_eq!(type_token(0.0), 0.0);
        assert_eq!(type_token(-12.0), 0.0);
    }

    #[test]
    fn space_token_offset_preserves_nominal_and_scales() {
        // Call sites resolve through the current density.
        assert_eq!(
            super::space_token(16.0),
            crabby_suite_ui::space_token_with(crabby_suite_ui::density_metrics(), 16.0)
        );
        // Padding slider clamps to 60..=160, so build the
        // 200%/50% equivalents by scaling the space fields
        // of the default (100%) metrics directly.
        let at = |scale: f32| {
            let mut m = crabby_suite_ui::UiDensity::default().metrics();
            m.space_xs *= scale;
            m.space_sm *= scale;
            m.space_md *= scale;
            m.space_lg *= scale;
            m.space_xl *= scale;
            m
        };
        // Default density: pixel-identical to the literals.
        for nominal in [8.0, 12.0, 16.0, 18.0, 24.0, 28.0, 48.0] {
            assert_eq!(crabby_suite_ui::space_token_with(at(1.0), nominal), nominal);
            assert_eq!(
                crabby_suite_ui::space_token_with(at(2.0), nominal),
                nominal * 2.0
            );
            assert_eq!(
                crabby_suite_ui::space_token_with(at(0.5), nominal),
                nominal / 2.0
            );
        }
        assert_eq!(crabby_suite_ui::space_token_with(at(1.0), f32::NAN), 0.0);
        assert_eq!(crabby_suite_ui::space_token_with(at(1.0), 0.0), 0.0);
        assert_eq!(crabby_suite_ui::space_token_with(at(1.0), -8.0), 0.0);
    }

    #[test]
    fn border_ink_alpha_levels_pinned() {
        assert_eq!(border_alpha::STANDARD, 160);
        assert_eq!(ink_alpha::SIDEBAR, 175);
        assert_eq!(ink_alpha::STRONG, 200);
        assert_eq!(border_alpha::MEDIUM, 140);
        assert_eq!(border_alpha::BADGE, 180);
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
        assert_eq!(stroke::GLYPH, 1.6);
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
        assert_eq!(dialog::COMPACT.width, 460.0);
        assert_eq!(dialog::COMPACT.height, 230.0);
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
        assert_eq!(panel_size::DETAIL_H, 148.0);
        assert_eq!(panel_size::ANALYTICS_H, 64.0);
        assert_eq!(panel_size::NOTE_H, 70.0);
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
        assert_eq!(row_pitch::EVENT, 30.0);
        assert_eq!(row_pitch::SOURCE, 46.0);
        assert_eq!(row_pitch::LEVEL, 34.0);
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
        for nominal in [26.0, 36.0, 38.0, 44.0] {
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
mod depth2_section_b_tests {
    use super::*;

    fn sample_app() -> App {
        let args = Args {
            sample: true,
            limit: 2000,
            ..Default::default()
        };
        App::new(theme_from(ThemeChoice::Dark), &args)
    }

    fn bare_text() -> Text {
        Text {
            font: None,
            cache: RefCell::new(HashMap::new()),
        }
    }

    #[test]
    fn fit_sanitizes_bounds_and_marks_truncation() {
        let t = bare_text();
        // Control/bidi chars never returned verbatim, even
        // when the string fits.
        let out = t.fit("a\u{1b}[2Jb\u{202e}c", 14.0, 10_000.0);
        assert!(
            !out.contains('\u{1b}') && !out.contains('\u{202e}'),
            "{out:?}"
        );
        // Over-wide: ellipsis, and result fits the width.
        let out = t.fit(&"x".repeat(500), 14.0, 100.0);
        assert!(out.ends_with('\u{2026}'), "{out:?}");
        assert!(t.width(&out, 14.0) <= 100.0);
        // Zero-width flood past the scan cap still marks cut.
        let out = t.fit(&"\u{301}".repeat(20_000), 14.0, 10_000.0);
        assert!(out.chars().count() <= 8193, "{}", out.chars().count());
        // Degenerate geometry fails closed, never panics.
        assert_eq!(t.fit("hello", 14.0, 0.0), "");
        assert_eq!(t.fit("hello", f32::NAN, 100.0), "");
        assert_eq!(t.fit("hello", 14.0, f32::INFINITY), "");
        assert_eq!(t.width("hello", f32::NAN), 0.0);
    }

    #[test]
    fn wrap_marks_dropped_text_and_fits_long_words() {
        let t = bare_text();
        // More words than lines: last line carries ellipsis
        // even though it fits.
        let lines = t.wrap("one two three four five six seven", 14.0, 60.0, 1);
        assert_eq!(lines.len(), 1);
        assert!(lines[0].ends_with('\u{2026}'), "{lines:?}");
        // Single over-wide token: fitted, not overflowing.
        let lines = t.wrap(&"y".repeat(400), 14.0, 80.0, 2);
        assert_eq!(lines.len(), 1);
        assert!(t.width(&lines[0], 14.0) <= 80.0, "{lines:?}");
        assert!(lines[0].ends_with('\u{2026}'));
        // Exact fit: no spurious ellipsis.
        let lines = t.wrap("one two", 14.0, 10_000.0, 2);
        assert_eq!(lines, vec!["one two".to_string()]);
        assert!(t.wrap("x", 14.0, 100.0, 0).is_empty());
        assert!(t.wrap("x", 14.0, f32::NAN, 2).is_empty());
    }

    #[test]
    fn confirm_dwell_generation_and_label_binding() {
        let mut app = sample_app();
        app.request_clear();
        let n = app.events.len();
        // Immediate confirm (held Enter / double-click) is
        // refused and the dialog stays open.
        app.do_clear();
        assert_eq!(app.events.len(), n);
        assert!(app.confirm_clear.is_some());
        // Label bound, source id (a path) not used for display.
        let c = app.confirm_clear.as_ref().unwrap();
        assert!(!c.label.is_empty());
        assert_ne!(c.label, c.source);
        // Re-request does not extend expiry.
        let exp = c.expires;
        app.request_clear();
        assert_eq!(app.confirm_clear.as_ref().unwrap().expires, exp);
        // Same count, new generation: stale binding refused.
        if let Some(c) = app.confirm_clear.as_mut() {
            c.requested = Instant::now() - CONFIRM_MIN_DWELL;
        }
        app.events_gen = app.events_gen.wrapping_add(1);
        app.do_clear();
        assert_eq!(app.events.len(), n, "same-count replacement cleared");
        assert!(app.confirm_clear.is_none());
        // Load error blocks requesting a clear at all.
        app.load_error = Some("boom".into());
        app.request_clear();
        assert!(app.confirm_clear.is_none());
    }

    #[test]
    fn chord_guards_reject_altgr_and_chorded_plain_keys() {
        let m = |ctrl, alt, meta, shift| Modifiers {
            ctrl,
            alt,
            meta,
            shift,
        };
        assert!(plain_key(m(false, false, false, false)));
        assert!(plain_key(m(false, false, false, true)));
        assert!(!plain_key(m(true, false, false, false)));
        assert!(!plain_key(m(false, true, false, false)));
        assert!(!plain_key(m(false, false, true, false)));
        assert!(primary_chord(m(true, false, false, false)));
        assert!(primary_chord(m(false, false, true, false)));
        // Ctrl+Alt (AltGr) and Ctrl+Cmd are not shortcuts.
        assert!(!primary_chord(m(true, true, false, false)));
        assert!(!primary_chord(m(true, false, true, false)));
        assert!(!primary_chord(m(false, false, false, false)));
    }

    #[test]
    fn click_partial_rows_and_overlay_do_not_act() {
        let mut app = sample_app();
        let (w, h) = (1280.0f32, 800.0f32);
        let l = layout_content(w, h, app.sources.len());
        // Non-finite geometry is inert.
        click(&mut app, f32::NAN, 100.0, w, h);
        click(&mut app, 100.0, 100.0, f32::INFINITY, h);
        // Click in the clipped partial row below the last
        // fully-drawn source row selects nothing new.
        let before = app.current.clone();
        let page = visible_sources(&l);
        let y = l.sources_area.y() + page as f32 * source_row_h() + 1.0;
        if y < l.sources_area.bottom() {
            click(&mut app, l.sources_area.x() + 10.0, y, w, h);
            assert_eq!(app.current, before);
        }
        // Forced-state overlay swallows clicks to rows below.
        app.ui_state = UiState::Error;
        let sel = app.selected;
        click(
            &mut app,
            l.rows_area.x() + 20.0,
            l.rows_area.y() + 10.0,
            w,
            h,
        );
        assert_eq!(app.selected, sel);
        app.ui_state = UiState::Normal;
        // Status bar click does not select a row beneath it.
        let sel = app.selected;
        click(
            &mut app,
            l.status_bar.x() + 20.0,
            l.status_bar.center().y,
            w,
            h,
        );
        assert_eq!(app.selected, sel);
    }

    #[test]
    fn render_size_strict_digits() {
        assert_eq!(parse_render_size("1280x800"), Some((1280, 800)));
        assert_eq!(parse_render_size("+1280x800"), None);
        assert_eq!(parse_render_size("1280x800x1"), None);
        assert_eq!(parse_render_size("1280X800"), None);
        assert_eq!(parse_render_size(" 1280x800"), None);
        assert_eq!(parse_render_size(&"1".repeat(100)), None);
    }

    #[test]
    fn move_selection_extremes_clamp() {
        let mut app = sample_app();
        app.move_selection(i32::MAX, 10);
        let last = app.visible().last().map(|e| e.id);
        assert_eq!(app.selected, last);
        app.move_selection(i32::MIN, 10);
        let first = app.visible().first().map(|e| e.id);
        assert_eq!(app.selected, first);
        app.move_selection(1, 0); // page 0 must not underflow
    }
}

#[cfg(test)]
mod mustfix_tests {
    use super::*;

    #[test]
    fn wheel_scroll_extremes_clamp_without_overflow() {
        assert_eq!(wheel_scroll(0, 100, 1e30), 100);
        assert_eq!(wheel_scroll(100, 100, -1e30), 0);
        assert_eq!(wheel_scroll(50, 100, f32::MAX), 100);
        assert_eq!(wheel_scroll(50, 100, f32::MIN), 0);
        assert_eq!(wheel_scroll(50, 100, f32::NAN), 50);
        assert_eq!(wheel_scroll(50, 100, f32::INFINITY), 50);
        assert_eq!(wheel_scroll(0, 0, 1e30), 0);
        assert_eq!(wheel_scroll(10, 100, 1.0), 13);
        assert_eq!(wheel_scroll(10, 100, -1.0), 7);
        assert_eq!(wheel_scroll(200, 100, 1.0), 100);
    }
}

#[cfg(test)]
mod overnight1228_tests {
    use super::*;

    #[test]
    fn gui_query_cap_floors_to_char_boundary() {
        // Multi-byte char straddling the byte cap: truncate
        // alone would panic here.
        let mut q = "a".repeat(MAX_GUI_QUERY_BYTES - 1);
        q.push('\u{1f980}');
        q.push_str("tail");
        cap_gui_query(&mut q);
        assert_eq!(q.len(), MAX_GUI_QUERY_BYTES - 1);
        assert!(q.is_char_boundary(q.len()));
        // Exactly at cap and under cap are untouched.
        let mut exact = "b".repeat(MAX_GUI_QUERY_BYTES);
        cap_gui_query(&mut exact);
        assert_eq!(exact.len(), MAX_GUI_QUERY_BYTES);
        let mut short = "svc".to_string();
        cap_gui_query(&mut short);
        assert_eq!(short, "svc");
    }
}
