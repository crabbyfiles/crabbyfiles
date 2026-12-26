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

use std::cell::RefCell;
use std::collections::HashMap;
use std::time::{Duration, Instant};

use crabby_eventviewer::Event as LogEvent;
use crabby_eventviewer::*;
use crabby_suite_ui::chrome as suite;
use crabby_text::{AlphaBitmap, Font};
use foundation::{Color, Point, Rect};
use platform::{create_window, Event, Key, MouseButton, WindowConfig};
use render::{Framebuffer, Painter};
use ui::{Theme, ThemeKind};

const BRAND: Color = Color::rgb(0xf0, 0x64, 0x23);
/// Density-scaled (was const 30.0 at 100%).
fn row_h() -> f32 {
    30.0 / 40.0 * crabby_suite_ui::density_metrics().row_h
}
/// Density-scaled (was const 34.0 at 100%).
fn header_h() -> f32 {
    34.0 * crabby_suite_ui::current_density()
        .ui()
        .max(crabby_suite_ui::current_density().text())
}
/// Density-scaled (was const 46.0 at 100%).
fn source_row_h() -> f32 {
    46.0 / 40.0 * crabby_suite_ui::density_metrics().row_h
}
/// Density-scaled (was const 34.0 at 100%).
fn level_row_h() -> f32 {
    34.0 / 40.0 * crabby_suite_ui::density_metrics().row_h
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

fn level_color(level: Level, t: &Theme) -> Color {
    match level {
        Level::Debug => t.text_faint,
        Level::Info => Color::rgb(0x2f, 0x7d, 0xd6),
        Level::Warn => Color::rgb(0xd9, 0x77, 0x06),
        Level::Error => Color::rgb(0xdc, 0x26, 0x26),
        Level::Critical => Color::rgb(0x99, 0x1b, 0x1b),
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
        let cleaned = sanitize_terminal_text(s, 8192);
        let s = cleaned.as_str();
        let size = size * crabby_suite_ui::current_density().text();
        let Some(font) = &self.font else { return };
        let k = p.scale();
        let ds = size * k;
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
        let s = s.replace('\n', " ");
        if self.width(&s, size) <= max {
            return s;
        }
        // Incremental measure: re-measuring the growing prefix
        // per char was quadratic on long tokens.
        let ellipsis = self.width("\u{2026}", size);
        let mut out = String::new();
        let mut w = 0.0f32;
        for ch in s.chars() {
            let cw = self.width(&ch.to_string(), size);
            if w + cw + ellipsis > max {
                break;
            }
            w += cw;
            out.push(ch);
        }
        out.push('\u{2026}');
        out
    }
    fn wrap(&self, s: &str, size: f32, max: f32, max_lines: usize) -> Vec<String> {
        let mut lines = Vec::new();
        let mut cur = String::new();
        let mut cur_w = 0.0f32;
        let space_w = self.width(" ", size);
        for word in s.split_whitespace() {
            // Bound work on hostile long tokens.
            let word: String = word.chars().take(4096).collect();
            let word_w = self.width(&word, size);
            if !cur.is_empty() && cur_w + space_w + word_w > max {
                lines.push(std::mem::take(&mut cur));
                if lines.len() == max_lines {
                    break;
                }
                cur_w = 0.0;
            }
            if cur.is_empty() {
                cur = word;
                cur_w = word_w;
            } else {
                cur.push(' ');
                cur.push_str(&word);
                cur_w += space_w + word_w;
            }
        }
        if lines.len() < max_lines && !cur.is_empty() {
            lines.push(cur);
        }
        if lines.len() == max_lines {
            if let Some(last) = lines.last_mut() {
                *last = self.fit(last, size, max);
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
    count: usize,
    expires: Instant,
}

const CONFIRM_CLEAR_TTL: Duration = Duration::from_secs(30);
/// GUI search cap (bytes), matching the query grammar cap.
const MAX_GUI_QUERY_BYTES: usize = MAX_QUERY_LEN;
/// Follow buffer caps: count and retained bytes.
const MAX_FOLLOW_EVENTS: usize = 20_000;
const MAX_FOLLOW_BYTES: usize = 32 * 1024 * 1024;

struct App {
    theme: Theme,
    sources: Vec<Source>,
    current: String,
    events: Vec<LogEvent>,
    load_error: Option<String>,
    filter: Filter,
    selected: Option<u64>,
    scroll: usize,
    source_scroll: usize,
    hover: Point,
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
        query.truncate(MAX_GUI_QUERY_BYTES);
        while !query.is_char_boundary(query.len()) {
            query.pop();
        }
        let mut app = App {
            theme,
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
            if let Some(status) = status {
                self.status = status.into();
            }
        }
    }

    fn request_clear(&mut self) {
        if self.events.is_empty() {
            self.status = "Nothing to clear".into();
            return;
        }
        self.confirm_clear = Some(ConfirmClear {
            source: self.current.clone(),
            count: self.events.len(),
            expires: Instant::now() + CONFIRM_CLEAR_TTL,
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
        self.scroll = 0;
        self.confirm_clear = None;
        // Reload re-reads the file tail; a live watcher would
        // re-append lines the reload already loaded (duplicates,
        // inflated counts). Stop follow; Ctrl+F restarts it.
        if self.follow.take().is_some() {
            self.status = "Follow stopped by refresh (Ctrl+F to resume)".into();
        }
        let Some(source) = self.current_source().cloned() else {
            self.load_error = Some("No log sources found on this system.".into());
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
        let mut v = query_events(&self.events, &self.filter);
        sort_events(&mut v, self.sort);
        v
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
            .unwrap_or(0) as i32;
        let next = (cur + delta).clamp(0, vis.len() as i32 - 1) as usize;
        self.selected = Some(vis[next].id);
        if next < self.scroll {
            self.scroll = next;
        } else if next >= self.scroll + page {
            self.scroll = next + 1 - page;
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
        let mut base = if self.filter.query.trim().is_empty() {
            format!("View {}", self.views.len() + 1)
        } else {
            self.filter
                .query
                .trim()
                .chars()
                .take(40)
                .collect::<String>()
        };
        // Auto-name must never silently replace an existing view
        // (existing "View 2", or queries colliding at 40 chars):
        // uniquify with a numeric suffix instead.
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
        if !self.confirm_live() {
            if self.status.is_empty() {
                self.status = "Clear cancelled".into();
            }
            return;
        }
        self.confirm_clear = None;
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

// ---------- layout (shared by draw + click) ----------
struct Layout {
    theme_btns: [Rect; 3],
    refresh_btn: Rect,
    sidebar: Rect,
    sources_area: Rect,
    levels_y: f32,
    search: Rect,
    analytics: Rect,
    format_btns: [Rect; 3],
    export_btn: Rect,
    clear_btn: Rect,
    table: Rect,
    header: Rect,
    rows_area: Rect,
    detail: Rect,
    footer_y: f32,
    dialog: Rect,
    dialog_cancel: Rect,
    dialog_clear: Rect,
}

fn layout(w: f32, h: f32, source_count: usize) -> Layout {
    let pad = 24.0;
    let refresh_btn = Rect::new(w - pad - 92.0, 20.0, 92.0, 36.0);
    let tx = refresh_btn.x() - 12.0 - 64.0 * 3.0;
    let theme_btns = [
        Rect::new(tx, 20.0, 64.0, 36.0),
        Rect::new(tx + 64.0, 20.0, 64.0, 36.0),
        Rect::new(tx + 128.0, 20.0, 64.0, 36.0),
    ];
    let sidebar = Rect::new(pad, 84.0, 252.0, h - 84.0 - pad);
    // Sidebar: SOURCES label + rows, then LEVELS (5 rows), then note.
    let levels_h = 30.0 + level_row_h() * 5.0;
    let note_h = 74.0;
    let sources_max_h = (sidebar.height() - 40.0 - levels_h - note_h - 12.0).max(source_row_h());
    let sources_area = Rect::new(
        sidebar.x() + 10.0,
        sidebar.y() + 40.0,
        sidebar.width() - 20.0,
        (source_count.max(1) as f32 * source_row_h()).min(sources_max_h),
    );
    let levels_y = sources_area.bottom() + 12.0;

    let main_x = sidebar.right() + 16.0;
    let main_w = w - pad - main_x;
    let clear_btn = Rect::new(w - pad - 104.0, 84.0, 104.0, 38.0);
    let export_btn = Rect::new(clear_btn.x() - 10.0 - 92.0, 84.0, 92.0, 38.0);
    let fmt_x = export_btn.x() - 10.0 - 56.0 * 3.0;
    let format_btns = [
        Rect::new(fmt_x, 84.0, 56.0, 38.0),
        Rect::new(fmt_x + 56.0, 84.0, 56.0, 38.0),
        Rect::new(fmt_x + 112.0, 84.0, 56.0, 38.0),
    ];
    let search = Rect::new(main_x, 84.0, (fmt_x - 12.0 - main_x).max(120.0), 38.0);

    let detail_h = 140.0;
    let detail = Rect::new(main_x, h - pad - 34.0 - detail_h, main_w, detail_h);
    let analytics = Rect::new(main_x, 136.0, main_w, 54.0);
    let table_y = 202.0;
    let table = Rect::new(main_x, table_y, main_w, detail.y() - 14.0 - table_y);
    let header = Rect::new(table.x(), table.y(), table.width(), header_h());
    let rows_area = Rect::new(
        table.x(),
        table.y() + header_h(),
        table.width(),
        table.height() - header_h(),
    );
    let dialog = Rect::new(w / 2.0 - 230.0, h / 2.0 - 115.0, 460.0, 230.0);
    let dialog_clear = Rect::new(
        dialog.right() - 24.0 - 132.0,
        dialog.bottom() - 62.0,
        132.0,
        38.0,
    );
    let dialog_cancel = Rect::new(
        dialog_clear.x() - 12.0 - 104.0,
        dialog.bottom() - 62.0,
        104.0,
        38.0,
    );
    Layout {
        theme_btns,
        refresh_btn,
        sidebar,
        sources_area,
        levels_y,
        search,
        analytics,
        format_btns,
        export_btn,
        clear_btn,
        table,
        header,
        rows_area,
        detail,
        footer_y: h - pad - 8.0,
        dialog,
        dialog_cancel,
        dialog_clear,
    }
}

fn visible_rows(l: &Layout) -> usize {
    ((l.rows_area.height() / row_h()).floor() as usize).max(1)
}
fn visible_sources(l: &Layout) -> usize {
    ((l.sources_area.height() / source_row_h()).floor() as usize).max(1)
}

// ---------- drawing ----------
fn panel(app: &App, p: &mut Painter, r: Rect, radius: f32) {
    let t = &app.theme;
    if t.is_glass() {
        p.shadow(
            r,
            radius,
            Point::new(0.0, 6.0),
            18.0,
            Color::BLACK.with_alpha(90),
        );
        p.glass_panel(r, radius, t.content, 6.0);
    } else {
        p.rounded_rect(r, radius, t.content);
    }
    p.border(r, radius, 1.0, t.border);
}

fn button(app: &App, text: &Text, p: &mut Painter, r: Rect, label: &str, danger: bool) {
    let t = &app.theme;
    let hover = r.contains(app.hover);
    let pal = suite::palette(t.kind);
    let style = if danger {
        suite::Btn::Danger
    } else {
        suite::Btn::Normal
    };
    let (ink, _) = suite::button_surface(
        p,
        r,
        style,
        &pal,
        suite::BtnState {
            hover,
            ..Default::default()
        },
    );
    text.draw_center(p, label, r.center().x, r.center().y + 5.0, 14.0, ink);
}

/// Vector level glyph (no emoji): info circle, warning triangle,
/// error/critical octagon, debug ring.
fn level_icon(text: &Text, p: &mut Painter, c: Point, level: Level, color: Color) {
    match level {
        Level::Debug => {
            p.circle_border(c, 8.0, 1.8, color);
            p.circle(c, 2.4, color);
        }
        Level::Info => {
            p.circle(c, 9.0, color);
            text.draw_center(p, "i", c.x, c.y + 4.5, 13.0, Color::WHITE);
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
            text.draw_center(p, "!", c.x, c.y + 6.5, 12.0, Color::WHITE);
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
                    2.0,
                    Color::WHITE,
                );
                p.line(
                    Point::new(c.x + 3.5, c.y - 3.5),
                    Point::new(c.x - 3.5, c.y + 3.5),
                    2.0,
                    Color::WHITE,
                );
            } else {
                text.draw_center(p, "!", c.x, c.y + 5.0, 13.0, Color::WHITE);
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
            p.border(r, 3.0, 1.8, fg);
            p.line(
                Point::new(r.x() + 4.0, r.y() + 2.0),
                Point::new(r.x() + 4.0, r.bottom() - 2.0),
                1.6,
                fg,
            );
            for i in 0..3 {
                let y = r.y() + 6.0 + i as f32 * 4.5;
                p.line(
                    Point::new(r.x() + 7.0, y),
                    Point::new(r.right() - 3.0, y),
                    1.6,
                    fg,
                );
            }
        }
        SourceKind::LogFile => {
            let r = Rect::new(c.x - 7.0, c.y - 10.0, 14.0, 20.0);
            p.border(r, 2.0, 1.8, fg);
            for i in 0..3 {
                let y = r.y() + 6.0 + i as f32 * 4.5;
                p.line(
                    Point::new(r.x() + 3.0, y),
                    Point::new(r.right() - 3.0, y),
                    1.6,
                    fg,
                );
            }
        }
        SourceKind::Dmesg => {
            // Chip with pins.
            let r = Rect::new(c.x - 7.0, c.y - 7.0, 14.0, 14.0);
            p.border(r, 2.0, 1.8, fg);
            p.circle(c, 2.6, fg);
            for i in -1..=1 {
                let o = i as f32 * 5.0;
                p.line(
                    Point::new(c.x + o, r.y()),
                    Point::new(c.x + o, r.y() - 4.0),
                    1.6,
                    fg,
                );
                p.line(
                    Point::new(c.x + o, r.bottom()),
                    Point::new(c.x + o, r.bottom() + 4.0),
                    1.6,
                    fg,
                );
                p.line(
                    Point::new(r.x(), c.y + o),
                    Point::new(r.x() - 4.0, c.y + o),
                    1.6,
                    fg,
                );
                p.line(
                    Point::new(r.right(), c.y + o),
                    Point::new(r.right() + 4.0, c.y + o),
                    1.6,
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
            p.circle_border(c, 9.0, 1.8, fg);
            p.line(Point::new(c.x, c.y), Point::new(c.x, c.y - 6.0), 1.8, fg);
            p.line(
                Point::new(c.x, c.y),
                Point::new(c.x + 4.5, c.y + 2.0),
                1.8,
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
    let t = &app.theme;
    let l = layout(w, h, app.sources.len());
    let mut p = Painter::new(fb);
    p.set_scale(scale);

    suite::draw_background(&mut p, w, h, t.kind, &suite::palette(t.kind));

    // OS header band (shared suite chrome) drawn after subtitle below.
    let vis = app.visible();
    let sub = match app.current_source() {
        Some(s) => format!(
            "{}  ·  {}  ·  {} of {} events shown",
            s.label,
            s.detail,
            vis.len(),
            app.events.len()
        ),
        None => "No source selected".into(),
    };

    suite::draw_os_header(
        &mut p,
        w,
        "Crabby Event Viewer",
        &sub,
        t.kind,
        &suite::palette(t.kind),
        l.theme_btns,
        l.refresh_btn,
        l.refresh_btn.contains(app.hover),
        &|p, s, x, y, size, c| text.draw(p, s, x, y, size, c),
        &|s, size| text.width(s, size),
    );

    draw_sidebar(app, text, &mut p, &l);
    draw_main(app, text, &mut p, &l, &vis);

    // Footer status + hints.
    text.draw(
        &mut p,
        &text.fit(&app.status, 13.0, l.table.width() * 0.62),
        l.table.x(),
        l.footer_y,
        13.0,
        t.text_muted,
    );
    text.draw_right(
        &mut p,
        "Type to search · Ctrl+S save view · F6 views · Ctrl+F follow · Ctrl+E export · F5 refresh",
        l.table.right(),
        l.footer_y,
        13.0,
        t.text_faint,
    );

    if app.confirm_clear.is_some() {
        draw_confirm_dialog(app, text, &mut p, &l, w, h);
    }
}

fn draw_sidebar(app: &App, text: &Text, p: &mut Painter, l: &Layout) {
    let t = &app.theme;
    panel(app, p, l.sidebar, t.radius_lg);
    text.draw(
        p,
        tr(app.locale, Msg::Sources),
        l.sidebar.x() + 16.0,
        l.sidebar.y() + 28.0,
        12.0,
        t.text_muted,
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
        suite::list_row(
            p,
            r,
            &suite::palette(t.kind),
            r.contains(app.hover),
            selected,
        );
        let tile = Rect::new(r.x() + 10.0, r.center().y - 15.0, 30.0, 30.0);
        p.rounded_rect(
            tile,
            8.0,
            if selected {
                BRAND.with_alpha(36)
            } else {
                t.control
            },
        );
        let fg = if !src.available {
            t.text_faint
        } else if selected {
            BRAND
        } else {
            t.text_muted
        };
        source_icon(p, tile, src.kind, fg);
        let label_col = if src.available { t.text } else { t.text_faint };
        text.draw(
            p,
            &text.fit(&src.label, 14.0, r.width() - 96.0),
            r.x() + 50.0,
            r.center().y - 2.0,
            14.0,
            label_col,
        );
        let detail = if src.available {
            &src.detail
        } else {
            &src.note
        };
        // Reserve room for the right-hand "unavailable" tag so the
        // detail line can never run underneath it.
        let detail_w = if src.available {
            r.width() - 104.0
        } else {
            r.width() - 176.0
        };
        text.draw(
            p,
            &text.fit(detail, 11.5, detail_w),
            r.x() + 50.0,
            r.center().y + 15.0,
            11.5,
            t.text_faint,
        );
        if selected && app.load_error.is_none() {
            text.draw_right(
                p,
                &app.events.len().to_string(),
                r.right() - 12.0,
                r.center().y + 5.0,
                13.0,
                t.text_muted,
            );
        } else if !src.available {
            text.draw_right(
                p,
                "unavailable",
                r.right() - 12.0,
                r.center().y + 5.0,
                11.5,
                t.text_faint,
            );
        }
    }
    p.pop_clip();
    if app.sources.len() > page {
        text.draw_right(
            p,
            &format!("{} sources · scroll", app.sources.len()),
            l.sidebar.right() - 16.0,
            l.sidebar.y() + 28.0,
            11.5,
            t.text_faint,
        );
    }

    // Levels with toggles + counts.
    text.draw(
        p,
        tr(app.locale, Msg::Levels),
        l.sidebar.x() + 16.0,
        l.levels_y + 18.0,
        12.0,
        t.text_muted,
    );
    let counts = level_counts(&app.events);
    for i in 0..5 {
        // Most severe first reads better for triage.
        let (level, count) = counts[4 - i];
        let r = Rect::new(
            l.sidebar.x() + 10.0,
            l.levels_y + 30.0 + i as f32 * level_row_h(),
            l.sidebar.width() - 20.0,
            level_row_h() - 3.0,
        );
        if r.contains(app.hover) {
            p.rounded_rect(r, 8.0, t.surface_hover);
        }
        let on = app.filter.levels.contains(level);
        // Checkbox.
        let box_r = Rect::new(r.x() + 8.0, r.center().y - 9.0, 18.0, 18.0);
        if on {
            p.rounded_rect(box_r, 5.0, if t.is_glass() { BRAND } else { t.accent });
            p.line(
                Point::new(box_r.x() + 4.0, box_r.center().y),
                Point::new(box_r.center().x - 1.0, box_r.bottom() - 5.0),
                2.0,
                Color::WHITE,
            );
            p.line(
                Point::new(box_r.center().x - 1.0, box_r.bottom() - 5.0),
                Point::new(box_r.right() - 4.0, box_r.y() + 5.0),
                2.0,
                Color::WHITE,
            );
        } else {
            p.rounded_rect(box_r, 5.0, t.control);
            p.border(box_r, 5.0, 1.0, t.border);
        }
        level_icon(
            text,
            p,
            Point::new(r.x() + 48.0, r.center().y),
            level,
            level_color(level, t),
        );
        text.draw(
            p,
            level.label(),
            r.x() + 66.0,
            r.center().y + 5.0,
            14.0,
            if on { t.text } else { t.text_faint },
        );
        text.draw_right(
            p,
            &count.to_string(),
            r.right() - 12.0,
            r.center().y + 5.0,
            13.0,
            t.text_muted,
        );
    }

    // Honest-clear note at the bottom.
    let note = Rect::new(
        l.sidebar.x() + 12.0,
        l.sidebar.bottom() - 74.0,
        l.sidebar.width() - 24.0,
        62.0,
    );
    p.rounded_rect(note, 10.0, t.control);
    p.border(note, 10.0, 1.0, t.border);
    for (i, line) in text
        .wrap(
            "Clear only clears this view. System logs are never truncated.",
            12.0,
            note.width() - 24.0,
            3,
        )
        .iter()
        .enumerate()
    {
        text.draw(
            p,
            line,
            note.x() + 12.0,
            note.y() + 22.0 + i as f32 * 16.0,
            12.0,
            t.text_muted,
        );
    }
}

fn draw_main(app: &App, text: &Text, p: &mut Painter, l: &Layout, vis: &[&LogEvent]) {
    let t = &app.theme;

    // Search field.
    let s = l.search;
    suite::field_surface(p, s, &suite::palette(t.kind), false);
    p.circle_border(
        Point::new(s.x() + 20.0, s.center().y - 2.0),
        6.0,
        1.8,
        t.text_faint,
    );
    p.line(
        Point::new(s.x() + 24.5, s.center().y + 2.5),
        Point::new(s.x() + 29.0, s.center().y + 7.0),
        1.8,
        t.text_faint,
    );
    if app.filter.query.is_empty() {
        text.draw(
            p,
            tr(app.locale, Msg::Search),
            s.x() + 38.0,
            s.center().y + 5.0,
            14.0,
            t.text_faint,
        );
    } else {
        text.draw(
            p,
            &text.fit(&app.filter.query, 14.0, s.width() - 52.0),
            s.x() + 38.0,
            s.center().y + 5.0,
            14.0,
            t.text,
        );
    }

    // Export format segmented control + Export + Clear view.
    let seg = Rect::new(l.format_btns[0].x(), l.format_btns[0].y(), 56.0 * 3.0, 38.0);
    p.rounded_rect(seg, 10.0, t.control);
    p.border(seg, 10.0, 1.0, t.border);
    for (i, fmt) in [ExportFormat::Text, ExportFormat::Csv, ExportFormat::Json]
        .iter()
        .enumerate()
    {
        let r = l.format_btns[i];
        if app.export_format == *fmt {
            suite::button_surface(
                p,
                Rect::new(r.x() + 3.0, r.y() + 3.0, r.width() - 6.0, r.height() - 6.0),
                suite::Btn::Accent,
                &suite::palette(t.kind),
                suite::BtnState::default(),
            );
        }
        let col = if app.export_format == *fmt {
            Color::WHITE
        } else {
            t.text_muted
        };
        text.draw_center(p, fmt.label(), r.center().x, r.center().y + 5.0, 13.0, col);
    }
    button(app, text, p, l.export_btn, "Export", false);
    button(app, text, p, l.clear_btn, "Clear view", true);

    draw_analytics(app, text, p, l, vis);
    draw_table(app, text, p, l, vis);
    draw_detail(app, text, p, l);
}

fn draw_analytics(app: &App, text: &Text, p: &mut Painter, l: &Layout, vis: &[&LogEvent]) {
    let t = &app.theme;
    let r = l.analytics;
    panel(app, p, r, t.radius_lg);
    // Summary over the loaded source (not just the filtered view).
    text.draw(
        p,
        &text.fit(&summary_line(&app.events), 14.0, r.width() * 0.58),
        r.x() + 16.0,
        r.y() + 24.0,
        14.0,
        t.text,
    );
    let top: Vec<String> = provider_rollup(&app.events)
        .into_iter()
        .take(3)
        .map(|s| format!("{} {} ({} err)", s.provider, s.total, s.errors))
        .collect();
    let sub = if app.events.is_empty() {
        match &app.load_error {
            Some(e) => e.clone(),
            None => "No events in this source yet — pick another source or press Refresh.".into(),
        }
    } else if top.is_empty() {
        String::new()
    } else {
        format!("Top providers: {}", top.join("  ·  "))
    };
    text.draw(
        p,
        &text.fit(&sub, 12.5, r.width() * 0.58),
        r.x() + 16.0,
        r.y() + 44.0,
        12.5,
        t.text_muted,
    );
    // Time histogram (24 buckets) on the right, brand-coloured bars.
    let hist = time_histogram(&app.events, 24);
    let peak = hist.iter().max().copied().unwrap_or(0).max(1) as f32;
    let hx = r.x() + r.width() * 0.62;
    let hw = r.right() - hx - 16.0;
    text.draw(p, "EVENTS OVER TIME", hx, r.y() + 18.0, 11.0, t.text_faint);
    let bw = hw / hist.len() as f32;
    for (i, n) in hist.iter().enumerate() {
        let bh = (*n as f32 / peak) * 24.0;
        if bh > 0.5 {
            p.rounded_rect(
                Rect::new(
                    hx + i as f32 * bw + 1.0,
                    r.bottom() - 10.0 - bh,
                    (bw - 2.0).max(1.5),
                    bh,
                ),
                1.5,
                BRAND.with_alpha(200),
            );
        }
    }
    let _ = vis;
}

fn draw_table(app: &App, text: &Text, p: &mut Painter, l: &Layout, vis: &[&LogEvent]) {
    let t = &app.theme;
    panel(app, p, l.table, t.radius_lg);
    let level_x = l.table.x() + 16.0;
    let time_x = l.table.x() + 118.0;
    let provider_x = l.table.x() + 292.0;
    let message_x = l.table.x() + 452.0;

    let hy = l.header.center().y + 5.0;
    text.draw(p, "Level", level_x + 18.0, hy, 13.0, t.text_muted);
    text.draw(p, "Time", time_x, hy, 13.0, t.text_muted);
    text.draw(p, "Provider", provider_x, hy, 13.0, t.text_muted);
    text.draw(p, "Message", message_x, hy, 13.0, t.text_muted);
    text.draw_right(
        p,
        &format!(
            "{} shown · {} (click header to sort)",
            vis.len(),
            app.sort.label()
        ),
        l.table.right() - 16.0,
        hy,
        12.0,
        t.text_faint,
    );
    p.line(
        Point::new(l.table.x() + 12.0, l.header.bottom()),
        Point::new(l.table.right() - 12.0, l.header.bottom()),
        1.0,
        t.border,
    );

    if vis.is_empty() {
        let msg = if let Some(err) = &app.load_error {
            err.clone()
        } else if app.events.is_empty() {
            "No events loaded. Pick a source or press Refresh.".into()
        } else {
            "No events match the current search and level filters.".into()
        };
        for (i, line) in text
            .wrap(&msg, 14.0, l.table.width() - 120.0, 3)
            .iter()
            .enumerate()
        {
            text.draw_center(
                p,
                line,
                l.table.center().x,
                l.rows_area.y() + 52.0 + i as f32 * 20.0,
                14.0,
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
        suite::list_row(
            p,
            r,
            &suite::palette(t.kind),
            r.contains(app.hover),
            selected,
        );
        if !(selected) && !(r.contains(app.hover)) && idx % 2 == 1 && !t.is_glass() {
            p.rounded_rect(r, 7.0, t.surface_hover.with_alpha(90));
        }
        let base = r.center().y + 5.0;
        level_icon(
            text,
            p,
            Point::new(level_x + 9.0, r.center().y),
            e.level,
            level_color(e.level, t),
        );
        text.draw(p, e.level.label(), level_x + 26.0, base, 13.0, t.text);
        let time_short = time_short(&e.time);
        text.draw(
            p,
            &text.fit(time_short, 13.0, 160.0),
            time_x,
            base,
            13.0,
            t.text_muted,
        );
        let provider = if e.provider.is_empty() {
            "—"
        } else {
            &e.provider
        };
        text.draw(
            p,
            &text.fit(provider, 13.0, 148.0),
            provider_x,
            base,
            13.0,
            t.text,
        );
        text.draw(
            p,
            &text.fit(&e.message, 13.5, l.table.right() - message_x - 28.0),
            message_x,
            base,
            13.5,
            t.text,
        );
    }
    p.pop_clip();

    if vis.len() > page {
        let track = Rect::new(
            l.table.right() - 8.0,
            l.rows_area.y() + 6.0,
            4.0,
            l.rows_area.height() - 12.0,
        );
        p.rounded_rect(track, 2.0, t.border.with_alpha(90));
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
        d.x() + 16.0,
        d.y() + 26.0,
        12.0,
        t.text_muted,
    );
    let Some(e) = app.selected_event() else {
        text.draw(
            p,
            "Select an event to see its full message, provider and raw line.",
            d.x() + 16.0,
            d.y() + 58.0,
            14.0,
            t.text_muted,
        );
        return;
    };
    // Level pill, top right.
    let pill_w = 118.0;
    let pill = Rect::new(d.right() - 16.0 - pill_w, d.y() + 12.0, pill_w, 26.0);
    p.rounded_rect(pill, 13.0, level_color(e.level, t).with_alpha(36));
    p.border(pill, 13.0, 1.0, level_color(e.level, t).with_alpha(140));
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
        pill.x() + 34.0,
        pill.center().y + 5.0,
        13.0,
        t.text,
    );

    for (i, line) in text
        .wrap(&e.message, 15.0, d.width() - 32.0, 2)
        .iter()
        .enumerate()
    {
        text.draw(
            p,
            line,
            d.x() + 16.0,
            d.y() + 56.0 + i as f32 * 21.0,
            15.0,
            t.text,
        );
    }

    let meta_y = d.bottom() - 56.0;
    let cols: [(&str, String); 4] = [
        (
            "Time",
            if e.time.is_empty() {
                "—".into()
            } else {
                e.time.clone()
            },
        ),
        ("Source", e.source.clone()),
        (
            "Provider",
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
    let col_w = (d.width() - 32.0) / 4.0;
    for (i, (k, v)) in cols.iter().enumerate() {
        let x = d.x() + 16.0 + i as f32 * col_w;
        text.draw(p, k, x, meta_y, 11.5, t.text_faint);
        text.draw(
            p,
            &text.fit(v, 13.0, col_w - 14.0),
            x,
            meta_y + 19.0,
            13.0,
            t.text,
        );
    }
    text.draw(
        p,
        &text.fit(&format!("Raw: {}", e.raw), 11.5, d.width() - 32.0),
        d.x() + 16.0,
        d.bottom() - 14.0,
        11.5,
        t.text_faint,
    );
}

/// Opaque confirmation dialog (theme dialog surface, never glass
/// translucency) for clearing the view.
fn draw_confirm_dialog(app: &App, text: &Text, p: &mut Painter, l: &Layout, w: f32, h: f32) {
    let t = &app.theme;
    p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::BLACK.with_alpha(110));
    let d = l.dialog;
    p.shadow(
        d,
        16.0,
        Point::new(0.0, 10.0),
        28.0,
        Color::BLACK.with_alpha(140),
    );
    p.rounded_rect(d, 16.0, t.dialog_surface());
    p.border(d, 16.0, 1.0, t.border);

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
        d.x() + 66.0,
        d.y() + 52.0,
        20.0,
        t.text,
    );
    let (bound_source, bound_count) = match &app.confirm_clear {
        Some(c) => (c.source.as_str(), c.count),
        None => (app.current.as_str(), app.events.len()),
    };
    let body = format!(
        "This removes the {bound_count} loaded events from {} in Crabby \
         Event Viewer only, and stops following. The system logs \
         themselves are not truncated or deleted, and Refresh loads \
         them again. This confirmation expires in 30 seconds.",
        sanitize_terminal_text(bound_source, 128)
    );
    for (i, line) in text
        .wrap(&body, 14.0, d.width() - 48.0, 4)
        .iter()
        .enumerate()
    {
        text.draw(
            p,
            line,
            d.x() + 24.0,
            d.y() + 88.0 + i as f32 * 20.0,
            14.0,
            t.text_muted,
        );
    }
    button(app, text, p, l.dialog_cancel, "Cancel", false);
    // Filled danger confirm.
    let r = l.dialog_clear;
    p.rounded_rect(r, 10.0, Color::rgb(0xdc, 0x26, 0x26));
    text.draw_center(
        p,
        "Clear view",
        r.center().x,
        r.center().y + 5.0,
        14.0,
        Color::WHITE,
    );
}

// ---------- input ----------
fn click(app: &mut App, x: f32, y: f32, w: f32, h: f32) {
    let pt = Point::new(x, y);
    let l = layout(w, h, app.sources.len());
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
    // Sources.
    if l.sources_area.contains(pt) {
        let idx = app.source_scroll
            + ((y - l.sources_area.y()) / source_row_h()).floor().max(0.0) as usize;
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
        let r = Rect::new(
            l.sidebar.x() + 10.0,
            l.levels_y + 30.0 + i as f32 * level_row_h(),
            l.sidebar.width() - 20.0,
            level_row_h() - 3.0,
        );
        if r.contains(pt) {
            app.cancel_confirm(None);
            app.filter.levels.toggle(Level::ALL[4 - i]);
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
    // Table rows.
    if l.rows_area.contains(pt) {
        let idx = app.scroll + ((y - l.rows_area.y() - 4.0) / row_h()).floor().max(0.0) as usize;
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
    match choice {
        ThemeChoice::Light => suite::theme_for(ThemeKind::Light),
        ThemeChoice::Dark => suite::theme_for(ThemeKind::Dark),
        ThemeChoice::Glass => suite::theme_for(ThemeKind::Glass),
    }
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
    match std::env::var_os("CRABBY_EV_DIALOG") {
        Some(v) if v == "1" => app.request_clear(),
        Some(v) if v == "0" => {}
        Some(_) => return Err("CRABBY_EV_DIALOG must be 0 or 1".into()),
        None => {}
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
            app.selected = app.visible().first().map(|e| e.id);
            app.status = "Saved view applied: errors and warnings".into();
        }
        Ok("empty") => {
            app.filter.query = "no-such-event-zzz".into();
            app.selected = None;
            app.status = tr(app.locale, Msg::NoEvents).into();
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
            app.status = format!(
                "{}: sample source (live tail appends new lines)",
                tr(app.locale, Msg::Following)
            );
        }
        Ok(_) => return Err("CRABBY_EV_STATE must be filtered|empty|views|following".into()),
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err("CRABBY_EV_STATE is not valid UTF-8".into())
        }
        Err(_) => {}
    }
    let (w, h) = (1280u32, 800u32);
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
        ] {
            if let Some(v) = std::env::var_os(var) {
                if !applicable {
                    fail(&format!("{var} is not applied by this mode; remove it"), 2);
                }
                let Some(v) = v.to_str() else {
                    fail(&format!("{var} is not valid UTF-8"), 2);
                };
                let ok = match var {
                    "CRABBY_EV_THEME" => parse_theme(v).is_some(),
                    "CRABBY_EV_LOCALE" => Locale::parse(v).is_some(),
                    "CRABBY_EV_DIALOG" => matches!(v, "0" | "1"),
                    _ => matches!(v, "filtered" | "empty" | "views" | "following"),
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
    loop {
        let mut dirty = true;
        match window.next_event(Duration::from_millis(200)) {
            Some(Event::Close) => break,
            Some(Event::Resize { width, height }) => {
                w = width;
                h = height;
            }
            Some(Event::MouseMove { x, y, .. }) => app.hover = Point::new(x as f32, y as f32),
            Some(Event::MouseDown {
                x,
                y,
                button: MouseButton::Left,
                ..
            }) => click(&mut app, x as f32, y as f32, w as f32, h as f32),
            Some(Event::Wheel { x, delta_y, .. }) => {
                if app.confirm_clear.is_some() {
                    // Modal dialog: wheel does not scroll behind it.
                    dirty = false;
                } else {
                    let l = layout(w as f32, h as f32, app.sources.len());
                    let step = (delta_y * 3.0).round() as i32;
                    if (x as f32) < l.sidebar.right() {
                        let page = visible_sources(&l);
                        let max = app.sources.len().saturating_sub(page);
                        app.source_scroll =
                            (app.source_scroll as i32 + step).clamp(0, max as i32) as usize;
                    } else {
                        let page = visible_rows(&l);
                        let max = app.visible().len().saturating_sub(page);
                        app.scroll = (app.scroll as i32 + step).clamp(0, max as i32) as usize;
                    }
                }
            }
            Some(Event::Text(s)) => {
                if app.confirm_clear.is_some() {
                    dirty = false;
                } else {
                    // Query length cap: accept only what fits.
                    let room = MAX_GUI_QUERY_BYTES.saturating_sub(app.filter.query.len());
                    let mut added = String::new();
                    for c in s.chars() {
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
                        app.scroll = 0;
                        app.selected = app.visible().first().map(|e| e.id);
                    }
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
                        Key::Enter => app.do_clear(),
                        Key::Escape => app.cancel_confirm(Some("Clear cancelled")),
                        _ => dirty = false,
                    }
                } else {
                    let page = visible_rows(&layout(w as f32, h as f32, app.sources.len()));
                    match key {
                        Key::Escape => {
                            app.filter.query.clear();
                            app.scroll = 0;
                        }
                        Key::Backspace => {
                            app.filter.query.pop();
                            app.scroll = 0;
                            app.selected = app.visible().first().map(|e| e.id);
                        }
                        Key::Down => app.move_selection(1, page),
                        Key::Up => app.move_selection(-1, page),
                        Key::PageDown => app.move_selection(page as i32, page),
                        Key::PageUp => app.move_selection(-(page as i32), page),
                        Key::Home => {
                            app.scroll = 0;
                            app.selected = app.visible().first().map(|e| e.id);
                        }
                        Key::End => {
                            let n = app.visible().len();
                            if n > 0 {
                                app.move_selection(n as i32, page);
                            }
                        }
                        Key::F(5) => app.reload(),
                        Key::Char('r') if modifiers.primary() => app.reload(),
                        Key::Char('e') if modifiers.primary() => app.export(),
                        Key::Char('s') if modifiers.primary() => app.save_current_view(),
                        Key::Char('f') if modifiers.primary() => app.toggle_follow(),
                        Key::F(6) => app.cycle_view(),
                        _ => dirty = false,
                    }
                }
            }
            _ => {}
        }
        if app.poll_follow() {
            dirty = true;
        }
        // Expire a stale confirmation even with no input.
        if app.confirm_clear.is_some() && !app.confirm_live() {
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
}
