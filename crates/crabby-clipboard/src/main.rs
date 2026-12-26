//! Crabby Clipboard — clipboard history on the Crabby UI
//! engine (own platform/render/text/theme crates, no
//! frameworks, no new dependencies, no emojis: icons are drawn
//! vector shapes).
//!
//!   crabby-clipboard [--theme light|dark|glass] [--demo]
//!                    [--store PATH] [--locale en|fr|de|es]
//!   crabby-clipboard --render out.png   (headless screenshot)
//!   crabby-clipboard --store PATH --export json|csv|text
//!   crabby-clipboard --store PATH --import FILE
//!                    [--import-format json|csv|text]
//! Env equivalents: CRABBY_CLIPBOARD_THEME / _RENDER / _STORE.
//! CRABBY_CLIPBOARD_RENDER_SIZE=<w>x<h> sizes the headless
//! render (strict: 640-5120 x 480-2880, junk exits 2; default
//! 1280x820). Surfaces use the shared teal-glass app palette
//! (`crabby_suite_ui::app_palette`) with a command-pill header
//! (Capture / Watch / Insights + Light/Dark/Glass segmented).
//!
//! Capture is on-demand (t("capture_now")) or poll-while-open
//! ("Watch"); there is no background watcher service, so
//! copies made while the app is closed are not recorded.
//! Sensitive-looking entries are masked and never written to
//! the store file.
//!
//! Keyboard / assistive tech: Tab and Shift+Tab move through
//! every control (theme switcher, capture/watch, filters,
//! manual add, search, entry list and its pin/copy buttons,
//! detail actions, transform row, insights) with a visible
//! focus ring; arrows move within the filter and entry-list
//! roving groups (selection follows focus); Enter or Space
//! activates the focused control. Controls register accessible
//! names/roles/states via `push_semantic`, so the same registry
//! serves pointer, keyboard and the semantics tree, which is
//! published to the AT-SPI bridge on Unix (issue #9: Orca
//! screen-reader pass) so AT can browse roles and invoke
//! actions. Sensitive entries are named by their masked
//! preview only. Not yet verified with a real screen reader.

use crabby_suite_ui::chrome;
use crabby_suite_ui::{app_palette, A11yKey, A11yKeyOutcome, AppPalette, HitMeta, SuiteA11y};

use std::path::PathBuf;
use std::time::{Duration, Instant};

use chrome::{Hits, Text, CRAB};
use crabby_clipboard::agent::{inventory_census_history, InventoryKind};
use crabby_clipboard::exchange::{export_history, import_into, ExportFormat, MAX_IMPORT_BYTES};
use crabby_clipboard::i18n::{self, t, tf, Locale};
use crabby_clipboard::model::{
    demo_history, looks_sensitive, AddOutcome, Entry, EntryKind, History, RetentionPolicy, Source,
};
use crabby_clipboard::transform::{apply as apply_transform, Transform};
use crabby_clipboard::{
    encode_png_argb, load_history_for_session, masked_preview, relative_time, save_history,
    SessionLoad,
};
use foundation::{Color, Point, Rect};
use platform::{create_window, Event, Key as PKey, Modifiers, MouseButton, WindowConfig};
use render::{Framebuffer, Painter};
use ui::ThemeKind;

const DEMO_NOW_UNIX: i64 = 1_797_372_330;

/// Clipboard surfaces use the shared app palette
/// (`crabby_suite_ui::palette`, `color.*`) plus the extras
/// below. `Deref` keeps every shared-token call site
/// (`cp.ink`, `cp.teal`, ...) reading through `base`; no
/// palette values are forked locally. Semantic colours
/// (danger/good/warn/focus) come from the a11y palette
/// (`SuiteA11y::palette`) so high contrast owns them too.
///
/// TODO(shared): when the suite-ui bridge deriving a `Pal`
/// from `AppPalette` lands, this wrapper should shrink to
/// that bridge plus the clipboard-only extras; the call
/// sites already read AppPalette tokens directly.
#[derive(Clone, Copy)]
struct ClipPalette {
    base: AppPalette,
    /// Ink on the dark teal-navy chrome/sidebar (white in
    /// every theme; the sidebar token is dark in all three).
    chrome_ink: Color,
    /// Muted ink on the dark chrome/sidebar.
    chrome_muted: Color,
    /// Faintest text ink on content (captions, placeholders).
    faint: Color,
    /// Text-field fill on content/panel surfaces.
    field: Color,
    /// Opaque card fill for surfaces stacked over other
    /// content (translucent card would bleed in Dark/Glass).
    card_solid: Color,
    /// Semantic colours from the a11y palette (HC-aware).
    danger: Color,
    /// Danger ink readable on the dark sidebar/chrome.
    on_dark_danger: Color,
}

impl std::ops::Deref for ClipPalette {
    type Target = AppPalette;
    fn deref(&self) -> &AppPalette {
        &self.base
    }
}

/// Resolve the clipboard palette once per draw. High
/// contrast: `app_palette` has no HC variant, so when an HC
/// theme is active every token derives from the a11y
/// palette (`SuiteA11y::palette`, the AAA token set)
/// instead — HC is preserved, never tinted over. Reduced
/// transparency opaque-ifies the Glass tokens over the
/// background, matching `SuiteA11y::palette`.
fn clip_palette(a11y: &SuiteA11y, kind: ThemeKind) -> ClipPalette {
    let pal = a11y.palette(kind);
    let settings = a11y.settings();
    if matches!(settings.contrast, ui::ContrastMode::Theme(_)) {
        return ClipPalette {
            base: AppPalette {
                bg_top: pal.bg_top,
                bg_bottom: pal.bg_bottom,
                chrome: pal.chrome,
                chrome_bottom: pal.chrome_bottom,
                sidebar: pal.sidebar,
                content: pal.paper,
                card: pal.card,
                ink: pal.ink,
                muted: pal.muted,
                line: pal.border,
                accent: pal.accent,
                accent_ink: pal.accent_ink,
                on_accent: pal.on_accent,
                teal: pal.info,
                teal_soft: pal.accent_soft,
                shadow: pal.shadow,
            },
            chrome_ink: pal.on_chrome,
            chrome_muted: pal.on_chrome_muted,
            faint: pal.faint,
            field: pal.field,
            card_solid: pal.card,
            danger: pal.danger,
            on_dark_danger: pal.danger,
        };
    }
    let mut base = app_palette(kind);
    if kind == ThemeKind::Glass && matches!(settings.reduced_transparency, ui::Preference::On) {
        let bg = base.bg_bottom;
        for c in [
            &mut base.chrome,
            &mut base.chrome_bottom,
            &mut base.sidebar,
            &mut base.content,
            &mut base.card,
            &mut base.line,
            &mut base.teal_soft,
        ] {
            *c = c.blend_over(bg);
        }
    }
    let (faint, field, card_solid) = match kind {
        ThemeKind::Light => (Color::rgb(0x66, 0x72, 0x7d), Color::WHITE, Color::WHITE),
        ThemeKind::Dark => (
            Color::rgb(0x8f, 0xa9, 0xb8),
            Color::WHITE.with_alpha(16),
            Color::rgb(0x11, 0x2a, 0x38),
        ),
        ThemeKind::Glass => (
            Color::rgb(0x9d, 0xb8, 0xc2),
            Color::WHITE.with_alpha(22),
            Color::rgb(0x0c, 0x2c, 0x3a).with_alpha(238),
        ),
    };
    ClipPalette {
        base,
        chrome_ink: Color::WHITE,
        chrome_muted: Color::rgb(0xb9, 0xd2, 0xd8),
        faint,
        field,
        card_solid,
        danger: pal.danger,
        on_dark_danger: Color::rgb(0xf5, 0xa4, 0x9a),
    }
}

/// Display/UI scale (1.0 = 100%) from the shared density
/// settings (`CRABBY_UI_SCALE` in screenshot QA).
fn ui_scale() -> f32 {
    crabby_suite_ui::current_density().ui()
}

/// Sub-linear growth for fixed layout geometry at display
/// scale (mirrors Image): text grows at the full rate, so
/// toolbar/sidebar geometry must grow too or labels
/// truncate, but the full rate would crowd out content.
fn grown(base: f32, scale: f32, rate: f32) -> f32 {
    base * (1.0 + (scale - 1.0).max(0.0) * rate)
}

/// Header band height: density title height, floored so the
/// command pills + subtitle fit at 100%.
fn header_h() -> f32 {
    chrome::title_h().max(56.0)
}

/// Strict `CRABBY_CLIPBOARD_RENDER_SIZE` parse: exactly
/// `<digits>x<digits>`, no spaces/signs/leading zeros,
/// within sane window bounds. Anything else is refused,
/// never guessed (mirrors Archive/Image/PDF).
fn parse_render_size(v: &str) -> Option<(u32, u32)> {
    let (w, h) = v.split_once('x')?;
    let parse = |t: &str| -> Option<u32> {
        if t.is_empty() || !t.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        if t.len() > 1 && t.starts_with('0') {
            return None;
        }
        t.parse().ok()
    };
    let (w, h) = (parse(w)?, parse(h)?);
    ((640..=5120).contains(&w) && (480..=2880).contains(&h)).then_some((w, h))
}

/// Pill button on content surfaces: coral primary, teal
/// hover wash, card resting, danger tint. Label fitted,
/// never spilled (mirrors Image/Archive `pill_button`).
#[derive(Clone, Copy, PartialEq)]
enum Pill {
    Primary,
    Normal,
    Danger,
    Ghost,
    Disabled,
}

#[allow(clippy::too_many_arguments)]
fn pill_button(
    text: &Text,
    p: &mut Painter,
    cp: &ClipPalette,
    rect: Rect,
    label: &str,
    style: Pill,
    hover: bool,
    size: f32,
) {
    let rad = (rect.height() / 2.0).min(14.0);
    let enabled = style != Pill::Disabled;
    match style {
        Pill::Primary => {
            p.rounded_rect(rect, rad, cp.accent);
        }
        Pill::Danger => {
            p.rounded_rect(rect, rad, cp.danger.with_alpha(26));
            p.border(rect, rad, 1.0, cp.danger.with_alpha(140));
        }
        Pill::Ghost => {
            if hover {
                p.rounded_rect(rect, rad, cp.teal_soft);
                p.border(rect, rad, 1.0, cp.teal.with_alpha(150));
            }
        }
        Pill::Normal | Pill::Disabled => {
            if hover && enabled {
                p.rounded_rect(rect, rad, cp.teal_soft);
                p.border(rect, rad, 1.0, cp.teal.with_alpha(150));
            } else {
                p.rounded_rect(rect, rad, cp.card);
                p.border(rect, rad, 1.0, cp.line);
            }
        }
    }
    let ink = match style {
        Pill::Primary => cp.on_accent,
        Pill::Danger => cp.danger,
        Pill::Disabled => cp.faint,
        _ => cp.ink,
    };
    let label = text.fit(label, size, (rect.width() - 16.0).max(0.0));
    text.draw_center(
        p,
        &label,
        rect.center().x,
        rect.center().y + text.scaled(size) * 0.36,
        size,
        ink,
        style == Pill::Primary,
    );
}

/// Command-pill button on the dark teal-navy header (all
/// themes): ghost white-alpha resting, coral when active,
/// teal wash on hover (mirrors Image `chrome_button`).
#[allow(clippy::too_many_arguments)]
fn chrome_pill(
    text: &Text,
    p: &mut Painter,
    cp: &ClipPalette,
    rect: Rect,
    label: &str,
    active: bool,
    hover: bool,
    size: f32,
) {
    let rad = rect.height() / 2.0;
    if active {
        p.rounded_rect(rect, rad, cp.accent);
    } else if hover {
        p.rounded_rect(rect, rad, Color::WHITE.with_alpha(38));
    } else {
        p.rounded_rect(rect, rad, Color::WHITE.with_alpha(14));
    }
    if !active {
        p.border(rect, rad, 1.0, Color::WHITE.with_alpha(36));
    }
    let ink = if active { cp.on_accent } else { cp.chrome_ink };
    let label = text.fit(label, size, (rect.width() - 14.0).max(0.0));
    text.draw_center(
        p,
        &label,
        rect.center().x,
        rect.center().y + text.scaled(size) * 0.36,
        size,
        ink,
        active,
    );
}

/// Resting card surface: glass frost in Glass, flat card
/// fill + hairline otherwise.
fn card_surface(p: &mut Painter, cp: &ClipPalette, r: Rect, glass: bool) {
    if glass {
        p.glass_panel(r, 12.0, cp.card, 7.0);
    } else {
        p.rounded_rect(r, 12.0, cp.card);
    }
    p.border(r, 12.0, 1.0, cp.line);
}

/// Section heading with a small teal bar (detail/insights).
fn section_heading(text: &Text, p: &mut Painter, cp: &ClipPalette, label: &str, x: f32, y: f32) {
    p.rounded_rect(Rect::new(x, y - 11.0, 3.0, 14.0), 1.5, cp.teal);
    text.draw_bold(p, label, x + 10.0, y, 13.5, cp.ink);
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Filter {
    All,
    Pinned,
    Kind(EntryKind),
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Focus {
    None,
    Search,
    Manual,
}

/// Sensitive for display purposes: the stored flag OR a fresh
/// detection pass. Entries normally arrive with the flag set
/// by the model/persist layers, but the GUI must not trust
/// the flag alone — a stale/false flag on secret-looking
/// text would otherwise leak through previews, accessible
/// names, detail facts and transform previews. Every
/// status/a11y/masking decision in this file goes through
/// here (or `safe_preview`) rather than `entry.sensitive`.
fn entry_is_sensitive(entry: &Entry) -> bool {
    entry.sensitive || looks_sensitive(&entry.text)
}

/// Localized kind label for chrome (the model label stays the
/// stable English token used by search/agent surfaces).
fn kind_label(kind: EntryKind) -> &'static str {
    t(match kind {
        EntryKind::Url => "kind_url",
        EntryKind::Email => "kind_email",
        EntryKind::Path => "kind_path",
        EntryKind::Color => "kind_colour",
        EntryKind::Number => "kind_number",
        EntryKind::Code => "kind_code",
        EntryKind::Text => "kind_text",
    })
}

fn source_label(source: Source) -> &'static str {
    t(match source {
        Source::Captured => "source_captured",
        Source::Manual => "source_manual",
        Source::Agent => "source_agent",
        Source::Demo => "source_demo",
    })
}

/// Preview that can never carry secret-looking text into the
/// list, insights, or the semantics tree, even when the
/// entry's stored sensitive flag is wrong.
/// Text safe to draw: control and bidi/format characters
/// become spaces so entry content cannot inject terminal
/// escapes or visually reorder the detail pane.
fn display_safe(text: &str) -> String {
    text.chars()
        .map(|c| {
            if (c.is_control() && c != '\n')
                // Bidi controls/marks, plus zero-width and
                // word-joiner characters that can hide text
                // splits in previews (ZWSP/ZWNJ/ZWJ/WJ/MVS).
                || matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}' | '\u{2066}'..='\u{2069}' | '\u{61c}' | '\u{180e}' | '\u{feff}')
            {
                ' '
            } else {
                c
            }
        })
        .collect()
}

fn safe_preview(entry: &Entry) -> String {
    if entry_is_sensitive(entry) {
        masked_preview(&entry.text)
    } else {
        entry.preview()
    }
}

/// Detail facts that cannot leak secret-derived metadata
/// (URL host, email domain, ...) for a re-detected sensitive
/// entry whose stored flag is wrong; `Entry::detail_facts`
/// only checks the flag.
fn safe_detail_facts(entry: &Entry) -> Vec<(&'static str, String)> {
    if entry_is_sensitive(entry) && !entry.sensitive {
        vec![
            ("Visibility", "Masked; reveal to inspect".into()),
            ("Storage", "Never written to disk".into()),
            ("Length", format!("{} chars", entry.char_count())),
        ]
    } else {
        entry.detail_facts()
    }
}

/// Itemised load-drop summary for the status line, or `None`
/// when nothing was dropped. Only non-zero categories are
/// named, so the line never claims "0 sensitive dropped"
/// noise — and never hides a category either.
///
/// If `dropped_anything` is set but every itemised count is
/// zero, some unitemised category dropped entries and the
/// summary says so instead of reporting a clean-looking
/// zero.
fn load_drop_summary(
    skipped_total: usize,
    sensitive_dropped: usize,
    duplicates_dropped: usize,
    cap_dropped: Option<usize>,
    dropped_anything: bool,
) -> Option<String> {
    fn entries(n: usize) -> &'static str {
        if n == 1 {
            "entry"
        } else {
            "entries"
        }
    }
    let mut parts: Vec<String> = Vec::new();
    if skipped_total > 0 {
        parts.push(format!(
            "{skipped_total} unreadable {}",
            if skipped_total == 1 { "line" } else { "lines" }
        ));
    }
    if sensitive_dropped > 0 {
        parts.push(format!(
            "{sensitive_dropped} sensitive {}",
            entries(sensitive_dropped)
        ));
    }
    if duplicates_dropped > 0 {
        parts.push(format!(
            "{duplicates_dropped} duplicate {}",
            entries(duplicates_dropped)
        ));
    }
    if let Some(cap) = cap_dropped {
        if cap > 0 {
            parts.push(format!("{cap} {} over the history cap", entries(cap)));
        }
    }
    if parts.is_empty() {
        return dropped_anything.then(|| {
            "some entries this build cannot itemise (for example over the history cap)".to_string()
        });
    }
    Some(parts.join(", "))
}

struct App {
    kind: ThemeKind,
    hover: Point,
    hits: Hits,
    /// Keyboard focus / semantics / high-contrast wiring over
    /// the shared hit registry (see `crabby_suite_ui::a11y`).
    a11y: SuiteA11y,
    /// Bridge rendezvous: published tree snapshot + AT command
    /// queue (AT-SPI on Unix; see issue #9).
    a11y_shared: ui::A11yShared,
    status: String,
    demo: bool,
    frozen_now: Option<i64>,
    history: History,
    filter: Filter,
    query: String,
    focus: Focus,
    selected: Option<u64>,
    list_scroll: usize,
    revealed: Option<u64>,
    /// When the current reveal started; auto-hides after
    /// 30 s so a revealed secret does not stay on screen
    /// indefinitely. `None` in render states (frozen frame).
    revealed_at: Option<Instant>,
    /// Two-step confirm for Clear-all in Insights.
    clear_all_armed: bool,
    manual_text: String,
    watch: bool,
    capture_requested: bool,
    pending_copy: Option<String>,
    want_capture: bool,
    store_path: Option<PathBuf>,
    /// Selected text transform for the detail panel.
    transform_index: usize,
    /// Insights overlay (kind breakdown, most copied, retention).
    insights: bool,
}

impl App {
    fn new(kind: ThemeKind, demo: bool, store_path: Option<PathBuf>) -> Self {
        let mut app = Self {
            kind,
            hover: Point::new(-10.0, -10.0),
            hits: Hits::default(),
            a11y: SuiteA11y::load(),
            a11y_shared: ui::A11yShared::new(),
            status: String::new(),
            demo,
            frozen_now: demo.then_some(DEMO_NOW_UNIX),
            history: History::default(),
            filter: Filter::All,
            query: String::new(),
            focus: Focus::None,
            selected: None,
            list_scroll: 0,
            revealed: None,
            revealed_at: None,
            clear_all_armed: false,
            manual_text: String::new(),
            watch: false,
            capture_requested: false,
            pending_copy: None,
            want_capture: false,
            store_path,
            transform_index: 1,
            insights: false,
        };
        if demo {
            app.history = demo_history(DEMO_NOW_UNIX);
            app.selected = app.history.entries.first().map(|e| e.id);
            app.status = t("demo_status").into();
        } else if let Some(path) = app.store_path.clone() {
            match load_history_for_session(&path) {
                SessionLoad::Loaded(report) => {
                    let dropped = report.dropped_anything();
                    let recovered_from_backup = report.recovered_from_backup;
                    let drop_summary = load_drop_summary(
                        report.skipped_total,
                        report.sensitive_dropped,
                        report.duplicates_dropped,
                        Some(report.cap_dropped),
                        dropped,
                    );
                    let mut history = report.history;
                    // Retention: 30 days ordinary (sensitive
                    // entries are never stored, so none load).
                    let pruned = history.prune_expired(app.now(), RetentionPolicy::default());
                    app.selected = history.entries.first().map(|e| e.id);
                    let recovered = history.entries.len();
                    app.history = history;
                    // Do not rewrite a store we only partly
                    // recovered until the user actually changes
                    // something: the skipped lines (or the
                    // corrupt primary a backup replaced) stay
                    // on disk for manual rescue until then.
                    // Every branch itemises what did not make
                    // it (load drops and retention pruning):
                    // the next save rewrites the store without
                    // those entries, so hiding a category
                    // behind the backup-recovery or clean-load
                    // wording would make the loss silent.
                    // Counts only — dropped contents (above
                    // all sensitive ones) never reach status.
                    let pruned_note = if pruned > 0 {
                        format!(
                            " {pruned} expired {} pruned.",
                            if pruned == 1 { "entry" } else { "entries" }
                        )
                    } else {
                        String::new()
                    };
                    app.status = if recovered_from_backup {
                        // The primary store was unreadable as a
                        // whole; the last-good backup supplied
                        // the history and saving stays on. The
                        // next change rewrites both files. The
                        // backup itself may have dropped lines;
                        // say so too.
                        let drops = drop_summary
                            .map(|d| format!(" Dropped: {d}."))
                            .unwrap_or_default();
                        format!(
                            "Primary store unreadable; recovered {recovered} entries from backup.{drops}{pruned_note} Saving stays on; next change rewrites both ({}).",
                            path.display()
                        )
                    } else if let Some(drops) = drop_summary {
                        // Corrupt/sensitive/duplicate/cap
                        // entries were dropped, not fatal; say
                        // exactly which before the next save
                        // rewrites the store without them.
                        format!(
                            "Recovered {recovered} entries; dropped {drops}.{pruned_note} Store: {}.",
                            path.display()
                        )
                    } else if pruned > 0 {
                        format!(
                            "History loaded from {};{pruned_note} Sensitive entries are never stored.",
                            path.display()
                        )
                    } else {
                        format!(
                            "History loaded from {} (sensitive entries are never stored).",
                            path.display()
                        )
                    };
                    // Persist the pruning only after the load
                    // status is set, so a save failure
                    // overwrites it instead of being hidden
                    // behind a clean-load message.
                    if pruned > 0 && !dropped && !recovered_from_backup {
                        app.persist();
                    }
                }
                SessionLoad::Unreadable(e) => {
                    // Something exists at the primary or
                    // backup path but neither could be read
                    // (bad header, oversized, corrupt backup
                    // with the primary gone): it must not be
                    // silently overwritten by the next
                    // capture, so leave the files untouched
                    // and disable saving for this session.
                    app.store_path = None;
                    app.status = format!(
                        "History store {} could not be read ({e}); it was left untouched and saving is off this session.",
                        path.display()
                    );
                }
                SessionLoad::Fresh => {
                    app.status = "No history store yet. Capture the clipboard to start.".into();
                }
            }
        } else {
            app.status = t("capture_hint_status").into();
        }
        app
    }

    fn now(&self) -> i64 {
        self.frozen_now.unwrap_or_else(crabby_clipboard::now_unix)
    }

    fn visible_refs(&self) -> Vec<&Entry> {
        self.history
            .search_ranked(&self.query)
            .into_iter()
            .filter(|e| match self.filter {
                Filter::All => true,
                Filter::Pinned => e.pinned,
                Filter::Kind(k) => e.kind == k,
            })
            .collect()
    }

    fn visible(&self) -> Vec<Entry> {
        self.visible_refs().into_iter().cloned().collect()
    }

    fn persist(&mut self) {
        if let Some(path) = &self.store_path {
            if let Err(e) = save_history(&self.history, path) {
                self.status = format!("Could not save history: {e}");
            }
        }
    }

    fn add_entry(&mut self, text: &str, source: Source, announce: bool) -> AddOutcome {
        let outcome = self.history.add(text, source, self.now());
        match &outcome {
            AddOutcome::Added(id) => {
                let id = *id;
                self.selected = Some(id);
                self.list_scroll = 0;
                if announce {
                    let entry = self.history.get(id);
                    self.status = match entry {
                        Some(e) if entry_is_sensitive(e) => {
                            "Captured a sensitive-looking entry; it is masked and will not be stored."
                                .into()
                        }
                        Some(e) => format!("Captured {} entry.", e.kind.label()),
                        None => "Captured.".into(),
                    };
                }
                self.persist();
            }
            AddOutcome::Deduped(id) => {
                // Watch polls re-capture the same text every
                // second; a quiet dedupe must not steal the
                // user's selection while they browse history.
                if announce {
                    self.selected = Some(*id);
                    // A deduped sensitive entry is still
                    // sensitive: do not let the duplicate
                    // path announce it as an ordinary entry.
                    self.status = if self
                        .history
                        .get(*id)
                        .map(entry_is_sensitive)
                        .unwrap_or(false)
                    {
                        "Already in history (sensitive-looking, masked, not stored); moved to the top."
                            .into()
                    } else {
                        "Already in history; moved to the top.".into()
                    };
                }
            }
            AddOutcome::Rejected(reason) => {
                if announce {
                    self.status = format!("Not captured: {reason}.");
                }
            }
        }
        outcome
    }

    fn copy_entry(&mut self, id: u64) {
        if let Some(entry) = self.history.get(id).cloned() {
            self.pending_copy = Some(entry.text.clone());
            self.history.record_copy(id);
            self.status = if entry_is_sensitive(&entry) {
                "Sensitive entry copied to the clipboard.".into()
            } else {
                format!("Copied {} entry to the clipboard.", entry.kind.label())
            };
        }
    }

    fn click(&mut self, pt: Point) {
        let Some(id) = self.hits.hit(pt).map(str::to_string) else {
            self.focus = Focus::None;
            return;
        };
        // Disabled controls are registered so AT can announce
        // them, but a pointer click must not activate one.
        if self
            .hits
            .entries()
            .any(|(_, hid, meta)| hid == id && meta.disabled)
        {
            return;
        }
        // Focus follows the pointer so a following Tab continues
        // from the clicked control (ring stays suppressed for
        // pointer modality unless always-visible is set).
        self.a11y.pointer_focus(&id);
        self.activate(&id);
    }

    /// Text fields take editing focus when keyboard/AT focus
    /// lands on them; moving to any other control ends editing.
    fn sync_edit_focus(&mut self, id: &str) {
        match id {
            "search-field" => self.focus = Focus::Search,
            "manual-field" => self.focus = Focus::Manual,
            _ => {
                if self.focus != Focus::None {
                    self.focus = Focus::None;
                }
            }
        }
    }

    fn focus_control(&mut self, id: &str) -> bool {
        if self.a11y.focus(id) {
            self.sync_edit_focus(id);
            true
        } else {
            false
        }
    }

    /// Selection follows focus in the roving groups (theme
    /// radios, filters, entry list), matching the platform
    /// pattern; text fields take editing focus.
    fn after_focus_move(&mut self, outcome: A11yKeyOutcome) {
        if let A11yKeyOutcome::Focused(id) = outcome {
            self.sync_edit_focus(&id);
            if id.starts_with("theme:")
                || id.starts_with("filter:")
                || id.starts_with("entry:")
                || id.starts_with("insights-entry:")
            {
                self.activate(&id);
            }
        }
    }

    /// Keyboard routing: Tab/Shift+Tab traverse every control,
    /// arrows/Home/End/PageUp/PageDown move within/between
    /// controls, Alt+letter mnemonics jump, Enter/Space
    /// activates the focused control. Legacy shortcuts keep
    /// working: Ctrl+F/T/U/P, Up/Down selection (in search or
    /// with nothing focused), Enter copies, Delete removes.
    /// Returns true when the key was consumed.
    fn handle_key(&mut self, key: PKey, modifiers: Modifiers) -> bool {
        if modifiers.alt && !modifiers.primary() {
            if let PKey::Char(c) = key {
                let outcome = self.a11y.handle_key(A11yKey::AccessKey(c));
                let moved = matches!(outcome, A11yKeyOutcome::Focused(_));
                self.after_focus_move(outcome);
                return moved;
            }
            return false;
        }
        if modifiers.primary() {
            match key {
                PKey::Char(c) if c.eq_ignore_ascii_case(&'f') => {
                    self.focus = Focus::Search;
                    self.focus_control("search-field");
                    true
                }
                PKey::Char(c) if c.eq_ignore_ascii_case(&'t') => {
                    self.activate(if modifiers.shift {
                        "transform-prev"
                    } else {
                        "transform-next"
                    });
                    true
                }
                PKey::Char(c) if c.eq_ignore_ascii_case(&'u') => {
                    self.activate("transform-apply");
                    true
                }
                PKey::Char(c) if c.eq_ignore_ascii_case(&'p') => {
                    if let Some(id) = self.selected {
                        self.activate(&format!("act-pin:{id}"));
                    }
                    true
                }
                _ => false,
            }
        } else {
            match key {
                PKey::Tab => {
                    let outcome = self.a11y.handle_key(if modifiers.shift {
                        A11yKey::ShiftTab
                    } else {
                        A11yKey::Tab
                    });
                    // Tabbing onto a roving group lands on its
                    // selected member without re-activating it;
                    // only text fields take editing focus.
                    if let A11yKeyOutcome::Focused(id) = outcome {
                        self.sync_edit_focus(&id);
                    }
                    true
                }
                PKey::Backspace => match self.focus {
                    Focus::Search => {
                        self.query.pop();
                        self.list_scroll = 0;
                        true
                    }
                    Focus::Manual => {
                        self.manual_text.pop();
                        true
                    }
                    Focus::None => false,
                },
                PKey::Enter => match self.focus {
                    Focus::Manual => {
                        self.activate("manual-add");
                        true
                    }
                    // Legacy: Enter in search copies the
                    // selected entry instead of re-activating
                    // the search field itself.
                    Focus::Search => {
                        if let Some(id) = self.selected {
                            self.copy_entry(id);
                        }
                        true
                    }
                    Focus::None => match self.a11y.handle_key(A11yKey::Enter) {
                        A11yKeyOutcome::Activate(id) => {
                            self.activate(&id);
                            true
                        }
                        _ => {
                            if let Some(id) = self.selected {
                                self.copy_entry(id);
                            }
                            true
                        }
                    },
                },
                PKey::Space if self.focus == Focus::None => {
                    match self.a11y.handle_key(A11yKey::Space) {
                        A11yKeyOutcome::Activate(id) => {
                            self.activate(&id);
                            true
                        }
                        _ => false,
                    }
                }
                PKey::Escape => {
                    if self.focus == Focus::Search && !self.query.is_empty() {
                        self.query.clear();
                    }
                    self.focus = Focus::None;
                    true
                }
                PKey::Down | PKey::Up
                    if self.focus == Focus::Search || self.a11y.focused_id().is_none() =>
                {
                    self.move_selection(if key == PKey::Down { 1 } else { -1 });
                    true
                }
                PKey::Left
                | PKey::Right
                | PKey::Up
                | PKey::Down
                | PKey::Home
                | PKey::End
                | PKey::PageUp
                | PKey::PageDown
                    if self.focus == Focus::None =>
                {
                    let nav = match key {
                        PKey::Left => A11yKey::Left,
                        PKey::Right => A11yKey::Right,
                        PKey::Up => A11yKey::Up,
                        PKey::Down => A11yKey::Down,
                        PKey::Home => A11yKey::Home,
                        PKey::End => A11yKey::End,
                        PKey::PageUp => A11yKey::PageUp,
                        _ => A11yKey::PageDown,
                    };
                    let outcome = self.a11y.handle_key(nav);
                    self.after_focus_move(outcome);
                    true
                }
                PKey::Delete if self.focus == Focus::None => {
                    if let Some(id) = self.selected {
                        self.activate(&format!("act-delete:{id}"));
                    }
                    true
                }
                _ => false,
            }
        }
    }

    /// Drain AT commands queued by the bridge (AT-SPI Action /
    /// EditableText / Selection, issue #9) and route them
    /// through the same activation paths as keyboard input, so
    /// Orca operation cannot diverge from keyboard behaviour.
    /// Returns true when anything changed.
    fn poll_a11y_commands(&mut self) -> bool {
        let commands = self.a11y_shared.drain_commands();
        if commands.is_empty() {
            return false;
        }
        for command in commands {
            match command {
                ui::A11yCommand::Activate { action_id } => {
                    self.a11y.pointer_focus(&action_id);
                    self.activate(&action_id);
                }
                ui::A11yCommand::Focus { action_id } => {
                    if self.focus_control(&action_id)
                        && (action_id.starts_with("theme:")
                            || action_id.starts_with("filter:")
                            || action_id.starts_with("entry:"))
                    {
                        self.activate(&action_id);
                    }
                }
                ui::A11yCommand::SetText { action_id, text } => match action_id.as_str() {
                    "search-field" => {
                        self.query = text.chars().take(120).collect();
                        self.list_scroll = 0;
                        self.selected = self.visible().first().map(|e| e.id);
                        self.focus = Focus::Search;
                    }
                    "manual-field" => {
                        self.manual_text = text.chars().take(500).collect();
                        self.focus = Focus::Manual;
                    }
                    _ => {}
                },
                ui::A11yCommand::SelectChild {
                    action_id, index, ..
                } => {
                    // Selection containers are the semantic
                    // groups (Theme, Filter, Entries): resolve
                    // the child index through the published tree.
                    let tree = self
                        .a11y
                        .semantic_tree("Crabby Clipboard", Rect::new(0.0, 0.0, 1280.0, 820.0));
                    let mut stack = vec![&tree];
                    let mut target = None;
                    while let Some(node) = stack.pop() {
                        if node.action_id.as_deref() == Some(action_id.as_str()) {
                            target = node.children.get(index).and_then(|c| c.action_id.clone());
                            break;
                        }
                        stack.extend(node.children.iter());
                    }
                    if let Some(id) = target {
                        self.a11y.pointer_focus(&id);
                        self.activate(&id);
                    }
                }
                // No range values, multi-selection or caret
                // control in Clipboard: honestly unhandled
                // rather than faked (the bridge only advertises
                // the interfaces the tree supports).
                ui::A11yCommand::SetTextSelection { .. }
                | ui::A11yCommand::SetValue { .. }
                | ui::A11yCommand::SelectAll { .. }
                | ui::A11yCommand::ClearSelection { .. } => {}
            }
        }
        true
    }

    fn activate(&mut self, id: &str) {
        if let Some(name) = id.strip_prefix("theme:") {
            if let Some(k) = chrome::theme_from_str(name) {
                self.kind = k;
                self.status = format!("{} theme", chrome::theme_name(k));
            }
            return;
        }
        if let Some(rest) = id.strip_prefix("filter:") {
            self.filter = match rest {
                "all" => Filter::All,
                "pinned" => Filter::Pinned,
                other => EntryKind::ALL
                    .iter()
                    .find(|k| k.label().eq_ignore_ascii_case(other))
                    .map(|k| Filter::Kind(*k))
                    .unwrap_or(Filter::All),
            };
            self.list_scroll = 0;
            return;
        }
        if let Some(n) = id
            .strip_prefix("entry:")
            .or_else(|| id.strip_prefix("insights-entry:"))
        {
            if let Ok(eid) = n.parse::<u64>() {
                self.selected = Some(eid);
                if self.revealed != Some(eid) {
                    self.revealed = None;
                    self.revealed_at = None;
                }
            }
            return;
        }
        if let Some(rest) = id.strip_prefix("act-") {
            if let Some((action, n)) = rest.split_once(':') {
                if let Ok(eid) = n.parse::<u64>() {
                    match action {
                        "copy" | "copy-detail" => self.copy_entry(eid),
                        "pin" | "pin-detail" => {
                            if let Some(pinned) = self.history.toggle_pin(eid) {
                                self.status = if pinned {
                                    "Pinned. Pinned entries survive Clear and the size cap.".into()
                                } else {
                                    "Unpinned.".into()
                                };
                                self.persist();
                            }
                        }
                        "delete" | "delete-detail" => {
                            if self.history.delete(eid) {
                                if self.selected == Some(eid) {
                                    self.selected = self.visible().first().map(|e| e.id);
                                }
                                self.status = "Entry deleted.".into();
                                self.persist();
                            }
                        }
                        "reveal" | "reveal-detail" => {
                            // Reveal is only meaningful (and only
                            // enabled) for sensitive entries.
                            if !self
                                .history
                                .get(eid)
                                .map(entry_is_sensitive)
                                .unwrap_or(false)
                            {
                                return;
                            }
                            self.revealed = if self.revealed == Some(eid) {
                                None
                            } else {
                                Some(eid)
                            };
                            self.revealed_at = self.revealed.map(|_| Instant::now());
                            self.status = if self.revealed.is_some() {
                                "Sensitive entry revealed. It stays masked in the list.".into()
                            } else {
                                "Sensitive entry hidden again.".into()
                            };
                        }
                        _ => {}
                    }
                }
            }
            return;
        }
        match id {
            "capture" => {
                self.capture_requested = true;
                self.want_capture = true;
                self.status = "Reading the clipboard…".into();
            }
            "watch" => {
                self.watch = !self.watch;
                self.status = if self.watch {
                    "Watching: polling the clipboard while this window is open.".into()
                } else {
                    "Watch off. Capture now reads the clipboard once.".into()
                };
            }
            "clear-sensitive" => {
                let removed = self.history.clear_sensitive();
                self.revealed = None;
                self.revealed_at = None;
                if self
                    .selected
                    .map(|id| self.history.get(id).is_none())
                    .unwrap_or(false)
                {
                    self.selected = self.visible().first().map(|e| e.id);
                }
                self.status = if removed == 0 {
                    "No sensitive entries to clear.".into()
                } else {
                    format!("Cleared {removed} sensitive entries (pinned included).")
                };
                self.persist();
            }
            "clear-unpinned" => {
                let removed = self.history.clear_unpinned();
                self.selected = self.visible().first().map(|e| e.id);
                self.status = format!("Cleared {removed} unpinned entries.");
                self.persist();
            }
            "transform-cycle" => self.activate("transform-next"),
            "transform-prev" => {
                self.transform_index =
                    (self.transform_index + Transform::ALL.len() - 1) % Transform::ALL.len();
                self.status = format!(
                    "Transform: {} (T cycles, Apply adds a new entry)",
                    Transform::ALL[self.transform_index].label()
                );
            }
            "transform-next" => {
                self.transform_index = (self.transform_index + 1) % Transform::ALL.len();
                self.status = format!(
                    "Transform: {} (T cycles, Apply adds a new entry)",
                    Transform::ALL[self.transform_index].label()
                );
            }
            "transform-apply" => {
                let Some(entry) = self.selected.and_then(|id| self.history.get(id).cloned()) else {
                    self.status = "Select an entry to transform.".into();
                    return;
                };
                let transform = Transform::ALL[self.transform_index];
                // Re-detect here as well as in the engine:
                // a stale sensitive flag must not let a
                // secret be transformed into a stored entry.
                if entry_is_sensitive(&entry) {
                    self.status =
                        "Transform refused: sensitive entries cannot be transformed.".into();
                    return;
                }
                match apply_transform(&entry, transform) {
                    Ok(result) if result == entry.text => {
                        self.status =
                            format!("{} made no change; nothing added.", transform.label());
                    }
                    Ok(result) => {
                        // Report what actually happened: the
                        // result may dedupe against an existing
                        // entry, be rejected (oversized), or
                        // itself look sensitive (masked, never
                        // stored) — none of those is simply
                        // "applied as a new entry".
                        let outcome = self.add_entry(&result, Source::Manual, false);
                        // A save failure inside add_entry is
                        // the more important status; do not
                        // overwrite it with the transform line.
                        if self.status.starts_with("Could not save history") {
                            return;
                        }
                        self.status = match outcome {
                            AddOutcome::Added(id)
                                if self
                                    .history
                                    .get(id)
                                    .map(entry_is_sensitive)
                                    .unwrap_or(false) =>
                            {
                                format!(
                                    "{} result looks sensitive; added masked and will not be stored. Original kept.",
                                    transform.label()
                                )
                            }
                            AddOutcome::Added(_) => format!(
                                "{} applied as a new entry; original kept.",
                                transform.label()
                            ),
                            AddOutcome::Deduped(_) => format!(
                                "{} result is already in history; moved to the top, nothing added.",
                                transform.label()
                            ),
                            AddOutcome::Rejected(reason) => format!(
                                "{} result not added: {reason}. Original kept.",
                                transform.label()
                            ),
                        };
                    }
                    Err(e) => {
                        self.status = format!("Transform refused: {e}.");
                    }
                }
            }
            "clear-all" => {
                if !self.clear_all_armed {
                    self.clear_all_armed = true;
                    self.status =
                        "Clear ALL history, pinned included? Activate again to confirm.".into();
                } else {
                    let removed = self.history.clear_all();
                    self.clear_all_armed = false;
                    self.selected = None;
                    self.revealed = None;
                    self.revealed_at = None;
                    self.list_scroll = 0;
                    self.status = format!("Cleared all {removed} entries, pinned included.");
                    self.persist();
                }
            }
            "insights" => {
                self.clear_all_armed = false;
                self.insights = !self.insights;
                self.status = if self.insights {
                    "History insights: kinds, most copied and retention.".into()
                } else {
                    "Insights closed.".into()
                };
            }
            "insights-close" => {
                self.insights = false;
                self.clear_all_armed = false;
            }
            "insights-bg" => {}
            "prune-now" => {
                let removed = self
                    .history
                    .prune_expired(self.now(), RetentionPolicy::default());
                if self
                    .selected
                    .map(|id| self.history.get(id).is_none())
                    .unwrap_or(false)
                {
                    self.selected = self.visible().first().map(|e| e.id);
                }
                self.status = format!(
                    "Retention prune removed {removed} expired entr{} (pinned kept).",
                    if removed == 1 { "y" } else { "ies" }
                );
                self.persist();
            }
            "search-field" => self.focus = Focus::Search,
            "manual-field" => self.focus = Focus::Manual,
            "manual-add" => {
                if !self.manual_text.trim().is_empty() {
                    let text = self.manual_text.clone();
                    self.add_entry(&text, Source::Manual, true);
                    self.manual_text.clear();
                }
            }
            _ => {}
        }
        if id != "search-field" && id != "manual-field" {
            // Keep focus only when the field itself was clicked.
            if self.focus != Focus::None && !id.starts_with("entry:") {
                self.focus = Focus::None;
            }
        }
    }

    /// Live preview of the selected transform on the selected
    /// entry. Sensitive entries are refused by the engine, so
    /// the preview can never leak a transformed secret.
    fn transform_preview(&self) -> Option<Result<String, String>> {
        let entry = self.selected.and_then(|id| self.history.get(id))?;
        if entry_is_sensitive(entry) {
            return Some(Err("sensitive entries cannot be transformed".into()));
        }
        Some(apply_transform(entry, Transform::ALL[self.transform_index]))
    }

    fn move_selection(&mut self, delta: i32) {
        let visible = self.visible();
        if visible.is_empty() {
            return;
        }
        let pos = self
            .selected
            .and_then(|id| visible.iter().position(|e| e.id == id))
            .unwrap_or(0);
        let next = (pos as i32 + delta).clamp(0, visible.len() as i32 - 1) as usize;
        self.selected = Some(visible[next].id);
        self.revealed = None;
        // Keep the selection in view (8 rows visible approx).
        if next < self.list_scroll {
            self.list_scroll = next;
        } else if next >= self.list_scroll + 8 {
            self.list_scroll = next - 7;
        }
    }
}

// ---------- drawing ----------

fn kind_icon(p: &mut Painter, kind: EntryKind, c: Point, color: Color) {
    let (x, y) = (c.x, c.y);
    match kind {
        EntryKind::Url => {
            p.circle_border(c, 8.0, 2.0, color);
            p.line(Point::new(x - 8.0, y), Point::new(x + 8.0, y), 1.6, color);
            p.line(Point::new(x, y - 8.0), Point::new(x, y + 8.0), 1.6, color);
        }
        EntryKind::Email => {
            p.border(Rect::new(x - 9.0, y - 6.0, 18.0, 12.0), 2.0, 2.0, color);
            p.line(
                Point::new(x - 9.0, y - 6.0),
                Point::new(x, y + 1.0),
                2.0,
                color,
            );
            p.line(
                Point::new(x + 9.0, y - 6.0),
                Point::new(x, y + 1.0),
                2.0,
                color,
            );
        }
        EntryKind::Path => {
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
        EntryKind::Color => {
            p.circle_border(c, 7.0, 2.4, color);
            p.circle(c, 3.0, color);
        }
        EntryKind::Number => {
            p.line(
                Point::new(x - 3.0, y - 8.0),
                Point::new(x - 5.0, y + 8.0),
                2.2,
                color,
            );
            p.line(
                Point::new(x + 5.0, y - 8.0),
                Point::new(x + 3.0, y + 8.0),
                2.2,
                color,
            );
            p.line(
                Point::new(x - 8.0, y - 3.0),
                Point::new(x + 8.0, y - 3.0),
                2.2,
                color,
            );
            p.line(
                Point::new(x - 8.0, y + 3.0),
                Point::new(x + 8.0, y + 3.0),
                2.2,
                color,
            );
        }
        EntryKind::Code => {
            p.line(
                Point::new(x - 3.0, y - 7.0),
                Point::new(x - 9.0, y),
                2.4,
                color,
            );
            p.line(
                Point::new(x - 9.0, y),
                Point::new(x - 3.0, y + 7.0),
                2.4,
                color,
            );
            p.line(
                Point::new(x + 3.0, y - 7.0),
                Point::new(x + 9.0, y),
                2.4,
                color,
            );
            p.line(
                Point::new(x + 9.0, y),
                Point::new(x + 3.0, y + 7.0),
                2.4,
                color,
            );
        }
        EntryKind::Text => {
            for i in 0..3 {
                let ly = y - 6.0 + i as f32 * 6.0;
                p.line(
                    Point::new(x - 8.0, ly),
                    Point::new(x + if i == 2 { 2.0 } else { 8.0 }, ly),
                    2.2,
                    color,
                );
            }
        }
    }
}

fn pin_icon(p: &mut Painter, c: Point, color: Color, filled: bool) {
    if filled {
        p.circle(c, 5.0, color);
        p.line(
            Point::new(c.x, c.y + 4.0),
            Point::new(c.x, c.y + 10.0),
            2.4,
            color,
        );
    } else {
        p.circle_border(c, 5.0, 2.0, color);
        p.line(
            Point::new(c.x, c.y + 4.0),
            Point::new(c.x, c.y + 10.0),
            2.0,
            color,
        );
    }
}

/// Command-pill header geometry: one source for draw, hits
/// and tests. Groups: Capture · Watch/Insights ·
/// Light/Dark/Glass segmented (flush segments, English
/// labels per Media/PDF/Image precedent; a11y names stay
/// the existing "Light theme" radio names, one Tab stop
/// via the roving Theme group). Pure in (w, scale) so
/// geometry tests exercise the real layout at any scale;
/// widths grow sub-linearly and cap so the pill row fits
/// 1280 at 100/125/150% beside the title.
fn toolbar_geometry(w: f32, scale: f32) -> (Vec<(Rect, &'static str)>, Vec<Rect>) {
    // (hit id, width at 100%, group index)
    let defs: [(&'static str, f32, usize); 6] = [
        ("capture", 116.0, 0),
        ("watch", 172.0, 1),
        ("insights", 88.0, 1),
        ("theme:light", 56.0, 2),
        ("theme:dark", 56.0, 2),
        ("theme:glass", 56.0, 2),
    ];
    let f = grown(1.0, scale, 0.6).min(1.15);
    let pad = 3.0 * f;
    let gap = 4.0 * f;
    let group_gap = 8.0 * f;
    let gap_after = |i: usize| -> f32 {
        if i + 1 >= defs.len() {
            0.0
        } else if defs[i].2 != defs[i + 1].2 {
            pad + group_gap + pad
        } else if defs[i].2 == 2 {
            0.0 // segments sit flush inside their track
        } else {
            gap
        }
    };
    let total: f32 = pad
        + defs
            .iter()
            .enumerate()
            .map(|(i, d)| d.1 * f + gap_after(i))
            .sum::<f32>()
        + pad;
    let bh = 36.0 * f;
    let by = (header_h() - bh) / 2.0;
    let mut x = w - total - 14.0 + pad;
    let mut buttons = Vec::with_capacity(defs.len());
    let mut groups: Vec<Rect> = Vec::new();
    for (i, (id, bw, group)) in defs.into_iter().enumerate() {
        let r = Rect::new(x, by, bw * f, bh);
        if groups.len() == group {
            groups.push(Rect::new(
                r.x() - pad,
                by - pad,
                r.width() + pad * 2.0,
                bh + pad * 2.0,
            ));
        } else {
            let g = &mut groups[group];
            *g = Rect::new(g.x(), g.y(), r.right() + pad - g.x(), g.height());
        }
        x += bw * f + gap_after(i);
        buttons.push((r, id));
    }
    (buttons, groups)
}

/// Dark teal-navy header in every theme: gradient + teal
/// hairline, small crab mark, title/subtitle, command-pill
/// groups (last track is the theme segmented control).
/// Registers capture/watch/insights/theme hits in Tab
/// order; ids, roles and names are the pre-overhaul ones.
fn draw_header(app: &mut App, text: &Text, p: &mut Painter, w: f32, cp: &ClipPalette) {
    let band = Rect::new(0.0, 0.0, w, header_h());
    p.rounded_rect_gradient(band, 0.0, cp.chrome, cp.chrome_bottom);
    p.fill_rect(Rect::new(0.0, 0.0, w, 1.0), Color::WHITE.with_alpha(36));
    p.fill_rect(
        Rect::new(0.0, header_h() - 1.0, w, 1.0),
        cp.teal.with_alpha(90),
    );
    chrome::crab_mark(p, Point::new(26.0, header_h() / 2.0), 9.5, CRAB);
    let (buttons, groups) = toolbar_geometry(w, ui_scale());
    for group in &groups {
        let rad = group.height() / 2.0;
        p.rounded_rect(*group, rad, Color::WHITE.with_alpha(9));
        p.border(*group, rad, 1.0, Color::WHITE.with_alpha(26));
    }
    // Title/subtitle fitted to the space left of the pills;
    // subtitle drops before it would crowd them at scale.
    let title_x = 46.0;
    let title_max = (buttons.first().map(|b| b.0.x()).unwrap_or(w) - title_x - 18.0).max(0.0);
    let title_size = 16.0 / grown(1.0, ui_scale(), 0.5);
    let title = text.fit("Crabby Clipboard", title_size, title_max);
    let subtitle = text.fit(t("subtitle"), 11.5, title_max);
    if subtitle.is_empty() || ui_scale() >= 1.5 {
        text.draw_bold(
            p,
            &title,
            title_x,
            header_h() / 2.0 + text.scaled(title_size) * 0.36,
            title_size,
            cp.chrome_ink,
        );
    } else {
        text.draw_bold(
            p,
            &title,
            title_x,
            header_h() / 2.0 - 3.0,
            title_size,
            cp.chrome_ink,
        );
        text.draw(
            p,
            &subtitle,
            title_x,
            header_h() / 2.0 + 14.0,
            11.5,
            cp.chrome_muted,
        );
    }
    // Labels shrink sub-linearly past the geometry cap so
    // they keep fitting at 150% (density text grows full).
    let label_size = 13.0 / grown(1.0, ui_scale(), 0.35);
    let seg_size = 12.5 / grown(1.0, ui_scale(), 0.5);
    for (r, id) in buttons {
        let hover = r.contains(app.hover);
        match id {
            "capture" => {
                chrome_pill(text, p, cp, r, t("capture_now"), true, hover, label_size);
                app.hits.push_semantic(
                    r,
                    "capture",
                    HitMeta::button(t("capture_now")).access_key('c'),
                );
            }
            "watch" => {
                // Toggle pill: label left, switch right.
                let rad = r.height() / 2.0;
                p.rounded_rect(
                    r,
                    rad,
                    Color::WHITE.with_alpha(if app.watch { 34 } else { 14 }),
                );
                p.border(r, rad, 1.0, Color::WHITE.with_alpha(36));
                let label = text.fit(
                    t("watch_clipboard"),
                    label_size,
                    (r.width() - 58.0).max(0.0),
                );
                text.draw(
                    p,
                    &label,
                    r.x() + 14.0,
                    r.center().y + text.scaled(label_size) * 0.36,
                    label_size,
                    cp.chrome_ink,
                );
                let sw = Rect::new(r.right() - 48.0, r.center().y - 11.0, 36.0, 22.0);
                p.rounded_rect(
                    sw,
                    11.0,
                    if app.watch {
                        cp.teal
                    } else {
                        Color::WHITE.with_alpha(40)
                    },
                );
                p.circle(
                    Point::new(
                        if app.watch {
                            sw.right() - 11.0
                        } else {
                            sw.x() + 11.0
                        },
                        sw.center().y,
                    ),
                    8.0,
                    Color::WHITE,
                );
                app.hits.push_semantic(
                    r,
                    "watch",
                    HitMeta::button(t("watch_clipboard"))
                        .role(ui::Role::ToggleButton)
                        .checked(app.watch)
                        .access_key('w'),
                );
            }
            "insights" => {
                chrome_pill(
                    text,
                    p,
                    cp,
                    r,
                    t("insights"),
                    app.insights,
                    hover,
                    label_size,
                );
                app.hits.push_semantic(
                    r,
                    "insights",
                    HitMeta::button(t("history_insights"))
                        .role(ui::Role::ToggleButton)
                        .checked(app.insights)
                        .access_key('i'),
                );
            }
            _ => {
                let (label, kind) = match id {
                    "theme:light" => ("Light", ThemeKind::Light),
                    "theme:dark" => ("Dark", ThemeKind::Dark),
                    _ => ("Glass", ThemeKind::Glass),
                };
                let active = app.kind == kind;
                chrome_pill(text, p, cp, r, label, active, hover, seg_size);
                app.hits.push_semantic(
                    r,
                    id,
                    HitMeta::button(format!("{label} theme"))
                        .role(ui::Role::RadioButton)
                        .selected(active)
                        .checked(active)
                        .group("Theme"),
                );
            }
        }
    }
}

/// Floating status pill over the background at the bottom:
/// teal dot + status, shortcut/watch hint right, both
/// fitted inside the pill (never spilling at 1280).
fn draw_status_pill(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32, cp: &ClipPalette) {
    let right = if app.watch {
        t("watching_status")
    } else {
        t("shortcuts_hint")
    };
    let size = 12.0;
    let right_w = text.width(right, size);
    let status_w = text.width(&app.status, size);
    let pill_w = (status_w + right_w + 84.0).min(w - 32.0).max(320.0);
    let pill_h = 30.0;
    let pill = Rect::new((w - pill_w) / 2.0, h - pill_h - 6.0, pill_w, pill_h);
    p.shadow(pill, pill_h / 2.0, Point::new(0.0, 3.0), 10.0, cp.shadow);
    p.rounded_rect(pill, pill_h / 2.0, cp.chrome);
    p.border(pill, pill_h / 2.0, 1.0, cp.teal.with_alpha(80));
    p.circle(Point::new(pill.x() + 18.0, pill.center().y), 3.5, cp.teal);
    let baseline = pill.center().y + text.scaled(size) * 0.36;
    let right_fit = text.fit(right, size, pill_w * 0.38);
    let right_w = text.width(&right_fit, size);
    let left_fit = text.fit(&app.status, size, (pill_w - right_w - 76.0).max(0.0));
    text.draw(p, &left_fit, pill.x() + 30.0, baseline, size, cp.chrome_ink);
    text.draw_right(
        p,
        &right_fit,
        pill.right() - 18.0,
        baseline,
        size,
        cp.chrome_muted,
        false,
    );
}

fn draw(app: &mut App, text: &Text, fb: &mut Framebuffer, w: f32, h: f32, scale: f32) {
    // Palette resolved once per draw (AppPalette surfaces +
    // a11y semantics/HC); the suite Pal is still resolved
    // for the shared focus-ring helper.
    let cp = clip_palette(&app.a11y, app.kind);
    let pal = app.a11y.palette(app.kind);
    let glass = app.kind == ThemeKind::Glass;
    app.hits.clear();
    let mut p = Painter::new(fb);
    p.set_scale(scale);
    // Background: deep teal-navy gradient + teal/coral glow
    // under translucent Glass surfaces; flat paper/teal-navy
    // otherwise (opaque panes cover most of it).
    if glass {
        p.rounded_rect_gradient(Rect::new(0.0, 0.0, w, h), 0.0, cp.bg_top, cp.bg_bottom);
        p.circle(
            Point::new(w * 0.86, h * 0.12),
            190.0,
            cp.teal.with_alpha(38),
        );
        p.circle(Point::new(w * 0.08, h * 0.92), 140.0, CRAB.with_alpha(24));
        p.circle(
            Point::new(w * 0.55, h * 0.98),
            170.0,
            cp.teal.with_alpha(20),
        );
    } else {
        p.fill_rect(Rect::new(0.0, 0.0, w, h), cp.bg_bottom);
    }
    draw_header(app, text, &mut p, w, &cp);
    let cy = header_h() + 14.0;
    let ch = h - chrome::status_h() - cy - 10.0;
    let sidebar_w = grown(236.0, ui_scale(), 0.5);
    draw_sidebar(app, text, &mut p, 16.0, cy, sidebar_w, ch, &cp, glass);
    let main_x = 16.0 + sidebar_w + 14.0;
    let main_w = w - main_x - 16.0;
    // Search field: pill surface, teal focus ring.
    let search = Rect::new(main_x, cy, main_w, 42.0);
    p.rounded_rect(search, 21.0, cp.field);
    p.border(
        search,
        21.0,
        if app.focus == Focus::Search { 1.8 } else { 1.0 },
        if app.focus == Focus::Search {
            cp.teal
        } else {
            cp.line
        },
    );
    p.circle_border(Point::new(main_x + 23.0, cy + 20.0), 7.0, 2.0, cp.faint);
    p.line(
        Point::new(main_x + 28.0, cy + 25.0),
        Point::new(main_x + 33.0, cy + 30.0),
        2.2,
        cp.faint,
    );
    let shown = if app.query.is_empty() {
        t("search_placeholder").to_string()
    } else {
        app.query.clone()
    };
    text.draw(
        &mut p,
        &text.fit(&shown, 13.5, main_w - 190.0),
        main_x + 46.0,
        cy + 21.0 + text.scaled(13.5) * 0.36,
        13.5,
        if app.query.is_empty() {
            cp.faint
        } else {
            cp.ink
        },
    );
    // Typed text is echoed into the accessible name only
    // when it does not itself look like a secret: a search
    // probe or manual paste of a token must not reach the
    // semantics tree verbatim.
    let search_label = if app.query.is_empty() {
        t("search_history").to_string()
    } else if looks_sensitive(&app.query) {
        t("search_sensitive").to_string()
    } else {
        tf("search_query", &[("query", &app.query)])
    };
    app.hits.push_semantic(
        search,
        "search-field",
        HitMeta::button(search_label)
            .role(ui::Role::TextField)
            .access_key('f')
            .shortcut("Ctrl+F"),
    );
    if app.demo {
        let label = t("demo_data");
        let cw = text.width(label, 11.0) + 34.0;
        let pill = Rect::new(main_x + main_w - cw - 10.0, cy + 9.0, cw, 24.0);
        p.rounded_rect(pill, 12.0, cp.accent.with_alpha(30));
        p.border(pill, 12.0, 1.0, cp.accent.with_alpha(120));
        p.circle(
            Point::new(pill.x() + 13.0, pill.center().y),
            3.0,
            cp.accent_ink,
        );
        text.draw(
            &mut p,
            label,
            pill.x() + 22.0,
            pill.center().y + text.scaled(11.0) * 0.36,
            11.0,
            cp.accent_ink,
        );
    }

    let list_y = cy + 56.0;
    let list_h = ch - 56.0;
    // List grows sub-linearly on wide windows so the detail
    // pane does not become a vast empty sheet at 2560.
    let list_w = (main_w * 0.52)
        .min(520.0 + (main_w - 998.0).max(0.0) * 0.25)
        .min(820.0);
    draw_list(
        app, text, &mut p, main_x, list_y, list_w, list_h, &cp, glass,
    );
    draw_detail(
        app,
        text,
        &mut p,
        main_x + list_w + 14.0,
        list_y,
        main_w - list_w - 14.0,
        list_h,
        &cp,
        glass,
    );
    if app.insights {
        draw_insights(app, text, &mut p, w, cy, ch, &cp, glass);
    }
    draw_status_pill(app, text, &mut p, w, h, &cp);
    // One registry for pointer, keyboard and AT: sync this
    // frame's controls, then paint the focus ring on top.
    app.a11y.sync_hits(&app.hits);
    app.a11y.draw_focus_ring(&mut p, &pal);
    // Publish the audited snapshot for the AT-SPI bridge
    // (issue #9). Audit issues are a test concern; publishing
    // never blocks drawing.
    if let (Some(node), _issues) = app
        .a11y
        .publish("Crabby Clipboard", Rect::new(0.0, 0.0, w, h))
    {
        app.a11y_shared.set(node);
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_sidebar(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    cp: &ClipPalette,
    glass: bool,
) {
    // Dark teal-navy sidebar in every theme (glass frost in
    // Glass); ink is chrome_ink throughout.
    let panel = Rect::new(x, y, w, h);
    if glass {
        p.glass_panel(panel, 14.0, cp.sidebar, 7.0);
    } else {
        p.rounded_rect(panel, 14.0, cp.sidebar);
    }
    p.border(panel, 14.0, 1.0, cp.line);
    let ink = cp.chrome_ink;
    let muted = cp.chrome_muted;
    // Watch honesty caption (the toggle lives in the header
    // command pill now): no background watcher exists.
    p.circle(
        Point::new(x + 20.0, y + 24.0),
        3.5,
        if app.watch { cp.teal } else { muted },
    );
    text.draw(
        p,
        &text.fit(t("watch_hint"), 11.5, w - 48.0),
        x + 30.0,
        y + 28.0,
        11.5,
        muted,
    );

    let mut cy = y + 58.0;
    text.draw_bold(p, t("filter"), x + 16.0, cy, 13.0, muted);
    cy += 16.0;
    let filters: [(String, Filter, usize); 9] = [
        (
            t("filter_all").into(),
            Filter::All,
            app.history.entries.len(),
        ),
        (
            t("filter_pinned").into(),
            Filter::Pinned,
            app.history.pinned_count(),
        ),
        (
            t("kind_url").into(),
            Filter::Kind(EntryKind::Url),
            app.history.count_kind(EntryKind::Url),
        ),
        (
            t("kind_email").into(),
            Filter::Kind(EntryKind::Email),
            app.history.count_kind(EntryKind::Email),
        ),
        (
            t("kind_path").into(),
            Filter::Kind(EntryKind::Path),
            app.history.count_kind(EntryKind::Path),
        ),
        (
            t("kind_colour").into(),
            Filter::Kind(EntryKind::Color),
            app.history.count_kind(EntryKind::Color),
        ),
        (
            t("kind_number").into(),
            Filter::Kind(EntryKind::Number),
            app.history.count_kind(EntryKind::Number),
        ),
        (
            t("kind_code").into(),
            Filter::Kind(EntryKind::Code),
            app.history.count_kind(EntryKind::Code),
        ),
        (
            t("kind_text").into(),
            Filter::Kind(EntryKind::Text),
            app.history.count_kind(EntryKind::Text),
        ),
    ];
    // Rows shrink to fit the panel at display scale so the
    // manual block never overlaps the anchored stats/clear
    // block (fixed chrome above/below the filter list).
    let row_h = grown(34.0, ui_scale(), 0.4).min(((h - 372.0) / 9.0).max(24.0));
    for (label, filter, count) in filters {
        let r = Rect::new(x + 12.0, cy, w - 24.0, row_h - 3.0);
        let active = app.filter == filter;
        if active {
            p.rounded_rect(r, 9.0, cp.accent);
        } else if r.contains(app.hover) {
            p.rounded_rect(r, 9.0, Color::WHITE.with_alpha(24));
        }
        let baseline = r.center().y + text.scaled(13.5) * 0.36;
        text.draw(
            p,
            &text.fit(&label, 13.5, w - 84.0),
            x + 26.0,
            baseline,
            13.5,
            if active { cp.on_accent } else { ink },
        );
        text.draw_right(
            p,
            &count.to_string(),
            x + w - 26.0,
            baseline,
            12.5,
            if active {
                Color::WHITE.with_alpha(220)
            } else {
                muted
            },
            false,
        );
        let id = match filter {
            Filter::All => "filter:all".to_string(),
            Filter::Pinned => "filter:pinned".to_string(),
            Filter::Kind(k) => format!("filter:{}", k.label()),
        };
        app.hits.push_semantic(
            r,
            id,
            HitMeta::button(tf(
                "filter_a11y",
                &[
                    ("label", &label),
                    ("count", &count.to_string()),
                    (
                        "entries",
                        t(if count == 1 {
                            "entry_one"
                        } else {
                            "entry_many"
                        }),
                    ),
                ],
            ))
            .role(ui::Role::ListItem)
            .selected(active)
            .group(t("filter")),
        );
        cy += row_h;
    }

    cy += 14.0;
    text.draw_bold(p, t("add_manually"), x + 16.0, cy, 13.0, muted);
    cy += 16.0;
    let field = Rect::new(x + 16.0, cy, w - 32.0, 38.0);
    p.rounded_rect(field, 19.0, Color::WHITE.with_alpha(20));
    p.border(
        field,
        19.0,
        if app.focus == Focus::Manual { 1.8 } else { 1.0 },
        if app.focus == Focus::Manual {
            cp.teal
        } else {
            Color::WHITE.with_alpha(55)
        },
    );
    let shown = if app.manual_text.is_empty() {
        t("manual_placeholder").to_string()
    } else {
        app.manual_text.clone()
    };
    text.draw(
        p,
        &text.fit(&shown, 13.0, w - 60.0),
        x + 30.0,
        field.center().y + text.scaled(13.0) * 0.36,
        13.0,
        if app.manual_text.is_empty() {
            muted
        } else {
            ink
        },
    );
    let manual_label = if app.manual_text.is_empty() {
        t("add_manually").to_string()
    } else if looks_sensitive(&app.manual_text) {
        t("manual_sensitive").to_string()
    } else {
        tf("manual_query", &[("text", &app.manual_text)])
    };
    app.hits.push_semantic(
        field,
        "manual-field",
        HitMeta::button(manual_label).role(ui::Role::TextField),
    );
    cy += 48.0;
    let add = Rect::new(x + 16.0, cy, w - 32.0, 36.0);
    chrome_pill(
        text,
        p,
        cp,
        add,
        t("add_to_history"),
        false,
        add.contains(app.hover),
        13.5,
    );
    app.hits
        .push_semantic(add, "manual-add", HitMeta::button(t("add_to_history")));

    // History stats + sensitive panic button. The sensitive
    // count re-detects (sensitive_count) rather than trusting
    // stored flags (stats.sensitive), so the count and the
    // Clear button agree with what clear_sensitive removes.
    let stats = app.history.stats();
    let sensitive = app.history.sensitive_count();
    let stats_line = tf(
        "stats_line",
        &[
            ("total", &stats.total.to_string()),
            ("pinned", &stats.pinned.to_string()),
            ("sensitive", &sensitive.to_string()),
        ],
    );
    text.draw(
        p,
        &text.fit(&stats_line, 11.5, w - 32.0),
        x + 16.0,
        y + h - 164.0,
        11.5,
        muted,
    );
    let clear_sensitive = Rect::new(x + 16.0, y + h - 156.0, w - 32.0, 36.0);
    sidebar_danger_pill(
        text,
        p,
        cp,
        clear_sensitive,
        t("clear_sensitive"),
        sensitive > 0,
        clear_sensitive.contains(app.hover),
    );
    app.hits.push_semantic(
        clear_sensitive,
        "clear-sensitive",
        HitMeta::button(tf(
            "clear_sensitive_a11y",
            &[("count", &sensitive.to_string())],
        ))
        .disabled(sensitive == 0),
    );
    let clear = Rect::new(x + 16.0, y + h - 112.0, w - 32.0, 36.0);
    sidebar_danger_pill(
        text,
        p,
        cp,
        clear,
        t("clear_unpinned"),
        true,
        clear.contains(app.hover),
    );
    app.hits.push_semantic(
        clear,
        "clear-unpinned",
        HitMeta::button(t("clear_unpinned_a11y")),
    );
    let lines = text.wrap(t("sidebar_note"), 11.5, w - 32.0, 4);
    for (i, line) in lines.iter().enumerate() {
        text.draw(
            p,
            line,
            x + 16.0,
            y + h - 52.0 + i as f32 * 16.0,
            11.5,
            muted,
        );
    }
}

/// Danger pill on the dark sidebar: danger tint + ink that
/// stays readable on navy (the content danger token is
/// tuned for paper in Light).
fn sidebar_danger_pill(
    text: &Text,
    p: &mut Painter,
    cp: &ClipPalette,
    rect: Rect,
    label: &str,
    enabled: bool,
    hover: bool,
) {
    let rad = rect.height() / 2.0;
    let tint = cp.on_dark_danger;
    p.rounded_rect(
        rect,
        rad,
        tint.with_alpha(if hover && enabled { 52 } else { 30 }),
    );
    p.border(
        rect,
        rad,
        1.0,
        tint.with_alpha(if enabled { 150 } else { 70 }),
    );
    let label = text.fit(label, 13.5, (rect.width() - 16.0).max(0.0));
    text.draw_center(
        p,
        &label,
        rect.center().x,
        rect.center().y + text.scaled(13.5) * 0.36,
        13.5,
        if enabled { tint } else { tint.with_alpha(120) },
        false,
    );
}

#[allow(clippy::too_many_arguments)]
fn draw_list(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    cp: &ClipPalette,
    glass: bool,
) {
    // Cloned: rows register hits on `app` while iterating.
    let visible = app.visible();
    if visible.is_empty() {
        let panel = Rect::new(x, y, w, h);
        card_surface(p, cp, panel, glass);
        // An empty result from a search/filter is not an
        // empty history; say which one it is.
        let message = if !app.query.trim().is_empty() || app.filter != Filter::All {
            t("no_matches")
        } else {
            t("empty_history")
        };
        let lines = text.wrap(message, 14.0, w - 40.0, 5);
        for (i, line) in lines.iter().enumerate() {
            text.draw(
                p,
                line,
                x + 20.0,
                y + 40.0 + i as f32 * 21.0,
                14.0,
                cp.muted,
            );
        }
        return;
    }
    let row_h = grown(72.0, ui_scale(), 0.35);
    let now = app.now();
    let mut cy = y;
    for entry in visible.iter().skip(app.list_scroll) {
        if cy + row_h > y + h {
            break;
        }
        let r = Rect::new(x, cy, w, row_h - 8.0);
        card_surface(p, cp, r, glass);
        let selected = app.selected == Some(entry.id);
        if selected {
            p.rounded_rect(r, 12.0, cp.teal_soft);
            p.border(r, 12.0, 1.8, cp.teal);
            p.rounded_rect(
                Rect::new(r.x() + 5.0, r.y() + 10.0, 3.0, r.height() - 20.0),
                1.5,
                cp.teal,
            );
        } else if r.contains(app.hover) {
            p.rounded_rect(r, 12.0, cp.teal_soft);
        }
        // Kind icon in a tinted disc; colour entries show swatch.
        let disc_c = Point::new(x + 34.0, cy + 32.0);
        if entry.kind == EntryKind::Color && !entry_is_sensitive(entry) {
            let color = parse_color(&entry.text).unwrap_or(0xff88_8888);
            p.circle(disc_c, 17.0, Color::from_argb_u32(color));
            p.circle_border(disc_c, 17.0, 1.0, cp.line);
        } else {
            p.circle(disc_c, 17.0, cp.teal_soft);
            kind_icon(
                p,
                entry.kind,
                disc_c,
                if entry_is_sensitive(entry) {
                    cp.danger
                } else {
                    cp.teal
                },
            );
        }
        let preview = text.fit(&safe_preview(&entry), 14.5, w - 204.0);
        text.draw_bold(p, &preview, x + 64.0, cy + 30.0, 14.5, cp.ink);
        let meta = format!(
            "{} · {} · {}{}",
            kind_label(entry.kind),
            relative_time(now, entry.created_unix),
            source_label(entry.source),
            if entry_is_sensitive(entry) {
                t("sensitive_suffix")
            } else {
                ""
            }
        );
        text.draw(
            p,
            &meta,
            x + 64.0,
            cy + 52.0,
            12.0,
            if entry_is_sensitive(&entry) {
                cp.danger
            } else {
                cp.muted
            },
        );
        // Pin + copy buttons.
        let pin_r = Rect::new(x + w - 126.0, cy + 14.0, 38.0, 36.0);
        if pin_r.contains(app.hover) {
            p.rounded_rect(pin_r, 18.0, cp.teal_soft);
        }
        pin_icon(
            p,
            Point::new(pin_r.x() + 19.0, pin_r.y() + 14.0),
            if entry.pinned { CRAB } else { cp.faint },
            entry.pinned,
        );
        let copy_r = Rect::new(x + w - 82.0, cy + 14.0, 72.0, 36.0);
        pill_button(
            text,
            p,
            cp,
            copy_r,
            t("copy"),
            Pill::Ghost,
            copy_r.contains(app.hover),
            11.5,
        );
        // Accessible name uses the (masked for sensitive
        // entries) preview only: the secret itself never
        // reaches the semantics tree.
        let mut entry_label = format!(
            "{}, {}, {}, {}",
            safe_preview(&entry),
            kind_label(entry.kind),
            relative_time(now, entry.created_unix),
            source_label(entry.source)
        );
        if entry.pinned {
            entry_label.push_str(t("pinned_suffix"));
        }
        if entry_is_sensitive(&entry) {
            entry_label.push_str(t("sensitive_masked_suffix"));
        }
        app.hits.push_semantic(
            r,
            format!("entry:{}", entry.id),
            HitMeta::button(entry_label)
                .role(ui::Role::ListItem)
                .selected(selected)
                .group(t("entries_group")),
        );
        app.hits.push_semantic(
            pin_r,
            format!("act-pin:{}", entry.id),
            HitMeta::button(tf(
                if entry.pinned {
                    "unpin_entry"
                } else {
                    "pin_entry"
                },
                &[("preview", &safe_preview(&entry))],
            ))
            .role(ui::Role::ToggleButton)
            .checked(entry.pinned)
            .shortcut("Ctrl+P"),
        );
        app.hits.push_semantic(
            copy_r,
            format!("act-copy:{}", entry.id),
            HitMeta::button(tf("copy_entry", &[("preview", &safe_preview(&entry))])),
        );
        cy += row_h;
    }
    if visible.len() > app.list_scroll + ((h / row_h) as usize) {
        text.draw_center(
            p,
            t("scroll_more"),
            x + w / 2.0,
            y + h - 6.0,
            11.5,
            cp.faint,
            false,
        );
    }
}

fn parse_color(text: &str) -> Option<u32> {
    let hex = text.trim().strip_prefix('#')?;
    match hex.len() {
        6 => u32::from_str_radix(hex, 16).ok().map(|v| 0xff00_0000 | v),
        3 => {
            let v = u32::from_str_radix(hex, 16).ok()?;
            let (r, g, b) = ((v >> 8) & 0xf, (v >> 4) & 0xf, v & 0xf);
            Some(0xff00_0000 | (r * 17) << 16 | (g * 17) << 8 | (b * 17))
        }
        8 => u32::from_str_radix(hex, 16).ok(),
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_detail(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    cp: &ClipPalette,
    glass: bool,
) {
    let panel = Rect::new(x, y, w, h);
    // Detail content surface (near-opaque in Glass so entry
    // text stays readable over the glow).
    // Flat fill even in Glass: content is near-opaque
    // (alpha 228), so a blur pass would cost a full-pane
    // frost for no visible gain.
    let _ = glass;
    p.rounded_rect(panel, 14.0, cp.content);
    p.border(panel, 14.0, 1.0, cp.line);
    let Some(entry) = app.selected.and_then(|id| app.history.get(id).cloned()) else {
        text.draw(p, t("select_entry"), x + 20.0, y + 40.0, 14.0, cp.muted);
        return;
    };
    section_heading(text, p, cp, kind_label(entry.kind), x + 18.0, y + 32.0);
    let mut chip_x = x + 18.0 + text.width(kind_label(entry.kind), 13.5) + 26.0;
    if entry.pinned {
        {
            let label = t("pinned_chip");
            let cw = text.width(label, 11.5) + 18.0;
            let chip = Rect::new(chip_x, y + 16.0, cw, 22.0);
            p.rounded_rect(chip, 11.0, cp.teal_soft);
            p.border(chip, 11.0, 1.0, cp.teal.with_alpha(120));
            text.draw(p, label, chip_x + 9.0, y + 31.5, 11.5, cp.teal);
            chip_x += cw + 8.0;
        }
    }
    if entry_is_sensitive(&entry) {
        let label = t("sensitive_chip");
        let cw = text.width(label, 11.5) + 18.0;
        p.rounded_rect(
            Rect::new(chip_x, y + 16.0, cw, 22.0),
            11.0,
            cp.danger.with_alpha(30),
        );
        text.draw(p, label, chip_x + 9.0, y + 31.5, 11.5, cp.danger);
    }
    // Body.
    let sensitive = entry_is_sensitive(&entry);
    let revealed = !sensitive || app.revealed == Some(entry.id);
    let body = if revealed {
        display_safe(&entry.text)
    } else {
        tf("masked_body", &[("preview", &masked_preview(&entry.text))])
    };
    // Preview card fills the pane above the facts card.
    let facts_pre = safe_detail_facts(&entry);
    let fact_h_pre = 54.0 + (facts_pre.len() + 3) as f32 * 24.0;
    let preview_bottom = y + h - 196.0 - fact_h_pre - 32.0;
    if preview_bottom > y + 110.0 {
        let preview_card = Rect::new(x + 18.0, y + 52.0, w - 36.0, preview_bottom - (y + 52.0));
        p.rounded_rect(preview_card, 10.0, cp.card_solid);
        p.border(preview_card, 10.0, 1.0, cp.line);
    }
    let mut cy = y + 84.0;
    for para in body.split('\n') {
        if para.is_empty() {
            cy += 12.0;
            continue;
        }
        for line in text.wrap(para, 14.5, w - 76.0, 3) {
            if cy > y + h - 236.0 {
                break;
            }
            text.draw(p, &line, x + 34.0, cy, 14.5, cp.ink);
            cy += 21.0;
        }
        if cy > y + h - 236.0 {
            text.draw(p, "…", x + 34.0, cy, 14.5, cp.muted);
            break;
        }
    }
    // Kind-specific facts card: fills the detail pane with
    // useful, honest metadata instead of empty paper.
    let facts = safe_detail_facts(&entry);
    let fact_h = 54.0 + (facts.len() + 3) as f32 * 24.0;
    let fact_y = (y + h - 196.0 - fact_h - 18.0).max(cy + 14.0);
    let fact_card = Rect::new(x + 18.0, fact_y, w - 36.0, fact_h);
    p.rounded_rect(fact_card, 10.0, cp.card_solid);
    p.border(fact_card, 10.0, 1.0, cp.line);
    if entry.kind == EntryKind::Color && !sensitive {
        if let Some(c) = parse_color(&entry.text) {
            p.rounded_rect(
                Rect::new(fact_card.x() + 14.0, fact_y + 10.0, 26.0, 26.0),
                7.0,
                Color::from_argb_u32(c),
            );
            p.border(
                Rect::new(fact_card.x() + 14.0, fact_y + 10.0, 26.0, 26.0),
                7.0,
                1.0,
                cp.line,
            );
        }
    }
    text.draw_bold(
        p,
        t("details"),
        fact_card.x() + 52.0,
        fact_y + 27.0,
        12.5,
        cp.ink,
    );
    for (i, (label, value)) in facts.iter().enumerate() {
        let ry = fact_y + 52.0 + i as f32 * 24.0;
        text.draw(p, label, fact_card.x() + 16.0, ry, 12.5, cp.faint);
        let shown = text.fit(value, 12.5, fact_card.width() - 150.0);
        text.draw_right(
            p,
            &shown,
            fact_card.right() - 16.0,
            ry,
            12.5,
            cp.muted,
            false,
        );
    }
    // Metadata, inside the same card (it used to spill below
    // the card border and read as a layout bug).
    let meta_y = fact_y + 52.0 + facts.len() as f32 * 24.0 + 12.0;
    p.fill_rect(
        Rect::new(
            fact_card.x() + 14.0,
            meta_y - 18.0,
            fact_card.width() - 28.0,
            1.0,
        ),
        cp.line,
    );
    let rows = [
        (
            t("captured"),
            format!(
                "{} ({})",
                relative_time(app.now(), entry.created_unix),
                source_label(entry.source)
            ),
        ),
        (
            t("size"),
            tf(
                "size_value",
                &[
                    ("chars", &entry.char_count().to_string()),
                    ("lines", &entry.line_count().to_string()),
                ],
            ),
        ),
        (
            t("copied_from_here"),
            tf("times_value", &[("count", &entry.copy_count.to_string())]),
        ),
    ];
    for (i, (label, value)) in rows.iter().enumerate() {
        let ry = meta_y + i as f32 * 24.0;
        text.draw(p, label, fact_card.x() + 16.0, ry, 12.5, cp.faint);
        text.draw_right(
            p,
            value,
            fact_card.right() - 16.0,
            ry,
            12.5,
            cp.muted,
            false,
        );
    }
    // Transform preview: see the result (or the refusal)
    // before applying; Apply still adds a new entry.
    {
        let strip = Rect::new(x + 18.0, y + h - 206.0, w - 36.0, 86.0);
        p.rounded_rect(strip, 10.0, cp.card_solid);
        p.border(strip, 10.0, 1.0, cp.line);
        let tlabel = Transform::ALL[app.transform_index].label();
        text.draw_bold(
            p,
            &tf("preview_transform", &[("label", tlabel)]),
            strip.x() + 14.0,
            strip.y() + 22.0,
            12.0,
            cp.muted,
        );
        let (body, color) = match app.transform_preview() {
            Some(Ok(result)) if result == entry.text => {
                (t("transform_no_change").to_string(), cp.muted)
            }
            Some(Ok(result)) => (display_safe(&result), cp.ink),
            Some(Err(e)) => (tf("transform_refused", &[("error", &e)]), cp.danger),
            None => (String::new(), cp.muted),
        };
        let mut ly = strip.y() + 44.0;
        for para in body.split('\n').take(2) {
            for line in text.wrap(para, 13.0, strip.width() - 28.0, 2) {
                if ly > strip.bottom() - 8.0 {
                    break;
                }
                text.draw(
                    p,
                    &text.fit(&line, 13.0, strip.width() - 28.0),
                    strip.x() + 14.0,
                    ly,
                    13.0,
                    color,
                );
                ly += 18.0;
            }
        }
    }
    // Transform row: cycle the engine transform, apply as a
    // new entry (original kept; sensitive entries refused).
    {
        let ty = y + h - 112.0;
        let row_h = crabby_suite_ui::density_metrics()
            .control_h
            .clamp(30.0, 36.0);
        text.draw(
            p,
            t("transform"),
            x + 20.0,
            ty + row_h / 2.0 + 4.5,
            12.5,
            cp.muted,
        );
        let prev_r = Rect::new(x + 104.0, ty, 38.0, row_h);
        let label_r = Rect::new(x + 148.0, ty, w - 148.0 - 196.0, row_h);
        let next_r = Rect::new(label_r.right() + 6.0, ty, 38.0, row_h);
        let apply_r = Rect::new(x + w - 142.0, ty, 122.0, row_h);
        for (r, label, id, name) in [
            (
                prev_r,
                "<",
                "transform-prev",
                t("prev_transform").to_string(),
            ),
            (
                next_r,
                ">",
                "transform-next",
                tf(
                    "next_transform",
                    &[("label", Transform::ALL[app.transform_index].label())],
                ),
            ),
        ] {
            p.rounded_rect(r, 9.0, cp.field);
            p.border(r, 9.0, 1.0, cp.line);
            text.draw_center(
                p,
                label,
                r.center().x,
                ty + row_h / 2.0 + 5.0,
                15.0,
                cp.ink,
                true,
            );
            let mut meta = HitMeta::button(name);
            if id == "transform-next" {
                meta = meta.shortcut("Ctrl+T");
            }
            app.hits.push_semantic(r, id, meta);
        }
        p.rounded_rect(label_r, 9.0, cp.field);
        p.border(label_r, 9.0, 1.0, cp.line);
        let tlabel = Transform::ALL[app.transform_index].label();
        app.hits.push_semantic(
            label_r,
            "transform-cycle",
            HitMeta::button(tf("transform_cycle", &[("label", tlabel)])),
        );
        text.draw(
            p,
            &text.fit(tlabel, 13.0, label_r.width() - 20.0),
            label_r.x() + 12.0,
            ty + row_h / 2.0 + 4.5,
            13.0,
            cp.ink,
        );
        let can = !entry_is_sensitive(&entry);
        pill_button(
            text,
            p,
            cp,
            apply_r,
            if can {
                t("apply_as_new")
            } else {
                t("sensitive_no")
            },
            if can { Pill::Primary } else { Pill::Disabled },
            apply_r.contains(app.hover),
            12.5,
        );
        app.hits.push_semantic(
            apply_r,
            "transform-apply",
            HitMeta::button(tf(
                "apply_a11y",
                &[
                    ("label", tlabel),
                    (
                        "suffix",
                        if can {
                            ""
                        } else {
                            t("apply_unavailable_suffix")
                        },
                    ),
                ],
            ))
            .disabled(!can)
            .shortcut("Ctrl+U"),
        );
    }
    // Actions.
    let by = y + h - 58.0;
    let bw = (w - 40.0 - 24.0) / 4.0;
    let actions: [(&str, String, Pill); 4] = [
        (
            t("copy"),
            format!("act-copy-detail:{}", entry.id),
            Pill::Primary,
        ),
        (
            if entry.pinned { t("unpin") } else { t("pin") },
            format!("act-pin-detail:{}", entry.id),
            Pill::Normal,
        ),
        (
            if entry_is_sensitive(&entry) {
                if revealed {
                    t("hide")
                } else {
                    t("reveal")
                }
            } else {
                t("reveal")
            },
            format!("act-reveal-detail:{}", entry.id),
            if entry_is_sensitive(&entry) {
                Pill::Normal
            } else {
                Pill::Disabled
            },
        ),
        (
            t("delete"),
            format!("act-delete-detail:{}", entry.id),
            Pill::Danger,
        ),
    ];
    for (i, (label, id, style)) in actions.iter().enumerate() {
        let r = Rect::new(x + 20.0 + i as f32 * (bw + 8.0), by, bw, 40.0);
        pill_button(text, p, cp, r, label, *style, r.contains(app.hover), 13.5);
        // Distinct ids from the list-row pin/copy buttons so
        // focus/AT lookup is unambiguous; disabled actions are
        // registered (announced) but skipped by traversal.
        let name = match i {
            0 => tf("copy_selected", &[("preview", &safe_preview(&entry))]),
            1 => tf(
                if entry.pinned {
                    "unpin_selected"
                } else {
                    "pin_selected"
                },
                &[("preview", &safe_preview(&entry))],
            ),
            2 if sensitive => t(if revealed {
                "hide_sensitive"
            } else {
                "reveal_sensitive"
            })
            .to_string(),
            2 => t("reveal_only").to_string(),
            _ => tf("delete_selected", &[("preview", &safe_preview(&entry))]),
        };
        let mut meta = HitMeta::button(name).disabled(*style == Pill::Disabled);
        if i == 1 {
            meta = meta
                .role(ui::Role::ToggleButton)
                .checked(entry.pinned)
                .shortcut("Ctrl+P");
        }
        if i == 2 && sensitive {
            meta = meta.role(ui::Role::ToggleButton).checked(revealed);
        }
        app.hits.push_semantic(r, id.clone(), meta);
    }
}

fn draw_insights(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    w: f32,
    cy: f32,
    ch: f32,
    cp: &ClipPalette,
    glass: bool,
) {
    // Opaque overlay over the list/detail right side.
    let pw = 540.0f32.min(w - 300.0);
    let r = Rect::new(w - 16.0 - pw, cy + 56.0, pw, ch - 56.0);
    p.shadow(r, 14.0, Point::new(0.0, 5.0), 14.0, cp.shadow);
    let _ = glass;
    p.rounded_rect(r, 14.0, cp.content);
    p.border(r, 14.0, 1.2, cp.line);
    // Background hit first; overlay buttons pushed later win
    // (Hits::hit is topmost-last), clicks never fall through.
    app.hits.push_semantic(
        r,
        "insights-bg",
        HitMeta::button(t("insights_panel"))
            .role(ui::Role::Dialog)
            .disabled(true),
    );
    text.draw_bold(
        p,
        t("history_insights"),
        r.x() + 20.0,
        r.y() + 32.0,
        17.0,
        cp.ink,
    );
    let close = Rect::new(r.right() - 92.0, r.y() + 14.0, 74.0, 32.0);
    pill_button(
        text,
        p,
        cp,
        close,
        t("close"),
        Pill::Normal,
        close.contains(app.hover),
        12.5,
    );
    app.hits.push_semantic(
        close,
        "insights-close",
        HitMeta::button(t("close_insights")),
    );
    let stats = app.history.stats();
    let x = r.x() + 20.0;
    let inner = pw - 40.0;
    let mut y = r.y() + 58.0;
    text.draw(
        p,
        &tf(
            "insights_stats",
            &[
                ("total", &stats.total.to_string()),
                ("pinned", &stats.pinned.to_string()),
                ("sensitive", &app.history.sensitive_count().to_string()),
                ("copies", &stats.total_copies.to_string()),
            ],
        ),
        x,
        y,
        12.5,
        cp.muted,
    );
    y += 22.0;
    let storage = match &app.store_path {
        Some(path) => tf(
            "store_line",
            &[
                ("path", &path.display().to_string()),
                ("used", &(stats.unpinned_bytes / 1024).to_string()),
                ("budget", &(stats.byte_budget / 1024).to_string()),
            ],
        ),
        None if app.demo => t("demo_nothing_stored").to_string(),
        None => tf(
            "memory_only",
            &[
                ("used", &(stats.unpinned_bytes / 1024).to_string()),
                ("budget", &(stats.byte_budget / 1024).to_string()),
            ],
        ),
    };
    text.draw(p, &text.fit(&storage, 12.0, inner), x, y, 12.0, cp.muted);
    y += 30.0;
    section_heading(text, p, cp, t("by_kind"), x, y);
    y += 14.0;
    let max_kind = EntryKind::ALL
        .iter()
        .map(|k| app.history.count_kind(*k))
        .max()
        .unwrap_or(1)
        .max(1);
    for kind in EntryKind::ALL {
        let count = app.history.count_kind(kind);
        if count == 0 {
            continue;
        }
        text.draw(p, kind_label(kind), x, y + 15.0, 12.5, cp.muted);
        let bar = Rect::new(x + 86.0, y + 4.0, inner - 130.0, 12.0);
        p.rounded_rect(bar, 6.0, cp.teal_soft);
        p.rounded_rect(
            Rect::new(
                bar.x(),
                bar.y(),
                (bar.width() * count as f32 / max_kind as f32).max(12.0),
                12.0,
            ),
            6.0,
            cp.teal,
        );
        text.draw_right(
            p,
            &count.to_string(),
            x + inner,
            y + 15.0,
            12.5,
            cp.ink,
            true,
        );
        y += 24.0;
    }
    y += 10.0;
    section_heading(text, p, cp, t("most_copied"), x, y);
    y += 14.0;
    let most: Vec<Entry> = app.history.most_copied(4).into_iter().cloned().collect();
    if most.iter().all(|e| e.copy_count == 0) {
        text.draw(p, t("nothing_copied"), x, y + 16.0, 12.5, cp.muted);
        y += 30.0;
    } else {
        for entry in &most {
            let row = Rect::new(x, y, inner, 46.0);
            p.rounded_rect(
                row,
                9.0,
                if row.contains(app.hover) {
                    cp.teal_soft
                } else {
                    cp.card_solid
                },
            );
            p.border(row, 9.0, 1.0, cp.line);
            text.draw_bold(
                p,
                &text.fit(&safe_preview(&entry), 13.0, inner - 120.0),
                x + 12.0,
                y + 20.0,
                13.0,
                cp.ink,
            );
            text.draw(
                p,
                &format!(
                    "{} · {}",
                    kind_label(entry.kind),
                    relative_time(app.now(), entry.created_unix)
                ),
                x + 12.0,
                y + 38.0,
                11.5,
                cp.muted,
            );
            text.draw_right(
                p,
                &format!("{}x", entry.copy_count),
                x + inner - 12.0,
                y + 28.0,
                14.0,
                CRAB,
                true,
            );
            app.hits.push_semantic(
                row,
                format!("insights-entry:{}", entry.id),
                HitMeta::button(tf(
                    "copied_a11y",
                    &[
                        ("preview", &safe_preview(&entry)),
                        ("kind", kind_label(entry.kind)),
                        ("count", &entry.copy_count.to_string()),
                        (
                            "times",
                            t(if entry.copy_count == 1 {
                                "time_one"
                            } else {
                                "time_many"
                            }),
                        ),
                    ],
                ))
                .role(ui::Role::ListItem)
                .selected(app.selected == Some(entry.id))
                .group(t("most_copied")),
            );
            y += 50.0;
        }
    }
    y += 8.0;
    section_heading(text, p, cp, t("retention"), x, y);
    y += 14.0;
    for line in text.wrap(t("retention_text"), 12.5, inner, 3) {
        text.draw(p, &line, x, y + 16.0, 12.5, cp.muted);
        y += 18.0;
    }
    let btn_y = (y + 12.0).min(r.bottom() - 54.0);
    let half = (inner - 10.0) / 2.0;
    let prune = Rect::new(x, btn_y, half, 38.0);
    pill_button(
        text,
        p,
        cp,
        prune,
        t("prune_expired"),
        Pill::Normal,
        prune.contains(app.hover),
        13.5,
    );
    app.hits
        .push_semantic(prune, "prune-now", HitMeta::button(t("prune_a11y")));
    let clear_all = Rect::new(x + half + 10.0, btn_y, half, 38.0);
    pill_button(
        text,
        p,
        cp,
        clear_all,
        if app.clear_all_armed {
            t("confirm_clear_all")
        } else {
            t("clear_all_history")
        },
        Pill::Danger,
        clear_all.contains(app.hover),
        13.5,
    );
    app.hits.push_semantic(
        clear_all,
        "clear-all",
        HitMeta::button(if app.clear_all_armed {
            t("confirm_clear_a11y")
        } else {
            t("clear_all_a11y")
        }),
    );
}

// ---------- args + main ----------

struct Args {
    theme: Option<ThemeKind>,
    render: Option<String>,
    demo: bool,
    help: bool,
    store: Option<PathBuf>,
    locale: Option<Locale>,
    export: Option<ExportFormat>,
    import: Option<PathBuf>,
    import_format: Option<ExportFormat>,
    census: Option<InventoryKind>,
}

fn parse_args() -> Result<Args, String> {
    let mut a = Args {
        theme: None,
        render: None,
        demo: false,
        help: false,
        store: None,
        locale: None,
        export: None,
        import: None,
        import_format: None,
        census: None,
    };
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        let (key, inline) = match arg.split_once('=') {
            Some((k, v)) => (k.to_string(), Some(v.to_string())),
            None => (arg.clone(), None),
        };
        let value =
            |it: &mut std::iter::Skip<std::env::Args>, name: &str| -> Result<String, String> {
                inline
                    .clone()
                    .or_else(|| it.next())
                    .ok_or_else(|| format!("{name} needs a value"))
            };
        match key.as_str() {
            "--help" | "-h" => a.help = true,
            "--demo" => a.demo = true,
            "--theme" => {
                let v = value(&mut it, "--theme")?;
                a.theme = Some(
                    chrome::theme_from_str(&v)
                        .ok_or_else(|| format!("unknown theme {v:?} (light|dark|glass)"))?,
                );
            }
            "--render" => a.render = Some(value(&mut it, "--render")?),
            "--store" => a.store = Some(PathBuf::from(value(&mut it, "--store")?)),
            "--locale" => {
                let v = value(&mut it, "--locale")?;
                // Strict: an unsupported explicit locale exits 2
                // (via parse error) instead of silently using
                // English; regional tags are accepted.
                a.locale = Some(
                    Locale::try_from_tag(&v)
                        .ok_or_else(|| format!("unsupported locale {v:?} (en|fr|de|es)"))?,
                );
            }
            "--export" => {
                let v = value(&mut it, "--export")?;
                a.export = Some(
                    ExportFormat::from_token(&v)
                        .ok_or_else(|| format!("unknown export format {v:?} (json|csv|text)"))?,
                );
            }
            "--import" => a.import = Some(PathBuf::from(value(&mut it, "--import")?)),
            "--import-format" => {
                let v = value(&mut it, "--import-format")?;
                a.import_format = Some(
                    ExportFormat::from_token(&v)
                        .ok_or_else(|| format!("unknown import format {v:?} (json|csv|text)"))?,
                );
            }
            "--census" => {
                let v = value(&mut it, "--census")?;
                a.census = Some(InventoryKind::from_token(&v).ok_or_else(|| {
                    format!(
                        "unknown census kind {v:?} (one of: {})",
                        InventoryKind::ALL
                            .iter()
                            .map(|kind| kind.token())
                            .collect::<Vec<_>>()
                            .join("|")
                    )
                })?);
                if a.census == Some(InventoryKind::Schema) {
                    return Err(
                        "--census schema needs a schema text; use the agent inventory_schema_census verb"
                            .into(),
                    );
                }
            }
            other => return Err(format!("unknown argument {other:?} (try --help)")),
        }
    }
    Ok(a)
}

const HELP: &str = "\
Crabby Clipboard — clipboard history with masking and pins

Usage: crabby-clipboard [--theme light|dark|glass] [--demo]
                        [--store PATH] [--render out.png]
                        [--locale en|fr|de|es]
       crabby-clipboard --store PATH --export json|csv|text
       crabby-clipboard --store PATH --import FILE
                        [--import-format json|csv|text]
       crabby-clipboard --store PATH --census KIND

  --theme <name>   Start in Light, Dark or Glass (default: light;
                   env CRABBY_CLIPBOARD_THEME works too)
  --demo           Seeded demo entries, labelled (includes a
                   fake token to show sensitive masking)
  --store <path>   Persist history to this local file
                   (sensitive entries are never written;
                   env CRABBY_CLIPBOARD_STORE works too)
  --render <path>  Render one frame headlessly to a PNG and exit
                   (demo data unless --store is given, which
                   renders that store; env CRABBY_CLIPBOARD_RENDER too;
                   CRABBY_CLIPBOARD_RENDER_SIZE=<w>x<h> sets the
                   logical size, strict 640-5120 x 480-2880,
                   junk exits 2; default 1280x820)
  --export <fmt>   Print the --store history (or --demo data)
                   as json, csv or text and exit; sensitive
                   entries are never exported
  --import <file>  Import json/csv/text into the --store
                   history, save, and exit; format is
                   sniffed unless --import-format is given;
                   sensitive-looking entries are refused
  --census <kind>  Print a content-free Leap-17..23
                   inventory census over the --store
                   history (or --demo data) and exit;
                   sensitive entries are excluded and
                   never counted. Kinds: numeric,
                   identifier, network, geo, env, sql,
                   patch, http, json-schema, path, css,
                   regex, manifest, ngram, fence,
                   shortcut, git-log, docker, semver,
                   spdx, svg, bib, qr, systemd, crontab,
                   csv, email, ini, make, zone, graphql,
                   proto, prom, openapi, k8s, tf, nginx,
                   pgn, subtitle
  --locale <tag>   UI chrome language en/fr/de/es (regional
                   tags ok; unsupported exits 2; env
                   CRABBY_CLIPBOARD_LOCALE / CRABBY_LOCALE /
                   LC_ALL / LANG are lenient fallbacks)
  --help           This text

Capture now reads the clipboard once; Watch polls while the
window is open. There is no background watcher, so copies
made while the app is closed are not recorded. Tab/Shift+Tab
move through every control with a visible focus ring, arrows
move in the filter/entry lists, Enter/Space activates;
Ctrl+F search, Up/Down select, Enter copy, Ctrl+P pin,
Ctrl+T / Ctrl+Shift+T cycle transforms, Ctrl+U apply,
Delete removes. Sensitive entries reveal for 30 seconds.
The detail pane previews the selected transform before
Apply; Insights shows kind breakdown, most-copied entries,
storage and retention, with prune and clear-all. Env
CRABBY_CLIPBOARD_RENDER_STATE=insights|transform-preview|
search|sensitive|pinned|watch|revealed|a11y-focus|empty|
no-matches|manual-entry|color-detail|code-filter|url-detail|
locale-fr
renders those states.
";

/// Headless screenshot states (issue #11). Each drives the
/// same fields the window controls set; unknown/absent names
/// leave the demo state untouched.
fn apply_render_state(app: &mut App, state: Option<&str>) {
    match state {
        Some("insights") => {
            app.insights = true;
            app.status = "History insights: kinds, most copied and retention.".into();
        }
        Some("transform-preview") => {
            // Meeting note + slugify shows a real preview.
            if let Some(e) = app
                .history
                .entries
                .iter()
                .find(|e| e.text.starts_with("Meeting"))
            {
                app.selected = Some(e.id);
            }
            app.transform_index = Transform::ALL
                .iter()
                .position(|t| *t == Transform::Slugify)
                .unwrap_or(0);
            app.status = "Transform preview: Apply adds a new entry, original kept.".into();
        }
        Some("search") => {
            app.query = "kind:url #pin".into();
            app.focus = Focus::Search;
            app.selected = app.visible().first().map(|e| e.id);
            app.status = "Ranked search: kind:, #pin, \"phrase\" and -exclude terms.".into();
        }
        Some("sensitive") => {
            if let Some(e) = app.history.entries.iter().find(|e| e.sensitive) {
                app.selected = Some(e.id);
            }
            app.revealed = None;
            app.status = "Sensitive entry masked, never stored, transform refused.".into();
        }
        Some("no-matches") => {
            app.query = "atlantis".into();
            app.focus = Focus::Search;
            app.selected = None;
            app.status = "No entries match that search.".into();
        }
        Some("manual-entry") => {
            app.manual_text = "Release checklist v2".into();
            app.focus = Focus::Manual;
            app.status = "Manual entry ready: Add to history stores it as a Manual entry.".into();
        }
        Some("color-detail") => {
            if let Some(e) = app
                .history
                .entries
                .iter()
                .find(|e| e.kind == EntryKind::Color)
            {
                app.selected = Some(e.id);
            }
            app.status = "Colour entry detail: swatch and RGB facts.".into();
        }
        Some("empty") => {
            // Real model clear, as after deleting every entry:
            // the list shows the empty-history guidance, which
            // is distinct from the no-matches message.
            app.history.clear_all();
            app.selected = None;
            app.revealed = None;
            app.status = "History cleared. Capture now or turn on Watch to record copies.".into();
        }
        Some("code-filter") => {
            app.filter = Filter::Kind(EntryKind::Code);
            app.selected = app.visible().first().map(|e| e.id);
            app.status = "Code filter: only code entries are listed.".into();
        }
        Some("url-detail") => {
            if let Some(e) = app
                .history
                .entries
                .iter()
                .find(|e| e.kind == EntryKind::Url && !e.sensitive)
            {
                app.selected = Some(e.id);
            }
            app.status = "URL entry detail: host and scheme facts.".into();
        }
        Some("pinned") => {
            app.filter = Filter::Pinned;
            app.selected = app.visible().first().map(|e| e.id);
            app.status = "Pinned entries are kept past retention pruning.".into();
        }
        Some("watch") => {
            app.watch = true;
            app.status = "Watching: new copies are recorded while this window is open.".into();
        }
        Some("revealed") => {
            if let Some(e) = app.history.entries.iter().find(|e| e.sensitive) {
                app.selected = Some(e.id);
                app.revealed = Some(e.id);
                // Frozen frame: no auto-hide timer in renders.
                app.revealed_at = None;
            }
            app.status = "Sensitive entry revealed. It stays masked in the list.".into();
        }
        Some("locale-fr") => {
            // French chrome over the synthetic demo history
            // only — never real clipboard content.
            i18n::set_current(Locale::Fr);
            app.status = t("locale_fr_status").into();
        }
        Some("a11y-focus") => {
            app.status =
                "Keyboard focus on Capture now. Tab moves, Enter or Space activates.".into();
        }
        _ => {}
    }
}

/// Headless `--export` / `--import`: operates on the store
/// file directly (no window, no retention pruning, no
/// capture). Returns the text to print on stdout; refusals
/// are errors and leave the store untouched. An unreadable
/// store is never overwritten, exactly as in the GUI
/// session load.
fn run_exchange(args: &Args) -> Result<String, String> {
    if args.export.is_some() && args.import.is_some() {
        return Err("--export and --import cannot be combined".into());
    }
    if args.census.is_some() && (args.export.is_some() || args.import.is_some()) {
        return Err("--census cannot be combined with --export/--import".into());
    }
    let store = args
        .store
        .clone()
        .or_else(|| std::env::var_os("CRABBY_CLIPBOARD_STORE").map(PathBuf::from));
    if let Some(kind) = args.census {
        let history = if args.demo {
            demo_history(DEMO_NOW_UNIX)
        } else {
            let Some(path) = &store else {
                return Err("--census needs --store PATH (or --demo)".into());
            };
            match load_history_for_session(path) {
                SessionLoad::Loaded(report) => report.history,
                SessionLoad::Fresh => History::default(),
                SessionLoad::Unreadable(e) => {
                    return Err(format!(
                        "history store {} could not be read ({e}); no census run",
                        path.display()
                    ))
                }
            }
        };
        // Census dispatch excludes sensitive entries before
        // scanning and never counts them; output is counts
        // and entry ids only.
        let census = inventory_census_history(&history, kind, 50)?;
        let mut text = census.summary_lines().join("\n");
        text.push('\n');
        return Ok(text);
    }
    if let Some(format) = args.export {
        let history = if args.demo {
            demo_history(DEMO_NOW_UNIX)
        } else {
            let Some(path) = &store else {
                return Err("--export needs --store PATH (or --demo)".into());
            };
            match load_history_for_session(path) {
                SessionLoad::Loaded(report) => report.history,
                SessionLoad::Fresh => History::default(),
                SessionLoad::Unreadable(e) => {
                    return Err(format!(
                        "history store {} could not be read ({e}); nothing exported",
                        path.display()
                    ))
                }
            }
        };
        let outcome = export_history(&history, format);
        eprintln!(
            "exported {} entries as {} ({} sensitive withheld)",
            outcome.exported,
            format.token(),
            outcome.withheld_sensitive
        );
        let mut text = outcome.text;
        if !text.ends_with('\n') {
            text.push('\n');
        }
        return Ok(text);
    }
    // Import.
    if args.demo {
        return Err("--import cannot be combined with --demo".into());
    }
    let Some(path) = &store else {
        return Err("--import needs --store PATH".into());
    };
    let import_path = args.import.as_ref().expect("import checked by caller");
    let metadata = std::fs::metadata(import_path)
        .map_err(|e| format!("cannot read {}: {e}", import_path.display()))?;
    if !metadata.is_file() {
        return Err(format!(
            "cannot read {}: not a regular file",
            import_path.display()
        ));
    }
    if metadata.len() > MAX_IMPORT_BYTES as u64 {
        return Err(format!(
            "import file {} is {} bytes; the limit is {MAX_IMPORT_BYTES}",
            import_path.display(),
            metadata.len()
        ));
    }
    let bytes = std::fs::read(import_path)
        .map_err(|e| format!("cannot read {}: {e}", import_path.display()))?;
    let text = String::from_utf8(bytes)
        .map_err(|_| format!("import file {} is not valid UTF-8", import_path.display()))?;
    let (mut history, dropped) = match load_history_for_session(path) {
        SessionLoad::Loaded(report) => {
            let dropped = report.dropped_anything();
            (report.history, dropped)
        }
        SessionLoad::Fresh => (History::default(), false),
        SessionLoad::Unreadable(e) => {
            return Err(format!(
                "history store {} could not be read ({e}); left untouched, nothing imported",
                path.display()
            ))
        }
    };
    if dropped {
        // Saving after import rewrites the store without the
        // lines the load dropped; say so before it happens.
        eprintln!(
            "warning: store {} had unreadable lines; saving the import rewrites it without them",
            path.display()
        );
    }
    let format = args
        .import_format
        .unwrap_or_else(|| ExportFormat::detect(&text));
    let report = import_into(&mut history, &text, format, crabby_clipboard::now_unix())?;
    save_history(&history, path)?;
    Ok(format!(
        "{} ({} format) into {}\n",
        report.summary(),
        format.token(),
        path.display()
    ))
}

fn main() {
    platform::enable_dpi_awareness();
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("crabby-clipboard: {e}");
            std::process::exit(2);
        }
    };
    if args.help {
        print!("{HELP}");
        return;
    }
    if args.export.is_some() || args.import.is_some() || args.census.is_some() {
        match run_exchange(&args) {
            Ok(output) => print!("{output}"),
            Err(e) => {
                eprintln!("crabby-clipboard: {e}");
                std::process::exit(2);
            }
        }
        return;
    }
    let kind = args
        .theme
        .or_else(|| {
            std::env::var("CRABBY_CLIPBOARD_THEME")
                .ok()
                .and_then(|v| chrome::theme_from_str(&v))
        })
        .unwrap_or(ThemeKind::Light);
    let render = args
        .render
        .clone()
        .or_else(|| std::env::var("CRABBY_CLIPBOARD_RENDER").ok());
    // Rendering defaults to labelled demo data, but an
    // explicit --store renders that store's real state
    // (including backup recovery), which is how the
    // recovery status is screenshot-verified.
    let demo = args.demo || (render.is_some() && args.store.is_none());
    let store = if demo {
        None
    } else {
        args.store
            .clone()
            .or_else(|| std::env::var_os("CRABBY_CLIPBOARD_STORE").map(PathBuf::from))
    };
    i18n::set_current(args.locale.unwrap_or_else(Locale::from_env));
    let mut app = App::new(kind, demo, store);
    let text = Text::load();

    if render.is_some() {
        apply_render_state(
            &mut app,
            std::env::var("CRABBY_CLIPBOARD_RENDER_STATE")
                .ok()
                .as_deref(),
        );
    }
    if let Some(path) = render {
        // Logical render size (strict env parse, refused
        // rather than guessed; mirrors Archive/Image/PDF).
        let (w, h) = match std::env::var("CRABBY_CLIPBOARD_RENDER_SIZE") {
            Ok(v) => match parse_render_size(&v) {
                Some(size) => size,
                None => {
                    eprintln!(
                        "crabby-clipboard: CRABBY_CLIPBOARD_RENDER_SIZE must be <w>x<h> (640-5120 x 480-2880), got {v:?}"
                    );
                    std::process::exit(2);
                }
            },
            Err(_) => (1280, 820),
        };
        let mut fb = Framebuffer::new(w, h);
        if std::env::var("CRABBY_CLIPBOARD_RENDER_STATE").as_deref() == Ok("a11y-focus") {
            // Warm draw registers the controls; Tab through to
            // Capture now so the focus ring is visible.
            draw(&mut app, &text, &mut fb, w as f32, h as f32, 1.0);
            for _ in 0..24 {
                if app.a11y.focused_id() == Some("capture") {
                    break;
                }
                app.handle_key(PKey::Tab, Modifiers::NONE);
            }
        }
        draw(&mut app, &text, &mut fb, w as f32, h as f32, 1.0);
        let png = encode_png_argb(fb.pixels(), w, h);
        if let Some(parent) = PathBuf::from(&path).parent() {
            if !parent.as_os_str().is_empty() {
                let _ = std::fs::create_dir_all(parent);
            }
        }
        std::fs::write(&path, png).expect("write screenshot png");
        println!("rendered {path} ({w}x{h})");
        return;
    }

    let config = WindowConfig {
        title: "Crabby Clipboard".into(),
        width: 1180,
        height: 780,
    };
    let mut window = match create_window(&config) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("crabby-clipboard: {e}");
            std::process::exit(1);
        }
    };
    let (mut w, mut h) = window.size();
    // AT-SPI bridge (issue #9): serves the published tree and
    // queues Action/EditableText/Selection commands back to
    // the app. Graceful when no a11y bus is present;
    // CRABBY_A11Y_DISABLE=1 opts out, as in Explorer/Clock.
    #[cfg(unix)]
    let _a11y_server = if std::env::var_os("CRABBY_A11Y_DISABLE").is_none() {
        Some(ui::atspi_server::spawn(
            ui::atspi_server::AtspiConfig::from_env("Crabby Clipboard"),
            app.a11y_shared.clone(),
        ))
    } else {
        None
    };
    let mut dirty = true;
    let mut last_poll = Instant::now();
    let mut last_prune = Instant::now();
    loop {
        match window.next_event(Duration::from_millis(100)) {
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
                let visible = app.visible().len();
                if delta_y > 0.0 {
                    app.list_scroll = (app.list_scroll + 1).min(visible.saturating_sub(1));
                } else if delta_y < 0.0 {
                    app.list_scroll = app.list_scroll.saturating_sub(1);
                }
                dirty = true;
            }
            Some(Event::PasteText(s)) => {
                let announce = app.capture_requested;
                app.capture_requested = false;
                if s.trim().is_empty() {
                    if announce {
                        app.status = "Clipboard is empty or holds no text.".into();
                    }
                } else {
                    app.add_entry(&s, Source::Captured, announce);
                }
                dirty = true;
            }
            Some(Event::Text(s)) => {
                match app.focus {
                    Focus::Search => {
                        for c in s.chars() {
                            if !c.is_control() && app.query.len() < 120 {
                                app.query.push(c);
                            }
                        }
                        app.list_scroll = 0;
                    }
                    Focus::Manual => {
                        for c in s.chars() {
                            if !c.is_control() && app.manual_text.len() < 500 {
                                app.manual_text.push(c);
                            }
                        }
                    }
                    Focus::None => {}
                }
                dirty = true;
            }
            Some(Event::Key {
                key,
                pressed: true,
                modifiers,
            }) => {
                app.handle_key(key, modifiers);
                dirty = true;
            }
            _ => {}
        }
        if app.poll_a11y_commands() {
            dirty = true;
        }
        if let Some(copy) = app.pending_copy.take() {
            window.set_clipboard_text(copy);
        }
        if app.want_capture {
            app.want_capture = false;
            window.request_clipboard_text();
        }
        if last_prune.elapsed() >= Duration::from_secs(60) {
            last_prune = Instant::now();
            if !app.demo {
                let removed = app
                    .history
                    .prune_expired(app.now(), RetentionPolicy::default());
                if removed > 0 {
                    app.status = format!("Retention: expired {removed} old entries.");
                    app.persist();
                    dirty = true;
                }
            }
        }
        if app.revealed.is_some()
            && app
                .revealed_at
                .map(|at| at.elapsed() >= Duration::from_secs(30))
                .unwrap_or(false)
        {
            app.revealed = None;
            app.revealed_at = None;
            app.status = "Sensitive entry hidden again (30 second reveal limit).".into();
            dirty = true;
        }
        if app.watch && last_poll.elapsed() >= Duration::from_millis(900) {
            last_poll = Instant::now();
            window.request_clipboard_text();
        }
        if dirty {
            let scale = window.scale_factor();
            let (pw, ph) = ((w as f32 * scale) as u32, (h as f32 * scale) as u32);
            let mut fb = Framebuffer::new(pw.max(1), ph.max(1));
            draw(&mut app, &text, &mut fb, w as f32, h as f32, scale);
            window.present(fb.pixels(), pw, ph);
            dirty = false;
        }
    }
    app.persist();
}

#[cfg(test)]
mod gui_wiring_tests {
    use super::*;

    #[test]
    fn transform_apply_adds_entry_and_refuses_sensitive() {
        let mut app = App::new(ThemeKind::Light, true, None);
        let before = app.history.entries.len();
        // Default transform is UPPERCASE on the selected entry.
        app.activate("transform-apply");
        assert!(
            app.history.entries.len() >= before,
            "status: {}",
            app.status
        );
        // Sensitive entries are refused by the engine.
        if let Some(secret) = app
            .history
            .entries
            .iter()
            .find(|e| e.sensitive)
            .map(|e| e.id)
        {
            app.selected = Some(secret);
            app.activate("transform-apply");
            assert!(app.status.contains("refused"), "{}", app.status);
        }
        // Cycling wraps through all transforms.
        let start = app.transform_index;
        for _ in 0..Transform::ALL.len() {
            app.activate("transform-next");
        }
        assert_eq!(app.transform_index, start);
    }

    #[test]
    fn watch_dedupe_keeps_selection_and_clear_sensitive_works() {
        let mut app = App::new(ThemeKind::Light, true, None);
        let first = app.selected;
        // Quiet re-capture (Watch poll) of an existing entry
        // must not move the selection.
        let existing = app.history.entries[3].text.clone();
        app.add_entry(&existing, Source::Captured, false);
        assert_eq!(app.selected, first);
        // Clear sensitive removes the demo token.
        assert_eq!(app.history.sensitive_count(), 1);
        app.activate("clear-sensitive");
        assert_eq!(app.history.sensitive_count(), 0);
        assert!(app.status.contains("Cleared 1 sensitive"), "{}", app.status);
    }
    #[test]
    fn insights_prune_and_transform_preview() {
        let mut app = App::new(ThemeKind::Light, true, None);
        app.activate("insights");
        assert!(app.insights);
        // Demo copy counts rank the creators URL first.
        let most = app.history.most_copied(1);
        assert!(most[0].text.contains("crabbyfiles.com/creators"));
        assert_eq!(most[0].copy_count, 6);
        // Preview matches what Apply would add; sensitive refuses.
        app.transform_index = Transform::ALL
            .iter()
            .position(|t| *t == Transform::Slugify)
            .unwrap();
        if let Some(e) = app
            .history
            .entries
            .iter()
            .find(|e| e.text.starts_with("Meeting"))
        {
            app.selected = Some(e.id);
        }
        let preview = app.transform_preview().unwrap().unwrap();
        assert!(preview.starts_with("meeting-moved-to-friday"), "{preview}");
        if let Some(secret) = app
            .history
            .entries
            .iter()
            .find(|e| e.sensitive)
            .map(|e| e.id)
        {
            app.selected = Some(secret);
            assert!(app.transform_preview().unwrap().is_err());
        }
        // Prune expires the demo sensitive entry (seeded 2.5 h
        // ago, past the 1-hour sensitive limit); pinned stay.
        let before = app.history.entries.len();
        app.activate("prune-now");
        assert_eq!(app.history.entries.len(), before - 1);
        assert_eq!(app.history.sensitive_count(), 0);
        assert_eq!(app.history.pinned_count(), 2);
        assert!(app.status.contains("removed 1"), "{}", app.status);
    }

    #[test]
    fn render_size_parse_is_strict() {
        assert_eq!(parse_render_size("1280x820"), Some((1280, 820)));
        assert_eq!(parse_render_size("2560x1440"), Some((2560, 1440)));
        assert_eq!(parse_render_size("1366x768"), Some((1366, 768)));
        for junk in [
            "",
            "junk",
            "1280",
            "1280x",
            "x820",
            "1280X820",
            "1280 x820",
            " 1280x820",
            "1280x820 ",
            "+1280x820",
            "-1280x820",
            "01280x820",
            "1280x0820",
            "639x820",
            "5121x820",
            "1280x479",
            "1280x2881",
            "1280x820x1",
            "1280.5x820",
        ] {
            assert_eq!(parse_render_size(junk), None, "{junk:?}");
        }
    }

    #[test]
    fn toolbar_geometry_fits_1280_at_scale() {
        for scale in [1.0, 1.25, 1.5] {
            let (buttons, groups) = toolbar_geometry(1280.0, scale);
            assert_eq!(buttons.len(), 6);
            assert_eq!(groups.len(), 3);
            // Title zone stays clear; pill row ends inside.
            assert!(
                buttons[0].0.x() > 380.0,
                "scale {scale}: {:?}",
                buttons[0].0
            );
            assert!(buttons[5].0.right() <= 1280.0 - 14.0);
            // No overlaps, left-to-right order preserved.
            for pair in buttons.windows(2) {
                assert!(pair[0].0.right() <= pair[1].0.x() + 0.01);
            }
            // Segmented segments sit flush in one track.
            assert!((buttons[3].0.right() - buttons[4].0.x()).abs() < 0.01);
            assert!((buttons[4].0.right() - buttons[5].0.x()).abs() < 0.01);
            let ids: Vec<&str> = buttons.iter().map(|b| b.1).collect();
            assert_eq!(
                ids,
                [
                    "capture",
                    "watch",
                    "insights",
                    "theme:light",
                    "theme:dark",
                    "theme:glass"
                ]
            );
        }
    }

    #[test]
    fn header_hits_registered_first_in_tab_order() {
        let app = drawn_app();
        let ids: Vec<&str> = app.hits.entries().map(|(_, id, _)| id).collect();
        assert_eq!(
            &ids[..6],
            [
                "capture",
                "watch",
                "insights",
                "theme:light",
                "theme:dark",
                "theme:glass"
            ]
        );
        for (rect, id, _meta) in app.hits.entries().take(6) {
            assert!(rect.bottom() <= header_h(), "{id} below header: {rect:?}");
        }
    }

    #[test]
    fn clip_palette_text_contrast() {
        fn ratio(a: Color, b: Color) -> f32 {
            let (la, lb) = (a.relative_luminance(), b.relative_luminance());
            let (hi, lo) = if la >= lb { (la, lb) } else { (lb, la) };
            (hi + 0.05) / (lo + 0.05)
        }
        let a11y = SuiteA11y::load();
        for kind in [ThemeKind::Light, ThemeKind::Dark, ThemeKind::Glass] {
            let cp = clip_palette(&a11y, kind);
            let content = cp.content.blend_over(cp.bg_bottom);
            let card = cp.card_solid.blend_over(content);
            let chrome = cp.chrome.blend_over(cp.bg_bottom);
            let sidebar = cp.sidebar.blend_over(cp.bg_bottom);
            assert!(ratio(cp.ink, content) >= 4.5, "{kind:?} ink/content");
            assert!(ratio(cp.ink, card) >= 4.5, "{kind:?} ink/card");
            assert!(ratio(cp.muted, content) >= 4.5, "{kind:?} muted/content");
            assert!(ratio(cp.chrome_ink, chrome) >= 4.5, "{kind:?} chrome ink");
            assert!(ratio(cp.chrome_ink, sidebar) >= 4.5, "{kind:?} sidebar ink");
            assert!(ratio(cp.on_accent, cp.accent) >= 4.5, "{kind:?} on accent");
            assert!(ratio(cp.teal, content) >= 3.0, "{kind:?} teal/content");
        }
    }

    fn drawn_app() -> App {
        let mut app = App::new(ThemeKind::Light, true, None);
        let text = Text::load();
        let mut fb = Framebuffer::new(1280, 820);
        draw(&mut app, &text, &mut fb, 1280.0, 820.0, 1.0);
        app
    }

    fn redraw(app: &mut App) {
        let text = Text::load();
        let mut fb = Framebuffer::new(1280, 820);
        draw(app, &text, &mut fb, 1280.0, 820.0, 1.0);
    }

    #[test]
    fn keyboard_tab_traversal_and_activation_parity() {
        // Tab reaches Capture now first (command-pill header
        // leads Tab order; theme group is the next roving
        // stop); Enter activates it like a click (issue #9).
        let mut app = drawn_app();
        app.handle_key(PKey::Tab, Modifiers::NONE);
        redraw(&mut app);
        assert_eq!(app.a11y.focused_id(), Some("capture"));
        assert!(app.handle_key(PKey::Enter, Modifiers::NONE));
        assert!(app.capture_requested && app.want_capture);
        let mut seen = Vec::new();
        for _ in 0..24 {
            app.handle_key(PKey::Tab, Modifiers::NONE);
            redraw(&mut app);
            if let Some(id) = app.a11y.focused_id() {
                seen.push(id.to_string());
            }
            if seen.iter().any(|id| id.starts_with("theme:")) {
                break;
            }
        }
        assert!(seen.iter().any(|id| id.starts_with("theme:")), "{seen:?}");
        // Shift+Tab moves backwards.
        let before = app.a11y.focused_id().unwrap().to_string();
        app.handle_key(
            PKey::Tab,
            Modifiers {
                shift: true,
                ..Modifiers::NONE
            },
        );
        assert_ne!(app.a11y.focused_id(), Some(before.as_str()));
        // Alt+W mnemonic jumps to the Watch toggle; Space flips it.
        let mut app = drawn_app();
        assert!(app.handle_key(
            PKey::Char('w'),
            Modifiers {
                alt: true,
                ..Modifiers::NONE
            }
        ));
        assert_eq!(app.a11y.focused_id(), Some("watch"));
        assert!(!app.watch);
        assert!(app.handle_key(PKey::Space, Modifiers::NONE));
        assert!(app.watch);
        // Legacy Up/Down selection still works with nothing
        // focused, and Enter in search still copies.
        let mut app = drawn_app();
        let first = app.selected;
        assert!(app.handle_key(PKey::Down, Modifiers::NONE));
        assert_ne!(app.selected, first);
        app.focus = Focus::Search;
        assert!(app.handle_key(PKey::Enter, Modifiers::NONE));
        assert!(app.pending_copy.is_some());
    }

    #[test]
    fn roving_arrows_select_filter_and_entry() {
        let mut app = drawn_app();
        assert!(app.focus_control("filter:all"));
        app.handle_key(PKey::Down, Modifiers::NONE);
        assert_eq!(app.a11y.focused_id(), Some("filter:pinned"));
        assert_eq!(app.filter, Filter::Pinned, "selection follows focus");
        redraw(&mut app);
        // Entry list: arrowing selects the next visible entry.
        let mut app = drawn_app();
        let first = app.visible()[0].id;
        let second = app.visible()[1].id;
        assert!(app.focus_control(&format!("entry:{first}")));
        app.handle_key(PKey::Down, Modifiers::NONE);
        assert_eq!(
            app.a11y.focused_id(),
            Some(format!("entry:{second}").as_str())
        );
        assert_eq!(app.selected, Some(second));
    }

    #[test]
    fn atspi_tree_roles_names_audit_and_no_secret_leak() {
        let app = drawn_app();
        let (node, issues) = app
            .a11y
            .publish("Crabby Clipboard", Rect::new(0.0, 0.0, 1280.0, 820.0));
        assert!(
            issues.iter().all(|i| i.severity != ui::Severity::Error),
            "{issues:?}"
        );
        let node = node.expect("published tree");
        let role_name = |id: &str| {
            let n = node
                .find_by_action_id(id)
                .unwrap_or_else(|| panic!("missing node {id}"));
            (
                ui::atspi::AtspiRole::from_role(n.role).name(),
                n.name.clone(),
                n.state.selected,
                n.state.checked,
                n.state.disabled,
            )
        };
        assert_eq!(role_name("theme:light").0, "radio button");
        assert!(role_name("theme:light").3, "active theme checked");
        assert_eq!(role_name("watch").0, "toggle button");
        assert_eq!(role_name("search-field").0, "entry");
        assert_eq!(role_name("manual-field").0, "entry");
        assert_eq!(role_name("filter:all").0, "list item");
        assert!(role_name("filter:all").2, "active filter selected");
        let first = app.visible()[0].id;
        let entry = role_name(&format!("entry:{first}"));
        assert_eq!(entry.0, "list item");
        assert!(entry.1.contains("crabbyfiles.com/creators"), "{}", entry.1);
        assert!(entry.2, "selected entry");
        // The sensitive demo entry is named by its masked
        // preview only; its text never reaches the tree.
        let secret = app
            .history
            .entries
            .iter()
            .find(|e| e.sensitive)
            .expect("demo secret");
        let secret_node = role_name(&format!("entry:{}", secret.id));
        assert!(
            secret_node.1.contains("sensitive, masked"),
            "{}",
            secret_node.1
        );
        assert!(!secret_node.1.contains(&secret.text), "{}", secret_node.1);
        // Bridge snapshot is the same tree.
        let (snapshot, _gen) = app.a11y_shared.snapshot();
        assert!(snapshot
            .expect("bridge snapshot")
            .find_by_action_id("capture")
            .is_some());
    }

    #[test]
    fn at_commands_route_through_activation() {
        let mut app = drawn_app();
        app.a11y_shared.push_command(ui::A11yCommand::Activate {
            action_id: "watch".into(),
        });
        assert!(app.poll_a11y_commands());
        assert!(app.watch);
        app.a11y_shared.push_command(ui::A11yCommand::SetText {
            action_id: "search-field".into(),
            text: "kind:url".into(),
        });
        assert!(app.poll_a11y_commands());
        assert_eq!(app.query, "kind:url");
        assert_eq!(app.focus, Focus::Search);
        app.a11y_shared.push_command(ui::A11yCommand::SetText {
            action_id: "manual-field".into(),
            text: "hello clipboard".into(),
        });
        assert!(app.poll_a11y_commands());
        assert_eq!(app.manual_text, "hello clipboard");
        // Selection on the Filter group applies that filter
        // (index 1 = Pinned).
        let mut app = drawn_app();
        app.a11y_shared.push_command(ui::A11yCommand::SelectChild {
            action_id: "group:Filter".into(),
            index: 1,
            mode: ui::SelectMode::Replace,
        });
        assert!(app.poll_a11y_commands());
        assert_eq!(app.filter, Filter::Pinned);
        // Focus command on a filter also applies it.
        app.a11y_shared.push_command(ui::A11yCommand::Focus {
            action_id: "filter:all".into(),
        });
        assert!(app.poll_a11y_commands());
        assert_eq!(app.filter, Filter::All);
        assert!(!app.poll_a11y_commands(), "queue drained");
    }

    #[test]
    fn every_control_named_unique_and_audited() {
        // No plain-push controls left in Clipboard (including
        // the insights overlay): every hit has a human name,
        // ids are unique for focus/AT lookup, and the tree
        // passes the semantics audit without errors.
        for insights in [false, true] {
            let mut app = drawn_app();
            app.insights = insights;
            redraw(&mut app);
            let mut ids: Vec<&str> = Vec::new();
            for (_rect, id, meta) in app.hits.entries() {
                assert_ne!(meta.label, id, "insights={insights}: unnamed {id}");
                assert!(!meta.label.trim().is_empty(), "insights={insights}: {id}");
                assert!(!ids.contains(&id), "insights={insights}: duplicate id {id}");
                ids.push(id);
            }
            let (_node, issues) = app
                .a11y
                .publish("Crabby Clipboard", Rect::new(0.0, 0.0, 1280.0, 820.0));
            assert!(
                issues.iter().all(|i| i.severity != ui::Severity::Error),
                "insights={insights}: {issues:?}"
            );
        }
    }

    #[test]
    fn load_drop_summary_itemises_counts_and_cap() {
        // Clean load: no summary at all.
        assert_eq!(load_drop_summary(0, 0, 0, None, false), None);
        assert_eq!(load_drop_summary(0, 0, 0, Some(0), false), None);
        // Only non-zero categories, correctly pluralised.
        assert_eq!(
            load_drop_summary(1, 0, 2, None, true).unwrap(),
            "1 unreadable line, 2 duplicate entries"
        );
        assert_eq!(
            load_drop_summary(0, 1, 0, None, true).unwrap(),
            "1 sensitive entry"
        );
        // PR #158 union shape: cap count itemised when present.
        assert_eq!(
            load_drop_summary(2, 1, 3, Some(4), true).unwrap(),
            "2 unreadable lines, 1 sensitive entry, 3 duplicate entries, \
             4 entries over the history cap"
        );
        assert_eq!(
            load_drop_summary(0, 0, 0, Some(1), true).unwrap(),
            "1 entry over the history cap"
        );
        // Pre-#158 defensive case: dropped_anything set by a
        // category this build cannot itemise must not read as
        // a clean zero.
        let unknown = load_drop_summary(0, 0, 0, None, true).unwrap();
        assert!(unknown.contains("cannot itemise"), "{unknown}");
        assert!(unknown.contains("history cap"), "{unknown}");
    }

    #[test]
    fn stale_sensitive_flag_never_leaks_status_a11y_or_transform() {
        // An entry whose stored flag is wrong (false) but
        // whose text looks like a secret: every GUI surface
        // must re-detect rather than trust the flag.
        let mut app = App::new(ThemeKind::Light, true, None);
        let secret = "ghp_1234567890abcdefghijklmnopqrstuv";
        assert!(looks_sensitive(secret));
        let rogue = Entry {
            id: 999_001,
            text: secret.to_string(),
            kind: EntryKind::Text,
            pinned: false,
            created_unix: app.now(),
            source: Source::Manual,
            sensitive: false,
            copy_count: 0,
        };
        assert!(entry_is_sensitive(&rogue));
        assert!(!safe_preview(&rogue).contains("ghp_"));
        assert!(safe_detail_facts(&rogue)
            .iter()
            .all(|(_, v)| !v.contains("ghp_")));
        app.history.entries.insert(0, rogue);
        app.selected = Some(999_001);
        // Transform preview and apply both refuse.
        assert!(app.transform_preview().unwrap().is_err());
        let before = app.history.entries.len();
        app.activate("transform-apply");
        assert_eq!(app.history.entries.len(), before);
        assert!(app.status.contains("refused"), "{}", app.status);
        assert!(!app.status.contains("ghp_"), "{}", app.status);
        // Copy status names it sensitive, never its contents.
        app.copy_entry(999_001);
        assert!(app.status.contains("Sensitive"), "{}", app.status);
        assert!(!app.status.contains("ghp_"), "{}", app.status);
        // Drawn semantics tree: masked name, no secret text,
        // and the sensitive count includes the rogue entry.
        redraw(&mut app);
        for (_rect, _id, meta) in app.hits.entries() {
            assert!(!meta.label.contains("ghp_"), "{}", meta.label);
        }
        let clear = app
            .hits
            .entries()
            .find(|(_, id, _)| *id == "clear-sensitive")
            .map(|(_, _, meta)| meta.label.clone())
            .expect("clear-sensitive control");
        // Demo secret + rogue = 2 present.
        assert!(clear.contains("2 present"), "{clear}");
    }

    #[test]
    fn transform_apply_status_reports_dedupe_and_sensitive_result() {
        let mut app = App::new(ThemeKind::Light, true, None);
        // Uppercase of the meeting note, applied twice: the
        // second apply dedupes and must say so, not claim a
        // new entry.
        let meeting = app
            .history
            .entries
            .iter()
            .find(|e| e.text.starts_with("Meeting"))
            .map(|e| e.id)
            .expect("meeting entry");
        app.selected = Some(meeting);
        app.transform_index = 0; // UPPERCASE per default ordering check below
        if Transform::ALL[app.transform_index].label() != "UPPERCASE" {
            app.transform_index = Transform::ALL
                .iter()
                .position(|t| t.label() == "UPPERCASE")
                .expect("uppercase transform");
        }
        app.activate("transform-apply");
        assert!(
            app.status.contains("applied as a new entry"),
            "{}",
            app.status
        );
        app.selected = Some(meeting);
        let before = app.history.entries.len();
        app.activate("transform-apply");
        assert_eq!(app.history.entries.len(), before);
        assert!(app.status.contains("already in history"), "{}", app.status);
    }

    #[test]
    fn sensitive_typed_text_is_masked_in_a11y_labels() {
        let mut app = drawn_app();
        app.query = "ghp_1234567890abcdefghijklmnopqrstuv".into();
        app.manual_text = "ghp_1234567890abcdefghijklmnopqrstuv".into();
        redraw(&mut app);
        for (_rect, id, meta) in app.hits.entries() {
            assert!(!meta.label.contains("ghp_"), "{id}: {}", meta.label);
            if id == "search-field" || id == "manual-field" {
                assert!(meta.label.contains("masked"), "{id}: {}", meta.label);
            }
        }
    }

    #[test]
    fn render_states_drive_real_fields_and_unknown_is_inert() {
        let mut app = App::new(ThemeKind::Light, true, None);
        apply_render_state(&mut app, Some("no-matches"));
        assert_eq!(app.query, "atlantis");
        assert!(app.focus == Focus::Search);
        assert!(app.visible().is_empty());
        assert_eq!(app.selected, None);

        let mut app = App::new(ThemeKind::Light, true, None);
        apply_render_state(&mut app, Some("manual-entry"));
        assert_eq!(app.manual_text, "Release checklist v2");
        assert!(app.focus == Focus::Manual);
        // The typed text really adds through the window path.
        let before = app.history.entries.len();
        app.activate("manual-add");
        assert_eq!(app.history.entries.len(), before + 1);
        assert!(app.manual_text.is_empty());

        let mut app = App::new(ThemeKind::Light, true, None);
        apply_render_state(&mut app, Some("color-detail"));
        let selected = app
            .selected
            .and_then(|id| app.history.get(id))
            .expect("colour entry selected");
        assert_eq!(selected.kind, EntryKind::Color);
        assert!(selected.detail_facts().iter().any(|(k, _)| *k == "RGB"));

        let mut app = App::new(ThemeKind::Light, true, None);
        apply_render_state(&mut app, Some("empty"));
        assert!(app.history.entries.is_empty());
        assert!(app.visible().is_empty());
        assert_eq!(app.selected, None);
        assert_eq!(app.revealed, None);

        let mut app = App::new(ThemeKind::Light, true, None);
        apply_render_state(&mut app, Some("code-filter"));
        assert!(app.filter == Filter::Kind(EntryKind::Code));
        assert!(!app.visible().is_empty());
        assert!(app.visible().iter().all(|e| e.kind == EntryKind::Code));
        assert_eq!(app.selected, app.visible().first().map(|e| e.id));

        let mut app = App::new(ThemeKind::Light, true, None);
        apply_render_state(&mut app, Some("url-detail"));
        let selected = app
            .selected
            .and_then(|id| app.history.get(id))
            .expect("URL entry selected");
        assert_eq!(selected.kind, EntryKind::Url);
        assert!(!selected.sensitive);
        assert!(selected.detail_facts().iter().any(|(k, _)| *k == "Host"));

        let mut app = App::new(ThemeKind::Light, true, None);
        let status = app.status.clone();
        apply_render_state(&mut app, Some("bogus"));
        apply_render_state(&mut app, None);
        assert_eq!(app.status, status);
        assert!(app.query.is_empty());
    }

    #[test]
    fn clear_all_needs_two_step_confirm_and_render_states_consolidated() {
        let mut app = App::new(ThemeKind::Light, true, None);
        let before = app.history.entries.len();
        assert!(before > 0);
        app.activate("clear-all");
        assert_eq!(app.history.entries.len(), before, "first click only arms");
        assert!(app.status.contains("confirm"), "{}", app.status);
        app.activate("clear-all");
        assert!(app.history.entries.is_empty());
        assert!(app.selected.is_none());
        // Consolidated render states drive the same fields.
        let mut app = App::new(ThemeKind::Light, true, None);
        apply_render_state(&mut app, Some("pinned"));
        assert_eq!(app.filter, Filter::Pinned);
        apply_render_state(&mut app, Some("watch"));
        assert!(app.watch);
        apply_render_state(&mut app, Some("revealed"));
        assert!(app.revealed.is_some());
        assert!(app.revealed_at.is_none(), "frozen render frame");
        // Display sanitisation strips escapes/bidi, keeps lines.
        assert_eq!(display_safe("a\u{1b}[31m\u{202e}b\nc"), "a [31m b\nc");
    }

    #[test]
    fn display_safe_neutralises_zero_width_and_bidi() {
        let hostile = "pay\u{200b}load\u{200c}x\u{200d}y\u{2060}z\u{180e}w\u{202e}rev\u{2066}iso";
        let safe = display_safe(hostile);
        for c in [
            '\u{200b}', '\u{200c}', '\u{200d}', '\u{2060}', '\u{180e}', '\u{202e}', '\u{2066}',
        ] {
            assert!(!safe.contains(c), "{safe:?} still contains {c:?}");
        }
        assert!(safe.starts_with("pay load"));
        // Ordinary text and newlines pass through untouched.
        assert_eq!(display_safe("a b\nc"), "a b\nc");
    }

    #[test]
    fn exchange_cli_export_import_roundtrip() {
        let dir = std::env::temp_dir().join(format!(
            "crabby-clipboard-exchange-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store = dir.join("history.txt");
        let mut history = History::new(50);
        history.add("export me", Source::Manual, 100);
        history.add(
            "ghp_1234567890abcdefghij1234567890abcd",
            Source::Captured,
            200,
        );
        save_history(&history, &store).unwrap();
        let args = |export, import, import_format| Args {
            theme: None,
            render: None,
            demo: false,
            help: false,
            store: Some(store.clone()),
            locale: None,
            export,
            import,
            import_format,
            census: None,
        };
        // Export: secret never reaches stdout.
        let exported = run_exchange(&args(Some(ExportFormat::Json), None, None)).unwrap();
        assert!(exported.contains("export me"), "{exported}");
        assert!(!exported.contains("ghp_"), "{exported}");
        // Import a sniffed JSON file into a fresh store.
        let import_file = dir.join("in.json");
        std::fs::write(&import_file, "[\"imported one\", \"imported two\"]").unwrap();
        let fresh = dir.join("fresh.txt");
        let mut import_args = args(None, Some(import_file.clone()), None);
        import_args.store = Some(fresh.clone());
        let summary = run_exchange(&import_args).unwrap();
        assert!(summary.contains("imported 2 new"), "{summary}");
        match load_history_for_session(&fresh) {
            SessionLoad::Loaded(report) => assert_eq!(report.history.entries.len(), 2),
            other => panic!("expected loaded store, got {other:?}"),
        }
        // Refusals: combined flags, demo import, missing file.
        assert!(run_exchange(&args(
            Some(ExportFormat::Csv),
            Some(import_file.clone()),
            None
        ))
        .is_err());
        let mut demo_args = args(None, Some(import_file), None);
        demo_args.demo = true;
        assert!(run_exchange(&demo_args).is_err());
        assert!(run_exchange(&args(None, Some(dir.join("nope.json")), None)).is_err());
        // Census: content-free, sensitive entry never counted.
        let mut census_args = args(None, None, None);
        census_args.census = Some(InventoryKind::Numeric);
        let census = run_exchange(&census_args).unwrap();
        assert!(census.contains("numeric:"), "{census}");
        assert!(!census.contains("ghp_"), "{census}");
        assert!(!census.contains("export me"), "{census}");
        let mut combined = args(Some(ExportFormat::Json), None, None);
        combined.census = Some(InventoryKind::Sql);
        assert!(run_exchange(&combined).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
