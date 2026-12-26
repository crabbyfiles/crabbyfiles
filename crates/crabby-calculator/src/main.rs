//! Crabby Calculator — standard / scientific / units /
//! programmer / graphing / date-and-statistics calculator on
//! the Crabby UI engine (own
//! platform/render/text/theme crates, no frameworks, no new
//! dependencies, no emojis: icons are drawn vector shapes).
//!
//!   crabby-calculator [--theme light|dark|glass] [--demo]
//!                     [--store PATH]
//!   crabby-calculator --render out.png   (headless screenshot)
//! Env equivalents: CRABBY_CALCULATOR_THEME / _RENDER / _STORE.
//! Screenshot QA: CRABBY_CALCULATOR_RENDER_SIZE=2560x1440 sizes
//! the headless frame (640x480..5120x2880),
//! CRABBY_CALCULATOR_RENDER_STATE=<state> seeds a named surface
//! (standard|scientific|units|programmer|graphing|date-stats|
//! error|empty-history|graph-empty|stats-empty|multi-arg|
//! tangent|a11y-focus|...), CRABBY_CALCULATOR_ACCENT=<family>
//! overrides the shared appearance.accent family.
//! With --store, the history tape, memory register, angle
//! mode and graphing functions persist across runs
//! (demo/render never write).
//!
//! Keyboard: digits and operators type into the expression,
//! Enter evaluates, Backspace deletes a token, Esc clears,
//! Ctrl+C copies the result, Ctrl+V pastes an expression.
//!
//! Keyboard / assistive tech: Tab and Shift+Tab move through
//! every control (theme switcher, tab strip, then the active
//! tab's controls and the history tape) with a visible focus
//! ring; arrow keys move within roving groups (keypad, unit
//! lists, bit grid, history) and between controls; Enter or
//! Space activates the keyboard-focused control. Typing or
//! clicking returns Enter to its evaluate meaning, so the
//! type-and-Enter flow is unchanged. Controls register
//! accessible names/roles/states via `push_semantic`, so the
//! same registry serves pointer, keyboard and the semantics
//! tree, which is published to the AT-SPI bridge on Unix so
//! AT can browse roles, invoke actions and set the text of
//! the expression / graph / unit / dataset fields. Not yet
//! verified with a real screen reader.

use crabby_suite_ui::chrome::{self as suite, parse_render_size, Btn, Hits, Pal, Text};
use crabby_suite_ui::{A11yKey, A11yKeyOutcome, AccentChoice, HitMeta, SuiteA11y};

mod chrome;
mod command_bar;
mod content;
mod sidebar;
mod theme;

use theme::CalculatorDesign;

use std::path::PathBuf;
use std::time::{Duration, Instant};

use crabby_calculator::analysis::{
    breakdown_between, business_days_between, geometric_mean, harmonic_mean, histogram,
    linear_regression, loan, median_absolute_deviation, outliers, parse_dataset, percentile,
    percentile_rank, root_mean_square, shape, spearman_correlation, standard_error_mean, summarize,
    trimmed_mean, z_score, Date,
};
use crabby_calculator::convert::{convert, Base, BitOp, WordSize, CATEGORIES};
use crabby_calculator::engine::format_number;
use crabby_calculator::graph::{
    analysis_summary, find_intersections, intersection_summary, sample_visible, trace_selected,
    GraphFunction, GraphState, Intersection, MAX_GRAPH_FUNCTIONS,
};
use crabby_calculator::persist::{load_full_into, resolve_store, save_full, UiState};
use crabby_calculator::{Calculator, Key, Lang};
use foundation::{Color, Point, Rect};
use platform::{create_window, Event, Key as PKey, Modifiers, MouseButton, WindowConfig};
use render::{Framebuffer, Painter};
use ui::{LiveRegion, ThemeKind};

const TABS: [&str; 6] = [
    "Standard",
    "Scientific",
    "Units",
    "Programmer",
    "Graphing",
    "Date & Stats",
];

/// Per-frame draw context: design tokens + shared palette,
/// resolved once per frame (Paint/Text Editor/Terminal
/// pattern). Region modules draw from this, never from
/// hard-coded colours.
pub(crate) struct DrawCtx {
    pub design: CalculatorDesign,
    pub pal: Pal,
    pub w: f32,
    pub h: f32,
    pub high_contrast: bool,
}

impl DrawCtx {
    /// Accent as a mark on navy chrome (AAA palette accent
    /// in high contrast).
    fn accent_mark(&self) -> Color {
        if self.high_contrast {
            self.pal.accent
        } else {
            self.design.accent_mark
        }
    }
    /// Teal secondary mark (AAA info token in high contrast).
    fn teal_mark(&self) -> Color {
        if self.high_contrast {
            self.pal.info
        } else {
            self.design.teal
        }
    }
}

/// Main-side input caps. The library expression store caps
/// history expressions at 500 chars, so paste / AT text longer
/// than that is refused whole (never silently truncated into a
/// different calculation). Graph/stats/unit caps match the
/// fields' typing caps.
const MAX_EXPRESSION_CHARS: usize = 500;
const MAX_GRAPH_CHARS: usize = 120;
const MAX_STATS_CHARS: usize = 400;
const MAX_UNIT_CHARS: usize = 18;

/// Bound an error embedded in the status line / accessible
/// status name (paths and store errors are unbounded).
fn bounded_error(e: &str) -> String {
    let mut out: String = e.chars().take(160).collect();
    if e.chars().count() > 160 {
        out.push('…');
    }
    out
}

/// Clean pasted / AT expression text, reporting whether
/// unsupported characters were dropped. Over-cap or empty
/// input is an error the caller surfaces; the previous
/// expression stays untouched.
fn cleaned_expression(text: &str) -> Result<(String, bool), String> {
    // Measure the raw input: sanitize() truncates to the cap,
    // so checking only its output would let over-cap paste
    // through silently truncated into a different calculation.
    if text.trim().chars().count() > MAX_EXPRESSION_CHARS {
        return Err(format!(
            "expression is over the {MAX_EXPRESSION_CHARS}-character limit; nothing was changed"
        ));
    }
    let cleaned = crabby_calculator::calc::sanitize(text);
    if cleaned.is_empty() {
        return Err("no usable expression in that text".into());
    }
    if cleaned.chars().count() > MAX_EXPRESSION_CHARS {
        return Err(format!(
            "expression is over the {MAX_EXPRESSION_CHARS}-character limit; nothing was changed"
        ));
    }
    let dropped = text.chars().any(|c| {
        !c.is_whitespace()
            && !c.is_ascii_alphanumeric()
            && !matches!(
                c,
                '.' | '+' | '-' | '*' | '/' | '^' | '(' | ')' | '%' | '!' | ','
            )
    });
    Ok((cleaned, dropped))
}

fn validate_graph_text(text: &str) -> Result<String, String> {
    let trimmed = text.trim();
    if trimmed.chars().count() > MAX_GRAPH_CHARS {
        return Err(format!(
            "Graph expression is over the {MAX_GRAPH_CHARS}-character limit; nothing was changed."
        ));
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return Err("Graph expression contains control characters; nothing was changed.".into());
    }
    Ok(trimmed.to_string())
}

fn validate_unit_text(text: &str) -> Result<String, String> {
    let trimmed = text.trim();
    if trimmed.is_empty() || trimmed.chars().count() > MAX_UNIT_CHARS {
        return Err(format!(
            "Unit value must be a number of at most {MAX_UNIT_CHARS} characters; nothing was changed."
        ));
    }
    // Parse the text as written (exponent notation included)
    // instead of filtering characters, which silently turned
    // "1e3" into 13 and "1.2.3" into a different value.
    match trimmed.parse::<f64>() {
        Ok(v) if v.is_finite() => Ok(trimmed.to_string()),
        _ => Err("Unit value is not a finite number; nothing was changed.".into()),
    }
}

fn validate_stats_text(text: &str) -> Result<String, String> {
    let trimmed = text.trim();
    if trimmed.chars().count() > MAX_STATS_CHARS {
        return Err(format!(
            "Dataset is over the {MAX_STATS_CHARS}-character limit; nothing was changed."
        ));
    }
    // Exponent notation is part of a number; letters other
    // than e/E are refused rather than stripped (which turned
    // "1e3" into 13). Empty clears the dataset.
    if trimmed.chars().any(|c| {
        !(c.is_ascii_digit()
            || c.is_whitespace()
            || matches!(c, '.' | ',' | ';' | '-' | '+' | 'e' | 'E'))
    }) {
        return Err(
            "Dataset may contain only numbers separated by commas or spaces; nothing was changed."
                .into(),
        );
    }
    Ok(trimmed.to_string())
}

struct App {
    kind: ThemeKind,
    /// User accent family (shared appearance.accent loader).
    accent: AccentChoice,
    lang: Lang,
    calc: Calculator,
    tab: usize,
    hover: Point,
    hits: Hits,
    /// Keyboard focus / semantics / high-contrast wiring over
    /// the shared hit registry (see `crabby_suite_ui::a11y`).
    a11y: SuiteA11y,
    /// Bridge rendezvous: published tree snapshot + AT command
    /// queue (AT-SPI on Unix).
    a11y_shared: ui::A11yShared,
    /// True while focus was moved by keyboard (Tab/arrows/AT
    /// Focus): Enter/Space then activate the focused control.
    /// Typing or clicking clears it, restoring Enter=evaluate.
    kb_focus: bool,
    status: String,
    last_announced: String,
    demo: bool,
    store_path: Option<PathBuf>,
    pending_copy: Option<String>,
    want_paste: bool,
    // Units tab
    unit_cat: usize,
    unit_from: usize,
    unit_to: usize,
    unit_value: String,
    // Programmer tab
    prog_value: u64,
    prog_base: Base,
    prog_word: WordSize,
    prog_pending: Option<(u64, BitOp)>,
    prog_entry: String,
    // Graphing tab: up to 4 functions, selected slot is edited
    graph: GraphState,
    graph_cache: Option<(String, Vec<Intersection>, String)>,
    // Date & Stats tab
    stats_text: String,
    focus_stats: bool,
    date_a: Date,
    date_b: Date,
    add_days: i64,
    loan_principal: f64,
    loan_rate: f64,
    loan_years: u32,
}

impl App {
    #[cfg(test)]
    fn new(kind: ThemeKind, demo: bool) -> Self {
        Self::with_store(kind, demo, None)
    }

    #[cfg(test)]
    fn with_store(kind: ThemeKind, demo: bool, store_path: Option<PathBuf>) -> Self {
        Self::with_store_lang(kind, demo, store_path, Lang::En, true, true)
    }

    #[allow(clippy::too_many_arguments)]
    fn with_store_lang(
        kind: ThemeKind,
        demo: bool,
        store_path: Option<PathBuf>,
        lang: Lang,
        lang_explicit: bool,
        theme_explicit: bool,
    ) -> Self {
        let mut app = Self {
            kind,
            accent: theme::load_accent(),
            lang,
            calc: if demo {
                Calculator::demo()
            } else {
                Calculator::new()
            },
            tab: 1, // Scientific shows the fullest first impression
            hover: Point::new(-10.0, -10.0),
            hits: Hits::default(),
            a11y: SuiteA11y::load(),
            a11y_shared: ui::A11yShared::new(),
            kb_focus: false,
            status: if demo {
                lang.tr("status.demo").into()
            } else {
                lang.tr("status.ready").into()
            },
            demo,
            last_announced: String::new(),
            pending_copy: None,
            want_paste: false,
            unit_cat: 0,
            unit_from: 7, // Mile
            unit_to: 3,   // Kilometre
            unit_value: "26.2".into(),
            prog_value: 0xC0FF_EE42,
            prog_base: Base::Hex,
            prog_word: WordSize::Bits32,
            prog_pending: None,
            prog_entry: String::new(),
            graph: if demo {
                GraphState::demo()
            } else {
                GraphState::new()
            },
            graph_cache: None,
            stats_text: "2, 4, 4, 4, 5, 5, 7, 9, 42".into(),
            focus_stats: false,
            date_a: Date::new(2026, 12, 15).unwrap(),
            date_b: Date::new(2027, 12, 25).unwrap(),
            add_days: 30,
            loan_principal: 200_000.0,
            loan_rate: 6.0,
            loan_years: 30,
            store_path,
        };
        if !demo {
            if let Some(path) = app.store_path.clone() {
                let mut ui = UiState::default();
                match load_full_into(&mut app.calc, &mut app.graph, &mut ui, &path) {
                    Ok(()) => {
                        app.apply_ui_state(&ui, lang_explicit, theme_explicit);
                        app.status = format!(
                            "History, memory and graph loaded from {}. Enter evaluates.",
                            path.display()
                        );
                    }
                    Err(e) => {
                        if path.exists() {
                            // A store that exists but cannot be
                            // read (corrupt, newer format, no
                            // permission) must never be clobbered
                            // by the next save: saving stays off
                            // for this run and the status says so.
                            app.status = format!(
                                "Could not load saved history ({}). Saving is off so the file is not overwritten.",
                                bounded_error(&e)
                            );
                            app.store_path = None;
                        } else {
                            app.status = lang.tr("status.ready_saved").into();
                        }
                    }
                }
            }
        }
        app
    }

    fn design(&self) -> CalculatorDesign {
        let settings = self.a11y.settings();
        CalculatorDesign::derive(
            self.kind,
            self.accent,
            settings.reduced_transparency == ui::Preference::On,
            settings.reduced_motion == ui::Preference::On,
        )
    }
    fn high_contrast(&self) -> bool {
        matches!(self.a11y.settings().contrast, ui::ContrastMode::Theme(_))
    }

    /// Restore persisted GUI session state. Explicit
    /// `--lang`/`--theme`/env choices win over the store;
    /// out-of-range unit indices fall back to defaults rather
    /// than pointing outside the category table.
    fn apply_ui_state(&mut self, ui: &UiState, lang_explicit: bool, theme_explicit: bool) {
        if let Some(tab) = ui.tab {
            self.tab = tab;
        }
        if !theme_explicit {
            if let Some(theme) = &ui.theme {
                if let Some(kind) = suite::theme_from_str(theme) {
                    self.kind = kind;
                }
            }
        }
        if !lang_explicit {
            if let Some(lang) = &ui.lang {
                self.lang = Lang::from_tag(lang);
            }
        }
        if let Some((cat, from, to, value)) = &ui.unit {
            if let Some(category) = CATEGORIES.get(*cat) {
                if *from < category.units.len() && *to < category.units.len() {
                    self.unit_cat = *cat;
                    self.unit_from = *from;
                    self.unit_to = *to;
                    self.unit_value = value.clone();
                }
            }
        }
        if let Some((base, bits, value)) = &ui.prog {
            self.prog_base = match base.as_str() {
                "bin" => Base::Bin,
                "oct" => Base::Oct,
                "dec" => Base::Dec,
                _ => Base::Hex,
            };
            self.prog_word = match bits {
                8 => WordSize::Bits8,
                16 => WordSize::Bits16,
                64 => WordSize::Bits64,
                _ => WordSize::Bits32,
            };
            self.prog_value = *value & self.prog_word.mask();
        }
        if let Some(stats) = &ui.stats {
            self.stats_text = stats.clone();
        }
        if let Some(((ay, am, ad), (by, bm, bd), add)) = &ui.date {
            if let (Some(a), Some(b)) = (
                Date::new(*ay as i64, *am, *ad),
                Date::new(*by as i64, *bm, *bd),
            ) {
                self.date_a = a;
                self.date_b = b;
                self.add_days = *add;
            }
        }
        if let Some((principal, rate, years)) = &ui.loan {
            self.loan_principal = *principal;
            self.loan_rate = *rate;
            self.loan_years = *years;
        }
    }

    fn ui_state(&self) -> UiState {
        UiState {
            tab: Some(self.tab),
            theme: Some(
                match self.kind {
                    ThemeKind::Light => "light",
                    ThemeKind::Dark => "dark",
                    ThemeKind::Glass => "glass",
                }
                .to_string(),
            ),
            lang: Some(self.lang.code().to_string()),
            unit: Some((
                self.unit_cat,
                self.unit_from,
                self.unit_to,
                self.unit_value.clone(),
            )),
            prog: Some((
                match self.prog_base {
                    Base::Bin => "bin",
                    Base::Oct => "oct",
                    Base::Dec => "dec",
                    Base::Hex => "hex",
                }
                .to_string(),
                self.prog_word.bits(),
                self.prog_value,
            )),
            stats: Some(self.stats_text.clone()),
            date: Some((
                (self.date_a.year as i32, self.date_a.month, self.date_a.day),
                (self.date_b.year as i32, self.date_b.month, self.date_b.day),
                self.add_days,
            )),
            loan: Some((self.loan_principal, self.loan_rate, self.loan_years)),
        }
    }

    fn persist(&mut self) {
        if self.demo {
            return;
        }
        if let Some(path) = &self.store_path {
            let ui = self.ui_state();
            if let Err(e) = save_full(&self.calc, Some(&self.graph), Some(&ui), path) {
                self.status = format!("Could not save history: {}", bounded_error(&e));
            }
        }
    }

    /// Paste / AT expression ingress: bounded, refusal keeps
    /// the old expression, dropped characters are announced,
    /// and the expression tab is shown so the result of the
    /// paste is visible instead of landing on a hidden tab.
    fn set_expression_input(&mut self, text: &str, source: &str) {
        match cleaned_expression(text) {
            Ok((cleaned, dropped)) => {
                if self.tab > 1 {
                    self.tab = 1;
                }
                self.calc.set_expression(&cleaned);
                self.status = if dropped {
                    format!("{source} expression set; unsupported characters were removed.")
                } else {
                    format!("{source} expression set. Enter evaluates.")
                };
            }
            Err(e) => {
                self.status = format!("{source} refused: {e}.");
            }
        }
    }

    fn set_graph_text(&mut self, text: &str) {
        match validate_graph_text(text) {
            Ok(expr) => {
                self.tab = 4;
                self.graph.set_selected_expr(&expr);
                self.status = format!(
                    "Graphing {} = {} (radians).",
                    GraphFunction::label(self.graph.selected),
                    if expr.is_empty() { "(empty)" } else { &expr }
                );
                self.persist();
            }
            Err(e) => self.status = e,
        }
    }

    fn set_unit_text(&mut self, text: &str) {
        match validate_unit_text(text) {
            Ok(value) => {
                self.tab = 2;
                self.unit_value = value;
                self.status = "Unit value set.".into();
            }
            Err(e) => self.status = e,
        }
    }

    fn set_stats_text(&mut self, text: &str) {
        match validate_stats_text(text) {
            Ok(value) => {
                self.tab = 5;
                self.stats_text = value;
                self.focus_stats = true;
                self.status = "Dataset set.".into();
            }
            Err(e) => self.status = e,
        }
    }

    /// Equals from any path (keypad, Enter, AT): the status
    /// always reflects the outcome, and a save failure
    /// overwrites the success line instead of hiding behind it.
    fn evaluate(&mut self) {
        self.calc.press(Key::Equals);
        if let Some(err) = self.calc.error() {
            self.status = err.to_string();
        } else {
            self.status = format!("= {}", self.calc.display());
        }
        self.persist();
    }

    /// Typed text routed by tab, with the same caps as the
    /// AT SetText paths. Reaching a cap is announced once per
    /// text event instead of silently swallowing characters.
    fn type_text(&mut self, s: &str) {
        let mut capped = false;
        for c in s.chars() {
            match self.tab {
                2 => {
                    if c.is_ascii_digit() || c == '.' {
                        self.unit_type(c);
                    } else if c == '-' {
                        self.activate("unit-neg");
                    }
                }
                3 => {
                    if let Some(d) = c.to_digit(16) {
                        self.prog_digit(d);
                    }
                }
                4 => {
                    if !c.is_control() {
                        if self.graph.selected_expr().chars().count() < MAX_GRAPH_CHARS {
                            self.graph.selected_expr_mut().push(c);
                        } else {
                            capped = true;
                        }
                    }
                }
                5 => {
                    if self.focus_stats
                        && (c.is_ascii_digit()
                            || matches!(c, '.' | ',' | ';' | '-' | '+' | ' ' | 'e' | 'E'))
                    {
                        if self.stats_text.chars().count() < MAX_STATS_CHARS {
                            self.stats_text.push(c);
                        } else {
                            capped = true;
                        }
                    }
                }
                _ => {
                    self.calc.type_char(c);
                }
            }
        }
        if capped {
            self.status = if self.tab == 4 {
                format!("Graph expression is at the {MAX_GRAPH_CHARS}-character limit.")
            } else {
                format!("Dataset is at the {MAX_STATS_CHARS}-character limit.")
            };
        }
        if self.tab == 4 {
            // After the cap notice: a save failure overwrites
            // it, never the other way round.
            self.persist();
        }
    }

    fn click(&mut self, pt: Point) {
        let Some(id) = self.hits.hit(pt).map(str::to_string) else {
            return;
        };
        // Focus follows the pointer so a following Tab continues
        // from the clicked control (ring stays suppressed for
        // pointer modality unless always-visible is set), and
        // Enter keeps its evaluate meaning after clicking keys.
        self.a11y.pointer_focus(&id);
        self.kb_focus = false;
        if id != "stats-field" {
            self.focus_stats = false;
        }
        self.activate(&id);
    }

    /// Drop keyboard-focus activation (typing, Esc): the ring
    /// is suppressed by switching the focused control to
    /// pointer modality, and Enter evaluates again.
    fn clear_kb_focus(&mut self) {
        self.kb_focus = false;
        if let Some(id) = self.a11y.focused_id().map(str::to_string) {
            self.a11y.pointer_focus(&id);
        }
    }

    /// The dataset field takes editing focus exactly when it is
    /// the keyboard-focused control.
    fn sync_edit_focus(&mut self, id: &str) {
        self.focus_stats = id == "stats-field";
    }

    /// After an arrow/access-key focus move: selection follows
    /// focus in the tab strip (platform tab pattern); Tabbing
    /// onto a tab must not switch tabs, so Tab does not call
    /// this.
    fn after_focus_move(&mut self, outcome: A11yKeyOutcome) {
        if let A11yKeyOutcome::Focused(id) = outcome {
            self.kb_focus = true;
            self.sync_edit_focus(&id);
            if id.starts_with("tab:") {
                self.activate(&id);
            }
        }
    }

    /// Keyboard routing: Tab/Shift+Tab/arrows/Home/End/PageUp/
    /// PageDown move focus through the registered controls,
    /// Alt+C jumps to Copy, and Enter/Space activate the
    /// keyboard-focused control. With no keyboard focus these
    /// fall through to the legacy meanings (Enter evaluates,
    /// Esc clears, Space is text). Returns true when consumed.
    fn handle_key(&mut self, key: PKey, modifiers: Modifiers) -> bool {
        if modifiers.alt {
            if let PKey::Char(c) = key {
                let outcome = self.a11y.handle_key(A11yKey::AccessKey(c));
                let moved = matches!(outcome, A11yKeyOutcome::Focused(_));
                self.after_focus_move(outcome);
                return moved;
            }
            return false;
        }
        if modifiers.primary() {
            return false;
        }
        match key {
            PKey::Tab => {
                let outcome = self.a11y.handle_key(if modifiers.shift {
                    A11yKey::ShiftTab
                } else {
                    A11yKey::Tab
                });
                if let A11yKeyOutcome::Focused(id) = outcome {
                    self.kb_focus = true;
                    self.sync_edit_focus(&id);
                }
                true
            }
            PKey::Left
            | PKey::Right
            | PKey::Up
            | PKey::Down
            | PKey::Home
            | PKey::End
            | PKey::PageUp
            | PKey::PageDown => {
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
            PKey::Enter | PKey::Space if self.kb_focus => {
                let outcome = self.a11y.handle_key(if key == PKey::Enter {
                    A11yKey::Enter
                } else {
                    A11yKey::Space
                });
                match outcome {
                    A11yKeyOutcome::Activate(id) => {
                        self.activate(&id);
                        true
                    }
                    _ => false,
                }
            }
            PKey::Escape if self.kb_focus => {
                self.clear_kb_focus();
                true
            }
            _ => false,
        }
    }

    /// Drain AT commands queued by the bridge (AT-SPI Action /
    /// EditableText / Selection) and route them through the
    /// same activation paths as keyboard input, so AT operation
    /// cannot diverge from keyboard behaviour. Returns true
    /// when anything changed.
    fn poll_a11y_commands(&mut self) -> bool {
        let commands = self.a11y_shared.drain_commands();
        if commands.is_empty() {
            return false;
        }
        for command in commands {
            match command {
                ui::A11yCommand::Activate { action_id } => {
                    self.a11y.pointer_focus(&action_id);
                    self.kb_focus = false;
                    self.activate(&action_id);
                }
                ui::A11yCommand::Focus { action_id } => {
                    if self.a11y.focus(&action_id) {
                        self.kb_focus = true;
                        self.sync_edit_focus(&action_id);
                        if action_id.starts_with("tab:") {
                            self.activate(&action_id);
                        }
                    }
                }
                ui::A11yCommand::SetText { action_id, text } => match action_id.as_str() {
                    // Same bounded, refusal-honest ingress as
                    // typing and paste: invalid or over-cap
                    // text changes nothing and says so in the
                    // status instead of being silently mangled.
                    "expression" => self.set_expression_input(&text, "Expression"),
                    "graph-field" => self.set_graph_text(&text),
                    "unit-field" => self.set_unit_text(&text),
                    "stats-field" => self.set_stats_text(&text),
                    _ => {}
                },
                ui::A11yCommand::SelectChild {
                    action_id, index, ..
                } => {
                    // Selection containers are the semantic
                    // groups (Tabs, Theme, Keypad, unit lists,
                    // bit grid, history): resolve the child index
                    // to its control id through the published tree.
                    let tree = self
                        .a11y
                        .semantic_tree("Crabby Calculator", Rect::new(0.0, 0.0, 1280.0, 820.0));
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
                        self.kb_focus = false;
                        self.activate(&id);
                    }
                }
                // No range values, multi-selection or caret
                // control in Calculator: honestly unhandled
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
            if let Some(k) = suite::theme_from_str(name) {
                self.kind = k;
                self.status = format!("{} theme", suite::theme_name(k));
            }
            return;
        }
        if let Some(n) = id.strip_prefix("tab:") {
            if let Ok(i) = n.parse::<usize>() {
                if i >= TABS.len() {
                    return;
                }
                self.tab = i;
                self.status = match self.tab {
                    0 => "Standard calculator. History tape on the right.".into(),
                    1 => "Scientific: function keys wrap the current expression.".into(),
                    2 => "Unit converter. No currency: live rates need a network service.".into(),
                    3 => "Programmer: bitwise ops, word sizes and a clickable bit grid.".into(),
                    4 => "Graphing: up to 4 functions in x (radians). Click a legend chip to edit it, its swatch to show/hide.".into(),
                    _ => "Date difference, dataset statistics and loan maths.".into(),
                };
            }
            return;
        }
        if let Some(name) = id.strip_prefix("key:") {
            self.press_named(name);
            return;
        }
        if id == "hist-clear" {
            self.calc.clear_history();
            self.status = "History cleared.".into();
            self.persist();
            return;
        }
        if let Some(n) = id.strip_prefix("hist:") {
            if let Ok(i) = n.parse::<usize>() {
                if let Some(entry) = self.calc.history.get(i).cloned() {
                    self.calc
                        .set_expression(&crabby_calculator::engine::plain_number(entry.result));
                    self.status = format!("Loaded {} from history.", entry.pretty_result());
                }
            }
            return;
        }
        if id == "copy-result" {
            match self.calc.current_value() {
                Some(v) if v.is_finite() => {
                    self.pending_copy = Some(crabby_calculator::engine::plain_number(v));
                    self.status = "Result copied to the clipboard.".into();
                }
                _ => {
                    self.status =
                        "Nothing to copy: the expression does not evaluate to a number.".into();
                }
            }
            return;
        }
        // Graphing
        if let Some(expr) = id.strip_prefix("graph-preset:") {
            self.graph.set_selected_expr(expr);
            self.status = format!(
                "Graphing {} = {expr} (radians).",
                GraphFunction::label(self.graph.selected)
            );
            self.persist();
            return;
        }
        if let Some(n) = id.strip_prefix("graph-select:") {
            if let Ok(i) = n.parse::<usize>() {
                if self.graph.select(i) {
                    self.status = format!(
                        "Editing {} = {} (radians). Trace follows {}.",
                        GraphFunction::label(i),
                        self.graph.selected_expr(),
                        GraphFunction::label(i)
                    );
                    self.persist();
                }
            }
            return;
        }
        if let Some(n) = id.strip_prefix("graph-toggle:") {
            if let Ok(i) = n.parse::<usize>() {
                if let Some(visible) = self.graph.toggle_visible(i) {
                    self.status = format!(
                        "{} {}.",
                        GraphFunction::label(i),
                        if visible { "shown" } else { "hidden" }
                    );
                    self.persist();
                }
            }
            return;
        }
        if let Some(n) = id.strip_prefix("graph-remove:") {
            if let Ok(i) = n.parse::<usize>() {
                if self.graph.select(i) && self.graph.remove_selected() {
                    self.status = format!("Removed {}.", GraphFunction::label(i));
                    self.persist();
                }
            }
            return;
        }
        if id == "graph-add" {
            if self.graph.add_function("cos(x)") {
                self.status = format!(
                    "Added {}: type an expression in x.",
                    GraphFunction::label(self.graph.selected)
                );
                self.persist();
            } else {
                self.status = format!("Graphing holds at most {MAX_GRAPH_FUNCTIONS} functions.");
            }
            return;
        }
        if id == "graph-zoom-in" || id == "graph-zoom-out" {
            let range = if self.graph.range.is_finite() && self.graph.range > 0.0 {
                self.graph.range
            } else {
                10.0
            };
            self.graph.range = if id == "graph-zoom-in" {
                (range / 1.5).max(1.0)
            } else {
                (range * 1.5).min(1000.0)
            };
            self.status = format!(
                "Graph range -{} to {}.",
                format_number(self.graph.range),
                format_number(self.graph.range)
            );
            self.persist();
            return;
        }
        if id == "graph-clear" {
            self.graph.selected_expr_mut().clear();
            self.status = format!("Cleared {}.", GraphFunction::label(self.graph.selected));
            self.persist();
            return;
        }
        // Text fields: activation only takes editing focus;
        // AT sets their text via SetText (see poll_a11y_commands).
        if id == "expression" {
            self.status = "Type an expression. Enter evaluates.".into();
            return;
        }
        if id == "graph-field" {
            self.status = format!(
                "Editing {} = {} (radians). Type an expression in x.",
                GraphFunction::label(self.graph.selected),
                self.graph.selected_expr()
            );
            return;
        }
        if id == "unit-field" {
            self.status = "Type the value to convert.".into();
            return;
        }
        // Date & Stats
        if id == "stats-field" {
            self.focus_stats = true;
            return;
        }
        if let Some(data) = id.strip_prefix("stats-preset:") {
            self.stats_text = data.to_string();
            self.focus_stats = false;
            self.status = if data.is_empty() {
                "Dataset cleared.".into()
            } else {
                "Dataset preset loaded.".into()
            };
            return;
        }
        if let Some(rest) = id.strip_prefix("date-step:") {
            // date-step:<a|b>:<y|m|d>:<delta>
            let parts: Vec<&str> = rest.split(':').collect();
            if parts.len() == 3
                && matches!(parts[0], "a" | "b")
                && matches!(parts[1], "y" | "m" | "d")
            {
                if let Ok(delta) = parts[2].parse::<i64>() {
                    let date = if parts[0] == "a" {
                        &mut self.date_a
                    } else {
                        &mut self.date_b
                    };
                    *date = content::step_date(*date, parts[1], delta);
                }
            }
            return;
        }
        if let Some(n) = id.strip_prefix("add-days:") {
            if let Ok(delta) = n.parse::<i64>() {
                self.add_days = self.add_days.saturating_add(delta).clamp(-36500, 36500);
            }
            return;
        }
        if let Some(rest) = id.strip_prefix("loan-step:") {
            let parts: Vec<&str> = rest.split(':').collect();
            if parts.len() == 2 {
                if let Some(delta) = parts[1].parse::<f64>().ok().filter(|d| d.is_finite()) {
                    match parts[0] {
                        "principal" => {
                            self.loan_principal =
                                (self.loan_principal + delta).clamp(0.0, 10_000_000.0)
                        }
                        "rate" => self.loan_rate = (self.loan_rate + delta).clamp(0.0, 30.0),
                        "years" => {
                            self.loan_years = (self.loan_years as i64)
                                .saturating_add(delta as i64)
                                .clamp(1, 50) as u32
                        }
                        _ => {}
                    }
                }
            }
            return;
        }
        // Units
        if let Some(n) = id.strip_prefix("unit-cat:") {
            if let Ok(i) = n.parse::<usize>() {
                if i >= CATEGORIES.len() {
                    return;
                }
                self.unit_cat = i;
                let units = CATEGORIES[self.unit_cat].units.len();
                self.unit_from = self.unit_from.min(units - 1);
                self.unit_to = (self.unit_from + 1) % units;
                self.status = format!("{} conversion.", CATEGORIES[self.unit_cat].name);
            }
            return;
        }
        if let Some(n) = id.strip_prefix("unit-from:") {
            // Bounds-checked: an out-of-range index from a
            // hostile/stale activation id must not reach the
            // draw code's unit indexing.
            if let Ok(i) = n.parse::<usize>() {
                if i < CATEGORIES[self.unit_cat].units.len() {
                    self.unit_from = i;
                }
            }
            return;
        }
        if let Some(n) = id.strip_prefix("unit-to:") {
            if let Ok(i) = n.parse::<usize>() {
                if i < CATEGORIES[self.unit_cat].units.len() {
                    self.unit_to = i;
                }
            }
            return;
        }
        if id == "unit-swap" {
            std::mem::swap(&mut self.unit_from, &mut self.unit_to);
            return;
        }
        if let Some(c) = id.strip_prefix("unit-digit:") {
            self.unit_type(c.chars().next().unwrap_or('0'));
            return;
        }
        if id == "unit-back" {
            self.unit_value.pop();
            if self.unit_value.is_empty() || self.unit_value == "-" {
                self.unit_value = "0".into();
            }
            return;
        }
        if id == "unit-clear" {
            self.unit_value = "0".into();
            return;
        }
        if id == "unit-neg" {
            if let Some(rest) = self.unit_value.strip_prefix('-') {
                self.unit_value = rest.to_string();
            } else {
                self.unit_value = format!("-{}", self.unit_value);
            }
            return;
        }
        // Programmer
        if let Some(name) = id.strip_prefix("prog-base:") {
            self.prog_base = match name {
                "BIN" => Base::Bin,
                "OCT" => Base::Oct,
                "DEC" => Base::Dec,
                "HEX" => Base::Hex,
                _ => return,
            };
            self.prog_entry.clear();
            return;
        }
        if let Some(n) = id.strip_prefix("prog-word:") {
            self.prog_word = match n {
                "8" => WordSize::Bits8,
                "16" => WordSize::Bits16,
                "32" => WordSize::Bits32,
                "64" => WordSize::Bits64,
                _ => return,
            };
            self.prog_value = self.prog_word.apply(self.prog_value);
            self.prog_entry.clear();
            self.status = format!("Word size {}.", self.prog_word.label());
            return;
        }
        if let Some(n) = id.strip_prefix("prog-digit:") {
            if let Ok(d) = u32::from_str_radix(n, 16) {
                self.prog_digit(d);
            }
            return;
        }
        if let Some(name) = id.strip_prefix("prog-op:") {
            let op = match name {
                "AND" => BitOp::And,
                "OR" => BitOp::Or,
                "XOR" => BitOp::Xor,
                "NOT" => BitOp::Not,
                "<<" => BitOp::Shl,
                ">>" => BitOp::Shr,
                ">>>" => BitOp::Sar,
                "ROL" => BitOp::Rol,
                "ROR" => BitOp::Ror,
                "NAND" => BitOp::Nand,
                "NOR" => BitOp::Nor,
                "XNOR" => BitOp::Xnor,
                "SWAP" | "BSWAP" => BitOp::ByteSwap,
                _ => return,
            };
            self.prog_op(op);
            return;
        }
        if id == "prog-eq" {
            self.prog_equals();
            return;
        }
        if id == "prog-clear" {
            self.prog_value = 0;
            self.prog_pending = None;
            self.prog_entry.clear();
            return;
        }
        if id == "prog-back" {
            if !self.prog_entry.is_empty() {
                self.prog_entry.pop();
                self.prog_value = self.parse_entry();
            }
            return;
        }
        if let Some(n) = id.strip_prefix("prog-bit:") {
            if let Ok(bit) = n.parse::<u32>() {
                if bit < self.prog_word.bits() {
                    self.prog_value = self.prog_word.apply(self.prog_value ^ (1u64 << bit));
                    self.prog_entry.clear();
                    self.status = format!("Toggled bit {bit}.");
                }
            }
        }
    }

    fn press_named(&mut self, name: &str) {
        if matches!(name, "mc" | "mr") && self.calc.memory().is_none() {
            self.status = "Memory is empty.".into();
            return;
        }
        if name == "eq" {
            self.evaluate();
            return;
        }
        if let Some(fname) = name.strip_prefix("mfn-") {
            let fname: &'static str = match fname {
                "min" => "min",
                "max" => "max",
                "gcd" => "gcd",
                "lcm" => "lcm",
                "hypot" => "hypot",
                "ncr" => "ncr",
                "npr" => "npr",
                "atan2" => "atan2",
                "logb" => "logb",
                "nthroot" => "nthroot",
                "pow" => "pow",
                _ => return,
            };
            self.calc.press(Key::MultiFunc(fname));
            self.status =
                format!("{fname}( open: separate arguments with the comma key, = evaluates.");
            return;
        }
        if name == "comma" {
            if self.calc.comma_available() {
                self.calc.press(Key::Comma);
            } else {
                self.status =
                    "Comma separates arguments inside a multi-argument call (min, gcd, ...)."
                        .into();
            }
            return;
        }
        let key = match name {
            "0" | "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" => {
                Key::Digit(name.as_bytes()[0] - b'0')
            }
            "dot" => Key::Dot,
            "add" => Key::Add,
            "sub" => Key::Sub,
            "mul" => Key::Mul,
            "div" => Key::Div,
            "mod" => Key::Mod,
            "pow" => Key::Pow,
            "lp" => Key::LParen,
            "rp" => Key::RParen,
            "pct" => Key::Percent,
            "fact" => Key::Factorial,
            "neg" => Key::Negate,
            "recip" => Key::Reciprocal,
            "sq" => Key::Square,
            "eq" => Key::Equals,
            "clear" => Key::Clear,
            "ce" => Key::ClearEntry,
            "back" => Key::Backspace,
            "mc" => Key::MemoryClear,
            "mr" => Key::MemoryRecall,
            "madd" => Key::MemoryAdd,
            "msub" => Key::MemorySub,
            "ms" => Key::MemoryStore,
            "angle" => Key::ToggleAngle,
            "pi" => Key::Constant("pi"),
            "e" => Key::Constant("e"),
            "sin" => Key::Func("sin"),
            "cos" => Key::Func("cos"),
            "tan" => Key::Func("tan"),
            "asin" => Key::Func("asin"),
            "acos" => Key::Func("acos"),
            "atan" => Key::Func("atan"),
            "sinh" => Key::Func("sinh"),
            "cosh" => Key::Func("cosh"),
            "tanh" => Key::Func("tanh"),
            "ln" => Key::Func("ln"),
            "log" => Key::Func("log"),
            "log2" => Key::Func("log2"),
            "sqrt" => Key::Func("sqrt"),
            "cbrt" => Key::Func("cbrt"),
            "abs" => Key::Func("abs"),
            "exp" => Key::Func("exp"),
            "floor" => Key::Func("floor"),
            "ceil" => Key::Func("ceil"),
            "round" => Key::Func("round"),
            "gamma" => Key::Func("gamma"),
            "phi" => Key::Constant("phi"),
            _ => return,
        };
        self.calc.press(key);
        if let Some(err) = self.calc.error() {
            self.status = err.to_string();
        } else {
            match name {
                "angle" => {
                    self.status = format!("Angle mode {}.", self.calc.angle.label());
                }
                "mc" => self.status = "Memory cleared.".into(),
                "mr" => {
                    if let Some(m) = self.calc.memory() {
                        self.status = format!("Memory recalled: {}.", format_number(m));
                    }
                }
                "ms" | "madd" | "msub" => {
                    if let Some(m) = self.calc.memory() {
                        self.status = format!("Memory = {}.", format_number(m));
                    }
                }
                _ => {}
            }
        }
        // Persist last so a save failure overwrites the
        // success line instead of being hidden behind it.
        if matches!(name, "mc" | "madd" | "msub" | "ms" | "angle") {
            self.persist();
        }
    }

    fn unit_type(&mut self, c: char) {
        if self.unit_value == "0" && c.is_ascii_digit() {
            self.unit_value = c.to_string();
        } else if c == '.' {
            if !self.unit_value.contains('.')
                && !self.unit_value.contains(['e', 'E'])
                && self.unit_value.len() < MAX_UNIT_CHARS
            {
                self.unit_value.push('.');
            }
        } else if c.is_ascii_digit() && self.unit_value.len() < MAX_UNIT_CHARS {
            self.unit_value.push(c);
        }
    }

    fn unit_result(&self) -> Option<f64> {
        let value: f64 = self.unit_value.parse().ok()?;
        if !value.is_finite() {
            return None;
        }
        convert(
            &CATEGORIES[self.unit_cat],
            value,
            self.unit_from,
            self.unit_to,
        )
    }

    fn parse_entry(&self) -> u64 {
        if self.prog_entry.is_empty() {
            return self.prog_value;
        }
        crabby_calculator::parse_int(&self.prog_entry, self.prog_base, self.prog_word)
            .unwrap_or(self.prog_value)
    }

    fn prog_digit(&mut self, d: u32) {
        if !self.prog_base.digit_ok(d) {
            return;
        }
        if self.prog_entry.len() >= 64 {
            return;
        }
        self.prog_entry
            .push(char::from_digit(d, 16).unwrap().to_ascii_uppercase());
        self.prog_value = self.parse_entry();
    }

    fn prog_op(&mut self, op: BitOp) {
        if op.is_unary() {
            self.prog_value = op.apply(self.prog_value, 0, self.prog_word);
            self.prog_entry.clear();
            self.status = "NOT applied within the word size.".into();
            return;
        }
        // Chain: resolve any pending operation first.
        self.prog_equals();
        self.prog_pending = Some((self.prog_value, op));
        self.prog_entry.clear();
        self.status = format!("{} pending: enter the second operand, then =.", op.label());
    }

    fn prog_equals(&mut self) {
        if let Some((a, op)) = self.prog_pending.take() {
            self.prog_value = op.apply(a, self.prog_value, self.prog_word);
            self.prog_entry.clear();
            self.status = format!(
                "Result {} ({}).",
                crabby_calculator::format_int(self.prog_value, Base::Dec, self.prog_word),
                crabby_calculator::format_int(self.prog_value, Base::Hex, self.prog_word)
            );
        }
    }
}

// ---------- drawing ----------

/// Politeness for a status line: failures interrupt, results
/// and confirmations queue politely.
fn announcement_for(status: &str) -> LiveRegion {
    let lower = status.to_ascii_lowercase();
    if [
        "error",
        "refused",
        "could not",
        "invalid",
        "undefined",
        "division by zero",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
    {
        LiveRegion::Assertive
    } else {
        LiveRegion::Polite
    }
}

fn draw(app: &mut App, text: &Text, fb: &mut Framebuffer, w: f32, h: f32, scale: f32) {
    // Accessibility settings (high contrast, reduced
    // transparency) resolve through the shared surface; the
    // design tokens and shared palette derive from them.
    let design = app.design();
    let high_contrast = app.high_contrast();
    let pal = design.pal(&app.a11y, high_contrast);
    let ctx = DrawCtx {
        design,
        pal,
        w,
        h,
        high_contrast,
    };
    app.hits.clear();
    let mut p = Painter::new(fb);
    p.set_scale(scale);
    chrome::draw_background(&mut p, &ctx);
    chrome::draw_title_bar(app, text, &mut p, &ctx);

    // Content group: capped and centred on wide displays so
    // keypads/cards keep calculator proportions instead of
    // stretching to desktop width; history tape on the right
    // when there is room.
    let hist_w = if w >= 980.0 { 300.0 } else { 0.0 };
    let group_w = (w - 32.0).min(1600.0).max(0.0);
    let group_x = (w - group_w) / 2.0;
    let main_w = group_w - hist_w - if hist_w > 0.0 { 12.0 } else { 0.0 };
    let pill = Rect::new(
        group_x,
        suite::title_h() + 10.0,
        group_w,
        command_bar::COMMAND_H,
    );
    command_bar::draw_command_bar(app, text, &mut p, &ctx, pill);

    let content_y = pill.bottom() + 12.0;
    let content_h = h - suite::status_h() - content_y - 14.0;
    match app.tab {
        0 => content::draw_keypad_tab(
            app, text, &mut p, group_x, content_y, main_w, content_h, &ctx, false,
        ),
        1 => content::draw_keypad_tab(
            app, text, &mut p, group_x, content_y, main_w, content_h, &ctx, true,
        ),
        2 => content::draw_units_tab(
            app, text, &mut p, group_x, content_y, main_w, content_h, &ctx,
        ),
        3 => content::draw_prog_tab(
            app, text, &mut p, group_x, content_y, main_w, content_h, &ctx,
        ),
        4 => content::draw_graph_tab(
            app, text, &mut p, group_x, content_y, main_w, content_h, &ctx,
        ),
        _ => content::draw_date_stats_tab(
            app, text, &mut p, group_x, content_y, main_w, content_h, &ctx,
        ),
    }
    if hist_w > 0.0 {
        sidebar::draw_history(
            app,
            text,
            &mut p,
            group_x + main_w + 12.0,
            content_y,
            hist_w,
            content_h,
            &ctx,
        );
    }

    let right = match app.tab {
        2 => app.lang.tr("hint.no_currency"),
        3 => app.lang.tr("hint.bits"),
        4 => app.lang.tr("hint.graph"),
        5 => app.lang.tr("hint.dates"),
        _ => app.lang.tr("hint.copy_paste"),
    };
    chrome::draw_status_bar(app, text, &mut p, &ctx, right);
    app.hits.push_semantic(
        Rect::new(
            16.0,
            h - suite::status_h(),
            (w - 32.0).max(80.0),
            suite::status_h(),
        ),
        "status",
        HitMeta::button(format!("{}: {}", app.lang.tr("status.prefix"), app.status))
            .role(ui::Role::StatusBar)
            .disabled(true),
    );
    // Live region: every status change is announced once
    // (assertive for errors/refusals, polite otherwise), so a
    // screen-reader user hears results and failures without
    // hunting for the status bar. The shared publish path
    // drains announcements to AT (cross-lane note in PR).
    if app.status != app.last_announced {
        let at_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        app.a11y
            .announce(app.status.clone(), announcement_for(&app.status), at_ms);
        app.last_announced = app.status.clone();
    }
    // One registry for pointer, keyboard and AT: sync this
    // frame's controls, then paint the focus ring on top.
    app.a11y.sync_hits(&app.hits);
    app.a11y.draw_focus_ring(&mut p, &pal);
    // Publish the audited snapshot for the AT-SPI bridge.
    // Audit issues are a test concern; publishing never blocks
    // drawing.
    if let (Some(node), _issues) = app
        .a11y
        .publish("Crabby Calculator", Rect::new(0.0, 0.0, w, h))
    {
        app.a11y_shared.set(node);
    }
}

// ---------- args + main ----------

struct Args {
    theme: Option<ThemeKind>,
    render: Option<String>,
    demo: bool,
    help: bool,
    tab: Option<usize>,
    store: Option<PathBuf>,
    lang: Option<Lang>,
}

fn parse_args() -> Result<Args, String> {
    parse_args_from(std::env::args().skip(1))
}

fn parse_args_from<I: Iterator<Item = String>>(args: I) -> Result<Args, String> {
    let mut a = Args {
        theme: None,
        render: None,
        demo: false,
        help: false,
        tab: None,
        store: None,
        lang: None,
    };
    let mut it = args;
    while let Some(arg) = it.next() {
        let (key, inline) = match arg.split_once('=') {
            Some((k, v)) => (k.to_string(), Some(v.to_string())),
            None => (arg.clone(), None),
        };
        let value = |it: &mut I, name: &str| -> Result<String, String> {
            match inline.clone() {
                Some(v) if !v.is_empty() => Ok(v),
                Some(_) => Err(format!("{name} needs a non-empty value")),
                None => match it.next() {
                    // A following flag is not a value: silently
                    // treating "--demo" as a store path would
                    // write history to a file named --demo.
                    Some(v) if !v.starts_with("--") && !v.is_empty() => Ok(v),
                    _ => Err(format!("{name} needs a value")),
                },
            }
        };
        match key.as_str() {
            "--help" | "-h" if inline.is_none() => a.help = true,
            "--demo" if inline.is_none() => a.demo = true,
            "--theme" => {
                let v = value(&mut it, "--theme")?;
                a.theme = Some(
                    suite::theme_from_str(&v)
                        .ok_or_else(|| format!("unknown theme {v:?} (light|dark|glass)"))?,
                );
            }
            "--render" => a.render = Some(value(&mut it, "--render")?),
            "--store" => a.store = Some(PathBuf::from(value(&mut it, "--store")?)),
            "--lang" | "--locale" => {
                let v = value(&mut it, "--locale")?;
                a.lang = Some(Lang::try_from_tag(&v).ok_or_else(|| {
                    format!("unsupported locale {v:?} (en|es|fr|de; region tags ok)")
                })?);
            }
            "--tab" => {
                let v = value(&mut it, "--tab")?;
                a.tab = Some(match v.to_ascii_lowercase().as_str() {
                    "standard" => 0,
                    "scientific" => 1,
                    "units" => 2,
                    "programmer" => 3,
                    "graphing" => 4,
                    "date" | "stats" | "date-stats" => 5,
                    _ => return Err(format!("unknown tab {v:?}")),
                });
            }
            other => return Err(format!("unknown argument {other:?} (try --help)")),
        }
    }
    Ok(a)
}

const HELP: &str = "\
Crabby Calculator — standard, scientific, units, programmer,
graphing, and date/statistics modes

Usage: crabby-calculator [--theme light|dark|glass] [--demo]
                         [--store PATH] [--render out.png]

  --theme <name>   Start in Light, Dark or Glass (default: light;
                   env CRABBY_CALCULATOR_THEME works too)
  --demo           Seeded history/memory, labelled DEMO DATA
  --store <path>   Persist history, memory, angle, graph and
                   GUI state (default: per-OS config dir;
                   env CRABBY_CALCULATOR_STORE relocates,
                   =off disables; demo/render never write)
  --tab <name>     Start on standard|scientific|units|programmer|graphing|date
  --locale <tag>   UI language en|es|fr|de (region tags ok;
                   --lang is an alias; unsupported tags are an
                   error. Env CRABBY_CALCULATOR_LANG /
                   CRABBY_LOCALE / LC_ALL / LANG stay lenient)
  --render <path>  Render one frame headlessly to a PNG and exit
                   (demo state; env CRABBY_CALCULATOR_RENDER too)
  --help           This text

The Scientific tab's multi-argument row (min/max/gcd/lcm/hypot/
ncr/npr/atan2/logb/nthroot/pow) wraps the current value as the
first argument; the comma key separates further arguments and
is disabled outside such a call.
Typed/pasted expressions also reach the special functions
airyai/airybi/fresnelc/fresnels/expinte1/si/ci/dawson/eta/
ellipk/ellipe and hurwitzzeta(s,a)/legendrep(n,x)/
hermite(n,x)/laguerre(n,x)/bvncdf(h,k,rho)/kepler(m,e);
outside their domains they are errors, not approximations.
Keyboard: digits/operators type the expression, Enter evaluates,
Backspace deletes a token, Esc clears, Ctrl+C copies the result,
Ctrl+V pastes an expression. Tab/Shift+Tab move keyboard focus
through every control, arrows move within groups (keypad, unit
lists, bit grid, history) and onto tabs, Enter/Space activates
the focused control; typing or clicking restores Enter=evaluate.
Graphing plots up to 4 functions in x (radians) with legend
toggles and intersections.
Honest limits: no currency conversion (live rates need a
network service); the AT-SPI semantics tree is published on
Unix but not yet verified with a real screen reader.
";

/// Headless screenshot state selection (`CRABBY_CALCULATOR_RENDER_STATE`).
/// Each named state drives the real app model (tab, expression,
/// unit selection, programmer value) so the render shows a
/// genuinely reachable surface; unknown names are inert.
/// Returns true when the state was recognised. The a11y-focus
/// keyboard traversal itself happens in the render branch,
/// after a warm draw registers the controls.
fn apply_render_state(app: &mut App, state: &str) -> bool {
    match state {
        "a11y-focus" => {
            app.tab = 1;
            app.status =
                "Keyboard focus on the keypad. Tab moves, arrows move in groups, Enter activates."
                    .into();
        }
        "multi-arg" => {
            app.tab = 1;
            app.calc.set_expression("hypot(3,4)+min(9,4,7)");
            app.status =
                "Multi-argument keys: value becomes first argument, comma separates the rest."
                    .into();
        }
        "tangent" => {
            // Tangential touch: (x-1.373)^2+1 kisses y=1 without
            // crossing; the intersection marker/list must show it
            // even though no grid point lands on x=1.373.
            app.tab = 4;
            app.graph.functions =
                vec![GraphFunction::new("(x-1.373)^2+1"), GraphFunction::new("1")];
            app.graph.selected = 0;
            app.graph.range = 5.0;
            app.graph_cache = None;
            app.status =
                "Tangential touch: curves that kiss without crossing are listed as intersections."
                    .into();
        }
        "standard" => {
            app.tab = 0;
            app.calc.set_expression("128*62-144");
            app.status = "Standard mode: basic keypad with history tape and memory.".into();
        }
        "units" => {
            app.tab = 2;
            app.unit_cat = 0; // Length
            app.unit_from = 7; // Mile
            app.unit_to = 3; // Kilometre
            app.unit_value = "26.2".into();
            app.status =
                "Units: 26.2 miles in kilometres. No currency conversion (needs live rates)."
                    .into();
        }
        "programmer" => {
            app.tab = 3;
            app.prog_value = 0xC0FF_EE42;
            app.prog_base = Base::Hex;
            app.prog_word = WordSize::Bits32;
            app.prog_pending = None;
            app.prog_entry.clear();
            app.status = "Programmer mode: hex value with clickable bit grid.".into();
        }
        "frequency-units" => {
            app.tab = 2;
            if let Some(i) = CATEGORIES.iter().position(|c| c.name == "Frequency") {
                app.unit_cat = i;
                app.unit_from = 3; // GHz
                app.unit_to = 2; // MHz
                app.unit_value = "2.4".into();
                app.status = "Frequency conversion.".into();
            }
        }
        "stats-depth" => {
            app.tab = 5;
            app.stats_text = "1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 100".into();
            app.status =
                "Statistics: percentiles, trimmed mean, MAD, standard error, Spearman.".into();
        }
        "i18n-fr" => {
            app.lang = Lang::Fr;
            app.tab = 0;
            app.status = Lang::Fr.tr("status.ready").into();
        }
        "i18n-es" => {
            app.lang = Lang::Es;
            app.tab = 2;
            app.status = Lang::Es.tr("status.ready").into();
        }
        "error" => {
            app.tab = 1;
            app.calc.set_expression("sqrt(-1)");
            app.evaluate();
        }
        "empty-history" => {
            app.tab = 0;
            app.calc.history.clear();
            app.calc.set_memory(None);
            app.status = app.lang.tr("status.ready").into();
        }
        "scientific" => {
            app.tab = 1;
            app.status = "Scientific: function keys wrap the current expression.".into();
        }
        "graphing" => {
            app.tab = 4;
            app.status =
                "Graphing: up to 4 functions in x (radians), legend toggles and intersections."
                    .into();
        }
        "date-stats" => {
            app.tab = 5;
            app.status = "Date difference, dataset statistics and loan maths.".into();
        }
        "graph-empty" => {
            app.tab = 4;
            for f in &mut app.graph.functions {
                f.visible = false;
            }
            app.graph_cache = None;
            app.status = "No visible function: show a legend slot to plot.".into();
        }
        "stats-empty" => {
            app.tab = 5;
            app.stats_text.clear();
            app.status = "Statistics: type a dataset to summarize it.".into();
        }
        _ => return false,
    }
    true
}

fn main() {
    platform::enable_dpi_awareness();
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("crabby-calculator: {e}");
            std::process::exit(2);
        }
    };
    if args.help {
        print!("{HELP}");
        return;
    }
    let kind = args.theme.unwrap_or_else(|| {
        match std::env::var("CRABBY_CALCULATOR_THEME") {
            Ok(v) if !v.is_empty() => suite::theme_from_str(&v).unwrap_or_else(|| {
                eprintln!("crabby-calculator: ignoring unknown CRABBY_CALCULATOR_THEME {v:?} (light|dark|glass)");
                ThemeKind::Light
            }),
            _ => ThemeKind::Light,
        }
    });
    let render = args
        .render
        .clone()
        .or_else(|| std::env::var("CRABBY_CALCULATOR_RENDER").ok())
        .filter(|v| !v.is_empty());
    let demo = args.demo || render.is_some();
    // Persistence is on by default (per-OS config dir);
    // --store relocates, CRABBY_CALCULATOR_STORE=off disables,
    // demo/render never touch the real file.
    let store = if demo {
        None
    } else {
        resolve_store(
            args.store.clone(),
            std::env::var("CRABBY_CALCULATOR_STORE").ok(),
            |name| std::env::var(name).ok(),
        )
    };
    let lang_explicit = args.lang.is_some()
        || [
            "CRABBY_CALCULATOR_LANG",
            "CRABBY_CALCULATOR_LOCALE",
            "CRABBY_LANG",
            "CRABBY_LOCALE",
            "LC_ALL",
            "LC_MESSAGES",
            "LANG",
        ]
        .iter()
        .any(|v| {
            std::env::var(v)
                .map(|s| !s.trim().is_empty())
                .unwrap_or(false)
        });
    let lang = args
        .lang
        .unwrap_or_else(|| Lang::from_env(|name| std::env::var(name).ok()));
    let theme_explicit = args.theme.is_some()
        || std::env::var("CRABBY_CALCULATOR_THEME")
            .map(|v| !v.is_empty())
            .unwrap_or(false);
    // Shared density/scale/text settings drive chrome text,
    // buttons and rows (Text::load publishes them once too).
    crabby_suite_ui::load_and_publish_density();
    let mut app = App::with_store_lang(kind, demo, store, lang, lang_explicit, theme_explicit);
    if let Some(tab) = args.tab {
        app.tab = tab;
    }
    let text = Text::load();

    // Render states are screenshot fixtures: never mutate an
    // interactive session from a leaked env var, and never
    // silently produce a default screenshot for a typo.
    if render.is_some() {
        if let Ok(state) = std::env::var("CRABBY_CALCULATOR_RENDER_STATE") {
            if !state.is_empty() && !apply_render_state(&mut app, &state) {
                eprintln!("crabby-calculator: unknown CRABBY_CALCULATOR_RENDER_STATE {state:?}");
                std::process::exit(2);
            }
        }
    }
    if let Some(path) = render {
        // Screenshot QA sizes (2560x1440 desktop, 1440x900
        // laptop); bounds keep a hostile env value from
        // allocating an unbounded framebuffer.
        let (w, h) = match std::env::var("CRABBY_CALCULATOR_RENDER_SIZE") {
            Err(_) => (1280u32, 820u32),
            Ok(v) => match parse_render_size(&v) {
                Some(sz) => sz,
                None => {
                    eprintln!(
                        "crabby-calculator: CRABBY_CALCULATOR_RENDER_SIZE must be WxH within 640x480..5120x2880"
                    );
                    std::process::exit(2);
                }
            },
        };
        let mut fb = Framebuffer::new(w, h);
        if std::env::var("CRABBY_CALCULATOR_RENDER_STATE").as_deref() == Ok("a11y-focus") {
            // Warm draw registers the controls; Tab through to
            // the keypad group so the focus ring is visible.
            draw(&mut app, &text, &mut fb, w as f32, h as f32, 1.0);
            for _ in 0..16 {
                if app.a11y.focused_id() == Some("key:sin") {
                    break;
                }
                app.handle_key(PKey::Tab, Modifiers::NONE);
            }
        }
        draw(&mut app, &text, &mut fb, w as f32, h as f32, 1.0);
        let png = crabby_suite_ui::encode_png_argb(fb.pixels(), w, h);
        if png.is_empty() {
            eprintln!("crabby-calculator: render encoding failed; nothing written");
            std::process::exit(1);
        }
        if let Some(parent) = PathBuf::from(&path).parent() {
            if !parent.as_os_str().is_empty() {
                if let Err(e) = std::fs::create_dir_all(parent) {
                    eprintln!("crabby-calculator: cannot create {}: {e}", parent.display());
                    std::process::exit(1);
                }
            }
        }
        if let Err(e) = std::fs::write(&path, png) {
            eprintln!("crabby-calculator: cannot write {path}: {e}");
            std::process::exit(1);
        }
        println!("rendered {path} ({w}x{h})");
        return;
    }

    let config = WindowConfig {
        title: "Crabby Calculator".into(),
        width: 1120,
        height: 760,
    };
    let mut window = match create_window(&config) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("crabby-calculator: {e}");
            std::process::exit(1);
        }
    };
    let (mut w, mut h) = window.size();
    // AT-SPI bridge: serves the published tree and queues
    // Action/EditableText/Selection commands back to the app.
    // Graceful when no a11y bus is present; CRABBY_A11Y_DISABLE=1
    // opts out, as in Explorer and Clock.
    #[cfg(unix)]
    let _a11y_server = if std::env::var_os("CRABBY_A11Y_DISABLE").is_none() {
        Some(ui::atspi_server::spawn(
            ui::atspi_server::AtspiConfig::from_env("Crabby Calculator"),
            app.a11y_shared.clone(),
        ))
    } else {
        None
    };
    // Shared damage + pacing (same pickup as Paint/Text
    // Editor/Terminal): two retained framebuffers swapped
    // after each present. draw() repaints every region over
    // an opaque background, so the back buffer needs no
    // clearing; `compute_damage` against the previously
    // presented frame gives exact device-pixel damage
    // (empty = skip the present, full/near-full = full
    // present via the shared partial-present policy, never
    // downgraded). The pacer only ever delays a present —
    // `dirty` is never cleared without presenting.
    let mut back: Option<Framebuffer> = None;
    let mut presented: Option<Framebuffer> = None;
    let mut pacer = suite::motion::frame_pacer();
    let mut dirty = true;
    // True when this iteration's redraw was triggered by
    // pointer motion alone (hover): those presents are paced
    // to display rate; discrete actions present immediately.
    let mut pointer_dirty = false;
    loop {
        match window.next_event(Duration::from_millis(120)) {
            Some(Event::Close) => {
                app.persist();
                break;
            }
            Some(Event::Resize { width, height }) => {
                w = width;
                h = height;
                dirty = true;
            }
            Some(Event::MouseMove { x, y, .. }) => {
                app.hover = Point::new(x as f32, y as f32);
                if !dirty {
                    pointer_dirty = true;
                }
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
            Some(Event::Text(s)) => {
                if app.kb_focus && s.trim().is_empty() {
                    // Space already activated the focused control
                    // as a key event; do not also type it.
                } else {
                    app.clear_kb_focus();
                    app.type_text(&s);
                    dirty = true;
                }
            }
            Some(Event::PasteText(s)) => {
                app.clear_kb_focus();
                app.set_expression_input(&s, "Pasted");
                dirty = true;
            }
            Some(Event::Key {
                key,
                pressed: true,
                modifiers,
            }) if app.handle_key(key, modifiers) => {
                dirty = true;
            }
            Some(Event::Key {
                key,
                pressed: true,
                modifiers,
            }) => {
                let primary = modifiers.primary();
                match key {
                    PKey::Char(c) if primary && c.eq_ignore_ascii_case(&'c') => {
                        app.activate("copy-result")
                    }
                    PKey::Char(c) if primary && c.eq_ignore_ascii_case(&'v') => {
                        app.want_paste = true
                    }
                    PKey::Enter => match app.tab {
                        3 => app.prog_equals(),
                        4 => {
                            app.persist();
                            app.status = format!(
                                "Graphing {} = {} (radians).",
                                GraphFunction::label(app.graph.selected),
                                app.graph.selected_expr()
                            );
                        }
                        2 | 5 => {}
                        _ => app.evaluate(),
                    },
                    PKey::Escape => match app.tab {
                        2 => app.unit_value = "0".into(),
                        3 => app.activate("prog-clear"),
                        4 => app.activate("graph-clear"),
                        5 => app.focus_stats = false,
                        _ => app.calc.press(Key::Clear),
                    },
                    PKey::Backspace => match app.tab {
                        2 => app.activate("unit-back"),
                        3 => app.activate("prog-back"),
                        4 => {
                            app.graph.selected_expr_mut().pop();
                            app.persist();
                        }
                        5 => {
                            if app.focus_stats {
                                app.stats_text.pop();
                            }
                        }
                        _ => app.calc.press(Key::Backspace),
                    },
                    _ => {}
                }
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
        if app.want_paste {
            app.want_paste = false;
            window.request_clipboard_text();
        }
        if dirty {
            // Frame pacing (shared pacer, suite motion
            // token): cap pointer-motion presents at display
            // rate instead of pointer-event rate. The wait
            // only delays; the redraw below still happens in
            // full, so no damage is lost or downgraded.
            if pointer_dirty {
                pacer.request_redraw();
                if let Some(wait) = pacer.wait_duration(Instant::now()) {
                    if !wait.is_zero() {
                        std::thread::sleep(wait);
                    }
                }
            }
            let scale = window.scale_factor();
            let (pw, ph) = ((w as f32 * scale) as u32, (h as f32 * scale) as u32);
            let (pw, ph) = (pw.max(1), ph.max(1));
            let fb = back.get_or_insert_with(|| Framebuffer::new(pw, ph));
            if fb.width() != pw || fb.height() != ph {
                *fb = Framebuffer::new(pw, ph);
            }
            let prev = presented.get_or_insert_with(|| Framebuffer::new(pw, ph));
            if prev.width() != pw || prev.height() != ph {
                *prev = Framebuffer::new(pw, ph);
            }
            draw(&mut app, &text, fb, w as f32, h as f32, scale);
            let damage = fb.compute_damage(prev);
            if !damage.is_empty() {
                match render::framebuffer::partial_present_region(&damage, pw, ph) {
                    Some(region) => window.present_region(fb.pixels(), pw, ph, region),
                    None => window.present(fb.pixels(), pw, ph),
                }
            }
            // The just-drawn frame is now the presented one
            // (also when damage was empty: it is identical);
            // the old presented buffer becomes the next back
            // buffer and is fully repainted next frame.
            std::mem::swap(&mut back, &mut presented);
            pacer.record_present(Instant::now());
            dirty = false;
            pointer_dirty = false;
        }
    }
}

#[cfg(test)]
mod gui_wiring_tests {
    use super::*;

    #[test]
    fn stats_dataset_has_outlier_for_analysis_rows() {
        let app = App::new(ThemeKind::Light, true);
        let values = parse_dataset(&app.stats_text).unwrap();
        assert_eq!(outliers(&values), vec![42.0]);
        assert!(geometric_mean(&values).is_some());
        assert!(histogram(&values).len() > 1);
        assert!(
            crabby_calculator::graph::derivative("x^2", 0.0)
                .unwrap()
                .abs()
                < 0.001
        );
    }

    #[test]
    fn store_persists_history_and_demo_never_writes() {
        let dir = std::env::temp_dir().join(format!("crabby-calc-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("calc.store");
        let _ = std::fs::remove_file(&path);
        let mut app = App::with_store(ThemeKind::Light, false, Some(path.clone()));
        app.calc.set_expression("6*7");
        app.press_named("eq");
        assert!(path.exists(), "equals writes the store");
        let back = App::with_store(ThemeKind::Light, false, Some(path.clone()));
        assert_eq!(back.calc.history.len(), 1);
        assert_eq!(back.calc.history[0].result, 42.0);
        // Demo with a store path must not touch it.
        let demo_path = dir.join("demo.store");
        let _ = std::fs::remove_file(&demo_path);
        let mut demo = App::with_store(ThemeKind::Light, true, Some(demo_path.clone()));
        demo.press_named("eq");
        assert!(!demo_path.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn graph_actions_select_toggle_add_remove() {
        let mut app = App::new(ThemeKind::Dark, true);
        assert_eq!(app.graph.functions.len(), 4);
        assert_eq!(app.graph.visible_count(), 3);
        app.activate("graph-select:1");
        assert_eq!(app.graph.selected, 1);
        assert_eq!(app.graph.selected_expr(), "cos(x)");
        app.activate("graph-toggle:3");
        assert!(app.graph.functions[3].visible);
        app.activate("graph-add");
        assert_eq!(app.graph.functions.len(), 4, "cap holds");
        app.activate("graph-remove:3");
        assert_eq!(app.graph.functions.len(), 3);
        app.activate("graph-add");
        assert_eq!(app.graph.functions.len(), 4);
        assert_eq!(app.graph.selected, 3);
        app.activate("graph-preset:tan(x)");
        assert_eq!(app.graph.selected_expr(), "tan(x)");
        // Slot colours are distinct in every theme.
        for kind in [ThemeKind::Light, ThemeKind::Dark, ThemeKind::Glass] {
            let themed = App::new(kind, true);
            let pal = themed.design().pal(&themed.a11y, false);
            let colors: Vec<_> = (0..4)
                .map(|i| content::graph_color(&pal, i).to_argb_u32())
                .collect();
            let mut dedup = colors.clone();
            dedup.sort_unstable();
            dedup.dedup();
            assert_eq!(dedup.len(), 4, "{kind:?} slot colours distinct");
        }
    }

    #[test]
    fn store_persists_graph_functions() {
        let dir =
            std::env::temp_dir().join(format!("crabby-calc-graph-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("calc.store");
        let _ = std::fs::remove_file(&path);
        let mut app = App::with_store(ThemeKind::Light, false, Some(path.clone()));
        app.activate("graph-add");
        app.activate("graph-preset:x^2 - 2");
        app.activate("graph-toggle:0");
        let back = App::with_store(ThemeKind::Light, false, Some(path.clone()));
        assert_eq!(back.graph.functions.len(), 2);
        assert_eq!(back.graph.selected, 1);
        assert_eq!(back.graph.selected_expr(), "x^2 - 2");
        assert!(!back.graph.functions[0].visible);
        let _ = std::fs::remove_dir_all(&dir);
    }
    fn drawn_app(tab: usize) -> App {
        let mut app = App::new(ThemeKind::Light, true);
        app.tab = tab;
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
    fn every_tab_publishes_named_controls() {
        // No plain-push controls left in Calculator: every
        // registered hit carries a human accessible name, and
        // every tab's tree passes the semantics audit.
        for tab in 0..TABS.len() {
            let app = drawn_app(tab);
            assert!(!app.hits.is_empty(), "tab {tab}");
            for (_rect, id, meta) in app.hits.entries() {
                assert_ne!(meta.label, id, "tab {tab}: unnamed control {id}");
                assert!(!meta.label.trim().is_empty(), "tab {tab}: {id}");
            }
            let (_node, issues) = app
                .a11y
                .publish("Crabby Calculator", Rect::new(0.0, 0.0, 1280.0, 820.0));
            assert!(
                issues.iter().all(|i| i.severity != ui::Severity::Error),
                "tab {tab}: {issues:?}"
            );
        }
    }

    #[test]
    fn keyboard_tab_reaches_keypad_and_enter_activates() {
        let mut app = drawn_app(1);
        let mut seen = Vec::new();
        for _ in 0..40 {
            assert!(app.handle_key(PKey::Tab, Modifiers::NONE));
            redraw(&mut app);
            assert_eq!(app.tab, 1, "Tab traversal must not switch tabs");
            if let Some(id) = app.a11y.focused_id() {
                seen.push(id.to_string());
            }
            if app.a11y.focused_id() == Some("key:sin") {
                break;
            }
        }
        assert_eq!(app.a11y.focused_id(), Some("key:sin"), "{seen:?}");
        assert!(seen.iter().any(|id| id.starts_with("theme:")), "{seen:?}");
        assert!(seen.iter().any(|id| id.starts_with("tab:")), "{seen:?}");
        assert!(seen.iter().any(|id| id == "expression"), "{seen:?}");
        assert!(app.kb_focus);
        // Enter activates the keyboard-focused key instead of
        // evaluating: focus Equals and press it.
        assert!(app.a11y.focus("key:eq"));
        let history = app.calc.history.len();
        assert!(app.handle_key(PKey::Enter, Modifiers::NONE));
        assert_eq!(app.calc.history.len(), history + 1);
        // Typing returns Enter to evaluate (not consumed here).
        app.clear_kb_focus();
        assert!(!app.kb_focus);
        assert!(!app.handle_key(PKey::Enter, Modifiers::NONE));
        // Shift+Tab moves backwards; Alt+C jumps to Copy.
        let before = app.a11y.focused_id().unwrap().to_string();
        app.handle_key(
            PKey::Tab,
            Modifiers {
                shift: true,
                ..Modifiers::NONE
            },
        );
        assert_ne!(app.a11y.focused_id(), Some(before.as_str()));
        assert!(app.handle_key(
            PKey::Char('c'),
            Modifiers {
                alt: true,
                ..Modifiers::NONE
            }
        ));
        assert_eq!(app.a11y.focused_id(), Some("copy-result"));
    }

    #[test]
    fn click_then_enter_still_evaluates() {
        // Pointer parity: clicking a key must not turn the next
        // Enter into a repeat press of that key.
        let mut app = drawn_app(0);
        let rect = app
            .hits
            .entries()
            .find(|(_, id, _)| *id == "key:7")
            .map(|(r, _, _)| r)
            .expect("7 key");
        app.calc.set_expression("6*");
        app.click(rect.center());
        assert_eq!(app.calc.expression(), "6*7");
        assert!(!app.kb_focus);
        assert!(!app.handle_key(PKey::Enter, Modifiers::NONE));
    }

    #[test]
    fn tab_strip_arrows_select_tab() {
        let mut app = drawn_app(1);
        for _ in 0..8 {
            if app.a11y.focused_id() == Some("tab:1") {
                break;
            }
            app.handle_key(PKey::Tab, Modifiers::NONE);
        }
        assert_eq!(app.a11y.focused_id(), Some("tab:1"));
        app.handle_key(PKey::Right, Modifiers::NONE);
        assert_eq!(app.a11y.focused_id(), Some("tab:2"));
        assert_eq!(app.tab, 2, "arrowing onto a tab selects it");
    }

    #[test]
    fn atspi_tree_roles_names_and_states() {
        let app = drawn_app(3);
        let (node, issues) = app
            .a11y
            .publish("Crabby Calculator", Rect::new(0.0, 0.0, 1280.0, 820.0));
        assert!(
            issues.iter().all(|i| i.severity != ui::Severity::Error),
            "{issues:?}"
        );
        let node = node.expect("published tree");
        let find = |id: &str| {
            node.find_by_action_id(id)
                .unwrap_or_else(|| panic!("missing node {id}"))
        };
        assert_eq!(
            ui::atspi::AtspiRole::from_role(find("tab:3").role).name(),
            "page tab"
        );
        assert!(find("tab:3").state.selected, "active tab selected");
        assert_eq!(
            ui::atspi::AtspiRole::from_role(find("theme:light").role).name(),
            "radio button"
        );
        assert!(find("theme:light").state.checked, "active theme checked");
        // Programmer bits are toggle buttons carrying real state:
        // demo value 0xC0FFEE42 has bit 1 set and bit 0 clear.
        assert_eq!(
            ui::atspi::AtspiRole::from_role(find("prog-bit:1").role).name(),
            "toggle button"
        );
        assert!(find("prog-bit:1").state.checked);
        assert!(!find("prog-bit:0").state.checked);
        assert!(find("prog-base:HEX").state.checked);
        // Hex digit C is a digit, not a second Clear button.
        assert_eq!(find("prog-digit:C").name, "C");
        let mut hex = drawn_app(3);
        hex.activate("prog-clear");
        hex.activate("prog-digit:C");
        assert_eq!(hex.prog_value, 12);
        // Hex digits are disabled in decimal base, honestly.
        let mut dec = drawn_app(3);
        dec.activate("prog-base:DEC");
        redraw(&mut dec);
        let (node, _) = dec
            .a11y
            .publish("Crabby Calculator", Rect::new(0.0, 0.0, 1280.0, 820.0));
        let node = node.expect("published tree");
        assert!(
            node.find_by_action_id("prog-digit:A")
                .expect("A digit")
                .state
                .disabled
        );
        // Keypad names are spoken words; fields are entries.
        let app = drawn_app(1);
        let (node, _) = app
            .a11y
            .publish("Crabby Calculator", Rect::new(0.0, 0.0, 1280.0, 820.0));
        let node = node.expect("published tree");
        assert_eq!(node.find_by_action_id("key:eq").unwrap().name, "Equals");
        assert_eq!(node.find_by_action_id("key:div").unwrap().name, "Divide");
        assert_eq!(
            ui::atspi::AtspiRole::from_role(node.find_by_action_id("expression").unwrap().role)
                .name(),
            "entry"
        );
        // The bridge snapshot is the same tree.
        let (snapshot, _gen) = app.a11y_shared.snapshot();
        assert!(snapshot
            .expect("bridge snapshot")
            .find_by_action_id("key:eq")
            .is_some());
    }

    #[test]
    fn at_commands_route_through_activation() {
        let mut app = drawn_app(1);
        app.a11y_shared.push_command(ui::A11yCommand::SetText {
            action_id: "expression".into(),
            text: "6*7".into(),
        });
        assert!(app.poll_a11y_commands());
        assert_eq!(app.calc.expression(), "6*7");
        app.a11y_shared.push_command(ui::A11yCommand::Activate {
            action_id: "key:eq".into(),
        });
        assert!(app.poll_a11y_commands());
        assert_eq!(app.calc.display(), "42");
        // Editable fields on the other tabs, same caps as typing.
        app.a11y_shared.push_command(ui::A11yCommand::SetText {
            action_id: "graph-field".into(),
            text: "x^2 - 2".into(),
        });
        assert!(app.poll_a11y_commands());
        assert_eq!(app.tab, 4);
        assert_eq!(app.graph.selected_expr(), "x^2 - 2");
        app.a11y_shared.push_command(ui::A11yCommand::SetText {
            action_id: "unit-field".into(),
            text: "12.5".into(),
        });
        assert!(app.poll_a11y_commands());
        assert_eq!(app.tab, 2);
        assert_eq!(app.unit_value, "12.5");
        app.a11y_shared.push_command(ui::A11yCommand::SetText {
            action_id: "stats-field".into(),
            text: "1, 2, 3".into(),
        });
        assert!(app.poll_a11y_commands());
        assert_eq!(app.tab, 5);
        assert_eq!(app.stats_text, "1, 2, 3");
        // Selection on the Tabs group selects that tab; Focus on
        // a tab also selects it.
        let mut app = drawn_app(0);
        app.a11y_shared.push_command(ui::A11yCommand::SelectChild {
            action_id: "group:Tabs".into(),
            index: 3,
            mode: ui::SelectMode::Replace,
        });
        assert!(app.poll_a11y_commands());
        assert_eq!(app.tab, 3);
        redraw(&mut app);
        app.a11y_shared.push_command(ui::A11yCommand::Focus {
            action_id: "tab:2".into(),
        });
        assert!(app.poll_a11y_commands());
        assert_eq!(app.tab, 2);
        assert!(!app.poll_a11y_commands(), "queue drained");
    }

    #[test]
    fn multi_arg_strip_activates_and_comma_gates() {
        let mut app = drawn_app(1);
        // Every strip key is registered with a spoken name; the
        // comma starts disabled (demo expression is closed).
        for (_, id) in content::MULTI_KEYS {
            let meta = app
                .hits
                .entries()
                .find(|(_, hit, _)| *hit == format!("key:{id}"))
                .map(|(_, _, meta)| meta)
                .unwrap_or_else(|| panic!("missing key:{id}"));
            assert_ne!(meta.label, id);
            assert_eq!(meta.disabled, id == "comma", "key:{id}");
        }
        // Standard tab has no strip.
        let std_app = drawn_app(0);
        assert!(
            !std_app
                .hits
                .entries()
                .any(|(_, hit, _)| hit.starts_with("key:mfn-")),
            "strip is Scientific-only"
        );
        // Clicking through activation: value wraps as first
        // argument, comma separates, equals evaluates.
        app.calc.set_expression("48");
        app.activate("key:mfn-gcd");
        assert_eq!(app.calc.expression(), "gcd(48,");
        app.calc.type_char('3');
        app.calc.type_char('6');
        app.activate("key:comma");
        assert_eq!(app.calc.expression(), "gcd(48,36,");
        app.calc.type_char('1');
        app.calc.type_char('2');
        app.activate("key:eq");
        assert_eq!(app.calc.display(), "12");
        // Comma outside a call is inert and explains itself.
        app.calc.set_expression("1234");
        app.activate("key:comma");
        assert_eq!(app.calc.expression(), "1234");
        assert!(app.status.contains("Comma separates"));
    }

    #[test]
    fn disabled_memory_keys_are_registered_disabled() {
        // No memory stored: MC/MR announce as disabled and
        // activating them (pointer or AT) changes nothing.
        let mut app = App::new(ThemeKind::Light, false);
        app.tab = 0;
        redraw(&mut app);
        for id in ["key:mc", "key:mr"] {
            let meta = app
                .hits
                .entries()
                .find(|(_, hit, _)| *hit == id)
                .map(|(_, _, meta)| meta)
                .unwrap_or_else(|| panic!("missing {id}"));
            assert!(meta.disabled, "{id}");
        }
        app.calc.set_expression("5");
        app.activate("key:mr");
        assert_eq!(app.calc.expression(), "5");
    }

    #[test]
    fn alt_e_status_bar_and_expression_facts_registered() {
        // Branch-unique wins kept when merging onto main's
        // Calculator a11y: Alt+E evaluates, the status bar is
        // a labelled node, and the expression field name
        // carries angle mode (and memory when set).
        let app = drawn_app(0);
        let entries: Vec<_> = app.hits.entries().collect();
        let eq = entries
            .iter()
            .find(|(_, id, _)| *id == "key:eq")
            .expect("equals key registered");
        assert_eq!(eq.2.access_key, Some('e'));
        assert!(
            entries
                .iter()
                .any(|(_, id, meta)| *id == "status" && meta.label.starts_with("Status: ")),
            "status bar labelled"
        );
        let expr = entries
            .iter()
            .find(|(_, id, _)| *id == "expression")
            .expect("expression field registered");
        assert!(expr.2.label.contains("angle mode"), "{}", expr.2.label);
    }

    #[test]
    fn render_states_drive_standard_units_programmer_and_unknown_is_inert() {
        // Standard: basic keypad tab with a live expression.
        let mut app = App::new(ThemeKind::Light, true);
        assert!(apply_render_state(&mut app, "standard"));
        assert_eq!(app.tab, 0);
        assert_eq!(app.calc.expression(), "128*62-144");
        assert_eq!(app.calc.display(), "7,792");
        assert!(app.status.contains("Standard mode"));

        // Units: marathon distance, miles to kilometres.
        assert!(apply_render_state(&mut app, "units"));
        assert_eq!(app.tab, 2);
        assert_eq!(CATEGORIES[app.unit_cat].name, "Length");
        assert_eq!(CATEGORIES[app.unit_cat].units[app.unit_from].symbol, "mi");
        assert_eq!(CATEGORIES[app.unit_cat].units[app.unit_to].symbol, "km");
        let km = convert(
            &CATEGORIES[app.unit_cat],
            app.unit_value.parse().unwrap(),
            app.unit_from,
            app.unit_to,
        )
        .unwrap();
        assert!((km - 42.164_812_8).abs() < 1e-6, "{km}");

        // Programmer: hex value, 32-bit word, no pending op.
        assert!(apply_render_state(&mut app, "programmer"));
        assert_eq!(app.tab, 3);
        assert_eq!(app.prog_value, 0xC0FF_EE42);
        assert_eq!(app.prog_base, Base::Hex);
        assert_eq!(app.prog_word, WordSize::Bits32);
        assert!(app.prog_pending.is_none());
        assert!(app.prog_entry.is_empty());

        // Pre-existing states still select as before.
        assert!(apply_render_state(&mut app, "multi-arg"));
        assert_eq!(app.tab, 1);
        assert_eq!(app.calc.expression(), "hypot(3,4)+min(9,4,7)");
        assert!(apply_render_state(&mut app, "a11y-focus"));
        assert_eq!(app.tab, 1);
        assert!(app.status.contains("Keyboard focus"));

        // Overhaul screenshot states: every tab + empties.
        for (state, tab) in [
            ("scientific", 1),
            ("graphing", 4),
            ("date-stats", 5),
            ("graph-empty", 4),
            ("stats-empty", 5),
            ("error", 1),
            ("empty-history", 0),
        ] {
            assert!(apply_render_state(&mut app, state), "{state}");
            assert_eq!(app.tab, tab, "{state}");
        }
        assert!(app.graph.functions.iter().all(|f| !f.visible) || app.tab == 0);
        assert!(apply_render_state(&mut app, "stats-empty"));
        assert!(app.stats_text.is_empty());
        assert!(apply_render_state(&mut app, "empty-history"));
        assert!(app.calc.history.is_empty());

        // Unknown names change nothing.
        let (tab, status, expr) = (
            app.tab,
            app.status.clone(),
            app.calc.expression().to_string(),
        );
        assert!(!apply_render_state(&mut app, "no-such-state"));
        assert_eq!(app.tab, tab);
        assert_eq!(app.status, status);
        assert_eq!(app.calc.expression(), expr);
    }

    #[test]
    fn render_size_grammar_is_bounded() {
        // Shared chrome::parse_render_size: 640x480..5120x2880,
        // wider than the old local 1000x720..3840x2160.
        assert_eq!(parse_render_size("2560x1440"), Some((2560, 1440)));
        assert_eq!(parse_render_size("1440x900"), Some((1440, 900)));
        assert_eq!(parse_render_size("640x480"), Some((640, 480)));
        assert_eq!(parse_render_size("5120x2880"), Some((5120, 2880)));
        // Previously rejected by the narrower local bounds.
        assert_eq!(parse_render_size("800x600"), Some((800, 600)));
        assert_eq!(parse_render_size("3841x2161"), Some((3841, 2161)));
        for bad in [
            "2560",
            "2560X1440",
            "02560x1440",
            // Canonical form only: the old local parse
            // accepted a leading '+'.
            "+2560x1440",
            "2560x",
            "x1440",
            "639x1440",
            "5121x1440",
            "2560x479",
            "2560x2881",
            "2560x1440x1",
            "-2560x1440",
            "99999999999999999999x1440",
        ] {
            assert_eq!(parse_render_size(bad), None, "{bad}");
        }
    }

    #[test]
    fn shared_damage_drives_partial_present() {
        use render::framebuffer::{partial_present_region, DamageRect, DamageSet};
        // The shared policy the present loop wires in:
        // empty damage presents nothing, small damage
        // presents its region, full-frame damage falls back
        // to a full present (never downgraded).
        assert_eq!(partial_present_region(&DamageSet::new(), 100, 100), None);
        let mut dmg = DamageSet::new();
        dmg.add_rect(DamageRect::new(10, 10, 20, 20));
        assert_eq!(
            partial_present_region(&dmg, 100, 100),
            Some((10, 10, 20, 20))
        );
        let mut full = DamageSet::new();
        full.add_rect(DamageRect::new(0, 0, 100, 100));
        assert_eq!(partial_present_region(&full, 100, 100), None);
        // Identical frames damage nothing; a status change
        // damages only a partial region.
        let text = Text::load();
        let mut app = App::new(ThemeKind::Light, true);
        let mut a = Framebuffer::new(1280, 820);
        let mut b = Framebuffer::new(1280, 820);
        draw(&mut app, &text, &mut a, 1280.0, 820.0, 1.0);
        draw(&mut app, &text, &mut b, 1280.0, 820.0, 1.0);
        assert!(b.compute_damage(&a).is_empty());
        app.status = "damage probe".into();
        draw(&mut app, &text, &mut b, 1280.0, 820.0, 1.0);
        let dmg = b.compute_damage(&a);
        assert!(!dmg.is_empty());
        assert!(partial_present_region(&dmg, 1280, 820).is_some());
    }
}

#[cfg(test)]
mod hardening_tests {
    use super::*;

    fn app() -> App {
        App::new(ThemeKind::Light, false)
    }

    #[test]
    fn expression_ingress_refuses_over_cap_and_announces_drops() {
        let mut app = app();
        app.tab = 2;
        app.calc.set_expression("6*7");
        app.set_expression_input(&"1+".repeat(300), "Pasted");
        assert_eq!(
            app.calc.expression(),
            "6*7",
            "over-cap keeps old expression"
        );
        assert!(app.status.contains("refused"), "{}", app.status);
        app.set_expression_input("2\u{00d7}3", "Pasted");
        assert_eq!(app.tab, 1, "paste shows the expression tab");
        assert!(
            app.status.contains("unsupported characters"),
            "{}",
            app.status
        );
        app.set_expression_input("   ", "Pasted");
        assert!(app.status.contains("refused"), "{}", app.status);
    }

    #[test]
    fn field_ingress_never_mangles_exponents_or_truncates() {
        let mut app = app();
        app.set_unit_text("1e3");
        assert_eq!(app.unit_value, "1e3");
        assert_eq!(app.unit_value.parse::<f64>().unwrap(), 1000.0);
        app.set_unit_text("1.2.3");
        assert_eq!(app.unit_value, "1e3", "invalid keeps old value");
        assert!(app.status.contains("not a finite number"), "{}", app.status);
        app.set_unit_text("inf");
        assert_eq!(app.unit_value, "1e3");
        app.set_stats_text("1e3, 2");
        assert_eq!(app.stats_text, "1e3, 2");
        app.set_stats_text("1, two");
        assert_eq!(app.stats_text, "1e3, 2", "letters refused, not stripped");
        app.set_stats_text(&"1,".repeat(300));
        assert_eq!(app.stats_text, "1e3, 2", "over-cap refused whole");
        app.set_graph_text(&"x+".repeat(100));
        assert!(app.status.contains("limit"), "{}", app.status);
        app.set_graph_text("x\u{7}+1");
        assert!(app.status.contains("control"), "{}", app.status);
    }

    #[test]
    fn hostile_activation_ids_are_refused_not_clamped_or_panicking() {
        let mut app = app();
        app.tab = 2;
        app.activate("unit-from:9999");
        app.activate("unit-to:9999");
        app.activate("unit-cat:9999");
        assert!(app.unit_from < CATEGORIES[app.unit_cat].units.len());
        assert!(app.unit_to < CATEGORIES[app.unit_cat].units.len());
        app.activate("tab:9999");
        assert_eq!(app.tab, 2);
        let before = app.prog_value;
        app.activate("prog-op:BOGUS");
        assert_eq!(app.prog_value, before);
        assert!(app.prog_pending.is_none());
        app.activate("prog-base:BOGUS");
        app.activate("add-days:9223372036854775807");
        assert_eq!(app.add_days, 36500);
        app.activate("loan-step:rate:NaN");
        assert!(app.loan_rate.is_finite());
        app.activate("date-step:x:q:5");
        // Drawing every tab after hostile ids must not panic.
        let text = Text::load();
        for tab in 0..6 {
            app.tab = tab;
            let mut fb = Framebuffer::new(1280, 820);
            draw(&mut app, &text, &mut fb, 1280.0, 820.0, 1.0);
        }
    }

    #[test]
    fn status_reflects_evaluate_copy_and_memory_outcomes() {
        let mut app = app();
        app.calc.set_expression("1/0");
        app.evaluate();
        assert!(app.status.contains("divide by zero"), "{}", app.status);
        app.activate("copy-result");
        assert!(app.pending_copy.is_none());
        assert!(app.status.contains("Nothing to copy"), "{}", app.status);
        app.calc.set_expression("6*7");
        app.evaluate();
        assert_eq!(app.status, "= 42");
        app.press_named("mr");
        assert_eq!(app.status, "Memory is empty.");
        app.press_named("ms");
        assert!(app.status.contains("Memory = 42"), "{}", app.status);
    }

    #[test]
    fn corrupt_existing_store_disables_saving_instead_of_clobbering() {
        let dir =
            std::env::temp_dir().join(format!("crabby-calc-main-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("calc.store");
        std::fs::write(&path, "not a store\n").unwrap();
        let mut app = App::with_store(ThemeKind::Light, false, Some(path.clone()));
        assert!(app.store_path.is_none(), "saving off after load failure");
        assert!(app.status.contains("not overwritten"), "{}", app.status);
        app.calc.set_expression("6*7");
        app.evaluate();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "not a store\n");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn args_reject_flag_values_and_boolean_inline_values() {
        let parse = |v: Vec<&str>| parse_args_from(v.into_iter().map(str::to_string));
        assert!(parse(vec!["--store", "--demo"]).is_err());
        assert!(parse(vec!["--demo=false"]).is_err());
        assert!(parse(vec!["--render="]).is_err());
        assert!(parse(vec!["--theme"]).is_err());
        // Explicit locale: supported tags resolve, unsupported
        // tags are an error (exit 2 in main), never silent English.
        assert_eq!(
            parse(vec!["--locale", "fr_FR.UTF-8"]).unwrap().lang,
            Some(Lang::Fr)
        );
        assert_eq!(parse(vec!["--lang=de"]).unwrap().lang, Some(Lang::De));
        assert!(parse(vec!["--locale", "ja"]).is_err());
        assert!(parse(vec!["--locale"]).is_err());
        let ok = parse(vec!["--store=/tmp/x.store", "--tab", "units"]).unwrap();
        assert_eq!(ok.tab, Some(2));
        assert_eq!(
            ok.store.as_deref(),
            Some(std::path::Path::new("/tmp/x.store"))
        );
    }

    #[test]
    fn typed_text_caps_and_exponent_dataset() {
        let mut app = app();
        app.tab = 5;
        app.focus_stats = true;
        app.stats_text.clear();
        app.type_text("1e3,2");
        assert_eq!(app.stats_text, "1e3,2");
        app.tab = 4;
        app.graph.set_selected_expr(&"x".repeat(MAX_GRAPH_CHARS));
        app.type_text("y");
        assert_eq!(app.graph.selected_expr().chars().count(), MAX_GRAPH_CHARS);
        assert!(app.status.contains("limit"), "{}", app.status);
        app.tab = 2;
        app.unit_value = "5".into();
        app.type_text("-");
        assert_eq!(app.unit_value, "-5");
    }
    #[test]
    fn status_announcements_politeness_and_once() {
        assert_eq!(announcement_for("= 42"), LiveRegion::Polite);
        assert_eq!(
            announcement_for("Error: division by zero"),
            LiveRegion::Assertive
        );
        assert_eq!(
            announcement_for("Paste refused: too long."),
            LiveRegion::Assertive
        );
        // Draw announces a changed status exactly once.
        let mut app = app();
        app.status = "= 42".into();
        let text = Text::load();
        let mut fb = Framebuffer::new(1280, 820);
        draw(&mut app, &text, &mut fb, 1280.0, 820.0, 1.0);
        assert_eq!(app.last_announced, "= 42");
        draw(&mut app, &text, &mut fb, 1280.0, 820.0, 1.0);
        assert_eq!(app.last_announced, "= 42");
    }
}
