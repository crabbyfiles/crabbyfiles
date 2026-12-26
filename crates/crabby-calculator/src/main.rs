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

use crabby_suite_ui::chrome::{self as suite, Btn, Hits, Pal, Text, CRAB};
use crabby_suite_ui::{A11yKey, A11yKeyOutcome, AccentChoice, HitMeta, SuiteA11y};

mod chrome;
mod command_bar;
mod theme;

use theme::CalculatorDesign;

use std::path::PathBuf;
use std::time::Duration;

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
use crabby_calculator::{encode_png_argb, Calculator, Key, Lang};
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
                    *date = step_date(*date, parts[1], delta);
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
    let glass = app.kind == ThemeKind::Glass;
    let ctx = DrawCtx {
        design,
        pal,
        w,
        h,
        high_contrast,
    };
    let pal = &ctx.pal;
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
        0 => draw_keypad_tab(
            app, text, &mut p, group_x, content_y, main_w, content_h, pal, glass, false,
        ),
        1 => draw_keypad_tab(
            app, text, &mut p, group_x, content_y, main_w, content_h, pal, glass, true,
        ),
        2 => draw_units_tab(
            app, text, &mut p, group_x, content_y, main_w, content_h, pal, glass,
        ),
        3 => draw_prog_tab(
            app, text, &mut p, group_x, content_y, main_w, content_h, pal, glass,
        ),
        4 => draw_graph_tab(
            app, text, &mut p, group_x, content_y, main_w, content_h, pal, glass,
        ),
        _ => draw_date_stats_tab(
            app, text, &mut p, group_x, content_y, main_w, content_h, pal, glass,
        ),
    }
    if hist_w > 0.0 {
        draw_history(
            app,
            text,
            &mut p,
            group_x + main_w + 12.0,
            content_y,
            hist_w,
            content_h,
            pal,
            glass,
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

/// Spoken name for a keypad key id: symbols and abbreviations
/// are announced as words ("Divide", "Memory recall"), never
/// as raw ids.
fn key_label(id: &str, angle_label: &str, lang: Lang) -> String {
    match id {
        "0" | "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" => id.to_string(),
        "dot" => lang.tr("key.decimal").into(),
        "add" => lang.tr("key.add").into(),
        "sub" => lang.tr("key.subtract").into(),
        "mul" => lang.tr("key.multiply").into(),
        "div" => lang.tr("key.divide").into(),
        "mod" => "Modulo".into(),
        "pow" => "Power".into(),
        "lp" => lang.tr("key.open_paren").into(),
        "rp" => lang.tr("key.close_paren").into(),
        "pct" => lang.tr("key.percent").into(),
        "fact" => lang.tr("key.factorial").into(),
        "neg" => lang.tr("key.negate").into(),
        "recip" => lang.tr("key.reciprocal").into(),
        "sq" => lang.tr("key.square").into(),
        "eq" => lang.tr("key.equals").into(),
        "clear" => lang.tr("key.clear").into(),
        "ce" => lang.tr("key.clear_entry").into(),
        "back" => lang.tr("key.backspace").into(),
        "mc" => lang.tr("key.memory_clear").into(),
        "mr" => lang.tr("key.memory_recall").into(),
        "madd" => lang.tr("key.memory_add").into(),
        "msub" => lang.tr("key.memory_subtract").into(),
        "ms" => lang.tr("key.memory_store").into(),
        "angle" => format!(
            "Angle mode {}",
            if angle_label == "RAD" {
                lang.tr("angle.radians")
            } else {
                lang.tr("angle.degrees")
            }
        ),
        "pi" => "Pi".into(),
        "e" => "Euler's number".into(),
        "phi" => "Golden ratio".into(),
        "sin" => "Sine".into(),
        "cos" => "Cosine".into(),
        "tan" => "Tangent".into(),
        "asin" => "Inverse sine".into(),
        "acos" => "Inverse cosine".into(),
        "atan" => "Inverse tangent".into(),
        "sinh" => "Hyperbolic sine".into(),
        "cosh" => "Hyperbolic cosine".into(),
        "tanh" => "Hyperbolic tangent".into(),
        "ln" => "Natural logarithm".into(),
        "log" => "Logarithm base 10".into(),
        "log2" => "Logarithm base 2".into(),
        "sqrt" => "Square root".into(),
        "cbrt" => "Cube root".into(),
        "abs" => "Absolute value".into(),
        "exp" => "Exponential".into(),
        "floor" => "Floor".into(),
        "ceil" => "Ceiling".into(),
        "round" => "Round".into(),
        "gamma" => "Gamma function".into(),
        "mfn-min" => "Minimum of arguments".into(),
        "mfn-max" => "Maximum of arguments".into(),
        "mfn-gcd" => "Greatest common divisor of arguments".into(),
        "mfn-lcm" => "Least common multiple of arguments".into(),
        "mfn-hypot" => "Hypotenuse of arguments".into(),
        "mfn-ncr" => "Combinations, n choose r".into(),
        "mfn-npr" => "Permutations of n taken r at a time".into(),
        "mfn-atan2" => "Arctangent of y over x, two arguments".into(),
        "mfn-logb" => "Logarithm with chosen base, two arguments".into(),
        "mfn-nthroot" => "Nth root, two arguments".into(),
        "mfn-pow" => "Power, base and exponent arguments".into(),
        "comma" => "Argument separator".into(),
        other => other.to_string(),
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_display(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    x: f32,
    y: f32,
    w: f32,
    pal: &Pal,
    glass: bool,
) -> f32 {
    let r = Rect::new(x, y, w, 108.0);
    // Display paper stays opaque in Glass.
    if glass {
        p.rounded_rect(r, 12.0, pal.paper);
        p.border(r, 12.0, 1.0, pal.border);
    } else {
        suite::card(p, r, pal, glass);
    }
    // Expression line (right aligned, fitted).
    let expr = app.calc.pretty_expression();
    let expr = text.fit(&expr, 16.0, w - 36.0);
    text.draw_right(p, &expr, x + w - 18.0, y + 34.0, 16.0, pal.muted, false);
    // Result, sized down when long.
    let display = app.calc.display();
    let mut size = 44.0;
    // Leave room for the Copy button at lower left; long
    // error text shrinks and fits instead of overlapping it.
    while size > 16.0 && text.width(&display, size) > w - 140.0 {
        size -= 2.0;
    }
    let display = text.fit(&display, size, w - 140.0);
    let ink = if app.calc.error().is_some() {
        pal.danger
    } else {
        pal.ink
    };
    text.draw_right(p, &display, x + w - 18.0, y + 88.0, size, ink, true);
    // Angle + memory indicators, copy button.
    let mut cx = x + 14.0;
    cx += suite::chip(text, p, app.calc.angle.label(), cx, y + 12.0, pal) + 8.0;
    if let Some(m) = app.calc.memory() {
        let label = format!("M = {}", format_number(m));
        cx += suite::chip(text, p, &label, cx, y + 12.0, pal) + 8.0;
    }
    let _ = cx;
    // The display itself is the expression text field for AT
    // (registered before Copy so Copy stays topmost).
    let mut expression_name = format!(
        "Expression {}, result {}, angle mode {}",
        app.calc.pretty_expression(),
        app.calc.display(),
        app.calc.angle.label()
    );
    if let Some(m) = app.calc.memory() {
        expression_name.push_str(&format!(", memory {}", format_number(m)));
    }
    app.hits.push_semantic(
        r,
        "expression",
        HitMeta::button(expression_name).role(ui::Role::TextField),
    );
    let copy_r = Rect::new(x + 14.0, y + 72.0, 76.0, 26.0);
    suite::button(
        text,
        p,
        copy_r,
        "Copy",
        Btn::Ghost,
        pal,
        copy_r.contains(app.hover),
        12.5,
    );
    app.hits.push_semantic(
        copy_r,
        "copy-result",
        HitMeta::button("Copy result")
            .access_key('c')
            .shortcut("Ctrl+C"),
    );
    108.0
}

type KeyDef = (&'static str, &'static str, Btn);

const STD_KEYS: [[KeyDef; 4]; 6] = [
    [
        ("%", "pct", Btn::Normal),
        ("CE", "ce", Btn::Normal),
        ("C", "clear", Btn::Danger),
        ("Del", "back", Btn::Normal),
    ],
    [
        ("1/x", "recip", Btn::Normal),
        ("x²", "sq", Btn::Normal),
        ("sqrt", "sqrt", Btn::Normal),
        ("÷", "div", Btn::Op),
    ],
    [
        ("7", "7", Btn::Normal),
        ("8", "8", Btn::Normal),
        ("9", "9", Btn::Normal),
        ("×", "mul", Btn::Op),
    ],
    [
        ("4", "4", Btn::Normal),
        ("5", "5", Btn::Normal),
        ("6", "6", Btn::Normal),
        ("-", "sub", Btn::Op),
    ],
    [
        ("1", "1", Btn::Normal),
        ("2", "2", Btn::Normal),
        ("3", "3", Btn::Normal),
        ("+", "add", Btn::Op),
    ],
    [
        ("±", "neg", Btn::Normal),
        ("0", "0", Btn::Normal),
        (".", "dot", Btn::Normal),
        ("=", "eq", Btn::Accent),
    ],
];

const SCI_KEYS: [[KeyDef; 4]; 6] = [
    [
        ("sin", "sin", Btn::Op),
        ("cos", "cos", Btn::Op),
        ("tan", "tan", Btn::Op),
        ("DEG", "angle", Btn::Selected),
    ],
    [
        ("asin", "asin", Btn::Op),
        ("acos", "acos", Btn::Op),
        ("atan", "atan", Btn::Op),
        ("π", "pi", Btn::Op),
    ],
    [
        ("ln", "ln", Btn::Op),
        ("log", "log", Btn::Op),
        ("log2", "log2", Btn::Op),
        ("e", "e", Btn::Op),
    ],
    [
        ("x^y", "pow", Btn::Op),
        ("n!", "fact", Btn::Op),
        ("|x|", "abs", Btn::Op),
        ("exp", "exp", Btn::Op),
    ],
    [
        ("(", "lp", Btn::Op),
        (")", "rp", Btn::Op),
        ("mod", "mod", Btn::Op),
        ("cbrt", "cbrt", Btn::Op),
    ],
    [
        ("sinh", "sinh", Btn::Op),
        ("cosh", "cosh", Btn::Op),
        ("tanh", "tanh", Btn::Op),
        ("floor", "floor", Btn::Op),
    ],
];

/// Multi-argument function strip on the Scientific tab: the
/// round-9 functions were keyboard/paste only because the
/// scientific grid is full, so they get their own row plus the
/// argument-separator comma (disabled outside such a call).
const MULTI_KEYS: [(&str, &str); 12] = [
    ("min", "mfn-min"),
    ("max", "mfn-max"),
    ("gcd", "mfn-gcd"),
    ("lcm", "mfn-lcm"),
    ("hypot", "mfn-hypot"),
    ("ncr", "mfn-ncr"),
    ("npr", "mfn-npr"),
    ("atan2", "mfn-atan2"),
    ("logb", "mfn-logb"),
    ("nthroot", "mfn-nthroot"),
    ("pow", "mfn-pow"),
    (",", "comma"),
];

#[allow(clippy::too_many_arguments)]
fn draw_keypad_tab(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    pal: &Pal,
    glass: bool,
    scientific: bool,
) {
    let mut cy = y + draw_display(app, text, p, x, y, w, pal, glass) + 10.0;
    // Memory row.
    let mem: [(&str, &str); 5] = [
        ("MC", "mc"),
        ("MR", "mr"),
        ("M+", "madd"),
        ("M-", "msub"),
        ("MS", "ms"),
    ];
    let mem_w = 64.0;
    for (i, (label, id)) in mem.iter().enumerate() {
        let r = Rect::new(x + i as f32 * (mem_w + 6.0), cy, mem_w, 30.0);
        let disabled = matches!(*id, "mc" | "mr") && app.calc.memory().is_none();
        suite::button(
            text,
            p,
            r,
            label,
            if disabled { Btn::Disabled } else { Btn::Ghost },
            pal,
            r.contains(app.hover),
            13.0,
        );
        app.hits.push_semantic(
            r,
            format!("key:{id}"),
            HitMeta::button(key_label(id, app.calc.angle.label(), app.lang))
                .group("Memory")
                .disabled(disabled),
        );
    }
    let note = if scientific {
        "Multi-arg row: current value becomes the first argument"
    } else {
        "Scientific tab adds trig, logs and constants"
    };
    text.draw_right(p, note, x + w, cy + 20.0, 12.0, pal.faint, false);
    cy += 40.0;

    if scientific {
        let gap = 6.0;
        let strip_w = (w - gap * (MULTI_KEYS.len() as f32 - 1.0)) / MULTI_KEYS.len() as f32;
        for (i, (label, id)) in MULTI_KEYS.iter().enumerate() {
            let r = Rect::new(x + i as f32 * (strip_w + gap), cy, strip_w, 34.0);
            let disabled = *id == "comma" && !app.calc.comma_available();
            suite::button(
                text,
                p,
                r,
                label,
                if disabled { Btn::Disabled } else { Btn::Op },
                pal,
                r.contains(app.hover),
                // "nthroot" must not ellipsize in a 1/12 strip cell.
                if label.len() > 5 { 11.0 } else { 13.0 },
            );
            app.hits.push_semantic(
                r,
                format!("key:{id}"),
                HitMeta::button(key_label(id, app.calc.angle.label(), app.lang))
                    .group("Multi-argument functions")
                    .disabled(disabled),
            );
        }
        cy += 42.0;
    }

    let pad_h = (y + h - cy).max(180.0);
    let cols = if scientific { 8 } else { 4 };
    let gap = 8.0;
    let key_w = (w - gap * (cols as f32 - 1.0)) / cols as f32;
    let key_h = (pad_h - gap * 5.0) / 6.0;
    for row in 0..6 {
        for col in 0..cols {
            let (label, id, style) = if scientific && col < 4 {
                SCI_KEYS[row][col]
            } else {
                STD_KEYS[row][col - if scientific { 4 } else { 0 }]
            };
            let label = if id == "angle" {
                app.calc.angle.label()
            } else {
                label
            };
            let r = Rect::new(
                x + col as f32 * (key_w + gap),
                cy + row as f32 * (key_h + gap),
                key_w,
                key_h,
            );
            let digit = label.chars().all(|c| c.is_ascii_digit()) && label.len() == 1;
            suite::button(
                text,
                p,
                r,
                label,
                style,
                pal,
                r.contains(app.hover),
                if digit { 20.0 } else { 15.0 },
            );
            let mut meta =
                HitMeta::button(key_label(id, app.calc.angle.label(), app.lang)).group("Keypad");
            if id == "angle" {
                meta = meta
                    .role(ui::Role::ToggleButton)
                    .checked(app.calc.angle.label() == "RAD");
            }
            if id == "eq" {
                meta = meta.access_key('e').shortcut("Enter");
            }
            app.hits.push_semantic(r, format!("key:{id}"), meta);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_units_tab(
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
    let cat = &CATEGORIES[app.unit_cat];
    // Conversion card (opaque paper in Glass).
    let r = Rect::new(x, y, w, 144.0);
    if glass {
        p.rounded_rect(r, 12.0, pal.paper);
        p.border(r, 12.0, 1.0, pal.border);
    } else {
        suite::card(p, r, pal, glass);
    }
    let from = &cat.units[app.unit_from];
    let to = &cat.units[app.unit_to];
    text.draw(
        p,
        &format!("{} ({})", from.name, from.symbol),
        x + 18.0,
        y + 30.0,
        13.0,
        pal.muted,
    );
    text.draw_bold(
        p,
        &app.unit_value.clone(),
        x + 18.0,
        y + 66.0,
        34.0,
        pal.ink,
    );
    text.draw(
        p,
        &format!("{} ({})", to.name, to.symbol),
        x + 18.0,
        y + 94.0,
        13.0,
        pal.muted,
    );
    let result = match app.unit_result() {
        Some(v) if v.is_finite() => format_number(v),
        Some(_) => "Out of range".into(),
        None => "—".into(),
    };
    let mut size = 34.0;
    while size > 18.0 && text.width(&result, size) > w - 160.0 {
        size -= 2.0;
    }
    text.draw_bold(p, &result, x + 18.0, y + 126.0, size, CRAB);
    app.hits.push_semantic(
        r,
        "unit-field",
        HitMeta::button(format!(
            "Value to convert, {} {} equals {} {}",
            app.unit_value, from.name, result, to.name
        ))
        .role(ui::Role::TextField),
    );
    let swap_r = Rect::new(x + w - 104.0, y + 48.0, 86.0, 36.0);
    suite::button(
        text,
        p,
        swap_r,
        "Swap",
        Btn::Normal,
        pal,
        swap_r.contains(app.hover),
        14.0,
    );
    app.hits.push_semantic(
        swap_r,
        "unit-swap",
        HitMeta::button("Swap from and to units"),
    );

    let cy = y + 158.0;
    let list_h = y + h - cy;
    // Category column.
    let cat_w = 150.0;
    suite::heading(text, p, "Category", x, cy + 14.0, pal);
    // Shrink rows so every category stays visible and clickable
    // as the list grows, instead of clipping the tail.
    let row_h = ((list_h - 24.0) / CATEGORIES.len() as f32).min(36.0);
    for (i, c) in CATEGORIES.iter().enumerate() {
        let r = Rect::new(x, cy + 24.0 + i as f32 * row_h, cat_w, row_h - 4.0);
        if cy + 24.0 + i as f32 * row_h + row_h - 4.0 > y + h {
            break;
        }
        let style = if i == app.unit_cat {
            Btn::Selected
        } else {
            Btn::Ghost
        };
        suite::button(text, p, r, c.name, style, pal, r.contains(app.hover), 13.5);
        app.hits.push_semantic(
            r,
            format!("unit-cat:{i}"),
            HitMeta::button(format!("{} category", c.name))
                .role(ui::Role::RadioButton)
                .group("Unit category")
                .selected(i == app.unit_cat)
                .checked(i == app.unit_cat),
        );
    }
    // From / To lists.
    let pad_w = 168.0;
    let lists_x = x + cat_w + 16.0;
    let list_w = ((w - cat_w - pad_w - 48.0) / 2.0).max(120.0);
    for (which, sel, lx) in [
        ("from", app.unit_from, lists_x),
        ("to", app.unit_to, lists_x + list_w + 12.0),
    ] {
        suite::heading(
            text,
            p,
            if which == "from" {
                app.lang.tr("units.from")
            } else {
                app.lang.tr("units.to")
            },
            lx,
            cy + 14.0,
            pal,
        );
        // Shrink rows so every unit stays visible as lists grow.
        let unit_row_h = ((list_h - 24.0) / cat.units.len() as f32).min(36.0);
        for (i, unit) in cat.units.iter().enumerate() {
            let ry = cy + 24.0 + i as f32 * unit_row_h;
            if ry + unit_row_h - 4.0 > y + h {
                break;
            }
            let r = Rect::new(lx, ry, list_w, unit_row_h - 4.0);
            let style = if i == sel { Btn::Selected } else { Btn::Ghost };
            let label = format!("{}  {}", unit.name, unit.symbol);
            suite::button(text, p, r, &label, style, pal, r.contains(app.hover), 13.0);
            app.hits.push_semantic(
                r,
                format!("unit-{which}:{i}"),
                HitMeta::button(format!("Convert {} {} ({})", which, unit.name, unit.symbol))
                    .role(ui::Role::RadioButton)
                    .group(if which == "from" {
                        "Convert from"
                    } else {
                        "Convert to"
                    })
                    .selected(i == sel)
                    .checked(i == sel),
            );
        }
    }
    // Digit pad.
    let pad_x = x + w - pad_w;
    suite::heading(text, p, app.lang.tr("units.value"), pad_x, cy + 14.0, pal);
    let keys: [[&str; 3]; 5] = [
        ["7", "8", "9"],
        ["4", "5", "6"],
        ["1", "2", "3"],
        ["±", "0", "."],
        ["C", "Del", ""],
    ];
    let kw = (pad_w - 16.0) / 3.0;
    let kh = ((list_h - 24.0) / 5.0 - 8.0).min(56.0);
    for (row, row_keys) in keys.iter().enumerate() {
        for (col, label) in row_keys.iter().enumerate() {
            if label.is_empty() {
                continue;
            }
            let r = Rect::new(
                pad_x + col as f32 * (kw + 8.0),
                cy + 24.0 + row as f32 * (kh + 8.0),
                kw,
                kh,
            );
            suite::button(
                text,
                p,
                r,
                label,
                Btn::Normal,
                pal,
                r.contains(app.hover),
                16.0,
            );
            let id = match *label {
                "C" => "unit-clear".to_string(),
                "Del" => "unit-back".to_string(),
                "±" => "unit-neg".to_string(),
                other => format!("unit-digit:{other}"),
            };
            let meta_label = match *label {
                "C" => "Clear value".to_string(),
                "Del" => "Delete digit".to_string(),
                "±" => "Negate value".to_string(),
                "." => "Decimal point".to_string(),
                other => other.to_string(),
            };
            app.hits
                .push_semantic(r, id, HitMeta::button(meta_label).group("Unit value pad"));
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_prog_tab(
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
    // Base rows card.
    let r = Rect::new(x, y, w, 168.0);
    if glass {
        p.rounded_rect(r, 12.0, pal.paper);
        p.border(r, 12.0, 1.0, pal.border);
    } else {
        suite::card(p, r, pal, glass);
    }
    for (i, base) in [Base::Hex, Base::Dec, Base::Oct, Base::Bin]
        .iter()
        .enumerate()
    {
        let ry = y + 10.0 + i as f32 * 38.0;
        let row = Rect::new(x + 10.0, ry, w - 20.0, 34.0);
        let active = *base == app.prog_base;
        suite::list_row(p, row, pal, row.contains(app.hover), active);
        text.draw_bold(
            p,
            base.label(),
            x + 24.0,
            ry + 23.0,
            13.0,
            if active { CRAB } else { pal.muted },
        );
        let value = if active && !app.prog_entry.is_empty() {
            app.prog_entry.clone()
        } else {
            crabby_calculator::format_int(app.prog_value, *base, app.prog_word)
        };
        let fitted = text.fit(&value, 17.0, w - 110.0);
        text.draw_right(p, &fitted, x + w - 24.0, ry + 24.0, 17.0, pal.ink, active);
        app.hits.push_semantic(
            row,
            format!("prog-base:{}", base.label()),
            HitMeta::button(format!(
                "{} base, value {}",
                match base {
                    Base::Hex => "Hexadecimal",
                    Base::Dec => "Decimal",
                    Base::Oct => "Octal",
                    Base::Bin => "Binary",
                },
                value
            ))
            .role(ui::Role::RadioButton)
            .group("Number base")
            .selected(active)
            .checked(active),
        );
    }
    if let Some((a, op)) = app.prog_pending {
        let note = format!(
            "{} {} …",
            crabby_calculator::format_int(a, app.prog_base, app.prog_word),
            op.label()
        );
        text.draw(p, &note, x + 24.0, y + 162.0, 12.0, pal.muted);
    }

    let mut cy = y + 180.0;
    // Word size + ops row.
    let mut cx = x;
    for word in [
        WordSize::Bits8,
        WordSize::Bits16,
        WordSize::Bits32,
        WordSize::Bits64,
    ] {
        let r = Rect::new(cx, cy, 66.0, 32.0);
        let style = if word == app.prog_word {
            Btn::Selected
        } else {
            Btn::Normal
        };
        suite::button(
            text,
            p,
            r,
            word.label(),
            style,
            pal,
            r.contains(app.hover),
            12.0,
        );
        app.hits.push_semantic(
            r,
            format!("prog-word:{}", word.bits()),
            HitMeta::button(format!("{} word size", word.label()))
                .role(ui::Role::RadioButton)
                .group("Word size")
                .selected(word == app.prog_word)
                .checked(word == app.prog_word),
        );
        cx += 72.0;
    }
    cx += 10.0;
    let ops_x = cx;
    for (i, op) in [
        BitOp::And,
        BitOp::Or,
        BitOp::Xor,
        BitOp::Not,
        BitOp::Shl,
        BitOp::Shr,
        BitOp::Sar,
        BitOp::Rol,
        BitOp::Ror,
        BitOp::Nand,
        BitOp::Nor,
        BitOp::Xnor,
        BitOp::ByteSwap,
    ]
    .iter()
    .enumerate()
    {
        let op = *op;
        if i == 7 {
            cx = ops_x;
            cy += 40.0;
        }
        let r = Rect::new(cx, cy, 68.0, 32.0);
        let pending = app.prog_pending.map(|(_, o)| o) == Some(op);
        suite::button(
            text,
            p,
            r,
            op.label(),
            if pending { Btn::Accent } else { Btn::Normal },
            pal,
            r.contains(app.hover),
            12.0,
        );
        app.hits.push_semantic(
            r,
            format!("prog-op:{}", op.label()),
            HitMeta::button(
                match op {
                    BitOp::And => "Bitwise AND",
                    BitOp::Or => "Bitwise OR",
                    BitOp::Xor => "Bitwise XOR",
                    BitOp::Not => "Bitwise NOT",
                    BitOp::Shl => "Shift left",
                    BitOp::Shr => "Shift right",
                    BitOp::Sar => "Arithmetic shift right",
                    BitOp::Rol => "Rotate left",
                    BitOp::Ror => "Rotate right",
                    BitOp::Nand => "Bitwise NAND",
                    BitOp::Nor => "Bitwise NOR",
                    BitOp::Xnor => "Bitwise XNOR",
                    BitOp::ByteSwap => "Swap byte order",
                }
                .to_string(),
            )
            .group("Bitwise operations")
            .selected(pending),
        );
        cx += 74.0;
    }
    cy += 44.0;

    // Digit pad (left) + bit grid (right).
    let pad_w = (w * 0.42).min(340.0);
    let pad_h = (y + h - cy).max(160.0);
    let keys: [[&str; 4]; 5] = [
        ["7", "8", "9", "A"],
        ["4", "5", "6", "B"],
        ["1", "2", "3", "C"],
        ["0", "D", "E", "F"],
        ["C", "Del", "=", ""],
    ];
    let kw = (pad_w - 24.0) / 4.0;
    let kh = (pad_h - 32.0) / 5.0;
    for (row, row_keys) in keys.iter().enumerate() {
        for (col, label) in row_keys.iter().enumerate() {
            if label.is_empty() {
                continue;
            }
            let r = Rect::new(
                x + col as f32 * (kw + 8.0),
                cy + row as f32 * (kh + 8.0),
                kw,
                kh,
            );
            // Row 4 holds the actions; the hex digit C in row 2
            // is a digit, not Clear (it used to clear the value).
            let (style, id) = match (row, *label) {
                (4, "C") => (Btn::Danger, "prog-clear".to_string()),
                (4, "Del") => (Btn::Normal, "prog-back".to_string()),
                (4, "=") => (Btn::Accent, "prog-eq".to_string()),
                (_, other) => {
                    let d = u32::from_str_radix(other, 16).unwrap_or(99);
                    (
                        if app.prog_base.digit_ok(d) {
                            Btn::Normal
                        } else {
                            Btn::Disabled
                        },
                        format!("prog-digit:{other}"),
                    )
                }
            };
            suite::button(text, p, r, label, style, pal, r.contains(app.hover), 16.0);
            let (meta_label, disabled) = match (row, *label) {
                (4, "C") => ("Clear value".to_string(), false),
                (4, "Del") => ("Delete digit".to_string(), false),
                (4, "=") => ("Equals".to_string(), false),
                (_, other) => {
                    let d = u32::from_str_radix(other, 16).unwrap_or(99);
                    (other.to_string(), !app.prog_base.digit_ok(d))
                }
            };
            app.hits.push_semantic(
                r,
                id,
                HitMeta::button(meta_label)
                    .group("Programmer keypad")
                    .disabled(disabled),
            );
        }
    }

    // Bit grid: 4 rows x 16 bits, MSB first.
    let bits_x = x + pad_w + 20.0;
    let bits_w = x + w - bits_x;
    suite::heading(text, p, "Bits (click to toggle)", bits_x, cy + 14.0, pal);
    let cell = ((bits_w - 15.0 * 4.0) / 16.0).min(34.0);
    for row in 0..4 {
        for col in 0..16 {
            let bit = 63 - (row * 16 + col) as u32;
            let bx = bits_x + col as f32 * (cell + 4.0);
            let by = cy + 28.0 + row as f32 * (cell + 16.0);
            let r = Rect::new(bx, by, cell, cell);
            let in_word = bit < app.prog_word.bits();
            let on = in_word && (app.prog_value >> bit) & 1 == 1;
            if on {
                p.rounded_rect(r, 6.0, CRAB);
            } else {
                p.rounded_rect(
                    r,
                    6.0,
                    if in_word {
                        pal.key
                    } else {
                        pal.key.with_alpha(70)
                    },
                );
                p.border(r, 6.0, 1.0, pal.border);
            }
            text.draw_center(
                p,
                if on { "1" } else { "0" },
                bx + cell / 2.0,
                by + cell / 2.0 + 5.0,
                13.0,
                if on {
                    Color::WHITE
                } else if in_word {
                    pal.muted
                } else {
                    pal.faint
                },
                on,
            );
            if col % 4 == 0 {
                text.draw_center(
                    p,
                    &bit.to_string(),
                    bx + cell / 2.0,
                    by + cell + 13.0,
                    10.0,
                    pal.faint,
                    false,
                );
            }
            if in_word {
                app.hits.push_semantic(
                    r,
                    format!("prog-bit:{bit}"),
                    HitMeta::button(format!("Bit {bit}"))
                        .role(ui::Role::ToggleButton)
                        .group("Bits")
                        .checked(on),
                );
            }
        }
    }
    let signed = app.prog_word.signed(app.prog_value);
    // Exact integer text: an f64 cast would round 64-bit
    // values beyond 2^53 and display a different number.
    let note = format!("Signed {} value: {}", app.prog_word.label(), signed);
    text.draw(
        p,
        &note,
        bits_x,
        cy + 28.0 + 4.0 * (cell + 16.0) + 16.0,
        12.5,
        pal.muted,
    );
}

#[allow(clippy::too_many_arguments)]
fn step_date(date: Date, part: &str, delta: i64) -> Date {
    match part {
        "d" => date.add_days(delta),
        "m" => {
            let total = date
                .year
                .saturating_mul(12)
                .saturating_add(date.month as i64 - 1)
                .saturating_add(delta);
            let year = total.div_euclid(12);
            let month = total.rem_euclid(12) as u32 + 1;
            let day = date
                .day
                .min(crabby_calculator::analysis::days_in_month(year, month));
            Date::new(year, month, day).unwrap_or(date)
        }
        _ => {
            let year = date.year.saturating_add(delta);
            let day = date
                .day
                .min(crabby_calculator::analysis::days_in_month(year, date.month));
            Date::new(year, date.month, day).unwrap_or(date)
        }
    }
}

/// Compact button for stepper grids (suite::button truncates
/// short labels in narrow cells due to its side padding).
fn small_button(
    text: &Text,
    p: &mut Painter,
    r: Rect,
    label: &str,
    style: Btn,
    pal: &Pal,
    hover: bool,
) {
    let (fill, ink) = match style {
        Btn::Accent => (CRAB, Color::WHITE),
        Btn::Selected => (pal.card_sel, pal.ink),
        Btn::Disabled => (pal.key.with_alpha(110), pal.faint),
        _ => (if hover { pal.card_sel } else { pal.key }, pal.ink),
    };
    p.rounded_rect(r, 8.0, fill);
    p.border(r, 8.0, 1.0, pal.border);
    let size = if text.width(label, 12.5) > r.width() - 6.0 {
        11.0
    } else {
        12.5
    };
    text.draw_center(
        p,
        label,
        r.x() + r.width() / 2.0,
        r.y() + r.height() / 2.0 + 4.5,
        size,
        ink,
        style == Btn::Accent,
    );
}

/// Theme-aware slot colours: deep crab / teal / green / amber
/// on Light paper, bright equivalents on Dark/Glass paper.
fn graph_color(app: &App, pal: &Pal, index: usize) -> Color {
    match index % 4 {
        0 => {
            if app.kind == ThemeKind::Light {
                pal.accent
            } else {
                CRAB
            }
        }
        1 => pal.info,
        2 => pal.good,
        _ => pal.warn,
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_graph_tab(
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
    // Defensive: a stale/hostile selected index must not
    // panic the draw (graph state normally maintains this).
    let sel = app
        .graph
        .selected
        .min(app.graph.functions.len().saturating_sub(1));
    let sel_color = graph_color(app, pal, sel);
    // Expression field for the selected slot: yN = <expr in x>
    let field = Rect::new(x, y, w - 196.0, 46.0);
    if glass {
        p.rounded_rect(field, 12.0, pal.paper);
        p.border(field, 12.0, 1.0, pal.border);
    } else {
        suite::card(p, field, pal, glass);
    }
    p.border(field, 12.0, 1.6, sel_color.with_alpha(170));
    text.draw(
        p,
        &format!("{} =", GraphFunction::label(sel)),
        x + 18.0,
        y + 30.0,
        18.0,
        sel_color,
    );
    let shown = text.fit(
        &app.graph.selected_expr().to_string(),
        18.0,
        field.width() - 110.0,
    );
    text.draw(p, &shown, x + 74.0, y + 30.0, 18.0, pal.ink);
    text.draw_right(
        p,
        "radians",
        field.x() + field.width() - 16.0,
        y + 30.0,
        12.0,
        pal.faint,
        false,
    );
    app.hits.push_semantic(
        field,
        "graph-field",
        HitMeta::button(format!(
            "Function {} expression in x, radians: {}",
            GraphFunction::label(sel),
            if app.graph.selected_expr().is_empty() {
                "(empty)"
            } else {
                app.graph.selected_expr()
            }
        ))
        .role(ui::Role::TextField),
    );
    for (i, (label, id)) in [
        ("-", "graph-zoom-out"),
        ("+", "graph-zoom-in"),
        ("Clear", "graph-clear"),
    ]
    .iter()
    .enumerate()
    {
        let bw = if *label == "Clear" { 76.0 } else { 48.0 };
        let bx = x + w - 184.0 + i as f32 * 56.0;
        let r = Rect::new(bx, y + 4.0, bw, 38.0);
        small_button(text, p, r, label, Btn::Normal, pal, r.contains(app.hover));
        app.hits.push_semantic(
            r,
            *id,
            HitMeta::button(match *id {
                "graph-zoom-out" => "Zoom out",
                "graph-zoom-in" => "Zoom in",
                _ => "Clear selected function",
            }),
        );
    }
    // Presets apply to the selected slot.
    let presets = [
        "sin(x) + x/4",
        "x^2 - 2",
        "cos(x)*x/3",
        "1/x",
        "sqrt(x)",
        "tan(x)",
    ];
    let mut px = x;
    let py = y + 58.0;
    for preset in presets {
        let bw = text.width(preset, 12.5) + 28.0;
        if px + bw > x + w {
            break;
        }
        let r = Rect::new(px, py, bw, 32.0);
        let active = app.graph.selected_expr() == preset;
        small_button(
            text,
            p,
            r,
            preset,
            if active { Btn::Selected } else { Btn::Normal },
            pal,
            r.contains(app.hover),
        );
        app.hits.push_semantic(
            r,
            format!("graph-preset:{preset}"),
            HitMeta::button(format!("Preset {preset}"))
                .group("Graph presets")
                .selected(active),
        );
        px += bw + 8.0;
    }

    // Legend: one chip per slot (click chip to select/edit,
    // click its colour swatch to show/hide, x removes it),
    // plus an add chip while a slot is free.
    let legend_y = y + 100.0;
    let slots = app.graph.functions.len();
    let chips = slots + usize::from(slots < MAX_GRAPH_FUNCTIONS);
    let chip_w = (w - (chips - 1) as f32 * 8.0) / chips as f32;
    for i in 0..chips {
        let r = Rect::new(x + i as f32 * (chip_w + 8.0), legend_y, chip_w, 38.0);
        if i == slots {
            small_button(
                text,
                p,
                r,
                "+ Add function",
                Btn::Ghost,
                pal,
                r.contains(app.hover),
            );
            app.hits
                .push_semantic(r, "graph-add", HitMeta::button("Add function"));
            continue;
        }
        let f = app.graph.functions[i].clone();
        let color = graph_color(app, pal, i);
        let selected = i == sel;
        let fill = if selected {
            pal.card_sel
        } else if glass {
            pal.paper
        } else {
            pal.card
        };
        p.rounded_rect(r, 9.0, fill);
        p.border(
            r,
            9.0,
            if selected { 1.8 } else { 1.0 },
            if selected { color } else { pal.border },
        );
        app.hits.push_semantic(
            r,
            format!("graph-select:{i}"),
            HitMeta::button(format!(
                "Edit function {} = {}{}",
                GraphFunction::label(i),
                if f.expr.trim().is_empty() {
                    "(empty)"
                } else {
                    f.expr.trim()
                },
                if f.visible { "" } else { ", hidden" }
            ))
            .group("Graph functions")
            .selected(selected),
        );
        // Visibility swatch: filled = shown, hollow = hidden.
        let sw = Rect::new(r.x() + 8.0, r.y() + 11.0, 16.0, 16.0);
        if f.visible {
            p.rounded_rect(sw, 4.0, color);
        } else {
            p.border(sw, 4.0, 1.6, color.with_alpha(150));
            p.line(
                Point::new(sw.x() + 2.0, sw.y() + 14.0),
                Point::new(sw.x() + 14.0, sw.y() + 2.0),
                1.6,
                color.with_alpha(150),
            );
        }
        app.hits.push_semantic(
            Rect::new(r.x() + 2.0, r.y() + 4.0, 28.0, 30.0),
            format!("graph-toggle:{i}"),
            HitMeta::button(format!("Show function {}", GraphFunction::label(i)))
                .role(ui::Role::ToggleButton)
                .group("Function visibility")
                .checked(f.visible),
        );
        let ink = if f.visible { pal.ink } else { pal.faint };
        let label = format!(
            "{} = {}{}",
            GraphFunction::label(i),
            if f.expr.trim().is_empty() {
                "(empty)"
            } else {
                f.expr.trim()
            },
            if f.visible { "" } else { "  hidden" }
        );
        let shown = text.fit(&label, 12.5, chip_w - 62.0);
        text.draw(p, &shown, r.x() + 32.0, r.y() + 24.0, 12.5, ink);
        if slots > 1 {
            let xr = Rect::new(r.x() + chip_w - 28.0, r.y() + 5.0, 24.0, 28.0);
            text.draw_center(
                p,
                "x",
                xr.x() + 12.0,
                xr.y() + 19.0,
                13.0,
                if xr.contains(app.hover) {
                    pal.danger
                } else {
                    pal.faint
                },
                false,
            );
            app.hits.push_semantic(
                xr,
                format!("graph-remove:{i}"),
                HitMeta::button(format!("Remove function {}", GraphFunction::label(i))),
            );
        }
    }

    // Plot card.
    let plot = Rect::new(x, y + 150.0, w, h - 150.0);
    if glass {
        p.rounded_rect(plot, 12.0, pal.paper);
        p.border(plot, 12.0, 1.0, pal.border);
    } else {
        suite::card(p, plot, pal, glass);
    }
    let range = app.graph.range;
    let y_range = range * (plot.height() / plot.width()) as f64;
    let to_px = |vx: f64, vy: f64| -> Point {
        Point::new(
            plot.x() + ((vx + range) / (2.0 * range)) as f32 * plot.width(),
            plot.y() + plot.height() - ((vy + y_range) / (2.0 * y_range)) as f32 * plot.height(),
        )
    };
    // Gridlines at a 1/2/5 step.
    let step = {
        let raw = range / 5.0;
        let mag = 10f64.powf(raw.log10().floor());
        [1.0, 2.0, 5.0, 10.0]
            .iter()
            .map(|m| m * mag)
            .find(|s| *s >= raw)
            .unwrap_or(10.0 * mag)
    };
    let mut gx = (-range / step).ceil() * step;
    while gx <= range {
        let a = to_px(gx, -y_range);
        let b = to_px(gx, y_range);
        let axis = gx.abs() < step * 0.01;
        p.line(
            a,
            b,
            if axis { 1.8 } else { 1.0 },
            if axis {
                pal.muted
            } else {
                pal.border.with_alpha(130)
            },
        );
        if !axis {
            text.draw_center(
                p,
                &format_number(gx),
                a.x.clamp(plot.x() + 16.0, plot.x() + plot.width() - 16.0),
                plot.y() + plot.height() - 8.0,
                11.0,
                pal.faint,
                false,
            );
        }
        gx += step;
    }
    let mut gy = (-y_range / step).ceil() * step;
    while gy <= y_range {
        let a = to_px(-range, gy);
        let b = to_px(range, gy);
        let axis = gy.abs() < step * 0.01;
        p.line(
            a,
            b,
            if axis { 1.8 } else { 1.0 },
            if axis {
                pal.muted
            } else {
                pal.border.with_alpha(130)
            },
        );
        if !axis {
            text.draw(
                p,
                &format_number(gy),
                plot.x() + 8.0,
                a.y - 4.0,
                11.0,
                pal.faint,
            );
        }
        gy += step;
    }
    text.draw(
        p,
        "0",
        to_px(0.0, 0.0).x + 6.0,
        to_px(0.0, 0.0).y + 16.0,
        11.0,
        pal.faint,
    );

    p.push_clip(Rect::new(
        plot.x() + 1.0,
        plot.y() + 1.0,
        plot.width() - 2.0,
        plot.height() - 2.0,
    ));
    // Curves: every visible slot in its colour, selected
    // thickest; sampling breaks at errors/asymptotes.
    let mut any = false;
    for (i, samples) in sample_visible(&app.graph.functions, -range, range, 560, 0.3 * y_range) {
        let color = graph_color(app, pal, i);
        let width = if i == sel { 3.2 } else { 2.4 };
        let mut prev: Option<Point> = None;
        for s in samples {
            match s.y {
                Some(vy) if vy.abs() <= y_range * 1.6 => {
                    let pt = to_px(s.x, vy);
                    if let Some(pp) = prev {
                        p.line(pp, pt, width, color);
                        any = true;
                    }
                    prev = Some(pt);
                }
                _ => prev = None,
            }
        }
    }

    // Intersections + selected analysis, cached on the exact
    // function set so hover redraws stay cheap.
    let cache_key = format!(
        "{}|{}|{}",
        range.to_bits(),
        sel,
        app.graph
            .functions
            .iter()
            .map(|f| format!("{}:{}", f.visible as u8, f.expr))
            .collect::<Vec<_>>()
            .join(";")
    );
    if app.graph_cache.as_ref().map(|(k, _, _)| k) != Some(&cache_key) {
        let points = find_intersections(&app.graph.functions, -range, range);
        let summary = if app.graph.selected_expr().trim().is_empty() {
            String::new()
        } else {
            analysis_summary(app.graph.selected_expr(), -range, range)
        };
        app.graph_cache = Some((cache_key, points, summary));
    }
    let (_, points, summary) = app.graph_cache.clone().unwrap();
    for pt in &points {
        if pt.y.abs() <= y_range {
            let c = to_px(pt.x, pt.y);
            p.circle(c, 5.5, pal.paper);
            p.circle_border(c, 5.5, 2.0, pal.ink);
            p.circle(c, 2.0, pal.ink);
        }
    }

    if app.graph.visible_count() == 0 {
        text.draw_center(
            p,
            "No visible function: show a legend slot or type an expression in x",
            plot.x() + plot.width() / 2.0,
            plot.y() + plot.height() / 2.0,
            15.0,
            pal.muted,
            false,
        );
    } else if !any {
        text.draw_center(
            p,
            "Nothing to plot in this range (check the expressions)",
            plot.x() + plot.width() / 2.0,
            plot.y() + plot.height() / 2.0,
            15.0,
            pal.danger,
            false,
        );
    }

    // Trace follows the selected function: hover x inside the
    // plot, else x = 0. Marker only when the slot is visible.
    let trace_x = if plot.contains(app.hover) {
        -range + 2.0 * range * ((app.hover.x - plot.x()) / plot.width()) as f64
    } else {
        0.0
    };
    let trace = trace_selected(&app.graph, trace_x);
    if let Some((_, ty, _)) = trace {
        if app.graph.functions[sel].visible && ty.abs() <= y_range {
            let c = to_px(trace_x, ty);
            p.line(
                Point::new(c.x, plot.y() + 64.0),
                Point::new(c.x, plot.y() + plot.height() - 20.0),
                1.0,
                sel_color.with_alpha(110),
            );
            p.circle(c, 6.0, sel_color);
            p.circle_border(c, 6.0, 1.8, pal.paper);
        }
    }
    p.pop_clip();
    let round = |v: f64| format_number((v * 1e6).round() / 1e6);
    let trace_line = match trace {
        Some((slot, ty, slope)) => format!(
            "Trace {}: x = {}, y = {}{}",
            GraphFunction::label(slot),
            round(trace_x),
            round(ty),
            slope
                .map(|s| format!(", slope = {}", round(s)))
                .unwrap_or_default()
        ),
        None => format!(
            "Trace {}: undefined at x = {}",
            GraphFunction::label(sel),
            round(trace_x)
        ),
    };
    let inter_line = if app.graph.visible_count() >= 2 {
        intersection_summary(&points)
    } else {
        "Show a second function to compute intersections".into()
    };
    let lines = [
        inter_line,
        format!("{}: {summary}", GraphFunction::label(sel)),
        trace_line,
    ];
    let panel = Rect::new(
        plot.x() + 8.0,
        plot.y() + 8.0,
        (plot.width() - 16.0).min(780.0),
        60.0,
    );
    p.rounded_rect(panel, 8.0, pal.paper.with_alpha(215));
    p.border(panel, 8.0, 1.0, pal.border.with_alpha(160));
    for (row, line) in lines.iter().enumerate() {
        if line.trim().ends_with(':') {
            continue;
        }
        let shown = text.fit(line, 13.0, panel.width() - 12.0);
        text.draw(
            p,
            &shown,
            plot.x() + 14.0,
            plot.y() + 24.0 + row as f32 * 20.0,
            13.0,
            if row == 2 { pal.ink } else { pal.muted },
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_date_stats_tab(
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
    let col_w = (w - 16.0) / 2.0;
    // ---- left: dates + loan ----
    let left = Rect::new(x, y, col_w, h);
    suite::card(p, left, pal, glass);
    suite::heading(text, p, "Date difference", x + 18.0, y + 30.0, pal);
    let mut cy = y + 48.0;
    for (which, label, date) in [("a", "From", app.date_a), ("b", "To", app.date_b)] {
        text.draw(p, label, x + 18.0, cy + 20.0, 13.0, pal.muted);
        text.draw_bold(
            p,
            &format!("{} ({})", date.label(), date.weekday_name()),
            x + 70.0,
            cy + 20.0,
            15.0,
            pal.ink,
        );
        cy += 30.0;
        // Y / M / D steppers.
        let mut bx = x + 18.0;
        for (part, name) in [("y", "Year"), ("m", "Month"), ("d", "Day")] {
            text.draw(p, name, bx, cy + 20.0, 12.0, pal.faint);
            bx += 44.0;
            for (sign, delta) in [("-", -1i64), ("+", 1i64)] {
                let r = Rect::new(bx, cy, 34.0, 30.0);
                small_button(text, p, r, sign, Btn::Normal, pal, r.contains(app.hover));
                app.hits.push_semantic(
                    r,
                    format!("date-step:{which}:{part}:{delta}"),
                    HitMeta::button(format!(
                        "{} date {} {}",
                        if which == "a" { "From" } else { "To" },
                        name.to_ascii_lowercase(),
                        if delta < 0 { "minus" } else { "plus" }
                    )),
                );
                bx += 40.0;
            }
            bx += 10.0;
        }
        cy += 44.0;
    }
    let days = app.date_a.days_until(app.date_b);
    let breakdown = if days >= 0 {
        breakdown_between(app.date_a, app.date_b)
    } else {
        breakdown_between(app.date_b, app.date_a)
    };
    let (yy, mm, dd) = breakdown.unwrap_or((0, 0, 0));
    text.draw_bold(
        p,
        &format!("{} days", format_number(days as f64)),
        x + 18.0,
        cy + 26.0,
        26.0,
        CRAB,
    );
    text.draw(
        p,
        &format!(
            "= {yy} years, {mm} months, {dd} days{}",
            if days < 0 { " (To is before From)" } else { "" }
        ),
        x + 18.0,
        cy + 52.0,
        13.5,
        pal.muted,
    );
    let (iso_y, iso_w, _) = app.date_a.iso_week();
    text.draw(
        p,
        &format!(
            "{} business days (Mon-Fri)  ·  From is ISO {iso_y}-W{iso_w:02}, day {}",
            format_number(business_days_between(app.date_a, app.date_b) as f64),
            app.date_a.day_of_year()
        ),
        x + 18.0,
        cy + 74.0,
        13.0,
        pal.muted,
    );
    cy += 98.0;
    // Add days.
    text.draw(p, "From + days:", x + 18.0, cy + 20.0, 13.0, pal.muted);
    let mut bx = x + 118.0;
    for (label, delta) in [("-30", -30i64), ("-1", -1), ("+1", 1), ("+30", 30)] {
        let r = Rect::new(bx, cy, 48.0, 30.0);
        small_button(text, p, r, label, Btn::Normal, pal, r.contains(app.hover));
        app.hits.push_semantic(
            r,
            format!("add-days:{delta}"),
            HitMeta::button(format!(
                "Add {} days {}",
                delta.abs(),
                if delta < 0 { "less" } else { "more" }
            )),
        );
        bx += 54.0;
    }
    let landed = app.date_a.add_days(app.add_days);
    text.draw(
        p,
        &format!(
            "{} days -> {} ({})",
            app.add_days,
            landed.label(),
            landed.weekday_name()
        ),
        x + 18.0,
        cy + 56.0,
        13.5,
        pal.ink,
    );
    cy += 84.0;
    // Loan.
    suite::heading(text, p, "Loan", x + 18.0, cy + 16.0, pal);
    cy += 28.0;
    for (label, value, key, step) in [
        (
            "Principal",
            format!("${}", format_number(app.loan_principal)),
            "principal",
            10_000.0,
        ),
        ("Rate %", format!("{:.2}", app.loan_rate), "rate", 0.25),
        ("Years", format!("{}", app.loan_years), "years", 1.0),
    ] {
        text.draw(p, label, x + 18.0, cy + 20.0, 13.0, pal.muted);
        text.draw_bold(p, &value, x + 110.0, cy + 20.0, 14.5, pal.ink);
        let mut bx = x + col_w - 92.0;
        for (sign, delta) in [("-", -step), ("+", step)] {
            let r = Rect::new(bx, cy, 38.0, 30.0);
            small_button(text, p, r, sign, Btn::Normal, pal, r.contains(app.hover));
            app.hits.push_semantic(
                r,
                format!("loan-step:{key}:{delta}"),
                HitMeta::button(format!(
                    "Loan {} {}",
                    label.to_ascii_lowercase(),
                    if delta < 0.0 { "minus" } else { "plus" }
                )),
            );
            bx += 44.0;
        }
        cy += 40.0;
    }
    match loan(app.loan_principal, app.loan_rate, app.loan_years * 12) {
        Some(l) => {
            text.draw_bold(
                p,
                &format!("${:.2} / month", l.monthly_payment),
                x + 18.0,
                cy + 24.0,
                20.0,
                CRAB,
            );
            text.draw(
                p,
                &format!(
                    "Total ${}  ·  interest ${}",
                    format_number((l.total_paid * 100.0).round() / 100.0),
                    format_number((l.total_interest * 100.0).round() / 100.0)
                ),
                x + 18.0,
                cy + 48.0,
                13.0,
                pal.muted,
            );
            app.hits.push_semantic(
                Rect::new(x + 18.0, cy, col_w - 36.0, 56.0),
                "loan-result",
                HitMeta::button(format!(
                    "Loan payment ${:.2} per month, total ${}, interest ${}",
                    l.monthly_payment,
                    format_number((l.total_paid * 100.0).round() / 100.0),
                    format_number((l.total_interest * 100.0).round() / 100.0)
                ))
                .role(ui::Role::StatusBar)
                .disabled(true),
            );
        }
        None => {
            text.draw(
                p,
                "Loan terms out of range (check principal, rate, years).",
                x + 18.0,
                cy + 24.0,
                13.5,
                pal.muted,
            );
        }
    }

    // ---- right: statistics ----
    let rx = x + col_w + 16.0;
    let right = Rect::new(rx, y, col_w, h);
    suite::card(p, right, pal, glass);
    suite::heading(text, p, "Statistics", rx + 18.0, y + 30.0, pal);
    text.draw(
        p,
        "Dataset (comma or space separated)",
        rx + 18.0,
        y + 56.0,
        12.5,
        pal.muted,
    );
    let field = Rect::new(rx + 18.0, y + 66.0, col_w - 36.0, 42.0);
    p.rounded_rect(field, 9.0, pal.field);
    p.border(
        field,
        9.0,
        if app.focus_stats { 1.8 } else { 1.0 },
        if app.focus_stats { CRAB } else { pal.border },
    );
    let shown = text.fit(&app.stats_text.clone(), 15.0, field.width() - 24.0);
    text.draw(p, &shown, field.x() + 12.0, y + 93.0, 15.0, pal.ink);
    app.hits.push_semantic(
        field,
        "stats-field",
        HitMeta::button(format!(
            "Dataset, comma or space separated numbers: {}",
            if app.stats_text.is_empty() {
                "(empty)"
            } else {
                &app.stats_text
            }
        ))
        .role(ui::Role::TextField),
    );
    let mut px = rx + 18.0;
    for (label, data) in [
        ("Textbook set", "2, 4, 4, 4, 5, 5, 7, 9"),
        ("1..10", "1,2,3,4,5,6,7,8,9,10"),
        ("Clear", ""),
    ] {
        let bw = text.width(label, 12.5) + 28.0;
        let r = Rect::new(px, y + 118.0, bw, 32.0);
        small_button(text, p, r, label, Btn::Normal, pal, r.contains(app.hover));
        app.hits.push_semantic(
            r,
            format!("stats-preset:{data}"),
            HitMeta::button(format!("Dataset preset {label}")).group("Dataset presets"),
        );
        px += bw + 8.0;
    }
    let mut sy = y + 178.0;
    match parse_dataset(&app.stats_text).and_then(|v| {
        summarize(&v)
            .map(|s| (v, s))
            .ok_or_else(|| "no usable numbers".to_string())
    }) {
        Ok((values, s)) => {
            let modes = if s.modes.is_empty() {
                "none".to_string()
            } else {
                s.modes
                    .iter()
                    .map(|m| format_number(*m))
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            let rows: Vec<(&str, String)> = vec![
                ("Count", format!("{}", s.count)),
                ("Sum", format_number(s.sum)),
                ("Mean", format_number(s.mean)),
                ("Median", format_number(s.median)),
                ("Mode", modes),
                (
                    "Min / Max",
                    format!("{} / {}", format_number(s.min), format_number(s.max)),
                ),
                ("Range", format_number(s.range)),
                ("Std dev (population)", format_number(s.stdev_population)),
                (
                    "Std dev (sample)",
                    s.stdev_sample
                        .map(format_number)
                        .unwrap_or_else(|| "n/a".into()),
                ),
                (
                    "Q1 / Q3",
                    format!("{} / {}", format_number(s.q1), format_number(s.q3)),
                ),
                ("IQR", format_number(s.iqr)),
                (
                    "Geometric mean",
                    geometric_mean(&values)
                        .map(format_number)
                        .unwrap_or_else(|| "n/a (needs positives)".into()),
                ),
                ("Outliers (1.5 IQR)", {
                    let o = outliers(&values);
                    if o.is_empty() {
                        "none".into()
                    } else {
                        o.iter()
                            .map(|v| format_number(*v))
                            .collect::<Vec<_>>()
                            .join(", ")
                    }
                }),
                ("Trend vs index (regression)", {
                    let xs: Vec<f64> = (0..values.len()).map(|i| i as f64).collect();
                    match linear_regression(&xs, &values) {
                        Some(r) => format!(
                            "y = {}x {} {} (r = {})",
                            format_number((r.slope * 1000.0).round() / 1000.0),
                            if r.intercept < 0.0 { "-" } else { "+" },
                            format_number((r.intercept.abs() * 1000.0).round() / 1000.0),
                            r.r.map(|v| format_number((v * 1000.0).round() / 1000.0))
                                .unwrap_or_else(|| "n/a (constant)".into())
                        ),
                        None => "n/a".into(),
                    }
                }),
                (
                    "P10 / P90 / P99",
                    format!(
                        "{} / {} / {}",
                        percentile(&values, 10.0)
                            .map(format_number)
                            .unwrap_or_else(|| "n/a".into()),
                        percentile(&values, 90.0)
                            .map(format_number)
                            .unwrap_or_else(|| "n/a".into()),
                        percentile(&values, 99.0)
                            .map(format_number)
                            .unwrap_or_else(|| "n/a".into())
                    ),
                ),
                (
                    "Trimmed mean (10%) / MAD",
                    format!(
                        "{} / {}",
                        trimmed_mean(&values, 0.1)
                            .map(format_number)
                            .unwrap_or_else(|| "n/a".into()),
                        median_absolute_deviation(&values)
                            .map(format_number)
                            .unwrap_or_else(|| "n/a".into())
                    ),
                ),
                (
                    "Std error / Spearman vs index",
                    format!(
                        "{} / {}",
                        standard_error_mean(&values)
                            .map(|v| format_number((v * 1000.0).round() / 1000.0))
                            .unwrap_or_else(|| "n/a".into()),
                        spearman_correlation(
                            &(0..values.len()).map(|i| i as f64).collect::<Vec<_>>(),
                            &values
                        )
                        .map(|v| format_number((v * 1000.0).round() / 1000.0))
                        .unwrap_or_else(|| "n/a".into())
                    ),
                ),
                (
                    app.lang.tr("stats.skew_kurtosis"),
                    shape(&values)
                        .map(|sh| {
                            format!(
                                "{} / {}",
                                format_number((sh.skewness * 1000.0).round() / 1000.0),
                                format_number((sh.excess_kurtosis * 1000.0).round() / 1000.0)
                            )
                        })
                        .unwrap_or_else(|| "n/a (constant)".into()),
                ),
                (
                    app.lang.tr("stats.harmonic_rms"),
                    format!(
                        "{} / {}",
                        harmonic_mean(&values)
                            .map(format_number)
                            .unwrap_or_else(|| "n/a (needs positives)".into()),
                        root_mean_square(&values)
                            .map(format_number)
                            .unwrap_or_else(|| "n/a".into())
                    ),
                ),
                (
                    "Max percentile / z",
                    format!(
                        "{} / {}",
                        percentile_rank(&values, s.max)
                            .map(|v| format!("{v:.0}%"))
                            .unwrap_or_else(|| "n/a".into()),
                        z_score(&values, s.max)
                            .map(|v| format_number((v * 100.0).round() / 100.0))
                            .unwrap_or_else(|| "n/a".into())
                    ),
                ),
            ];
            for (label, value) in rows {
                text.draw(p, label, rx + 18.0, sy, 13.5, pal.muted);
                text.draw_right(p, &value, rx + col_w - 18.0, sy, 14.5, pal.ink, true);
                sy += 20.0;
                p.line(
                    Point::new(rx + 18.0, sy - 5.0),
                    Point::new(rx + col_w - 18.0, sy - 5.0),
                    1.0,
                    pal.border.with_alpha(110),
                );
            }
            // Freedman-Diaconis histogram (engine bins).
            let bins = histogram(&values);
            if !bins.is_empty() && sy + 64.0 < y + h {
                text.draw(p, "Histogram", rx + 18.0, sy + 14.0, 12.5, pal.muted);
                let max_count = bins.iter().map(|b| b.count).max().unwrap_or(1) as f32;
                let bw = (col_w - 36.0) / bins.len() as f32;
                for (i, bin) in bins.iter().enumerate() {
                    let bh = 34.0 * bin.count as f32 / max_count;
                    p.rounded_rect(
                        Rect::new(
                            rx + 18.0 + i as f32 * bw + 1.0,
                            sy + 56.0 - bh,
                            (bw - 2.0).max(2.0),
                            bh.max(2.0),
                        ),
                        3.0,
                        CRAB.with_alpha(200),
                    );
                }
                text.draw(
                    p,
                    &format!(
                        "{} to {}",
                        format_number(bins.first().unwrap().lo),
                        format_number(bins.last().unwrap().hi)
                    ),
                    rx + 18.0,
                    sy + 72.0,
                    11.5,
                    pal.faint,
                );
            }
        }
        Err(e) => {
            text.draw(p, &e, rx + 18.0, sy, 14.0, pal.danger);
            text.draw(
                p,
                "Click the field and type numbers separated by commas.",
                rx + 18.0,
                sy + 26.0,
                12.5,
                pal.muted,
            );
        }
    }
}

fn draw_history(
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
    let r = Rect::new(x, y, w, h);
    suite::card(p, r, pal, glass);
    suite::heading(
        text,
        p,
        app.lang.tr("history.title"),
        x + 16.0,
        y + 28.0,
        pal,
    );
    if !app.calc.history.is_empty() {
        // Width follows the localized label (Borrar/Löschen
        // are wider than Clear).
        let clear_w = (text.width(app.lang.tr("key.clear"), 12.5) + 44.0).max(66.0);
        let clear_r = Rect::new(x + w - 16.0 - clear_w, y + 12.0, clear_w, 26.0);
        suite::button(
            text,
            p,
            clear_r,
            app.lang.tr("key.clear"),
            Btn::Ghost,
            pal,
            clear_r.contains(app.hover),
            12.5,
        );
        app.hits.push_semantic(
            clear_r,
            "hist-clear",
            HitMeta::button(app.lang.tr("history.clear")),
        );
    }
    if app.calc.history.is_empty() {
        let lines = text.wrap(app.lang.tr("history.empty"), 13.0, w - 32.0, 4);
        for (i, line) in lines.iter().enumerate() {
            text.draw(
                p,
                line,
                x + 16.0,
                y + 62.0 + i as f32 * 19.0,
                13.0,
                pal.muted,
            );
        }
        return;
    }
    // Newest first.
    let mut cy = y + 48.0;
    for (i, entry) in app.calc.history.iter().enumerate().rev() {
        if cy + 58.0 > y + h - 8.0 {
            break;
        }
        let row = Rect::new(x + 10.0, cy, w - 20.0, 56.0);
        suite::list_row(p, row, pal, row.contains(app.hover), false);
        let expr = text.fit(&entry.pretty_expression(), 13.0, w - 48.0);
        text.draw_right(p, &expr, x + w - 24.0, cy + 22.0, 13.0, pal.muted, false);
        let result = text.fit(&format!("= {}", entry.pretty_result()), 18.0, w - 48.0);
        text.draw_right(p, &result, x + w - 24.0, cy + 47.0, 18.0, pal.ink, true);
        app.hits.push_semantic(
            row,
            format!("hist:{i}"),
            HitMeta::button(format!(
                "Reuse result {} from {}",
                entry.pretty_result(),
                entry.pretty_expression()
            ))
            .role(ui::Role::ListItem)
            .group("History"),
        );
        cy += 60.0;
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
        let (w, h) = (1280u32, 820u32);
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
        let png = encode_png_argb(fb.pixels(), w, h);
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
    let mut dirty = true;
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
            let scale = window.scale_factor();
            let (pw, ph) = ((w as f32 * scale) as u32, (h as f32 * scale) as u32);
            let mut fb = Framebuffer::new(pw.max(1), ph.max(1));
            draw(&mut app, &text, &mut fb, w as f32, h as f32, scale);
            window.present(fb.pixels(), pw, ph);
            dirty = false;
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
            let pal = suite::palette(kind);
            let colors: Vec<_> = (0..4)
                .map(|i| graph_color(&themed, &pal, i).to_argb_u32())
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
        for (_, id) in MULTI_KEYS {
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
