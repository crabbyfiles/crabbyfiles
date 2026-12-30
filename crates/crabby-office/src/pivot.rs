//! Pivot tables for Sheets (Leap-19).
//!
//! `GAPS.md` listed "no pivot tables" under Sheets. This is
//! the aggregation engine: given a header row plus data rows
//! of [`CellValue`]s (exactly what the sheet model evaluates
//! to, formulas included), a [`PivotSpec`] groups by one or
//! more row fields, optionally cross-tabulates one column
//! field, filters rows, and aggregates a value field with
//! sum/count/average/min/max/median/stddev/distinct/product.
//! Row/column/grand totals, percent-of-grand-total, value
//! sorting and top-N (with the remainder folded into an
//! honest "(other)" row, never silently dropped) are part of
//! the model, as are text and CSV renderings.
//!
//! Discipline, matching the rest of the crate:
//! - Errors are named, never guessed: an out-of-range field,
//!   a row field reused as the column field, or a spec with
//!   no row fields refuses instead of producing a table that
//!   looks plausible and means nothing.
//! - Non-numeric values in the value field are counted and
//!   reported (`ignored_non_numeric`), not coerced to zero:
//!   a sum that quietly treated "n/a" as 0 would be a lie.
//!   `Count` counts rows; `CountNumbers` counts numeric
//!   cells, as in Excel.
//! - Blank group keys render as `(blank)` and sort last, as
//!   in Excel; error cells group under their error code.
//! - Caps bound the work: rows, groups and columns are
//!   refused past fixed limits rather than allocating without
//!   bound on a hostile sheet.
//!
//! Leap-23 adds the two engine pieces GAPS.md owed:
//! **date grouping** (a row/column field of ISO dates or
//! Excel serials grouped by year/quarter/month/ISO week/day)
//! and **calculated value fields** (an arithmetic formula
//! over `[Field Name]` sums, evaluated per bucket exactly as
//! Excel evaluates calculated fields: the formula sees the
//! sum of each referenced field in the bucket, never a
//! per-row value averaged afterwards).
//!
//! Not here (stated in GAPS.md): the in-window pivot builder
//! GUI and XLSX/ODS pivotTable parts on export/import. The
//! engine is what those would sit on.

use std::collections::BTreeMap;

use crate::sheet::{format_number, CellAddr, CellValue, Sheet};

/// Most data rows one pivot will aggregate.
pub const MAX_PIVOT_ROWS: usize = 100_000;
/// Most source columns `pivot_from_sheet` will read. A pivot
/// spec addresses a handful of fields; 1024 source columns is
/// far past any real source table, and the bound stops a
/// hostile rectangle (last column at u32::MAX) from sizing
/// the header vector before any other check runs.
pub const MAX_PIVOT_SOURCE_COLS: usize = 1_024;
/// Most source cells `pivot_from_sheet` will materialise
/// (data rows x source columns), matching the sheet sort
/// cap. The row cap alone does not bound memory: 100k rows x
/// 1024 columns is ~102M dense `CellValue`s. 100k rows x 40
/// columns -- a large real pivot source -- fits exactly.
pub const MAX_PIVOT_SOURCE_CELLS: u64 = 4_000_000;
/// Most row groups (after top-N folding, before it the cap
/// still applies to distinct keys so memory stays bounded).
pub const MAX_PIVOT_GROUPS: usize = 10_000;
/// Most column groups.
pub const MAX_PIVOT_COLS: usize = 256;
/// Most rendered cells (`dimensions` rows x cols) the text
/// and CSV renderings will materialise. The builder caps
/// groups/columns, but `PivotTable` fields are public, so a
/// hand-built or deserialised table can bypass those caps;
/// the renderers refuse by name past this bound (matching
/// the sheet CSV export cap) instead of building an
/// unbounded string a caller then truncates. Label bytes
/// are bounded too ([`MAX_PIVOT_RENDER_LABEL_BYTES`]): a
/// few cells holding megabyte labels are the same attack.
pub const MAX_PIVOT_RENDER_CELLS: u64 = 4_000_000;
/// Most total label/key bytes the renderings will embed.
pub const MAX_PIVOT_RENDER_LABEL_BYTES: u64 = 64 * 1024 * 1024;
/// Most bytes one CSV render may produce. Cell/label caps
/// alone do not bound it: millions of cells formatting to
/// hundreds of digits each amplify past them.
pub const MAX_PIVOT_RENDER_BYTES: u64 = 256 * 1024 * 1024;
/// Label for blank group keys, as in Excel.
pub const BLANK_LABEL: &str = "(blank)";
/// Label for the folded remainder under top-N.
pub const OTHER_LABEL: &str = "(other)";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PivotAgg {
    Sum,
    Count,
    CountNumbers,
    Average,
    Min,
    Max,
    Median,
    /// Sample standard deviation (n-1), Excel STDEV.S.
    StdDev,
    DistinctCount,
    Product,
}

impl PivotAgg {
    pub fn label(self) -> &'static str {
        match self {
            PivotAgg::Sum => "Sum",
            PivotAgg::Count => "Count",
            PivotAgg::CountNumbers => "Count Numbers",
            PivotAgg::Average => "Average",
            PivotAgg::Min => "Min",
            PivotAgg::Max => "Max",
            PivotAgg::Median => "Median",
            PivotAgg::StdDev => "StdDev",
            PivotAgg::DistinctCount => "Distinct Count",
            PivotAgg::Product => "Product",
        }
    }
    pub fn parse(text: &str) -> Option<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "sum" => Some(Self::Sum),
            "count" => Some(Self::Count),
            "countnumbers" | "count-numbers" | "count_numbers" | "count numbers" => {
                Some(Self::CountNumbers)
            }
            "average" | "avg" | "mean" => Some(Self::Average),
            "min" => Some(Self::Min),
            "max" => Some(Self::Max),
            "median" => Some(Self::Median),
            "stddev" | "stdev" => Some(Self::StdDev),
            "distinct" | "distinctcount" | "distinct-count" | "distinct count" => {
                Some(Self::DistinctCount)
            }
            "product" => Some(Self::Product),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PivotSort {
    /// Group label ascending (numeric-aware), blank last.
    LabelAsc,
    /// Row total descending, label as tie-break.
    ValueDesc,
    ValueAsc,
}

/// How a date field's values fold into group labels
/// (Leap-23). Labels are ISO-shaped so label sorting is
/// chronological: `2026`, `2026-Q4`, `2026-12`, `2026-W51`
/// (ISO week), `2026-12-18`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DateGroup {
    Year,
    Quarter,
    Month,
    /// ISO-8601 week (Monday start, week 1 holds Jan 4).
    Week,
    Day,
}

impl DateGroup {
    pub fn label(self) -> &'static str {
        match self {
            DateGroup::Year => "year",
            DateGroup::Quarter => "quarter",
            DateGroup::Month => "month",
            DateGroup::Week => "week",
            DateGroup::Day => "day",
        }
    }
    pub fn parse(text: &str) -> Option<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "year" | "years" => Some(Self::Year),
            "quarter" | "quarters" => Some(Self::Quarter),
            "month" | "months" => Some(Self::Month),
            "week" | "weeks" => Some(Self::Week),
            "day" | "days" | "date" => Some(Self::Day),
            _ => None,
        }
    }
}

/// A calculated value field (Leap-23): `formula` is
/// arithmetic over bracketed field names, e.g.
/// `[Revenue] - [Cost]`, `IF([Revenue] = 0, 0, [Margin] /
/// [Revenue])`. Each `[Field]` evaluates to the **sum** of
/// that field's numeric cells in the bucket (Excel
/// calculated-field semantics); non-numeric cells are
/// counted in `ignored_non_numeric`, never coerced.
/// Operators `+ - * / % ^`, comparisons `= <> < <= > >=`
/// (1/0), parentheses, unary minus, and `ABS` / `SQRT` /
/// `MIN` / `MAX` / `ROUND(x[, places])` / lazy `IF(c, a, b)`.
/// A bucket whose formula is undefined (division by zero,
/// SQRT of a negative, non-finite result) shows blank and
/// is counted in `calc_undefined`, never a guessed number.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CalculatedField {
    pub name: String,
    pub formula: String,
}

impl CalculatedField {
    pub fn new(name: impl Into<String>, formula: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            formula: formula.into(),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct PivotSpec {
    /// Field indexes (0-based into each row) forming the
    /// row group key, outermost first.
    pub row_fields: Vec<usize>,
    /// Optional cross-tab field.
    pub col_field: Option<usize>,
    pub value_field: usize,
    pub agg: PivotAgg,
    /// `(field, allowed labels)`; a row must match every
    /// filter. Labels compare against the display label, so
    /// `(blank)` selects blanks.
    pub filters: Vec<(usize, Vec<String>)>,
    pub sort: PivotSort,
    /// Keep only the top N row groups by row total; the rest
    /// fold into one `(other)` group. `None` = keep all.
    pub top_n: Option<usize>,
    pub show_grand_total: bool,
    /// Also expose each cell as a fraction of the grand
    /// total via [`PivotTable::percent_of_grand`].
    pub percent_of_total: bool,
    /// Date grouping per field (Leap-23): `(field, group)`
    /// where the field must be a row or the column field.
    /// ISO date/datetime text and Excel serial numbers fold
    /// to the group label; blanks stay `(blank)`; other
    /// values keep their own label and are counted in
    /// [`PivotTable::ungrouped_non_dates`], never dropped.
    pub date_groups: Vec<(usize, DateGroup)>,
    /// Calculated value field (Leap-23). When set, it
    /// replaces `value_field`/`agg` as the aggregated value.
    pub calculated_value: Option<CalculatedField>,
}

impl PivotSpec {
    pub fn new(row_fields: Vec<usize>, value_field: usize, agg: PivotAgg) -> Self {
        Self {
            row_fields,
            col_field: None,
            value_field,
            agg,
            filters: Vec::new(),
            sort: PivotSort::LabelAsc,
            top_n: None,
            show_grand_total: true,
            percent_of_total: false,
            date_groups: Vec::new(),
            calculated_value: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PivotError {
    NoRowFields,
    FieldOutOfRange {
        field: usize,
        width: usize,
    },
    DuplicateRowField(usize),
    ColFieldAlsoRowField(usize),
    TooManyRows(usize),
    TooManyGroups(usize),
    TooManyCols(usize),
    /// Source rectangle wider than [`MAX_PIVOT_SOURCE_COLS`]
    /// (`pivot_from_sheet` only; `build_pivot` takes rows the
    /// caller already materialised).
    TooManySourceCols(usize),
    /// Source rectangle over [`MAX_PIVOT_SOURCE_CELLS`] cells
    /// (`pivot_from_sheet` only).
    TooManySourceCells(u64),
    TopNZero,
    /// Date grouping named a field that is not grouped.
    DateGroupFieldNotGrouped(usize),
    DuplicateDateGroup(usize),
    /// Calculated-field formula refused, with the reason
    /// (unknown field, syntax, caps). Never guessed around.
    BadCalculated(String),
}

impl std::fmt::Display for PivotError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoRowFields => write!(f, "pivot needs at least one row field"),
            Self::FieldOutOfRange { field, width } => {
                write!(f, "pivot field {field} is outside the {width}-column data")
            }
            Self::DuplicateRowField(field) => {
                write!(f, "pivot row field {field} is listed twice")
            }
            Self::ColFieldAlsoRowField(field) => {
                write!(
                    f,
                    "pivot field {field} cannot be both a row and column field"
                )
            }
            Self::TooManyRows(n) => write!(f, "{n} rows exceeds the {MAX_PIVOT_ROWS} cap"),
            Self::TooManyGroups(n) => {
                write!(f, "{n} row groups exceeds the {MAX_PIVOT_GROUPS} cap")
            }
            Self::TooManyCols(n) => write!(f, "{n} column groups exceeds the {MAX_PIVOT_COLS} cap"),
            Self::TooManySourceCols(n) => {
                write!(
                    f,
                    "{n} source columns exceeds the {MAX_PIVOT_SOURCE_COLS} cap"
                )
            }
            Self::TooManySourceCells(n) => {
                write!(
                    f,
                    "{n} source cells exceeds the {MAX_PIVOT_SOURCE_CELLS} cap"
                )
            }
            Self::TopNZero => write!(f, "top-N must be at least 1"),
            Self::DateGroupFieldNotGrouped(field) => write!(
                f,
                "date grouping field {field} is not a row or column field"
            ),
            Self::DuplicateDateGroup(field) => {
                write!(f, "date grouping for field {field} is listed twice")
            }
            Self::BadCalculated(why) => write!(f, "calculated field refused: {why}"),
        }
    }
}
impl std::error::Error for PivotError {}

/// One aggregated cell. `None` means "no numeric input" for
/// numeric aggregates (Excel shows blank), distinct from a
/// genuine zero.
pub type PivotCell = Option<f64>;

#[derive(Clone, Debug, PartialEq)]
pub struct PivotRow {
    /// Group key labels, one per row field.
    pub key: Vec<String>,
    pub cells: Vec<PivotCell>,
    pub total: PivotCell,
    /// Source rows folded into this group.
    pub source_rows: usize,
}

#[derive(Clone, Debug, PartialEq)]
pub struct PivotTable {
    pub row_field_names: Vec<String>,
    pub col_field_name: Option<String>,
    pub value_field_name: String,
    pub agg: PivotAgg,
    /// Column group labels; empty when there is no col field
    /// (each row then has exactly one cell).
    pub col_labels: Vec<String>,
    pub rows: Vec<PivotRow>,
    pub col_totals: Vec<PivotCell>,
    pub grand_total: PivotCell,
    pub show_grand_total: bool,
    pub percent_of_total: bool,
    /// Rows that passed the filters and were aggregated.
    pub included_rows: usize,
    /// Rows the filters excluded.
    pub filtered_out_rows: usize,
    /// Value cells that were non-numeric (text/bool/error/
    /// blank) among included rows. Reported, never coerced.
    pub ignored_non_numeric: usize,
    /// Groups folded into `(other)` by top-N (0 = no folding).
    pub folded_groups: usize,
    /// Calculated-field name when the value is calculated
    /// (Leap-23); `value_field_name` carries the same name.
    pub calculated_name: Option<String>,
    /// Buckets whose calculated formula was undefined
    /// (shown blank), Leap-23.
    pub calc_undefined: usize,
    /// Included rows whose date-grouped field held a
    /// non-date, non-blank value (kept under its own label).
    pub ungrouped_non_dates: usize,
}

impl PivotTable {
    fn col_count(&self) -> usize {
        if self.col_labels.is_empty() {
            1
        } else {
            self.col_labels.len()
        }
    }
    /// Cell as a fraction of the grand total, when both are
    /// numeric and the grand total is non-zero.
    pub fn percent_of_grand(&self, row: usize, col: usize) -> Option<f64> {
        let cell = self.rows.get(row)?.cells.get(col).copied().flatten()?;
        let grand = self.grand_total?;
        if grand == 0.0 {
            return None;
        }
        Some(cell / grand)
    }
    pub fn summary(&self) -> String {
        format!(
            "{} by {}: {} row group(s), {} column group(s), {} row(s) included, {} filtered out, {} non-numeric value(s) ignored{}",
            match &self.calculated_name {
                Some(name) => format!("Calculated {name}"),
                None => format!("{} of {}", self.agg.label(), self.value_field_name),
            },
            self.row_field_names.join(", "),
            self.rows.len(),
            self.col_count(),
            self.included_rows,
            self.filtered_out_rows,
            self.ignored_non_numeric,
            if self.folded_groups > 0 {
                format!(", {} group(s) folded into {OTHER_LABEL}", self.folded_groups)
            } else {
                String::new()
            }
        )
    }
    fn header_cells(&self) -> Vec<String> {
        let mut head = self.row_field_names.clone();
        if self.col_labels.is_empty() {
            head.push(match &self.calculated_name {
                Some(name) => name.clone(),
                None => format!("{} of {}", self.agg.label(), self.value_field_name),
            });
        } else {
            head.extend(self.col_labels.iter().cloned());
            if self.show_grand_total {
                head.push("Grand Total".into());
            }
        }
        head
    }
    /// Visit every rendered row cell by cell (`None` ends
    /// a row), borrowing labels and formatting numbers
    /// only when the visitor asks for their text. The
    /// renderers use this instead of materialising a
    /// `Vec<String>` per row: one ragged row inside the
    /// cell cap can hold millions of cells formatting to
    /// hundreds of digits each, so building the row (then
    /// a joined copy) before consulting the byte cap
    /// allocated gigabytes on the way to a refusal.
    fn visit_render_rows(
        &self,
        visit: &mut impl FnMut(Option<RenderCell<'_>>) -> Result<(), String>,
    ) -> Result<(), String> {
        for name in &self.row_field_names {
            visit(Some(RenderCell::Text(name)))?;
        }
        if self.col_labels.is_empty() {
            visit(Some(RenderCell::Owned(match &self.calculated_name {
                Some(name) => name.clone(),
                None => format!("{} of {}", self.agg.label(), self.value_field_name),
            })))?;
        } else {
            for label in &self.col_labels {
                visit(Some(RenderCell::Text(label)))?;
            }
            if self.show_grand_total {
                visit(Some(RenderCell::Text("Grand Total")))?;
            }
        }
        visit(None)?;
        for (index, row) in self.rows.iter().enumerate() {
            for key in &row.key {
                visit(Some(RenderCell::Text(key)))?;
            }
            for (i, cell) in row.cells.iter().enumerate() {
                visit(Some(match cell {
                    // Callers pass the row index: recovering
                    // it with a pointer scan per cell was
                    // quadratic in rows x cells for
                    // percent-of-total tables.
                    Some(v) => RenderCell::Number {
                        value: *v,
                        percent: if self.percent_of_total {
                            self.percent_of_grand(index, i)
                        } else {
                            None
                        },
                    },
                    None => RenderCell::Text(""),
                }))?;
            }
            if !self.col_labels.is_empty() && self.show_grand_total {
                visit(Some(match row.total {
                    Some(v) => RenderCell::Number {
                        value: v,
                        percent: None,
                    },
                    None => RenderCell::Text(""),
                }))?;
            }
            visit(None)?;
        }
        if self.show_grand_total {
            visit(Some(RenderCell::Text("Grand Total")))?;
            for _ in 1..self.row_field_names.len() {
                visit(Some(RenderCell::Text("")))?;
            }
            if self.col_labels.is_empty() {
                visit(Some(match self.grand_total {
                    Some(v) => RenderCell::Number {
                        value: v,
                        percent: None,
                    },
                    None => RenderCell::Text(""),
                }))?;
            } else {
                for cell in &self.col_totals {
                    visit(Some(match cell {
                        Some(v) => RenderCell::Number {
                            value: *v,
                            percent: None,
                        },
                        None => RenderCell::Text(""),
                    }))?;
                }
                visit(Some(match self.grand_total {
                    Some(v) => RenderCell::Number {
                        value: v,
                        percent: None,
                    },
                    None => RenderCell::Text(""),
                }))?;
            }
            visit(None)?;
        }
        Ok(())
    }
    /// Refuse by name, building nothing, when this table's
    /// rendered size exceeds the render caps. Checked from
    /// dimensions and label lengths before any field is
    /// materialised, so a hostile hand-built table (public
    /// fields bypass the builder group/column caps) cannot
    /// force an unbounded string.
    fn check_renderable(&self) -> Result<(), String> {
        let (rows, cols) = self.dimensions();
        // Actual fields, not just the rectangle: a ragged
        // hand-built row can carry far more key/cell entries
        // than `dimensions` reports.
        let mut actual: u64 = (cols as u64).saturating_add(self.col_totals.len() as u64);
        for row in &self.rows {
            actual = actual
                .saturating_add(row.key.len() as u64)
                .saturating_add(row.cells.len() as u64);
        }
        let cells = (rows as u64).saturating_mul(cols as u64).max(actual);
        if cells > MAX_PIVOT_RENDER_CELLS {
            return Err(format!(
                "pivot render refused: {rows} rows x {cols} cols is {cells} cells, over the {MAX_PIVOT_RENDER_CELLS}-cell render cap; narrow the pivot or export a smaller range"
            ));
        }
        let mut label_bytes: u64 = 0;
        let mut add = |text: &str| {
            label_bytes = label_bytes.saturating_add(text.len() as u64);
        };
        for name in &self.row_field_names {
            add(name);
        }
        if let Some(name) = &self.col_field_name {
            add(name);
        }
        add(&self.value_field_name);
        if let Some(name) = &self.calculated_name {
            add(name);
        }
        for label in &self.col_labels {
            add(label);
        }
        for row in &self.rows {
            for key in &row.key {
                add(key);
            }
        }
        if label_bytes > MAX_PIVOT_RENDER_LABEL_BYTES {
            return Err(format!(
                "pivot render refused: labels total {label_bytes} bytes, over the {MAX_PIVOT_RENDER_LABEL_BYTES}-byte render cap"
            ));
        }
        Ok(())
    }
    /// Aligned plain-text table for CLI/inspector display.
    /// Refuses by name past [`MAX_PIVOT_RENDER_CELLS`] and
    /// when column padding would amplify the table past
    /// [`MAX_PIVOT_RENDER_LABEL_BYTES`]: one very wide label
    /// otherwise pads every row to its width, so a table
    /// inside the cell/label caps could render to gigabytes.
    /// The refusal is decided from a lower-bound width
    /// pass (label widths exact, number widths from their
    /// exponent) before any number is formatted, so a
    /// refused table never pays gigabytes of formatting;
    /// the exact width pass then formats one cell at a
    /// time, bounded by the lower bound it just passed.
    pub fn render_text(&self) -> Result<String, String> {
        self.check_renderable()?;
        let mut widths: Vec<usize> = Vec::new();
        let mut table_rows = 0u64;
        let mut col = 0usize;
        self.visit_render_rows(&mut |cell| {
            match cell {
                Some(cell) => {
                    if col == widths.len() {
                        widths.push(0);
                    }
                    widths[col] = widths[col].max(cell.width_lower());
                    col += 1;
                }
                None => {
                    table_rows += 1;
                    col = 0;
                }
            }
            Ok(())
        })?;
        let padded_lower = padded_bytes(table_rows, &widths);
        if padded_lower > MAX_PIVOT_RENDER_LABEL_BYTES {
            return Err(format!(
                "pivot render refused: padded text would be about {padded_lower} bytes, over the {MAX_PIVOT_RENDER_LABEL_BYTES}-byte render cap; narrow the pivot or export CSV"
            ));
        }
        // Exact widths, one formatted cell at a time (no
        // row of cloned strings is ever built).
        widths.iter_mut().for_each(|w| *w = 0);
        col = 0;
        self.visit_render_rows(&mut |cell| {
            match cell {
                Some(cell) => {
                    if col == widths.len() {
                        widths.push(0);
                    }
                    widths[col] = widths[col].max(cell.text().chars().count());
                    col += 1;
                }
                None => col = 0,
            }
            Ok(())
        })?;
        let padded = padded_bytes(table_rows, &widths);
        if padded > MAX_PIVOT_RENDER_LABEL_BYTES {
            return Err(format!(
                "pivot render refused: padded text would be about {padded} bytes, over the {MAX_PIVOT_RENDER_LABEL_BYTES}-byte render cap; narrow the pivot or export CSV"
            ));
        }
        let mut out = String::new();
        let mut line = String::new();
        col = 0;
        self.visit_render_rows(&mut |cell| {
            match cell {
                Some(cell) => {
                    if col > 0 {
                        line.push_str(" | ");
                    }
                    let text = cell.text();
                    let chars = text.chars().count();
                    line.push_str(&text);
                    let width = widths.get(col).copied().unwrap_or(0);
                    for _ in chars..width {
                        line.push(' ');
                    }
                    col += 1;
                }
                None => {
                    out.push_str(line.trim_end());
                    out.push('\n');
                    line.clear();
                    col = 0;
                }
            }
            Ok(())
        })?;
        Ok(out)
    }
    /// CSV with RFC-4180-style quoting where needed.
    /// Refuses by name past [`MAX_PIVOT_RENDER_CELLS`]
    /// before any field is materialised, and past
    /// [`MAX_PIVOT_RENDER_BYTES`] from a lower-bound size
    /// estimate (exact escaped label lengths plus number
    /// digit lower bounds) before formatting; the exact
    /// cap is then checked within each row, before each
    /// cell is appended, never after a whole row (or the
    /// whole table) has been built.
    pub fn to_csv(&self) -> Result<String, String> {
        self.check_renderable()?;
        let mut lower: u64 = 0;
        let mut col = 0usize;
        self.visit_render_rows(&mut |cell| {
            match cell {
                Some(cell) => {
                    lower = lower
                        .saturating_add(u64::from(col > 0))
                        .saturating_add(cell.csv_len_lower() as u64);
                    col += 1;
                }
                None => {
                    lower = lower.saturating_add(1);
                    col = 0;
                }
            }
            Ok(())
        })?;
        if lower > MAX_PIVOT_RENDER_BYTES {
            return Err(format!(
                "pivot render refused: CSV over the {MAX_PIVOT_RENDER_BYTES}-byte render cap; narrow the pivot"
            ));
        }
        let mut out = String::new();
        col = 0;
        self.visit_render_rows(&mut |cell| {
            match cell {
                Some(cell) => {
                    let text = cell.text();
                    let needed = usize::from(col > 0) + csv_escaped_len(&text);
                    if out.len().saturating_add(needed) as u64 > MAX_PIVOT_RENDER_BYTES {
                        return Err(format!(
                            "pivot render refused: CSV over the {MAX_PIVOT_RENDER_BYTES}-byte render cap; narrow the pivot"
                        ));
                    }
                    if col > 0 {
                        out.push(',');
                    }
                    push_csv_escaped(&mut out, &text);
                    col += 1;
                }
                None => {
                    if out.len().saturating_add(1) as u64 > MAX_PIVOT_RENDER_BYTES {
                        return Err(format!(
                            "pivot render refused: CSV over the {MAX_PIVOT_RENDER_BYTES}-byte render cap; narrow the pivot"
                        ));
                    }
                    out.push('\n');
                    col = 0;
                }
            }
            Ok(())
        })?;
        Ok(out)
    }
}

/// One cell of a rendered pivot row, borrowed where the
/// table already holds the text.
enum RenderCell<'a> {
    Text(&'a str),
    Owned(String),
    Number { value: f64, percent: Option<f64> },
}

impl RenderCell<'_> {
    fn text(&self) -> std::borrow::Cow<'_, str> {
        match self {
            RenderCell::Text(s) => std::borrow::Cow::Borrowed(s),
            RenderCell::Owned(s) => std::borrow::Cow::Borrowed(s),
            RenderCell::Number {
                percent: Some(p), ..
            } => std::borrow::Cow::Owned(format!("{:.1}%", p * 100.0)),
            RenderCell::Number {
                value,
                percent: None,
            } => std::borrow::Cow::Owned(format_number(*value)),
        }
    }
    /// Lower bound on the formatted character width,
    /// computed without formatting: labels are exact,
    /// numbers contribute their integer-digit count (sign
    /// and fraction only add width). A refusal decided
    /// from lower bounds never refuses a table that
    /// would have fitted.
    fn width_lower(&self) -> usize {
        match self {
            RenderCell::Text(s) => s.chars().count(),
            RenderCell::Owned(s) => s.chars().count(),
            RenderCell::Number {
                percent: Some(p), ..
            } => {
                let x = p * 100.0;
                if x.is_finite() {
                    integer_digits_lower(x) + 3 // ".d%"
                } else {
                    4 // "inf%" / "NaN%"
                }
            }
            RenderCell::Number {
                value,
                percent: None,
            } => {
                if value.is_finite() {
                    integer_digits_lower(*value)
                } else {
                    5 // "#NUM!"
                }
            }
        }
    }
    /// Lower bound on the CSV byte length: exact escaped
    /// length for labels, digit lower bound for numbers
    /// (their formatted text holds no CSV specials).
    fn csv_len_lower(&self) -> usize {
        match self {
            RenderCell::Text(s) => csv_escaped_len(s),
            RenderCell::Owned(s) => csv_escaped_len(s),
            RenderCell::Number { .. } => self.width_lower(),
        }
    }
}

/// Lower bound on the integer digits `format_number` /
/// `{:.1}` emit for `n`: from the binary exponent, so a
/// 1e308 cell contributes ~309 without being formatted.
/// Rounding in the formatter can only add digits.
fn integer_digits_lower(n: f64) -> usize {
    let a = n.abs();
    if !(a >= 1.0) {
        return 1;
    }
    let exponent = ((a.to_bits() >> 52) & 0x7ff) as i64 - 1023;
    if exponent <= 0 {
        return 1;
    }
    ((exponent as f64 * std::f64::consts::LOG10_2 - 1e-6).floor() as usize).saturating_add(1)
}

fn padded_bytes(table_rows: u64, widths: &[usize]) -> u64 {
    table_rows.saturating_mul(
        widths
            .iter()
            .map(|w| *w as u64 + 3)
            .fold(0u64, u64::saturating_add),
    )
}

/// Exact RFC-4180 escaped byte length, without building
/// the escaped string.
fn csv_escaped_len(s: &str) -> usize {
    let quotes = s.bytes().filter(|b| *b == b'"').count();
    if quotes > 0 || s.contains([',', '\n', '\r']) {
        s.len() + 2 + quotes
    } else {
        s.len()
    }
}

fn push_csv_escaped(out: &mut String, s: &str) {
    if s.contains([',', '"', '\n', '\r']) {
        out.push('"');
        let mut first = true;
        for part in s.split('"') {
            if !first {
                out.push_str("\"\"");
            }
            first = false;
            out.push_str(part);
        }
        out.push('"');
    } else {
        out.push_str(s);
    }
}

/// Display label a value groups under.
fn label_of(value: &CellValue) -> String {
    match value {
        CellValue::Empty => BLANK_LABEL.to_string(),
        CellValue::Text(s) if s.trim().is_empty() => BLANK_LABEL.to_string(),
        other => other.display(),
    }
}

/// Numeric-aware label ordering: numbers before text, numbers
/// by value, text case-insensitively, blank always last.
fn label_cmp(a: &str, b: &str) -> std::cmp::Ordering {
    use std::cmp::Ordering::*;
    match (a == BLANK_LABEL, b == BLANK_LABEL) {
        (true, true) => return Equal,
        (true, false) => return Greater,
        (false, true) => return Less,
        (false, false) => {}
    }
    match (a.parse::<f64>(), b.parse::<f64>()) {
        (Ok(x), Ok(y)) => x.partial_cmp(&y).unwrap_or(Equal),
        (Ok(_), Err(_)) => Less,
        (Err(_), Ok(_)) => Greater,
        (Err(_), Err(_)) => a
            .to_ascii_lowercase()
            .cmp(&b.to_ascii_lowercase())
            .then_with(|| a.cmp(b)),
    }
}

fn key_cmp(a: &[String], b: &[String]) -> std::cmp::Ordering {
    for (x, y) in a.iter().zip(b.iter()) {
        let ord = label_cmp(x, y);
        if ord != std::cmp::Ordering::Equal {
            return ord;
        }
    }
    a.len().cmp(&b.len())
}

/// Accumulator for one (row group, column group) bucket.
#[derive(Default, Clone)]
struct Bucket {
    rows: usize,
    numbers: Vec<f64>,
    distinct: std::collections::BTreeSet<String>,
    /// Per-field numeric sums for calculated fields
    /// (Leap-23), keyed by field index. Only referenced
    /// fields are accumulated.
    field_sums: std::collections::BTreeMap<usize, f64>,
}

impl Bucket {
    fn add(&mut self, value: &CellValue) {
        self.rows += 1;
        if let CellValue::Number(n) = value {
            if n.is_finite() {
                self.numbers.push(*n);
            }
        }
        self.distinct.insert(label_of(value));
    }
    fn merge(&mut self, other: Bucket) {
        self.rows += other.rows;
        self.numbers.extend(other.numbers);
        self.distinct.extend(other.distinct);
        for (field, sum) in other.field_sums {
            *self.field_sums.entry(field).or_insert(0.0) += sum;
        }
    }
    /// Calculated-field value of this bucket (Leap-23): the
    /// formula over per-field sums. An empty bucket (a
    /// column group this row group never touched) is blank,
    /// not `formula(0, 0, ...)`; an undefined formula is
    /// blank too, and the caller counts it via
    /// [`Bucket::calc_undefined`].
    fn aggregate_calc(&self, expr: &CalcExpr) -> PivotCell {
        if self.rows == 0 {
            return None;
        }
        match expr.eval(&self.field_sums) {
            Some(v) if v.is_finite() => Some(v),
            _ => None,
        }
    }
    fn calc_undefined(&self, expr: &CalcExpr) -> bool {
        self.rows > 0 && self.aggregate_calc(expr).is_none()
    }
    fn aggregate(&self, agg: PivotAgg) -> PivotCell {
        match agg {
            PivotAgg::Count => Some(self.rows as f64),
            PivotAgg::CountNumbers => Some(self.numbers.len() as f64),
            PivotAgg::DistinctCount => Some(self.distinct.len() as f64),
            _ => {
                if self.numbers.is_empty() {
                    return None;
                }
                let nums = &self.numbers;
                Some(match agg {
                    PivotAgg::Sum => nums.iter().sum(),
                    PivotAgg::Average => nums.iter().sum::<f64>() / nums.len() as f64,
                    PivotAgg::Min => nums.iter().copied().fold(f64::INFINITY, f64::min),
                    PivotAgg::Max => nums.iter().copied().fold(f64::NEG_INFINITY, f64::max),
                    PivotAgg::Product => nums.iter().product(),
                    PivotAgg::Median => {
                        let mut sorted = nums.clone();
                        sorted
                            .sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
                        let mid = sorted.len() / 2;
                        if sorted.len() % 2 == 1 {
                            sorted[mid]
                        } else {
                            (sorted[mid - 1] + sorted[mid]) / 2.0
                        }
                    }
                    PivotAgg::StdDev => {
                        if nums.len() < 2 {
                            return None;
                        }
                        let mean = nums.iter().sum::<f64>() / nums.len() as f64;
                        let var = nums.iter().map(|n| (n - mean) * (n - mean)).sum::<f64>()
                            / (nums.len() - 1) as f64;
                        var.sqrt()
                    }
                    _ => unreachable!("count aggregates handled above"),
                })
            }
        }
    }
}

// ---------------------------------------------------- date grouping (Leap-23)

/// Days from civil date (Howard Hinnant's algorithm);
/// 1970-01-01 = 0. Valid for the full pivot date range.
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    foundation::time::days_from_civil(y, m, d)
}

/// Civil date from days since 1970-01-01 (inverse of
/// [`days_from_civil`]).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    foundation::time::civil_from_days(z)
}

fn days_in_month(y: i64, m: u32) -> u32 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if (y % 4 == 0 && y % 100 != 0) || y % 400 == 0 {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Parse a cell as a date: ISO text `YYYY-MM-DD` (also
/// `/` separators, optional `T`/space time suffix, which is
/// validated as a clock but only the date groups) or an
/// Excel serial number (days since 1899-12-30, the epoch
/// that makes post-1900-02 serials exact; the fictitious
/// 1900-02-29 serial 60 therefore reads as 1900-02-28).
/// Anything else is `None`: a non-date, never guessed.
fn parse_pivot_date(value: &CellValue) -> Option<(i64, u32, u32)> {
    match value {
        CellValue::Number(n) if n.is_finite() && *n >= 1.0 && *n <= 2_958_465.0 => {
            // Excel serial 1 = 1900-01-01 = epoch + 1 day
            // under the 1899-12-30 epoch for serials > 60;
            // floor drops the time fraction.
            let days = days_from_civil(1899, 12, 30) + n.floor() as i64;
            Some(civil_from_days(days))
        }
        CellValue::Text(text) => {
            let text = text.trim();
            let (date, time) = match text.split_once(['T', ' ']) {
                Some((d, t)) => (d, Some(t.trim())),
                None => (text, None),
            };
            if let Some(time) = time {
                // HH:MM[:SS] with real clock ranges; a bad
                // time makes the whole value a non-date.
                let parts: Vec<&str> = time.split(':').collect();
                let ok = (parts.len() == 2 || parts.len() == 3)
                    && parts.iter().all(|p| {
                        !p.is_empty() && p.len() <= 2 && p.bytes().all(|b| b.is_ascii_digit())
                    })
                    && parts[0].parse::<u32>().is_ok_and(|h| h <= 23)
                    && parts[1].parse::<u32>().is_ok_and(|m| m <= 59)
                    && parts
                        .get(2)
                        .is_none_or(|sec| sec.parse::<u32>().is_ok_and(|v| v <= 60));
                if !ok {
                    return None;
                }
            }
            let sep = if date.contains('-') { '-' } else { '/' };
            let parts: Vec<&str> = date.split(sep).collect();
            if parts.len() != 3 {
                return None;
            }
            let num = |p: &str, max: usize| -> Option<i64> {
                if p.is_empty() || p.len() > max || !p.bytes().all(|b| b.is_ascii_digit()) {
                    None
                } else {
                    p.parse().ok()
                }
            };
            let y = num(parts[0], 4)?;
            let m = num(parts[1], 2)? as u32;
            let d = num(parts[2], 2)? as u32;
            if !(1..=9999).contains(&y) || !(1..=12).contains(&m) {
                return None;
            }
            if d == 0 || d > days_in_month(y, m) {
                return None;
            }
            Some((y, m, d))
        }
        _ => None,
    }
}

/// ISO-8601 week label parts: (week-year, week 1..=53).
fn iso_week(y: i64, m: u32, d: u32) -> (i64, u32) {
    let days = days_from_civil(y, m, d);
    // Weekday Monday=0..Sunday=6; 1970-01-01 was Thursday.
    let weekday = (days + 3).rem_euclid(7);
    // The Thursday of this week decides the week-year.
    let thursday = days + (3 - weekday);
    let (week_year, _, _) = civil_from_days(thursday);
    let jan4 = days_from_civil(week_year, 1, 4);
    let jan4_weekday = (jan4 + 3).rem_euclid(7);
    let first_thursday = jan4 + (3 - jan4_weekday);
    let week = ((thursday - first_thursday) / 7 + 1) as u32;
    (week_year, week)
}

/// Group label for one value under `group`, plus whether
/// the value actually was a date. Blanks stay `(blank)`
/// (and count as neither date nor non-date); non-dates keep
/// their display label so nothing is silently folded.
fn date_group_label(value: &CellValue, group: DateGroup) -> (String, Option<bool>) {
    if label_of(value) == BLANK_LABEL {
        return (BLANK_LABEL.to_string(), None);
    }
    let Some((y, m, d)) = parse_pivot_date(value) else {
        return (label_of(value), Some(false));
    };
    let label = match group {
        DateGroup::Year => format!("{y:04}"),
        DateGroup::Quarter => format!("{y:04}-Q{}", (m - 1) / 3 + 1),
        DateGroup::Month => format!("{y:04}-{m:02}"),
        DateGroup::Week => {
            let (wy, w) = iso_week(y, m, d);
            format!("{wy:04}-W{w:02}")
        }
        DateGroup::Day => format!("{y:04}-{m:02}-{d:02}"),
    };
    (label, Some(true))
}

// --------------------------------------------- calculated fields (Leap-23)

/// Most formula characters / AST nodes a calculated field
/// may carry; past that it refuses instead of allocating
/// without bound on a hostile spec.
pub const MAX_CALC_FORMULA_CHARS: usize = 512;
pub const MAX_CALC_NODES: usize = 256;

#[derive(Clone, Debug, PartialEq)]
enum CalcExpr {
    Num(f64),
    /// Sum of the field at this index in the bucket.
    Field(usize),
    Neg(Box<CalcExpr>),
    Bin(char, Box<CalcExpr>, Box<CalcExpr>),
    Cmp(&'static str, Box<CalcExpr>, Box<CalcExpr>),
    Func(&'static str, Vec<CalcExpr>),
}

impl CalcExpr {
    fn eval(&self, sums: &std::collections::BTreeMap<usize, f64>) -> Option<f64> {
        let v = match self {
            CalcExpr::Num(n) => *n,
            CalcExpr::Field(field) => sums.get(field).copied().unwrap_or(0.0),
            CalcExpr::Neg(inner) => -inner.eval(sums)?,
            CalcExpr::Bin(op, a, b) => {
                let (x, y) = (a.eval(sums)?, b.eval(sums)?);
                match op {
                    '+' => x + y,
                    '-' => x - y,
                    '*' => x * y,
                    '/' => {
                        if y == 0.0 {
                            return None;
                        }
                        x / y
                    }
                    '%' => {
                        if y == 0.0 {
                            return None;
                        }
                        x % y
                    }
                    '^' => x.powf(y),
                    _ => return None,
                }
            }
            CalcExpr::Cmp(op, a, b) => {
                let (x, y) = (a.eval(sums)?, b.eval(sums)?);
                let hit = match *op {
                    "=" => x == y,
                    "<>" => x != y,
                    "<" => x < y,
                    "<=" => x <= y,
                    ">" => x > y,
                    ">=" => x >= y,
                    _ => return None,
                };
                if hit {
                    1.0
                } else {
                    0.0
                }
            }
            CalcExpr::Func(name, args) => match *name {
                // IF is lazy: the untaken branch may divide
                // by the zero the condition just excluded.
                "IF" => {
                    if args[0].eval(sums)? != 0.0 {
                        args[1].eval(sums)?
                    } else {
                        args[2].eval(sums)?
                    }
                }
                "ABS" => args[0].eval(sums)?.abs(),
                "SQRT" => {
                    let x = args[0].eval(sums)?;
                    if x < 0.0 {
                        return None;
                    }
                    x.sqrt()
                }
                "MIN" | "MAX" => {
                    let mut best = args[0].eval(sums)?;
                    for arg in &args[1..] {
                        let v = arg.eval(sums)?;
                        best = if *name == "MIN" {
                            best.min(v)
                        } else {
                            best.max(v)
                        };
                    }
                    best
                }
                "ROUND" => {
                    let x = args[0].eval(sums)?;
                    let places = if args.len() > 1 {
                        args[1].eval(sums)?
                    } else {
                        0.0
                    };
                    if !places.is_finite() || places.abs() > 15.0 {
                        return None;
                    }
                    let factor = 10f64.powf(places.trunc());
                    (x * factor).round() / factor
                }
                _ => return None,
            },
        };
        if v.is_finite() {
            Some(v)
        } else {
            None
        }
    }
    fn fields(&self, out: &mut std::collections::BTreeSet<usize>) {
        match self {
            CalcExpr::Field(f) => {
                out.insert(*f);
            }
            CalcExpr::Neg(inner) => inner.fields(out),
            CalcExpr::Bin(_, a, b) | CalcExpr::Cmp(_, a, b) => {
                a.fields(out);
                b.fields(out);
            }
            CalcExpr::Func(_, args) => {
                for arg in args {
                    arg.fields(out);
                }
            }
            CalcExpr::Num(_) => {}
        }
    }
}

struct CalcParser<'a> {
    chars: Vec<char>,
    pos: usize,
    headers: &'a [String],
    nodes: usize,
}

impl CalcParser<'_> {
    fn err(&self, why: &str) -> PivotError {
        PivotError::BadCalculated(format!("{why} at character {}", self.pos + 1))
    }
    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }
    fn bump(&mut self) -> Option<char> {
        let c = self.peek();
        if c.is_some() {
            self.pos += 1;
        }
        c
    }
    fn skip_ws(&mut self) {
        while self.peek().is_some_and(|c| c.is_whitespace()) {
            self.pos += 1;
        }
    }
    fn node(&mut self) -> Result<(), PivotError> {
        self.nodes += 1;
        if self.nodes > MAX_CALC_NODES {
            return Err(PivotError::BadCalculated(format!(
                "formula exceeds {MAX_CALC_NODES} nodes"
            )));
        }
        Ok(())
    }
    fn expr(&mut self, depth: usize) -> Result<CalcExpr, PivotError> {
        self.comparison(depth)
    }
    fn comparison(&mut self, depth: usize) -> Result<CalcExpr, PivotError> {
        let left = self.additive(depth)?;
        self.skip_ws();
        let op: Option<&'static str> = match (self.peek(), self.chars.get(self.pos + 1)) {
            (Some('<'), Some('>')) => Some("<>"),
            (Some('<'), Some('=')) => Some("<="),
            (Some('>'), Some('=')) => Some(">="),
            (Some('='), _) => Some("="),
            (Some('<'), _) => Some("<"),
            (Some('>'), _) => Some(">"),
            _ => None,
        };
        let Some(op) = op else { return Ok(left) };
        self.pos += op.len();
        self.node()?;
        let right = self.additive(depth)?;
        Ok(CalcExpr::Cmp(op, Box::new(left), Box::new(right)))
    }
    fn additive(&mut self, depth: usize) -> Result<CalcExpr, PivotError> {
        let mut left = self.multiplicative(depth)?;
        loop {
            self.skip_ws();
            match self.peek() {
                Some(op @ ('+' | '-')) => {
                    self.bump();
                    self.node()?;
                    let right = self.multiplicative(depth)?;
                    left = CalcExpr::Bin(op, Box::new(left), Box::new(right));
                }
                _ => return Ok(left),
            }
        }
    }
    fn multiplicative(&mut self, depth: usize) -> Result<CalcExpr, PivotError> {
        let mut left = self.power(depth)?;
        loop {
            self.skip_ws();
            match self.peek() {
                Some(op @ ('*' | '/' | '%')) => {
                    self.bump();
                    self.node()?;
                    let right = self.power(depth)?;
                    left = CalcExpr::Bin(op, Box::new(left), Box::new(right));
                }
                _ => return Ok(left),
            }
        }
    }
    fn power(&mut self, depth: usize) -> Result<CalcExpr, PivotError> {
        let base = self.unary(depth)?;
        self.skip_ws();
        if self.peek() == Some('^') {
            self.bump();
            self.node()?;
            // Right-associative, as in Excel.
            let exp = self.power(depth)?;
            return Ok(CalcExpr::Bin('^', Box::new(base), Box::new(exp)));
        }
        Ok(base)
    }
    fn unary(&mut self, depth: usize) -> Result<CalcExpr, PivotError> {
        if depth > 32 {
            return Err(self.err("formula nested too deeply"));
        }
        self.skip_ws();
        match self.peek() {
            Some('-') => {
                self.bump();
                self.node()?;
                Ok(CalcExpr::Neg(Box::new(self.unary(depth + 1)?)))
            }
            Some('+') => {
                self.bump();
                self.unary(depth + 1)
            }
            _ => self.atom(depth),
        }
    }
    fn atom(&mut self, depth: usize) -> Result<CalcExpr, PivotError> {
        self.skip_ws();
        self.node()?;
        match self.peek() {
            Some('(') => {
                self.bump();
                let inner = self.expr(depth + 1)?;
                self.skip_ws();
                if self.bump() != Some(')') {
                    return Err(self.err("missing closing parenthesis"));
                }
                Ok(inner)
            }
            Some('[') => {
                self.bump();
                let start = self.pos;
                while self.peek().is_some_and(|c| c != ']') {
                    self.pos += 1;
                }
                if self.peek() != Some(']') {
                    return Err(self.err("missing closing bracket on field name"));
                }
                let name: String = self.chars[start..self.pos].iter().collect();
                self.bump();
                let name = name.trim();
                // Field names resolve case-insensitively, as
                // in Excel; an ambiguous duplicate header
                // refuses instead of picking one silently.
                let matches: Vec<usize> = self
                    .headers
                    .iter()
                    .enumerate()
                    .filter(|(_, h)| h.eq_ignore_ascii_case(name))
                    .map(|(i, _)| i)
                    .collect();
                match matches.as_slice() {
                    [field] => Ok(CalcExpr::Field(*field)),
                    [] => Err(PivotError::BadCalculated(format!("unknown field [{name}]"))),
                    _ => Err(PivotError::BadCalculated(format!(
                        "field [{name}] matches {} headers; rename one",
                        matches.len()
                    ))),
                }
            }
            Some(c) if c.is_ascii_digit() || c == '.' => {
                let start = self.pos;
                while self.peek().is_some_and(|c| c.is_ascii_digit() || c == '.') {
                    self.pos += 1;
                }
                // Optional exponent, only when well-formed.
                if matches!(self.peek(), Some('e' | 'E')) {
                    let save = self.pos;
                    self.pos += 1;
                    if matches!(self.peek(), Some('+' | '-')) {
                        self.pos += 1;
                    }
                    if self.peek().is_some_and(|c| c.is_ascii_digit()) {
                        while self.peek().is_some_and(|c| c.is_ascii_digit()) {
                            self.pos += 1;
                        }
                    } else {
                        self.pos = save;
                    }
                }
                let text: String = self.chars[start..self.pos].iter().collect();
                text.parse::<f64>()
                    .ok()
                    .filter(|n| n.is_finite())
                    .map(CalcExpr::Num)
                    .ok_or_else(|| self.err("bad number"))
            }
            Some(c) if c.is_ascii_alphabetic() => {
                let start = self.pos;
                while self
                    .peek()
                    .is_some_and(|c| c.is_ascii_alphanumeric() || c == '.')
                {
                    self.pos += 1;
                }
                let name: String = self.chars[start..self.pos]
                    .iter()
                    .collect::<String>()
                    .to_ascii_uppercase();
                let func: &'static str = match name.as_str() {
                    "IF" => "IF",
                    "ABS" => "ABS",
                    "SQRT" => "SQRT",
                    "MIN" => "MIN",
                    "MAX" => "MAX",
                    "ROUND" => "ROUND",
                    _ => {
                        return Err(PivotError::BadCalculated(format!(
                            "unknown function {name} (fields go in [brackets])"
                        )))
                    }
                };
                self.skip_ws();
                if self.bump() != Some('(') {
                    return Err(self.err("function needs parentheses"));
                }
                let mut args = Vec::new();
                loop {
                    args.push(self.expr(depth + 1)?);
                    self.skip_ws();
                    match self.bump() {
                        Some(',') => continue,
                        Some(')') => break,
                        _ => return Err(self.err("expected , or ) in function call")),
                    }
                }
                let arity_ok = match func {
                    "IF" => args.len() == 3,
                    "ABS" | "SQRT" => args.len() == 1,
                    "ROUND" => args.len() == 1 || args.len() == 2,
                    _ => !args.is_empty(),
                };
                if !arity_ok {
                    return Err(PivotError::BadCalculated(format!(
                        "{func} called with {} argument(s)",
                        args.len()
                    )));
                }
                Ok(CalcExpr::Func(func, args))
            }
            _ => Err(self.err("expected a number, [field], function, or (")),
        }
    }
}

/// Parse + resolve a calculated field against `headers`.
/// A leading `=` is accepted, as typed in Excel.
fn parse_calculated(calc: &CalculatedField, headers: &[String]) -> Result<CalcExpr, PivotError> {
    if calc.name.trim().is_empty() {
        return Err(PivotError::BadCalculated(
            "calculated field needs a name".into(),
        ));
    }
    let formula = calc
        .formula
        .trim()
        .strip_prefix('=')
        .unwrap_or(calc.formula.trim());
    if formula.chars().count() > MAX_CALC_FORMULA_CHARS {
        return Err(PivotError::BadCalculated(format!(
            "formula exceeds {MAX_CALC_FORMULA_CHARS} characters"
        )));
    }
    if formula.is_empty() {
        return Err(PivotError::BadCalculated("formula is empty".into()));
    }
    let mut parser = CalcParser {
        chars: formula.chars().collect(),
        pos: 0,
        headers,
        nodes: 0,
    };
    let expr = parser.expr(0)?;
    parser.skip_ws();
    if parser.pos != parser.chars.len() {
        return Err(parser.err("trailing characters after formula"));
    }
    Ok(expr)
}

/// Build a pivot table from headers + data rows. Rows shorter
/// than the header width read missing fields as blank; rows
/// longer than the headers are truncated to the header width
/// for field validation (extra cells are not addressable).
pub fn build_pivot(
    headers: &[String],
    rows: &[Vec<CellValue>],
    spec: &PivotSpec,
) -> Result<PivotTable, PivotError> {
    if spec.row_fields.is_empty() {
        return Err(PivotError::NoRowFields);
    }
    if spec.top_n == Some(0) {
        return Err(PivotError::TopNZero);
    }
    if rows.len() > MAX_PIVOT_ROWS {
        return Err(PivotError::TooManyRows(rows.len()));
    }
    let width = headers.len();
    let check = |field: usize| -> Result<(), PivotError> {
        if field >= width {
            Err(PivotError::FieldOutOfRange { field, width })
        } else {
            Ok(())
        }
    };
    let mut seen = std::collections::BTreeSet::new();
    for field in &spec.row_fields {
        check(*field)?;
        if !seen.insert(*field) {
            return Err(PivotError::DuplicateRowField(*field));
        }
    }
    if let Some(col) = spec.col_field {
        check(col)?;
        if seen.contains(&col) {
            return Err(PivotError::ColFieldAlsoRowField(col));
        }
    }
    // Leap-23: calculated value replaces value_field/agg.
    let calc_expr = match &spec.calculated_value {
        Some(calc) => Some(parse_calculated(calc, headers)?),
        None => {
            check(spec.value_field)?;
            None
        }
    };
    let calc_fields: std::collections::BTreeSet<usize> = match &calc_expr {
        Some(expr) => {
            let mut fields = Default::default();
            expr.fields(&mut fields);
            fields
        }
        None => Default::default(),
    };
    // Leap-23: date grouping only on grouped fields, once each.
    let mut date_group_of: std::collections::BTreeMap<usize, DateGroup> = Default::default();
    for (field, group) in &spec.date_groups {
        check(*field)?;
        if !spec.row_fields.contains(field) && spec.col_field != Some(*field) {
            return Err(PivotError::DateGroupFieldNotGrouped(*field));
        }
        if date_group_of.insert(*field, *group).is_some() {
            return Err(PivotError::DuplicateDateGroup(*field));
        }
    }
    for (field, _) in &spec.filters {
        check(*field)?;
    }

    let cell = |row: &[CellValue], field: usize| -> CellValue {
        row.get(field).cloned().unwrap_or(CellValue::Empty)
    };
    // (row key, col label) -> bucket; BTreeMap keeps memory
    // deterministic, final ordering applied explicitly.
    let mut buckets: BTreeMap<(Vec<String>, String), Bucket> = BTreeMap::new();
    let mut col_labels_set: std::collections::BTreeSet<String> = Default::default();
    let mut included = 0usize;
    let mut filtered_out = 0usize;
    let mut ignored_non_numeric = 0usize;
    let mut ungrouped_non_dates = 0usize;
    // Grouped label of one field of one row (Leap-23 date
    // grouping applies to keys, columns and filters alike,
    // as in Excel where you filter the grouped items).
    let grouped_label = |row: &[CellValue], field: usize| -> (String, Option<bool>) {
        match date_group_of.get(&field) {
            Some(group) => date_group_label(&cell(row, field), *group),
            None => (label_of(&cell(row, field)), None),
        }
    };
    for row in rows {
        let passes = spec
            .filters
            .iter()
            .all(|(field, allowed)| allowed.contains(&grouped_label(row, *field).0));
        if !passes {
            filtered_out += 1;
            continue;
        }
        included += 1;
        let mut key: Vec<String> = Vec::with_capacity(spec.row_fields.len());
        for f in &spec.row_fields {
            let (label, is_date) = grouped_label(row, *f);
            if is_date == Some(false) {
                ungrouped_non_dates += 1;
            }
            key.push(label);
        }
        let col_label = match spec.col_field {
            Some(f) => {
                let (label, is_date) = grouped_label(row, f);
                if is_date == Some(false) {
                    ungrouped_non_dates += 1;
                }
                label
            }
            None => String::new(),
        };
        if spec.col_field.is_some() {
            col_labels_set.insert(col_label.clone());
            if col_labels_set.len() > MAX_PIVOT_COLS {
                return Err(PivotError::TooManyCols(col_labels_set.len()));
            }
        }
        let value = cell(row, spec.value_field);
        if calc_expr.is_none() && !matches!(value, CellValue::Number(n) if n.is_finite()) {
            ignored_non_numeric += 1;
        }
        let bucket = buckets.entry((key, col_label)).or_default();
        bucket.add(&value);
        // Leap-23: accumulate referenced-field sums for the
        // calculated formula; non-numeric cells are counted,
        // never coerced into the sum.
        for field in &calc_fields {
            match cell(row, *field) {
                CellValue::Number(n) if n.is_finite() => {
                    *bucket.field_sums.entry(*field).or_insert(0.0) += n;
                }
                _ => ignored_non_numeric += 1,
            }
        }
    }
    let distinct_keys: std::collections::BTreeSet<&Vec<String>> =
        buckets.keys().map(|(k, _)| k).collect();
    if distinct_keys.len() > MAX_PIVOT_GROUPS {
        return Err(PivotError::TooManyGroups(distinct_keys.len()));
    }
    let mut col_labels: Vec<String> = col_labels_set.into_iter().collect();
    col_labels.sort_by(|a, b| label_cmp(a, b));
    let col_index: BTreeMap<&str, usize> = col_labels
        .iter()
        .enumerate()
        .map(|(i, l)| (l.as_str(), i))
        .collect();
    let ncols = if spec.col_field.is_some() {
        col_labels.len()
    } else {
        1
    };

    // One aggregation entry point: plain aggregate or the
    // Leap-23 calculated formula over field sums.
    let agg_of = |bucket: &Bucket| -> PivotCell {
        match &calc_expr {
            Some(expr) => bucket.aggregate_calc(expr),
            None => bucket.aggregate(spec.agg),
        }
    };

    // Assemble per-row-group buckets (one per column) plus a
    // row-total bucket merged from the same source values, so
    // averages/medians in totals are true aggregates of the
    // underlying rows, not averages of averages.
    struct Group {
        key: Vec<String>,
        per_col: Vec<Bucket>,
        total: Bucket,
    }
    let mut groups: BTreeMap<Vec<String>, Group> = BTreeMap::new();
    for ((key, col_label), bucket) in buckets {
        let idx = if spec.col_field.is_some() {
            col_index[col_label.as_str()]
        } else {
            0
        };
        let group = groups.entry(key.clone()).or_insert_with(|| Group {
            key,
            per_col: (0..ncols).map(|_| Bucket::default()).collect(),
            total: Bucket::default(),
        });
        // Merge a copy into the total, the original into its
        // column. Bucket is not Clone (numbers Vec); rebuild.
        let copy = bucket.clone();
        group.total.merge(copy);
        group.per_col[idx].merge(bucket);
    }
    let mut group_list: Vec<Group> = groups.into_values().collect();

    // Top-N folding happens before display sorting, ranked by
    // row total (blank totals rank last).
    let mut folded_groups = 0usize;
    if let Some(top_n) = spec.top_n {
        if group_list.len() > top_n {
            group_list.sort_by(|a, b| {
                let ta = agg_of(&a.total);
                let tb = agg_of(&b.total);
                match (ta, tb) {
                    (Some(x), Some(y)) => y
                        .partial_cmp(&x)
                        .unwrap_or(std::cmp::Ordering::Equal)
                        .then_with(|| key_cmp(&a.key, &b.key)),
                    (Some(_), None) => std::cmp::Ordering::Less,
                    (None, Some(_)) => std::cmp::Ordering::Greater,
                    (None, None) => key_cmp(&a.key, &b.key),
                }
            });
            let rest: Vec<Group> = group_list.drain(top_n..).collect();
            folded_groups = rest.len();
            let mut other = Group {
                key: {
                    let mut k = vec![OTHER_LABEL.to_string()];
                    k.extend(std::iter::repeat_n(
                        String::new(),
                        spec.row_fields.len().saturating_sub(1),
                    ));
                    k
                },
                per_col: (0..ncols).map(|_| Bucket::default()).collect(),
                total: Bucket::default(),
            };
            for group in rest {
                for (i, bucket) in group.per_col.into_iter().enumerate() {
                    other.per_col[i].merge(bucket);
                }
                other.total.merge(group.total);
            }
            group_list.push(other);
        }
    }

    match spec.sort {
        PivotSort::LabelAsc => group_list.sort_by(|a, b| {
            // (other) always sinks to the bottom.
            let ao = a.key.first().is_some_and(|k| k == OTHER_LABEL);
            let bo = b.key.first().is_some_and(|k| k == OTHER_LABEL);
            ao.cmp(&bo).then_with(|| key_cmp(&a.key, &b.key))
        }),
        PivotSort::ValueDesc | PivotSort::ValueAsc => {
            let desc = spec.sort == PivotSort::ValueDesc;
            group_list.sort_by(|a, b| {
                let ao = a.key.first().is_some_and(|k| k == OTHER_LABEL);
                let bo = b.key.first().is_some_and(|k| k == OTHER_LABEL);
                if ao != bo {
                    return ao.cmp(&bo);
                }
                let ta = agg_of(&a.total);
                let tb = agg_of(&b.total);
                let ord = match (ta, tb) {
                    (Some(x), Some(y)) => if desc {
                        y.partial_cmp(&x)
                    } else {
                        x.partial_cmp(&y)
                    }
                    .unwrap_or(std::cmp::Ordering::Equal),
                    (Some(_), None) => std::cmp::Ordering::Less,
                    (None, Some(_)) => std::cmp::Ordering::Greater,
                    (None, None) => std::cmp::Ordering::Equal,
                };
                ord.then_with(|| key_cmp(&a.key, &b.key))
            });
        }
    }

    // Column totals + grand total from merged buckets (again
    // true aggregates, not sums of displayed cells, so
    // average/median/distinct totals are correct).
    let mut col_buckets: Vec<Bucket> = (0..ncols).map(|_| Bucket::default()).collect();
    let mut grand_bucket = Bucket::default();
    for group in &group_list {
        for (i, bucket) in group.per_col.iter().enumerate() {
            col_buckets[i].merge(bucket.clone());
        }
        grand_bucket.merge(group.total.clone());
    }
    // Leap-23: displayed buckets whose calculated formula
    // was undefined (blank cells that are not empty buckets).
    let calc_undefined = match &calc_expr {
        Some(expr) => {
            let mut n = 0usize;
            for group in &group_list {
                for bucket in group.per_col.iter().chain(std::iter::once(&group.total)) {
                    if bucket.calc_undefined(expr) {
                        n += 1;
                    }
                }
            }
            for bucket in col_buckets.iter().chain(std::iter::once(&grand_bucket)) {
                if bucket.calc_undefined(expr) {
                    n += 1;
                }
            }
            n
        }
        None => 0,
    };
    let rows_out: Vec<PivotRow> = group_list
        .into_iter()
        .map(|group| PivotRow {
            source_rows: group.total.rows,
            cells: group.per_col.iter().map(|b| agg_of(b)).collect(),
            total: agg_of(&group.total),
            key: group.key,
        })
        .collect();

    Ok(PivotTable {
        row_field_names: spec
            .row_fields
            .iter()
            .map(|f| headers[*f].clone())
            .collect(),
        col_field_name: spec.col_field.map(|f| headers[f].clone()),
        value_field_name: match &spec.calculated_value {
            Some(calc) => calc.name.clone(),
            None => headers[spec.value_field].clone(),
        },
        agg: spec.agg,
        col_labels: if spec.col_field.is_some() {
            col_labels
        } else {
            Vec::new()
        },
        rows: rows_out,
        col_totals: col_buckets.iter().map(|b| agg_of(b)).collect(),
        grand_total: agg_of(&grand_bucket),
        show_grand_total: spec.show_grand_total,
        percent_of_total: spec.percent_of_total,
        included_rows: included,
        filtered_out_rows: filtered_out,
        ignored_non_numeric,
        folded_groups,
        calculated_name: spec.calculated_value.as_ref().map(|c| c.name.clone()),
        calc_undefined,
        ungrouped_non_dates,
    })
}

/// Pivot directly over a sheet rectangle: `header_row` holds
/// field names between `first_col..=last_col`, data runs from
/// the next row to `last_row`. Formula cells contribute their
/// evaluated values, as a pivot over a live sheet should.
///
/// The rectangle is bounded before anything is collected:
/// data rows past [`MAX_PIVOT_ROWS`], source columns past
/// [`MAX_PIVOT_SOURCE_COLS`], or a dense rectangle past
/// [`MAX_PIVOT_SOURCE_CELLS`] refuse by name. Checking only
/// inside `build_pivot` was too late -- this function had
/// already materialised every row, so one stray cell at
/// XFD1048576 in the used range sized the vectors at
/// billions of entries and aborted instead of refusing.
pub fn pivot_from_sheet(
    sheet: &Sheet,
    header_row: u32,
    first_col: u32,
    last_col: u32,
    last_row: u32,
    spec: &PivotSpec,
) -> Result<PivotTable, PivotError> {
    // u64 throughout: the extents are caller-supplied u32s
    // and their product overflows u32 (and, at the extremes,
    // u64 -- hence saturating_mul).
    let data_rows = u64::from(last_row.saturating_sub(header_row));
    if data_rows > MAX_PIVOT_ROWS as u64 {
        return Err(PivotError::TooManyRows(data_rows as usize));
    }
    let source_cols = if last_col >= first_col {
        u64::from(last_col - first_col) + 1
    } else {
        0
    };
    if source_cols > MAX_PIVOT_SOURCE_COLS as u64 {
        return Err(PivotError::TooManySourceCols(source_cols as usize));
    }
    let source_cells = data_rows.saturating_mul(source_cols);
    if source_cells > MAX_PIVOT_SOURCE_CELLS {
        return Err(PivotError::TooManySourceCells(source_cells));
    }
    let headers: Vec<String> = (first_col..=last_col)
        .map(|col| {
            let label = sheet.display(CellAddr::new(col, header_row));
            if label.trim().is_empty() {
                CellAddr::col_letters(col)
            } else {
                label
            }
        })
        .collect();
    let mut rows = Vec::new();
    // saturating_add: header_row at u32::MAX has no data rows
    // (data_rows == 0 above, since last_row <= header_row),
    // and the range must stay empty rather than wrap/panic.
    let first_data_row = header_row.saturating_add(1);
    if last_row > header_row {
        for row in first_data_row..=last_row {
            rows.push(
                (first_col..=last_col)
                    .map(|col| sheet.value(CellAddr::new(col, row)))
                    .collect(),
            );
        }
    }
    build_pivot(&headers, &rows, spec)
}

/// Percent of the row total (Leap-25 show-as): cell divided
/// by its row's true aggregate total.
impl PivotTable {
    pub fn percent_of_row(&self, row: usize, col: usize) -> Option<f64> {
        let cell = self.rows.get(row)?.cells.get(col).copied().flatten()?;
        let total = self.rows[row].total?;
        if total == 0.0 {
            return None;
        }
        Some(cell / total)
    }
    /// Percent of the column total.
    pub fn percent_of_col(&self, row: usize, col: usize) -> Option<f64> {
        let cell = self.rows.get(row)?.cells.get(col).copied().flatten()?;
        let total = if self.col_labels.is_empty() {
            self.grand_total?
        } else {
            self.col_totals.get(col).copied().flatten()?
        };
        if total == 0.0 {
            return None;
        }
        Some(cell / total)
    }
    /// Running total down the displayed rows for one column
    /// (blank cells contribute nothing and show the running
    /// sum so far once any numeric cell has appeared).
    pub fn running_totals(&self, col: usize) -> Vec<PivotCell> {
        let mut acc: Option<f64> = None;
        self.rows
            .iter()
            .map(|row| {
                if let Some(v) = row.cells.get(col).copied().flatten() {
                    acc = Some(acc.unwrap_or(0.0) + v);
                }
                acc
            })
            .collect()
    }
    /// Header names of the source rectangle this table was
    /// built from are not retained; the builder UI resolves
    /// names against the live sheet instead.
    pub fn dimensions(&self) -> (usize, usize) {
        let cols = self
            .row_field_names
            .len()
            .saturating_add(self.col_count())
            .saturating_add(usize::from(
                !self.col_labels.is_empty() && self.show_grand_total,
            ));
        let rows = 1usize
            .saturating_add(self.rows.len())
            .saturating_add(usize::from(self.show_grand_total));
        (rows, cols)
    }
}

/// Split a pivot-builder spec into whitespace tokens,
/// respecting double quotes (field names with spaces) and
/// bracketed calculated-field references.
fn pivot_tokens(text: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut bracket_depth = 0usize;
    for c in text.chars() {
        match c {
            '"' => {
                in_quotes = !in_quotes;
                current.push(c);
            }
            '[' if !in_quotes => {
                bracket_depth += 1;
                current.push(c);
            }
            ']' if !in_quotes => {
                bracket_depth = bracket_depth.saturating_sub(1);
                current.push(c);
            }
            c if c.is_whitespace() && !in_quotes && bracket_depth == 0 => {
                if !current.is_empty() {
                    tokens.push(std::mem::take(&mut current));
                }
            }
            c => current.push(c),
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    // A calc: formula may contain spaces (`calc:Margin=
    // [Revenue] - [Cost]`): fold following tokens into it
    // until one starts a known key.
    let mut merged: Vec<String> = Vec::new();
    for token in tokens {
        let starts_key = [
            "rows:", "row:", "cols:", "col:", "columns:", "values:", "value:", "calc:", "filter:",
            "date:", "sort:", "top:", "percent:", "grand:",
        ]
        .iter()
        .any(|k| token.to_ascii_lowercase().starts_with(k));
        match merged.last_mut() {
            Some(last) if !starts_key && last.to_ascii_lowercase().starts_with("calc:") => {
                last.push(' ');
                last.push_str(&token);
            }
            _ => merged.push(token),
        }
    }
    merged
}

fn unquote(text: &str) -> String {
    let text = text.trim();
    if text.len() >= 2 && text.starts_with('"') && text.ends_with('"') {
        text[1..text.len() - 1].replace("\"\"", "\"")
    } else {
        text.to_string()
    }
}

/// Split on commas that are not inside double quotes.
fn split_commas(text: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    for c in text.chars() {
        match c {
            '"' => {
                in_quotes = !in_quotes;
                current.push(c);
            }
            ',' if !in_quotes => parts.push(std::mem::take(&mut current)),
            c => current.push(c),
        }
    }
    parts.push(current);
    parts
}

/// Parse a pivot-builder spec against header names (Leap-25,
/// the in-window builder GUI and agent verb share this):
///
/// ```text
/// rows:Region,Product cols:Quarter values:sum:Sales
/// rows:"Order Date" date:"Order Date"=month values:count
/// rows:Region filter:Quarter=Q1|Q2 sort:value-desc top:5
/// rows:Region calc:Margin=[Revenue]-[Cost] percent:grand
/// ```
///
/// Field names match case-insensitively (quote names with
/// spaces); an unknown or ambiguous name, an unknown key, or
/// a missing `rows:`/`values:`/`calc:` refuses with the
/// reason instead of guessing. `values:` takes
/// `agg:Field`, or a bare `count` (counts rows of the first
/// row field, as Excel's Count of a label field does).
pub fn parse_pivot_spec(headers: &[String], text: &str) -> Result<PivotSpec, String> {
    let field = |name: &str| -> Result<usize, String> {
        let name = unquote(name);
        let hits: Vec<usize> = headers
            .iter()
            .enumerate()
            .filter(|(_, h)| h.eq_ignore_ascii_case(name.trim()))
            .map(|(i, _)| i)
            .collect();
        match hits.as_slice() {
            [only] => Ok(*only),
            [] => Err(format!(
                "pivot field {name:?} is not a header (headers: {})",
                headers.join(", ")
            )),
            _ => Err(format!(
                "pivot field {name:?} matches {} headers; rename one first",
                hits.len()
            )),
        }
    };
    let mut row_fields: Vec<usize> = Vec::new();
    let mut col_field: Option<usize> = None;
    let mut value: Option<(usize, PivotAgg)> = None;
    let mut calculated: Option<CalculatedField> = None;
    let mut filters: Vec<(usize, Vec<String>)> = Vec::new();
    let mut sort = PivotSort::LabelAsc;
    let mut top_n: Option<usize> = None;
    let mut show_grand_total = true;
    let mut percent_of_total = false;
    let mut date_groups: Vec<(usize, DateGroup)> = Vec::new();
    for token in pivot_tokens(text) {
        let Some((key, rest)) = token.split_once(':') else {
            return Err(format!(
                "pivot spec token {token:?} is not key:value (rows:, cols:, values:, calc:, filter:, date:, sort:, top:, percent:, grand:)"
            ));
        };
        match key.to_ascii_lowercase().as_str() {
            "rows" | "row" => {
                for name in split_commas(rest) {
                    if !name.trim().is_empty() {
                        row_fields.push(field(&name)?);
                    }
                }
            }
            "cols" | "col" | "columns" => {
                if col_field.is_some() {
                    return Err("pivot spec lists cols: twice".into());
                }
                col_field = Some(field(rest)?);
            }
            "values" | "value" => {
                if value.is_some() || calculated.is_some() {
                    return Err("pivot spec lists values:/calc: twice".into());
                }
                match rest.split_once(':') {
                    Some((agg, name)) => {
                        let agg = PivotAgg::parse(agg).ok_or_else(|| {
                            format!("pivot aggregation {agg:?} is not sum/count/average/min/max/median/stddev/distinct/product")
                        })?;
                        value = Some((field(name)?, agg));
                    }
                    None => {
                        let agg = PivotAgg::parse(rest).ok_or_else(|| {
                            format!("pivot values {rest:?} needs agg:Field, e.g. values:sum:Sales")
                        })?;
                        if agg != PivotAgg::Count {
                            return Err(format!(
                                "pivot values {rest:?} needs a field, e.g. values:{rest}:Sales"
                            ));
                        }
                        // Resolved after rows: is known (below).
                        value = Some((usize::MAX, agg));
                    }
                }
            }
            "calc" => {
                if value.is_some() || calculated.is_some() {
                    return Err("pivot spec lists values:/calc: twice".into());
                }
                let Some((name, formula)) = rest.split_once('=') else {
                    return Err("pivot calc: needs Name=[Field]-[Field] form".into());
                };
                if name.trim().is_empty() || formula.trim().is_empty() {
                    return Err("pivot calc: needs a name and a formula".into());
                }
                calculated = Some(CalculatedField::new(
                    unquote(name),
                    formula.trim().to_string(),
                ));
            }
            "filter" => {
                let Some((name, labels)) = rest.split_once('=') else {
                    return Err("pivot filter: needs Field=Label|Label form".into());
                };
                let allowed: Vec<String> = labels
                    .split('|')
                    .map(|l| unquote(l))
                    .filter(|l| !l.is_empty())
                    .collect();
                if allowed.is_empty() {
                    return Err("pivot filter: needs at least one allowed label".into());
                }
                filters.push((field(name)?, allowed));
            }
            "date" => {
                let Some((name, group)) = rest.split_once('=') else {
                    return Err("pivot date: needs Field=year|quarter|month|week|day".into());
                };
                let group = DateGroup::parse(group)
                    .ok_or_else(|| format!("pivot date group {group:?} is not year/quarter/month/week/day"))?;
                date_groups.push((field(name)?, group));
            }
            "sort" => {
                sort = match rest.to_ascii_lowercase().as_str() {
                    "label" | "label-asc" | "asc" => PivotSort::LabelAsc,
                    "value-desc" | "desc" => PivotSort::ValueDesc,
                    "value-asc" => PivotSort::ValueAsc,
                    other => {
                        return Err(format!(
                            "pivot sort {other:?} is not label/value-desc/value-asc"
                        ))
                    }
                };
            }
            "top" => {
                let n: usize = rest
                    .parse()
                    .map_err(|_| format!("pivot top {rest:?} is not a number"))?;
                if n == 0 {
                    return Err("pivot top must be at least 1".into());
                }
                top_n = Some(n);
            }
            "percent" => {
                percent_of_total = match rest.to_ascii_lowercase().as_str() {
                    "grand" | "total" | "on" => true,
                    "none" | "off" => false,
                    other => {
                        return Err(format!("pivot percent {other:?} is not grand/none"))
                    }
                };
            }
            "grand" => {
                show_grand_total = match rest.to_ascii_lowercase().as_str() {
                    "on" | "yes" | "true" => true,
                    "off" | "no" | "false" => false,
                    other => return Err(format!("pivot grand {other:?} is not on/off")),
                };
            }
            other => {
                return Err(format!(
                    "pivot spec key {other:?} is not rows/cols/values/calc/filter/date/sort/top/percent/grand"
                ))
            }
        }
    }
    if row_fields.is_empty() {
        return Err("pivot spec needs rows:Field[,Field...]".into());
    }
    let (value_field, agg) = match (value, &calculated) {
        (Some((usize::MAX, agg)), _) => (row_fields[0], agg),
        (Some(pair), _) => pair,
        (None, Some(_)) => (row_fields[0], PivotAgg::Sum),
        (None, None) => return Err("pivot spec needs values:agg:Field or calc:Name=formula".into()),
    };
    Ok(PivotSpec {
        row_fields,
        col_field,
        value_field,
        agg,
        filters,
        sort,
        top_n,
        show_grand_total,
        percent_of_total,
        date_groups,
        calculated_value: calculated,
    })
}

/// Headers of a sheet rectangle's header row (blank headers
/// fall back to the column letters, as `pivot_from_sheet`).
pub fn sheet_headers(sheet: &Sheet, header_row: u32, first_col: u32, last_col: u32) -> Vec<String> {
    (first_col..=last_col)
        .map(|col| {
            let label = sheet.display(CellAddr::new(col, header_row));
            if label.trim().is_empty() {
                CellAddr::col_letters(col)
            } else {
                label
            }
        })
        .collect()
}

/// Materialise a pivot table into a sheet at `origin`
/// (Leap-25 builder GUI): bold header and grand-total row,
/// numeric cells as numbers (percent-of-grand cells as
/// fractions with Percent format), blank aggregates left
/// blank. Refuses, writing nothing, when the target
/// rectangle already holds stored content — the builder
/// creates a fresh sheet, so this only fires on reuse.
/// Returns the (rows, cols) written.
pub fn write_pivot_to_sheet(
    table: &PivotTable,
    sheet: &mut Sheet,
    origin: CellAddr,
) -> Result<(u32, u32), String> {
    use crate::sheet::{Cell, CellFormat, NumFmt};
    // Same hostile-table posture as the renderers: public
    // fields bypass the builder caps, so refuse past the
    // render caps before scanning or writing the rectangle,
    // and refuse shapes the sheet layout cannot represent
    // (ragged keys/cells would silently overwrite value
    // cells; no row fields leaves no column for the
    // grand-total label beside its value).
    table.check_renderable()?;
    if table.row_field_names.is_empty() {
        return Err("pivot sheet write refused: no row fields".into());
    }
    if table
        .rows
        .iter()
        .any(|r| r.key.len() != table.row_field_names.len() || r.cells.len() > table.col_count())
        || table.col_totals.len() > table.col_count()
    {
        return Err("pivot sheet write refused: ragged row key/cells".into());
    }
    let (rows, cols) = table.dimensions();
    let (rows, cols) = (
        u32::try_from(rows).map_err(|_| "pivot sheet write refused: too many rows".to_string())?,
        u32::try_from(cols).map_err(|_| "pivot sheet write refused: too many cols".to_string())?,
    );
    let end_row = origin
        .row
        .checked_add(rows)
        .ok_or("pivot sheet write refused: origin row overflows the sheet")?;
    let end_col = origin
        .col
        .checked_add(cols)
        .ok_or("pivot sheet write refused: origin col overflows the sheet")?;
    for row in origin.row..end_row {
        for col in origin.col..end_col {
            if sheet
                .cells
                .get(&CellAddr::new(col, row))
                .is_some_and(|c| !c.input.trim().is_empty())
            {
                return Err(format!(
                    "pivot target {} is not empty; nothing written",
                    CellAddr::new(col, row).name()
                ));
            }
        }
    }
    let bold = CellFormat {
        bold: true,
        ..CellFormat::default()
    };
    let put = |sheet: &mut Sheet, col: u32, row: u32, input: String, format: CellFormat| {
        if !input.is_empty() {
            sheet.cells.insert(
                CellAddr::new(origin.col + col, origin.row + row),
                Cell { input, format },
            );
        }
    };
    for (c, head) in table.header_cells().iter().enumerate() {
        // A header that looks like a formula/number must stay
        // text: apostrophe-prefix is the sheet's text marker.
        let input = if head.starts_with('=')
            || head.parse::<f64>().is_ok()
            || head.eq_ignore_ascii_case("true")
            || head.eq_ignore_ascii_case("false")
        {
            format!("'{head}")
        } else {
            head.clone()
        };
        put(sheet, c as u32, 0, input, bold);
    }
    let value_cell = |table: &PivotTable, row: usize, col: usize| -> (String, CellFormat) {
        match table.rows[row].cells.get(col).copied().flatten() {
            Some(v) if table.percent_of_total => match table.percent_of_grand(row, col) {
                Some(p) => (
                    format_number(p),
                    CellFormat {
                        num_fmt: NumFmt::Percent,
                        ..CellFormat::default()
                    },
                ),
                None => (format_number(v), CellFormat::default()),
            },
            Some(v) => (format_number(v), CellFormat::default()),
            None => (String::new(), CellFormat::default()),
        }
    };
    for (r, row) in table.rows.iter().enumerate() {
        let out_row = r as u32 + 1;
        for (c, key) in row.key.iter().enumerate() {
            let input = if key.starts_with('=') || key.parse::<f64>().is_ok() {
                format!("'{key}")
            } else {
                key.clone()
            };
            put(sheet, c as u32, out_row, input, CellFormat::default());
        }
        let base = table.row_field_names.len() as u32;
        for col in 0..table.col_count() {
            let (input, format) = value_cell(table, r, col);
            put(sheet, base + col as u32, out_row, input, format);
        }
        if !table.col_labels.is_empty() && table.show_grand_total {
            if let Some(total) = row.total {
                put(
                    sheet,
                    base + table.col_count() as u32,
                    out_row,
                    format_number(total),
                    bold,
                );
            }
        }
    }
    if table.show_grand_total {
        let out_row = table.rows.len() as u32 + 1;
        put(sheet, 0, out_row, "Grand Total".into(), bold);
        let base = table.row_field_names.len() as u32;
        if table.col_labels.is_empty() {
            if let Some(grand) = table.grand_total {
                put(sheet, base, out_row, format_number(grand), bold);
            }
        } else {
            for (c, total) in table.col_totals.iter().enumerate() {
                if let Some(total) = total {
                    put(sheet, base + c as u32, out_row, format_number(*total), bold);
                }
            }
            if let Some(grand) = table.grand_total {
                put(
                    sheet,
                    base + table.col_count() as u32,
                    out_row,
                    format_number(grand),
                    bold,
                );
            }
        }
    }
    sheet.dirty = true;
    sheet.recalc();
    Ok((rows, cols))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers() -> Vec<String> {
        vec![
            "Region".into(),
            "Product".into(),
            "Quarter".into(),
            "Sales".into(),
        ]
    }
    fn row(region: &str, product: &str, quarter: &str, sales: f64) -> Vec<CellValue> {
        vec![
            CellValue::Text(region.into()),
            CellValue::Text(product.into()),
            CellValue::Text(quarter.into()),
            CellValue::Number(sales),
        ]
    }
    fn sample() -> Vec<Vec<CellValue>> {
        vec![
            row("East", "Widget", "Q1", 100.0),
            row("East", "Gadget", "Q1", 50.0),
            row("West", "Widget", "Q1", 200.0),
            row("East", "Widget", "Q2", 300.0),
            row("West", "Widget", "Q2", 100.0),
        ]
    }

    #[test]
    fn sum_by_one_field_with_grand_total() {
        let spec = PivotSpec::new(vec![0], 3, PivotAgg::Sum);
        let table = build_pivot(&headers(), &sample(), &spec).unwrap();
        assert_eq!(table.rows.len(), 2);
        assert_eq!(table.rows[0].key, vec!["East"]);
        assert_eq!(table.rows[0].cells, vec![Some(450.0)]);
        assert_eq!(table.rows[1].cells, vec![Some(300.0)]);
        assert_eq!(table.grand_total, Some(750.0));
        assert_eq!(table.included_rows, 5);
        assert!(table.render_text().unwrap().contains("Grand Total"));
        assert!(table.to_csv().unwrap().contains("East,450"));
    }

    #[test]
    fn cross_tab_with_column_totals() {
        let mut spec = PivotSpec::new(vec![0], 3, PivotAgg::Sum);
        spec.col_field = Some(2);
        let table = build_pivot(&headers(), &sample(), &spec).unwrap();
        assert_eq!(table.col_labels, vec!["Q1", "Q2"]);
        assert_eq!(table.rows[0].cells, vec![Some(150.0), Some(300.0)]);
        assert_eq!(table.rows[0].total, Some(450.0));
        assert_eq!(table.col_totals, vec![Some(350.0), Some(400.0)]);
        assert_eq!(table.grand_total, Some(750.0));
    }

    #[test]
    fn multi_field_row_keys() {
        let spec = PivotSpec::new(vec![0, 1], 3, PivotAgg::Sum);
        let table = build_pivot(&headers(), &sample(), &spec).unwrap();
        assert_eq!(table.rows.len(), 3);
        assert_eq!(table.rows[0].key, vec!["East", "Gadget"]);
        assert_eq!(table.rows[1].key, vec!["East", "Widget"]);
        assert_eq!(table.rows[1].cells, vec![Some(400.0)]);
        assert_eq!(table.rows[1].source_rows, 2);
    }

    #[test]
    fn average_total_is_not_average_of_averages() {
        // East: 100,50,300 (avg 150); West: 200,100 (avg 150).
        // Grand average must be 750/5=150 here; craft uneven:
        let rows = vec![
            row("East", "W", "Q1", 10.0),
            row("West", "W", "Q1", 100.0),
            row("West", "W", "Q1", 100.0),
            row("West", "W", "Q1", 100.0),
        ];
        let spec = PivotSpec::new(vec![0], 3, PivotAgg::Average);
        let table = build_pivot(&headers(), &rows, &spec).unwrap();
        assert_eq!(table.grand_total, Some(310.0 / 4.0));
    }

    #[test]
    fn filters_and_non_numeric_reporting() {
        let mut rows = sample();
        rows.push(vec![
            CellValue::Text("East".into()),
            CellValue::Text("Widget".into()),
            CellValue::Text("Q1".into()),
            CellValue::Text("n/a".into()),
        ]);
        let mut spec = PivotSpec::new(vec![0], 3, PivotAgg::Sum);
        spec.filters = vec![(2, vec!["Q1".into()])];
        let table = build_pivot(&headers(), &rows, &spec).unwrap();
        assert_eq!(table.included_rows, 4);
        assert_eq!(table.filtered_out_rows, 2);
        assert_eq!(table.ignored_non_numeric, 1);
        assert_eq!(table.rows[0].cells, vec![Some(150.0)]);
    }

    #[test]
    fn count_vs_count_numbers_and_distinct() {
        let rows = vec![
            row("East", "Widget", "Q1", 10.0),
            row("East", "Widget", "Q1", 10.0),
            vec![
                CellValue::Text("East".into()),
                CellValue::Text("Gadget".into()),
                CellValue::Text("Q1".into()),
                CellValue::Empty,
            ],
        ];
        let count = build_pivot(
            &headers(),
            &rows,
            &PivotSpec::new(vec![0], 3, PivotAgg::Count),
        )
        .unwrap();
        assert_eq!(count.rows[0].cells, vec![Some(3.0)]);
        let nums = build_pivot(
            &headers(),
            &rows,
            &PivotSpec::new(vec![0], 3, PivotAgg::CountNumbers),
        )
        .unwrap();
        assert_eq!(nums.rows[0].cells, vec![Some(2.0)]);
        let distinct = build_pivot(
            &headers(),
            &rows,
            &PivotSpec::new(vec![0], 1, PivotAgg::DistinctCount),
        )
        .unwrap();
        assert_eq!(distinct.rows[0].cells, vec![Some(2.0)]);
    }

    #[test]
    fn median_stddev_min_max_product() {
        let rows: Vec<_> = [1.0, 2.0, 3.0, 4.0]
            .iter()
            .map(|n| row("East", "W", "Q1", *n))
            .collect();
        let get = |agg| {
            build_pivot(&headers(), &rows, &PivotSpec::new(vec![0], 3, agg))
                .unwrap()
                .rows[0]
                .cells[0]
        };
        assert_eq!(get(PivotAgg::Median), Some(2.5));
        assert_eq!(get(PivotAgg::Min), Some(1.0));
        assert_eq!(get(PivotAgg::Max), Some(4.0));
        assert_eq!(get(PivotAgg::Product), Some(24.0));
        let sd = get(PivotAgg::StdDev).unwrap();
        assert!((sd - 1.2909944487358056).abs() < 1e-12);
    }

    #[test]
    fn blank_keys_sort_last_and_label_blank() {
        let rows = vec![
            row("", "W", "Q1", 5.0),
            row("East", "W", "Q1", 7.0),
            vec![
                CellValue::Empty,
                CellValue::Text("W".into()),
                CellValue::Text("Q1".into()),
                CellValue::Number(1.0),
            ],
        ];
        let table = build_pivot(
            &headers(),
            &rows,
            &PivotSpec::new(vec![0], 3, PivotAgg::Sum),
        )
        .unwrap();
        assert_eq!(table.rows[0].key, vec!["East"]);
        assert_eq!(table.rows[1].key, vec![BLANK_LABEL]);
        assert_eq!(table.rows[1].cells, vec![Some(6.0)]);
    }

    #[test]
    fn top_n_folds_remainder_into_other() {
        let rows = vec![
            row("A", "W", "Q1", 100.0),
            row("B", "W", "Q1", 50.0),
            row("C", "W", "Q1", 30.0),
            row("D", "W", "Q1", 20.0),
        ];
        let mut spec = PivotSpec::new(vec![0], 3, PivotAgg::Sum);
        spec.top_n = Some(2);
        let table = build_pivot(&headers(), &rows, &spec).unwrap();
        assert_eq!(table.rows.len(), 3);
        assert_eq!(table.folded_groups, 2);
        assert_eq!(table.rows[2].key, vec![OTHER_LABEL]);
        assert_eq!(table.rows[2].cells, vec![Some(50.0)]);
        assert_eq!(table.grand_total, Some(200.0));
    }

    #[test]
    fn value_sort_and_percent_of_total() {
        let mut spec = PivotSpec::new(vec![0], 3, PivotAgg::Sum);
        spec.sort = PivotSort::ValueDesc;
        spec.percent_of_total = true;
        let table = build_pivot(&headers(), &sample(), &spec).unwrap();
        assert_eq!(table.rows[0].key, vec!["East"]);
        assert_eq!(table.percent_of_grand(0, 0), Some(0.6));
        assert!(table.render_text().unwrap().contains("60.0%"));
    }

    #[test]
    fn chief0741_percent_rows_render_by_index() {
        // Each row's percent comes from its own index, in
        // both renderers, not a per-cell pointer scan.
        let mut spec = PivotSpec::new(vec![0], 3, PivotAgg::Sum);
        spec.sort = PivotSort::ValueDesc;
        spec.percent_of_total = true;
        let table = build_pivot(&headers(), &sample(), &spec).unwrap();
        // Swap-proof (Remy #2340 note): each row's own
        // line carries its own percent -- East 450/750,
        // West 300/750 -- in both renderers, so swapped
        // row percents cannot pass.
        for rendered in [table.render_text().unwrap(), table.to_csv().unwrap()] {
            let line = |key: &str| {
                rendered
                    .lines()
                    .find(|l| l.contains(key))
                    .unwrap_or_else(|| panic!("no {key} line in {rendered}"))
                    .to_string()
            };
            let east = line("East");
            assert!(east.contains("60.0%") && !east.contains("40.0%"), "{east}");
            let west = line("West");
            assert!(west.contains("40.0%") && !west.contains("60.0%"), "{west}");
        }
    }

    #[test]
    fn spec_errors_are_named() {
        assert_eq!(
            build_pivot(
                &headers(),
                &sample(),
                &PivotSpec::new(vec![], 3, PivotAgg::Sum)
            ),
            Err(PivotError::NoRowFields)
        );
        assert!(matches!(
            build_pivot(
                &headers(),
                &sample(),
                &PivotSpec::new(vec![9], 3, PivotAgg::Sum)
            ),
            Err(PivotError::FieldOutOfRange { .. })
        ));
        assert_eq!(
            build_pivot(
                &headers(),
                &sample(),
                &PivotSpec::new(vec![0, 0], 3, PivotAgg::Sum)
            ),
            Err(PivotError::DuplicateRowField(0))
        );
        let mut spec = PivotSpec::new(vec![0], 3, PivotAgg::Sum);
        spec.col_field = Some(0);
        assert_eq!(
            build_pivot(&headers(), &sample(), &spec),
            Err(PivotError::ColFieldAlsoRowField(0))
        );
        let mut spec = PivotSpec::new(vec![0], 3, PivotAgg::Sum);
        spec.top_n = Some(0);
        assert_eq!(
            build_pivot(&headers(), &sample(), &spec),
            Err(PivotError::TopNZero)
        );
    }

    #[test]
    fn numeric_keys_sort_by_value() {
        let rows = vec![
            row("10", "W", "Q1", 1.0),
            row("2", "W", "Q1", 1.0),
            row("1", "W", "Q1", 1.0),
        ];
        let table = build_pivot(
            &headers(),
            &rows,
            &PivotSpec::new(vec![0], 3, PivotAgg::Sum),
        )
        .unwrap();
        let keys: Vec<&str> = table.rows.iter().map(|r| r.key[0].as_str()).collect();
        assert_eq!(keys, vec!["1", "2", "10"]);
    }

    #[test]
    fn pivot_from_sheet_uses_evaluated_formulas() {
        let mut sheet = Sheet::new("Data");
        for (col, name) in ["Region", "Sales"].iter().enumerate() {
            sheet.set(CellAddr::new(col as u32, 0), *name);
        }
        sheet.set(CellAddr::new(0, 1), "East");
        sheet.set(CellAddr::new(1, 1), "40");
        sheet.set(CellAddr::new(0, 2), "East");
        sheet.set(CellAddr::new(1, 2), "=B2+2");
        sheet.set(CellAddr::new(0, 3), "West");
        sheet.set(CellAddr::new(1, 3), "8");
        let spec = PivotSpec::new(vec![0], 1, PivotAgg::Sum);
        let table = pivot_from_sheet(&sheet, 0, 0, 1, 3, &spec).unwrap();
        assert_eq!(table.rows[0].cells, vec![Some(82.0)]);
        assert_eq!(table.value_field_name, "Sales");
    }

    #[test]
    fn pivot_from_sheet_bounds_rectangle_before_collecting() {
        let mut sheet = Sheet::new("Data");
        sheet.set(CellAddr::new(0, 0), "Region");
        sheet.set(CellAddr::new(1, 0), "Sales");
        sheet.set(CellAddr::new(16_383, 1_048_575), "far");
        let spec = PivotSpec::new(vec![0], 1, PivotAgg::Sum);
        // The used range a stray far cell creates: refused by
        // name from the extents alone, before any row is
        // materialised (this returned only after building
        // ~17 billion cells before the pre-check).
        assert_eq!(
            pivot_from_sheet(&sheet, 0, 0, 16_383, 1_048_575, &spec),
            Err(PivotError::TooManyRows(1_048_575))
        );
        // Source width cap, even with a single data row.
        assert_eq!(
            pivot_from_sheet(&sheet, 0, 0, MAX_PIVOT_SOURCE_COLS as u32, 1, &spec),
            Err(PivotError::TooManySourceCols(MAX_PIVOT_SOURCE_COLS + 1))
        );
        // Dense-cell cap: rows at the row cap, width inside
        // the column cap, product past the cell cap.
        assert_eq!(
            pivot_from_sheet(&sheet, 0, 0, 40, MAX_PIVOT_ROWS as u32, &spec),
            Err(PivotError::TooManySourceCells(MAX_PIVOT_ROWS as u64 * 41))
        );
        // Header at the last possible row: no data rows, no
        // overflow, an empty table.
        let table = pivot_from_sheet(&sheet, u32::MAX, 0, 1, u32::MAX, &spec).unwrap();
        assert!(table.rows.is_empty());
        // Exactly at the row cap builds (empty source cells
        // group under the blank label).
        let table = pivot_from_sheet(&sheet, 0, 0, 1, MAX_PIVOT_ROWS as u32, &spec).unwrap();
        assert_eq!(table.included_rows, MAX_PIVOT_ROWS);
        assert_eq!(table.rows.len(), 1);
        assert_eq!(table.rows[0].key, vec![BLANK_LABEL.to_string()]);
    }

    #[test]
    fn empty_data_and_csv_quoting() {
        let table =
            build_pivot(&headers(), &[], &PivotSpec::new(vec![0], 3, PivotAgg::Sum)).unwrap();
        assert!(table.rows.is_empty());
        assert_eq!(table.grand_total, None);
        let rows = vec![row("East, North", "W", "Q1", 3.0)];
        let table = build_pivot(
            &headers(),
            &rows,
            &PivotSpec::new(vec![0], 3, PivotAgg::Sum),
        )
        .unwrap();
        assert!(table.to_csv().unwrap().contains("\"East, North\",3"));
        assert!(table.summary().contains("Sum of Sales"));
    }

    #[test]
    fn render_refuses_hostile_hand_built_table() {
        // Chief 0641: PivotTable fields are public, so the
        // builder group/column caps can be bypassed by hand;
        // both renderers must refuse by name before building
        // anything, and an empty row-field list with a grand
        // total must not underflow the padding repeat.
        let mut table = build_pivot(
            &headers(),
            &sample(),
            &PivotSpec::new(vec![0], 3, PivotAgg::Sum),
        )
        .unwrap();
        table.row_field_names.clear();
        assert!(table.render_text().unwrap().contains("Grand Total"));
        assert!(table.to_csv().unwrap().contains("Grand Total"));

        table.col_labels = vec!["c".to_string(); 3000];
        table.rows = (0..3000)
            .map(|_| PivotRow {
                key: vec!["k".to_string()],
                cells: vec![Some(1.0); 3000],
                total: Some(1.0),
                source_rows: 1,
            })
            .collect();
        let err = table.to_csv().unwrap_err();
        assert!(err.contains("render cap"), "{err}");
        assert!(table.render_text().is_err());

        // Sheet materialisation: same cap, nothing written;
        // ragged/empty shapes and an overflowing origin are
        // refused by name instead of overwriting or wrapping.
        let mut sheet = Sheet::new("Pivot");
        let err = write_pivot_to_sheet(&table, &mut sheet, CellAddr::new(0, 0)).unwrap_err();
        assert!(err.contains("render cap"), "{err}");
        assert!(sheet.cells.is_empty());
        table.col_labels.clear();
        table.rows = vec![PivotRow {
            key: vec!["a".into(), "b".into()],
            cells: vec![Some(1.0)],
            total: Some(1.0),
            source_rows: 1,
        }];
        table.row_field_names = vec!["Region".into()];
        let err = write_pivot_to_sheet(&table, &mut sheet, CellAddr::new(0, 0)).unwrap_err();
        assert!(err.contains("ragged"), "{err}");
        table.rows[0].key = vec!["a".into()];
        let err = write_pivot_to_sheet(&table, &mut sheet, CellAddr::new(u32::MAX, 0)).unwrap_err();
        assert!(err.contains("overflows"), "{err}");
        table.row_field_names.clear();
        table.rows[0].key.clear();
        let err = write_pivot_to_sheet(&table, &mut sheet, CellAddr::new(0, 0)).unwrap_err();
        assert!(err.contains("no row fields"), "{err}");
        assert!(sheet.cells.is_empty());

        // Few cells, megabyte labels: same refusal by bytes.
        table.col_labels.clear();
        table.rows = vec![PivotRow {
            key: vec!["x".repeat((MAX_PIVOT_RENDER_LABEL_BYTES + 1) as usize)],
            cells: vec![Some(1.0)],
            total: Some(1.0),
            source_rows: 1,
        }];
        let err = table.to_csv().unwrap_err();
        assert!(err.contains("labels total"), "{err}");
    }

    #[test]
    fn agg_parse_roundtrip() {
        for agg in [
            PivotAgg::Sum,
            PivotAgg::Count,
            PivotAgg::Average,
            PivotAgg::Median,
            PivotAgg::StdDev,
            PivotAgg::DistinctCount,
        ] {
            assert_eq!(
                PivotAgg::parse(&agg.label().to_ascii_lowercase()),
                Some(agg)
            );
        }
        assert_eq!(PivotAgg::parse("banana"), None);
    }
    fn dated_headers() -> Vec<String> {
        vec![
            "When".into(),
            "Region".into(),
            "Revenue".into(),
            "Cost".into(),
        ]
    }
    fn dated_row(when: CellValue, region: &str, revenue: f64, cost: f64) -> Vec<CellValue> {
        vec![
            when,
            CellValue::Text(region.into()),
            CellValue::Number(revenue),
            CellValue::Number(cost),
        ]
    }
    fn text(s: &str) -> CellValue {
        CellValue::Text(s.into())
    }

    #[test]
    fn leap23_date_grouping_month_quarter_week_year() {
        let rows = vec![
            dated_row(text("2026-12-18"), "East", 100.0, 40.0),
            dated_row(text("2026-12-01T09:30:00"), "East", 50.0, 10.0),
            dated_row(text("2026-11-30"), "East", 25.0, 5.0),
            dated_row(text("2027-01-01"), "East", 10.0, 1.0),
        ];
        let mut spec = PivotSpec::new(vec![0], 2, PivotAgg::Sum);
        spec.date_groups = vec![(0, DateGroup::Month)];
        let table = build_pivot(&dated_headers(), &rows, &spec).unwrap();
        let keys: Vec<(&str, Option<f64>)> = table
            .rows
            .iter()
            .map(|r| (r.key[0].as_str(), r.cells[0]))
            .collect();
        assert_eq!(
            keys,
            [
                ("2026-11", Some(25.0)),
                ("2026-12", Some(150.0)),
                ("2027-01", Some(10.0))
            ]
        );
        assert_eq!(table.ungrouped_non_dates, 0);

        spec.date_groups = vec![(0, DateGroup::Quarter)];
        let table = build_pivot(&dated_headers(), &rows, &spec).unwrap();
        assert_eq!(table.rows[0].key[0], "2026-Q4");
        assert_eq!(table.rows[0].cells[0], Some(175.0));
        assert_eq!(table.rows[1].key[0], "2027-Q1");

        spec.date_groups = vec![(0, DateGroup::Year)];
        let table = build_pivot(&dated_headers(), &rows, &spec).unwrap();
        assert_eq!(table.rows[0].key[0], "2026");
        assert_eq!(table.rows[0].cells[0], Some(175.0));

        // 2026-12-18 is a Friday in ISO week 51; 2027-01-01
        // (Friday) belongs to ISO week 53 of 2026.
        spec.date_groups = vec![(0, DateGroup::Week)];
        let table = build_pivot(&dated_headers(), &rows, &spec).unwrap();
        let keys: Vec<&str> = table.rows.iter().map(|r| r.key[0].as_str()).collect();
        assert!(keys.contains(&"2026-W51"), "{keys:?}");
        assert!(keys.contains(&"2026-W53"), "{keys:?}");
    }

    #[test]
    fn leap23_date_grouping_serials_nondates_blanks_and_filters() {
        // Excel serial 46374 = 2026-12-18.
        let rows = vec![
            dated_row(CellValue::Number(46374.0), "East", 100.0, 40.0),
            dated_row(text("not a date"), "East", 7.0, 1.0),
            dated_row(CellValue::Empty, "East", 3.0, 1.0),
            dated_row(text("2026-02-30"), "East", 9.0, 1.0),
        ];
        let mut spec = PivotSpec::new(vec![0], 2, PivotAgg::Sum);
        spec.date_groups = vec![(0, DateGroup::Day)];
        let table = build_pivot(&dated_headers(), &rows, &spec).unwrap();
        let keys: Vec<&str> = table.rows.iter().map(|r| r.key[0].as_str()).collect();
        assert!(keys.contains(&"2026-12-18"), "{keys:?}");
        assert!(keys.contains(&"not a date"), "{keys:?}");
        assert!(
            keys.contains(&"2026-02-30"),
            "invalid date kept as label: {keys:?}"
        );
        assert_eq!(keys.last(), Some(&BLANK_LABEL));
        assert_eq!(table.ungrouped_non_dates, 2);
        // Filter selects the grouped label.
        spec.filters = vec![(0, vec!["2026-12-18".into()])];
        let table = build_pivot(&dated_headers(), &rows, &spec).unwrap();
        assert_eq!(table.included_rows, 1);
        assert_eq!(table.grand_total, Some(100.0));
        // Grouping a non-grouped field / twice refuses.
        let mut bad = PivotSpec::new(vec![1], 2, PivotAgg::Sum);
        bad.date_groups = vec![(0, DateGroup::Month)];
        assert!(matches!(
            build_pivot(&dated_headers(), &rows, &bad),
            Err(PivotError::DateGroupFieldNotGrouped(0))
        ));
        bad.date_groups = vec![(1, DateGroup::Month), (1, DateGroup::Year)];
        assert!(matches!(
            build_pivot(&dated_headers(), &rows, &bad),
            Err(PivotError::DuplicateDateGroup(1))
        ));
    }

    #[test]
    fn leap23_calculated_field_over_bucket_sums() {
        let rows = vec![
            dated_row(text("2026-12-18"), "East", 100.0, 40.0),
            dated_row(text("2026-12-19"), "East", 50.0, 10.0),
            dated_row(text("2026-12-18"), "West", 0.0, 5.0),
        ];
        let mut spec = PivotSpec::new(vec![1], 2, PivotAgg::Sum);
        spec.calculated_value = Some(CalculatedField::new(
            "Margin %",
            "=IF([Revenue] = 0, 0, ([Revenue] - [Cost]) / [Revenue])",
        ));
        let table = build_pivot(&dated_headers(), &rows, &spec).unwrap();
        assert_eq!(table.calculated_name.as_deref(), Some("Margin %"));
        // East: (150-50)/150, from sums, not averaged ratios.
        assert_eq!(table.rows[0].key[0], "East");
        assert!((table.rows[0].cells[0].unwrap() - 100.0 / 150.0).abs() < 1e-12);
        assert_eq!(table.rows[1].cells[0], Some(0.0), "IF guards div-zero");
        // Grand total is the formula over grand sums.
        assert!((table.grand_total.unwrap() - 95.0 / 150.0).abs() < 1e-12);
        assert!(table.summary().contains("Calculated Margin %"));
        assert!(table.render_text().unwrap().contains("Margin %"));
        assert_eq!(table.calc_undefined, 0);

        // Undefined formula: blank + counted, never guessed.
        spec.calculated_value = Some(CalculatedField::new("Ratio", "[Revenue] / [Cost]"));
        let rows2 = vec![dated_row(text("2026-12-18"), "East", 100.0, 0.0)];
        let table = build_pivot(&dated_headers(), &rows2, &spec).unwrap();
        assert_eq!(table.rows[0].cells[0], None);
        assert!(table.calc_undefined >= 1, "{}", table.calc_undefined);

        // Unknown field / bad syntax / unknown function refuse.
        for formula in [
            "[Nope] + 1",
            "[Revenue] +",
            "SUM([Revenue])",
            "[Revenue] [Cost]",
        ] {
            spec.calculated_value = Some(CalculatedField::new("X", formula));
            assert!(
                matches!(
                    build_pivot(&dated_headers(), &rows, &spec),
                    Err(PivotError::BadCalculated(_))
                ),
                "{formula}"
            );
        }
        // Functions and power.
        spec.calculated_value = Some(CalculatedField::new(
            "X",
            "ROUND(MAX([Revenue], [Cost]) ^ 0.5, 1) + ABS(-1)",
        ));
        let table = build_pivot(&dated_headers(), &rows2, &spec).unwrap();
        assert_eq!(table.rows[0].cells[0], Some(11.0));
    }

    #[test]
    fn builder_spec_parses_and_refuses() {
        let spec = parse_pivot_spec(
            &headers(),
            "rows:Region,Product cols:Quarter values:sum:Sales filter:Quarter=Q1|Q2 sort:value-desc top:5 percent:grand",
        )
        .unwrap();
        assert_eq!(spec.row_fields, vec![0, 1]);
        assert_eq!(spec.col_field, Some(2));
        assert_eq!(spec.value_field, 3);
        assert_eq!(spec.agg, PivotAgg::Sum);
        assert_eq!(
            spec.filters,
            vec![(2, vec!["Q1".to_string(), "Q2".to_string()])]
        );
        assert_eq!(spec.sort, PivotSort::ValueDesc);
        assert_eq!(spec.top_n, Some(5));
        assert!(spec.percent_of_total);
        // Case-insensitive, bare count, calc, date grouping.
        let spec = parse_pivot_spec(&headers(), "rows:region values:count").unwrap();
        assert_eq!(spec.agg, PivotAgg::Count);
        assert_eq!(spec.value_field, 0);
        let dated = vec![
            "Order Date".to_string(),
            "Revenue".to_string(),
            "Cost".to_string(),
        ];
        let spec = parse_pivot_spec(
            &dated,
            "rows:\"Order Date\" date:\"Order Date\"=month calc:Margin=[Revenue] - [Cost]",
        )
        .unwrap();
        assert_eq!(spec.date_groups, vec![(0, DateGroup::Month)]);
        assert_eq!(spec.calculated_value.as_ref().unwrap().name, "Margin");
        assert_eq!(
            spec.calculated_value.as_ref().unwrap().formula,
            "[Revenue] - [Cost]"
        );
        for bad in [
            "values:sum:Sales",
            "rows:Region",
            "rows:Nope values:sum:Sales",
            "rows:Region values:sum:Nope",
            "rows:Region values:medianish:Sales",
            "rows:Region values:sum:Sales bogus:1",
            "rows:Region values:sum:Sales top:0",
            "rows:Region calc:Margin",
            "rows:Region filter:Quarter",
            "Region values:sum:Sales",
        ] {
            assert!(parse_pivot_spec(&headers(), bad).is_err(), "{bad}");
        }
        let dup = vec!["A".to_string(), "a".to_string(), "V".to_string()];
        assert!(parse_pivot_spec(&dup, "rows:A values:sum:V").is_err());
    }

    #[test]
    fn show_as_and_running_totals() {
        let mut spec = PivotSpec::new(vec![0], 3, PivotAgg::Sum);
        spec.col_field = Some(2);
        let table = build_pivot(&headers(), &sample(), &spec).unwrap();
        // East: Q1 150, Q2 300, total 450; grand 750.
        assert_eq!(table.percent_of_row(0, 0), Some(150.0 / 450.0));
        assert_eq!(table.percent_of_col(0, 0), Some(150.0 / 350.0));
        assert_eq!(table.percent_of_grand(0, 1), Some(300.0 / 750.0));
        assert_eq!(table.running_totals(0), vec![Some(150.0), Some(350.0)]);
        assert_eq!(table.dimensions(), (4, 4));
    }

    #[test]
    fn materialise_writes_numbers_bold_and_refuses_overwrite() {
        let spec =
            parse_pivot_spec(&headers(), "rows:Region cols:Quarter values:sum:Sales").unwrap();
        let table = build_pivot(&headers(), &sample(), &spec).unwrap();
        let mut sheet = Sheet::new("Pivot");
        let (rows, cols) = write_pivot_to_sheet(&table, &mut sheet, CellAddr::new(0, 0)).unwrap();
        assert_eq!((rows, cols), (4, 4));
        assert_eq!(sheet.display(CellAddr::new(0, 0)), "Region");
        assert!(sheet.format(CellAddr::new(0, 0)).bold);
        assert_eq!(sheet.value(CellAddr::new(1, 1)), CellValue::Number(150.0));
        assert_eq!(sheet.value(CellAddr::new(3, 1)), CellValue::Number(450.0));
        assert_eq!(sheet.display(CellAddr::new(0, 3)), "Grand Total");
        assert_eq!(sheet.value(CellAddr::new(3, 3)), CellValue::Number(750.0));
        // Second write over the same rectangle refuses whole.
        assert!(write_pivot_to_sheet(&table, &mut sheet, CellAddr::new(0, 0)).is_err());
        // Percent-of-grand materialises as fraction + format.
        let spec =
            parse_pivot_spec(&headers(), "rows:Region values:sum:Sales percent:grand").unwrap();
        let table = build_pivot(&headers(), &sample(), &spec).unwrap();
        let mut sheet = Sheet::new("Pivot");
        write_pivot_to_sheet(&table, &mut sheet, CellAddr::new(0, 0)).unwrap();
        assert_eq!(sheet.display(CellAddr::new(1, 1)), "60.0%");
    }

    #[test]
    fn chief2211_render_text_padding_amplification_refuses() {
        // Inside cell/label caps, but one 1MB key pads all
        // 2,000 rows: render_text refuses, CSV still works.
        let mut table = build_pivot(
            &headers(),
            &sample(),
            &parse_pivot_spec(&headers(), "rows:Region values:sum:Sales").unwrap(),
        )
        .unwrap();
        table.col_labels = (0..999).map(|i| format!("c{i}")).collect();
        table.rows = (0..2000)
            .map(|i| PivotRow {
                key: vec![if i == 0 {
                    "x".repeat(1_000_000)
                } else {
                    format!("r{i}")
                }],
                cells: vec![Some(1.0); 999],
                total: Some(999.0),
                source_rows: 1,
            })
            .collect();
        table.col_totals = vec![Some(2000.0); 999];
        let err = table.render_text().unwrap_err();
        assert!(err.contains("padded"), "{err}");
        assert!(table.to_csv().is_ok());
    }

    #[test]
    fn remy_2532_render_caps_refuse_from_lower_bounds() {
        // Inside the cell/label caps, but every numeric
        // cell formats to ~309 digits: padded text and CSV
        // both refuse from digit lower bounds, before
        // formatting millions of cells into gigabytes.
        let mut table = build_pivot(
            &headers(),
            &sample(),
            &parse_pivot_spec(&headers(), "rows:Region values:sum:Sales").unwrap(),
        )
        .unwrap();
        table.col_labels = (0..999).map(|i| format!("c{i}")).collect();
        table.rows = (0..3000)
            .map(|i| PivotRow {
                key: vec![format!("r{i}")],
                cells: vec![Some(1e308); 999],
                total: Some(1e308),
                source_rows: 1,
            })
            .collect();
        table.col_totals = vec![Some(1e308); 999];
        table.grand_total = Some(1e308);
        let err = table.render_text().unwrap_err();
        assert!(err.contains("padded"), "{err}");
        let err = table.to_csv().unwrap_err();
        assert!(err.contains("CSV over"), "{err}");
        // Digit lower bound never exceeds the real width,
        // so lower-bound refusal cannot refuse a fit.
        for v in [0.0, 0.5, 9.9, 10.0, 999.0, 1e15, -12345.0, 1e308] {
            assert!(
                integer_digits_lower(v) <= format_number(v).len(),
                "{v}: {} > {}",
                integer_digits_lower(v),
                format_number(v).len()
            );
        }
        assert!(integer_digits_lower(1e308) >= 308);
        for e in (0..1024).step_by(37) {
            let v = 2f64.powi(e);
            assert!(integer_digits_lower(v) <= format_number(v).len(), "2^{e}");
        }
        assert_eq!(csv_escaped_len("plain"), 5);
        assert_eq!(csv_escaped_len("a\"b,c"), 8);
        // Small tables still render exactly, quoting included.
        table.col_labels.clear();
        table.rows = vec![PivotRow {
            key: vec!["East, \"North\"".into()],
            cells: vec![Some(3.0)],
            total: Some(3.0),
            source_rows: 1,
        }];
        table.col_totals.clear();
        table.grand_total = Some(3.0);
        assert_eq!(
            table.to_csv().unwrap(),
            "Region,Sum of Sales\n\"East, \"\"North\"\"\",3\nGrand Total,3\n"
        );
        assert!(table.render_text().unwrap().contains("East, \"North\""));
    }
}
