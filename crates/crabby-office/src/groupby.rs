//! Excel `GROUPBY` / `PIVOTBY` evaluated spill functions
//! (Leap-50), plus the `PERCENTOF` aggregator they share.
//!
//! Both were entirely absent: no evaluation, no spill
//! registration and no `_xlfn.` / `COM.MICROSOFT.*` spellings,
//! so a workbook using them imported as dead names. This
//! module is the pure value-in / value-out layer (like
//! [`crate::spill`]); `sheet.rs` parses the eta-reduced
//! aggregator argument (`SUM`, `HSTACK(SUM, AVERAGE)`, ...)
//! and the optional scalar arguments, then delegates here.
//!
//! Semantics follow Microsoft's documented contract:
//! - `GROUPBY(row_fields, values, function, [field_headers],
//!   [total_depth], [sort_order], [filter_array],
//!   [field_relationship])`
//! - `PIVOTBY(row_fields, col_fields, values, function,
//!   [field_headers], [row_total_depth], [row_sort_order],
//!   [col_total_depth], [col_sort_order], [filter_array],
//!   [relative_to])`; an omitted `col_fields` degenerates to
//!   the GROUPBY layout, as in Excel.
//! - `field_headers`: omitted = automatic (headers assumed
//!   when the first value is text and the second is a number;
//!   shown when there are multiple group levels or multiple
//!   aggregations), 0 = no, 1 = yes but don't show, 2 = no
//!   but generate (`Row Field 1` / `Value 1` labels), 3 = yes
//!   and show.
//! - `total_depth`: omitted = automatic (grand total, plus
//!   subtotals where the field has at least two levels), 0 =
//!   none, 1 = grand, 2+ = grand and subtotals down to that
//!   many levels, negative puts totals first (top / left).
//! - `sort_order`: a signed column index over the fields
//!   followed by the values (negative = descending), or a
//!   vector of signed field indices. Default is ascending by
//!   the fields in hierarchy order.
//! - `filter_array`: one truthy/falsy entry per input row.
//! - `relative_to` (PIVOTBY `PERCENTOF` base): 0 column
//!   total, 1 row total, 2 grand total, 3 parent column,
//!   4 parent row.
//!
//! Honest limits: the aggregator must be an eta-reduced name
//! from [`Agg`] (single, or an `HSTACK(...)` of them); a
//! `LAMBDA(...)` or `VSTACK(...)` of functions is refused by
//! the sheet layer with `#VALUE!` because this formula
//! engine has no LAMBDA values yet -- never a silent wrong
//! aggregation. Group keys compare text case-insensitively
//! and a blank key counts as `0` (the dynamic-array family
//! convention); an empty PIVOTBY intersection is blank, not
//! zero. Totals and subtotals aggregate the underlying
//! records, never the displayed cells, so `AVERAGE` totals
//! are record-weighted. Exact Excel header-row layout for
//! multi-aggregation PIVOTBY and automatic-mode corner cases
//! are unverified against real Excel (testing backlog).

use crate::sheet::CellValue;
use crate::spill::{ArrayGrid, MAX_SPILL_CELLS};
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};

/// An eta-reduced aggregator usable as the `function`
/// argument of GROUPBY/PIVOTBY.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Agg {
    Sum,
    Average,
    Count,
    CountA,
    Max,
    Min,
    Product,
    Median,
    ModeSngl,
    StdevS,
    StdevP,
    VarS,
    VarP,
    PercentOf,
}

impl Agg {
    pub fn from_name(name: &str) -> Option<Self> {
        Some(match name.to_ascii_uppercase().as_str() {
            "SUM" => Self::Sum,
            "AVERAGE" => Self::Average,
            "COUNT" => Self::Count,
            "COUNTA" => Self::CountA,
            "MAX" => Self::Max,
            "MIN" => Self::Min,
            "PRODUCT" => Self::Product,
            "MEDIAN" => Self::Median,
            "MODE.SNGL" | "MODE" => Self::ModeSngl,
            "STDEV.S" | "STDEVS" => Self::StdevS,
            "STDEV.P" | "STDEVP" => Self::StdevP,
            "VAR.S" | "VARS" => Self::VarS,
            "VAR.P" | "VARP" => Self::VarP,
            "PERCENTOF" => Self::PercentOf,
            _ => return None,
        })
    }
    pub fn name(self) -> &'static str {
        match self {
            Self::Sum => "SUM",
            Self::Average => "AVERAGE",
            Self::Count => "COUNT",
            Self::CountA => "COUNTA",
            Self::Max => "MAX",
            Self::Min => "MIN",
            Self::Product => "PRODUCT",
            Self::Median => "MEDIAN",
            Self::ModeSngl => "MODE.SNGL",
            Self::StdevS => "STDEV.S",
            Self::StdevP => "STDEV.P",
            Self::VarS => "VAR.S",
            Self::VarP => "VAR.P",
            Self::PercentOf => "PERCENTOF",
        }
    }
}

/// Optional GROUPBY arguments, already parsed by the sheet.
#[derive(Clone, Debug, Default)]
pub struct GroupOptions {
    pub field_headers: Option<i64>,
    pub total_depth: Option<i64>,
    /// Signed sort indices; `sort_is_vector` restricts them
    /// to field columns, as Excel requires for a vector.
    pub sort_order: Option<Vec<i64>>,
    pub sort_is_vector: bool,
    pub filter: Option<ArrayGrid>,
    /// 0 hierarchy (default), 1 table (no subtotals).
    pub field_relationship: i64,
}

/// Optional PIVOTBY arguments, already parsed by the sheet.
#[derive(Clone, Debug, Default)]
pub struct PivotOptions {
    pub field_headers: Option<i64>,
    pub row_total_depth: Option<i64>,
    pub row_sort_order: Option<Vec<i64>>,
    pub row_sort_is_vector: bool,
    pub col_total_depth: Option<i64>,
    pub col_sort_order: Option<Vec<i64>>,
    pub col_sort_is_vector: bool,
    pub filter: Option<ArrayGrid>,
    pub relative_to: i64,
}

fn err(code: &str) -> CellValue {
    CellValue::Error(code.into())
}

/// Numeric payload of a value slice under range semantics:
/// numbers only; text/bools/blanks ignored. The first error
/// is returned for aggregators that propagate errors.
fn numbers(vals: &[CellValue]) -> Result<Vec<f64>, String> {
    let mut out = Vec::new();
    for v in vals {
        match v {
            CellValue::Number(n) => out.push(*n),
            CellValue::Error(e) => return Err(e.clone()),
            _ => {}
        }
    }
    Ok(out)
}

fn num(n: f64) -> CellValue {
    if n.is_finite() {
        CellValue::Number(n)
    } else {
        err("#NUM!")
    }
}

/// Aggregate one value column. `percent_base` is the record
/// set `PERCENTOF` divides by (ignored by other aggregators).
pub fn aggregate(agg: Agg, vals: &[CellValue], percent_base: &[CellValue]) -> CellValue {
    match agg {
        // COUNT counts numbers and ignores errors in a range;
        // COUNTA counts every non-blank, errors included.
        Agg::Count => {
            return CellValue::Number(
                vals.iter()
                    .filter(|v| matches!(v, CellValue::Number(_)))
                    .count() as f64,
            )
        }
        Agg::CountA => {
            return CellValue::Number(
                vals.iter()
                    .filter(|v| !matches!(v, CellValue::Empty))
                    .count() as f64,
            )
        }
        _ => {}
    }
    let ns = match numbers(vals) {
        Ok(ns) => ns,
        Err(e) => return err(&e),
    };
    match agg {
        Agg::Sum => num(ns.iter().sum()),
        Agg::Product => {
            if ns.is_empty() {
                CellValue::Number(0.0)
            } else {
                num(ns.iter().product())
            }
        }
        Agg::Average => {
            if ns.is_empty() {
                err("#DIV/0!")
            } else {
                num(ns.iter().sum::<f64>() / ns.len() as f64)
            }
        }
        Agg::Max => {
            if ns.is_empty() {
                CellValue::Number(0.0)
            } else {
                num(ns.iter().copied().fold(f64::NEG_INFINITY, f64::max))
            }
        }
        Agg::Min => {
            if ns.is_empty() {
                CellValue::Number(0.0)
            } else {
                num(ns.iter().copied().fold(f64::INFINITY, f64::min))
            }
        }
        Agg::Median => {
            if ns.is_empty() {
                err("#NUM!")
            } else {
                let mut s = ns.clone();
                s.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
                let mid = s.len() / 2;
                num(if s.len() % 2 == 1 {
                    s[mid]
                } else {
                    (s[mid - 1] + s[mid]) / 2.0
                })
            }
        }
        Agg::ModeSngl => {
            // Most frequent; ties keep the first encountered,
            // as Excel's MODE.SNGL does. One counting pass:
            // recounting the whole column per value was
            // quadratic on large ranges. Keys are the float
            // bits with -0.0 folded onto 0.0 (they compare
            // equal); NaN never equals anything, not even
            // itself, so it is skipped and can never be the
            // mode, exactly as the recount behaved. First
            // spelling and first-appearance order are kept,
            // so a -0.0-first mode still returns -0.0.
            let mut counts: std::collections::HashMap<u64, usize> =
                std::collections::HashMap::new();
            let mut order: Vec<f64> = Vec::new();
            for n in &ns {
                if n.is_nan() {
                    continue;
                }
                let key = if *n == 0.0 { 0 } else { n.to_bits() };
                match counts.get_mut(&key) {
                    Some(count) => *count += 1,
                    None => {
                        counts.insert(key, 1);
                        order.push(*n);
                    }
                }
            }
            let mut best: Option<(f64, usize)> = None;
            for n in order {
                let key = if n == 0.0 { 0 } else { n.to_bits() };
                let count = counts[&key];
                if count > 1 && best.is_none_or(|(_, c)| count > c) {
                    best = Some((n, count));
                }
            }
            match best {
                Some((n, _)) => num(n),
                None => err("#N/A"),
            }
        }
        Agg::StdevS | Agg::VarS | Agg::StdevP | Agg::VarP => {
            let sample = matches!(agg, Agg::StdevS | Agg::VarS);
            if ns.is_empty() || (sample && ns.len() < 2) {
                return err("#DIV/0!");
            }
            let mean = ns.iter().sum::<f64>() / ns.len() as f64;
            let ss: f64 = ns.iter().map(|n| (n - mean) * (n - mean)).sum();
            let var = ss
                / if sample {
                    (ns.len() - 1) as f64
                } else {
                    ns.len() as f64
                };
            num(if matches!(agg, Agg::StdevS | Agg::StdevP) {
                var.sqrt()
            } else {
                var
            })
        }
        Agg::PercentOf => {
            let base = match numbers(percent_base) {
                Ok(b) => b,
                Err(e) => return err(&e),
            };
            let denom: f64 = base.iter().sum();
            if denom == 0.0 {
                err("#DIV/0!")
            } else {
                num(ns.iter().sum::<f64>() / denom)
            }
        }
        Agg::Count | Agg::CountA => unreachable!(),
    }
}

/// Standalone `PERCENTOF(subset, all)` = SUM(subset)/SUM(all).
pub fn percent_of(subset: &[CellValue], all: &[CellValue]) -> CellValue {
    aggregate(Agg::PercentOf, subset, all)
}

/// Group-key identity: text case-insensitive, blank counts
/// as 0, bools distinct from numbers, errors by code.
fn key_id(v: &CellValue) -> (u8, String) {
    match v {
        CellValue::Empty => (0, "0".into()),
        CellValue::Number(n) => (0, format!("{}", if *n == 0.0 { 0.0 } else { *n })),
        CellValue::Text(s) => (1, s.to_lowercase()),
        CellValue::Bool(b) => (2, b.to_string()),
        CellValue::Error(e) => (3, e.clone()),
    }
}

fn key_display(v: &CellValue) -> CellValue {
    match v {
        CellValue::Empty => CellValue::Number(0.0),
        other => other.clone(),
    }
}

/// Excel ordering: numbers, text (case-insensitive), FALSE,
/// TRUE, errors, blanks last in both directions.
fn cmp_value(a: &CellValue, b: &CellValue, descending: bool) -> std::cmp::Ordering {
    use std::cmp::Ordering::*;
    match (matches!(a, CellValue::Empty), matches!(b, CellValue::Empty)) {
        (true, true) => return Equal,
        (true, false) => return Greater,
        (false, true) => return Less,
        _ => {}
    }
    let rank = |v: &CellValue| match v {
        CellValue::Number(_) => 0,
        CellValue::Text(_) => 1,
        CellValue::Bool(_) => 2,
        CellValue::Error(_) => 3,
        CellValue::Empty => 4,
    };
    let ord = rank(a).cmp(&rank(b)).then_with(|| match (a, b) {
        (CellValue::Number(x), CellValue::Number(y)) => x.partial_cmp(y).unwrap_or(Equal),
        (CellValue::Text(x), CellValue::Text(y)) => x.to_lowercase().cmp(&y.to_lowercase()),
        (CellValue::Bool(x), CellValue::Bool(y)) => x.cmp(y),
        (CellValue::Error(x), CellValue::Error(y)) => x.cmp(y),
        _ => Equal,
    });
    if descending {
        ord.reverse()
    } else {
        ord
    }
}

type KeyId = (u8, String);

struct Record {
    row_key: Vec<CellValue>,
    col_key: Vec<CellValue>,
    // Group-key identities computed once in `prepare`:
    // recomputing them (lowercasing text keys) inside every
    // select/comparison made grouping quadratic with an
    // allocation per comparison on hostile key sets.
    row_ids: Vec<KeyId>,
    col_ids: Vec<KeyId>,
    values: Vec<CellValue>,
}

struct Prepared {
    records: Vec<Record>,
    row_headers: Vec<String>,
    col_headers: Vec<String>,
    value_headers: Vec<String>,
    show_headers: bool,
}

/// Shared input handling: height agreement, header detection
/// / stripping, filter application.
#[allow(clippy::too_many_arguments)]
fn prepare(
    row_fields: &ArrayGrid,
    col_fields: Option<&ArrayGrid>,
    values: &ArrayGrid,
    field_headers: Option<i64>,
    multiple_aggregations: bool,
    filter: Option<&ArrayGrid>,
) -> Result<Prepared, String> {
    // Hand-built grids (pub rows) may be ragged or empty;
    // every indexing below assumes the rectangular
    // invariant ArrayGrid::new enforces.
    let rectangular = |g: &ArrayGrid| {
        !g.rows.is_empty()
            && !g.rows[0].is_empty()
            && g.rows.iter().all(|r| r.len() == g.rows[0].len())
    };
    if !rectangular(row_fields)
        || !rectangular(values)
        || col_fields.is_some_and(|c| !rectangular(c))
        || filter.is_some_and(|f| !rectangular(f))
    {
        return Err("#VALUE!".into());
    }
    let height = row_fields.height();
    if values.height() != height || col_fields.is_some_and(|c| c.height() != height) {
        return Err("#VALUE!".into());
    }
    if let Some(fh) = field_headers {
        if !(0..=3).contains(&fh) {
            return Err("#VALUE!".into());
        }
    }
    let levels = row_fields.width() + col_fields.map_or(0, |c| c.width());
    let (has_headers, show_headers, generated) = match field_headers {
        Some(0) => (false, false, false),
        Some(1) => (true, false, false),
        Some(2) => (false, true, true),
        Some(3) => (true, true, false),
        _ => {
            // Automatic: first value text, second a number.
            let has = height >= 2
                && matches!(&values.rows[0][0], CellValue::Text(s) if !s.is_empty())
                && matches!(values.rows[1][0], CellValue::Number(_));
            let show = has && (levels > 1 || multiple_aggregations);
            (has, show, false)
        }
    };
    let start = usize::from(has_headers);
    if height <= start {
        return Err("#VALUE!".into());
    }
    let header_row = |grid: &ArrayGrid, generated_prefix: &str| -> Vec<String> {
        (0..grid.width())
            .map(|c| {
                if generated {
                    format!("{generated_prefix} {}", c + 1)
                } else if has_headers {
                    grid.rows[0][c].display()
                } else {
                    String::new()
                }
            })
            .collect()
    };
    let row_headers = header_row(row_fields, "Row Field");
    let col_headers = col_fields.map_or_else(Vec::new, |c| header_row(c, "Column Field"));
    let value_headers = header_row(values, "Value");

    // Filter: one entry per input row; a filter covering the
    // header row too has its first entry ignored, a filter
    // covering only data rows is used as-is.
    let keep: Vec<bool> = match filter {
        None => vec![true; height - start],
        Some(f) => {
            if f.width() != 1 {
                return Err("#VALUE!".into());
            }
            let offset = if f.height() == height {
                start
            } else if f.height() == height - start {
                0
            } else {
                return Err("#VALUE!".into());
            };
            let mut out = Vec::new();
            for r in 0..height - start {
                out.push(f.rows[r + offset][0].truthy()?);
            }
            out
        }
    };
    let mut records = Vec::new();
    for (i, r) in (start..height).enumerate() {
        if !keep[i] {
            continue;
        }
        let row_key = row_fields.rows[r].clone();
        let col_key = col_fields.map_or_else(Vec::new, |c| c.rows[r].clone());
        records.push(Record {
            row_ids: row_key.iter().map(key_id).collect(),
            col_ids: col_key.iter().map(key_id).collect(),
            row_key,
            col_key,
            values: values.rows[r].clone(),
        });
    }
    if records.is_empty() {
        return Err("#CALC!".into());
    }
    Ok(Prepared {
        records,
        row_headers,
        col_headers,
        value_headers,
        show_headers,
    })
}

/// One distinct leaf group: display key plus its
/// identity, precomputed once from the record that first
/// produced it. Sorting, subtotal runs and selection all
/// pass these ids through; rebuilding them (lowercasing
/// text keys) inside comparators or per output cell made
/// grouping quadratic with an allocation per comparison.
struct Leaf {
    key: Vec<CellValue>,
    ids: Vec<KeyId>,
}

/// Distinct leaf groups in first-seen order.
fn leaf_groups(records: &[Record], col: bool) -> Vec<Leaf> {
    let mut groups: Vec<Leaf> = Vec::new();
    let mut seen: HashSet<&[KeyId]> = HashSet::new();
    for rec in records {
        let (key, id) = if col {
            (&rec.col_key, rec.col_ids.as_slice())
        } else {
            (&rec.row_key, rec.row_ids.as_slice())
        };
        if seen.insert(id) {
            groups.push(Leaf {
                key: key.iter().map(key_display).collect(),
                ids: id.to_vec(),
            });
        }
    }
    groups
}

/// Record indices sorted by row-key identity and by
/// column-key identity. A prefix's records form one
/// contiguous range in the matching order (truncating a
/// lexicographically sorted key sequence stays sorted), so
/// selecting a group is a binary search plus a scan of the
/// smaller axis range instead of a full record scan per
/// output cell -- the old select-per-cell was quadratic in
/// distinct keys x records, with a lowercasing allocation
/// per key comparison.
struct RecordIndex {
    by_row: Vec<usize>,
    by_col: Vec<usize>,
}

fn build_index(records: &[Record]) -> RecordIndex {
    let mut by_row: Vec<usize> = (0..records.len()).collect();
    by_row.sort_by(|&a, &b| {
        records[a]
            .row_ids
            .cmp(&records[b].row_ids)
            .then_with(|| a.cmp(&b))
    });
    let mut by_col: Vec<usize> = (0..records.len()).collect();
    by_col.sort_by(|&a, &b| {
        records[a]
            .col_ids
            .cmp(&records[b].col_ids)
            .then_with(|| a.cmp(&b))
    });
    RecordIndex { by_row, by_col }
}

fn prefix_range<'a>(
    sorted: &'a [usize],
    records: &[Record],
    col: bool,
    prefix: &[KeyId],
) -> &'a [usize] {
    let ids = |i: usize| -> &[KeyId] {
        if col {
            &records[i].col_ids
        } else {
            &records[i].row_ids
        }
    };
    let plen = prefix.len();
    let trunc = |i: usize| &ids(i)[..plen.min(ids(i).len())];
    let lo = sorted.partition_point(|&i| trunc(i) < prefix);
    let hi = sorted.partition_point(|&i| trunc(i) <= prefix);
    &sorted[lo..hi]
}

/// Indices of records whose row/col key starts with the
/// given prefixes (empty prefix = all records), restored to
/// original record order so aggregation order (float sums,
/// MODE ties) is unchanged.
fn select_idx(
    records: &[Record],
    index: &RecordIndex,
    row_prefix: &[KeyId],
    col_prefix: &[KeyId],
) -> Vec<usize> {
    let row_range = prefix_range(&index.by_row, records, false, row_prefix);
    let col_range = prefix_range(&index.by_col, records, true, col_prefix);
    // Scan the smaller range and filter on the other axis:
    // a grand-total row against many column leaves (or the
    // reverse) then costs the leaf sizes, not records x
    // entries.
    let mut out: Vec<usize> = if row_range.len() <= col_range.len() {
        row_range
            .iter()
            .copied()
            .filter(|&i| records[i].col_ids.starts_with(col_prefix))
            .collect()
    } else {
        col_range
            .iter()
            .copied()
            .filter(|&i| records[i].row_ids.starts_with(row_prefix))
            .collect()
    };
    out.sort_unstable();
    out
}

fn select_refs<'a>(
    records: &'a [Record],
    index: &RecordIndex,
    row_prefix: &[KeyId],
    col_prefix: &[KeyId],
) -> Vec<&'a Record> {
    select_idx(records, index, row_prefix, col_prefix)
        .into_iter()
        .map(|i| &records[i])
        .collect()
}

/// PERCENTOF denominator for one value column over a base
/// set, computed once per distinct base instead of cloning
/// and re-summing the whole base for every output cell.
/// `Err` carries the first base error code, matching
/// `aggregate`'s propagation.
fn percent_denom(base: &[&Record], vc: usize) -> Result<f64, String> {
    let vals: Vec<CellValue> = base.iter().map(|r| r.values[vc].clone()).collect();
    Ok(numbers(&vals)?.iter().sum())
}

/// Aggregate every (value column x function) cell for a
/// record set. `percent` holds the precomputed PERCENTOF
/// denominator per value column when a PercentOf function
/// is present; other aggregators never touch the base set.
fn agg_cells(
    set: &[&Record],
    percent: Option<&[Result<f64, String>]>,
    value_cols: usize,
    funcs: &[Agg],
) -> Vec<CellValue> {
    let mut out = Vec::with_capacity(value_cols * funcs.len());
    for vc in 0..value_cols {
        let vals: Vec<CellValue> = set.iter().map(|r| r.values[vc].clone()).collect();
        for f in funcs {
            if *f == Agg::PercentOf {
                // Same precedence as `aggregate`: a value
                // error wins over a base error.
                let cell = match numbers(&vals) {
                    Err(e) => err(&e),
                    Ok(ns) => match percent.and_then(|p| p.get(vc)) {
                        Some(Err(e)) => err(e),
                        Some(Ok(denom)) if *denom != 0.0 => num(ns.iter().sum::<f64>() / denom),
                        _ => err("#DIV/0!"),
                    },
                };
                out.push(cell);
            } else {
                out.push(aggregate(*f, &vals, &[]));
            }
        }
    }
    out
}

/// Refuse an output past the spill cap from its dimensions
/// alone, before any row is materialised: each input grid
/// is individually capped, but their product (distinct row
/// keys x distinct column keys x value columns x
/// aggregators) is not, so a cap-legal PIVOTBY could
/// otherwise allocate billions of cells before
/// `ArrayGrid::new` refused it.
fn check_output(rows: usize, cols: usize) -> Result<(), String> {
    if rows.saturating_mul(cols) > MAX_SPILL_CELLS {
        return Err("#VALUE!".into());
    }
    Ok(())
}

/// Value-sort aggregate for one leaf, computed from its
/// precomputed ids. Memoisation lives in
/// `leaf_comparator` (the only caller, with one fixed
/// value column), keyed by borrowed id slice so a cache
/// hit clones nothing.
fn make_value_key<'a>(
    records: &'a [Record],
    index: &'a RecordIndex,
    func: Agg,
    col_axis: bool,
) -> impl Fn(&[KeyId], usize) -> CellValue + 'a {
    move |id: &[KeyId], vc: usize| {
        let set = if col_axis {
            select_refs(records, index, &[], id)
        } else {
            select_refs(records, index, id, &[])
        };
        let vals: Vec<CellValue> = set.iter().map(|r| r.values[vc].clone()).collect();
        // A PercentOf sort key divides by the grand total,
        // as the old select-with-empty-base did not: it
        // passed an empty base and always sorted by #DIV/0!.
        // Keep that observable behaviour rather than
        // silently changing sort order in a bounds fix.
        aggregate(func, &vals, &[])
    }
}

/// Resolve a total_depth argument against the level count.
/// Returns (depth, totals_first); depth 0 = no totals,
/// 1 = grand only, 2+ = grand plus subtotals for the first
/// `depth - 1` prefix levels.
fn resolve_depth(
    total_depth: Option<i64>,
    levels: usize,
    allow_subtotals: bool,
) -> Result<(usize, bool), String> {
    match total_depth {
        None => Ok((if levels > 1 && allow_subtotals { 2 } else { 1 }, false)),
        Some(0) => Ok((0, false)),
        Some(d) => {
            let depth = d.unsigned_abs() as usize;
            if depth > levels {
                return Err("#VALUE!".into());
            }
            let depth = if allow_subtotals { depth } else { depth.min(1) };
            Ok((depth, d < 0))
        }
    }
}

/// One output row/column entry: a leaf group, a subtotal
/// prefix, or the grand total (empty prefix). `ids` is
/// the prefix identity, carried from the leaf so
/// selection and percent-base lookups never rebuild it.
#[derive(Clone)]
struct Entry {
    prefix: Vec<CellValue>,
    ids: Vec<KeyId>,
    kind: EntryKind,
}

#[derive(Clone, Copy, PartialEq)]
enum EntryKind {
    Leaf,
    Subtotal,
    Grand,
}

/// Subtotal prefix lengths in play, outermost first.
fn sub_levels(depth: usize, levels: usize) -> std::ops::Range<usize> {
    if depth >= 2 {
        1..depth.min(levels)
    } else {
        1..1
    }
}

/// Exact number of entries `build_entries` will produce
/// for sorted leaves: leaves + grand total + one
/// subtotal per prefix run at each subtotal level.
/// Arithmetically bounded by leaves x levels, but counted
/// exactly from adjacent sorted ids (no entry, prefix or
/// id is materialised), so the output-size check refuses
/// before subtotal entries are built without refusing
/// outputs whose shared prefixes keep them inside the
/// cap.
fn entry_count(leaves: &[Leaf], depth: usize) -> usize {
    let levels = leaves.first().map_or(0, |l| l.key.len());
    let mut count = leaves.len().saturating_add(usize::from(depth >= 1));
    for lvl in sub_levels(depth, levels) {
        if leaves.is_empty() {
            break;
        }
        let runs = 1 + leaves
            .windows(2)
            .filter(|pair| pair[0].ids[..lvl] != pair[1].ids[..lvl])
            .count();
        count = count.saturating_add(runs);
    }
    count
}

/// Interleave subtotal/grand entries into sorted leaves
/// per the resolved depth.
fn build_entries(leaves: Vec<Leaf>, depth: usize, totals_first: bool) -> Vec<Entry> {
    let levels = leaves.first().map_or(0, |l| l.key.len());
    let mut out: Vec<Entry> = Vec::new();
    let grand = Entry {
        prefix: Vec::new(),
        ids: Vec::new(),
        kind: EntryKind::Grand,
    };
    if depth >= 1 && totals_first {
        out.push(grand.clone());
    }
    let sub_levels: Vec<usize> = sub_levels(depth, levels).collect();
    for (i, leaf) in leaves.iter().enumerate() {
        let prev = i.checked_sub(1).map(|j| &leaves[j]);
        if let Some(prev) = prev {
            // Close subtotal runs that end before this leaf
            // (innermost first when totals follow the group,
            // outermost first when they precede it -- the
            // opening side is handled below).
            if !totals_first {
                for &lvl in sub_levels.iter().rev() {
                    if !leaf.ids.starts_with(&prev.ids[..lvl]) {
                        out.push(Entry {
                            prefix: prev.key[..lvl].to_vec(),
                            ids: prev.ids[..lvl].to_vec(),
                            kind: EntryKind::Subtotal,
                        });
                    }
                }
            }
        }
        if totals_first {
            for &lvl in &sub_levels {
                let opening = match prev {
                    None => true,
                    Some(prev) => !leaf.ids.starts_with(&prev.ids[..lvl]),
                };
                if opening {
                    out.push(Entry {
                        prefix: leaf.key[..lvl].to_vec(),
                        ids: leaf.ids[..lvl].to_vec(),
                        kind: EntryKind::Subtotal,
                    });
                }
            }
        }
        out.push(Entry {
            prefix: leaf.key.clone(),
            ids: leaf.ids.clone(),
            kind: EntryKind::Leaf,
        });
    }
    if !totals_first {
        if let Some(prev) = leaves.last() {
            for &lvl in sub_levels.iter().rev() {
                out.push(Entry {
                    prefix: prev.key[..lvl].to_vec(),
                    ids: prev.ids[..lvl].to_vec(),
                    kind: EntryKind::Subtotal,
                });
            }
        }
        if depth >= 1 {
            out.push(grand);
        }
    }
    out
}

/// Label cells for an entry across `levels` key columns.
fn entry_label(entry: &Entry, levels: usize, subtotals_present: bool) -> Vec<CellValue> {
    let mut cells = vec![CellValue::Empty; levels];
    match entry.kind {
        EntryKind::Leaf => {
            for (i, v) in entry.prefix.iter().enumerate() {
                cells[i] = v.clone();
            }
        }
        EntryKind::Subtotal => {
            for (i, v) in entry.prefix.iter().enumerate() {
                cells[i] = if i + 1 == entry.prefix.len() {
                    CellValue::Text(format!("{} Total", v.display()))
                } else {
                    v.clone()
                };
            }
        }
        EntryKind::Grand => {
            if levels > 0 {
                cells[0] = CellValue::Text(
                    if subtotals_present || levels > 1 {
                        "Grand Total"
                    } else {
                        "Total"
                    }
                    .into(),
                );
            }
        }
    }
    cells
}

/// Validate a sort specification and turn it into a leaf
/// comparator. `value_key` aggregates a leaf (over all
/// records for that leaf on this axis) for value-column
/// sorts; it is only consulted for a scalar value index,
/// and memoised here by borrowed leaf ids: the comparator
/// asks for the same leaf's aggregate on every
/// comparison, and re-selecting/re-aggregating (or
/// rebuilding/cloning its ids) each time made
/// value-sorted grouping quadratic.
fn leaf_comparator<'a>(
    sort_order: &Option<Vec<i64>>,
    sort_is_vector: bool,
    field_cols: usize,
    value_cols: usize,
    value_key: impl Fn(&[KeyId], usize) -> CellValue + 'a,
) -> Result<Box<dyn Fn(&Leaf, &Leaf) -> std::cmp::Ordering + 'a>, String> {
    let default_cmp = |a: &Leaf, b: &Leaf| {
        for (x, y) in a.key.iter().zip(b.key.iter()) {
            let ord = cmp_value(x, y, false);
            if ord != std::cmp::Ordering::Equal {
                return ord;
            }
        }
        std::cmp::Ordering::Equal
    };
    let Some(spec) = sort_order else {
        return Ok(Box::new(default_cmp));
    };
    if spec.is_empty() || spec.iter().any(|s| *s == 0) {
        return Err("#VALUE!".into());
    }
    if sort_is_vector {
        if spec.iter().any(|s| s.unsigned_abs() as usize > field_cols) {
            return Err("#VALUE!".into());
        }
        let spec = spec.clone();
        return Ok(Box::new(move |a: &Leaf, b: &Leaf| {
            for s in &spec {
                let idx = s.unsigned_abs() as usize - 1;
                let ord = cmp_value(&a.key[idx], &b.key[idx], *s < 0);
                if ord != std::cmp::Ordering::Equal {
                    return ord;
                }
            }
            default_cmp(a, b)
        }));
    }
    if spec.len() != 1 {
        return Err("#VALUE!".into());
    }
    let s = spec[0];
    let idx = s.unsigned_abs() as usize;
    if idx > field_cols + value_cols {
        return Err("#VALUE!".into());
    }
    if idx <= field_cols {
        return Ok(Box::new(move |a: &Leaf, b: &Leaf| {
            cmp_value(&a.key[idx - 1], &b.key[idx - 1], s < 0).then_with(|| default_cmp(a, b))
        }));
    }
    let vc = idx - field_cols - 1;
    let cache: RefCell<HashMap<Vec<KeyId>, CellValue>> = RefCell::new(HashMap::new());
    Ok(Box::new(move |a: &Leaf, b: &Leaf| {
        // Hierarchy is preserved: parents stay in ascending
        // order and the value sort applies within the deepest
        // parent, so subtotal runs stay contiguous.
        let parents = a.key.len().saturating_sub(1);
        for i in 0..parents {
            let ord = cmp_value(&a.key[i], &b.key[i], false);
            if ord != std::cmp::Ordering::Equal {
                return ord;
            }
        }
        let key_of = |leaf: &Leaf| -> CellValue {
            if let Some(hit) = cache.borrow().get(leaf.ids.as_slice()) {
                return hit.clone();
            }
            let value = value_key(&leaf.ids, vc);
            cache.borrow_mut().insert(leaf.ids.clone(), value.clone());
            value
        };
        cmp_value(&key_of(a), &key_of(b), s < 0).then_with(|| default_cmp(a, b))
    }))
}

fn agg_header_labels(prep: &Prepared, funcs: &[Agg]) -> Vec<String> {
    let mut out = Vec::new();
    for (vc, vh) in prep.value_headers.iter().enumerate() {
        for f in funcs {
            out.push(if funcs.len() > 1 {
                if vh.is_empty() {
                    f.name().into()
                } else {
                    format!("{} of {vh}", f.name())
                }
            } else if vh.is_empty() {
                format!("Value {}", vc + 1)
            } else {
                vh.clone()
            });
        }
    }
    out
}

pub fn groupby(
    row_fields: &ArrayGrid,
    values: &ArrayGrid,
    funcs: &[Agg],
    opts: &GroupOptions,
) -> Result<ArrayGrid, String> {
    if funcs.is_empty() || !(0..=1).contains(&opts.field_relationship) {
        return Err("#VALUE!".into());
    }
    let prep = prepare(
        row_fields,
        None,
        values,
        opts.field_headers,
        values.width() * funcs.len() > 1,
        opts.filter.as_ref(),
    )?;
    let levels = row_fields.width();
    let (depth, totals_first) =
        resolve_depth(opts.total_depth, levels, opts.field_relationship == 0)?;
    let records = &prep.records;
    let index = build_index(records);
    let mut leaves = leaf_groups(records, false);
    let agg_cols = values.width().saturating_mul(funcs.len());
    let header_rows = usize::from(prep.show_headers || funcs.len() > 1);
    // Lower-bound output size (leaves + grand total; subtotal
    // entries only add rows) refused before sorting or
    // materialising anything.
    check_output(
        header_rows + leaves.len() + usize::from(depth >= 1),
        levels + agg_cols,
    )?;
    let cmp = leaf_comparator(
        &opts.sort_order,
        opts.sort_is_vector,
        levels,
        values.width(),
        make_value_key(records, &index, funcs[0], false),
    )?;
    leaves.sort_by(|a, b| cmp(a, b));
    // Exact entry count (subtotal runs included, bounded
    // by leaves x levels) refused before any subtotal
    // entry is materialised.
    check_output(header_rows + entry_count(&leaves, depth), levels + agg_cols)?;
    let entries = build_entries(leaves, depth, totals_first);
    // PERCENTOF in GROUPBY divides by the grand total;
    // denominator once, not per entry.
    let percent: Option<Vec<Result<f64, String>>> = if funcs.contains(&Agg::PercentOf) {
        let all: Vec<&Record> = records.iter().collect();
        Some(
            (0..values.width())
                .map(|vc| percent_denom(&all, vc))
                .collect(),
        )
    } else {
        None
    };
    let subtotals_present = entries.iter().any(|e| e.kind == EntryKind::Subtotal);
    let mut rows: Vec<Vec<CellValue>> = Vec::new();
    // Header row: shown field headers, or the function-name
    // row Excel adds for multiple aggregations.
    if prep.show_headers || funcs.len() > 1 {
        let mut header: Vec<CellValue> = prep
            .row_headers
            .iter()
            .map(|h| {
                if prep.show_headers && !h.is_empty() {
                    CellValue::Text(h.clone())
                } else {
                    CellValue::Empty
                }
            })
            .collect();
        header.extend(
            agg_header_labels(&prep, funcs)
                .into_iter()
                .map(CellValue::Text),
        );
        rows.push(header);
    }
    for entry in &entries {
        let set = select_refs(records, &index, &entry.ids, &[]);
        let mut row = entry_label(entry, levels, subtotals_present);
        row.extend(agg_cells(&set, percent.as_deref(), values.width(), funcs));
        rows.push(row);
    }
    ArrayGrid::new(rows)
}

pub fn pivotby(
    row_fields: &ArrayGrid,
    col_fields: Option<&ArrayGrid>,
    values: &ArrayGrid,
    funcs: &[Agg],
    opts: &PivotOptions,
) -> Result<ArrayGrid, String> {
    if funcs.is_empty() || !(0..=4).contains(&opts.relative_to) {
        return Err("#VALUE!".into());
    }
    // Omitted col_fields: the GROUPBY layout.
    let Some(col_fields) = col_fields else {
        return groupby(
            row_fields,
            values,
            funcs,
            &GroupOptions {
                field_headers: opts.field_headers,
                total_depth: opts.row_total_depth,
                sort_order: opts.row_sort_order.clone(),
                sort_is_vector: opts.row_sort_is_vector,
                filter: opts.filter.clone(),
                field_relationship: 0,
            },
        );
    };
    let prep = prepare(
        row_fields,
        Some(col_fields),
        values,
        opts.field_headers,
        values.width() * funcs.len() > 1,
        opts.filter.as_ref(),
    )?;
    let row_levels = row_fields.width();
    let col_levels = col_fields.width();
    let (row_depth, row_first) = resolve_depth(opts.row_total_depth, row_levels, true)?;
    let (col_depth, col_first) = resolve_depth(opts.col_total_depth, col_levels, true)?;
    let records = &prep.records;
    let index = build_index(records);
    let agg_cols = values.width().saturating_mul(funcs.len());
    let mut row_leaves = leaf_groups(records, false);
    let mut col_leaves = leaf_groups(records, true);
    let header_rows = usize::from(prep.show_headers) + 1 + usize::from(agg_cols > 1);
    // Lower-bound output size refused before sorting or
    // materialising: diagonal records make row leaves x
    // column leaves x agg_cols arbitrarily larger than any
    // single capped input grid.
    check_output(
        header_rows + row_leaves.len() + usize::from(row_depth >= 1),
        row_levels + col_leaves.len().saturating_mul(agg_cols),
    )?;
    let row_cmp = leaf_comparator(
        &opts.row_sort_order,
        opts.row_sort_is_vector,
        row_levels,
        values.width(),
        make_value_key(records, &index, funcs[0], false),
    )?;
    let col_cmp = leaf_comparator(
        &opts.col_sort_order,
        opts.col_sort_is_vector,
        col_levels,
        values.width(),
        make_value_key(records, &index, funcs[0], true),
    )?;
    row_leaves.sort_by(|a, b| row_cmp(a, b));
    col_leaves.sort_by(|a, b| col_cmp(a, b));
    // Exact entry counts on both axes (subtotal runs
    // included, each bounded by leaves x levels) refused
    // before any subtotal entry is materialised.
    check_output(
        header_rows + entry_count(&row_leaves, row_depth),
        row_levels + entry_count(&col_leaves, col_depth).saturating_mul(agg_cols),
    )?;
    let row_entries = build_entries(row_leaves, row_depth, row_first);
    let col_entries = build_entries(col_leaves, col_depth, col_first);
    let row_subtotals = row_entries.iter().any(|e| e.kind == EntryKind::Subtotal);
    // PERCENTOF denominators memoised per distinct base
    // prefix pair; other aggregators never select a base.
    // Nested maps keyed by each axis's ids so a lookup
    // borrows both slices: cloning the base key per
    // output cell made percent tables quadratic in key
    // size. Keys are cloned only on a miss (once per
    // distinct base).
    let mut percent_cache: HashMap<Vec<KeyId>, HashMap<Vec<KeyId>, Vec<Result<f64, String>>>> =
        HashMap::new();

    let mut rows: Vec<Vec<CellValue>> = Vec::new();
    // Field-header row (only when headers are shown): row
    // field names in the corner, column field / value names
    // over the body.
    if prep.show_headers {
        let mut header: Vec<CellValue> = prep
            .row_headers
            .iter()
            .map(|h| {
                if h.is_empty() {
                    CellValue::Empty
                } else {
                    CellValue::Text(h.clone())
                }
            })
            .collect();
        let mut body_label = prep.col_headers.join(" / ");
        let value_label = prep.value_headers.join(" / ");
        if !value_label.is_empty() {
            if !body_label.is_empty() {
                body_label.push_str(" / ");
            }
            body_label.push_str(&value_label);
        }
        header.push(CellValue::Text(body_label));
        header.resize(row_levels + col_entries.len() * agg_cols, CellValue::Empty);
        rows.push(header);
    }
    // Column-key header row: each column entry's label
    // repeated across its aggregation columns. Multi-level
    // column keys join with " / " in one header row.
    {
        let mut header = vec![CellValue::Empty; row_levels];
        for entry in &col_entries {
            let label = match entry.kind {
                EntryKind::Leaf => entry
                    .prefix
                    .iter()
                    .map(|v| v.display())
                    .collect::<Vec<_>>()
                    .join(" / "),
                EntryKind::Subtotal => format!(
                    "{} Total",
                    entry
                        .prefix
                        .iter()
                        .map(|v| v.display())
                        .collect::<Vec<_>>()
                        .join(" / ")
                ),
                EntryKind::Grand => {
                    if col_levels > 1 {
                        "Grand Total".into()
                    } else {
                        "Total".into()
                    }
                }
            };
            for _ in 0..agg_cols {
                header.push(CellValue::Text(label.clone()));
            }
        }
        rows.push(header);
    }
    // Aggregation header row for multiple aggregations.
    if agg_cols > 1 {
        let mut header = vec![CellValue::Empty; row_levels];
        let labels = agg_header_labels(&prep, funcs);
        for _ in &col_entries {
            header.extend(labels.iter().cloned().map(CellValue::Text));
        }
        rows.push(header);
    }
    for row_entry in &row_entries {
        let mut row = entry_label(row_entry, row_levels, row_subtotals);
        for col_entry in &col_entries {
            let set = select_refs(records, &index, &row_entry.ids, &col_entry.ids);
            if set.is_empty()
                && row_entry.kind == EntryKind::Leaf
                && col_entry.kind == EntryKind::Leaf
            {
                // An empty intersection is blank, not zero.
                row.resize(row.len() + agg_cols, CellValue::Empty);
                continue;
            }
            let percent: Option<&[Result<f64, String>]> = if funcs.contains(&Agg::PercentOf) {
                let empty: &[KeyId] = &[];
                let base: (&[KeyId], &[KeyId]) = match opts.relative_to {
                    1 => (&row_entry.ids, empty),
                    2 => (empty, empty),
                    3 => (&row_entry.ids, parent_ids(&col_entry.ids)),
                    4 => (parent_ids(&row_entry.ids), &col_entry.ids),
                    _ => (empty, &col_entry.ids),
                };
                if !percent_cache
                    .get(base.0)
                    .is_some_and(|by_col| by_col.contains_key(base.1))
                {
                    let base_set = select_refs(records, &index, base.0, base.1);
                    let denoms: Vec<Result<f64, String>> = (0..values.width())
                        .map(|vc| percent_denom(&base_set, vc))
                        .collect();
                    percent_cache
                        .entry(base.0.to_vec())
                        .or_default()
                        .insert(base.1.to_vec(), denoms);
                }
                Some(
                    percent_cache
                        .get(base.0)
                        .and_then(|by_col| by_col.get(base.1))
                        .expect("just inserted")
                        .as_slice(),
                )
            } else {
                None
            };
            row.extend(agg_cells(&set, percent, values.width(), funcs));
        }
        rows.push(row);
    }
    ArrayGrid::new(rows)
}

/// Parent ids for PERCENTOF relative_to 3/4: drop the
/// deepest level; a single-level or grand prefix's parent
/// is the grand total (empty prefix). Borrowed slice of
/// the entry's precomputed ids, never rebuilt.
fn parent_ids(ids: &[KeyId]) -> &[KeyId] {
    if ids.len() <= 1 {
        &[]
    } else {
        &ids[..ids.len() - 1]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn grid(rows: Vec<Vec<CellValue>>) -> ArrayGrid {
        ArrayGrid::new(rows).unwrap()
    }
    fn t(s: &str) -> CellValue {
        CellValue::Text(s.into())
    }
    fn n(x: f64) -> CellValue {
        CellValue::Number(x)
    }
    fn displays(g: &ArrayGrid) -> Vec<Vec<String>> {
        g.rows
            .iter()
            .map(|r| r.iter().map(|v| v.display()).collect())
            .collect()
    }
    fn sales() -> (ArrayGrid, ArrayGrid, ArrayGrid) {
        // region, product, amount
        let rows = [
            ("North", "Pen", 10.0),
            ("South", "Pen", 5.0),
            ("North", "Book", 2.0),
            ("South", "Book", 8.0),
            ("North", "Pen", 3.0),
        ];
        (
            grid(rows.iter().map(|r| vec![t(r.0)]).collect()),
            grid(rows.iter().map(|r| vec![t(r.1)]).collect()),
            grid(rows.iter().map(|r| vec![n(r.2)]).collect()),
        )
    }

    #[test]
    fn groupby_default_sorts_and_totals() {
        let (region, _, amount) = sales();
        let out = groupby(&region, &amount, &[Agg::Sum], &GroupOptions::default()).unwrap();
        assert_eq!(
            displays(&out),
            vec![
                vec!["North", "15"],
                vec!["South", "13"],
                vec!["Total", "28"],
            ]
        );
    }

    #[test]
    fn groupby_headers_modes() {
        let fields = grid(vec![vec![t("Region")], vec![t("North")], vec![t("South")]]);
        let values = grid(vec![vec![t("Amount")], vec![n(4.0)], vec![n(6.0)]]);
        // Automatic: header consumed, not shown (one level).
        let out = groupby(&fields, &values, &[Agg::Sum], &GroupOptions::default()).unwrap();
        assert_eq!(displays(&out)[0], vec!["North", "4"]);
        // 3: shown.
        let opts = GroupOptions {
            field_headers: Some(3),
            total_depth: Some(0),
            ..Default::default()
        };
        let out = groupby(&fields, &values, &[Agg::Sum], &opts).unwrap();
        assert_eq!(displays(&out)[0], vec!["Region", "Amount"]);
        // 0: header text is data, its sum is 0.
        let opts = GroupOptions {
            field_headers: Some(0),
            total_depth: Some(0),
            ..Default::default()
        };
        let out = groupby(&fields, &values, &[Agg::Sum], &opts).unwrap();
        assert!(displays(&out).contains(&vec!["Region".into(), "0".into()]));
        // 2: generated labels.
        let (region, _, amount) = sales();
        let opts = GroupOptions {
            field_headers: Some(2),
            total_depth: Some(0),
            ..Default::default()
        };
        let out = groupby(&region, &amount, &[Agg::Sum], &opts).unwrap();
        assert_eq!(displays(&out)[0], vec!["Row Field 1", "Value 1"]);
    }

    #[test]
    fn groupby_subtotals_and_top_totals() {
        let fields = grid(vec![
            vec![t("North"), t("Pen")],
            vec![t("North"), t("Book")],
            vec![t("South"), t("Pen")],
        ]);
        let values = grid(vec![vec![n(10.0)], vec![n(2.0)], vec![n(5.0)]]);
        let opts = GroupOptions {
            field_headers: Some(0),
            total_depth: Some(2),
            ..Default::default()
        };
        let out = groupby(&fields, &values, &[Agg::Sum], &opts).unwrap();
        assert_eq!(
            displays(&out),
            vec![
                vec!["North", "Book", "2"],
                vec!["North", "Pen", "10"],
                vec!["North Total", "", "12"],
                vec!["South", "Pen", "5"],
                vec!["South Total", "", "5"],
                vec!["Grand Total", "", "17"],
            ]
        );
        // Negative depth: grand and subtotals first.
        let opts = GroupOptions {
            total_depth: Some(-2),
            ..opts
        };
        let out = groupby(&fields, &values, &[Agg::Sum], &opts).unwrap();
        let d = displays(&out);
        assert_eq!(d[0][0], "Grand Total");
        assert_eq!(d[1][0], "North Total");
        // Depth past the level count refuses.
        let opts = GroupOptions {
            total_depth: Some(3),
            ..opts
        };
        assert_eq!(
            groupby(&fields, &values, &[Agg::Sum], &opts).unwrap_err(),
            "#VALUE!"
        );
    }

    #[test]
    fn groupby_sort_filter_and_multiple_functions() {
        let (region, _, amount) = sales();
        // Sort descending by the value column (index 2).
        let opts = GroupOptions {
            field_headers: Some(0),
            total_depth: Some(0),
            sort_order: Some(vec![-2]),
            ..Default::default()
        };
        let out = groupby(&region, &amount, &[Agg::Sum], &opts).unwrap();
        assert_eq!(displays(&out)[0], vec!["North", "15"]);
        let opts = GroupOptions {
            sort_order: Some(vec![2]),
            ..opts.clone()
        };
        let out = groupby(&region, &amount, &[Agg::Sum], &opts).unwrap();
        assert_eq!(displays(&out)[0], vec!["South", "13"]);
        // Filter keeps Pen rows only (first three records are
        // Pen, Book... use an explicit mask).
        let opts = GroupOptions {
            field_headers: Some(0),
            total_depth: Some(0),
            filter: Some(grid(vec![
                vec![CellValue::Bool(true)],
                vec![CellValue::Bool(false)],
                vec![CellValue::Bool(true)],
                vec![CellValue::Bool(false)],
                vec![CellValue::Bool(true)],
            ])),
            ..Default::default()
        };
        let out = groupby(&region, &amount, &[Agg::Sum], &opts).unwrap();
        assert_eq!(displays(&out), vec![vec!["North", "15"]]);
        // Multiple aggregations gain a function header row.
        let opts = GroupOptions {
            field_headers: Some(0),
            total_depth: Some(0),
            ..Default::default()
        };
        let out = groupby(
            &region,
            &amount,
            &[Agg::Sum, Agg::Average, Agg::Count],
            &opts,
        )
        .unwrap();
        let d = displays(&out);
        assert_eq!(d[0], vec!["", "SUM", "AVERAGE", "COUNT"]);
        assert_eq!(d[1], vec!["North", "15", "5", "3"]);
        // PERCENTOF divides by the grand total.
        let out = groupby(&region, &amount, &[Agg::PercentOf], &opts).unwrap();
        assert_eq!(displays(&out)[0][1], "0.5357142857");
    }

    #[test]
    fn pivotby_cross_tab_with_totals_and_blank_intersection() {
        let (region, product, amount) = sales();
        let out = pivotby(
            &region,
            Some(&product),
            &amount,
            &[Agg::Sum],
            &PivotOptions {
                field_headers: Some(0),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(
            displays(&out),
            vec![
                vec!["", "Book", "Pen", "Total"],
                vec!["North", "2", "13", "15"],
                vec!["South", "8", "5", "13"],
                vec!["Total", "10", "18", "28"],
            ]
        );
        // No totals, descending column sort by value.
        let out = pivotby(
            &region,
            Some(&product),
            &amount,
            &[Agg::Sum],
            &PivotOptions {
                field_headers: Some(0),
                row_total_depth: Some(0),
                col_total_depth: Some(0),
                col_sort_order: Some(vec![-2]),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(displays(&out)[0], vec!["", "Pen", "Book"]);
        // Empty intersection is blank.
        let fields = grid(vec![vec![t("A")], vec![t("B")]]);
        let cols = grid(vec![vec![t("X")], vec![t("Y")]]);
        let vals = grid(vec![vec![n(1.0)], vec![n(2.0)]]);
        let out = pivotby(
            &fields,
            Some(&cols),
            &vals,
            &[Agg::Sum],
            &PivotOptions {
                field_headers: Some(0),
                row_total_depth: Some(0),
                col_total_depth: Some(0),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(
            displays(&out),
            vec![vec!["", "X", "Y"], vec!["A", "1", ""], vec!["B", "", "2"],]
        );
    }

    #[test]
    fn pivotby_percentof_relative_to() {
        let (region, product, amount) = sales();
        let base = PivotOptions {
            field_headers: Some(0),
            row_total_depth: Some(0),
            col_total_depth: Some(0),
            ..Default::default()
        };
        // 0: column totals -- North/Book is 2 of Book's 10.
        let out = pivotby(&region, Some(&product), &amount, &[Agg::PercentOf], &base).unwrap();
        assert_eq!(displays(&out)[1], vec!["North", "0.2", "0.7222222222"]);
        // 2: grand total -- North/Book is 2 of 28.
        let opts = PivotOptions {
            relative_to: 2,
            ..base
        };
        let out = pivotby(&region, Some(&product), &amount, &[Agg::PercentOf], &opts).unwrap();
        assert_eq!(displays(&out)[1][1], "0.0714285714");
    }

    #[test]
    fn aggregator_edge_semantics() {
        let vals = vec![n(3.0), t("x"), CellValue::Empty, n(1.0), n(3.0)];
        assert_eq!(aggregate(Agg::Sum, &vals, &[]), n(7.0));
        assert_eq!(aggregate(Agg::Count, &vals, &[]), n(3.0));
        assert_eq!(aggregate(Agg::CountA, &vals, &[]), n(4.0));
        assert_eq!(aggregate(Agg::Median, &vals, &[]), n(3.0));
        assert_eq!(aggregate(Agg::ModeSngl, &vals, &[]), n(3.0));
        assert_eq!(aggregate(Agg::Max, &[t("x")], &[]), n(0.0));
        assert_eq!(aggregate(Agg::Average, &[t("x")], &[]), err("#DIV/0!"));
        assert_eq!(
            aggregate(Agg::ModeSngl, &[n(1.0), n(2.0)], &[]),
            err("#N/A")
        );
        // Errors propagate except through COUNT/COUNTA.
        let with_err = vec![n(1.0), err("#DIV/0!")];
        assert_eq!(aggregate(Agg::Sum, &with_err, &[]), err("#DIV/0!"));
        assert_eq!(aggregate(Agg::Count, &with_err, &[]), n(1.0));
        assert_eq!(aggregate(Agg::CountA, &with_err, &[]), n(2.0));
        assert_eq!(percent_of(&[n(1.0)], &[n(4.0)]), n(0.25));
        assert_eq!(percent_of(&[n(1.0)], &[n(0.0)]), err("#DIV/0!"));
    }

    #[test]
    fn mode_sngl_counting_keeps_ties_zero_sign_and_nan() {
        // Pinning for the one-pass count: ties keep the first
        // encountered value, -0.0 and 0.0 are one value (first
        // spelling returned), and NaN never counts.
        assert_eq!(
            aggregate(Agg::ModeSngl, &[n(2.0), n(1.0), n(1.0), n(2.0)], &[]),
            n(2.0),
            "tie keeps first encountered"
        );
        match aggregate(Agg::ModeSngl, &[n(-0.0), n(0.0), n(1.0)], &[]) {
            CellValue::Number(v) => {
                assert_eq!(v, 0.0);
                assert!(v.is_sign_negative(), "first spelling -0.0 kept");
            }
            other => panic!("expected number, got {other:?}"),
        }
        assert_eq!(
            aggregate(
                Agg::ModeSngl,
                &[n(f64::NAN), n(f64::NAN), n(5.0), n(5.0)],
                &[]
            ),
            n(5.0)
        );
        assert_eq!(
            aggregate(Agg::ModeSngl, &[n(f64::NAN), n(f64::NAN)], &[]),
            err("#N/A")
        );
    }

    #[test]
    fn mismatched_heights_and_bad_options_refuse() {
        let (region, _, amount) = sales();
        let short = grid(vec![vec![n(1.0)]]);
        assert_eq!(
            groupby(&region, &short, &[Agg::Sum], &GroupOptions::default()).unwrap_err(),
            "#VALUE!"
        );
        let opts = GroupOptions {
            field_headers: Some(9),
            ..Default::default()
        };
        assert_eq!(
            groupby(&region, &amount, &[Agg::Sum], &opts).unwrap_err(),
            "#VALUE!"
        );
        let opts = GroupOptions {
            sort_order: Some(vec![7]),
            ..Default::default()
        };
        assert_eq!(
            groupby(&region, &amount, &[Agg::Sum], &opts).unwrap_err(),
            "#VALUE!"
        );
    }

    #[test]
    fn chief2211_pivotby_product_refuses_before_materialising() {
        // Diagonal records: 1,000 row keys x 1,000 column
        // keys, values 1,000x100, 32 aggregators. Every input
        // grid is cap-legal; the output product is billions
        // of cells and must refuse from dimensions alone.
        let rows = grid((0..1000).map(|i| vec![n(i as f64)]).collect());
        let cols = grid((0..1000).map(|i| vec![n(i as f64)]).collect());
        let values = grid(
            (0..1000)
                .map(|_| (0..100).map(|_| n(1.0)).collect())
                .collect(),
        );
        let funcs = vec![Agg::Sum; 32];
        assert_eq!(
            pivotby(
                &rows,
                Some(&cols),
                &values,
                &funcs,
                &PivotOptions::default()
            )
            .unwrap_err(),
            "#VALUE!"
        );
        // GROUPBY with 50k distinct keys: output rows alone
        // pass the spill cap, refused before per-entry scans.
        let rows = grid((0..50_000).map(|i| vec![n(i as f64)]).collect());
        let values = grid((0..50_000).map(|_| vec![n(1.0)]).collect());
        assert_eq!(
            groupby(&rows, &values, &[Agg::Sum], &GroupOptions::default()).unwrap_err(),
            "#VALUE!"
        );
        // Value-sorted GROUPBY still orders by aggregate.
        let rows = grid(vec![vec![t("a")], vec![t("b")], vec![t("a")], vec![t("b")]]);
        let values = grid(vec![
            vec![n(1.0)],
            vec![n(10.0)],
            vec![n(1.0)],
            vec![n(10.0)],
        ]);
        let opts = GroupOptions {
            sort_order: Some(vec![-2]),
            total_depth: Some(0),
            ..Default::default()
        };
        let out = groupby(&rows, &values, &[Agg::Sum], &opts).unwrap();
        assert_eq!(displays(&out)[0][0], "b");
    }

    #[test]
    fn remy_2532_exact_subtotal_count_and_parent_percent_bases() {
        // 24,000 leaves sharing both subtotal prefixes:
        // exact entries are leaves + 2 subtotals + grand
        // (24,003 rows x 4 cols, inside the spill cap),
        // even though the leaves x levels upper bound
        // would refuse. The exact count is checked before
        // entries are built, without over-refusing.
        let fields = grid(
            (0..24_000)
                .map(|i| vec![t("A"), t("B"), n(i as f64)])
                .collect(),
        );
        let values = grid((0..24_000).map(|_| vec![n(1.0)]).collect());
        let opts = GroupOptions {
            field_headers: Some(0),
            total_depth: Some(3),
            ..Default::default()
        };
        let out = groupby(&fields, &values, &[Agg::Sum], &opts).unwrap();
        assert_eq!(out.height(), 24_003);
        let d = displays(&out);
        assert_eq!(d[24_000], vec!["A", "B Total", "", "24000"]);
        assert_eq!(d[24_001], vec!["A Total", "", "", "24000"]);
        assert_eq!(d[24_002], vec!["Grand Total", "", "", "24000"]);

        // PERCENTOF parent bases (relative_to 3/4) over
        // multi-level keys, via borrowed parent id slices.
        let rows = grid(vec![
            vec![t("North"), t("Pen")],
            vec![t("North"), t("Book")],
            vec![t("South"), t("Pen")],
            vec![t("North"), t("Pen")],
        ]);
        let cols = grid(vec![
            vec![t("2025"), t("Q1")],
            vec![t("2025"), t("Q2")],
            vec![t("2025"), t("Q1")],
            vec![t("2025"), t("Q2")],
        ]);
        let vals = grid(vec![
            vec![n(10.0)],
            vec![n(30.0)],
            vec![n(20.0)],
            vec![n(10.0)],
        ]);
        let base = PivotOptions {
            field_headers: Some(0),
            row_total_depth: Some(0),
            col_total_depth: Some(0),
            ..Default::default()
        };
        // 3: parent column (2025) within the row leaf:
        // North/Pen Q1 is 10 of North/Pen's 2025 total 20.
        let opts = PivotOptions {
            relative_to: 3,
            ..base.clone()
        };
        let out = pivotby(&rows, Some(&cols), &vals, &[Agg::PercentOf], &opts).unwrap();
        assert_eq!(displays(&out)[2], vec!["North", "Pen", "0.5", "0.5"]);
        // 4: parent row (North) within the column leaf:
        // North/Book Q2 is 30 of North Q2's 40.
        let opts = PivotOptions {
            relative_to: 4,
            ..base
        };
        let out = pivotby(&rows, Some(&cols), &vals, &[Agg::PercentOf], &opts).unwrap();
        assert_eq!(displays(&out)[1], vec!["North", "Book", "", "0.75"]);
        assert_eq!(displays(&out)[2], vec!["North", "Pen", "1", "0.25"]);
    }
}
