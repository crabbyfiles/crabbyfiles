//! Details-view columns: which columns the list view shows, in
//! what order, and how wide each one is.
//!
//! Explorer lets the user choose details columns, drag their
//! separators to resize, and remembers the arrangement per
//! folder. This module is the model behind that chrome:
//!
//! - [`DetailColumn`] — the available columns. Name is always
//!   present and first (it carries the icon and the rename
//!   field); the rest can be shown or hidden.
//! - [`ColumnLayout`] — the visible columns in display order
//!   with a stored width each. Name's stored width is its
//!   minimum; at layout time Name flexes to absorb leftover
//!   space (or gives space back first when the pane narrows),
//!   so the row always fills the pane exactly and no column
//!   runs under the header pill.
//! - Serialization for the per-folder view sidecar
//!   (`name:420,type:140,size:96,modified:150`), tolerant of
//!   unknown columns and hostile widths on parse.
//!
//! Geometry is computed here (not in the app) so the header
//! labels, row cells, sort click zones, and resize separators
//! all read the same spans and cannot drift apart. RTL mirrors
//! the spans; the logical order stays Name-first.

use crate::entry::SortKey;

/// One details column the list view can show.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DetailColumn {
    Name,
    Type,
    Size,
    Modified,
    Extension,
    Rating,
    Tags,
}

impl DetailColumn {
    /// Every column, in canonical display order.
    pub const ALL: [DetailColumn; 7] = [
        DetailColumn::Name,
        DetailColumn::Type,
        DetailColumn::Size,
        DetailColumn::Modified,
        DetailColumn::Extension,
        DetailColumn::Rating,
        DetailColumn::Tags,
    ];

    /// Stable id used in serialization and menu actions.
    pub fn id(self) -> &'static str {
        match self {
            DetailColumn::Name => "name",
            DetailColumn::Type => "type",
            DetailColumn::Size => "size",
            DetailColumn::Modified => "modified",
            DetailColumn::Extension => "extension",
            DetailColumn::Rating => "rating",
            DetailColumn::Tags => "tags",
        }
    }

    pub fn from_id(id: &str) -> Option<DetailColumn> {
        // ASCII-insensitive compare in place: the ids are
        // lowercase ASCII, so this is exactly the old
        // `id() == trim().to_ascii_lowercase()` without
        // allocating a folded copy per column probed.
        let id = id.trim();
        DetailColumn::ALL
            .into_iter()
            .find(|c| c.id().eq_ignore_ascii_case(id))
    }

    /// Canonical position in [`DetailColumn::ALL`].
    fn ordinal(self) -> usize {
        match self {
            DetailColumn::Name => 0,
            DetailColumn::Type => 1,
            DetailColumn::Size => 2,
            DetailColumn::Modified => 3,
            DetailColumn::Extension => 4,
            DetailColumn::Rating => 5,
            DetailColumn::Tags => 6,
        }
    }

    /// Width a column gets when first shown (Name: its minimum
    /// before flexing). Sized to the current fixed geometry so
    /// the default layout looks like the pre-columns list.
    pub fn default_width(self) -> u16 {
        match self {
            DetailColumn::Name => 300,
            DetailColumn::Type => 150,
            DetailColumn::Size => 96,
            DetailColumn::Modified => 150,
            DetailColumn::Extension => 96,
            DetailColumn::Rating => 96,
            DetailColumn::Tags => 160,
        }
    }

    /// Narrowest a column may be dragged or shrunk to.
    pub fn min_width(self) -> u16 {
        match self {
            DetailColumn::Name => 160,
            DetailColumn::Type => 72,
            DetailColumn::Size => 64,
            DetailColumn::Modified => 96,
            DetailColumn::Extension => 64,
            DetailColumn::Rating => 64,
            DetailColumn::Tags => 80,
        }
    }

    /// Widest a stored width may be (hostile-sidecar cap).
    pub const MAX_WIDTH: u16 = 900;

    /// The sort key a header click on this column promotes, or
    /// `None` for display-only columns (rating/tags live in the
    /// sidecar library, not on the entry, so the entry sorter
    /// cannot order by them honestly).
    pub fn sort_key(self) -> Option<SortKey> {
        match self {
            DetailColumn::Name => Some(SortKey::Name),
            DetailColumn::Type => Some(SortKey::Type),
            DetailColumn::Size => Some(SortKey::Size),
            DetailColumn::Modified => Some(SortKey::Modified),
            DetailColumn::Extension => Some(SortKey::Extension),
            DetailColumn::Rating | DetailColumn::Tags => None,
        }
    }

    /// Size values read better right-aligned in their span.
    pub fn right_aligned(self) -> bool {
        matches!(self, DetailColumn::Size)
    }
}

/// The visible details columns in display order, each with a
/// stored width in pixels. Invariants (enforced by every
/// constructor/mutator): Name is present and first, no column
/// repeats, widths are within `[min_width, MAX_WIDTH]`, and
/// the order is canonical ([`DetailColumn::ALL`] order) so a
/// re-shown column lands where users expect it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ColumnLayout {
    columns: Vec<(DetailColumn, u16)>,
}

impl Default for ColumnLayout {
    fn default() -> Self {
        ColumnLayout {
            columns: [
                DetailColumn::Name,
                DetailColumn::Type,
                DetailColumn::Size,
                DetailColumn::Modified,
            ]
            .into_iter()
            .map(|c| (c, c.default_width()))
            .collect(),
        }
    }
}

impl ColumnLayout {
    pub fn new() -> Self {
        Self::default()
    }

    /// Visible columns in display order, with stored widths.
    pub fn columns(&self) -> &[(DetailColumn, u16)] {
        &self.columns
    }

    pub fn is_visible(&self, column: DetailColumn) -> bool {
        self.columns.iter().any(|(c, _)| *c == column)
    }

    pub fn width(&self, column: DetailColumn) -> Option<u16> {
        self.columns
            .iter()
            .find(|(c, _)| *c == column)
            .map(|(_, w)| *w)
    }

    /// Show or hide a column. Name cannot be hidden (returns
    /// false, layout unchanged). A newly shown column takes
    /// its canonical position and default width; hiding keeps
    /// no memory of a custom width, matching Explorer's
    /// choose-columns behavior closely enough and keeping the
    /// sidecar small.
    pub fn set_visible(&mut self, column: DetailColumn, visible: bool) -> bool {
        if column == DetailColumn::Name {
            return false;
        }
        if visible == self.is_visible(column) {
            return false;
        }
        if visible {
            let pos = self
                .columns
                .iter()
                .position(|(c, _)| c.ordinal() > column.ordinal())
                .unwrap_or(self.columns.len());
            self.columns.insert(pos, (column, column.default_width()));
        } else {
            self.columns.retain(|(c, _)| *c != column);
        }
        true
    }

    pub fn toggle(&mut self, column: DetailColumn) -> bool {
        let now = self.is_visible(column);
        self.set_visible(column, !now)
    }

    /// Store a dragged width, clamped to the column's range.
    /// Returns the width actually stored, or `None` when the
    /// column is not visible.
    pub fn set_width(&mut self, column: DetailColumn, width: u16) -> Option<u16> {
        let clamped = width.clamp(column.min_width(), DetailColumn::MAX_WIDTH);
        for (c, w) in &mut self.columns {
            if *c == column {
                *w = clamped;
                return Some(clamped);
            }
        }
        None
    }

    /// Back to the default four columns at default widths.
    pub fn reset(&mut self) {
        *self = Self::default();
    }

    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }

    /// `name:300,type:150,size:96,modified:150` for the
    /// per-folder sidecar.
    pub fn serialize(&self) -> String {
        use std::fmt::Write as _;
        let mut out = String::with_capacity(self.columns.len() * 12);
        for (i, (c, w)) in self.columns.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            // Writing to a String cannot fail.
            let _ = write!(out, "{}:{}", c.id(), w);
        }
        out
    }

    /// Parse a serialized layout. Tolerant: unknown columns,
    /// duplicates, and malformed widths are skipped/clamped;
    /// Name is forced present and first; an empty or wholly
    /// invalid string yields the default layout. The result is
    /// re-ordered canonically.
    pub fn parse(text: &str) -> ColumnLayout {
        let mut found: Vec<(DetailColumn, u16)> = Vec::new();
        for token in text.split([',', ';']) {
            // Once every column is present, later tokens can
            // only be duplicates/unknowns (first width wins),
            // so a hostile sidecar cannot make parse scan an
            // unbounded token tail for no effect.
            if found.len() == DetailColumn::ALL.len() {
                break;
            }
            let token = token.trim();
            if token.is_empty() {
                continue;
            }
            let (id, width) = match token.split_once(':') {
                Some((id, w)) => (id, w.trim().parse::<u32>().ok()),
                None => (token, None),
            };
            let Some(column) = DetailColumn::from_id(id) else {
                continue;
            };
            if found.iter().any(|(c, _)| *c == column) {
                continue;
            }
            let width = width
                .map(|w| w.min(DetailColumn::MAX_WIDTH as u32) as u16)
                .unwrap_or_else(|| column.default_width())
                .clamp(column.min_width(), DetailColumn::MAX_WIDTH);
            found.push((column, width));
        }
        if found.is_empty() {
            return Self::default();
        }
        if !found.iter().any(|(c, _)| *c == DetailColumn::Name) {
            found.push((DetailColumn::Name, DetailColumn::Name.default_width()));
        }
        found.sort_by_key(|(c, _)| c.ordinal());
        ColumnLayout { columns: found }
    }

    /// Pixel spans for the visible columns inside
    /// `[list_x, right)`, in display order. `reserve_end` is
    /// space kept clear at the trailing edge (the header's
    /// Hidden pill in LTR; mirrored in RTL). Name flexes:
    /// leftover space widens it, a narrow pane shrinks it to
    /// its minimum first and only then compresses the other
    /// columns proportionally toward their minimums. Spans are
    /// contiguous and never overlap; in RTL they are mirrored
    /// so Name sits at the right.
    pub fn spans(&self, list_x: f32, right: f32, reserve_end: f32, rtl: bool) -> Vec<ColumnSpan> {
        let avail = (right - list_x - reserve_end).max(0.0);
        let mut widths: Vec<f32> = self.columns.iter().map(|(_, w)| *w as f32).collect();
        let fixed: f32 = widths[1..].iter().sum();
        if fixed + widths[0] <= avail {
            // Name absorbs the leftover.
            widths[0] = (avail - fixed).max(widths[0]);
        } else if avail
            < widths[0]
                + self.columns[1..]
                    .iter()
                    .map(|(c, _)| c.min_width() as f32)
                    .sum::<f32>()
        {
            // Stored Name plus the other minimums cannot fit:
            // Name falls toward its own minimum first and the
            // rest sit at their minimums, so no trailing column
            // clips to zero width while Name hogs its stored
            // width. Only below name_min + other minimums do
            // trailing columns clip in the span walk.
            let other_mins: f32 = self.columns[1..]
                .iter()
                .map(|(c, _)| c.min_width() as f32)
                .sum();
            widths[0] = (avail - other_mins).clamp(self.columns[0].0.min_width() as f32, widths[0]);
            for (i, (column, _)) in self.columns.iter().enumerate().skip(1) {
                widths[i] = column.min_width() as f32;
            }
        } else {
            // Name keeps its stored width; the rest compress
            // proportionally toward their minimums.
            let name_floor = widths[0].min(avail);
            widths[0] = (avail - fixed).max(name_floor);
            let over = widths.iter().sum::<f32>() - avail;
            if over > 0.0 && fixed > 0.0 {
                // Compress the rest proportionally, floored at
                // each column's minimum; any remainder clips
                // the trailing columns via the span walk below.
                let scale = ((fixed - over) / fixed).clamp(0.0, 1.0);
                for (i, (column, _)) in self.columns.iter().enumerate().skip(1) {
                    widths[i] = (widths[i] * scale).max(column.min_width() as f32);
                }
            }
        }
        let mut spans = Vec::with_capacity(self.columns.len());
        let mut x = list_x;
        for (i, (column, _)) in self.columns.iter().enumerate() {
            let w = widths[i].min((right - reserve_end - x).max(0.0));
            spans.push(ColumnSpan {
                column: *column,
                x,
                width: w,
            });
            x += w;
        }
        if rtl {
            // Mirror inside [list_x, right): logical order is
            // preserved, physical positions flip.
            for span in &mut spans {
                span.x = list_x + (right - list_x) - (span.x - list_x) - span.width;
            }
        }
        spans
    }

    /// The column whose span contains `x` (sort click zones),
    /// using the same geometry as [`Self::spans`].
    pub fn column_at(
        &self,
        x: f32,
        list_x: f32,
        right: f32,
        reserve_end: f32,
        rtl: bool,
    ) -> Option<DetailColumn> {
        self.spans(list_x, right, reserve_end, rtl)
            .into_iter()
            .find(|s| x >= s.x && x < s.x + s.width)
            .map(|s| s.column)
    }

    /// The resize separator near `x`, if any: the column whose
    /// trailing edge (leading edge in RTL) is within `slop`
    /// pixels. The last column has no separator (its trailing
    /// edge is the pane edge / pill reserve).
    pub fn separator_at(
        &self,
        x: f32,
        list_x: f32,
        right: f32,
        reserve_end: f32,
        rtl: bool,
        slop: f32,
    ) -> Option<DetailColumn> {
        let spans = self.spans(list_x, right, reserve_end, rtl);
        for (i, span) in spans.iter().enumerate() {
            if i + 1 == spans.len() {
                break;
            }
            let edge = if rtl { span.x } else { span.x + span.width };
            if (x - edge).abs() <= slop {
                return Some(span.column);
            }
        }
        None
    }
}

/// One column's pixel span in the list header/rows.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ColumnSpan {
    pub column: DetailColumn,
    pub x: f32,
    pub width: f32,
}

impl ColumnSpan {
    pub fn right(&self) -> f32 {
        self.x + self.width
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_layout_is_the_classic_four() {
        let layout = ColumnLayout::default();
        let ids: Vec<&str> = layout.columns().iter().map(|(c, _)| c.id()).collect();
        assert_eq!(ids, ["name", "type", "size", "modified"]);
        assert!(layout.is_default());
        assert_eq!(layout.serialize(), "name:300,type:150,size:96,modified:150");
        assert_eq!(ColumnLayout::parse(&layout.serialize()), layout);
    }

    #[test]
    fn toggle_keeps_canonical_order_and_name() {
        let mut layout = ColumnLayout::default();
        assert!(!layout.toggle(DetailColumn::Name), "name cannot hide");
        assert!(layout.is_visible(DetailColumn::Name));
        assert!(layout.toggle(DetailColumn::Tags));
        assert!(layout.toggle(DetailColumn::Extension));
        let ids: Vec<&str> = layout.columns().iter().map(|(c, _)| c.id()).collect();
        assert_eq!(
            ids,
            ["name", "type", "size", "modified", "extension", "tags"]
        );
        assert!(layout.toggle(DetailColumn::Type));
        assert!(!layout.is_visible(DetailColumn::Type));
        assert!(!layout.set_visible(DetailColumn::Type, false), "no-op");
        layout.reset();
        assert!(layout.is_default());
    }

    #[test]
    fn parse_is_tolerant_and_hostile_safe() {
        assert_eq!(ColumnLayout::parse(""), ColumnLayout::default());
        assert_eq!(
            ColumnLayout::parse("bogus:10,also-bogus"),
            ColumnLayout::default()
        );
        let layout = ColumnLayout::parse("size:99999,tags,name:10,size:50,rating:abc");
        let ids: Vec<&str> = layout.columns().iter().map(|(c, _)| c.id()).collect();
        assert_eq!(ids, ["name", "size", "rating", "tags"]);
        assert_eq!(
            layout.width(DetailColumn::Size),
            Some(DetailColumn::MAX_WIDTH)
        );
        assert_eq!(
            layout.width(DetailColumn::Name),
            Some(DetailColumn::Name.min_width())
        );
        assert_eq!(
            layout.width(DetailColumn::Rating),
            Some(DetailColumn::Rating.default_width())
        );
        // Name forced in when missing.
        let layout = ColumnLayout::parse("size:96");
        assert_eq!(layout.columns()[0].0, DetailColumn::Name);
    }

    #[test]
    fn set_width_clamps() {
        let mut layout = ColumnLayout::default();
        assert_eq!(layout.set_width(DetailColumn::Size, 10), Some(64));
        assert_eq!(layout.set_width(DetailColumn::Size, 5000), Some(900));
        assert_eq!(layout.set_width(DetailColumn::Tags, 200), None);
    }

    #[test]
    fn spans_fill_pane_and_name_flexes() {
        let layout = ColumnLayout::default();
        let spans = layout.spans(240.0, 1240.0, 116.0, false);
        assert_eq!(spans.len(), 4);
        // Contiguous, filling up to the pill reserve.
        for pair in spans.windows(2) {
            assert_eq!(pair[0].right(), pair[1].x);
        }
        assert_eq!(spans.last().unwrap().right(), 1240.0 - 116.0);
        // Fixed columns keep stored widths; Name took the rest.
        assert_eq!(spans[1].width, 150.0);
        assert_eq!(spans[2].width, 96.0);
        assert_eq!(spans[3].width, 150.0);
        assert!(spans[0].width > 300.0);
        // Narrow pane: Name shrinks first, then others compress,
        // spans still fit inside the pane.
        let spans = layout.spans(240.0, 760.0, 116.0, false);
        assert!(spans.last().unwrap().right() <= 760.0 - 116.0 + 0.01);
        assert!(spans[0].width >= DetailColumn::Name.min_width() as f32 - 0.01);
        // avail (404) fits name_min + other minimums (392), so
        // Name shrinks and no column clips below its minimum;
        // the spans exactly fill to the reserve.
        for span in &spans {
            assert!(
                span.width >= span.column.min_width() as f32 - 0.01,
                "{:?} width {} below minimum",
                span.column,
                span.width
            );
        }
        assert_eq!(spans.last().unwrap().right(), 760.0 - 116.0);
        for pair in spans.windows(2) {
            assert!(pair[0].right() <= pair[1].x + 0.01);
        }
    }

    #[test]
    fn spans_rtl_mirror_and_hit_tests() {
        let layout = ColumnLayout::default();
        let spans = layout.spans(240.0, 1240.0, 116.0, true);
        let name = spans
            .iter()
            .find(|s| s.column == DetailColumn::Name)
            .unwrap();
        let modified = spans
            .iter()
            .find(|s| s.column == DetailColumn::Modified)
            .unwrap();
        assert!(name.x > modified.x, "name at the right in RTL");
        assert_eq!(
            layout.column_at(name.x + 4.0, 240.0, 1240.0, 116.0, true),
            Some(DetailColumn::Name)
        );
        assert_eq!(
            layout.column_at(modified.x + 4.0, 240.0, 1240.0, 116.0, true),
            Some(DetailColumn::Modified)
        );
        // LTR hit tests + separators.
        let spans = layout.spans(240.0, 1240.0, 116.0, false);
        assert_eq!(
            layout.column_at(spans[2].x + 4.0, 240.0, 1240.0, 116.0, false),
            Some(DetailColumn::Size)
        );
        assert_eq!(
            layout.separator_at(spans[0].right(), 240.0, 1240.0, 116.0, false, 4.0),
            Some(DetailColumn::Name)
        );
        assert_eq!(
            layout.separator_at(spans[0].x + 40.0, 240.0, 1240.0, 116.0, false, 4.0),
            None
        );
        assert_eq!(
            layout.separator_at(spans[3].right(), 240.0, 1240.0, 116.0, false, 4.0),
            None,
            "last column has no separator"
        );
    }

    #[test]
    fn sort_keys_for_columns() {
        assert_eq!(DetailColumn::Extension.sort_key(), Some(SortKey::Extension));
        assert_eq!(DetailColumn::Rating.sort_key(), None);
        assert_eq!(DetailColumn::Tags.sort_key(), None);
    }
}

#[cfg(test)]
mod chief1611_tests {
    use super::*;

    #[test]
    fn from_id_and_parse_preserve_case_trim_and_first_width() {
        assert_eq!(DetailColumn::from_id("  SIZE "), Some(DetailColumn::Size));
        assert_eq!(
            DetailColumn::from_id("Modified"),
            Some(DetailColumn::Modified)
        );
        assert_eq!(DetailColumn::from_id("bogus"), None);
        assert_eq!(DetailColumn::from_id(""), None);
        // All seven present, then a long duplicate tail: the
        // first width for each column still wins.
        let mut text =
            "tags:200,name:420,rating:100,extension:90,modified:160,size:80,type:140".to_string();
        for _ in 0..10_000 {
            text.push_str(",size:900,name:900");
        }
        let layout = ColumnLayout::parse(&text);
        assert_eq!(
            layout.serialize(),
            "name:420,type:140,size:80,modified:160,extension:90,rating:100,tags:200"
        );
        let mut layout = ColumnLayout::default();
        assert!(layout.set_visible(DetailColumn::Tags, true));
        assert!(layout.set_visible(DetailColumn::Extension, true));
        assert_eq!(
            layout.columns().iter().map(|(c, _)| *c).collect::<Vec<_>>(),
            [
                DetailColumn::Name,
                DetailColumn::Type,
                DetailColumn::Size,
                DetailColumn::Modified,
                DetailColumn::Extension,
                DetailColumn::Tags,
            ]
        );
    }
}
