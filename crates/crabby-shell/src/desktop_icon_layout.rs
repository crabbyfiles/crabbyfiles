//! Desktop icon layout model: where icons live on the desktop
//! surface, how they move, and how the layout survives display
//! changes.
//!
//! What existed before: `~/Desktop` entry enumeration plus two
//! grid helpers (`grid_rows`/`grid_pos` in [`crate::desktop`]).
//! What was missing is the layout state every desktop shell
//! owns: free vs snapped positioning, auto-arrange, sort keys,
//! collision-free placement for new icons, rubber-band
//! selection, keyboard navigation, multi-display remapping when
//! a monitor is unplugged, and persistence that tolerates a
//! hand-edited or corrupt file.
//!
//! Identity is the entry name (the desktop folder is flat), so
//! a rename is a remove+add and the shell can carry the old
//! cell over explicitly with [`DesktopLayout::rename`].
//! Positions are grid cells, not pixels: the renderer owns cell
//! size (icon size setting, display scale), the model owns
//! which cell each icon occupies. That split is what makes
//! remapping across resolutions lossless.
//!
//! No telemetry, no filesystem access: the caller supplies the
//! entry list and persists [`DesktopLayout::serialize`] wherever
//! shell state lives.

use std::collections::{BTreeMap, BTreeSet};

/// Hard cap on placed icons; a desktop folder with more entries
/// than this still lists in Explorer, the surface just stops
/// tracking cells beyond the cap (reported, not silent).
pub const MAX_ICONS: usize = 2_048;
/// Largest grid dimension accepted from a persisted file.
pub const MAX_GRID_DIM: u32 = 256;

/// How icons are arranged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArrangeMode {
    /// User-placed cells, snap to grid on drop.
    SnapToGrid,
    /// Always packed column-major in sort order; manual moves
    /// are refused (the mode owns placement).
    AutoArrange,
    /// Free pixel-ish placement stored as fractional cells is
    /// deliberately not supported: cells keep remapping and
    /// collision rules exact. This mode is snap-to-grid without
    /// the alignment pass on load.
    FreeCells,
}

impl ArrangeMode {
    pub fn token(self) -> &'static str {
        match self {
            ArrangeMode::SnapToGrid => "snap",
            ArrangeMode::AutoArrange => "auto",
            ArrangeMode::FreeCells => "free",
        }
    }
    pub fn from_token(s: &str) -> Option<Self> {
        match s {
            "snap" => Some(ArrangeMode::SnapToGrid),
            "auto" => Some(ArrangeMode::AutoArrange),
            "free" => Some(ArrangeMode::FreeCells),
            _ => None,
        }
    }
}

/// Sort keys for auto-arrange and "sort by" context actions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SortKey {
    Name,
    KindThenName,
    ModifiedDesc,
    SizeDesc,
}

impl SortKey {
    pub fn token(self) -> &'static str {
        match self {
            SortKey::Name => "name",
            SortKey::KindThenName => "kind",
            SortKey::ModifiedDesc => "modified",
            SortKey::SizeDesc => "size",
        }
    }
    pub fn from_token(s: &str) -> Option<Self> {
        match s {
            "name" => Some(SortKey::Name),
            "kind" => Some(SortKey::KindThenName),
            "modified" => Some(SortKey::ModifiedDesc),
            "size" => Some(SortKey::SizeDesc),
            _ => None,
        }
    }
}

/// Metadata the layout needs to sort; the caller fills it from
/// the real entry (kind rank mirrors `desktop::EntryKind`
/// ordering loosely: folders first).
#[derive(Clone, Debug, PartialEq)]
pub struct IconMeta {
    pub name: String,
    /// Lower sorts earlier under KindThenName (0 = folder).
    pub kind_rank: u8,
    pub modified_unix: i64,
    pub size_bytes: u64,
}

/// One grid cell. Column-major desktop convention: icons fill
/// top-to-bottom, then the next column.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Cell {
    pub col: u32,
    pub row: u32,
}

/// Why a placement/move was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LayoutError {
    UnknownIcon,
    DuplicateIcon,
    CellOccupied,
    OutOfBounds,
    AutoArrangeOwnsPlacement,
    CapacityFull,
    InvalidName,
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.chars().count() <= 255
        && !name
            .chars()
            .any(|c| c.is_control() || c == '/' || c == '\t')
}

/// The layout state for one display's desktop surface.
#[derive(Clone, Debug, PartialEq)]
pub struct DesktopLayout {
    pub cols: u32,
    pub rows: u32,
    pub mode: ArrangeMode,
    pub sort: SortKey,
    pub show_icons: bool,
    cells: BTreeMap<String, Cell>,
    meta: BTreeMap<String, IconMeta>,
}

impl DesktopLayout {
    pub fn new(cols: u32, rows: u32) -> Self {
        DesktopLayout {
            cols: cols.clamp(1, MAX_GRID_DIM),
            rows: rows.clamp(1, MAX_GRID_DIM),
            mode: ArrangeMode::SnapToGrid,
            sort: SortKey::Name,
            show_icons: true,
            cells: BTreeMap::new(),
            meta: BTreeMap::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.cells.len()
    }

    pub fn is_empty(&self) -> bool {
        self.cells.is_empty()
    }

    pub fn cell_of(&self, name: &str) -> Option<Cell> {
        self.cells.get(name).copied()
    }

    pub fn icon_at(&self, cell: Cell) -> Option<&str> {
        self.cells
            .iter()
            .find(|(_, c)| **c == cell)
            .map(|(n, _)| n.as_str())
    }

    fn in_bounds(&self, cell: Cell) -> bool {
        // Clamped dims, like the search helpers: forged pub
        // cols/rows must not make far-offscreen cells "in
        // bounds" for move_to/overflow_count.
        let (cols, rows) = self.search_dims();
        cell.col < cols && cell.row < rows
    }

    /// Grid dimensions as the search helpers may trust them.
    /// `cols`/`rows` are pub, so a forged `u32::MAX` must not
    /// turn a cell search into a near-endless loop; the
    /// constructor and the parser both clamp to
    /// `MAX_GRID_DIM`, and searches honour the same bound.
    fn search_dims(&self) -> (u32, u32) {
        (self.cols.min(MAX_GRID_DIM), self.rows.min(MAX_GRID_DIM))
    }

    /// First free cell in column-major order.
    pub fn first_free_cell(&self) -> Option<Cell> {
        let occupied: BTreeSet<Cell> = self.cells.values().copied().collect();
        let (cols, rows) = self.search_dims();
        for col in 0..cols {
            for row in 0..rows {
                let cell = Cell { col, row };
                if !occupied.contains(&cell) {
                    return Some(cell);
                }
            }
        }
        None
    }

    /// Nearest free cell to `want` (Manhattan distance, ties
    /// broken column-major) for drop-onto-occupied behaviour:
    /// the icon lands beside the target instead of swapping
    /// unexpectedly.
    pub fn nearest_free_cell(&self, want: Cell) -> Option<Cell> {
        let occupied: BTreeSet<Cell> = self.cells.values().copied().collect();
        // u64 distance: a forged `want` at u32::MAX on both
        // axes would overflow a u32 Manhattan sum.
        let mut best: Option<(u64, Cell)> = None;
        let (cols, rows) = self.search_dims();
        for col in 0..cols {
            for row in 0..rows {
                let cell = Cell { col, row };
                if occupied.contains(&cell) {
                    continue;
                }
                let dist = u64::from(col.abs_diff(want.col)) + u64::from(row.abs_diff(want.row));
                if best.map_or(true, |(d, _)| dist < d) {
                    best = Some((dist, cell));
                }
            }
        }
        best.map(|(_, c)| c)
    }

    /// Add an icon at the first free cell (or, in auto-arrange,
    /// re-pack everything in sort order). Returns the cell.
    pub fn add(&mut self, meta: IconMeta) -> Result<Cell, LayoutError> {
        if !valid_name(&meta.name) {
            return Err(LayoutError::InvalidName);
        }
        if self.cells.contains_key(&meta.name) {
            return Err(LayoutError::DuplicateIcon);
        }
        if self.cells.len() >= MAX_ICONS {
            return Err(LayoutError::CapacityFull);
        }
        // Auto-arrange owns placement and repacks into
        // overflow columns past the visible grid (reported by
        // `overflow_count`), so a full visible grid is not a
        // refusal there — only the MAX_ICONS cap above is.
        // Snap/free modes still need a real free cell.
        let cell = if self.mode == ArrangeMode::AutoArrange {
            Cell { col: 0, row: 0 } // placeholder; repack assigns the real cell
        } else {
            self.first_free_cell().ok_or(LayoutError::CapacityFull)?
        };
        self.meta.insert(meta.name.clone(), meta.clone());
        self.cells.insert(meta.name.clone(), cell);
        if self.mode == ArrangeMode::AutoArrange {
            self.repack();
        }
        Ok(self.cells[&meta.name])
    }

    pub fn remove(&mut self, name: &str) -> bool {
        self.meta.remove(name);
        let removed = self.cells.remove(name).is_some();
        if removed && self.mode == ArrangeMode::AutoArrange {
            self.repack();
        }
        removed
    }

    /// Carry a cell (and metadata identity) across a rename.
    pub fn rename(&mut self, old: &str, new: &str) -> Result<(), LayoutError> {
        if !valid_name(new) {
            return Err(LayoutError::InvalidName);
        }
        if self.cells.contains_key(new) {
            return Err(LayoutError::DuplicateIcon);
        }
        let cell = self.cells.remove(old).ok_or(LayoutError::UnknownIcon)?;
        self.cells.insert(new.to_string(), cell);
        if let Some(mut m) = self.meta.remove(old) {
            m.name = new.to_string();
            self.meta.insert(new.to_string(), m);
        }
        // Auto-arrange owns placement (proof20): a rename
        // changes sort order, so repack like add/remove.
        if self.mode == ArrangeMode::AutoArrange {
            self.repack();
        }
        Ok(())
    }

    /// Move an icon to a cell. Occupied target is refused;
    /// callers wanting forgiving drops use
    /// [`DesktopLayout::nearest_free_cell`] first. In
    /// auto-arrange the mode owns placement and moves refuse.
    pub fn move_to(&mut self, name: &str, cell: Cell) -> Result<(), LayoutError> {
        if self.mode == ArrangeMode::AutoArrange {
            return Err(LayoutError::AutoArrangeOwnsPlacement);
        }
        if !self.cells.contains_key(name) {
            return Err(LayoutError::UnknownIcon);
        }
        if !self.in_bounds(cell) {
            return Err(LayoutError::OutOfBounds);
        }
        if let Some(other) = self.icon_at(cell) {
            if other != name {
                return Err(LayoutError::CellOccupied);
            }
        }
        self.cells.insert(name.to_string(), cell);
        Ok(())
    }

    /// Swap two icons' cells (drag-onto-icon with modifier).
    pub fn swap(&mut self, a: &str, b: &str) -> Result<(), LayoutError> {
        if self.mode == ArrangeMode::AutoArrange {
            return Err(LayoutError::AutoArrangeOwnsPlacement);
        }
        let ca = self.cell_of(a).ok_or(LayoutError::UnknownIcon)?;
        let cb = self.cell_of(b).ok_or(LayoutError::UnknownIcon)?;
        self.cells.insert(a.to_string(), cb);
        self.cells.insert(b.to_string(), ca);
        Ok(())
    }

    /// Sorted icon names under the current sort key. Name sort
    /// is case-insensitive with a case-sensitive tiebreak so the
    /// order is total and stable.
    pub fn sorted_names(&self) -> Vec<String> {
        let mut names: Vec<String> = self.cells.keys().cloned().collect();
        let meta = &self.meta;
        let sort = self.sort;
        // Cached key: the comparator lowercased both names on
        // every comparison (eagerly, even when the primary
        // key already decided). The primary key is folded
        // into one i128 (descending orders negated, which is
        // exact for i64/u64 inputs widened first); name order
        // and the case-sensitive tiebreak are unchanged.
        names.sort_by_cached_key(|name| {
            let m = meta.get(name);
            let primary: i128 = match sort {
                SortKey::Name => 0,
                SortKey::KindThenName => i128::from(m.map(|m| m.kind_rank).unwrap_or(255)),
                SortKey::ModifiedDesc => -i128::from(m.map(|m| m.modified_unix).unwrap_or(0)),
                SortKey::SizeDesc => -i128::from(m.map(|m| m.size_bytes).unwrap_or(0)),
            };
            (primary, name.to_lowercase(), name.clone())
        });
        names
    }

    /// Pack all icons column-major in sort order. Used by
    /// auto-arrange and by the explicit "sort by" action in
    /// snap mode. Icons beyond grid capacity keep a cell in the
    /// last column stacked by row overflow order — no: they are
    /// placed in overflow columns beyond `cols` so nothing is
    /// lost, and `resize`/`first_free_cell` treat only the
    /// visible grid; overflow is reported by
    /// [`DesktopLayout::overflow_count`].
    pub fn repack(&mut self) {
        let names = self.sorted_names();
        for (i, name) in names.iter().enumerate() {
            let col = (i as u32) / self.rows.max(1);
            let row = (i as u32) % self.rows.max(1);
            self.cells.insert(name.clone(), Cell { col, row });
        }
    }

    pub fn overflow_count(&self) -> usize {
        self.cells.values().filter(|c| !self.in_bounds(**c)).count()
    }

    /// Set arrange mode; switching to auto-arrange repacks
    /// immediately so the surface never shows a stale mix.
    pub fn set_mode(&mut self, mode: ArrangeMode) {
        self.mode = mode;
        if mode == ArrangeMode::AutoArrange {
            self.repack();
        }
    }

    /// Resize the grid (display change, icon-size change, dock
    /// appearing). Icons that fall outside are relocated to the
    /// nearest free in-bounds cell in name order; if the new
    /// grid cannot hold everything, the remainder overflow in
    /// deterministic order instead of vanishing. Returns how
    /// many icons were relocated.
    pub fn resize(&mut self, cols: u32, rows: u32) -> usize {
        self.cols = cols.clamp(1, MAX_GRID_DIM);
        self.rows = rows.clamp(1, MAX_GRID_DIM);
        if self.mode == ArrangeMode::AutoArrange {
            self.repack();
            return 0;
        }
        let displaced: Vec<String> = self
            .cells
            .iter()
            .filter(|(_, c)| !self.in_bounds(**c))
            .map(|(n, _)| n.clone())
            .collect();
        let mut moved = 0;
        for name in displaced {
            let old = self.cells.remove(&name).unwrap_or(Cell { col: 0, row: 0 });
            let clamped = Cell {
                col: old.col.min(self.cols - 1),
                row: old.row.min(self.rows - 1),
            };
            let target = self.nearest_free_cell(clamped).unwrap_or(Cell {
                // Grid full: deterministic overflow column.
                col: self.cols + (moved as u32) / self.rows.max(1),
                row: (moved as u32) % self.rows.max(1),
            });
            self.cells.insert(name, target);
            moved += 1;
        }
        moved
    }

    /// Reconcile with the real desktop folder: add new entries,
    /// drop vanished ones, refresh metadata. Returns
    /// (added, removed). Existing cells never move in snap/free
    /// modes, so creating a file does not shuffle the desktop.
    pub fn reconcile(&mut self, entries: &[IconMeta]) -> (usize, usize) {
        let want: BTreeSet<&str> = entries.iter().map(|e| e.name.as_str()).collect();
        let gone: Vec<String> = self
            .cells
            .keys()
            .filter(|n| !want.contains(n.as_str()))
            .cloned()
            .collect();
        let removed = gone.len();
        for name in gone {
            self.cells.remove(&name);
            self.meta.remove(&name);
        }
        let mut added = 0;
        for entry in entries {
            if self.cells.contains_key(&entry.name) {
                self.meta.insert(entry.name.clone(), entry.clone());
            } else if self.add(entry.clone()).is_ok() {
                added += 1;
            }
        }
        if self.mode == ArrangeMode::AutoArrange {
            self.repack();
        }
        (added, removed)
    }

    /// Icons inside a rubber-band rectangle (inclusive cells,
    /// any corner order), name-sorted.
    pub fn select_rect(&self, a: Cell, b: Cell) -> Vec<String> {
        let (c0, c1) = (a.col.min(b.col), a.col.max(b.col));
        let (r0, r1) = (a.row.min(b.row), a.row.max(b.row));
        let mut out: Vec<String> = self
            .cells
            .iter()
            .filter(|(_, c)| (c0..=c1).contains(&c.col) && (r0..=r1).contains(&c.row))
            .map(|(n, _)| n.clone())
            .collect();
        out.sort();
        out
    }

    /// Keyboard navigation: from `from`, step in a direction to
    /// the nearest icon roughly that way (exact row/column
    /// preferred, then smallest perpendicular offset). Returns
    /// the icon name, or `None` at the edge (focus stays).
    pub fn navigate(&self, from: &str, dir: NavDir) -> Option<String> {
        let origin = self.cell_of(from)?;
        // u64 score: forged pub dims can place cells near
        // u32::MAX, where primary + perp * 4 overflows u32.
        let mut best: Option<(u64, u32, String)> = None;
        for (name, cell) in &self.cells {
            if name == from {
                continue;
            }
            let (primary, perp) = match dir {
                NavDir::Right if cell.col > origin.col => {
                    (cell.col - origin.col, cell.row.abs_diff(origin.row))
                }
                NavDir::Left if cell.col < origin.col => {
                    (origin.col - cell.col, cell.row.abs_diff(origin.row))
                }
                NavDir::Down if cell.row > origin.row => {
                    (cell.row - origin.row, cell.col.abs_diff(origin.col))
                }
                NavDir::Up if cell.row < origin.row => {
                    (origin.row - cell.row, cell.col.abs_diff(origin.col))
                }
                _ => continue,
            };
            // Weight perpendicular drift heavily so Right stays
            // on the row when anything is there.
            let score = u64::from(primary) + u64::from(perp) * 4;
            if best.as_ref().map_or(true, |(s, _, _)| score < *s) {
                best = Some((score, primary, name.clone()));
            }
        }
        best.map(|(_, _, n)| n)
    }

    /// Line format, versioned, name-sorted, tab-separated:
    /// header lines then `name<TAB>col<TAB>row`.
    pub fn serialize(&self) -> String {
        let mut out = String::from("# crabby-desktop-layout v1\n");
        out.push_str(&format!("grid\t{}\t{}\n", self.cols, self.rows));
        out.push_str(&format!("mode\t{}\n", self.mode.token()));
        out.push_str(&format!("sort\t{}\n", self.sort.token()));
        out.push_str(&format!(
            "show_icons\t{}\n",
            if self.show_icons { 1 } else { 0 }
        ));
        for (name, cell) in &self.cells {
            out.push_str(&format!("icon\t{name}\t{}\t{}\n", cell.col, cell.row));
        }
        out
    }

    /// Parse the line format tolerantly: unknown lines skipped,
    /// bad cells/names/duplicates skipped, grid clamped, cell
    /// collisions resolved by relocating the later icon to the
    /// nearest free cell (a hand-edited file must not lose
    /// icons or overlap them). Metadata is not persisted; the
    /// caller reconciles with the folder afterwards.
    pub fn deserialize(text: &str) -> DesktopLayout {
        let mut layout = DesktopLayout::new(8, 6);
        let mut pending: Vec<(String, Cell)> = Vec::new();
        // Scan the whole text (linear in input the caller already
        // holds) but cap icon lines processed: a junk-line prefix
        // must not push real icons past a line-count cap and hide
        // them, while icon-line work stays bounded.
        let mut icon_lines = 0usize;
        for line in text.lines() {
            let mut parts = line.split('\t');
            match parts.next() {
                Some("grid") => {
                    if let (Some(c), Some(r)) = (parts.next(), parts.next()) {
                        if let (Ok(c), Ok(r)) = (c.parse::<u32>(), r.parse::<u32>()) {
                            layout.cols = c.clamp(1, MAX_GRID_DIM);
                            layout.rows = r.clamp(1, MAX_GRID_DIM);
                        }
                    }
                }
                Some("mode") => {
                    if let Some(m) = parts.next().and_then(ArrangeMode::from_token) {
                        layout.mode = m;
                    }
                }
                Some("sort") => {
                    if let Some(s) = parts.next().and_then(SortKey::from_token) {
                        layout.sort = s;
                    }
                }
                Some("show_icons") => {
                    // Only an explicit 0/1 counts; garbage or a
                    // missing value must not flip icons back on.
                    match parts.next() {
                        Some("0") => layout.show_icons = false,
                        Some("1") => layout.show_icons = true,
                        _ => {}
                    }
                }
                Some("icon") => {
                    icon_lines += 1;
                    if icon_lines > MAX_ICONS * 2 {
                        continue;
                    }
                    if let (Some(name), Some(c), Some(r)) =
                        (parts.next(), parts.next(), parts.next())
                    {
                        if valid_name(name) {
                            if let (Ok(col), Ok(row)) = (c.parse::<u32>(), r.parse::<u32>()) {
                                pending.push((name.to_string(), Cell { col, row }));
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        for (name, cell) in pending {
            if layout.cells.contains_key(&name) || layout.cells.len() >= MAX_ICONS {
                continue;
            }
            let target = if layout.in_bounds(cell) && layout.icon_at(cell).is_none() {
                cell
            } else {
                let clamped = Cell {
                    col: cell.col.min(layout.cols - 1),
                    row: cell.row.min(layout.rows - 1),
                };
                match layout.nearest_free_cell(clamped) {
                    Some(c) => c,
                    None => continue,
                }
            };
            layout.meta.insert(
                name.clone(),
                IconMeta {
                    name: name.clone(),
                    kind_rank: 255,
                    modified_unix: 0,
                    size_bytes: 0,
                },
            );
            layout.cells.insert(name, target);
        }
        if layout.mode == ArrangeMode::AutoArrange {
            // The mode owns placement: a persisted scattered
            // layout must come back packed, not stale.
            layout.repack();
        }
        layout
    }
}

/// One icon's leg of a [`GroupMovePlan`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IconMove {
    pub name: String,
    pub from: Cell,
    pub to: Cell,
}

/// A validated plan to move a set of icons by one shared
/// delta (dragging a rubber-band selection), preserving
/// their relative offsets. Built by
/// [`DesktopLayout::plan_group_move`]; the fields are private
/// so a plan can only come from validation against a real
/// layout, and [`DesktopLayout::apply_group_move`]
/// re-validates against the layout as it stands at apply
/// time, so a stale plan fails closed instead of landing
/// icons on top of each other.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupMovePlan {
    moves: Vec<IconMove>,
    delta_col: i32,
    delta_row: i32,
}

impl GroupMovePlan {
    pub fn moves(&self) -> &[IconMove] {
        &self.moves
    }
    pub fn delta(&self) -> (i32, i32) {
        (self.delta_col, self.delta_row)
    }
    pub fn len(&self) -> usize {
        self.moves.len()
    }
    pub fn is_empty(&self) -> bool {
        self.moves.is_empty()
    }
}

impl DesktopLayout {
    /// Plan moving every named icon by (`delta_col`,
    /// `delta_row`) cells, all-or-nothing: the plan is
    /// refused whole (nothing moves) when any icon is
    /// unknown, any target leaves the grid, or any target is
    /// occupied by an icon outside the moving set. Targets
    /// vacated by the set itself are fine, so a selection can
    /// shift by one cell into its own footprint. Duplicate
    /// names count once; an empty set plans an empty move.
    /// In auto-arrange the mode owns placement and planning
    /// refuses, like [`DesktopLayout::move_to`].
    pub fn plan_group_move(
        &self,
        names: &[&str],
        delta_col: i32,
        delta_row: i32,
    ) -> Result<GroupMovePlan, LayoutError> {
        if self.mode == ArrangeMode::AutoArrange {
            return Err(LayoutError::AutoArrangeOwnsPlacement);
        }
        if names.len() > MAX_ICONS {
            return Err(LayoutError::CapacityFull);
        }
        // BTreeSet: duplicates collapse and moves come out
        // name-sorted, so plans are deterministic.
        let moving: BTreeSet<&str> = names.iter().copied().collect();
        let (cols, rows) = self.search_dims();
        let mut moves: Vec<IconMove> = Vec::with_capacity(moving.len());
        for name in &moving {
            let from = self.cell_of(name).ok_or(LayoutError::UnknownIcon)?;
            // i64 targets: a forged delta at i32::MAX plus a
            // real cell must refuse, not wrap into the grid.
            let col = i64::from(from.col) + i64::from(delta_col);
            let row = i64::from(from.row) + i64::from(delta_row);
            if col < 0 || row < 0 || col >= i64::from(cols) || row >= i64::from(rows) {
                return Err(LayoutError::OutOfBounds);
            }
            moves.push(IconMove {
                name: (*name).to_string(),
                from,
                to: Cell {
                    col: col as u32,
                    row: row as u32,
                },
            });
        }
        self.check_group_targets(&moving, &moves)?;
        Ok(GroupMovePlan {
            moves,
            delta_col,
            delta_row,
        })
    }

    /// Targets must be distinct and free of icons outside the
    /// moving set. Shared by planning and applying so both
    /// judge collisions identically.
    fn check_group_targets(
        &self,
        moving: &BTreeSet<&str>,
        moves: &[IconMove],
    ) -> Result<(), LayoutError> {
        let mut targets: BTreeSet<Cell> = BTreeSet::new();
        for m in moves {
            if !targets.insert(m.to) {
                return Err(LayoutError::CellOccupied);
            }
        }
        for (name, cell) in &self.cells {
            if !moving.contains(name.as_str()) && targets.contains(cell) {
                return Err(LayoutError::CellOccupied);
            }
        }
        Ok(())
    }

    /// Apply a plan atomically: re-validate mode, that every
    /// icon still sits at its planned `from` cell, that every
    /// target is in bounds and collision-free, and only then
    /// move anything. A plan built against an older layout
    /// (an icon moved, removed or renamed since) is refused
    /// whole with the layout untouched; the refusal is
    /// `UnknownIcon` because the planned icon-at-cell no
    /// longer exists. Returns how many icons moved.
    pub fn apply_group_move(&mut self, plan: &GroupMovePlan) -> Result<usize, LayoutError> {
        if self.mode == ArrangeMode::AutoArrange {
            return Err(LayoutError::AutoArrangeOwnsPlacement);
        }
        if plan.moves.len() > MAX_ICONS {
            return Err(LayoutError::CapacityFull);
        }
        let moving: BTreeSet<&str> = plan.moves.iter().map(|m| m.name.as_str()).collect();
        if moving.len() != plan.moves.len() {
            return Err(LayoutError::DuplicateIcon);
        }
        for m in &plan.moves {
            if self.cell_of(&m.name) != Some(m.from) {
                return Err(LayoutError::UnknownIcon);
            }
            // The target must still be the planned delta from
            // `from` and inside the (possibly resized) grid.
            let col = i64::from(m.from.col) + i64::from(plan.delta_col);
            let row = i64::from(m.from.row) + i64::from(plan.delta_row);
            if col != i64::from(m.to.col) || row != i64::from(m.to.row) || !self.in_bounds(m.to) {
                return Err(LayoutError::OutOfBounds);
            }
        }
        self.check_group_targets(&moving, &plan.moves)?;
        // Remove the whole set before placing any of it, so
        // legs landing in vacated cells cannot collide.
        for m in &plan.moves {
            self.cells.remove(&m.name);
        }
        for m in &plan.moves {
            self.cells.insert(m.name.clone(), m.to);
        }
        Ok(plan.moves.len())
    }

    /// Plan and apply in one call: move a selection by a
    /// delta, all-or-nothing. Returns how many icons moved.
    pub fn move_group(
        &mut self,
        names: &[&str],
        delta_col: i32,
        delta_row: i32,
    ) -> Result<usize, LayoutError> {
        let plan = self.plan_group_move(names, delta_col, delta_row)?;
        self.apply_group_move(&plan)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NavDir {
    Left,
    Right,
    Up,
    Down,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn meta(name: &str) -> IconMeta {
        IconMeta {
            name: name.to_string(),
            kind_rank: 9,
            modified_unix: 0,
            size_bytes: 0,
        }
    }

    #[test]
    fn add_fills_column_major_and_refuses_duplicates() {
        let mut l = DesktopLayout::new(4, 2);
        assert_eq!(l.add(meta("a")).unwrap(), Cell { col: 0, row: 0 });
        assert_eq!(l.add(meta("b")).unwrap(), Cell { col: 0, row: 1 });
        assert_eq!(l.add(meta("c")).unwrap(), Cell { col: 1, row: 0 });
        assert_eq!(l.add(meta("a")), Err(LayoutError::DuplicateIcon));
        assert_eq!(l.add(meta("bad/name")), Err(LayoutError::InvalidName));
    }

    #[test]
    fn move_swap_and_occupied_rules() {
        let mut l = DesktopLayout::new(4, 2);
        l.add(meta("a")).unwrap();
        l.add(meta("b")).unwrap();
        assert_eq!(
            l.move_to("a", Cell { col: 0, row: 1 }),
            Err(LayoutError::CellOccupied)
        );
        assert_eq!(
            l.move_to("a", Cell { col: 9, row: 0 }),
            Err(LayoutError::OutOfBounds)
        );
        assert_eq!(
            l.move_to("ghost", Cell { col: 1, row: 0 }),
            Err(LayoutError::UnknownIcon)
        );
        l.move_to("a", Cell { col: 3, row: 1 }).unwrap();
        l.swap("a", "b").unwrap();
        assert_eq!(l.cell_of("a"), Some(Cell { col: 0, row: 1 }));
        assert_eq!(l.cell_of("b"), Some(Cell { col: 3, row: 1 }));
        // Nearest free to an occupied drop target lands beside it.
        assert_eq!(
            l.nearest_free_cell(Cell { col: 0, row: 1 }),
            Some(Cell { col: 0, row: 0 })
        );
    }

    #[test]
    fn auto_arrange_packs_sorted_and_refuses_moves() {
        let mut l = DesktopLayout::new(4, 2);
        let mut folder = meta("zeta-folder");
        folder.kind_rank = 0;
        l.add(meta("beta.txt")).unwrap();
        l.add(folder).unwrap();
        l.add(meta("Alpha.txt")).unwrap();
        l.sort = SortKey::KindThenName;
        l.set_mode(ArrangeMode::AutoArrange);
        // Folder first, then case-insensitive name order.
        assert_eq!(l.cell_of("zeta-folder"), Some(Cell { col: 0, row: 0 }));
        assert_eq!(l.cell_of("Alpha.txt"), Some(Cell { col: 0, row: 1 }));
        assert_eq!(l.cell_of("beta.txt"), Some(Cell { col: 1, row: 0 }));
        assert_eq!(
            l.move_to("beta.txt", Cell { col: 3, row: 0 }),
            Err(LayoutError::AutoArrangeOwnsPlacement)
        );
        // Adding in auto mode re-packs, never appends unsorted.
        l.add(meta("aardvark.txt")).unwrap();
        assert_eq!(l.cell_of("aardvark.txt"), Some(Cell { col: 0, row: 1 }));
        l.remove("zeta-folder");
        assert_eq!(l.cell_of("aardvark.txt"), Some(Cell { col: 0, row: 0 }));
    }

    #[test]
    fn sort_keys_order() {
        let mut l = DesktopLayout::new(4, 4);
        let mut a = meta("a");
        a.modified_unix = 10;
        a.size_bytes = 100;
        let mut b = meta("b");
        b.modified_unix = 30;
        b.size_bytes = 50;
        let mut c = meta("c");
        c.modified_unix = 20;
        c.size_bytes = 200;
        l.add(a).unwrap();
        l.add(b).unwrap();
        l.add(c).unwrap();
        l.sort = SortKey::ModifiedDesc;
        assert_eq!(l.sorted_names(), vec!["b", "c", "a"]);
        l.sort = SortKey::SizeDesc;
        assert_eq!(l.sorted_names(), vec!["c", "a", "b"]);
    }

    #[test]
    fn chief0041_sorted_names_cached_key_extremes() {
        let mut l = DesktopLayout::new(4, 4);
        let mut a = meta("apple");
        a.modified_unix = i64::MIN;
        a.size_bytes = u64::MAX;
        let mut b = meta("Apple");
        b.modified_unix = i64::MAX;
        b.size_bytes = 0;
        l.add(a).unwrap();
        l.add(b).unwrap();
        l.sort = SortKey::Name;
        // Folded tie breaks case-sensitively, as before.
        assert_eq!(l.sorted_names(), vec!["Apple", "apple"]);
        l.sort = SortKey::ModifiedDesc;
        assert_eq!(l.sorted_names(), vec!["Apple", "apple"]);
        l.sort = SortKey::SizeDesc;
        assert_eq!(l.sorted_names(), vec!["apple", "Apple"]);
    }

    #[test]
    fn resize_relocates_displaced_without_losing_icons() {
        let mut l = DesktopLayout::new(4, 2);
        for n in ["a", "b", "c", "d"] {
            l.add(meta(n)).unwrap();
        }
        l.move_to("d", Cell { col: 3, row: 1 }).unwrap();
        let moved = l.resize(2, 2);
        assert_eq!(moved, 1);
        assert_eq!(l.len(), 4);
        assert_eq!(l.overflow_count(), 0);
        // Shrink below capacity: overflow, never loss.
        l.resize(1, 2);
        assert_eq!(l.len(), 4);
        assert_eq!(l.overflow_count(), 2);
        // Grow back: displaced overflow icons relocate in.
        l.resize(4, 2);
        assert_eq!(l.overflow_count(), 0);
        assert_eq!(l.len(), 4);
    }

    #[test]
    fn reconcile_adds_removes_and_keeps_cells() {
        let mut l = DesktopLayout::new(4, 2);
        l.add(meta("keep.txt")).unwrap();
        l.add(meta("gone.txt")).unwrap();
        l.move_to("keep.txt", Cell { col: 3, row: 1 }).unwrap();
        let (added, removed) = l.reconcile(&[meta("keep.txt"), meta("new.txt")]);
        assert_eq!((added, removed), (1, 1));
        assert_eq!(l.cell_of("keep.txt"), Some(Cell { col: 3, row: 1 }));
        assert!(l.cell_of("gone.txt").is_none());
        assert!(l.cell_of("new.txt").is_some());
    }

    #[test]
    fn rename_carries_cell() {
        let mut l = DesktopLayout::new(4, 2);
        l.add(meta("old.txt")).unwrap();
        l.move_to("old.txt", Cell { col: 2, row: 1 }).unwrap();
        l.rename("old.txt", "new.txt").unwrap();
        assert_eq!(l.cell_of("new.txt"), Some(Cell { col: 2, row: 1 }));
        assert_eq!(
            l.rename("new.txt", "new.txt"),
            Err(LayoutError::DuplicateIcon)
        );
        assert_eq!(l.rename("ghost", "x"), Err(LayoutError::UnknownIcon));
    }

    #[test]
    fn select_rect_and_keyboard_navigation() {
        let mut l = DesktopLayout::new(4, 3);
        for n in ["a", "b", "c", "d", "e", "f"] {
            l.add(meta(n)).unwrap();
        }
        // a(0,0) b(0,1) c(0,2) d(1,0) e(1,1) f(1,2)
        assert_eq!(
            l.select_rect(Cell { col: 1, row: 1 }, Cell { col: 0, row: 0 }),
            vec!["a", "b", "d", "e"]
        );
        assert_eq!(l.navigate("a", NavDir::Right).as_deref(), Some("d"));
        assert_eq!(l.navigate("a", NavDir::Down).as_deref(), Some("b"));
        assert_eq!(l.navigate("a", NavDir::Left), None);
        assert_eq!(l.navigate("a", NavDir::Up), None);
        assert_eq!(l.navigate("f", NavDir::Up).as_deref(), Some("e"));
        assert_eq!(l.navigate("ghost", NavDir::Right), None);
    }

    #[test]
    fn serialize_round_trip_and_corrupt_input() {
        let mut l = DesktopLayout::new(6, 4);
        l.add(meta("a.txt")).unwrap();
        l.add(meta("b.txt")).unwrap();
        l.move_to("b.txt", Cell { col: 5, row: 3 }).unwrap();
        l.sort = SortKey::SizeDesc;
        l.show_icons = false;
        let back = DesktopLayout::deserialize(&l.serialize());
        assert_eq!(back.cols, 6);
        assert_eq!(back.rows, 4);
        assert_eq!(back.sort, SortKey::SizeDesc);
        assert!(!back.show_icons);
        assert_eq!(back.cell_of("a.txt"), Some(Cell { col: 0, row: 0 }));
        assert_eq!(back.cell_of("b.txt"), Some(Cell { col: 5, row: 3 }));

        // Corrupt: collisions relocate, bad lines/names skipped,
        // out-of-bounds clamped into the grid.
        let corrupt = "# x\ngrid\t2\t2\nicon\ta\t0\t0\nicon\tb\t0\t0\n\
                       icon\tbad/name\t1\t1\nicon\tc\t99\t99\ngarbage\n\
                       icon\ta\t1\t0\n";
        let l2 = DesktopLayout::deserialize(corrupt);
        assert_eq!(l2.len(), 3);
        assert_eq!(l2.overflow_count(), 0);
        let cells: BTreeSet<Cell> = ["a", "b", "c"]
            .iter()
            .filter_map(|n| l2.cell_of(n))
            .collect();
        assert_eq!(cells.len(), 3, "no overlaps after repair");
    }

    #[test]
    fn capacity_and_grid_clamps() {
        let l = DesktopLayout::new(0, 9999);
        assert_eq!(l.cols, 1);
        assert_eq!(l.rows, MAX_GRID_DIM);
        let mut small = DesktopLayout::new(1, 1);
        small.add(meta("only")).unwrap();
        assert_eq!(small.add(meta("extra")), Err(LayoutError::CapacityFull));
        assert_eq!(small.first_free_cell(), None);
    }
}

#[cfg(test)]
mod proof5_tests {
    use super::*;
    fn meta(name: &str) -> IconMeta {
        IconMeta {
            name: name.to_string(),
            kind_rank: 9,
            modified_unix: 0,
            size_bytes: 0,
        }
    }
    #[test]
    fn proof5_auto_arrange_overflow_and_forged_dims() {
        // Auto-arrange repacks into overflow columns, so a 1x1
        // grid still accepts a second icon (reported overflow).
        let mut l = DesktopLayout::new(1, 1);
        l.set_mode(ArrangeMode::AutoArrange);
        l.add(meta("a")).unwrap();
        l.add(meta("b")).unwrap();
        assert_eq!(l.len(), 2);
        assert_eq!(l.overflow_count(), 1);
        // Forged pub dimensions must not overflow distance math.
        let mut l = DesktopLayout::new(2, 2);
        l.cols = u32::MAX;
        l.rows = u32::MAX;
        let cell = l.nearest_free_cell(Cell {
            col: u32::MAX,
            row: u32::MAX,
        });
        assert!(cell.is_some());
        assert!(l.first_free_cell().is_some());
    }
}

#[cfg(test)]
mod proof7_tests {
    use super::*;
    fn meta(name: &str) -> IconMeta {
        IconMeta {
            name: name.to_string(),
            kind_rank: 9,
            modified_unix: 0,
            size_bytes: 0,
        }
    }
    #[test]
    fn proof7_navigate_forged_dims_no_overflow() {
        let mut l = DesktopLayout::new(2, 2);
        l.add(meta("a")).unwrap();
        l.add(meta("b")).unwrap();
        // Forged pub dims must not let move_to place an icon at
        // the far corner (where navigate's score overflowed).
        l.cols = u32::MAX;
        l.rows = u32::MAX;
        assert!(l
            .move_to(
                "b",
                Cell {
                    col: u32::MAX - 1,
                    row: u32::MAX - 1
                }
            )
            .is_err());
        assert_eq!(l.navigate("a", NavDir::Down).as_deref(), Some("b"));
    }
    #[test]
    fn proof7_deserialize_auto_arrange_repacks_and_show_icons_strict() {
        // Persisted auto-arrange layout with scattered cells must
        // come back packed (mode owns placement), not stale.
        let text = "# crabby-desktop-layout v1\ngrid\t4\t2\nmode\tauto\nsort\tname\nshow_icons\t0\nicon\tb\t3\t1\nicon\ta\t2\t0\n";
        let l = DesktopLayout::deserialize(text);
        assert_eq!(l.mode, ArrangeMode::AutoArrange);
        assert_eq!(l.cell_of("a"), Some(Cell { col: 0, row: 0 }));
        assert_eq!(l.cell_of("b"), Some(Cell { col: 0, row: 1 }));
        assert!(!l.show_icons);
        // Garbage/missing show_icons value must not turn icons ON
        // when the file said off earlier / said nothing valid:
        // last valid value wins, invalid lines are ignored.
        let text2 = "show_icons\t0\nshow_icons\tgarbage\nshow_icons\nicon\ta\t0\t0\n";
        let l2 = DesktopLayout::deserialize(text2);
        assert!(!l2.show_icons, "garbage show_icons flipped icons on");
    }
    #[test]
    fn proof7_deserialize_junk_prefix_does_not_hide_icons() {
        let mut text = String::new();
        for _ in 0..(MAX_ICONS * 2 + 100) {
            text.push_str("junk line\n");
        }
        text.push_str("icon\treal\t0\t0\n");
        let l = DesktopLayout::deserialize(&text);
        assert_eq!(l.cell_of("real"), Some(Cell { col: 0, row: 0 }));
    }
}

#[cfg(test)]
mod proof7b_tests {
    use super::*;
    #[test]
    fn proof7_forged_dims_do_not_bypass_placement_bounds() {
        let mut l = DesktopLayout::new(4, 4);
        l.add(IconMeta {
            name: "a".into(),
            kind_rank: 9,
            modified_unix: 0,
            size_bytes: 0,
        })
        .unwrap();
        l.cols = u32::MAX;
        l.rows = u32::MAX;
        assert!(l
            .move_to(
                "a",
                Cell {
                    col: 1_000_000,
                    row: 1_000_000
                }
            )
            .is_err());
    }
}

#[cfg(test)]
mod proof20_tests {
    use super::*;
    fn meta(name: &str) -> IconMeta {
        IconMeta {
            name: name.to_string(),
            kind_rank: 9,
            modified_unix: 0,
            size_bytes: 0,
        }
    }
    #[test]
    fn proof20_desktop_rename_repacks_auto_arrange() {
        let mut l = DesktopLayout::new(2, 2);
        l.set_mode(ArrangeMode::AutoArrange);
        l.add(meta("a")).unwrap();
        l.add(meta("b")).unwrap();
        l.rename("a", "z").unwrap();
        assert_eq!(l.cell_of("b"), Some(Cell { col: 0, row: 0 }));
        assert_eq!(l.cell_of("z"), Some(Cell { col: 0, row: 1 }));
    }
}

#[cfg(test)]
mod group_move_tests {
    use super::*;

    fn meta(name: &str) -> IconMeta {
        IconMeta {
            name: name.to_string(),
            kind_rank: 9,
            modified_unix: 0,
            size_bytes: 0,
        }
    }

    /// a(0,0) b(1,0) c(3,3) on a 6x4 grid.
    fn layout() -> DesktopLayout {
        let mut l = DesktopLayout::new(6, 4);
        l.add(meta("a")).unwrap();
        l.add(meta("b")).unwrap();
        l.add(meta("c")).unwrap();
        l.move_to("b", Cell { col: 1, row: 0 }).unwrap();
        l.move_to("c", Cell { col: 3, row: 3 }).unwrap();
        l
    }

    #[test]
    fn group_move_preserves_offsets_and_uses_vacated_cells() {
        let mut l = layout();
        // a lands in b's vacated cell; relative offset kept.
        let plan = l.plan_group_move(&["b", "a", "a"], 1, 0).unwrap();
        assert_eq!(plan.len(), 2, "duplicate names count once");
        assert_eq!(plan.delta(), (1, 0));
        assert_eq!(plan.moves()[0].name, "a", "moves are name-sorted");
        assert_eq!(plan.moves()[0].to, Cell { col: 1, row: 0 });
        assert_eq!(l.apply_group_move(&plan), Ok(2));
        assert_eq!(l.cell_of("a"), Some(Cell { col: 1, row: 0 }));
        assert_eq!(l.cell_of("b"), Some(Cell { col: 2, row: 0 }));
        assert_eq!(l.cell_of("c"), Some(Cell { col: 3, row: 3 }));
        // One-call form, and a zero delta is a valid no-op.
        assert_eq!(l.move_group(&["a", "b"], 0, 1), Ok(2));
        assert_eq!(l.cell_of("a"), Some(Cell { col: 1, row: 1 }));
        assert_eq!(l.move_group(&["a"], 0, 0), Ok(1));
        assert_eq!(l.move_group(&[], 1, 1), Ok(0));
        assert!(l.plan_group_move(&[], 1, 1).unwrap().is_empty());
    }

    #[test]
    fn group_move_refuses_whole_on_collision_unknown_or_bounds() {
        let mut l = layout();
        // b would land on c's column row? b(1,0)+ (2,3) =
        // (3,3) = c. a's leg is fine but must not move.
        assert_eq!(
            l.move_group(&["a", "b"], 2, 3),
            Err(LayoutError::CellOccupied)
        );
        assert_eq!(l.cell_of("a"), Some(Cell { col: 0, row: 0 }));
        assert_eq!(l.cell_of("b"), Some(Cell { col: 1, row: 0 }));
        assert_eq!(
            l.move_group(&["a", "ghost"], 1, 0),
            Err(LayoutError::UnknownIcon)
        );
        assert_eq!(l.cell_of("a"), Some(Cell { col: 0, row: 0 }));
        // Out of bounds in every direction, including deltas
        // that would wrap a narrower integer type.
        for (dc, dr) in [
            (-1, 0),
            (0, -1),
            (6, 0),
            (0, 4),
            (i32::MAX, 0),
            (0, i32::MIN),
        ] {
            assert_eq!(
                l.plan_group_move(&["a"], dc, dr),
                Err(LayoutError::OutOfBounds),
                "delta ({dc}, {dr})"
            );
        }
        // Oversized name list fails closed before any work.
        let many = vec!["a"; MAX_ICONS + 1];
        assert_eq!(
            l.plan_group_move(&many, 1, 0),
            Err(LayoutError::CapacityFull)
        );
    }

    #[test]
    fn group_move_auto_arrange_owns_placement() {
        let mut l = layout();
        l.set_mode(ArrangeMode::AutoArrange);
        assert_eq!(
            l.plan_group_move(&["a"], 1, 0),
            Err(LayoutError::AutoArrangeOwnsPlacement)
        );
        assert_eq!(
            l.move_group(&["a"], 1, 0),
            Err(LayoutError::AutoArrangeOwnsPlacement)
        );
    }

    #[test]
    fn stale_group_plan_fails_closed_and_moves_nothing() {
        // Icon moved since planning.
        let mut l = layout();
        let plan = l.plan_group_move(&["a", "b"], 0, 1).unwrap();
        l.move_to("a", Cell { col: 5, row: 0 }).unwrap();
        assert_eq!(l.apply_group_move(&plan), Err(LayoutError::UnknownIcon));
        assert_eq!(l.cell_of("b"), Some(Cell { col: 1, row: 0 }), "b untouched");
        // Icon removed since planning.
        let mut l = layout();
        let plan = l.plan_group_move(&["a"], 0, 1).unwrap();
        l.remove("a");
        assert_eq!(l.apply_group_move(&plan), Err(LayoutError::UnknownIcon));
        // Grid shrank so the target is now outside.
        let mut l = layout();
        let plan = l.plan_group_move(&["a"], 5, 0).unwrap();
        l.resize(2, 4);
        assert_eq!(l.apply_group_move(&plan), Err(LayoutError::OutOfBounds));
        assert_eq!(l.cell_of("a"), Some(Cell { col: 0, row: 0 }));
        // A plan applies once; the second apply is stale.
        let mut l = layout();
        let plan = l.plan_group_move(&["a"], 0, 1).unwrap();
        assert_eq!(l.apply_group_move(&plan), Ok(1));
        assert_eq!(l.apply_group_move(&plan), Err(LayoutError::UnknownIcon));
        assert_eq!(l.cell_of("a"), Some(Cell { col: 0, row: 1 }));
        // Collision appeared since planning (c moved into
        // a's target cell after the plan was made).
        let mut l = layout();
        let plan = l.plan_group_move(&["a"], 0, 2).unwrap();
        l.move_to("c", Cell { col: 0, row: 2 }).unwrap();
        assert_eq!(l.apply_group_move(&plan), Err(LayoutError::CellOccupied));
        assert_eq!(l.cell_of("a"), Some(Cell { col: 0, row: 0 }));
    }
}

// ---------------------------------------------------------------- scope: layout digest, diff, alignment

/// Which edge a selection aligns to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AlignEdge {
    Left,
    Right,
    Top,
    Bottom,
}

/// Whole-surface summary for status/settings UI: occupancy,
/// free space, used extent, and structural health, derived
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LayoutDigest {
    pub icons: usize,
    pub visible: usize,
    pub overflow: usize,
    /// Visible grid capacity in cells (clamped dimensions).
    pub capacity_cells: u64,
    /// Unoccupied visible cells.
    pub free_cells: u64,
    /// Visible occupancy in permille (0..=1000).
    pub occupancy_permille: u32,
    /// Bounding box over every placed icon, overflow
    /// included; `None` when the desktop is empty.
    pub bounds: Option<(Cell, Cell)>,
    /// Extra icons sharing a cell with an earlier icon.
    pub duplicate_cells: usize,
    pub meta_missing: usize,
}

/// Difference between two layouts (e.g. before/after a
/// reconcile, or persisted vs live), name-sorted throughout
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LayoutDiff {
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub moved: Vec<IconMove>,
    pub unchanged: usize,
    /// Grid size, mode, sort, or visibility differs.
    pub settings_changed: bool,
    /// `other.len() - self.len()`, signed.
    pub icon_delta: i64,
}

impl LayoutDiff {
    pub fn is_empty(&self) -> bool {
        self.added.is_empty()
            && self.removed.is_empty()
            && self.moved.is_empty()
            && !self.settings_changed
    }
}

impl DesktopLayout {
    pub fn digest(&self) -> LayoutDigest {
        let (cols, rows) = self.search_dims();
        let capacity = u64::from(cols).saturating_mul(u64::from(rows));
        let mut digest = LayoutDigest {
            icons: self.cells.len(),
            capacity_cells: capacity,
            ..LayoutDigest::default()
        };
        let mut occupied_visible: BTreeSet<Cell> = BTreeSet::new();
        let mut seen: BTreeSet<Cell> = BTreeSet::new();
        let mut bounds: Option<(Cell, Cell)> = None;
        for (name, cell) in &self.cells {
            if self.in_bounds(*cell) {
                digest.visible += 1;
                occupied_visible.insert(*cell);
            } else {
                digest.overflow += 1;
            }
            if !seen.insert(*cell) {
                digest.duplicate_cells += 1;
            }
            if !self.meta.contains_key(name) {
                digest.meta_missing += 1;
            }
            bounds = Some(match bounds {
                None => (*cell, *cell),
                Some((lo, hi)) => (
                    Cell {
                        col: lo.col.min(cell.col),
                        row: lo.row.min(cell.row),
                    },
                    Cell {
                        col: hi.col.max(cell.col),
                        row: hi.row.max(cell.row),
                    },
                ),
            });
        }
        digest.free_cells = capacity.saturating_sub(occupied_visible.len() as u64);
        digest.occupancy_permille = if capacity == 0 {
            0
        } else {
            ((occupied_visible.len() as u64).saturating_mul(1000) / capacity).min(1000) as u32
        };
        digest.bounds = bounds;
        digest
    }

    /// Up to `limit` free visible cells in column-major
    /// order, for "place next N icons" previews. `limit` is
    pub fn free_cells(&self, limit: usize) -> Vec<Cell> {
        let limit = limit.min(MAX_ICONS);
        let occupied: BTreeSet<Cell> = self.cells.values().copied().collect();
        let (cols, rows) = self.search_dims();
        let mut out = Vec::with_capacity(limit.min(64));
        for col in 0..cols {
            for row in 0..rows {
                if out.len() >= limit {
                    return out;
                }
                let cell = Cell { col, row };
                if !occupied.contains(&cell) {
                    out.push(cell);
                }
            }
        }
        out
    }

    /// Diff from `self` (before) to `other` (after).
    pub fn diff_to(&self, other: &DesktopLayout) -> LayoutDiff {
        let mut diff = LayoutDiff {
            settings_changed: self.cols != other.cols
                || self.rows != other.rows
                || self.mode != other.mode
                || self.sort != other.sort
                || self.show_icons != other.show_icons,
            icon_delta: other.cells.len() as i64 - self.cells.len() as i64,
            ..LayoutDiff::default()
        };
        for (name, cell) in &other.cells {
            match self.cells.get(name) {
                None => diff.added.push(name.clone()),
                Some(from) if from != cell => diff.moved.push(IconMove {
                    name: name.clone(),
                    from: *from,
                    to: *cell,
                }),
                Some(_) => diff.unchanged += 1,
            }
        }
        for name in self.cells.keys() {
            if !other.cells.contains_key(name) {
                diff.removed.push(name.clone());
            }
        }
        diff
    }

    /// Plan aligning a selection to one edge of its own
    /// bounding box (the context-menu "align left/top/..."
    pub fn plan_align(
        &self,
        names: &[&str],
        edge: AlignEdge,
    ) -> Result<Vec<IconMove>, LayoutError> {
        if self.mode == ArrangeMode::AutoArrange {
            return Err(LayoutError::AutoArrangeOwnsPlacement);
        }
        if names.len() > MAX_ICONS {
            return Err(LayoutError::CapacityFull);
        }
        let moving: BTreeSet<&str> = names.iter().copied().collect();
        let mut cells: Vec<(&str, Cell)> = Vec::with_capacity(moving.len());
        for name in &moving {
            cells.push((name, self.cell_of(name).ok_or(LayoutError::UnknownIcon)?));
        }
        if cells.is_empty() {
            return Ok(Vec::new());
        }
        let target_col = match edge {
            AlignEdge::Left => cells.iter().map(|(_, c)| c.col).min(),
            AlignEdge::Right => cells.iter().map(|(_, c)| c.col).max(),
            _ => None,
        };
        let target_row = match edge {
            AlignEdge::Top => cells.iter().map(|(_, c)| c.row).min(),
            AlignEdge::Bottom => cells.iter().map(|(_, c)| c.row).max(),
            _ => None,
        };
        let mut moves = Vec::new();
        for (name, from) in &cells {
            let to = Cell {
                col: target_col.unwrap_or(from.col),
                row: target_row.unwrap_or(from.row),
            };
            if !self.in_bounds(to) {
                return Err(LayoutError::OutOfBounds);
            }
            if to != *from {
                moves.push(IconMove {
                    name: (*name).to_string(),
                    from: *from,
                    to,
                });
            }
        }
        // Only icons with legs vacate their cells; a selected
        // icon already on the edge stays put, so landing on
        // it is a collision like any other.
        let leg_names: BTreeSet<&str> = moves.iter().map(|m| m.name.as_str()).collect();
        self.check_group_targets(&leg_names, &moves)?;
        Ok(moves)
    }

    /// Apply alignment legs from [`DesktopLayout::plan_align`]
    /// atomically, re-validating against the current layout
    pub fn apply_align(&mut self, moves: &[IconMove]) -> Result<usize, LayoutError> {
        if self.mode == ArrangeMode::AutoArrange {
            return Err(LayoutError::AutoArrangeOwnsPlacement);
        }
        if moves.len() > MAX_ICONS {
            return Err(LayoutError::CapacityFull);
        }
        let moving: BTreeSet<&str> = moves.iter().map(|m| m.name.as_str()).collect();
        if moving.len() != moves.len() {
            return Err(LayoutError::DuplicateIcon);
        }
        for m in moves {
            if self.cell_of(&m.name) != Some(m.from) {
                return Err(LayoutError::UnknownIcon);
            }
            if !self.in_bounds(m.to) {
                return Err(LayoutError::OutOfBounds);
            }
        }
        self.check_group_targets(&moving, moves)?;
        for m in moves {
            self.cells.remove(&m.name);
        }
        for m in moves {
            self.cells.insert(m.name.clone(), m.to);
        }
        Ok(moves.len())
    }

    /// Plan and apply an alignment in one call.
    pub fn align(&mut self, names: &[&str], edge: AlignEdge) -> Result<usize, LayoutError> {
        let moves = self.plan_align(names, edge)?;
        self.apply_align(&moves)
    }
}

#[cfg(test)]
mod scope_tests {
    use super::*;

    fn meta(name: &str) -> IconMeta {
        IconMeta {
            name: name.to_string(),
            kind_rank: 9,
            modified_unix: 0,
            size_bytes: 0,
        }
    }

    /// a(0,0) b(2,1) c(2,3) on a 4x4 grid.
    fn layout() -> DesktopLayout {
        let mut l = DesktopLayout::new(4, 4);
        for n in ["a", "b", "c"] {
            l.add(meta(n)).unwrap();
        }
        l.move_to("b", Cell { col: 2, row: 1 }).unwrap();
        l.move_to("c", Cell { col: 2, row: 3 }).unwrap();
        l
    }

    #[test]
    fn digest_and_free_cells() {
        let l = layout();
        let d = l.digest();
        assert_eq!((d.icons, d.visible, d.overflow), (3, 3, 0));
        assert_eq!(d.capacity_cells, 16);
        assert_eq!(d.free_cells, 13);
        assert_eq!(d.occupancy_permille, 187);
        assert_eq!(
            d.bounds,
            Some((Cell { col: 0, row: 0 }, Cell { col: 2, row: 3 }))
        );
        assert_eq!(
            l.free_cells(3),
            vec![
                Cell { col: 0, row: 1 },
                Cell { col: 0, row: 2 },
                Cell { col: 0, row: 3 }
            ]
        );
        assert!(l.free_cells(0).is_empty());
        // Empty and forged-dimension layouts stay bounded.
        let empty = DesktopLayout::new(2, 2);
        assert_eq!(empty.digest().bounds, None);
        assert_eq!(empty.digest().occupancy_permille, 0);
        let mut forged = layout();
        forged.cols = u32::MAX;
        forged.rows = 0;
        assert_eq!(forged.digest().capacity_cells, 0);
        assert!(forged.free_cells(usize::MAX).is_empty());
    }

    #[test]
    fn diff_reports_added_removed_moved_and_settings() {
        let before = layout();
        let mut after = before.clone();
        after.move_to("a", Cell { col: 1, row: 0 }).unwrap();
        after.remove("c");
        after.add(meta("d")).unwrap();
        after.show_icons = false;
        let diff = before.diff_to(&after);
        assert_eq!(diff.added, ["d"]);
        assert_eq!(diff.removed, ["c"]);
        assert_eq!(diff.moved.len(), 1);
        assert_eq!(diff.moved[0].name, "a");
        assert_eq!(diff.unchanged, 1);
        assert!(diff.settings_changed);
        assert_eq!(diff.icon_delta, 0);
        assert!(!diff.is_empty());
        assert!(before.diff_to(&before.clone()).is_empty());
        let empty = DesktopLayout::new(4, 4);
        assert_eq!(empty.diff_to(&before).icon_delta, 3);
        assert_eq!(before.diff_to(&empty).icon_delta, -3);
    }

    #[test]
    fn align_moves_to_selection_edge_atomically() {
        let mut l = layout();
        // Align left: b and c join a's column, rows kept.
        let moves = l
            .plan_align(&["c", "a", "b", "b"], AlignEdge::Left)
            .unwrap();
        assert_eq!(moves.len(), 2, "a already on the edge, dup counted once");
        assert_eq!(l.apply_align(&moves), Ok(2));
        assert_eq!(l.cell_of("b"), Some(Cell { col: 0, row: 1 }));
        assert_eq!(l.cell_of("c"), Some(Cell { col: 0, row: 3 }));
        // One-call form, other edges.
        l.move_to("c", Cell { col: 3, row: 3 }).unwrap();
        assert_eq!(l.align(&["b", "c"], AlignEdge::Right), Ok(1));
        assert_eq!(l.cell_of("b"), Some(Cell { col: 3, row: 1 }));
        // Aligning the whole column to the bottom would stack
        // a and b onto c's stationary cell: refused whole.
        assert_eq!(
            l.plan_align(&["a", "b", "c"], AlignEdge::Bottom),
            Err(LayoutError::CellOccupied)
        );
        assert_eq!(l.align(&[], AlignEdge::Top), Ok(0));
        assert_eq!(
            l.plan_align(&["ghost"], AlignEdge::Top),
            Err(LayoutError::UnknownIcon)
        );
        let many = vec!["a"; MAX_ICONS + 1];
        assert_eq!(
            l.plan_align(&many, AlignEdge::Top),
            Err(LayoutError::CapacityFull)
        );
    }

    #[test]
    fn align_refuses_collisions_stale_legs_and_auto_arrange() {
        // a and b share a row: aligning left stacks them.
        let mut l = DesktopLayout::new(4, 4);
        l.add(meta("a")).unwrap();
        l.add(meta("b")).unwrap();
        l.move_to("b", Cell { col: 2, row: 0 }).unwrap();
        assert_eq!(
            l.plan_align(&["a", "b"], AlignEdge::Left),
            Err(LayoutError::CellOccupied)
        );
        // Collision with an icon outside the selection.
        let mut l = layout();
        l.move_to("a", Cell { col: 0, row: 1 }).unwrap();
        assert_eq!(
            l.plan_align(&["a", "c"], AlignEdge::Right),
            Err(LayoutError::CellOccupied),
            "a would land on b"
        );
        // Stale leg: icon moved after planning.
        let mut l = layout();
        let moves = l.plan_align(&["a", "b"], AlignEdge::Left).unwrap();
        l.move_to("b", Cell { col: 3, row: 1 }).unwrap();
        assert_eq!(l.apply_align(&moves), Err(LayoutError::UnknownIcon));
        assert_eq!(l.cell_of("a"), Some(Cell { col: 0, row: 0 }), "a untouched");
        // Auto-arrange owns placement.
        l.set_mode(ArrangeMode::AutoArrange);
        assert_eq!(
            l.plan_align(&["a"], AlignEdge::Left),
            Err(LayoutError::AutoArrangeOwnsPlacement)
        );
        assert_eq!(
            l.apply_align(&[]),
            Err(LayoutError::AutoArrangeOwnsPlacement)
        );
    }
}

// ---------------------------------------------------------------- scope: distribute, free-block placement

/// Axis a selection is distributed along (context-menu
/// "distribute horizontally / vertically").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DistributeAxis {
    Horizontal,
    Vertical,
}

impl DistributeAxis {
    pub fn token(self) -> &'static str {
        match self {
            DistributeAxis::Horizontal => "horizontal",
            DistributeAxis::Vertical => "vertical",
        }
    }
}

/// Why a free-block search refuses before scanning.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FreeBlockRefusal {
    /// A zero width or height block places nothing.
    ZeroSize,
    /// The block is wider/taller than the visible grid.
    ExceedsGrid,
}

/// Result of looking for a rectangular run of free cells
/// (placing a desktop widget, a pinned folder preview, or
/// a block of new icons without splitting it). `origin` is
/// the first fit in column-major order, matching how icons
/// fill the surface; `None` with no refusal means the grid
/// is too fragmented for the block, which is exactly when
/// the caller should offer to tidy instead.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FreeBlockPlan {
    pub origin: Option<Cell>,
    pub width: u32,
    pub height: u32,
    /// Candidate origins actually examined (bounded by the
    /// clamped grid, at most `MAX_GRID_DIM` squared).
    pub scanned_origins: u64,
    /// Distinct occupied visible cells.
    pub occupied_cells: usize,
    /// Unoccupied visible cells.
    pub free_cells: u64,
    pub refusal: Option<FreeBlockRefusal>,
}

impl FreeBlockPlan {
    pub fn fits(&self) -> bool {
        self.origin.is_some()
    }

    pub fn summary(&self) -> String {
        match (self.refusal, self.origin) {
            (Some(_), _) => format!("free block {}x{} refused", self.width, self.height),
            (None, Some(cell)) => format!(
                "free block {}x{} at column {}, row {}",
                self.width, self.height, cell.col, cell.row
            ),
            (None, None) => format!(
                "no free {}x{} block ({} free cell(s), fragmented)",
                self.width, self.height, self.free_cells
            ),
        }
    }
}

impl DesktopLayout {
    /// Plan distributing a selection evenly along `axis`
    /// between its two extreme icons, which stay put; the
    /// icons between them move to evenly spaced cells
    /// (rounded to the nearest cell, order preserved).
    /// Fewer than three icons are already distributed and
    /// plan no moves. A span too tight to give every icon
    /// its own cell refuses with `CellOccupied` rather than
    /// stacking icons, as does landing on an icon outside
    /// the selection. Duplicate names count once.
    pub fn plan_distribute(
        &self,
        names: &[&str],
        axis: DistributeAxis,
    ) -> Result<Vec<IconMove>, LayoutError> {
        if self.mode == ArrangeMode::AutoArrange {
            return Err(LayoutError::AutoArrangeOwnsPlacement);
        }
        if names.len() > MAX_ICONS {
            return Err(LayoutError::CapacityFull);
        }
        let selected: BTreeSet<&str> = names.iter().copied().collect();
        let mut cells: Vec<(&str, Cell)> = Vec::with_capacity(selected.len());
        for name in &selected {
            cells.push((name, self.cell_of(name).ok_or(LayoutError::UnknownIcon)?));
        }
        if cells.len() < 3 {
            return Ok(Vec::new());
        }
        // Order along the axis; ties break on the other axis
        // then name, so equal-coordinate selections still
        // distribute deterministically.
        let key = |c: Cell| match axis {
            DistributeAxis::Horizontal => (c.col, c.row),
            DistributeAxis::Vertical => (c.row, c.col),
        };
        cells.sort_by(|a, b| key(a.1).cmp(&key(b.1)).then_with(|| a.0.cmp(b.0)));
        let coord = |c: Cell| match axis {
            DistributeAxis::Horizontal => c.col,
            DistributeAxis::Vertical => c.row,
        };
        let first = coord(cells[0].1);
        let last = coord(cells[cells.len() - 1].1);
        let span = u64::from(last.saturating_sub(first));
        let steps = (cells.len() - 1) as u64;
        if span < steps {
            // Not enough distinct cells between the extremes.
            return Err(LayoutError::CellOccupied);
        }
        let mut moves = Vec::new();
        for (i, (name, from)) in cells.iter().enumerate() {
            // Rounded evenly spaced target; span >= steps
            // keeps consecutive targets at least one cell
            // apart, so no two legs share a target.
            let target = first as u64 + (i as u64 * span + steps / 2) / steps;
            let to = match axis {
                DistributeAxis::Horizontal => Cell {
                    col: target as u32,
                    row: from.row,
                },
                DistributeAxis::Vertical => Cell {
                    col: from.col,
                    row: target as u32,
                },
            };
            if !self.in_bounds(to) {
                return Err(LayoutError::OutOfBounds);
            }
            if to != *from {
                moves.push(IconMove {
                    name: (*name).to_string(),
                    from: *from,
                    to,
                });
            }
        }
        // Only icons with legs vacate; an extreme icon that
        // stays put is a collision target like any other.
        let leg_names: BTreeSet<&str> = moves.iter().map(|m| m.name.as_str()).collect();
        self.check_group_targets(&leg_names, &moves)?;
        Ok(moves)
    }

    /// Apply distribution legs from
    /// [`DesktopLayout::plan_distribute`] atomically,
    /// re-validating against the current layout exactly as
    /// [`DesktopLayout::apply_align`] does.
    pub fn apply_distribute(&mut self, moves: &[IconMove]) -> Result<usize, LayoutError> {
        if self.mode == ArrangeMode::AutoArrange {
            return Err(LayoutError::AutoArrangeOwnsPlacement);
        }
        if moves.len() > MAX_ICONS {
            return Err(LayoutError::CapacityFull);
        }
        let moving: BTreeSet<&str> = moves.iter().map(|m| m.name.as_str()).collect();
        if moving.len() != moves.len() {
            return Err(LayoutError::DuplicateIcon);
        }
        for m in moves {
            if self.cell_of(&m.name) != Some(m.from) {
                return Err(LayoutError::UnknownIcon);
            }
            if !self.in_bounds(m.to) {
                return Err(LayoutError::OutOfBounds);
            }
        }
        self.check_group_targets(&moving, moves)?;
        for m in moves {
            self.cells.remove(&m.name);
        }
        for m in moves {
            self.cells.insert(m.name.clone(), m.to);
        }
        Ok(moves.len())
    }

    /// Plan and apply a distribution in one call.
    pub fn distribute(
        &mut self,
        names: &[&str],
        axis: DistributeAxis,
    ) -> Result<usize, LayoutError> {
        let moves = self.plan_distribute(names, axis)?;
        self.apply_distribute(&moves)
    }

    /// Find the first `width`x`height` block of free visible
    /// cells in column-major origin order. A summed-area
    /// table over the clamped grid makes each candidate an
    /// O(1) check, so the whole search is bounded by
    /// `MAX_GRID_DIM` squared cells however forged the
    /// stored dimensions or icon cells are; overflow icons
    /// outside the visible grid do not block placement.
    pub fn find_free_block(&self, width: u32, height: u32) -> FreeBlockPlan {
        let (cols, rows) = self.search_dims();
        let capacity = u64::from(cols).saturating_mul(u64::from(rows));
        let occupied: BTreeSet<Cell> = self
            .cells
            .values()
            .copied()
            .filter(|c| c.col < cols && c.row < rows)
            .collect();
        let mut plan = FreeBlockPlan {
            origin: None,
            width,
            height,
            scanned_origins: 0,
            occupied_cells: occupied.len(),
            free_cells: capacity.saturating_sub(occupied.len() as u64),
            refusal: None,
        };
        if width == 0 || height == 0 {
            plan.refusal = Some(FreeBlockRefusal::ZeroSize);
            return plan;
        }
        if width > cols || height > rows {
            plan.refusal = Some(FreeBlockRefusal::ExceedsGrid);
            return plan;
        }
        // Summed-area table, (cols+1) x (rows+1), indexed
        // [col][row] with a zero border on the low edges.
        let stride = rows as usize + 1;
        let mut table = vec![0u32; (cols as usize + 1) * stride];
        for col in 0..cols {
            let mut column_run = 0u32;
            for row in 0..rows {
                if occupied.contains(&Cell { col, row }) {
                    column_run += 1;
                }
                table[(col as usize + 1) * stride + row as usize + 1] =
                    table[col as usize * stride + row as usize + 1] + column_run;
            }
        }
        let block_occupied = |col: u32, row: u32| -> u32 {
            let (c0, r0) = (col as usize, row as usize);
            let (c1, r1) = (c0 + width as usize, r0 + height as usize);
            table[c1 * stride + r1] + table[c0 * stride + r0]
                - table[c1 * stride + r0]
                - table[c0 * stride + r1]
        };
        for col in 0..=(cols - width) {
            for row in 0..=(rows - height) {
                plan.scanned_origins += 1;
                if block_occupied(col, row) == 0 {
                    plan.origin = Some(Cell { col, row });
                    return plan;
                }
            }
        }
        plan
    }
}

#[cfg(test)]
mod distribute_free_block_tests {
    use super::*;

    fn meta(name: &str) -> IconMeta {
        IconMeta {
            name: name.to_string(),
            kind_rank: 9,
            modified_unix: 0,
            size_bytes: 0,
        }
    }

    fn placed(cols: u32, rows: u32, spots: &[(&str, u32, u32)]) -> DesktopLayout {
        let mut layout = DesktopLayout::new(cols, rows);
        for (name, col, row) in spots {
            layout.add(meta(name)).unwrap();
            layout
                .move_to(
                    name,
                    Cell {
                        col: *col,
                        row: *row,
                    },
                )
                .unwrap();
        }
        layout
    }

    #[test]
    fn distribute_spaces_selection_between_extremes() {
        let mut layout = placed(10, 4, &[("a", 0, 1), ("b", 1, 1), ("c", 2, 1), ("d", 9, 1)]);
        let moves = layout
            .plan_distribute(&["d", "b", "a", "c", "b"], DistributeAxis::Horizontal)
            .unwrap();
        // Extremes a/d stay; b and c land on 3 and 6.
        assert_eq!(moves.len(), 2);
        assert_eq!(layout.apply_distribute(&moves), Ok(2));
        assert_eq!(layout.cell_of("b"), Some(Cell { col: 3, row: 1 }));
        assert_eq!(layout.cell_of("c"), Some(Cell { col: 6, row: 1 }));
        assert_eq!(layout.cell_of("d"), Some(Cell { col: 9, row: 1 }));
        // Vertical distribution preserves columns.
        let mut layout = placed(4, 10, &[("a", 2, 0), ("b", 2, 8), ("c", 2, 9)]);
        assert_eq!(
            layout.distribute(&["a", "b", "c"], DistributeAxis::Vertical),
            Ok(1)
        );
        assert_eq!(layout.cell_of("b"), Some(Cell { col: 2, row: 5 }));
        // Fewer than three icons are already distributed.
        assert_eq!(
            layout.plan_distribute(&["a", "c"], DistributeAxis::Vertical),
            Ok(Vec::new())
        );
        assert_eq!(DistributeAxis::Horizontal.token(), "horizontal");
    }

    #[test]
    fn distribute_refuses_tight_spans_collisions_and_stale_legs() {
        // Three icons sharing one column cannot spread
        // horizontally without stacking.
        let layout = placed(6, 4, &[("a", 1, 0), ("b", 1, 1), ("c", 1, 2)]);
        assert_eq!(
            layout.plan_distribute(&["a", "b", "c"], DistributeAxis::Horizontal),
            Err(LayoutError::CellOccupied)
        );
        // An unselected icon sits where b would land.
        let layout = placed(10, 4, &[("a", 0, 0), ("b", 1, 0), ("c", 9, 0), ("x", 5, 0)]);
        assert_eq!(
            layout.plan_distribute(&["a", "b", "c"], DistributeAxis::Horizontal),
            Err(LayoutError::CellOccupied)
        );
        // Unknown icon and auto-arrange refuse whole.
        assert_eq!(
            layout.plan_distribute(&["a", "nope", "c"], DistributeAxis::Horizontal),
            Err(LayoutError::UnknownIcon)
        );
        let mut layout = placed(10, 4, &[("a", 0, 0), ("b", 1, 0), ("c", 9, 0)]);
        let moves = layout
            .plan_distribute(&["a", "b", "c"], DistributeAxis::Horizontal)
            .unwrap();
        layout.move_to("b", Cell { col: 2, row: 0 }).unwrap();
        assert_eq!(
            layout.apply_distribute(&moves),
            Err(LayoutError::UnknownIcon)
        );
        assert_eq!(layout.cell_of("b"), Some(Cell { col: 2, row: 0 }));
        layout.set_mode(ArrangeMode::AutoArrange);
        assert_eq!(
            layout.plan_distribute(&["a", "b", "c"], DistributeAxis::Horizontal),
            Err(LayoutError::AutoArrangeOwnsPlacement)
        );
    }

    #[test]
    fn free_block_finds_first_fit_and_reports_fragmentation() {
        // Column 0 full; a 2x2 block first fits at column 1.
        let layout = placed(4, 3, &[("a", 0, 0), ("b", 0, 1), ("c", 0, 2), ("d", 2, 0)]);
        let plan = layout.find_free_block(2, 2);
        assert!(plan.fits());
        assert_eq!(plan.origin, Some(Cell { col: 1, row: 1 }));
        assert_eq!(plan.occupied_cells, 4);
        assert_eq!(plan.free_cells, 8);
        assert!(plan.summary().contains("column 1, row 1"));
        // Checkerboard: free cells exist, no 2x2 block does.
        let layout = placed(2, 2, &[("a", 0, 0), ("b", 1, 1)]);
        let plan = layout.find_free_block(2, 2);
        assert!(!plan.fits());
        assert_eq!(plan.refusal, None);
        assert_eq!(plan.free_cells, 2);
        assert!(plan.summary().contains("fragmented"));
        // Whole-grid block on an empty desktop.
        let layout = DesktopLayout::new(3, 3);
        assert_eq!(
            layout.find_free_block(3, 3).origin,
            Some(Cell { col: 0, row: 0 })
        );
    }

    #[test]
    fn free_block_refuses_and_bounds_forged_grids() {
        let mut layout = placed(4, 4, &[("a", 0, 0)]);
        assert_eq!(
            layout.find_free_block(0, 2).refusal,
            Some(FreeBlockRefusal::ZeroSize)
        );
        assert_eq!(
            layout.find_free_block(5, 2).refusal,
            Some(FreeBlockRefusal::ExceedsGrid)
        );
        assert_eq!(
            layout.find_free_block(u32::MAX, u32::MAX).refusal,
            Some(FreeBlockRefusal::ExceedsGrid)
        );
        // Forged pub dims clamp to MAX_GRID_DIM for the scan.
        layout.cols = u32::MAX;
        layout.rows = u32::MAX;
        let plan = layout.find_free_block(2, 2);
        assert!(plan.fits());
        assert!(plan.scanned_origins <= u64::from(MAX_GRID_DIM) * u64::from(MAX_GRID_DIM));
    }
}
