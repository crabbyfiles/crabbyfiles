//! Explorer "Group by" depth, multi-key sorting, structured in-folder
//! filtering, and selection summaries (Leap-4).
//!
//! Pure model code over [`Entry`] slices: no filesystem access, no clock
//! reads (callers pass `now_unix` and the local UTC offset), so every
//! bucket boundary is deterministic and unit-testable. The app layer
//! renders group headers from [`EntryGroup`] and persists collapsed
//! groups via [`CollapsedGroups`] serialization.

use std::cmp::Ordering;
use std::collections::{BTreeSet, HashMap, HashSet};

use crate::entry::{natural_cmp, Entry, Kind, SortKey};

// ---------------------------------------------------------------------
// Civil date helpers (proleptic Gregorian, Howard Hinnant's algorithm)
// ---------------------------------------------------------------------

/// Days since 1970-01-01 for a civil date. Valid for any year.
pub fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    foundation::time::days_from_civil(y, m, d)
}

/// Civil (year, month, day) for days since 1970-01-01.
pub fn civil_from_days(z: i64) -> (i64, u32, u32) {
    foundation::time::civil_from_days(z)
}

/// Local day number (days since epoch in the caller's timezone) for a
/// Unix timestamp and a UTC offset in minutes (e.g. -300 for EST).
pub fn local_day(unix: i64, offset_minutes: i32) -> i64 {
    (unix + i64::from(offset_minutes) * 60).div_euclid(86_400)
}

/// Weekday of a day number: 0 = Monday .. 6 = Sunday.
/// 1970-01-01 was a Thursday.
pub fn weekday_mon0(day: i64) -> i64 {
    (day + 3).rem_euclid(7)
}

fn is_leap(y: i64) -> bool {
    foundation::time::is_leap_year(y)
}

fn days_in_month(y: i64, m: u32) -> u32 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap(y) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Parse a strict `YYYY-MM-DD` date to a day number, rejecting
/// impossible dates (2026-02-30) rather than rolling over.
pub fn parse_date(s: &str) -> Option<i64> {
    // Strict YYYY-MM-DD: exactly 4-2-2 ASCII digits. Signed,
    // unpadded, or over-wide fields are not this format, and an
    // unbounded year must not overflow the civil-date arithmetic.
    let b = s.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    if !b
        .iter()
        .enumerate()
        .all(|(i, c)| i == 4 || i == 7 || c.is_ascii_digit())
    {
        return None;
    }
    let y: i64 = s[..4].parse().ok()?;
    let m: u32 = s[5..7].parse().ok()?;
    let d: u32 = s[8..10].parse().ok()?;
    if y == 0 || !(1..=12).contains(&m) || d == 0 || d > days_in_month(y, m) {
        return None;
    }
    Some(days_from_civil(y, m, d))
}

// ---------------------------------------------------------------------
// Grouping
// ---------------------------------------------------------------------

/// What a listing is grouped by (Explorer's "Group by" menu).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum GroupKey {
    #[default]
    None,
    Name,
    Type,
    Size,
    Modified,
    Extension,
}

impl GroupKey {
    pub fn label(self) -> &'static str {
        match self {
            GroupKey::None => "None",
            GroupKey::Name => "Name",
            GroupKey::Type => "Type",
            GroupKey::Size => "Size",
            GroupKey::Modified => "Date modified",
            GroupKey::Extension => "Extension",
        }
    }

    pub fn from_str(s: &str) -> Option<GroupKey> {
        // ASCII case-insensitive compare in place: the previous
        // `to_ascii_lowercase` allocated a String per call.
        if s.eq_ignore_ascii_case("none") || s.eq_ignore_ascii_case("off") {
            Some(GroupKey::None)
        } else if s.eq_ignore_ascii_case("name") {
            Some(GroupKey::Name)
        } else if s.eq_ignore_ascii_case("type") || s.eq_ignore_ascii_case("kind") {
            Some(GroupKey::Type)
        } else if s.eq_ignore_ascii_case("size") {
            Some(GroupKey::Size)
        } else if s.eq_ignore_ascii_case("modified") || s.eq_ignore_ascii_case("date") {
            Some(GroupKey::Modified)
        } else if s.eq_ignore_ascii_case("extension") || s.eq_ignore_ascii_case("ext") {
            Some(GroupKey::Extension)
        } else {
            None
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            GroupKey::None => "none",
            GroupKey::Name => "name",
            GroupKey::Type => "type",
            GroupKey::Size => "size",
            GroupKey::Modified => "modified",
            GroupKey::Extension => "extension",
        }
    }
}

/// One rendered group: a header label plus the indices (into the
/// caller's entry slice) that belong to it, in display order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryGroup {
    /// Stable identity for collapse persistence (never localized).
    pub id: String,
    pub label: String,
    pub indices: Vec<usize>,
    /// Sum of file sizes in the group (folders count 0).
    pub total_size: u64,
    pub folder_count: usize,
}

impl EntryGroup {
    pub fn count(&self) -> usize {
        self.indices.len()
    }
}

/// Explorer-style relative date bucket for a modification day, given
/// today's local day. Returns (stable id, label, rank) where rank
/// orders buckets newest-first when ascending is false.
pub fn date_bucket(modified_day: i64, today: i64) -> (&'static str, &'static str, i64) {
    if modified_day > today {
        return ("future", "Future", 0);
    }
    if modified_day == today {
        return ("today", "Today", 1);
    }
    if modified_day == today - 1 {
        return ("yesterday", "Yesterday", 2);
    }
    // Weeks start Monday, matching Explorer's This week / Last week.
    let this_week_start = today - weekday_mon0(today);
    if modified_day >= this_week_start {
        return ("this-week", "This week", 3);
    }
    if modified_day >= this_week_start - 7 {
        return ("last-week", "Last week", 4);
    }
    let (ty, tm, _) = civil_from_days(today);
    let (my, mm, _) = civil_from_days(modified_day);
    if my == ty && mm == tm {
        return ("this-month", "This month", 5);
    }
    let (py, pm) = if tm == 1 { (ty - 1, 12) } else { (ty, tm - 1) };
    if my == py && mm == pm {
        return ("last-month", "Last month", 6);
    }
    if my == ty {
        return ("earlier-this-year", "Earlier this year", 7);
    }
    if my == ty - 1 {
        return ("last-year", "Last year", 8);
    }
    ("long-ago", "A long time ago", 9)
}

/// Explorer size buckets: (id, label, rank, exclusive upper bound).
const SIZE_BUCKETS: &[(&str, &str, u64)] = &[
    ("empty", "Empty (0 KB)", 1),
    ("tiny", "Tiny (0 - 16 KB)", 16 * 1024),
    ("small", "Small (16 KB - 1 MB)", 1024 * 1024),
    ("medium", "Medium (1 - 128 MB)", 128 * 1024 * 1024),
    ("large", "Large (128 MB - 1 GB)", 1024 * 1024 * 1024),
    ("huge", "Huge (1 - 4 GB)", 4 * 1024 * 1024 * 1024),
    ("gigantic", "Gigantic (> 4 GB)", u64::MAX),
];

pub fn size_bucket(size: u64) -> (&'static str, &'static str, i64) {
    for (i, (id, label, upper)) in SIZE_BUCKETS.iter().enumerate() {
        if size < *upper {
            return (id, label, i as i64);
        }
    }
    let last = SIZE_BUCKETS.len() - 1;
    (SIZE_BUCKETS[last].0, SIZE_BUCKETS[last].1, last as i64)
}

/// Explorer name buckets: A-H, I-P, Q-Z, 0-9, Other.
pub fn name_bucket(name: &str) -> (&'static str, &'static str, i64) {
    match name.chars().next() {
        Some(c) if c.is_ascii_digit() => ("0-9", "0 - 9", 0),
        Some(c) => match c.to_ascii_uppercase() {
            'A'..='H' => ("a-h", "A - H", 1),
            'I'..='P' => ("i-p", "I - P", 2),
            'Q'..='Z' => ("q-z", "Q - Z", 3),
            _ => ("other", "Other", 4),
        },
        None => ("other", "Other", 4),
    }
}

/// Internal bucket metadata kept beside each [`EntryGroup`] for
/// ordering; the group itself owns the id/label strings.
struct Bucket {
    rank: i64,
    sort_text: String,
    is_folders: bool,
}

/// A bucket identity that can be looked up without allocating:
/// every bucket except a real extension has a static id, and an
/// extension bucket borrows the entry's extension. Within one
/// grouping call the [`GroupKey`] is fixed, so these keys cannot
/// collide across bucket kinds (the enum variants also keep a
/// fixed id distinct from an identical extension string).
#[derive(PartialEq, Eq, Hash)]
enum BucketKey<'a> {
    Fixed(&'static str),
    Extension(&'a str),
}

/// Everything needed to describe an entry's bucket, with string
/// allocation deferred until the bucket is first seen: grouping a
/// 100k-entry folder by extension previously formatted the bucket
/// id/label (and cloned them again) for every entry and then
/// linearly scanned the bucket list, O(entries * groups).
enum BucketDesc<'a> {
    Fixed {
        id: &'static str,
        label: &'static str,
        rank: i64,
        sort_text: &'static str,
    },
    Extension(&'a str),
}

impl BucketDesc<'_> {
    fn key(&self) -> BucketKey<'_> {
        match self {
            BucketDesc::Fixed { id, .. } => BucketKey::Fixed(id),
            BucketDesc::Extension(ext) => BucketKey::Extension(ext),
        }
    }

    /// Materialize (bucket metadata, group) on first sight.
    fn into_group(self) -> (Bucket, EntryGroup) {
        let (id, label, rank, sort_text) = match self {
            BucketDesc::Fixed {
                id,
                label,
                rank,
                sort_text,
            } => (
                id.to_string(),
                label.to_string(),
                rank,
                sort_text.to_string(),
            ),
            BucketDesc::Extension(ext) => {
                (format!("ext:{ext}"), format!(".{ext}"), 0, ext.to_string())
            }
        };
        let is_folders = id == "folders";
        (
            Bucket {
                rank,
                sort_text,
                is_folders,
            },
            EntryGroup {
                id,
                label,
                indices: Vec::new(),
                total_size: 0,
                folder_count: 0,
            },
        )
    }
}

const FOLDERS_BUCKET: BucketDesc<'static> = BucketDesc::Fixed {
    id: "folders",
    label: "Folders",
    rank: -1,
    sort_text: "",
};

fn bucket_desc<'a>(e: &'a Entry, key: GroupKey, today: i64, offset_minutes: i32) -> BucketDesc<'a> {
    match key {
        GroupKey::None => BucketDesc::Fixed {
            id: "all",
            label: "All items",
            rank: 0,
            sort_text: "",
        },
        GroupKey::Name => {
            let (id, label, rank) = name_bucket(&e.name);
            BucketDesc::Fixed {
                id,
                label,
                rank,
                sort_text: id,
            }
        }
        GroupKey::Type => {
            // Static id/sort text per kind: exactly
            // `type:{label lowercase}` / `{label lowercase}`.
            let (id, sort_text) = match e.kind {
                Kind::Folder => ("type:folder", "folder"),
                Kind::Image => ("type:image", "image"),
                Kind::Video => ("type:video", "video"),
                Kind::Audio => ("type:audio", "audio"),
                Kind::Document => ("type:document", "document"),
                Kind::Spreadsheet => ("type:spreadsheet", "spreadsheet"),
                Kind::Presentation => ("type:presentation", "presentation"),
                Kind::Archive => ("type:archive", "archive"),
                Kind::Code => ("type:code", "code"),
                Kind::Text => ("type:text", "text"),
                Kind::Executable => ("type:executable", "executable"),
                Kind::Link => ("type:link", "link"),
                Kind::Other => ("type:file", "file"),
            };
            BucketDesc::Fixed {
                id,
                label: e.kind.label(),
                rank: 0,
                sort_text,
            }
        }
        GroupKey::Size => {
            if e.is_dir {
                // Folders have no meaningful size bucket; Explorer
                // keeps them together ahead of sized files.
                FOLDERS_BUCKET
            } else {
                let (id, label, rank) = size_bucket(e.size);
                BucketDesc::Fixed {
                    id,
                    label,
                    rank,
                    sort_text: id,
                }
            }
        }
        GroupKey::Modified => {
            if e.modified_unix <= 0 {
                BucketDesc::Fixed {
                    id: "unknown-date",
                    label: "Unknown date",
                    rank: 10,
                    sort_text: "",
                }
            } else {
                let day = local_day(e.modified_unix, offset_minutes);
                let (id, label, rank) = date_bucket(day, today);
                // date_bucket ranks newest-first; group order wants
                // ascending = chronological (oldest bucket first),
                // unknown date (rank 10 above) last.
                BucketDesc::Fixed {
                    id,
                    label,
                    rank: 9 - rank,
                    sort_text: id,
                }
            }
        }
        GroupKey::Extension => {
            if e.is_dir {
                FOLDERS_BUCKET
            } else if e.extension.is_empty() {
                BucketDesc::Fixed {
                    id: "ext:none",
                    label: "No extension",
                    rank: 1,
                    sort_text: "\u{10ffff}",
                }
            } else {
                BucketDesc::Extension(&e.extension)
            }
        }
    }
}

/// Group entries for display. Input order is preserved inside each
/// group (callers sort first); groups are ordered by bucket rank
/// (then label) ascending, or fully reversed when `ascending` is
/// false — except the Folders group, which stays first in both
/// directions, matching folders-on-top sorting. Empty groups are
/// never emitted; `GroupKey::None` yields a single "All items" group
/// (or no group at all for an empty listing).
pub fn group_entries(
    entries: &[Entry],
    key: GroupKey,
    ascending: bool,
    now_unix: i64,
    offset_minutes: i32,
) -> Vec<EntryGroup> {
    group_indexed(
        entries.iter().enumerate().map(|(i, e)| (i, e)),
        key,
        ascending,
        now_unix,
        offset_minutes,
    )
}

/// Group a subset of a listing (the filtered visible indices, in
/// display order) without cloning entries. Returned group indices
/// are the caller's original indices, so a filtered + grouped view
/// maps straight back into the full entry list.
fn group_indexed<'a>(
    items: impl Iterator<Item = (usize, &'a Entry)>,
    key: GroupKey,
    ascending: bool,
    now_unix: i64,
    offset_minutes: i32,
) -> Vec<EntryGroup> {
    let today = local_day(now_unix, offset_minutes);
    // Preserve first-seen bucket order while collecting, then sort.
    // The map borrows bucket keys from the entries themselves, so
    // lookup is O(1) and allocates only when a bucket is first seen
    // (extension grouping of a huge folder can have thousands of
    // groups; the old linear scan was O(entries * groups)).
    let mut buckets: Vec<(Bucket, EntryGroup)> = Vec::new();
    let mut positions: HashMap<BucketKey<'_>, usize> = HashMap::new();
    for (i, e) in items {
        let desc = bucket_desc(e, key, today, offset_minutes);
        let pos = match positions.get(&desc.key()) {
            Some(&p) => p,
            None => {
                let p = buckets.len();
                positions.insert(
                    match &desc {
                        BucketDesc::Fixed { id, .. } => BucketKey::Fixed(id),
                        BucketDesc::Extension(ext) => BucketKey::Extension(ext),
                    },
                    p,
                );
                buckets.push(desc.into_group());
                p
            }
        };
        let group = &mut buckets[pos].1;
        group.indices.push(i);
        if e.is_dir {
            group.folder_count += 1;
        } else {
            group.total_size = group.total_size.saturating_add(e.size);
        }
    }
    buckets.sort_by(|(a, _), (b, _)| {
        // Folders group pinned first regardless of direction.
        if a.is_folders != b.is_folders {
            return if a.is_folders {
                Ordering::Less
            } else {
                Ordering::Greater
            };
        }
        let ord = a
            .rank
            .cmp(&b.rank)
            .then_with(|| natural_cmp(&a.sort_text, &b.sort_text));
        if ascending {
            ord
        } else {
            ord.reverse()
        }
    });
    buckets.into_iter().map(|(_, g)| g).collect()
}

/// Collapsed-group state, persisted per folder by the app layer.
/// Serializes as one group id per line, percent-escaping `%`, `\n`,
/// and `\r` inside ids (as `%25`/`%0A`/`%0D`) so an id carrying a
/// newline can never split into phantom groups on reload; plain ids
/// serialize unchanged, so stores written before escaping still
/// parse. Unknown ids are kept (a group may reappear when files
/// change) but bounded to avoid unbounded growth from a corrupt file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CollapsedGroups {
    ids: BTreeSet<String>,
}

pub const MAX_COLLAPSED_GROUPS: usize = 256;

/// Longest accepted group id, in bytes. Extension group ids are
/// `ext:` plus the raw extension, and a filename component can be
/// 255 bytes, so real ids reach ~259 bytes; 320 leaves headroom
/// while still bounding corrupt input. Enforced identically by
/// [`CollapsedGroups::toggle`], [`CollapsedGroups::set`],
/// [`CollapsedGroups::parse`], and [`CollapsedGroups::from_ids`]:
/// an empty or over-long id is refused, never truncated.
pub const MAX_COLLAPSED_GROUP_ID_BYTES: usize = 320;

fn valid_collapsed_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= MAX_COLLAPSED_GROUP_ID_BYTES
}

/// Escape the characters that would corrupt the one-id-per-line
/// form. Everything else (including non-ASCII) passes through.
fn escape_collapsed_id_into(id: &str, out: &mut String) {
    for c in id.chars() {
        match c {
            '%' => out.push_str("%25"),
            '\n' => out.push_str("%0A"),
            '\r' => out.push_str("%0D"),
            _ => out.push(c),
        }
    }
}

/// Strict inverse of [`escape_collapsed_id_into`]: only the canonical
/// codes it emits (`%25`/`%0A`/`%0D`) decode. A stray `%`, a
/// lowercase `%0a`, or any other escape is a line this writer did
/// not produce, so the line is refused rather than rewritten into
/// a different group id.
fn unescape_collapsed_id(line: &str) -> Option<String> {
    let mut out = String::with_capacity(line.len());
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        if c == '%' {
            match (chars.next(), chars.next()) {
                (Some('2'), Some('5')) => out.push('%'),
                (Some('0'), Some('A')) => out.push('\n'),
                (Some('0'), Some('D')) => out.push('\r'),
                _ => return None,
            }
        } else {
            out.push(c);
        }
    }
    Some(out)
}

impl CollapsedGroups {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_collapsed(&self, id: &str) -> bool {
        self.ids.contains(id)
    }

    /// Toggle one group; returns the actual collapsed state after
    /// the attempt, so a toggle refused by the group-count cap or
    /// the id-length cap honestly reports `false` instead of
    /// claiming a collapse that was never recorded.
    pub fn toggle(&mut self, id: &str) -> bool {
        if !self.ids.remove(id) {
            self.set(id, true);
        }
        self.is_collapsed(id)
    }

    pub fn set(&mut self, id: &str, collapsed: bool) {
        if collapsed {
            if valid_collapsed_id(id) && self.ids.len() < MAX_COLLAPSED_GROUPS {
                self.ids.insert(id.to_string());
            }
        } else {
            self.ids.remove(id);
        }
    }

    /// Build from raw ids (array-form stores, where each id is
    /// already its own string and needs no escaping). Applies the
    /// same validity and count caps as every other entry point:
    /// empty/over-long ids and ids past the cap are refused.
    pub fn from_ids<I, S>(ids: I) -> CollapsedGroups
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut out = CollapsedGroups::new();
        for id in ids {
            // Once the cap is reached every further id is refused
            // by `set`, so stop instead of scanning a huge input.
            if out.ids.len() >= MAX_COLLAPSED_GROUPS {
                break;
            }
            out.set(id.as_ref(), true);
        }
        out
    }

    pub fn collapse_all(&mut self, groups: &[EntryGroup]) {
        for g in groups {
            // At the cap `set` refuses every further id; a
            // 100k-group listing must not be scanned to no effect.
            if self.ids.len() >= MAX_COLLAPSED_GROUPS {
                break;
            }
            self.set(&g.id, true);
        }
    }

    pub fn expand_all(&mut self) {
        self.ids.clear();
    }

    pub fn len(&self) -> usize {
        self.ids.len()
    }

    pub fn is_empty(&self) -> bool {
        self.ids.is_empty()
    }

    /// Collapsed group ids in sorted order (for array-form stores
    /// such as the session / per-folder view sidecars).
    pub fn ids(&self) -> impl Iterator<Item = &str> {
        self.ids.iter().map(|s| s.as_str())
    }

    pub fn serialize(&self) -> String {
        // One buffer for the whole store instead of an escaped
        // String per id plus a join allocation.
        let mut out = String::new();
        for (i, id) in self.ids.iter().enumerate() {
            if i > 0 {
                out.push('\n');
            }
            escape_collapsed_id_into(id, &mut out);
        }
        out
    }

    pub fn parse(text: &str) -> CollapsedGroups {
        let mut out = CollapsedGroups::new();
        for line in text.lines() {
            if out.ids.len() >= MAX_COLLAPSED_GROUPS {
                break;
            }
            // Unescape first, then let `set` apply the shared
            // validity/cap rules to the decoded id. Lines with a
            // non-canonical escape are refused, not guessed at.
            // A line with no `%` needs no unescape allocation;
            // `set` makes the one owned copy that is kept.
            let line = line.trim();
            if line.contains('%') {
                if let Some(id) = unescape_collapsed_id(line) {
                    out.set(&id, true);
                }
            } else {
                out.set(line, true);
            }
        }
        out
    }

    /// Visible row count for a grouped listing: one header row per
    /// group plus member rows of expanded groups. Drives the
    /// virtualized viewport height.
    pub fn visible_rows(&self, groups: &[EntryGroup]) -> usize {
        groups
            .iter()
            .map(|g| {
                1 + if self.is_collapsed(&g.id) {
                    0
                } else {
                    g.count()
                }
            })
            .sum()
    }
}

// ---------------------------------------------------------------------
// Multi-key sorting
// ---------------------------------------------------------------------

// ---------------------------------------------------------------------
// Grouped visible order (app wiring): filtered indices -> display
// order with header bands and collapsed groups removed.
// ---------------------------------------------------------------------

/// One group header band in a grouped listing. `at` is the position
/// in the display order the band renders before; a collapsed group
/// contributes no rows, so its band sits at the position its first
/// row would have occupied (several bands may share one `at`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupHeader {
    pub at: usize,
    pub id: String,
    pub label: String,
    pub count: usize,
    pub total_size: u64,
    pub folder_count: usize,
    pub collapsed: bool,
}

/// Result of applying group-by to a filtered visible index list.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GroupedVisible {
    /// Entry indices in display order, collapsed groups excluded.
    pub order: Vec<usize>,
    /// Header bands in display order (empty when grouping is off).
    pub headers: Vec<GroupHeader>,
    pub group_count: usize,
    /// Rows hidden because their group is collapsed.
    pub hidden_by_collapse: usize,
}

/// Apply group-by to the filtered `visible` indices of `entries`.
/// Input order is preserved inside each group (callers sort first);
/// `GroupKey::None` is a passthrough with no headers. Out-of-range
/// visible indices are skipped rather than panicking, so a stale
/// filter result can never crash the listing.
pub fn grouped_visible_order(
    entries: &[Entry],
    visible: &[usize],
    key: GroupKey,
    ascending: bool,
    now_unix: i64,
    offset_minutes: i32,
    collapsed: &CollapsedGroups,
) -> GroupedVisible {
    if key == GroupKey::None {
        return GroupedVisible {
            order: visible
                .iter()
                .copied()
                .filter(|&i| i < entries.len())
                .collect(),
            headers: Vec::new(),
            group_count: 0,
            hidden_by_collapse: 0,
        };
    }
    let groups = group_indexed(
        visible
            .iter()
            .filter_map(|&i| entries.get(i).map(|e| (i, e))),
        key,
        ascending,
        now_unix,
        offset_minutes,
    );
    let mut out = GroupedVisible {
        group_count: groups.len(),
        ..Default::default()
    };
    for g in groups {
        let is_collapsed = collapsed.is_collapsed(&g.id);
        out.headers.push(GroupHeader {
            at: out.order.len(),
            id: g.id,
            label: g.label,
            count: g.indices.len(),
            total_size: g.total_size,
            folder_count: g.folder_count,
            collapsed: is_collapsed,
        });
        if is_collapsed {
            out.hidden_by_collapse += g.indices.len();
        } else {
            out.order.extend(g.indices);
        }
    }
    out
}

/// What a y offset inside grouped list content hits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupedHit {
    Header(usize),
    Row(usize),
    None,
}

/// Total scrollable height of a grouped list: rows plus header bands.
pub fn grouped_content_height(
    visible_len: usize,
    header_count: usize,
    row_h: f32,
    band_h: f32,
) -> f32 {
    visible_len as f32 * row_h + header_count as f32 * band_h
}

/// Y offset (from content top, before scroll) of display row `vi`.
/// O(log groups): headers are in display order (`at` non-decreasing),
/// so the band count is a binary search, not a scan — paint calls
/// this per visible row and a huge folder grouped by extension can
/// have thousands of groups.
pub fn grouped_row_top(vi: usize, headers: &[GroupHeader], row_h: f32, band_h: f32) -> f32 {
    let bands = headers.partition_point(|h| h.at <= vi);
    vi as f32 * row_h + bands as f32 * band_h
}

/// Index of the group owning display row `vi` (last header at or
/// before it; a collapsed group shares its `at` with the next, so
/// the last such header is the expanded owner). O(log groups).
fn grouped_owner(vi: usize, headers: &[GroupHeader]) -> usize {
    headers.partition_point(|h| h.at <= vi).saturating_sub(1)
}

/// Y offset of header band `index` (headers are in display order).
pub fn grouped_header_top(index: usize, headers: &[GroupHeader], row_h: f32, band_h: f32) -> f32 {
    match headers.get(index) {
        Some(h) => h.at as f32 * row_h + index as f32 * band_h,
        None => 0.0,
    }
}

/// Inverse of the row/band layout: map a content y offset (scroll
/// already added) to the header band or display row under it.
/// O(log groups) for headers in display order (`at`
/// non-decreasing, as [`grouped_visible_order`] emits and
/// [`grouped_row_top`] already assumes): band `i` tops at
/// `at * row_h + i * band_h` -- the same direct formula as
/// [`grouped_header_top`], so hit-testing inverts paint exactly --
/// and the row segment before it starts where the previous band
/// ended. The previous linear scan was O(groups) per hit, which
/// mouse-move hit-testing pays per event on extension-grouped
/// huge folders. A negative `band_h` (overlapping bands, outside
/// the layout contract) keeps the old linear scan verbatim.
pub fn grouped_hit(
    content_y: f32,
    visible_len: usize,
    headers: &[GroupHeader],
    row_h: f32,
    band_h: f32,
) -> GroupedHit {
    if content_y < 0.0 || row_h <= 0.0 {
        return GroupedHit::None;
    }
    if band_h < 0.0 {
        return grouped_hit_linear(content_y, visible_len, headers, row_h, band_h);
    }
    let band_top = |i: usize| headers[i].at as f32 * row_h + i as f32 * band_h;
    // First band whose bottom is below the point; every earlier
    // band and row segment ends at or above it. (Manual binary
    // search: the predicate needs the band index, which slice
    // `partition_point` does not pass.)
    let (mut lo, mut hi) = (0usize, headers.len());
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if content_y >= band_top(mid) + band_h {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    let i = lo;
    if i < headers.len() && content_y >= band_top(i) {
        return GroupedHit::Header(i);
    }
    // Row segment before band `i` (or the trailing segment when
    // `i == headers.len()`): it starts after band `i - 1`.
    let (row, pos) = if i == 0 {
        (0, 0.0)
    } else {
        (headers[i - 1].at, band_top(i - 1) + band_h)
    };
    let vi = row.saturating_add(((content_y - pos) / row_h) as usize);
    if vi < visible_len {
        GroupedHit::Row(vi)
    } else {
        GroupedHit::None
    }
}

fn grouped_hit_linear(
    content_y: f32,
    visible_len: usize,
    headers: &[GroupHeader],
    row_h: f32,
    band_h: f32,
) -> GroupedHit {
    let mut pos = 0.0f32;
    let mut row = 0usize;
    for (hi, h) in headers.iter().enumerate() {
        let rows_before = h.at.saturating_sub(row);
        let rows_h = rows_before as f32 * row_h;
        if content_y < pos + rows_h {
            let vi = row + ((content_y - pos) / row_h) as usize;
            return if vi < visible_len {
                GroupedHit::Row(vi)
            } else {
                GroupedHit::None
            };
        }
        pos += rows_h;
        row = h.at;
        if content_y < pos + band_h {
            return GroupedHit::Header(hi);
        }
        pos += band_h;
    }
    let vi = row + ((content_y - pos) / row_h) as usize;
    if vi < visible_len {
        GroupedHit::Row(vi)
    } else {
        GroupedHit::None
    }
}

// ---------------------------------------------------------------------
// Grouped grid geometry: header bands span the full grid width and
// each group starts on a fresh cell row (Explorer grid group-by).
// Draw, click hit-testing, wheel clamp, and keyboard scroll all
// share these so a band can never render where a click misses it.
// ---------------------------------------------------------------------

/// Visible rows owned by header `index`: from its `at` to the next
/// header's `at` (or the end of the display order). A collapsed
/// group owns zero visible rows.
fn grouped_segment_len(index: usize, visible_len: usize, headers: &[GroupHeader]) -> usize {
    let start = headers[index].at.min(visible_len);
    let end = headers
        .get(index + 1)
        .map(|h| h.at.min(visible_len))
        .unwrap_or(visible_len);
    end.saturating_sub(start)
}

fn grid_rows_for(count: usize, cols: usize) -> usize {
    count.div_ceil(cols.max(1))
}

/// Total scrollable height of a grouped grid: one band per group
/// plus each group's cell rows. Without headers this is the plain
/// grid height.
pub fn grouped_grid_content_height(
    visible_len: usize,
    headers: &[GroupHeader],
    cols: usize,
    cell_h: f32,
    band_h: f32,
) -> f32 {
    if headers.is_empty() {
        return grid_rows_for(visible_len, cols) as f32 * cell_h;
    }
    headers
        .iter()
        .enumerate()
        .map(|(i, _)| {
            band_h
                + grid_rows_for(grouped_segment_len(i, visible_len, headers), cols) as f32 * cell_h
        })
        .sum()
}

/// Y offset (from content top, before scroll) of header band
/// `index` in a grouped grid.
pub fn grouped_grid_header_top(
    index: usize,
    visible_len: usize,
    headers: &[GroupHeader],
    cols: usize,
    cell_h: f32,
    band_h: f32,
) -> f32 {
    let mut y = 0.0f32;
    for i in 0..index.min(headers.len()) {
        y += band_h
            + grid_rows_for(grouped_segment_len(i, visible_len, headers), cols) as f32 * cell_h;
    }
    y
}

/// Y offset of the cell row holding display index `vi` in a grouped
/// grid (the column is `vi`'s offset within its group, modulo
/// `cols` — see [`grouped_grid_col`]). O(groups) via
/// [`grouped_grid_header_top`]; per-cell paint should use
/// [`grouped_grid_cell_top_with_tops`] instead.
pub fn grouped_grid_cell_top(
    vi: usize,
    visible_len: usize,
    headers: &[GroupHeader],
    cols: usize,
    cell_h: f32,
    band_h: f32,
) -> f32 {
    if headers.is_empty() {
        return (vi / cols.max(1)) as f32 * cell_h;
    }
    let owner = grouped_owner(vi, headers);
    let within = vi.saturating_sub(headers[owner].at);
    grouped_grid_header_top(owner, visible_len, headers, cols, cell_h, band_h)
        + band_h
        + (within / cols.max(1)) as f32 * cell_h
}

/// Header-band tops for every group in a grouped grid, in one
/// O(groups) pass. Paint must use this (plus
/// [`grouped_grid_cell_top_with_tops`]) instead of calling
/// [`grouped_grid_header_top`] per band/cell, which is O(groups)
/// each and O(groups^2) per frame on extension-grouped huge
/// folders.
pub fn grouped_grid_header_tops(
    visible_len: usize,
    headers: &[GroupHeader],
    cols: usize,
    cell_h: f32,
    band_h: f32,
) -> Vec<f32> {
    let mut tops = Vec::with_capacity(headers.len());
    let mut y = 0.0f32;
    for i in 0..headers.len() {
        tops.push(y);
        y += band_h
            + grid_rows_for(grouped_segment_len(i, visible_len, headers), cols) as f32 * cell_h;
    }
    tops
}

/// [`grouped_grid_cell_top`] with precomputed header tops:
/// O(log groups) per cell.
pub fn grouped_grid_cell_top_with_tops(
    vi: usize,
    headers: &[GroupHeader],
    header_tops: &[f32],
    cols: usize,
    cell_h: f32,
    band_h: f32,
) -> f32 {
    if headers.is_empty() {
        return (vi / cols.max(1)) as f32 * cell_h;
    }
    let owner = grouped_owner(vi, headers);
    let within = vi.saturating_sub(headers[owner].at);
    header_tops.get(owner).copied().unwrap_or(0.0) + band_h + (within / cols.max(1)) as f32 * cell_h
}

/// Column of display index `vi` within its group row.
pub fn grouped_grid_col(vi: usize, headers: &[GroupHeader], cols: usize) -> usize {
    let cols = cols.max(1);
    if headers.is_empty() {
        return vi % cols;
    }
    let owner = grouped_owner(vi, headers);
    vi.saturating_sub(headers[owner].at) % cols
}

/// Inverse of the grouped-grid layout: map a content y offset
/// (scroll already added) to a header band or to the first display
/// index of the cell row under it (add the column for the cell).
///
/// Without precomputed tops this is O(groups) in general, and
/// that is a lower bound, not a missed trick: band `i` tops at
/// `i * band_h + cell_h * sum_{j < i} ceil(seg_j / cols)`, and
/// every earlier segment's remainder modulo `cols` moves that
/// sum, so an exact answer for a point near a band boundary
/// depends on every earlier header. Repeated hit-testing (mouse
/// move) must use [`grouped_grid_hit_with_tops`], whose tops are
/// computed once per layout. The cases where a direct formula
/// does exist are sublinear here, for headers in display order
/// (`at` non-decreasing, as [`grouped_visible_order`] emits and
/// [`grouped_hit`] already assumes):
///
/// - `cols <= 1`: segment rows are the segment lengths, the sum
///   telescopes to `min(at_i, visible) - min(at_0, visible)`, and
///   the hit is a binary search over direct-formula band tops.
/// - `visible_len == 0`: every segment is empty, band tops are
///   `i * band_h`, binary search again (exact for any `at`).
/// - A point past an O(1) upper bound on the total height
///   (segment lengths sum to at most `visible_len`, so total
///   cell rows are at most
///   `(visible_len + groups * (cols - 1)) / cols`) is `None`
///   without scanning: clicks below the last group of a huge
///   folder no longer walk every band.
///
/// A negative or non-finite `band_h`/`cell_h`/`content_y` keeps
/// the linear scan verbatim, as in [`grouped_hit`].
pub fn grouped_grid_hit(
    content_y: f32,
    visible_len: usize,
    headers: &[GroupHeader],
    cols: usize,
    cell_h: f32,
    band_h: f32,
) -> GroupedHit {
    if content_y < 0.0 || cell_h <= 0.0 {
        return GroupedHit::None;
    }
    if headers.is_empty() {
        let vi = (content_y / cell_h) as usize * cols.max(1);
        return if vi < visible_len {
            GroupedHit::Row(vi)
        } else {
            GroupedHit::None
        };
    }
    if band_h < 0.0 || !band_h.is_finite() || !cell_h.is_finite() || !content_y.is_finite() {
        return grouped_grid_hit_linear(content_y, visible_len, headers, cols, cell_h, band_h);
    }
    let cols = cols.max(1);
    if cols == 1 || visible_len == 0 {
        // Direct-formula band tops (see above); segment `i` is
        // `band_h + seg_i * cell_h` tall when `cols == 1` and
        // `band_h` tall when nothing is visible.
        let first_at = headers[0].at.min(visible_len);
        let top = |i: usize| {
            let rows_before = if cols == 1 {
                headers[i].at.min(visible_len).saturating_sub(first_at)
            } else {
                0
            };
            i as f32 * band_h + rows_before as f32 * cell_h
        };
        let segment_h = |i: usize| {
            band_h
                + if cols == 1 {
                    grouped_segment_len(i, visible_len, headers) as f32 * cell_h
                } else {
                    0.0
                }
        };
        // First segment whose bottom is below the point, as in
        // `grouped_grid_hit_with_tops`.
        let (mut lo, mut hi) = (0usize, headers.len());
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if content_y >= top(mid) + segment_h(mid) {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        if lo == headers.len() {
            return GroupedHit::None;
        }
        let pos = top(lo);
        if content_y < pos + band_h {
            return GroupedHit::Header(lo);
        }
        let seg = grouped_segment_len(lo, visible_len, headers);
        let row = ((content_y - pos - band_h) / cell_h) as usize;
        let vi = headers[lo].at + row * cols;
        return if vi < visible_len && vi < headers[lo].at + seg {
            GroupedHit::Row(vi)
        } else {
            GroupedHit::None
        };
    }
    // O(1) below-content reject (see above). The bound is exact
    // arithmetic on segment lengths; the slack covers the f32
    // rounding the linear scan's cumulative `pos` can accumulate
    // over `headers.len()` additions, so a point past the bound
    // is past every segment bottom the scan would compute.
    let max_rows =
        (visible_len as u128 + headers.len() as u128 * (cols as u128 - 1)) / cols as u128;
    let max_height = headers.len() as f64 * band_h as f64 + max_rows as f64 * cell_h as f64;
    if content_y as f64 >= max_height * (1.0 + headers.len() as f64 * 1e-6) + 1.0 {
        return GroupedHit::None;
    }
    grouped_grid_hit_linear(content_y, visible_len, headers, cols, cell_h, band_h)
}

/// The original linear grouped-grid hit scan, kept verbatim as
/// the fallback for out-of-contract geometry and as the
/// equivalence reference in tests. Segment row counts avoid the
/// `div_ceil` division for the common empty / single-row group;
/// the cumulative `pos` arithmetic order is unchanged, so band
/// boundaries land exactly where they always have.
fn grouped_grid_hit_linear(
    content_y: f32,
    visible_len: usize,
    headers: &[GroupHeader],
    cols: usize,
    cell_h: f32,
    band_h: f32,
) -> GroupedHit {
    let cols = cols.max(1);
    let mut pos = 0.0f32;
    for (hi, h) in headers.iter().enumerate() {
        if content_y < pos + band_h {
            return GroupedHit::Header(hi);
        }
        pos += band_h;
        let seg = grouped_segment_len(hi, visible_len, headers);
        let rows = if seg == 0 {
            0
        } else if seg <= cols {
            1
        } else {
            seg.div_ceil(cols)
        };
        let rows_h = rows as f32 * cell_h;
        if content_y < pos + rows_h {
            let row = ((content_y - pos) / cell_h) as usize;
            let vi = h.at + row * cols;
            return if vi < visible_len && vi < h.at + seg {
                GroupedHit::Row(vi)
            } else {
                GroupedHit::None
            };
        }
        pos += rows_h;
    }
    GroupedHit::None
}

/// [`grouped_grid_hit`] with precomputed header tops (from
/// [`grouped_grid_header_tops`] with the same arguments):
/// O(log groups) per hit instead of the linear scan, mirroring
/// [`grouped_grid_cell_top_with_tops`]. Mouse-move hit-testing on
/// an extension-grouped huge folder should use this; the tops
/// are computed once per frame/layout, not per event. A tops
/// slice that does not match `headers`, or a negative `band_h`,
/// falls back to the linear [`grouped_grid_hit`] verbatim.
pub fn grouped_grid_hit_with_tops(
    content_y: f32,
    visible_len: usize,
    headers: &[GroupHeader],
    header_tops: &[f32],
    cols: usize,
    cell_h: f32,
    band_h: f32,
) -> GroupedHit {
    if content_y < 0.0 || cell_h <= 0.0 {
        return GroupedHit::None;
    }
    if headers.is_empty() {
        let vi = (content_y / cell_h) as usize * cols.max(1);
        return if vi < visible_len {
            GroupedHit::Row(vi)
        } else {
            GroupedHit::None
        };
    }
    if band_h < 0.0 || header_tops.len() != headers.len() {
        return grouped_grid_hit(content_y, visible_len, headers, cols, cell_h, band_h);
    }
    let segment_h = |i: usize| {
        band_h + grid_rows_for(grouped_segment_len(i, visible_len, headers), cols) as f32 * cell_h
    };
    // First segment whose bottom is below the point.
    let (mut lo, mut hi) = (0usize, headers.len());
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if content_y >= header_tops[mid] + segment_h(mid) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    let hi = lo;
    if hi == headers.len() {
        return GroupedHit::None;
    }
    let pos = header_tops[hi];
    if content_y < pos + band_h {
        return GroupedHit::Header(hi);
    }
    let seg = grouped_segment_len(hi, visible_len, headers);
    let row = ((content_y - pos - band_h) / cell_h) as usize;
    let vi = headers[hi].at + row * cols.max(1);
    if vi < visible_len && vi < headers[hi].at + seg {
        GroupedHit::Row(vi)
    } else {
        GroupedHit::None
    }
}

// ---------------------------------------------------------------------
// Local UTC offset (Modified buckets / structured-filter dates use
// the local day, not the UTC day; trash DeletionDate is local time
// per the freedesktop spec). The TZif/POSIX parsers below are pure;
// `local_utc_offset_minutes` is the one resolver that reads the TZ
// environment / zoneinfo files on Unix and the Win32 timezone bias
// on Windows, so every caller agrees on what "local" means.
// ---------------------------------------------------------------------

/// UTC offset in minutes from TZif file bytes (`/etc/localtime`)
/// at `unix`. Handles TZif v1 and v2/v3/v4 (64-bit transition
/// block preferred). Returns None on any malformed/truncated input
/// rather than guessing an offset.
pub fn tzif_utc_offset_minutes(bytes: &[u8], unix: i64) -> Option<i32> {
    fn be32(b: &[u8], at: usize) -> Option<i64> {
        let s = b.get(at..at + 4)?;
        Some(i32::from_be_bytes([s[0], s[1], s[2], s[3]]) as i64)
    }
    // One TZif block: header (44 bytes) + transitions + type
    // indices + local-time types + abbreviations + leap records +
    // std/wall and UT indicators. Returns (offset, block_len).
    fn block(
        bytes: &[u8],
        start: usize,
        wide: bool,
    ) -> Option<(Option<i32>, usize, Vec<(i64, i32)>)> {
        if bytes.get(start..start + 4)? != b"TZif" {
            return None;
        }
        // Counts are signed on disk: a negative count cast to
        // usize is astronomically large, and the unchecked
        // block-length arithmetic below could then overflow
        // (panic in debug, wrap past the length check in
        // release). Reject negatives and bound every count by
        // the bytes actually present before allocating.
        let count = |at: usize| -> Option<usize> {
            let n = be32(bytes, at)?;
            (n >= 0 && (n as usize) <= bytes.len()).then_some(n as usize)
        };
        let isutcnt = count(start + 20)?;
        let isstdcnt = count(start + 24)?;
        let leapcnt = count(start + 28)?;
        let timecnt = count(start + 32)?;
        let typecnt = count(start + 36)?;
        let charcnt = count(start + 40)?;
        if typecnt == 0 || typecnt > 256 || timecnt > 100_000 {
            return None;
        }
        let trans_size = if wide { 8 } else { 4 };
        let mut at = start + 44;
        let mut transitions = Vec::with_capacity(timecnt);
        for _ in 0..timecnt {
            let t = if wide {
                let s = bytes.get(at..at + 8)?;
                i64::from_be_bytes(s.try_into().ok()?)
            } else {
                be32(bytes, at)?
            };
            transitions.push(t);
            at += trans_size;
        }
        let indices: Vec<usize> = (0..timecnt)
            .map(|i| bytes.get(at + i).map(|b| *b as usize))
            .collect::<Option<Vec<_>>>()?;
        at += timecnt;
        // Local-time types: gmtoff (i32 secs), isdst, abbr index.
        let mut offsets = Vec::with_capacity(typecnt);
        for i in 0..typecnt {
            let gmtoff = be32(bytes, at + i * 6)?;
            if !(-86_400..=86_400).contains(&gmtoff) {
                return None;
            }
            offsets.push((gmtoff / 60) as i32);
        }
        at = at
            .checked_add(typecnt * 6 + charcnt)?
            .checked_add(leapcnt.checked_mul(trans_size + 4)?)?
            .checked_add(isstdcnt + isutcnt)?;
        if at > bytes.len() {
            return None;
        }
        let mut timeline: Vec<(i64, i32)> = Vec::with_capacity(timecnt);
        for (t, idx) in transitions.into_iter().zip(indices) {
            timeline.push((t, *offsets.get(idx)?));
        }
        // Before the first transition the first non-DST type (or
        // simply the first type) applies, per tzfile(5) guidance.
        let initial = offsets.first().copied();
        Some((initial, at - start, timeline))
    }
    let version = *bytes.get(4)?;
    let (initial, len, timeline) = block(bytes, 0, false)?;
    let (initial, timeline) = if version >= b'2' {
        // Skip the v1 block; the second header starts a 64-bit one.
        match block(bytes, len, true) {
            Some((init2, _, tl2)) => (init2.or(initial), tl2),
            None => (initial, timeline),
        }
    } else {
        (initial, timeline)
    };
    let mut offset = initial?;
    for (t, off) in timeline {
        if unix >= t {
            offset = off;
        } else {
            break;
        }
    }
    Some(offset)
}

/// UTC offset in minutes from a POSIX `TZ` value with a fixed
/// offset, e.g. `EST5` (UTC-5), `CST-8` (UTC+8), `<+05:30>-5:30`.
/// POSIX offsets are what you add to local time to get UTC, so the
/// sign flips. DST rule suffixes (`EST5EDT,M3.2.0/2,...`) are not
/// evaluated — the standard-time offset is returned and the caller
/// prefers TZif data when available. Zone names (`America/New_York`,
/// `:Europe/Berlin`) return None: resolve those via TZif instead.
pub fn posix_tz_utc_offset_minutes(tz: &str) -> Option<i32> {
    let tz = tz.trim().trim_start_matches(':');
    // Skip the zone abbreviation: letters, or <...> quoted.
    let rest = if let Some(stripped) = tz.strip_prefix('<') {
        let end = stripped.find('>')?;
        &stripped[end + 1..]
    } else {
        let n = tz.chars().take_while(|c| c.is_ascii_alphabetic()).count();
        if n < 3 {
            return None;
        }
        &tz[n..]
    };
    // Offset: [+-]hh[:mm[:ss]] — required in POSIX form.
    let (sign, rest) = match rest.strip_prefix('-') {
        Some(r) => (-1i64, r),
        None => (1i64, rest.strip_prefix('+').unwrap_or(rest)),
    };
    // Hours are leading digits; a DST abbreviation or rule may
    // follow directly (`EST5EDT,...`), so stop at non-digits.
    let hour_digits: usize = rest.chars().take_while(|c| c.is_ascii_digit()).count();
    if hour_digits == 0 {
        return None;
    }
    let hours: i64 = rest[..hour_digits].parse().ok()?;
    let minutes: i64 = match rest[hour_digits..].strip_prefix(':') {
        Some(m) => {
            let digits: usize = m.chars().take_while(|c| c.is_ascii_digit()).count();
            if digits == 0 {
                return None;
            }
            m[..digits].parse().ok()?
        }
        None => 0,
    };
    if hours > 24 || minutes > 59 {
        return None;
    }
    // POSIX: local + offset = UTC, so UTC offset = -offset.
    Some((-sign * (hours * 60 + minutes)) as i32)
}

/// Local UTC offset in minutes at `unix`. Unix: `TZ` fixed-offset
/// form first, then its zoneinfo TZif file for a zone name
/// (`America/New_York`, path escapes refused), then
/// `/etc/localtime`. Windows: `GetTimeZoneInformation` bias + DST
/// bias for the *current* rules — a historical timestamp across a
/// DST change can be off by the DST delta there (no tz database
/// walk); Unix resolves the offset at `unix` exactly. Falls back
/// to 0 (UTC) when no source answers — never guesses. Zone files
/// are cached; `TZ` is re-read per call so a changed environment
/// is honoured.
pub fn local_utc_offset_minutes(unix: i64) -> i32 {
    #[cfg(windows)]
    {
        if let Some(offset) = windows_utc_offset_minutes() {
            return offset;
        }
    }
    #[cfg(not(windows))]
    {
        if let Ok(tz) = std::env::var("TZ") {
            if let Some(offset) = posix_tz_utc_offset_minutes(&tz) {
                return offset;
            }
            // Zone name: read its TZif file (reject path escapes).
            let name = tz.trim().trim_start_matches(':');
            if !name.is_empty()
                && !name.contains("..")
                && name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '_' | '-' | '+' | '.'))
            {
                if let Some(bytes) = zoneinfo_bytes(name) {
                    if let Some(offset) = tzif_utc_offset_minutes(&bytes, unix) {
                        return offset;
                    }
                }
            }
        }
        if let Some(bytes) = localtime_bytes() {
            if let Some(offset) = tzif_utc_offset_minutes(bytes, unix) {
                return offset;
            }
        }
    }
    let _ = unix;
    0
}

#[cfg(not(windows))]
fn localtime_bytes() -> Option<&'static [u8]> {
    static CACHE: std::sync::OnceLock<Option<Vec<u8>>> = std::sync::OnceLock::new();
    // Bounded single-open read (1 MiB; a TZif file is a few
    // kilobytes): a FIFO/device at the path refuses promptly
    // instead of hanging grouping, over-cap falls back like
    // unreadable, and the usual /etc/localtime symlink to a
    // zone file still loads.
    CACHE
        .get_or_init(|| {
            foundation::fs::read_bytes_bounded(
                std::path::Path::new("/etc/localtime"),
                1024 * 1024,
                true,
            )
            .ok()
            .flatten()
        })
        .as_deref()
}

#[cfg(not(windows))]
fn zoneinfo_bytes(name: &str) -> Option<Vec<u8>> {
    static CACHE: std::sync::Mutex<Option<(String, Vec<u8>)>> = std::sync::Mutex::new(None);
    if let Ok(cache) = CACHE.lock() {
        if let Some((cached_name, bytes)) = &*cache {
            if cached_name == name {
                return Some(bytes.clone());
            }
        }
    }
    for base in ["/usr/share/zoneinfo", "/usr/share/lib/zoneinfo"] {
        // Bounded single-open read at the same 1 MiB TZif
        // cap; over-cap/unreadable tries the next base, as
        // before, and symlinked zone files still load.
        let read = foundation::fs::read_bytes_bounded(
            &std::path::PathBuf::from(format!("{base}/{name}")),
            1024 * 1024,
            true,
        );
        if let Ok(Some(bytes)) = read {
            if let Ok(mut cache) = CACHE.lock() {
                *cache = Some((name.to_string(), bytes.clone()));
            }
            return Some(bytes);
        }
    }
    None
}

#[cfg(windows)]
fn windows_utc_offset_minutes() -> Option<i32> {
    // TIME_ZONE_INFORMATION: LONG bias, WCHAR[32] standard name,
    // SYSTEMTIME (8 x WORD) standard date, LONG standard bias,
    // WCHAR[32] daylight name, SYSTEMTIME daylight date, LONG
    // daylight bias = 172 bytes. Returns 1 = standard, 2 =
    // daylight, 0xFFFF_FFFF = failure. UTC = local + bias, so the
    // UTC offset is the negated effective bias.
    #[link(name = "kernel32")]
    extern "system" {
        fn GetTimeZoneInformation(info: *mut u8) -> u32;
    }
    let mut info = [0u8; 172];
    let rc = unsafe { GetTimeZoneInformation(info.as_mut_ptr()) };
    if rc == 0xFFFF_FFFF {
        return None;
    }
    let long_at =
        |at: usize| -> Option<i32> { Some(i32::from_ne_bytes(info[at..at + 4].try_into().ok()?)) };
    let bias = long_at(0)?;
    let extra = if rc == 2 { long_at(168)? } else { long_at(84)? };
    Some(-(bias + extra))
}

/// Where folders sit relative to files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FolderPlacement {
    First,
    Last,
    /// Interleaved purely by the sort keys.
    Mixed,
}

/// One level of a multi-key sort.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SortLevel {
    pub key: SortKey,
    pub ascending: bool,
}

/// A full sort specification: ordered levels plus folder placement.
/// Serializes as `modified:desc,name:asc;folders=first` so per-folder
/// view settings round-trip through a plain text store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SortSpec {
    pub levels: Vec<SortLevel>,
    pub folders: FolderPlacement,
}

impl Default for SortSpec {
    fn default() -> Self {
        SortSpec {
            levels: vec![SortLevel {
                key: SortKey::Name,
                ascending: true,
            }],
            folders: FolderPlacement::First,
        }
    }
}

impl SortSpec {
    pub fn single(key: SortKey, ascending: bool) -> SortSpec {
        SortSpec {
            levels: vec![SortLevel { key, ascending }],
            folders: FolderPlacement::First,
        }
    }

    /// Clicking a column header: same key flips direction and becomes
    /// primary; a new key becomes primary ascending, demoting the old
    /// primary to tie-breaker (Explorer shift-click behavior, capped
    /// at 3 levels, duplicates removed).
    pub fn click_column(&mut self, key: SortKey) {
        if let Some(first) = self.levels.first_mut() {
            if first.key == key {
                first.ascending = !first.ascending;
                return;
            }
        }
        self.levels.retain(|l| l.key != key);
        self.levels.insert(
            0,
            SortLevel {
                key,
                ascending: true,
            },
        );
        self.levels.truncate(3);
    }

    pub fn serialize(&self) -> String {
        let mut parts: Vec<String> = self
            .levels
            .iter()
            .map(|l| {
                let k = match l.key {
                    SortKey::Name => "name",
                    SortKey::Type => "type",
                    SortKey::Size => "size",
                    SortKey::Modified => "modified",
                    SortKey::Extension => "extension",
                };
                format!("{}:{}", k, if l.ascending { "asc" } else { "desc" })
            })
            .collect();
        parts.push(
            match self.folders {
                FolderPlacement::First => "folders=first",
                FolderPlacement::Last => "folders=last",
                FolderPlacement::Mixed => "folders=mixed",
            }
            .to_string(),
        );
        parts.join(",")
    }

    /// Parse a serialized spec. Unknown tokens are skipped rather
    /// than failing the whole view restore; an empty result falls
    /// back to the default name-ascending spec.
    pub fn parse(text: &str) -> SortSpec {
        let mut spec = SortSpec {
            levels: Vec::new(),
            folders: FolderPlacement::First,
        };
        for token in text.split([',', ';']) {
            let token = token.trim();
            if token.is_empty() {
                continue;
            }
            if let Some(v) = token.strip_prefix("folders=") {
                spec.folders = match v {
                    "last" => FolderPlacement::Last,
                    "mixed" => FolderPlacement::Mixed,
                    _ => FolderPlacement::First,
                };
                continue;
            }
            let (k, dir) = match token.split_once(':') {
                Some((k, d)) => (k, d),
                None => (token, "asc"),
            };
            if let Some(key) = SortKey::from_str(k) {
                if !spec.levels.iter().any(|l| l.key == key) && spec.levels.len() < 3 {
                    spec.levels.push(SortLevel {
                        key,
                        ascending: !matches!(dir, "desc" | "descending" | "-"),
                    });
                }
            }
        }
        if spec.levels.is_empty() {
            spec.levels.push(SortLevel {
                key: SortKey::Name,
                ascending: true,
            });
        }
        spec
    }
}

fn compare_level(a: &Entry, b: &Entry, level: SortLevel) -> Ordering {
    let ord = match level.key {
        SortKey::Name => natural_cmp(&a.name, &b.name),
        SortKey::Type => a
            .kind
            .label()
            .cmp(b.kind.label())
            .then_with(|| natural_cmp(&a.extension, &b.extension)),
        SortKey::Size => a.size.cmp(&b.size),
        SortKey::Modified => a.modified_unix.cmp(&b.modified_unix),
        SortKey::Extension => natural_cmp(&a.extension, &b.extension),
    };
    if level.ascending {
        ord
    } else {
        ord.reverse()
    }
}

/// Sort with a full [`SortSpec`]. Name (natural, ascending) is always
/// the final tie-breaker so ordering is total and stable across
/// reloads even when every level ties.
pub fn sort_entries_spec(entries: &mut [Entry], spec: &SortSpec) {
    entries.sort_unstable_by(|a, b| {
        if spec.folders != FolderPlacement::Mixed && a.is_dir != b.is_dir {
            let folders_first = spec.folders == FolderPlacement::First;
            return if a.is_dir == folders_first {
                Ordering::Less
            } else {
                Ordering::Greater
            };
        }
        for level in &spec.levels {
            let ord = compare_level(a, b, *level);
            if ord != Ordering::Equal {
                return ord;
            }
        }
        natural_cmp(&a.name, &b.name)
    });
}

// ---------------------------------------------------------------------
// Structured in-folder filtering
// ---------------------------------------------------------------------

/// Case-insensitive wildcard match: `*` matches any run, `?` one
/// character. Iterative two-pointer with backtracking (no recursion,
/// no exponential blowup on adversarial patterns).
pub fn wildcard_match(pattern: &str, text: &str) -> bool {
    let mut p = Vec::new();
    fold_wildcard_chars(pattern, &mut p);
    let mut t = Vec::new();
    fold_wildcard_chars(text, &mut t);
    wildcard_match_folded(&p, &t)
}

/// Per-character folding, exactly as [`wildcard_match`] has always
/// done (note: unlike whole-string `to_lowercase`, a trailing `Σ`
/// folds to `σ`, never final `ς`). Writes into a caller-owned buffer
/// so filtering a listing reuses one allocation.
fn fold_wildcard_chars(s: &str, out: &mut Vec<char>) {
    out.clear();
    for c in s.chars() {
        if c.is_ascii() {
            out.push(c.to_ascii_lowercase());
        } else {
            out.extend(c.to_lowercase());
        }
    }
}

fn wildcard_match_folded(p: &[char], t: &[char]) -> bool {
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star, mut mark) = (usize::MAX, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = pi;
            mark = ti;
            pi += 1;
        } else if star != usize::MAX {
            pi = star + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Parse a human size: `1024`, `16kb`, `1.5mb`, `2gib`, `4GB`.
/// Decimal suffixes (KB/MB/GB) are powers of 1000, binary (KiB/MiB/
/// GiB, or a bare K/M/G) powers of 1024 — matching how Explorer and
/// `ls -h` label them. Returns None on garbage or overflow.
pub fn parse_size(s: &str) -> Option<u64> {
    let s = s.trim();
    let Some(split) = s.find(|c: char| c.is_ascii_alphabetic()) else {
        // Bare byte count: canonical digits only (no sign).
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        return s.parse::<u64>().ok();
    };
    if split == 0 {
        return None;
    }
    let (num, unit) = (&s[..split], &s[split..]);
    // Documented decimal form only: digits with an optional
    // fractional part. Scientific notation, signs, "inf"/"nan",
    // and bare-dot forms are garbage here, not sizes.
    let (int_part, frac_part) = match num.split_once('.') {
        Some((i, f)) => (i, f),
        None => (num, ""),
    };
    if int_part.is_empty()
        || !int_part.bytes().all(|b| b.is_ascii_digit())
        || frac_part.len() > 18
        || !frac_part.bytes().all(|b| b.is_ascii_digit())
        || (num.contains('.') && frac_part.is_empty())
    {
        return None;
    }
    // ASCII case-insensitive unit match in place (no allocation).
    let mult: u128 = if unit.eq_ignore_ascii_case("b") {
        1
    } else if unit.eq_ignore_ascii_case("kb") {
        1_000
    } else if unit.eq_ignore_ascii_case("mb") {
        1_000_000
    } else if unit.eq_ignore_ascii_case("gb") {
        1_000_000_000
    } else if unit.eq_ignore_ascii_case("tb") {
        1_000_000_000_000
    } else if unit.eq_ignore_ascii_case("k") || unit.eq_ignore_ascii_case("kib") {
        1024
    } else if unit.eq_ignore_ascii_case("m") || unit.eq_ignore_ascii_case("mib") {
        1024u128.pow(2)
    } else if unit.eq_ignore_ascii_case("g") || unit.eq_ignore_ascii_case("gib") {
        1024u128.pow(3)
    } else if unit.eq_ignore_ascii_case("t") || unit.eq_ignore_ascii_case("tib") {
        1024u128.pow(4)
    } else {
        return None;
    };
    // Exact integer arithmetic: a float round-trip saturates
    // overflow to u64::MAX and loses low bits above 2^53, both of
    // which would report a size the input never named.
    let int_value: u128 = int_part.parse().ok()?;
    let mut bytes = int_value.checked_mul(mult)?;
    if !frac_part.is_empty() {
        let frac_value: u128 = frac_part.parse().ok()?;
        let denom = 10u128.pow(frac_part.len() as u32);
        bytes = bytes.checked_add((frac_value * mult + denom / 2) / denom)?;
    }
    u64::try_from(bytes).ok()
}

/// A structured filter over a folder listing. All set fields must
/// match (AND); within `extensions`/`kinds` any one matches (OR).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct EntryFilter {
    /// Wildcard pattern matched against the name (no wildcards =
    /// substring match).
    pub name_pattern: Option<String>,
    pub extensions: Vec<String>,
    pub kinds: Vec<Kind>,
    pub min_size: Option<u64>,
    pub max_size: Option<u64>,
    /// Inclusive local-day bounds on modification date.
    pub modified_from_day: Option<i64>,
    pub modified_to_day: Option<i64>,
    pub folders_only: bool,
    pub files_only: bool,
    /// `None` keeps the caller's hidden policy; `Some(false)` hides
    /// hidden entries even if the listing shows them, and vice versa.
    pub include_hidden: Option<bool>,
}

/// A name pattern folded once, so filtering a 100k-entry listing
/// does not re-lowercase (and re-allocate) the pattern for every
/// entry. Folding is identical to the per-entry code it replaces:
/// wildcard patterns fold per character, substring patterns fold
/// whole-string.
enum PreparedNamePattern {
    Wildcard(Vec<char>),
    Substring {
        /// Whole-string `pattern.to_lowercase()`.
        folded: String,
        /// Whether `folded` contains `σ` or `ς` -- the only
        /// characters whose presence makes whole-string folding
        /// of a name differ observably from per-character folding.
        has_sigma_variant: bool,
    },
}

impl PreparedNamePattern {
    fn new(pattern: &str) -> Self {
        if pattern.contains(['*', '?']) {
            let mut folded = Vec::new();
            fold_wildcard_chars(pattern, &mut folded);
            PreparedNamePattern::Wildcard(folded)
        } else {
            let folded = pattern.to_lowercase();
            let has_sigma_variant = folded.contains('\u{03c3}') || folded.contains('\u{03c2}');
            PreparedNamePattern::Substring {
                folded,
                has_sigma_variant,
            }
        }
    }

    fn matches(&self, name: &str, scratch: &mut NameScratch) -> bool {
        match self {
            PreparedNamePattern::Wildcard(p) => {
                fold_wildcard_chars(name, &mut scratch.chars);
                wildcard_match_folded(p, &scratch.chars)
            }
            PreparedNamePattern::Substring {
                folded,
                has_sigma_variant,
            } => {
                // Per-character folding into a reused buffer is
                // identical to whole-string `name.to_lowercase()`
                // except that a capital sigma that whole-string
                // folding would render as final `ς` folds to `σ`
                // per character. That difference is observable
                // only when the pattern itself contains `σ` or
                // `ς` (a match not covering the sigma position is
                // unaffected, and a match covering it needs the
                // pattern to name one of the two forms) and the
                // name contains `Σ`. In every other case the
                // scratch search is exact and allocates nothing.
                if !has_sigma_variant || !name.contains('\u{03a3}') {
                    fold_substring_name(name, &mut scratch.folded);
                    return scratch.folded.contains(folded.as_str());
                }
                // Both sides carry a sigma variant. Fold the name
                // exactly as whole-string lowering would -- final
                // sigma decided from context -- into the reused
                // scratch, so a candidate entry allocates nothing.
                // A neighbour the static table cannot classify is
                // classified once by probing std's own final-sigma
                // rule and cached in the scratch (see
                // `sigma_neighbor_probed`), so repeated candidates
                // sharing that neighbour neither re-probe nor fall
                // back to the allocating whole-string reference
                // fold; that fold remains only for a neighbour
                // even the probe cannot read.
                let NameScratch {
                    folded: out,
                    sigma_neighbors,
                    ..
                } = scratch;
                if fold_substring_name_exact(name, out, sigma_neighbors) {
                    out.contains(folded.as_str())
                } else {
                    name.to_lowercase().contains(folded.as_str())
                }
            }
        }
    }
}

/// Per-character lowercase of `name` into a reused buffer
/// (`Σ` folds to `σ`, an original `ς` stays `ς`).
fn fold_substring_name(name: &str, out: &mut String) {
    out.clear();
    for c in name.chars() {
        if c.is_ascii() {
            out.push(c.to_ascii_lowercase());
        } else {
            out.extend(c.to_lowercase());
        }
    }
}

/// How a neighbour character counts for the Unicode Final_Sigma
/// condition: a cased letter, a case-ignorable character (skipped
/// when looking for the nearest cased letter), or neither.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SigmaNeighbor {
    Cased,
    CaseIgnorable,
    Other,
}

/// Classify `c` for [`fold_substring_name_exact`] from a static
/// table, or `None` when the table cannot classify it
/// confidently. std exposes no general-category / Cased /
/// Case_Ignorable properties, and the crate takes no
/// Unicode-table dependency, so this covers the scripts and
/// marks that realistically neighbour a Greek sigma in a
/// filename (ASCII, Latin, Greek, Cyrillic, Armenian, Georgian,
/// Cherokee, fullwidth; combining diacriticals and the
/// case-ignorable punctuation) and reports everything else as
/// unknown. Unknown is safe, never wrong:
/// [`sigma_neighbor_probed`] then asks std itself, once per
/// distinct neighbour, and caches the answer. Confident ranges
/// are gated on `is_lowercase`/`is_uppercase` where a block
/// mixes categories, so titlecase digraphs and modifier letters
/// fall through to the probe instead of being misread as cased.
fn sigma_neighbor(c: char) -> Option<SigmaNeighbor> {
    use SigmaNeighbor::*;
    // Case-ignorable punctuation/symbols and format characters:
    // apostrophe and full stop (Word_Break MidNumLet /
    // Single_Quote), colon, middle dots, curly quotes, the
    // modifier symbols `^` and `` ` `` (Sk), soft hyphen, and
    // the zero-width joiners / BOM (Cf).
    if matches!(
        c,
        '\'' | '.'
            | ':'
            | '^'
            | '`'
            | '\u{00ad}'
            | '\u{00a8}'
            | '\u{00af}'
            | '\u{00b4}'
            | '\u{00b7}'
            | '\u{00b8}'
            | '\u{0387}'
            | '\u{05f3}'
            | '\u{05f4}'
            | '\u{200c}'
            | '\u{200d}'
            | '\u{2018}'
            | '\u{2019}'
            | '\u{2024}'
            | '\u{feff}'
    ) {
        return Some(CaseIgnorable);
    }
    // Combining-mark blocks that are entirely Mn/Me.
    if matches!(
        c,
        '\u{0300}'..='\u{036f}'
            | '\u{0483}'..='\u{0489}'
            | '\u{1ab0}'..='\u{1aff}'
            | '\u{1dc0}'..='\u{1dff}'
            | '\u{20d0}'..='\u{20ff}'
            | '\u{fe00}'..='\u{fe0f}'
            | '\u{fe20}'..='\u{fe2f}'
    ) {
        return Some(CaseIgnorable);
    }
    if c.is_ascii() {
        return Some(if c.is_ascii_alphabetic() {
            Cased
        } else {
            Other
        });
    }
    // Cased-letter blocks, gated so mixed-category blocks only
    // claim their actual Lu/Ll members.
    if (c.is_lowercase() || c.is_uppercase())
        && matches!(
            c,
            '\u{00c0}'..='\u{024f}'
                | '\u{0370}'..='\u{03ff}'
                | '\u{0400}'..='\u{052f}'
                | '\u{0530}'..='\u{058f}'
                | '\u{10a0}'..='\u{10ff}'
                | '\u{13a0}'..='\u{13f4}'
                | '\u{1c80}'..='\u{1c8f}'
                | '\u{1f00}'..='\u{1fff}'
                | '\u{2d00}'..='\u{2d2f}'
                | '\u{a640}'..='\u{a69f}'
                | '\u{ab70}'..='\u{abbf}'
                | '\u{ff21}'..='\u{ff5a}'
                | '\u{10400}'..='\u{1044f}'
                | '\u{104b0}'..='\u{104ff}'
        )
    {
        return Some(Cased);
    }
    // Micro sign is Ll and the feminine/masculine ordinals are
    // Other_Lowercase: all three are Cased despite sitting in
    // the Latin-1 punctuation block. The rest of that block,
    // Hebrew letters, CJK ideographs, and Hangul syllables are
    // neither cased nor case-ignorable.
    if matches!(c, '\u{00aa}' | '\u{00ba}' | '\u{00b5}') {
        return Some(Cased);
    }
    if matches!(
        c,
        '\u{00a0}'..='\u{00bf}'
            | '\u{05d0}'..='\u{05ea}'
            | '\u{05f0}'..='\u{05f2}'
            | '\u{4e00}'..='\u{9fff}'
            | '\u{ac00}'..='\u{d7a3}'
            | '\u{ff10}'..='\u{ff19}'
    ) {
        return Some(Other);
    }
    None
}

/// Distinct probed neighbours kept per listing scratch. Past
/// the cap a neighbour is still probed exactly, just not
/// cached, so a crafted listing with tens of thousands of
/// distinct sigma neighbours cannot grow the cache without
/// bound; real listings repeat a handful of neighbours.
const SIGMA_NEIGHBOR_CACHE_CAP: usize = 512;

/// Classify `c` exactly as std's whole-string final-sigma rule
/// treats it, for neighbours the static [`sigma_neighbor`]
/// table does not cover. The probe folds `"{c}Σ1A{c}Σ"` with
/// `str::to_lowercase` -- the reference semantics themselves --
/// and reads the two sigmas back:
///
/// - first sigma: preceded only by `c`, followed by a digit, so
///   it is final `ς` exactly when `c` counts as cased;
/// - second sigma: preceded by `A` then `c`, at end of string,
///   so it is final exactly when `c` is cased or case-ignorable
///   (skipped, leaving `A` as the nearest cased letter).
///
/// `(ς, ς)` is cased, `(σ, ς)` case-ignorable, `(σ, σ)` other;
/// a character that is both cased and case-ignorable reads as
/// cased, which is how the final-sigma scan must treat it (it
/// satisfies the cased side with zero ignorables skipped). The
/// only characters the probe cannot read are `Σ`/`σ`/`ς`
/// themselves -- their own folding adds a third sigma variant
/// to the output -- and the static table already classifies
/// those, so `None` here is a belt-and-braces fallback, not an
/// expected path. Results are cached in `cache` (bounded by
/// [`SIGMA_NEIGHBOR_CACHE_CAP`]), so filtering a listing pays
/// one small probe allocation per distinct unknown neighbour
/// instead of an allocating whole-name reference fold per
/// candidate that carries it.
fn sigma_neighbor_probed(
    c: char,
    cache: &mut HashMap<char, SigmaNeighbor>,
) -> Option<SigmaNeighbor> {
    if let Some(class) = sigma_neighbor(c) {
        return Some(class);
    }
    if let Some(&class) = cache.get(&c) {
        return Some(class);
    }
    // "{c}Σ1A{c}Σ" on the stack: at most 4+2+1+1+4+2 bytes.
    let mut buf = [0u8; 14];
    let mut len = 0;
    for ch in [c, '\u{03a3}', '1', 'A', c, '\u{03a3}'] {
        len += ch.encode_utf8(&mut buf[len..]).len();
    }
    let probe = std::str::from_utf8(&buf[..len]).ok()?;
    let folded = probe.to_lowercase();
    let mut sigmas = folded
        .chars()
        .filter(|&x| x == '\u{03c3}' || x == '\u{03c2}');
    let class = match (sigmas.next(), sigmas.next(), sigmas.next()) {
        (Some('\u{03c2}'), Some('\u{03c2}'), None) => SigmaNeighbor::Cased,
        (Some('\u{03c3}'), Some('\u{03c2}'), None) => SigmaNeighbor::CaseIgnorable,
        (Some('\u{03c3}'), Some('\u{03c3}'), None) => SigmaNeighbor::Other,
        _ => return None,
    };
    if cache.len() < SIGMA_NEIGHBOR_CACHE_CAP {
        cache.insert(c, class);
    }
    Some(class)
}

/// Whether the nearest non-case-ignorable character in `chars`
/// is cased. `None` only when that character cannot be
/// classified even by probe (see [`sigma_neighbor_probed`]).
fn sigma_context_cased(
    chars: impl Iterator<Item = char>,
    cache: &mut HashMap<char, SigmaNeighbor>,
) -> Option<bool> {
    for c in chars {
        match sigma_neighbor_probed(c, cache)? {
            SigmaNeighbor::CaseIgnorable => {}
            SigmaNeighbor::Cased => return Some(true),
            SigmaNeighbor::Other => return Some(false),
        }
    }
    Some(false)
}

/// Whole-string lowercase of `name` into a reused buffer,
/// deciding final sigma (`Σ` -> `ς` when preceded by a cased
/// letter and not followed by one, ignoring case-ignorable
/// neighbours -- the Unicode Final_Sigma condition, the only
/// context-sensitive unconditional lowercase mapping) instead of
/// allocating `name.to_lowercase()`. Neighbours outside the
/// static table are probed once and cached in `cache` (see
/// [`sigma_neighbor_probed`]). Returns `false`, with `out`
/// partially written, only when a sigma's context involves a
/// neighbour even the probe cannot classify; the caller then
/// uses the allocating reference fold for that name. Each
/// context scan stops at the first non-ignorable character and
/// `Σ` itself is cased, so total scanning stays O(name).
fn fold_substring_name_exact(
    name: &str,
    out: &mut String,
    cache: &mut HashMap<char, SigmaNeighbor>,
) -> bool {
    out.clear();
    for (i, c) in name.char_indices() {
        if c == '\u{03a3}' {
            let preceded = sigma_context_cased(name[..i].chars().rev(), cache);
            let followed = sigma_context_cased(name[i + c.len_utf8()..].chars(), cache);
            match (preceded, followed) {
                (Some(true), Some(false)) => out.push('\u{03c2}'),
                (Some(_), Some(_)) => out.push('\u{03c3}'),
                _ => return false,
            }
        } else if c.is_ascii() {
            out.push(c.to_ascii_lowercase());
        } else {
            out.extend(c.to_lowercase());
        }
    }
    true
}

/// Reused per-listing scratch for name matching: capacities grow to
/// the longest name seen, then filtering allocates nothing per entry.
/// `sigma_neighbors` caches probed final-sigma neighbour classes
/// (bounded, see [`SIGMA_NEIGHBOR_CACHE_CAP`]); it stays empty --
/// and unallocated -- unless a sigma candidate carries a neighbour
/// outside the static table.
#[derive(Default)]
struct NameScratch {
    folded: String,
    chars: Vec<char>,
    sigma_neighbors: HashMap<char, SigmaNeighbor>,
}

/// One bit per [`Kind`] variant, for O(1) kind membership.
fn kind_bit(kind: Kind) -> u16 {
    match kind {
        Kind::Folder => 1 << 0,
        Kind::Image => 1 << 1,
        Kind::Video => 1 << 2,
        Kind::Audio => 1 << 3,
        Kind::Document => 1 << 4,
        Kind::Spreadsheet => 1 << 5,
        Kind::Presentation => 1 << 6,
        Kind::Archive => 1 << 7,
        Kind::Code => 1 << 8,
        Kind::Text => 1 << 9,
        Kind::Executable => 1 << 10,
        Kind::Link => 1 << 11,
        Kind::Other => 1 << 12,
    }
}

/// Extension-list size past which `apply` builds a hash set for
/// membership instead of scanning the list per entry. Below it a
/// scan of short strings beats hashing the entry's extension;
/// above it the scan is O(entries * extensions).
const EXTENSION_SET_THRESHOLD: usize = 16;

/// Filter state prepared once per listing (or per single-entry
/// `matches` call): folded name pattern, kind bitmask, and -- for
/// large extension lists on the listing path -- a borrowed hash
/// set of the filter's extensions (no string clones; membership
/// stays exact, case-sensitive string equality, duplicates in
/// either list are irrelevant, exactly as the linear scan).
struct PreparedFilter<'a> {
    name: Option<PreparedNamePattern>,
    /// `None` when the filter names no kinds.
    kind_mask: Option<u16>,
    /// `Some` only on the listing path with a large extension
    /// list; otherwise membership scans `EntryFilter::extensions`.
    extension_set: Option<HashSet<&'a str>>,
}

impl<'a> PreparedFilter<'a> {
    fn new(filter: &'a EntryFilter, for_listing: bool) -> Self {
        PreparedFilter {
            name: filter.name_pattern.as_deref().map(PreparedNamePattern::new),
            kind_mask: (!filter.kinds.is_empty())
                .then(|| filter.kinds.iter().fold(0u16, |m, &k| m | kind_bit(k))),
            extension_set: (for_listing && filter.extensions.len() > EXTENSION_SET_THRESHOLD)
                .then(|| filter.extensions.iter().map(|x| x.as_str()).collect()),
        }
    }
}

impl EntryFilter {
    pub fn is_empty(&self) -> bool {
        *self == EntryFilter::default()
    }

    pub fn matches(&self, e: &Entry, offset_minutes: i32) -> bool {
        self.matches_prepared(
            e,
            offset_minutes,
            &PreparedFilter::new(self, false),
            &mut NameScratch::default(),
        )
    }

    fn matches_prepared(
        &self,
        e: &Entry,
        offset_minutes: i32,
        prepared: &PreparedFilter<'_>,
        scratch: &mut NameScratch,
    ) -> bool {
        if self.folders_only && !e.is_dir {
            return false;
        }
        if self.files_only && e.is_dir {
            return false;
        }
        if let Some(include) = self.include_hidden {
            if e.is_hidden && !include {
                return false;
            }
        }
        if let Some(pattern) = &prepared.name {
            if !pattern.matches(&e.name, scratch) {
                return false;
            }
        }
        if !self.extensions.is_empty() {
            let member = match &prepared.extension_set {
                Some(set) => set.contains(e.extension.as_str()),
                None => self.extensions.iter().any(|x| x == &e.extension),
            };
            if !member {
                return false;
            }
        }
        if let Some(mask) = prepared.kind_mask {
            if mask & kind_bit(e.kind) == 0 {
                return false;
            }
        }
        // Size bounds apply to files; folders pass unless folders are
        // excluded, since their size is not yet computed.
        if !e.is_dir {
            if let Some(min) = self.min_size {
                if e.size < min {
                    return false;
                }
            }
            if let Some(max) = self.max_size {
                if e.size > max {
                    return false;
                }
            }
        }
        if self.modified_from_day.is_some() || self.modified_to_day.is_some() {
            if e.modified_unix <= 0 {
                return false;
            }
            let day = local_day(e.modified_unix, offset_minutes);
            if let Some(from) = self.modified_from_day {
                if day < from {
                    return false;
                }
            }
            if let Some(to) = self.modified_to_day {
                if day > to {
                    return false;
                }
            }
        }
        true
    }

    /// Indices of matching entries, in listing order. The name
    /// pattern is folded once, the name scratch is reused, kind
    /// membership is a bitmask test, and a large extension list
    /// becomes a hash set, so a large listing allocates nothing
    /// per entry (a sigma neighbour outside the static table is
    /// probed once per distinct character and cached in the
    /// scratch) and membership is O(1).
    pub fn apply(&self, entries: &[Entry], offset_minutes: i32) -> Vec<usize> {
        let prepared = PreparedFilter::new(self, true);
        let mut scratch = NameScratch::default();
        let mut out = Vec::new();
        for (i, e) in entries.iter().enumerate() {
            if self.matches_prepared(e, offset_minutes, &prepared, &mut scratch) {
                out.push(i);
            }
        }
        out
    }
}

/// Why a filter query failed to parse; carries the offending token so
/// the UI can point at it instead of silently filtering wrong.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilterParseError {
    pub token: String,
    pub reason: &'static str,
}

fn kind_from_str(s: &str) -> Option<Kind> {
    // ASCII case-insensitive compare in place (no allocation per
    // kind token in a filter query).
    let is = |names: &[&str]| names.iter().any(|n| s.eq_ignore_ascii_case(n));
    if is(&["folder", "folders", "dir"]) {
        Some(Kind::Folder)
    } else if is(&["image", "images", "picture", "pictures"]) {
        Some(Kind::Image)
    } else if is(&["video", "videos", "movie", "movies"]) {
        Some(Kind::Video)
    } else if is(&["audio", "music", "sound"]) {
        Some(Kind::Audio)
    } else if is(&["document", "documents", "doc", "docs"]) {
        Some(Kind::Document)
    } else if is(&["spreadsheet", "spreadsheets", "sheet", "sheets"]) {
        Some(Kind::Spreadsheet)
    } else if is(&["presentation", "presentations", "slides"]) {
        Some(Kind::Presentation)
    } else if is(&["archive", "archives", "zip"]) {
        Some(Kind::Archive)
    } else if is(&["code", "source"]) {
        Some(Kind::Code)
    } else if is(&["text"]) {
        Some(Kind::Text)
    } else if is(&["executable", "program", "programs", "app", "apps"]) {
        Some(Kind::Executable)
    } else if is(&["link", "links", "shortcut", "shortcuts"]) {
        Some(Kind::Link)
    } else if is(&["other", "file", "files"]) {
        Some(Kind::Other)
    } else {
        None
    }
}

/// Parse a filter-bar query. Grammar (space-separated, AND):
/// - bare word or `*.ext` pattern: name substring / wildcard
/// - `ext:png,jpg` (leading dot optional)
/// - `kind:image,video`
/// - `size:>1mb`, `size:<16kb`, `size:1mb..128mb`
/// - `modified:>2026-01-01`, `modified:<2026-12-31`,
///   `modified:2026-01-01..2026-06-30`, `modified:today|yesterday|week|month`
///   (relative forms need `today`, the caller's local day)
/// - `folders` / `files` / `hidden:yes|no`
///
/// Unknown `key:value` tokens are an error, never silently treated as
/// a name search — a typo must not produce a mysteriously empty list.
/// Whether a filter-bar query should be parsed as a structured
/// filter (see [`parse_filter_query`]) rather than a plain name
/// substring search. True only when a token uses a known
/// `key:value` key, so ordinary searches containing a colon
/// (e.g. a file named `notes: draft`) and bare words like
/// `files` keep their existing substring meaning.
pub fn is_structured_filter_query(query: &str) -> bool {
    query.split_whitespace().any(|token| {
        token.split_once(':').is_some_and(|(key, _)| {
            [
                "ext",
                "extension",
                "kind",
                "type",
                "size",
                "modified",
                "hidden",
            ]
            .iter()
            .any(|k| key.eq_ignore_ascii_case(k))
        })
    })
}

pub fn parse_filter_query(query: &str, today: i64) -> Result<EntryFilter, FilterParseError> {
    let mut f = EntryFilter::default();
    let err = |token: &str, reason: &'static str| FilterParseError {
        token: token.to_string(),
        reason,
    };
    // Dedup state, preserving first-occurrence order in
    // `f.extensions` / `f.kinds` exactly as the old linear
    // `contains` scans did, without their O(n^2) cost on a
    // query naming thousands of extensions: kinds dedup by
    // bitmask, and extensions switch to a hash set once the list
    // passes the same threshold `EntryFilter::apply` uses.
    // Below the threshold the duplicate check compares in place
    // (ASCII case-insensitively, matching the stored
    // ASCII-lowercased form), so a duplicate allocates nothing.
    let mut kind_mask: u16 = 0;
    let mut extension_seen: Option<HashSet<String>> = None;
    for token in query.split_whitespace() {
        if token.eq_ignore_ascii_case("folders") || token.eq_ignore_ascii_case("folder") {
            f.folders_only = true;
            continue;
        }
        if token.eq_ignore_ascii_case("files") {
            f.files_only = true;
            continue;
        }
        let Some((key, value)) = token.split_once(':') else {
            // Bare name term; multiple terms join into one substring
            // search only if no wildcards are involved.
            match &mut f.name_pattern {
                None => f.name_pattern = Some(token.to_string()),
                Some(existing) => {
                    existing.push(' ');
                    existing.push_str(token);
                }
            }
            continue;
        };
        if key.eq_ignore_ascii_case("ext") || key.eq_ignore_ascii_case("extension") {
            for part in value.split(',') {
                let part = part.trim().trim_start_matches('.');
                if part.is_empty() {
                    return Err(err(token, "empty extension"));
                }
                match &mut extension_seen {
                    Some(seen) => {
                        let ext = part.to_ascii_lowercase();
                        if !seen.contains(&ext) {
                            seen.insert(ext.clone());
                            f.extensions.push(ext);
                        }
                    }
                    None => {
                        if f.extensions.iter().any(|x| x.eq_ignore_ascii_case(part)) {
                            continue;
                        }
                        f.extensions.push(part.to_ascii_lowercase());
                        if f.extensions.len() > EXTENSION_SET_THRESHOLD {
                            extension_seen = Some(f.extensions.iter().cloned().collect());
                        }
                    }
                }
            }
        } else if key.eq_ignore_ascii_case("kind") || key.eq_ignore_ascii_case("type") {
            for part in value.split(',') {
                match kind_from_str(part.trim()) {
                    Some(k) => {
                        let bit = kind_bit(k);
                        if kind_mask & bit == 0 {
                            kind_mask |= bit;
                            f.kinds.push(k);
                        }
                    }
                    None => return Err(err(token, "unknown kind")),
                }
            }
        } else if key.eq_ignore_ascii_case("size") {
            if let Some((lo, hi)) = value.split_once("..") {
                f.min_size = Some(parse_size_or_raw(lo).ok_or_else(|| err(token, "bad size"))?);
                f.max_size = Some(parse_size_or_raw(hi).ok_or_else(|| err(token, "bad size"))?);
            } else if let Some(v) = value.strip_prefix(">=") {
                f.min_size = Some(parse_size_or_raw(v).ok_or_else(|| err(token, "bad size"))?);
            } else if let Some(v) = value.strip_prefix("<=") {
                f.max_size = Some(parse_size_or_raw(v).ok_or_else(|| err(token, "bad size"))?);
            } else if let Some(v) = value.strip_prefix('>') {
                // Strictly greater: store min as bound + 1.
                let n = parse_size_or_raw(v).ok_or_else(|| err(token, "bad size"))?;
                f.min_size = Some(n.saturating_add(1));
            } else if let Some(v) = value.strip_prefix('<') {
                let n = parse_size_or_raw(v).ok_or_else(|| err(token, "bad size"))?;
                f.max_size = Some(n.saturating_sub(1));
            } else {
                return Err(err(token, "size needs >, <, >=, <=, or a..b"));
            }
            if let (Some(lo), Some(hi)) = (f.min_size, f.max_size) {
                if lo > hi {
                    return Err(err(token, "size range is empty"));
                }
            }
        } else if key.eq_ignore_ascii_case("modified") || key.eq_ignore_ascii_case("date") {
            // Relative keywords compare ASCII case-insensitively
            // in place; dates are digits and dashes, so the
            // original value parses exactly as its lowercased
            // form did.
            if value.eq_ignore_ascii_case("today") {
                f.modified_from_day = Some(today);
                f.modified_to_day = Some(today);
            } else if value.eq_ignore_ascii_case("yesterday") {
                f.modified_from_day = Some(today - 1);
                f.modified_to_day = Some(today - 1);
            } else if value.eq_ignore_ascii_case("week") {
                f.modified_from_day = Some(today - weekday_mon0(today));
                f.modified_to_day = Some(today);
            } else if value.eq_ignore_ascii_case("month") {
                let (y, m, _) = civil_from_days(today);
                f.modified_from_day = Some(days_from_civil(y, m, 1));
                f.modified_to_day = Some(today);
            } else {
                if let Some((lo, hi)) = value.split_once("..") {
                    f.modified_from_day =
                        Some(parse_date(lo).ok_or_else(|| err(token, "bad date"))?);
                    f.modified_to_day = Some(parse_date(hi).ok_or_else(|| err(token, "bad date"))?);
                } else if let Some(d) = value.strip_prefix('>') {
                    let day = parse_date(d).ok_or_else(|| err(token, "bad date"))?;
                    f.modified_from_day = Some(day + 1);
                } else if let Some(d) = value.strip_prefix('<') {
                    let day = parse_date(d).ok_or_else(|| err(token, "bad date"))?;
                    f.modified_to_day = Some(day - 1);
                } else if let Some(day) = parse_date(value) {
                    f.modified_from_day = Some(day);
                    f.modified_to_day = Some(day);
                } else {
                    return Err(err(token, "bad date"));
                }
                if let (Some(lo), Some(hi)) = (f.modified_from_day, f.modified_to_day) {
                    if lo > hi {
                        return Err(err(token, "date range is empty"));
                    }
                }
            }
        } else if key.eq_ignore_ascii_case("hidden") {
            f.include_hidden = Some(
                if value.eq_ignore_ascii_case("yes")
                    || value.eq_ignore_ascii_case("true")
                    || value.eq_ignore_ascii_case("show")
                {
                    true
                } else if value.eq_ignore_ascii_case("no")
                    || value.eq_ignore_ascii_case("false")
                    || value.eq_ignore_ascii_case("hide")
                {
                    false
                } else {
                    return Err(err(token, "hidden needs yes or no"));
                },
            );
        } else if key.eq_ignore_ascii_case("name") {
            f.name_pattern = Some(value.to_string());
        } else {
            return Err(err(token, "unknown filter key"));
        }
    }
    if f.folders_only && f.files_only {
        return Err(FilterParseError {
            token: "folders files".to_string(),
            reason: "folders and files are mutually exclusive",
        });
    }
    Ok(f)
}

fn parse_size_or_raw(s: &str) -> Option<u64> {
    let s = s.trim();
    if let Ok(n) = s.parse::<u64>() {
        return Some(n);
    }
    parse_size(s)
}

// ---------------------------------------------------------------------
// Selection summary (status bar / properties header)
// ---------------------------------------------------------------------

/// Aggregate facts about a selection, for the status bar and the
/// multi-select properties header.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SelectionSummary {
    pub count: usize,
    pub folder_count: usize,
    pub file_count: usize,
    pub hidden_count: usize,
    pub symlink_count: usize,
    /// Sum of file sizes (folders excluded; their size is separate).
    pub total_size: u64,
    pub largest: Option<(String, u64)>,
    pub oldest_unix: Option<i64>,
    pub newest_unix: Option<i64>,
    /// (kind label, count), most frequent first, label breaks ties.
    pub kinds: Vec<(&'static str, usize)>,
    /// (extension, count) for files, most frequent first, capped.
    pub extensions: Vec<(String, usize)>,
}

pub fn summarize_selection<'a>(entries: impl IntoIterator<Item = &'a Entry>) -> SelectionSummary {
    let mut s = SelectionSummary::default();
    // One counter per Kind variant (indexed by its kind_bit),
    // instead of linearly scanning the distinct-label list per
    // entry.
    let mut kind_counts = [0usize; 13];
    // Borrowed keys: counting a large selection previously cloned
    // every file's extension and linearly scanned the distinct
    // list per file, O(files * distinct extensions) plus an
    // allocation per file. Only distinct extensions are cloned,
    // below, for the owned result.
    let mut ext_counts: HashMap<&str, usize> = HashMap::new();
    for e in entries {
        s.count += 1;
        if e.is_dir {
            s.folder_count += 1;
        } else {
            s.file_count += 1;
            s.total_size = s.total_size.saturating_add(e.size);
            if s.largest.as_ref().map(|(_, n)| e.size > *n).unwrap_or(true) {
                s.largest = Some((e.name.clone(), e.size));
            }
            // An empty extension counts under "(none)", merging
            // with a literal "(none)" extension, as before.
            let key = if e.extension.is_empty() {
                "(none)"
            } else {
                e.extension.as_str()
            };
            *ext_counts.entry(key).or_insert(0) += 1;
        }
        if e.is_hidden {
            s.hidden_count += 1;
        }
        if e.is_symlink {
            s.symlink_count += 1;
        }
        if e.modified_unix > 0 {
            s.oldest_unix = Some(
                s.oldest_unix
                    .map_or(e.modified_unix, |o| o.min(e.modified_unix)),
            );
            s.newest_unix = Some(
                s.newest_unix
                    .map_or(e.modified_unix, |n| n.max(e.modified_unix)),
            );
        }
        kind_counts[kind_bit(e.kind).trailing_zeros() as usize] += 1;
    }
    let mut kind_counts: Vec<(&'static str, usize)> = [
        Kind::Folder,
        Kind::Image,
        Kind::Video,
        Kind::Audio,
        Kind::Document,
        Kind::Spreadsheet,
        Kind::Presentation,
        Kind::Archive,
        Kind::Code,
        Kind::Text,
        Kind::Executable,
        Kind::Link,
        Kind::Other,
    ]
    .into_iter()
    .zip(kind_counts)
    .filter(|(_, n)| *n > 0)
    .map(|(kind, n)| (kind.label(), n))
    .collect();
    kind_counts.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
    // Count desc, extension asc: a total order (extensions are
    // distinct), so hash iteration order cannot leak into the
    // result.
    let mut ext_counts: Vec<(String, usize)> = ext_counts
        .into_iter()
        .map(|(ext, n)| (ext.to_string(), n))
        .collect();
    ext_counts.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    ext_counts.truncate(8);
    s.kinds = kind_counts;
    s.extensions = ext_counts;
    s
}

impl SelectionSummary {
    /// One-line status-bar text, e.g.
    /// `12 items selected (3 folders, 9 files), 1.4 MB`.
    pub fn status_line(&self) -> String {
        if self.count == 0 {
            return "No items selected".to_string();
        }
        let noun = if self.count == 1 { "item" } else { "items" };
        let mut out = format!("{} {} selected", self.count, noun);
        if self.folder_count > 0 && self.file_count > 0 {
            out.push_str(&format!(
                " ({} {}, {} {})",
                self.folder_count,
                if self.folder_count == 1 {
                    "folder"
                } else {
                    "folders"
                },
                self.file_count,
                if self.file_count == 1 {
                    "file"
                } else {
                    "files"
                },
            ));
        }
        if self.file_count > 0 {
            out.push_str(&format!(", {}", crate::entry::format_size(self.total_size)));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn entry(name: &str, is_dir: bool, size: u64, modified_unix: i64) -> Entry {
        let extension = match name.rsplit_once('.') {
            Some((stem, ext)) if !stem.is_empty() && !ext.is_empty() && !is_dir => {
                ext.to_ascii_lowercase()
            }
            _ => String::new(),
        };
        Entry {
            name: name.to_string(),
            path: PathBuf::from(format!("/tmp/{name}")),
            is_dir,
            is_symlink: false,
            is_hidden: name.starts_with('.'),
            size: if is_dir { 0 } else { size },
            modified_unix,
            kind: if is_dir {
                Kind::Folder
            } else {
                Kind::from_extension(&extension)
            },
            extension,
        }
    }

    fn unix(y: i64, m: u32, d: u32) -> i64 {
        days_from_civil(y, m, d) * 86_400 + 43_200 // noon UTC
    }

    #[test]
    fn civil_round_trip_and_known_dates() {
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(weekday_mon0(0), 3); // Thursday
        for (y, m, d) in [
            (2026, 12, 17),
            (2024, 2, 29),
            (2000, 2, 29),
            (1900, 3, 1),
            (2038, 1, 19),
        ] {
            assert_eq!(civil_from_days(days_from_civil(y, m, d)), (y, m, d));
        }
        // 2026-12-17 is a Thursday.
        assert_eq!(weekday_mon0(days_from_civil(2026, 12, 17)), 3);
        assert_eq!(parse_date("2026-02-29"), None); // 2026 not leap
        assert_eq!(parse_date("2024-02-29"), Some(days_from_civil(2024, 2, 29)));
        assert_eq!(parse_date("2026-13-01"), None);
        assert_eq!(parse_date("junk"), None);
    }

    #[test]
    fn local_day_respects_offset() {
        // 2026-12-17 02:00 UTC is still 2026-12-16 in EST (-300).
        let t = days_from_civil(2026, 12, 17) * 86_400 + 7_200;
        assert_eq!(local_day(t, 0), days_from_civil(2026, 12, 17));
        assert_eq!(local_day(t, -300), days_from_civil(2026, 12, 16));
        assert_eq!(local_day(t, 600), days_from_civil(2026, 12, 17));
    }

    #[test]
    fn date_buckets_cover_explorer_ranges() {
        // Today: Thursday 2026-12-17. Week starts Mon 2026-12-14.
        let today = days_from_civil(2026, 12, 17);
        let b = |y, m, d| date_bucket(days_from_civil(y, m, d), today).0;
        assert_eq!(b(2026, 12, 18), "future");
        assert_eq!(b(2026, 12, 17), "today");
        assert_eq!(b(2026, 12, 16), "yesterday");
        assert_eq!(b(2026, 12, 14), "this-week");
        assert_eq!(b(2026, 12, 13), "last-week");
        assert_eq!(b(2026, 12, 7), "last-week");
        assert_eq!(b(2026, 12, 6), "this-month");
        assert_eq!(b(2026, 12, 1), "this-month");
        assert_eq!(b(2026, 11, 30), "last-month");
        assert_eq!(b(2026, 11, 1), "last-month");
        assert_eq!(b(2026, 10, 31), "earlier-this-year");
        assert_eq!(b(2026, 1, 1), "earlier-this-year");
        assert_eq!(b(2025, 12, 31), "last-year");
        assert_eq!(b(2024, 6, 1), "long-ago");
        // January edge: last month is December of the prior year, and
        // it must win over last-year.
        let jan = days_from_civil(2027, 1, 15);
        assert_eq!(
            date_bucket(days_from_civil(2026, 12, 20), jan).0,
            "last-month"
        );
        assert_eq!(date_bucket(days_from_civil(2026, 6, 1), jan).0, "last-year");
    }

    #[test]
    fn size_and_name_buckets() {
        assert_eq!(size_bucket(0).0, "empty");
        assert_eq!(size_bucket(1).0, "tiny");
        assert_eq!(size_bucket(16 * 1024 - 1).0, "tiny");
        assert_eq!(size_bucket(16 * 1024).0, "small");
        assert_eq!(size_bucket(1024 * 1024).0, "medium");
        assert_eq!(size_bucket(128 * 1024 * 1024).0, "large");
        assert_eq!(size_bucket(5 * 1024 * 1024 * 1024).0, "gigantic");
        assert_eq!(name_bucket("apple.txt").0, "a-h");
        assert_eq!(name_bucket("Zebra").0, "q-z");
        assert_eq!(name_bucket("9lives").0, "0-9");
        assert_eq!(name_bucket(".hidden").0, "other");
        assert_eq!(name_bucket("").0, "other");
    }

    #[test]
    fn group_by_modified_orders_newest_last_when_ascending() {
        let now = unix(2026, 12, 17);
        let entries = vec![
            entry("old.txt", false, 10, unix(2020, 1, 1)),
            entry("new.txt", false, 20, unix(2026, 12, 17)),
            entry("mid.txt", false, 30, unix(2026, 12, 16)),
            entry("nodate.txt", false, 40, 0),
        ];
        let groups = group_entries(&entries, GroupKey::Modified, true, now, 0);
        let ids: Vec<&str> = groups.iter().map(|g| g.id.as_str()).collect();
        // Ascending = oldest bucket first, unknown date last.
        assert_eq!(ids, ["long-ago", "yesterday", "today", "unknown-date"]);
        let groups = group_entries(&entries, GroupKey::Modified, false, now, 0);
        let ids: Vec<&str> = groups.iter().map(|g| g.id.as_str()).collect();
        assert_eq!(ids, ["unknown-date", "today", "yesterday", "long-ago"]);
        assert_eq!(groups[1].indices, [1]);
        assert_eq!(groups[1].total_size, 20);
    }

    #[test]
    fn group_by_size_pins_folders_first_both_directions() {
        let entries = vec![
            entry("big.bin", false, 2_000_000_000, 1),
            entry("Docs", true, 0, 1),
            entry("tiny.txt", false, 5, 1),
        ];
        for ascending in [true, false] {
            let groups = group_entries(&entries, GroupKey::Size, ascending, unix(2026, 1, 1), 0);
            assert_eq!(groups[0].id, "folders", "ascending={ascending}");
            assert_eq!(groups[0].folder_count, 1);
        }
        let groups = group_entries(&entries, GroupKey::Size, true, unix(2026, 1, 1), 0);
        let ids: Vec<&str> = groups.iter().map(|g| g.id.as_str()).collect();
        assert_eq!(ids, ["folders", "tiny", "huge"]);
    }

    #[test]
    fn group_by_type_extension_name_and_none() {
        let entries = vec![
            entry("b.png", false, 1, 1),
            entry("a.png", false, 1, 1),
            entry("c.txt", false, 1, 1),
            entry("README", false, 1, 1),
            entry("Zoo", true, 0, 1),
        ];
        let groups = group_entries(&entries, GroupKey::Type, true, 0, 0);
        let labels: Vec<&str> = groups.iter().map(|g| g.label.as_str()).collect();
        assert_eq!(labels, ["File", "Folder", "Image", "Text"]);
        // Input order preserved within a group.
        assert_eq!(groups[2].indices, [0, 1]);

        let groups = group_entries(&entries, GroupKey::Extension, true, 0, 0);
        let ids: Vec<&str> = groups.iter().map(|g| g.id.as_str()).collect();
        assert_eq!(ids, ["folders", "ext:png", "ext:txt", "ext:none"]);

        let groups = group_entries(&entries, GroupKey::Name, true, 0, 0);
        let ids: Vec<&str> = groups.iter().map(|g| g.id.as_str()).collect();
        assert_eq!(ids, ["a-h", "q-z"]); // b,a,c,README in A-H; Zoo in Q-Z

        let groups = group_entries(&entries, GroupKey::None, true, 0, 0);
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].count(), 5);
        assert!(group_entries(&[], GroupKey::Name, true, 0, 0).is_empty());
        assert_eq!(GroupKey::from_str("date"), Some(GroupKey::Modified));
        assert_eq!(GroupKey::from_str("bogus"), None);
    }

    #[test]
    fn collapsed_groups_round_trip_and_visible_rows() {
        let entries = vec![entry("a.txt", false, 1, 1), entry("b.png", false, 1, 1)];
        let groups = group_entries(&entries, GroupKey::Type, true, 0, 0);
        let mut collapsed = CollapsedGroups::new();
        assert_eq!(collapsed.visible_rows(&groups), 4); // 2 headers + 2 rows
        assert!(collapsed.toggle("type:image"));
        assert!(collapsed.is_collapsed("type:image"));
        assert_eq!(collapsed.visible_rows(&groups), 3);
        assert!(!collapsed.toggle("type:image"));
        collapsed.collapse_all(&groups);
        assert_eq!(collapsed.visible_rows(&groups), 2);
        let text = collapsed.serialize();
        assert_eq!(CollapsedGroups::parse(&text), collapsed);
        collapsed.expand_all();
        assert!(collapsed.is_empty());
        // Corrupt input is bounded, not fatal.
        let junk = "x\n".repeat(1000);
        assert!(CollapsedGroups::parse(&junk).len() <= MAX_COLLAPSED_GROUPS);
        // A long extension id (ext: + a 253-byte extension = 257
        // bytes, past the old 128-byte parse cap) round-trips.
        let long_id = format!("ext:{}", "a".repeat(253));
        assert_eq!(long_id.len(), 257);
        let mut long = CollapsedGroups::new();
        assert!(long.toggle(&long_id));
        assert_eq!(CollapsedGroups::parse(&long.serialize()), long);
        assert_eq!(CollapsedGroups::from_ids([long_id.as_str()]), long);
        // An id carrying a newline (plus % and CR) round-trips as
        // one id; it must not split into a phantom ext:txt group.
        let weird_id = "ext:100%\r\next:txt";
        let mut weird = CollapsedGroups::new();
        weird.set(weird_id, true);
        let restored = CollapsedGroups::parse(&weird.serialize());
        assert_eq!(restored, weird);
        assert!(restored.is_collapsed(weird_id));
        assert!(!restored.is_collapsed("ext:txt"));
        assert_eq!(restored.len(), 1);
        // Array-form construction keeps raw ids byte-exact too.
        assert_eq!(CollapsedGroups::from_ids([weird_id]), weird);
        // Old stored data without escapes still parses unchanged,
        // while non-canonical escapes are refused, not decoded.
        let plain = CollapsedGroups::parse("ext:txt\nfolders");
        assert!(plain.is_collapsed("ext:txt"));
        assert!(plain.is_collapsed("folders"));
        assert!(CollapsedGroups::parse("ext:bad%zz").is_empty());
        assert!(CollapsedGroups::parse("ext:bad%0aext:txt").is_empty());
        // Over-long ids are refused everywhere, never truncated.
        let too_long = "x".repeat(MAX_COLLAPSED_GROUP_ID_BYTES + 1);
        let mut refused = CollapsedGroups::new();
        assert!(!refused.toggle(&too_long));
        refused.set(&too_long, true);
        assert!(refused.is_empty());
        assert!(CollapsedGroups::parse(&too_long).is_empty());
        assert!(CollapsedGroups::from_ids([too_long.as_str()]).is_empty());
        // Toggle at the group-count cap reports the real state:
        // the new group was not recorded, so it returns false.
        let mut full = CollapsedGroups::new();
        for i in 0..MAX_COLLAPSED_GROUPS {
            full.set(&format!("ext:e{i}"), true);
        }
        assert_eq!(full.len(), MAX_COLLAPSED_GROUPS);
        assert!(!full.toggle("ext:one-too-many"));
        assert!(!full.is_collapsed("ext:one-too-many"));
        assert_eq!(full.len(), MAX_COLLAPSED_GROUPS);
    }

    #[test]
    fn sort_spec_multi_key_and_folder_placement() {
        let mut entries = vec![
            entry("b.txt", false, 100, unix(2026, 1, 2)),
            entry("a.txt", false, 100, unix(2026, 1, 3)),
            entry("c.txt", false, 50, unix(2026, 1, 1)),
            entry("Folder", true, 0, unix(2026, 1, 9)),
        ];
        // Size asc, then modified desc: c(50), a(100,newer), b(100,older).
        let spec = SortSpec::parse("size:asc,modified:desc,folders=first");
        sort_entries_spec(&mut entries, &spec);
        let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, ["Folder", "c.txt", "a.txt", "b.txt"]);

        let spec = SortSpec::parse("name:asc,folders=last");
        sort_entries_spec(&mut entries, &spec);
        let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, ["a.txt", "b.txt", "c.txt", "Folder"]);

        // Mixed: folder interleaves by name.
        let spec = SortSpec::parse("name:asc,folders=mixed");
        sort_entries_spec(&mut entries, &spec);
        let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, ["a.txt", "b.txt", "c.txt", "Folder"]);
    }

    #[test]
    fn sort_spec_serialize_parse_and_column_clicks() {
        let mut spec = SortSpec::default();
        assert_eq!(spec.serialize(), "name:asc,folders=first");
        spec.click_column(SortKey::Name); // flip
        assert_eq!(spec.serialize(), "name:desc,folders=first");
        spec.click_column(SortKey::Size); // new primary, name demoted
        assert_eq!(spec.serialize(), "size:asc,name:desc,folders=first");
        spec.click_column(SortKey::Modified);
        spec.click_column(SortKey::Type); // capped at 3 levels
        assert_eq!(spec.levels.len(), 3);
        assert_eq!(spec.levels[0].key, SortKey::Type);
        assert_eq!(SortSpec::parse(&spec.serialize()), spec);
        // Garbage falls back to a usable spec.
        assert_eq!(SortSpec::parse("nonsense,,").levels[0].key, SortKey::Name);
        assert_eq!(SortSpec::parse("").folders, FolderPlacement::First);
    }

    #[test]
    fn wildcard_matching() {
        assert!(wildcard_match("*.txt", "notes.TXT"));
        assert!(wildcard_match("a?c", "abc"));
        assert!(!wildcard_match("a?c", "ac"));
        assert!(wildcard_match("*report*2026*", "Q4-Report-final-2026.pdf"));
        assert!(!wildcard_match("*.png", "photo.png.bak"));
        assert!(wildcard_match("*", ""));
        assert!(!wildcard_match("?", ""));
        // Adversarial backtracking stays fast.
        assert!(!wildcard_match("*a*a*a*a*a*a*a*b", &"a".repeat(200)));
    }

    #[test]
    fn filter_name_matching_matches_allocating_reference() {
        // The pre-optimization per-entry expressions, verbatim.
        fn reference(pattern: &str, name: &str) -> bool {
            if pattern.contains(['*', '?']) {
                wildcard_match(pattern, name)
            } else {
                name.to_lowercase().contains(&pattern.to_lowercase())
            }
        }
        let names = [
            "Report-2026.PDF",
            "notes.txt",
            "",
            "ΣΣ",
            "ΟΔΟΣ",
            "οδος",
            "Σίσυφος",
            "İstanbul.txt",
            "i\u{307}stanbul",
            "\u{212a}elvin.txt",
            "kelvin",
            "STRASSE",
            "straße",
            "Café-NAÏVE",
            "ＡＢＣ",
            "a?c",
            "a*c",
            ".hidden",
        ];
        let patterns = [
            "report",
            "REPORT",
            "",
            "txt",
            "σ",
            "ς",
            "Σ",
            "οδος",
            "ΟΔΟΣ",
            "i",
            "i\u{307}",
            "İ",
            "k",
            "\u{212a}",
            "strasse",
            "straße",
            "ß",
            "café",
            "CAFÉ",
            "ａｂｃ",
            "ＡＢ",
            "*.txt",
            "report*",
            "????",
            "σ*",
            "ς*",
            "*Σ",
            "*ς",
            "a?c",
            "a*c",
            "*",
            "?",
            "longer-than-any-name-pattern",
        ];
        let entries: Vec<Entry> = names.iter().map(|n| entry(n, false, 1, 0)).collect();
        for pattern in patterns {
            let filter = EntryFilter {
                name_pattern: Some(pattern.to_string()),
                ..EntryFilter::default()
            };
            let expected: Vec<usize> = names
                .iter()
                .enumerate()
                .filter(|(_, n)| reference(pattern, n))
                .map(|(i, _)| i)
                .collect();
            assert_eq!(filter.apply(&entries, 0), expected, "apply {pattern:?}");
            for (e, name) in entries.iter().zip(&names) {
                assert_eq!(
                    filter.matches(e, 0),
                    reference(pattern, name),
                    "matches {pattern:?} vs {name:?}"
                );
            }
        }
    }

    #[test]
    fn filter_apply_large_listing() {
        // 100k-entry folder (the design target): exact indices for
        // both substring and wildcard patterns, including a
        // non-ASCII name that forces the sigma reference path.
        let mut entries: Vec<Entry> = (0..100_000)
            .map(|i| {
                if i % 10_000 == 0 {
                    entry(&format!("ΟΔΟΣ-{i}.txt"), false, 1, 0)
                } else if i % 3 == 0 {
                    entry(&format!("Report-{i}.pdf"), false, 1, 0)
                } else {
                    entry(&format!("file-{i}.bin"), false, 1, 0)
                }
            })
            .collect();
        entries.push(entry("final-Report.pdf", false, 1, 0));

        let substring = EntryFilter {
            name_pattern: Some("REPORT".to_string()),
            ..EntryFilter::default()
        };
        let got = substring.apply(&entries, 0);
        let expected: Vec<usize> = (0..100_000)
            .filter(|i| i % 10_000 != 0 && i % 3 == 0)
            .chain([100_000])
            .collect();
        assert_eq!(got, expected);

        let wildcard = EntryFilter {
            name_pattern: Some("οδοσ-*.txt".to_string()),
            ..EntryFilter::default()
        };
        assert_eq!(
            wildcard.apply(&entries, 0),
            (0..100_000).step_by(10_000).collect::<Vec<_>>()
        );
    }

    #[test]
    fn filter_sigma_substring_matches_whole_string_reference() {
        // Final-sigma context decides `ς` vs `σ`; the scratch /
        // exact-fold paths must agree with the allocating whole-string
        // reference in every position, including case-ignorable
        // neighbours (apostrophe, combining mark) and patterns
        // with no sigma variant at all.
        let names = [
            "ΟΔΟΣ",       // final sigma
            "ΟΔΟΣ.txt",   // sigma before '.'
            "ΟΣΑ",        // medial sigma
            "ΑΣ",         // final
            "ΑΣΑ",        // medial
            "Σ",          // no preceding cased letter: σ
            "ΣΣ",         // first σ, second ς
            "ΑΣ'",        // case-ignorable after, then end: ς
            "ΑΣ'Α",       // case-ignorable, then cased: σ
            "ΑΣ\u{301}",  // combining mark after: ς
            "ΑΣ\u{301}Α", // combining mark, then cased: σ
            "ας",         // original final sigma, no capital
            "ασ",         // original medial sigma
            "1Σ",         // preceded by digit: σ
            "ΑΣ1",        // followed by digit: ς
        ];
        let patterns = ["ς", "σ", "Σ", "οδος", "οδοσ", "ας", "ασ", "οδο", "α", ""];
        let entries: Vec<Entry> = names.iter().map(|n| entry(n, false, 1, 0)).collect();
        for pattern in patterns {
            let filter = EntryFilter {
                name_pattern: Some(pattern.to_string()),
                ..EntryFilter::default()
            };
            let expected: Vec<usize> = names
                .iter()
                .enumerate()
                .filter(|(_, n)| n.to_lowercase().contains(&pattern.to_lowercase()))
                .map(|(i, _)| i)
                .collect();
            assert_eq!(filter.apply(&entries, 0), expected, "apply {pattern:?}");
            for (e, name) in entries.iter().zip(&names) {
                assert_eq!(
                    filter.matches(e, 0),
                    name.to_lowercase().contains(&pattern.to_lowercase()),
                    "matches {pattern:?} vs {name:?}"
                );
            }
        }
        // Spot-check the distinction is real, not vacuous: final
        // sigma matches `ς` and not `σ`, medial the reverse.
        let has = |pattern: &str, name: &str| {
            EntryFilter {
                name_pattern: Some(pattern.to_string()),
                ..EntryFilter::default()
            }
            .matches(&entry(name, false, 1, 0), 0)
        };
        assert!(has("ς", "ΟΔΟΣ") && !has("σ", "ΟΔΟΣ"));
        assert!(has("σ", "ΟΣΑ") && !has("ς", "ΟΣΑ"));
        assert!(!has("σ", "ας") && has("ς", "ας"));
    }

    #[test]
    fn filter_large_extension_and_kind_lists() {
        // 100k entries against a 5,000-extension filter list (hash
        // set path) and a kind list with heavy duplication (bitmask
        // path): exact indices, exact case-sensitive membership.
        let entries: Vec<Entry> = (0..100_000)
            .map(|i| entry(&format!("file-{i}.e{}", i % 7_000), false, 1, 0))
            .collect();
        let mut extensions: Vec<String> = (0..5_000).map(|i| format!("e{i}")).collect();
        extensions.push("e0".to_string()); // duplicate: irrelevant
        extensions.push("E6000".to_string()); // case differs: no match
        let filter = EntryFilter {
            extensions,
            // e<N> classifies as Other; duplicates collapse in the mask.
            kinds: vec![Kind::Other; 10_000],
            ..EntryFilter::default()
        };
        let expected: Vec<usize> = (0..100_000).filter(|i| i % 7_000 < 5_000).collect();
        assert_eq!(filter.apply(&entries, 0), expected);
        // Single-entry path (linear extension scan) agrees.
        assert!(filter.matches(&entries[4_999], 0));
        assert!(!filter.matches(&entries[5_000], 0));
        assert!(!filter.matches(&entries[6_000], 0)); // "E6000" != "e6000"

        // A kind list naming every kind but Other matches nothing,
        // however often each is repeated.
        let no_other = EntryFilter {
            kinds: [
                Kind::Folder,
                Kind::Image,
                Kind::Video,
                Kind::Audio,
                Kind::Document,
                Kind::Spreadsheet,
                Kind::Presentation,
                Kind::Archive,
                Kind::Code,
                Kind::Text,
                Kind::Executable,
                Kind::Link,
            ]
            .repeat(1_000),
            ..EntryFilter::default()
        };
        assert!(no_other.apply(&entries, 0).is_empty());
        // Small extension lists keep the scan path and stay exact,
        // including an empty-string extension member.
        let small = EntryFilter {
            extensions: vec!["e1".to_string(), String::new()],
            ..EntryFilter::default()
        };
        let mixed = vec![
            entry("a.e1", false, 1, 0),
            entry("README", false, 1, 0),
            entry("b.e2", false, 1, 0),
        ];
        assert_eq!(small.apply(&mixed, 0), [0, 1]);
    }

    #[test]
    fn group_by_extension_many_groups_large_listing() {
        // 60k files interleaved across 6,000 extensions plus
        // folders and extensionless files: group order, indices,
        // and totals must match the linear-scan semantics exactly.
        let mut entries: Vec<Entry> = (0..60_000)
            .map(|i| entry(&format!("f{i}.e{}", i % 6_000), false, 2, 0))
            .collect();
        entries.push(entry("Docs", true, 0, 0));
        entries.push(entry("README", false, 3, 0));
        let groups = group_entries(&entries, GroupKey::Extension, true, 0, 0);
        assert_eq!(groups.len(), 6_002);
        assert_eq!(groups[0].id, "folders");
        assert_eq!(groups[0].indices, [60_000]);
        // Natural order e0, e1, ..., e5999, then no-extension last.
        assert_eq!(groups[1].id, "ext:e0");
        assert_eq!(groups[2].id, "ext:e1");
        assert_eq!(groups[6_000].id, "ext:e5999");
        assert_eq!(groups[6_001].id, "ext:none");
        assert_eq!(groups[6_001].indices, [60_001]);
        // Input order preserved inside a group; totals exact.
        assert_eq!(
            groups[1].indices,
            (0..60_000).step_by(6_000).collect::<Vec<_>>()
        );
        assert_eq!(groups[1].total_size, 20);
        assert_eq!(groups.iter().map(|g| g.count()).sum::<usize>(), 60_002);
        // Descending reverses the extension order but keeps
        // Folders pinned first and no-extension now first after it.
        let groups = group_entries(&entries, GroupKey::Extension, false, 0, 0);
        assert_eq!(groups[0].id, "folders");
        assert_eq!(groups[1].id, "ext:none");
        assert_eq!(groups[2].id, "ext:e5999");
        assert_eq!(groups[6_001].id, "ext:e0");
        // Type grouping ids/labels for every kind, incl. Other->File.
        let kinds = [
            (Kind::Folder, "type:folder", "Folder"),
            (Kind::Image, "type:image", "Image"),
            (Kind::Video, "type:video", "Video"),
            (Kind::Audio, "type:audio", "Audio"),
            (Kind::Document, "type:document", "Document"),
            (Kind::Spreadsheet, "type:spreadsheet", "Spreadsheet"),
            (Kind::Presentation, "type:presentation", "Presentation"),
            (Kind::Archive, "type:archive", "Archive"),
            (Kind::Code, "type:code", "Code"),
            (Kind::Text, "type:text", "Text"),
            (Kind::Executable, "type:executable", "Executable"),
            (Kind::Link, "type:link", "Link"),
            (Kind::Other, "type:file", "File"),
        ];
        let typed: Vec<Entry> = kinds
            .iter()
            .map(|(kind, _, _)| {
                let mut e = entry("x", *kind == Kind::Folder, 1, 0);
                e.kind = *kind;
                e
            })
            .collect();
        let groups = group_entries(&typed, GroupKey::Type, true, 0, 0);
        assert_eq!(groups.len(), kinds.len());
        for (kind, id, label) in kinds {
            let g = groups.iter().find(|g| g.id == id).unwrap();
            assert_eq!(g.label, label, "{kind:?}");
            assert_eq!(g.count(), 1, "{kind:?}");
        }
    }

    #[test]
    fn selection_summary_many_extensions() {
        // 60k files across 6,000 extensions (10 each), plus the
        // "(none)" merge of empty and literal extensions.
        let mut entries: Vec<Entry> = (0..60_000)
            .map(|i| entry(&format!("f{i}.e{}", i % 6_000), false, 1, 0))
            .collect();
        for _ in 0..11 {
            entries.push(entry("README", false, 1, 0));
        }
        entries.push(entry("x.(none)", false, 1, 0));
        let s = summarize_selection(entries.iter());
        assert_eq!(s.count, 60_012);
        assert_eq!(s.extensions.len(), 8);
        // "(none)" has 12, ahead of every e<N> at 10; ties break by
        // plain string order, so e0, e1, e10, ... follow.
        assert_eq!(s.extensions[0], ("(none)".to_string(), 12));
        assert_eq!(s.extensions[1], ("e0".to_string(), 10));
        assert_eq!(s.extensions[2], ("e1".to_string(), 10));
        assert_eq!(s.extensions[3], ("e10".to_string(), 10));
        assert!(s.extensions[1..].iter().all(|(_, n)| *n == 10));
    }

    #[test]
    fn proof68_date_and_size_hostile() {
        for bad in [
            "2026-1-01",
            "2026-01-1",
            "+2026-01-01",
            "2026-+1-01",
            "02026-01-01",
            "0000-01-01",
            "999999999999999999-01-01",
            "2026-02-30",
            " 2026-01-01",
            "2026-01-01 ",
        ] {
            assert_eq!(parse_date(bad), None, "accepted {bad:?}");
        }
        assert!(parse_date("2026-01-01").is_some());
        // Overflow must be None, not saturation to u64::MAX; only the
        // documented decimal forms, no scientific/sign/plus forms.
        for bad in [
            "18446744073709551616b",
            "18446744073709551616",
            "99999999999999999999tb",
            "1e3kb",
            "+5kb",
            "+5",
            "5.kb",
            ".5kb",
            "infkb",
            "nankb",
            "0x10kb",
        ] {
            assert_eq!(parse_size(bad), None, "accepted {bad:?}");
        }
        assert_eq!(parse_size("1.5kb"), Some(1500));
    }

    #[test]
    fn parse_sizes() {
        assert_eq!(parse_size("1024"), Some(1024));
        assert_eq!(parse_size("16kb"), Some(16_000));
        assert_eq!(parse_size("16kib"), Some(16_384));
        assert_eq!(parse_size("1.5mb"), Some(1_500_000));
        assert_eq!(parse_size("2g"), Some(2 * 1024 * 1024 * 1024));
        assert_eq!(parse_size("0"), Some(0));
        assert_eq!(parse_size("kb"), None);
        assert_eq!(parse_size("-5mb"), None);
        assert_eq!(parse_size("5xb"), None);
        assert_eq!(parse_size("999999999999999999999tb"), None);
    }

    #[test]
    fn filter_query_end_to_end() {
        let today = days_from_civil(2026, 12, 17);
        let entries = vec![
            entry("photo.png", false, 2_000_000, unix(2026, 12, 17)),
            entry("photo.jpg", false, 500, unix(2026, 12, 17)),
            entry("notes.txt", false, 2_000_000, unix(2026, 12, 17)),
            entry("old.png", false, 2_000_000, unix(2020, 1, 1)),
            entry("Pics", true, 0, unix(2026, 12, 17)),
        ];
        let f = parse_filter_query("ext:png,jpg size:>1mb modified:today", today).unwrap();
        assert_eq!(f.apply(&entries, 0), [0]);
        let f = parse_filter_query("kind:image", today).unwrap();
        assert_eq!(f.apply(&entries, 0), [0, 1, 3]);
        let f = parse_filter_query("photo", today).unwrap();
        assert_eq!(f.apply(&entries, 0), [0, 1]);
        let f = parse_filter_query("*.png", today).unwrap();
        assert_eq!(f.apply(&entries, 0), [0, 3]);
        let f = parse_filter_query("folders", today).unwrap();
        assert_eq!(f.apply(&entries, 0), [4]);
        let f = parse_filter_query("size:1kb..3mb", today).unwrap();
        assert_eq!(f.apply(&entries, 0), [0, 2, 3, 4]); // folder passes size
        let f = parse_filter_query("modified:2026-12-01..2026-12-31 files", today).unwrap();
        assert_eq!(f.apply(&entries, 0), [0, 1, 2]);
        let f = parse_filter_query("modified:week", today).unwrap();
        assert_eq!(f.apply(&entries, 0), [0, 1, 2, 4]);
        assert!(parse_filter_query("", today).unwrap().is_empty());
    }

    #[test]
    fn filter_query_errors_are_explicit() {
        let today = days_from_civil(2026, 12, 17);
        assert_eq!(
            parse_filter_query("bogus:1", today).unwrap_err().token,
            "bogus:1"
        );
        assert!(parse_filter_query("size:>lots", today).is_err());
        assert!(parse_filter_query("size:5mb..1mb", today).is_err());
        assert!(parse_filter_query("modified:2026-02-30", today).is_err());
        assert!(parse_filter_query("kind:banana", today).is_err());
        assert!(parse_filter_query("folders files", today).is_err());
        assert!(parse_filter_query("ext:", today).is_err());
        // >= and <= must not be eaten by the > / < arms.
        let f = parse_filter_query("size:>=1mb size:<=2mb", today).unwrap();
        assert_eq!(f.min_size, Some(1_000_000));
        assert_eq!(f.max_size, Some(2_000_000));
    }

    #[test]
    fn filter_hidden_policy() {
        let entries = vec![
            entry(".secret.txt", false, 1, 1),
            entry("open.txt", false, 1, 1),
        ];
        let today = days_from_civil(2026, 12, 17);
        let f = parse_filter_query("hidden:no", today).unwrap();
        assert_eq!(f.apply(&entries, 0), [1]);
        let f = parse_filter_query("hidden:yes", today).unwrap();
        assert_eq!(f.apply(&entries, 0), [0, 1]);
    }

    #[test]
    fn selection_summary_and_status_line() {
        let entries = vec![
            entry("a.png", false, 1000, unix(2026, 1, 1)),
            entry("b.png", false, 3000, unix(2026, 6, 1)),
            entry("c.txt", false, 500, unix(2026, 3, 1)),
            entry("Docs", true, 0, unix(2026, 2, 1)),
        ];
        let s = summarize_selection(entries.iter());
        assert_eq!(s.count, 4);
        assert_eq!(s.folder_count, 1);
        assert_eq!(s.file_count, 3);
        assert_eq!(s.total_size, 4500);
        assert_eq!(s.largest, Some(("b.png".to_string(), 3000)));
        assert_eq!(s.oldest_unix, Some(unix(2026, 1, 1)));
        assert_eq!(s.newest_unix, Some(unix(2026, 6, 1)));
        assert_eq!(s.kinds[0], ("Image", 2));
        assert_eq!(s.extensions[0], ("png".to_string(), 2));
        assert!(s
            .status_line()
            .starts_with("4 items selected (1 folder, 3 files), "));
        assert_eq!(
            summarize_selection([] as [&Entry; 0]).status_line(),
            "No items selected"
        );
        let one = summarize_selection(entries[..1].iter());
        assert!(one.status_line().starts_with("1 item selected, "));
    }

    #[test]
    fn structured_query_gate_keeps_plain_search_plain() {
        assert!(is_structured_filter_query("ext:png"));
        assert!(is_structured_filter_query("report size:>1mb"));
        assert!(is_structured_filter_query("KIND:image modified:today"));
        assert!(is_structured_filter_query("hidden:yes"));
        assert!(!is_structured_filter_query("report"));
        assert!(!is_structured_filter_query("files"));
        assert!(!is_structured_filter_query("notes: draft"));
        assert!(!is_structured_filter_query(""));
        assert!(!is_structured_filter_query("12:30 meeting"));
    }
    #[test]
    fn grouped_visible_order_groups_filtered_subset_and_collapse() {
        let entries = vec![
            entry("b.txt", false, 10, 0),
            entry("a.md", false, 20, 0),
            entry("docs", true, 0, 0),
            entry("c.txt", false, 30, 0),
            entry("README", false, 5, 0),
        ];
        // Filtered subset (README excluded), input order preserved
        // inside groups; Folders pinned first, then ext alphabetical.
        let visible = vec![0, 1, 2, 3];
        let g = grouped_visible_order(
            &entries,
            &visible,
            GroupKey::Extension,
            true,
            0,
            0,
            &CollapsedGroups::new(),
        );
        assert_eq!(g.group_count, 3);
        assert_eq!(g.order, vec![2, 1, 0, 3]);
        assert_eq!(
            g.headers
                .iter()
                .map(|h| (h.at, h.label.as_str(), h.count))
                .collect::<Vec<_>>(),
            vec![(0, "Folders", 1), (1, ".md", 1), (2, ".txt", 2)]
        );
        assert_eq!(g.headers[2].total_size, 40);
        assert_eq!(g.hidden_by_collapse, 0);

        // Collapsing .txt hides its rows; its band stays at the
        // position the rows would have occupied.
        let mut collapsed = CollapsedGroups::new();
        collapsed.set("ext:txt", true);
        let g = grouped_visible_order(
            &entries,
            &visible,
            GroupKey::Extension,
            true,
            0,
            0,
            &collapsed,
        );
        assert_eq!(g.order, vec![2, 1]);
        assert_eq!(g.hidden_by_collapse, 2);
        assert_eq!(g.headers[2].at, 2);
        assert!(g.headers[2].collapsed);

        // None is a passthrough; stale indices are dropped, not fatal.
        let g = grouped_visible_order(
            &entries,
            &[3, 99, 0],
            GroupKey::None,
            true,
            0,
            0,
            &CollapsedGroups::new(),
        );
        assert_eq!(g.order, vec![3, 0]);
        assert!(g.headers.is_empty());
        assert_eq!(g.group_count, 0);
    }

    #[test]
    fn grouped_geometry_hit_inverts_row_and_band_layout() {
        let entries = vec![
            entry("a.txt", false, 1, 0),
            entry("b.md", false, 1, 0),
            entry("c.txt", false, 1, 0),
        ];
        let g = grouped_visible_order(
            &entries,
            &[0, 1, 2],
            GroupKey::Extension,
            true,
            0,
            0,
            &CollapsedGroups::new(),
        );
        // order: b.md (1), a.txt (0), c.txt (2); headers at 0 and 1.
        assert_eq!(g.order, vec![1, 0, 2]);
        let (row_h, band_h) = (36.0f32, 26.0f32);
        assert_eq!(grouped_content_height(3, 2, row_h, band_h), 160.0);
        assert_eq!(grouped_header_top(0, &g.headers, row_h, band_h), 0.0);
        assert_eq!(grouped_header_top(1, &g.headers, row_h, band_h), 62.0);
        assert_eq!(grouped_row_top(0, &g.headers, row_h, band_h), 26.0);
        assert_eq!(grouped_row_top(1, &g.headers, row_h, band_h), 88.0);
        assert_eq!(grouped_row_top(2, &g.headers, row_h, band_h), 124.0);
        let hit = |y: f32| grouped_hit(y, g.order.len(), &g.headers, row_h, band_h);
        assert_eq!(hit(0.0), GroupedHit::Header(0));
        assert_eq!(hit(25.9), GroupedHit::Header(0));
        assert_eq!(hit(26.0), GroupedHit::Row(0));
        assert_eq!(hit(61.9), GroupedHit::Row(0));
        assert_eq!(hit(62.0), GroupedHit::Header(1));
        assert_eq!(hit(88.0), GroupedHit::Row(1));
        assert_eq!(hit(159.9), GroupedHit::Row(2));
        assert_eq!(hit(160.0), GroupedHit::None);
        assert_eq!(hit(-1.0), GroupedHit::None);
        // No headers: plain row math.
        assert_eq!(grouped_hit(72.0, 3, &[], row_h, band_h), GroupedHit::Row(2));
        assert_eq!(grouped_row_top(2, &[], row_h, band_h), 72.0);
    }

    #[test]
    fn grouped_grid_geometry_bands_start_fresh_rows() {
        // Groups of 5, 3 (collapsed), 2 visible in a 4-column grid:
        // headers at 0, 5, 5 (collapsed owns no visible rows).
        let headers = vec![
            GroupHeader {
                at: 0,
                id: "a".into(),
                label: "A".into(),
                count: 5,
                total_size: 0,
                folder_count: 0,
                collapsed: false,
            },
            GroupHeader {
                at: 5,
                id: "b".into(),
                label: "B".into(),
                count: 3,
                total_size: 0,
                folder_count: 0,
                collapsed: true,
            },
            GroupHeader {
                at: 5,
                id: "c".into(),
                label: "C".into(),
                count: 2,
                total_size: 0,
                folder_count: 0,
                collapsed: false,
            },
        ];
        let (cols, cell_h, band_h) = (4usize, 100.0f32, 26.0f32);
        let visible = 7;
        // A: band + 2 rows, B: band only, C: band + 1 row.
        assert_eq!(
            grouped_grid_content_height(visible, &headers, cols, cell_h, band_h),
            26.0 + 200.0 + 26.0 + 26.0 + 100.0
        );
        assert_eq!(
            grouped_grid_header_top(0, visible, &headers, cols, cell_h, band_h),
            0.0
        );
        assert_eq!(
            grouped_grid_header_top(1, visible, &headers, cols, cell_h, band_h),
            226.0
        );
        assert_eq!(
            grouped_grid_header_top(2, visible, &headers, cols, cell_h, band_h),
            252.0
        );
        assert_eq!(
            grouped_grid_cell_top(0, visible, &headers, cols, cell_h, band_h),
            26.0
        );
        assert_eq!(
            grouped_grid_cell_top(4, visible, &headers, cols, cell_h, band_h),
            126.0
        );
        assert_eq!(grouped_grid_col(4, &headers, cols), 0);
        // First C cell sits below both bands; its column resets.
        assert_eq!(
            grouped_grid_cell_top(5, visible, &headers, cols, cell_h, band_h),
            278.0
        );
        assert_eq!(grouped_grid_col(6, &headers, cols), 1);
        let hit = |y: f32| grouped_grid_hit(y, visible, &headers, cols, cell_h, band_h);
        assert_eq!(hit(0.0), GroupedHit::Header(0));
        assert_eq!(hit(26.0), GroupedHit::Row(0));
        assert_eq!(hit(126.0), GroupedHit::Row(4));
        assert_eq!(hit(226.0), GroupedHit::Header(1));
        assert_eq!(hit(252.0), GroupedHit::Header(2));
        assert_eq!(hit(278.0), GroupedHit::Row(5));
        assert_eq!(hit(377.9), GroupedHit::Row(5));
        assert_eq!(hit(378.0), GroupedHit::None);
        assert_eq!(hit(-1.0), GroupedHit::None);
        // No headers: plain grid math.
        assert_eq!(
            grouped_grid_content_height(7, &[], cols, cell_h, band_h),
            200.0
        );
        assert_eq!(
            grouped_grid_cell_top(5, 7, &[], cols, cell_h, band_h),
            100.0
        );
        assert_eq!(grouped_grid_col(5, &[], cols), 1);
        assert_eq!(
            grouped_grid_hit(100.0, 7, &[], cols, cell_h, band_h),
            GroupedHit::Row(4)
        );
    }

    #[test]
    fn grouped_geometry_at_100k_items_5k_groups() {
        // Huge-folder proof: 100k display rows in 5,000 groups
        // (extension grouping). Row tops, owners, header tops and
        // hit-testing must agree, and the tops-prefix path must
        // match the direct formulas exactly.
        let visible = 100_000usize;
        let headers: Vec<GroupHeader> = (0..5_000)
            .map(|i| GroupHeader {
                at: i * 20,
                id: format!("ext{i}"),
                label: format!("ext{i}"),
                count: 20,
                total_size: 0,
                folder_count: 0,
                collapsed: false,
            })
            .collect();
        let (row_h, band_h, cell_h, cols) = (28.0f32, 30.0f32, 110.0f32, 6usize);
        for &vi in &[0usize, 1, 19, 20, 21, 50_000, 99_999] {
            let top = grouped_row_top(vi, &headers, row_h, band_h);
            // Inverse: hit at the row's middle returns the row.
            assert_eq!(
                grouped_hit(top + row_h / 2.0, visible, &headers, row_h, band_h),
                GroupedHit::Row(vi),
                "vi {vi}"
            );
            assert_eq!(grouped_grid_col(vi, &headers, cols), (vi % 20) % cols);
        }
        let tops = grouped_grid_header_tops(visible, &headers, cols, cell_h, band_h);
        assert_eq!(tops.len(), headers.len());
        assert!(tops.windows(2).all(|w| w[1] > w[0]), "tops monotonic");
        for &hi in &[0usize, 1, 2_500, 4_999] {
            assert_eq!(
                tops[hi],
                grouped_grid_header_top(hi, visible, &headers, cols, cell_h, band_h)
            );
        }
        for &vi in &[0usize, 20, 50_001, 99_999] {
            assert_eq!(
                grouped_grid_cell_top_with_tops(vi, &headers, &tops, cols, cell_h, band_h),
                grouped_grid_cell_top(vi, visible, &headers, cols, cell_h, band_h),
                "vi {vi}"
            );
        }
        // Collapsed groups share `at`; owner is the expanded one.
        let mut collapsed = headers[..3].to_vec();
        collapsed[1].collapsed = true;
        collapsed[1].at = collapsed[2].at;
        assert_eq!(grouped_grid_col(collapsed[2].at, &collapsed, cols), 0);
    }

    #[test]
    fn grouped_hit_binary_search_matches_linear_reference() {
        // The O(log groups) hit must agree with the linear scan it
        // replaced on every layout shape: no headers, collapsed
        // groups sharing `at`, rows before the first band, bands
        // past the visible end, zero-height bands.
        let mk = |ats: &[usize]| -> Vec<GroupHeader> {
            ats.iter()
                .enumerate()
                .map(|(i, &at)| GroupHeader {
                    at,
                    id: format!("g{i}"),
                    label: format!("g{i}"),
                    count: 0,
                    total_size: 0,
                    folder_count: 0,
                    collapsed: false,
                })
                .collect()
        };
        let layouts: Vec<Vec<GroupHeader>> = vec![
            mk(&[]),
            mk(&[0]),
            mk(&[0, 0, 0]),
            mk(&[0, 5, 5, 7]),
            mk(&[3, 3, 10]),
            mk(&[0, 1, 2, 3, 100]),
        ];
        for headers in &layouts {
            for visible in [0usize, 1, 7, 10, 100, 101] {
                for (row_h, band_h) in [(28.0f32, 30.0f32), (36.0, 26.0), (10.0, 0.0), (7.5, 2.5)] {
                    let total = grouped_content_height(visible, headers.len(), row_h, band_h);
                    assert_eq!(
                        grouped_hit(-1.0, visible, headers, row_h, band_h),
                        GroupedHit::None
                    );
                    let mut y = 0.0f32;
                    while y < total + 50.0 {
                        assert_eq!(
                            grouped_hit(y, visible, headers, row_h, band_h),
                            grouped_hit_linear(y, visible, headers, row_h, band_h),
                            "y {y} visible {visible} headers {headers:?} row {row_h} band {band_h}"
                        );
                        y += 0.37;
                    }
                    // Grid hit with precomputed tops agrees with the
                    // linear grid hit on the same layouts.
                    for cols in [1usize, 4, 6] {
                        let (cell_h, band_h) = (100.0f32, 26.0f32);
                        let tops = grouped_grid_header_tops(visible, headers, cols, cell_h, band_h);
                        let total =
                            grouped_grid_content_height(visible, headers, cols, cell_h, band_h);
                        let mut y = -5.0f32;
                        while y < total + 50.0 {
                            assert_eq!(
                                grouped_grid_hit_with_tops(
                                    y, visible, headers, &tops, cols, cell_h, band_h
                                ),
                                grouped_grid_hit(y, visible, headers, cols, cell_h, band_h),
                                "grid y {y} visible {visible} cols {cols} headers {headers:?}"
                            );
                            y += 0.53;
                        }
                    }
                }
            }
        }
        // Negative band height keeps the linear semantics.
        let headers = mk(&[0, 5]);
        assert_eq!(
            grouped_hit(10.0, 10, &headers, 28.0, -4.0),
            grouped_hit_linear(10.0, 10, &headers, 28.0, -4.0)
        );
        // 100k rows / 5k groups: sampled band and row hits, list
        // and grid-with-tops.
        let visible = 100_000usize;
        let headers: Vec<GroupHeader> = (0..5_000)
            .map(|i| GroupHeader {
                at: i * 20,
                id: format!("ext{i}"),
                label: format!("ext{i}"),
                count: 20,
                total_size: 0,
                folder_count: 0,
                collapsed: false,
            })
            .collect();
        let (row_h, band_h, cell_h, cols) = (28.0f32, 30.0f32, 110.0f32, 6usize);
        let tops = grouped_grid_header_tops(visible, &headers, cols, cell_h, band_h);
        for &hi in &[0usize, 1, 2_500, 4_999] {
            assert_eq!(
                grouped_hit(
                    grouped_header_top(hi, &headers, row_h, band_h) + band_h / 2.0,
                    visible,
                    &headers,
                    row_h,
                    band_h
                ),
                GroupedHit::Header(hi)
            );
            assert_eq!(
                grouped_grid_hit_with_tops(
                    tops[hi] + band_h / 2.0,
                    visible,
                    &headers,
                    &tops,
                    cols,
                    cell_h,
                    band_h
                ),
                GroupedHit::Header(hi)
            );
            let vi = headers[hi].at;
            assert_eq!(
                grouped_grid_hit_with_tops(
                    tops[hi] + band_h + cell_h / 2.0,
                    visible,
                    &headers,
                    &tops,
                    cols,
                    cell_h,
                    band_h
                ),
                GroupedHit::Row(vi)
            );
        }
    }

    #[test]
    fn grouped_grid_hit_fast_paths_match_linear_reference() {
        // `grouped_grid_hit` without tops: the cols<=1 and
        // visible==0 binary searches and the below-content
        // bound must agree with the linear scan on every layout
        // shape, and the general case is that scan.
        let mk = |ats: &[usize]| -> Vec<GroupHeader> {
            ats.iter()
                .enumerate()
                .map(|(i, &at)| GroupHeader {
                    at,
                    id: format!("g{i}"),
                    label: format!("g{i}"),
                    count: 0,
                    total_size: 0,
                    folder_count: 0,
                    collapsed: false,
                })
                .collect()
        };
        let layouts: Vec<Vec<GroupHeader>> = vec![
            mk(&[0]),
            mk(&[0, 0, 0]),
            mk(&[0, 5, 5, 7]),
            mk(&[3, 3, 10]),
            mk(&[0, 1, 2, 3, 100]),
            mk(&[0, 100, 100, 101]),
        ];
        for headers in &layouts {
            for visible in [0usize, 1, 7, 10, 100, 101] {
                for cols in [0usize, 1, 2, 4, 6, 200] {
                    for (cell_h, band_h) in
                        [(100.0f32, 26.0f32), (110.0, 30.0), (10.0, 0.0), (7.5, 2.5)]
                    {
                        let total =
                            grouped_grid_content_height(visible, headers, cols, cell_h, band_h);
                        let mut y = 0.0f32;
                        while y < total + 50.0 {
                            assert_eq!(
                                grouped_grid_hit(y, visible, headers, cols, cell_h, band_h),
                                grouped_grid_hit_linear(y, visible, headers, cols, cell_h, band_h),
                                "y {y} visible {visible} cols {cols} headers {headers:?} \
                                 cell {cell_h} band {band_h}"
                            );
                            y += 0.53;
                        }
                        // Below-content bound path and out-of-contract
                        // points keep the linear result.
                        for y in [total, total + 1.0, 1e6, 1e9] {
                            assert_eq!(
                                grouped_grid_hit(y, visible, headers, cols, cell_h, band_h),
                                grouped_grid_hit_linear(y, visible, headers, cols, cell_h, band_h),
                                "below y {y} visible {visible} cols {cols} headers {headers:?}"
                            );
                        }
                        assert_eq!(
                            grouped_grid_hit(-1.0, visible, headers, cols, cell_h, band_h),
                            GroupedHit::None
                        );
                        assert_eq!(
                            grouped_grid_hit(f32::NAN, visible, headers, cols, cell_h, band_h),
                            GroupedHit::None
                        );
                        assert_eq!(
                            grouped_grid_hit(f32::INFINITY, visible, headers, cols, cell_h, band_h),
                            GroupedHit::None
                        );
                    }
                }
            }
        }
        // Negative band height keeps the linear semantics.
        let headers = mk(&[0, 5, 5, 7]);
        for cols in [1usize, 4] {
            let mut y = 0.0f32;
            while y < 200.0 {
                assert_eq!(
                    grouped_grid_hit(y, 7, &headers, cols, 100.0, -4.0),
                    grouped_grid_hit_linear(y, 7, &headers, cols, 100.0, -4.0),
                    "negative band y {y} cols {cols}"
                );
                y += 0.53;
            }
        }
        // 100k rows / 5k groups, single column: sampled band and
        // row hits through the binary search agree with the scan
        // and with the precomputed-tops path.
        let visible = 100_000usize;
        let headers: Vec<GroupHeader> = (0..5_000)
            .map(|i| GroupHeader {
                at: i * 20,
                id: format!("ext{i}"),
                label: format!("ext{i}"),
                count: 20,
                total_size: 0,
                folder_count: 0,
                collapsed: false,
            })
            .collect();
        let (cell_h, band_h) = (110.0f32, 30.0f32);
        let tops = grouped_grid_header_tops(visible, &headers, 1, cell_h, band_h);
        for &hi in &[0usize, 1, 2_500, 4_999] {
            for y in [tops[hi] + band_h / 2.0, tops[hi] + band_h + cell_h / 2.0] {
                assert_eq!(
                    grouped_grid_hit(y, visible, &headers, 1, cell_h, band_h),
                    grouped_grid_hit_linear(y, visible, &headers, 1, cell_h, band_h),
                    "cols1 y {y} hi {hi}"
                );
                assert_eq!(
                    grouped_grid_hit(y, visible, &headers, 1, cell_h, band_h),
                    grouped_grid_hit_with_tops(y, visible, &headers, &tops, 1, cell_h, band_h),
                    "cols1 tops y {y} hi {hi}"
                );
            }
        }
        // Nothing visible in 5k groups: bands only, binary search.
        assert_eq!(
            grouped_grid_hit(
                4_999.0 * band_h + band_h / 2.0,
                0,
                &headers,
                6,
                cell_h,
                band_h
            ),
            GroupedHit::Header(4_999)
        );
        assert_eq!(
            grouped_grid_hit(5_000.0 * band_h, 0, &headers, 6, cell_h, band_h),
            GroupedHit::None
        );
        // Far below a 5k-group grid: bound reject, no scan.
        assert_eq!(
            grouped_grid_hit(1e9, visible, &headers, 6, cell_h, band_h),
            GroupedHit::None
        );
    }

    #[test]
    fn parse_filter_query_dedup_and_case_at_scale() {
        // First-occurrence order and ASCII-lowercased storage,
        // exactly as the linear dedup produced, across repeated
        // tokens and case/dot variants.
        let f = parse_filter_query("ext:PNG,.png,Png,jpg,JPG ext:png,gif", 0).unwrap();
        assert_eq!(f.extensions, ["png", "jpg", "gif"]);
        let f = parse_filter_query("kind:IMAGE,image,Video kind:video,IMAGE", 0).unwrap();
        assert_eq!(f.kinds, [Kind::Image, Kind::Video]);
        // Mixed-case keys/values parse identically without the
        // per-token lowercase allocations.
        let today = days_from_civil(2026, 12, 27);
        let f = parse_filter_query(
            "EXT:png Kind:Image MODIFIED:TODAY Hidden:YES Size:>1KB",
            today,
        )
        .unwrap();
        assert_eq!(f.extensions, ["png"]);
        assert_eq!(f.kinds, [Kind::Image]);
        assert_eq!(f.modified_from_day, Some(today));
        assert_eq!(f.modified_to_day, Some(today));
        assert_eq!(f.include_hidden, Some(true));
        assert_eq!(f.min_size, Some(1001));
        assert_eq!(GroupKey::from_str("ExTeNsIoN"), Some(GroupKey::Extension));
        assert!(is_structured_filter_query("EXT:png"));
        assert_eq!(parse_size("1.5MiB"), Some(1_572_864));
        assert_eq!(parse_size("2GB"), Some(2_000_000_000));
        // Errors keep their token and reason.
        let e = parse_filter_query("ext:png,,jpg", 0).unwrap_err();
        assert_eq!(
            (e.token.as_str(), e.reason),
            ("ext:png,,jpg", "empty extension")
        );
        let e = parse_filter_query("kind:bogus", 0).unwrap_err();
        assert_eq!(e.reason, "unknown kind");
        // 100k extension parts: 50k distinct, then every one again
        // as a case/dot duplicate in reverse order. Dedup must
        // stay exact (and, by construction, hash-set based past
        // the threshold instead of quadratic).
        let mut query = String::from("ext:");
        for i in 0..50_000 {
            if i > 0 {
                query.push(',');
            }
            query.push_str(&format!("e{i}"));
        }
        query.push_str(" ext:");
        for i in (0..50_000).rev() {
            if i < 49_999 {
                query.push(',');
            }
            query.push_str(&format!(".E{i}"));
        }
        let f = parse_filter_query(&query, 0).unwrap();
        assert_eq!(
            f.extensions,
            (0..50_000).map(|i| format!("e{i}")).collect::<Vec<_>>()
        );
    }

    #[test]
    fn filter_sigma_neighbor_battery_and_100k_candidates() {
        // Every neighbour class the static table claims to
        // classify, plus neighbours outside it (modifier
        // letters, titlecase digraphs, Hebrew/Thai marks,
        // Arabic, Devanagari, kana, emoji) that the probe must
        // classify exactly as std does, pinned against the
        // whole-string reference in each sigma position.
        let neighbors = [
            'a',
            'Z',
            '1',
            '-',
            '_',
            ' ',
            ';',
            ',',
            '/',
            '(',
            ')',
            '\'',
            '.',
            ':',
            '^',
            '`',
            '\u{00b7}',
            '\u{0387}',
            '\u{2018}',
            '\u{2019}',
            '\u{00ad}',
            '\u{200d}',
            '\u{301}',
            '\u{20d0}',
            '\u{fe0f}',
            'é',
            'É',
            'ß',
            'µ',
            'ª',
            'º',
            'Ж',
            'ж',
            'Ω',
            'ω',
            'א',
            '漢',
            '한',
            'ʰ',
            'Ⅰ',
            'ǅ',
            '\u{5b0}',
            '\u{1d165}',
            '\u{302e}',
            'あ',
            'ع',
            '\u{93e}',
            '\u{e31}',
            '\u{1d2c}',
            '\u{104d8}',
            '😀',
        ];
        let mut names: Vec<String> = Vec::new();
        for c in neighbors {
            names.push(format!("ΑΣ{c}Α"));
            names.push(format!("ΑΣ{c}"));
            names.push(format!("{c}ΑΣ"));
            names.push(format!("1Σ{c}Α"));
            names.push(format!("ΑΣ{c}1"));
        }
        let entries: Vec<Entry> = names.iter().map(|n| entry(n, false, 1, 0)).collect();
        for pattern in ["ς", "σ", "ας", "ασ", "Σ"] {
            let filter = EntryFilter {
                name_pattern: Some(pattern.to_string()),
                ..EntryFilter::default()
            };
            let expected: Vec<usize> = names
                .iter()
                .enumerate()
                .filter(|(_, n)| n.to_lowercase().contains(&pattern.to_lowercase()))
                .map(|(i, _)| i)
                .collect();
            assert_eq!(filter.apply(&entries, 0), expected, "pattern {pattern:?}");
        }
        // The exact fold itself: static-table contexts fold in
        // the reused buffer and cache nothing; a neighbour
        // outside the table is probed once, cached, and then
        // folds exactly with no further probing -- no allocating
        // whole-name reference fold on either path.
        let mut buf = String::new();
        let mut cache: HashMap<char, SigmaNeighbor> = HashMap::new();
        for name in ["ΟΔΟΣ", "ΟΔΟΣ.txt", "ΑΣ'Α", "ΑΣ\u{301}", "ΣΣ", "ΑΣ:Α"] {
            assert!(
                fold_substring_name_exact(name, &mut buf, &mut cache),
                "{name:?}"
            );
            assert_eq!(buf, name.to_lowercase(), "{name:?}");
        }
        assert!(cache.is_empty(), "static neighbours are not cached");
        // Probed classes, as std's final-sigma rule treats them:
        // modifier letter and Hebrew mark are case-ignorable,
        // Roman numeral and titlecase digraph are cased, kana
        // and the musical combining mark are neither.
        assert_eq!(
            sigma_neighbor_probed('ʰ', &mut cache),
            Some(SigmaNeighbor::CaseIgnorable)
        );
        assert_eq!(
            sigma_neighbor_probed('\u{5b0}', &mut cache),
            Some(SigmaNeighbor::CaseIgnorable)
        );
        assert_eq!(
            sigma_neighbor_probed('Ⅰ', &mut cache),
            Some(SigmaNeighbor::Cased)
        );
        assert_eq!(
            sigma_neighbor_probed('ǅ', &mut cache),
            Some(SigmaNeighbor::Cased)
        );
        assert_eq!(
            sigma_neighbor_probed('あ', &mut cache),
            Some(SigmaNeighbor::Other)
        );
        assert_eq!(
            sigma_neighbor_probed('\u{1d165}', &mut cache),
            Some(SigmaNeighbor::Other)
        );
        assert_eq!(cache.len(), 6);
        for name in ["ΑΣʰΑ", "ʰΣ", "ΑΣʰ", "ΑΣあΑ", "あΑΣ", "ΑΣⅠ", "ⅠΣ"] {
            assert!(
                fold_substring_name_exact(name, &mut buf, &mut cache),
                "{name:?}"
            );
            assert_eq!(buf, name.to_lowercase(), "{name:?}");
        }
        assert_eq!(cache.len(), 6, "cached neighbours are not re-probed");
        // Single-entry `matches` (fresh scratch, so it probes)
        // agrees with the reference too.
        let final_sigma = EntryFilter {
            name_pattern: Some("ας".to_string()),
            ..EntryFilter::default()
        };
        assert!(final_sigma.matches(&entry("ΑΣʰ", false, 1, 0), 0));
        assert!(!final_sigma.matches(&entry("ΑΣʰΑ", false, 1, 0), 0));
        // The cache is bounded: hundreds of distinct unknown
        // neighbours fold exactly and stop growing it at the cap.
        let mut cache: HashMap<char, SigmaNeighbor> = HashMap::new();
        for u in 0x3041..0x3041 + 600 {
            let c = char::from_u32(u).unwrap();
            let name = format!("ΑΣ{c}");
            assert!(
                fold_substring_name_exact(&name, &mut buf, &mut cache),
                "{name:?}"
            );
            assert_eq!(buf, name.to_lowercase(), "{name:?}");
        }
        assert_eq!(cache.len(), SIGMA_NEIGHBOR_CACHE_CAP);
        // 100k sigma candidates: final-sigma names match `οδος`
        // and not `οδοσ`, medial-sigma names match `σ`.
        let entries: Vec<Entry> = (0..100_000)
            .map(|i| {
                if i % 10 == 0 {
                    entry(&format!("ΟΔΟΣ-{i}.txt"), false, 1, 0)
                } else if i % 10 == 1 {
                    entry(&format!("ΟΣΑ-{i}.txt"), false, 1, 0)
                } else {
                    entry(&format!("file-{i}.bin"), false, 1, 0)
                }
            })
            .collect();
        let by_pattern = |pattern: &str| {
            EntryFilter {
                name_pattern: Some(pattern.to_string()),
                ..EntryFilter::default()
            }
            .apply(&entries, 0)
        };
        assert_eq!(
            by_pattern("οδος"),
            (0..100_000).step_by(10).collect::<Vec<_>>()
        );
        assert!(by_pattern("οδοσ").is_empty());
        assert_eq!(
            by_pattern("σ"),
            (1..100_000).step_by(10).collect::<Vec<_>>()
        );
        // 100k candidates whose sigma neighbour is outside the
        // static table: one probe for `ʰ`, then every candidate
        // folds in the reused scratch. Final-sigma names (sigma
        // before the ignorable `ʰ`, then `-`) match `οδος`/`ς`;
        // medial names (cased letter after `ʰ`) match `σ` only.
        let entries: Vec<Entry> = (0..100_000)
            .map(|i| {
                if i % 2 == 0 {
                    entry(&format!("ΟΔΟΣʰ-{i}.txt"), false, 1, 0)
                } else {
                    entry(&format!("ΟΣʰΑ-{i}.txt"), false, 1, 0)
                }
            })
            .collect();
        let by_pattern = |pattern: &str| {
            EntryFilter {
                name_pattern: Some(pattern.to_string()),
                ..EntryFilter::default()
            }
            .apply(&entries, 0)
        };
        assert_eq!(
            by_pattern("οδος"),
            (0..100_000).step_by(2).collect::<Vec<_>>()
        );
        assert!(by_pattern("οδοσ").is_empty());
        assert_eq!(by_pattern("σ"), (1..100_000).step_by(2).collect::<Vec<_>>());
    }

    #[test]
    fn collapsed_groups_cap_and_serialize_at_scale() {
        // collapse_all / parse stop at the cap instead of scanning
        // a huge group list or store to no effect; the first 256
        // ids win, exactly as repeated `set` behaved.
        let groups: Vec<EntryGroup> = (0..100_000)
            .map(|i| EntryGroup {
                id: format!("g{i}"),
                label: format!("g{i}"),
                indices: Vec::new(),
                total_size: 0,
                folder_count: 0,
            })
            .collect();
        let mut collapsed = CollapsedGroups::new();
        collapsed.collapse_all(&groups);
        assert_eq!(collapsed.len(), MAX_COLLAPSED_GROUPS);
        assert!(collapsed.is_collapsed("g0"));
        assert!(collapsed.is_collapsed("g255"));
        assert!(!collapsed.is_collapsed("g256"));
        let text = (0..100_000)
            .map(|i| format!("g{i}"))
            .collect::<Vec<_>>()
            .join("\n");
        assert_eq!(CollapsedGroups::parse(&text).len(), MAX_COLLAPSED_GROUPS);
        // Escaped ids round-trip through the single-buffer
        // serializer, and plain ids stay byte-identical.
        let ids = ["ext:png", "a%b", "a\nb", "a\rb", "%0A"];
        let collapsed = CollapsedGroups::from_ids(ids);
        let serialized = collapsed.serialize();
        assert_eq!(CollapsedGroups::parse(&serialized), collapsed);
        assert!(serialized.contains("a%25b"));
        assert!(serialized.contains("%250A"));
    }

    #[test]
    fn tzif_and_posix_offsets() {
        // Synthetic TZif v1: two types (EST -5h, EDT -4h), one
        // transition at unix 1_000_000 to EDT.
        let mut tz = Vec::new();
        tz.extend_from_slice(b"TZif");
        tz.push(0); // version 1
        tz.extend_from_slice(&[0u8; 15]);
        for n in [0u32, 0, 0, 1, 2, 8] {
            tz.extend_from_slice(&n.to_be_bytes());
        }
        tz.extend_from_slice(&1_000_000i32.to_be_bytes()); // transition
        tz.push(1); // -> type 1 (EDT)
        tz.extend_from_slice(&(-5 * 3600i32).to_be_bytes());
        tz.extend_from_slice(&[0, 0]); // std, abbr 0
        tz.extend_from_slice(&(-4 * 3600i32).to_be_bytes());
        tz.extend_from_slice(&[1, 4]); // dst, abbr 4
        tz.extend_from_slice(b"EST\0EDT\0");
        assert_eq!(tzif_utc_offset_minutes(&tz, 0), Some(-300));
        assert_eq!(tzif_utc_offset_minutes(&tz, 999_999), Some(-300));
        assert_eq!(tzif_utc_offset_minutes(&tz, 1_000_000), Some(-240));
        assert_eq!(tzif_utc_offset_minutes(b"junk", 0), None);
        assert_eq!(tzif_utc_offset_minutes(&tz[..20], 0), None);
        // POSIX fixed offsets (sign flips vs UTC offset).
        assert_eq!(posix_tz_utc_offset_minutes("EST5"), Some(-300));
        assert_eq!(posix_tz_utc_offset_minutes("CST-8"), Some(480));
        assert_eq!(posix_tz_utc_offset_minutes("<+05:30>-5:30"), Some(330));
        assert_eq!(posix_tz_utc_offset_minutes("EST5EDT,M3.2.0/2"), Some(-300));
        assert_eq!(posix_tz_utc_offset_minutes("America/New_York"), None);
        assert_eq!(posix_tz_utc_offset_minutes(":Europe/Berlin"), None);
        assert_eq!(posix_tz_utc_offset_minutes("UTC0"), Some(0));
        assert_eq!(posix_tz_utc_offset_minutes(""), None);
    }

    #[test]
    fn chief0641_tzif_hostile_counts_rejected_without_overflow() {
        // Negative / oversized counts in any header slot must
        // refuse, never overflow the block-length arithmetic.
        let base = {
            let mut tz = Vec::new();
            tz.extend_from_slice(b"TZif");
            tz.push(0);
            tz.extend_from_slice(&[0u8; 15]);
            for n in [0i32, 0, 0, 1, 2, 8] {
                tz.extend_from_slice(&n.to_be_bytes());
            }
            tz.extend_from_slice(&1_000_000i32.to_be_bytes());
            tz.push(1);
            tz.extend_from_slice(&(-5 * 3600i32).to_be_bytes());
            tz.extend_from_slice(&[0, 0]);
            tz.extend_from_slice(&(-4 * 3600i32).to_be_bytes());
            tz.extend_from_slice(&[1, 4]);
            tz.extend_from_slice(b"EST\0EDT\0");
            tz
        };
        assert_eq!(tzif_utc_offset_minutes(&base, 0), Some(-300));
        for slot in 0..6 {
            for hostile in [-1i32, i32::MIN, i32::MAX] {
                let mut tz = base.clone();
                tz[20 + slot * 4..24 + slot * 4].copy_from_slice(&hostile.to_be_bytes());
                assert_eq!(
                    tzif_utc_offset_minutes(&tz, 0),
                    None,
                    "slot {slot} value {hostile}"
                );
            }
        }
    }
}
