//! Partition-operation planner: layout analysis and pure validation
//! of create / delete / resize requests against a parsed partition
//! table.
//!
//! The rest of this crate *describes* destructive actions
//! (`actions_for_disk` and friends) and gates them behind
//! `DESTRUCTIVE_ACTIONS_ENABLED`. This module is the missing middle
//! layer: it validates the actual layout math those actions would
//! need — free-space gaps, overlaps, alignment, GPT/MBR structural
//! limits — and turns a requested operation into an ordered,
//! inspectable step plan with explicit blockers, warnings and a
//! preview of the resulting ranges.
//!
//! Nothing here executes anything, reads a device, or writes a
//! byte. Every function is pure over its inputs, consistent with
//! the shipped `DESTRUCTIVE_ACTIONS_ENABLED = false` posture: a
//! plan can be *feasible* (no blockers) while execution stays
//! disabled, and every plan says so in its notes.
//!
//! Honesty notes on inputs:
//! - GPT reserved-space accounting uses the parsed
//!   `PartitionTable::gpt_geometry` (entry count/size, entries LBA,
//!   first/last usable, alternate LBA) whenever present. Only a
//!   hand-built GPT table without geometry falls back to the
//!   conventional 128x128 assumption for *analysis*; planners
//!   refuse to create/delete/resize on missing or inconsistent
//!   GPT geometry.
//! - MBR logical partitions inside an extended container are not
//!   modelled (the parser does not walk the EBR chain), and hybrid
//!   MBR entries are not present in `PartitionTable::partitions`;
//!   gaps on a hybrid disk may therefore hide MBR-side partitions.
//! - Filesystem minimum sizes are never guessed. A shrink plan
//!   requires a caller-supplied floor (minimum size and/or bytes
//!   in use) and is blocked without one.

use crate::table::{gpt_type_name, mbr_type_name, GptGeometry, PartitionTable, TablePartition};
use crate::{human_bytes, Disk, DESTRUCTIVE_ACTIONS_ENABLED};
use std::collections::{BTreeMap, BTreeSet};

/// Default partition alignment: 1 MiB, the convention used by
/// fdisk/parted/Windows for SSDs and Advanced Format disks.
pub const DEFAULT_ALIGNMENT_BYTES: u64 = 1024 * 1024;
/// Conventional GPT entry-array shape (see module honesty notes).
pub const GPT_DEFAULT_ENTRY_COUNT: u32 = 128;
pub const GPT_ENTRY_BYTES: u64 = 128;
/// MBR primary-partition slot count.
pub const MBR_MAX_PRIMARY_PARTITIONS: u32 = 4;
/// MBR LBA fields are 32-bit: at most 2^32 addressable sectors
/// (2 TiB at 512-byte sectors, 16 TiB at 4096-byte sectors).
pub const MBR_MAX_ADDRESSABLE_SECTORS: u64 = 1 << 32;
/// Cap on individually reported overlaps (total is counted).
pub const MAX_REPORTED_OVERLAPS: usize = 64;
/// GPT partition names hold at most 36 UTF-16 code units.
pub const GPT_MAX_NAME_UTF16_UNITS: usize = 36;

// ---------- geometry primitives ----------

/// An inclusive LBA range, `first_lba..=last_lba`. A range with
/// `last_lba < first_lba` is invalid (empty) and every method
/// treats it as zero-sized rather than wrapping.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SectorRange {
    pub first_lba: u64,
    pub last_lba: u64,
}

impl SectorRange {
    pub fn new(first_lba: u64, last_lba: u64) -> Self {
        Self {
            first_lba,
            last_lba,
        }
    }
    pub fn is_valid(&self) -> bool {
        self.last_lba >= self.first_lba
    }
    /// Sector count; 0 for an invalid range, saturating at
    /// `u64::MAX` for a range spanning (nearly) the whole LBA space.
    pub fn sectors(&self) -> u64 {
        if self.is_valid() {
            (self.last_lba - self.first_lba).saturating_add(1)
        } else {
            0
        }
    }
    /// Byte size at `sector_size`, saturating on overflow.
    pub fn bytes(&self, sector_size: u64) -> u64 {
        self.sectors().saturating_mul(sector_size)
    }
    /// Exclusive end (`last_lba + 1`); `None` when that overflows.
    pub fn end_exclusive(&self) -> Option<u64> {
        self.last_lba.checked_add(1)
    }
    pub fn contains_lba(&self, lba: u64) -> bool {
        self.is_valid() && lba >= self.first_lba && lba <= self.last_lba
    }
    pub fn contains_range(&self, other: &SectorRange) -> bool {
        self.is_valid()
            && other.is_valid()
            && other.first_lba >= self.first_lba
            && other.last_lba <= self.last_lba
    }
    pub fn overlaps(&self, other: &SectorRange) -> bool {
        self.is_valid()
            && other.is_valid()
            && self.first_lba <= other.last_lba
            && other.first_lba <= self.last_lba
    }
    pub fn intersection(&self, other: &SectorRange) -> Option<SectorRange> {
        if !self.overlaps(other) {
            return None;
        }
        Some(SectorRange::new(
            self.first_lba.max(other.first_lba),
            self.last_lba.min(other.last_lba),
        ))
    }
    /// True when the two ranges touch with no gap and no overlap.
    pub fn is_adjacent_to(&self, other: &SectorRange) -> bool {
        self.is_valid()
            && other.is_valid()
            && (self.end_exclusive() == Some(other.first_lba)
                || other.end_exclusive() == Some(self.first_lba))
    }
}

impl std::fmt::Display for SectorRange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "LBA {}..={}", self.first_lba, self.last_lba)
    }
}

/// Sector sizes this planner accepts, mirroring `table.rs`:
/// a power of two between 512 and 64 KiB.
pub fn sector_size_valid(sector_size: u64) -> bool {
    (512..=65536).contains(&sector_size) && sector_size.is_power_of_two()
}

/// Sectors needed to hold `bytes` (ceiling division).
/// `None` for a zero/invalid sector size or on overflow.
pub fn sectors_for_bytes(bytes: u64, sector_size: u64) -> Option<u64> {
    if sector_size == 0 {
        return None;
    }
    bytes.checked_add(sector_size - 1).map(|n| n / sector_size)
}

/// Bytes for `sectors`, saturating on overflow (documented
/// saturation: a hostile LBA range reports `u64::MAX`, never wraps).
pub fn bytes_for_sectors(sectors: u64, sector_size: u64) -> u64 {
    sectors.saturating_mul(sector_size)
}

/// Smallest multiple of `alignment` that is >= `value`.
/// `None` when `alignment` is 0 or the result overflows.
pub fn align_up(value: u64, alignment: u64) -> Option<u64> {
    if alignment == 0 {
        return None;
    }
    let rem = value % alignment;
    if rem == 0 {
        Some(value)
    } else {
        value.checked_add(alignment - rem)
    }
}

/// Largest multiple of `alignment` that is <= `value`.
/// `None` when `alignment` is 0.
pub fn align_down(value: u64, alignment: u64) -> Option<u64> {
    if alignment == 0 {
        return None;
    }
    Some(value - value % alignment)
}

/// Alignment expressed in sectors. `alignment_bytes` must be a
/// power-of-two multiple of (or smaller than) the sector size;
/// anything else falls back to "one sector" rather than guessing.
pub fn alignment_sectors(sector_size: u64, alignment_bytes: u64) -> u64 {
    if !sector_size_valid(sector_size) || alignment_bytes == 0 {
        return 1;
    }
    (alignment_bytes / sector_size).max(1)
}

/// Cap and strip control/format-spoof characters from an
/// untrusted string before it rides into a plan message, preview
/// label or cross-check report. A partition/disk name is an
/// identity a human reads back at confirmation time: a newline,
/// ANSI escape or bidi override in it must not spoof that
/// confirmation, and a hostile megabyte-long name must not mint
/// a megabyte-long plan. Redaction runs on a scan window past
/// the 64-char cap before capping: sanitising/capping first
/// leaked the prefix of a secret straddling the cap into the
/// plan message.
fn display_clean(s: &str) -> String {
    display_clean_wide(s, 64)
}

/// [`display_clean`] with a wider cap, for a joined label /
/// summary: redacting the joined text once (rather than each
/// piece alone) is what catches a bare secret key in one piece
/// whose credential-shaped value sits in the next piece
/// (`#1 password (hunter2secret)`), while innocent joined
/// labels (`#1 EFI System (Microsoft Basic Data)`) survive.
/// Redaction still runs on a scan window past the cap before
/// sanitising/capping, so no straddling secret prefix leaks.
fn display_clean_wide(s: &str, cap_chars: usize) -> String {
    crate::sanitize_untrusted(&crate::redact_display_text(s, cap_chars), cap_chars)
}

/// First `cap_chars` chars, bounding a raw piece before it is
/// joined into a label that [`display_clean_wide`] then
/// redacts as a whole: a hostile megabyte-long name/type must
/// not mint a megabyte-long joined string first.
fn bounded_prefix(s: &str, cap_chars: usize) -> String {
    s.chars().take(cap_chars).collect()
}

// ---------- layout analysis ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TableKind {
    Gpt,
    Mbr,
    /// GPT with a hybrid MBR; partitions listed are the GPT side.
    Hybrid,
    Unknown,
}

impl TableKind {
    pub fn from_table_kind(kind: &str) -> Self {
        match kind {
            "GPT" => TableKind::Gpt,
            "MBR" => TableKind::Mbr,
            "hybrid" => TableKind::Hybrid,
            _ => TableKind::Unknown,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            TableKind::Gpt => "GPT",
            TableKind::Mbr => "MBR",
            TableKind::Hybrid => "hybrid GPT/MBR",
            TableKind::Unknown => "unknown table kind",
        }
    }
    pub fn is_gpt_family(self) -> bool {
        matches!(self, TableKind::Gpt | TableKind::Hybrid)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LayoutOptions {
    pub alignment_bytes: u64,
    /// Fallback GPT entry count, used only when the table carries
    /// no parsed `gpt_geometry` (analysis only; plans block).
    pub gpt_entry_count: u32,
}

impl Default for LayoutOptions {
    fn default() -> Self {
        Self {
            alignment_bytes: DEFAULT_ALIGNMENT_BYTES,
            gpt_entry_count: GPT_DEFAULT_ENTRY_COUNT,
        }
    }
}

/// A range claimed by the table structure itself (protective MBR,
/// GPT headers/entry arrays, the MBR sector), never allocatable.
#[derive(Clone, PartialEq, Eq)]
pub struct ReservedRegion {
    pub label: String,
    pub range: SectorRange,
}

/// Manual Debug: derived Debug would print a hand-built label
/// verbatim, secret shapes included.
impl std::fmt::Debug for ReservedRegion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReservedRegion")
            .field("label", &crate::debug_redacted(&self.label))
            .field("range", &self.range)
            .finish()
    }
}

/// A partition's claimed range, plus its intersection with the
/// usable range (`None` when it lies entirely outside it).
#[derive(Clone, PartialEq, Eq)]
pub struct UsedRange {
    pub index: u32,
    pub type_name: String,
    pub raw_type: String,
    pub attributes: u64,
    pub name: String,
    pub range: SectorRange,
    pub clipped_range: Option<SectorRange>,
    pub bootable: bool,
}

/// Manual Debug: derived Debug would print hand-built
/// type/name strings verbatim, secret shapes included.
impl std::fmt::Debug for UsedRange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UsedRange")
            .field("index", &self.index)
            .field("type_name", &crate::debug_redacted(&self.type_name))
            .field("raw_type", &crate::debug_redacted(&self.raw_type))
            .field("attributes", &self.attributes)
            .field("name", &crate::debug_redacted(&self.name))
            .field("range", &self.range)
            .field("clipped_range", &self.clipped_range)
            .field("bootable", &self.bootable)
            .finish()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GapPosition {
    /// Before the first partition (after any reserved head).
    Head,
    /// Between two partitions.
    Middle,
    /// After the last partition (before any reserved tail).
    Tail,
    /// The whole usable range; no partitions at all.
    WholeUsable,
}

impl GapPosition {
    pub fn label(self) -> &'static str {
        match self {
            GapPosition::Head => "head",
            GapPosition::Middle => "middle",
            GapPosition::Tail => "tail",
            GapPosition::WholeUsable => "whole usable range",
        }
    }
}

/// Free space inside the usable range, between/around partitions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FreeGap {
    pub range: SectorRange,
    pub position: GapPosition,
    /// Index of the partition ending before this gap, if any.
    pub preceding_index: Option<u32>,
    /// Index of the partition starting after this gap, if any.
    pub following_index: Option<u32>,
}

impl FreeGap {
    pub fn sectors(&self) -> u64 {
        self.range.sectors()
    }
    pub fn bytes(&self, sector_size: u64) -> u64 {
        self.range.bytes(sector_size)
    }
    /// The sub-range a new aligned partition could occupy: start
    /// rounded up to `alignment_sectors`, end unchanged. `None`
    /// when alignment consumes the whole gap.
    pub fn aligned_range(&self, alignment_sectors: u64) -> Option<SectorRange> {
        let start = align_up(self.range.first_lba, alignment_sectors)?;
        if start > self.range.last_lba {
            None
        } else {
            Some(SectorRange::new(start, self.range.last_lba))
        }
    }
    /// Largest aligned partition size (bytes) that fits this gap:
    /// aligned start, size rounded down to the alignment.
    pub fn max_aligned_bytes(&self, sector_size: u64, alignment_sectors: u64) -> u64 {
        match self.aligned_range(alignment_sectors) {
            Some(r) => {
                let sectors = align_down(r.sectors(), alignment_sectors).unwrap_or(0);
                bytes_for_sectors(sectors, sector_size)
            }
            None => 0,
        }
    }
}

/// Two partitions claiming some of the same sectors.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PartitionOverlap {
    pub a_index: u32,
    pub b_index: u32,
    pub range: SectorRange,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutOfBoundsKind {
    /// Extends past (or starts past) the end of the disk.
    BeyondDisk,
    /// Inside the disk but outside the usable range, i.e. it
    /// collides with reserved table structures.
    OutsideUsable,
    /// The disk is too small to have a usable range at all.
    NoUsableRange,
}

#[derive(Clone, PartialEq, Eq)]
pub struct OutOfBounds {
    pub index: u32,
    pub range: SectorRange,
    pub kind: OutOfBoundsKind,
    pub message: String,
}

/// Manual Debug: derived Debug would print a hand-built
/// message verbatim, secret shapes included.
impl std::fmt::Debug for OutOfBounds {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OutOfBounds")
            .field("index", &self.index)
            .field("range", &self.range)
            .field("kind", &self.kind)
            .field("message", &crate::debug_redacted(&self.message))
            .finish()
    }
}

/// A partition whose start is not on the alignment boundary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AlignmentIssue {
    pub index: u32,
    pub first_lba: u64,
    pub alignment_sectors: u64,
    /// Sectors past the previous alignment boundary.
    pub offset_sectors: u64,
    /// Where the start would sit if aligned up; `None` on overflow.
    pub suggested_first_lba: Option<u64>,
}

/// Structural limits of the table kind, evaluated for this disk.
#[derive(Clone, PartialEq, Eq)]
pub struct TableLimits {
    /// `None` when the kind has no fixed slot count we can state.
    pub max_partitions: Option<u32>,
    pub partition_count: u32,
    pub slots_remaining: Option<u32>,
    /// `None` for GPT (64-bit LBAs); 2^32 sectors for MBR.
    pub max_addressable_sectors: Option<u64>,
    pub disk_exceeds_limit: bool,
    pub notes: Vec<String>,
}

/// Manual Debug: derived Debug would print hand-built notes
/// verbatim, secret shapes included.
impl std::fmt::Debug for TableLimits {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TableLimits")
            .field("max_partitions", &self.max_partitions)
            .field("partition_count", &self.partition_count)
            .field("slots_remaining", &self.slots_remaining)
            .field("max_addressable_sectors", &self.max_addressable_sectors)
            .field("disk_exceeds_limit", &self.disk_exceeds_limit)
            .field("notes", &crate::debug_redacted_list(&self.notes))
            .finish()
    }
}

/// How scattered the free space is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fragmentation {
    pub gap_count: usize,
    pub free_sectors: u64,
    pub largest_gap_sectors: u64,
    /// Largest gap as a share of all free space, per mille
    /// (1000 = all free space is one gap; 0 when there is none).
    pub largest_gap_share_permille: u32,
    /// Gaps smaller than one alignment unit: effectively unusable
    /// for a new aligned partition.
    pub small_gap_count: usize,
}

impl Fragmentation {
    pub fn label(&self) -> &'static str {
        if self.free_sectors == 0 {
            "no free space"
        } else if self.gap_count <= 1 || self.largest_gap_share_permille >= 900 {
            "low fragmentation"
        } else if self.largest_gap_share_permille >= 500 {
            "moderate fragmentation"
        } else {
            "high fragmentation"
        }
    }
}

/// Full layout picture for one table on one disk geometry.
#[derive(Clone, PartialEq, Eq)]
pub struct LayoutAnalysis {
    pub table_kind: TableKind,
    pub sector_size: u64,
    /// False when sector size / disk size made geometry meaningless;
    /// ranges below are then empty and `warnings` says why.
    pub geometry_valid: bool,
    pub disk_size_bytes: u64,
    pub disk_sectors: u64,
    pub alignment_sectors: u64,
    /// Allocatable range after reserved structures; `None` when
    /// the disk is too small (or geometry invalid).
    pub usable: Option<SectorRange>,
    pub reserved: Vec<ReservedRegion>,
    /// Valid-range partitions sorted by first LBA.
    pub used: Vec<UsedRange>,
    /// Partitions with `last_lba < first_lba`, excluded from math.
    pub invalid: Vec<UsedRange>,
    pub gaps: Vec<FreeGap>,
    /// First [`MAX_REPORTED_OVERLAPS`] overlapping pairs.
    pub overlaps: Vec<PartitionOverlap>,
    /// Total overlapping pairs, including unreported ones.
    pub overlap_count: usize,
    pub overlaps_truncated: bool,
    pub out_of_bounds: Vec<OutOfBounds>,
    pub alignment_issues: Vec<AlignmentIssue>,
    /// Sum of raw partition sizes (saturating; overlaps counted
    /// twice, as claimed).
    pub partition_sectors: u64,
    /// Sectors inside the usable range covered by partitions
    /// (merged, so overlaps counted once).
    pub used_within_usable_sectors: u64,
    pub free_sectors: u64,
    pub largest_gap: Option<FreeGap>,
    pub fragmentation: Fragmentation,
    pub limits: TableLimits,
    pub warnings: Vec<String>,
}

/// Manual Debug: derived Debug would print hand-built warning
/// strings (and, through the nested ranges, partition
/// names/types) verbatim, secret shapes included. Nested
/// values keep their own (redacting) Debug.
impl std::fmt::Debug for LayoutAnalysis {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LayoutAnalysis")
            .field("table_kind", &self.table_kind)
            .field("sector_size", &self.sector_size)
            .field("geometry_valid", &self.geometry_valid)
            .field("disk_size_bytes", &self.disk_size_bytes)
            .field("disk_sectors", &self.disk_sectors)
            .field("alignment_sectors", &self.alignment_sectors)
            .field("usable", &self.usable)
            .field("reserved", &self.reserved)
            .field("used", &self.used)
            .field("invalid", &self.invalid)
            .field("gaps", &self.gaps)
            .field("overlaps", &self.overlaps)
            .field("overlap_count", &self.overlap_count)
            .field("overlaps_truncated", &self.overlaps_truncated)
            .field("out_of_bounds", &self.out_of_bounds)
            .field("alignment_issues", &self.alignment_issues)
            .field("partition_sectors", &self.partition_sectors)
            .field(
                "used_within_usable_sectors",
                &self.used_within_usable_sectors,
            )
            .field("free_sectors", &self.free_sectors)
            .field("largest_gap", &self.largest_gap)
            .field("fragmentation", &self.fragmentation)
            .field("limits", &self.limits)
            .field("warnings", &crate::debug_redacted_list(&self.warnings))
            .finish()
    }
}

impl LayoutAnalysis {
    pub fn free_bytes(&self) -> u64 {
        bytes_for_sectors(self.free_sectors, self.sector_size)
    }
    pub fn partition_by_index(&self, index: u32) -> Option<&UsedRange> {
        // Duplicate indices are ambiguous: first-wins would let a
        // caller target the wrong entry (planner refuses these).
        let mut hits = self.used.iter().filter(|u| u.index == index);
        match (hits.next(), hits.next()) {
            (Some(u), None) => Some(u),
            _ => None,
        }
    }
    /// The free gap fully containing `range`, if one does.
    pub fn gap_containing(&self, range: &SectorRange) -> Option<&FreeGap> {
        self.gaps.iter().find(|g| g.range.contains_range(range))
    }
    /// One-line human summary for UI/CLI display.
    pub fn summary(&self) -> String {
        format!(
            "{} table, {} partitions, {} free in {} gap(s) ({}), {} overlap(s), {} alignment issue(s)",
            self.table_kind.label(),
            self.used.len() + self.invalid.len(),
            human_bytes(self.free_bytes()),
            self.gaps.len(),
            self.fragmentation.label(),
            self.overlap_count,
            self.alignment_issues.len()
        )
    }
}

/// Analyze `table` on a disk of `disk_size_bytes` with the given
/// logical sector size, using default layout options.
pub fn analyze_layout(
    table: &PartitionTable,
    disk_size_bytes: u64,
    sector_size: u64,
) -> LayoutAnalysis {
    analyze_layout_with_options(
        table,
        disk_size_bytes,
        sector_size,
        LayoutOptions::default(),
    )
}

pub fn alignment_options_valid(sector_size: u64, alignment_bytes: u64) -> bool {
    alignment_bytes >= 512
        && alignment_bytes.is_power_of_two()
        && (!sector_size_valid(sector_size)
            || (alignment_bytes >= sector_size && alignment_bytes % sector_size == 0))
}

fn gpt_entry_sectors(g: &GptGeometry, sector_size: u64) -> Option<u64> {
    if sector_size == 0 {
        return None;
    }
    let bytes = (g.entry_count as u64).checked_mul(g.entry_size as u64)?;
    sectors_for_bytes(bytes, sector_size)
}

/// Inconsistencies in parsed GPT geometry (empty = consistent).
/// `disk_sectors` 0 means disk size unknown/invalid, so
/// disk-relative checks are skipped.
fn gpt_geometry_issues(table: &PartitionTable, disk_sectors: u64, sector_size: u64) -> Vec<String> {
    let Some(g) = table.gpt_geometry else {
        return vec![
            "GPT geometry is missing (table was not parsed from a GPT header);              entry capacity and usable range cannot be trusted"
                .into(),
        ];
    };
    let mut out = Vec::new();
    if g.entry_count == 0 {
        out.push("GPT entry_count is 0; no partition slot exists".into());
    }
    if g.entry_count > 4096 {
        out.push(format!(
            "GPT entry_count {} exceeds the 4096 cap",
            g.entry_count
        ));
    }
    if !(128..=4096).contains(&g.entry_size) || !g.entry_size.is_power_of_two() {
        out.push(format!(
            "GPT entry_size {} is not a power of two in 128..=4096",
            g.entry_size
        ));
    }
    if g.entries_lba < 2 {
        out.push(format!(
            "GPT entries_lba {} overlaps the protective MBR/header",
            g.entries_lba
        ));
    }
    if g.first_usable_lba > g.last_usable_lba {
        out.push(format!(
            "GPT usable range {}..={} is inverted (first > last)",
            g.first_usable_lba, g.last_usable_lba
        ));
    }
    match gpt_entry_sectors(&g, sector_size) {
        None => out.push("GPT entry array size overflows sector arithmetic".into()),
        Some(entry_sectors) => {
            match g.entries_lba.checked_add(entry_sectors) {
                None => out.push("GPT entry array end overflows the LBA space".into()),
                Some(end_exclusive) if g.first_usable_lba < end_exclusive => out.push(format!(
                    "GPT first usable LBA {} overlaps the entry array ending at LBA {}",
                    g.first_usable_lba,
                    end_exclusive.saturating_sub(1)
                )),
                _ => {}
            }
            if entry_sectors > 0 {
                match g.alternate_lba.checked_sub(entry_sectors) {
                    None => out.push(
                        "GPT alternate LBA leaves no room for the backup entry array".into(),
                    ),
                    Some(backup_start) if g.last_usable_lba >= backup_start => {
                        out.push(format!(
                            "GPT last usable LBA {} overlaps the backup entry array starting at LBA {backup_start}",
                            g.last_usable_lba
                        ))
                    }
                    _ => {}
                }
            }
        }
    }
    if g.alternate_lba == 0 || g.alternate_lba <= g.last_usable_lba {
        out.push(format!(
            "GPT alternate LBA {} does not name a backup header past the usable range",
            g.alternate_lba
        ));
    }
    if disk_sectors > 0 {
        if g.alternate_lba != disk_sectors - 1 {
            out.push(format!(
                "GPT alternate LBA {} is not the last disk sector {} (disk resized or geometry stale)",
                g.alternate_lba,
                disk_sectors - 1
            ));
        }
        if g.last_usable_lba >= disk_sectors || g.first_usable_lba >= disk_sectors {
            out.push(format!(
                "GPT usable range {}..={} extends past the {disk_sectors}-sector disk",
                g.first_usable_lba, g.last_usable_lba
            ));
        }
    }
    if table.partitions.len() as u64 > g.entry_count as u64 {
        out.push(format!(
            "table lists {} partitions but GPT entry_count is {} (over capacity)",
            table.partitions.len(),
            g.entry_count
        ));
    }
    out
}

pub fn analyze_layout_with_options(
    table: &PartitionTable,
    disk_size_bytes: u64,
    sector_size: u64,
    options: LayoutOptions,
) -> LayoutAnalysis {
    // Public-API DoS bound: parsers cap at 4096 entries, a
    // hand-built table must not mint quadratic analysis.
    if table.partitions.len() > 4096 {
        let mut limited = table.clone();
        limited.partitions.truncate(4096);
        let mut analysis =
            analyze_layout_with_options(&limited, disk_size_bytes, sector_size, options);
        analysis.warnings.insert(
            0,
            format!(
                "partition count {} exceeds the 4096 analysis cap; only the first 4096 were analysed",
                table.partitions.len()
            ),
        );
        analysis.limits.partition_count = u32::try_from(table.partitions.len()).unwrap_or(u32::MAX);
        // Slots were computed from the truncated count; recompute
        // against the real count so the report never claims free
        // slots the untruncated table does not have.
        if let Some(max) = analysis.limits.max_partitions {
            analysis.limits.slots_remaining =
                Some(max.saturating_sub(analysis.limits.partition_count));
        }
        return analysis;
    }
    let kind = TableKind::from_table_kind(table.kind);
    let mut warnings: Vec<String> = Vec::new();
    let align = alignment_sectors(sector_size, options.alignment_bytes);
    if !alignment_options_valid(sector_size, options.alignment_bytes) {
        warnings.push(format!(
            "alignment {} bytes is invalid for {sector_size}-byte sectors (must be a power of two, at least 512, and a sector multiple); alignment report may be meaningless",
            options.alignment_bytes
        ));
    }
    if table.header_crc_ok == Some(false) {
        warnings.push("GPT header CRC mismatch; layout cannot be trusted".into());
    }
    if table.entries_crc_ok == Some(false) {
        warnings.push("GPT entries CRC mismatch; layout cannot be trusted".into());
    }
    if kind == TableKind::Hybrid {
        warnings.push(
            "hybrid MBR: only the GPT side is listed; gaps may hide MBR-side partitions".into(),
        );
    }
    if kind == TableKind::Unknown {
        warnings.push(format!(
            "unrecognised table kind {:?}; no reserved-space model applied",
            display_clean(table.kind)
        ));
    }

    let geometry_valid = sector_size_valid(sector_size) && disk_size_bytes > 0;
    let disk_sectors = if sector_size_valid(sector_size) {
        disk_size_bytes / sector_size
    } else {
        0
    };
    if !sector_size_valid(sector_size) {
        warnings.push(format!(
            "sector size {sector_size} is not a power of two in 512..=65536; geometry not analysed"
        ));
    } else if disk_size_bytes == 0 {
        warnings.push("disk size is zero; geometry not analysed".into());
    } else if disk_size_bytes % sector_size != 0 {
        warnings.push(format!(
            "disk size {disk_size_bytes} is not a multiple of the {sector_size}-byte sector size; {} trailing byte(s) unusable",
            disk_size_bytes % sector_size
        ));
    }

    // Reserved structures and the usable range, per table kind.
    let mut reserved: Vec<ReservedRegion> = Vec::new();
    let mut limits = TableLimits {
        max_partitions: None,
        partition_count: u32::try_from(table.partitions.len()).unwrap_or(u32::MAX),
        slots_remaining: None,
        max_addressable_sectors: None,
        disk_exceeds_limit: false,
        notes: Vec::new(),
    };
    let usable: Option<SectorRange> = if !geometry_valid || disk_sectors == 0 {
        None
    } else {
        match kind {
            TableKind::Gpt | TableKind::Hybrid => {
                if let Some(g) = table.gpt_geometry {
                    // Actual parsed geometry wins over any assumed
                    // entry shape: capacity, usable range and the
                    // reserved tail all come from the header.
                    limits.max_partitions = Some(g.entry_count);
                    let entry_sectors = gpt_entry_sectors(&g, sector_size).unwrap_or(0);
                    limits.notes.push(format!(
                        "GPT geometry from header: {} entries of {} bytes at LBA {}, usable {}..={}, alternate LBA {}",
                        g.entry_count,
                        g.entry_size,
                        g.entries_lba,
                        g.first_usable_lba,
                        g.last_usable_lba,
                        g.alternate_lba
                    ));
                    for issue in gpt_geometry_issues(table, disk_sectors, sector_size) {
                        warnings.push(format!("GPT geometry inconsistent: {issue}"));
                    }
                    reserved.push(ReservedRegion {
                        label: "protective MBR".into(),
                        range: SectorRange::new(0, 0),
                    });
                    if disk_sectors >= 2 {
                        reserved.push(ReservedRegion {
                            label: "GPT header".into(),
                            range: SectorRange::new(1, 1),
                        });
                    }
                    if entry_sectors > 0 && g.entries_lba < disk_sectors {
                        let end = g
                            .entries_lba
                            .saturating_add(entry_sectors)
                            .saturating_sub(1)
                            .min(disk_sectors - 1);
                        if end >= g.entries_lba {
                            reserved.push(ReservedRegion {
                                label: "GPT entry array".into(),
                                range: SectorRange::new(g.entries_lba, end),
                            });
                        }
                    }
                    if entry_sectors > 0 {
                        if let Some(backup_start) = g.alternate_lba.checked_sub(entry_sectors) {
                            if backup_start < g.alternate_lba && g.alternate_lba < disk_sectors {
                                reserved.push(ReservedRegion {
                                    label: "GPT backup entry array".into(),
                                    range: SectorRange::new(backup_start, g.alternate_lba - 1),
                                });
                            }
                        }
                    }
                    if g.alternate_lba < disk_sectors && g.alternate_lba > 0 {
                        reserved.push(ReservedRegion {
                            label: "GPT backup header".into(),
                            range: SectorRange::new(g.alternate_lba, g.alternate_lba),
                        });
                    }
                    if g.first_usable_lba <= g.last_usable_lba && g.last_usable_lba < disk_sectors {
                        Some(SectorRange::new(g.first_usable_lba, g.last_usable_lba))
                    } else {
                        warnings.push(format!(
                            "disk of {disk_sectors} sectors is too small / has no GPT usable range (header usable {}..={}, alternate {})",
                            g.first_usable_lba, g.last_usable_lba, g.alternate_lba
                        ));
                        None
                    }
                } else {
                    // Analysis-only fallback for hand-built tables;
                    // planners block on missing geometry.
                    warnings.push(
                        "GPT geometry missing; analysis assumes the conventional entry shape, planners will refuse"
                            .into(),
                    );
                    let entry_count = if options.gpt_entry_count == 0 {
                        warnings.push(
                            "GPT entry count 0 supplied; assuming the conventional 128".into(),
                        );
                        GPT_DEFAULT_ENTRY_COUNT
                    } else if options.gpt_entry_count > 4096 {
                        // Same cap as parsed geometry: an uncapped
                        // fallback count saturates the entry-array
                        // math to zero sectors and invents a usable
                        // range covering the reserved structures.
                        warnings.push(format!(
                            "GPT entry count {} supplied exceeds the 4096 cap; capped for analysis",
                            options.gpt_entry_count
                        ));
                        4096
                    } else {
                        options.gpt_entry_count
                    };
                    let entry_bytes = (entry_count as u64).saturating_mul(GPT_ENTRY_BYTES);
                    let entry_sectors = sectors_for_bytes(entry_bytes, sector_size).unwrap_or(0);
                    limits.max_partitions = Some(entry_count);
                    limits.notes.push(format!(
                        "GPT reserved space assumes {entry_count} entries of {GPT_ENTRY_BYTES} bytes ({entry_sectors} sector(s) per entry array); no parsed geometry was supplied"
                    ));
                    let first_usable = 2u64.saturating_add(entry_sectors);
                    let tail_sectors = entry_sectors.saturating_add(1);
                    if disk_sectors < first_usable.saturating_add(tail_sectors) {
                        warnings.push(format!(
                            "disk of {disk_sectors} sectors is too small for GPT structures (needs at least {} sectors before any partition)",
                            first_usable.saturating_add(tail_sectors)
                        ));
                        reserved.push(ReservedRegion {
                            label: "GPT head structures (protective MBR, header, entries)".into(),
                            range: SectorRange::new(0, disk_sectors - 1),
                        });
                        None
                    } else {
                        let last_usable = disk_sectors - tail_sectors - 1;
                        reserved.push(ReservedRegion {
                            label: "protective MBR".into(),
                            range: SectorRange::new(0, 0),
                        });
                        reserved.push(ReservedRegion {
                            label: "GPT header".into(),
                            range: SectorRange::new(1, 1),
                        });
                        if entry_sectors > 0 {
                            reserved.push(ReservedRegion {
                                label: "GPT entry array".into(),
                                range: SectorRange::new(2, 1 + entry_sectors),
                            });
                            reserved.push(ReservedRegion {
                                label: "GPT backup entry array".into(),
                                range: SectorRange::new(last_usable + 1, disk_sectors - 2),
                            });
                        }
                        reserved.push(ReservedRegion {
                            label: "GPT backup header".into(),
                            range: SectorRange::new(disk_sectors - 1, disk_sectors - 1),
                        });
                        Some(SectorRange::new(first_usable, last_usable))
                    }
                }
            }
            TableKind::Mbr => {
                limits.max_partitions = Some(MBR_MAX_PRIMARY_PARTITIONS);
                limits.max_addressable_sectors = Some(MBR_MAX_ADDRESSABLE_SECTORS);
                limits.notes.push(
                    "MBR holds at most 4 primary partitions; logical partitions inside an extended container are not modelled"
                        .into(),
                );
                limits.disk_exceeds_limit = disk_sectors > MBR_MAX_ADDRESSABLE_SECTORS;
                if limits.disk_exceeds_limit {
                    warnings.push(format!(
                        "disk has {disk_sectors} sectors but MBR addresses at most {MBR_MAX_ADDRESSABLE_SECTORS} ({} at this sector size); the tail is unreachable",
                        human_bytes(bytes_for_sectors(
                            MBR_MAX_ADDRESSABLE_SECTORS,
                            sector_size
                        ))
                    ));
                }
                reserved.push(ReservedRegion {
                    label: "MBR sector".into(),
                    range: SectorRange::new(0, 0),
                });
                if disk_sectors >= 2 {
                    let last = (disk_sectors - 1).min(MBR_MAX_ADDRESSABLE_SECTORS - 1);
                    Some(SectorRange::new(1, last))
                } else {
                    warnings.push("disk too small for an MBR usable range".into());
                    None
                }
            }
            TableKind::Unknown => Some(SectorRange::new(0, disk_sectors - 1)),
        }
    };
    if let Some(max) = limits.max_partitions {
        limits.slots_remaining = Some(max.saturating_sub(limits.partition_count));
        if limits.partition_count > max {
            warnings.push(format!(
                "table lists {} partitions but {} allows at most {max}",
                limits.partition_count,
                kind.label()
            ));
        }
    }

    // Partition ranges: valid ones sorted, invalid ones set aside.
    let mut used: Vec<UsedRange> = Vec::new();
    let mut invalid: Vec<UsedRange> = Vec::new();
    let mut seen_indices: BTreeSet<u32> = BTreeSet::new();
    for p in &table.partitions {
        if !seen_indices.insert(p.index) {
            warnings.push(format!("duplicate partition index #{}", p.index));
        }
        let range = SectorRange::new(p.first_lba, p.last_lba);
        // Store display-clean copies, not the raw table
        // strings: a hand-built/hostile type or name carrying
        // a secret shape (or a megabyte of text) must not ride
        // into the analysis, its Debug, or preview labels.
        let entry = UsedRange {
            index: p.index,
            type_name: display_clean(&p.type_name),
            raw_type: display_clean(&p.raw_type),
            attributes: p.attributes,
            name: display_clean(&p.name),
            range,
            clipped_range: usable.and_then(|u| range.intersection(&u)),
            bootable: p.bootable,
        };
        if range.is_valid() {
            used.push(entry);
        } else {
            warnings.push(format!(
                "partition #{} has invalid range {} (last before first); excluded from layout math",
                p.index, range
            ));
            invalid.push(entry);
        }
    }
    used.sort_by_key(|u| (u.range.first_lba, u.index));

    // Out-of-bounds and alignment, per valid partition.
    let mut out_of_bounds: Vec<OutOfBounds> = Vec::new();
    let mut alignment_issues: Vec<AlignmentIssue> = Vec::new();
    for u in &used {
        if geometry_valid && u.range.last_lba >= disk_sectors {
            out_of_bounds.push(OutOfBounds {
                index: u.index,
                range: u.range,
                kind: OutOfBoundsKind::BeyondDisk,
                message: format!(
                    "partition #{} {} extends past the end of the disk ({disk_sectors} sectors)",
                    u.index, u.range
                ),
            });
        } else if let Some(usable) = usable {
            if u.range.first_lba < usable.first_lba || u.range.last_lba > usable.last_lba {
                out_of_bounds.push(OutOfBounds {
                    index: u.index,
                    range: u.range,
                    kind: OutOfBoundsKind::OutsideUsable,
                    message: format!(
                        "partition #{} {} collides with reserved table structures (usable is {usable})",
                        u.index, u.range
                    ),
                });
            }
        } else if geometry_valid {
            out_of_bounds.push(OutOfBounds {
                index: u.index,
                range: u.range,
                kind: OutOfBoundsKind::NoUsableRange,
                message: format!(
                    "partition #{} {} exists but the disk has no usable range",
                    u.index, u.range
                ),
            });
        }
        if align > 1 && u.range.first_lba % align != 0 {
            alignment_issues.push(AlignmentIssue {
                index: u.index,
                first_lba: u.range.first_lba,
                alignment_sectors: align,
                offset_sectors: u.range.first_lba % align,
                suggested_first_lba: align_up(u.range.first_lba, align),
            });
        }
    }
    for o in &out_of_bounds {
        warnings.push(o.message.clone());
    }
    for a in alignment_issues.iter().take(MAX_REPORTED_OVERLAPS) {
        warnings.push(format!(
            "partition #{} starts at LBA {} ({} sector(s) past a {}-sector alignment boundary)",
            a.index, a.first_lba, a.offset_sectors, a.alignment_sectors
        ));
    }
    if alignment_issues.len() > MAX_REPORTED_OVERLAPS {
        warnings.push(format!(
            "alignment report truncated: {} issue(s) in total",
            alignment_issues.len()
        ));
    }

    // Overlaps: sweep in start order, counting every overlapping
    // pair but only materialising the first
    // MAX_REPORTED_OVERLAPS entries/warnings (4096 mutually
    // overlapping entries would otherwise mint ~8M strings).
    let mut overlaps: Vec<PartitionOverlap> = Vec::new();
    let mut overlap_count = 0usize;
    for (i, a) in used.iter().enumerate() {
        for b in &used[i + 1..] {
            if b.range.first_lba > a.range.last_lba {
                break; // sorted by start: nothing later overlaps `a`
            }
            if let Some(range) = a.range.intersection(&b.range) {
                overlap_count += 1;
                if overlaps.len() < MAX_REPORTED_OVERLAPS {
                    overlaps.push(PartitionOverlap {
                        a_index: a.index,
                        b_index: b.index,
                        range,
                    });
                }
            }
        }
    }
    let overlaps_truncated = overlap_count > overlaps.len();
    for o in &overlaps {
        warnings.push(format!(
            "partitions #{} and #{} overlap on {}",
            o.a_index, o.b_index, o.range
        ));
    }
    if overlaps_truncated {
        warnings.push(format!(
            "overlap report truncated: {overlap_count} overlapping pair(s) in total, first {} shown",
            overlaps.len()
        ));
    }

    // Gaps inside the usable range, from merged clipped ranges.
    let mut merged: Vec<SectorRange> = Vec::new();
    for u in &used {
        if let Some(c) = u.clipped_range {
            match merged.last_mut() {
                Some(last) if c.first_lba <= last.last_lba.saturating_add(1) => {
                    last.last_lba = last.last_lba.max(c.last_lba);
                }
                _ => merged.push(c),
            }
        }
    }
    let used_within_usable_sectors: u64 = merged
        .iter()
        .fold(0u64, |acc, r| acc.saturating_add(r.sectors()));
    let mut gaps: Vec<FreeGap> = Vec::new();
    if let Some(usable) = usable {
        let mut raw: Vec<SectorRange> = Vec::new();
        let mut cursor = usable.first_lba;
        for m in &merged {
            if m.first_lba > cursor {
                raw.push(SectorRange::new(cursor, m.first_lba - 1));
            }
            cursor = cursor.max(m.last_lba.saturating_add(1));
        }
        if cursor <= usable.last_lba {
            raw.push(SectorRange::new(cursor, usable.last_lba));
        }
        let first_used = merged.first().map(|m| m.first_lba);
        let last_used = merged.last().map(|m| m.last_lba);
        for range in raw {
            let position = match (first_used, last_used) {
                (None, _) => GapPosition::WholeUsable,
                (Some(f), _) if range.last_lba < f => GapPosition::Head,
                (_, Some(l)) if range.first_lba > l => GapPosition::Tail,
                _ => GapPosition::Middle,
            };
            let preceding_index = used
                .iter()
                .filter(|u| u.range.last_lba < range.first_lba)
                .max_by_key(|u| u.range.last_lba)
                .map(|u| u.index);
            let following_index = used
                .iter()
                .filter(|u| u.range.first_lba > range.last_lba)
                .min_by_key(|u| u.range.first_lba)
                .map(|u| u.index);
            gaps.push(FreeGap {
                range,
                position,
                preceding_index,
                following_index,
            });
        }
    }

    let free_sectors: u64 = gaps
        .iter()
        .fold(0u64, |acc, g| acc.saturating_add(g.sectors()));
    let largest_gap = gaps.iter().max_by_key(|g| g.sectors()).cloned();
    let largest_gap_sectors = largest_gap.as_ref().map(|g| g.sectors()).unwrap_or(0);
    let fragmentation = Fragmentation {
        gap_count: gaps.len(),
        free_sectors,
        largest_gap_sectors,
        largest_gap_share_permille: if free_sectors == 0 {
            0
        } else {
            // u128 intermediate: free_sectors can approach u64::MAX
            // on hostile geometry, and *1000 must not wrap.
            ((largest_gap_sectors as u128 * 1000) / free_sectors as u128) as u32
        },
        small_gap_count: gaps.iter().filter(|g| g.sectors() < align).count(),
    };
    let partition_sectors: u64 = used
        .iter()
        .fold(0u64, |acc, u| acc.saturating_add(u.range.sectors()));

    LayoutAnalysis {
        table_kind: kind,
        sector_size,
        geometry_valid,
        disk_size_bytes,
        disk_sectors,
        alignment_sectors: align,
        usable,
        reserved,
        used,
        invalid,
        gaps,
        overlaps,
        overlap_count,
        overlaps_truncated,
        out_of_bounds,
        alignment_issues,
        partition_sectors,
        used_within_usable_sectors,
        free_sectors,
        largest_gap,
        fragmentation,
        limits,
        warnings,
    }
}

// ---------- operation plans ----------

/// Caller-supplied facts about a partition that the table alone
/// cannot know (mount state lives in the live snapshot, boot/
/// system roles in the OS configuration). The planner trusts
/// these exactly as given and never invents them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PartitionFlags {
    pub mounted: bool,
    /// Holds a system mount (`/`, `/boot`, `C:` equivalent, ...).
    pub system: bool,
    /// The firmware/bootloader boots from this partition.
    pub boot: bool,
    pub read_only: bool,
}

/// One blocker or warning. `code` is stable for programmatic use;
/// `message` is the human explanation.
#[derive(Clone, PartialEq, Eq)]
pub struct PlanIssue {
    pub code: &'static str,
    pub message: String,
}

/// Manual Debug: derived Debug would print a hand-built
/// code/message verbatim, secret shapes included.
impl std::fmt::Debug for PlanIssue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PlanIssue")
            .field("code", &crate::debug_redacted(self.code))
            .field("message", &crate::debug_redacted(&self.message))
            .finish()
    }
}

impl PlanIssue {
    fn new(code: &'static str, message: String) -> Self {
        Self { code, message }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlanStepKind {
    VerifyBackup,
    TypedConfirmation,
    Unmount,
    CheckFilesystem,
    ShrinkFilesystem,
    GrowFilesystem,
    CreateFilesystem,
    WritePartitionEntry,
    DeletePartitionEntry,
    ResizePartitionEntry,
    RereadPartitionTable,
    UpdateReferences,
    VerifyLayout,
}

impl PlanStepKind {
    pub fn label(self) -> &'static str {
        match self {
            PlanStepKind::VerifyBackup => "Verify backup",
            PlanStepKind::TypedConfirmation => "Typed confirmation",
            PlanStepKind::Unmount => "Unmount",
            PlanStepKind::CheckFilesystem => "Check filesystem",
            PlanStepKind::ShrinkFilesystem => "Shrink filesystem",
            PlanStepKind::GrowFilesystem => "Grow filesystem",
            PlanStepKind::CreateFilesystem => "Create filesystem",
            PlanStepKind::WritePartitionEntry => "Write partition entry",
            PlanStepKind::DeletePartitionEntry => "Delete partition entry",
            PlanStepKind::ResizePartitionEntry => "Resize partition entry",
            PlanStepKind::RereadPartitionTable => "Re-read partition table",
            PlanStepKind::UpdateReferences => "Update references",
            PlanStepKind::VerifyLayout => "Verify layout",
        }
    }
    /// Steps that destroy or endanger data on the target.
    pub fn is_destructive(self) -> bool {
        matches!(
            self,
            PlanStepKind::ShrinkFilesystem
                | PlanStepKind::GrowFilesystem
                | PlanStepKind::CreateFilesystem
                | PlanStepKind::WritePartitionEntry
                | PlanStepKind::DeletePartitionEntry
                | PlanStepKind::ResizePartitionEntry
        )
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct PlanStep {
    /// 1-based position in the plan.
    pub order: u32,
    pub kind: PlanStepKind,
    pub description: String,
    pub destructive: bool,
    pub requires_confirmation: bool,
}

/// Manual Debug: derived Debug would print a hand-built
/// description verbatim, secret shapes included.
impl std::fmt::Debug for PlanStep {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PlanStep")
            .field("order", &self.order)
            .field("kind", &self.kind)
            .field("description", &crate::debug_redacted(&self.description))
            .field("destructive", &self.destructive)
            .field("requires_confirmation", &self.requires_confirmation)
            .finish()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PreviewKind {
    Existing,
    New,
    Resized,
    Free,
}

#[derive(Clone, PartialEq, Eq)]
pub struct PreviewRange {
    /// Partition index; `None` for free space or a not-yet-numbered
    /// new partition.
    pub index: Option<u32>,
    pub label: String,
    pub range: SectorRange,
    pub kind: PreviewKind,
}

/// Manual Debug: derived Debug would print a hand-built label
/// verbatim, secret shapes included.
impl std::fmt::Debug for PreviewRange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreviewRange")
            .field("index", &self.index)
            .field("label", &crate::debug_redacted(&self.label))
            .field("range", &self.range)
            .field("kind", &self.kind)
            .finish()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlanKind {
    Create,
    Delete,
    ResizeGrow,
    ResizeShrink,
    NoChange,
}

impl PlanKind {
    pub fn label(self) -> &'static str {
        match self {
            PlanKind::Create => "Create partition",
            PlanKind::Delete => "Delete partition",
            PlanKind::ResizeGrow => "Grow partition",
            PlanKind::ResizeShrink => "Shrink partition",
            PlanKind::NoChange => "No change",
        }
    }
}

/// A validated (or refuted) operation request. `feasible` means
/// "no blockers found by layout/state validation" — never "this
/// build will run it": `execution_enabled` mirrors
/// `DESTRUCTIVE_ACTIONS_ENABLED` and is false in the shipped build.
#[derive(Clone, PartialEq, Eq)]
pub struct OperationPlan {
    pub kind: PlanKind,
    /// Existing partition index for delete/resize; the would-be
    /// index for create when one is available.
    pub target_index: Option<u32>,
    pub feasible: bool,
    pub execution_enabled: bool,
    /// Fingerprint of the exact table+geometry this plan was
    /// built from (see `table_fingerprint`). An executor must
    /// re-probe and refuse if the current fingerprint differs:
    /// a stored plan must never run against a swapped or
    /// repartitioned disk.
    pub expected_table_fingerprint: String,
    /// Fingerprint of the live disk identity this plan was bound
    /// to via `bind_plan_to_disk` (see
    /// `disk_identity_fingerprint`); `None` until bound. A table
    /// fingerprint alone cannot tell two cloned disks apart, so
    /// an unbound plan must never be treated as naming a device:
    /// `plan_matches_disk` refuses unbound plans.
    pub expected_disk_fingerprint: Option<String>,
    pub blockers: Vec<PlanIssue>,
    pub warnings: Vec<PlanIssue>,
    pub notes: Vec<String>,
    pub steps: Vec<PlanStep>,
    pub before: Vec<PreviewRange>,
    pub after: Vec<PreviewRange>,
    /// Create/resize: the partition's range after the operation.
    pub resulting_range: Option<SectorRange>,
    /// Delete/shrink: range returned to free space (delete reports
    /// the merged gap including adjacent free space).
    pub freed_range: Option<SectorRange>,
    /// Grow: range taken from free space.
    pub consumed_range: Option<SectorRange>,
    /// Largest size this operation could take, when bounded.
    pub max_size_bytes: Option<u64>,
    /// Smallest size this operation may take, when a floor applies.
    pub min_size_bytes: Option<u64>,
}

impl OperationPlan {
    pub fn has_blocker(&self, code: &str) -> bool {
        self.blockers.iter().any(|b| b.code == code)
    }
    pub fn has_warning(&self, code: &str) -> bool {
        self.warnings.iter().any(|w| w.code == code)
    }
    /// One-line human summary for UI/CLI display.
    pub fn summary(&self) -> String {
        if self.feasible {
            format!(
                "{} plan: feasible ({} step(s), {} warning(s)); execution {}",
                self.kind.label(),
                self.steps.len(),
                self.warnings.len(),
                if self.execution_enabled {
                    "enabled"
                } else {
                    "disabled in this build"
                }
            )
        } else {
            // Cap and redact the joined messages: a corrupt
            // table can carry thousands of blockers (and a
            // hand-built message can carry a secret shape, or
            // a bare key whose value starts the next message),
            // and a "one-line summary" must not mint an
            // unbounded or secret-bearing string for logs/UI.
            // Join a bounded scan window first, then redact
            // the joined text once at summary length:
            // `redact_display_text` scans past its cap but
            // does not cap its result, so `display_clean_wide`
            // sanitises/caps the redacted result at 1024.
            let mut joined = String::new();
            for (i, b) in self.blockers.iter().take(8).enumerate() {
                if i > 0 {
                    joined.push_str("; ");
                }
                let remaining = 8192usize.saturating_sub(joined.chars().count());
                if remaining == 0 {
                    break;
                }
                joined.extend(b.message.chars().take(remaining));
            }
            let shown = display_clean_wide(&joined, 1024);
            let extra = self
                .blockers
                .len()
                .saturating_sub(8.min(self.blockers.len()));
            format!(
                "{} plan: blocked by {} issue(s): {}{}",
                self.kind.label(),
                self.blockers.len(),
                shown,
                if extra > 0 {
                    format!("; +{extra} more")
                } else {
                    String::new()
                }
            )
        }
    }
}

/// Redacted `Debug`: a plan carries partition names, GUIDs and
/// the confirmation fingerprints in its fields/messages; a stray
/// `{:?}` in a log must not leak them whole or mint an unbounded
/// string. Counts and ranges are enough to debug with.
impl std::fmt::Debug for OperationPlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        fn redacted(fp: &str) -> String {
            // Only a canonical fingerprint (16 hex chars, the
            // shape `table_fingerprint` mints) may show a
            // prefix: capping first and redacting after would
            // leak the head of a hand-built secret-shaped
            // "fingerprint" (`password=hunter...`).
            if fp.len() == 16 && fp.bytes().all(|b| b.is_ascii_hexdigit()) {
                format!("{}…(16 chars)", &fp[..4])
            } else {
                "[redacted]".to_string()
            }
        }
        f.debug_struct("OperationPlan")
            .field("kind", &self.kind)
            .field("target_index", &self.target_index)
            .field("feasible", &self.feasible)
            .field("execution_enabled", &self.execution_enabled)
            .field(
                "expected_table_fingerprint",
                &redacted(&self.expected_table_fingerprint),
            )
            .field(
                "expected_disk_fingerprint",
                &self.expected_disk_fingerprint.as_deref().map(redacted),
            )
            .field("blockers", &self.blockers.len())
            .field("warnings", &self.warnings.len())
            .field("notes", &self.notes.len())
            .field("steps", &self.steps.len())
            .field("resulting_range", &self.resulting_range)
            .field("freed_range", &self.freed_range)
            .field("consumed_range", &self.consumed_range)
            .field("max_size_bytes", &self.max_size_bytes)
            .field("min_size_bytes", &self.min_size_bytes)
            .finish_non_exhaustive()
    }
}

/// Stable fingerprint of a partition table on a specific disk
/// geometry: kind, disk GUID, CRC verdicts, warnings, and every
/// partition's index/type/raw type/attributes/range/name/unique
/// GUID/bootable flag and the GPT geometry,
/// plus disk size and sector size. FNV-1a over a canonical
/// encoding — corruption/staleness detection, not a MAC.
// Length-prefixed, tag-separated FNV-1a encoding shared by the
// table/plan/disk fingerprints: field boundaries are unambiguous
// and None != Some("").
fn fnv_mix_raw(h: &mut u64, bytes: &[u8]) {
    for &b in bytes {
        *h ^= b as u64;
        *h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
}
fn mix(h: &mut u64, tag: &[u8], bytes: &[u8]) {
    fnv_mix_raw(h, tag);
    fnv_mix_raw(h, &(bytes.len() as u64).to_le_bytes());
    fnv_mix_raw(h, bytes);
    fnv_mix_raw(h, &[0xff]);
}
fn mix_opt(h: &mut u64, tag: &[u8], value: Option<&str>) {
    match value {
        None => mix(h, tag, &[0]),
        Some(v) => {
            mix(h, tag, &[1]);
            mix(h, tag, v.as_bytes());
        }
    }
}
fn mix_u64(h: &mut u64, tag: &[u8], value: u64) {
    mix(h, tag, &value.to_le_bytes());
}
fn mix_bool(h: &mut u64, tag: &[u8], value: bool) {
    mix(h, tag, &[value as u8]);
}
fn mix_range(h: &mut u64, tag: &[u8], range: Option<SectorRange>) {
    match range {
        None => mix(h, tag, &[0]),
        Some(r) => {
            mix(h, tag, &[1]);
            mix_u64(h, tag, r.first_lba);
            mix_u64(h, tag, r.last_lba);
        }
    }
}
const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;

pub fn table_fingerprint(table: &PartitionTable, disk_size_bytes: u64, sector_size: u64) -> String {
    let mut h: u64 = FNV_OFFSET;
    let crc_tag = |v: Option<bool>| match v {
        None => [0u8],
        Some(false) => [1u8],
        Some(true) => [2u8],
    };
    mix(&mut h, b"kind", table.kind.as_bytes());
    mix_opt(&mut h, b"disk_guid", table.disk_guid.as_deref());
    mix(&mut h, b"header_crc", &crc_tag(table.header_crc_ok));
    mix(&mut h, b"entries_crc", &crc_tag(table.entries_crc_ok));
    mix(&mut h, b"disk_size", &disk_size_bytes.to_le_bytes());
    mix(&mut h, b"sector_size", &sector_size.to_le_bytes());
    match table.gpt_geometry {
        None => mix(&mut h, b"gpt_geometry", &[0]),
        Some(g) => {
            mix(&mut h, b"gpt_geometry", &[1]);
            mix(&mut h, b"entry_count", &g.entry_count.to_le_bytes());
            mix(&mut h, b"entry_size", &g.entry_size.to_le_bytes());
            mix(&mut h, b"entries_lba", &g.entries_lba.to_le_bytes());
            mix(&mut h, b"first_usable", &g.first_usable_lba.to_le_bytes());
            mix(&mut h, b"last_usable", &g.last_usable_lba.to_le_bytes());
            mix(&mut h, b"alternate", &g.alternate_lba.to_le_bytes());
        }
    }
    mix(
        &mut h,
        b"warnings_count",
        &(table.warnings.len() as u64).to_le_bytes(),
    );
    // Every warning is hashed: truncating the list would let two
    // tables differing only past the cap share a fingerprint
    // deterministically, not just by hash collision. Hashing is
    // linear in input the caller already allocated.
    for w in &table.warnings {
        mix(&mut h, b"warning", w.as_bytes());
    }
    mix(
        &mut h,
        b"partitions_count",
        &(table.partitions.len() as u64).to_le_bytes(),
    );
    // Same reasoning for partitions: all of them are hashed.
    // Sorting is capped (a hostile hand-built table must not mint
    // an unbounded sort); past the cap the original order is
    // hashed with a marker, which can only make fingerprints
    // differ more, never collide two different tables.
    let parts: Box<dyn Iterator<Item = &TablePartition> + '_> = if table.partitions.len() <= 8192 {
        let mut sorted: Vec<&TablePartition> = table.partitions.iter().collect();
        sorted.sort_by_key(|p| (p.index, p.first_lba, p.last_lba));
        Box::new(sorted.into_iter())
    } else {
        mix(&mut h, b"partitions_unsorted_over_cap", &[1]);
        Box::new(table.partitions.iter())
    };
    for part in parts {
        mix(&mut h, b"index", &part.index.to_le_bytes());
        mix(&mut h, b"type_name", part.type_name.as_bytes());
        mix(&mut h, b"raw_type", part.raw_type.as_bytes());
        mix(&mut h, b"attributes", &part.attributes.to_le_bytes());
        mix(&mut h, b"first_lba", &part.first_lba.to_le_bytes());
        mix(&mut h, b"last_lba", &part.last_lba.to_le_bytes());
        mix(&mut h, b"name", part.name.as_bytes());
        mix_opt(&mut h, b"unique_guid", part.unique_guid.as_deref());
        mix(&mut h, b"bootable", &[part.bootable as u8]);
    }
    format!("{h:016x}")
}

/// True only if `plan` was built from exactly this table and
/// geometry. Executors must re-probe, call this, and re-plan on
/// mismatch — never execute a stored plan directly. Note this
/// says nothing about feasibility or about which physical disk
/// the table came from: a blocked plan can match its table, and
/// two cloned disks share a table fingerprint. Use
/// `plan_matches_disk` for the execution gate.
pub fn plan_matches_table(
    plan: &OperationPlan,
    table: &PartitionTable,
    disk_size_bytes: u64,
    sector_size: u64,
) -> bool {
    !plan.expected_table_fingerprint.is_empty()
        && plan.expected_table_fingerprint == table_fingerprint(table, disk_size_bytes, sector_size)
}

/// Fingerprint of the *operation* a plan describes: kind,
/// target, feasibility, table/disk bindings, blockers, warnings,
/// notes, ordered steps, previews and resulting/freed/consumed
/// ranges. The table fingerprint alone does not bind the
/// operation — a create and a delete on the same table share
/// it — so a confirmation flow must show/store this token
/// separately and recompute it before acting; any field swapped
/// after confirmation changes the token. FNV-1a, not a MAC: it
/// detects staleness/tampering-by-accident, not a forger who can
/// recompute it.
pub fn plan_fingerprint(plan: &OperationPlan) -> String {
    let mut h: u64 = FNV_OFFSET;
    mix(&mut h, b"plan_kind", plan.kind.label().as_bytes());
    match plan.target_index {
        None => mix(&mut h, b"target", &[0]),
        Some(i) => {
            mix(&mut h, b"target", &[1]);
            mix(&mut h, b"target", &i.to_le_bytes());
        }
    }
    mix_bool(&mut h, b"feasible", plan.feasible);
    mix_bool(&mut h, b"execution_enabled", plan.execution_enabled);
    mix(
        &mut h,
        b"expected_table",
        plan.expected_table_fingerprint.as_bytes(),
    );
    mix_opt(
        &mut h,
        b"expected_disk",
        plan.expected_disk_fingerprint.as_deref(),
    );
    for (tag, issues) in [
        (b"blocker".as_slice(), &plan.blockers),
        (b"warning".as_slice(), &plan.warnings),
    ] {
        mix_u64(&mut h, tag, issues.len() as u64);
        for issue in issues {
            mix(&mut h, tag, issue.code.as_bytes());
            mix(&mut h, tag, issue.message.as_bytes());
        }
    }
    mix_u64(&mut h, b"notes_count", plan.notes.len() as u64);
    for note in &plan.notes {
        mix(&mut h, b"note", note.as_bytes());
    }
    mix_u64(&mut h, b"steps_count", plan.steps.len() as u64);
    for s in &plan.steps {
        mix(&mut h, b"step_order", &s.order.to_le_bytes());
        mix(&mut h, b"step_kind", s.kind.label().as_bytes());
        mix(&mut h, b"step_description", s.description.as_bytes());
        mix_bool(&mut h, b"step_destructive", s.destructive);
        mix_bool(&mut h, b"step_confirmation", s.requires_confirmation);
    }
    for (tag, preview) in [
        (b"before".as_slice(), &plan.before),
        (b"after".as_slice(), &plan.after),
    ] {
        mix_u64(&mut h, tag, preview.len() as u64);
        for p in preview {
            match p.index {
                None => mix(&mut h, tag, &[0]),
                Some(i) => {
                    mix(&mut h, tag, &[1]);
                    mix(&mut h, tag, &i.to_le_bytes());
                }
            }
            mix(&mut h, tag, p.label.as_bytes());
            mix_range(&mut h, tag, Some(p.range));
            mix(&mut h, tag, format!("{:?}", p.kind).as_bytes());
        }
    }
    mix_range(&mut h, b"resulting", plan.resulting_range);
    mix_range(&mut h, b"freed", plan.freed_range);
    mix_range(&mut h, b"consumed", plan.consumed_range);
    for (tag, value) in [
        (b"max_size".as_slice(), plan.max_size_bytes),
        (b"min_size".as_slice(), plan.min_size_bytes),
    ] {
        match value {
            None => mix(&mut h, tag, &[0]),
            Some(v) => {
                mix(&mut h, tag, &[1]);
                mix_u64(&mut h, tag, v);
            }
        }
    }
    format!("{h:016x}")
}

/// Fingerprint of a live disk's identity as the snapshot model
/// knows it: kernel name, kind, model/vendor/mapper name, size,
/// removable/read-only/rotational, whole-device
/// filesystem/label/UUID, and every live partition's
/// name/parent/number/size/start/filesystem/label/UUID/mounts/
/// read-only. The model carries no hardware serial, so this
/// binds a plan to the snapshot identity available — two truly
/// identical cloned disks with identical labels/UUIDs and the
/// same kernel name at different times still collide, which is
/// why the typed-confirmation step remains mandatory. Mount
/// points are included: a plan confirmed while unmounted must
/// not silently run after the target was mounted.
pub fn disk_identity_fingerprint(disk: &Disk) -> String {
    let mut h: u64 = FNV_OFFSET;
    mix(&mut h, b"disk_name", disk.name.as_bytes());
    mix(&mut h, b"disk_kind", format!("{:?}", disk.kind).as_bytes());
    mix_opt(&mut h, b"model", disk.model.as_deref());
    mix_opt(&mut h, b"vendor", disk.vendor.as_deref());
    mix_opt(&mut h, b"mapper_name", disk.mapper_name.as_deref());
    mix_u64(&mut h, b"size_bytes", disk.size_bytes);
    mix_bool(&mut h, b"removable", disk.removable);
    mix_bool(&mut h, b"read_only", disk.read_only);
    match disk.rotational {
        None => mix(&mut h, b"rotational", &[0]),
        Some(v) => mix(&mut h, b"rotational", &[1, v as u8]),
    }
    mix_opt(&mut h, b"filesystem", disk.filesystem.as_deref());
    mix_opt(&mut h, b"label", disk.label.as_deref());
    mix_opt(&mut h, b"uuid", disk.uuid.as_deref());
    mix_u64(&mut h, b"mounts_count", disk.mount_points.len() as u64);
    for m in &disk.mount_points {
        mix(&mut h, b"mount", m.as_bytes());
    }
    mix_u64(
        &mut h,
        b"live_partitions_count",
        disk.partitions.len() as u64,
    );
    // All partitions hashed; sorting capped like the table
    // fingerprint so a hostile snapshot cannot mint a huge sort.
    let parts: Box<dyn Iterator<Item = &crate::Partition> + '_> = if disk.partitions.len() <= 8192 {
        let mut sorted: Vec<&crate::Partition> = disk.partitions.iter().collect();
        sorted.sort_by(|a, b| {
            (a.number, a.name.as_str(), a.size_bytes).cmp(&(
                b.number,
                b.name.as_str(),
                b.size_bytes,
            ))
        });
        Box::new(sorted.into_iter())
    } else {
        mix(&mut h, b"live_partitions_unsorted_over_cap", &[1]);
        Box::new(disk.partitions.iter())
    };
    for p in parts {
        mix(&mut h, b"part_name", p.name.as_bytes());
        mix(&mut h, b"part_parent", p.parent.as_bytes());
        match p.number {
            None => mix(&mut h, b"part_number", &[0]),
            Some(n) => {
                mix(&mut h, b"part_number", &[1]);
                mix(&mut h, b"part_number", &n.to_le_bytes());
            }
        }
        mix_u64(&mut h, b"part_size", p.size_bytes);
        match p.start_sector {
            None => mix(&mut h, b"part_start", &[0]),
            Some(s) => {
                mix(&mut h, b"part_start", &[1]);
                mix_u64(&mut h, b"part_start", s);
            }
        }
        mix_opt(&mut h, b"part_filesystem", p.filesystem.as_deref());
        mix_opt(&mut h, b"part_label", p.label.as_deref());
        mix_opt(&mut h, b"part_uuid", p.uuid.as_deref());
        mix_u64(&mut h, b"part_mounts_count", p.mount_points.len() as u64);
        for m in &p.mount_points {
            mix(&mut h, b"part_mount", m.as_bytes());
        }
        mix_bool(&mut h, b"part_read_only", p.read_only);
    }
    format!("{h:016x}")
}

/// Bind `plan` to the live disk it was planned against. Callers
/// must have cross-checked the table against this disk first;
/// binding records the identity, it does not prove the table
/// came from this disk. Returns false (and leaves the plan
/// unchanged) for an infeasible plan, a disk whose size does not
/// match the geometry the plan was built for, a blank disk
/// identity (no kernel name to bind to) or blank plan
/// fingerprint, or a plan already bound to a *different* disk:
/// a confirmed binding must never be silently rebound or
/// blanked by a later call. Re-binding to the same disk
/// identity is idempotent and returns true.
pub fn bind_plan_to_disk(plan: &mut OperationPlan, disk: &Disk, disk_size_bytes: u64) -> bool {
    if !plan.feasible
        || disk.size_bytes != disk_size_bytes
        || disk_size_bytes == 0
        || disk.name.trim().is_empty()
        || plan.expected_table_fingerprint.trim().is_empty()
    {
        return false;
    }
    let fingerprint = disk_identity_fingerprint(disk);
    if fingerprint.trim().is_empty() {
        return false;
    }
    match &plan.expected_disk_fingerprint {
        // Already bound: only the identical identity may
        // re-bind; a different (or blank) stored fingerprint is
        // left exactly as it was.
        Some(existing) => existing == &fingerprint,
        None => {
            plan.expected_disk_fingerprint = Some(fingerprint);
            true
        }
    }
}

/// Execution gate: true only for a feasible, disk-bound plan
/// whose table fingerprint still matches a freshly probed table
/// *and* whose disk identity still matches the freshly probed
/// disk (same size, model, labels/UUIDs, live partitions and
/// mount state). Unbound plans, blocked plans and any drift
/// refuse. `execution_enabled` is checked by the caller/build
/// posture, not here, so this can validate a plan in a
/// planning-only build.
pub fn plan_matches_disk(
    plan: &OperationPlan,
    disk: &Disk,
    table: &PartitionTable,
    disk_size_bytes: u64,
    sector_size: u64,
) -> bool {
    plan.feasible
        && disk.size_bytes == disk_size_bytes
        && plan
            .expected_disk_fingerprint
            .as_deref()
            .is_some_and(|fp| !fp.is_empty() && fp == disk_identity_fingerprint(disk))
        && plan_matches_table(plan, table, disk_size_bytes, sector_size)
}

fn step(kind: PlanStepKind, description: String) -> PlanStep {
    PlanStep {
        order: 0, // renumbered by finish_plan
        kind,
        description,
        destructive: kind.is_destructive(),
        requires_confirmation: kind.is_destructive() || kind == PlanStepKind::TypedConfirmation,
    }
}

#[allow(clippy::too_many_arguments)]
fn finish_plan(
    kind: PlanKind,
    target_index: Option<u32>,
    blockers: Vec<PlanIssue>,
    warnings: Vec<PlanIssue>,
    mut notes: Vec<String>,
    mut steps: Vec<PlanStep>,
    before: Vec<PreviewRange>,
    mut after: Vec<PreviewRange>,
    mut resulting_range: Option<SectorRange>,
    mut freed_range: Option<SectorRange>,
    mut consumed_range: Option<SectorRange>,
    max_size_bytes: Option<u64>,
    min_size_bytes: Option<u64>,
    expected_table_fingerprint: String,
) -> OperationPlan {
    if !blockers.is_empty() {
        // A blocked plan must not look executable or preview a
        // change that will not happen: no destructive (or
        // filesystem-mutating) steps, after == before, and no
        // resulting/freed/consumed range is promised.
        steps.retain(|s| {
            matches!(
                s.kind,
                PlanStepKind::VerifyBackup | PlanStepKind::VerifyLayout
            )
        });
        after = before.clone();
        resulting_range = None;
        freed_range = None;
        consumed_range = None;
    }
    for (i, s) in steps.iter_mut().enumerate() {
        s.order = i as u32 + 1;
    }
    if blockers.is_empty() {
        // Honest partial-apply posture: the steps are a sequence,
        // not a transaction. A failure after the partition entry
        // is written (mkfs, filesystem grow, re-read) leaves the
        // earlier steps applied; no rollback is promised.
        notes.push(
            "steps are not atomic: a failure mid-plan can leave earlier steps applied \
             (e.g. a written partition entry without its filesystem); re-probe and \
             re-plan before retrying, never resume a stored plan blindly"
                .into(),
        );
    }
    if !DESTRUCTIVE_ACTIONS_ENABLED {
        notes.push(
            "planning only: destructive execution is disabled in this build \
             (DESTRUCTIVE_ACTIONS_ENABLED = false); no step above will be run"
                .into(),
        );
    }
    OperationPlan {
        kind,
        target_index,
        feasible: blockers.is_empty(),
        execution_enabled: DESTRUCTIVE_ACTIONS_ENABLED,
        expected_table_fingerprint,
        expected_disk_fingerprint: None,
        blockers,
        warnings,
        notes,
        steps,
        before,
        after,
        resulting_range,
        freed_range,
        consumed_range,
        max_size_bytes,
        min_size_bytes,
    }
}

fn preview_existing(analysis: &LayoutAnalysis) -> Vec<PreviewRange> {
    analysis
        .used
        .iter()
        .map(|u| PreviewRange {
            index: Some(u.index),
            // Redact the joined label once, not each piece
            // alone: a bare secret key as the name with a
            // credential-shaped type (or vice versa) is only
            // recognisable across the join.
            label: display_clean_wide(
                &if u.name.is_empty() {
                    format!("#{} {}", u.index, u.type_name)
                } else {
                    format!("#{} {} ({})", u.index, u.name, u.type_name)
                },
                256,
            ),
            range: u.range,
            kind: PreviewKind::Existing,
        })
        .collect()
}

fn sort_preview(preview: &mut [PreviewRange]) {
    preview.sort_by_key(|p| (p.range.first_lba, p.index.unwrap_or(u32::MAX)));
}

/// Duplicate partition indices make "#N" ambiguous: delete/resize
/// must block rather than first-wins on one entry while the
/// preview removes both.
fn duplicate_index_blocker(table: &PartitionTable, index: u32, blockers: &mut Vec<PlanIssue>) {
    let hits = table.partitions.iter().filter(|p| p.index == index).count();
    if hits > 1 {
        blockers.push(PlanIssue::new(
            "ambiguous-partition-index",
            format!(
                "partition index #{index} appears {hits} times in the table; \
                 refusing to guess which entry is the target"
            ),
        ));
    }
}

/// Type identity from the raw type (GPT GUID / MBR byte) when it
/// names a known type, else the stored type name. A lowercase or
/// hand-mislabelled ESP is still recognised as EFI System.
fn canonical_partition_type(p: &TablePartition) -> String {
    let raw = p
        .raw_type
        .trim()
        .strip_prefix('{')
        .and_then(|r| r.strip_suffix('}'))
        .unwrap_or(p.raw_type.trim());
    if looks_like_guid(raw) {
        let name = gpt_type_name(raw);
        if name != "Unknown type" {
            return name.to_string();
        }
    }
    if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
        if let Ok(byte) = u8::from_str_radix(hex, 16) {
            let name = mbr_type_name(byte);
            if name != "Unknown type" {
                return name.to_string();
            }
        }
    }
    // Hand-built lowercase names still name the same type. The
    // full known list matters: a lowercase "windows recovery" or
    // "microsoft reserved" that failed to canonicalise would
    // slip past the delete/resize system-partition guards, which
    // match the canonical spelling. "Windows Basic Data" is the
    // common alias of Microsoft Basic Data.
    if p.type_name.eq_ignore_ascii_case("Windows Basic Data") {
        return "Microsoft Basic Data".to_string();
    }
    for known in [
        "EFI System",
        "BIOS Boot",
        "Microsoft Reserved",
        "Microsoft Basic Data",
        "Windows Recovery",
        "Linux filesystem",
        "Linux swap",
        "Linux root (x86-64)",
        "Linux home",
        "Linux /var",
        "Linux LVM",
        "Linux RAID",
        "NTFS/exFAT",
        "FAT12",
        "FAT16",
        "FAT32",
        "Linux",
        "Extended (logical container)",
    ] {
        if p.type_name.eq_ignore_ascii_case(known) {
            return known.to_string();
        }
    }
    p.type_name.clone()
}

fn is_extended_container(p: &TablePartition) -> bool {
    canonical_partition_type(p) == "Extended (logical container)"
}

/// Strip at most one pair of surrounding braces (the GUID
/// spelling some tools emit). `{{guid}}` or `guid}` is malformed,
/// not a spelling variant.
fn strip_one_brace_pair(s: &str) -> &str {
    s.strip_prefix('{')
        .and_then(|r| r.strip_suffix('}'))
        .unwrap_or(s)
}

const ZERO_GUID: &str = "00000000-0000-0000-0000-000000000000";

/// Table-wide identity blockers: contradictory or malformed
/// type/GUID/name/boot identity on *any* partition, not just the
/// target. Rewriting a table whose other entries carry unknown
/// semantics (reserved attribute bits, an empty/protective raw
/// type dressed as a real partition, a PARTLABEL shared by two
/// entries) can destroy or mis-target those entries even when
/// the named target looks clean. `scanned` is the capped prefix
/// of `table.partitions` the caller is willing to inspect; the
/// caller blocks separately when the table exceeds the cap.
/// Missing identity blocks too, not just malformed identity: a
/// destructive plan on a table with no disk GUID/MBR signature,
/// no raw type, or (GPT) no unique GUID binds to nothing a
/// confirmation could name — the parser reports zero GUIDs /
/// signatures as `None`, so `None` here *is* the empty-identity
/// case, not a fixture convenience. The legitimately-absent
/// fields stay absent: GPT partition names are optional, and
/// MBR entries carry neither a name nor a PARTUUID.
fn identity_blockers(
    table: &PartitionTable,
    kind: TableKind,
    scanned: &[TablePartition],
) -> Vec<PlanIssue> {
    let mut out = Vec::new();
    // Disk identity must be present, well-formed and non-zero:
    // a missing/empty/all-zero disk GUID or MBR signature is
    // shared by every uninitialised disk and binds nothing.
    // (Unknown kind is already blocked as unmodelled; do not
    // pile a second identity guess onto it.)
    if kind != TableKind::Unknown {
        let ok = match &table.disk_guid {
            Some(g) => {
                let g = g.trim();
                match kind {
                    TableKind::Gpt | TableKind::Hybrid => {
                        let inner = strip_one_brace_pair(g);
                        looks_like_guid(inner) && !inner.eq_ignore_ascii_case(ZERO_GUID)
                    }
                    TableKind::Mbr => g.strip_prefix("mbr-signature-").is_some_and(|hex| {
                        hex.len() == 8
                            && hex.bytes().all(|b| b.is_ascii_hexdigit())
                            && hex.bytes().any(|b| b != b'0')
                    }),
                    TableKind::Unknown => true,
                }
            }
            None => false,
        };
        if !ok {
            out.push(PlanIssue::new(
                "corrupt-disk-guid",
                "disk GUID/signature is missing, empty, malformed or all-zero; disk identity is unbound".into(),
            ));
        }
    }
    let mut names: BTreeSet<String> = BTreeSet::new();
    let mut bootable_count = 0usize;
    for p in scanned {
        // Raw type identity must be present and name a real
        // partition of this table kind. A zero GPT type GUID is
        // an unused entry and MBR 0x00/0xee are empty/protective
        // markers: listing one (or an empty raw type) as a
        // partition with a friendly type name must not make it
        // deletable/resizable.
        let raw = p.raw_type.trim();
        {
            let ok = match kind {
                TableKind::Gpt | TableKind::Hybrid => {
                    let inner = strip_one_brace_pair(raw);
                    looks_like_guid(inner) && !inner.eq_ignore_ascii_case(ZERO_GUID)
                }
                TableKind::Mbr => raw
                    .strip_prefix("0x")
                    .or_else(|| raw.strip_prefix("0X"))
                    .is_some_and(|hex| {
                        hex.len() == 2
                            && hex.bytes().all(|b| b.is_ascii_hexdigit())
                            && u8::from_str_radix(hex, 16)
                                .is_ok_and(|byte| byte != 0x00 && byte != 0xee)
                    }),
                TableKind::Unknown => true,
            };
            if !ok {
                out.push(PlanIssue::new(
                    "corrupt-type-identity",
                    format!(
                        "partition #{} raw type {:?} is missing/empty or does not name a real {} partition type; refusing to guess its identity",
                        p.index,
                        display_clean(raw),
                        kind.label()
                    ),
                ));
            }
        }
        // Unique GUID: GPT entries must carry a real one
        // (missing/empty/all-zero is the parser's "no identity"
        // case and binds nothing); MBR entries must carry none
        // (an MBR partition has no PARTUUID to reference, so a
        // stated one is contradictory identity).
        {
            let bad = match (&p.unique_guid, kind) {
                (None, TableKind::Gpt | TableKind::Hybrid) => true,
                (None, TableKind::Mbr | TableKind::Unknown) => false,
                (Some(_), TableKind::Mbr) => true,
                (Some(g), _) => {
                    let inner = strip_one_brace_pair(g.trim());
                    !looks_like_guid(inner) || inner.eq_ignore_ascii_case(ZERO_GUID)
                }
            };
            if bad {
                out.push(PlanIssue::new(
                    "corrupt-partition-guid",
                    format!(
                        "partition #{} unique GUID is missing, empty, malformed, all-zero, or stated on an MBR table; PARTUUID identity is unbound",
                        p.index
                    ),
                ));
            }
        }
        // Names: GPT names are optional (empty is legitimate,
        // not missing identity), at most 36 UTF-16 units with no
        // control/format characters, and a name shared by two
        // entries makes by-partlabel references ambiguous. MBR
        // entries have no name field, so a stated name is an
        // identity the disk does not carry.
        if !p.name.is_empty() {
            let name_bad = match kind {
                TableKind::Gpt | TableKind::Hybrid => {
                    p.name.encode_utf16().count() > GPT_MAX_NAME_UTF16_UNITS
                        || p.name
                            .chars()
                            .any(|c| c.is_control() || crate::is_format_spoof(c))
                }
                TableKind::Mbr => true,
                TableKind::Unknown => false,
            };
            if name_bad {
                out.push(PlanIssue::new(
                    "corrupt-partition-name",
                    format!(
                        "partition #{} name {:?} is not a valid {} partition name; refusing to confirm against a spoofable identity",
                        p.index,
                        display_clean(&p.name),
                        kind.label()
                    ),
                ));
            } else if !names.insert(p.name.to_lowercase()) {
                out.push(PlanIssue::new(
                    "duplicate-partition-name",
                    format!(
                        "partition name {:?} is used by more than one entry; by-partlabel references are ambiguous",
                        display_clean(&p.name)
                    ),
                ));
            }
        }
        // Reserved GPT attribute bits (3..=47) have unknown
        // semantics anywhere in the table; MBR entries carry no
        // GPT attributes at all.
        if p.attributes & ((1u64 << 48) - 1) & !0b111 != 0 {
            out.push(PlanIssue::new(
                "reserved-attributes",
                format!(
                    "partition #{} carries reserved GPT attribute bits {:#x}; refusing to plan on unknown semantics",
                    p.index, p.attributes
                ),
            ));
        } else if kind == TableKind::Mbr && p.attributes != 0 {
            out.push(PlanIssue::new(
                "corrupt-attributes",
                format!(
                    "partition #{} carries GPT attributes {:#x} on an MBR table; identity is contradictory",
                    p.index, p.attributes
                ),
            ));
        }
        // Raw type and stored type name naming different known
        // types is contradictory identity (displayed ESP, raw
        // Linux), on any entry.
        {
            let canonical = canonical_partition_type(p);
            let named = [
                "EFI System",
                "BIOS Boot",
                "Microsoft Reserved",
                "Linux filesystem",
                "Linux swap",
                "Linux root (x86-64)",
                "Linux home",
                "Linux /var",
                "Windows Recovery",
                "Microsoft Basic Data",
                "Windows Basic Data",
            ]
            .iter()
            .find(|k| p.type_name.eq_ignore_ascii_case(k));
            if let Some(named) = named {
                let alias_ok =
                    canonical == "Microsoft Basic Data" && *named == "Windows Basic Data";
                if !alias_ok
                    && !canonical.eq_ignore_ascii_case(named)
                    && canonical != "Unknown type"
                {
                    out.push(PlanIssue::new(
                        "type-identity-contradiction",
                        format!(
                            "partition #{} type name {:?} contradicts raw type ({canonical}); refusing to guess",
                            p.index,
                            display_clean(&p.type_name)
                        ),
                    ));
                }
            }
        }
        // Bootable is legitimate on both families, with
        // different meanings: the MBR 0x80 boot flag, or the GPT
        // legacy-BIOS-bootable attribute (bit 2), which the
        // parser surfaces as `bootable: true`. Neither is
        // contradictory identity, and neither may brick planning
        // for unrelated partitions. Only MBR counts toward the
        // ambiguous-boot-target blocker (BIOS boot picks one
        // flagged primary); GPT legacy-bootable is a per-entry
        // attribute, and target-specific delete/shrink guards
        // still protect a bootable partition itself.
        if p.bootable && kind == TableKind::Mbr {
            bootable_count += 1;
        }
    }
    if bootable_count > 1 {
        out.push(PlanIssue::new(
            "ambiguous-boot-partition",
            format!(
                "{bootable_count} MBR partitions are marked bootable; the boot target is ambiguous"
            ),
        ));
    }
    out
}

/// GPT attribute guards for a target partition. Required (bit 0),
/// no-block-IO (bit 1) and legacy-BIOS-bootable (bit 2) block delete/shrink;
/// growing one only warns. (Reserved bits and type-identity
/// contradictions are table-wide: see `identity_blockers`.)
fn attribute_issues(
    p: &TablePartition,
    destructive_shrink_or_delete: bool,
    blockers: &mut Vec<PlanIssue>,
    warnings: &mut Vec<PlanIssue>,
) {
    for (bit, code, label) in [
        (0u32, "required-partition", "required (GPT attribute bit 0)"),
        (
            1,
            "no-block-io-partition",
            "no-block-IO (GPT attribute bit 1)",
        ),
        (
            2,
            "legacy-bootable-partition",
            "legacy-BIOS-bootable (GPT attribute bit 2)",
        ),
    ] {
        if p.attributes & (1u64 << bit) != 0 {
            let issue = PlanIssue::new(
                code,
                format!(
                    "partition #{} is marked {label}; {} it is refused/warned by policy",
                    p.index,
                    if destructive_shrink_or_delete {
                        "deleting/shrinking"
                    } else {
                        "modifying"
                    }
                ),
            );
            if destructive_shrink_or_delete {
                blockers.push(issue);
            } else {
                warnings.push(issue);
            }
        }
    }
}

/// Scan cap for table-wide planner checks, matching the
/// analysis cap: parsers emit at most 4096 entries, and a
/// hand-built table past that must not mint unbounded blockers
/// or quadratic scans. Past the cap the plan blocks outright
/// (`too-many-partitions`), so unscanned entries can never make
/// a plan feasible.
const MAX_PLANNED_PARTITIONS: usize = 4096;

/// Blockers that apply to any operation on this table/geometry.
/// `overlap_blocks` is false for delete, where only an overlap
/// involving the target itself blocks (deleting one side of an
/// overlap can be the fix).
fn common_blockers(
    table: &PartitionTable,
    analysis: &LayoutAnalysis,
    overlap_blocks: bool,
    options: LayoutOptions,
) -> Vec<PlanIssue> {
    let mut out = Vec::new();
    let scanned = &table.partitions[..table.partitions.len().min(MAX_PLANNED_PARTITIONS)];
    if table.partitions.len() > MAX_PLANNED_PARTITIONS {
        out.push(PlanIssue::new(
            "too-many-partitions",
            format!(
                "table lists {} partitions, past the {MAX_PLANNED_PARTITIONS} planner cap; refusing to plan on a table that cannot be fully inspected",
                table.partitions.len()
            ),
        ));
    }
    // An MBR extended container anywhere hides its EBR logical
    // chain, which is not modelled: a corrupt logical partition
    // can extend outside the container into any gap, so no
    // operation on this table is plannable (like hybrid). One
    // summary blocker, however many containers there are.
    {
        let mut extended = scanned.iter().filter(|p| is_extended_container(p));
        if let Some(first) = extended.next() {
            let extra = extended.count();
            out.push(PlanIssue::new(
                "extended-container",
                format!(
                    "partition #{} is an MBR extended container ({}){}; logical partitions/EBR chain are not modelled, refusing to plan on this table",
                    first.index,
                    if first.raw_type.trim().is_empty() {
                        "0x05/0x0f/0x85".to_string()
                    } else {
                        display_clean(first.raw_type.trim())
                    },
                    if extra > 0 {
                        format!(" (+{extra} more)")
                    } else {
                        String::new()
                    }
                ),
            ));
        }
    }
    out.extend(identity_blockers(table, analysis.table_kind, scanned));
    if analysis.sector_size > 0
        && analysis.disk_size_bytes > 0
        && analysis.disk_size_bytes % analysis.sector_size != 0
    {
        out.push(PlanIssue::new(
            "invalid-geometry",
            format!(
                "disk size {} is not a multiple of the {}-byte sector size; geometry is not bound",
                analysis.disk_size_bytes, analysis.sector_size
            ),
        ));
    }
    if !analysis.geometry_valid {
        out.push(PlanIssue::new(
            "invalid-geometry",
            "disk geometry is invalid (sector size or disk size); cannot plan safely".into(),
        ));
    }
    if !alignment_options_valid(analysis.sector_size, options.alignment_bytes) {
        out.push(PlanIssue::new(
            "invalid-alignment",
            format!(
                "alignment {} bytes is invalid for {}-byte sectors",
                options.alignment_bytes, analysis.sector_size
            ),
        ));
    }
    // Corrupt layout is a blocker for every plan, not a warning:
    // duplicate/zero/over-capacity indices, invalid ranges and
    // partitions outside the disk/usable range make every gap
    // and target ambiguous.
    {
        let capacity: Option<u32> = match analysis.table_kind {
            TableKind::Mbr => Some(MBR_MAX_PRIMARY_PARTITIONS),
            TableKind::Gpt | TableKind::Hybrid => table
                .gpt_geometry
                .map(|g| g.entry_count)
                .or(analysis.limits.max_partitions),
            TableKind::Unknown => None,
        };
        let mut seen: BTreeSet<u32> = BTreeSet::new();
        let mut duplicates: Vec<u32> = Vec::new();
        let mut duplicates_seen: BTreeSet<u32> = BTreeSet::new();
        // One summary blocker for corrupt indices, however many
        // there are: per-entry blockers would let a hostile table
        // mint thousands of messages.
        let mut corrupt_indices: Vec<u32> = Vec::new();
        for p in scanned {
            if !seen.insert(p.index) && duplicates_seen.insert(p.index) {
                duplicates.push(p.index);
            }
            if p.index == 0 || capacity.is_some_and(|cap| p.index > cap) {
                corrupt_indices.push(p.index);
            }
        }
        if !corrupt_indices.is_empty() {
            out.push(PlanIssue::new(
                "corrupt-partition-index",
                format!(
                    "{} partition(s) have a corrupt index (0 or past the {} slot capacity{}), first #{}",
                    corrupt_indices.len(),
                    analysis.table_kind.label(),
                    capacity.map(|cap| format!(" {cap}")).unwrap_or_default(),
                    corrupt_indices[0]
                ),
            ));
        }
        if !duplicates.is_empty() {
            out.push(PlanIssue::new(
                "duplicate-partition-index",
                format!(
                    "duplicate partition index/indices {:?}; the layout is ambiguous",
                    &duplicates[..duplicates.len().min(8)]
                ),
            ));
        }
        {
            let mut guids: BTreeSet<String> = BTreeSet::new();
            for p in scanned {
                if let Some(g) = &p.unique_guid {
                    let g = strip_one_brace_pair(g.trim()).to_ascii_uppercase();
                    if g.is_empty()
                        || g == "00000000-0000-0000-0000-000000000000"
                        || !guids.insert(g)
                    {
                        out.push(PlanIssue::new(
                            "duplicate-partition-guid",
                            format!(
                                "partition #{} has a duplicate, empty, or all-zero unique GUID; PARTUUID identity is ambiguous",
                                p.index
                            ),
                        ));
                        break;
                    }
                }
            }
        }
        if let Some(cap) = capacity {
            if table.partitions.len() as u64 > cap as u64 {
                out.push(PlanIssue::new(
                    "over-capacity",
                    format!(
                        "table lists {} partitions but {} capacity is {cap}",
                        table.partitions.len(),
                        analysis.table_kind.label()
                    ),
                ));
            }
        }
        if !analysis.invalid.is_empty() {
            out.push(PlanIssue::new(
                "corrupt-invalid-range",
                format!(
                    "{} partition(s) have an invalid range (last before first), first #{}",
                    analysis.invalid.len(),
                    analysis.invalid[0].index
                ),
            ));
        }
        if !analysis.out_of_bounds.is_empty() {
            out.push(PlanIssue::new(
                "corrupt-out-of-bounds",
                format!(
                    "{} partition(s) lie outside the disk/usable range, first: {}",
                    analysis.out_of_bounds.len(),
                    analysis.out_of_bounds[0].message
                ),
            ));
        }
        if analysis.table_kind.is_gpt_family() {
            let issues = gpt_geometry_issues(table, analysis.disk_sectors, analysis.sector_size);
            if !issues.is_empty() {
                out.push(PlanIssue::new(
                    if table.gpt_geometry.is_none() {
                        "gpt-geometry-missing"
                    } else {
                        "gpt-geometry-inconsistent"
                    },
                    format!(
                        "GPT geometry missing/inconsistent ({} issue(s), first: {}); refusing to plan",
                        issues.len(),
                        issues[0]
                    ),
                ));
            }
        }
    }
    if analysis.usable.is_none() && analysis.geometry_valid {
        out.push(PlanIssue::new(
            "no-usable-range",
            "disk has no usable range outside the reserved table structures".into(),
        ));
    }
    if table.header_crc_ok == Some(false) || table.entries_crc_ok == Some(false) {
        out.push(PlanIssue::new(
            "table-crc-mismatch",
            "partition table CRC check failed; repair the table before planning changes".into(),
        ));
    }
    // Partial/unmodelled tables must never yield a feasible plan:
    // a truncated GPT entry array makes live partitions look like
    // free space, and hybrid/unknown layouts hide partitions the
    // planner cannot see. Parser warnings are therefore blockers,
    // not decoration.
    if !table.warnings.is_empty() {
        out.push(PlanIssue::new(
            "table-warnings",
            format!(
                "partition table parse reported {} warning(s) (first: {});                  refusing to plan changes on a partial or unmodelled table",
                table.warnings.len(),
                display_clean(&table.warnings[0])
            ),
        ));
    }
    match analysis.table_kind {
        TableKind::Gpt | TableKind::Hybrid => {
            if table.header_crc_ok != Some(true) || table.entries_crc_ok != Some(true) {
                out.push(PlanIssue::new(
                    "table-crc-unverified",
                    "GPT header/entries CRC not verified; refusing to plan changes".into(),
                ));
            }
        }
        TableKind::Unknown => out.push(PlanIssue::new(
            "unknown-table-kind",
            "unrecognised partition table kind; refusing to plan changes".into(),
        )),
        TableKind::Mbr => {}
    }
    if analysis.table_kind == TableKind::Hybrid {
        out.push(PlanIssue::new(
            "hybrid-table",
            "hybrid MBR: MBR-side partitions are not modelled and may hide in gaps;              refusing to plan changes"
                .into(),
        ));
    }
    if overlap_blocks && analysis.overlap_count > 0 {
        out.push(PlanIssue::new(
            "existing-overlap",
            format!(
                "existing layout has {} overlapping partition pair(s); resolve overlaps first",
                analysis.overlap_count
            ),
        ));
    }
    out
}

const GPT_KNOWN_TYPES: &[&str] = &[
    "EFI System",
    "Linux filesystem",
    "Linux swap",
    "Microsoft Reserved",
    "Microsoft Basic Data",
    "Windows Recovery",
    "BIOS Boot",
    "Linux root (x86-64)",
    "Linux home",
    "Linux /var",
];
const MBR_KNOWN_TYPES: &[&str] = &[
    "FAT12",
    "FAT16",
    "NTFS/exFAT",
    "FAT32",
    "Linux swap",
    "Linux",
    "Linux LVM",
    "EFI System",
    "Linux RAID",
];
const KNOWN_FILESYSTEMS: &[&str] = &[
    "ext2",
    "ext3",
    "ext4",
    "xfs",
    "btrfs",
    "f2fs",
    "vfat",
    "fat32",
    "fat16",
    "ntfs",
    "exfat",
    "swap",
    "luks",
    "lvm2_member",
    "zfs_member",
];

fn looks_like_guid(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 36
        && [8usize, 13, 18, 23].iter().all(|&i| b[i] == b'-')
        && b.iter()
            .enumerate()
            .all(|(i, c)| [8usize, 13, 18, 23].contains(&i) || c.is_ascii_hexdigit())
}

/// Canonical create type: a known type GUID (any case) becomes
/// its type name, so lowercase ESP GUIDs get ESP checks; a custom
/// GUID is uppercased; names pass through trimmed.
fn canonical_create_type(type_name: &str) -> String {
    let t = type_name.trim();
    if looks_like_guid(t) {
        let upper = t.to_ascii_uppercase();
        let name = gpt_type_name(&upper);
        if name != "Unknown type" {
            return name.to_string();
        }
        return upper;
    }
    t.to_string()
}

fn type_issues(
    kind: TableKind,
    type_name: &str,
    blockers: &mut Vec<PlanIssue>,
    warnings: &mut Vec<PlanIssue>,
) {
    let t_owned = canonical_create_type(type_name);
    let t = t_owned.as_str();
    // Echoed type names are capped/cleaned: a hostile megabyte
    // "type" must not mint a megabyte blocker message.
    let t_display = display_clean(t);
    if t.is_empty() {
        blockers.push(PlanIssue::new(
            "missing-type",
            "a partition type is required".into(),
        ));
        return;
    }
    if t == "00000000-0000-0000-0000-000000000000" {
        blockers.push(PlanIssue::new(
            "zero-type-guid",
            "the all-zero type GUID marks an unused GPT entry, not a partition type".into(),
        ));
        return;
    }
    if t == "Empty" || t == "GPT protective" {
        blockers.push(PlanIssue::new(
            "reserved-type",
            format!("type {t_display:?} is a table-structure marker, not a usable partition type"),
        ));
        return;
    }
    if t == "Extended (logical container)"
        || matches!(t.to_ascii_lowercase().as_str(), "0x05" | "0x0f" | "0x85")
    {
        blockers.push(PlanIssue::new(
            "extended-container-type",
            "creating an MBR extended container is not modelled (EBR/logical partitions are unmodelled)".into(),
        ));
        return;
    }
    match kind {
        TableKind::Gpt | TableKind::Hybrid => {
            if GPT_KNOWN_TYPES.contains(&t) {
                // fine (including canonicalised known GUIDs)
            } else if looks_like_guid(t) {
                warnings.push(PlanIssue::new(
                    "custom-type-guid",
                    format!("custom GPT type GUID {t}; verify it is the intended type"),
                ));
            } else if MBR_KNOWN_TYPES.contains(&t) {
                blockers.push(PlanIssue::new(
                    "type-kind-mismatch",
                    format!(
                        "{t_display:?} is an MBR type name; on GPT use the corresponding GPT type (e.g. \"Linux filesystem\" or \"Microsoft Basic Data\") or a type GUID"
                    ),
                ));
            } else {
                blockers.push(PlanIssue::new(
                    "unknown-type",
                    format!(
                        "unknown GPT type {t_display:?}; supply a known type name or a type GUID"
                    ),
                ));
            }
        }
        TableKind::Mbr => {
            if looks_like_guid(t) {
                blockers.push(PlanIssue::new(
                    "type-kind-mismatch",
                    "a GPT type GUID has no MBR type byte; supply an MBR type name".into(),
                ));
            } else if MBR_KNOWN_TYPES.contains(&t) {
                // fine (EFI System is MBR type 0xef)
            } else if GPT_KNOWN_TYPES.contains(&t) {
                blockers.push(PlanIssue::new(
                    "type-kind-mismatch",
                    format!("{t_display:?} is a GPT-only type; it has no MBR type byte"),
                ));
            } else {
                blockers.push(PlanIssue::new(
                    "unknown-type",
                    format!("unknown MBR type {t_display:?}; supply a known MBR type name"),
                ));
            }
        }
        TableKind::Unknown => {
            warnings.push(PlanIssue::new(
                "type-unchecked",
                format!("table kind unknown; type {t_display:?} not validated"),
            ));
        }
    }
}

// ---------- create ----------

#[derive(Clone, PartialEq, Eq)]
pub struct CreateRequest {
    /// The chosen free gap (or a sub-range of one), as reported by
    /// `LayoutAnalysis::gaps`. The new partition is placed at the
    /// start of this range, aligned up when `align` is set.
    pub gap: SectorRange,
    pub size_bytes: u64,
    /// GPT type name / type GUID, or MBR type name.
    pub type_name: String,
    /// GPT partition name (ignored, with a warning, on MBR).
    pub name: String,
    /// Filesystem to create afterwards; `None` leaves it raw.
    pub filesystem: Option<String>,
    /// Align start and size to the layout alignment (1 MiB default).
    pub align: bool,
    pub disk_read_only: bool,
}

/// Manual Debug: derived Debug would print hand-built
/// type/name/filesystem strings verbatim, secret shapes
/// included.
impl std::fmt::Debug for CreateRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CreateRequest")
            .field("gap", &self.gap)
            .field("size_bytes", &self.size_bytes)
            .field("type_name", &crate::debug_redacted(&self.type_name))
            .field("name", &crate::debug_redacted(&self.name))
            .field("filesystem", &crate::debug_redacted_opt(&self.filesystem))
            .field("align", &self.align)
            .field("disk_read_only", &self.disk_read_only)
            .finish()
    }
}

impl CreateRequest {
    pub fn new(gap: SectorRange, size_bytes: u64, type_name: &str) -> Self {
        Self {
            gap,
            size_bytes,
            type_name: type_name.into(),
            name: String::new(),
            filesystem: None,
            align: true,
            disk_read_only: false,
        }
    }
}

/// Validate creating a partition in `request.gap`. Pure: computes
/// the aligned start/end, slot availability and type sanity, and
/// returns the step plan an executor would follow.
pub fn plan_create(
    table: &PartitionTable,
    disk_size_bytes: u64,
    sector_size: u64,
    request: &CreateRequest,
) -> OperationPlan {
    plan_create_with_options(
        table,
        disk_size_bytes,
        sector_size,
        LayoutOptions::default(),
        request,
    )
}

pub fn plan_create_with_options(
    table: &PartitionTable,
    disk_size_bytes: u64,
    sector_size: u64,
    options: LayoutOptions,
    request: &CreateRequest,
) -> OperationPlan {
    let analysis = analyze_layout_with_options(table, disk_size_bytes, sector_size, options);
    let before = preview_existing(&analysis);
    let mut blockers = common_blockers(table, &analysis, true, options);
    let mut warnings: Vec<PlanIssue> = Vec::new();
    let mut notes: Vec<String> = Vec::new();

    if request.disk_read_only {
        blockers.push(PlanIssue::new("disk-read-only", "disk is read-only".into()));
    }
    let canonical_type = canonical_create_type(&request.type_name);
    let canonical_display = display_clean(&canonical_type);
    type_issues(
        analysis.table_kind,
        &request.type_name,
        &mut blockers,
        &mut warnings,
    );
    if request
        .name
        .chars()
        .any(|c| c.is_control() || crate::is_format_spoof(c))
    {
        blockers.push(PlanIssue::new(
            "invalid-name",
            "partition name contains control or format characters".into(),
        ));
    }
    if analysis.table_kind.is_gpt_family()
        && request.name.encode_utf16().count() > GPT_MAX_NAME_UTF16_UNITS
    {
        blockers.push(PlanIssue::new(
            "name-too-long",
            format!(
                "GPT partition names hold at most {GPT_MAX_NAME_UTF16_UNITS} UTF-16 code units; this name needs {}",
                request.name.encode_utf16().count()
            ),
        ));
    }
    if analysis.table_kind == TableKind::Mbr && !request.name.is_empty() {
        warnings.push(PlanIssue::new(
            "name-ignored-on-mbr",
            "MBR partitions have no name field; the name would be dropped".into(),
        ));
    }
    if request.name.len() > 256 {
        // Even where the name would be dropped (MBR), an unbounded
        // name must not ride into preview labels/messages.
        blockers.push(PlanIssue::new(
            "invalid-name",
            format!(
                "partition name is {} bytes; names over 256 bytes are refused",
                request.name.len()
            ),
        ));
    }
    if analysis.table_kind.is_gpt_family()
        && !request.name.is_empty()
        && table
            .partitions
            .iter()
            .take(MAX_PLANNED_PARTITIONS)
            .any(|p| p.name.eq_ignore_ascii_case(&request.name))
    {
        // A second entry with the same PARTLABEL makes
        // by-partlabel references ambiguous (wrong-target risk).
        blockers.push(PlanIssue::new(
            "duplicate-partition-name",
            format!(
                "a partition named {:?} already exists; by-partlabel references would be ambiguous",
                display_clean(&request.name)
            ),
        ));
    }
    // Filesystem: a clean allowlist-shaped token only. Dirty
    // tokens (control/newline/space/shell-shaped) are rejected,
    // clean unknown tokens only warn.
    let mut filesystem_token: Option<String> = None;
    if let Some(fs) = &request.filesystem {
        let fs_display = display_clean(fs);
        let token = fs.trim().to_ascii_lowercase();
        let clean = fs.trim() == fs
            && !token.is_empty()
            && token.len() <= 32
            && token
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_alphanumeric())
            && token.bytes().all(|b| {
                b.is_ascii_lowercase()
                    || b.is_ascii_digit()
                    || matches!(b, b'_' | b'+' | b'.' | b'-')
            });
        if token.is_empty() {
            blockers.push(PlanIssue::new(
                "missing-filesystem",
                "filesystem name is empty; use None for a raw partition".into(),
            ));
        } else if !clean {
            blockers.push(PlanIssue::new(
                "invalid-filesystem",
                format!(
                    "filesystem {fs_display:?} is not a clean token (letters/digits/_+.- only, no whitespace or control characters)"
                ),
            ));
        } else {
            if !KNOWN_FILESYSTEMS.contains(&token.as_str()) {
                warnings.push(PlanIssue::new(
                    "unknown-filesystem",
                    format!(
                        "filesystem {token:?} is not one this tool recognises; mkfs support unverified"
                    ),
                ));
            }
            // Type/filesystem compatibility.
            if matches!(canonical_type.as_str(), "Microsoft Reserved" | "BIOS Boot") {
                blockers.push(PlanIssue::new(
                    "filesystem-on-reserved-type",
                    format!(
                        "{canonical_type} partitions hold no filesystem; refusing to create {token} on one"
                    ),
                ));
            } else if canonical_type == "EFI System"
                && !matches!(token.as_str(), "vfat" | "fat32" | "fat16")
            {
                blockers.push(PlanIssue::new(
                    "filesystem-type-mismatch",
                    format!("EFI System partitions must hold a FAT filesystem, not {token}"),
                ));
            } else if canonical_type == "Linux swap" && token != "swap" {
                warnings.push(PlanIssue::new(
                    "filesystem-type-mismatch",
                    format!("Linux swap partition with a {token} filesystem is unusual"),
                ));
            } else if token == "swap" && canonical_type != "Linux swap" {
                warnings.push(PlanIssue::new(
                    "filesystem-type-mismatch",
                    format!("swap filesystem on a {canonical_display} partition is unusual"),
                ));
            }
            filesystem_token = Some(token);
        }
    }

    // Slot availability / would-be index: smallest unused index
    // within the table kind's slot count.
    let max_index = analysis.limits.max_partitions.unwrap_or(u32::MAX);
    // Capped scan: past the planner cap the plan already blocks
    // (too-many-partitions), so an index chosen from the scanned
    // prefix can never be acted on.
    let used_indices: BTreeSet<u32> = table
        .partitions
        .iter()
        .take(MAX_PLANNED_PARTITIONS)
        .map(|p| p.index)
        .collect();
    let new_index = (1..=max_index).find(|i| !used_indices.contains(i));
    if new_index.is_none() {
        blockers.push(PlanIssue::new(
            "no-free-slot",
            format!(
                "{} table already uses all {max_index} partition slot(s)",
                analysis.table_kind.label()
            ),
        ));
    }

    // Geometry: gap must be real free space, size must fit aligned.
    let align = analysis.alignment_sectors;
    let mut resulting: Option<SectorRange> = None;
    let mut max_size_bytes: Option<u64> = None;
    if request.size_bytes == 0 {
        blockers.push(PlanIssue::new("zero-size", "partition size is zero".into()));
    }
    if !request.gap.is_valid() {
        blockers.push(PlanIssue::new(
            "invalid-gap",
            format!("chosen gap {} is not a valid range", request.gap),
        ));
    } else if analysis.geometry_valid && analysis.gap_containing(&request.gap).is_none() {
        blockers.push(PlanIssue::new(
            "gap-not-free",
            format!(
                "chosen gap {} is not inside any free gap; it overlaps a partition, reserved structures, or lies outside the usable range",
                request.gap
            ),
        ));
    } else if analysis.geometry_valid {
        let start = if request.align {
            align_up(request.gap.first_lba, align)
        } else {
            Some(request.gap.first_lba)
        };
        match start {
            None => blockers.push(PlanIssue::new(
                "overflow",
                "aligned start overflows the LBA space".into(),
            )),
            Some(start) if start > request.gap.last_lba => {
                blockers.push(PlanIssue::new(
                    "gap-too-small",
                    format!(
                        "gap {} has no room after {}-sector alignment",
                        request.gap, align
                    ),
                ));
                max_size_bytes = Some(0);
            }
            Some(start) => {
                let gap_sectors = request.gap.last_lba - start + 1;
                max_size_bytes = Some(if request.align {
                    bytes_for_sectors(align_down(gap_sectors, align).unwrap_or(0), sector_size)
                } else {
                    bytes_for_sectors(gap_sectors, sector_size)
                });
                if !request.align && align > 1 && start % align != 0 {
                    warnings.push(PlanIssue::new(
                        "unaligned-start",
                        format!(
                            "start LBA {start} is not {}-sector aligned; this can hurt SSD/Advanced Format performance",
                            align
                        ),
                    ));
                }
                if request.size_bytes > 0 {
                    match sectors_for_bytes(request.size_bytes, sector_size) {
                        None => blockers.push(PlanIssue::new(
                            "overflow",
                            format!(
                                "size {} overflows sector arithmetic at {sector_size}-byte sectors",
                                human_bytes(request.size_bytes)
                            ),
                        )),
                        Some(mut sectors) => {
                            if request.align && align > 1 {
                                match align_up(sectors, align) {
                                    Some(rounded) => {
                                        if rounded != sectors {
                                            warnings.push(PlanIssue::new(
                                                "size-rounded-up",
                                                format!(
                                                    "size rounded up from {} to {} for alignment",
                                                    human_bytes(request.size_bytes),
                                                    human_bytes(bytes_for_sectors(
                                                        rounded,
                                                        sector_size
                                                    ))
                                                ),
                                            ));
                                        }
                                        sectors = rounded;
                                    }
                                    None => blockers.push(PlanIssue::new(
                                        "overflow",
                                        "aligned size overflows the LBA space".into(),
                                    )),
                                }
                            }
                            // Sector rounding alone (align=false or
                            // 1-sector alignment) also enlarges the
                            // request; say so instead of silently
                            // planning a bigger partition.
                            if bytes_for_sectors(sectors, sector_size) != request.size_bytes
                                && !warnings.iter().any(|w| w.code == "size-rounded-up")
                            {
                                warnings.push(PlanIssue::new(
                                    "size-rounded-up",
                                    format!(
                                        "size rounded up from {} to {} to a whole number of sectors",
                                        human_bytes(request.size_bytes),
                                        human_bytes(bytes_for_sectors(sectors, sector_size))
                                    ),
                                ));
                            }
                            if sectors > gap_sectors {
                                blockers.push(PlanIssue::new(
                                    "gap-too-small",
                                    format!(
                                        "requested {} does not fit the chosen gap; at most {} fits after alignment",
                                        human_bytes(bytes_for_sectors(sectors, sector_size)),
                                        human_bytes(max_size_bytes.unwrap_or(0))
                                    ),
                                ));
                            } else {
                                resulting = Some(SectorRange::new(start, start + sectors - 1));
                            }
                        }
                    }
                }
            }
        }
    }
    if request.size_bytes > 0
        && request.size_bytes < DEFAULT_ALIGNMENT_BYTES
        && !matches!(canonical_type.as_str(), "BIOS Boot" | "Microsoft Reserved")
    {
        warnings.push(PlanIssue::new(
            "very-small-partition",
            format!(
                "{} is smaller than 1 MiB; most filesystems need more room than that",
                human_bytes(request.size_bytes)
            ),
        ));
    }
    if canonical_type == "EFI System"
        && request.size_bytes > 0
        && request.size_bytes < 100 * 1024 * 1024
    {
        warnings.push(PlanIssue::new(
            "small-efi-system",
            "EFI System partitions are conventionally at least 100 MiB (Windows expects 260 MiB on Advanced Format disks)".into(),
        ));
    }

    let mut after = before.clone();
    if let Some(range) = resulting {
        after.push(PreviewRange {
            index: new_index,
            // Redact the joined label once (raw pieces,
            // bounded before joining), not each piece alone:
            // a bare secret key in the type with a
            // credential-shaped name (or vice versa) is only
            // recognisable across the join.
            label: display_clean_wide(
                &format!(
                    "new {} partition{}",
                    bounded_prefix(&canonical_type, 512),
                    if request.name.is_empty() {
                        String::new()
                    } else {
                        format!(" {:?}", bounded_prefix(&request.name, 512))
                    }
                ),
                256,
            ),
            range,
            kind: PreviewKind::New,
        });
        sort_preview(&mut after);
    }

    let mut steps = vec![
        step(
            PlanStepKind::VerifyBackup,
            "Verify a current backup exists before modifying the partition table".into(),
        ),
        step(
            PlanStepKind::TypedConfirmation,
            "Require the user to type the disk name to confirm".into(),
        ),
    ];
    if let (Some(range), Some(index)) = (resulting, new_index) {
        steps.push(step(
            PlanStepKind::WritePartitionEntry,
            format!(
                "Write partition #{index} ({}) at {range} ({})",
                canonical_display,
                human_bytes(range.bytes(sector_size))
            ),
        ));
    }
    steps.push(step(
        PlanStepKind::RereadPartitionTable,
        "Ask the kernel to re-read the partition table and verify the new device node".into(),
    ));
    if let Some(fs) = &filesystem_token {
        steps.push(step(
            PlanStepKind::CreateFilesystem,
            format!("Create a {fs} filesystem on the new partition"),
        ));
    }
    steps.push(step(
        PlanStepKind::VerifyLayout,
        "Re-analyse the layout and confirm ranges, alignment and CRCs".into(),
    ));
    if analysis.table_kind == TableKind::Hybrid {
        notes.push(
            "hybrid MBR would also need its MBR side updated; this plan covers the GPT side only"
                .into(),
        );
    }

    finish_plan(
        PlanKind::Create,
        new_index,
        blockers,
        warnings,
        notes,
        steps,
        before,
        after,
        resulting,
        None,
        None,
        max_size_bytes,
        None,
        table_fingerprint(table, disk_size_bytes, sector_size),
    )
}

// ---------- delete ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeleteRequest {
    pub index: u32,
    pub flags: PartitionFlags,
    pub disk_read_only: bool,
}

impl DeleteRequest {
    pub fn new(index: u32) -> Self {
        Self {
            index,
            flags: PartitionFlags::default(),
            disk_read_only: false,
        }
    }
}

/// Validate deleting partition `request.index`. Mounted, system
/// and boot partitions are blockers, as are EFI System / BIOS
/// Boot partitions (boot-critical by type, whatever the flags say).
pub fn plan_delete(
    table: &PartitionTable,
    disk_size_bytes: u64,
    sector_size: u64,
    request: &DeleteRequest,
) -> OperationPlan {
    let analysis = analyze_layout(table, disk_size_bytes, sector_size);
    let before = preview_existing(&analysis);
    // Overlap only blocks when the target itself is involved.
    let mut blockers = common_blockers(table, &analysis, false, LayoutOptions::default());
    let mut warnings: Vec<PlanIssue> = Vec::new();
    let mut notes: Vec<String> = Vec::new();

    if request.disk_read_only || request.flags.read_only {
        blockers.push(PlanIssue::new(
            "read-only",
            format!("partition #{} or its disk is read-only", request.index),
        ));
    }
    duplicate_index_blocker(table, request.index, &mut blockers);
    let target = table.partitions.iter().find(|p| p.index == request.index);
    let mut freed: Option<SectorRange> = None;
    let mut after = before.clone();
    match target {
        None => blockers.push(PlanIssue::new(
            "unknown-partition",
            format!("no partition #{} in the table", request.index),
        )),
        Some(p) => {
            let range = SectorRange::new(p.first_lba, p.last_lba);
            if !range.is_valid() {
                blockers.push(PlanIssue::new(
                    "invalid-range",
                    format!("partition #{} has invalid range {range}", p.index),
                ));
            }
            // Extended-container identity is table-wide in
            // common_blockers; no per-target duplicate needed.
            attribute_issues(p, true, &mut blockers, &mut warnings);
            if request.flags.mounted {
                blockers.push(PlanIssue::new(
                    "mounted",
                    format!(
                        "partition #{} is mounted; unmount it before deleting",
                        p.index
                    ),
                ));
            }
            if request.flags.system {
                blockers.push(PlanIssue::new(
                    "system-partition",
                    format!(
                        "partition #{} holds a system mount and must not be deleted",
                        p.index
                    ),
                ));
            }
            if request.flags.boot || p.bootable {
                blockers.push(PlanIssue::new(
                    "boot-partition",
                    format!(
                        "partition #{} is a boot partition{}; deleting it can make the machine unbootable",
                        p.index,
                        if p.bootable {
                            " (boot flag set in the table)"
                        } else {
                            ""
                        }
                    ),
                ));
            }
            let canonical = canonical_partition_type(p);
            if matches!(
                canonical.as_str(),
                "EFI System"
                    | "BIOS Boot"
                    | "Microsoft Reserved"
                    | "Linux root (x86-64)"
                    | "Linux home"
                    | "Linux /var"
                    | "Windows Recovery"
            ) {
                blockers.push(PlanIssue::new(
                    "boot-critical-type",
                    format!(
                        "partition #{} is a {} partition; deleting it can make the machine unbootable",
                        p.index, display_clean(&canonical)
                    ),
                ));
            }
            // Direct scan, not the capped overlap report.
            if table.partitions.iter().any(|other| {
                other.index != p.index
                    && SectorRange::new(other.first_lba, other.last_lba).overlaps(&range)
            }) {
                blockers.push(PlanIssue::new(
                    "target-overlaps",
                    format!(
                        "partition #{} overlaps another partition; the layout is ambiguous",
                        p.index
                    ),
                ));
            }
            if canonical.contains("swap") {
                warnings.push(PlanIssue::new(
                    "swap-partition",
                    "swap partition: remove its fstab/resume references or boot may stall waiting for it".into(),
                ));
            }
            warnings.push(PlanIssue::new(
                "data-loss",
                format!(
                    "deleting partition #{} ({}, {}) destroys access to all data on it",
                    p.index,
                    display_clean(&p.type_name),
                    human_bytes(range.bytes(sector_size))
                ),
            ));
            if range.is_valid() {
                // Freed space merges with adjacent free gaps.
                let mut merged = range;
                for gap in &analysis.gaps {
                    if gap.range.is_adjacent_to(&merged) {
                        merged = SectorRange::new(
                            merged.first_lba.min(gap.range.first_lba),
                            merged.last_lba.max(gap.range.last_lba),
                        );
                    }
                }
                freed = Some(merged);
                after.retain(|r| r.index != Some(p.index));
                after.push(PreviewRange {
                    index: None,
                    label: "free space after deletion".into(),
                    range: merged,
                    kind: PreviewKind::Free,
                });
                sort_preview(&mut after);
            }
            if let Some(guid) = &p.unique_guid {
                notes.push(format!(
                    "unique GUID {} may be referenced by fstab/bootloader entries; update them after deletion",
                    display_clean(guid)
                ));
            }
        }
    }

    let steps = vec![
        step(
            PlanStepKind::VerifyBackup,
            "Verify a current backup of the partition's data exists".into(),
        ),
        step(
            PlanStepKind::TypedConfirmation,
            format!(
                "Require the user to type the partition identifier (#{}) to confirm",
                request.index
            ),
        ),
        step(
            PlanStepKind::DeletePartitionEntry,
            format!(
                "Remove partition #{} from the {} table",
                request.index,
                analysis.table_kind.label()
            ),
        ),
        step(
            PlanStepKind::RereadPartitionTable,
            "Ask the kernel to re-read the partition table".into(),
        ),
        step(
            PlanStepKind::UpdateReferences,
            "Remove stale fstab/bootloader references to the deleted partition".into(),
        ),
        step(
            PlanStepKind::VerifyLayout,
            "Re-analyse the layout and confirm the freed gap and CRCs".into(),
        ),
    ];

    finish_plan(
        PlanKind::Delete,
        Some(request.index),
        blockers,
        warnings,
        notes,
        steps,
        before,
        after,
        None,
        freed,
        None,
        None,
        None,
        table_fingerprint(table, disk_size_bytes, sector_size),
    )
}

// ---------- resize ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResizeRequest {
    pub index: u32,
    pub new_size_bytes: u64,
    pub flags: PartitionFlags,
    pub disk_read_only: bool,
    /// Caller-supplied minimum partition size (filesystem minimum),
    /// required for shrink.
    pub min_size_bytes: Option<u64>,
    /// Caller-supplied bytes in use by the filesystem; the shrink
    /// floor is the larger of this and `min_size_bytes`.
    pub filesystem_used_bytes: Option<u64>,
    /// Round the new size up to the layout alignment.
    pub align_end: bool,
}

impl ResizeRequest {
    pub fn new(index: u32, new_size_bytes: u64) -> Self {
        Self {
            index,
            new_size_bytes,
            flags: PartitionFlags::default(),
            disk_read_only: false,
            min_size_bytes: None,
            filesystem_used_bytes: None,
            align_end: true,
        }
    }
}

/// Validate growing or shrinking partition `request.index` to
/// `new_size_bytes`. Grow is bounded by the following free gap;
/// shrink requires a caller-supplied floor and an unmounted
/// partition (most filesystems shrink offline only). The start
/// LBA never moves: this planner does not model partition moves.
pub fn plan_resize(
    table: &PartitionTable,
    disk_size_bytes: u64,
    sector_size: u64,
    request: &ResizeRequest,
) -> OperationPlan {
    let analysis = analyze_layout(table, disk_size_bytes, sector_size);
    let before = preview_existing(&analysis);
    let mut blockers = common_blockers(table, &analysis, true, LayoutOptions::default());
    let mut warnings: Vec<PlanIssue> = Vec::new();
    let mut notes: Vec<String> = vec![
        "the partition start LBA does not move; growing into preceding free space would require a move, which this planner does not model"
            .into(),
    ];

    if request.disk_read_only || request.flags.read_only {
        blockers.push(PlanIssue::new(
            "read-only",
            format!("partition #{} or its disk is read-only", request.index),
        ));
    }
    if request.new_size_bytes == 0 {
        blockers.push(PlanIssue::new(
            "zero-size",
            "new size is zero; use a delete plan to remove the partition".into(),
        ));
    }
    if request.min_size_bytes == Some(0) {
        blockers.push(PlanIssue::new(
            "invalid-shrink-floor",
            "min_size_bytes is 0; a zero floor is not a filesystem minimum and must not authorise shrinking to nothing".into(),
        ));
    }

    duplicate_index_blocker(table, request.index, &mut blockers);
    let target = table.partitions.iter().find(|p| p.index == request.index);
    let mut kind = PlanKind::NoChange;
    let mut resulting: Option<SectorRange> = None;
    let mut freed: Option<SectorRange> = None;
    let mut consumed: Option<SectorRange> = None;
    let mut max_size_bytes: Option<u64> = None;
    let mut min_size_bytes: Option<u64> = None;
    let mut after = before.clone();

    match target {
        None => blockers.push(PlanIssue::new(
            "unknown-partition",
            format!("no partition #{} in the table", request.index),
        )),
        Some(p) => {
            let range = SectorRange::new(p.first_lba, p.last_lba);
            let shrink_requested = request.new_size_bytes > 0
                && range.is_valid()
                && request.new_size_bytes < range.bytes(sector_size);
            attribute_issues(p, shrink_requested, &mut blockers, &mut warnings);
            if analysis.out_of_bounds.iter().any(|o| o.index == p.index) {
                blockers.push(PlanIssue::new(
                    "target-out-of-bounds",
                    format!(
                        "partition #{} {} is outside the usable range; repair the layout before resizing",
                        p.index, range
                    ),
                ));
            }
            if !range.is_valid() {
                blockers.push(PlanIssue::new(
                    "invalid-range",
                    format!("partition #{} has invalid range {range}", p.index),
                ));
            } else if analysis.geometry_valid && request.new_size_bytes > 0 {
                let current_sectors = range.sectors();
                let align = analysis.alignment_sectors;
                let requested = sectors_for_bytes(request.new_size_bytes, sector_size);
                let new_sectors = match requested {
                    None => {
                        blockers.push(PlanIssue::new(
                            "overflow",
                            format!(
                                "new size {} overflows sector arithmetic at {sector_size}-byte sectors",
                                human_bytes(request.new_size_bytes)
                            ),
                        ));
                        None
                    }
                    Some(mut sectors) => {
                        if request.align_end && align > 1 {
                            match align_up(sectors, align) {
                                Some(rounded) => {
                                    if rounded != sectors {
                                        warnings.push(PlanIssue::new(
                                            "size-rounded-up",
                                            format!(
                                                "new size rounded up from {} to {} for alignment",
                                                human_bytes(request.new_size_bytes),
                                                human_bytes(bytes_for_sectors(
                                                    rounded,
                                                    sector_size
                                                ))
                                            ),
                                        ));
                                    }
                                    sectors = rounded;
                                }
                                None => blockers.push(PlanIssue::new(
                                    "overflow",
                                    "aligned new size overflows the LBA space".into(),
                                )),
                            }
                        }
                        // Sector rounding alone also enlarges the
                        // request (see create); say so.
                        if bytes_for_sectors(sectors, sector_size) != request.new_size_bytes
                            && !warnings.iter().any(|w| w.code == "size-rounded-up")
                        {
                            warnings.push(PlanIssue::new(
                                "size-rounded-up",
                                format!(
                                    "new size rounded up from {} to {} to a whole number of sectors",
                                    human_bytes(request.new_size_bytes),
                                    human_bytes(bytes_for_sectors(sectors, sector_size))
                                ),
                            ));
                        }
                        Some(sectors)
                    }
                };
                if let Some(new_sectors) = new_sectors {
                    // Alignment must not flip the direction: a
                    // shrink request that rounds up to (or past)
                    // the current size, or vice versa, is refused
                    // rather than silently becoming a grow/no-op.
                    let current_bytes = range.bytes(sector_size);
                    let alignment_crossing = (request.new_size_bytes < current_bytes
                        && new_sectors >= current_sectors)
                        || (request.new_size_bytes > current_bytes
                            && new_sectors <= current_sectors);
                    if alignment_crossing {
                        blockers.push(PlanIssue::new(
                            "alignment-crosses-current-size",
                            format!(
                                "requested {} aligned to {} crosses the current size {}; refusing to flip shrink/grow direction",
                                human_bytes(request.new_size_bytes),
                                human_bytes(bytes_for_sectors(new_sectors, sector_size)),
                                human_bytes(current_bytes)
                            ),
                        ));
                    }
                    let new_last = range
                        .first_lba
                        .checked_add(new_sectors)
                        .and_then(|end| end.checked_sub(1));
                    match new_last {
                        None => blockers.push(PlanIssue::new(
                            "overflow",
                            "new end LBA overflows the LBA space".into(),
                        )),
                        Some(new_last) => {
                            let new_range = SectorRange::new(range.first_lba, new_last);
                            if new_sectors == current_sectors {
                                kind = PlanKind::NoChange;
                                warnings.push(PlanIssue::new(
                                    "no-change",
                                    format!(
                                        "partition #{} is already {}",
                                        p.index,
                                        human_bytes(range.bytes(sector_size))
                                    ),
                                ));
                                if !alignment_crossing {
                                    resulting = Some(range);
                                }
                            } else if new_sectors > current_sectors {
                                kind = PlanKind::ResizeGrow;
                                // Bound: next partition start, or the
                                // end of the usable range.
                                let boundary = analysis
                                    .used
                                    .iter()
                                    .filter(|u| {
                                        u.index != p.index && u.range.first_lba > range.last_lba
                                    })
                                    .map(|u| u.range.first_lba)
                                    .min()
                                    .unwrap_or_else(|| {
                                        analysis
                                            .usable
                                            .map(|u| u.last_lba.saturating_add(1))
                                            .unwrap_or(0)
                                    });
                                let max_last = boundary
                                    .saturating_sub(1)
                                    .min(analysis.usable.map(|u| u.last_lba).unwrap_or(u64::MAX));
                                let max_sectors = if max_last >= range.first_lba {
                                    max_last - range.first_lba + 1
                                } else {
                                    0
                                };
                                max_size_bytes = Some(bytes_for_sectors(
                                    if request.align_end {
                                        align_down(max_sectors, align).unwrap_or(0)
                                    } else {
                                        max_sectors
                                    },
                                    sector_size,
                                ));
                                if new_last > max_last {
                                    blockers.push(PlanIssue::new(
                                        "insufficient-following-gap",
                                        format!(
                                            "growing partition #{} to {} needs free space up to LBA {new_last}, but only up to LBA {max_last} is free; at most {} fits",
                                            p.index,
                                            human_bytes(new_range.bytes(sector_size)),
                                            human_bytes(max_size_bytes.unwrap_or(0))
                                        ),
                                    ));
                                } else if !alignment_crossing {
                                    resulting = Some(new_range);
                                    consumed = Some(SectorRange::new(range.last_lba + 1, new_last));
                                }
                                if request.flags.mounted {
                                    warnings.push(PlanIssue::new(
                                        "mounted-grow",
                                        "partition is mounted; online filesystem grow is filesystem-dependent and must be verified for this filesystem".into(),
                                    ));
                                }
                                if request.flags.system || request.flags.boot || p.bootable {
                                    warnings.push(PlanIssue::new(
                                        "system-or-boot-grow",
                                        "growing a system/boot partition: verify bootloader and firmware expectations afterwards".into(),
                                    ));
                                }
                            } else {
                                kind = PlanKind::ResizeShrink;
                                let floor =
                                    match (request.min_size_bytes, request.filesystem_used_bytes) {
                                        (None, None) => None,
                                        (a, b) => Some(a.unwrap_or(0).max(b.unwrap_or(0))),
                                    };
                                match floor {
                                    Some(0) => blockers.push(PlanIssue::new(
                                        "invalid-shrink-floor",
                                        "supplied shrink floor is 0; a positive filesystem minimum / used-bytes floor is required".into(),
                                    )),
                                    None => blockers.push(PlanIssue::new(
                                        "missing-shrink-floor",
                                        "shrink requires a caller-supplied minimum size or filesystem-used floor; the planner does not guess filesystem minimums".into(),
                                    )),
                                    Some(floor) => {
                                        min_size_bytes = Some(floor);
                                        if floor > range.bytes(sector_size) {
                                            warnings.push(PlanIssue::new(
                                                "floor-above-current",
                                                format!(
                                                    "supplied floor {} exceeds the current size {}; caller data looks inconsistent",
                                                    human_bytes(floor),
                                                    human_bytes(range.bytes(sector_size))
                                                ),
                                            ));
                                        }
                                        if new_range.bytes(sector_size) < floor {
                                            blockers.push(PlanIssue::new(
                                                "below-shrink-floor",
                                                format!(
                                                    "new size {} is below the supplied floor {} (filesystem minimum / bytes in use)",
                                                    human_bytes(new_range.bytes(sector_size)),
                                                    human_bytes(floor)
                                                ),
                                            ));
                                        } else if !alignment_crossing {
                                            resulting = Some(new_range);
                                            freed = Some(SectorRange::new(
                                                new_last + 1,
                                                range.last_lba,
                                            ));
                                        }
                                    }
                                }
                                if request.flags.mounted {
                                    blockers.push(PlanIssue::new(
                                        "mounted-shrink",
                                        format!(
                                            "partition #{} is mounted; most filesystems shrink offline only, unmount first",
                                            p.index
                                        ),
                                    ));
                                }
                                let canonical = canonical_partition_type(p);
                                if matches!(
                                    canonical.as_str(),
                                    "EFI System"
                                        | "BIOS Boot"
                                        | "Microsoft Reserved"
                                        | "Linux root (x86-64)"
                                        | "Linux home"
                                        | "Linux /var"
                                        | "Windows Recovery"
                                ) || request.flags.boot
                                    || p.bootable
                                {
                                    blockers.push(PlanIssue::new(
                                        "boot-partition-shrink",
                                        format!(
                                            "partition #{} is boot-critical ({}); shrinking it risks an unbootable machine",
                                            p.index, display_clean(&canonical)
                                        ),
                                    ));
                                }
                                if request.flags.system {
                                    warnings.push(PlanIssue::new(
                                        "system-shrink",
                                        "shrinking a system partition: do it from rescue media, not the running system".into(),
                                    ));
                                }
                                warnings.push(PlanIssue::new(
                                    "shrink-data-risk",
                                    "shrinking moves filesystem data; a power loss mid-shrink can destroy the filesystem".into(),
                                ));
                            }
                        }
                    }
                }
            }
            if let Some(new_range) = resulting {
                for entry in after.iter_mut() {
                    if entry.index == Some(p.index) {
                        entry.range = new_range;
                        if kind != PlanKind::NoChange {
                            entry.kind = PreviewKind::Resized;
                        }
                    }
                }
                if let Some(f) = freed {
                    after.push(PreviewRange {
                        index: None,
                        label: "freed by shrink".into(),
                        range: f,
                        kind: PreviewKind::Free,
                    });
                }
                sort_preview(&mut after);
            }
        }
    }

    let mut steps = vec![
        step(
            PlanStepKind::VerifyBackup,
            "Verify a current backup exists before resizing".into(),
        ),
        step(
            PlanStepKind::TypedConfirmation,
            format!(
                "Require the user to type the partition identifier (#{}) to confirm",
                request.index
            ),
        ),
    ];
    match kind {
        PlanKind::ResizeShrink => {
            if request.flags.mounted {
                steps.push(step(
                    PlanStepKind::Unmount,
                    format!("Unmount partition #{} before shrinking", request.index),
                ));
            }
            steps.push(step(
                PlanStepKind::CheckFilesystem,
                "Run a filesystem check; never shrink a dirty filesystem".into(),
            ));
            steps.push(step(
                PlanStepKind::ShrinkFilesystem,
                format!(
                    "Shrink the filesystem to at most {} first",
                    human_bytes(
                        resulting
                            .map(|r| r.bytes(sector_size))
                            .unwrap_or(request.new_size_bytes)
                    )
                ),
            ));
            steps.push(step(
                PlanStepKind::ResizePartitionEntry,
                "Then shrink the partition entry to match".into(),
            ));
        }
        PlanKind::ResizeGrow => {
            steps.push(step(
                PlanStepKind::ResizePartitionEntry,
                "Grow the partition entry into the following free gap first".into(),
            ));
            steps.push(step(
                PlanStepKind::RereadPartitionTable,
                "Ask the kernel to re-read the partition table".into(),
            ));
            steps.push(step(
                PlanStepKind::GrowFilesystem,
                format!(
                    "Grow the filesystem to fill {}",
                    human_bytes(
                        resulting
                            .map(|r| r.bytes(sector_size))
                            .unwrap_or(request.new_size_bytes)
                    )
                ),
            ));
            steps.push(step(
                PlanStepKind::CheckFilesystem,
                "Run a filesystem check after growing".into(),
            ));
        }
        _ => {}
    }
    if kind == PlanKind::ResizeShrink {
        steps.push(step(
            PlanStepKind::RereadPartitionTable,
            "Ask the kernel to re-read the partition table".into(),
        ));
    }
    steps.push(step(
        PlanStepKind::VerifyLayout,
        "Re-analyse the layout and confirm ranges, alignment and CRCs".into(),
    ));
    notes.push(
        "current size and filesystem state must be re-verified immediately before any future execution; this plan reflects the table as supplied"
            .into(),
    );

    finish_plan(
        kind,
        Some(request.index),
        blockers,
        warnings,
        notes,
        steps,
        before,
        after,
        resulting,
        freed,
        consumed,
        max_size_bytes,
        min_size_bytes,
        table_fingerprint(table, disk_size_bytes, sector_size),
    )
}

// ---------- table vs live disk cross-check ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MatchStatus {
    /// Number, size and start all agree.
    Matched,
    /// Size agrees but the live partition reports no start sector,
    /// so the start cannot be verified (common off Linux).
    MatchedStartUnknown,
    SizeMismatch,
    StartMismatch,
    SizeAndStartMismatch,
    /// In the table, absent from the live disk.
    MissingLive,
    /// On the live disk, absent from the table.
    MissingInTable,
    /// Live partition with no number; cannot be matched by number.
    UnnumberedLive,
    DuplicateTable,
    DuplicateLive,
    InvalidRange,
}

impl MatchStatus {
    pub fn label(self) -> &'static str {
        match self {
            MatchStatus::Matched => "matched",
            MatchStatus::MatchedStartUnknown => "matched (start unverified)",
            MatchStatus::SizeMismatch => "size mismatch",
            MatchStatus::StartMismatch => "start mismatch",
            MatchStatus::SizeAndStartMismatch => "size and start mismatch",
            MatchStatus::MissingLive => "in table, not on live disk",
            MatchStatus::MissingInTable => "on live disk, not in table",
            MatchStatus::UnnumberedLive => "live partition without a number",
            MatchStatus::DuplicateTable => "duplicate table index",
            MatchStatus::DuplicateLive => "duplicate live number",
            MatchStatus::InvalidRange => "invalid table range",
        }
    }
    pub fn is_mismatch(self) -> bool {
        matches!(
            self,
            MatchStatus::SizeMismatch
                | MatchStatus::StartMismatch
                | MatchStatus::SizeAndStartMismatch
                | MatchStatus::MissingLive
                | MatchStatus::MissingInTable
                | MatchStatus::UnnumberedLive
                | MatchStatus::DuplicateTable
                | MatchStatus::DuplicateLive
                | MatchStatus::InvalidRange
        )
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct CrossCheckEntry {
    /// Table index / live partition number, when either exists.
    pub index: Option<u32>,
    pub status: MatchStatus,
    pub table_range: Option<SectorRange>,
    pub table_size_bytes: Option<u64>,
    pub live_name: Option<String>,
    pub live_size_bytes: Option<u64>,
    /// Live start converted to this table's LBA units, when the
    /// live partition reported a start sector.
    pub live_first_lba: Option<u64>,
    pub messages: Vec<String>,
}

/// Manual Debug: derived Debug would print a hand-built live
/// name / messages verbatim, secret shapes included.
impl std::fmt::Debug for CrossCheckEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CrossCheckEntry")
            .field("index", &self.index)
            .field("status", &self.status)
            .field("table_range", &self.table_range)
            .field("table_size_bytes", &self.table_size_bytes)
            .field("live_name", &crate::debug_redacted_opt(&self.live_name))
            .field("live_size_bytes", &self.live_size_bytes)
            .field("live_first_lba", &self.live_first_lba)
            .field("messages", &crate::debug_redacted_list(&self.messages))
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct CrossCheckReport {
    pub entries: Vec<CrossCheckEntry>,
    pub matched: usize,
    pub start_unknown: usize,
    pub mismatched: usize,
    pub missing_live: usize,
    pub missing_in_table: usize,
    pub warnings: Vec<String>,
}

/// Manual Debug: derived Debug would print hand-built warning
/// strings (and, through the entries, live names/messages)
/// verbatim, secret shapes included. Entries keep their own
/// (redacting) Debug.
impl std::fmt::Debug for CrossCheckReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CrossCheckReport")
            .field("entries", &self.entries)
            .field("matched", &self.matched)
            .field("start_unknown", &self.start_unknown)
            .field("mismatched", &self.mismatched)
            .field("missing_live", &self.missing_live)
            .field("missing_in_table", &self.missing_in_table)
            .field("warnings", &crate::debug_redacted_list(&self.warnings))
            .finish()
    }
}

impl CrossCheckReport {
    /// True when nothing disagrees (unverified starts are reported
    /// separately and do not count as agreement or disagreement).
    pub fn is_consistent(&self) -> bool {
        // Structural warnings (duplicate numbers, invalid sector
        // size, beyond-disk ends) are inconsistencies too, not
        // decoration.
        self.start_unknown == 0
            && self.mismatched == 0
            && self.missing_live == 0
            && self.missing_in_table == 0
            && self.warnings.is_empty()
    }
    pub fn summary(&self) -> String {
        format!(
            "{} matched, {} matched with unverified start, {} mismatched, {} missing live, {} missing in table",
            self.matched,
            self.start_unknown,
            self.mismatched,
            self.missing_live,
            self.missing_in_table
        )
    }
}

/// Cross-check a parsed table against the live `Disk` snapshot,
/// matching by partition number. Live `start_sector` values are
/// in 512-byte sectors (the sysfs convention recorded on
/// `Partition`), so they are converted into `sector_size` LBAs;
/// a start that does not land on an LBA boundary is reported as
/// a mismatch rather than rounded into agreement.
pub fn cross_check_table_vs_disk(
    table: &PartitionTable,
    disk: &Disk,
    sector_size: u64,
) -> CrossCheckReport {
    let mut entries: Vec<CrossCheckEntry> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
    // The cap bounds the work, not just the report: past it the
    // comparison is incomplete (and inconsistent), and only the
    // capped prefix is inspected — a hostile snapshot must not
    // mint quadratic matching or unbounded entries.
    let table_parts = &table.partitions[..table.partitions.len().min(MAX_PLANNED_PARTITIONS)];
    let live_parts = &disk.partitions[..disk.partitions.len().min(MAX_PLANNED_PARTITIONS)];
    if table.partitions.len() > MAX_PLANNED_PARTITIONS
        || disk.partitions.len() > MAX_PLANNED_PARTITIONS
    {
        warnings.push(
            "partition count exceeds the 4096 cross-check cap; comparison is incomplete".into(),
        );
    }
    // An untrusted table cannot cross-check as consistent:
    // parser warnings, CRC failure/unverified, hybrid/unknown
    // kind, unknown disk size and index 0 are inconsistencies,
    // not decoration.
    for w in table.warnings.iter().take(16) {
        warnings.push(format!("table warning: {}", display_clean(w)));
    }
    if table.header_crc_ok == Some(false) || table.entries_crc_ok == Some(false) {
        warnings.push("table CRC check failed; table is untrusted".into());
    }
    let kind = TableKind::from_table_kind(table.kind);
    match kind {
        TableKind::Gpt | TableKind::Hybrid => {
            if table.header_crc_ok != Some(true) || table.entries_crc_ok != Some(true) {
                warnings.push(
                    "GPT header/entries CRC not verified; cross-check cannot prove consistency"
                        .into(),
                );
            }
        }
        TableKind::Unknown => warnings.push(format!(
            "unrecognised table kind {:?}; cross-check cannot prove consistency",
            display_clean(table.kind)
        )),
        TableKind::Mbr => {}
    }
    if table.kind == "hybrid" {
        warnings.push("hybrid MBR/GPT table; cross-check cannot prove consistency".into());
    }
    if disk.size_bytes == 0 {
        warnings.push("live disk size is unknown (0); beyond-disk checks cannot pass".into());
    }
    if table_parts.iter().any(|p| p.index == 0) || live_parts.iter().any(|p| p.number == Some(0)) {
        warnings.push("partition index 0 is invalid".into());
    }
    let sector_valid = sector_size_valid(sector_size);
    if !sector_valid {
        warnings.push(format!(
            "sector size {sector_size} is invalid; comparisons cannot be trusted"
        ));
    } else if disk.size_bytes > 0 && disk.size_bytes % sector_size != 0 {
        warnings.push(format!(
            "live disk size {} is not a multiple of the {sector_size}-byte sector size; geometry is not bound",
            disk.size_bytes
        ));
    }
    // Structural identity/layout defects are inconsistencies even
    // when every live partition matches by number/size/start: an
    // overlapping or reserved-space layout, a malformed raw type
    // or a duplicated PARTLABEL is not a consistent table.
    for issue in identity_blockers(table, kind, table_parts) {
        warnings.push(issue.message);
    }
    if kind.is_gpt_family() {
        let disk_sectors = if sector_valid {
            disk.size_bytes / sector_size
        } else {
            0
        };
        for issue in gpt_geometry_issues(table, disk_sectors, sector_size)
            .into_iter()
            .take(8)
        {
            warnings.push(format!("GPT geometry inconsistent: {issue}"));
        }
    }
    if sector_valid && disk.size_bytes > 0 {
        let analysis = analyze_layout(table, disk.size_bytes, sector_size);
        if analysis.overlap_count > 0 {
            warnings.push(format!(
                "table layout has {} overlapping partition pair(s)",
                analysis.overlap_count
            ));
        }
        if !analysis.out_of_bounds.is_empty() {
            warnings.push(format!(
                "{} table partition(s) lie outside the disk/usable range, first: {}",
                analysis.out_of_bounds.len(),
                analysis.out_of_bounds[0].message
            ));
        }
        if table_parts.iter().any(|p| is_extended_container(p)) {
            warnings.push(
                "MBR extended container present; logical partitions are not modelled and cross-check cannot prove consistency"
                    .into(),
            );
        }
    }
    // A live partition naming a different parent disk, or two
    // live partitions sharing one device name, is a wrong-target
    // ambiguity however well the numbers match.
    {
        let mut live_names: BTreeSet<&str> = BTreeSet::new();
        let mut warned_names: BTreeSet<&str> = BTreeSet::new();
        for p in live_parts {
            if !p.parent.is_empty() && p.parent != disk.name {
                warnings.push(format!(
                    "live partition {} names parent {} but was reported on disk {}; matching is ambiguous",
                    display_clean(&p.name),
                    display_clean(&p.parent),
                    display_clean(&disk.name)
                ));
            }
            if !p.name.is_empty()
                && !live_names.insert(p.name.as_str())
                && warned_names.insert(p.name.as_str())
            {
                warnings.push(format!(
                    "live disk reports partition name {} more than once",
                    display_clean(&p.name)
                ));
            }
        }
    }
    // Duplicate numbers on either side make matching ambiguous
    // and the report inconsistent.
    {
        let mut seen: BTreeSet<u32> = BTreeSet::new();
        let mut warned: BTreeSet<u32> = BTreeSet::new();
        for p in live_parts {
            if let Some(n) = p.number {
                if !seen.insert(n) && warned.insert(n) {
                    warnings.push(format!(
                        "live disk reports partition number {n} more than once"
                    ));
                }
            }
        }
        let mut seen: BTreeSet<u32> = BTreeSet::new();
        let mut warned: BTreeSet<u32> = BTreeSet::new();
        for tp in table_parts {
            if !seen.insert(tp.index) && warned.insert(tp.index) {
                warnings.push(format!(
                    "table reports partition index #{} more than once",
                    tp.index
                ));
            }
        }
    }

    // First live partition per number (duplicates already warned
    // and reported separately); map lookup keeps matching linearithmic
    // instead of rescanning the live list per table entry.
    let mut live_by_number: BTreeMap<u32, &crate::Partition> = BTreeMap::new();
    for p in live_parts {
        if let Some(n) = p.number {
            live_by_number.entry(n).or_insert(p);
        }
    }
    let table_indices: BTreeSet<u32> = table_parts.iter().map(|tp| tp.index).collect();
    let mut seen_table: BTreeSet<u32> = BTreeSet::new();
    for tp in table_parts {
        let range = SectorRange::new(tp.first_lba, tp.last_lba);
        let table_size: Option<u64> = if range.is_valid() && sector_valid {
            range.sectors().checked_mul(sector_size)
        } else {
            None
        };
        if !seen_table.insert(tp.index) {
            entries.push(CrossCheckEntry {
                index: Some(tp.index),
                status: MatchStatus::DuplicateTable,
                table_range: Some(range),
                table_size_bytes: table_size,
                live_name: None,
                live_size_bytes: None,
                live_first_lba: None,
                messages: vec![format!(
                    "table partition index #{} is duplicated; matching is ambiguous",
                    tp.index
                )],
            });
            continue;
        }
        if !range.is_valid() {
            warnings.push(format!(
                "table partition #{} has invalid range {range}",
                tp.index
            ));
            entries.push(CrossCheckEntry {
                index: Some(tp.index),
                status: MatchStatus::InvalidRange,
                table_range: Some(range),
                table_size_bytes: None,
                live_name: None,
                live_size_bytes: None,
                live_first_lba: None,
                messages: vec![format!(
                    "table partition #{} range {range} is invalid",
                    tp.index
                )],
            });
            continue;
        }
        let live = live_by_number.get(&tp.index).copied();
        match live {
            None => entries.push(CrossCheckEntry {
                index: Some(tp.index),
                status: MatchStatus::MissingLive,
                table_range: Some(range),
                table_size_bytes: table_size,
                live_name: None,
                live_size_bytes: None,
                live_first_lba: None,
                messages: vec![format!(
                    "table partition #{} ({}) has no live counterpart on {}",
                    tp.index,
                    display_clean(&tp.type_name),
                    display_clean(&disk.name)
                )],
            }),
            Some(p) => {
                let mut messages = Vec::new();
                let size_ok = table_size == Some(p.size_bytes);
                if !size_ok {
                    messages.push(format!(
                        "partition #{} size differs: table {} vs live {} ({})",
                        tp.index,
                        table_size
                            .map(human_bytes)
                            .unwrap_or_else(|| "overflow/invalid".into()),
                        human_bytes(p.size_bytes),
                        display_clean(&p.name)
                    ));
                }
                let (live_first_lba, start_state) = match p.start_sector {
                    None => {
                        messages.push(format!(
                            "live partition {} reports no start sector; start unverified",
                            display_clean(&p.name)
                        ));
                        (None, None)
                    }
                    Some(start512) => match start512.checked_mul(512).filter(|_| sector_valid) {
                        Some(start_bytes) if start_bytes % sector_size == 0 => {
                            let lba = start_bytes / sector_size;
                            let ok = lba == tp.first_lba;
                            if !ok {
                                messages.push(format!(
                                        "partition #{} start differs: table LBA {} vs live LBA {lba} ({})",
                                        tp.index, tp.first_lba, display_clean(&p.name)
                                    ));
                            }
                            (Some(lba), Some(ok))
                        }
                        _ => {
                            messages.push(format!(
                                    "live start of {} (512-byte sector {start512}) does not land on a {sector_size}-byte LBA boundary or overflows",
                                    display_clean(&p.name)
                                ));
                            (None, Some(false))
                        }
                    },
                };
                let status = match (size_ok, start_state) {
                    (true, Some(true)) => MatchStatus::Matched,
                    (true, None) => MatchStatus::MatchedStartUnknown,
                    (true, Some(false)) => MatchStatus::StartMismatch,
                    (false, Some(true)) | (false, None) => MatchStatus::SizeMismatch,
                    (false, Some(false)) => MatchStatus::SizeAndStartMismatch,
                };
                entries.push(CrossCheckEntry {
                    index: Some(tp.index),
                    status,
                    table_range: Some(range),
                    table_size_bytes: table_size,
                    live_name: Some(display_clean(&p.name)),
                    live_size_bytes: Some(p.size_bytes),
                    live_first_lba,
                    messages,
                });
            }
        }
    }

    let mut seen_live: BTreeSet<u32> = BTreeSet::new();
    for p in live_parts {
        match p.number {
            None => entries.push(CrossCheckEntry {
                index: None,
                status: MatchStatus::UnnumberedLive,
                table_range: None,
                table_size_bytes: None,
                live_name: Some(display_clean(&p.name)),
                live_size_bytes: Some(p.size_bytes),
                live_first_lba: None,
                messages: vec![format!(
                    "live partition {} has no number and cannot be matched to the table",
                    display_clean(&p.name)
                )],
            }),
            Some(n) if !seen_live.insert(n) => entries.push(CrossCheckEntry {
                index: Some(n),
                status: MatchStatus::DuplicateLive,
                table_range: None,
                table_size_bytes: None,
                live_name: Some(display_clean(&p.name)),
                live_size_bytes: Some(p.size_bytes),
                live_first_lba: None,
                messages: vec![format!(
                    "live partition {} duplicates number #{n}; matching is ambiguous",
                    display_clean(&p.name)
                )],
            }),
            Some(n) if !table_indices.contains(&n) => {
                entries.push(CrossCheckEntry {
                    index: Some(n),
                    status: MatchStatus::MissingInTable,
                    table_range: None,
                    table_size_bytes: None,
                    live_name: Some(display_clean(&p.name)),
                    live_size_bytes: Some(p.size_bytes),
                    // A start off the LBA boundary has no LBA;
                    // flooring it would invent a position.
                    live_first_lba: p.start_sector.and_then(|st| {
                        st.checked_mul(512)
                            .filter(|b| sector_valid && b % sector_size == 0)
                            .map(|b| b / sector_size)
                    }),
                    messages: vec![format!(
                        "live partition {} (#{n}) is not in the table; the table may be stale or from another disk",
                        display_clean(&p.name)
                    )],
                })
            }
            _ => {}
        }
    }

    // Beyond-disk ends, with checked arithmetic (overflow is
    // beyond any disk).
    for tp in table_parts {
        if !SectorRange::new(tp.first_lba, tp.last_lba).is_valid() {
            continue;
        }
        let end_bytes = if sector_valid {
            tp.last_lba
                .checked_add(1)
                .and_then(|end| end.checked_mul(sector_size))
        } else {
            None
        };
        match end_bytes {
            None if sector_valid => warnings.push(format!(
                "table partition #{} end overflows byte arithmetic; it extends beyond any disk",
                tp.index
            )),
            Some(end) if disk.size_bytes > 0 && end > disk.size_bytes => warnings.push(format!(
                "table partition #{} ends at {} but live disk {} is {}",
                tp.index,
                human_bytes(end),
                display_clean(&disk.name),
                human_bytes(disk.size_bytes)
            )),
            _ => {}
        }
    }
    if disk.size_bytes > 0 {
        for p in live_parts {
            if let Some(start512) = p.start_sector {
                let end = start512
                    .checked_mul(512)
                    .and_then(|b| b.checked_add(p.size_bytes));
                match end {
                    None => warnings.push(format!(
                        "live partition {} end overflows byte arithmetic",
                        display_clean(&p.name)
                    )),
                    Some(end) if end > disk.size_bytes => warnings.push(format!(
                        "live partition {} ends at {} but disk {} is {}",
                        display_clean(&p.name),
                        human_bytes(end),
                        display_clean(&disk.name),
                        human_bytes(disk.size_bytes)
                    )),
                    _ => {}
                }
            }
        }
    }
    if warnings.len() > MAX_REPORTED_OVERLAPS {
        let total = warnings.len();
        warnings.truncate(MAX_REPORTED_OVERLAPS);
        warnings.push(format!(
            "cross-check warning report truncated: {total} warning(s) in total"
        ));
    }

    let count = |s: MatchStatus| entries.iter().filter(|e| e.status == s).count();
    CrossCheckReport {
        matched: count(MatchStatus::Matched),
        start_unknown: count(MatchStatus::MatchedStartUnknown),
        mismatched: entries.iter().filter(|e| e.status.is_mismatch()).count()
            - count(MatchStatus::MissingLive)
            - count(MatchStatus::MissingInTable),
        missing_live: count(MatchStatus::MissingLive),
        missing_in_table: count(MatchStatus::MissingInTable),
        entries,
        warnings,
    }
}

/// Convenience: table partition lookup by index (re-exported shape
/// so callers do not need to reach into `table` for planning).
pub fn table_partition<'a>(table: &'a PartitionTable, index: u32) -> Option<&'a TablePartition> {
    let mut hits = table.partitions.iter().filter(|p| p.index == index);
    match (hits.next(), hits.next()) {
        (Some(p), None) => Some(p),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DiskKind, Health, Partition};

    const MIB: u64 = 1024 * 1024;
    // 100 MiB disk at 512-byte sectors = 204_800 sectors.
    // GPT usable (128 entries): 34 ..= 204_766.
    const DISK: u64 = 100 * MIB;
    const SECTOR: u64 = 512;

    fn tp(index: u32, first: u64, last: u64, type_name: &str) -> TablePartition {
        let raw_type = match type_name {
            "EFI System" => "C12A7328-F81F-11D2-BA4B-00A0C93EC93B",
            "Linux filesystem" => "0FC63DAF-8483-4772-8E79-3D69D8477DE4",
            "Linux swap" => "0657FD6D-A4AB-43C4-84E5-0933C84B4F4F",
            "Microsoft Reserved" => "E3C9E316-0B5C-4DB8-817D-F92DF00215AE",
            "BIOS Boot" => "21686148-6449-6E6F-744E-656564454649",
            "Linux" => "0x83",
            "NTFS/exFAT" => "0x07",
            "Extended (logical container)" => "0x05",
            _ => "",
        };
        TablePartition {
            index,
            type_name: type_name.into(),
            raw_type: raw_type.into(),
            attributes: 0,
            first_lba: first,
            last_lba: last,
            name: String::new(),
            // GPT entries carry a PARTUUID; MBR entries (0x.. raw
            // type) legitimately carry none. Missing identity is
            // a planner blocker, so clean fixtures state theirs.
            unique_guid: (!raw_type.starts_with("0x"))
                .then(|| format!("{index:08x}-1234-1234-1234-1234567890ab")),
            bootable: false,
        }
    }
    fn geom(entry_count: u32, first: u64, last: u64, alternate: u64) -> Option<GptGeometry> {
        Some(GptGeometry {
            entry_count,
            entry_size: 128,
            entries_lba: 2,
            first_usable_lba: first,
            last_usable_lba: last,
            alternate_lba: alternate,
        })
    }
    fn table(kind: &'static str, partitions: Vec<TablePartition>) -> PartitionTable {
        // A clean GPT fixture carries verified CRCs, as the real
        // parser reports for an intact table; unverified CRC is
        // now a planner blocker (tested separately).
        let crc = if kind == "MBR" { None } else { Some(true) };
        PartitionTable {
            kind,
            // Clean fixtures carry a disk identity, as the parser
            // reports for an initialised disk.
            disk_guid: Some(if kind == "MBR" {
                "mbr-signature-1234abcd".into()
            } else {
                "12345678-1234-1234-1234-1234567890ab".into()
            }),
            // Geometry matching the 100 MiB / 512-byte fixture disk.
            gpt_geometry: if matches!(kind, "GPT" | "hybrid") {
                geom(128, 34, 204_766, 204_799)
            } else {
                None
            },
            partitions,
            header_crc_ok: crc,
            entries_crc_ok: crc,
            warnings: Vec::new(),
        }
    }
    /// p1: 2048..=43007 (20 MiB), p2: 61440..=102399 (20 MiB).
    /// Gaps: head 34..=2047, middle 43008..=61439 (9 MiB),
    /// tail 102400..=204766.
    fn gpt_two() -> PartitionTable {
        table(
            "GPT",
            vec![
                tp(1, 2048, 43007, "EFI System"),
                tp(2, 61440, 102399, "Linux filesystem"),
            ],
        )
    }

    #[test]
    fn geometry_helpers_overflow_safe() {
        assert_eq!(align_up(0, 2048), Some(0));
        assert_eq!(align_up(2049, 2048), Some(4096));
        assert_eq!(align_up(u64::MAX, 2048), None);
        assert_eq!(align_up(5, 0), None);
        assert_eq!(align_down(4095, 2048), Some(2048));
        assert_eq!(align_down(5, 0), None);
        assert_eq!(sectors_for_bytes(1, 512), Some(1));
        assert_eq!(sectors_for_bytes(512, 512), Some(1));
        assert_eq!(sectors_for_bytes(513, 512), Some(2));
        assert_eq!(sectors_for_bytes(u64::MAX, 512), None);
        assert_eq!(sectors_for_bytes(10, 0), None);
        assert_eq!(bytes_for_sectors(u64::MAX, 512), u64::MAX);
        assert_eq!(alignment_sectors(512, MIB), 2048);
        assert_eq!(alignment_sectors(4096, MIB), 256);
        assert_eq!(alignment_sectors(0, MIB), 1);
        let r = SectorRange::new(10, 5);
        assert!(!r.is_valid() && r.sectors() == 0 && !r.overlaps(&SectorRange::new(0, 100)));
        let big = SectorRange::new(0, u64::MAX);
        assert_eq!(big.sectors(), u64::MAX);
        assert_eq!(big.end_exclusive(), None);
        assert!(SectorRange::new(0, 9).is_adjacent_to(&SectorRange::new(10, 20)));
        assert_eq!(
            SectorRange::new(0, 10).intersection(&SectorRange::new(5, 20)),
            Some(SectorRange::new(5, 10))
        );
    }

    #[test]
    fn gpt_layout_gaps_reserved_and_fragmentation() {
        let a = analyze_layout(&gpt_two(), DISK, SECTOR);
        assert!(a.geometry_valid);
        assert_eq!(a.disk_sectors, 204_800);
        assert_eq!(a.usable, Some(SectorRange::new(34, 204_766)));
        // protective MBR, header, entries, backup entries, backup header
        assert_eq!(a.reserved.len(), 5);
        assert_eq!(a.reserved[0].range, SectorRange::new(0, 0));
        assert_eq!(a.reserved[2].range, SectorRange::new(2, 33));
        assert_eq!(a.reserved[3].range, SectorRange::new(204_767, 204_798));
        assert_eq!(a.reserved[4].range, SectorRange::new(204_799, 204_799));
        assert_eq!(a.gaps.len(), 3);
        assert_eq!(a.gaps[0].position, GapPosition::Head);
        assert_eq!(a.gaps[0].range, SectorRange::new(34, 2047));
        assert_eq!(a.gaps[0].following_index, Some(1));
        assert_eq!(a.gaps[1].position, GapPosition::Middle);
        assert_eq!(a.gaps[1].range, SectorRange::new(43_008, 61_439));
        assert_eq!(a.gaps[1].preceding_index, Some(1));
        assert_eq!(a.gaps[1].following_index, Some(2));
        assert_eq!(a.gaps[2].position, GapPosition::Tail);
        assert_eq!(a.largest_gap.as_ref().unwrap().range, a.gaps[2].range);
        assert_eq!(a.partition_sectors, 2 * 40_960);
        assert_eq!(a.used_within_usable_sectors, 2 * 40_960);
        assert_eq!(a.free_sectors, a.usable.unwrap().sectors() - 2 * 40_960);
        assert_eq!(a.fragmentation.gap_count, 3);
        assert_eq!(a.fragmentation.small_gap_count, 1); // head gap < 1 MiB
        assert!(a.overlaps.is_empty() && a.out_of_bounds.is_empty());
        assert!(a.alignment_issues.is_empty());
        assert_eq!(a.limits.max_partitions, Some(128));
        assert_eq!(a.limits.slots_remaining, Some(126));
        assert!(a.summary().contains("GPT"));
    }

    #[test]
    fn empty_gpt_and_mbr_layouts() {
        let a = analyze_layout(&table("GPT", vec![]), DISK, SECTOR);
        assert_eq!(a.gaps.len(), 1);
        assert_eq!(a.gaps[0].position, GapPosition::WholeUsable);
        assert_eq!(a.fragmentation.label(), "low fragmentation");
        let a = analyze_layout(&table("MBR", vec![]), DISK, SECTOR);
        assert_eq!(a.usable, Some(SectorRange::new(1, 204_799)));
        assert_eq!(a.reserved.len(), 1);
        assert_eq!(a.limits.max_partitions, Some(4));
        assert_eq!(a.limits.max_addressable_sectors, Some(1 << 32));
        assert!(!a.limits.disk_exceeds_limit);
    }

    #[test]
    fn gpt_4k_sectors_reserved_math() {
        // 100 MiB at 4096-byte sectors = 25_600 sectors; entry array
        // is 16 KiB = 4 sectors, so usable is 6 ..= 25_594.
        let mut t = table("GPT", vec![]);
        t.gpt_geometry = geom(128, 6, 25_594, 25_599);
        let a = analyze_layout(&t, DISK, 4096);
        assert_eq!(a.usable, Some(SectorRange::new(6, 25_594)));
        assert_eq!(a.alignment_sectors, 256);
        assert_eq!(a.reserved[2].range, SectorRange::new(2, 5));
    }

    #[test]
    fn overlaps_nested_and_adjacent() {
        let t = table(
            "GPT",
            vec![
                tp(1, 2048, 20_479, "Linux filesystem"),
                tp(2, 4096, 8191, "Linux filesystem"), // nested in #1
                tp(3, 20_480, 40_959, "Linux filesystem"), // adjacent, fine
                tp(4, 40_000, 60_000, "Linux filesystem"), // overlaps #3
            ],
        );
        let a = analyze_layout(&t, DISK, SECTOR);
        assert_eq!(a.overlaps.len(), 2);
        assert_eq!((a.overlaps[0].a_index, a.overlaps[0].b_index), (1, 2));
        assert_eq!(a.overlaps[0].range, SectorRange::new(4096, 8191));
        assert_eq!((a.overlaps[1].a_index, a.overlaps[1].b_index), (3, 4));
        assert!(a.warnings.iter().any(|w| w.contains("overlap")));
        // Merged coverage counts overlapped sectors once.
        assert!(a.used_within_usable_sectors < a.partition_sectors);
    }

    #[test]
    fn out_of_bounds_reserved_beyond_and_invalid() {
        let t = table(
            "GPT",
            vec![
                tp(1, 10, 2047, "Linux filesystem"),         // inside GPT head
                tp(2, 200_000, 300_000, "Linux filesystem"), // past disk end
                tp(3, 5000, 4000, "Linux filesystem"),       // invalid range
            ],
        );
        let a = analyze_layout(&t, DISK, SECTOR);
        assert_eq!(a.invalid.len(), 1);
        assert_eq!(a.out_of_bounds.len(), 2);
        assert_eq!(a.out_of_bounds[0].kind, OutOfBoundsKind::OutsideUsable);
        assert_eq!(a.out_of_bounds[1].kind, OutOfBoundsKind::BeyondDisk);
        // Clipped: #1 contributes 34..=2047, #2 contributes up to usable end.
        assert_eq!(a.used[0].clipped_range, Some(SectorRange::new(34, 2047)));
    }

    #[test]
    fn alignment_report() {
        let t = table(
            "GPT",
            vec![
                tp(1, 2048, 43007, "Linux filesystem"),
                tp(2, 43_100, 80_000, "Linux filesystem"),
            ],
        );
        let a = analyze_layout(&t, DISK, SECTOR);
        assert_eq!(a.alignment_issues.len(), 1);
        let issue = &a.alignment_issues[0];
        assert_eq!(issue.index, 2);
        assert_eq!(issue.offset_sectors, 43_100 % 2048);
        assert_eq!(issue.suggested_first_lba, Some(45_056));
    }

    #[test]
    fn mbr_limits_beyond_2tib_and_full_slots() {
        let three_tib = 3 * 1024 * 1024 * MIB;
        let t = table(
            "MBR",
            vec![
                tp(1, 2048, 100_000, "Linux"),
                tp(2, 102_400, 200_000, "Linux"),
                tp(3, 204_800, 300_000, "Linux"),
                tp(4, 307_200, 400_000, "Linux"),
            ],
        );
        let a = analyze_layout(&t, three_tib, SECTOR);
        assert!(a.limits.disk_exceeds_limit);
        assert_eq!(a.usable.unwrap().last_lba, (1u64 << 32) - 1);
        assert_eq!(a.limits.slots_remaining, Some(0));
        assert!(a.warnings.iter().any(|w| w.contains("MBR addresses")));
        // Creating a fifth primary is blocked on slots.
        let gap = a.largest_gap.clone().unwrap().range;
        let plan = plan_create(
            &t,
            three_tib,
            SECTOR,
            &CreateRequest::new(gap, 10 * MIB, "Linux"),
        );
        assert!(!plan.feasible && plan.has_blocker("no-free-slot"));
        assert_eq!(plan.target_index, None);
    }

    #[test]
    fn tiny_and_invalid_geometry() {
        // 16 KiB disk cannot hold GPT structures.
        let a = analyze_layout(&gpt_two(), 16 * 1024, SECTOR);
        assert_eq!(a.usable, None);
        assert!(a.warnings.iter().any(|w| w.contains("too small")));
        let a = analyze_layout(&gpt_two(), DISK, 1000);
        assert!(!a.geometry_valid && a.usable.is_none() && a.gaps.is_empty());
        let a = analyze_layout(&gpt_two(), 0, SECTOR);
        assert!(!a.geometry_valid);
        // Disk size not a sector multiple.
        let a = analyze_layout(&table("MBR", vec![]), DISK + 100, SECTOR);
        assert!(a.warnings.iter().any(|w| w.contains("trailing")));
        // Unknown kind: no reserved model, honest warning.
        let a = analyze_layout(&table("weird", vec![]), DISK, SECTOR);
        assert_eq!(a.usable, Some(SectorRange::new(0, 204_799)));
        assert!(a.warnings.iter().any(|w| w.contains("unrecognised")));
        // Hybrid warning.
        let a = analyze_layout(&table("hybrid", vec![]), DISK, SECTOR);
        assert!(a.warnings.iter().any(|w| w.contains("hybrid")));
    }

    #[test]
    fn create_in_middle_gap_aligned() {
        let t = gpt_two();
        let gap = SectorRange::new(43_008, 61_439);
        let mut req = CreateRequest::new(gap, 8 * MIB, "Linux filesystem");
        req.name = "data".into();
        req.filesystem = Some("ext4".into());
        let plan = plan_create(&t, DISK, SECTOR, &req);
        assert!(plan.feasible, "{}", plan.summary());
        assert!(!plan.execution_enabled);
        assert_eq!(plan.target_index, Some(3));
        assert_eq!(
            plan.resulting_range,
            Some(SectorRange::new(43_008, 43_008 + 16_384 - 1))
        );
        assert_eq!(plan.max_size_bytes, Some(9 * MIB));
        assert!(plan.after.iter().any(|p| p.kind == PreviewKind::New));
        let kinds: Vec<PlanStepKind> = plan.steps.iter().map(|s| s.kind).collect();
        assert_eq!(kinds[0], PlanStepKind::VerifyBackup);
        assert!(kinds.contains(&PlanStepKind::WritePartitionEntry));
        assert!(kinds.contains(&PlanStepKind::CreateFilesystem));
        assert_eq!(plan.steps[0].order, 1);
        assert!(plan.notes.iter().any(|n| n.contains("planning only")));
    }

    #[test]
    fn create_blockers_fit_gap_type_name() {
        let t = gpt_two();
        let gap = SectorRange::new(43_008, 61_439); // 9 MiB
        let plan = plan_create(
            &t,
            DISK,
            SECTOR,
            &CreateRequest::new(gap, 10 * MIB, "Linux filesystem"),
        );
        assert!(plan.has_blocker("gap-too-small"));
        assert_eq!(plan.resulting_range, None);
        assert_eq!(plan.max_size_bytes, Some(9 * MIB));
        // Gap overlapping an existing partition.
        let plan = plan_create(
            &t,
            DISK,
            SECTOR,
            &CreateRequest::new(SectorRange::new(2048, 61_439), MIB, "Linux filesystem"),
        );
        assert!(plan.has_blocker("gap-not-free"));
        // Gap inside reserved head structures.
        let plan = plan_create(
            &t,
            DISK,
            SECTOR,
            &CreateRequest::new(SectorRange::new(0, 33), MIB, "Linux filesystem"),
        );
        assert!(plan.has_blocker("gap-not-free"));
        // Type checks.
        for (ty, code) in [
            ("", "missing-type"),
            ("GPT protective", "reserved-type"),
            ("Linux", "type-kind-mismatch"),
            ("Banana", "unknown-type"),
        ] {
            let plan = plan_create(&t, DISK, SECTOR, &CreateRequest::new(gap, MIB, ty));
            assert!(plan.has_blocker(code), "{ty}: {}", plan.summary());
        }
        // Custom GUID type is allowed with a warning.
        let plan = plan_create(
            &t,
            DISK,
            SECTOR,
            &CreateRequest::new(gap, MIB, "12345678-1234-1234-1234-1234567890AB"),
        );
        assert!(plan.feasible && plan.has_warning("custom-type-guid"));
        // Over-long GPT name, zero size, read-only disk.
        let mut req = CreateRequest::new(gap, MIB, "Linux filesystem");
        req.name = "x".repeat(37);
        assert!(plan_create(&t, DISK, SECTOR, &req).has_blocker("name-too-long"));
        let plan = plan_create(
            &t,
            DISK,
            SECTOR,
            &CreateRequest::new(gap, 0, "Linux filesystem"),
        );
        assert!(plan.has_blocker("zero-size"));
        let mut req = CreateRequest::new(gap, MIB, "Linux filesystem");
        req.disk_read_only = true;
        assert!(plan_create(&t, DISK, SECTOR, &req).has_blocker("disk-read-only"));
        // Overflow size does not panic or wrap into fitting.
        let plan = plan_create(
            &t,
            DISK,
            SECTOR,
            &CreateRequest::new(gap, u64::MAX, "Linux filesystem"),
        );
        assert!(!plan.feasible);
    }

    #[test]
    fn create_unaligned_gap_and_rounding() {
        let t = gpt_two();
        // Sub-range of the middle gap starting off-alignment.
        let gap = SectorRange::new(43_100, 61_439);
        let plan = plan_create(
            &t,
            DISK,
            SECTOR,
            &CreateRequest::new(gap, 4 * MIB, "Linux filesystem"),
        );
        assert!(plan.feasible, "{}", plan.summary());
        assert_eq!(plan.resulting_range.unwrap().first_lba, 45_056);
        // Non-MiB size rounds up with a warning.
        let plan = plan_create(
            &t,
            DISK,
            SECTOR,
            &CreateRequest::new(
                SectorRange::new(43_008, 61_439),
                4 * MIB + 512,
                "Linux filesystem",
            ),
        );
        assert!(plan.has_warning("size-rounded-up"));
        assert_eq!(plan.resulting_range.unwrap().bytes(SECTOR), 5 * MIB);
        // align=false keeps the exact start and warns.
        let mut req = CreateRequest::new(gap, 4 * MIB, "Linux filesystem");
        req.align = false;
        let plan = plan_create(&t, DISK, SECTOR, &req);
        assert!(plan.feasible && plan.has_warning("unaligned-start"));
        assert_eq!(plan.resulting_range.unwrap().first_lba, 43_100);
    }

    #[test]
    fn create_mbr_type_rules_and_index_reuse() {
        let t = table(
            "MBR",
            vec![
                tp(1, 2048, 43_007, "Linux"),
                tp(3, 61_440, 102_399, "NTFS/exFAT"),
            ],
        );
        let gap = SectorRange::new(43_008, 61_439);
        let mut req = CreateRequest::new(gap, 8 * MIB, "Linux");
        req.name = "ignored".into();
        let plan = plan_create(&t, DISK, SECTOR, &req);
        assert!(plan.feasible, "{}", plan.summary());
        assert_eq!(plan.target_index, Some(2)); // smallest free slot
        assert!(plan.has_warning("name-ignored-on-mbr"));
        let plan = plan_create(
            &t,
            DISK,
            SECTOR,
            &CreateRequest::new(gap, 8 * MIB, "BIOS Boot"),
        );
        assert!(plan.has_blocker("type-kind-mismatch"));
    }

    #[test]
    fn create_blocked_by_crc_and_existing_overlap() {
        let mut t = gpt_two();
        t.entries_crc_ok = Some(false);
        let plan = plan_create(
            &t,
            DISK,
            SECTOR,
            &CreateRequest::new(SectorRange::new(43_008, 61_439), MIB, "Linux filesystem"),
        );
        assert!(plan.has_blocker("table-crc-mismatch"));
        let t = table(
            "GPT",
            vec![
                tp(1, 2048, 60_000, "Linux filesystem"),
                tp(2, 40_000, 102_399, "Linux filesystem"),
            ],
        );
        let a = analyze_layout(&t, DISK, SECTOR);
        let gap = a.largest_gap.unwrap().range;
        let plan = plan_create(
            &t,
            DISK,
            SECTOR,
            &CreateRequest::new(gap, MIB, "Linux filesystem"),
        );
        assert!(plan.has_blocker("existing-overlap"));
    }

    #[test]
    fn duplicate_index_blocks_delete_and_resize() {
        let t = table(
            "GPT",
            vec![
                tp(1, 2048, 43_007, "Linux filesystem"),
                tp(1, 45_056, 86_015, "Linux filesystem"),
            ],
        );
        let del = plan_delete(&t, DISK, SECTOR, &DeleteRequest::new(1));
        assert!(!del.feasible && del.has_blocker("ambiguous-partition-index"));
        let res = plan_resize(&t, DISK, SECTOR, &ResizeRequest::new(1, 10 * MIB));
        assert!(!res.feasible && res.has_blocker("ambiguous-partition-index"));
    }
    #[test]
    fn delete_feasible_merges_adjacent_gaps() {
        let t = gpt_two();
        let plan = plan_delete(&t, DISK, SECTOR, &DeleteRequest::new(2));
        assert!(plan.feasible, "{}", plan.summary());
        assert!(plan.has_warning("data-loss"));
        // Middle gap + p2 + tail gap merge into one free range.
        assert_eq!(plan.freed_range, Some(SectorRange::new(43_008, 204_766)));
        assert_eq!(plan.after.len(), 2); // p1 + free
        assert!(plan
            .steps
            .iter()
            .any(|s| s.kind == PlanStepKind::DeletePartitionEntry && s.destructive));
    }

    #[test]
    fn delete_blockers() {
        let t = gpt_two();
        // EFI System by type.
        let plan = plan_delete(&t, DISK, SECTOR, &DeleteRequest::new(1));
        assert!(plan.has_blocker("boot-critical-type"));
        // Caller flags.
        for (flags, code) in [
            (
                PartitionFlags {
                    mounted: true,
                    ..Default::default()
                },
                "mounted",
            ),
            (
                PartitionFlags {
                    system: true,
                    ..Default::default()
                },
                "system-partition",
            ),
            (
                PartitionFlags {
                    boot: true,
                    ..Default::default()
                },
                "boot-partition",
            ),
            (
                PartitionFlags {
                    read_only: true,
                    ..Default::default()
                },
                "read-only",
            ),
        ] {
            let req = DeleteRequest {
                index: 2,
                flags,
                disk_read_only: false,
            };
            let plan = plan_delete(&t, DISK, SECTOR, &req);
            assert!(plan.has_blocker(code), "{code}: {}", plan.summary());
        }
        // Unknown index and MBR boot flag.
        assert!(
            plan_delete(&t, DISK, SECTOR, &DeleteRequest::new(9)).has_blocker("unknown-partition")
        );
        let mut boot = tp(1, 2048, 43_007, "Linux");
        boot.bootable = true;
        let t = table("MBR", vec![boot]);
        assert!(plan_delete(&t, DISK, SECTOR, &DeleteRequest::new(1)).has_blocker("boot-partition"));
    }

    #[test]
    fn resize_grow_bounded_by_following_gap() {
        let t = gpt_two();
        // p1 is 20 MiB; middle gap adds 9 MiB, so 29 MiB fits exactly.
        let plan = plan_resize(&t, DISK, SECTOR, &ResizeRequest::new(1, 29 * MIB));
        assert!(plan.feasible, "{}", plan.summary());
        assert_eq!(plan.kind, PlanKind::ResizeGrow);
        assert_eq!(plan.resulting_range, Some(SectorRange::new(2048, 61_439)));
        assert_eq!(plan.consumed_range, Some(SectorRange::new(43_008, 61_439)));
        assert_eq!(plan.max_size_bytes, Some(29 * MIB));
        // 30 MiB would collide with p2.
        let plan = plan_resize(&t, DISK, SECTOR, &ResizeRequest::new(1, 30 * MIB));
        assert!(plan.has_blocker("insufficient-following-gap"));
        assert_eq!(plan.max_size_bytes, Some(29 * MIB));
        assert_eq!(plan.resulting_range, None);
        // Last partition can grow into the tail (to usable end).
        let plan = plan_resize(&t, DISK, SECTOR, &ResizeRequest::new(2, 60 * MIB));
        assert!(plan.feasible, "{}", plan.summary());
        assert!(plan.resulting_range.unwrap().last_lba <= 204_766);
        // Mounted grow warns, does not block.
        let mut req = ResizeRequest::new(2, 30 * MIB);
        req.flags.mounted = true;
        let plan = plan_resize(&t, DISK, SECTOR, &req);
        assert!(plan.feasible && plan.has_warning("mounted-grow"));
        // Overflow grow request.
        let plan = plan_resize(&t, DISK, SECTOR, &ResizeRequest::new(2, u64::MAX));
        assert!(!plan.feasible);
    }

    #[test]
    fn resize_shrink_floor_and_state_blockers() {
        let t = gpt_two();
        // No floor supplied: blocked, never guessed.
        let plan = plan_resize(&t, DISK, SECTOR, &ResizeRequest::new(2, 10 * MIB));
        assert!(plan.has_blocker("missing-shrink-floor"));
        assert_eq!(plan.kind, PlanKind::ResizeShrink);
        // Floor above request: blocked.
        let mut req = ResizeRequest::new(2, 10 * MIB);
        req.filesystem_used_bytes = Some(15 * MIB);
        let plan = plan_resize(&t, DISK, SECTOR, &req);
        assert!(plan.has_blocker("below-shrink-floor"));
        assert_eq!(plan.min_size_bytes, Some(15 * MIB));
        // Floor is the max of min-size and used.
        let mut req = ResizeRequest::new(2, 16 * MIB);
        req.min_size_bytes = Some(4 * MIB);
        req.filesystem_used_bytes = Some(15 * MIB);
        let plan = plan_resize(&t, DISK, SECTOR, &req);
        assert!(plan.feasible, "{}", plan.summary());
        assert_eq!(plan.min_size_bytes, Some(15 * MIB));
        assert_eq!(
            plan.freed_range,
            Some(SectorRange::new(61_440 + 16 * 2048, 102_399))
        );
        // Filesystem shrinks before the partition entry.
        let kinds: Vec<PlanStepKind> = plan.steps.iter().map(|s| s.kind).collect();
        let fs = kinds
            .iter()
            .position(|k| *k == PlanStepKind::ShrinkFilesystem);
        let entry = kinds
            .iter()
            .position(|k| *k == PlanStepKind::ResizePartitionEntry);
        assert!(fs < entry);
        // Mounted shrink and boot-critical shrink block.
        let mut req = ResizeRequest::new(2, 16 * MIB);
        req.min_size_bytes = Some(4 * MIB);
        req.flags.mounted = true;
        assert!(plan_resize(&t, DISK, SECTOR, &req).has_blocker("mounted-shrink"));
        let mut req = ResizeRequest::new(1, 10 * MIB);
        req.min_size_bytes = Some(4 * MIB);
        assert!(plan_resize(&t, DISK, SECTOR, &req).has_blocker("boot-partition-shrink"));
        // Zero / unknown.
        assert!(plan_resize(&t, DISK, SECTOR, &ResizeRequest::new(2, 0)).has_blocker("zero-size"));
        assert!(plan_resize(&t, DISK, SECTOR, &ResizeRequest::new(9, MIB))
            .has_blocker("unknown-partition"));
    }

    #[test]
    fn resize_no_change() {
        let t = gpt_two();
        let plan = plan_resize(&t, DISK, SECTOR, &ResizeRequest::new(2, 20 * MIB));
        assert_eq!(plan.kind, PlanKind::NoChange);
        assert!(plan.feasible && plan.has_warning("no-change"));
        assert_eq!(
            plan.resulting_range,
            Some(SectorRange::new(61_440, 102_399))
        );
        // Resizing a partition that already extends past the disk blocks.
        let t = table("GPT", vec![tp(1, 2048, 300_000, "Linux filesystem")]);
        let plan = plan_resize(&t, DISK, SECTOR, &ResizeRequest::new(1, 10 * MIB));
        assert!(plan.has_blocker("target-out-of-bounds"));
    }

    fn live_disk(partitions: Vec<Partition>) -> Disk {
        Disk {
            name: "sda".into(),
            kind: DiskKind::Physical,
            model: None,
            vendor: None,
            mapper_name: None,
            size_bytes: DISK,
            removable: false,
            read_only: false,
            rotational: Some(false),
            partitions,
            mount_points: Vec::new(),
            filesystem: None,
            usage: None,
            label: None,
            uuid: None,
            health: Health::Unknown("test".into()),
        }
    }
    fn live(number: Option<u32>, size_bytes: u64, start_sector: Option<u64>) -> Partition {
        Partition {
            name: format!("sda{}", number.unwrap_or(0)),
            parent: "sda".into(),
            number,
            size_bytes,
            start_sector,
            ..Default::default()
        }
    }

    #[test]
    fn cross_check_matched_and_start_unknown() {
        let t = gpt_two();
        let disk = live_disk(vec![
            live(Some(1), 20 * MIB, Some(2048)),
            live(Some(2), 20 * MIB, None), // start not reported
        ]);
        let report = cross_check_table_vs_disk(&t, &disk, SECTOR);
        // Unverified start is not agreement.
        assert!(!report.is_consistent());
        assert_eq!(report.matched, 1);
        assert_eq!(report.start_unknown, 1);
        assert_eq!(report.entries[1].status, MatchStatus::MatchedStartUnknown);
    }

    #[test]
    fn cross_check_mismatches_and_missing() {
        let t = gpt_two();
        let disk = live_disk(vec![
            live(Some(1), 19 * MIB, Some(4096)),   // size and start wrong
            live(Some(3), 5 * MIB, Some(150_000)), // not in table
            live(None, MIB, None),                 // unnumbered
        ]);
        let report = cross_check_table_vs_disk(&t, &disk, SECTOR);
        assert!(!report.is_consistent());
        assert_eq!(report.entries[0].status, MatchStatus::SizeAndStartMismatch);
        assert_eq!(report.entries[1].status, MatchStatus::MissingLive);
        assert_eq!(report.missing_live, 1);
        assert_eq!(report.missing_in_table, 1);
        // Size/start mismatch plus the unnumbered live partition.
        assert_eq!(report.mismatched, 2);
        assert!(report
            .entries
            .iter()
            .any(|e| e.status == MatchStatus::UnnumberedLive));
    }

    #[test]
    fn cross_check_4k_start_conversion() {
        // Table in 4096-byte LBAs; live start is in 512-byte sectors.
        // Partition at LBA 256 (1 MiB) => 512-sector start 2048.
        let t = table("GPT", vec![tp(1, 256, 256 + 5119, "Linux filesystem")]);
        let disk = live_disk(vec![live(Some(1), 20 * MIB, Some(2048))]);
        let report = cross_check_table_vs_disk(&t, &disk, 4096);
        assert_eq!(report.matched, 1);
        assert_eq!(report.entries[0].live_first_lba, Some(256));
        // A start off the 4K boundary is a mismatch, not rounded.
        let disk = live_disk(vec![live(Some(1), 20 * MIB, Some(2049))]);
        let report = cross_check_table_vs_disk(&t, &disk, 4096);
        assert_eq!(report.entries[0].status, MatchStatus::StartMismatch);
    }

    #[test]
    fn hostile_geometry_does_not_panic() {
        // Partition claiming nearly the whole LBA space.
        let t = table("GPT", vec![tp(1, 2048, u64::MAX - 1, "Linux filesystem")]);
        let a = analyze_layout(&t, DISK, SECTOR);
        assert_eq!(a.out_of_bounds.len(), 1);
        assert_eq!(a.partition_sectors, u64::MAX - 2048);
        // Enormous disk size.
        let a = analyze_layout(&gpt_two(), u64::MAX, SECTOR);
        assert!(a.geometry_valid);
        assert!(a.usable.unwrap().last_lba < a.disk_sectors);
        assert!(a.fragmentation.largest_gap_share_permille <= 1000);
        // Duplicate indices flagged.
        let t = table(
            "GPT",
            vec![
                tp(1, 2048, 43_007, "Linux filesystem"),
                tp(1, 61_440, 102_399, "Linux filesystem"),
            ],
        );
        let a = analyze_layout(&t, DISK, SECTOR);
        assert!(a.warnings.iter().any(|w| w.contains("duplicate")));
    }

    #[test]
    fn partial_or_unmodelled_tables_never_feasible() {
        let req = CreateRequest::new(
            SectorRange::new(43_008, 61_439),
            8 * MIB,
            "Linux filesystem",
        );
        // Parser warnings (truncated entries, ghost, overlap...)
        // block, even when geometry looks clean.
        let mut t = gpt_two();
        t.warnings
            .push("GPT entry array truncated in supplied bytes".into());
        let plan = plan_create(&t, DISK, SECTOR, &req);
        assert!(
            !plan.feasible && plan.has_blocker("table-warnings"),
            "{}",
            plan.summary()
        );
        // Unverified GPT CRC blocks.
        let mut t = gpt_two();
        t.entries_crc_ok = None;
        let plan = plan_create(&t, DISK, SECTOR, &req);
        assert!(!plan.feasible && plan.has_blocker("table-crc-unverified"));
        // Hybrid and unknown kinds block.
        let mut t = gpt_two();
        t.kind = "hybrid";
        let plan = plan_create(&t, DISK, SECTOR, &req);
        assert!(!plan.feasible && plan.has_blocker("hybrid-table"));
        let t = table("unknown", vec![]);
        let plan = plan_create(&t, DISK, SECTOR, &req);
        assert!(!plan.feasible && plan.has_blocker("unknown-table-kind"));
    }

    #[test]
    fn plan_fingerprint_binds_table_and_geometry() {
        let t = gpt_two();
        let plan = plan_create(
            &t,
            DISK,
            SECTOR,
            &CreateRequest::new(
                SectorRange::new(43_008, 61_439),
                8 * MIB,
                "Linux filesystem",
            ),
        );
        assert!(plan.feasible, "{}", plan.summary());
        assert!(plan_matches_table(&plan, &t, DISK, SECTOR));
        // Repartitioned / swapped disk: fingerprint differs.
        let mut other = gpt_two();
        other.partitions[1].last_lba += 2048;
        assert!(!plan_matches_table(&plan, &other, DISK, SECTOR));
        // Same table, different geometry.
        assert!(!plan_matches_table(&plan, &t, DISK * 2, SECTOR));
        assert!(!plan_matches_table(&plan, &t, DISK, 4096));
        // Delete/resize plans carry fingerprints too.
        let del = plan_delete(&t, DISK, SECTOR, &DeleteRequest::new(2));
        assert!(plan_matches_table(&del, &t, DISK, SECTOR));
    }
    fn assert_blocked_clean(plan: &OperationPlan) {
        assert!(!plan.feasible, "{}", plan.summary());
        assert_eq!(plan.after, plan.before);
        assert!(plan.steps.iter().all(|s| !s.destructive));
        assert!(plan.resulting_range.is_none());
    }

    #[test]
    fn audit_gpt_geometry_capacity_usable_and_missing() {
        // Actual entry_count=2: both slots used, create blocked
        // even though the conventional 128 would allow it.
        let mut t = gpt_two();
        t.gpt_geometry = geom(2, 34, 204_766, 204_799);
        let a = analyze_layout(&t, DISK, SECTOR);
        assert_eq!(a.limits.max_partitions, Some(2));
        assert_eq!(a.limits.slots_remaining, Some(0));
        let plan = plan_create(
            &t,
            DISK,
            SECTOR,
            &CreateRequest::new(SectorRange::new(43_008, 61_439), MIB, "Linux filesystem"),
        );
        assert!(plan.has_blocker("no-free-slot"));
        assert_blocked_clean(&plan);
        // Zero entries: create blocked.
        let mut t = table("GPT", vec![]);
        t.gpt_geometry = geom(0, 34, 204_766, 204_799);
        let plan = plan_create(
            &t,
            DISK,
            SECTOR,
            &CreateRequest::new(SectorRange::new(34, 204_766), MIB, "Linux filesystem"),
        );
        assert!(!plan.feasible);
        // Missing geometry: create blocked, analysis still works.
        let mut t = gpt_two();
        t.gpt_geometry = None;
        let plan = plan_create(
            &t,
            DISK,
            SECTOR,
            &CreateRequest::new(SectorRange::new(43_008, 61_439), MIB, "Linux filesystem"),
        );
        assert!(plan.has_blocker("gpt-geometry-missing"));
        assert_blocked_clean(&plan);
        // Inconsistent alternate LBA: blocked.
        let mut t = gpt_two();
        t.gpt_geometry = geom(128, 34, 204_766, 123_456);
        let plan = plan_create(
            &t,
            DISK,
            SECTOR,
            &CreateRequest::new(SectorRange::new(43_008, 61_439), MIB, "Linux filesystem"),
        );
        assert!(plan.has_blocker("gpt-geometry-inconsistent"));
        // Tail reserved per last_usable, not disk end.
        let mut t = table("GPT", vec![]);
        t.gpt_geometry = geom(128, 34, 100_000, 204_799);
        let a = analyze_layout(&t, DISK, SECTOR);
        assert_eq!(a.usable, Some(SectorRange::new(34, 100_000)));
        // Inverted usable (tiny/5-sector style header): None.
        let mut t = table("GPT", vec![]);
        t.gpt_geometry = geom(128, 34, 3, 4);
        assert_eq!(analyze_layout(&t, 5 * SECTOR, SECTOR).usable, None);
    }

    #[test]
    fn audit_extended_and_gpt_attributes_block() {
        let t = table(
            "MBR",
            vec![
                tp(1, 2048, 43_007, "Linux"),
                tp(2, 45_056, 102_399, "Extended (logical container)"),
            ],
        );
        let del = plan_delete(&t, DISK, SECTOR, &DeleteRequest::new(2));
        assert!(del.has_blocker("extended-container"));
        assert_blocked_clean(&del);
        let mut req = ResizeRequest::new(2, 10 * MIB);
        req.min_size_bytes = Some(MIB);
        assert!(plan_resize(&t, DISK, SECTOR, &req).has_blocker("extended-container"));
        // Required/no-block-IO/legacy-bootable block delete and shrink.
        for (bit, code) in [
            (1u64, "required-partition"),
            (2, "no-block-io-partition"),
            (4, "legacy-bootable-partition"),
        ] {
            let mut t = gpt_two();
            t.partitions[1].attributes = bit;
            let del = plan_delete(&t, DISK, SECTOR, &DeleteRequest::new(2));
            assert!(del.has_blocker(code), "{code}: {}", del.summary());
            let mut req = ResizeRequest::new(2, 10 * MIB);
            req.min_size_bytes = Some(MIB);
            assert!(plan_resize(&t, DISK, SECTOR, &req).has_blocker(code));
            // Grow only warns.
            let grow = plan_resize(&t, DISK, SECTOR, &ResizeRequest::new(2, 30 * MIB));
            assert!(
                grow.feasible && grow.has_warning(code),
                "{}",
                grow.summary()
            );
        }
    }

    #[test]
    fn audit_corrupt_layout_and_alignment_block() {
        let gap = SectorRange::new(43_008, 61_439);
        // Beyond-disk partition blocks create.
        let t = table(
            "GPT",
            vec![
                tp(1, 2048, 43_007, "Linux filesystem"),
                tp(2, 61_440, 300_000, "Linux filesystem"),
            ],
        );
        let plan = plan_create(
            &t,
            DISK,
            SECTOR,
            &CreateRequest::new(gap, MIB, "Linux filesystem"),
        );
        assert!(plan.has_blocker("corrupt-out-of-bounds"));
        assert_blocked_clean(&plan);
        // Duplicate indices block create too.
        let t = table(
            "GPT",
            vec![
                tp(1, 2048, 43_007, "Linux filesystem"),
                tp(1, 61_440, 102_399, "Linux filesystem"),
            ],
        );
        let plan = plan_create(
            &t,
            DISK,
            SECTOR,
            &CreateRequest::new(gap, MIB, "Linux filesystem"),
        );
        assert!(plan.has_blocker("duplicate-partition-index"));
        // Over-capacity / index beyond entry_count.
        let mut t = gpt_two();
        t.partitions[1].index = 200;
        let plan = plan_create(
            &t,
            DISK,
            SECTOR,
            &CreateRequest::new(gap, MIB, "Linux filesystem"),
        );
        assert!(plan.has_blocker("corrupt-partition-index"));
        // Invalid alignment options block.
        for alignment_bytes in [0, 1000, 256] {
            let plan = plan_create_with_options(
                &gpt_two(),
                DISK,
                SECTOR,
                LayoutOptions {
                    alignment_bytes,
                    gpt_entry_count: 128,
                },
                &CreateRequest::new(gap, MIB, "Linux filesystem"),
            );
            assert!(plan.has_blocker("invalid-alignment"), "{alignment_bytes}");
        }
    }

    #[test]
    fn audit_resize_floor_crossing_and_fs_step_size() {
        let t = gpt_two();
        let mut req = ResizeRequest::new(2, 10 * MIB);
        req.min_size_bytes = Some(0);
        let plan = plan_resize(&t, DISK, SECTOR, &req);
        assert!(plan.has_blocker("invalid-shrink-floor"));
        assert_blocked_clean(&plan);
        // Shrink request aligning up to current size is refused.
        let mut req = ResizeRequest::new(2, 20 * MIB - MIB / 2);
        req.min_size_bytes = Some(MIB);
        let plan = plan_resize(&t, DISK, SECTOR, &req);
        assert!(
            plan.has_blocker("alignment-crosses-current-size"),
            "{}",
            plan.summary()
        );
        assert_blocked_clean(&plan);
        // Filesystem shrink step uses the resulting (aligned)
        // range bytes, not the requested bytes.
        let mut req = ResizeRequest::new(2, 16 * MIB + SECTOR);
        req.min_size_bytes = Some(MIB);
        let plan = plan_resize(&t, DISK, SECTOR, &req);
        assert!(plan.feasible, "{}", plan.summary());
        assert_eq!(plan.resulting_range.unwrap().bytes(SECTOR), 17 * MIB);
        let step = plan
            .steps
            .iter()
            .find(|s| s.kind == PlanStepKind::ShrinkFilesystem)
            .unwrap();
        assert!(
            step.description.contains(&human_bytes(17 * MIB)),
            "{}",
            step.description
        );
    }

    #[test]
    fn audit_create_type_and_filesystem_rules() {
        let t = gpt_two();
        let gap = SectorRange::new(43_008, 61_439);
        let plan = plan_create(
            &t,
            DISK,
            SECTOR,
            &CreateRequest::new(gap, MIB, "00000000-0000-0000-0000-000000000000"),
        );
        assert!(plan.has_blocker("zero-type-guid"));
        // Lowercase ESP GUID canonicalises: ESP checks apply.
        let mut req = CreateRequest::new(gap, 8 * MIB, "c12a7328-f81f-11d2-ba4b-00a0c93ec93b");
        req.filesystem = Some("ext4".into());
        let plan = plan_create(&t, DISK, SECTOR, &req);
        assert!(
            plan.has_blocker("filesystem-type-mismatch"),
            "{}",
            plan.summary()
        );
        assert!(plan.has_warning("small-efi-system"));
        let mut req = CreateRequest::new(gap, 8 * MIB, "EFI System");
        req.filesystem = Some("swap".into());
        assert!(plan_create(&t, DISK, SECTOR, &req).has_blocker("filesystem-type-mismatch"));
        for ty in ["Microsoft Reserved", "BIOS Boot"] {
            let mut req = CreateRequest::new(gap, MIB, ty);
            req.filesystem = Some("ext4".into());
            assert!(
                plan_create(&t, DISK, SECTOR, &req).has_blocker("filesystem-on-reserved-type"),
                "{ty}"
            );
        }
        // Dirty filesystem token rejected; clean unknown warns only.
        let mut req = CreateRequest::new(gap, MIB, "Linux filesystem");
        req.filesystem = Some("ext4\nrm -rf".into());
        assert!(plan_create(&t, DISK, SECTOR, &req).has_blocker("invalid-filesystem"));
        let mut req = CreateRequest::new(gap, MIB, "Linux filesystem");
        req.filesystem = Some("reiserfs".into());
        let plan = plan_create(&t, DISK, SECTOR, &req);
        assert!(
            plan.feasible && plan.has_warning("unknown-filesystem"),
            "{}",
            plan.summary()
        );
    }

    #[test]
    fn audit_overlap_report_bounded() {
        let parts: Vec<TablePartition> = (1..=200)
            .map(|i| tp(i, 2048, 43_007, "Linux filesystem"))
            .collect();
        let mut t = table("GPT", parts);
        t.gpt_geometry = geom(4096, 34, 204_766, 204_799);
        let a = analyze_layout(&t, DISK, SECTOR);
        assert_eq!(a.overlap_count, 200 * 199 / 2);
        assert_eq!(a.overlaps.len(), MAX_REPORTED_OVERLAPS);
        assert!(a.overlaps_truncated);
        assert!(a.warnings.len() < 80, "{}", a.warnings.len());
        assert!(a.warnings.iter().any(|w| w.contains("truncated")));
    }

    #[test]
    fn audit_cross_check_duplicates_and_beyond_disk() {
        let t = gpt_two();
        // Duplicate live number.
        let disk = live_disk(vec![
            live(Some(1), 20 * MIB, Some(2048)),
            live(Some(1), 20 * MIB, Some(2048)),
            live(Some(2), 20 * MIB, Some(61_440)),
        ]);
        let report = cross_check_table_vs_disk(&t, &disk, SECTOR);
        assert!(!report.is_consistent());
        assert!(report
            .entries
            .iter()
            .any(|e| e.status == MatchStatus::DuplicateLive));
        // Duplicate table index.
        let mut t2 = gpt_two();
        t2.partitions
            .push(tp(2, 102_400, 143_359, "Linux filesystem"));
        let disk = live_disk(vec![
            live(Some(1), 20 * MIB, Some(2048)),
            live(Some(2), 20 * MIB, Some(61_440)),
        ]);
        let report = cross_check_table_vs_disk(&t2, &disk, SECTOR);
        assert!(!report.is_consistent());
        assert!(report
            .entries
            .iter()
            .any(|e| e.status == MatchStatus::DuplicateTable));
        // Invalid sector size and beyond-disk end.
        let report = cross_check_table_vs_disk(&t, &disk, 1000);
        assert!(!report.is_consistent() && !report.warnings.is_empty());
        let t3 = table("GPT", vec![tp(1, 2048, 300_000, "Linux filesystem")]);
        let disk = live_disk(vec![live(Some(1), 297_953 * SECTOR, Some(2048))]);
        let report = cross_check_table_vs_disk(&t3, &disk, SECTOR);
        assert!(!report.is_consistent());
        assert!(report.warnings.iter().any(|w| w.contains("ends at")));
    }

    #[test]
    fn audit_fingerprint_binds_raw_attrs_geometry_and_none() {
        let t = gpt_two();
        let base = table_fingerprint(&t, DISK, SECTOR);
        let mut other = gpt_two();
        other.partitions[1].attributes = 1;
        assert_ne!(base, table_fingerprint(&other, DISK, SECTOR));
        let mut other = gpt_two();
        other.partitions[1].raw_type = "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7".into();
        assert_ne!(base, table_fingerprint(&other, DISK, SECTOR));
        let mut other = gpt_two();
        other.gpt_geometry = geom(64, 34, 204_766, 204_799);
        assert_ne!(base, table_fingerprint(&other, DISK, SECTOR));
        let mut other = gpt_two();
        other.partitions[1].unique_guid = Some(String::new());
        assert_ne!(base, table_fingerprint(&other, DISK, SECTOR));
        let mut other = gpt_two();
        other.disk_guid = Some(String::new());
        assert_ne!(base, table_fingerprint(&other, DISK, SECTOR));
    }
}

#[cfg(test)]
mod disk4_opplan_tests {
    use super::*;
    fn tp(index: u32, first: u64, last: u64, raw: &str) -> TablePartition {
        TablePartition {
            index,
            type_name: "Linux".into(),
            raw_type: raw.into(),
            attributes: 0,
            first_lba: first,
            last_lba: last,
            name: String::new(),
            unique_guid: None,
            bootable: false,
        }
    }
    fn mbr(parts: Vec<TablePartition>) -> PartitionTable {
        PartitionTable {
            kind: "MBR",
            disk_guid: Some("mbr-signature-1234abcd".into()),
            gpt_geometry: None,
            partitions: parts,
            header_crc_ok: None,
            entries_crc_ok: None,
            warnings: Vec::new(),
        }
    }
    #[test]
    fn extended_container_anywhere_blocks_create_and_delete() {
        let t = mbr(vec![
            tp(1, 2048, 40_000, "0x83"),
            tp(2, 100_000, 180_000, "0x0f"),
        ]);
        let disk = 100 * 1024 * 1024;
        let create = plan_create(
            &t,
            disk,
            512,
            &CreateRequest::new(SectorRange::new(42_000, 90_000), 1024 * 1024, "Linux"),
        );
        assert!(!create.feasible);
        assert!(create
            .blockers
            .iter()
            .any(|b| b.code == "extended-container"));
        let delete = plan_delete(&t, disk, 512, &DeleteRequest::new(1));
        assert!(!delete.feasible);
        assert_eq!(
            delete
                .blockers
                .iter()
                .filter(|b| b.code == "extended-container")
                .count(),
            1
        );
    }
    #[test]
    fn grow_filesystem_is_destructive_and_duplicates_ambiguous() {
        assert!(PlanStepKind::GrowFilesystem.is_destructive());
        let t = mbr(vec![
            tp(1, 2048, 40_000, "0x83"),
            tp(1, 50_000, 90_000, "0x83"),
        ]);
        assert!(table_partition(&t, 1).is_none());
        let a = analyze_layout(&t, 100 * 1024 * 1024, 512);
        assert!(a.partition_by_index(1).is_none());
        assert!(MatchStatus::UnnumberedLive.is_mismatch());
    }
    #[test]
    fn non_multiple_disk_size_blocks_plan() {
        let t = mbr(vec![tp(1, 2048, 40_000, "0x83")]);
        let plan = plan_delete(&t, 100 * 1024 * 1024 + 1, 512, &DeleteRequest::new(1));
        assert!(!plan.feasible);
        assert!(plan.blockers.iter().any(|b| b.code == "invalid-geometry"));
    }
}

#[cfg(test)]
mod depth_tests {
    use super::*;

    fn part(type_name: &str) -> TablePartition {
        TablePartition {
            index: 1,
            type_name: type_name.into(),
            raw_type: String::new(),
            attributes: 0,
            first_lba: 2048,
            last_lba: 43007,
            name: String::new(),
            unique_guid: None,
            bootable: false,
        }
    }

    #[test]
    fn lowercase_system_types_canonicalise_for_guards() {
        for (given, want) in [
            ("windows recovery", "Windows Recovery"),
            ("microsoft reserved", "Microsoft Reserved"),
            ("efi system", "EFI System"),
            ("Windows Basic Data", "Microsoft Basic Data"),
        ] {
            assert_eq!(canonical_partition_type(&part(given)), want, "{given}");
        }
    }
}

#[cfg(test)]
mod depth2_tests {
    use super::*;
    use crate::{DiskKind, Health, Partition};

    const MIB: u64 = 1024 * 1024;
    const DISK: u64 = 100 * MIB;
    const SECTOR: u64 = 512;
    const LINUX_FS_GUID: &str = "0FC63DAF-8483-4772-8E79-3D69D8477DE4";
    const LINUX_HOME_GUID: &str = "933AC7E1-2EB4-4F13-B844-0E14E2AEF915";

    fn part(index: u32, first: u64, last: u64, type_name: &str, raw: &str) -> TablePartition {
        TablePartition {
            index,
            type_name: type_name.into(),
            raw_type: raw.into(),
            attributes: 0,
            first_lba: first,
            last_lba: last,
            name: String::new(),
            // GPT entries carry a PARTUUID; MBR (0x.. raw) none.
            unique_guid: (!raw.starts_with("0x") && !raw.starts_with("0X"))
                .then(|| format!("{index:08x}-1234-1234-1234-1234567890ab")),
            bootable: false,
        }
    }
    fn gpt(parts: Vec<TablePartition>) -> PartitionTable {
        PartitionTable {
            kind: "GPT",
            disk_guid: Some("12345678-1234-1234-1234-1234567890ab".into()),
            gpt_geometry: Some(GptGeometry {
                entry_count: 128,
                entry_size: 128,
                entries_lba: 2,
                first_usable_lba: 34,
                last_usable_lba: 204_766,
                alternate_lba: 204_799,
            }),
            partitions: parts,
            header_crc_ok: Some(true),
            entries_crc_ok: Some(true),
            warnings: Vec::new(),
        }
    }
    fn mbr(parts: Vec<TablePartition>) -> PartitionTable {
        PartitionTable {
            kind: "MBR",
            disk_guid: Some("mbr-signature-1234abcd".into()),
            gpt_geometry: None,
            partitions: parts,
            header_crc_ok: None,
            entries_crc_ok: None,
            warnings: Vec::new(),
        }
    }
    fn two() -> PartitionTable {
        gpt(vec![
            part(1, 2048, 43_007, "Linux filesystem", LINUX_FS_GUID),
            part(2, 61_440, 102_399, "Linux filesystem", LINUX_FS_GUID),
        ])
    }
    fn live_disk() -> Disk {
        Disk {
            name: "sda".into(),
            kind: DiskKind::Physical,
            model: Some("Example SSD".into()),
            vendor: None,
            mapper_name: None,
            size_bytes: DISK,
            removable: false,
            read_only: false,
            rotational: Some(false),
            partitions: vec![
                Partition {
                    name: "sda1".into(),
                    parent: "sda".into(),
                    number: Some(1),
                    size_bytes: 20 * MIB,
                    start_sector: Some(2048),
                    ..Default::default()
                },
                Partition {
                    name: "sda2".into(),
                    parent: "sda".into(),
                    number: Some(2),
                    size_bytes: 20 * MIB,
                    start_sector: Some(61_440),
                    ..Default::default()
                },
            ],
            mount_points: Vec::new(),
            filesystem: None,
            label: None,
            uuid: None,
            usage: None,
            health: Health::Unknown("test".into()),
        }
    }

    #[test]
    fn empty_or_malformed_raw_identity_never_feasible() {
        // Zero GPT type GUID dressed as Linux filesystem.
        let t = gpt(vec![part(
            1,
            2048,
            43_007,
            "Linux filesystem",
            "00000000-0000-0000-0000-000000000000",
        )]);
        let plan = plan_delete(&t, DISK, SECTOR, &DeleteRequest::new(1));
        assert!(
            plan.has_blocker("corrupt-type-identity"),
            "{}",
            plan.summary()
        );
        // Malformed GPT raw type.
        let t = gpt(vec![part(1, 2048, 43_007, "Linux filesystem", "0x83")]);
        assert!(plan_delete(&t, DISK, SECTOR, &DeleteRequest::new(1))
            .has_blocker("corrupt-type-identity"));
        // MBR empty (0x00) and protective (0xee) markers as partitions.
        for raw in ["0x00", "0xee", "0x8", "0x+83", "garbage"] {
            let t = mbr(vec![part(1, 2048, 43_007, "Linux", raw)]);
            let plan = plan_delete(&t, DISK, SECTOR, &DeleteRequest::new(1));
            assert!(
                plan.has_blocker("corrupt-type-identity"),
                "{raw}: {}",
                plan.summary()
            );
        }
        // Zero disk GUID and malformed unique GUID bind nothing.
        let mut t = two();
        t.disk_guid = Some("00000000-0000-0000-0000-000000000000".into());
        assert!(
            plan_delete(&t, DISK, SECTOR, &DeleteRequest::new(2)).has_blocker("corrupt-disk-guid")
        );
        let mut t = two();
        t.partitions[1].unique_guid = Some("not-a-guid".into());
        assert!(plan_delete(&t, DISK, SECTOR, &DeleteRequest::new(2))
            .has_blocker("corrupt-partition-guid"));
        // Double-braced GUID is malformed, not a spelling variant.
        let mut t = two();
        t.partitions[1].unique_guid = Some("{{12345678-1234-1234-1234-1234567890AB}}".into());
        assert!(plan_delete(&t, DISK, SECTOR, &DeleteRequest::new(2))
            .has_blocker("corrupt-partition-guid"));
    }

    #[test]
    fn table_wide_identity_defects_block_any_operation() {
        let gap = SectorRange::new(43_008, 61_439);
        // Reserved attributes on a non-target entry block create.
        let mut t = two();
        t.partitions[0].attributes = 1 << 10;
        let plan = plan_create(
            &t,
            DISK,
            SECTOR,
            &CreateRequest::new(gap, MIB, "Linux filesystem"),
        );
        assert!(
            plan.has_blocker("reserved-attributes"),
            "{}",
            plan.summary()
        );
        // Duplicate PARTLABELs (case-insensitive) block create.
        let mut t = two();
        t.partitions[0].name = "Data".into();
        t.partitions[1].name = "data".into();
        let plan = plan_create(
            &t,
            DISK,
            SECTOR,
            &CreateRequest::new(gap, MIB, "Linux filesystem"),
        );
        assert!(
            plan.has_blocker("duplicate-partition-name"),
            "{}",
            plan.summary()
        );
        // Creating a second entry with an existing name blocks too.
        let mut t = two();
        t.partitions[0].name = "data".into();
        let mut req = CreateRequest::new(gap, MIB, "Linux filesystem");
        req.name = "DATA".into();
        assert!(plan_create(&t, DISK, SECTOR, &req).has_blocker("duplicate-partition-name"));
        // Two MBR boot flags: ambiguous boot target.
        let mut a = part(1, 2048, 43_007, "Linux", "0x83");
        a.bootable = true;
        let mut b = part(2, 61_440, 102_399, "Linux", "0x83");
        b.bootable = true;
        let t = mbr(vec![a, b]);
        assert!(plan_delete(&t, DISK, SECTOR, &DeleteRequest::new(1))
            .has_blocker("ambiguous-boot-partition"));
        // GPT legacy-BIOS-bootable is legitimate identity, not a
        // stray MBR flag: deleting the *other* partition plans
        // fine (see gpt_legacy_bootable_does_not_brick_planning).
        let mut t = two();
        t.partitions[0].bootable = true;
        t.partitions[0].attributes = 0b100;
        let plan = plan_delete(&t, DISK, SECTOR, &DeleteRequest::new(2));
        assert!(plan.feasible, "{}", plan.summary());
        // A name stated on MBR (no such field) blocks; so does an
        // unbounded create name even where it would be dropped.
        let mut p = part(1, 2048, 43_007, "Linux", "0x83");
        p.name = "spoof".into();
        let t = mbr(vec![p]);
        assert!(plan_delete(&t, DISK, SECTOR, &DeleteRequest::new(1))
            .has_blocker("corrupt-partition-name"));
        let t = mbr(vec![part(1, 2048, 43_007, "Linux", "0x83")]);
        let mut req = CreateRequest::new(gap, MIB, "Linux");
        req.name = "x".repeat(300);
        assert!(plan_create(&t, DISK, SECTOR, &req).has_blocker("invalid-name"));
    }

    #[test]
    fn gpt_legacy_bootable_does_not_brick_planning() {
        // Parser shape for a legacy-BIOS-bootable GPT entry:
        // attribute bit 2 set and bootable=true. That is
        // legitimate identity, so plans that do not touch the
        // bootable entry itself stay feasible.
        let gap = SectorRange::new(43_008, 61_439);
        let mut t = two();
        t.partitions[0].bootable = true;
        t.partitions[0].attributes = 0b100;
        let plan = plan_delete(&t, DISK, SECTOR, &DeleteRequest::new(2));
        assert!(plan.feasible, "{}", plan.summary());
        assert!(!plan.has_blocker("corrupt-boot-flag"));
        assert!(!plan.has_blocker("ambiguous-boot-partition"));
        let plan = plan_create(
            &t,
            DISK,
            SECTOR,
            &CreateRequest::new(gap, MIB, "Linux filesystem"),
        );
        assert!(plan.feasible, "{}", plan.summary());
        // Growing the other partition, and growing the bootable
        // one itself (warning, not a blanket blocker).
        let plan = plan_resize(&t, DISK, SECTOR, &ResizeRequest::new(2, 30 * MIB));
        assert!(plan.feasible, "{}", plan.summary());
        let plan = plan_resize(&t, DISK, SECTOR, &ResizeRequest::new(1, 29 * MIB));
        assert!(plan.feasible, "{}", plan.summary());
        assert!(plan.has_warning("system-or-boot-grow"));
        // Target-specific protection remains: deleting or
        // shrinking the bootable entry itself is refused.
        assert!(plan_delete(&t, DISK, SECTOR, &DeleteRequest::new(1)).has_blocker("boot-partition"));
        let mut req = ResizeRequest::new(1, 10 * MIB);
        req.min_size_bytes = Some(MIB);
        assert!(plan_resize(&t, DISK, SECTOR, &req).has_blocker("boot-partition-shrink"));
        // Two GPT legacy-bootable entries still do not brick an
        // unrelated create (unlike two MBR boot flags, above).
        let mut t = two();
        for p in &mut t.partitions {
            p.bootable = true;
            p.attributes = 0b100;
        }
        let plan = plan_create(
            &t,
            DISK,
            SECTOR,
            &CreateRequest::new(gap, MIB, "Linux filesystem"),
        );
        assert!(plan.feasible, "{}", plan.summary());
        assert!(!plan.has_blocker("ambiguous-boot-partition"));
    }

    #[test]
    fn missing_or_empty_identity_never_feasible() {
        let gap = SectorRange::new(43_008, 61_439);
        // Clean baseline: GPT names are optional, so empty names
        // with real GUIDs plan fine.
        assert!(plan_delete(&two(), DISK, SECTOR, &DeleteRequest::new(2)).feasible);
        // Missing/empty disk GUID blocks delete, create and
        // resize alike (destructive ops bind to no disk).
        for disk_guid in [None, Some(String::new()), Some("   ".into())] {
            let mut t = two();
            t.disk_guid = disk_guid;
            let plan = plan_delete(&t, DISK, SECTOR, &DeleteRequest::new(2));
            assert!(
                !plan.feasible && plan.has_blocker("corrupt-disk-guid"),
                "{}",
                plan.summary()
            );
            assert!(plan_create(
                &t,
                DISK,
                SECTOR,
                &CreateRequest::new(gap, MIB, "Linux filesystem")
            )
            .has_blocker("corrupt-disk-guid"));
            assert!(
                plan_resize(&t, DISK, SECTOR, &ResizeRequest::new(2, 30 * MIB))
                    .has_blocker("corrupt-disk-guid")
            );
            let mut req = ResizeRequest::new(2, 10 * MIB);
            req.min_size_bytes = Some(MIB);
            assert!(plan_resize(&t, DISK, SECTOR, &req).has_blocker("corrupt-disk-guid"));
        }
        // Missing/empty unique GUID on the target, and on a
        // non-target entry (table-wide: rewriting the table
        // would carry the unbound entry along).
        for idx in [0, 1] {
            for unique in [None, Some(String::new())] {
                let mut t = two();
                t.partitions[idx].unique_guid = unique;
                let plan = plan_delete(&t, DISK, SECTOR, &DeleteRequest::new(2));
                assert!(
                    !plan.feasible && plan.has_blocker("corrupt-partition-guid"),
                    "idx {idx}: {}",
                    plan.summary()
                );
            }
        }
        // Empty raw type identity, target or not.
        for idx in [0, 1] {
            let mut t = two();
            t.partitions[idx].raw_type = String::new();
            let plan = plan_delete(&t, DISK, SECTOR, &DeleteRequest::new(2));
            assert!(
                !plan.feasible && plan.has_blocker("corrupt-type-identity"),
                "idx {idx}: {}",
                plan.summary()
            );
        }
        // Empty GPT disk with no disk GUID cannot be created on.
        let mut t = gpt(vec![]);
        t.disk_guid = None;
        assert!(plan_create(
            &t,
            DISK,
            SECTOR,
            &CreateRequest::new(SectorRange::new(2048, 43_007), MIB, "Linux filesystem")
        )
        .has_blocker("corrupt-disk-guid"));
        // MBR: missing/zero/empty signature and empty raw type
        // block; a clean MBR entry (no PARTUUID, no name — both
        // legitimately absent) deletes fine.
        let clean = mbr(vec![part(1, 2048, 43_007, "Linux", "0x83")]);
        assert!(plan_delete(&clean, DISK, SECTOR, &DeleteRequest::new(1)).feasible);
        for disk_guid in [
            None,
            Some(String::new()),
            Some("mbr-signature-00000000".into()),
        ] {
            let mut t = clean.clone();
            t.disk_guid = disk_guid;
            let plan = plan_delete(&t, DISK, SECTOR, &DeleteRequest::new(1));
            assert!(
                !plan.feasible && plan.has_blocker("corrupt-disk-guid"),
                "{}",
                plan.summary()
            );
        }
        let mut t = clean;
        t.partitions[0].raw_type = String::new();
        assert!(plan_delete(&t, DISK, SECTOR, &DeleteRequest::new(1))
            .has_blocker("corrupt-type-identity"));
    }

    #[test]
    fn bind_plan_to_disk_never_rebinds_or_blanks() {
        let t = two();
        let disk = live_disk();
        let mut plan = plan_delete(&t, DISK, SECTOR, &DeleteRequest::new(2));
        assert!(plan.feasible, "{}", plan.summary());
        assert!(bind_plan_to_disk(&mut plan, &disk, DISK));
        let bound = plan.expected_disk_fingerprint.clone();
        assert!(bound.as_deref().is_some_and(|fp| !fp.is_empty()));
        // Re-binding the same identity is idempotent.
        assert!(bind_plan_to_disk(&mut plan, &disk, DISK));
        assert_eq!(plan.expected_disk_fingerprint, bound);
        // A different disk (same size) cannot silently rebind a
        // confirmed plan, and the stored fingerprint survives.
        let mut other = live_disk();
        other.name = "sdb".into();
        assert!(!bind_plan_to_disk(&mut plan, &other, DISK));
        assert_eq!(plan.expected_disk_fingerprint, bound);
        let mut other = live_disk();
        other.model = Some("Other SSD".into());
        assert!(!bind_plan_to_disk(&mut plan, &other, DISK));
        assert_eq!(plan.expected_disk_fingerprint, bound);
        // Blank disk identity refuses and never blanks the
        // existing binding.
        let mut blank = live_disk();
        blank.name = String::new();
        assert!(!bind_plan_to_disk(&mut plan, &blank, DISK));
        assert_eq!(plan.expected_disk_fingerprint, bound);
        // Blank identity on an unbound plan leaves it unbound.
        for name in ["", "   "] {
            let mut fresh = plan_delete(&t, DISK, SECTOR, &DeleteRequest::new(2));
            let mut blank = live_disk();
            blank.name = name.into();
            assert!(!bind_plan_to_disk(&mut fresh, &blank, DISK));
            assert!(fresh.expected_disk_fingerprint.is_none());
        }
        // Blank plan fingerprints refuse, leaving the plan as-is:
        // a blank table fingerprint, and a pre-existing blank or
        // foreign disk fingerprint, are never overwritten.
        let mut fresh = plan_delete(&t, DISK, SECTOR, &DeleteRequest::new(2));
        fresh.expected_table_fingerprint = String::new();
        assert!(!bind_plan_to_disk(&mut fresh, &disk, DISK));
        assert!(fresh.expected_disk_fingerprint.is_none());
        for existing in ["", "   ", "0123456789abcdef"] {
            let mut fresh = plan_delete(&t, DISK, SECTOR, &DeleteRequest::new(2));
            fresh.expected_disk_fingerprint = Some(existing.into());
            assert!(!bind_plan_to_disk(&mut fresh, &disk, DISK));
            assert_eq!(fresh.expected_disk_fingerprint.as_deref(), Some(existing));
        }
    }

    #[test]
    fn plan_fingerprint_binds_operation_not_just_table() {
        let t = two();
        let create = plan_create(
            &t,
            DISK,
            SECTOR,
            &CreateRequest::new(SectorRange::new(43_008, 61_439), MIB, "Linux filesystem"),
        );
        let delete = plan_delete(&t, DISK, SECTOR, &DeleteRequest::new(2));
        assert!(create.feasible && delete.feasible);
        // Same table fingerprint, different operation token.
        assert_eq!(
            create.expected_table_fingerprint,
            delete.expected_table_fingerprint
        );
        assert_ne!(plan_fingerprint(&create), plan_fingerprint(&delete));
        // Swapping the target after confirmation changes the token.
        let mut swapped = delete.clone();
        swapped.target_index = Some(1);
        assert_ne!(plan_fingerprint(&delete), plan_fingerprint(&swapped));
    }

    #[test]
    fn disk_binding_refuses_unbound_blocked_and_drifted() {
        let t = two();
        let disk = live_disk();
        let mut plan = plan_delete(&t, DISK, SECTOR, &DeleteRequest::new(2));
        assert!(plan.feasible, "{}", plan.summary());
        // Unbound: table match alone never names a device.
        assert!(plan_matches_table(&plan, &t, DISK, SECTOR));
        assert!(!plan_matches_disk(&plan, &disk, &t, DISK, SECTOR));
        // Wrong-sized disk cannot acquire the binding.
        let mut wrong = live_disk();
        wrong.size_bytes = DISK * 2;
        assert!(!bind_plan_to_disk(&mut plan, &wrong, DISK));
        assert!(plan.expected_disk_fingerprint.is_none());
        assert!(bind_plan_to_disk(&mut plan, &disk, DISK));
        assert!(plan_matches_disk(&plan, &disk, &t, DISK, SECTOR));
        // Drift: model, kernel name, or a newly mounted target.
        let mut drifted = live_disk();
        drifted.model = Some("Other SSD".into());
        assert!(!plan_matches_disk(&plan, &drifted, &t, DISK, SECTOR));
        let mut drifted = live_disk();
        drifted.name = "sdb".into();
        assert!(!plan_matches_disk(&plan, &drifted, &t, DISK, SECTOR));
        let mut drifted = live_disk();
        drifted.partitions[1].mount_points = vec!["/data".into()];
        assert!(!plan_matches_disk(&plan, &drifted, &t, DISK, SECTOR));
        // A blocked plan cannot be bound.
        let mut blocked = plan_delete(&t, DISK, SECTOR, &DeleteRequest::new(9));
        assert!(!blocked.feasible);
        assert!(!bind_plan_to_disk(&mut blocked, &disk, DISK));
        assert!(!plan_matches_disk(&blocked, &disk, &t, DISK, SECTOR));
    }

    #[test]
    fn fingerprint_hashes_past_old_caps() {
        // Warnings differing only past the old 256 cap.
        let mut a = two();
        a.warnings = (0..300).map(|i| format!("w{i}")).collect();
        let mut b = a.clone();
        b.warnings[299] = "different".into();
        assert_ne!(
            table_fingerprint(&a, DISK, SECTOR),
            table_fingerprint(&b, DISK, SECTOR)
        );
        // Partitions differing only past the old 8192 cap.
        let mk = |last_name: &str| {
            let mut parts: Vec<TablePartition> = (0..8193)
                .map(|i| part(i + 1, 2048, 2048, "Linux filesystem", LINUX_FS_GUID))
                .collect();
            parts[8192].name = last_name.into();
            gpt(parts)
        };
        assert_ne!(
            table_fingerprint(&mk("a"), DISK, SECTOR),
            table_fingerprint(&mk("b"), DISK, SECTOR)
        );
    }

    #[test]
    fn cross_check_structural_defects_and_caps() {
        // Overlapping table partitions that both "match" live.
        let t = gpt(vec![
            part(1, 2048, 43_007, "Linux filesystem", LINUX_FS_GUID),
            part(2, 40_000, 80_959, "Linux filesystem", LINUX_FS_GUID),
        ]);
        let mut disk = live_disk();
        disk.partitions[1].start_sector = Some(40_000);
        let report = cross_check_table_vs_disk(&t, &disk, SECTOR);
        assert!(!report.is_consistent());
        assert!(report.warnings.iter().any(|w| w.contains("overlap")));
        // Unknown kind never proves consistency.
        let mut t = two();
        t.kind = "weird";
        let report = cross_check_table_vs_disk(&t, &live_disk(), SECTOR);
        assert!(!report.is_consistent());
        // Live partition naming another parent disk.
        let mut disk = live_disk();
        disk.partitions[0].parent = "sdb".into();
        let report = cross_check_table_vs_disk(&two(), &disk, SECTOR);
        assert!(!report.is_consistent());
        assert!(report.warnings.iter().any(|w| w.contains("parent")));
        // Duplicate live device names.
        let mut disk = live_disk();
        disk.partitions[1].name = "sda1".into();
        let report = cross_check_table_vs_disk(&two(), &disk, SECTOR);
        assert!(!report.is_consistent());
        // Past the cap, entries stay bounded and inconsistent.
        let mut disk = live_disk();
        disk.partitions = (0..5000)
            .map(|i| Partition {
                name: format!("sda{i}"),
                parent: "sda".into(),
                number: None,
                size_bytes: MIB,
                start_sector: None,
                ..Default::default()
            })
            .collect();
        let report = cross_check_table_vs_disk(&gpt(vec![]), &disk, SECTOR);
        assert!(!report.is_consistent());
        assert!(report.entries.len() <= MAX_PLANNED_PARTITIONS);
    }

    #[test]
    fn sector_rounding_warned_and_shrink_home_blocked() {
        let t = two();
        let mut req = CreateRequest::new(
            SectorRange::new(43_008, 61_439),
            MIB + 100,
            "Linux filesystem",
        );
        req.align = false;
        let plan = plan_create(&t, DISK, SECTOR, &req);
        assert!(plan.feasible, "{}", plan.summary());
        assert!(plan.has_warning("size-rounded-up"));
        assert_eq!(plan.resulting_range.unwrap().bytes(SECTOR), MIB + SECTOR);
        let mut req = ResizeRequest::new(2, 21 * MIB + 100);
        req.align_end = false;
        let plan = plan_resize(&t, DISK, SECTOR, &req);
        assert!(plan.feasible, "{}", plan.summary());
        assert!(plan.has_warning("size-rounded-up"));
        // Shrinking Linux home is refused like deleting it.
        let t = gpt(vec![part(1, 2048, 43_007, "Linux home", LINUX_HOME_GUID)]);
        let mut req = ResizeRequest::new(1, 10 * MIB);
        req.min_size_bytes = Some(MIB);
        let plan = plan_resize(&t, DISK, SECTOR, &req);
        assert!(
            plan.has_blocker("boot-partition-shrink"),
            "{}",
            plan.summary()
        );
    }

    #[test]
    fn debug_redacted_and_summary_capped() {
        let t = two();
        let mut req = CreateRequest::new(SectorRange::new(43_008, 61_439), MIB, "Linux filesystem");
        req.name = "hunter2secret".into();
        let mut plan = plan_create(&t, DISK, SECTOR, &req);
        assert!(plan.feasible, "{}", plan.summary());
        let dbg = format!("{plan:?}");
        assert!(!dbg.contains("hunter2secret"), "{dbg}");
        assert!(!dbg.contains(&plan.expected_table_fingerprint), "{dbg}");
        plan.feasible = false;
        plan.blockers = (0..20)
            .map(|i| PlanIssue::new("x", format!("blocker-{i}")))
            .collect();
        let summary = plan.summary();
        assert!(summary.contains("+12 more"), "{summary}");
        assert!(!summary.contains("blocker-19"), "{summary}");
        // Plan-message names redact before the 64-char cap: a
        // secret straddling it, or containing separators past
        // the scan window, leaks no prefix.
        let name = format!("{} password=hunter2secret", "a".repeat(50));
        assert!(!display_clean(&name).contains("hunter"));
        let name = format!("alice:hunter2secret/{}", "hunter2secret".repeat(1000));
        assert!(!display_clean(&name).contains("hunter"));
        assert_eq!(display_clean("My Passport"), "My Passport");
    }

    #[test]
    fn too_many_partitions_blocks_with_bounded_blockers() {
        let parts: Vec<TablePartition> = (0..5000)
            .map(|i| part(i + 1, 2048, 2048, "Linux filesystem", LINUX_FS_GUID))
            .collect();
        let t = gpt(parts);
        let plan = plan_create(
            &t,
            DISK,
            SECTOR,
            &CreateRequest::new(SectorRange::new(43_008, 61_439), MIB, "Linux filesystem"),
        );
        assert!(!plan.feasible && plan.has_blocker("too-many-partitions"));
        assert!(plan.blockers.len() < 2000, "{}", plan.blockers.len());
        assert!(plan.steps.iter().all(|s| !s.destructive));
    }
}
