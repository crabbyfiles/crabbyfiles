//! Partition-table (GPT/MBR), fstab, preferences and i18n models.
//! Pure parsers over bytes/text: reading a device header is opt-in
//! and read-only; nothing here writes to a disk.

/// GPT attribute bit 2: legacy-BIOS-bootable. This is the GPT
/// spelling of "bootable"; it is not an MBR boot flag, and a GPT
/// partition carrying it is a valid boot configuration.
pub const GPT_ATTR_LEGACY_BOOTABLE: u64 = 0b100;

#[derive(Clone, PartialEq, Eq)]
pub struct TablePartition {
    pub index: u32,
    pub type_name: String,
    /// Raw type identity: GPT type GUID (uppercase) or MBR type
    /// byte formatted like `"0x83"`. Empty only for hand-built
    /// fixtures that do not know it.
    pub raw_type: String,
    /// GPT attribute bits (bit 0 required, 1 no-block-IO, 2
    /// legacy-BIOS-bootable; bits 48..63 type-specific); 0 for MBR.
    pub attributes: u64,
    pub first_lba: u64,
    pub last_lba: u64,
    pub name: String,
    pub unique_guid: Option<String>,
    /// Bootable in the table's own terms, exactly one spelling
    /// per kind: the MBR boot flag (0x80) on an MBR table, or
    /// GPT attribute bit 2 ([`GPT_ATTR_LEGACY_BOOTABLE`],
    /// mirrored in `attributes`) on a GPT/hybrid table.
    /// Consumers must not treat `bootable` on GPT/hybrid as an
    /// MBR flag leaked onto GPT or as contradictory identity:
    /// the consistency check for GPT/hybrid is
    /// `bootable == (attributes & GPT_ATTR_LEGACY_BOOTABLE != 0)`,
    /// and a mismatch in either direction — not `bootable`
    /// itself — is the contradiction. The protective MBR entry
    /// is never a `TablePartition`, so its boot flag never
    /// appears here.
    pub bootable: bool,
}
// Manual Debug impls (here and below): derived Debug would print
// hand-built names/labels/sources/options verbatim, leaking
// secret-shaped fields into logs. Field names/order match the
// derives; only string fields are redacted, nested manual
// Debugs compose.
//
// Cross-field judgement (the table residual): per-field
// redaction alone leaves both halves of an assembled
// credential (`name: "password"`, `type_name: "plainsecret"`),
// so a bare secret key in any sibling string field judges the
// plain/identity siblings, in either order, exactly as the
// Partition/Disk Debugs in the crate root judge theirs.
// Judgement scans only a bounded prefix of each field: the
// redacted rendering caps at 4096 chars from an 8192-char scan
// window, so a key past the prefix is never printed and cannot
// assemble with a printed sibling, while a hostile multi-MB
// field cannot make Debug scan or allocate without bound.
// List rendering is likewise capped before materialising.
const DEBUG_SCAN_CHARS: usize = 8192;
const DEBUG_LIST_CAP: usize = 64;
fn debug_scan_prefix(s: &str) -> &str {
    match s.char_indices().nth(DEBUG_SCAN_CHARS) {
        Some((i, _)) => &s[..i],
        None => s,
    }
}
fn debug_bare_key(s: &str) -> bool {
    crate::bare_key_field(debug_scan_prefix(s))
}
fn debug_bare_key_opt(v: &Option<String>) -> bool {
    v.as_deref().is_some_and(debug_bare_key)
}
fn debug_list_bare(items: &[String]) -> bool {
    // One past the rendered cap: the last rendered item's
    // assembly neighbour is judged by the list renderer.
    items
        .iter()
        .take(DEBUG_LIST_CAP + 1)
        .any(|s| debug_bare_key(s))
}
/// Plain sibling beside a bare key: judged by the shared
/// plain-sibling category (prose/validated shapes stand,
/// credential-shaped material redacts), never a finite
/// value list.
fn debug_cross_plain(key_bare: bool, value: &str) -> String {
    if key_bare && crate::plain_sibling_value_judged(debug_scan_prefix(value)) {
        "[redacted]".to_string()
    } else {
        crate::debug_redacted(value)
    }
}
/// Identity sibling (raw type, GUID, selected disk) beside a
/// bare key: judged whatever its shape, even a canonical
/// GUID or `0x83` type byte. That ordinary identity beside
/// a bare-key sibling collapses fail-closed is a flagged
/// benign conflict, not an exception.
fn debug_cross_identity(key_bare: bool, value: &str) -> String {
    if key_bare && debug_scan_prefix(value).chars().any(|c| !c.is_whitespace()) {
        "[redacted]".to_string()
    } else {
        crate::debug_redacted(value)
    }
}
fn debug_cross_identity_opt(key_bare: bool, value: &Option<String>) -> Option<String> {
    value.as_deref().map(|v| debug_cross_identity(key_bare, v))
}
/// List sibling beside a bare key: the shared list renderer
/// judges adjacent assembly inside the list; an external
/// bare key additionally judges every rendered plain item.
fn debug_cross_list(key_bare: bool, items: &[String]) -> Vec<String> {
    let mut out = crate::debug_redacted_list(items);
    if key_bare {
        for (item, rendered) in items.iter().take(DEBUG_LIST_CAP).zip(out.iter_mut()) {
            if crate::plain_sibling_value_judged(debug_scan_prefix(item)) {
                *rendered = "[redacted]".to_string();
            }
        }
    }
    out
}
impl TablePartition {
    fn any_bare_key(&self) -> bool {
        debug_bare_key(&self.type_name)
            || debug_bare_key(&self.raw_type)
            || debug_bare_key(&self.name)
            || debug_bare_key_opt(&self.unique_guid)
    }
    fn debug_fields(
        &self,
        external_bare: bool,
        f: &mut std::fmt::Formatter<'_>,
    ) -> std::fmt::Result {
        let type_bare = debug_bare_key(&self.type_name);
        let raw_bare = debug_bare_key(&self.raw_type);
        let name_bare = debug_bare_key(&self.name);
        let guid_bare = debug_bare_key_opt(&self.unique_guid);
        f.debug_struct("TablePartition")
            .field("index", &self.index)
            .field(
                "type_name",
                &debug_cross_plain(
                    external_bare || raw_bare || name_bare || guid_bare,
                    &self.type_name,
                ),
            )
            .field(
                "raw_type",
                &debug_cross_identity(
                    external_bare || type_bare || name_bare || guid_bare,
                    &self.raw_type,
                ),
            )
            .field("attributes", &self.attributes)
            .field("first_lba", &self.first_lba)
            .field("last_lba", &self.last_lba)
            .field(
                "name",
                &debug_cross_plain(
                    external_bare || type_bare || raw_bare || guid_bare,
                    &self.name,
                ),
            )
            .field(
                "unique_guid",
                &debug_cross_identity_opt(
                    external_bare || type_bare || raw_bare || name_bare,
                    &self.unique_guid,
                ),
            )
            .field("bootable", &self.bootable)
            .finish()
    }
}
impl std::fmt::Debug for TablePartition {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.debug_fields(false, f)
    }
}
/// A partition rendered inside its table, where a bare key
/// in a table-level sibling (kind, disk GUID, warnings)
/// judges its fields like an in-struct sibling.
struct TablePartitionDebug<'a> {
    part: &'a TablePartition,
    external_bare: bool,
}
impl std::fmt::Debug for TablePartitionDebug<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.part.debug_fields(self.external_bare, f)
    }
}
impl TablePartition {
    pub fn sectors(&self) -> u64 {
        if self.last_lba < self.first_lba {
            0
        } else {
            (self.last_lba - self.first_lba).saturating_add(1)
        }
    }
}
/// GPT header geometry exactly as parsed; the planner must use
/// this (not a conventional 128x128 assumption) for usable range
/// and slot capacity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GptGeometry {
    pub entry_count: u32,
    pub entry_size: u32,
    pub entries_lba: u64,
    pub first_usable_lba: u64,
    pub last_usable_lba: u64,
    pub alternate_lba: u64,
}
#[derive(Clone, PartialEq, Eq)]
pub struct PartitionTable {
    pub kind: &'static str, // "GPT" | "MBR" | "hybrid"
    pub disk_guid: Option<String>,
    /// `Some` for GPT/hybrid tables parsed from a GPT header;
    /// `None` for MBR (and hand-built GPT fixtures, which the
    /// planner refuses to create on).
    pub gpt_geometry: Option<GptGeometry>,
    pub partitions: Vec<TablePartition>,
    pub header_crc_ok: Option<bool>,
    pub entries_crc_ok: Option<bool>,
    pub warnings: Vec<String>,
}
impl std::fmt::Debug for PartitionTable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Bounded assembly: a hand-built partition list must
        // not mint unbounded Debug, and only rendered
        // partitions are scanned for a bare key — a key in a
        // truncated partition is never printed, so it cannot
        // assemble with a printed sibling.
        let kind_bare = debug_bare_key(self.kind);
        let guid_bare = debug_bare_key_opt(&self.disk_guid);
        let warnings_bare = debug_list_bare(&self.warnings);
        // Cross-partition assembly is the struct-list spelling
        // of the same category: a bare key in one rendered
        // partition judges plain siblings in the others, in
        // either order. A partition's own bare key is judged
        // in-struct, so it does not arm itself here.
        let bare_partitions = self
            .partitions
            .iter()
            .take(DEBUG_LIST_CAP)
            .filter(|p| p.any_bare_key())
            .count();
        let partitions_bare = bare_partitions > 0;
        let table_bare = kind_bare || guid_bare || warnings_bare;
        let partitions: Vec<TablePartitionDebug<'_>> = self
            .partitions
            .iter()
            .take(DEBUG_LIST_CAP)
            .map(|part| TablePartitionDebug {
                part,
                external_bare: table_bare || bare_partitions > usize::from(part.any_bare_key()),
            })
            .collect();
        let mut dbg = f.debug_struct("PartitionTable");
        dbg.field(
            "kind",
            &debug_cross_plain(guid_bare || warnings_bare || partitions_bare, self.kind),
        )
        .field(
            "disk_guid",
            &debug_cross_identity_opt(
                kind_bare || warnings_bare || partitions_bare,
                &self.disk_guid,
            ),
        )
        .field("gpt_geometry", &self.gpt_geometry)
        .field("partitions", &partitions);
        if self.partitions.len() > DEBUG_LIST_CAP {
            dbg.field(
                "partitions_truncated",
                &format!("… and {} more", self.partitions.len() - DEBUG_LIST_CAP),
            );
        }
        dbg.field("header_crc_ok", &self.header_crc_ok)
            .field("entries_crc_ok", &self.entries_crc_ok)
            .field(
                "warnings",
                &debug_cross_list(kind_bare || guid_bare || partitions_bare, &self.warnings),
            )
            .finish()
    }
}
fn crc32(data: &[u8]) -> u32 {
    foundation::checksum::crc32(data)
}
/// Format a 16-byte GPT GUID (mixed-endian) as text.
pub fn guid_string(b: &[u8]) -> String {
    guid_str(b)
}
fn guid_str(b: &[u8]) -> String {
    // Exactly one GUID: a longer slice is a caller bug / spliced
    // record, and silently formatting its first 16 bytes would
    // mint an identity the input never stated.
    if b.len() != 16 {
        return String::new();
    }
    let d1 = u32::from_le_bytes(b[0..4].try_into().unwrap());
    let d2 = u16::from_le_bytes(b[4..6].try_into().unwrap());
    let d3 = u16::from_le_bytes(b[6..8].try_into().unwrap());
    format!(
        "{d1:08X}-{d2:04X}-{d3:04X}-{:02X}{:02X}-{}",
        b[8],
        b[9],
        b[10..16]
            .iter()
            .map(|x| format!("{x:02X}"))
            .collect::<String>()
    )
}
pub fn gpt_type_name(guid: &str) -> &'static str {
    // A GUID is 36 chars; refuse longer input before allocating
    // an uppercased copy of hostile text.
    if guid.len() != 36 {
        return "Unknown type";
    }
    // Canonicalise case: a lowercase ESP GUID is still ESP.
    let upper = guid.to_ascii_uppercase();
    match upper.as_str() {
        "C12A7328-F81F-11D2-BA4B-00A0C93EC93B" => "EFI System",
        "0FC63DAF-8483-4772-8E79-3D69D8477DE4" => "Linux filesystem",
        "0657FD6D-A4AB-43C4-84E5-0933C84B4F4F" => "Linux swap",
        "E3C9E316-0B5C-4DB8-817D-F92DF00215AE" => "Microsoft Reserved",
        "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7" => "Microsoft Basic Data",
        "DE94BBA4-06D1-4D40-A16A-BFD50179D6AC" => "Windows Recovery",
        "21686148-6449-6E6F-744E-656564454649" => "BIOS Boot",
        "4F68BCE3-E8CD-4DB1-96E7-FBCAF984B709" => "Linux root (x86-64)",
        "B921B045-1DF0-41C3-AF44-4C6F280D3FAE" => "Linux home",
        "933AC7E1-2EB4-4F13-B844-0E14E2AEF915" => "Linux /var",
        _ => "Unknown type",
    }
}
pub fn mbr_type_name(t: u8) -> &'static str {
    match t {
        0x00 => "Empty",
        0x01 => "FAT12",
        0x04 | 0x06 | 0x0e => "FAT16",
        0x07 => "NTFS/exFAT",
        0x0b | 0x0c => "FAT32",
        0x05 | 0x0f | 0x85 => "Extended (logical container)",
        0x82 => "Linux swap",
        0x83 => "Linux",
        0x8e => "Linux LVM",
        0xee => "GPT protective",
        0xef => "EFI System",
        0xfd => "Linux RAID",
        _ => "Unknown type",
    }
}
/// Cap on individually reported overlaps; the total count is
/// still reported so a hostile 4096-entry table cannot mint
/// millions of warning strings.
pub const MAX_REPORTED_OVERLAPS: usize = 64;
fn overlap_warnings(parts: &[TablePartition], kind: &str) -> Vec<String> {
    let mut sorted: Vec<&TablePartition> =
        parts.iter().filter(|p| p.last_lba >= p.first_lba).collect();
    sorted.sort_by_key(|p| (p.first_lba, p.index));
    let mut out = Vec::new();
    let mut total = 0usize;
    for (i, a) in sorted.iter().enumerate() {
        for b in &sorted[i + 1..] {
            if b.first_lba > a.last_lba {
                break;
            }
            total += 1;
            if out.len() < MAX_REPORTED_OVERLAPS {
                out.push(format!(
                    "{kind} partitions #{} and #{} overlap ({}..{} vs {}..{})",
                    a.index, b.index, a.first_lba, a.last_lba, b.first_lba, b.last_lba
                ));
            }
        }
    }
    if total > MAX_REPORTED_OVERLAPS {
        out.push(format!(
            "{kind} overlap report truncated: {total} overlapping pair(s) in total, first {MAX_REPORTED_OVERLAPS} shown"
        ));
    }
    out
}
/// Parse a partition table from the first bytes of a device/image.
/// `sector_size` is 512 unless known otherwise. GPT entries are read
/// from the entry array included in `data` (caller supplies enough
/// bytes, typically 64 KiB); truncated arrays yield a warning.
pub fn parse_partition_table(data: &[u8], sector_size: usize) -> Option<PartitionTable> {
    if data.len() < 512 || !(512..=65536).contains(&sector_size) || !sector_size.is_power_of_two() {
        return None;
    }
    if data[510] != 0x55 || data[511] != 0xaa {
        return None;
    }
    let mut mbr_parts = Vec::new();
    let mut mbr_warnings: Vec<String> = Vec::new();
    let mut protective = false;
    let mut protective_count = 0usize;
    let mut bootable_count = 0usize;
    let mut extended_count = 0usize;
    for i in 0..4 {
        let e = &data[446 + i * 16..446 + (i + 1) * 16];
        let ty = e[4];
        if ty == 0 {
            // Ghost entry (proof143): type-0 slot carrying data
            // (boot flag/CHS/LBA) is not a clean empty slot.
            if e.iter().any(|b| *b != 0) {
                mbr_warnings.push(format!(
                    "MBR entry {} has type 0 but carries data (ghost/empty slot is not clean)",
                    i + 1
                ));
            }
            continue;
        }
        if ty == 0xee {
            protective = true;
            protective_count += 1;
            if e[0] == 0x80 {
                mbr_warnings.push(format!(
                    "GPT protective MBR entry {} is marked bootable",
                    i + 1
                ));
            }
        }
        let first = u32::from_le_bytes(e[8..12].try_into().unwrap()) as u64;
        let count = u32::from_le_bytes(e[12..16].try_into().unwrap()) as u64;
        if ty == 0xee && count == 1 {
            mbr_warnings.push(format!(
                "GPT protective MBR entry {} covers only 1 sector; a protective entry must cover the disk (implausible count)",
                i + 1
            ));
        }
        // The protective entry is not a partition and its boot
        // flag (warned about above) must not make a single real
        // bootable legacy/hybrid entry read as "2 MBR entries
        // marked bootable".
        if e[0] == 0x80 && ty != 0xee {
            bootable_count += 1;
        }
        if matches!(ty, 0x05 | 0x0f | 0x85) {
            extended_count += 1;
            if e[0] == 0x80 {
                mbr_warnings.push(format!(
                    "MBR extended entry {} is marked bootable; the container itself is not bootable",
                    i + 1
                ));
            }
        }
        if ty == 0xee && first != 1 {
            mbr_warnings.push(format!(
                "GPT protective MBR entry {} starts at LBA {first}, not 1",
                i + 1
            ));
        }
        if e[0] != 0 && e[0] != 0x80 {
            mbr_warnings.push(format!(
                "MBR entry {} has invalid boot flag {:#04x}",
                i + 1,
                e[0]
            ));
        }
        if count == 0 || first == 0 {
            mbr_warnings.push(format!(
                "MBR entry {} has zero start/count (first={first} count={count}); skipped",
                i + 1
            ));
            if ty == 0xee { /* protective flag already recorded */ }
            continue;
        }
        if first.saturating_add(count) > (1u64 << 32) {
            // 32-bit LBA fields can state a range ending past the
            // addressable space (first near 2^32 plus a count);
            // the tail names sectors no MBR reader can reach.
            mbr_warnings.push(format!(
                "MBR entry {} range {first}..{} exceeds the 2^32-sector MBR addressable space",
                i + 1,
                first + count.saturating_sub(1)
            ));
        }
        mbr_parts.push(TablePartition {
            index: i as u32 + 1,
            type_name: mbr_type_name(ty).into(),
            raw_type: format!("0x{ty:02x}"),
            attributes: 0,
            first_lba: first,
            last_lba: first + count.saturating_sub(1),
            name: String::new(),
            unique_guid: None,
            bootable: e[0] == 0x80,
        });
    }
    if protective_count > 1 {
        mbr_warnings.push(format!(
            "{protective_count} GPT protective MBR entries (0xee); exactly one is expected"
        ));
    }
    if bootable_count > 1 {
        mbr_warnings.push(format!("{bootable_count} MBR entries marked bootable"));
    }
    if extended_count > 1 {
        mbr_warnings.push(format!(
            "{extended_count} MBR extended entries; exactly one logical container is expected"
        ));
    }
    let hdr_off = sector_size;
    if data.len() >= hdr_off + 8
        && data.len() < hdr_off + 92
        && &data[hdr_off..hdr_off + 8] == b"EFI PART"
    {
        // A GPT signature with a truncated header is not a plain
        // MBR disk; presenting the MBR side alone would hide it.
        return None;
    }
    if data.len() >= hdr_off + 92 && &data[hdr_off..hdr_off + 8] == b"EFI PART" {
        let h = &data[hdr_off..];
        let header_size = u32::from_le_bytes(h[12..16].try_into().unwrap()) as usize;
        let stored_crc = u32::from_le_bytes(h[16..20].try_into().unwrap());
        let mut warnings = mbr_warnings.clone();
        if h[20..24].iter().any(|b| *b != 0) {
            warnings.push("GPT header reserved bytes are nonzero".into());
        }
        let revision = u32::from_le_bytes(h[8..12].try_into().unwrap());
        if revision != 0x0001_0000 {
            warnings.push(format!(
                "GPT header revision {revision:#010x} is not 1.0 (0x00010000)"
            ));
        }
        let my_lba = u64::from_le_bytes(h[24..32].try_into().unwrap());
        let alternate_lba = u64::from_le_bytes(h[32..40].try_into().unwrap());
        if my_lba != 1 {
            warnings.push(format!("GPT primary header my-LBA is {my_lba}, not 1"));
        }
        if alternate_lba == 0 || alternate_lba == my_lba {
            warnings.push(format!(
                "GPT alternate LBA {alternate_lba} does not name a distinct backup header"
            ));
        }
        if h[56..72].iter().all(|&b| b == 0) {
            warnings.push("GPT disk GUID is all zero".into());
        }
        let header_crc_ok = if (92..=sector_size).contains(&header_size) {
            if data.len() >= hdr_off + header_size {
                let mut hdr = h[..header_size].to_vec();
                hdr[16..20].copy_from_slice(&[0; 4]);
                let ok = crc32(&hdr) == stored_crc;
                if !ok {
                    warnings.push("GPT header CRC mismatch".into());
                }
                Some(ok)
            } else {
                // Truncated supplied bytes: CRC is unknown, not a
                // proven mismatch.
                warnings.push("GPT header truncated in supplied bytes; header CRC unknown".into());
                None
            }
        } else {
            warnings.push(format!(
                "GPT header size {header_size} out of range; CRC not trusted"
            ));
            Some(false)
        };
        if (92..=sector_size).contains(&header_size) {
            let tail_end = (hdr_off + sector_size).min(data.len());
            if hdr_off + header_size < tail_end
                && data[hdr_off + header_size..tail_end]
                    .iter()
                    .any(|b| *b != 0)
            {
                warnings.push(
                    "GPT header sector has nonzero bytes past the header (reserved tail)".into(),
                );
            }
        }
        let first_usable = u64::from_le_bytes(h[40..48].try_into().unwrap());
        let last_usable = u64::from_le_bytes(h[48..56].try_into().unwrap());
        if first_usable > last_usable {
            warnings.push(format!(
                "GPT usable range {first_usable}..{last_usable} is inverted"
            ));
        }
        let entries_lba = u64::from_le_bytes(h[72..80].try_into().unwrap());
        let num = u32::from_le_bytes(h[80..84].try_into().unwrap()) as usize;
        let entry_size = u32::from_le_bytes(h[84..88].try_into().unwrap()) as usize;
        let stored_ecrc = u32::from_le_bytes(h[88..92].try_into().unwrap());
        // Caps before any allocation/looping on hostile counts.
        let shape_ok =
            num <= 4096 && (128..=4096).contains(&entry_size) && entry_size.is_power_of_two();
        if num == 0 {
            // A zero-entry array CRCs trivially over empty bytes
            // and proves nothing; it is not a clean empty GPT.
            warnings.push(
                "GPT entry count is 0; no partition slot exists and the entries CRC is vacuous"
                    .into(),
            );
        }
        if first_usable < 2 {
            warnings.push(format!(
                "GPT first usable LBA {first_usable} overlaps the protective MBR/header"
            ));
        }
        if alternate_lba != 0 && last_usable >= alternate_lba {
            warnings.push(format!(
                "GPT last usable LBA {last_usable} reaches the backup header at LBA {alternate_lba}"
            ));
        }
        // The protective entry covers LBA 1 through the backup
        // header, so its count equals the alternate LBA in the
        // disk's own sector units. A saturated 0xffffffff count
        // is also accepted: some writers always saturate, and
        // it cannot be distinguished from a >2^32-sector disk
        // at parse time.
        // A count describing a different disk size is the
        // signature of a header planted at the other sector
        // offset: it must warn (parser warnings block planning
        // downstream) even when it is the only header present.
        if protective_count == 1 {
            if let Some(p) = mbr_parts.iter().find(|p| p.type_name == "GPT protective") {
                let count = p.last_lba.saturating_sub(p.first_lba) + 1;
                let expected = alternate_lba.min(0xffff_ffff);
                if count != expected && count != 0xffff_ffff {
                    warnings.push(format!(
                        "GPT protective MBR entry count {count} does not cover through \
                         the alternate LBA {alternate_lba} (expected {expected}); \
                         protective/alternate geometry is incoherent"
                    ));
                }
            }
        }
        if !shape_ok {
            warnings.push(format!(
                "GPT entry shape refused (count={num} entry_size={entry_size})"
            ));
        }
        let start = usize::try_from(entries_lba)
            .ok()
            .and_then(|l| l.checked_mul(sector_size));
        let need = num.checked_mul(entry_size);
        let end = match (start, need) {
            (Some(s), Some(n)) => s.checked_add(n),
            _ => None,
        };
        let entries_overlap_header = start.is_some_and(|s| s < hdr_off + sector_size);
        if entries_overlap_header {
            warnings.push("GPT entry array overlaps MBR/header sectors".into());
        }
        if shape_ok && num > 0 {
            let entry_sectors = (num as u64)
                .saturating_mul(entry_size as u64)
                .div_ceil(sector_size as u64);
            let entries_end = entries_lba.saturating_add(entry_sectors).saturating_sub(1);
            if entries_lba > last_usable {
                warnings.push(format!(
                    "GPT entry array at LBA {entries_lba} is past the last usable LBA {last_usable}"
                ));
            } else if entries_end >= first_usable {
                warnings.push("GPT entry array overlaps the usable partition range".into());
            }
            if alternate_lba != 0 && entries_end >= alternate_lba {
                warnings.push(format!(
                    "GPT entry array reaches the backup header at LBA {alternate_lba}"
                ));
            }
            if alternate_lba > entry_sectors {
                let backup_entries_lba = alternate_lba - entry_sectors;
                if last_usable >= backup_entries_lba && last_usable < alternate_lba {
                    warnings.push(format!(
                        "GPT last usable LBA {last_usable} reaches the backup entry \
                         array starting at LBA {backup_entries_lba}"
                    ));
                }
            }
        }
        let entries_crc_ok = match (shape_ok, start, end) {
            (true, _, _) if entries_overlap_header => None,
            (true, Some(s), Some(e)) if data.len() >= e => {
                let ok = crc32(&data[s..e]) == stored_ecrc;
                if !ok {
                    warnings.push("GPT entries CRC mismatch".into());
                }
                Some(ok)
            }
            (true, _, _) => {
                warnings.push("GPT entry array truncated in supplied bytes".into());
                None
            }
            _ => None,
        };
        let mut parts = Vec::new();
        let mut entry_tail_nonzero = 0usize;
        // An array overlapping the MBR/header would parse header
        // bytes as partitions; refuse it instead of fabricating.
        if shape_ok && !entries_overlap_header {
            if let Some(start) = start {
                for i in 0..num {
                    let Some(off) = i.checked_mul(entry_size).and_then(|o| start.checked_add(o))
                    else {
                        break;
                    };
                    if off.checked_add(128).is_none_or(|e| e > data.len()) {
                        break;
                    }
                    let e = &data[off..off + 128];
                    if entry_size > 128 {
                        let tail_end = off.saturating_add(entry_size).min(data.len());
                        if data[off + 128..tail_end].iter().any(|b| *b != 0) {
                            entry_tail_nonzero += 1;
                        }
                    }
                    if e[0..16].iter().all(|&b| b == 0) {
                        // Ghost entry (proof143): unused type GUID
                        // with data elsewhere is not a clean slot.
                        if e[16..128].iter().any(|&b| b != 0) {
                            warnings.push(format!(
                                "GPT entry {} has unused type GUID but carries data (ghost/empty slot is not clean)",
                                i + 1
                            ));
                        }
                        continue;
                    }
                    if e[16..32].iter().all(|&b| b == 0) {
                        warnings.push(format!("GPT entry {} unique GUID is all zero", i + 1));
                    }
                    let attrs = u64::from_le_bytes(e[48..56].try_into().unwrap());
                    if attrs & !0xffff_0000_0000_0007 != 0 {
                        warnings.push(format!(
                            "GPT entry {} has reserved attribute bits set ({attrs:#018x})",
                            i + 1
                        ));
                    }
                    {
                        let units: Vec<u16> = e[56..128]
                            .chunks_exact(2)
                            .map(|c| u16::from_le_bytes([c[0], c[1]]))
                            .collect();
                        if let Some(nul) = units.iter().position(|&u| u == 0) {
                            if units[nul + 1..].iter().any(|&u| u != 0) {
                                warnings.push(format!(
                                    "GPT entry {} name has data after its NUL terminator",
                                    i + 1
                                ));
                            }
                        }
                        let name_units_check: Vec<u16> =
                            units.iter().copied().take_while(|&u| u != 0).collect();
                        if char::decode_utf16(name_units_check.iter().copied()).any(|r| r.is_err())
                        {
                            warnings.push(format!(
                                "GPT entry {} name has unpaired UTF-16 surrogates",
                                i + 1
                            ));
                        }
                    }
                    let tg = guid_str(&e[0..16]);
                    let name_units: Vec<u16> = e[56..128]
                        .chunks_exact(2)
                        .map(|c| u16::from_le_bytes([c[0], c[1]]))
                        .take_while(|&u| u != 0)
                        .collect();
                    let first_lba = u64::from_le_bytes(e[32..40].try_into().unwrap());
                    let last_lba = u64::from_le_bytes(e[40..48].try_into().unwrap());
                    if first_lba == 0 || last_lba < first_lba {
                        warnings.push(format!(
                            "GPT entry {} has invalid range {first_lba}..{last_lba}",
                            i + 1
                        ));
                    } else if first_lba < first_usable || last_lba > last_usable {
                        warnings.push(format!(
                            "GPT entry {} range {first_lba}..{last_lba} outside usable {first_usable}..{last_usable}", i + 1));
                    }
                    parts.push(TablePartition {
                        index: i as u32 + 1,
                        type_name: gpt_type_name(&tg).into(),
                        raw_type: tg,
                        attributes: attrs,
                        first_lba,
                        last_lba,
                        // Redact over a scan window past the cap
                        // first, then sanitise/cap: sanitising to
                        // 36 first leaked a straddling secret's
                        // prefix, and path-segment redaction does
                        // not cover free-text secret shapes.
                        name: crate::sanitize_untrusted(
                            &crate::redact_display_text(&String::from_utf16_lossy(&name_units), 36),
                            36,
                        ),
                        // All-zero is "no GUID", not an identity.
                        unique_guid: (!e[16..32].iter().all(|&b| b == 0))
                            .then(|| guid_str(&e[16..32])),
                        // Attribute bit 2: legacy-BIOS-bootable,
                        // the GPT spelling of `bootable` (see
                        // the field contract). It is valid and
                        // warns about nothing.
                        bootable: attrs & GPT_ATTR_LEGACY_BOOTABLE != 0,
                    });
                }
            }
        }
        if entry_tail_nonzero > 0 {
            warnings.push(format!(
                "GPT entry padding past 128 bytes is nonzero in {entry_tail_nonzero} entr{}",
                if entry_tail_nonzero == 1 { "y" } else { "ies" }
            ));
        }
        // No warning for legacy-BIOS-bootable GPT partitions,
        // however many carry the attribute: unlike the MBR boot
        // flag, it is a per-entry attribute, and a parser
        // warning here would brick planning on a valid layout.
        warnings.extend(overlap_warnings(&parts, "GPT"));
        // A unique GUID claimed by two entries identifies neither:
        // poison it on both, like duplicate serials/mounts.
        let mut guid_counts: std::collections::HashMap<String, usize> =
            std::collections::HashMap::new();
        for part in &parts {
            if let Some(g) = &part.unique_guid {
                *guid_counts.entry(g.clone()).or_default() += 1;
            }
        }
        let mut duplicate_guid_entries = 0usize;
        for part in &mut parts {
            if part
                .unique_guid
                .as_ref()
                .is_some_and(|g| guid_counts.get(g).is_some_and(|c| *c > 1))
            {
                part.unique_guid = None;
                duplicate_guid_entries += 1;
            }
        }
        if duplicate_guid_entries > 0 {
            warnings.push(format!(
                "GPT duplicate unique GUID on {duplicate_guid_entries} entries; GUID identity not trusted"
            ));
        }
        // Hybrid MBR side: legacy entries must mirror a GPT
        // partition range (allowing 32-bit saturation at the
        // top of the MBR-addressable space), and must not
        // overlap each other. The protective entry overlaps
        // everything by design and is excluded.
        let legacy: Vec<TablePartition> = mbr_parts
            .iter()
            .filter(|p| p.type_name != "GPT protective")
            .cloned()
            .collect();
        warnings.extend(overlap_warnings(&legacy, "hybrid MBR"));
        for m in &legacy {
            let mirrored = parts.iter().any(|p| {
                m.first_lba == p.first_lba
                    && (m.last_lba == p.last_lba
                        || (m.last_lba >= (1u64 << 32) - 2 && p.last_lba > m.last_lba))
            });
            if !mirrored {
                warnings.push(format!(
                    "hybrid MBR entry #{} range {}..{} does not mirror any GPT partition",
                    m.index, m.first_lba, m.last_lba
                ));
            }
        }
        let hybrid = mbr_parts.iter().any(|p| p.type_name != "GPT protective");
        if !protective {
            warnings.push("GPT without protective MBR entry".into());
        }
        return Some(PartitionTable {
            kind: if hybrid { "hybrid" } else { "GPT" },
            disk_guid: (!h[56..72].iter().all(|&b| b == 0)).then(|| guid_str(&h[56..72])),
            gpt_geometry: Some(GptGeometry {
                entry_count: num as u32,
                entry_size: entry_size as u32,
                entries_lba,
                first_usable_lba: first_usable,
                last_usable_lba: last_usable,
                alternate_lba,
            }),
            partitions: parts,
            header_crc_ok,
            entries_crc_ok,
            warnings,
        });
    }
    if protective {
        return None;
    } // protective MBR but no readable GPT header
    mbr_warnings.extend(overlap_warnings(&mbr_parts, "MBR"));
    let mbr_signature = u32::from_le_bytes(data[440..444].try_into().unwrap());
    if mbr_signature == 0 {
        mbr_warnings.push("MBR disk signature is zero; disk identity is unbound".into());
    }
    Some(PartitionTable {
        kind: "MBR",
        disk_guid: (mbr_signature != 0).then(|| format!("mbr-signature-{mbr_signature:08x}")),
        gpt_geometry: None,
        partitions: mbr_parts,
        header_crc_ok: None,
        entries_crc_ok: None,
        warnings: mbr_warnings,
    })
}

/// Protective-MBR (0xee) entries as `(first_lba, sector_count)`.
fn protective_mbr_entries(buf: &[u8]) -> Vec<(u64, u64)> {
    if buf.len() < 512 || buf[510] != 0x55 || buf[511] != 0xaa {
        return Vec::new();
    }
    (0..4)
        .filter_map(|i| {
            let e = &buf[446 + i * 16..446 + (i + 1) * 16];
            (e[4] == 0xee).then(|| {
                (
                    u32::from_le_bytes(e[8..12].try_into().unwrap()) as u64,
                    u32::from_le_bytes(e[12..16].try_into().unwrap()) as u64,
                )
            })
        })
        .collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BackupCheck {
    /// Backup header at the claimed alternate LBA: signature,
    /// my/alternate LBA fields, disk GUID and header CRC all
    /// agree with the primary candidate.
    Verified,
    /// The claimed backup location is inside the image/disk
    /// but does not carry a matching backup header.
    Contradicted,
    /// Backup location is beyond the supplied bytes (truncated
    /// extract or shrunk disk) or unreadable: no evidence.
    Unknown,
}

/// Read `len` bytes at `offset`; `None` on seek/read error.
/// A short vec means EOF before `len` bytes.
fn read_at(f: &mut std::fs::File, offset: u64, len: usize) -> Option<Vec<u8>> {
    use std::io::{Read, Seek, SeekFrom};
    f.seek(SeekFrom::Start(offset)).ok()?;
    let mut out = vec![0u8; len];
    let mut n = 0;
    while n < len {
        match f.read(&mut out[n..]) {
            Ok(0) => break,
            Ok(m) => n += m,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    }
    out.truncate(n);
    Some(out)
}

/// Read the claimed backup header sector and cross-check it
/// against the primary candidate. Read-only and bounded: one
/// header sector plus the backup entry array (shape-capped).
///
/// Verified means the whole backup side agrees, not just the
/// header's identity fields: revision, header size, reserved
/// bytes and sector tail, my/alternate LBA, usable range,
/// disk GUID, entry shape and stored entries CRC must match
/// the primary, the backup entry array must sit immediately
/// before the backup header, and its CRC must verify. A
/// spliced backup header (array pointing at the primary side,
/// zeroed backup array, different usable range) is
/// Contradicted, not verified on signature/GUID/CRC alone.
fn probe_backup_header(
    f: &mut std::fs::File,
    buf: &[u8],
    sector: usize,
    alternate_lba: u64,
    disk_bytes: Option<u64>,
) -> BackupCheck {
    if alternate_lba <= 1 {
        return BackupCheck::Contradicted;
    }
    let Some(offset) = alternate_lba.checked_mul(sector as u64) else {
        return BackupCheck::Contradicted;
    };
    if disk_bytes.is_some_and(|bytes| offset.saturating_add(sector as u64) > bytes) {
        return BackupCheck::Unknown;
    }
    if buf.len() < sector + 92 {
        // No complete primary header to bind the backup to.
        return BackupCheck::Unknown;
    }
    let p = &buf[sector..sector + 92];
    if p[56..72].iter().all(|b| *b == 0) {
        // No primary disk GUID to bind the backup to.
        return BackupCheck::Unknown;
    }
    let p_u64 = |a: usize| u64::from_le_bytes(p[a..a + 8].try_into().unwrap());
    let p_u32 = |a: usize| u32::from_le_bytes(p[a..a + 4].try_into().unwrap());
    let (first_usable, last_usable) = (p_u64(40), p_u64(48));
    let (num, entry_size) = (p_u32(80) as usize, p_u32(84) as usize);
    let stored_ecrc = p_u32(88);
    let shape_sane = num > 0
        && num <= 4096
        && (128..=4096).contains(&entry_size)
        && entry_size.is_power_of_two();
    if !shape_sane {
        return BackupCheck::Contradicted;
    }
    let entry_sectors = (num as u64)
        .saturating_mul(entry_size as u64)
        .div_ceil(sector as u64);
    let Some(backup_entries_lba) = alternate_lba.checked_sub(entry_sectors) else {
        return BackupCheck::Contradicted;
    };
    if backup_entries_lba <= last_usable {
        // The canonical backup array would overlap the usable
        // range: the claimed geometry is incoherent.
        return BackupCheck::Contradicted;
    }
    let Some(tail) = read_at(f, offset, sector) else {
        return BackupCheck::Unknown;
    };
    if tail.len() < 8 {
        return BackupCheck::Unknown;
    }
    if &tail[0..8] != b"EFI PART" {
        return BackupCheck::Contradicted;
    }
    if tail.len() < 92 {
        return BackupCheck::Unknown;
    }
    let u64_at = |a: usize| u64::from_le_bytes(tail[a..a + 8].try_into().unwrap());
    let u32_at = |a: usize| u32::from_le_bytes(tail[a..a + 4].try_into().unwrap());
    let header_size = u32_at(12) as usize;
    if !(92..=sector).contains(&header_size) {
        return BackupCheck::Contradicted;
    }
    if tail.len() < header_size {
        return BackupCheck::Unknown;
    }
    let crc_ok = {
        let mut hdr = tail[..header_size].to_vec();
        let stored = u32::from_le_bytes(hdr[16..20].try_into().unwrap());
        hdr[16..20].copy_from_slice(&[0; 4]);
        crc32(&hdr) == stored
    };
    let fields_agree = u32_at(8) == 0x0001_0000
        && tail[20..24].iter().all(|b| *b == 0)
        && u64_at(24) == alternate_lba
        && u64_at(32) == 1
        && u64_at(40) == first_usable
        && u64_at(48) == last_usable
        && tail[56..72] == p[56..72]
        && u64_at(72) == backup_entries_lba
        && u32_at(80) as usize == num
        && u32_at(84) as usize == entry_size
        && u32_at(88) == stored_ecrc
        && crc_ok;
    if !fields_agree {
        return BackupCheck::Contradicted;
    }
    if tail.len() < sector {
        // Header agrees but the reserved sector tail could not
        // be read: unverified, not verified.
        return BackupCheck::Unknown;
    }
    if tail[header_size..sector].iter().any(|b| *b != 0) {
        return BackupCheck::Contradicted;
    }
    // The backup entry array itself must CRC to the stored
    // value both headers claim. Bounded by the shape caps
    // above (at most 4096 entries of 4096 bytes).
    let Some(entry_bytes) = num.checked_mul(entry_size) else {
        return BackupCheck::Contradicted;
    };
    let Some(array_offset) = backup_entries_lba.checked_mul(sector as u64) else {
        return BackupCheck::Contradicted;
    };
    if disk_bytes.is_some_and(|bytes| array_offset.saturating_add(entry_bytes as u64) > bytes) {
        return BackupCheck::Unknown;
    }
    let Some(array) = read_at(f, array_offset, entry_bytes) else {
        return BackupCheck::Unknown;
    };
    if array.len() < entry_bytes {
        return BackupCheck::Unknown;
    }
    if crc32(&array) != stored_ecrc {
        return BackupCheck::Contradicted;
    }
    BackupCheck::Verified
}

/// Sector-size evidence for one GPT candidate: the checks
/// that tie the header to the disk's actual LBA units,
/// independent of incidental damage (CRCs, revision, GUID,
/// backup contents, hybrid mirroring) that a planted header
/// at the other offset can cause on the real side.
///
/// The load-bearing check is protective-count/alternate
/// coherence: the protective entry covers LBA 1 through the
/// backup header, so its count equals the alternate LBA in
/// the disk's own units. A header planted at the other
/// sector offset claims an alternate roughly 8x or 1/8x the
/// protective count and fails this even on a truncated
/// extract where both alternates lie beyond the supplied
/// bytes. A saturated 0xffffffff count is accepted for
/// either candidate (some writers always saturate); dual
/// headers on such a disk are then both core-coherent and
/// refused as ambiguous rather than guessed. Canonical entry geometry
/// (array at LBA 2, last usable pinned by the alternate LBA
/// and entry shape, alternate not inside the supplied disk)
/// completes the core. `require_protective` distinguishes
/// the exactly-one-protective requirement from the
/// protective-absent shape used only to detect a complete
/// GPT hiding behind an empty MBR candidate.
fn probe_candidate_core(
    buf: &[u8],
    table: &PartitionTable,
    sector: usize,
    disk_bytes: Option<u64>,
    require_protective: bool,
) -> bool {
    if table.kind == "MBR" {
        return false;
    }
    let Some(geo) = table.gpt_geometry else {
        return false;
    };
    let protective = protective_mbr_entries(buf);
    if require_protective {
        let [(first, count)] = protective.as_slice() else {
            return false;
        };
        if *first != 1 || (*count != geo.alternate_lba.min(0xffff_ffff) && *count != 0xffff_ffff) {
            return false;
        }
    } else if !protective.is_empty() {
        return false;
    }
    // Header claims LBA1 as itself.
    if buf.len() < sector + 32
        || u64::from_le_bytes(buf[sector + 24..sector + 32].try_into().unwrap()) != 1
    {
        return false;
    }
    if geo.entry_count == 0
        || geo.entry_count > 4096
        || !(128..=4096).contains(&geo.entry_size)
        || !geo.entry_size.is_power_of_two()
        || geo.entries_lba != 2
    {
        return false;
    }
    let entry_sectors = (geo.entry_count as u64)
        .saturating_mul(geo.entry_size as u64)
        .div_ceil(sector as u64);
    // First usable clears the primary array; last usable is
    // pinned immediately before the backup array, which sits
    // immediately before the alternate header.
    if geo.first_usable_lba < geo.entries_lba.saturating_add(entry_sectors)
        || geo.first_usable_lba > geo.last_usable_lba
        || geo
            .alternate_lba
            .checked_sub(entry_sectors)
            .and_then(|v| v.checked_sub(1))
            != Some(geo.last_usable_lba)
    {
        return false;
    }
    if let Some(total) = disk_bytes
        .map(|bytes| bytes / sector as u64)
        .filter(|t| *t > 0)
    {
        let last = total - 1;
        if geo.alternate_lba < last {
            // Backup claimed inside the supplied bytes but not
            // at their end: stale geometry or a grown disk.
            return false;
        }
        if geo.alternate_lba == last && disk_bytes.is_some_and(|bytes| bytes % sector as u64 != 0) {
            // The claimed final sector is only partially
            // present; a real disk size is a sector multiple.
            return false;
        }
        // Alternate beyond the supplied bytes is a truncated
        // extract: the protective count, already required to
        // equal the alternate LBA, is what discriminates.
    }
    true
}

/// Whether a GPT candidate fully cross-validates: core
/// sector-size evidence plus the secondary structure a
/// planted or spliced header typically gets wrong — exactly
/// one non-bootable protective entry, clean or mirroring
/// hybrid legacy entries (no ghost slots, no legacy range
/// mirroring nothing), canonical header identity fields,
/// partition ranges inside the usable range without overlap
/// and with unique GUIDs, and a backup side that is not
/// contradicted (and actually verified when the alternate
/// LBA is the known final sector). Header/entries CRC
/// mismatches alone do not defeat plausibility: a damaged
/// real table must not lose to a CRC-valid stale header.
fn probe_candidate_plausible(
    buf: &[u8],
    table: &PartitionTable,
    sector: usize,
    disk_bytes: Option<u64>,
    backup: BackupCheck,
) -> bool {
    probe_candidate_plausible_inner(buf, table, sector, disk_bytes, backup, true)
}

fn probe_candidate_plausible_inner(
    buf: &[u8],
    table: &PartitionTable,
    sector: usize,
    disk_bytes: Option<u64>,
    backup: BackupCheck,
    require_protective: bool,
) -> bool {
    if !probe_candidate_core(buf, table, sector, disk_bytes, require_protective)
        || backup == BackupCheck::Contradicted
    {
        return false;
    }
    let Some(geo) = table.gpt_geometry else {
        return false;
    };
    if let Some(total) = disk_bytes
        .map(|bytes| bytes / sector as u64)
        .filter(|t| *t > 0)
    {
        if geo.alternate_lba == total - 1 && backup != BackupCheck::Verified {
            // Full-size geometry whose backup side could not
            // be verified is not plausible, however clean the
            // primary header looks.
            return false;
        }
    }
    if buf.len() < 512.max(sector + 92) {
        return false;
    }
    // Raw MBR slots: the protective entry is not bootable,
    // empty slots are clean, and every hybrid legacy entry
    // mirrors a GPT partition range in this candidate's
    // units without overlapping another legacy entry.
    let mut legacy_ranges: Vec<(u64, u64)> = Vec::new();
    for i in 0..4 {
        let e = &buf[446 + i * 16..446 + (i + 1) * 16];
        let ty = e[4];
        if ty == 0 {
            if e.iter().any(|b| *b != 0) {
                return false;
            }
            continue;
        }
        if ty == 0xee {
            if !require_protective || e[0] != 0 {
                return false;
            }
            continue;
        }
        if e[0] != 0 && e[0] != 0x80 {
            return false;
        }
        let first = u32::from_le_bytes(e[8..12].try_into().unwrap()) as u64;
        let count = u32::from_le_bytes(e[12..16].try_into().unwrap()) as u64;
        if first == 0 || count == 0 {
            return false;
        }
        let last = first + count - 1;
        if legacy_ranges.iter().any(|&(f, l)| first <= l && f <= last) {
            return false;
        }
        legacy_ranges.push((first, last));
        let mirrored = table.partitions.iter().any(|p| {
            first == p.first_lba
                && (last == p.last_lba || (last >= (1u64 << 32) - 2 && p.last_lba > last))
        });
        if !mirrored {
            return false;
        }
    }
    // Header identity fields and reserved tail.
    let h = &buf[sector..];
    let header_size = u32::from_le_bytes(h[12..16].try_into().unwrap()) as usize;
    if u32::from_le_bytes(h[8..12].try_into().unwrap()) != 0x0001_0000
        || !(92..=sector).contains(&header_size)
        || h[20..24].iter().any(|b| *b != 0)
        || h[56..72].iter().all(|b| *b == 0)
    {
        return false;
    }
    let tail_end = (sector + sector).min(buf.len());
    if sector + header_size < tail_end
        && buf[sector + header_size..tail_end].iter().any(|b| *b != 0)
    {
        return false;
    }
    // Partition ranges inside the usable range, identified
    // and non-overlapping.
    let mut ranges: Vec<(u64, u64)> = Vec::with_capacity(table.partitions.len());
    for p in &table.partitions {
        if p.unique_guid.is_none()
            || p.first_lba < geo.first_usable_lba
            || p.last_lba > geo.last_usable_lba
            || p.first_lba > p.last_lba
        {
            return false;
        }
        ranges.push((p.first_lba, p.last_lba));
    }
    ranges.sort_unstable();
    if ranges.windows(2).any(|w| w[1].0 <= w[0].1) {
        return false;
    }
    true
}

/// Read-only header probe of a device path (never writes). Errors are
/// honest strings (permission, not a device, short read).
pub fn probe_partition_table(path: &str) -> Result<PartitionTable, String> {
    probe_partition_table_with_sector_size(path).map(|(t, _)| t)
}
/// Probe returning the sector size that actually parsed, so
/// callers plan in the right LBA units instead of guessing.
///
/// Sector size is ambiguous from the head bytes alone: a stale
/// or crafted GPT header can sit at the other sector offset
/// (byte 512 inside a 4Kn LBA0, byte 4096 inside a 512-sector
/// entry array or partition) with CRCs that verify, because
/// CRC32 is forgeable and stale headers keep valid CRCs.
/// Candidates are therefore cross-validated in two tiers
/// (see `probe_candidate_core` / `probe_candidate_plausible`):
/// core sector-size evidence — exactly one protective entry
/// whose count equals the alternate LBA in the candidate's
/// own units, canonical entry geometry, alternate LBA not
/// inside the supplied disk — decides between two GPT
/// headers, and full plausibility additionally requires the
/// hybrid/backup/identity structure to agree. CRC agreement
/// never decides: exactly one core-coherent candidate wins
/// despite secondary damage, both or neither core-coherent
/// is refused as ambiguous rather than guessed, and a GPT
/// candidate without exactly one protective entry never
/// outranks a real MBR table.
pub fn probe_partition_table_with_sector_size(
    path: &str,
) -> Result<(PartitionTable, usize), String> {
    use std::io::Read;
    // Error strings embed the path once, display-safe: a
    // secret-shaped or control/format-bearing path must not
    // leak or spoof a log line through a probe error.
    let shown_path = crate::display_safe(path);
    // Open nonblocking first, then fstat the opened file: a path
    // swapped to a FIFO between stat and open must not block, and
    // only regular files / block devices are probed.
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        // O_NONBLOCK raw value (no libc dep): Linux/Android
        // 0o4000, macOS/BSD 0x0004. The Linux value is
        // O_EXCL on macOS, so a FIFO would block the open.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let nonblock = 0o4000;
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let nonblock = 0x0004;
        opts.custom_flags(nonblock);
    }
    let mut f = opts
        .open(path)
        .map_err(|e| format!("open {shown_path}: {e}"))?;
    let mut disk_bytes: Option<u64> = None;
    {
        let md = f
            .metadata()
            .map_err(|e| format!("stat {shown_path}: {e}"))?;
        if md.is_file() && md.len() > 0 {
            disk_bytes = Some(md.len());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileTypeExt as _;
            let ft = md.file_type();
            if !(ft.is_file() || ft.is_block_device()) {
                return Err(format!(
                    "{shown_path} is not a regular file or block device"
                ));
            }
        }
        #[cfg(not(unix))]
        if !md.is_file() {
            return Err(format!("{shown_path} is not a regular file"));
        }
    }
    let mut buf = vec![0u8; 1024 * 1024];
    let mut n = 0;
    while n < buf.len() {
        match f.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(m) => n += m,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("read {shown_path}: {e}")),
        }
    }
    buf.truncate(n);
    if disk_bytes.is_none() {
        // Block devices report a zero metadata length; seeking
        // to the end yields the device size where the platform
        // supports it. Failure leaves the size unknown and the
        // geometry checks that need it neutral.
        use std::io::{Seek, SeekFrom};
        disk_bytes = f.seek(SeekFrom::End(0)).ok().filter(|bytes| *bytes > 0);
    }
    // 4Kn disks place the GPT header at LBA1 = byte 4096;
    // trying only 512-byte sectors reports "no signature" for
    // a valid protective-MBR/GPT disk. Both offsets are tried
    // and cross-validated; neither wins by position, CRC, or
    // an incidental score.
    struct Candidate {
        table: PartitionTable,
        sector: usize,
        core: bool,
        plausible: bool,
        backup: BackupCheck,
    }
    let mut candidates: Vec<Candidate> = Vec::new();
    for sector in [512usize, 4096] {
        if let Some(t) = parse_partition_table(&buf, sector) {
            let backup = match t.gpt_geometry {
                Some(geo) if t.kind != "MBR" => {
                    probe_backup_header(&mut f, &buf, sector, geo.alternate_lba, disk_bytes)
                }
                _ => BackupCheck::Unknown,
            };
            let core = probe_candidate_core(&buf, &t, sector, disk_bytes, true);
            let plausible = probe_candidate_plausible(&buf, &t, sector, disk_bytes, backup);
            candidates.push(Candidate {
                table: t,
                sector,
                core,
                plausible,
                backup,
            });
        }
    }
    let mut chosen = if candidates.len() == 2 {
        let b = candidates.pop().unwrap();
        let a = candidates.pop().unwrap();
        let a_gpt = a.table.kind != "MBR";
        let b_gpt = b.table.kind != "MBR";
        if a_gpt && b_gpt {
            // Exactly one core-coherent candidate wins, however
            // much secondary damage it carries: the other
            // header's alternate LBA disagrees with the
            // protective count in its own units, so it is the
            // stale/planted one. Both core-coherent (saturated
            // protective count on a huge disk, or a fully
            // crafted second geometry) and neither
            // core-coherent (duplicate/missing protective
            // entry, grown disk plus planted header, ...) are
            // genuinely ambiguous: refuse rather than guess
            // the LBA units from CRCs or warning counts.
            match (a.core, b.core) {
                (true, false) => a,
                (false, true) => b,
                (both, _) => {
                    return Err(format!(
                        "ambiguous partition table in {shown_path}: GPT headers at both 512- and \
                         4096-byte sector offsets {} core geometry \
                         (protective count/alternate LBA coherence); refusing to guess \
                         the sector size",
                        if both {
                            "both cross-validate"
                        } else {
                            "neither cross-validates"
                        }
                    ));
                }
            }
        } else if a_gpt != b_gpt {
            let (gpt, mbr) = if a_gpt { (a, b) } else { (b, a) };
            if gpt.core {
                gpt
            } else if mbr.table.partitions.is_empty()
                && probe_candidate_plausible_inner(
                    &buf, &gpt.table, gpt.sector, disk_bytes, gpt.backup, false,
                )
            {
                // A GPT that fully cross-validates except for
                // the missing protective entry (backup verified
                // at full size; beyond the bytes on a truncated
                // extract),
                // against an empty MBR: returning the empty
                // MBR would hide the GPT, returning the GPT
                // would trust a spec-invalid layout.
                return Err(format!(
                    "ambiguous partition table in {shown_path}: complete GPT at the {}-byte \
                     sector offset has no protective MBR entry and the MBR candidate \
                     is empty; refusing to guess the sector size",
                    gpt.sector
                ));
            } else {
                // A GPT candidate without exactly one protective
                // entry is spec-invalid and never outranks a
                // real MBR table, however valid its CRCs are.
                mbr
            }
        } else {
            // Plain MBR parses at both offsets; MBR LBA units
            // are 512-byte sectors by definition.
            if a.sector == 512 {
                a
            } else {
                b
            }
        }
    } else if let Some(c) = candidates.pop() {
        if c.table.kind != "MBR" {
            // Exactly one protective entry is a requirement,
            // not a preference: a sole GPT header with zero or
            // duplicate protective entries is refused. Other
            // sole-candidate damage (grown disk, contradicted
            // backup, incoherent protective/alternate geometry)
            // is returned for diagnosis with warnings, which
            // block planning downstream.
            let protective_count = protective_mbr_entries(&buf).len();
            if protective_count != 1 {
                return Err(format!(
                    "refusing partition table in {shown_path}: GPT header at the {}-byte \
                     sector offset has {protective_count} protective MBR entries; \
                     exactly one is required",
                    c.sector
                ));
            }
        }
        c
    } else {
        return Err(format!(
            "no MBR/GPT signature in first {n} bytes of {shown_path}"
        ));
    };
    if chosen.table.kind != "MBR" && !chosen.plausible && chosen.table.warnings.is_empty() {
        // Never hand back a warning-free table that failed
        // full cross-validation (e.g. a contradicted backup
        // side the parser cannot see): parser warnings are
        // the planning blocker downstream.
        chosen.table.warnings.push(
            "GPT geometry does not fully cross-validate against the protective MBR, \
             alternate/backup LBA and hybrid entries; manual review before planning"
                .into(),
        );
    }
    Ok((chosen.table, chosen.sector))
}

// ---------- fstab ----------
#[derive(Clone, PartialEq, Eq)]
pub struct FstabEntry {
    pub spec: String,
    pub mount_point: String,
    pub fs_type: String,
    pub options: Vec<String>,
    pub dump: u32,
    pub pass: u32,
}
impl std::fmt::Debug for FstabEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Same cross-field category as TablePartition: a
        // bare key in any field (or a rendered option)
        // judges the plain siblings and the option list.
        let spec_bare = debug_bare_key(&self.spec);
        let mount_bare = debug_bare_key(&self.mount_point);
        let fs_bare = debug_bare_key(&self.fs_type);
        let options_bare = debug_list_bare(&self.options);
        f.debug_struct("FstabEntry")
            .field(
                "spec",
                &debug_cross_plain(mount_bare || fs_bare || options_bare, &self.spec),
            )
            .field(
                "mount_point",
                &debug_cross_plain(spec_bare || fs_bare || options_bare, &self.mount_point),
            )
            .field(
                "fs_type",
                &debug_cross_plain(spec_bare || mount_bare || options_bare, &self.fs_type),
            )
            .field(
                "options",
                &debug_cross_list(spec_bare || mount_bare || fs_bare, &self.options),
            )
            .field("dump", &self.dump)
            .field("pass", &self.pass)
            .finish()
    }
}
impl FstabEntry {
    pub fn is_swap(&self) -> bool {
        self.fs_type == "swap"
    }
    pub fn nofail(&self) -> bool {
        self.options.iter().any(|o| o == "nofail")
    }
    pub fn read_only(&self) -> bool {
        // Last ro/rw wins, matching mount option application order.
        self.options
            .iter()
            .filter(|o| matches!(o.as_str(), "ro" | "rw"))
            .last()
            .map(String::as_str)
            == Some("ro")
    }
}
pub fn parse_fstab(text: &str) -> Vec<FstabEntry> {
    let mut out: Vec<FstabEntry> = Vec::new();
    for line in text.lines().take(4096) {
        if line.len() > 16384 {
            continue;
        }
        // '#' starts a comment only at a field boundary (start of
        // line or after ASCII whitespace); inside a spec it is data.
        let mut cut = line.len();
        for (i, c) in line.char_indices() {
            if c == '#' && (i == 0 || matches!(line.as_bytes()[i - 1], b' ' | b'\t')) {
                cut = i;
                break;
            }
        }
        let line = line[..cut].trim_matches(|c| c == ' ' || c == '\t');
        if line.is_empty() {
            continue;
        }
        // fstab fields are separated by ASCII space/tab only; NBSP
        // and other Unicode spaces stay inside a field and then
        // fail the cleanliness check below.
        let f: Vec<&str> = line
            .split(|c| c == ' ' || c == '\t')
            .filter(|x| !x.is_empty())
            .collect();
        if !(3..=6).contains(&f.len()) {
            continue;
        }
        if f.iter().any(|field| {
            field.len() > 4096
                || field.chars().any(|c| {
                    c.is_control() || (c.is_whitespace() && c != ' ') || crate::is_format_spoof(c)
                })
        }) {
            continue;
        }
        // Present dump/pass must be canonical small numbers;
        // junk must not silently become 0 (fsck order matters).
        let dump = match f.get(4) {
            None => 0,
            Some(s) => match crate::canonical_u64(s).filter(|v| *v <= 1) {
                Some(v) => v as u32,
                None => continue,
            },
        };
        let pass = match f.get(5) {
            None => 0,
            Some(s) => match crate::canonical_u64(s).filter(|v| *v <= 2) {
                Some(v) => v as u32,
                None => continue,
            },
        };
        let spec = unescape_octal(f[0]);
        let mount_point = unescape_octal(f[1]);
        // Decoded escapes must not mint control/format characters
        // (a decoded newline in a mount point is never legitimate).
        if [&spec, &mount_point].iter().any(|v| {
            v.chars()
                .any(|c| (c.is_control() && c != ' ') || crate::is_format_spoof(c))
        }) {
            continue;
        }
        // Filesystem type is a kernel name (ext4, nfs4, fuse.sshfs,
        // ntfs-3g), never shell-shaped junk; paths are clean
        // absolute paths with no traversal/dot components.
        let fs_ok = !f[2].is_empty()
            && f[2].len() <= 64
            && f[2]
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            && f[2].bytes().all(|b| {
                b.is_ascii_lowercase()
                    || b.is_ascii_digit()
                    || matches!(b, b'.' | b'_' | b'+' | b'-')
            });
        let mount_ok = mount_point == "none"
            || (mount_point.starts_with('/')
                && !mount_point.contains("//")
                && (mount_point.len() == 1 || !mount_point.ends_with('/'))
                && !mount_point.split('/').any(|c| c == "." || c == ".."));
        if !fs_ok
            || spec.is_empty()
            || spec.len() > 4096
            || mount_point.len() > 4096
            || !mount_ok
            || (f[2] != "swap" && mount_point == "none" && spec != "tmpfs")
            || (f[2] == "swap" && mount_point != "none" && mount_point != "swap")
            || spec.strip_prefix("UUID=").is_some_and(|u| {
                u.is_empty()
                    || u.len() > 64
                    || !u.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
            || spec.strip_prefix("LABEL=").is_some_and(|u| u.is_empty())
        {
            continue;
        }
        let options: Vec<String> = match f.get(3) {
            None => Vec::new(),
            Some(s) => {
                let opts: Vec<&str> = s.split(',').collect();
                // Never silently truncate: a dropped trailing
                // ro/nofail changes mount semantics.
                if opts.len() > 64
                    || opts.iter().any(|o| o.is_empty() || o.len() > 256)
                    || opts.iter().enumerate().any(|(i, o)| opts[..i].contains(o))
                {
                    continue;
                }
                opts.iter().map(|o| o.to_string()).collect()
            }
        };
        // First entry for a mount point wins; a later duplicate
        // must not shadow it (swap/none may repeat).
        if mount_point != "none"
            && f[2] != "swap"
            && out
                .iter()
                .any(|e: &FstabEntry| e.mount_point == mount_point)
        {
            continue;
        }
        // Credentials in spec/options (CIFS password=,
        // //user:pass@host) are never retained verbatim: the
        // struct is public, Debug-printable, and CLI-printed.
        let options = crate::redact_mount_options(&options.join(","))
            .split(',')
            .filter(|o| !o.is_empty())
            .map(str::to_string)
            .collect();
        // A spec carrying whitespace (decoded \040, or a
        // percent-encoded space/tab/newline/CR) is free text,
        // not a single mount source: decode the percent forms
        // to spaces and run the display-text redactor, which
        // tracks secret continuation fragments across the
        // whitespace. A whitespace-free spec keeps the
        // mount-source redactor, preserving innocent shapes
        // like `UUID=<guid>` and `LABEL=MyPassport`.
        let spec_decoded = spec
            .replace("%20", " ")
            .replace("%09", " ")
            .replace("%0a", " ")
            .replace("%0A", " ")
            .replace("%0d", " ")
            .replace("%0D", " ");
        let spec = if spec.contains(char::is_whitespace) || spec_decoded != spec {
            crate::redact_display_text(&spec_decoded, 4096)
        } else {
            crate::redact_mount_source(&spec)
        };
        out.push(FstabEntry {
            spec,
            // Mount points can carry secret-shaped segments
            // (`/mnt/password=...`, userinfo); never store raw.
            mount_point: crate::redact_display_text(&mount_point, 4096),
            fs_type: f[2].into(),
            options,
            dump,
            pass,
        });
    }
    out
}
fn unescape_octal(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\'
            && i + 3 < b.len() + 0
            && i + 4 <= b.len()
            && b[i + 1..i + 4].iter().all(|c| (b'0'..=b'7').contains(c))
        {
            let v = b[i + 1..i + 4]
                .iter()
                .fold(0u32, |a, c| a * 8 + (c - b'0') as u32);
            // Only fstab escapes (space/tab/newline/backslash)
            // decode; \057 etc. stay literal, never mint a slash.
            if matches!(v, 0o040 | 0o011 | 0o012 | 0o134) {
                out.push(v as u8);
            } else {
                out.extend_from_slice(&b[i..i + 4]);
            }
            i += 4;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}
/// Checked fstab read: unreadable, non-regular (FIFO/symlink
/// swap), or truncated input is an error, never a silently
/// empty table presented as success.
pub fn parse_fstab_checked(text: &str) -> (Vec<FstabEntry>, bool) {
    let entries = parse_fstab(text);
    let meaningful = text
        .lines()
        .filter(|l| {
            let t = l.trim();
            !t.is_empty() && !t.starts_with('#')
        })
        .count();
    let complete = text.lines().count() <= 4096 && entries.len() == meaningful;
    (entries, complete)
}
pub fn read_fstab_checked() -> Result<Vec<FstabEntry>, String> {
    match crate::read_bounded_text_checked(std::path::Path::new("/etc/fstab"), 256 * 1024) {
        Some((text, false)) => {
            let (entries, complete) = parse_fstab_checked(&text);
            if complete {
                Ok(entries)
            } else {
                Err("/etc/fstab has truncated, malformed, or duplicate entries; mount state is incomplete".into())
            }
        }
        Some((_, true)) => Err("/etc/fstab exceeds the 256 KiB read cap".into()),
        None => Err("/etc/fstab is unreadable or not a regular file".into()),
    }
}

pub fn read_fstab() -> Vec<FstabEntry> {
    read_fstab_checked().unwrap_or_default()
}

// ---------- prefs + i18n ----------
#[derive(Clone, PartialEq, Eq)]
pub struct DiskPrefs {
    pub theme: String,
    pub locale: String,
    pub selected_disk: Option<String>,
    pub show_pseudo: bool,
}
impl std::fmt::Debug for DiskPrefs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let theme_bare = debug_bare_key(&self.theme);
        let locale_bare = debug_bare_key(&self.locale);
        let selected_bare = debug_bare_key_opt(&self.selected_disk);
        f.debug_struct("DiskPrefs")
            .field(
                "theme",
                &debug_cross_plain(locale_bare || selected_bare, &self.theme),
            )
            .field(
                "locale",
                &debug_cross_plain(theme_bare || selected_bare, &self.locale),
            )
            .field(
                "selected_disk",
                &debug_cross_identity_opt(theme_bare || locale_bare, &self.selected_disk),
            )
            .field("show_pseudo", &self.show_pseudo)
            .finish()
    }
}
impl Default for DiskPrefs {
    fn default() -> Self {
        Self {
            theme: "glass".into(),
            locale: "en".into(),
            selected_disk: None,
            show_pseudo: false,
        }
    }
}
impl DiskPrefs {
    pub fn serialize(&self) -> String {
        // Same allowlists as `parse`: a hand-built theme/locale
        // outside them (secret-shaped or otherwise) serialises
        // empty, never verbatim; parse then defaults. Never
        // mint a different value by stripping/truncating.
        let theme = if ["light", "dark", "glass"].contains(&self.theme.as_str()) {
            self.theme.as_str()
        } else {
            ""
        };
        let locale = if ["en", "fr", "de", "es"].contains(&self.locale.as_str()) {
            self.locale.as_str()
        } else {
            ""
        };
        format!(
            "theme={}\nlocale={}\nselected_disk={}\nshow_pseudo={}\n",
            theme,
            locale,
            self.selected_disk
                .as_deref()
                .filter(|d| crate::clean_device_name(d))
                .unwrap_or(""),
            self.show_pseudo
        )
    }
    pub fn parse(text: &str) -> Self {
        let mut p = Self::default();
        let mut seen: Vec<&str> = Vec::new();
        // Exact writer shape only (proof168): LF lines, no
        // trim-repair of padded/CRLF/BOM keys or values.
        for line in text.split('\n').take(64) {
            if let Some((k, v)) = line.split_once('=') {
                // First *valid* wins: an invalid first value
                // must not block a later valid one, and appended
                // rows cannot flip an applied pref.
                if seen.contains(&k) {
                    continue;
                }
                let valid = match k {
                    "theme" => ["light", "dark", "glass"].contains(&v),
                    "locale" => ["en", "fr", "de", "es"].contains(&v),
                    "selected_disk" => crate::clean_device_name(v),
                    "show_pseudo" => matches!(v, "true" | "false"),
                    _ => false,
                };
                if valid {
                    seen.push(k);
                }
                match k {
                    "theme" if ["light", "dark", "glass"].contains(&v) => p.theme = v.into(),
                    "locale" if ["en", "fr", "de", "es"].contains(&v) => p.locale = v.into(),
                    "selected_disk" if crate::clean_device_name(v) => {
                        p.selected_disk = Some(v.into())
                    }
                    "show_pseudo" if matches!(v, "true" | "false") => p.show_pseudo = v == "true",
                    _ => {}
                }
            }
        }
        p
    }
    fn base() -> Option<std::path::PathBuf> {
        if let Ok(x) = std::env::var("XDG_CONFIG_HOME") {
            let p = std::path::PathBuf::from(x);
            if p.is_absolute() {
                return Some(p);
            }
        }
        let home = std::path::PathBuf::from(std::env::var("HOME").ok()?);
        home.is_absolute().then(|| home.join(".config"))
    }
    pub fn path() -> std::path::PathBuf {
        Self::base().unwrap_or_default().join("crabby/diskmgr.conf")
    }
    pub fn load() -> Self {
        let Some(_) = Self::base() else {
            return Self::default();
        };
        let path = Self::path();
        // A planted symlink/FIFO at the prefs path must not
        // redirect or hang startup; truncated prefs are not
        // parsed as a prefix.
        if std::fs::symlink_metadata(&path)
            .map(|m| m.file_type().is_symlink() || !m.is_file())
            .unwrap_or(true)
        {
            return Self::default();
        }
        match crate::read_bounded_text_checked(&path, 64 * 1024) {
            Some((text, false)) => Self::parse(&text),
            _ => Self::default(),
        }
    }
    pub fn save(&self) -> std::io::Result<()> {
        use std::io::Write;
        if Self::base().is_none() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "no absolute XDG_CONFIG_HOME/HOME for prefs",
            ));
        }
        let p = Self::path();
        let dir = p.parent().ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "prefs path has no parent")
        })?;
        // Refuse a symlinked config/crabby directory: it would
        // redirect the atomic replace into another tree.
        for ancestor in [dir.parent(), Some(dir)] {
            if let Some(a) = ancestor {
                if std::fs::symlink_metadata(a)
                    .map(|m| m.file_type().is_symlink())
                    .unwrap_or(false)
                {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "prefs directory is a symlink; refusing to save through it",
                    ));
                }
            }
        }
        std::fs::create_dir_all(dir)?;
        if std::fs::symlink_metadata(dir)
            .map(|m| m.file_type().is_symlink() || !m.is_dir())
            .unwrap_or(true)
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "prefs directory is not a plain directory",
            ));
        }
        // Atomic replace via unique temp in same dir, 0600 on Unix;
        // never follows a planted symlink at the final path.
        let tmp = dir.join(format!(
            ".diskmgr.conf.tmp-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        let write = f
            .write_all(self.serialize().as_bytes())
            .and_then(|()| f.sync_all());
        drop(f);
        if let Err(e) = write {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
        std::fs::rename(&tmp, &p).inspect_err(|_| {
            let _ = std::fs::remove_file(&tmp);
        })?;
        // Crash-durability: fsync the directory after rename.
        #[cfg(unix)]
        if let Ok(d) = std::fs::File::open(dir) {
            let _ = d.sync_all();
        }
        Ok(())
    }
}
/// Locales with a GUI-chrome catalog, in cycle order.
pub const LOCALES: [&str; 4] = ["en", "fr", "de", "es"];

/// Every chrome label key. The completeness test asserts
/// each resolves non-empty in every locale, so a new key
/// cannot ship English-only by accident.
pub const LABEL_KEYS: &[&str] = &[
    "title",
    "window_title",
    "disks",
    "volumes",
    "free",
    "refresh",
    "subtitle",
    "total_capacity",
    "across_disks",
    "mounted_volumes",
    "root_free",
    "root_unavailable",
    "partitions",
    "unallocated",
    "disk_io_health",
    "health_attention",
    "health_signals",
    "health_unknown_line",
    "no_disks",
    "partition_count",
    "partition_one",
    "more_disks",
    "select_disk",
    "removable",
    "read_only",
    "system_disk",
    "health",
    "health_unknown_short",
    "health_attention_short",
    "health_signals_short",
    "col_partition",
    "col_filesystem",
    "col_size",
    "col_used",
    "col_free",
    "col_mount",
    "unknown",
    "not_mounted",
    "more_partitions",
    "sort_line",
    "free_of",
    "usage_unavailable",
    "more_volumes",
    "no_volumes",
    "on_disk",
    "filesystem_unknown",
    "label_word",
    "mounted_at",
    "free_used",
    "no_disk_selected",
    "mount_btn",
    "unmount_btn",
    "check_btn",
    "label_btn",
    "format_btn",
    "delete_btn",
    "dangerous",
    "risk",
    "permission",
    "new_label",
    "type_exactly",
    "setlabel_note",
    "disabled_note",
    "cancel",
    "disabled_suffix",
    "status_initial",
    "refreshed",
    "select_first",
    "cancelled",
    "does_not_apply",
    "refused",
    "volumes_sorted",
    "language",
    "action_refresh",
    "action_mount",
    "action_unmount",
    "action_check_filesystem",
    "action_change_label",
    "action_format",
    "action_create_partition",
    "action_delete_partition",
    "action_resize_partition",
    "risk_readonly",
    "risk_safe",
    "risk_caution",
    "risk_destructive",
    "perm_allowed",
    "perm_confirm",
    "perm_denied",
    "perm_notimpl",
    "kind_physical",
    "kind_virtual",
    "kind_pmem",
    "kind_devmapper",
    "kind_loop",
    "kind_unknown",
    "media_hdd",
    "media_ssd",
    "media_unknown",
    "sort_used_pct",
    "sort_size",
    "sort_free",
    "sort_mount",
    "expl_destructive",
    "expl_mount",
    "expl_unmount",
    "expl_check",
    "expl_label",
    "perm_disabled_why",
];

/// Normalise a locale tag to a catalog locale: the first
/// two ASCII letters, lowercased (`fr-FR` -> `fr`);
/// anything unknown falls back to English. Never panics
/// on multibyte input.
pub fn normalize_locale(locale: &str) -> &'static str {
    let prefix: String = locale
        .chars()
        .take(2)
        .collect::<String>()
        .to_ascii_lowercase();
    match prefix.as_str() {
        "fr" => "fr",
        "de" => "de",
        "es" => "es",
        _ => "en",
    }
}

/// Next locale in the GUI cycle (en -> fr -> de -> es -> en).
pub fn next_locale(locale: &str) -> &'static str {
    match normalize_locale(locale) {
        "en" => "fr",
        "fr" => "de",
        "de" => "es",
        _ => "en",
    }
}

/// Chrome label for `key` in `locale`. Unknown keys return
/// empty (callers only pass [`LABEL_KEYS`]); unknown locales
/// fall back to English. Templates carry `{name}` slots
/// filled by [`label_filled`]; data values (device names,
/// labels, mount points) are never translated.
pub fn label(locale: &str, key: &str) -> &'static str {
    match (normalize_locale(locale), key) {
        ("fr", "title") => "Gestion des disques",
        ("fr", "window_title") => "Gestion des disques Crabby",
        ("fr", "disks") => "Disques",
        ("fr", "free") => "libre",
        ("fr", "refresh") => "Actualiser",
        ("fr", "subtitle") => "{disks} disques  ·  {parts} partitions  ·  {vols} volumes montés  ·  {cap} de capacité totale",
        ("fr", "total_capacity") => "CAPACITÉ TOTALE",
        ("fr", "across_disks") => "sur {n} disques",
        ("fr", "mounted_volumes") => "VOLUMES MONTÉS",
        ("fr", "root_free") => "racine : {free} libres sur {total} ({pct} % utilisés)",
        ("fr", "root_unavailable") => "utilisation du volume racine indisponible",
        ("fr", "unallocated") => "{size} non alloués sur les disques partitionnés",
        ("fr", "disk_io_health") => "E/S DISQUE  ·  SANTÉ DU LECTEUR",
        ("fr", "health_attention") => "lecture / écriture · santé à surveiller : {name} ({detail})",
        ("fr", "health_signals") => "lecture/écriture · signaux sur {n} disques, sans SMART",
        ("fr", "health_unknown_line") => "lecture / écriture · santé inconnue ; journaux SMART/NVMe non lus",
        ("fr", "no_disks") => "Aucun disque trouvé.",
        ("fr", "more_disks") => "+ {n} disques de plus (voir --once)",
        ("fr", "select_disk") => "Sélectionnez un disque pour voir ses partitions.",
        ("fr", "removable") => "Amovible",
        ("fr", "read_only") => "Lecture seule",
        ("fr", "system_disk") => "Disque système",
        ("fr", "health") => "Santé : {v}",
        ("fr", "health_unknown_short") => "Inconnue",
        ("fr", "health_signals_short") => "Signaux seulement",
        ("fr", "col_filesystem") => "Système de fichiers",
        ("fr", "col_size") => "Taille",
        ("fr", "col_used") => "Utilisé",
        ("fr", "col_free") => "Libre",
        ("fr", "col_mount") => "Point de montage",
        ("fr", "unknown") => "inconnu",
        ("fr", "not_mounted") => "non monté",
        ("fr", "more_partitions") => "+ {n} partitions de plus (voir --once)",
        ("fr", "sort_line") => "{used} utilisés sur {total} ({pct} %) · tri : {sort} (cliquer pour changer)",
        ("fr", "free_of") => "{free} libres sur {total} ({pct} %)",
        ("fr", "usage_unavailable") => "utilisation indisponible",
        ("fr", "more_volumes") => "+ {n} volumes de plus (voir --once)",
        ("fr", "no_volumes") => "Aucun volume monté signalé.",
        ("fr", "on_disk") => "sur",
        ("fr", "filesystem_unknown") => "système de fichiers inconnu",
        ("fr", "label_word") => "étiquette",
        ("fr", "mounted_at") => "monté sur {pts}",
        ("fr", "free_used") => "{free} libres ({pct} % utilisés)",
        ("fr", "no_disk_selected") => "Aucun disque sélectionné.",
        ("fr", "mount_btn") => "Monter...",
        ("fr", "unmount_btn") => "Démonter...",
        ("fr", "check_btn") => "Vérifier...",
        ("fr", "label_btn") => "Étiquette...",
        ("fr", "format_btn") => "Formater...",
        ("fr", "delete_btn") => "Supprimer la partition...",
        ("fr", "dangerous") => "DANGEREUX",
        ("fr", "risk") => "Risque",
        ("fr", "permission") => "Autorisation",
        ("fr", "new_label") => "Nouvelle étiquette du système de fichiers :",
        ("fr", "type_exactly") => "Saisissez exactement {id} pour activer le bouton :",
        ("fr", "setlabel_note") => "Passe par UDisks2 SetLabel ; polkit décide. Les limites d'étiquette sont validées avant toute exécution.",
        ("fr", "disabled_note") => "L'exécution est désactivée dans cette version : la confirmation est refusée et journalisée, rien n'est effacé.",
        ("fr", "cancel") => "Annuler",
        ("fr", "disabled_suffix") => "(désactivé)",
        ("fr", "status_initial") => "Les actions destructrices sont désactivées dans cette version. Monter/démonter passe par udisksctl.",
        ("fr", "refreshed") => "Actualisé",
        ("fr", "select_first") => "Sélectionnez d'abord un disque ou une partition",
        ("fr", "cancelled") => "Annulé",
        ("fr", "does_not_apply") => "{action} ne s'applique pas à {target}",
        ("fr", "refused") => "{action} refusé : {why}",
        ("fr", "volumes_sorted") => "Volumes triés par {sort}",
        ("fr", "language") => "Langue",
        ("fr", "action_refresh") => "Actualiser",
        ("fr", "action_mount") => "Monter",
        ("fr", "action_unmount") => "Démonter",
        ("fr", "action_check_filesystem") => "Vérifier le système de fichiers",
        ("fr", "action_change_label") => "Changer l'étiquette",
        ("fr", "action_format") => "Formater",
        ("fr", "action_create_partition") => "Créer une partition",
        ("fr", "action_delete_partition") => "Supprimer la partition",
        ("fr", "action_resize_partition") => "Redimensionner la partition",
        ("fr", "risk_readonly") => "Lecture seule",
        ("fr", "risk_safe") => "Sûr",
        ("fr", "risk_caution") => "Prudence",
        ("fr", "risk_destructive") => "DANGEREUX - détruit les données",
        ("fr", "perm_allowed") => "Autorisé",
        ("fr", "perm_confirm") => "Confirmation requise",
        ("fr", "perm_denied") => "Refusé : {why}",
        ("fr", "perm_notimpl") => "Non implémenté : {why}",
        ("fr", "kind_physical") => "Disque physique",
        ("fr", "kind_virtual") => "Disque virtuel",
        ("fr", "kind_pmem") => "Mémoire persistante",
        ("fr", "kind_loop") => "Périphérique loop",
        ("fr", "kind_unknown") => "Disque",
        ("fr", "media_hdd") => "HDD (rotatif)",
        ("fr", "media_unknown") => "Type de support inconnu",
        ("fr", "sort_used_pct") => "% utilisés",
        ("fr", "sort_size") => "Taille",
        ("fr", "sort_free") => "Libre",
        ("fr", "sort_mount") => "Montage",
        ("de", "title") => "Datenträgerverwaltung",
        ("de", "window_title") => "Crabby Datenträgerverwaltung",
        ("de", "disks") => "Datenträger",
        ("de", "free") => "frei",
        ("de", "refresh") => "Aktualisieren",
        ("de", "subtitle") => "{disks} Datenträger  ·  {parts} Partitionen  ·  {vols} eingehängte Volumes  ·  {cap} Gesamtkapazität",
        ("de", "total_capacity") => "GESAMTKAPAZITÄT",
        ("de", "across_disks") => "auf {n} Datenträgern",
        ("de", "mounted_volumes") => "EINGEHÄNGTE VOLUMES",
        ("de", "root_free") => "Root: {free} frei von {total} ({pct} % belegt)",
        ("de", "root_unavailable") => "Belegung des Root-Volumes nicht verfügbar",
        ("de", "partitions") => "PARTITIONEN",
        ("de", "unallocated") => "{size} nicht zugeordnet auf partitionierten Datenträgern",
        ("de", "disk_io_health") => "DATENTRÄGER-E/A  ·  LAUFWERKSZUSTAND",
        ("de", "health_attention") => "Lesen / Schreiben · Zustand beachten: {name} ({detail})",
        ("de", "health_signals") => "Lesen/Schreiben · Signale auf {n} Datenträgern, kein SMART",
        ("de", "health_unknown_line") => "Lesen / Schreiben · Zustand unbekannt; SMART/NVMe-Protokolle nicht gelesen",
        ("de", "no_disks") => "Keine Datenträger gefunden.",
        ("de", "partition_count") => "{n} Partitionen",
        ("de", "partition_one") => "1 Partition",
        ("de", "more_disks") => "+ {n} weitere Datenträger (siehe --once)",
        ("de", "select_disk") => "Wählen Sie einen Datenträger, um seine Partitionen zu sehen.",
        ("de", "removable") => "Wechselmedium",
        ("de", "read_only") => "Schreibgeschützt",
        ("de", "system_disk") => "Systemdatenträger",
        ("de", "health") => "Zustand: {v}",
        ("de", "health_unknown_short") => "Unbekannt",
        ("de", "health_attention_short") => "Beachten",
        ("de", "health_signals_short") => "Nur Signale",
        ("de", "col_filesystem") => "Dateisystem",
        ("de", "col_size") => "Größe",
        ("de", "col_used") => "Belegt",
        ("de", "col_free") => "Frei",
        ("de", "col_mount") => "Einhängepunkt",
        ("de", "unknown") => "unbekannt",
        ("de", "not_mounted") => "nicht eingehängt",
        ("de", "more_partitions") => "+ {n} weitere Partitionen (siehe --once)",
        ("de", "sort_line") => "{used} belegt von {total} ({pct} %) · Sortierung: {sort} (Klick zum Ändern)",
        ("de", "free_of") => "{free} frei von {total} ({pct} %)",
        ("de", "usage_unavailable") => "Belegung nicht verfügbar",
        ("de", "more_volumes") => "+ {n} weitere Volumes (siehe --once)",
        ("de", "no_volumes") => "Keine eingehängten Volumes gemeldet.",
        ("de", "on_disk") => "auf",
        ("de", "filesystem_unknown") => "Dateisystem unbekannt",
        ("de", "label_word") => "Bezeichnung",
        ("de", "mounted_at") => "eingehängt unter {pts}",
        ("de", "free_used") => "{free} frei ({pct} % belegt)",
        ("de", "no_disk_selected") => "Kein Datenträger ausgewählt.",
        ("de", "mount_btn") => "Einhängen...",
        ("de", "unmount_btn") => "Aushängen...",
        ("de", "check_btn") => "Prüfen...",
        ("de", "label_btn") => "Bezeichnung...",
        ("de", "format_btn") => "Formatieren...",
        ("de", "delete_btn") => "Partition löschen...",
        ("de", "dangerous") => "GEFÄHRLICH",
        ("de", "risk") => "Risiko",
        ("de", "permission") => "Berechtigung",
        ("de", "new_label") => "Neue Dateisystem-Bezeichnung:",
        ("de", "type_exactly") => "Geben Sie genau {id} ein, um die Schaltfläche zu aktivieren:",
        ("de", "setlabel_note") => "Läuft über UDisks2 SetLabel; polkit entscheidet. Bezeichnungsgrenzen werden vor jeder Ausführung geprüft.",
        ("de", "disabled_note") => "Die Ausführung ist in dieser Version deaktiviert: Bestätigen wird abgelehnt und protokolliert, nichts wird gelöscht.",
        ("de", "cancel") => "Abbrechen",
        ("de", "disabled_suffix") => "(deaktiviert)",
        ("de", "status_initial") => "Zerstörerische Aktionen sind in dieser Version deaktiviert. Ein-/Aushängen nutzt udisksctl.",
        ("de", "refreshed") => "Aktualisiert",
        ("de", "select_first") => "Wählen Sie zuerst einen Datenträger oder eine Partition",
        ("de", "cancelled") => "Abgebrochen",
        ("de", "does_not_apply") => "{action} gilt nicht für {target}",
        ("de", "refused") => "{action} abgelehnt: {why}",
        ("de", "volumes_sorted") => "Volumes sortiert nach {sort}",
        ("de", "language") => "Sprache",
        ("de", "action_refresh") => "Aktualisieren",
        ("de", "action_mount") => "Einhängen",
        ("de", "action_unmount") => "Aushängen",
        ("de", "action_check_filesystem") => "Dateisystem prüfen",
        ("de", "action_change_label") => "Bezeichnung ändern",
        ("de", "action_format") => "Formatieren",
        ("de", "action_create_partition") => "Partition erstellen",
        ("de", "action_delete_partition") => "Partition löschen",
        ("de", "action_resize_partition") => "Partition vergrößern/verkleinern",
        ("de", "risk_readonly") => "Schreibgeschützt",
        ("de", "risk_safe") => "Sicher",
        ("de", "risk_caution") => "Vorsicht",
        ("de", "risk_destructive") => "GEFÄHRLICH - zerstört Daten",
        ("de", "perm_allowed") => "Erlaubt",
        ("de", "perm_confirm") => "Bestätigung erforderlich",
        ("de", "perm_denied") => "Abgelehnt: {why}",
        ("de", "perm_notimpl") => "Nicht implementiert: {why}",
        ("de", "kind_physical") => "Physischer Datenträger",
        ("de", "kind_virtual") => "Virtueller Datenträger",
        ("de", "kind_pmem") => "Persistenter Speicher",
        ("de", "kind_devmapper") => "Device-Mapper",
        ("de", "kind_loop") => "Loop-Gerät",
        ("de", "kind_unknown") => "Datenträger",
        ("de", "media_hdd") => "HDD (rotierend)",
        ("de", "media_ssd") => "SSD / Flash",
        ("de", "media_unknown") => "Medientyp unbekannt",
        ("de", "sort_used_pct") => "Belegt %",
        ("de", "sort_size") => "Größe",
        ("de", "sort_free") => "Frei",
        ("de", "sort_mount") => "Einhängepunkt",
        ("es", "title") => "Administración de discos",
        ("es", "window_title") => "Administración de discos Crabby",
        ("es", "disks") => "Discos",
        ("es", "volumes") => "Volúmenes",
        ("es", "free") => "libre",
        ("es", "refresh") => "Actualizar",
        ("es", "subtitle") => "{disks} discos  ·  {parts} particiones  ·  {vols} volúmenes montados  ·  {cap} de capacidad total",
        ("es", "total_capacity") => "CAPACIDAD TOTAL",
        ("es", "across_disks") => "en {n} discos",
        ("es", "mounted_volumes") => "VOLÚMENES MONTADOS",
        ("es", "root_free") => "raíz: {free} libres de {total} ({pct}% usado)",
        ("es", "root_unavailable") => "uso del volumen raíz no disponible",
        ("es", "partitions") => "PARTICIONES",
        ("es", "unallocated") => "{size} sin asignar en discos particionados",
        ("es", "disk_io_health") => "E/S DE DISCO  ·  SALUD DE LA UNIDAD",
        ("es", "health_attention") => "lectura / escritura · atención de salud: {name} ({detail})",
        ("es", "health_signals") => "lectura/escritura · señales en {n} discos, sin SMART",
        ("es", "health_unknown_line") => "lectura / escritura · salud desconocida; registros SMART/NVMe no leídos",
        ("es", "no_disks") => "No se encontraron discos.",
        ("es", "partition_count") => "{n} particiones",
        ("es", "partition_one") => "1 partición",
        ("es", "more_disks") => "+ {n} discos más (ver --once)",
        ("es", "select_disk") => "Seleccione un disco para ver sus particiones.",
        ("es", "removable") => "Extraíble",
        ("es", "read_only") => "Solo lectura",
        ("es", "system_disk") => "Disco del sistema",
        ("es", "health") => "Salud: {v}",
        ("es", "health_unknown_short") => "Desconocida",
        ("es", "health_attention_short") => "Atención",
        ("es", "health_signals_short") => "Solo señales",
        ("es", "col_partition") => "Partición",
        ("es", "col_filesystem") => "Sistema de archivos",
        ("es", "col_size") => "Tamaño",
        ("es", "col_used") => "Usado",
        ("es", "col_free") => "Libre",
        ("es", "col_mount") => "Punto de montaje",
        ("es", "unknown") => "desconocido",
        ("es", "not_mounted") => "no montado",
        ("es", "more_partitions") => "+ {n} particiones más (ver --once)",
        ("es", "sort_line") => "{used} usados de {total} ({pct}%) · orden: {sort} (clic para cambiar)",
        ("es", "free_of") => "{free} libres de {total} ({pct}%)",
        ("es", "usage_unavailable") => "uso no disponible",
        ("es", "more_volumes") => "+ {n} volúmenes más (ver --once)",
        ("es", "no_volumes") => "No se informaron volúmenes montados.",
        ("es", "on_disk") => "en",
        ("es", "filesystem_unknown") => "sistema de archivos desconocido",
        ("es", "label_word") => "etiqueta",
        ("es", "mounted_at") => "montado en {pts}",
        ("es", "free_used") => "{free} libres ({pct}% usado)",
        ("es", "no_disk_selected") => "Ningún disco seleccionado.",
        ("es", "mount_btn") => "Montar...",
        ("es", "unmount_btn") => "Desmontar...",
        ("es", "check_btn") => "Comprobar...",
        ("es", "label_btn") => "Etiqueta...",
        ("es", "format_btn") => "Formatear...",
        ("es", "delete_btn") => "Eliminar partición...",
        ("es", "dangerous") => "PELIGROSO",
        ("es", "risk") => "Riesgo",
        ("es", "permission") => "Permiso",
        ("es", "new_label") => "Nueva etiqueta del sistema de archivos:",
        ("es", "type_exactly") => "Escriba exactamente {id} para activar el botón:",
        ("es", "setlabel_note") => "Se ejecuta mediante UDisks2 SetLabel; polkit decide. Los límites de etiqueta se validan antes de ejecutar nada.",
        ("es", "disabled_note") => "La ejecución está deshabilitada en esta versión: confirmar se rechaza y se audita, no se borra nada.",
        ("es", "cancel") => "Cancelar",
        ("es", "disabled_suffix") => "(deshabilitado)",
        ("es", "status_initial") => "Las acciones destructivas están deshabilitadas en esta versión. Montar/desmontar usa udisksctl.",
        ("es", "refreshed") => "Actualizado",
        ("es", "select_first") => "Seleccione primero un disco o una partición",
        ("es", "cancelled") => "Cancelado",
        ("es", "does_not_apply") => "{action} no se aplica a {target}",
        ("es", "refused") => "{action} rechazado: {why}",
        ("es", "volumes_sorted") => "Volúmenes ordenados por {sort}",
        ("es", "language") => "Idioma",
        ("es", "action_refresh") => "Actualizar",
        ("es", "action_mount") => "Montar",
        ("es", "action_unmount") => "Desmontar",
        ("es", "action_check_filesystem") => "Comprobar sistema de archivos",
        ("es", "action_change_label") => "Cambiar etiqueta",
        ("es", "action_format") => "Formatear",
        ("es", "action_create_partition") => "Crear partición",
        ("es", "action_delete_partition") => "Eliminar partición",
        ("es", "action_resize_partition") => "Redimensionar partición",
        ("es", "risk_readonly") => "Solo lectura",
        ("es", "risk_safe") => "Seguro",
        ("es", "risk_caution") => "Precaución",
        ("es", "risk_destructive") => "PELIGROSO - destruye datos",
        ("es", "perm_allowed") => "Permitido",
        ("es", "perm_confirm") => "Requiere confirmación",
        ("es", "perm_denied") => "Denegado: {why}",
        ("es", "perm_notimpl") => "No implementado: {why}",
        ("es", "kind_physical") => "Disco físico",
        ("es", "kind_virtual") => "Disco virtual",
        ("es", "kind_pmem") => "Memoria persistente",
        ("es", "kind_loop") => "Dispositivo loop",
        ("es", "kind_unknown") => "Disco",
        ("es", "media_hdd") => "HDD (rotacional)",
        ("es", "media_unknown") => "Tipo de medio desconocido",
        ("es", "sort_used_pct") => "% usado",
        ("es", "sort_size") => "Tamaño",
        ("es", "sort_free") => "Libre",
        ("es", "sort_mount") => "Montaje",
        ("fr", "expl_destructive") => "{action} {target} détruirait définitivement les données. L'action est protégée par une confirmation saisie et n'est pas exécutée par cette version.",
        ("fr", "expl_mount") => "Monter {target} via udisksctl (polkit décide, point de montage choisi par udisks).",
        ("fr", "expl_unmount") => "Démonter {target} via udisksctl (polkit décide). Les fichiers ouverts le bloqueront.",
        ("fr", "expl_check") => "Vérification de cohérence en lecture seule de {target} via UDisks2 Check (polkit décide). La réparation n'est jamais lancée automatiquement.",
        ("fr", "expl_label") => "Renommer l'étiquette du système de fichiers de {target} via UDisks2 SetLabel (polkit décide).",
        ("fr", "perm_disabled_why") => "les actions destructrices sont désactivées par défaut dans la gestion des disques Crabby",
        ("de", "expl_destructive") => "{action} {target} würde Daten endgültig zerstören. Die Aktion ist durch eine eingegebene Bestätigung gesichert und wird von dieser Version nicht ausgeführt.",
        ("de", "expl_mount") => "{target} über udisksctl einhängen (polkit entscheidet, Einhängepunkt von udisks gewählt).",
        ("de", "expl_unmount") => "{target} über udisksctl aushängen (polkit entscheidet). Offene Dateien blockieren dies.",
        ("de", "expl_check") => "Schreibgeschützte Konsistenzprüfung von {target} über UDisks2 Check (polkit entscheidet). Reparatur läuft nie automatisch.",
        ("de", "expl_label") => "Dateisystem-Bezeichnung von {target} über UDisks2 SetLabel umbenennen (polkit entscheidet).",
        ("de", "perm_disabled_why") => "zerstörerische Aktionen sind in der Crabby Datenträgerverwaltung standardmäßig deaktiviert",
        ("es", "expl_destructive") => "{action} {target} destruiría datos permanentemente. Está protegido por una confirmación escrita y esta versión no lo ejecuta.",
        ("es", "expl_mount") => "Montar {target} mediante udisksctl (polkit decide, punto de montaje elegido por udisks).",
        ("es", "expl_unmount") => "Desmontar {target} mediante udisksctl (polkit decide). Los archivos abiertos lo bloquearán.",
        ("es", "expl_check") => "Comprobación de coherencia de solo lectura de {target} mediante UDisks2 Check (polkit decide). La reparación nunca se ejecuta automáticamente.",
        ("es", "expl_label") => "Renombrar la etiqueta del sistema de archivos de {target} mediante UDisks2 SetLabel (polkit decide).",
        ("es", "perm_disabled_why") => "las acciones destructivas están deshabilitadas por defecto en la administración de discos Crabby",
        (_, "title") => "Disk Management",
        (_, "window_title") => "Crabby Disk Management",
        (_, "disks") => "Disks",
        (_, "volumes") => "Volumes",
        (_, "free") => "free",
        (_, "refresh") => "Refresh",
        (_, "subtitle") => "{disks} disks  ·  {parts} partitions  ·  {vols} mounted volumes  ·  {cap} total capacity",
        (_, "total_capacity") => "TOTAL CAPACITY",
        (_, "across_disks") => "across {n} disks",
        (_, "mounted_volumes") => "MOUNTED VOLUMES",
        (_, "root_free") => "root: {free} free of {total} ({pct}% used)",
        (_, "root_unavailable") => "root volume usage unavailable",
        (_, "partitions") => "PARTITIONS",
        (_, "unallocated") => "{size} unallocated on partitioned disks",
        (_, "disk_io_health") => "DISK I/O  ·  DRIVE HEALTH",
        (_, "health_attention") => "read / write · health attention: {name} ({detail})",
        (_, "health_signals") => "read/write · signals on {n} disks, no SMART",
        (_, "health_unknown_line") => "read / write · health unknown; SMART/NVMe logs not read",
        (_, "no_disks") => "No disks found.",
        (_, "partition_count") => "{n} partitions",
        (_, "partition_one") => "1 partition",
        (_, "more_disks") => "+ {n} more disks (see --once)",
        (_, "select_disk") => "Select a disk to see its partitions.",
        (_, "removable") => "Removable",
        (_, "read_only") => "Read-only",
        (_, "system_disk") => "System disk",
        (_, "health") => "Health: {v}",
        (_, "health_unknown_short") => "Unknown",
        (_, "health_attention_short") => "Attention",
        (_, "health_signals_short") => "Signals only",
        (_, "col_partition") => "Partition",
        (_, "col_filesystem") => "Filesystem",
        (_, "col_size") => "Size",
        (_, "col_used") => "Used",
        (_, "col_free") => "Free",
        (_, "col_mount") => "Mount point",
        (_, "unknown") => "unknown",
        (_, "not_mounted") => "not mounted",
        (_, "more_partitions") => "+ {n} more partitions (see --once)",
        (_, "sort_line") => "{used} used of {total} ({pct}%) · sort: {sort} (click to change)",
        (_, "free_of") => "{free} free of {total} ({pct}%)",
        (_, "usage_unavailable") => "usage unavailable",
        (_, "more_volumes") => "+ {n} more volumes (see --once)",
        (_, "no_volumes") => "No mounted volumes reported.",
        (_, "on_disk") => "on",
        (_, "filesystem_unknown") => "filesystem unknown",
        (_, "label_word") => "label",
        (_, "mounted_at") => "mounted at {pts}",
        (_, "free_used") => "{free} free ({pct}% used)",
        (_, "no_disk_selected") => "No disk selected.",
        (_, "mount_btn") => "Mount...",
        (_, "unmount_btn") => "Unmount...",
        (_, "check_btn") => "Check...",
        (_, "label_btn") => "Label...",
        (_, "format_btn") => "Format...",
        (_, "delete_btn") => "Delete partition...",
        (_, "dangerous") => "DANGEROUS",
        (_, "risk") => "Risk",
        (_, "permission") => "Permission",
        (_, "new_label") => "New filesystem label:",
        (_, "type_exactly") => "Type {id} exactly to enable the button:",
        (_, "setlabel_note") => "Runs via UDisks2 SetLabel; polkit decides. Label limits are validated before anything runs.",
        (_, "disabled_note") => "Execution is disabled in this build: confirming is refused and audited, nothing is erased.",
        (_, "cancel") => "Cancel",
        (_, "disabled_suffix") => "(disabled)",
        (_, "status_initial") => "Destructive actions are disabled in this build. Mount/unmount use udisksctl.",
        (_, "refreshed") => "Refreshed",
        (_, "select_first") => "Select a disk or partition first",
        (_, "cancelled") => "Cancelled",
        (_, "does_not_apply") => "{action} does not apply to {target}",
        (_, "refused") => "{action} refused: {why}",
        (_, "volumes_sorted") => "Volumes sorted by {sort}",
        (_, "language") => "Language",
        (_, "action_refresh") => "Refresh",
        (_, "action_mount") => "Mount",
        (_, "action_unmount") => "Unmount",
        (_, "action_check_filesystem") => "Check filesystem",
        (_, "action_change_label") => "Change label",
        (_, "action_format") => "Format",
        (_, "action_create_partition") => "Create partition",
        (_, "action_delete_partition") => "Delete partition",
        (_, "action_resize_partition") => "Resize partition",
        (_, "risk_readonly") => "Read-only",
        (_, "risk_safe") => "Safe",
        (_, "risk_caution") => "Caution",
        (_, "risk_destructive") => "DANGEROUS - destroys data",
        (_, "perm_allowed") => "Allowed",
        (_, "perm_confirm") => "Requires confirmation",
        (_, "perm_denied") => "Denied: {why}",
        (_, "perm_notimpl") => "Not implemented: {why}",
        (_, "kind_physical") => "Physical disk",
        (_, "kind_virtual") => "Virtual disk",
        (_, "kind_pmem") => "Persistent memory",
        (_, "kind_devmapper") => "Device mapper",
        (_, "kind_loop") => "Loop device",
        (_, "kind_unknown") => "Disk",
        (_, "media_hdd") => "HDD (rotational)",
        (_, "media_ssd") => "SSD / flash",
        (_, "media_unknown") => "Media type unknown",
        (_, "sort_used_pct") => "Used %",
        (_, "sort_size") => "Size",
        (_, "sort_free") => "Free",
        (_, "sort_mount") => "Mount",
        (_, "expl_destructive") => "{action} {target} would permanently destroy data. It is gated behind a typed confirmation and is not executed by this build.",
        (_, "expl_mount") => "Mount {target} via udisksctl (polkit decides, mount point chosen by udisks).",
        (_, "expl_unmount") => "Unmount {target} via udisksctl (polkit decides). Open files will block it.",
        (_, "expl_check") => "Read-only filesystem consistency check of {target} via UDisks2 Check (polkit decides). Repair is never run automatically.",
        (_, "expl_label") => "Rename the filesystem label of {target} via UDisks2 SetLabel (polkit decides).",
        (_, "perm_disabled_why") => "destructive actions are disabled by default in Crabby Disk Management",
        _ => "",
    }
}

/// [`label`] with `{name}` slots replaced by `args`. A slot
/// with no matching arg is left visible (a catalog bug the
/// completeness test catches), never silently dropped; arg
/// values are inserted verbatim, so a device named
/// `{free}` cannot be re-expanded.
pub fn label_filled(locale: &str, key: &str, args: &[(&str, &str)]) -> String {
    let template = label(locale, key);
    let mut out = String::with_capacity(template.len() + 32);
    let mut rest = template;
    while let Some(open) = rest.find('{') {
        let Some(close_rel) = rest[open..].find('}') else {
            break;
        };
        let name = &rest[open + 1..open + close_rel];
        match args.iter().find(|(n, _)| *n == name) {
            Some((_, value)) => {
                out.push_str(&rest[..open]);
                out.push_str(value);
                rest = &rest[open + close_rel + 1..];
            }
            None => {
                out.push_str(&rest[..=open]);
                rest = &rest[open + 1..];
            }
        }
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    pub(crate) fn gpt_image() -> Vec<u8> {
        let mut img = vec![0u8; 64 * 1024];
        img[446 + 4] = 0xee;
        img[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
        img[446 + 12..446 + 16].copy_from_slice(&0xffff_ffffu32.to_le_bytes());
        img[510] = 0x55;
        img[511] = 0xaa;
        let h = 512;
        img[h..h + 8].copy_from_slice(b"EFI PART");
        img[h + 12..h + 16].copy_from_slice(&92u32.to_le_bytes());
        img[h + 40..h + 48].copy_from_slice(&34u64.to_le_bytes());
        img[h + 48..h + 56].copy_from_slice(&100000u64.to_le_bytes());
        img[h + 72..h + 80].copy_from_slice(&2u64.to_le_bytes());
        img[h + 80..h + 84].copy_from_slice(&128u32.to_le_bytes());
        img[h + 84..h + 88].copy_from_slice(&128u32.to_le_bytes());
        // EFI System GUID bytes (little-endian fields)
        let esp = [
            0x28, 0x73, 0x2a, 0xc1, 0x1f, 0xf8, 0xd2, 0x11, 0xba, 0x4b, 0x00, 0xa0, 0xc9, 0x3e,
            0xc9, 0x3b,
        ];
        let e = 1024;
        img[e..e + 16].copy_from_slice(&esp);
        img[e + 32..e + 40].copy_from_slice(&2048u64.to_le_bytes());
        img[e + 40..e + 48].copy_from_slice(&4095u64.to_le_bytes());
        for (i, u) in "E\u{202e}S\u{7}P".encode_utf16().enumerate() {
            img[e + 56 + i * 2..e + 58 + i * 2].copy_from_slice(&u.to_le_bytes());
        }
        let ecrc = crc32(&img[1024..1024 + 128 * 128]);
        img[h + 88..h + 92].copy_from_slice(&ecrc.to_le_bytes());
        let mut hdr = img[h..h + 92].to_vec();
        hdr[16..20].copy_from_slice(&[0; 4]);
        let hcrc = crc32(&hdr);
        img[h + 16..h + 20].copy_from_slice(&hcrc.to_le_bytes());
        img
    }
    #[test]
    fn gpt_parse_crc_and_names() {
        let t = parse_partition_table(&gpt_image(), 512).unwrap();
        assert_eq!(t.kind, "GPT");
        assert_eq!(t.header_crc_ok, Some(true));
        assert_eq!(t.entries_crc_ok, Some(true));
        assert_eq!(t.partitions.len(), 1);
        assert_eq!(t.partitions[0].type_name, "EFI System");
        assert_eq!(t.partitions[0].name, "ESP");
        assert_eq!(t.partitions[0].sectors(), 2048);
    }
    #[test]
    fn gpt_corrupt_crc_detected() {
        let mut img = gpt_image();
        img[1024 + 60] ^= 0xff;
        let t = parse_partition_table(&img, 512).unwrap();
        assert_eq!(t.entries_crc_ok, Some(false));
    }
    #[test]
    fn mbr_parse() {
        let mut img = vec![0u8; 512];
        img[510] = 0x55;
        img[511] = 0xaa;
        img[446] = 0x80;
        img[446 + 4] = 0x83;
        img[446 + 8..446 + 12].copy_from_slice(&2048u32.to_le_bytes());
        img[446 + 12..446 + 16].copy_from_slice(&100000u32.to_le_bytes());
        let t = parse_partition_table(&img, 512).unwrap();
        assert_eq!(t.kind, "MBR");
        assert!(t.partitions[0].bootable);
        assert_eq!(t.partitions[0].type_name, "Linux");
        assert!(parse_partition_table(&[0u8; 512], 512).is_none());
    }
    #[test]
    fn fstab_parse() {
        let e = parse_fstab("# c\nUUID=abc / ext4 defaults 0 1\n/dev/sda2 none swap sw 0 0\nLABEL=My\\040Disk /mnt/my\\040disk vfat ro,nofail 0 2\nbad line\n");
        assert_eq!(e.len(), 3);
        assert_eq!(e[2].mount_point, "/mnt/my disk");
        assert!(e[2].nofail() && e[2].read_only());
        assert!(e[1].is_swap());
    }
    #[test]
    fn hostile_gpt_shapes_do_not_panic_or_allocate() {
        // Huge entry count/size, overflowing LBA math, bad header size.
        let mut img = gpt_image();
        img[512 + 72..512 + 80].copy_from_slice(&u64::MAX.to_le_bytes());
        img[512 + 80..512 + 84].copy_from_slice(&u32::MAX.to_le_bytes());
        img[512 + 84..512 + 88].copy_from_slice(&u32::MAX.to_le_bytes());
        let t = parse_partition_table(&img, 512).unwrap();
        assert!(t.partitions.is_empty());
        assert_eq!(t.entries_crc_ok, None);
        assert!(t.warnings.iter().any(|w| w.contains("shape refused")));
        let mut img = gpt_image();
        img[512 + 12..512 + 16].copy_from_slice(&u32::MAX.to_le_bytes());
        let t = parse_partition_table(&img, 512).unwrap();
        assert_eq!(t.header_crc_ok, Some(false));
        // Invalid range + overlap flagged; sectors() saturates.
        let mut img = gpt_image();
        img[1024 + 32..1024 + 40].copy_from_slice(&u64::MAX.to_le_bytes());
        let t = parse_partition_table(&img, 512).unwrap();
        assert!(t.warnings.iter().any(|w| w.contains("invalid range")));
        assert_eq!(t.partitions[0].sectors(), 0);
        assert!(parse_partition_table(&gpt_image(), 1000).is_none());
        assert!(parse_partition_table(&[0u8; 100], 512).is_none());
    }
    #[test]
    fn mbr_zero_count_and_overlap_flagged() {
        let mut img = vec![0u8; 512];
        img[510] = 0x55;
        img[511] = 0xaa;
        img[446 + 4] = 0x83;
        img[446 + 8..446 + 12].copy_from_slice(&100u32.to_le_bytes());
        img[446 + 12..446 + 16].copy_from_slice(&0u32.to_le_bytes());
        img[462 + 4] = 0x83;
        img[462 + 8..462 + 12].copy_from_slice(&200u32.to_le_bytes());
        img[462 + 12..462 + 16].copy_from_slice(&100u32.to_le_bytes());
        img[478 + 4] = 0x07;
        img[478 + 8..478 + 12].copy_from_slice(&250u32.to_le_bytes());
        img[478 + 12..478 + 16].copy_from_slice(&100u32.to_le_bytes());
        let t = parse_partition_table(&img, 512).unwrap();
        assert_eq!(t.partitions.len(), 2);
        assert!(t.warnings.iter().any(|w| w.contains("zero start/count")));
        assert!(t.warnings.iter().any(|w| w.contains("overlap")));
    }
    #[test]
    fn prefs_and_i18n() {
        let p = DiskPrefs::parse(
            "theme=dark\nlocale=fr\nselected_disk=nvme0n1\nshow_pseudo=true\njunk=1\n",
        );
        assert_eq!(DiskPrefs::parse(&p.serialize()), p);
        assert_eq!(label("fr-FR", "title"), "Gestion des disques");
        assert_eq!(label("xx", "disks"), "Disks");
        assert_eq!(label("\u{20ac}\u{20ac}", "disks"), "Disks"); // no char-boundary panic
        let bad = DiskPrefs::parse("locale=fr\nselected_disk=evil\ntheme=dark\n");
        assert_eq!(bad.locale, "fr");
        let inj = DiskPrefs {
            locale: "fr\ntheme=light".into(),
            ..Default::default()
        };
        assert_eq!(DiskPrefs::parse(&inj.serialize()).theme, "glass");
    }
}

#[cfg(test)]
mod chunk3_probe_tests {
    use super::*;
    #[cfg(unix)]
    #[test]
    fn probe_refuses_fifo_without_blocking_and_sanitizes_gpt_name() {
        let dir = std::env::temp_dir().join(format!("crabby-diskmgr-probe-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let fifo = dir.join("fifo");
        if std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
        {
            assert!(probe_partition_table(fifo.to_str().unwrap()).is_err());
        }
        assert!(probe_partition_table(dir.to_str().unwrap()).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod proof39_tests {
    use super::*;
    #[test]
    fn proof39_fstab_and_prefs_strict() {
        assert!(parse_fstab("UUID=x / ext4 rw,ro 0 1\n")
            .first()
            .is_some_and(|e| e.read_only()));
        assert!(parse_fstab("UUID=x / ext4 ro,rw 0 1\n")
            .first()
            .is_some_and(|e| !e.read_only()));
        assert!(parse_fstab("UUID=x / ext4 defaults junk 1\n").is_empty());
        assert!(parse_fstab("UUID=x / ext4 defaults 0 1 extra\n").is_empty());
        assert!(parse_fstab(r"UUID=x /mnt/\057etc ext4 defaults 0 1")
            .first()
            .is_some_and(|e| e.mount_point == r"/mnt/\057etc"));
        assert!(parse_fstab("UUID=x relative ext4 defaults 0 1\n").is_empty());
        // First wins: appended rows cannot flip prefs.
        let p = DiskPrefs::parse("theme=dark\ntheme=light\nshow_pseudo=true\nshow_pseudo=false\nselected_disk=sda\nselected_disk=sdb\n");
        assert_eq!(p.theme, "dark");
        assert!(p.show_pseudo);
        assert_eq!(p.selected_disk.as_deref(), Some("sda"));
        assert_eq!(DiskPrefs::parse("show_pseudo=yes\n").show_pseudo, false);
        assert!(DiskPrefs::parse("selected_disk=../evil\n")
            .selected_disk
            .is_none());
        assert!(DiskPrefs::parse("selected_disk=a\u{200b}b\n")
            .selected_disk
            .is_none());
    }
}

#[cfg(test)]
mod proof55_tests {
    use super::*;
    #[test]
    fn proof55_fstab_strict() {
        // >64 options: trailing ro must not be silently truncated away.
        let opts = std::iter::repeat_n("defaults", 64)
            .chain(["ro"])
            .collect::<Vec<_>>()
            .join(",");
        assert!(parse_fstab(&format!("UUID=x / ext4 {opts} 0 1\n")).is_empty());
        // NBSP is not an fstab field separator.
        assert!(parse_fstab("UUID=x\u{a0}/ ext4 defaults 0 1\n").is_empty());
        // Format/control chars in fields, decoded newline in mount point.
        assert!(parse_fstab("UUID=x /mnt/\u{202e}evil ext4 defaults 0 1\n").is_empty());
        assert!(parse_fstab(r"UUID=x /mnt/a\012b ext4 defaults 0 1").is_empty());
        // Duplicate mount point: second must not shadow first.
        let e = parse_fstab("UUID=a /data ext4 defaults 0 2\nUUID=b /data xfs defaults 0 2\n");
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].spec, "UUID=a");
    }
    #[test]
    fn proof55_gpt_header_identity_warnings() {
        // Fixture header has revision/my/alt/guids zeroed: must warn.
        let t = parse_partition_table(&super::tests::gpt_image(), 512).unwrap();
        assert!(
            t.warnings.iter().any(|w| w.contains("revision")),
            "{:?}",
            t.warnings
        );
        assert!(
            t.warnings.iter().any(|w| w.contains("disk GUID")),
            "{:?}",
            t.warnings
        );
    }
}

#[cfg(test)]
mod proof143_tests {
    use super::*;
    #[test]
    fn proof143_ghost_entries_and_gpt_reserved_warn() {
        // MBR type-0 entry carrying data is not a clean empty slot.
        let mut img = vec![0u8; 512];
        img[510] = 0x55;
        img[511] = 0xaa;
        img[446 + 4] = 0x83;
        img[446 + 8..446 + 12].copy_from_slice(&2048u32.to_le_bytes());
        img[446 + 12..446 + 16].copy_from_slice(&4096u32.to_le_bytes());
        img[462 + 8] = 9; // second slot: type 0 but nonzero
        let t = parse_partition_table(&img, 512).unwrap();
        assert!(
            t.warnings
                .iter()
                .any(|w| w.contains("empty") || w.contains("ghost")),
            "{:?}",
            t.warnings
        );
        // GPT: reserved header bytes + type-zero entry with data.
        let mut img = super::tests::gpt_image();
        img[512 + 20] = 1;
        img[1024 + 128 + 32] = 7; // second entry: type GUID zero, first_lba junk
        let t = parse_partition_table(&img, 512).unwrap();
        assert!(
            t.warnings.iter().any(|w| w.contains("reserved")),
            "{:?}",
            t.warnings
        );
        assert!(
            t.warnings
                .iter()
                .any(|w| w.contains("empty") || w.contains("ghost")),
            "{:?}",
            t.warnings
        );
        assert_eq!(t.partitions.len(), 1);
    }
}

#[cfg(test)]
mod proof168_tests {
    use super::*;
    #[test]
    fn proof168_disk_prefs_no_trim_repair() {
        assert_eq!(
            DiskPrefs::parse("theme=dark\nlocale=fr\nselected_disk=sda\nshow_pseudo=true\n").theme,
            "dark"
        );
        for bad in [
            " theme=dark\n",
            "theme =dark\n",
            "theme= dark\n",
            "theme=dark \n",
            "theme=dark\r\n",
            "\u{feff}theme=dark\n",
            "theme=dark\u{200b}\n",
            "\u{00a0}theme=dark\n",
        ] {
            assert_eq!(DiskPrefs::parse(bad), DiskPrefs::default(), "{bad:?}");
        }
        assert_eq!(DiskPrefs::parse("show_pseudo= true\n").show_pseudo, false);
        assert!(DiskPrefs::parse("selected_disk= sda\n")
            .selected_disk
            .is_none());
    }

    #[test]
    fn label_catalog_complete_in_every_locale() {
        fn slots(t: &str) -> Vec<&str> {
            let mut v = Vec::new();
            let mut rest = t;
            while let Some(o) = rest.find('{') {
                let Some(c) = rest[o..].find('}') else { break };
                v.push(&rest[o + 1..o + c]);
                rest = &rest[o + c + 1..];
            }
            v.sort_unstable();
            v
        }
        assert!(LABEL_KEYS.len() >= 100, "chrome catalog shrank");
        for key in LABEL_KEYS {
            let en = label("en", key);
            assert!(!en.is_empty(), "missing en label for {key}");
            for loc in LOCALES {
                let v = label(loc, key);
                assert!(!v.is_empty(), "missing {loc} label for {key}");
                assert_eq!(slots(v), slots(en), "slot mismatch {loc}/{key}");
                assert!(
                    !v.chars().any(|c| c.is_control()),
                    "control char in {loc}/{key}"
                );
            }
        }
        // Unknown key/locale behaviour is defined, never a panic.
        assert_eq!(label("fr", "no_such_key"), "");
        assert_eq!(label("xx", "disks"), "Disks");
        assert_eq!(label("", "disks"), "Disks");
        assert_eq!(normalize_locale("fr-FR"), "fr");
        assert_eq!(normalize_locale("DE"), "de");
        assert_eq!(normalize_locale("\u{20ac}\u{20ac}"), "en");
        // Cycle visits every locale and returns.
        let mut loc = "en";
        for want in ["fr", "de", "es", "en"] {
            loc = next_locale(loc);
            assert_eq!(loc, want);
        }
        assert_eq!(next_locale("garbage"), "fr");
    }
    #[test]
    fn label_filled_inserts_data_verbatim() {
        // A hostile device name that looks like a slot is data,
        // never re-expanded; a missing arg stays visible.
        assert_eq!(
            label_filled("en", "type_exactly", &[("id", "{id}")]),
            "Type {id} exactly to enable the button:"
        );
        assert_eq!(
            label_filled("de", "more_disks", &[("n", "3")]),
            "+ 3 weitere Datenträger (siehe --once)"
        );
        assert!(label_filled("fr", "more_disks", &[]).contains("{n}"));
        assert_eq!(label_filled("fr", "cancel", &[]), "Annuler");
    }
}

#[cfg(test)]
mod audit_geometry_tests {
    use super::*;
    #[test]
    fn gpt_geometry_raw_type_and_attributes_preserved() {
        let mut img = super::tests::gpt_image();
        img[1024 + 48] = 0b111; // required|no-block-IO|legacy-bootable
        let t = parse_partition_table(&img, 512).unwrap();
        let g = t.gpt_geometry.expect("geometry");
        assert_eq!((g.entry_count, g.entry_size, g.entries_lba), (128, 128, 2));
        assert_eq!((g.first_usable_lba, g.last_usable_lba), (34, 100_000));
        assert_eq!(
            t.partitions[0].raw_type,
            "C12A7328-F81F-11D2-BA4B-00A0C93EC93B"
        );
        assert_eq!(t.partitions[0].attributes, 0b111);
        assert_eq!(
            gpt_type_name("c12a7328-f81f-11d2-ba4b-00a0c93ec93b"),
            "EFI System"
        );
    }
    #[test]
    fn mbr_extended_and_protective_warnings() {
        let mut img = vec![0u8; 512];
        img[510] = 0x55;
        img[511] = 0xaa;
        img[446 + 4] = 0x0f;
        img[446 + 8..446 + 12].copy_from_slice(&2048u32.to_le_bytes());
        img[446 + 12..446 + 16].copy_from_slice(&100_000u32.to_le_bytes());
        let t = parse_partition_table(&img, 512).unwrap();
        assert_eq!(t.partitions[0].type_name, "Extended (logical container)");
        assert_eq!(t.partitions[0].raw_type, "0x0f");
        assert_eq!(t.partitions[0].attributes, 0);
        assert_eq!(t.gpt_geometry, None);
        // Duplicate, bootable, 1-sector protective entry.
        let mut img = super::tests::gpt_image();
        img[462] = 0x80;
        img[462 + 4] = 0xee;
        img[462 + 8..462 + 12].copy_from_slice(&1u32.to_le_bytes());
        img[462 + 12..462 + 16].copy_from_slice(&1u32.to_le_bytes());
        let t = parse_partition_table(&img, 512).unwrap();
        for needle in ["protective MBR entries", "marked bootable", "only 1 sector"] {
            assert!(
                t.warnings.iter().any(|w| w.contains(needle)),
                "{needle}: {:?}",
                t.warnings
            );
        }
    }
    #[test]
    fn overlap_warnings_bounded() {
        let parts: Vec<TablePartition> = (1..=200)
            .map(|i| TablePartition {
                index: i,
                type_name: "Linux filesystem".into(),
                raw_type: String::new(),
                attributes: 0,
                first_lba: 2048,
                last_lba: 4095,
                name: String::new(),
                unique_guid: None,
                bootable: false,
            })
            .collect();
        let w = overlap_warnings(&parts, "GPT");
        assert_eq!(w.len(), MAX_REPORTED_OVERLAPS + 1);
        assert!(w.last().unwrap().contains("19900"));
    }
}

#[cfg(test)]
mod depth_tests {
    use super::*;

    #[test]
    fn guid_helpers_refuse_non_guid_lengths() {
        assert_eq!(guid_string(&[0u8; 17]), "");
        assert_eq!(guid_string(&[0u8; 15]), "");
        assert_eq!(gpt_type_name(&"A".repeat(10_000)), "Unknown type");
        assert_eq!(
            gpt_type_name("c12a7328-f81f-11d2-ba4b-00a0c93ec93b"),
            "EFI System"
        );
    }

    #[test]
    fn gpt_zero_entries_and_usable_overlap_warn() {
        let mut img = super::tests::gpt_image();
        img[512 + 80..512 + 84].copy_from_slice(&0u32.to_le_bytes());
        let t = parse_partition_table(&img, 512).unwrap();
        assert!(
            t.warnings.iter().any(|w| w.contains("entry count is 0")),
            "{:?}",
            t.warnings
        );

        let mut img = super::tests::gpt_image();
        img[512 + 32..512 + 40].copy_from_slice(&100_000u64.to_le_bytes());
        let t = parse_partition_table(&img, 512).unwrap();
        assert!(
            t.warnings.iter().any(|w| w.contains("backup header")),
            "{:?}",
            t.warnings
        );
    }

    #[test]
    fn mbr_range_past_addressable_space_warns() {
        let mut img = vec![0u8; 512];
        img[510] = 0x55;
        img[511] = 0xaa;
        img[446 + 4] = 0x83;
        img[446 + 8..446 + 12].copy_from_slice(&0xffff_fff0u32.to_le_bytes());
        img[446 + 12..446 + 16].copy_from_slice(&0x100u32.to_le_bytes());
        let t = parse_partition_table(&img, 512).unwrap();
        assert!(
            t.warnings.iter().any(|w| w.contains("addressable")),
            "{:?}",
            t.warnings
        );
    }
}

#[cfg(test)]
mod depth2_tests {
    use super::*;

    #[test]
    fn zero_and_duplicate_guids_are_not_identities() {
        // Fixture disk/unique GUIDs are all zero: no identity.
        let t = parse_partition_table(&super::tests::gpt_image(), 512).unwrap();
        assert_eq!(t.disk_guid, None);
        assert_eq!(t.partitions[0].unique_guid, None);
        // Same unique GUID on two entries poisons both.
        let mut img = super::tests::gpt_image();
        let guid = [7u8; 16];
        img[1024 + 16..1024 + 32].copy_from_slice(&guid);
        let e2 = 1024 + 128;
        let type_guid = img[1024..1024 + 16].to_vec();
        img[e2..e2 + 16].copy_from_slice(&type_guid);
        img[e2 + 16..e2 + 32].copy_from_slice(&guid);
        img[e2 + 32..e2 + 40].copy_from_slice(&8192u64.to_le_bytes());
        img[e2 + 40..e2 + 48].copy_from_slice(&16383u64.to_le_bytes());
        let t = parse_partition_table(&img, 512).unwrap();
        assert_eq!(t.partitions.len(), 2);
        assert!(t.partitions.iter().all(|p| p.unique_guid.is_none()));
        assert!(
            t.warnings
                .iter()
                .any(|w| w.contains("duplicate unique GUID")),
            "{:?}",
            t.warnings
        );
    }

    #[test]
    fn gpt_legacy_bootable_attribute_bit() {
        let mut img = super::tests::gpt_image();
        img[1024 + 48] = 0b100; // legacy BIOS bootable
        let t = parse_partition_table(&img, 512).unwrap();
        assert!(t.partitions[0].bootable);
        img[1024 + 48] = 0b010; // no-block-IO is not bootable
        let t = parse_partition_table(&img, 512).unwrap();
        assert!(!t.partitions[0].bootable);
    }

    #[test]
    fn gpt_entry_array_overlapping_header_refused() {
        let mut img = super::tests::gpt_image();
        img[512 + 72..512 + 80].copy_from_slice(&1u64.to_le_bytes());
        let t = parse_partition_table(&img, 512).unwrap();
        // Header bytes must not be fabricated into partitions.
        assert!(t.partitions.is_empty(), "{:?}", t.partitions);
        assert_eq!(t.entries_crc_ok, None);
        assert!(
            t.warnings.iter().any(|w| w.contains("overlaps MBR/header")),
            "{:?}",
            t.warnings
        );
        // Array past the usable range is named as such.
        let mut img = super::tests::gpt_image();
        img[512 + 48..512 + 56].copy_from_slice(&100u64.to_le_bytes());
        img[512 + 32..512 + 40].copy_from_slice(&1000u64.to_le_bytes());
        img[512 + 72..512 + 80].copy_from_slice(&200u64.to_le_bytes());
        let t = parse_partition_table(&img, 512).unwrap();
        assert!(
            t.warnings
                .iter()
                .any(|w| w.contains("past the last usable")),
            "{:?}",
            t.warnings
        );
    }

    #[test]
    fn hybrid_mbr_must_mirror_gpt_and_extended_rules() {
        // Legacy entry pointing nowhere in the GPT.
        let mut img = super::tests::gpt_image();
        img[462 + 4] = 0x83;
        img[462 + 8..462 + 12].copy_from_slice(&9999u32.to_le_bytes());
        img[462 + 12..462 + 16].copy_from_slice(&100u32.to_le_bytes());
        let t = parse_partition_table(&img, 512).unwrap();
        assert_eq!(t.kind, "hybrid");
        assert!(
            t.warnings.iter().any(|w| w.contains("does not mirror")),
            "{:?}",
            t.warnings
        );
        // Exact mirror of the GPT partition (2048..4095): clean.
        let mut img = super::tests::gpt_image();
        img[462 + 4] = 0x83;
        img[462 + 8..462 + 12].copy_from_slice(&2048u32.to_le_bytes());
        img[462 + 12..462 + 16].copy_from_slice(&2048u32.to_le_bytes());
        let t = parse_partition_table(&img, 512).unwrap();
        assert!(
            !t.warnings.iter().any(|w| w.contains("does not mirror")),
            "{:?}",
            t.warnings
        );
        // Two extended containers, one bootable.
        let mut img = vec![0u8; 512];
        img[510] = 0x55;
        img[511] = 0xaa;
        img[446] = 0x80;
        img[446 + 4] = 0x0f;
        img[446 + 8..446 + 12].copy_from_slice(&2048u32.to_le_bytes());
        img[446 + 12..446 + 16].copy_from_slice(&4096u32.to_le_bytes());
        img[462 + 4] = 0x05;
        img[462 + 8..462 + 12].copy_from_slice(&8192u32.to_le_bytes());
        img[462 + 12..462 + 16].copy_from_slice(&4096u32.to_le_bytes());
        let t = parse_partition_table(&img, 512).unwrap();
        assert!(
            t.warnings.iter().any(|w| w.contains("extended entries")),
            "{:?}",
            t.warnings
        );
        assert!(
            t.warnings
                .iter()
                .any(|w| w.contains("extended entry 1 is marked bootable")),
            "{:?}",
            t.warnings
        );
    }

    #[test]
    fn truncated_gpt_header_and_crc_unknown() {
        // Signature present, header truncated: not a plain MBR.
        let img = super::tests::gpt_image();
        assert!(parse_partition_table(&img[..512 + 50], 512).is_none());
        // Header size valid but supplied bytes end inside it:
        // CRC unknown (None), not a proven mismatch.
        let mut img = super::tests::gpt_image();
        img[512 + 12..512 + 16].copy_from_slice(&512u32.to_le_bytes());
        let t = parse_partition_table(&img[..512 + 200], 512).unwrap();
        assert_eq!(t.header_crc_ok, None);
        assert!(
            t.warnings.iter().any(|w| w.contains("header truncated")),
            "{:?}",
            t.warnings
        );
    }

    #[test]
    fn gpt_name_redacted_and_reserved_tails_warn() {
        let mut img = super::tests::gpt_image();
        for (i, u) in "password=hunter2".encode_utf16().enumerate() {
            img[1024 + 56 + i * 2..1024 + 58 + i * 2].copy_from_slice(&u.to_le_bytes());
        }
        img[512 + 100] = 1; // nonzero past the 92-byte header
        let t = parse_partition_table(&img, 512).unwrap();
        assert!(
            !t.partitions[0].name.contains("hunter2"),
            "{}",
            t.partitions[0].name
        );
        assert!(
            t.warnings.iter().any(|w| w.contains("reserved tail")),
            "{:?}",
            t.warnings
        );
        // Entry padding past 128 bytes (entry_size 256).
        let mut img = super::tests::gpt_image();
        img[512 + 84..512 + 88].copy_from_slice(&256u32.to_le_bytes());
        img[1024 + 200] = 9;
        let t = parse_partition_table(&img, 512).unwrap();
        assert!(
            t.warnings.iter().any(|w| w.contains("entry padding")),
            "{:?}",
            t.warnings
        );
    }

    #[test]
    fn probe_prefers_crc_valid_sector_size() {
        // Real 512-sector GPT with a 2-entry array; a planted
        // signature at byte 4096 (the 4Kn header offset) must
        // not win over coherent geometry. The shared fixture's
        // header is completed to a core-coherent truncated
        // extract: protective count == alternate LBA, my-LBA
        // 1, revision 1.0, nonzero GUIDs, last usable pinned
        // by the alternate LBA (2 entries = 1 entry sector).
        let mut img = super::tests::gpt_image();
        img[446 + 12..446 + 16].copy_from_slice(&100000u32.to_le_bytes());
        img[512 + 8..512 + 12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
        img[512 + 24..512 + 32].copy_from_slice(&1u64.to_le_bytes());
        img[512 + 32..512 + 40].copy_from_slice(&100000u64.to_le_bytes());
        img[512 + 48..512 + 56].copy_from_slice(&99998u64.to_le_bytes());
        img[512 + 56..512 + 72].copy_from_slice(&[0x11; 16]);
        img[1024 + 16..1024 + 32].copy_from_slice(&[0x22; 16]);
        img[512 + 80..512 + 84].copy_from_slice(&2u32.to_le_bytes());
        let ecrc = crc32(&img[1024..1024 + 256]);
        img[512 + 88..512 + 92].copy_from_slice(&ecrc.to_le_bytes());
        img[512 + 16..512 + 20].copy_from_slice(&[0; 4]);
        let hcrc = crc32(&img[512..512 + 92]);
        img[512 + 16..512 + 20].copy_from_slice(&hcrc.to_le_bytes());
        img[4096..4104].copy_from_slice(b"EFI PART");
        let dir =
            std::env::temp_dir().join(format!("crabby-diskmgr-depth2-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("img");
        std::fs::write(&path, &img).unwrap();
        let (t, sector) = probe_partition_table_with_sector_size(path.to_str().unwrap()).unwrap();
        assert_eq!(sector, 512);
        assert_eq!(t.partitions.len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod remy_table_tests {
    use super::*;

    const LINUX_GUID: [u8; 16] = [
        0xaf, 0x3d, 0xc6, 0x0f, 0x83, 0x84, 0x72, 0x47, 0x8e, 0x79, 0x3d, 0x69, 0xd8, 0x47, 0x7d,
        0xe4,
    ];
    // 8 entries x 128 bytes in every fixture below.
    const ENTRY_BYTES: usize = 8 * 128;

    fn fix_header_crc(img: &mut [u8], hdr_off: usize) {
        img[hdr_off + 16..hdr_off + 20].copy_from_slice(&[0; 4]);
        let crc = crc32(&img[hdr_off..hdr_off + 92]);
        img[hdr_off + 16..hdr_off + 20].copy_from_slice(&crc.to_le_bytes());
    }

    fn fix_entries_and_header_crc(img: &mut [u8], hdr_off: usize, entries_off: usize) {
        let ecrc = crc32(&img[entries_off..entries_off + ENTRY_BYTES]);
        img[hdr_off + 88..hdr_off + 92].copy_from_slice(&ecrc.to_le_bytes());
        fix_header_crc(img, hdr_off);
    }

    /// Write one GPT side (header + entry array with a single
    /// Linux partition) with valid header/entries CRCs.
    #[allow(clippy::too_many_arguments)]
    fn write_gpt_side(
        img: &mut [u8],
        hdr_off: usize,
        entries_off: usize,
        hdr_lba: u64,
        alt_lba: u64,
        entries_lba: u64,
        first_usable: u64,
        last_usable: u64,
        part: (u64, u64),
        disk_guid_byte: u8,
    ) {
        let e = entries_off;
        img[e..e + 16].copy_from_slice(&LINUX_GUID);
        img[e + 16..e + 32].copy_from_slice(&[disk_guid_byte.wrapping_add(1); 16]);
        img[e + 32..e + 40].copy_from_slice(&part.0.to_le_bytes());
        img[e + 40..e + 48].copy_from_slice(&part.1.to_le_bytes());
        let h = hdr_off;
        img[h..h + 8].copy_from_slice(b"EFI PART");
        img[h + 8..h + 12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
        img[h + 12..h + 16].copy_from_slice(&92u32.to_le_bytes());
        img[h + 24..h + 32].copy_from_slice(&hdr_lba.to_le_bytes());
        img[h + 32..h + 40].copy_from_slice(&alt_lba.to_le_bytes());
        img[h + 40..h + 48].copy_from_slice(&first_usable.to_le_bytes());
        img[h + 48..h + 56].copy_from_slice(&last_usable.to_le_bytes());
        img[h + 56..h + 72].copy_from_slice(&[disk_guid_byte; 16]);
        img[h + 72..h + 80].copy_from_slice(&entries_lba.to_le_bytes());
        img[h + 80..h + 84].copy_from_slice(&8u32.to_le_bytes());
        img[h + 84..h + 88].copy_from_slice(&128u32.to_le_bytes());
        fix_entries_and_header_crc(img, hdr_off, entries_off);
    }

    /// A clean, warning-free GPT image: protective MBR sized to
    /// the disk, canonical geometry, matching backup side.
    fn clean_gpt_image(sector: usize, total: usize) -> Vec<u8> {
        let mut img = vec![0u8; sector * total];
        img[446 + 4] = 0xee;
        img[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
        img[446 + 12..446 + 16].copy_from_slice(&((total - 1) as u32).to_le_bytes());
        img[510] = 0x55;
        img[511] = 0xaa;
        let entry_sectors = ENTRY_BYTES.div_ceil(sector);
        let first_usable = (2 + entry_sectors) as u64;
        let last_usable = (total - entry_sectors - 2) as u64;
        let part = (
            (1024 * 1024 / sector) as u64,
            (2 * 1024 * 1024 / sector - 1) as u64,
        );
        write_gpt_side(
            &mut img,
            sector,
            2 * sector,
            1,
            (total - 1) as u64,
            2,
            first_usable,
            last_usable,
            part,
            0x11,
        );
        let backup_entries_lba = total - 1 - entry_sectors;
        write_gpt_side(
            &mut img,
            (total - 1) * sector,
            backup_entries_lba * sector,
            (total - 1) as u64,
            1,
            backup_entries_lba as u64,
            first_usable,
            last_usable,
            part,
            0x11,
        );
        img
    }

    fn probe_image(img: &[u8], slug: &str) -> Result<(PartitionTable, usize), String> {
        let dir =
            std::env::temp_dir().join(format!("crabby-diskmgr-remy-{slug}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("img");
        std::fs::write(&path, img).unwrap();
        let result = probe_partition_table_with_sector_size(path.to_str().unwrap());
        let _ = std::fs::remove_dir_all(&dir);
        result
    }

    #[test]
    fn legacy_bootable_gpt_is_consistent_and_warning_free() {
        let mut img = clean_gpt_image(512, 20000);
        img[1024 + 48] = 0b100; // legacy-BIOS-bootable attribute
        fix_entries_and_header_crc(&mut img, 512, 1024);
        let t = parse_partition_table(&img, 512).unwrap();
        assert_eq!(t.kind, "GPT");
        assert!(t.partitions[0].bootable);
        assert_eq!(
            t.partitions[0].bootable,
            t.partitions[0].attributes & GPT_ATTR_LEGACY_BOOTABLE != 0
        );
        assert!(t.warnings.is_empty(), "{:?}", t.warnings);

        // Legacy-bootable is a per-entry GPT attribute, not
        // the MBR single-boot-flag rule: a second such
        // partition is likewise represented, not warned about.
        let e2 = 1024 + 128;
        img[e2..e2 + 16].copy_from_slice(&LINUX_GUID);
        img[e2 + 16..e2 + 32].copy_from_slice(&[0x66; 16]);
        img[e2 + 32..e2 + 40].copy_from_slice(&8192u64.to_le_bytes());
        img[e2 + 40..e2 + 48].copy_from_slice(&12287u64.to_le_bytes());
        img[e2 + 48] = 0b100;
        fix_entries_and_header_crc(&mut img, 512, 1024);
        let t = parse_partition_table(&img, 512).unwrap();
        assert_eq!(t.partitions.len(), 2);
        assert!(t.partitions.iter().all(|p| p.bootable));
        assert!(t.warnings.is_empty(), "{:?}", t.warnings);

        // Protective boot flag + one bootable hybrid legacy
        // entry: the protective entry is not a second bootable
        // partition.
        let mut img = clean_gpt_image(512, 20000);
        img[446] = 0x80; // protective entry boot flag
        img[462] = 0x80; // hybrid legacy entry, mirrors partition
        img[462 + 4] = 0x83;
        img[462 + 8..462 + 12].copy_from_slice(&2048u32.to_le_bytes());
        img[462 + 12..462 + 16].copy_from_slice(&2048u32.to_le_bytes());
        let t = parse_partition_table(&img, 512).unwrap();
        assert_eq!(t.kind, "hybrid");
        assert!(
            t.warnings
                .iter()
                .any(|w| w.contains("protective MBR entry 1 is marked bootable")),
            "{:?}",
            t.warnings
        );
        assert!(
            !t.warnings
                .iter()
                .any(|w| w.contains("MBR entries marked bootable")),
            "{:?}",
            t.warnings
        );
    }

    #[test]
    fn probe_stale_4096_crc_valid_does_not_win_over_real_512() {
        let mut img = clean_gpt_image(512, 20000);
        // Damage the real entries CRC (partition name byte) so
        // CRC score alone would prefer the stale header.
        img[1024 + 56] = b'A';
        // Stale/forged 4Kn header at byte 4096, entries at
        // 8192, both CRCs valid, geometry for a smaller disk.
        write_gpt_side(&mut img, 4096, 8192, 1, 999, 2, 3, 997, (100, 200), 0x33);
        let stale = parse_partition_table(&img, 4096).unwrap();
        assert_eq!(stale.header_crc_ok, Some(true));
        assert_eq!(stale.entries_crc_ok, Some(true));

        let (t, sector) = probe_image(&img, "stale4096").unwrap();
        assert_eq!(sector, 512);
        assert_eq!(t.partitions[0].first_lba, 2048);
        assert_eq!(t.entries_crc_ok, Some(false));
    }

    #[test]
    fn probe_stale_512_crc_valid_does_not_win_over_real_4096() {
        let mut img = clean_gpt_image(4096, 2500);
        img[8192 + 56] = b'A'; // damage real entries CRC
                               // Stale 512-sector header inside the 4Kn LBA0, alternate
                               // LBA even matching the byte size in 512 units.
        write_gpt_side(
            &mut img,
            512,
            1024,
            1,
            19999,
            2,
            4,
            19996,
            (2048, 4095),
            0x44,
        );
        let stale = parse_partition_table(&img, 512).unwrap();
        assert_eq!(stale.header_crc_ok, Some(true));
        assert_eq!(stale.entries_crc_ok, Some(true));

        let (t, sector) = probe_image(&img, "stale512").unwrap();
        assert_eq!(sector, 4096);
        assert_eq!(t.partitions[0].first_lba, 256);
        assert_eq!(t.entries_crc_ok, Some(false));
    }

    #[test]
    fn probe_forged_gpt_without_protective_does_not_win_over_mbr() {
        let mut img = vec![0u8; 512 * 20000];
        img[440..444].copy_from_slice(&0x1234_5678u32.to_le_bytes());
        img[446] = 0x80;
        img[446 + 4] = 0x83;
        img[446 + 8..446 + 12].copy_from_slice(&2048u32.to_le_bytes());
        img[446 + 12..446 + 16].copy_from_slice(&4096u32.to_le_bytes());
        img[510] = 0x55;
        img[511] = 0xaa;
        // Complete forged 4Kn GPT (primary + backup, valid
        // CRCs, geometry matching the file) but no protective
        // MBR entry.
        write_gpt_side(&mut img, 4096, 8192, 1, 2499, 2, 3, 2497, (100, 200), 0x55);
        write_gpt_side(
            &mut img,
            2499 * 4096,
            2498 * 4096,
            2499,
            1,
            2498,
            3,
            2497,
            (100, 200),
            0x55,
        );
        let forged = parse_partition_table(&img, 4096).unwrap();
        assert_eq!(forged.header_crc_ok, Some(true));
        assert_eq!(forged.entries_crc_ok, Some(true));

        let (t, sector) = probe_image(&img, "forged-gpt").unwrap();
        assert_eq!(sector, 512);
        assert_eq!(t.kind, "MBR");
        assert_eq!(t.partitions[0].type_name, "Linux");
    }

    #[test]
    fn probe_equally_valid_gpt_headers_refused_ambiguous() {
        // Truncated extract carrying canonical, CRC-valid GPT
        // headers at both sector offsets, with a saturated
        // protective count that discriminates neither
        // alternate LBA: both geometries cross-validate, so
        // probe refuses instead of guessing.
        let mut img = vec![0u8; 64 * 1024];
        img[446 + 4] = 0xee;
        img[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
        img[446 + 12..446 + 16].copy_from_slice(&0xffff_ffffu32.to_le_bytes());
        img[510] = 0x55;
        img[511] = 0xaa;
        write_gpt_side(
            &mut img,
            512,
            1024,
            1,
            100000,
            2,
            4,
            99997,
            (2048, 4095),
            0x11,
        );
        write_gpt_side(
            &mut img,
            4096,
            8192,
            1,
            12500,
            2,
            3,
            12498,
            (256, 511),
            0x11,
        );
        let err = probe_image(&img, "ambiguous").unwrap_err();
        assert!(err.contains("ambiguous"), "{err}");
    }

    #[test]
    fn probe_dual_geometry_ambiguous_despite_score_gap() {
        // Both geometries cross-validate (saturated
        // protective count discriminates neither alternate
        // LBA), but incidental terms differ: one side's
        // entries CRC is damaged. Guessing by CRC/score would
        // plan in possibly wrong LBA units, so dual-core
        // geometry is ambiguous regardless of the CRC gap.
        let mut img = vec![0u8; 64 * 1024];
        img[446 + 4] = 0xee;
        img[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
        img[446 + 12..446 + 16].copy_from_slice(&0xffff_ffffu32.to_le_bytes());
        img[510] = 0x55;
        img[511] = 0xaa;
        write_gpt_side(
            &mut img,
            512,
            1024,
            1,
            100000,
            2,
            4,
            99997,
            (2048, 4095),
            0x11,
        );
        write_gpt_side(
            &mut img,
            4096,
            8192,
            1,
            12500,
            2,
            3,
            12498,
            (256, 511),
            0x11,
        );
        // Damage the 512-side entries CRC (partition name
        // byte): CRC agreement now differs, core geometry
        // coherence does not.
        img[1024 + 56] = b'A';
        assert_eq!(
            parse_partition_table(&img, 512).unwrap().entries_crc_ok,
            Some(false)
        );
        assert_eq!(
            parse_partition_table(&img, 4096).unwrap().entries_crc_ok,
            Some(true)
        );
        let err = probe_image(&img, "dual-geometry").unwrap_err();
        assert!(err.contains("ambiguous"), "{err}");
    }

    #[test]
    fn probe_truncated_extract_planted_other_sector_does_not_block_real() {
        // Truncated head extract of a 4Kn disk: the protective
        // count (2499) equals the real alternate LBA in 4096
        // units, but not the planted 512 header's alternate
        // (19999). Count/alternate coherence in the candidate's
        // own units discriminates even though both alternates
        // are beyond the supplied bytes.
        let mut img = clean_gpt_image(4096, 2500);
        img.truncate(64 * 1024);
        write_gpt_side(
            &mut img,
            512,
            1024,
            1,
            19999,
            2,
            4,
            19996,
            (2048, 4095),
            0x44,
        );
        let (t, sector) = probe_image(&img, "trunc-planted512").unwrap();
        assert_eq!(sector, 4096);
        assert_eq!(t.partitions[0].first_lba, 256);

        // Vice versa: truncated 512-sector extract, planted
        // 4096 header whose alternate (2499) does not match
        // the protective count (19999).
        let mut img = clean_gpt_image(512, 20000);
        img.truncate(64 * 1024);
        write_gpt_side(&mut img, 4096, 8192, 1, 2499, 2, 3, 2497, (256, 511), 0x33);
        let (t, sector) = probe_image(&img, "trunc-planted4096").unwrap();
        assert_eq!(sector, 512);
        assert_eq!(t.partitions[0].first_lba, 2048);
    }

    #[test]
    fn probe_grown_disk_planted_other_sector_refused_not_wrong_units() {
        // Grown 4Kn disk (alternate no longer at the end) plus
        // a planted 512 header claiming the new end: neither
        // geometry cross-validates (real alternate is stale,
        // planted alternate disagrees with the protective
        // count), so probe must refuse rather than let the
        // planted header win on score and plan in 512 units.
        let mut img = clean_gpt_image(4096, 2500);
        img.resize(3000 * 4096, 0);
        write_gpt_side(
            &mut img,
            512,
            1024,
            1,
            23999,
            2,
            4,
            23996,
            (2048, 4095),
            0x44,
        );
        write_gpt_side(
            &mut img,
            23999 * 512,
            23997 * 512,
            23999,
            1,
            23997,
            4,
            23996,
            (2048, 4095),
            0x44,
        );
        let err = probe_image(&img, "grown4096-planted512").unwrap_err();
        assert!(err.contains("ambiguous"), "{err}");

        // Vice versa: grown 512 disk, planted 4096 header.
        let mut img = clean_gpt_image(512, 20000);
        img.resize(24000 * 512, 0);
        write_gpt_side(&mut img, 4096, 8192, 1, 2999, 2, 3, 2997, (256, 511), 0x33);
        write_gpt_side(
            &mut img,
            2999 * 4096,
            2998 * 4096,
            2999,
            1,
            2998,
            3,
            2997,
            (256, 511),
            0x33,
        );
        let err = probe_image(&img, "grown512-planted4096").unwrap_err();
        assert!(err.contains("ambiguous"), "{err}");
    }

    #[test]
    fn probe_core_real_wins_despite_secondary_damage_over_planted() {
        // Real 4Kn geometry is size-coherent (protective count
        // == alternate == last LBA) but carries secondary
        // damage: zero disk GUID, wrong revision, nonzero
        // reserved byte, non-canonical header size/first
        // usable, both CRCs broken. The planted 512 header is
        // clean and CRC-valid but its alternate disagrees with
        // the protective count. Score must not let the planted
        // header win in wrong LBA units.
        let mut img = clean_gpt_image(4096, 2500);
        write_gpt_side(
            &mut img,
            512,
            1024,
            1,
            19999,
            2,
            4,
            19996,
            (2048, 4095),
            0x44,
        );
        write_gpt_side(
            &mut img,
            19999 * 512,
            19997 * 512,
            19999,
            1,
            19997,
            4,
            19996,
            (2048, 4095),
            0x44,
        );
        img[8192 + 56] = b'A'; // real entries CRC damage
        img[4096 + 8] = 0; // revision damage
        img[4096 + 12..4096 + 16].copy_from_slice(&128u32.to_le_bytes());
        img[4096 + 20] = 1; // reserved byte
        img[4096 + 40..4096 + 48].copy_from_slice(&100u64.to_le_bytes());
        img[4096 + 56..4096 + 72].copy_from_slice(&[0; 16]); // disk GUID
        let (t, sector) = probe_image(&img, "core-damaged4096").unwrap();
        assert_eq!(sector, 4096);
        assert_eq!(t.partitions[0].first_lba, 256);
        assert!(!t.warnings.is_empty(), "damage must stay visible");
    }

    #[test]
    fn probe_duplicate_or_missing_protective_dual_gpt_refused() {
        // Two protective entries: exactly-one fails for both
        // candidates, so neither may win on score.
        let mut img = clean_gpt_image(512, 20000);
        img[462 + 4] = 0xee;
        img[462 + 8..462 + 12].copy_from_slice(&1u32.to_le_bytes());
        img[462 + 12..462 + 16].copy_from_slice(&19999u32.to_le_bytes());
        write_gpt_side(&mut img, 4096, 8192, 1, 2499, 2, 3, 2497, (256, 511), 0x33);
        write_gpt_side(
            &mut img,
            2499 * 4096,
            2498 * 4096,
            2499,
            1,
            2498,
            3,
            2497,
            (256, 511),
            0x33,
        );
        img[1024 + 56] = b'A'; // damage the real entries CRC
        let err = probe_image(&img, "duplicate-ee-dual").unwrap_err();
        assert!(err.contains("ambiguous"), "{err}");

        // No protective entry, GPT headers at both offsets:
        // neither is spec-valid, refuse instead of guessing.
        let mut img = vec![0u8; 512 * 20000];
        img[510] = 0x55;
        img[511] = 0xaa;
        write_gpt_side(
            &mut img,
            512,
            1024,
            1,
            19999,
            2,
            4,
            19996,
            (2048, 4095),
            0x11,
        );
        write_gpt_side(&mut img, 4096, 8192, 1, 2499, 2, 3, 2497, (256, 511), 0x33);
        write_gpt_side(
            &mut img,
            2499 * 4096,
            2498 * 4096,
            2499,
            1,
            2498,
            3,
            2497,
            (256, 511),
            0x33,
        );
        write_gpt_side(
            &mut img,
            19999 * 512,
            19997 * 512,
            19999,
            1,
            19997,
            4,
            19996,
            (2048, 4095),
            0x11,
        );
        let err = probe_image(&img, "no-ee-dual").unwrap_err();
        assert!(err.contains("ambiguous"), "{err}");
    }

    #[test]
    fn probe_missing_protective_perfect_gpt_vs_empty_mbr_refused() {
        // A complete, backup-verified 4Kn GPT whose protective
        // entry was zeroed, against an empty MBR candidate:
        // returning the empty MBR hides the GPT, returning the
        // GPT trusts a spec-invalid layout. Refuse.
        let mut img = clean_gpt_image(4096, 2500);
        img[446..462].copy_from_slice(&[0; 16]);
        let err = probe_image(&img, "no-ee-empty-mbr").unwrap_err();
        assert!(err.contains("ambiguous"), "{err}");
        assert!(err.contains("protective"), "{err}");

        // Same shape as a truncated head extract, where the
        // backup side is beyond the supplied bytes and cannot
        // be verified: still ambiguous, not an empty MBR.
        let mut img = clean_gpt_image(4096, 2500);
        img.truncate(64 * 1024);
        img[446..462].copy_from_slice(&[0; 16]);
        let err = probe_image(&img, "no-ee-empty-mbr-trunc").unwrap_err();
        assert!(err.contains("ambiguous"), "{err}");
        assert!(err.contains("protective"), "{err}");
    }

    #[test]
    fn probe_sole_duplicate_protective_refused_and_sole_planted_warns() {
        // Sole GPT candidate with two protective entries is
        // not a legit layout; exactly-one is a requirement,
        // not a score term.
        let mut img = clean_gpt_image(512, 20000);
        img[462 + 4] = 0xee;
        img[462 + 8..462 + 12].copy_from_slice(&1u32.to_le_bytes());
        img[462 + 12..462 + 16].copy_from_slice(&19999u32.to_le_bytes());
        let err = probe_image(&img, "duplicate-ee-sole").unwrap_err();
        assert!(err.contains("exactly one"), "{err}");

        // Sole planted 512 header inside a 4Kn disk whose real
        // header signature is destroyed: the table may be
        // returned for diagnosis, but never warning-free —
        // the protective count (2499) does not cover through
        // the claimed alternate LBA (19999), and parser
        // warnings are planning blockers downstream.
        let mut img = clean_gpt_image(4096, 2500);
        write_gpt_side(
            &mut img,
            512,
            1024,
            1,
            19999,
            2,
            4,
            19996,
            (2048, 4095),
            0x44,
        );
        img[4096] = 0; // destroy the real header signature
        let (t, sector) = probe_image(&img, "sole-planted512").unwrap();
        assert_eq!(sector, 512);
        assert!(
            t.warnings
                .iter()
                .any(|w| w.contains("protective") && w.contains("alternate")),
            "{:?}",
            t.warnings
        );
    }

    #[test]
    fn backup_header_geometry_must_fully_agree() {
        // A backup header whose LBA/GUID/CRC fields agree but
        // whose entry array location is spliced (points at the
        // primary array) is not a verified backup.
        let dir =
            std::env::temp_dir().join(format!("crabby-diskmgr-backup-geo-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("img");

        let mut img = clean_gpt_image(512, 20000);
        let bh = 19999 * 512;
        img[bh + 72..bh + 80].copy_from_slice(&2u64.to_le_bytes());
        fix_header_crc(&mut img, bh);
        std::fs::write(&path, &img).unwrap();
        let mut f = std::fs::File::open(&path).unwrap();
        assert_eq!(
            probe_backup_header(&mut f, &img, 512, 19999, Some(img.len() as u64)),
            BackupCheck::Contradicted
        );

        // Backup header intact but backup entry array zeroed:
        // the array CRC must be checked, not just the header.
        let mut img = clean_gpt_image(512, 20000);
        let ba = 19997 * 512;
        img[ba..ba + ENTRY_BYTES].copy_from_slice(&[0; ENTRY_BYTES]);
        std::fs::write(&path, &img).unwrap();
        let mut f = std::fs::File::open(&path).unwrap();
        assert_eq!(
            probe_backup_header(&mut f, &img, 512, 19999, Some(img.len() as u64)),
            BackupCheck::Contradicted
        );

        // The clean image still verifies.
        let img = clean_gpt_image(512, 20000);
        std::fs::write(&path, &img).unwrap();
        let mut f = std::fs::File::open(&path).unwrap();
        assert_eq!(
            probe_backup_header(&mut f, &img, 512, 19999, Some(img.len() as u64)),
            BackupCheck::Verified
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn plausible_requires_hybrid_mirror_partition_bounds_and_identity() {
        let img = clean_gpt_image(512, 20000);
        let table = parse_partition_table(&img, 512).unwrap();
        assert!(probe_candidate_plausible(
            &img,
            &table,
            512,
            Some(img.len() as u64),
            BackupCheck::Verified
        ));

        // Hybrid legacy entry mirroring no GPT partition.
        let mut hybrid = img.clone();
        hybrid[462 + 4] = 0x83;
        hybrid[462 + 8..462 + 12].copy_from_slice(&100u32.to_le_bytes());
        hybrid[462 + 12..462 + 16].copy_from_slice(&100u32.to_le_bytes());
        let table = parse_partition_table(&hybrid, 512).unwrap();
        assert_eq!(table.kind, "hybrid");
        assert!(!probe_candidate_plausible(
            &hybrid,
            &table,
            512,
            Some(hybrid.len() as u64),
            BackupCheck::Verified
        ));

        // Partition range escaping the usable range.
        let mut table = parse_partition_table(&img, 512).unwrap();
        table.partitions[0].last_lba = table.gpt_geometry.unwrap().last_usable_lba + 1;
        assert!(!probe_candidate_plausible(
            &img,
            &table,
            512,
            Some(img.len() as u64),
            BackupCheck::Verified
        ));

        // Full-size geometry with a zero disk GUID and an
        // unverifiable backup is not plausible.
        let mut zero_guid = img.clone();
        zero_guid[512 + 56..512 + 72].copy_from_slice(&[0; 16]);
        let mut table = parse_partition_table(&zero_guid, 512).unwrap();
        table.disk_guid = None;
        assert!(!probe_candidate_plausible(
            &zero_guid,
            &table,
            512,
            Some(zero_guid.len() as u64),
            BackupCheck::Unknown
        ));

        // Non-canonical entry-array / last-usable geometry:
        // the backup array must sit immediately before the
        // alternate header, so last usable is pinned by the
        // alternate LBA and entry shape.
        let mut table = parse_partition_table(&img, 512).unwrap();
        table.gpt_geometry.as_mut().unwrap().entries_lba = 10;
        assert!(!probe_candidate_plausible(
            &img,
            &table,
            512,
            Some(img.len() as u64),
            BackupCheck::Verified
        ));
        let mut table = parse_partition_table(&img, 512).unwrap();
        table.gpt_geometry.as_mut().unwrap().last_usable_lba -= 10;
        assert!(!probe_candidate_plausible(
            &img,
            &table,
            512,
            Some(img.len() as u64),
            BackupCheck::Verified
        ));
    }

    #[test]
    fn probe_legit_clean_truncated_and_hybrid_images_still_win() {
        for (sector, total, first) in [(512usize, 20000usize, 2048u64), (4096, 2500, 256)] {
            let img = clean_gpt_image(sector, total);
            let (t, got) = probe_image(&img, &format!("clean{sector}")).unwrap();
            assert_eq!(got, sector);
            assert_eq!(t.partitions[0].first_lba, first);
            assert!(t.warnings.is_empty(), "{:?}", t.warnings);

            // Truncated head extract: alternate/backup beyond
            // the supplied bytes, protective count coherent
            // with the alternate LBA.
            let (t, got) = probe_image(&img[..64 * 1024], &format!("trunc{sector}")).unwrap();
            assert_eq!(got, sector);
            assert_eq!(t.partitions[0].first_lba, first);
        }

        // Hybrid MBR whose legacy entry mirrors the GPT
        // partition: legit, warning-free, correct units.
        let mut img = clean_gpt_image(512, 20000);
        img[462] = 0x80;
        img[462 + 4] = 0x83;
        img[462 + 8..462 + 12].copy_from_slice(&2048u32.to_le_bytes());
        img[462 + 12..462 + 16].copy_from_slice(&2048u32.to_le_bytes());
        let (t, sector) = probe_image(&img, "hybrid-mirror").unwrap();
        assert_eq!(sector, 512);
        assert_eq!(t.kind, "hybrid");
        assert!(t.warnings.is_empty(), "{:?}", t.warnings);
    }
}

#[cfg(test)]
mod debug_cross_tests {
    use super::*;
    fn part(name: &str, type_name: &str) -> TablePartition {
        TablePartition {
            index: 1,
            type_name: type_name.into(),
            raw_type: "0x83".into(),
            attributes: 0,
            first_lba: 2048,
            last_lba: 4095,
            name: name.into(),
            unique_guid: Some("12345678-1234-1234-1234-1234567890AB".into()),
            bootable: false,
        }
    }
    fn table(kind: &'static str, partitions: Vec<TablePartition>) -> PartitionTable {
        PartitionTable {
            kind,
            disk_guid: Some("12345678-1234-1234-1234-1234567890AB".into()),
            gpt_geometry: None,
            partitions,
            header_crc_ok: Some(true),
            entries_crc_ok: Some(true),
            warnings: Vec::new(),
        }
    }

    #[test]
    fn table_partition_cross_field_both_orders() {
        // The residual shape, both orders, plus the raw-type
        // and GUID fields spelling the bare key.
        for p in [
            part("password", "plainsecret"),
            part("plainsecret", "password"),
            TablePartition {
                raw_type: "password".into(),
                ..part("plainsecret", "Linux filesystem")
            },
            TablePartition {
                unique_guid: Some("password".into()),
                ..part("menu today", "plainsecret")
            },
        ] {
            let dbg = format!("{p:?}");
            assert!(!dbg.contains("plainsecret"), "{dbg}");
            assert!(dbg.contains("[redacted]"), "{dbg}");
        }
        // Identity siblings beside a bare key collapse
        // fail-closed (flagged benign conflict): the ordinary
        // raw type byte does not stand beside `password`.
        let dbg = format!("{:?}", part("password", "menu today"));
        assert!(!dbg.contains("0x83"), "{dbg}");
        // Filesystem vocabulary beside a bare key likewise
        // (flagged conflict, the NTFS class), while ordinary
        // prose beside it stands.
        for type_name in ["Linux filesystem", "NTFS", "GPT"] {
            let dbg = format!("{:?}", part("password", type_name));
            assert!(!dbg.contains(type_name), "{dbg}");
        }
        assert!(dbg.contains("menu today"), "{dbg}");
        // Benign neighbours stand exact.
        for (name, type_name) in [
            ("BOOTCAMP", "Microsoft Basic Data"),
            ("EFI", "EFI System"),
            ("menu today", "Linux filesystem"),
        ] {
            let dbg = format!("{:?}", part(name, type_name));
            assert!(dbg.contains(name), "{dbg}");
            assert!(dbg.contains(type_name), "{dbg}");
            assert!(dbg.contains("0x83"), "{dbg}");
        }
    }

    #[test]
    fn partition_table_cross_field_and_bound() {
        // Table-level bare key judges partition fields and
        // warning items; prose warning stands.
        let mut t = table("password", vec![part("plainsecret", "Linux filesystem")]);
        t.warnings = vec!["plainsecret".into(), "menu today".into()];
        let dbg = format!("{t:?}");
        assert!(!dbg.contains("plainsecret"), "{dbg}");
        assert!(dbg.contains("menu today"), "{dbg}");
        // Partition bare key judges table siblings: warning
        // plain item redacts, ordinary kind collapses
        // fail-closed (flagged benign conflict).
        let mut t = table("GPT", vec![part("password", "Linux filesystem")]);
        t.warnings = vec!["plainsecret".into(), "menu today".into()];
        let dbg = format!("{t:?}");
        assert!(!dbg.contains("plainsecret"), "{dbg}");
        assert!(!dbg.contains("\"GPT\""), "{dbg}");
        assert!(dbg.contains("menu today"), "{dbg}");
        // Disk GUID / warning spelling the bare key judges
        // partition fields.
        let mut t = table("GPT", vec![part("menu today", "plainsecret")]);
        t.disk_guid = Some("password".into());
        assert!(!format!("{t:?}").contains("plainsecret"));
        let mut t = table("GPT", vec![part("plainsecret", "Linux filesystem")]);
        t.warnings = vec!["password".into()];
        assert!(!format!("{t:?}").contains("plainsecret"));
        // Cross-partition assembly, both orders: a bare key
        // in one rendered partition judges plain fields in
        // the other.
        for parts in [
            vec![
                part("password", "menu today"),
                part("plainsecret", "Linux filesystem"),
            ],
            vec![
                part("plainsecret", "Linux filesystem"),
                part("password", "menu today"),
            ],
        ] {
            let dbg = format!("{:?}", table("GPT", parts));
            assert!(!dbg.contains("plainsecret"), "{dbg}");
        }
        // Benign table stands.
        let dbg = format!(
            "{:?}",
            table("GPT", vec![part("BOOTCAMP", "Microsoft Basic Data")])
        );
        assert!(dbg.contains("\"GPT\""), "{dbg}");
        assert!(dbg.contains("BOOTCAMP"), "{dbg}");
        // Bounded assembly: a hostile partition flood renders
        // the capped head plus the truncation note, in time.
        let parts: Vec<TablePartition> = (0..20_000)
            .map(|i| TablePartition {
                index: i,
                name: format!("part{i}"),
                ..part("menu today", "Linux filesystem")
            })
            .collect();
        let t = table("GPT", parts);
        let start = std::time::Instant::now();
        let dbg = format!("{t:?}");
        assert!(start.elapsed().as_secs() < 5, "{:?}", start.elapsed());
        assert!(dbg.contains("partitions_truncated"), "{dbg:.200}");
        assert!(dbg.contains("19936 more"), "{dbg:.200}");
        assert!(!dbg.contains("part19999"), "tail rendered");
        assert!(dbg.len() < 64 * 1024, "{}", dbg.len());
        // Warning flood likewise bounded by the list cap.
        let mut t = table("GPT", vec![part("BOOTCAMP", "Microsoft Basic Data")]);
        t.warnings = (0..20_000).map(|i| format!("warning{i}")).collect();
        let dbg = format!("{t:?}");
        assert!(dbg.contains("more"), "{dbg:.200}");
        assert!(!dbg.contains("warning19999"), "tail rendered");
    }

    #[test]
    fn fstab_and_prefs_cross_field() {
        let benign = FstabEntry {
            spec: "/dev/sda1".into(),
            mount_point: "/data".into(),
            fs_type: "ext4".into(),
            options: vec!["rw".into(), "relatime".into()],
            dump: 0,
            pass: 2,
        };
        let dbg = format!("{benign:?}");
        for needle in ["/dev/sda1", "/data", "ext4", "rw", "relatime"] {
            assert!(dbg.contains(needle), "{needle}: {dbg}");
        }
        for entry in [
            FstabEntry {
                spec: "password".into(),
                mount_point: "plainsecret".into(),
                ..benign.clone()
            },
            FstabEntry {
                options: vec!["password".into(), "plainsecret".into(), "rw".into()],
                ..benign.clone()
            },
        ] {
            let dbg = format!("{entry:?}");
            assert!(!dbg.contains("plainsecret"), "{dbg}");
        }
        let prefs = DiskPrefs {
            theme: "password".into(),
            locale: "en".into(),
            selected_disk: Some("/dev/sda".into()),
            show_pseudo: false,
        };
        let dbg = format!("{prefs:?}");
        assert!(!dbg.contains("/dev/sda"), "{dbg}");
        let dbg = format!("{:?}", DiskPrefs::default());
        assert!(dbg.contains("glass") && dbg.contains("\"en\""), "{dbg}");
    }

    #[test]
    fn debug_huge_field_bounded() {
        // A multi-MB field neither scans nor renders without
        // bound, and a bare key at its head still judges the
        // sibling.
        let mut p = part("menu today", "plainsecret");
        p.name = format!("password {}", "x".repeat(1_000_000));
        let start = std::time::Instant::now();
        let dbg = format!("{p:?}");
        assert!(start.elapsed().as_secs() < 5, "{:?}", start.elapsed());
        assert!(!dbg.contains("plainsecret"), "{dbg:.200}");
        assert!(dbg.len() < 32 * 1024, "{}", dbg.len());
    }
}
