//! Mail merge (Leap-34): a template with `{{field}}`
//! placeholders merged against a CSV / contacts-style data
//! source (header row + records), with explicit field
//! mapping, per-record preview and a merge-to-documents
//! plan — the shared model behind the Writer mail-merge
//! modal, the `--mail-merge` CLI and the
//! `mail_merge_preview` agent verb.
//!
//! Honest scope: merging produces a *plan* (document count,
//! names, missing values, estimated size) and previews.
//! Nothing is sent, printed or written to disk by this
//! module; a saved merge job records only the mapping and
//! labels, never record values. Bounds refuse rather than
//! clamp or truncate. Persistence is strict: atomic
//! owner-only (0600) write, symlink / corrupt / oversized
//! files refused.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

pub const MERGE_JOBS_FILE: &str = "mail-merge-jobs.txt";
pub const MAX_RECORDS: usize = 1_000;
pub const MAX_COLUMNS: usize = 32;
pub const MAX_CELL_CHARS: usize = 500;
pub const MAX_TEMPLATE_CHARS: usize = 100_000;
pub const MAX_FIELDS: usize = 64;
pub const MAX_JOBS: usize = 128;
pub const MAX_JOBS_BYTES: usize = 256 * 1024;
pub const MAX_LABEL_CHARS: usize = 96;
/// Most characters one rendered record may hold. Template,
/// cell and record caps alone do not bound this: a 100k
/// template repeating one placeholder 20,000 times renders
/// 10M chars from a 500-char cell.
pub const MAX_RENDERED_CHARS: usize = 1_000_000;
/// Most characters a field-mapping spec may hold: the
/// maximal legal spec is 64 mappings of a 64-char field, a
/// space, `=`, a space (trimming accepts spaces around
/// `=`), and a 64-char column, joined by 63 commas:
/// 64 * (64 + 1 + 1 + 1 + 64) + 63 = 8_447. A smaller cap
/// would refuse that legal spec.
pub const MAX_MAPPING_SPEC_CHARS: usize = MAX_FIELDS * (64 + 1 + 1 + 1 + 64) + (MAX_FIELDS - 1);

/// Bounded echo for error messages: a hostile field/column
/// name must not be copied whole into the refusal.
fn snippet(text: &str) -> String {
    let mut out: String = text.chars().take(80).collect();
    if text.chars().take(81).count() > 80 {
        out.push_str("... [truncated]");
    }
    out
}

/// A parsed data source: unique column names + records,
/// every record exactly `columns.len()` cells.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MergeSource {
    pub columns: Vec<String>,
    pub records: Vec<Vec<String>>,
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.chars().count() <= 64
        && name
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '_' | '-' | ' ' | '.'))
        && name.trim() == name
        && name.chars().next().is_some_and(|c| c.is_alphanumeric())
        && name.chars().last().is_some_and(|c| c.is_alphanumeric())
}

/// Split one CSV record (RFC-4180-style quoting). Embedded
/// newlines inside quotes are refused: records are lines,
/// which keeps the source reviewable in a text editor.
fn split_csv_line(
    line: &str,
    max_cells: usize,
    max_cell_chars: usize,
) -> Result<Vec<String>, String> {
    // Caps enforced while splitting, not after: a line of
    // millions of commas otherwise materialises millions of
    // cell strings before the column cap is consulted, and
    // a megabyte cell is copied whole before its cap check.
    let mut cells = Vec::new();
    let mut cell = String::new();
    let mut cell_chars = 0usize;
    let push_char = |cell: &mut String, cell_chars: &mut usize, c: char| -> Result<(), String> {
        *cell_chars += 1;
        if *cell_chars > max_cell_chars {
            return Err(format!(
                "mail-merge cell over {max_cell_chars} chars; refusing, not truncating"
            ));
        }
        cell.push(c);
        Ok(())
    };
    let mut chars = line.chars().peekable();
    let mut quoted = false;
    let mut started = false;
    let mut after_quote = false;
    while let Some(c) = chars.next() {
        if quoted {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    push_char(&mut cell, &mut cell_chars, '"')?;
                    chars.next();
                } else {
                    quoted = false;
                    after_quote = true;
                }
            } else {
                push_char(&mut cell, &mut cell_chars, c)?;
            }
        } else if after_quote && c != ',' {
            // Junk after a closing quote ("Ada"x) is not a
            // cell shape any writer emits.
            return Err("CSV line has junk after a closing quote".into());
        } else if c == '"' && !started {
            quoted = true;
            started = true;
        } else if c == '"' {
            return Err("CSV line has a quote inside an unquoted field".into());
        } else if c == ',' {
            if cells.len() >= max_cells {
                return Err(format!(
                    "mail-merge source has over {max_cells} columns; refusing"
                ));
            }
            cells.push(std::mem::take(&mut cell));
            cell_chars = 0;
            started = false;
            after_quote = false;
        } else {
            started = true;
            push_char(&mut cell, &mut cell_chars, c)?;
        }
    }
    if quoted {
        return Err("CSV line has an unterminated quoted field".into());
    }
    if cells.len() >= max_cells {
        return Err(format!(
            "mail-merge source has over {max_cells} columns; refusing"
        ));
    }
    cells.push(cell);
    Ok(cells)
}

impl MergeSource {
    /// Parse CSV text: first non-empty line is the header.
    pub fn parse_csv(text: &str) -> Result<MergeSource, String> {
        let mut lines = text.lines().filter(|l| !l.trim().is_empty());
        let header = lines
            .next()
            .ok_or("mail-merge source is empty; a header row is required")?;
        let columns: Vec<String> = split_csv_line(header, MAX_COLUMNS, 128)?
            .into_iter()
            .map(|c| c.trim().to_string())
            .collect();
        if columns.is_empty() || columns.len() > MAX_COLUMNS {
            return Err(format!(
                "mail-merge source has {} columns; 1..={MAX_COLUMNS} allowed, refusing",
                columns.len()
            ));
        }
        for column in &columns {
            if !valid_name(column) {
                return Err(format!("invalid mail-merge column name {column:?}"));
            }
            if columns
                .iter()
                .filter(|c| c.eq_ignore_ascii_case(column))
                .count()
                > 1
            {
                return Err(format!("duplicate mail-merge column {column:?}"));
            }
        }
        let mut records = Vec::new();
        for line in lines {
            if records.len() >= MAX_RECORDS {
                return Err(format!(
                    "mail-merge source exceeds {MAX_RECORDS} records; refusing, not truncating"
                ));
            }
            let cells = split_csv_line(line, MAX_COLUMNS, MAX_CELL_CHARS)?;
            if cells.len() != columns.len() {
                return Err(format!(
                    "mail-merge record {} has {} cells for {} columns",
                    records.len() + 1,
                    cells.len(),
                    columns.len()
                ));
            }
            for cell in &cells {
                if cell.chars().count() > MAX_CELL_CHARS {
                    return Err(format!(
                        "mail-merge cell over {MAX_CELL_CHARS} chars; refusing, not truncating"
                    ));
                }
                if cell.chars().any(|c| c.is_control() || is_format_char(c)) {
                    return Err("mail-merge cell holds control or format characters".into());
                }
            }
            records.push(cells);
        }
        if records.is_empty() {
            return Err("mail-merge source has a header but no records".into());
        }
        Ok(MergeSource { columns, records })
    }

    /// Build a source from sheet-like rows (header first),
    /// the Writer modal's contacts-in-a-sheet path.
    pub fn from_rows(rows: Vec<Vec<String>>) -> Result<MergeSource, String> {
        // Shape caps before joining rows into CSV text: the
        // join otherwise copies an unbounded hand-built grid
        // whole before parse_csv's caps are consulted.
        if rows.len() > MAX_RECORDS + 1 {
            return Err(format!(
                "mail-merge source exceeds {MAX_RECORDS} records; refusing, not truncating"
            ));
        }
        for (i, row) in rows.iter().enumerate() {
            if row.len() > MAX_COLUMNS {
                return Err(format!(
                    "mail-merge source has {} columns; 1..={MAX_COLUMNS} allowed, refusing",
                    row.len()
                ));
            }
            let max_cell = if i == 0 { 128 } else { MAX_CELL_CHARS };
            for cell in row {
                if cell.chars().take(max_cell + 1).count() > max_cell {
                    return Err(format!(
                        "mail-merge cell over {max_cell} chars; refusing, not truncating"
                    ));
                }
                if cell.contains('\n') || cell.contains('\r') {
                    return Err(
                        "mail-merge cell holds a newline; records are lines, refusing".into(),
                    );
                }
            }
        }
        let mut text = String::new();
        for row in &rows {
            let cells: Vec<String> = row
                .iter()
                .map(|c| {
                    if c.contains(',') || c.contains('"') {
                        format!("\"{}\"", c.replace('"', "\"\""))
                    } else {
                        c.clone()
                    }
                })
                .collect();
            text.push_str(&cells.join(","));
            text.push('\n');
        }
        MergeSource::parse_csv(&text)
    }
}

/// Extract `{{field}}` placeholders in first-seen order.
pub fn template_fields(template: &str) -> Result<Vec<String>, String> {
    if template.chars().take(MAX_TEMPLATE_CHARS + 1).count() > MAX_TEMPLATE_CHARS {
        return Err(format!(
            "mail-merge template over {MAX_TEMPLATE_CHARS} chars; refusing"
        ));
    }
    let mut fields: Vec<String> = Vec::new();
    let mut rest = template;
    loop {
        let Some(open) = rest.find("{{") else {
            if rest.contains("}}") {
                return Err("mail-merge template has a stray }} placeholder".into());
            }
            break;
        };
        if rest[..open].contains("}}") {
            return Err("mail-merge template has a stray }} placeholder".into());
        }
        let after = &rest[open + 2..];
        let close = after
            .find("}}")
            .ok_or("mail-merge template has an unclosed {{ placeholder")?;
        let name = after[..close].trim();
        if !valid_name(name) {
            return Err(format!("invalid mail-merge field name {:?}", snippet(name)));
        }
        if fields
            .iter()
            .any(|f| f != name && f.eq_ignore_ascii_case(name))
        {
            return Err(format!(
                "mail-merge template field {:?} duplicates an earlier field up to case",
                snippet(name)
            ));
        }
        if !fields.iter().any(|f| f == name) {
            if fields.len() >= MAX_FIELDS {
                return Err(format!(
                    "mail-merge template exceeds {MAX_FIELDS} fields; refusing"
                ));
            }
            fields.push(name.to_string());
        }
        rest = &after[close + 2..];
    }
    if fields.is_empty() {
        return Err("mail-merge template has no {{field}} placeholders; nothing to merge".into());
    }
    Ok(fields)
}

/// Field mapping: template field -> source column. Parsed
/// from `field=column,field2=column2`; unlisted fields map
/// to the same-named column. Unknown fields/columns and
/// unmapped fields refuse by name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FieldMapping {
    pub pairs: Vec<(String, String)>,
}

impl FieldMapping {
    pub fn resolve(
        template: &str,
        source: &MergeSource,
        spec: &str,
    ) -> Result<FieldMapping, String> {
        let fields = template_fields(template)?;
        if spec.chars().take(MAX_MAPPING_SPEC_CHARS + 1).count() > MAX_MAPPING_SPEC_CHARS {
            return Err(format!(
                "mail-merge mapping spec over {MAX_MAPPING_SPEC_CHARS} chars; refusing"
            ));
        }
        let mut explicit: Vec<(String, String)> = Vec::new();
        if !spec.trim().is_empty() {
            for part in spec.split(',') {
                let (field, column) = part
                    .split_once('=')
                    .ok_or_else(|| format!("mapping {:?} is not field=column", snippet(part)))?;
                let (field, column) = (field.trim(), column.trim());
                if !fields.iter().any(|f| f == field) {
                    return Err(format!(
                        "mapping names field {:?} which the template does not use",
                        snippet(field)
                    ));
                }
                if explicit.iter().any(|(f, _)| f == field) {
                    return Err(format!("field {:?} is mapped twice", snippet(field)));
                }
                explicit.push((field.to_string(), column.to_string()));
            }
        }
        let mut pairs = Vec::new();
        for field in &fields {
            let column = explicit
                .iter()
                .find(|(f, _)| f == field)
                .map(|(_, c)| c.clone())
                .unwrap_or_else(|| field.clone());
            if !source.columns.iter().any(|c| c == &column) {
                return Err(format!(
                    "field {:?} maps to column {:?} which the source does not have",
                    snippet(field),
                    snippet(&column)
                ));
            }
            pairs.push((field.clone(), column));
        }
        Ok(FieldMapping { pairs })
    }

    pub fn spec(&self) -> String {
        self.pairs
            .iter()
            .map(|(f, c)| format!("{f}={c}"))
            .collect::<Vec<_>>()
            .join(",")
    }
}

/// One template piece with its field already resolved to a
/// source column index.
enum Segment<'a> {
    Literal(&'a str),
    Field { name: &'a str, column: usize },
}

/// A resolved template plus the template-invariant parts
/// of the rendered-size calculation, computed once:
/// literal character count and, per distinct source
/// column, the total placeholder occurrences and the
/// total `[missing: field]` marker characters they would
/// render for an empty value. Per record only the
/// distinct columns (at most MAX_COLUMNS) are consulted,
/// never every segment again.
struct ResolvedTemplate<'a> {
    segments: Vec<Segment<'a>>,
    literal_chars: usize,
    /// (column, occurrences, missing-marker chars total)
    column_occs: Vec<(usize, usize, usize)>,
}

/// Parse a template once, resolving each placeholder to its
/// column index. Error order matches the old per-record
/// scan exactly: stray/unclosed placeholder, unmapped
/// field and missing column are reported at the first
/// placeholder that has them, in template order; duplicate
/// mapping fields and duplicate columns resolve first-match,
/// as the old `find`/`position` scans did. `plan_merge`
/// previously re-parsed the template and rescanned the
/// mapping and column lists for every placeholder of every
/// record.
fn resolve_template<'a>(
    template: &'a str,
    source: &MergeSource,
    mapping: &FieldMapping,
) -> Result<ResolvedTemplate<'a>, String> {
    // Preview/plan reach here without template_fields, so
    // the template cap binds here too.
    if template.chars().take(MAX_TEMPLATE_CHARS + 1).count() > MAX_TEMPLATE_CHARS {
        return Err(format!(
            "mail-merge template over {MAX_TEMPLATE_CHARS} chars; refusing"
        ));
    }
    if source.columns.len() > MAX_COLUMNS {
        return Err(format!(
            "mail-merge source has {} columns; 1..={MAX_COLUMNS} allowed, refusing",
            source.columns.len()
        ));
    }
    if mapping.pairs.len() > MAX_FIELDS {
        return Err(format!(
            "mail-merge mapping exceeds {MAX_FIELDS} fields; refusing"
        ));
    }
    let mut column_of_field: HashMap<&str, &str> = HashMap::new();
    for (field, column) in &mapping.pairs {
        column_of_field.entry(field.as_str()).or_insert(column);
    }
    let mut column_index: HashMap<&str, usize> = HashMap::new();
    for (i, column) in source.columns.iter().enumerate() {
        column_index.entry(column.as_str()).or_insert(i);
    }
    let mut segments = Vec::new();
    let mut rest = template;
    loop {
        let Some(open) = rest.find("{{") else {
            if rest.contains("}}") {
                return Err("mail-merge template has a stray }} placeholder".into());
            }
            if !rest.is_empty() {
                segments.push(Segment::Literal(rest));
            }
            break;
        };
        if rest[..open].contains("}}") {
            return Err("mail-merge template has a stray }} placeholder".into());
        }
        if open > 0 {
            segments.push(Segment::Literal(&rest[..open]));
        }
        let after = &rest[open + 2..];
        let close = after
            .find("}}")
            .ok_or("mail-merge template has an unclosed {{ placeholder")?;
        let name = after[..close].trim();
        let column = column_of_field
            .get(name)
            .ok_or_else(|| format!("mail-merge field {:?} is not mapped", snippet(name)))?;
        let idx = column_index.get(column).copied().ok_or_else(|| {
            format!(
                "mail-merge column {:?} is not in the source",
                snippet(column)
            )
        })?;
        segments.push(Segment::Field { name, column: idx });
        rest = &after[close + 2..];
    }
    let mut literal_chars = 0usize;
    let mut column_occs: Vec<(usize, usize, usize)> = Vec::new();
    for segment in &segments {
        match segment {
            Segment::Literal(text) => {
                literal_chars = literal_chars.saturating_add(text.chars().count());
            }
            Segment::Field { name, column } => {
                let marker_chars = "[missing: ]".chars().count() + name.chars().count();
                match column_occs.iter_mut().find(|(c, _, _)| c == column) {
                    Some((_, occ, markers)) => {
                        *occ += 1;
                        *markers = markers.saturating_add(marker_chars);
                    }
                    None => column_occs.push((*column, 1, marker_chars)),
                }
            }
        }
    }
    Ok(ResolvedTemplate {
        segments,
        literal_chars,
        column_occs,
    })
}

/// Exact rendered character count for one record, from
/// the precomputed literal/occurrence totals: only the
/// distinct mapped columns are measured per record.
/// Rendering to measure (the old plan_merge) copies the
/// full output per record, so placeholder repetition
/// amplifies a cap-legal template/cell/record set into
/// gigabytes of discarded copying.
fn rendered_chars(template: &ResolvedTemplate<'_>, row: &[String]) -> usize {
    let mut total = template.literal_chars;
    for (column, occ, marker_chars) in &template.column_occs {
        let value = &row[*column];
        let add = if value.trim().is_empty() {
            *marker_chars
        } else {
            value.chars().count().saturating_mul(*occ)
        };
        total = total.saturating_add(add);
    }
    total
}

/// A hand-built source (public fields) must satisfy the same
/// shape parse_csv guarantees, or rendering indexes past a
/// ragged row. Checked before any row is indexed.
fn check_row_shape(source: &MergeSource, row: &[String]) -> Result<(), String> {
    if row.len() != source.columns.len() {
        return Err(format!(
            "mail-merge record has {} cells for {} columns; refusing",
            row.len(),
            source.columns.len()
        ));
    }
    for cell in row {
        if cell.chars().take(MAX_CELL_CHARS + 1).count() > MAX_CELL_CHARS {
            return Err(format!(
                "mail-merge cell over {MAX_CELL_CHARS} chars; refusing, not truncating"
            ));
        }
    }
    Ok(())
}

fn render_segments(segments: &[Segment<'_>], row: &[String], capacity: usize) -> String {
    // A record value carrying "{{field}}" text is inserted
    // literally, never rescanned and substituted by a later
    // field (segments were resolved from the template only).
    let mut out = String::with_capacity(capacity);
    for segment in segments {
        match segment {
            Segment::Literal(text) => out.push_str(text),
            Segment::Field { name, column } => {
                let value = &row[*column];
                if value.trim().is_empty() {
                    out.push_str(&format!("[missing: {name}]"));
                } else {
                    out.push_str(value);
                }
            }
        }
    }
    out
}

/// Render one record. Empty mapped values render as a
/// visible `[missing: field]` marker, never silently blank.
pub fn preview_record(
    template: &str,
    source: &MergeSource,
    mapping: &FieldMapping,
    record: usize,
) -> Result<String, String> {
    let row = source.records.get(record).ok_or_else(|| {
        format!(
            "record {} out of range ({} records)",
            record + 1,
            source.records.len()
        )
    })?;
    check_row_shape(source, row)?;
    let resolved = resolve_template(template, source, mapping)?;
    let rendered = rendered_chars(&resolved, row);
    if rendered > MAX_RENDERED_CHARS {
        return Err(format!(
            "mail-merge rendered record is {rendered} chars, over the {MAX_RENDERED_CHARS} rendered cap; refusing"
        ));
    }
    Ok(render_segments(
        &resolved.segments,
        row,
        rendered.min(MAX_RENDERED_CHARS),
    ))
}

/// Merge-to-documents plan: exact targets named, missing
/// values listed, nothing written.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MailMergePlan {
    pub documents: usize,
    pub names: Vec<String>,
    pub missing: Vec<String>,
    pub estimated_chars: usize,
    pub ready: bool,
}

impl MailMergePlan {
    pub fn summary(&self) -> String {
        format!(
            "mail-merge plan: {} document(s), {} missing value(s), ~{} chars total, {}",
            self.documents,
            self.missing.len(),
            self.estimated_chars,
            if self.ready {
                "ready to merge"
            } else {
                "not ready (missing values)"
            }
        )
    }
    pub fn lines(&self, max: usize) -> Vec<String> {
        let mut out = vec![self.summary()];
        for name in self.names.iter().take(max) {
            out.push(format!("  document: {name}"));
        }
        if self.names.len() > max {
            out.push(format!(
                "  ... and {} more document(s)",
                self.names.len() - max
            ));
        }
        for missing in self.missing.iter().take(max) {
            out.push(format!("  missing: {missing}"));
        }
        out.push(
            "Plan only: nothing is sent, printed or written until a merge is confirmed.".into(),
        );
        out
    }
}

pub fn plan_merge(
    template: &str,
    source: &MergeSource,
    mapping: &FieldMapping,
    name_field: Option<&str>,
) -> Result<MailMergePlan, String> {
    let mut names = Vec::new();
    let mut missing = Vec::new();
    let mut estimated_chars = 0usize;
    // Resolved lazily at the same points the old per-record
    // scans ran, so an empty source still reports no
    // template/mapping error and error precedence per
    // record (preview, then missing, then name field) is
    // unchanged; each is computed once, not per record.
    let mut segments: Option<ResolvedTemplate<'_>> = None;
    let mut pair_columns: Option<Vec<usize>> = None;
    let mut name_column: Option<Result<usize, String>> = None;
    if source.records.len() > MAX_RECORDS {
        return Err(format!(
            "mail-merge source exceeds {MAX_RECORDS} records; refusing, not truncating"
        ));
    }
    for (i, row) in source.records.iter().enumerate() {
        if segments.is_none() {
            segments = Some(resolve_template(template, source, mapping)?);
        }
        check_row_shape(source, row)?;
        // Estimate arithmetically; never render a record
        // just to measure it.
        let rendered = rendered_chars(segments.as_ref().expect("just resolved"), row);
        if rendered > MAX_RENDERED_CHARS {
            return Err(format!(
                "mail-merge rendered record {} is {rendered} chars, over the {MAX_RENDERED_CHARS} rendered cap; refusing",
                i + 1
            ));
        }
        estimated_chars = estimated_chars.saturating_add(rendered);
        if pair_columns.is_none() {
            let mut column_index: HashMap<&str, usize> = HashMap::new();
            for (idx, column) in source.columns.iter().enumerate() {
                column_index.entry(column.as_str()).or_insert(idx);
            }
            let mut resolved = Vec::with_capacity(mapping.pairs.len());
            for (_, column) in &mapping.pairs {
                resolved.push(*column_index.get(column.as_str()).ok_or_else(|| {
                    format!(
                        "mail-merge column {:?} is not in the source",
                        snippet(column)
                    )
                })?);
            }
            pair_columns = Some(resolved);
        }
        for ((field, _), &idx) in mapping
            .pairs
            .iter()
            .zip(pair_columns.as_ref().expect("just resolved"))
        {
            if row[idx].trim().is_empty() {
                missing.push(format!("record {} field {field:?}", i + 1));
            }
        }
        let name = match name_field {
            Some(field) => {
                if name_column.is_none() {
                    name_column = Some(
                        mapping
                            .pairs
                            .iter()
                            .find(|(f, _)| f == field)
                            .map(|(_, c)| c)
                            .ok_or_else(|| format!("name field {field:?} is not a template field"))
                            .and_then(|column| {
                                source
                                    .columns
                                    .iter()
                                    .position(|c| c == column)
                                    .ok_or_else(|| {
                                        format!(
                                            "mail-merge column {:?} is not in the source",
                                            snippet(column)
                                        )
                                    })
                            }),
                    );
                }
                let idx = name_column.as_ref().expect("just resolved").clone()?;
                let value = row[idx].trim();
                if value.is_empty() {
                    format!("merged-{:04}", i + 1)
                } else {
                    let slug: String = value
                        .chars()
                        .map(|c| {
                            if c.is_alphanumeric() || matches!(c, '-' | '_') {
                                c
                            } else {
                                '-'
                            }
                        })
                        .collect();
                    format!("merged-{:04}-{slug}", i + 1)
                }
            }
            None => format!("merged-{:04}", i + 1),
        };
        names.push(name);
    }
    Ok(MailMergePlan {
        documents: source.records.len(),
        ready: missing.is_empty(),
        names,
        missing,
        estimated_chars,
    })
}

/// A saved merge job: labels + mapping only. Record values
/// are never persisted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MergeJob {
    pub name: String,
    pub template_label: String,
    pub source_label: String,
    pub mapping_spec: String,
    pub at_unix: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MergeJobs {
    pub entries: Vec<MergeJob>,
}

fn is_format_char(c: char) -> bool {
    foundation::text::is_format_char(c)
}

fn valid_label(text: &str, what: &str) -> Result<(), String> {
    valid_label_max(text, what, MAX_LABEL_CHARS)
}

fn valid_label_max(text: &str, what: &str, max: usize) -> Result<(), String> {
    if text.trim().is_empty() || text.trim() != text {
        return Err(format!("merge job {what} is empty or padded"));
    }
    if text.chars().count() > max {
        return Err(format!("merge job {what} over {max} chars; refusing"));
    }
    if text
        .chars()
        .any(|c| c.is_control() || is_format_char(c) || (c.is_whitespace() && c != ' '))
    {
        return Err(format!(
            "merge job {what} holds control or format characters"
        ));
    }
    // Credential scan on a normalized copy: fullwidth ASCII
    // folded, lowercased, whitespace removed, so spaced or
    // fullwidth spellings cannot slip a secret into a
    // recorded label past the plain patterns.
    let lower: String = text
        .chars()
        .map(|c| {
            let u = c as u32;
            if (0xff01..=0xff5e).contains(&u) {
                char::from_u32(u - 0xfee0).unwrap_or(c)
            } else {
                c
            }
        })
        .collect::<String>()
        .to_ascii_lowercase()
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    for marker in [
        "password=",
        "password:",
        "passwd=",
        "passwd:",
        "pwd=",
        "pwd:",
        "token=",
        "token:",
        "secret=",
        "secret:",
        "api_key=",
        "api_key:",
        "apikey=",
        "apikey:",
        "api-key=",
        "api-key:",
        "access_token",
        "refresh_token",
        "client_secret",
        "authorization:",
        "cookie:",
        "privatekey",
        "private_key",
        "-----begin",
    ] {
        if lower.contains(marker) {
            return Err(format!(
                "merge job {what} carries credential-shaped material; refusing to store secrets"
            ));
        }
    }
    // URL credentials, with or without a scheme: an authority
    // carrying '@' (or an encoded separator) before the path.
    for marker in ["://", "//"] {
        if let Some(p) = lower.find(marker) {
            let authority = lower[p + marker.len()..].split('/').next().unwrap_or("");
            if authority.contains('@') || authority.contains("%40") {
                return Err(format!(
                    "merge job {what} carries URL credentials; refusing"
                ));
            }
        }
    }
    Ok(())
}

fn canonical_u64(text: &str) -> Option<u64> {
    // Canonical decimal only: no sign, no leading zeros --
    // "+7"/"007" are not shapes the writer emits and must
    // not alias the same value.
    foundation::text::canonical_u64_option(text)
}

impl MergeJobs {
    pub fn validate(&self) -> Result<(), String> {
        if self.entries.len() > MAX_JOBS {
            return Err(format!("merge jobs file is full ({MAX_JOBS}); refusing"));
        }
        let mut seen_entries_name: HashSet<String> = HashSet::new();
        for job in &self.entries {
            valid_label(&job.name, "name")?;
            valid_label(&job.template_label, "template label")?;
            valid_label(&job.source_label, "source label")?;
            if !job.mapping_spec.is_empty() {
                valid_label_max(&job.mapping_spec, "mapping", 2_048)?;
            }
            if !seen_entries_name.insert(job.name.to_ascii_lowercase()) {
                return Err(format!("merge job {:?} already exists", job.name));
            }
        }
        Ok(())
    }

    pub fn add(&mut self, job: MergeJob) -> Result<MergeJob, String> {
        let mut candidate = self.clone();
        let out = candidate.add_candidate(job)?;
        candidate.validate()?;
        *self = candidate;
        Ok(out)
    }

    fn add_candidate(&mut self, job: MergeJob) -> Result<MergeJob, String> {
        valid_label(&job.name, "name")?;
        valid_label(&job.template_label, "template label")?;
        valid_label(&job.source_label, "source label")?;
        if !job.mapping_spec.is_empty() {
            valid_label_max(&job.mapping_spec, "mapping", 2_048)?;
        }
        if self.entries.len() >= MAX_JOBS {
            return Err(format!("merge jobs file is full ({MAX_JOBS}); refusing"));
        }
        if self
            .entries
            .iter()
            .any(|j| j.name.eq_ignore_ascii_case(&job.name))
        {
            return Err(format!("merge job {:?} already exists", job.name));
        }
        self.entries.push(job.clone());
        Ok(job)
    }

    pub fn lines(&self, max: usize) -> Vec<String> {
        let mut out = vec![format!(
            "{} saved mail-merge job(s) (mapping + labels only; no record values stored)",
            self.entries.len()
        )];
        for job in self.entries.iter().take(max) {
            out.push(format!(
                "{}: template {:?} from source {:?}, mapping {}",
                job.name, job.template_label, job.source_label, job.mapping_spec
            ));
        }
        out
    }

    pub fn encode(&self) -> String {
        let mut out = String::from("crabby-office-mail-merge-jobs v1\n");
        for j in &self.entries {
            out.push_str(&format!(
                "job: {}|{}|{}|{}|{}\n",
                esc(&j.name),
                esc(&j.template_label),
                esc(&j.source_label),
                esc(&j.mapping_spec),
                j.at_unix
            ));
        }
        out
    }

    pub fn decode(text: &str) -> Result<MergeJobs, String> {
        // Refuse oversized input by name before scanning:
        // the file loader caps reads at the same bound,
        // and a direct decode of unbounded text must not
        // build (or quadratically re-scan) a huge book
        // only to refuse it in validate().
        if text.len() > MAX_JOBS_BYTES {
            return Err("mail-merge file is too large".into());
        }
        let mut lines = text.lines();
        if lines.next() != Some("crabby-office-mail-merge-jobs v1") {
            return Err("mail-merge jobs file has an unknown header".into());
        }
        let mut jobs = MergeJobs::default();
        for line in lines {
            let rest = line
                .strip_prefix("job: ")
                .ok_or_else(|| format!("mail-merge jobs file has an unknown record {line:?}"))?;
            let parts: Vec<&str> = rest.split('|').collect();
            if parts.len() != 5 {
                return Err(format!("merge job record {line:?} is malformed"));
            }
            let job = MergeJob {
                name: unesc(parts[0])?,
                template_label: unesc(parts[1])?,
                source_label: unesc(parts[2])?,
                mapping_spec: unesc(parts[3])?,
                at_unix: canonical_u64(parts[4])
                    .ok_or_else(|| format!("merge job record {line:?} has a bad time"))?,
            };
            jobs.add(job)?;
        }
        if !text.ends_with('\n') || text.contains('\r') || jobs.encode() != text {
            return Err("mail-merge jobs file has a non-canonical shape; refusing".into());
        }
        jobs.validate()?;
        Ok(jobs)
    }
}

fn esc(text: &str) -> String {
    foundation::text::escape_pipe_field(text)
}

fn unesc(text: &str) -> Result<String, String> {
    // Only the escapes `esc` emits, in canonical uppercase:
    // identity ("%41"), lowercase ("%7c") and foreign
    // ("%C3%A9") escapes are not writer shapes and must not
    // alias the same recorded value.
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c == '%' {
            let hex: String = chars.by_ref().take(2).collect();
            out.push(match hex.as_str() {
                "25" => '%',
                "7C" => '|',
                "0A" => '\n',
                "0D" => '\r',
                _ => return Err(format!("bad escape %{hex} in mail-merge jobs file")),
            });
        } else {
            out.push(c);
        }
    }
    Ok(out)
}

pub fn merge_jobs_path(dir: &Path) -> PathBuf {
    dir.join(MERGE_JOBS_FILE)
}

pub fn load_merge_jobs(dir: &Path) -> Result<Option<MergeJobs>, String> {
    let path = merge_jobs_path(dir);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "mail-merge jobs {} is not a regular non-symlink file; refusing",
            path.display()
        ));
    }
    let file = crate::open_regular_no_follow(&path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take(MAX_JOBS_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if buf.len() > MAX_JOBS_BYTES {
        return Err(format!(
            "mail-merge jobs file {} is too large",
            path.display()
        ));
    }
    let text = String::from_utf8(buf)
        .map_err(|_| format!("mail-merge jobs file {} is not UTF-8", path.display()))?;
    MergeJobs::decode(&text).map(Some)
}

pub fn save_merge_jobs(dir: &Path, jobs: &MergeJobs) -> Result<PathBuf, String> {
    jobs.validate()?;
    // Encode and size-check before touching disk: a
    // cap-legal book can encode past the load cap
    // (escape expansion / multibyte text), and saving it
    // would brick the sidecar -- load would refuse the
    // file save just wrote.
    let encoded = jobs.encode();
    if encoded.len() > MAX_JOBS_BYTES {
        return Err(format!(
            "encoded book is {} bytes, over the {MAX_JOBS_BYTES}-byte file cap; refusing to save a file load would refuse",
            encoded.len()
        ));
    }
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let path = merge_jobs_path(dir);
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "mail-merge jobs {} is not a regular non-symlink file; refusing to overwrite",
                path.display()
            ));
        }
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static SAVE_COUNTER: AtomicU64 = AtomicU64::new(0);
    let tmp = dir.join(format!(
        ".mail-merge-jobs.tmp-{}-{}",
        std::process::id(),
        SAVE_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    {
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut f = options.open(&tmp).map_err(|e| e.to_string())?;
        f.write_all(encoded.as_bytes()).map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
    }
    match fs::rename(&tmp, &path) {
        Ok(()) => {
            #[cfg(unix)]
            if let Ok(d) = fs::File::open(dir) {
                let _ = d.sync_all();
            }
            Ok(path)
        }
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            Err(e.to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn decode_refuses_oversized_input_before_scanning() {
        let err = MergeJobs::decode(&"x".repeat(MAX_JOBS_BYTES + 1)).unwrap_err();
        assert!(err.contains("too large"), "{err}");
    }

    use super::*;

    fn source() -> MergeSource {
        MergeSource::parse_csv("name,city,amount\nAda,Paris,10\n\"Bo, Jr\",Rome,\n").unwrap()
    }

    #[test]
    fn csv_mapping_preview_and_plan() {
        let src = source();
        assert_eq!(src.records[1][0], "Bo, Jr");
        let template = "Dear {{name}} of {{city}}, total {{amount}}.";
        let mapping = FieldMapping::resolve(template, &src, "").unwrap();
        assert_eq!(
            preview_record(template, &src, &mapping, 0).unwrap(),
            "Dear Ada of Paris, total 10."
        );
        assert!(preview_record(template, &src, &mapping, 1)
            .unwrap()
            .contains("[missing: amount]"));
        let plan = plan_merge(template, &src, &mapping, Some("name")).unwrap();
        assert_eq!(plan.documents, 2);
        assert!(!plan.ready);
        assert_eq!(plan.names[0], "merged-0001-Ada");
        assert_eq!(plan.missing.len(), 1);
        // Explicit mapping to a differently named column.
        let src2 = MergeSource::parse_csv("full_name,city\nAda,Paris\n").unwrap();
        let m2 = FieldMapping::resolve("Hi {{name}} {{city}}", &src2, "name=full_name").unwrap();
        assert_eq!(m2.spec(), "name=full_name,city=city");
    }

    #[test]
    fn refusals_are_named_not_clamped() {
        assert!(MergeSource::parse_csv("").is_err());
        assert!(MergeSource::parse_csv("a,a\n1,2\n").is_err());
        assert!(MergeSource::parse_csv("a,b\n1\n").is_err());
        assert!(MergeSource::parse_csv("a\n\"unterminated\n").is_err());
        assert!(template_fields("no placeholders").is_err());
        assert!(template_fields("{{oops").is_err());
        let src = source();
        assert!(FieldMapping::resolve("{{name}} {{zip}}", &src, "").is_err());
        assert!(FieldMapping::resolve("{{name}}", &src, "zip=city").is_err());
        assert!(FieldMapping::resolve("{{name}}", &src, "name=nope").is_err());
        assert!(preview_record(
            "{{name}}",
            &src,
            &FieldMapping::resolve("{{name}}", &src, "").unwrap(),
            9
        )
        .is_err());
    }

    #[test]
    fn jobs_persist_strictly_without_record_values() {
        let mut jobs = MergeJobs::default();
        jobs.add(MergeJob {
            name: "welcome".into(),
            template_label: "welcome.txt".into(),
            source_label: "contacts.csv".into(),
            mapping_spec: "name=full_name".into(),
            at_unix: 42,
        })
        .unwrap();
        assert_eq!(MergeJobs::decode(&jobs.encode()).unwrap(), jobs);
        assert!(MergeJobs::decode("nope\n").is_err());
        let dir = std::env::temp_dir().join(format!("crabby-office-merge-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(load_merge_jobs(&dir).unwrap(), None);
        save_merge_jobs(&dir, &jobs).unwrap();
        assert_eq!(load_merge_jobs(&dir).unwrap(), Some(jobs.clone()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(merge_jobs_path(&dir))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
            let target = dir.join("elsewhere.txt");
            fs::write(&target, jobs.encode()).unwrap();
            fs::remove_file(merge_jobs_path(&dir)).unwrap();
            std::os::unix::fs::symlink(&target, merge_jobs_path(&dir)).unwrap();
            assert!(load_merge_jobs(&dir).is_err());
            assert!(save_merge_jobs(&dir, &jobs).is_err());
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn proof91_mail_merge_hostile_false_ready() {
        let mut fails: Vec<String> = Vec::new();
        macro_rules! check {
            ($cond:expr, $msg:expr) => {
                if !($cond) {
                    fails.push(format!($msg));
                }
            };
        }
        // CSV quoting: junk after a closing quote is not a cell.
        for bad in [
            "name,city\n\"Ada\"x,Paris\n",
            "name,city\n\"Ada\" \"x\",Paris\n",
            "Name,name\nAda,Paris\n",
            "name,city\nAda\u{202e},Paris\n",
        ] {
            check!(MergeSource::parse_csv(bad).is_err(), "csv accepts {bad:?}");
        }
        // from_rows: an embedded newline must not silently
        // become extra records.
        check!(
            MergeSource::from_rows(vec![vec!["name".into()], vec!["Ada\nBob".into()],]).is_err(),
            "from_rows newline cell"
        );
        // Template: stray/nested braces and case-fold duplicate
        // fields refuse; wide spacing still renders.
        for bad in ["Hi {{name}} }}", "Hi {{na{{me}}}}", "Hi {{name}} {{Name}}"] {
            check!(template_fields(bad).is_err(), "template accepts {bad:?}");
        }
        let src = source();
        let wide = "Dear {{  name  }} of {{city}}";
        let mapping = FieldMapping::resolve(wide, &src, "").unwrap();
        check!(
            preview_record(wide, &src, &mapping, 0).unwrap() == "Dear Ada of Paris",
            "wide-spaced placeholder left unrendered"
        );
        // A record value carrying a placeholder must not be
        // substituted by a later field (cross-field injection).
        let src2 = MergeSource::parse_csv("name,city\n{{city}},Paris\n").unwrap();
        let t2 = "{{name}} / {{city}}";
        let m2 = FieldMapping::resolve(t2, &src2, "").unwrap();
        check!(
            preview_record(t2, &src2, &m2, 0).unwrap() == "{{city}} / Paris",
            "record value placeholder substituted"
        );
        // Saved jobs: format-spoof / credential labels and
        // mapping, case-fold duplicate names.
        let job = |name: &str, mapping_spec: &str| MergeJob {
            name: name.into(),
            template_label: "t.txt".into(),
            source_label: "s.csv".into(),
            mapping_spec: mapping_spec.into(),
            at_unix: 42,
        };
        let mut jobs = MergeJobs::default();
        check!(
            jobs.add(job("wel\u{200b}come", "name=name")).is_err(),
            "format-spoof job name"
        );
        check!(
            jobs.add(job("welcome", "name=password=hunter2")).is_err(),
            "credential mapping"
        );
        jobs.add(job("Welcome", "name=name")).unwrap();
        check!(
            jobs.add(job("welcome", "name=name")).is_err(),
            "case-fold duplicate job"
        );
        // Decode is canonical-only: identity/lowercase escapes,
        // aliased numerics, CRLF, missing final newline.
        let good = jobs.encode();
        for bad in [
            good.replace("Welcome", "%57elcome"),
            good.replace("name=name", "name%3dname"),
            good.replace("|42\n", "|042\n"),
            good.replace("|42\n", "|+42\n"),
            good.replace("\n", "\r\n"),
            good.trim_end_matches("\n").to_string(),
        ] {
            check!(MergeJobs::decode(&bad).is_err(), "decode accepts {bad:?}");
        }
        assert!(fails.is_empty(), "proof91 failures: {fails:?}");
    }

    #[test]
    fn seed_invalid_book_refuses_mutation_and_save_unchanged() {
        let mut jobs = MergeJobs::default();
        for name in ["Welcome", "welcome"] {
            jobs.entries.push(MergeJob {
                name: name.into(),
                template_label: "password=hunter2".into(),
                source_label: "List".into(),
                mapping_spec: String::new(),
                at_unix: 42,
            });
        }
        let snapshot = jobs.clone();
        assert!(jobs
            .add(MergeJob {
                name: "Fresh".into(),
                template_label: "Template".into(),
                source_label: "List".into(),
                mapping_spec: String::new(),
                at_unix: 43,
            })
            .is_err());
        assert_eq!(jobs, snapshot);
        let dir =
            std::env::temp_dir().join(format!("crabby-office-jobs-seed-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        assert!(save_merge_jobs(&dir, &jobs).is_err());
        assert!(!merge_jobs_path(&dir).exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn chief0641_plan_merge_first_match_and_error_order() {
        // Duplicate columns and duplicate mapping fields
        // resolve first-match; a value carrying placeholder
        // text renders literally.
        let source = MergeSource {
            columns: vec!["name".into(), "name".into()],
            records: vec![vec!["{{name}}".into(), "second".into()]],
        };
        let mapping = FieldMapping {
            pairs: vec![
                ("name".into(), "name".into()),
                ("name".into(), "name".into()),
            ],
        };
        assert_eq!(
            preview_record("Hi {{name}}", &source, &mapping, 0).unwrap(),
            "Hi {{name}}"
        );
        let plan = plan_merge("Hi {{name}}", &source, &mapping, Some("name")).unwrap();
        assert_eq!(plan.names, vec!["merged-0001---name--".to_string()]);
        // Unmapped field before a later stray placeholder:
        // the unmapped error wins, as in the old scan.
        let err = preview_record("{{nope}} }}", &source, &mapping, 0).unwrap_err();
        assert!(err.contains("not mapped"), "{err}");
        // No records: no template error, as before.
        let empty = MergeSource {
            columns: vec!["name".into()],
            records: Vec::new(),
        };
        assert!(plan_merge("{{nope}}", &empty, &mapping, Some("nope")).is_ok());
    }

    #[test]
    fn chief2211_rendered_cap_csv_caps_and_ragged_source() {
        // Placeholder repetition: cap-legal template/cell,
        // 10M-char render refused by name; plan estimates
        // arithmetically and refuses the same record.
        let source = MergeSource {
            columns: vec!["a".into()],
            records: vec![vec!["x".repeat(500)]],
        };
        let mapping = FieldMapping {
            pairs: vec![("a".into(), "a".into())],
        };
        let template = "{{a}}".repeat(20_000);
        let err = preview_record(&template, &source, &mapping, 0).unwrap_err();
        assert!(err.contains("rendered cap"), "{err}");
        assert!(plan_merge(&template, &source, &mapping, None).is_err());
        // CSV caps bind during the split.
        assert!(MergeSource::parse_csv(&format!("{}\n1", ",".repeat(1_000_000))).is_err());
        assert!(MergeSource::parse_csv(&format!("a\n{}", "x".repeat(100_000))).is_err());
        // Ragged hand-built source refuses instead of panicking.
        let ragged = MergeSource {
            columns: vec!["a".into(), "b".into()],
            records: vec![vec!["only".into()]],
        };
        let mapping2 = FieldMapping {
            pairs: vec![("b".into(), "b".into())],
        };
        assert!(preview_record("{{b}}", &ragged, &mapping2, 0).is_err());
        assert!(plan_merge("{{b}}", &ragged, &mapping2, None).is_err());
    }

    #[test]
    fn remy_2532_maximal_mapping_spec_and_rendered_grouping() {
        // Maximal legal spec: 64 fields of 64 chars, spaces
        // around '=', one 64-char column, comma separators.
        // It must fit the cap exactly; one more char refuses.
        let fields: Vec<String> = (0..MAX_FIELDS)
            .map(|i| format!("f{i:02}{}", "x".repeat(61)))
            .collect();
        assert!(fields.iter().all(|f| f.chars().count() == 64));
        let column = format!("c{}", "y".repeat(63));
        let template = fields
            .iter()
            .map(|f| format!("{{{{{f}}}}}"))
            .collect::<Vec<_>>()
            .join("");
        let source = MergeSource {
            columns: vec![column.clone()],
            records: vec![vec!["v".into()]],
        };
        let spec = fields
            .iter()
            .map(|f| format!("{f} = {column}"))
            .collect::<Vec<_>>()
            .join(",");
        assert_eq!(spec.chars().count(), MAX_MAPPING_SPEC_CHARS);
        assert_eq!(MAX_MAPPING_SPEC_CHARS, 8_447);
        let mapping = FieldMapping::resolve(&template, &source, &spec).unwrap();
        assert_eq!(mapping.pairs.len(), MAX_FIELDS);
        assert!(mapping.pairs.iter().all(|(_, c)| c == &column));
        let err = FieldMapping::resolve(&template, &source, &format!("{spec} ")).unwrap_err();
        assert!(err.contains("mapping spec over"), "{err}");

        // Rendered size from precomputed literal/occurrence
        // groups: two fields share one column, marker sizes
        // differ by field-name length.
        let source = MergeSource {
            columns: vec!["a".into()],
            records: vec![vec!["xy".into()], vec!["  ".into()]],
        };
        let mapping = FieldMapping {
            pairs: vec![("a".into(), "a".into()), ("longer".into(), "a".into())],
        };
        let template = "L{{a}}{{longer}}{{a}}!";
        assert_eq!(
            preview_record(template, &source, &mapping, 0).unwrap(),
            "Lxyxyxy!"
        );
        let missing = preview_record(template, &source, &mapping, 1).unwrap();
        assert_eq!(missing, "L[missing: a][missing: longer][missing: a]!");
        let plan = plan_merge(template, &source, &mapping, None).unwrap();
        assert_eq!(plan.estimated_chars, 8 + missing.chars().count());
    }
}
