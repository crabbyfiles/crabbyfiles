//! Document lint / accessibility planner (Leap-14).
//!
//! Writer, Sheets and Slides have real models, compare/merge
//! (Leap-13) and persisted-history planning (Leap-11), but
//! nothing ever *reviews* a document the way a careful
//! co-author or an accessibility checker would before it is
//! shared: heading structure a screen reader can navigate,
//! placeholder text left in a draft, tables with no header
//! row, slides with no title, sheets still named `Sheet1`
//! full of `#DIV/0!`. This module is that pure review layer
//! over the three models — it reads, never mutates, and
//! writes no files. Fixing a finding stays a user/host edit.
//!
//! * [`lint_writer`] — title/heading structure (missing
//!   title, skipped heading levels, multiple top-level
//!   headings, empty headings, long documents with no
//!   headings at all), readability (over-long paragraphs and
//!   sentences, all-caps shouting), draft leftovers
//!   (TODO/TBD/lorem-ipsum placeholders, duplicate consecutive
//!   paragraphs, runs of empty paragraphs), fake lists typed
//!   as literal bullets/numbers instead of list formatting,
//!   tables without a header row or mostly empty, tiny run
//!   font sizes, and explicit run colors whose contrast
//!   against light paper is too low to read (honestly
//!   labelled as a light-paper assumption: the model carries
//!   no page background, so theme ink is never judged).
//! * [`lint_sheets`] — default/duplicate sheet names, empty
//!   sheets, formula-error cells, and merged ranges hiding
//!   non-empty covered cells are impossible by construction
//!   so instead: very wide used ranges with no header-like
//!   first row is *not* guessed at; only facts the model
//!   proves are reported.
//! * [`lint_deck`] — untitled deck/slides, slides with no
//!   text at all, dense slides (word budget), shapes placed
//!   partly or wholly off the 1280x720 canvas, and missing
//!   speaker notes on content slides (info only).
//! * Every finding is typed ([`LintKind`]) with severity and
//!   a bounded location label; the report carries counts and
//!   a 0..=1000 score (permille) so "ready to share?" is a
//!   number with the findings behind it, not a vibe. The
//!   score is a review heuristic, explicitly not a WCAG
//!   conformance claim: this module cannot see images, links
//!   or reading order beyond block order, because the models
//!   do not carry them yet.
//!
//! Hostile-input posture: block/cell/slide counts and total
//! characters are capped before scanning, findings are
//! capped with an explicit truncation flag (never a partial
//! list presented as complete), excerpts in locations are
//! truncated, and policy numbers are range-validated with a
//! strict text codec (unknown/duplicate keys refused).

use std::collections::HashSet;

use crate::sheet::{CellValue, Sheet};
use crate::slides::{Deck, ShapeKind};
use crate::writer::{Block, Document, ListKind, ParaStyle};

/// Most Writer blocks one lint will scan.
pub const MAX_LINT_BLOCKS: usize = 100_000;
/// Most characters (summed plain text) one lint will scan.
pub const MAX_LINT_CHARS: usize = 4_000_000;
/// Most findings a report lists; beyond this the report is
/// marked truncated and counts still reflect everything.
pub const MAX_LINT_FINDINGS: usize = 1_000;
/// Longest policy text [`LintPolicy::from_text`] will parse.
pub const MAX_LINT_POLICY_TEXT_BYTES: usize = 4_096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LintSeverity {
    Info,
    Warning,
    Error,
}

impl LintSeverity {
    fn score_cost(self) -> u32 {
        match self {
            LintSeverity::Info => 2,
            LintSeverity::Warning => 10,
            LintSeverity::Error => 40,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LintKind {
    MissingTitle,
    DefaultTitle,
    NoHeadingsInLongDocument,
    HeadingLevelSkipped,
    MultipleTopHeadings,
    EmptyHeading,
    LongParagraph,
    LongSentence,
    AllCapsParagraph,
    PlaceholderText,
    DuplicateParagraph,
    EmptyParagraphRun,
    FakeList,
    TableNoHeaderRow,
    TableMostlyEmpty,
    TinyFont,
    LowContrastColor,
    EmptyDocument,
    DefaultSheetName,
    DuplicateSheetName,
    EmptySheet,
    FormulaErrorCell,
    UntitledSlide,
    EmptySlide,
    DenseSlide,
    ShapeOffCanvas,
    MissingSpeakerNotes,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LintFinding {
    pub kind: LintKind,
    pub severity: LintSeverity,
    /// Bounded location label, e.g. `block 12`, `sheet
    /// "Budget" cell B2`, `slide 3`. Never whole paragraphs.
    pub location: String,
    pub detail: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LintPolicy {
    pub max_paragraph_words: u32,
    pub max_sentence_words: u32,
    /// Words at/above which a heading-free document is a
    /// finding.
    pub headings_required_words: u32,
    /// Consecutive empty paragraphs at/above which spacing
    /// is reported (empty paras are not layout).
    pub max_empty_paragraph_run: u32,
    pub min_font_pt_tenths: u32,
    pub max_slide_words: u32,
    /// Contrast ratio (x100) below which an explicit run
    /// color on light paper is reported. 300 = 3.0:1.
    pub min_contrast_x100: u32,
}

impl Default for LintPolicy {
    fn default() -> Self {
        Self {
            max_paragraph_words: 150,
            max_sentence_words: 40,
            headings_required_words: 500,
            max_empty_paragraph_run: 3,
            min_font_pt_tenths: 80,
            max_slide_words: 75,
            min_contrast_x100: 300,
        }
    }
}

impl LintPolicy {
    pub fn validate(&self) -> Result<(), String> {
        let checks = [
            ("max_paragraph_words", self.max_paragraph_words, 10, 10_000),
            ("max_sentence_words", self.max_sentence_words, 5, 1_000),
            (
                "headings_required_words",
                self.headings_required_words,
                50,
                1_000_000,
            ),
            (
                "max_empty_paragraph_run",
                self.max_empty_paragraph_run,
                1,
                100,
            ),
            ("min_font_pt_tenths", self.min_font_pt_tenths, 10, 720),
            ("max_slide_words", self.max_slide_words, 10, 10_000),
            ("min_contrast_x100", self.min_contrast_x100, 100, 2_100),
        ];
        for (name, value, lo, hi) in checks {
            if value < lo || value > hi {
                return Err(format!("{name} {value} outside {lo}..={hi}"));
            }
        }
        Ok(())
    }

    pub fn from_text(text: &str) -> Result<Self, String> {
        if text.len() > MAX_LINT_POLICY_TEXT_BYTES {
            return Err(format!(
                "lint policy text over {MAX_LINT_POLICY_TEXT_BYTES} bytes"
            ));
        }
        let mut policy = Self::default();
        let mut seen: HashSet<&str> = HashSet::new();
        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (key, value) = line
                .split_once('=')
                .ok_or_else(|| format!("lint policy line without '=': {line:?}"))?;
            let (key, value) = (key.trim(), value.trim());
            if !seen.insert(key) {
                return Err(format!("duplicate lint policy key {key:?}"));
            }
            let num: u32 = value
                .parse()
                .map_err(|_| format!("lint policy {key} is not a number: {value:?}"))?;
            match key {
                "max_paragraph_words" => policy.max_paragraph_words = num,
                "max_sentence_words" => policy.max_sentence_words = num,
                "headings_required_words" => policy.headings_required_words = num,
                "max_empty_paragraph_run" => policy.max_empty_paragraph_run = num,
                "min_font_pt_tenths" => policy.min_font_pt_tenths = num,
                "max_slide_words" => policy.max_slide_words = num,
                "min_contrast_x100" => policy.min_contrast_x100 = num,
                other => return Err(format!("unknown lint policy key {other:?}")),
            }
        }
        policy.validate()?;
        Ok(policy)
    }

    pub fn to_text(&self) -> String {
        format!(
            "max_paragraph_words={}\nmax_sentence_words={}\nheadings_required_words={}\nmax_empty_paragraph_run={}\nmin_font_pt_tenths={}\nmax_slide_words={}\nmin_contrast_x100={}\n",
            self.max_paragraph_words,
            self.max_sentence_words,
            self.headings_required_words,
            self.max_empty_paragraph_run,
            self.min_font_pt_tenths,
            self.max_slide_words,
            self.min_contrast_x100
        )
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LintReport {
    pub findings: Vec<LintFinding>,
    /// True when more findings existed than are listed.
    pub truncated: bool,
    pub errors: usize,
    pub warnings: usize,
    pub infos: usize,
    /// 1000 = nothing found; costs per finding by severity.
    pub score_permille: u32,
}

impl LintReport {
    fn build(mut all: Vec<LintFinding>) -> Self {
        let errors = all
            .iter()
            .filter(|f| f.severity == LintSeverity::Error)
            .count();
        let warnings = all
            .iter()
            .filter(|f| f.severity == LintSeverity::Warning)
            .count();
        let infos = all
            .iter()
            .filter(|f| f.severity == LintSeverity::Info)
            .count();
        let cost: u32 = all.iter().map(|f| f.severity.score_cost()).sum();
        let truncated = all.len() > MAX_LINT_FINDINGS;
        all.truncate(MAX_LINT_FINDINGS);
        Self {
            findings: all,
            truncated,
            errors,
            warnings,
            infos,
            score_permille: 1000u32.saturating_sub(cost),
        }
    }

    /// Merge reports (writer + sheets + deck) into one.
    pub fn merge(reports: Vec<LintReport>) -> Self {
        // Counts/score must reflect untruncated totals, so
        // rebuild from listed findings only when nothing was
        // truncated; otherwise sum the carried counts.
        let any_truncated = reports.iter().any(|r| r.truncated);
        if !any_truncated {
            return Self::build(reports.into_iter().flat_map(|r| r.findings).collect());
        }
        let errors: usize = reports.iter().map(|r| r.errors).sum();
        let warnings: usize = reports.iter().map(|r| r.warnings).sum();
        let infos: usize = reports.iter().map(|r| r.infos).sum();
        let cost = (errors as u32)
            .saturating_mul(LintSeverity::Error.score_cost())
            .saturating_add((warnings as u32).saturating_mul(LintSeverity::Warning.score_cost()))
            .saturating_add((infos as u32).saturating_mul(LintSeverity::Info.score_cost()));
        let mut findings: Vec<LintFinding> = reports.into_iter().flat_map(|r| r.findings).collect();
        findings.truncate(MAX_LINT_FINDINGS);
        Self {
            findings,
            truncated: true,
            errors,
            warnings,
            infos,
            score_permille: 1000u32.saturating_sub(cost),
        }
    }

    pub fn summary(&self) -> String {
        format!(
            "lint score {}/1000: {} error(s), {} warning(s), {} info{}",
            self.score_permille,
            self.errors,
            self.warnings,
            self.infos,
            if self.truncated {
                " (list truncated)"
            } else {
                ""
            }
        )
    }
}

fn finding(
    out: &mut Vec<LintFinding>,
    kind: LintKind,
    severity: LintSeverity,
    location: String,
    detail: String,
) {
    out.push(LintFinding {
        kind,
        severity,
        location,
        detail,
    });
}

fn excerpt(text: &str) -> String {
    let mut s: String = text.chars().take(40).collect();
    if text.chars().count() > 40 {
        s.push_str("...");
    }
    s
}

const PLACEHOLDERS: &[&str] = &[
    "todo",
    "tbd",
    "fixme",
    "lorem ipsum",
    "placeholder",
    "xxx",
    "[insert",
    "coming soon",
];

fn heading_level(style: ParaStyle) -> Option<u8> {
    match style {
        ParaStyle::Title => Some(0),
        ParaStyle::Heading1 => Some(1),
        ParaStyle::Heading2 => Some(2),
        ParaStyle::Heading3 => Some(3),
        _ => None,
    }
}

/// Relative luminance contrast of `0xRRGGBB` against white,
/// x100. Standard sRGB formula; labelled light-paper only.
fn contrast_vs_white_x100(rgb: u32) -> u32 {
    let channel = |c: u32| -> f64 {
        let c = f64::from(c) / 255.0;
        if c <= 0.03928 {
            c / 12.92
        } else {
            ((c + 0.055) / 1.055).powf(2.4)
        }
    };
    let lum = 0.2126 * channel((rgb >> 16) & 0xff)
        + 0.7152 * channel((rgb >> 8) & 0xff)
        + 0.0722 * channel(rgb & 0xff);
    ((1.05 / (lum + 0.05)) * 100.0).round() as u32
}

pub fn lint_writer(doc: &Document, policy: &LintPolicy) -> Result<LintReport, String> {
    policy.validate()?;
    if doc.blocks.len() > MAX_LINT_BLOCKS {
        return Err(format!(
            "{} blocks over the {MAX_LINT_BLOCKS} lint cap",
            doc.blocks.len()
        ));
    }
    let mut out: Vec<LintFinding> = Vec::new();
    let title = doc.title.trim();
    if title.is_empty() {
        finding(
            &mut out,
            LintKind::MissingTitle,
            LintSeverity::Error,
            "document".into(),
            "document has no title".into(),
        );
    } else if title.eq_ignore_ascii_case("untitled") {
        finding(
            &mut out,
            LintKind::DefaultTitle,
            LintSeverity::Warning,
            "document".into(),
            "document title is still the default \"Untitled\"".into(),
        );
    }

    let mut total_chars = 0usize;
    let mut total_words = 0usize;
    let mut headings = 0usize;
    let mut title_blocks = 0usize;
    let mut h1_blocks = 0usize;
    let mut prev_heading_level: Option<u8> = None;
    let mut empty_run = 0usize;
    let mut empty_run_start = 0usize;
    let mut prev_para_text: Option<String> = None;
    let mut any_text = false;

    for (i, block) in doc.blocks.iter().enumerate() {
        let loc = format!("block {}", i + 1);
        match block {
            Block::Table(table) => {
                empty_run = 0;
                prev_para_text = None;
                let cells: usize = table.cells.iter().map(|r| r.len()).sum();
                let empty: usize = table
                    .cells
                    .iter()
                    .flat_map(|r| r.iter())
                    .filter(|c| c.trim().is_empty())
                    .count();
                for row in &table.cells {
                    for cell in row {
                        total_chars = total_chars.saturating_add(cell.chars().count());
                        total_words = total_words.saturating_add(cell.split_whitespace().count());
                        if !cell.trim().is_empty() {
                            any_text = true;
                        }
                    }
                }
                if !table.header_row && table.cells.len() > 1 {
                    finding(
                        &mut out,
                        LintKind::TableNoHeaderRow,
                        LintSeverity::Warning,
                        loc.clone(),
                        "table has no header row; screen readers cannot label its columns".into(),
                    );
                }
                if cells >= 4 && empty * 2 > cells {
                    finding(
                        &mut out,
                        LintKind::TableMostlyEmpty,
                        LintSeverity::Info,
                        loc,
                        format!("table is mostly empty ({empty} of {cells} cells)"),
                    );
                }
            }
            Block::Para(para) => {
                let text = para.text();
                let trimmed = text.trim();
                total_chars = total_chars.saturating_add(text.chars().count());
                if total_chars > MAX_LINT_CHARS {
                    return Err(format!(
                        "document text over the {MAX_LINT_CHARS}-character lint cap"
                    ));
                }
                let words = trimmed.split_whitespace().count();
                total_words = total_words.saturating_add(words);
                if !trimmed.is_empty() {
                    any_text = true;
                }

                if trimmed.is_empty() {
                    if heading_level(para.style).is_some() {
                        headings += 1;
                        finding(
                            &mut out,
                            LintKind::EmptyHeading,
                            LintSeverity::Warning,
                            loc.clone(),
                            "heading with no text".into(),
                        );
                    }
                    if empty_run == 0 {
                        empty_run_start = i + 1;
                    }
                    empty_run += 1;
                    prev_para_text = None;
                    continue;
                }
                if empty_run >= policy.max_empty_paragraph_run as usize {
                    finding(
                        &mut out,
                        LintKind::EmptyParagraphRun,
                        LintSeverity::Info,
                        format!("block {empty_run_start}"),
                        format!("{empty_run} consecutive empty paragraphs used as spacing"),
                    );
                }
                empty_run = 0;

                if let Some(level) = heading_level(para.style) {
                    headings += 1;
                    if level == 0 {
                        title_blocks += 1;
                    } else if level == 1 {
                        h1_blocks += 1;
                    }
                    if let Some(prev) = prev_heading_level {
                        if level > prev + 1 {
                            finding(
                                &mut out,
                                LintKind::HeadingLevelSkipped,
                                LintSeverity::Warning,
                                loc.clone(),
                                format!(
                                    "heading level jumps from {prev} to {level}: {:?}",
                                    excerpt(trimmed)
                                ),
                            );
                        }
                    }
                    prev_heading_level = Some(level);
                } else if matches!(
                    para.style,
                    ParaStyle::Heading1 | ParaStyle::Heading2 | ParaStyle::Heading3
                ) {
                    // unreachable: heading_level covers these
                }
                if words > policy.max_paragraph_words as usize {
                    finding(
                        &mut out,
                        LintKind::LongParagraph,
                        LintSeverity::Warning,
                        loc.clone(),
                        format!(
                            "paragraph of {words} words (budget {})",
                            policy.max_paragraph_words
                        ),
                    );
                }
                // Sentence length: split on terminal punctuation.
                for sentence in trimmed.split(['.', '!', '?']) {
                    let sw = sentence.split_whitespace().count();
                    if sw > policy.max_sentence_words as usize {
                        finding(
                            &mut out,
                            LintKind::LongSentence,
                            LintSeverity::Info,
                            loc.clone(),
                            format!(
                                "sentence of {sw} words (budget {}): {:?}",
                                policy.max_sentence_words,
                                excerpt(sentence.trim())
                            ),
                        );
                        break; // one per paragraph is enough signal
                    }
                }
                let letters: Vec<char> = trimmed.chars().filter(|c| c.is_alphabetic()).collect();
                if letters.len() >= 20
                    && letters.iter().filter(|c| c.is_uppercase()).count() * 10 >= letters.len() * 9
                {
                    finding(
                        &mut out,
                        LintKind::AllCapsParagraph,
                        LintSeverity::Info,
                        loc.clone(),
                        format!("all-caps paragraph: {:?}", excerpt(trimmed)),
                    );
                }
                let lower = trimmed.to_lowercase();
                if let Some(marker) = PLACEHOLDERS.iter().find(|m| lower.contains(**m)) {
                    finding(
                        &mut out,
                        LintKind::PlaceholderText,
                        LintSeverity::Warning,
                        loc.clone(),
                        format!(
                            "placeholder marker {marker:?} left in text: {:?}",
                            excerpt(trimmed)
                        ),
                    );
                }
                if prev_para_text.as_deref() == Some(trimmed) && words >= 3 {
                    finding(
                        &mut out,
                        LintKind::DuplicateParagraph,
                        LintSeverity::Warning,
                        loc.clone(),
                        format!("paragraph repeats the previous one: {:?}", excerpt(trimmed)),
                    );
                }
                prev_para_text = Some(trimmed.to_string());

                if para.list == ListKind::None {
                    let fake_bullet = trimmed.starts_with("- ")
                        || trimmed.starts_with("* ")
                        || trimmed.starts_with('\u{2022}');
                    let fake_number = {
                        let mut chars = trimmed.chars();
                        let digits: String =
                            chars.by_ref().take_while(|c| c.is_ascii_digit()).collect();
                        !digits.is_empty()
                            && digits.len() <= 3
                            && trimmed[digits.len()..].starts_with(". ")
                    };
                    if fake_bullet || fake_number {
                        finding(
                            &mut out,
                            LintKind::FakeList,
                            LintSeverity::Info,
                            loc.clone(),
                            "list typed as literal text instead of list formatting".into(),
                        );
                    }
                }

                let mut tiny_reported = false;
                let mut contrast_reported = false;
                for run in &para.runs {
                    if run.text.trim().is_empty() {
                        continue;
                    }
                    if !tiny_reported
                        && run.style.size_pt.is_finite()
                        && run.style.size_pt * 10.0 < policy.min_font_pt_tenths as f32
                    {
                        tiny_reported = true;
                        finding(
                            &mut out,
                            LintKind::TinyFont,
                            LintSeverity::Warning,
                            loc.clone(),
                            format!(
                                "run at {:.1}pt is below the {:.1}pt minimum",
                                run.style.size_pt,
                                policy.min_font_pt_tenths as f32 / 10.0
                            ),
                        );
                    }
                    if !contrast_reported {
                        if let Some(color) = run.style.color {
                            let ratio = contrast_vs_white_x100(color);
                            if ratio < policy.min_contrast_x100 {
                                contrast_reported = true;
                                finding(
                                    &mut out,
                                    LintKind::LowContrastColor,
                                    LintSeverity::Warning,
                                    loc.clone(),
                                    format!(
                                        "run color #{color:06x} contrast {}.{:02}:1 on light paper is below {}.{:02}:1",
                                        ratio / 100,
                                        ratio % 100,
                                        policy.min_contrast_x100 / 100,
                                        policy.min_contrast_x100 % 100
                                    ),
                                );
                            }
                        }
                    }
                }
            }
        }
    }
    if empty_run >= policy.max_empty_paragraph_run as usize {
        finding(
            &mut out,
            LintKind::EmptyParagraphRun,
            LintSeverity::Info,
            format!("block {empty_run_start}"),
            format!("{empty_run} consecutive empty paragraphs used as spacing"),
        );
    }
    if !any_text {
        finding(
            &mut out,
            LintKind::EmptyDocument,
            LintSeverity::Error,
            "document".into(),
            "document contains no text".into(),
        );
    }
    if headings == 0 && total_words >= policy.headings_required_words as usize {
        finding(
            &mut out,
            LintKind::NoHeadingsInLongDocument,
            LintSeverity::Warning,
            "document".into(),
            format!(
                "{total_words} words with no headings; navigation and screen readers get one flat wall"
            ),
        );
    }
    if title_blocks > 1 || h1_blocks > 1 {
        finding(
            &mut out,
            LintKind::MultipleTopHeadings,
            LintSeverity::Info,
            "document".into(),
            format!(
                "{title_blocks} title block(s) and {h1_blocks} top-level heading(s); one of each is the norm"
            ),
        );
    }
    Ok(LintReport::build(out))
}

pub fn lint_sheets(sheets: &[Sheet], policy: &LintPolicy) -> Result<LintReport, String> {
    policy.validate()?;
    if sheets.len() > 1_000 {
        return Err("over 1000 sheets in one lint".into());
    }
    let mut out: Vec<LintFinding> = Vec::new();
    let mut names: HashSet<String> = HashSet::new();
    let mut total_cells = 0usize;
    for sheet in sheets {
        total_cells = total_cells.saturating_add(sheet.cells.len());
        if total_cells > MAX_LINT_BLOCKS {
            return Err(format!("over {MAX_LINT_BLOCKS} cells in one lint"));
        }
        let name = sheet.name.trim();
        if name.is_empty()
            || name
                .to_lowercase()
                .strip_prefix("sheet")
                .map_or(false, |rest| {
                    !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit())
                })
        {
            finding(
                &mut out,
                LintKind::DefaultSheetName,
                LintSeverity::Info,
                format!("sheet {:?}", sheet.name),
                "sheet still has a default name".into(),
            );
        }
        if !names.insert(name.to_lowercase()) {
            finding(
                &mut out,
                LintKind::DuplicateSheetName,
                LintSeverity::Error,
                format!("sheet {:?}", sheet.name),
                "duplicate sheet name (case-insensitive)".into(),
            );
        }
        let non_empty = sheet
            .cells
            .values()
            .filter(|c| !c.input.trim().is_empty())
            .count();
        if non_empty == 0 {
            finding(
                &mut out,
                LintKind::EmptySheet,
                LintSeverity::Info,
                format!("sheet {:?}", sheet.name),
                "sheet contains no values".into(),
            );
        }
        let mut errors = 0usize;
        let mut first_error: Option<String> = None;
        for (addr, _cell) in &sheet.cells {
            if let CellValue::Error(code) = sheet.value(*addr) {
                errors += 1;
                if first_error.is_none() {
                    first_error = Some(format!("{} ({code})", addr.name()));
                }
            }
        }
        // Conditional formatting (Leap-20): a rule whose fill
        // and ink are too close to read, and a rule matching
        // nothing at all (stale range/operand), are facts the
        // model proves; both are reported, never auto-fixed.
        for rule in &sheet.cf_rules {
            if matches!(
                rule.kind,
                crate::sheet::CfKind::TimePeriod {
                    reference_serial: None,
                    ..
                }
            ) {
                finding(
                    &mut out,
                    LintKind::EmptySheet,
                    LintSeverity::Info,
                    format!("sheet {:?} {}", sheet.name, rule.reference()),
                    format!(
                        "conditional rule {} has no date anchor (imported); re-anchor to evaluate it",
                        rule.label()
                    ),
                );
                continue;
            }
            if let (Some(fill), Some(ink)) = (rule.style.fill, rule.style.ink) {
                let a = contrast_vs_white_x100(fill).max(1);
                let b = contrast_vs_white_x100(ink).max(1);
                let ratio_x100 = a.max(b) * 100 / a.min(b);
                if ratio_x100 < policy.min_contrast_x100 {
                    finding(
                        &mut out,
                        LintKind::LowContrastColor,
                        LintSeverity::Warning,
                        format!("sheet {:?} {}", sheet.name, rule.reference()),
                        format!(
                            "conditional rule {} ink #{ink:06x} on fill #{fill:06x} contrast {}.{:02}:1 is below {}.{:02}:1",
                            rule.label(),
                            ratio_x100 / 100,
                            ratio_x100 % 100,
                            policy.min_contrast_x100 / 100,
                            policy.min_contrast_x100 % 100
                        ),
                    );
                }
            }
            // An over-cap directly constructed Formula rule
            // is refused by cf_match_count (0 is "not
            // counted", not "matches nothing"), so it must
            // not be reported stale.
            let formula_over_cap = matches!(rule.kind, crate::sheet::CfKind::Formula(_))
                && (u64::from(rule.hi.col).saturating_sub(u64::from(rule.lo.col)) + 1)
                    .saturating_mul(
                        u64::from(rule.hi.row).saturating_sub(u64::from(rule.lo.row)) + 1,
                    )
                    > crate::sheet::MAX_CF_RANGE_CELLS
                && rule.hi.col >= rule.lo.col
                && rule.hi.row >= rule.lo.row;
            if !formula_over_cap && sheet.cf_match_count(rule) == 0 {
                finding(
                    &mut out,
                    LintKind::EmptySheet,
                    LintSeverity::Info,
                    format!("sheet {:?} {}", sheet.name, rule.reference()),
                    format!(
                        "conditional rule {} matches no cells right now (stale range or operand?)",
                        rule.label()
                    ),
                );
            }
        }
        // Data validation (Leap-22): cells breaking a rule
        // (circled in the grid) and list rules whose source
        // range is entirely blank (nothing can ever pass).
        if !sheet.dv_rules.is_empty() {
            let (invalid, total) = sheet.dv_invalid_cells(5);
            if total > 0 {
                finding(
                    &mut out,
                    LintKind::FormulaErrorCell,
                    LintSeverity::Warning,
                    format!("sheet {:?}", sheet.name),
                    format!(
                        "{total} cell(s) break data validation, first at {}",
                        invalid
                            .iter()
                            .map(|a| a.name())
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                );
            }
            for rule in &sheet.dv_rules {
                if let crate::sheet::DvKind::ListRange { lo, hi } = &rule.kind {
                    // Smaller domain: an over-cap directly
                    // constructed list range must not scan
                    // the grid for one present value.
                    let any = sheet.range_has_present_value(*lo, *hi);
                    if !any {
                        finding(
                            &mut out,
                            LintKind::EmptySheet,
                            LintSeverity::Warning,
                            format!("sheet {:?} {}", sheet.name, rule.reference()),
                            format!(
                                "validation rule {} lists from {}:{} which is entirely blank; no value can pass",
                                rule.label(),
                                lo.name(),
                                hi.name()
                            ),
                        );
                    }
                }
            }
        }
        if errors > 0 {
            finding(
                &mut out,
                LintKind::FormulaErrorCell,
                LintSeverity::Warning,
                format!("sheet {:?}", sheet.name),
                format!(
                    "{errors} formula-error cell(s), first at {}",
                    first_error.unwrap_or_default()
                ),
            );
        }
    }
    Ok(LintReport::build(out))
}

pub fn lint_deck(deck: &Deck, policy: &LintPolicy) -> Result<LintReport, String> {
    policy.validate()?;
    if deck.slides.len() > 10_000 {
        return Err("over 10000 slides in one lint".into());
    }
    let mut out: Vec<LintFinding> = Vec::new();
    let title = deck.title.trim();
    if title.is_empty() || title.eq_ignore_ascii_case("untitled deck") {
        finding(
            &mut out,
            LintKind::MissingTitle,
            LintSeverity::Warning,
            "deck".into(),
            "deck has no real title".into(),
        );
    }
    for (i, slide) in deck.slides.iter().enumerate() {
        let loc = format!("slide {}", i + 1);
        let words: usize = slide
            .shapes
            .iter()
            .map(|s| s.text.split_whitespace().count())
            .sum();
        let has_text = slide
            .shapes
            .iter()
            .any(|s| s.kind == ShapeKind::TextBox && !s.text.trim().is_empty());
        if !has_text {
            finding(
                &mut out,
                LintKind::EmptySlide,
                LintSeverity::Warning,
                loc.clone(),
                "slide has no text".into(),
            );
        } else if slide.title() == "Untitled slide" {
            finding(
                &mut out,
                LintKind::UntitledSlide,
                LintSeverity::Warning,
                loc.clone(),
                "slide has text but no title".into(),
            );
        }
        if words > policy.max_slide_words as usize {
            finding(
                &mut out,
                LintKind::DenseSlide,
                LintSeverity::Warning,
                loc.clone(),
                format!(
                    "slide carries {words} words (budget {}); slides are not documents",
                    policy.max_slide_words
                ),
            );
        }
        for shape in &slide.shapes {
            let off = !shape.x.is_finite()
                || !shape.y.is_finite()
                || !shape.w.is_finite()
                || !shape.h.is_finite()
                || shape.x < 0.0
                || shape.y < 0.0
                || shape.x + shape.w > 1280.0
                || shape.y + shape.h > 720.0;
            if off {
                finding(
                    &mut out,
                    LintKind::ShapeOffCanvas,
                    LintSeverity::Warning,
                    loc.clone(),
                    format!(
                        "{} shape extends beyond the 1280x720 canvas",
                        shape.kind.name()
                    ),
                );
                break;
            }
        }
        if has_text && slide.notes.trim().is_empty() {
            finding(
                &mut out,
                LintKind::MissingSpeakerNotes,
                LintSeverity::Info,
                loc,
                "content slide has no speaker notes".into(),
            );
        }
    }
    Ok(LintReport::build(out))
}

/// Lint all three models into one report.
pub fn lint_all(
    doc: &Document,
    sheets: &[Sheet],
    deck: &Deck,
    policy: &LintPolicy,
) -> Result<LintReport, String> {
    Ok(LintReport::merge(vec![
        lint_writer(doc, policy)?,
        lint_sheets(sheets, policy)?,
        lint_deck(deck, policy)?,
    ]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::writer::{CharStyle, Paragraph, Run, Table};

    fn doc(blocks: Vec<Block>) -> Document {
        let mut d = Document::new("Report");
        d.blocks = blocks;
        d
    }
    fn para(text: &str) -> Block {
        Block::Para(Paragraph::new(text))
    }
    fn styled(text: &str, style: ParaStyle) -> Block {
        Block::Para(Paragraph::styled(text, style))
    }
    fn kinds(report: &LintReport) -> Vec<LintKind> {
        report.findings.iter().map(|f| f.kind).collect()
    }

    #[test]
    fn clean_document_scores_full() {
        let d = doc(vec![
            styled("Report", ParaStyle::Title),
            styled("Summary", ParaStyle::Heading1),
            para("Short and clear."),
        ]);
        let r = lint_writer(&d, &LintPolicy::default()).unwrap();
        assert_eq!(r.score_permille, 1000, "{:?}", r.findings);
    }

    #[test]
    fn heading_skip_and_multiple_top_headings() {
        let d = doc(vec![
            styled("One", ParaStyle::Heading1),
            styled("Deep", ParaStyle::Heading3),
            styled("Two", ParaStyle::Heading1),
            para("Body."),
        ]);
        let r = lint_writer(&d, &LintPolicy::default()).unwrap();
        assert!(kinds(&r).contains(&LintKind::HeadingLevelSkipped));
        assert!(kinds(&r).contains(&LintKind::MultipleTopHeadings));
    }

    #[test]
    fn placeholders_fake_lists_and_duplicates() {
        let d = doc(vec![
            para("TODO finish this section."),
            para("- typed bullet"),
            para("Same words here now."),
            para("Same words here now."),
        ]);
        let r = lint_writer(&d, &LintPolicy::default()).unwrap();
        let k = kinds(&r);
        assert!(k.contains(&LintKind::PlaceholderText));
        assert!(k.contains(&LintKind::FakeList));
        assert!(k.contains(&LintKind::DuplicateParagraph));
    }

    #[test]
    fn long_paragraph_sentence_and_empty_run() {
        let long = "word ".repeat(200);
        let d = doc(vec![
            para(&long),
            para(""),
            para(""),
            para(""),
            para("End."),
        ]);
        let r = lint_writer(&d, &LintPolicy::default()).unwrap();
        let k = kinds(&r);
        assert!(k.contains(&LintKind::LongParagraph));
        assert!(k.contains(&LintKind::LongSentence));
        assert!(k.contains(&LintKind::EmptyParagraphRun));
    }

    #[test]
    fn table_header_and_mostly_empty() {
        let mut t = Table::new(3, 3);
        t.header_row = false;
        t.cells[0][0] = "x".into();
        let d = doc(vec![Block::Table(t)]);
        let r = lint_writer(&d, &LintPolicy::default()).unwrap();
        let k = kinds(&r);
        assert!(k.contains(&LintKind::TableNoHeaderRow));
        assert!(k.contains(&LintKind::TableMostlyEmpty));
    }

    #[test]
    fn tiny_font_and_low_contrast() {
        let mut p = Paragraph::new("");
        p.runs = vec![Run::styled(
            "faint",
            CharStyle {
                size_pt: 6.0,
                color: Some(0xeeeeee),
                ..CharStyle::default()
            },
        )];
        let d = doc(vec![Block::Para(p)]);
        let r = lint_writer(&d, &LintPolicy::default()).unwrap();
        let k = kinds(&r);
        assert!(k.contains(&LintKind::TinyFont));
        assert!(k.contains(&LintKind::LowContrastColor));
        assert!(contrast_vs_white_x100(0x000000) > 2000);
        assert!(contrast_vs_white_x100(0xffffff) <= 101);
    }

    #[test]
    fn empty_and_untitled_document() {
        let mut d = Document::new("Untitled");
        d.blocks = vec![para("")];
        let r = lint_writer(&d, &LintPolicy::default()).unwrap();
        let k = kinds(&r);
        assert!(k.contains(&LintKind::DefaultTitle));
        assert!(k.contains(&LintKind::EmptyDocument));
        assert!(r.errors >= 1);
    }

    #[test]
    fn sheets_default_empty_and_formula_errors() {
        let mut sheet = Sheet::new("Sheet1");
        sheet.set(crate::sheet::CellAddr::new(0, 0), "=1/0");
        let empty = Sheet::new("Data");
        let r = lint_sheets(&[sheet, empty], &LintPolicy::default()).unwrap();
        let k = kinds(&r);
        assert!(k.contains(&LintKind::DefaultSheetName));
        assert!(k.contains(&LintKind::EmptySheet));
        assert!(k.contains(&LintKind::FormulaErrorCell), "{:?}", r.findings);
    }

    #[test]
    fn deck_findings() {
        let mut deck = Deck::new("Untitled deck");
        deck.slides = vec![crate::slides::Slide::new(crate::slides::Layout::Blank)];
        let r = lint_deck(&deck, &LintPolicy::default()).unwrap();
        let k = kinds(&r);
        assert!(k.contains(&LintKind::MissingTitle));
        assert!(k.contains(&LintKind::EmptySlide));
    }

    #[test]
    fn policy_codec_round_trip_and_refusals() {
        let p = LintPolicy {
            max_slide_words: 50,
            ..LintPolicy::default()
        };
        assert_eq!(LintPolicy::from_text(&p.to_text()).unwrap(), p);
        assert!(LintPolicy::from_text("nope=1").is_err());
        assert!(LintPolicy::from_text("max_slide_words=50\nmax_slide_words=51").is_err());
        assert!(LintPolicy::from_text("max_slide_words=1").is_err());
    }

    #[test]
    fn merge_and_score_math() {
        let d = doc(vec![para("TODO x")]);
        let r = lint_all(&d, &[], &Deck::new("Deck"), &LintPolicy::default()).unwrap();
        assert!(r.warnings >= 1);
        assert!(r.score_permille < 1000);
        assert!(r.summary().contains("lint score"));
    }
}
