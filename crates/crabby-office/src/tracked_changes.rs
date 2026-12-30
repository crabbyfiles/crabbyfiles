//! Tracked changes + redline (Leap-35): the shared model
//! behind the Writer Review tracked-changes panel, the
//! `--tracked-changes` CLI and the
//! `writer_tracked_changes_preview` /
//! `writer_tracked_changes_apply` agent verbs.
//!
//! [`crate::compare`] answers "what changed between these
//! drafts?"; this module turns that answer into a reviewable
//! redline: pending insert / delete / replace / format
//! changes with authors, accepted or rejected one by one,
//! all at once, or by author. Resolving a change twice, an
//! unknown id, or an author with nothing pending refuses —
//! never a silent no-op presented as done. The final block
//! list is derived from the stored base blocks plus the
//! accepted set, so rejecting everything reproduces the
//! original exactly. Title and author are recorded labels
//! and refuse credential/format-spoof spellings; document
//! body text is content and is not label-scanned.
//! Persistence is a strict atomic
//! owner-only (0600) sidecar; symlink / corrupt / oversized
//! files are refused and bounds refuse rather than clamp.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

pub const TRACKED_FILE: &str = "tracked-changes.txt";
pub const MAX_TRACKED_BYTES: usize = 512 * 1024;
pub const MAX_CHANGES: usize = 500;
pub const MAX_BLOCKS: usize = 500;
pub const MAX_TEXT_CHARS: usize = 2_000;
pub const MAX_AUTHOR_CHARS: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrackedKind {
    Insert,
    Delete,
    Replace,
    Format,
}

impl TrackedKind {
    pub fn token(&self) -> &'static str {
        match self {
            TrackedKind::Insert => "insert",
            TrackedKind::Delete => "delete",
            TrackedKind::Replace => "replace",
            TrackedKind::Format => "format",
        }
    }
    pub fn parse(text: &str) -> Result<TrackedKind, String> {
        match text {
            "insert" => Ok(TrackedKind::Insert),
            "delete" => Ok(TrackedKind::Delete),
            "replace" => Ok(TrackedKind::Replace),
            "format" => Ok(TrackedKind::Format),
            other => Err(format!(
                "unknown tracked-change kind {other:?} (insert|delete|replace|format)"
            )),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChangeState {
    Pending,
    Accepted,
    Rejected,
}

impl ChangeState {
    pub fn token(&self) -> &'static str {
        match self {
            ChangeState::Pending => "pending",
            ChangeState::Accepted => "accepted",
            ChangeState::Rejected => "rejected",
        }
    }
    pub fn parse(text: &str) -> Result<ChangeState, String> {
        match text {
            "pending" => Ok(ChangeState::Pending),
            "accepted" => Ok(ChangeState::Accepted),
            "rejected" => Ok(ChangeState::Rejected),
            other => Err(format!("unknown change state {other:?}")),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrackedChange {
    pub id: String,
    pub author: String,
    pub kind: TrackedKind,
    /// Base-block index the change anchors to. Inserts go
    /// before this block (`base.len()` appends at the end).
    pub block: usize,
    pub before: String,
    pub after: String,
    pub note: String,
    pub state: ChangeState,
    pub created_unix: u64,
}

fn valid_text(text: &str, what: &str, allow_empty: bool) -> Result<(), String> {
    if !allow_empty && text.trim().is_empty() {
        return Err(format!("tracked change {what} is empty"));
    }
    if text.chars().count() > MAX_TEXT_CHARS {
        return Err(format!(
            "tracked change {what} over {MAX_TEXT_CHARS} chars; refusing"
        ));
    }
    if text.chars().any(|c| c.is_control() && c != '\n') {
        return Err(format!("tracked change {what} holds control characters"));
    }
    Ok(())
}

fn is_format_char(c: char) -> bool {
    foundation::text::is_format_char(c)
}

// Credential scan on a normalized copy: fullwidth ASCII
// folded, percent-escapes decoded once, lowercased,
// whitespace/control removed, backslashes folded to
// slashes, so spaced, fullwidth, encoded, or
// backslash-spelled secrets cannot slip into a recorded
// label past the plain patterns. Bare "bearer" is not a
// marker: it is ordinary finance/policy wording in a
// title or subject; header-shaped "authorization:" is.
fn credential_scan(text: &str) -> bool {
    let folded: Vec<char> = text
        .chars()
        .map(|c| {
            let u = c as u32;
            if (0xff01..=0xff5e).contains(&u) {
                char::from_u32(u - 0xfee0).unwrap_or(c)
            } else {
                c
            }
        })
        .collect();
    let mut lower = String::new();
    let mut i = 0;
    while i < folded.len() {
        let decoded = if folded[i] == '%' && i + 2 < folded.len() {
            let hex: String = folded[i + 1..i + 3].iter().collect();
            u8::from_str_radix(&hex, 16)
                .ok()
                .filter(|b| *b < 0x80)
                .map(|b| b as char)
        } else {
            None
        };
        match decoded {
            Some(c) => {
                lower.push(c);
                i += 3;
            }
            None => {
                lower.push(folded[i]);
                i += 1;
            }
        }
    }
    let lower: String = lower
        .to_ascii_lowercase()
        .chars()
        .filter(|c| !c.is_whitespace() && !c.is_control())
        .map(|c| if c == '\\' { '/' } else { c })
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
        "access_key=",
        "access_key:",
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
            return true;
        }
    }
    // URL credentials in any authority, with or without a
    // scheme (protocol-relative and nested redirect targets
    // included): an authority carrying '@' before the path,
    // query, or fragment. '@' in a path stays legitimate.
    for (pos, _) in lower.match_indices("//") {
        let authority = lower[pos + 2..].split(['/', '?', '#']).next().unwrap_or("");
        if authority.contains('@') {
            return true;
        }
    }
    false
}

/// Title and author are recorded labels (unlike document
/// body text, which stays content): no padding, no
/// control/format characters, no credential material.
fn valid_label(text: &str, what: &str, max: usize) -> Result<(), String> {
    if text.trim().is_empty() || text.trim() != text {
        return Err(format!("tracked change {what} is empty or padded"));
    }
    if text.chars().count() > max {
        return Err(format!("tracked change {what} over {max} chars; refusing"));
    }
    if text
        .chars()
        .any(|c| c.is_control() || is_format_char(c) || (c.is_whitespace() && c != ' '))
    {
        return Err(format!(
            "tracked change {what} holds control or format characters"
        ));
    }
    if credential_scan(text) {
        return Err(format!(
            "tracked change {what} carries credential-shaped material; refusing to store secrets"
        ));
    }
    Ok(())
}

fn valid_author(author: &str) -> Result<(), String> {
    valid_label(author, "author", MAX_AUTHOR_CHARS)
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TrackedChanges {
    pub title: String,
    /// Original blocks the changes anchor to.
    pub base: Vec<String>,
    pub changes: Vec<TrackedChange>,
}

impl TrackedChanges {
    pub fn validate(&self) -> Result<(), String> {
        valid_label(&self.title, "title", MAX_TEXT_CHARS)?;
        if self.base.len() > MAX_BLOCKS {
            return Err(format!(
                "tracked changes base has {} blocks; {MAX_BLOCKS} max, refusing",
                self.base.len()
            ));
        }
        for block in &self.base {
            valid_text(block, "base block", true)?;
        }
        if self.changes.len() > MAX_CHANGES {
            return Err(format!(
                "tracked changes already hold {MAX_CHANGES} changes; refusing"
            ));
        }
        let mut pending_structural_blocks: HashSet<usize> = HashSet::new();
        for (i, change) in self.changes.iter().enumerate() {
            if change.id != format!("chg-{}", i + 1) {
                return Err(format!(
                    "tracked-change id {:?} out of sequence; refusing",
                    change.id
                ));
            }
            valid_author(&change.author)?;
            valid_text(&change.before, "before text", true)?;
            valid_text(&change.after, "after text", true)?;
            valid_text(&change.note, "note", true)?;
            match change.kind {
                TrackedKind::Insert => {
                    if !change.before.is_empty() || change.after.trim().is_empty() {
                        return Err("insert change needs empty before and non-empty after".into());
                    }
                    if change.block > self.base.len() {
                        return Err(format!(
                            "insert anchor block {} past base end {}; refusing",
                            change.block,
                            self.base.len()
                        ));
                    }
                }
                TrackedKind::Delete | TrackedKind::Replace | TrackedKind::Format => {
                    if change.block >= self.base.len() {
                        return Err(format!(
                            "{} anchor block {} outside base of {}; refusing",
                            change.kind.token(),
                            change.block,
                            self.base.len()
                        ));
                    }
                    if change.before != self.base[change.block] {
                        return Err(format!(
                            "{} before text does not match base block {}; refusing",
                            change.kind.token(),
                            change.block
                        ));
                    }
                    match change.kind {
                        TrackedKind::Delete if !change.after.is_empty() => {
                            return Err("delete change needs empty after text".into());
                        }
                        TrackedKind::Replace
                            if change.after.trim().is_empty() || change.after == change.before =>
                        {
                            return Err(
                                "replace change needs different non-empty after text".into()
                            );
                        }
                        TrackedKind::Format
                            if change.after != change.before || change.note.trim().is_empty() =>
                        {
                            return Err(
                                "format change keeps the text and needs a note naming the formatting"
                                    .into(),
                            );
                        }
                        _ => {}
                    }
                    if change.state == ChangeState::Pending
                        && !pending_structural_blocks.insert(change.block)
                    {
                        return Err(format!(
                            "base block {} already has a pending structural change; refusing",
                            change.block
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    pub fn new(title: &str, base: Vec<String>) -> Result<TrackedChanges, String> {
        valid_label(title, "title", MAX_TEXT_CHARS)?;
        if base.len() > MAX_BLOCKS {
            return Err(format!(
                "tracked changes base has {} blocks; {MAX_BLOCKS} max, refusing",
                base.len()
            ));
        }
        for block in &base {
            valid_text(block, "base block", true)?;
        }
        Ok(TrackedChanges {
            title: title.to_string(),
            base,
            changes: Vec::new(),
        })
    }

    /// Redline two drafts: LCS-align base vs revised blocks;
    /// removed+added neighbours pair as one replace, the
    /// rest become deletes / inserts by `author`, all
    /// pending. Identical drafts yield zero changes.
    pub fn redline(
        title: &str,
        author: &str,
        base: Vec<String>,
        revised: &[String],
        now: u64,
    ) -> Result<TrackedChanges, String> {
        valid_author(author)?;
        if revised.len() > MAX_BLOCKS {
            return Err(format!(
                "revised draft has {} blocks; {MAX_BLOCKS} max, refusing",
                revised.len()
            ));
        }
        for block in revised {
            valid_text(block, "revised block", true)?;
        }
        let mut doc = TrackedChanges::new(title, base)?;
        // LCS lengths (bounded: 500x500).
        let (n, m) = (doc.base.len(), revised.len());
        let mut lcs = vec![vec![0usize; m + 1]; n + 1];
        for i in (0..n).rev() {
            for j in (0..m).rev() {
                lcs[i][j] = if doc.base[i] == revised[j] {
                    lcs[i + 1][j + 1] + 1
                } else {
                    lcs[i + 1][j].max(lcs[i][j + 1])
                };
            }
        }
        // Walk: collect (delete, insert) runs between matches.
        let (mut i, mut j) = (0usize, 0usize);
        while i < n || j < m {
            if i < n && j < m && doc.base[i] == revised[j] {
                i += 1;
                j += 1;
                continue;
            }
            let anchor = i;
            let mut removed: Vec<usize> = Vec::new();
            let mut added: Vec<String> = Vec::new();
            while i < n || j < m {
                if i < n && j < m && doc.base[i] == revised[j] {
                    break;
                }
                if j < m && (i == n || lcs[i][j + 1] >= lcs[i + 1][j]) {
                    added.push(revised[j].clone());
                    j += 1;
                } else if i < n {
                    removed.push(i);
                    i += 1;
                } else {
                    break;
                }
            }
            let pairs = removed.len().min(added.len());
            for k in 0..pairs {
                let at = removed[k];
                doc.push_change(
                    author,
                    TrackedKind::Replace,
                    at,
                    doc.base[at].clone(),
                    added[k].clone(),
                    "",
                    now,
                )?;
            }
            for &at in &removed[pairs..] {
                doc.push_change(
                    author,
                    TrackedKind::Delete,
                    at,
                    doc.base[at].clone(),
                    String::new(),
                    "",
                    now,
                )?;
            }
            for text in &added[pairs..] {
                doc.push_change(
                    author,
                    TrackedKind::Insert,
                    anchor + pairs,
                    String::new(),
                    text.clone(),
                    "",
                    now,
                )?;
            }
        }
        Ok(doc)
    }

    pub fn push_change(
        &mut self,
        author: &str,
        kind: TrackedKind,
        block: usize,
        before: String,
        after: String,
        note: &str,
        now: u64,
    ) -> Result<String, String> {
        let mut candidate = self.clone();
        let out = candidate.push_change_candidate(author, kind, block, before, after, note, now)?;
        candidate.validate()?;
        *self = candidate;
        Ok(out)
    }

    fn push_change_candidate(
        &mut self,
        author: &str,
        kind: TrackedKind,
        block: usize,
        before: String,
        after: String,
        note: &str,
        now: u64,
    ) -> Result<String, String> {
        valid_author(author)?;
        valid_text(&before, "before text", true)?;
        valid_text(&after, "after text", true)?;
        valid_text(note, "note", true)?;
        if self.changes.len() >= MAX_CHANGES {
            return Err(format!(
                "tracked changes already hold {MAX_CHANGES} changes; refusing"
            ));
        }
        match kind {
            TrackedKind::Insert => {
                if !before.is_empty() || after.trim().is_empty() {
                    return Err("insert change needs empty before and non-empty after".into());
                }
                if block > self.base.len() {
                    return Err(format!(
                        "insert anchor block {block} past base end {}; refusing",
                        self.base.len()
                    ));
                }
            }
            TrackedKind::Delete | TrackedKind::Replace | TrackedKind::Format => {
                if block >= self.base.len() {
                    return Err(format!(
                        "{} anchor block {block} outside base of {}; refusing",
                        kind.token(),
                        self.base.len()
                    ));
                }
                if before != self.base[block] {
                    return Err(format!(
                        "{} before text does not match base block {block}; refusing",
                        kind.token()
                    ));
                }
                match kind {
                    TrackedKind::Delete if !after.is_empty() => {
                        return Err("delete change needs empty after text".into());
                    }
                    TrackedKind::Replace if after.trim().is_empty() || after == before => {
                        return Err("replace change needs different non-empty after text".into());
                    }
                    TrackedKind::Format if after != before || note.trim().is_empty() => {
                        return Err(
                            "format change keeps the text and needs a note naming the formatting"
                                .into(),
                        );
                    }
                    _ => {}
                }
            }
        }
        // One pending structural change per base block, so
        // the final text is never ambiguous.
        if kind != TrackedKind::Insert
            && self.changes.iter().any(|c| {
                c.state == ChangeState::Pending && c.kind != TrackedKind::Insert && c.block == block
            })
        {
            return Err(format!(
                "base block {block} already has a pending structural change; refusing"
            ));
        }
        let id = format!("chg-{}", self.changes.len() + 1);
        self.changes.push(TrackedChange {
            id: id.clone(),
            author: author.to_string(),
            kind,
            block,
            before,
            after,
            note: note.to_string(),
            state: ChangeState::Pending,
            created_unix: now,
        });
        Ok(id)
    }

    pub fn pending_count(&self) -> usize {
        self.changes
            .iter()
            .filter(|c| c.state == ChangeState::Pending)
            .count()
    }

    pub fn authors(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        let mut seen: HashSet<&str> = HashSet::new();
        for change in &self.changes {
            if seen.insert(change.author.as_str()) {
                out.push(change.author.clone());
            }
        }
        out
    }

    /// Accept/reject one change. Already-resolved or unknown
    /// ids refuse; the state is never silently re-decided.
    pub fn resolve(&mut self, id: &str, accept: bool) -> Result<String, String> {
        let mut candidate = self.clone();
        let out = candidate.resolve_candidate(id, accept)?;
        candidate.validate()?;
        *self = candidate;
        Ok(out)
    }

    fn resolve_candidate(&mut self, id: &str, accept: bool) -> Result<String, String> {
        let change = self
            .changes
            .iter_mut()
            .find(|c| c.id == id)
            .ok_or_else(|| format!("no tracked change {id:?}"))?;
        if change.state != ChangeState::Pending {
            return Err(format!(
                "tracked change {id} is already {}; refusing to re-decide",
                change.state.token()
            ));
        }
        change.state = if accept {
            ChangeState::Accepted
        } else {
            ChangeState::Rejected
        };
        Ok(format!(
            "{} {} by {} {}",
            change.id,
            change.kind.token(),
            change.author,
            change.state.token()
        ))
    }

    /// Accept/reject every pending change (optionally only
    /// one author's). Nothing pending in scope refuses.
    pub fn resolve_scope(&mut self, author: Option<&str>, accept: bool) -> Result<usize, String> {
        let mut candidate = self.clone();
        let out = candidate.resolve_scope_candidate(author, accept)?;
        candidate.validate()?;
        *self = candidate;
        Ok(out)
    }

    fn resolve_scope_candidate(
        &mut self,
        author: Option<&str>,
        accept: bool,
    ) -> Result<usize, String> {
        if let Some(author) = author {
            valid_author(author)?;
        }
        let mut count = 0usize;
        for change in &mut self.changes {
            if change.state == ChangeState::Pending
                && author.map(|a| a == change.author).unwrap_or(true)
            {
                change.state = if accept {
                    ChangeState::Accepted
                } else {
                    ChangeState::Rejected
                };
                count += 1;
            }
        }
        if count == 0 {
            return Err(match author {
                Some(author) => format!("no pending tracked changes by {author:?}; refusing"),
                None => "no pending tracked changes; refusing".into(),
            });
        }
        Ok(count)
    }

    /// Final blocks: base with accepted changes applied;
    /// pending and rejected changes keep the original text.
    pub fn final_blocks(&self) -> Vec<String> {
        // Index accepted changes by block once instead of
        // rescanning every change per base block. Insert
        // order within a block and the first structural
        // change per block are exactly as before.
        let mut inserts: HashMap<usize, Vec<&TrackedChange>> = HashMap::new();
        let mut structural: HashMap<usize, &TrackedChange> = HashMap::new();
        for change in &self.changes {
            if change.state != ChangeState::Accepted {
                continue;
            }
            if change.kind == TrackedKind::Insert {
                inserts.entry(change.block).or_default().push(change);
            } else {
                structural.entry(change.block).or_insert(change);
            }
        }
        let mut out: Vec<String> = Vec::new();
        for (index, block) in self.base.iter().enumerate() {
            if let Some(block_inserts) = inserts.get(&index) {
                out.extend(block_inserts.iter().map(|c| c.after.clone()));
            }
            match structural.get(&index) {
                Some(change) if change.kind == TrackedKind::Delete => {}
                Some(change) => out.push(change.after.clone()),
                None => out.push(block.clone()),
            }
        }
        if let Some(tail_inserts) = inserts.get(&self.base.len()) {
            out.extend(tail_inserts.iter().map(|c| c.after.clone()));
        }
        out
    }

    pub fn summary(&self) -> String {
        let accepted = self
            .changes
            .iter()
            .filter(|c| c.state == ChangeState::Accepted)
            .count();
        let rejected = self
            .changes
            .iter()
            .filter(|c| c.state == ChangeState::Rejected)
            .count();
        format!(
            "tracked changes for {:?}: {} pending, {} accepted, {} rejected, authors {}",
            self.title,
            self.pending_count(),
            accepted,
            rejected,
            self.authors().join(", ")
        )
    }

    /// Lines shared by GUI / CLI / agent.
    pub fn lines(&self, max: usize) -> Vec<String> {
        let mut lines = vec![self.summary()];
        for change in self.changes.iter().take(max) {
            let detail = match change.kind {
                TrackedKind::Insert => format!("insert {:?}", change.after),
                TrackedKind::Delete => format!("delete {:?}", change.before),
                TrackedKind::Replace => {
                    format!("replace {:?} with {:?}", change.before, change.after)
                }
                TrackedKind::Format => format!("format {:?}: {}", change.before, change.note),
            };
            lines.push(format!(
                "{} [{}] block {} by {}: {}",
                change.id,
                change.state.token(),
                change.block,
                change.author,
                detail
            ));
        }
        if self.changes.len() > max {
            lines.push(format!(
                "... and {} more change(s)",
                self.changes.len() - max
            ));
        }
        lines.push(
            "Pending changes keep the original text until accepted; nothing is applied silently."
                .into(),
        );
        lines
    }

    /// Labelled demo fixture (in-memory only; callers refuse
    /// to persist it).
    pub fn demo() -> TrackedChanges {
        let base = vec![
            "Quarterly report".to_string(),
            "Revenue grew this quarter.".to_string(),
            "Costs stayed flat.".to_string(),
            "Outlook is stable.".to_string(),
        ];
        let revised = vec![
            "Quarterly report".to_string(),
            "Revenue grew 12 percent this quarter.".to_string(),
            "Costs stayed flat.".to_string(),
            "Hiring resumes in spring.".to_string(),
            "Outlook is stable.".to_string(),
        ];
        let mut doc =
            TrackedChanges::redline("Quarterly report", "Ada", base, &revised, 1_700_000_000)
                .expect("demo redline is valid");
        let _ = doc.push_change(
            "Bo",
            TrackedKind::Format,
            0,
            "Quarterly report".into(),
            "Quarterly report".into(),
            "Heading 1, larger",
            1_700_000_100,
        );
        doc
    }

    pub fn encode(&self) -> String {
        let mut out = format!(
            "crabby-office-tracked-changes v1\ntitle: {}\n",
            esc(&self.title)
        );
        for block in &self.base {
            out.push_str(&format!("base: {}\n", esc(block)));
        }
        for c in &self.changes {
            out.push_str(&format!(
                "change: {}|{}|{}|{}|{}|{}|{}|{}|{}\n",
                esc(&c.id),
                esc(&c.author),
                c.kind.token(),
                c.block,
                esc(&c.before),
                esc(&c.after),
                esc(&c.note),
                c.state.token(),
                c.created_unix
            ));
        }
        out
    }

    pub fn decode(text: &str) -> Result<TrackedChanges, String> {
        // Refuse oversized input by name before scanning:
        // the file loader caps reads at the same bound,
        // and a direct decode of unbounded text must not
        // build (or quadratically re-scan) a huge book
        // only to refuse it in validate().
        if text.len() > MAX_TRACKED_BYTES {
            return Err("tracked-changes file is too large".into());
        }
        let mut lines = text.lines();
        if lines.next() != Some("crabby-office-tracked-changes v1") {
            return Err("tracked-changes file has an unknown header".into());
        }
        let title = lines
            .next()
            .and_then(|l| l.strip_prefix("title: "))
            .ok_or("tracked-changes file has no title record")?;
        let mut base: Vec<String> = Vec::new();
        let mut raw_changes: Vec<String> = Vec::new();
        for line in lines {
            if let Some(block) = line.strip_prefix("base: ") {
                if !raw_changes.is_empty() {
                    return Err("tracked-changes base record after changes".into());
                }
                base.push(unesc(block)?);
            } else if let Some(change) = line.strip_prefix("change: ") {
                raw_changes.push(change.to_string());
            } else {
                return Err(format!(
                    "tracked-changes file has an unknown record {line:?}"
                ));
            }
        }
        let mut doc = TrackedChanges::new(&unesc(title)?, base)?;
        for raw in &raw_changes {
            let parts: Vec<&str> = raw.split('|').collect();
            if parts.len() != 9 {
                return Err(format!("tracked-change record {raw:?} is malformed"));
            }
            // Re-validate through push_change, then restore
            // the recorded id/state (ids must stay sequential).
            let expected = format!("chg-{}", doc.changes.len() + 1);
            if unesc(parts[0])? != expected {
                return Err(format!("tracked-change id out of sequence in {raw:?}"));
            }
            doc.push_change(
                &unesc(parts[1])?,
                TrackedKind::parse(parts[2])?,
                parts[3]
                    .parse()
                    .map_err(|_| format!("tracked-change record {raw:?} has a bad block"))?,
                unesc(parts[4])?,
                unesc(parts[5])?,
                &unesc(parts[6])?,
                parts[8]
                    .parse()
                    .map_err(|_| format!("tracked-change record {raw:?} has a bad time"))?,
            )?;
            let state = ChangeState::parse(parts[7])?;
            if let Some(last) = doc.changes.last_mut() {
                last.state = state;
            }
        }
        doc.validate()?;
        Ok(doc)
    }
}

fn esc(text: &str) -> String {
    foundation::text::escape_pipe_field(text)
}

fn unesc(text: &str) -> Result<String, String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err("bad escape at end of tracked-changes file".into());
            }
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3])
                .map_err(|_| "bad escape in tracked-changes file".to_string())?;
            out.push(
                u8::from_str_radix(hex, 16)
                    .map_err(|_| format!("bad escape %{hex} in tracked-changes file"))?,
            );
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| "tracked-changes file is not UTF-8".to_string())
}

pub fn tracked_path(dir: &Path) -> PathBuf {
    dir.join(TRACKED_FILE)
}

pub fn load_tracked(dir: &Path) -> Result<Option<TrackedChanges>, String> {
    let path = tracked_path(dir);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "tracked changes {} is not a regular non-symlink file; refusing",
            path.display()
        ));
    }
    let file = crate::open_regular_no_follow(&path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take(MAX_TRACKED_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if buf.len() > MAX_TRACKED_BYTES {
        return Err(format!(
            "tracked-changes file {} is too large",
            path.display()
        ));
    }
    let text = String::from_utf8(buf)
        .map_err(|_| format!("tracked-changes file {} is not UTF-8", path.display()))?;
    TrackedChanges::decode(&text).map(Some)
}

pub fn save_tracked(dir: &Path, doc: &TrackedChanges) -> Result<PathBuf, String> {
    doc.validate()?;
    // Encode and size-check before touching disk: a
    // cap-legal book can encode past the load cap
    // (escape expansion / multibyte text), and saving it
    // would brick the sidecar -- load would refuse the
    // file save just wrote.
    let encoded = doc.encode();
    if encoded.len() > MAX_TRACKED_BYTES {
        return Err(format!(
            "encoded book is {} bytes, over the {MAX_TRACKED_BYTES}-byte file cap; refusing to save a file load would refuse",
            encoded.len()
        ));
    }
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let path = tracked_path(dir);
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "tracked changes {} is not a regular non-symlink file; refusing to overwrite",
                path.display()
            ));
        }
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static SAVE_COUNTER: AtomicU64 = AtomicU64::new(0);
    let tmp = dir.join(format!(
        ".tracked-changes.tmp-{}-{}",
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
        let err = TrackedChanges::decode(&"x".repeat(MAX_TRACKED_BYTES + 1)).unwrap_err();
        assert!(err.contains("too large"), "{err}");
    }

    use super::*;

    fn doc() -> TrackedChanges {
        TrackedChanges::demo()
    }

    #[test]
    fn redline_pairs_replace_and_insert() {
        let d = doc();
        // replace revenue, insert hiring, format title.
        assert_eq!(d.changes.len(), 3);
        assert_eq!(d.pending_count(), 3);
        assert_eq!(d.authors(), vec!["Ada".to_string(), "Bo".to_string()]);
        assert!(d.lines(10).join("\n").contains("replace"));
        let same =
            TrackedChanges::redline("T", "Ada", vec!["a".into()], &["a".to_string()], 1).unwrap();
        assert_eq!(same.changes.len(), 0);
    }

    #[test]
    fn accept_reject_one_all_and_by_author() {
        let mut d = doc();
        d.resolve("chg-1", true).unwrap();
        assert!(d.resolve("chg-1", false).is_err(), "re-decide refuses");
        assert!(d.resolve("chg-99", true).is_err());
        assert_eq!(d.resolve_scope(Some("Bo"), false).unwrap(), 1);
        assert!(d.resolve_scope(Some("Bo"), true).is_err(), "none pending");
        assert_eq!(d.resolve_scope(None, true).unwrap(), 1);
        assert!(d.resolve_scope(None, true).is_err());
        let final_blocks = d.final_blocks();
        assert!(final_blocks.iter().any(|b| b.contains("12 percent")));
        assert!(final_blocks.iter().any(|b| b.contains("Hiring")));
    }

    #[test]
    fn rejecting_everything_reproduces_base() {
        let mut d = doc();
        let base = d.base.clone();
        d.resolve_scope(None, false).unwrap();
        assert_eq!(d.final_blocks(), base);
        // Pending also keeps the original.
        assert_eq!(doc().final_blocks(), base);
    }

    #[test]
    fn invalid_changes_refuse() {
        let mut d = TrackedChanges::new("T", vec!["a".into()]).unwrap();
        assert!(d
            .push_change("Ada", TrackedKind::Insert, 5, "".into(), "x".into(), "", 1)
            .is_err());
        assert!(d
            .push_change(
                "Ada",
                TrackedKind::Delete,
                0,
                "wrong".into(),
                "".into(),
                "",
                1
            )
            .is_err());
        assert!(d
            .push_change(
                "Ada",
                TrackedKind::Replace,
                0,
                "a".into(),
                "a".into(),
                "",
                1
            )
            .is_err());
        assert!(d
            .push_change("", TrackedKind::Delete, 0, "a".into(), "".into(), "", 1)
            .is_err());
        d.push_change("Ada", TrackedKind::Delete, 0, "a".into(), "".into(), "", 1)
            .unwrap();
        assert!(d
            .push_change("Bo", TrackedKind::Replace, 0, "a".into(), "b".into(), "", 1)
            .is_err());
        assert!(TrackedKind::parse("move").is_err());
    }

    #[test]
    fn encode_decode_round_trip_and_corrupt_refused() {
        let mut d = doc();
        d.resolve("chg-2", true).unwrap();
        assert_eq!(TrackedChanges::decode(&d.encode()).unwrap(), d);
        assert!(TrackedChanges::decode("nope\n").is_err());
        assert!(TrackedChanges::decode(&format!("{}junk\n", d.encode())).is_err());
    }

    #[test]
    fn persistence_strict_0600_and_symlink_refused() {
        let dir =
            std::env::temp_dir().join(format!("crabby-office-tracked-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(load_tracked(&dir).unwrap(), None);
        save_tracked(&dir, &doc()).unwrap();
        assert_eq!(load_tracked(&dir).unwrap(), Some(doc()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(tracked_path(&dir))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
            let target = dir.join("elsewhere.txt");
            fs::write(&target, doc().encode()).unwrap();
            fs::remove_file(tracked_path(&dir)).unwrap();
            std::os::unix::fs::symlink(&target, tracked_path(&dir)).unwrap();
            assert!(load_tracked(&dir).is_err());
            assert!(save_tracked(&dir, &doc()).is_err());
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn seed_invalid_book_refuses_mutation_and_save_unchanged() {
        let mut doc = TrackedChanges::demo();
        let mut rogue = doc.changes[0].clone();
        rogue.id = "chg-99".into();
        rogue.before = "not the base block".into();
        doc.changes.push(rogue);
        let snapshot = doc.clone();
        assert!(doc.resolve("chg-1", true).is_err());
        assert_eq!(doc, snapshot);
        assert!(doc.resolve_scope(None, true).is_err());
        assert_eq!(doc, snapshot);
        let dir =
            std::env::temp_dir().join(format!("crabby-office-tracked-seed-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        assert!(save_tracked(&dir, &doc).is_err());
        assert!(!tracked_path(&dir).exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn seed_credential_and_format_labels_refuse_mutation_and_save() {
        // Title and author are recorded labels: spaced /
        // fullwidth / percent-encoded credential spellings,
        // URL credentials, and invisible format chars must
        // refuse whole-book validation (the hardening the
        // other manager books already carry), and a refused
        // mutation must leave the book unchanged. Document
        // body text is content, not a label, and stays
        // recordable.
        let bad_authors = [
            "token = abc",
            "password: hunter2",
            "\u{ff54}\u{ff4f}\u{ff4b}\u{ff45}\u{ff4e}\u{ff1d}abc",
            "//user:pass@example.invalid",
            "Ada\u{202e}Lovelace",
            "Ada\u{200b} Lovelace",
        ];
        for bad in bad_authors {
            let mut doc = TrackedChanges::demo();
            let snapshot = doc.clone();
            assert!(
                doc.push_change(bad, TrackedKind::Insert, 0, "".into(), "x".into(), "", 1)
                    .is_err(),
                "push_change author {bad:?} must refuse"
            );
            assert_eq!(doc, snapshot, "refused push must not stick");
            assert!(
                TrackedChanges::redline("T", bad, vec!["a".into()], &["b".to_string()], 1).is_err(),
                "redline author {bad:?} must refuse"
            );
            let mut doc = TrackedChanges::demo();
            doc.changes[0].author = bad.into();
            assert!(doc.validate().is_err(), "author {bad:?} must refuse");
            assert!(
                TrackedChanges::decode(&doc.encode()).is_err(),
                "decode author {bad:?} must refuse"
            );
            let dir = std::env::temp_dir()
                .join(format!("crabby-office-tracked-cred-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            assert!(save_tracked(&dir, &doc).is_err());
            assert!(!tracked_path(&dir).exists());
            let _ = fs::remove_dir_all(&dir);
        }
        for bad in ["Report\u{202e}2026", "token%3Dabc", " Report"] {
            assert!(
                TrackedChanges::new(bad, vec!["a".into()]).is_err(),
                "title {bad:?} must refuse"
            );
            let mut doc = TrackedChanges::demo();
            doc.title = bad.into();
            assert!(doc.validate().is_err(), "title {bad:?} must refuse");
            assert!(TrackedChanges::decode(&doc.encode()).is_err());
        }
        // Body content and honest labels stay recordable.
        let mut doc = TrackedChanges::new(
            "Bearer bonds review",
            vec!["The password: policy rotates quarterly.\u{200d}".into()],
        )
        .unwrap();
        doc.push_change(
            "Ada Lovelace",
            TrackedKind::Insert,
            1,
            "".into(),
            "See token policy, section 2.".into(),
            "",
            1,
        )
        .unwrap();
        doc.validate().unwrap();
        assert_eq!(TrackedChanges::decode(&doc.encode()).unwrap(), doc);
    }
}

#[cfg(test)]
mod lane3_pinning_tests {
    use super::*;

    fn change(
        id: usize,
        author: &str,
        kind: TrackedKind,
        block: usize,
        before: &str,
        after: &str,
        state: ChangeState,
    ) -> TrackedChange {
        TrackedChange {
            id: format!("chg-{id}"),
            author: author.to_string(),
            kind,
            block,
            before: before.to_string(),
            after: after.to_string(),
            note: String::new(),
            state,
            created_unix: 0,
        }
    }

    #[test]
    fn final_blocks_and_authors_order_unchanged() {
        let doc = TrackedChanges {
            title: "t".to_string(),
            base: vec!["one".into(), "two".into(), "three".into()],
            changes: vec![
                change(
                    1,
                    "Bo",
                    TrackedKind::Insert,
                    1,
                    "",
                    "ins-a",
                    ChangeState::Accepted,
                ),
                change(
                    2,
                    "Ada",
                    TrackedKind::Replace,
                    1,
                    "two",
                    "TWO",
                    ChangeState::Accepted,
                ),
                change(
                    3,
                    "Bo",
                    TrackedKind::Insert,
                    1,
                    "",
                    "ins-b",
                    ChangeState::Accepted,
                ),
                change(
                    4,
                    "Cy",
                    TrackedKind::Delete,
                    2,
                    "three",
                    "",
                    ChangeState::Accepted,
                ),
                change(
                    5,
                    "Ada",
                    TrackedKind::Insert,
                    3,
                    "",
                    "tail",
                    ChangeState::Accepted,
                ),
                change(
                    6,
                    "Dee",
                    TrackedKind::Insert,
                    0,
                    "",
                    "pending",
                    ChangeState::Pending,
                ),
                // Second accepted structural change on block 1
                // must not displace the first.
                change(
                    7,
                    "Bo",
                    TrackedKind::Replace,
                    1,
                    "two",
                    "dos",
                    ChangeState::Accepted,
                ),
            ],
        };
        assert_eq!(
            doc.final_blocks(),
            vec!["one", "ins-a", "ins-b", "TWO", "tail"]
        );
        assert_eq!(doc.authors(), vec!["Bo", "Ada", "Cy", "Dee"]);
    }

    #[test]
    fn chief2211_save_refuses_book_load_would_refuse() {
        // 300 base blocks x 2,000 chars is cap-legal but
        // encodes past the 512KiB load cap.
        let mut doc = TrackedChanges::demo();
        doc.base = (0..300).map(|_| "x".repeat(2_000)).collect();
        doc.changes = Vec::new();
        assert!(doc.validate().is_ok());
        assert!(doc.encode().len() > MAX_TRACKED_BYTES);
        let dir = std::env::temp_dir().join(format!(
            "crabby-office-tracked-chief2211-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let err = save_tracked(&dir, &doc).unwrap_err();
        assert!(err.contains("refusing to save"), "{err}");
        assert!(!tracked_path(&dir).exists());
        let _ = fs::remove_dir_all(&dir);
    }
}
