//! Batch rename: pattern placeholders plus plain find/replace.
//!
//! Pattern placeholders:
//! - `{name}` original stem, `{ext}` extension (no dot), `{fullname}`
//! - `{n}` sequence number, `{n:03}` zero-padded to width
//! - `{date}` file modified date `YYYY-MM-DD`, `{parent}` parent folder name
//! - `{{` / `}}` literal braces
//!
//! Find/replace is plain substring replacement (case-sensitive or not),
//! applied to the stem after pattern expansion. This is intentionally
//! "regex-lite": no regex engine, predictable behavior.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use crate::entry::format_date_utc;
use crate::ops::{rename_path, OpError, OpResult};

/// Hard cap on one expanded/planned name. A legal name is at most
/// 255 bytes (see [`validate_new_name`]); the cap is generous for
/// preview display while stopping pattern/find-replace
/// amplification (`{name}` repeated, or a one-char find replaced
/// by a huge string) from allocating unbounded memory per row
/// before validation ever runs. Output past the cap is cut and
/// the overflow is tracked through every later stage (find/replace
/// deletion, case transform, extension re-attachment): if any
/// stage overflowed, the final name is padded back over 255 bytes
/// so validation still rejects it instead of a truncated name
/// silently becoming usable after a later stage shrinks it.
const MAX_EXPANDED_NAME_BYTES: usize = 4096;

/// Per-row budget on pattern bytes the expander will scan, with
/// slack over the output cap. The output cap alone does not bound
/// scan work: placeholders that expand empty (`{ext}` on a
/// no-extension file, `{parent}` on a relative path) never fill
/// the output and never overflow, so `"{ext}"` repeated millions
/// of times would be iterated whole for every row, and a
/// multi-megabyte `{n:000...}` digit arg would be searched and
/// parsed whole. A pattern longer than this budget can only
/// produce a non-overflowed result by spending the excess on
/// empty expansions or leading-zero digits, so scanning stops
/// at the budget and the excess is recorded as overflow: the
/// planned name stays invalid (padded back over 255 bytes by
/// [`new_name_for`]) instead of silently truncating to whatever
/// the scanned prefix produced. Ordinary patterns, including
/// empty expansions at normal lengths, are unaffected.
const MAX_PATTERN_SCAN_BYTES: usize = MAX_EXPANDED_NAME_BYTES * 4;

/// Append `s` up to the cap; returns true when any of `s` was cut.
fn push_capped(out: &mut String, s: &str) -> bool {
    if out.len() >= MAX_EXPANDED_NAME_BYTES {
        return !s.is_empty();
    }
    let room = MAX_EXPANDED_NAME_BYTES - out.len();
    if s.len() <= room {
        out.push_str(s);
        false
    } else {
        let mut end = room;
        while end > 0 && !s.is_char_boundary(end) {
            end -= 1;
        }
        out.push_str(&s[..end]);
        true
    }
}

#[derive(Debug, Clone)]
pub struct RenameSpec {
    /// e.g. `"{name} ({n})"` or `"IMG_{n:04}.{ext}"`. Empty = keep name.
    pub pattern: String,
    pub find: String,
    pub replace: String,
    pub case_sensitive: bool,
    /// First sequence number.
    pub start: u64,
    /// Sequence increment.
    pub step: u64,
    /// Case transform for the stem.
    pub case: RenameCase,
}

impl Default for RenameSpec {
    fn default() -> Self {
        RenameSpec {
            pattern: String::new(),
            find: String::new(),
            replace: String::new(),
            case_sensitive: true,
            start: 1,
            step: 1,
            case: RenameCase::Keep,
        }
    }
}

/// One planned rename (old path → new file name).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenamePlan {
    pub from: PathBuf,
    pub new_name: String,
    /// True when another plan or an existing file targets the same name.
    pub conflict: bool,
}

fn expand_pattern(
    pattern: &str,
    stem: &str,
    ext: &str,
    fullname: &str,
    parent: &str,
    modified_unix: i64,
    n: u64,
) -> (String, bool) {
    let mut out = String::new();
    // Bound total scan work per row, not just output: only the
    // first MAX_PATTERN_SCAN_BYTES of the pattern are ever
    // scanned. Empty-expansion placeholders (`{ext}` with no
    // extension, `{parent}` with no parent) and a huge
    // `{n:000...}` digit arg otherwise keep the scanner busy
    // for the whole pattern on every row without ever filling
    // the output cap. A pattern past the budget records
    // overflow up front, so the result stays invalid rather
    // than silently truncating to the scanned prefix.
    let (pattern, mut overflow) = if pattern.len() > MAX_PATTERN_SCAN_BYTES {
        let mut end = MAX_PATTERN_SCAN_BYTES;
        while end > 0 && !pattern.is_char_boundary(end) {
            end -= 1;
        }
        (&pattern[..end], true)
    } else {
        (pattern, false)
    };
    // Slice scanner, no token allocation: a placeholder token is
    // borrowed from the pattern, never retained whole, and the
    // search for its closing brace (or for the next brace after
    // literal text) is windowed to what could still fit in the
    // output: a token/literal longer than the remaining room
    // fills the cap and overflows whatever follows, so scanning
    // its megabyte tail per row would be pure waste. Once the
    // output cap is hit and overflow is already recorded, stop
    // scanning entirely: the retained prefix and the overflow
    // flag are final, so a pattern of 200,000 placeholders over
    // many rows does bounded work per row.
    let mut rest = pattern;
    while !rest.is_empty() {
        if overflow && out.len() >= MAX_EXPANDED_NAME_BYTES {
            break;
        }
        if let Some(after) = rest.strip_prefix("{{") {
            overflow |= push_capped(&mut out, "{");
            rest = after;
        } else if let Some(after) = rest.strip_prefix("}}") {
            overflow |= push_capped(&mut out, "}");
            rest = after;
        } else if let Some(after_open) = rest.strip_prefix('{') {
            // Window the closing-brace search: no `}` within the
            // room left means the token alone overflows the cap
            // (known keys are <= 8 chars; the one exception, an
            // `{n:...}` digit arg, still gets a search of the
            // whole scanned slice so its width semantics are
            // preserved within the scan budget).
            let room = MAX_EXPANDED_NAME_BYTES - out.len();
            // At least 16 so a known key (<= 8 chars) closing
            // just past a full output is still recognized: an
            // empty expansion at exactly the cap is no overflow.
            let mut window = (room + 2).max(16).min(after_open.len());
            while window < after_open.len() && !after_open.is_char_boundary(window) {
                window += 1;
            }
            let close = match after_open[..window].find('}') {
                Some(at) => Some(at),
                None if window == after_open.len() => None,
                None if after_open.starts_with("n:")
                    && after_open[2..window].bytes().all(|b| b.is_ascii_digit()) =>
                {
                    after_open.find('}')
                }
                None => {
                    // Over-long unknown/unclosed token: literal
                    // prefix fills the cap, overflow recorded,
                    // tail never scanned.
                    overflow |= push_capped(&mut out, "{");
                    overflow |= push_capped(&mut out, &after_open[..window]);
                    break;
                }
            };
            match close {
                None => {
                    // Unclosed placeholder: keep literally.
                    overflow |= push_capped(&mut out, "{");
                    overflow |= push_capped(&mut out, after_open);
                    break;
                }
                Some(at) => {
                    let token = &after_open[..at];
                    rest = &after_open[at + 1..];
                    let (key, arg) = match token.split_once(':') {
                        Some((k, a)) => (k, Some(a)),
                        None => (token, None),
                    };
                    match key {
                        "name" => overflow |= push_capped(&mut out, stem),
                        "ext" => overflow |= push_capped(&mut out, ext),
                        "fullname" => overflow |= push_capped(&mut out, fullname),
                        "parent" => overflow |= push_capped(&mut out, parent),
                        "date" => {
                            overflow |= push_capped(&mut out, &format_date_utc(modified_unix))
                        }
                        "n" => {
                            let width = arg
                                .and_then(|a| a.parse::<usize>().ok())
                                .unwrap_or(0)
                                .min(32);
                            overflow |= push_capped(&mut out, &format!("{n:0width$}"));
                        }
                        _ => {
                            // Unknown placeholder: keep literally so
                            // mistakes are visible.
                            overflow |= push_capped(&mut out, "{");
                            overflow |= push_capped(&mut out, token);
                            overflow |= push_capped(&mut out, "}");
                        }
                    }
                }
            }
        } else if let Some(after) = rest.strip_prefix('}') {
            // Lone closing brace is literal text.
            overflow |= push_capped(&mut out, "}");
            rest = after;
        } else {
            // Literal chunk up to the next brace, copied capped.
            // Windowed like the token search: literal text longer
            // than the room left fills the cap and overflows, so
            // its tail is never scanned for a brace.
            let room = MAX_EXPANDED_NAME_BYTES - out.len();
            let mut window = (room + 1).min(rest.len());
            while window < rest.len() && !rest.is_char_boundary(window) {
                window += 1;
            }
            match rest[..window].find(['{', '}']) {
                Some(end) => {
                    overflow |= push_capped(&mut out, &rest[..end]);
                    rest = &rest[end..];
                }
                None => {
                    overflow |= push_capped(&mut out, &rest[..window]);
                    rest = &rest[window..];
                }
            }
        }
    }
    (out, overflow)
}

fn replace_plain(
    haystack: &str,
    find: &str,
    replace: &str,
    case_sensitive: bool,
) -> (String, bool) {
    if find.is_empty() {
        return (haystack.to_string(), false);
    }
    let mut overflow = false;
    if case_sensitive {
        // A find longer than the haystack cannot match; do not
        // scan with a megabyte pattern per row.
        if find.len() > haystack.len() {
            return (haystack.to_string(), false);
        }
        // Capped manual scan: `str::replace` would materialize
        // the full amplified result (one-char find, huge
        // replacement, many matches) before any bound applies.
        let mut out = String::new();
        let mut rest = haystack;
        while let Some(at) = rest.find(find) {
            overflow |= push_capped(&mut out, &rest[..at]);
            overflow |= push_capped(&mut out, replace);
            rest = &rest[at + find.len()..];
            if out.len() >= MAX_EXPANDED_NAME_BYTES {
                // Anything left unprocessed was cut from the
                // result, even if a later deletion in this same
                // scan might have shrunk it back under the cap.
                return (out, overflow || !rest.is_empty());
            }
        }
        overflow |= push_capped(&mut out, rest);
        return (out, overflow);
    }
    // Lowercasing can change byte lengths and char counts
    // (U+0130 -> i + combining dot), so offsets in the lowered
    // string do not map linearly to the original. Build the
    // lowered form with a per-char map back to original byte
    // ranges and only accept matches aligned to original chars.
    let mut lower_hay = String::new();
    let mut map: Vec<(usize, usize, usize, usize)> = Vec::new(); // lower range, orig range
    for (orig_start, ch) in haystack.char_indices() {
        let lower_start = lower_hay.len();
        lower_hay.extend(ch.to_lowercase());
        map.push((
            lower_start,
            lower_hay.len(),
            orig_start,
            orig_start + ch.len_utf8(),
        ));
    }
    // Guard before lowercasing: every find char lowercases to
    // at least one char, so a find with more chars than the
    // lowered haystack cannot match. Counting stops at the
    // haystack bound, so a megabyte find is never lowercased
    // (or even fully scanned) per row.
    let lower_hay_chars = lower_hay.chars().count();
    if find.chars().take(lower_hay_chars + 1).count() > lower_hay_chars {
        return (haystack.to_string(), false);
    }
    let lower_find = find.to_lowercase();
    if lower_find.is_empty() {
        return (haystack.to_string(), false);
    }
    let mut out = String::new();
    let mut orig_cursor = 0usize;
    let mut lower_cursor = 0usize;
    while let Some(rel) = lower_hay[lower_cursor..].find(&lower_find) {
        let pos = lower_cursor + rel;
        let end = pos + lower_find.len();
        // `map` is sorted by both lower-range bounds (built in
        // char order): binary-search instead of rescanning the
        // whole name per match, which is quadratic on a long
        // name with many matches.
        let start_entry = map
            .binary_search_by_key(&pos, |e| e.0)
            .ok()
            .map(|i| &map[i]);
        let end_entry = map
            .binary_search_by_key(&end, |e| e.1)
            .ok()
            .map(|i| &map[i]);
        match (start_entry, end_entry) {
            (Some(se), Some(ee)) if se.2 >= orig_cursor => {
                overflow |= push_capped(&mut out, &haystack[orig_cursor..se.2]);
                overflow |= push_capped(&mut out, replace);
                orig_cursor = ee.3;
                lower_cursor = end;
                if out.len() >= MAX_EXPANDED_NAME_BYTES {
                    return (out, overflow || orig_cursor < haystack.len());
                }
            }
            _ => {
                // Unaligned (match starts/ends inside one char's
                // lowercase expansion): advance one lowered char.
                let next = lower_hay[pos..]
                    .chars()
                    .next()
                    .map(|c| c.len_utf8())
                    .unwrap_or(1);
                lower_cursor = pos + next;
            }
        }
    }
    overflow |= push_capped(&mut out, &haystack[orig_cursor..]);
    (out, overflow)
}

/// Whole seconds since the epoch, rounded down (toward
/// negative infinity) so the calendar day is right on both
/// sides: 0.5 s before the epoch is -1 here, not 0, and stamps
/// 1969-12-31 rather than collapsing to 1970-01-01.
fn unix_seconds_floor(t: std::time::SystemTime) -> i64 {
    match t.duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
        Err(e) => {
            let d = e.duration();
            // Round the negative side away from zero whenever a
            // sub-second remainder exists.
            let secs = d.as_secs().saturating_add(u64::from(d.subsec_nanos() > 0));
            i64::try_from(secs).map(|s| -s).unwrap_or(i64::MIN)
        }
    }
}

/// Compute the new name for one path under `spec` at sequence position `n`.
pub fn new_name_for(path: &Path, spec: &RenameSpec, n: u64) -> String {
    let fullname = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let stem = path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| fullname.clone());
    let ext = path
        .extension()
        .map(|e| e.to_string_lossy().into_owned())
        .unwrap_or_default();
    let parent = path
        .parent()
        .and_then(|p| p.file_name())
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    // The link itself, not its target: renaming a symlink must
    // date-stamp from the link the user selected, and a dangling
    // link still has its own mtime. Pre-epoch times keep their
    // sign instead of collapsing to 1970.
    let modified = std::fs::symlink_metadata(path)
        .ok()
        .and_then(|m| m.modified().ok())
        .map(unix_seconds_floor)
        .unwrap_or(0);

    let (mut name, mut overflow) = if spec.pattern.is_empty() {
        (fullname.clone(), false)
    } else {
        expand_pattern(&spec.pattern, &stem, &ext, &fullname, &parent, modified, n)
    };
    if !spec.find.is_empty() {
        // Find/replace applies to the stem portion when the result still
        // ends with the original extension; otherwise to the whole name.
        // Overflow from expansion survives either path: deleting the
        // retained prefix back under 255 bytes must not resurrect a
        // truncated name as usable.
        if !ext.is_empty() && name.ends_with(&format!(".{ext}")) {
            let cut = name.len() - ext.len() - 1;
            let (new_stem, replace_overflow) =
                replace_plain(&name[..cut], &spec.find, &spec.replace, spec.case_sensitive);
            overflow |= replace_overflow;
            name = format!("{new_stem}.{ext}");
        } else {
            let (replaced, replace_overflow) =
                replace_plain(&name, &spec.find, &spec.replace, spec.case_sensitive);
            overflow |= replace_overflow;
            name = replaced;
        }
    }
    if spec.case != RenameCase::Keep {
        // Transform the stem; keep the (possibly pattern-written)
        // extension after the last dot verbatim. A leading dot is a
        // hidden-file marker, not an extension separator.
        match name.rfind('.') {
            Some(dot) if dot > 0 => {
                name = format!("{}.{}", spec.case.apply(&name[..dot]), &name[dot + 1..]);
            }
            _ => name = spec.case.apply(&name),
        }
    }
    if overflow && name.len() <= 255 {
        // A stage cut output at the cap and a later stage
        // (deletion, case shrink) brought the retained prefix
        // back to a legal length. The true result was longer
        // than what is shown, so keep it invalid rather than
        // executing a name the spec never produced.
        while name.len() <= 255 {
            name.push('x');
        }
    }
    name
}

/// Plan a batch rename without touching the filesystem. Conflicts (with
/// existing files or within the batch) are flagged on each plan.
pub fn plan_batch_rename(paths: &[PathBuf], spec: &RenameSpec) -> Vec<RenamePlan> {
    let mut plans: Vec<RenamePlan> = paths
        .iter()
        .enumerate()
        .map(|(i, path)| RenamePlan {
            from: path.clone(),
            new_name: new_name_for(
                path,
                spec,
                spec.start
                    .saturating_add((i as u64).saturating_mul(spec.step.max(1))),
            ),
            conflict: false,
        })
        .collect();
    // Names compare by canonical equivalence (case-folded and
    // normalization-folded), so a batch planned on Linux cannot
    // collide on Windows/macOS volumes.
    //
    // Chief1441: this used to be quadratic in the batch and
    // worse in the folder — per row it rebuilt the moving-source
    // list, re-scanned the whole parent directory computing an
    // equivalence key per entry, and compared against every
    // other row computing both keys per pair. A 10k-row batch
    // in a 100k-file folder was ~10^9 key computations. Now:
    // each name's key is computed once, rows are grouped by
    // parent with key-count maps (a duplicate target/source is
    // a count >= 2 in its parent group), and each distinct
    // parent directory is scanned once into a key -> names map.
    // Conflict semantics are unchanged (see per-check comments).
    let key = |name: &str| crate::unicode_norm::equivalence_key(name);
    let old_names: Vec<String> = plans
        .iter()
        .map(|p| {
            p.from
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default()
        })
        .collect();
    let target_keys: Vec<String> = plans.iter().map(|p| key(&p.new_name)).collect();
    let old_keys: Vec<String> = old_names.iter().map(|n| key(n)).collect();
    let mut groups: HashMap<Option<PathBuf>, Vec<usize>> = HashMap::new();
    for (i, plan) in plans.iter().enumerate() {
        groups
            .entry(plan.from.parent().map(|p| p.to_path_buf()))
            .or_default()
            .push(i);
    }
    let mut conflicts = vec![false; plans.len()];
    for (parent, rows) in &groups {
        let mut target_counts: HashMap<&str, usize> = HashMap::new();
        let mut old_counts: HashMap<&str, usize> = HashMap::new();
        // Moving rows (new name differs from old) in this parent:
        // a target that is another row's source is a chain/swap,
        // not a collision, while that row actually moves away.
        // (If that row is itself blocked, the batch is blocked
        // anyway: execution is all-or-nothing.) Counts include
        // the row itself; checks below subtract self.
        let mut moving_names: HashMap<&str, usize> = HashMap::new();
        let mut moving_keys: HashMap<&str, usize> = HashMap::new();
        for &i in rows {
            *target_counts.entry(target_keys[i].as_str()).or_default() += 1;
            *old_counts.entry(old_keys[i].as_str()).or_default() += 1;
            if plans[i].new_name != old_names[i] {
                *moving_names.entry(old_names[i].as_str()).or_default() += 1;
                *moving_keys.entry(old_keys[i].as_str()).or_default() += 1;
            }
        }
        // Within-batch duplicates: another row in the same parent
        // with the same target key, or the same source key (same
        // source twice / equivalent spellings of it, which cannot
        // coexist on an insensitive volume — execution rejects
        // it, so the preview must not call either row ready).
        for &i in rows {
            conflicts[i] = target_counts[target_keys[i].as_str()] >= 2
                || old_counts[old_keys[i].as_str()] >= 2;
        }
        if rows.iter().all(|&i| conflicts[i]) {
            continue;
        }
        // Existing-file check. Scan the parent instead of
        // `target.exists()`: on a case-insensitive filesystem a
        // case-only rename (B.txt -> b.txt) makes the target
        // "exist" because it is the source itself, while on
        // Linux a distinct b.txt beside B.txt is a real
        // collision. An entry conflicts only when it is
        // equivalent to the target and is neither the source
        // entry itself nor a moving row's source. The directory
        // is listed once per distinct parent (a snapshot for
        // the whole plan) instead of once per row.
        let dir_by_key: Option<HashMap<String, Vec<String>>> = parent
            .as_deref()
            .and_then(|p| std::fs::read_dir(p).ok())
            .map(|entries| {
                let mut by_key: HashMap<String, Vec<String>> = HashMap::new();
                for entry in entries.flatten() {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    by_key.entry(key(&name)).or_default().push(name);
                }
                by_key
            });
        for &i in rows {
            if conflicts[i] {
                continue;
            }
            let self_moving = plans[i].new_name != old_names[i];
            conflicts[i] = match &dir_by_key {
                Some(by_key) => by_key.get(target_keys[i].as_str()).is_some_and(|names| {
                    names.iter().any(|name| {
                        name != &old_names[i]
                            && moving_names.get(name.as_str()).copied().unwrap_or(0)
                                <= usize::from(self_moving && name == &old_names[i])
                    })
                }),
                // Parent unreadable: fall back to an existence
                // probe, exempting an equivalent-spelling rename
                // of the source itself and chain/swap targets.
                None => {
                    let target = parent
                        .as_deref()
                        .map(|p| p.join(&plans[i].new_name))
                        .unwrap_or_else(|| PathBuf::from(&plans[i].new_name));
                    target.exists()
                        && target_keys[i] != old_keys[i]
                        && moving_keys
                            .get(target_keys[i].as_str())
                            .copied()
                            .unwrap_or(0)
                            <= usize::from(self_moving && old_keys[i] == target_keys[i])
                }
            };
        }
    }
    for (plan, conflict) in plans.iter_mut().zip(conflicts) {
        plan.conflict = conflict;
    }
    plans
}

/// Execute a batch rename. All-or-nothing validation first: if any plan
/// conflicts, nothing is renamed. Renames go through a temporary name so
/// swaps and case-only renames work.
pub fn batch_rename(paths: &[PathBuf], spec: &RenameSpec) -> OpResult<Vec<PathBuf>> {
    let plans = plan_batch_rename(paths, spec);
    if let Some(bad) = plans
        .iter()
        .find(|p| validate_new_name(&p.new_name).is_err())
    {
        return Err(OpError::InvalidInput(format!(
            "{}: {}",
            bad.new_name,
            validate_new_name(&bad.new_name).unwrap_err()
        )));
    }
    if let Some(bad) = plans.iter().find(|p| p.conflict) {
        return Err(OpError::Conflict(
            bad.from
                .parent()
                .map(|p| p.join(&bad.new_name))
                .unwrap_or_else(|| PathBuf::from(&bad.new_name)),
        ));
    }
    {
        let mut seen = std::collections::HashSet::new();
        if paths.iter().any(|p| !seen.insert(p.clone())) {
            return Err(OpError::InvalidInput(
                "batch rename contains the same source twice".into(),
            ));
        }
    }
    // Phase 1: move everything to temp names.
    let mut temps: Vec<PathBuf> = Vec::new();
    for (i, plan) in plans.iter().enumerate() {
        if plan
            .from
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            == Some(plan.new_name.clone())
        {
            temps.push(plan.from.clone());
            continue;
        }
        // A pre-existing file squatting on the predictable temp
        // name must not fail (or worse, be clobbered by) the batch.
        let mut attempt = 0u32;
        let temp_name = loop {
            // Bounded probing: a folder squatted with temp names
            // must fail the batch, not spin (and eventually wrap
            // the counter) forever.
            if attempt > 10_000 {
                for (done, plan) in temps.iter().zip(plans.iter()) {
                    if done != &plan.from {
                        if let Some(orig) = plan.from.file_name() {
                            let _ = rename_path(done, &orig.to_string_lossy());
                        }
                    }
                }
                return Err(OpError::Conflict(plan.from.clone()));
            }
            let candidate = if attempt == 0 {
                format!(".crabby-rename-{}-{i}", std::process::id())
            } else {
                format!(".crabby-rename-{}-{i}-{attempt}", std::process::id())
            };
            let probe = plan
                .from
                .parent()
                .map(|p| p.join(&candidate))
                .unwrap_or_else(|| PathBuf::from(&candidate));
            if std::fs::symlink_metadata(&probe).is_err() {
                break candidate;
            }
            attempt += 1;
        };
        match rename_path(&plan.from, &temp_name) {
            Ok(temp) => temps.push(temp),
            Err(e) => {
                // Roll back completed temp renames.
                for (done, plan) in temps.iter().zip(plans.iter()) {
                    if done != &plan.from {
                        if let Some(orig) = plan.from.file_name() {
                            let _ = rename_path(done, &orig.to_string_lossy());
                        }
                    }
                }
                return Err(e);
            }
        }
    }
    // Phase 2: temp -> final. On failure roll back best-effort:
    // completed finals return to their temp names, then every
    // temp returns to its original name, so a failed batch does
    // not strand items under hidden temp names.
    let mut results: Vec<PathBuf> = Vec::new();
    for (temp, plan) in temps.iter().zip(plans.iter()) {
        if temp == &plan.from {
            results.push(plan.from.clone());
            continue;
        }
        match rename_path(temp, &plan.new_name) {
            Ok(done) => results.push(done),
            Err(e) => {
                for (done, temp, plan) in results
                    .iter()
                    .zip(temps.iter())
                    .zip(plans.iter())
                    .map(|((d, t), p)| (d, t, p))
                {
                    if temp != &plan.from && done != &plan.from {
                        if let Some(temp_name) = temp.file_name() {
                            let _ = rename_path(done, &temp_name.to_string_lossy());
                        }
                    }
                }
                for (temp, plan) in temps.iter().zip(plans.iter()) {
                    if temp != &plan.from {
                        if let Some(orig) = plan.from.file_name() {
                            let _ = rename_path(temp, &orig.to_string_lossy());
                        }
                    }
                }
                return Err(e);
            }
        }
    }
    Ok(results)
}

/// Case transform applied to the stem (extension is preserved
/// verbatim unless the pattern itself rewrites it).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RenameCase {
    #[default]
    Keep,
    Lower,
    Upper,
    /// Capitalize each word (`my report-final` -> `My Report-Final`).
    Title,
}

impl RenameCase {
    pub fn next(self) -> RenameCase {
        match self {
            RenameCase::Keep => RenameCase::Lower,
            RenameCase::Lower => RenameCase::Upper,
            RenameCase::Upper => RenameCase::Title,
            RenameCase::Title => RenameCase::Keep,
        }
    }
    fn apply(self, stem: &str) -> String {
        match self {
            RenameCase::Keep => stem.to_string(),
            RenameCase::Lower => stem.to_lowercase(),
            RenameCase::Upper => stem.to_uppercase(),
            RenameCase::Title => {
                let mut out = String::with_capacity(stem.len());
                let mut word_start = true;
                for c in stem.chars() {
                    if c.is_alphanumeric() {
                        if word_start {
                            out.extend(c.to_uppercase());
                        } else {
                            out.extend(c.to_lowercase());
                        }
                        word_start = false;
                    } else {
                        out.push(c);
                        word_start = true;
                    }
                }
                out
            }
        }
    }
}

/// Why a planned name cannot be used, or that it can.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RenameStatus {
    Ready,
    /// New name equals the current name; nothing to do.
    Unchanged,
    /// Another file already has the target name.
    ConflictExisting,
    /// Two entries in this batch target the same name
    /// (compared case-insensitively, Windows/Explorer semantics).
    ConflictInBatch,
    /// The name itself is not a legal file name.
    Invalid(&'static str),
}

impl RenameStatus {
    pub fn is_blocking(self) -> bool {
        matches!(
            self,
            RenameStatus::ConflictExisting
                | RenameStatus::ConflictInBatch
                | RenameStatus::Invalid(_)
        )
    }
    /// Short label for the preview pill.
    pub fn label(self) -> &'static str {
        match self {
            RenameStatus::Ready => "Ready",
            RenameStatus::Unchanged => "Unchanged",
            RenameStatus::ConflictExisting => "Name taken",
            RenameStatus::ConflictInBatch => "Duplicate",
            RenameStatus::Invalid(_) => "Invalid",
        }
    }
}

/// One preview row: the plan plus its analyzed status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenamePreview {
    pub plan: RenamePlan,
    pub status: RenameStatus,
}

/// Tallies over a preview, for the dialog summary bar.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RenameSummary {
    pub ready: usize,
    pub unchanged: usize,
    pub conflicts: usize,
    pub invalid: usize,
}

impl RenameSummary {
    pub fn total(&self) -> usize {
        self.ready + self.unchanged + self.conflicts + self.invalid
    }
    /// True when Enter may apply the batch.
    pub fn can_apply(&self) -> bool {
        self.ready > 0 && self.conflicts == 0 && self.invalid == 0
    }
}

/// Validate a single file name (not a path). Rules are the union of
/// POSIX and Windows/Explorer rules so a batch planned here is
/// legal on every platform CrabbyFiles runs on.
pub fn validate_new_name(name: &str) -> Result<(), &'static str> {
    if name.is_empty() {
        return Err("name is empty");
    }
    if name == "." || name == ".." {
        return Err("name is . or ..");
    }
    if name.contains('/') || name.contains('\\') {
        return Err("contains a path separator");
    }
    if name.chars().any(|c| {
        (c as u32) < 0x20
            || (0x7f..=0x9f).contains(&(c as u32))
            || matches!(c, '<' | '>' | ':' | '"' | '|' | '?' | '*')
            // Canonical format/bidi/invisible set: a name that
            // displays as a different name is a spoofing vector.
            || crate::dup_detect::is_hostile_char(c)
    }) {
        return Err("contains a character Windows forbids");
    }
    if name.ends_with('.') || name.ends_with(' ') {
        return Err("ends with a dot or space");
    }
    if name.starts_with(' ') {
        // Explorer trims a leading space in its rename/create
        // dialogs and namecheck flags it as non-portable, so a
        // planned name must not silently change identity there.
        return Err("starts with a space");
    }
    if name.len() > 255 {
        return Err("longer than 255 bytes");
    }
    let stem = name.split('.').next().unwrap_or(name);
    // Windows strips trailing dots/spaces from the stem too, so
    // "CON .txt" still opens the console device.
    let upper = stem.trim_end_matches(['.', ' ']).to_ascii_uppercase();
    if matches!(
        upper.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$" | "CLOCK$"
    ) || ((upper.starts_with("COM") || upper.starts_with("LPT"))
        && upper.len() == 4
        && upper.as_bytes()[3].is_ascii_digit())
        // Windows also reserves the superscript spellings
        // COM\u{b9}..COM\u{b3} / LPT\u{b9}..LPT\u{b3}.
        || ((upper.starts_with("COM") || upper.starts_with("LPT"))
            && matches!(&upper[3..], "\u{b9}" | "\u{b2}" | "\u{b3}"))
    {
        return Err("reserved Windows device name");
    }
    Ok(())
}

/// Plan + analyze a batch for preview: per-row status and summary.
/// Pure planning; touches the filesystem only to check whether a
/// target name already exists (same check as [`plan_batch_rename`]).
pub fn analyze_batch_rename(
    paths: &[PathBuf],
    spec: &RenameSpec,
) -> (Vec<RenamePreview>, RenameSummary) {
    let plans = plan_batch_rename(paths, spec);
    // Case-insensitive target keys per parent folder.
    let key = |plan: &RenamePlan| {
        let parent = plan
            .from
            .parent()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        format!(
            "{parent}\u{1}{}",
            crate::unicode_norm::equivalence_key(&plan.new_name)
        )
    };
    // Chief1441: keys once + counts, not an O(n^2) pairwise scan
    // recomputing both keys (parent lossy string + equivalence
    // key) per comparison. Another row shares this row's key
    // exactly when its count is >= 2.
    let keys: Vec<String> = plans.iter().map(|plan| key(plan)).collect();
    let mut key_counts: HashMap<&str, usize> = HashMap::new();
    for k in &keys {
        *key_counts.entry(k.as_str()).or_default() += 1;
    }
    let mut summary = RenameSummary::default();
    let previews: Vec<RenamePreview> = plans
        .iter()
        .enumerate()
        .map(|(i, plan)| {
            let old_name = plan
                .from
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            let status = if let Err(why) = validate_new_name(&plan.new_name) {
                RenameStatus::Invalid(why)
            } else if plan.new_name == old_name {
                RenameStatus::Unchanged
            } else if key_counts[keys[i].as_str()] >= 2 {
                RenameStatus::ConflictInBatch
            } else if plan.conflict {
                RenameStatus::ConflictExisting
            } else {
                RenameStatus::Ready
            };
            match status {
                RenameStatus::Ready => summary.ready += 1,
                RenameStatus::Unchanged => summary.unchanged += 1,
                RenameStatus::ConflictExisting | RenameStatus::ConflictInBatch => {
                    summary.conflicts += 1
                }
                RenameStatus::Invalid(_) => summary.invalid += 1,
            }
            RenamePreview {
                plan: plan.clone(),
                status,
            }
        })
        .collect();
    (previews, summary)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entry::testutil::TempDir;
    use std::fs;

    #[test]
    fn pattern_placeholders() {
        let dir = TempDir::new("batch");
        let a = dir.write("photo.jpg", b"x");
        let spec = RenameSpec {
            pattern: "IMG_{n:04}_{name}.{ext}".into(),
            start: 7,
            ..Default::default()
        };
        assert_eq!(new_name_for(&a, &spec, 7), "IMG_0007_photo.jpg");

        let spec = RenameSpec {
            pattern: "{parent}-{n}-{fullname}".into(),
            ..Default::default()
        };
        let name = new_name_for(&a, &spec, 3);
        assert!(name.ends_with("-3-photo.jpg"), "{name}");

        let spec = RenameSpec {
            pattern: "{date}_{name}.{ext}".into(),
            ..Default::default()
        };
        let name = new_name_for(&a, &spec, 1);
        assert_eq!(name.len(), "2026-01-01_photo.jpg".len());
        assert!(name.ends_with("_photo.jpg"));

        // Unknown placeholders stay literal; braces escape.
        let spec = RenameSpec {
            pattern: "{{n}}-{bogus}".into(),
            ..Default::default()
        };
        assert_eq!(new_name_for(&a, &spec, 1), "{n}-{bogus}");
    }

    #[test]
    fn find_replace_plain_and_case_insensitive() {
        let dir = TempDir::new("findreplace");
        let a = dir.write("My Report final.txt", b"x");
        let spec = RenameSpec {
            find: "final".into(),
            replace: "v2".into(),
            ..Default::default()
        };
        assert_eq!(new_name_for(&a, &spec, 1), "My Report v2.txt");

        let spec = RenameSpec {
            find: "report".into(),
            replace: "summary".into(),
            case_sensitive: false,
            ..Default::default()
        };
        assert_eq!(new_name_for(&a, &spec, 1), "My summary final.txt");
    }

    #[test]
    fn replace_plain_many_matches_and_unicode_expansion() {
        // Binary-search map lookup: many matches in one long
        // name, case-insensitive, all replaced exactly once.
        let haystack = "Ab ".repeat(500);
        assert_eq!(
            replace_plain(&haystack, "ab", "xy", false).0,
            "xy ".repeat(500)
        );
        assert_eq!(replace_plain(&haystack, "AB", "xy", true).0, haystack);
        // U+0130 lowercases to two chars (i + combining dot):
        // a match aligned to the whole expansion replaces, a
        // match starting inside the expansion does not.
        assert_eq!(replace_plain("a\u{130}b", "i\u{307}", "x", false).0, "axb");
        assert_eq!(
            replace_plain("a\u{130}b", "\u{307}", "x", false).0,
            "a\u{130}b"
        );
        assert_eq!(replace_plain("İstanbul", "i", "x", false).0, "İstanbul");
    }

    #[test]
    fn batch_rename_executes_sequence() {
        let dir = TempDir::new("batchrun");
        let paths: Vec<PathBuf> = ["a.txt", "b.txt", "c.txt"]
            .iter()
            .map(|n| dir.write(n, b"x"))
            .collect();
        let spec = RenameSpec {
            pattern: "doc-{n:02}.{ext}".into(),
            ..Default::default()
        };
        let results = batch_rename(&paths, &spec).unwrap();
        let names: Vec<String> = results
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, ["doc-01.txt", "doc-02.txt", "doc-03.txt"]);
        assert!(results.iter().all(|p| p.exists()));
    }

    #[test]
    fn batch_rename_swap_and_conflict_detection() {
        let dir = TempDir::new("batchswap");
        let a = dir.write("one.txt", b"1");
        let b = dir.write("two.txt", b"2");
        // Swap via find/replace would conflict in planning; pattern swap:
        let spec = RenameSpec {
            pattern: "{name}.{ext}".into(),
            find: "one".into(),
            replace: "two".into(),
            ..Default::default()
        };
        let plans = plan_batch_rename(std::slice::from_ref(&a), &spec);
        assert!(plans[0].conflict); // two.txt exists
        assert!(batch_rename(std::slice::from_ref(&a), &spec).is_err());
        assert_eq!(fs::read(&a).unwrap(), b"1");
        assert_eq!(fs::read(&b).unwrap(), b"2");
    }

    #[test]
    fn case_transforms_apply_to_stem_only() {
        let dir = TempDir::new("renamecase");
        let a = dir.write("my REPORT-final.PDF", b"x");
        for (case, want) in [
            (RenameCase::Lower, "my report-final.PDF"),
            (RenameCase::Upper, "MY REPORT-FINAL.PDF"),
            (RenameCase::Title, "My Report-Final.PDF"),
            (RenameCase::Keep, "my REPORT-final.PDF"),
        ] {
            let spec = RenameSpec {
                case,
                ..Default::default()
            };
            assert_eq!(new_name_for(&a, &spec, 1), want);
        }
        assert_eq!(RenameCase::Title.next(), RenameCase::Keep);
    }

    #[test]
    fn validate_new_name_windows_and_posix_rules() {
        for ok in [
            "report.pdf",
            ".hidden",
            "a b-c_d.txt",
            "COM10.txt",
            "console.txt",
        ] {
            assert!(validate_new_name(ok).is_ok(), "{ok}");
        }
        for bad in [
            "", ".", "..", "a/b.txt", "a\\b.txt", "a:b.txt", "a?.txt", "name.", "name ", "CON",
            "con.txt", "COM1", "lpt9.log",
        ] {
            assert!(validate_new_name(bad).is_err(), "{bad:?}");
        }
        assert!(validate_new_name(&"x".repeat(256)).is_err());
    }

    #[test]
    fn analyze_preview_statuses_and_summary() {
        let dir = TempDir::new("renameanalyze");
        let a = dir.write("a.txt", b"1");
        let b = dir.write("B.txt", b"2");
        let _taken = dir.write("taken.txt", b"3");
        // a -> taken (existing), B -> b (case-only, ready: target is
        // itself under case-insensitive compare but name differs).
        let spec = RenameSpec {
            pattern: "{name}.{ext}".into(),
            find: "a".into(),
            replace: "taken".into(),
            case: RenameCase::Lower,
            ..Default::default()
        };
        let (previews, summary) = analyze_batch_rename(&[a.clone(), b.clone()], &spec);
        assert_eq!(previews[0].status, RenameStatus::ConflictExisting);
        assert_eq!(previews[1].status, RenameStatus::Ready);
        assert_eq!(summary.conflicts, 1);
        // Case-insensitive existing target: a -> TAKEN.txt collides
        // with taken.txt even on a case-sensitive filesystem
        // (Explorer semantics, same as the in-batch check below).
        let spec = RenameSpec {
            pattern: "TAKEN.txt".into(),
            ..Default::default()
        };
        let (previews, _) = analyze_batch_rename(std::slice::from_ref(&a), &spec);
        assert_eq!(previews[0].status, RenameStatus::ConflictExisting);
        assert!(!summary.can_apply());
        // In-batch duplicate differing only by case.
        let spec = RenameSpec {
            pattern: "Same-{n}.txt".into(),
            start: 1,
            step: 0,
            ..Default::default()
        };
        // step 0 is clamped to 1 by planning; force duplicate via find/replace instead:
        let spec = RenameSpec {
            pattern: "same.txt".into(),
            ..spec
        };
        let (previews, summary) = analyze_batch_rename(&[a.clone(), b.clone()], &spec);
        assert!(previews
            .iter()
            .all(|p| p.status == RenameStatus::ConflictInBatch));
        assert_eq!(summary.conflicts, 2);
        // Invalid + unchanged.
        let spec = RenameSpec {
            pattern: "bad/name.txt".into(),
            ..Default::default()
        };
        let (previews, summary) = analyze_batch_rename(std::slice::from_ref(&a), &spec);
        assert!(matches!(previews[0].status, RenameStatus::Invalid(_)));
        assert_eq!(summary.invalid, 1);
        assert!(batch_rename(std::slice::from_ref(&a), &spec).is_err());
        assert!(a.exists());
        let (previews, summary) =
            analyze_batch_rename(std::slice::from_ref(&a), &RenameSpec::default());
        assert_eq!(previews[0].status, RenameStatus::Unchanged);
        assert_eq!(summary.unchanged, 1);
        assert!(!summary.can_apply());
    }

    #[test]
    fn chief_lane1_huge_width_and_sequence_overflow_bounded() {
        let dir = TempDir::new("lane1-width");
        let a = dir.write("a.txt", b"x");
        let spec = RenameSpec {
            pattern: "{n:999999}".into(),
            ..Default::default()
        };
        assert!(new_name_for(&a, &spec, 1).len() <= 64);
        let spec = RenameSpec {
            pattern: "{n}".into(),
            start: u64::MAX,
            step: u64::MAX,
            ..Default::default()
        };
        let plans = plan_batch_rename(&[a.clone(), a], &spec);
        assert_eq!(plans[1].new_name, u64::MAX.to_string());
    }
    #[test]
    fn chief_lane1_case_insensitive_replace_unicode_expansion() {
        // U+0130 lowercases to two chars; offset math must not panic or corrupt.
        assert_eq!(replace_plain("\u{130}a", "A", "b", false).0, "\u{130}b");
        assert_eq!(replace_plain("STRASSE", "strasse", "x", false).0, "x");
        assert_eq!(replace_plain("a\u{130}b", "b", "c", false).0, "a\u{130}c");
    }
    #[test]
    fn chief_lane1_validate_reserved_and_bidi() {
        for bad in [
            "CONIN$.txt",
            "CONOUT$",
            "CLOCK$.txt",
            "a\u{202e}txt",
            "a\u{7f}.txt",
            "a\u{85}.txt",
            "CON .txt",
        ] {
            assert!(validate_new_name(bad).is_err(), "{bad:?}");
        }
    }
    #[test]
    fn chief_lane1_batch_temp_name_collision_avoided() {
        let dir = TempDir::new("lane1-tempcol");
        let a = dir.write("a.txt", b"a");
        let squatter = dir.write(&format!(".crabby-rename-{}-0", std::process::id()), b"keep");
        let spec = RenameSpec {
            pattern: "b.txt".into(),
            ..Default::default()
        };
        let out = batch_rename(std::slice::from_ref(&a), &spec).unwrap();
        assert_eq!(fs::read(&out[0]).unwrap(), b"a");
        assert_eq!(fs::read(&squatter).unwrap(), b"keep");
    }
}

#[cfg(test)]
mod proof112_tests {
    use super::*;
    #[test]
    fn proof112_canonical_format_set() {
        for c in [
            '\u{00ad}',
            '\u{034f}',
            '\u{115f}',
            '\u{17b4}',
            '\u{180e}',
            '\u{206a}',
            '\u{2800}',
            '\u{3164}',
            '\u{fe0f}',
            '\u{ffa0}',
            '\u{fff9}',
            '\u{fffc}',
            '\u{1bca0}',
            '\u{1d173}',
            '\u{e0041}',
            '\u{e0100}',
            '\u{13430}',
            '\u{fdd0}',
            '\u{fff0}',
            '\u{fffe}',
            '\u{1fffe}',
            '\u{10ffff}',
        ] {
            assert!(validate_new_name(&format!("a{c}b.txt")).is_err(), "{c:?}");
        }
    }
}

#[cfg(test)]
mod chief1725_tests {
    use super::*;
    #[test]
    fn chief1725_validate_rejects_canonical_format_set() {
        for c in [
            '\u{00ad}',
            '\u{034f}',
            '\u{061c}',
            '\u{115f}',
            '\u{1160}',
            '\u{17b4}',
            '\u{180b}',
            '\u{180f}',
            '\u{200b}',
            '\u{2028}',
            '\u{202e}',
            '\u{2065}',
            '\u{2800}',
            '\u{3164}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{ffa0}',
            '\u{fff9}',
            '\u{fffc}',
            '\u{1bca0}',
            '\u{1d173}',
            '\u{e0001}',
            '\u{e0100}',
            '\u{13430}',
            '\u{1343f}',
            '\u{fdd0}',
            '\u{fdef}',
            '\u{fff0}',
            '\u{fff8}',
            '\u{fffe}',
            '\u{ffff}',
            '\u{1fffe}',
            '\u{10ffff}',
        ] {
            assert!(
                validate_new_name(&format!("report{c}.txt")).is_err(),
                "{c:?} accepted"
            );
        }
        assert!(validate_new_name("report.txt").is_ok());
    }
}

#[cfg(test)]
mod chief1741_tests {
    use super::*;
    use crate::entry::testutil::TempDir;

    #[test]
    fn chief1741_batch_chain_execute_and_reserved_superscript() {
        // Chain a1->a2, a2->a3: a2 exists but is itself moving away,
        // so it is not a conflict; temp staging executes it.
        let dir = TempDir::new("chief1741-chain");
        let a1 = dir.write("a1.txt", b"one");
        let a2 = dir.write("a2.txt", b"two");
        let spec = RenameSpec {
            pattern: "a{n}.txt".into(),
            start: 2,
            ..Default::default()
        };
        let plans = plan_batch_rename(&[a1.clone(), a2.clone()], &spec);
        assert!(!plans[0].conflict && !plans[1].conflict, "{plans:?}");
        let out = batch_rename(&[a1, a2], &spec).unwrap();
        assert_eq!(std::fs::read(&out[0]).unwrap(), b"one");
        assert_eq!(std::fs::read(&out[1]).unwrap(), b"two");
        assert!(out[0].ends_with("a2.txt") && out[1].ends_with("a3.txt"));
        // Target taken by a non-moving file still conflicts.
        let a = dir.write("a.txt", b"a");
        let _b = dir.write("b.txt", b"b");
        let spec = RenameSpec {
            pattern: "b.txt".into(),
            ..Default::default()
        };
        assert!(plan_batch_rename(std::slice::from_ref(&a), &spec)[0].conflict);
        for bad in ["COM\u{b9}.txt", "LPT\u{b2}.txt", "com\u{b3}"] {
            assert!(validate_new_name(bad).is_err(), "{bad:?} accepted");
        }
        // NFC target colliding with existing NFD file conflicts.
        let _nfd = dir.write("cafe\u{301}.txt", b"x");
        let spec = RenameSpec {
            pattern: "caf\u{e9}.txt".into(),
            ..Default::default()
        };
        assert!(
            plan_batch_rename(std::slice::from_ref(&a), &spec)[0].conflict,
            "NFC target vs existing NFD not flagged"
        );
    }

    #[test]
    fn chief1441_grouped_conflict_semantics() {
        let dir = TempDir::new("chief1441-rename");
        // Duplicate target in one parent: both rows conflict,
        // and analyze reports ConflictInBatch for both.
        let a = dir.write("a.txt", b"1");
        let b = dir.write("b.txt", b"2");
        let spec = RenameSpec {
            pattern: "same.txt".into(),
            ..Default::default()
        };
        let plans = plan_batch_rename(&[a.clone(), b.clone()], &spec);
        assert!(plans.iter().all(|p| p.conflict), "{plans:?}");
        let (previews, summary) = analyze_batch_rename(&[a.clone(), b.clone()], &spec);
        assert_eq!(summary.conflicts, 2);
        assert!(previews
            .iter()
            .all(|p| p.status == RenameStatus::ConflictInBatch));
        // Same target in different parents: no conflict.
        let c = dir.write("sub1/c.txt", b"3");
        let d = dir.write("sub2/d.txt", b"4");
        let plans = plan_batch_rename(&[c, d], &spec);
        assert!(plans.iter().all(|p| !p.conflict), "{plans:?}");
        // Same source twice: both conflict even with distinct
        // sequence targets.
        let spec = RenameSpec {
            pattern: "n{n}.txt".into(),
            ..Default::default()
        };
        let plans = plan_batch_rename(&[a.clone(), a.clone()], &spec);
        assert!(plans.iter().all(|p| p.conflict), "{plans:?}");
        // Existing non-moving occupant conflicts only its row;
        // the other row's free target stays ready.
        let _taken = dir.write("n1.txt", b"t");
        let plans = plan_batch_rename(&[a.clone(), b.clone()], &spec);
        assert!(plans[0].conflict, "{plans:?}");
        assert!(!plans[1].conflict, "{plans:?}");
        // Case-only rename onto itself is not a conflict, but a
        // distinct case-variant occupant is.
        let upper = dir.write("case/B.txt", b"u");
        let spec = RenameSpec {
            case: RenameCase::Lower,
            ..Default::default()
        };
        assert!(!plan_batch_rename(std::slice::from_ref(&upper), &spec)[0].conflict);
        let _lower = dir.write("case/b.txt", b"l");
        assert!(plan_batch_rename(std::slice::from_ref(&upper), &spec)[0].conflict);
        // Large batch in a populated folder: every row ready.
        let big = TempDir::new("chief1441-rename-big");
        let mut paths = Vec::new();
        for i in 0..2000 {
            paths.push(big.write(&format!("old{i}.txt"), b"x"));
            let _ = big.write(&format!("other{i}.txt"), b"y");
        }
        let spec = RenameSpec {
            pattern: "new{n}.txt".into(),
            ..Default::default()
        };
        let plans = plan_batch_rename(&paths, &spec);
        assert!(plans.iter().all(|p| !p.conflict));
        let (_previews, summary) = analyze_batch_rename(&paths, &spec);
        assert_eq!(summary.ready, 2000);
    }
}

#[cfg(test)]
mod chief2211_tests {
    use super::*;
    #[test]
    fn chief2211_validate_rejects_leading_space() {
        assert!(validate_new_name(" report.txt").is_err());
        assert!(validate_new_name("report.txt").is_ok());
    }
}

#[cfg(test)]
mod chief1511_tests {
    use super::*;

    #[test]
    fn pattern_and_replace_amplification_capped() {
        let path = PathBuf::from("/tmp/some-reasonably-long-stem-name.txt");
        let spec = RenameSpec {
            pattern: "{name}".repeat(100_000),
            ..Default::default()
        };
        let name = new_name_for(&path, &spec, 1);
        assert!(name.len() <= MAX_EXPANDED_NAME_BYTES, "{}", name.len());
        assert!(
            validate_new_name(&name).is_err(),
            "still rejected, not truncated-valid"
        );

        // One-char find, huge replacement, many matches.
        let spec = RenameSpec {
            pattern: "aaaaaaaaaaaaaaaaaaaa.txt".into(),
            find: "a".into(),
            replace: "x".repeat(100_000),
            ..Default::default()
        };
        let name = new_name_for(&path, &spec, 1);
        assert!(name.len() <= MAX_EXPANDED_NAME_BYTES + 4, "{}", name.len());
        // Case-insensitive path is capped too.
        let spec = RenameSpec {
            case_sensitive: false,
            ..spec
        };
        let name = new_name_for(&path, &spec, 1);
        assert!(name.len() <= MAX_EXPANDED_NAME_BYTES + 4, "{}", name.len());
        // Ordinary renames are untouched.
        let spec = RenameSpec {
            pattern: "{name} ({n})".into(),
            ..Default::default()
        };
        assert_eq!(
            new_name_for(&path, &spec, 2),
            "some-reasonably-long-stem-name (2)"
        );
    }

    #[test]
    fn cap_then_delete_stays_invalid_both_case_modes() {
        // Expansion overflows the cap; find/replace then deletes
        // most of the retained prefix. The planned name must not
        // shrink back into a usable truncated name.
        let stem = "a".repeat(100);
        let path = PathBuf::from(format!("/tmp/{stem}.txt"));
        for case_sensitive in [true, false] {
            let spec = RenameSpec {
                pattern: "{name}".repeat(100),
                find: "a".repeat(4000),
                replace: String::new(),
                case_sensitive,
                ..Default::default()
            };
            let name = new_name_for(&path, &spec, 1);
            assert!(
                validate_new_name(&name).is_err(),
                "case_sensitive={case_sensitive}: {name:?} ({} bytes) became usable",
                name.len()
            );
            assert!(name.len() > 255, "{} bytes", name.len());
        }
        // Same with the extension written by the pattern.
        for case_sensitive in [true, false] {
            let spec = RenameSpec {
                pattern: format!("{}.{{ext}}", "{name}".repeat(100)),
                find: "a".repeat(4000),
                replace: String::new(),
                case_sensitive,
                ..Default::default()
            };
            let name = new_name_for(&path, &spec, 1);
            assert!(
                validate_new_name(&name).is_err(),
                "ext path case_sensitive={case_sensitive}: {name:?} became usable"
            );
        }
        // Replace-stage overflow followed by case shrink also
        // stays invalid.
        let spec = RenameSpec {
            pattern: "aaaaaaaaaaaaaaaaaaaa.txt".into(),
            find: "a".into(),
            replace: "\u{ff}".repeat(100_000),
            case: RenameCase::Upper,
            ..Default::default()
        };
        assert!(validate_new_name(&new_name_for(&path, &spec, 1)).is_err());
    }

    #[test]
    fn remy_2613_scan_and_token_work_bounded_past_cap() {
        // Once capped with overflow recorded, expansion stops
        // scanning; tokens are borrowed, never retained whole;
        // an over-long insensitive find is never lowercased.
        // Pre-fix shapes: "{name}" x 200,000 over 20 rows took
        // ~1.25 s debug, a 5 MB unknown token ~159 ms/row, a
        // 5 MB insensitive find ~353 ms over 20 rows.
        let stem = "a".repeat(100);
        let path = PathBuf::from(format!("/tmp/{stem}.txt"));
        let start = std::time::Instant::now();
        let spec = RenameSpec {
            pattern: "{name}".repeat(2_000_000),
            ..Default::default()
        };
        for _ in 0..20 {
            let name = new_name_for(&path, &spec, 1);
            assert!(name.len() <= MAX_EXPANDED_NAME_BYTES);
            assert!(validate_new_name(&name).is_err());
        }
        let spec = RenameSpec {
            pattern: format!("{{{}}}", "a".repeat(5_000_000)),
            ..Default::default()
        };
        for _ in 0..20 {
            let name = new_name_for(&path, &spec, 1);
            assert!(name.len() <= MAX_EXPANDED_NAME_BYTES);
            assert!(validate_new_name(&name).is_err());
        }
        let spec = RenameSpec {
            pattern: "{name}.txt".into(),
            find: "a".repeat(5_000_000),
            replace: "b".into(),
            case_sensitive: false,
            ..Default::default()
        };
        for _ in 0..20 {
            assert_eq!(new_name_for(&path, &spec, 1), format!("{stem}.txt"));
        }
        // Literal text past the cap is not scanned char by char.
        let spec = RenameSpec {
            pattern: format!("{}{}", "x".repeat(5000), "y".repeat(5_000_000)),
            ..Default::default()
        };
        for _ in 0..20 {
            let name = new_name_for(&path, &spec, 1);
            assert_eq!(name.len(), MAX_EXPANDED_NAME_BYTES);
            assert!(validate_new_name(&name).is_err());
        }
        assert!(
            start.elapsed() < std::time::Duration::from_secs(2),
            "bounded work expected, took {:?}",
            start.elapsed()
        );
        // Empty expansion at exactly the cap is not overflow:
        // deleting back under 255 afterwards stays usable.
        let no_ext = PathBuf::from("/tmp/stem");
        let spec = RenameSpec {
            pattern: format!("{}{{ext}}", "x".repeat(MAX_EXPANDED_NAME_BYTES)),
            find: "x".repeat(4000),
            replace: String::new(),
            ..Default::default()
        };
        assert_eq!(new_name_for(&no_ext, &spec, 1), "x".repeat(96));
        // Ordinary placeholder semantics unchanged by the
        // slice scanner, including escapes and unknown tokens.
        let spec = RenameSpec {
            pattern: "{{{name}}} {bogus} {n:03} } {".into(),
            ..Default::default()
        };
        assert_eq!(
            new_name_for(&path, &spec, 7),
            format!("{{{stem}}} {{bogus}} 007 }} {{")
        );
    }

    #[test]
    fn remy_2613_empty_expansion_scan_budgeted() {
        // Placeholders that expand empty never fill the output
        // cap, so scan work itself is budgeted per row: a pattern
        // past MAX_PATTERN_SCAN_BYTES records overflow and the
        // planned name stays invalid instead of silently
        // truncating to the scanned prefix (or to a usable
        // suffix after millions of empty placeholders).
        let no_ext = PathBuf::from("/tmp/stem");
        let relative = PathBuf::from("stem");
        let start = std::time::Instant::now();
        for (path, pattern) in [
            (&no_ext, "{ext}".repeat(2_000_000)),
            (&relative, format!("{}ok", "{parent}".repeat(2_000_000))),
            (&relative, "{ext}{parent}".repeat(1_000_000)),
            // Multi-megabyte {n:...} digit arg: searched/parsed
            // only within the scan budget, not whole per row.
            (&no_ext, format!("{{n:{}3}}", "0".repeat(5_000_000))),
        ] {
            let spec = RenameSpec {
                pattern,
                ..Default::default()
            };
            for _ in 0..20 {
                let name = new_name_for(path, &spec, 1);
                assert!(
                    validate_new_name(&name).is_err(),
                    "over-budget pattern became usable: {name:?}"
                );
                assert!(name.len() > 255, "{} bytes", name.len());
                assert!(name.len() <= MAX_EXPANDED_NAME_BYTES);
            }
        }
        assert!(
            start.elapsed() < std::time::Duration::from_secs(2),
            "bounded scan expected, took {:?}",
            start.elapsed()
        );
        // Deleting the retained prefix afterwards does not
        // resurrect an over-budget pattern as usable.
        let spec = RenameSpec {
            pattern: format!("{}ok", "{ext}".repeat(100_000)),
            find: "ok".into(),
            replace: String::new(),
            ..Default::default()
        };
        assert!(validate_new_name(&new_name_for(&no_ext, &spec, 1)).is_err());
        // Ordinary empty expansions at normal lengths, and many
        // of them within the budget, stay usable and unchanged.
        for (path, pattern, expected) in [
            (&no_ext, "{ext}report".to_string(), "report"),
            (&relative, "{parent}report".to_string(), "report"),
            (
                &no_ext,
                format!("{}report", "{ext}".repeat(1_000)),
                "report",
            ),
            // Exactly at the scan budget: no overflow recorded.
            (&no_ext, format!("{}okay", "{ext}".repeat(3_276)), "okay"),
            // A long-but-in-budget {n:...} leading-zero arg keeps
            // its width semantics.
            (&no_ext, format!("{{n:{}3}}", "0".repeat(1_000)), "007"),
        ] {
            assert!(pattern.len() <= MAX_PATTERN_SCAN_BYTES);
            let spec = RenameSpec {
                pattern,
                ..Default::default()
            };
            let name = new_name_for(path, &spec, 7);
            assert_eq!(name, expected);
            assert!(validate_new_name(&name).is_ok(), "{name:?}");
        }
        // One byte past the budget is overflow, even though the
        // scanned prefix alone would be a usable name.
        let spec = RenameSpec {
            pattern: format!("{}okay!", "{ext}".repeat(3_276)),
            ..Default::default()
        };
        assert_eq!(spec.pattern.len(), MAX_PATTERN_SCAN_BYTES + 1);
        let name = new_name_for(&no_ext, &spec, 1);
        assert!(validate_new_name(&name).is_err(), "{name:?}");
        assert!(name.len() > 255, "{} bytes", name.len());
    }

    #[test]
    fn pre_epoch_subsecond_date_stamps_previous_day() {
        use std::time::{Duration, UNIX_EPOCH};
        assert_eq!(unix_seconds_floor(UNIX_EPOCH), 0);
        assert_eq!(
            format_date_utc(unix_seconds_floor(UNIX_EPOCH - Duration::from_millis(500))),
            "1969-12-31"
        );
        assert_eq!(
            format_date_utc(unix_seconds_floor(UNIX_EPOCH - Duration::from_secs(1))),
            "1969-12-31"
        );
        assert_eq!(
            format_date_utc(unix_seconds_floor(UNIX_EPOCH - Duration::from_secs(86_400))),
            "1969-12-31"
        );
        assert_eq!(
            format_date_utc(unix_seconds_floor(
                UNIX_EPOCH - Duration::from_millis(86_400_500)
            )),
            "1969-12-30"
        );
        assert_eq!(
            format_date_utc(unix_seconds_floor(UNIX_EPOCH + Duration::from_millis(500))),
            "1970-01-01"
        );
    }
}
