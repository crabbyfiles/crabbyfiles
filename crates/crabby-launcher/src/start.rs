//! Start-menu depth: pin groups (folders), the Recommended
//! section, all-apps letter jump, section keyboard navigation,
//! and the power/user menu model.
//!
//! The launcher had pinned/recent/frequent lists but Start had
//! no grouping (Windows 11 folders / GNOME app folders), no
//! Recommended merge of recent apps + recent files, no letter
//! jump for All apps, and no shared model for the power/user
//! menu the shell draws. This module is that layer; persistence
//! of groups rides in `LauncherPrefs` (see `persist`).
//!
//! Honest limits: power actions are plans with confirm flags,
//! never executed here (same rule as the shell core session
//! menu); recent files are supplied by the caller (the shell /
//! Explorer recent store), this crate does not scan the disk
//! for them.

use crate::registry::Registry;

/// A named group of pinned app ids, in display order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PinGroup {
    pub name: String,
    pub app_ids: Vec<String>,
}

pub const MAX_PIN_GROUPS: usize = 24;
pub const MAX_GROUP_NAME_CHARS: usize = 48;
pub const MAX_GROUP_APPS: usize = 256;

/// Ordered pin groups. An app id lives in at most one group;
/// pinned apps in no group are "ungrouped" and render first.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StartLayout {
    pub groups: Vec<PinGroup>,
}

fn valid_group_name(name: &str) -> Result<&str, String> {
    // ASCII-space padding only: Unicode whitespace (NBSP etc.)
    // is not trimmed into a name and never lives inside one,
    // so a group cannot spoof another by invisible spacing.
    let name = name.trim_matches(' ');
    if name.is_empty() {
        return Err("group name is empty".into());
    }
    if name.chars().take(MAX_GROUP_NAME_CHARS + 1).count() > MAX_GROUP_NAME_CHARS {
        return Err(format!(
            "group name is longer than {MAX_GROUP_NAME_CHARS} characters"
        ));
    }
    if name
        .chars()
        .any(|c| c.is_control() || (c.is_whitespace() && c != ' ') || crate::is_format_spoof(c))
    {
        return Err("group name contains control or format characters".into());
    }
    // "Work  Files" vs "Work Files" must not be two groups
    // that render as one.
    if name.contains("  ") {
        return Err("group name contains consecutive spaces".into());
    }
    Ok(name)
}

impl StartLayout {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn group_of(&self, app_id: &str) -> Option<usize> {
        self.groups
            .iter()
            .position(|g| g.app_ids.iter().any(|id| id == app_id))
    }

    pub fn create_group(&mut self, name: &str) -> Result<usize, String> {
        let name = valid_group_name(name)?;
        if self.groups.len() >= MAX_PIN_GROUPS {
            return Err(format!("at most {MAX_PIN_GROUPS} pin groups"));
        }
        // Fold the candidate once, not once per group.
        let folded = name.to_lowercase();
        if self.groups.iter().any(|g| g.name.to_lowercase() == folded) {
            return Err(format!("a group named {name:?} already exists"));
        }
        self.groups.push(PinGroup {
            name: name.to_string(),
            app_ids: Vec::new(),
        });
        Ok(self.groups.len() - 1)
    }

    pub fn rename_group(&mut self, index: usize, name: &str) -> Result<(), String> {
        // Index first: renaming a group that does not exist is
        // that error, not a name-collision error.
        if index >= self.groups.len() {
            return Err(format!("no pin group {index}"));
        }
        // Same validation as create: a rename must not smuggle
        // in a name persistence would silently drop.
        let name = valid_group_name(name)?;
        let folded = name.to_lowercase();
        if self
            .groups
            .iter()
            .enumerate()
            .any(|(i, g)| i != index && g.name.to_lowercase() == folded)
        {
            return Err(format!("a group named {name:?} already exists"));
        }
        self.groups[index].name = name.to_string();
        Ok(())
    }

    /// Delete a group; its apps become ungrouped (never
    /// unpinned). Returns the released app ids.
    pub fn delete_group(&mut self, index: usize) -> Result<Vec<String>, String> {
        if index >= self.groups.len() {
            return Err(format!("no pin group {index}"));
        }
        Ok(self.groups.remove(index).app_ids)
    }

    /// Move an app into a group (or out of all groups with
    /// `None`). Removes it from its previous group first, so
    /// the one-group invariant always holds.
    pub fn move_app(&mut self, app_id: &str, group: Option<usize>) -> Result<(), String> {
        if crate::persist::clean_app_id(app_id).is_none() {
            return Err(format!(
                "invalid app id {:?}",
                app_id.chars().take(64).collect::<String>()
            ));
        }
        if let Some(g) = group {
            if g >= self.groups.len() {
                return Err(format!("no pin group {g}"));
            }
            // Already home: keep its position instead of
            // silently reordering it to the end.
            if self.group_of(app_id) == Some(g) {
                return Ok(());
            }
            if self.groups[g].app_ids.len() >= MAX_GROUP_APPS {
                return Err(format!("a pin group holds at most {MAX_GROUP_APPS} apps"));
            }
        }
        for g in &mut self.groups {
            g.app_ids.retain(|id| id != app_id);
        }
        if let Some(g) = group {
            self.groups[g].app_ids.push(app_id.to_string());
        }
        Ok(())
    }

    /// Reorder groups (drag in Start). Out-of-range is an
    /// error, not a silent clamp, so UI bugs surface.
    pub fn move_group(&mut self, from: usize, to: usize) -> Result<(), String> {
        if from >= self.groups.len() || to >= self.groups.len() {
            return Err("group index out of range".into());
        }
        let group = self.groups.remove(from);
        self.groups.insert(to, group);
        Ok(())
    }

    /// Pinned ids in no group, in pin order.
    pub fn ungrouped<'a>(&self, pinned: &'a [String]) -> Vec<&'a str> {
        let mut seen = std::collections::HashSet::new();
        pinned
            .iter()
            .map(String::as_str)
            .filter(|id| seen.insert(*id) && self.group_of(id).is_none())
            .collect()
    }

    /// Drop group entries that are no longer pinned (or no
    /// longer exist), and empty groups. Returns removed count.
    /// Called on load so a stale prefs file cannot resurrect
    /// unpinned apps inside a folder.
    pub fn prune(&mut self, pinned: &[String]) -> usize {
        let pinned_set: std::collections::HashSet<&str> =
            pinned.iter().map(String::as_str).collect();
        let mut removed = 0;
        // One-home invariant and name validity are reimposed
        // here: pub fields / a crafted prefs file may violate
        // both, and prune is the load-time repair point.
        let mut seen_ids: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut seen_names: std::collections::HashSet<String> = std::collections::HashSet::new();
        self.groups.retain(|g| {
            let keep = valid_group_name(&g.name).is_ok_and(|n| n == g.name)
                && seen_names.insert(g.name.to_lowercase());
            if !keep {
                removed += 1;
            }
            keep
        });
        if self.groups.len() > MAX_PIN_GROUPS {
            removed += self.groups.len() - MAX_PIN_GROUPS;
            self.groups.truncate(MAX_PIN_GROUPS);
        }
        for g in &mut self.groups {
            let before = g.app_ids.len();
            g.app_ids.retain(|id| {
                pinned_set.contains(id.as_str())
                    && crate::persist::clean_app_id(id).is_some()
                    && seen_ids.insert(id.clone())
            });
            g.app_ids.truncate(MAX_GROUP_APPS);
            removed += before - g.app_ids.len();
        }
        let before = self.groups.len();
        self.groups.retain(|g| !g.app_ids.is_empty());
        removed + (before - self.groups.len())
    }

    /// Serialize as `group\t<escaped name>\t<id,id,...>` lines
    /// (the LauncherPrefs file format extension).
    pub fn serialize_lines(&self) -> String {
        // Only writer-shaped lines leave here, even if pub
        // fields were filled directly: an id containing a
        // comma/tab/newline must never inject extra ids or
        // store records, and an invalid group name is dropped
        // rather than escaped into a different group.
        let mut out = String::new();
        let mut seen_ids: std::collections::HashSet<&str> = std::collections::HashSet::new();
        let mut seen_names: std::collections::HashSet<String> = std::collections::HashSet::new();
        for g in self.groups.iter().take(MAX_PIN_GROUPS) {
            if !valid_group_name(&g.name).is_ok_and(|n| n == g.name)
                || !seen_names.insert(g.name.to_lowercase())
            {
                continue;
            }
            let ids: Vec<&str> = g
                .app_ids
                .iter()
                .map(String::as_str)
                .filter(|id| crate::persist::clean_app_id(id).is_some() && seen_ids.insert(id))
                .take(MAX_GROUP_APPS)
                .collect();
            out.push_str(&format!("group\t{}\t{}\n", escape(&g.name), ids.join(",")));
        }
        out
    }

    pub fn parse_line(line: &str) -> Option<PinGroup> {
        if line.chars().take(8_193).count() > 8_192 {
            return None;
        }
        let mut parts = line.split('\t');
        if parts.next()? != "group" {
            return None;
        }
        // Exactly the writer shape: group, escaped name, ids
        // (ids may be empty, but the field must be present).
        let name = unescape(parts.next()?)?;
        let ids = parts.next()?;
        if parts.next().is_some() {
            return None; // extra field: not a line we wrote
        }
        if !valid_group_name(&name).is_ok_and(|n| n == name) {
            return None;
        }
        let app_ids = if ids.is_empty() {
            Vec::new()
        } else {
            let mut v: Vec<String> = Vec::new();
            let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
            for id in ids.split(',') {
                if v.len() >= MAX_GROUP_APPS {
                    return None; // more ids than the writer emits
                }
                let id = crate::persist::clean_app_id(id)?;
                if !seen.insert(id.clone()) {
                    return None; // duplicate id: not a line we wrote
                }
                v.push(id);
            }
            v
        };
        Some(PinGroup { name, app_ids })
    }
}

fn escape(s: &str) -> String {
    // One pass, one allocation (was five replace passes,
    // each rescanning and reallocating the whole string).
    // Output is byte-identical: '%' is escaped in the same
    // pass that introduces the other escapes, so introduced
    // '%' characters are never re-escaped.
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '%' => out.push_str("%25"),
            '\t' => out.push_str("%09"),
            '\n' => out.push_str("%0A"),
            '\r' => out.push_str("%0D"),
            ',' => out.push_str("%2C"),
            _ => out.push(c),
        }
    }
    out
}

/// Strict inverse of `escape`: only the five uppercase escapes
/// the writer emits; a bare/lowercase/unknown `%` escape or a
/// raw comma (which the writer always escapes) is refused
/// rather than repaired into a different group name.
fn unescape(s: &str) -> Option<String> {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        match c {
            '%' => {
                let a = chars.next()?;
                let b = chars.next()?;
                out.push(match (a, b) {
                    ('2', '5') => '%',
                    ('0', '9') => '\t',
                    ('0', 'A') => '\n',
                    ('0', 'D') => '\r',
                    ('2', 'C') => ',',
                    _ => return None,
                });
            }
            ',' | '\t' | '\n' | '\r' => return None,
            c => out.push(c),
        }
    }
    Some(out)
}

// ---------- Recommended ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RecommendedKind {
    App,
    File,
}

/// A recent file supplied by the caller (Explorer recent
/// store / shell). `path` is display + open target; this crate
/// never reads it.
#[derive(Clone, PartialEq, Eq)]
pub struct RecentFile {
    pub path: String,
    pub opened_unix: i64,
}

#[derive(Clone, PartialEq)]
pub struct RecommendedItem {
    pub kind: RecommendedKind,
    /// App id or file path.
    pub id: String,
    pub title: String,
    pub subtitle: String,
    pub at_unix: i64,
    pub score: i64,
}

impl std::fmt::Debug for RecentFile {
    /// Full paths are user data; logs get the basename only.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let base = self.path.rsplit(['/', '\\']).next().unwrap_or("");
        f.debug_struct("RecentFile")
            .field("path", &crate::launch::safe_label(base))
            .field("opened_unix", &self.opened_unix)
            .finish()
    }
}

impl std::fmt::Debug for RecommendedItem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecommendedItem")
            .field("kind", &self.kind)
            .field(
                "id",
                &match self.kind {
                    RecommendedKind::App => self.id.as_str(),
                    RecommendedKind::File => "<path>",
                },
            )
            .field("title", &crate::launch::safe_label(&self.title))
            .field("at_unix", &self.at_unix)
            .field("score", &self.score)
            .finish()
    }
}

/// Merge recent apps and recent files into one Recommended
/// list, newest first with a small frecency bonus for apps
/// launched often. Pinned apps can be hidden (Windows hides
/// nothing; GNOME-style layouts prefer hiding duplicates).
/// Future timestamps (clock skew) clamp to `now`.
pub fn recommended(
    reg: &Registry,
    recent_files: &[RecentFile],
    now_unix: i64,
    limit: usize,
    hide_pinned: bool,
) -> Vec<RecommendedItem> {
    if now_unix <= 0 || limit == 0 {
        return Vec::new();
    }
    let limit = limit.min(256);
    let mut out: Vec<RecommendedItem> = Vec::new();
    // Index once: per-usage-row linear pin/app scans were
    // quadratic in a forged registry (usage x pinned/apps).
    let by_id = reg.by_id_index();
    // Cap every scan at the registry's own bounds: fields
    // are pub, so a forged registry (megabyte pin/usage ids,
    // a million usage rows) must not make one Recommended
    // call hash/clone/sort unbounded state to return at
    // most 256 items. With usage capped, `out` is bounded
    // by MAX_USAGE_ROWS + the 4,096 recent-file scan below
    // before the sort.
    let pinned: std::collections::HashSet<&str> = reg
        .pinned
        .iter()
        .take(crate::persist::MAX_PINS)
        .filter(|id| id.len() <= crate::persist::MAX_ID_CHARS * 4)
        .map(String::as_str)
        .collect();
    for (id, usage) in reg.usage.iter().take(crate::persist::MAX_USAGE_ROWS) {
        if id.len() > crate::persist::MAX_ID_CHARS * 4 {
            continue;
        }
        if usage.last_launched_unix <= 0 || usage.launches == 0 {
            continue;
        }
        if hide_pinned && pinned.contains(id.as_str()) {
            continue;
        }
        let Some(app) = by_id.get(id.as_str()).copied() else {
            continue;
        };
        // Entry names are capped at registration; a forged
        // overlong name is skipped without scanning it whole.
        if app.name.len() > 1024
            || app.name.trim().is_empty()
            || app
                .name
                .chars()
                .any(|c| c.is_control() || crate::is_format_spoof(c))
        {
            continue;
        }
        let at = usage.last_launched_unix.min(now_unix);
        // Recency dominates; launches break near-ties.
        let score = at.saturating_add((usage.launches.min(50) as i64) * 60);
        out.push(RecommendedItem {
            kind: RecommendedKind::App,
            id: id.clone(),
            title: app.name.clone(),
            subtitle: "App".into(),
            at_unix: at,
            score,
        });
    }
    // Bounded scan and path shape: a Recommended file item is
    // an open target, so a URL/scheme or padded/trailing-slash
    // path (displayed as one file, opened as another) is
    // skipped, not repaired.
    for f in recent_files.iter().take(4_096) {
        // Byte-length gate before `trim`: a path past
        // 4,096 * 4 bytes necessarily exceeds the 4,096-char
        // cap below, and `trim` would otherwise walk a
        // megabyte all-space path whole before refusing it.
        if f.path.len() > 4_096 * 4
            || f.path.trim().is_empty()
            || f.path.trim() != f.path
            || f.path.chars().take(4_097).count() > 4_096
            || f.path.contains("://")
            || f.path.ends_with(['/', '\\'])
            || f.opened_unix <= 0
            || f.path
                .chars()
                .any(|c| c.is_control() || crate::is_format_spoof(c))
        {
            continue;
        }
        let at = f.opened_unix.min(now_unix);
        let title = f
            .path
            .rsplit(['/', '\\'])
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or(&f.path)
            .to_string();
        out.push(RecommendedItem {
            kind: RecommendedKind::File,
            id: f.path.clone(),
            title,
            subtitle: f.path.clone(),
            at_unix: at,
            score: at,
        });
    }
    out.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then(a.title.cmp(&b.title))
            .then(a.id.cmp(&b.id))
    });
    // Duplicates need not be adjacent after sorting (same file
    // opened at different times); keep the newest of each.
    // Keep-mask first so dedup borrows ids instead of
    // cloning every one into the seen set.
    let keep: Vec<bool> = {
        let mut seen = std::collections::HashSet::new();
        out.iter()
            .map(|item| seen.insert((item.kind, item.id.as_str())))
            .collect()
    };
    let mut keep = keep.into_iter();
    out.retain(|_| keep.next().unwrap_or(false));
    out.truncate(limit);
    out
}

// ---------- All-apps letter jump ----------

/// First index per initial letter over name-sorted apps, for
/// the All-apps A-Z jump rail. Non-letter initials group
/// under '#', which sorts first.
pub fn letter_index(names: &[&str]) -> Vec<(char, usize)> {
    let mut out: Vec<(char, usize)> = Vec::new();
    let mut seen: std::collections::HashSet<char> = std::collections::HashSet::new();
    // Bounded scan: the registry caps apps well below this;
    // a forged name list (or megabyte of leading spaces in
    // one name) cannot stall the jump rail. An initial past
    // the bounded leading-whitespace scan groups under '#'.
    for (i, name) in names.iter().take(8192).enumerate() {
        let key = name
            .chars()
            .take(65)
            .find(|c| !c.is_whitespace())
            // A format-spoof initial groups under '#', never
            // under the letter it pretends to start with.
            .filter(|c| c.is_alphabetic() && !crate::is_format_spoof(*c))
            .and_then(|c| c.to_uppercase().next())
            .unwrap_or('#');
        if seen.insert(key) {
            out.push((key, i));
        }
    }
    out
}

// ---------- Start section keyboard navigation ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartSection {
    Search,
    Pinned,
    Recommended,
    AllApps,
    UserPower,
}

/// Keyboard focus across Start sections: Tab moves section to
/// section (skipping empty ones), arrows move inside the
/// section grid. The GUI renders `section`/`index`; this
/// model owns the movement rules.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StartFocus {
    pub section: StartSection,
    pub index: usize,
    /// Item counts per section, in tab order.
    counts: [(StartSection, usize); 5],
    pub cols: usize,
}

impl StartFocus {
    pub fn new(pinned: usize, recommended: usize, all_apps: usize, cols: usize) -> Self {
        StartFocus {
            section: StartSection::Search,
            index: 0,
            counts: [
                (StartSection::Search, 1),
                (StartSection::Pinned, pinned),
                (StartSection::Recommended, recommended),
                (StartSection::AllApps, all_apps),
                (StartSection::UserPower, 2),
            ],
            cols: cols.clamp(1, 256),
        }
    }

    fn count(&self, section: StartSection) -> usize {
        self.counts
            .iter()
            .find(|(s, _)| *s == section)
            .map(|(_, n)| *n)
            .unwrap_or(0)
    }

    pub fn tab(&mut self, forward: bool) -> StartSection {
        let order: Vec<StartSection> = self
            .counts
            .iter()
            .filter(|(_, n)| *n > 0)
            .map(|(s, _)| *s)
            .collect();
        if order.is_empty() {
            return self.section;
        }
        // Current section may be empty (pub field / counts
        // changed): enter at the first/last live section
        // instead of skipping one.
        let next = match order.iter().position(|s| *s == self.section) {
            Some(pos) if forward => (pos + 1) % order.len(),
            Some(pos) => (pos + order.len() - 1) % order.len(),
            None if forward => 0,
            None => order.len() - 1,
        };
        self.section = order[next];
        self.index = 0;
        self.section
    }

    pub fn move_right(&mut self) -> usize {
        let n = self.count(self.section);
        self.index = if n > 0 {
            self.index.saturating_add(1).min(n - 1)
        } else {
            0
        };
        self.index
    }
    pub fn move_left(&mut self) -> usize {
        let n = self.count(self.section);
        self.index = if n > 0 {
            self.index.min(n - 1).saturating_sub(1)
        } else {
            0
        };
        self.index
    }
    pub fn move_down(&mut self) -> usize {
        let n = self.count(self.section);
        if n == 0 {
            self.index = 0;
        } else if self.index.saturating_add(self.cols) < n {
            self.index = self.index.saturating_add(self.cols);
        } else {
            self.index = self.index.min(n - 1);
        }
        self.index
    }
    pub fn move_up(&mut self) -> usize {
        let n = self.count(self.section);
        self.index = if n > 0 {
            self.index.min(n - 1).saturating_sub(self.cols)
        } else {
            0
        };
        self.index
    }
}

// ---------- power / user menu ----------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PowerMenuItem {
    pub id: &'static str,
    pub label: &'static str,
    pub requires_confirm: bool,
    pub destructive: bool,
}

/// Start power menu. Sign-out/restart/shut-down confirm;
/// lock/sleep do not. Execution is the session backend's job
/// (logind/Win32), never this crate's.
pub fn power_menu(can_switch_user: bool) -> Vec<PowerMenuItem> {
    let mut items = vec![
        PowerMenuItem {
            id: "lock",
            label: "Lock",
            requires_confirm: false,
            destructive: false,
        },
        PowerMenuItem {
            id: "sleep",
            label: "Sleep",
            requires_confirm: false,
            destructive: false,
        },
    ];
    if can_switch_user {
        items.push(PowerMenuItem {
            id: "switch-user",
            label: "Switch user",
            requires_confirm: false,
            destructive: false,
        });
    }
    items.extend([
        PowerMenuItem {
            id: "sign-out",
            label: "Sign out",
            requires_confirm: true,
            destructive: false,
        },
        PowerMenuItem {
            id: "restart",
            label: "Restart",
            requires_confirm: true,
            destructive: true,
        },
        PowerMenuItem {
            id: "shut-down",
            label: "Shut down",
            requires_confirm: true,
            destructive: true,
        },
    ]);
    items
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::Usage;

    #[test]
    fn groups_one_home_invariant_and_prune() {
        let mut layout = StartLayout::new();
        let work = layout.create_group("Work").unwrap();
        let play = layout.create_group("Play").unwrap();
        assert!(layout.create_group("work").is_err());
        layout.move_app("suite:files", Some(work)).unwrap();
        layout.move_app("suite:files", Some(play)).unwrap();
        assert_eq!(layout.group_of("suite:files"), Some(play));
        assert!(layout.groups[work].app_ids.is_empty());
        layout.move_app("suite:mail", Some(work)).unwrap();
        let pinned = vec!["suite:files".to_string(), "suite:notes".to_string()];
        assert_eq!(layout.ungrouped(&pinned), vec!["suite:notes"]);
        // mail no longer pinned: pruned, empty Work group dropped.
        assert!(layout.prune(&pinned) >= 1);
        assert_eq!(layout.groups.len(), 1);
        assert_eq!(layout.groups[0].name, "Play");
        let released = layout.delete_group(0).unwrap();
        assert_eq!(released, vec!["suite:files".to_string()]);
    }

    #[test]
    fn group_rename_reorder_and_serialize() {
        let mut layout = StartLayout::new();
        layout.create_group("A, one").unwrap();
        layout.create_group("B").unwrap();
        layout.move_app("suite:files", Some(0)).unwrap();
        layout.rename_group(1, "Bee").unwrap();
        assert!(layout.rename_group(1, "a, one").is_err());
        layout.move_group(1, 0).unwrap();
        assert_eq!(layout.groups[0].name, "Bee");
        assert!(layout.move_group(0, 9).is_err());
        let text = layout.serialize_lines();
        let parsed: Vec<PinGroup> = text.lines().filter_map(StartLayout::parse_line).collect();
        assert_eq!(parsed, layout.groups);
    }

    #[test]
    fn recommended_merges_apps_and_files() {
        let mut reg = Registry::with_suite();
        let some_id = reg.apps[0].id.clone();
        reg.usage.insert(
            some_id.clone(),
            Usage {
                launches: 10,
                last_launched_unix: 1_000,
            },
        );
        let files = vec![
            RecentFile {
                path: "/home/u/Documents/Report.pdf".into(),
                opened_unix: 2_000,
            },
            RecentFile {
                path: String::new(),
                opened_unix: 3_000,
            },
            RecentFile {
                path: "C:\\Users\\u\\Notes.txt".into(),
                opened_unix: 500,
            },
        ];
        let rec = recommended(&reg, &files, 10_000, 10, false);
        assert_eq!(rec.len(), 3);
        assert_eq!(rec[0].title, "Report.pdf");
        assert_eq!(rec[0].kind, RecommendedKind::File);
        assert!(rec
            .iter()
            .any(|r| r.id == some_id && r.kind == RecommendedKind::App));
        // Future timestamps clamp to now.
        let future = vec![RecentFile {
            path: "/x/y.txt".into(),
            opened_unix: 99_999,
        }];
        assert_eq!(
            recommended(&reg, &future, 10_000, 5, false)[0].at_unix,
            10_000
        );
    }

    #[test]
    fn letter_index_and_start_focus() {
        let names = ["#tag", "Alpha", "apple", "Beta", "Zoo"];
        assert_eq!(
            letter_index(&names),
            vec![('#', 0), ('A', 1), ('B', 3), ('Z', 4)]
        );
        let mut focus = StartFocus::new(6, 0, 20, 3);
        assert_eq!(focus.tab(true), StartSection::Pinned);
        // Recommended is empty: skipped.
        assert_eq!(focus.tab(true), StartSection::AllApps);
        assert_eq!(focus.tab(false), StartSection::Pinned);
        assert_eq!(focus.move_down(), 3);
        assert_eq!(focus.move_down(), 3);
        assert_eq!(focus.move_up(), 0);
        assert_eq!(focus.move_right(), 1);
    }

    #[test]
    fn power_menu_confirm_rules() {
        let menu = power_menu(true);
        assert_eq!(menu.len(), 6);
        assert!(
            menu.iter()
                .find(|i| i.id == "shut-down")
                .unwrap()
                .destructive
        );
        assert!(
            !menu
                .iter()
                .find(|i| i.id == "lock")
                .unwrap()
                .requires_confirm
        );
        assert_eq!(power_menu(false).len(), 5);
    }
}

#[cfg(test)]
mod proof61_tests {
    use super::*;

    #[test]
    fn proof61_group_validation_and_recommended_dedupe() {
        let mut layout = StartLayout::new();
        assert!(layout.create_group("Work\u{202e}evil").is_err());
        let work = layout.create_group("Work").unwrap();
        assert!(layout
            .rename_group(work, &"x".repeat(MAX_GROUP_NAME_CHARS + 1))
            .is_err());
        assert!(layout.rename_group(work, "Bad\u{1b}[31m").is_err());
        assert!(layout.rename_group(work, "Bad\u{202e}name").is_err());
        assert_eq!(layout.groups[work].name, "Work");
        for bad_id in ["", "a,b", "a b", "a\u{202e}b"] {
            assert!(layout.move_app(bad_id, Some(work)).is_err(), "{bad_id:?}");
        }
        assert!(layout.groups[work].app_ids.is_empty());

        let reg = Registry::with_suite();
        let files = vec![
            RecentFile {
                path: "/docs/report.pdf".into(),
                opened_unix: 2_000,
            },
            RecentFile {
                path: "/docs/other.pdf".into(),
                opened_unix: 1_500,
            },
            RecentFile {
                path: "/docs/report.pdf".into(),
                opened_unix: 1_000,
            },
            RecentFile {
                path: "/docs/epoch.pdf".into(),
                opened_unix: 0,
            },
            RecentFile {
                path: "/docs/negative.pdf".into(),
                opened_unix: -5,
            },
        ];
        let rec = recommended(&reg, &files, 10_000, 10, false);
        assert_eq!(rec.len(), 2, "{rec:?}");
        assert_eq!(rec[0].id, "/docs/report.pdf");
        assert_eq!(rec[0].at_unix, 2_000);
    }
}

#[cfg(test)]
mod proof137_tests {
    use super::*;
    #[test]
    fn proof137_group_line_exact_escape_and_name() {
        assert!(
            StartLayout::parse_line("group\tWork").is_none(),
            "ids field required"
        );
        assert!(
            StartLayout::parse_line("group\tWork\ta,a").is_none(),
            "dup id"
        );
        assert!(StartLayout::parse_line("group\tWo%ZZrk\ta").is_none());
        assert!(
            StartLayout::parse_line("group\tWo%2crk\ta").is_none(),
            "lowercase escape"
        );
        assert!(
            StartLayout::parse_line("group\tWo,rk\ta").is_none(),
            "raw comma"
        );
        assert!(StartLayout::parse_line("group\t\u{a0}Work\ta").is_none());
        assert!(StartLayout::parse_line("group\tMy\u{a0}Work\ta").is_none());
        assert!(StartLayout::parse_line("group\t Work \ta").is_none());
        assert!(
            StartLayout::parse_line("group\tMy%2C Work%\ta,b").is_none(),
            "trailing bare %"
        );
        let ok = StartLayout::parse_line("group\tMy%2C Work\ta,b").unwrap();
        assert_eq!(ok.name, "My, Work");
        assert_eq!(ok.app_ids, vec!["a", "b"]);
        let mut layout = StartLayout::new();
        assert!(layout.create_group("\u{a0}Work").is_err());
        assert!(layout.create_group("My\u{a0}Work").is_err());
        assert!(layout.create_group(" Work ").is_ok());
    }
}

#[cfg(test)]
mod depth_tests {
    use super::*;

    #[test]
    fn depth_serialize_cannot_inject_records() {
        // Pub fields filled directly with hostile values:
        // serialize emits only writer-shaped lines.
        let layout = StartLayout {
            groups: vec![
                PinGroup {
                    name: "Work".into(),
                    app_ids: vec![
                        "suite:files".into(),
                        "a,b".into(),
                        "x\ngroup\tEvil\tsuite:mail".into(),
                        "suite:files".into(),
                    ],
                },
                PinGroup {
                    name: "Bad\u{1b}[31m".into(),
                    app_ids: vec!["suite:mail".into()],
                },
                PinGroup {
                    name: "work".into(),
                    app_ids: vec!["suite:notes".into()],
                },
            ],
        };
        let text = layout.serialize_lines();
        assert_eq!(text, "group\tWork\tsuite:files\n", "{text:?}");
        assert!(StartLayout::parse_line("group\tWork  Files\ta").is_none());
        let ids: Vec<String> = (0..=MAX_GROUP_APPS).map(|i| format!("app:{i}")).collect();
        let many = format!("group\tWork\t{}", ids.join(","));
        assert!(StartLayout::parse_line(&many).is_none());
    }

    #[test]
    fn depth_group_name_and_move_rules() {
        let mut layout = StartLayout::new();
        assert!(layout.create_group("Work  Files").is_err());
        let g = layout.create_group("Café").unwrap();
        assert!(layout.create_group("CAFÉ").is_err());
        assert!(layout.rename_group(99, "Café").is_err());
        layout.move_app("suite:files", Some(g)).unwrap();
        layout.move_app("suite:mail", Some(g)).unwrap();
        layout.move_app("suite:files", Some(g)).unwrap();
        assert_eq!(layout.groups[g].app_ids, vec!["suite:files", "suite:mail"]);
        // Full group refuses a new app.
        layout.groups[g].app_ids = (0..MAX_GROUP_APPS).map(|i| format!("app:{i}")).collect();
        assert!(layout.move_app("suite:notes", Some(g)).is_err());
    }

    #[test]
    fn depth_prune_reimposes_one_home() {
        let mut layout = StartLayout {
            groups: vec![
                PinGroup {
                    name: "A".into(),
                    app_ids: vec!["suite:files".into(), "suite:mail".into()],
                },
                PinGroup {
                    name: "B".into(),
                    app_ids: vec!["suite:files".into(), "suite:notes".into()],
                },
                PinGroup {
                    name: "Bad\u{202e}".into(),
                    app_ids: vec!["suite:clock".into()],
                },
            ],
        };
        let pinned: Vec<String> = ["suite:files", "suite:mail", "suite:notes", "suite:clock"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        layout.prune(&pinned);
        assert_eq!(layout.groups.len(), 2);
        assert_eq!(layout.group_of("suite:files"), Some(0));
        assert_eq!(layout.groups[1].app_ids, vec!["suite:notes"]);
    }

    #[test]
    fn depth_recommended_bounds_and_redaction() {
        let reg = Registry::with_suite();
        let files = vec![
            RecentFile {
                path: "https://example.com/x.pdf".into(),
                opened_unix: 100,
            },
            RecentFile {
                path: " /docs/padded.pdf".into(),
                opened_unix: 100,
            },
            RecentFile {
                path: "/docs/".into(),
                opened_unix: 100,
            },
            RecentFile {
                path: "/home/u/secret-report.pdf".into(),
                opened_unix: 100,
            },
        ];
        let rec = recommended(&reg, &files, 1_000, 10, false);
        assert_eq!(rec.len(), 1, "{rec:?}");
        assert!(!format!("{:?}", rec[0]).contains("/home/u"));
        assert!(recommended(&reg, &files, 0, 10, false).is_empty());
        assert!(recommended(&reg, &files, 1_000, 0, false).is_empty());
    }

    #[test]
    fn depth_focus_clamps_and_enters_live_section() {
        let mut focus = StartFocus::new(6, 0, 20, 3);
        focus.section = StartSection::Recommended; // empty
        focus.index = 999;
        assert_eq!(focus.tab(true), StartSection::Search);
        focus.section = StartSection::Pinned;
        focus.index = 999;
        assert_eq!(focus.move_left(), 4);
        focus.index = 999;
        assert_eq!(focus.move_up(), 2);
    }
}

#[cfg(test)]
mod lane3_1511_tests {
    use super::*;
    use crate::registry::Usage;

    #[test]
    fn recommended_and_letter_index_bounds() {
        let mut reg = Registry::with_suite();
        let id = reg.apps[0].id.clone();
        reg.pinned = vec![id.clone()];
        reg.usage.insert(
            id.clone(),
            Usage {
                launches: 3,
                last_launched_unix: 1_000,
            },
        );
        // Pinned hidden via the indexed set; shown otherwise.
        assert!(recommended(&reg, &[], 10_000, 10, true).is_empty());
        assert_eq!(recommended(&reg, &[], 10_000, 10, false).len(), 1);
        // Forged overlong app name is skipped, not scanned.
        reg.apps[0].name = "x".repeat(1_000_000);
        assert!(recommended(&reg, &[], 10_000, 10, false).is_empty());
        // Letter index: bounded leading-whitespace scan.
        let padded = " ".repeat(100_000) + "Alpha";
        assert_eq!(
            letter_index(&[padded.as_str(), "Beta"]),
            vec![('#', 0), ('B', 1)]
        );
        assert_eq!(letter_index(&["  Alpha"]), vec![('A', 0)]);
    }

    #[test]
    fn remy_2615_recommended_forged_registry_is_bounded() {
        let mut reg = Registry::with_suite();
        let id = reg.apps[0].id.clone();
        // Megabyte pin/usage ids and a usage flood past the
        // registry cap: none may be hashed/cloned/sorted
        // whole, and the real row still surfaces.
        reg.pinned = vec!["p".repeat(1_000_000)];
        for i in 0..(crate::persist::MAX_USAGE_ROWS + 64) {
            reg.usage.insert(
                format!("forged:{i:06}"),
                Usage {
                    launches: 1,
                    last_launched_unix: 9_999,
                },
            );
        }
        reg.usage.insert(
            "u".repeat(1_000_000),
            Usage {
                launches: 1,
                last_launched_unix: 9_999,
            },
        );
        reg.usage.insert(
            id.clone(),
            Usage {
                launches: 3,
                last_launched_unix: 1_000,
            },
        );
        // Usage iteration is by id: "forged:..." rows fill
        // the cap before "suite:..." is reached, so the
        // result is bounded and empty rather than a flood.
        let rec = recommended(&reg, &[], 10_000, 256, true);
        assert!(rec.len() <= 256);
        // Without the flood, the real row surfaces and a
        // megabyte pin does not hide it.
        reg.usage.retain(|k, _| k == &id);
        let rec = recommended(&reg, &[], 10_000, 10, true);
        assert_eq!(rec.len(), 1);
        assert_eq!(rec[0].id, id);
    }

    #[test]
    fn remy_2615_recommended_path_byte_gate_before_trim() {
        let reg = Registry::with_suite();
        // Megabyte all-space paths are refused by the byte
        // gate before `trim` can walk them; a normal recent
        // file still surfaces.
        let files = vec![
            RecentFile {
                path: " ".repeat(1_000_000),
                opened_unix: 100,
            },
            RecentFile {
                path: format!("/docs/{}.pdf", "a".repeat(20_000)),
                opened_unix: 100,
            },
            RecentFile {
                path: "/docs/report.pdf".into(),
                opened_unix: 100,
            },
        ];
        let rec = recommended(&reg, &files, 1_000, 10, false);
        assert_eq!(rec.len(), 1, "{rec:?}");
        assert_eq!(rec[0].id, "/docs/report.pdf");
    }
}
