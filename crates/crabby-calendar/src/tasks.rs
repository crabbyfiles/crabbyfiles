//! Calendar Leap-3: tasks (RFC 5545 `VTODO`) and free-slot
//! planning.
//!
//! Until now `VTODO` components arriving over CalDAV or in an
//! imported `.ics` were skipped (handled, not failures — but
//! also not shown). This module gives them a real model:
//! bounded parse/write of `VTODO` inside a `VCALENDAR`, status /
//! priority / percent-complete, due-date queries (overdue,
//! due today, upcoming), and completion transitions. Unknown
//! properties are preserved verbatim in `extra` so a round-trip
//! never silently drops server data; nested `VALARM`s are
//! counted and preserved as raw lines for the same reason.
//!
//! Leap-5: `VTODO` recurrence. An `RRULE` on a task is modelled
//! (it previously round-tripped unmodelled inside `extra`):
//! parse/write through the same RRULE text as events, next-
//! occurrence queries, and complete-and-advance (completing one
//! instance yields the next instance with DTSTART/DUE shifted
//! and COUNT decremented, per RFC 5545 recurring-VTODO
//! practice).
//!
//! Leap-6: task `EXDATE`/`RDATE` modelled (multi-value,
//! `VALUE=DATE`, RDATE `PERIOD` starts), honoured by
//! occurrence expansion and complete-and-advance, with
//! skip/add-occurrence helpers for a GUI surface; a line
//! with any unparseable value stays verbatim in `extra`
//! (never half-modelled).
//!
//! Leap-7: `RELATED-TO` relations modelled (RFC 5545
//! `PARENT` default, RFC 9253 `CHILD`/`DEPENDS-ON`) with
//! blocked-by / ready queries and dependency-cycle
//! detection, plus a CalDAV task-collection sync planner
//! ([`plan_task_sync`]: conditional PUT/DELETE/download/
//! conflict decisions from local tasks, remote resources,
//! and last-synced content hashes). Honest limits: library
//! model + planner only — no GUI surface, and no live
//! CalDAV transport round for tasks yet (the planner's
//! decisions are what a transport would execute).
//!
//! Free-slot planning answers "when can we meet for N minutes
//! inside working hours?" from the store's merged free/busy
//! spans — deterministic, bounded, and honest about the frame:
//! all times are wall-clock in the caller's frame, matching
//! [`crate::model::CalendarStore::free_busy`].

use crate::datetime::{Date, DateTime, Weekday};
use crate::ics::{escape_text, format_rrule, parse_rrule, unescape_text};
use crate::model::{CalendarStore, Event, RecurrenceRule};

/// Bounds (Leap-2 discipline): a hostile `.ics` cannot grow
/// memory without limit through the task path either.
pub const MAX_TASKS: usize = 4096;
pub const MAX_TASK_TEXT: usize = 8192;
pub const MAX_TASK_EXTRA_LINES: usize = 64;
/// Cap on modelled EXDATE+RDATE values per task (Leap-6).
pub const MAX_TASK_RECURRENCE_DATES: usize = 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TaskStatus {
    NeedsAction,
    InProcess,
    Completed,
    Cancelled,
}

impl TaskStatus {
    pub fn ics_name(self) -> &'static str {
        match self {
            TaskStatus::NeedsAction => "NEEDS-ACTION",
            TaskStatus::InProcess => "IN-PROCESS",
            TaskStatus::Completed => "COMPLETED",
            TaskStatus::Cancelled => "CANCELLED",
        }
    }
    pub fn from_ics_name(s: &str) -> Option<TaskStatus> {
        match s.trim().to_ascii_uppercase().as_str() {
            "NEEDS-ACTION" => Some(TaskStatus::NeedsAction),
            "IN-PROCESS" => Some(TaskStatus::InProcess),
            "COMPLETED" => Some(TaskStatus::Completed),
            "CANCELLED" => Some(TaskStatus::Cancelled),
            _ => None,
        }
    }
    pub fn is_open(self) -> bool {
        matches!(self, TaskStatus::NeedsAction | TaskStatus::InProcess)
    }
}

/// RFC 5545 `RELATED-TO` relation type (RFC 9253 adds
/// `CHILD`/`DEPENDS-ON`; absent `RELTYPE` means `PARENT`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TaskRelType {
    Parent,
    Child,
    DependsOn,
}

impl TaskRelType {
    pub fn ics_name(self) -> &'static str {
        match self {
            TaskRelType::Parent => "PARENT",
            TaskRelType::Child => "CHILD",
            TaskRelType::DependsOn => "DEPENDS-ON",
        }
    }
    pub fn from_ics_name(s: &str) -> Option<TaskRelType> {
        match s.trim().to_ascii_uppercase().as_str() {
            "PARENT" => Some(TaskRelType::Parent),
            "CHILD" => Some(TaskRelType::Child),
            "DEPENDS-ON" => Some(TaskRelType::DependsOn),
            _ => None,
        }
    }
}

/// One modelled `RELATED-TO` line: this task relates to the
/// task with `uid` in the named way.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TaskRelation {
    pub reltype: TaskRelType,
    pub uid: String,
}

pub const MAX_TASK_RELATIONS: usize = 64;

#[derive(Clone, Debug, PartialEq)]
pub struct Task {
    pub uid: String,
    pub calendar_id: String,
    pub summary: String,
    pub description: String,
    pub location: String,
    pub status: TaskStatus,
    /// RFC 5545 priority 0 (undefined) ..= 9 (lowest); 1 highest.
    pub priority: u8,
    /// 0..=100.
    pub percent_complete: u8,
    pub due: Option<DateTime>,
    pub due_all_day: bool,
    pub starts: Option<DateTime>,
    pub completed_at: Option<DateTime>,
    pub categories: Vec<String>,
    /// RFC 5545 `RRULE` (Leap-5). The recurrence set is
    /// anchored at `starts` when present, else at `due`;
    /// completing an instance advances both by the occurrence
    /// delta (see [`Task::complete_recurring`]).
    pub recurrence: Option<RecurrenceRule>,
    /// Occurrence anchors removed from the series (EXDATE,
    /// Leap-6), sorted/deduped on write.
    pub exdates: Vec<DateTime>,
    /// Extra occurrence anchors added to the series (RDATE,
    /// Leap-6); an RDATE-only task's set is DTSTART/DUE
    /// anchor plus these, minus EXDATEs.
    pub rdates: Vec<DateTime>,
    /// Modelled `RELATED-TO` relations (Leap-7).
    pub relations: Vec<TaskRelation>,
    /// Unknown properties / nested components, verbatim lines,
    /// re-emitted on write (bounded).
    pub extra: Vec<String>,
}

impl Task {
    pub fn new(
        uid: impl Into<String>,
        calendar_id: impl Into<String>,
        summary: impl Into<String>,
    ) -> Task {
        Task {
            uid: uid.into(),
            calendar_id: calendar_id.into(),
            summary: summary.into(),
            description: String::new(),
            location: String::new(),
            status: TaskStatus::NeedsAction,
            priority: 0,
            percent_complete: 0,
            due: None,
            due_all_day: false,
            starts: None,
            completed_at: None,
            categories: Vec::new(),
            recurrence: None,
            exdates: Vec::new(),
            rdates: Vec::new(),
            relations: Vec::new(),
            extra: Vec::new(),
        }
    }

    pub fn validate(&self) -> Vec<String> {
        let mut problems = Vec::new();
        if self.uid.trim().is_empty() {
            problems.push("task uid is empty".into());
        }
        if self.summary.trim().is_empty() {
            problems.push("task summary is empty".into());
        }
        if self.priority > 9 {
            problems.push(format!("priority {} out of range 0..=9", self.priority));
        }
        if self.percent_complete > 100 {
            problems.push(format!(
                "percent-complete {} out of range 0..=100",
                self.percent_complete
            ));
        }
        if self.status == TaskStatus::Completed && self.percent_complete != 100 {
            problems.push("completed task should be 100% complete".into());
        }
        if let (Some(start), Some(due)) = (self.starts, self.due) {
            if due < start {
                problems.push("task due before its start".into());
            }
        }
        if self.recurrence.is_some() && self.starts.is_none() && self.due.is_none() {
            problems.push("recurring task needs a DTSTART or DUE to anchor the RRULE".into());
        }
        if let Some(rule) = &self.recurrence {
            if rule.interval == 0 {
                problems.push("task recurrence interval must be >= 1".into());
            }
            if rule.count == Some(0) {
                problems.push("task recurrence count must be >= 1".into());
            }
            if rule.count.is_some() && rule.until.is_some() {
                problems.push("task recurrence must not carry both COUNT and UNTIL".into());
            }
        }
        if self.exdates.len() + self.rdates.len() > MAX_TASK_RECURRENCE_DATES {
            problems.push(format!(
                "task has more than {MAX_TASK_RECURRENCE_DATES} EXDATE/RDATE values"
            ));
        }
        if self.exdates.iter().any(|e| self.rdates.contains(e)) {
            problems.push("task instant is in both EXDATE and RDATE".into());
        }
        if (!self.exdates.is_empty() || !self.rdates.is_empty())
            && self.recurrence_anchor().is_none()
        {
            problems.push("task EXDATE/RDATE needs a DTSTART or DUE anchor".into());
        }
        if self.relations.len() > MAX_TASK_RELATIONS {
            problems.push(format!("task has more than {MAX_TASK_RELATIONS} relations"));
        }
        if self.relations.iter().any(|r| r.uid == self.uid) {
            problems.push("task relates to itself".into());
        }
        if self.relations.iter().any(|r| r.uid.trim().is_empty()) {
            problems.push("task relation has an empty uid".into());
        }
        problems
    }

    /// Skip one occurrence (EXDATE it): the GUI "skip this
    /// instance" action. Deduped, bounded; false when the
    /// instant was already excluded or the cap is hit.
    pub fn skip_occurrence(&mut self, anchor: DateTime) -> bool {
        if self.exdates.contains(&anchor)
            || self.exdates.len() + self.rdates.len() >= MAX_TASK_RECURRENCE_DATES
        {
            return false;
        }
        self.rdates.retain(|r| *r != anchor);
        self.exdates.push(anchor);
        self.exdates.sort();
        true
    }

    /// Add an extra occurrence (RDATE). Deduped, bounded;
    /// an EXDATE for the same instant is removed (the add
    /// is the later, explicit intent).
    pub fn add_occurrence(&mut self, anchor: DateTime) -> bool {
        if self.rdates.contains(&anchor)
            || self.exdates.len() + self.rdates.len() >= MAX_TASK_RECURRENCE_DATES
        {
            return false;
        }
        self.exdates.retain(|e| *e != anchor);
        self.rdates.push(anchor);
        self.rdates.sort();
        true
    }

    /// Anchor the recurrence set hangs from: DTSTART when
    /// present, else DUE (RFC 5545 recurring VTODOs anchor at
    /// DTSTART; a DUE-only task is the common client shape).
    pub fn recurrence_anchor(&self) -> Option<DateTime> {
        self.starts.or(self.due)
    }

    /// Occurrence anchors of the recurrence set in
    /// `[from, to)`, chronological. Empty for a non-recurring
    /// or unanchored task. Bounded by the same per-event
    /// expansion cap as events.
    pub fn occurrence_anchors_between(&self, from: DateTime, to: DateTime) -> Vec<DateTime> {
        if to <= from {
            return Vec::new();
        }
        let exdates: std::collections::BTreeSet<DateTime> = self.exdates.iter().copied().collect();
        let mut starts: std::collections::BTreeSet<DateTime> = std::collections::BTreeSet::new();
        match (&self.recurrence, self.recurrence_anchor()) {
            (Some(rule), Some(anchor)) => {
                let mut probe =
                    Event::new(&self.uid, &self.calendar_id, &self.summary, anchor, anchor);
                probe.recurrence = Some(rule.clone());
                starts.extend(probe.generated_starts_until(to));
            }
            (None, Some(anchor)) if !self.rdates.is_empty() => {
                // RFC 5545: DTSTART is always in the recurrence
                // set when RDATEs define extra instances.
                starts.insert(anchor);
            }
            _ => {}
        }
        for r in &self.rdates {
            if *r >= from && *r < to {
                starts.insert(*r);
            }
        }
        starts
            .into_iter()
            .filter(|start| *start >= from && *start < to && !exdates.contains(start))
            .take(MAX_TASK_RECURRENCE_DATES * 4)
            .collect()
    }

    /// First occurrence anchor strictly after `after`, or
    /// `None` when the series is exhausted (COUNT/UNTIL) or
    /// the next occurrence lies beyond the search horizon
    /// (five years past `after`, or the expansion cap for
    /// very dense rules — stated, not hidden).
    pub fn next_occurrence_after(&self, after: DateTime) -> Option<DateTime> {
        let horizon = after.add_seconds(5 * 366 * 86_400);
        self.occurrence_anchors_between(after.add_seconds(1), horizon)
            .into_iter()
            .next()
    }

    /// Complete the current instance of a recurring task and
    /// return the next instance, or `None` when there is no
    /// next instance (non-recurring, unanchored, or the series
    /// is exhausted). The returned task keeps the series UID,
    /// resets status/percent/completed stamp, shifts DTSTART
    /// and DUE by the occurrence delta, and decrements COUNT
    /// when present. The caller replaces this task with the
    /// returned one (or keeps both as history + next); this
    /// task itself is not mutated. When the next occurrence
    /// is already in the past (completed late), the next
    /// instance is still the immediate successor occurrence,
    /// matching RFC 5545 recurring-VTODO practice — it will
    /// simply read as overdue until completed again.
    pub fn complete_recurring(&self, _now: DateTime) -> Option<Task> {
        let rule = self.recurrence.as_ref()?;
        let anchor = self.recurrence_anchor()?;
        if rule.count == Some(0) {
            return None;
        }
        let next_anchor = self.next_occurrence_after(anchor)?;
        let delta = anchor.seconds_until(next_anchor);
        let mut next = self.clone();
        // Past EXDATE/RDATE values have done their work; do
        // not let them accumulate across completions. Future
        // ones (incl. the successor itself when it came from
        // an RDATE) stay modelled.
        next.exdates.retain(|e| *e >= next_anchor);
        next.rdates.retain(|r| *r >= next_anchor);
        next.status = TaskStatus::NeedsAction;
        next.percent_complete = 0;
        next.completed_at = None;
        next.starts = self.starts.map(|s| s.add_seconds(delta));
        next.due = self.due.map(|d| d.add_seconds(delta));
        if let Some(next_rule) = &mut next.recurrence {
            if let Some(count) = next_rule.count {
                next_rule.count = Some(count.saturating_sub(1));
                if next_rule.count == Some(0) {
                    // That was the final instance; the one just
                    // completed exhausted the series. (COUNT=1
                    // never reaches here: no successor exists.)
                    return None;
                }
            }
        }
        Some(next)
    }

    /// Mark complete at `now` (status + 100% + COMPLETED stamp).
    pub fn complete(&mut self, now: DateTime) {
        self.status = TaskStatus::Completed;
        self.percent_complete = 100;
        self.completed_at = Some(now);
    }

    /// Reopen a completed/cancelled task.
    pub fn reopen(&mut self) {
        self.status = TaskStatus::NeedsAction;
        self.percent_complete = 0;
        self.completed_at = None;
    }

    /// Set progress; 100% completes (without a stamp unless
    /// `now` is given), 1..99 implies in-process, 0 keeps status
    /// unless it was completed.
    pub fn set_percent(&mut self, percent: u8, now: Option<DateTime>) {
        self.percent_complete = percent.min(100);
        match self.percent_complete {
            100 => {
                self.status = TaskStatus::Completed;
                if self.completed_at.is_none() {
                    self.completed_at = now;
                }
            }
            1..=99 => {
                if self.status != TaskStatus::Cancelled {
                    self.status = TaskStatus::InProcess;
                }
                self.completed_at = None;
            }
            _ => {
                if self.status == TaskStatus::Completed {
                    self.status = TaskStatus::NeedsAction;
                }
                self.completed_at = None;
            }
        }
    }

    pub fn is_overdue(&self, now: DateTime) -> bool {
        self.status.is_open() && self.due.map(|d| d < now).unwrap_or(false)
    }

    /// Sort key for task lists: open before closed, overdue
    /// first, then priority (1 highest, 0 undefined last),
    /// then due date (none last), then summary.
    fn sort_key(&self, now: DateTime) -> (u8, u8, u8, i64, String) {
        (
            if self.status.is_open() { 0 } else { 1 },
            if self.is_overdue(now) { 0 } else { 1 },
            if self.priority == 0 {
                10
            } else {
                self.priority
            },
            self.due
                .map(|d| d.epoch_seconds_as_utc())
                .unwrap_or(i64::MAX),
            self.summary.to_lowercase(),
        )
    }
}

/// Sorted copy of task references for display.
pub fn sorted_tasks<'a>(tasks: &'a [Task], now: DateTime) -> Vec<&'a Task> {
    let mut out: Vec<&Task> = tasks.iter().collect();
    out.sort_by(|a, b| a.sort_key(now).cmp(&b.sort_key(now)));
    out
}

pub fn overdue_tasks<'a>(tasks: &'a [Task], now: DateTime) -> Vec<&'a Task> {
    sorted_tasks(tasks, now)
        .into_iter()
        .filter(|t| t.is_overdue(now))
        .collect()
}

/// Open tasks due on `date` (all-day dues match their date).
pub fn tasks_due_on<'a>(tasks: &'a [Task], date: Date) -> Vec<&'a Task> {
    let now = DateTime::midnight(date);
    sorted_tasks(tasks, now)
        .into_iter()
        .filter(|t| t.status.is_open() && t.due.map(|d| d.date == date).unwrap_or(false))
        .collect()
}

/// Open tasks due in `[from, to)`.
pub fn tasks_due_between<'a>(tasks: &'a [Task], from: DateTime, to: DateTime) -> Vec<&'a Task> {
    sorted_tasks(tasks, from)
        .into_iter()
        .filter(|t| t.status.is_open() && t.due.map(|d| d >= from && d < to).unwrap_or(false))
        .collect()
}

// ---------------- VTODO parse / write ----------------

fn parse_ics_datetime(value: &str) -> Option<(DateTime, bool)> {
    let v = value.trim().trim_end_matches('Z');
    if v.len() == 8 && v.bytes().all(|b| b.is_ascii_digit()) {
        let date = Date::new(
            v[0..4].parse().ok()?,
            v[4..6].parse().ok()?,
            v[6..8].parse().ok()?,
        )?;
        return Some((DateTime::midnight(date), true));
    }
    if v.len() == 15
        && v.as_bytes()[8] == b'T'
        && v.bytes()
            .enumerate()
            .all(|(i, b)| i == 8 || b.is_ascii_digit())
    {
        let date = Date::new(
            v[0..4].parse().ok()?,
            v[4..6].parse().ok()?,
            v[6..8].parse().ok()?,
        )?;
        let (h, m, s) = (
            v[9..11].parse::<u32>().ok()?,
            v[11..13].parse::<u32>().ok()?,
            v[13..15].parse::<u32>().ok()?,
        );
        if h > 23 || m > 59 || s > 60 {
            return None;
        }
        return Some((
            DateTime::new(
                date,
                crate::datetime::TimeOfDay {
                    hour: h,
                    minute: m,
                    second: s.min(59),
                },
            ),
            false,
        ));
    }
    None
}

fn format_ics_datetime(dt: DateTime, all_day: bool) -> String {
    if all_day {
        format!("{:04}{:02}{:02}", dt.date.year, dt.date.month, dt.date.day)
    } else {
        format!(
            "{:04}{:02}{:02}T{:02}{:02}{:02}",
            dt.date.year, dt.date.month, dt.date.day, dt.time.hour, dt.time.minute, dt.time.second
        )
    }
}

/// Unfold RFC 5545 continuation lines (CRLF/LF + space/tab).
fn unfold(text: &str) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    // Bound total work: hostile documents cannot allocate a
    // line vector proportional to an unbounded input.
    for raw in text.lines().take(200_000) {
        let raw = if raw.len() > 65_536 {
            let mut end = 65_536;
            while !raw.is_char_boundary(end) {
                end -= 1;
            }
            &raw[..end]
        } else {
            raw
        };
        if (raw.starts_with(' ') || raw.starts_with('\t')) && !lines.is_empty() {
            let last = lines.last_mut().unwrap();
            if last.len() < MAX_TASK_TEXT * 2 {
                last.push_str(&raw[1..]);
            }
        } else {
            lines.push(raw.trim_end_matches('\r').to_string());
        }
    }
    lines
}

/// Parse every `VTODO` in a `VCALENDAR` document (or a bare
/// `VTODO`). Bounded; malformed tasks without UID+SUMMARY are
/// skipped, never half-imported. `calendar_id` is stamped on
/// each task (the document itself carries none).
pub fn parse_tasks(text: &str, calendar_id: &str) -> Vec<Task> {
    let mut tasks = Vec::new();
    let mut current: Option<Task> = None;
    let mut nested_depth = 0usize;
    for line in unfold(text) {
        let upper = line.to_ascii_uppercase();
        if upper == "BEGIN:VTODO" {
            current = Some(Task::new("", calendar_id, ""));
            nested_depth = 0;
            continue;
        }
        if upper == "END:VTODO" {
            if let Some(task) = current.take() {
                if !task.uid.trim().is_empty() && !task.summary.trim().is_empty() {
                    tasks.push(task);
                    if tasks.len() >= MAX_TASKS {
                        break;
                    }
                }
            }
            continue;
        }
        let Some(task) = current.as_mut() else {
            continue;
        };
        if upper.starts_with("BEGIN:") {
            nested_depth += 1;
            push_extra(task, &line);
            continue;
        }
        if upper.starts_with("END:") {
            nested_depth = nested_depth.saturating_sub(1);
            push_extra(task, &line);
            continue;
        }
        if nested_depth > 0 {
            push_extra(task, &line);
            continue;
        }
        let Some((name_params, value)) = line.split_once(':') else {
            continue;
        };
        let name = name_params
            .split(';')
            .next()
            .unwrap_or("")
            .to_ascii_uppercase();
        let value = value.trim();
        match name.as_str() {
            "UID" => task.uid = bounded(value),
            "SUMMARY" => task.summary = bounded(&unescape_text(value)),
            "DESCRIPTION" => task.description = bounded(&unescape_text(value)),
            "LOCATION" => task.location = bounded(&unescape_text(value)),
            "STATUS" => {
                if let Some(s) = TaskStatus::from_ics_name(value) {
                    task.status = s;
                }
            }
            "PRIORITY" => {
                if let Ok(p) = value.parse::<u8>() {
                    task.priority = p.min(9);
                }
            }
            "PERCENT-COMPLETE" => {
                if let Ok(p) = value.parse::<u8>() {
                    task.percent_complete = p.min(100);
                }
            }
            "DUE" => {
                if let Some((dt, all_day)) = parse_ics_datetime(value) {
                    task.due = Some(dt);
                    task.due_all_day = all_day;
                }
            }
            "DTSTART" => {
                if let Some((dt, _)) = parse_ics_datetime(value) {
                    task.starts = Some(dt);
                }
            }
            "COMPLETED" => {
                if let Some((dt, _)) = parse_ics_datetime(value) {
                    task.completed_at = Some(dt);
                }
            }
            "CATEGORIES" => {
                task.categories = value
                    .split(',')
                    .map(|c| bounded(&unescape_text(c.trim())))
                    .filter(|c| !c.is_empty())
                    .take(32)
                    .collect();
            }
            // Leap-5: modelled, not parked in `extra`. A rule
            // this client cannot parse exactly stays verbatim
            // in `extra` (round-trips, never half-modelled),
            // and a second RRULE does the same rather than
            // silently replacing the first.
            "RRULE" => match parse_rrule(value, 0) {
                Ok(rule) if task.recurrence.is_none() => task.recurrence = Some(rule),
                _ => push_extra(task, &line),
            },
            // Leap-6: modelled EXDATE/RDATE. All values on the
            // line must parse and fit the cap, else the whole
            // line stays verbatim in `extra`.
            "EXDATE" | "RDATE" => {
                let parsed: Option<Vec<DateTime>> = value
                    .split(',')
                    .map(|v| {
                        // RDATE PERIOD: start/end or start/duration.
                        let start = v.trim().split('/').next().unwrap_or("");
                        parse_ics_datetime(start).map(|(dt, _)| dt)
                    })
                    .collect();
                match parsed {
                    Some(dates)
                        if task.exdates.len() + task.rdates.len() + dates.len()
                            <= MAX_TASK_RECURRENCE_DATES =>
                    {
                        let target = if name == "EXDATE" {
                            &mut task.exdates
                        } else {
                            &mut task.rdates
                        };
                        for d in dates {
                            if !target.contains(&d) {
                                target.push(d);
                            }
                        }
                        target.sort();
                    }
                    _ => push_extra(task, &line),
                }
            }
            // Leap-7: modelled RELATED-TO. Unknown RELTYPE
            // values stay verbatim in `extra` (never guessed).
            "RELATED-TO" => {
                let reltype = name_params.split(';').skip(1).find_map(|param| {
                    let (k, v) = param.split_once('=')?;
                    if k.trim().eq_ignore_ascii_case("RELTYPE") {
                        TaskRelType::from_ics_name(v)
                    } else {
                        None
                    }
                });
                let has_reltype = name_params.to_ascii_uppercase().contains("RELTYPE=");
                match reltype {
                    Some(reltype) if task.relations.len() < MAX_TASK_RELATIONS => {
                        let uid = bounded(value);
                        if !uid.is_empty()
                            && !task
                                .relations
                                .iter()
                                .any(|r| r.reltype == reltype && r.uid == uid)
                        {
                            task.relations.push(TaskRelation { reltype, uid });
                        }
                    }
                    None if !has_reltype && task.relations.len() < MAX_TASK_RELATIONS => {
                        let uid = bounded(value);
                        if !uid.is_empty() {
                            task.relations.push(TaskRelation {
                                reltype: TaskRelType::Parent,
                                uid,
                            });
                        }
                    }
                    _ => push_extra(task, &line),
                }
            }
            _ => push_extra(task, &line),
        }
    }
    tasks
}

fn bounded(s: &str) -> String {
    s.chars().take(MAX_TASK_TEXT).collect()
}

fn push_extra(task: &mut Task, line: &str) {
    if task.extra.len() < MAX_TASK_EXTRA_LINES {
        task.extra.push(bounded(line));
    }
}

/// Serialize tasks as a `VCALENDAR` of `VTODO`s (CRLF, escaped
/// text, unknown properties re-emitted verbatim).
pub fn write_tasks_ics(tasks: &[Task]) -> String {
    let mut out =
        String::from("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//CrabbyFiles//Calendar//EN\r\n");
    for task in tasks.iter().take(MAX_TASKS) {
        out.push_str("BEGIN:VTODO\r\n");
        out.push_str(&format!("UID:{}\r\n", escape_text(&task.uid)));
        out.push_str(&format!("SUMMARY:{}\r\n", escape_text(&task.summary)));
        if !task.description.is_empty() {
            out.push_str(&format!(
                "DESCRIPTION:{}\r\n",
                escape_text(&task.description)
            ));
        }
        if !task.location.is_empty() {
            out.push_str(&format!("LOCATION:{}\r\n", escape_text(&task.location)));
        }
        out.push_str(&format!("STATUS:{}\r\n", task.status.ics_name()));
        if task.priority > 0 {
            out.push_str(&format!("PRIORITY:{}\r\n", task.priority.min(9)));
        }
        if task.percent_complete > 0 {
            out.push_str(&format!(
                "PERCENT-COMPLETE:{}\r\n",
                task.percent_complete.min(100)
            ));
        }
        if let Some(start) = task.starts {
            out.push_str(&format!(
                "DTSTART:{}\r\n",
                format_ics_datetime(start, false)
            ));
        }
        if let Some(due) = task.due {
            if task.due_all_day {
                out.push_str(&format!(
                    "DUE;VALUE=DATE:{}\r\n",
                    format_ics_datetime(due, true)
                ));
            } else {
                out.push_str(&format!("DUE:{}\r\n", format_ics_datetime(due, false)));
            }
        }
        if let Some(done) = task.completed_at {
            out.push_str(&format!(
                "COMPLETED:{}\r\n",
                format_ics_datetime(done, false)
            ));
        }
        if !task.categories.is_empty() {
            let cats: Vec<String> = task
                .categories
                .iter()
                .take(32)
                .map(|c| escape_text(c))
                .collect();
            out.push_str(&format!("CATEGORIES:{}\r\n", cats.join(",")));
        }
        if let Some(rule) = &task.recurrence {
            out.push_str(&format!("RRULE:{}\r\n", format_rrule(rule)));
        }
        for (name, dates) in [("EXDATE", &task.exdates), ("RDATE", &task.rdates)] {
            let mut sorted: Vec<DateTime> = dates.clone();
            sorted.sort();
            sorted.dedup();
            for chunk in sorted.chunks(8) {
                let all_day = task.due_all_day
                    && chunk
                        .iter()
                        .all(|d| d.time.hour == 0 && d.time.minute == 0 && d.time.second == 0);
                let values: Vec<String> = chunk
                    .iter()
                    .map(|d| format_ics_datetime(*d, all_day))
                    .collect();
                if all_day {
                    out.push_str(&format!("{name};VALUE=DATE:{}\r\n", values.join(",")));
                } else {
                    out.push_str(&format!("{name}:{}\r\n", values.join(",")));
                }
            }
        }
        for rel in task.relations.iter().take(MAX_TASK_RELATIONS) {
            let uid: String = rel
                .uid
                .chars()
                .filter(|c| !matches!(c, '\r' | '\n'))
                .collect();
            if rel.reltype == TaskRelType::Parent {
                out.push_str(&format!("RELATED-TO:{uid}\r\n"));
            } else {
                out.push_str(&format!(
                    "RELATED-TO;RELTYPE={}:{uid}\r\n",
                    rel.reltype.ics_name()
                ));
            }
        }
        for line in task.extra.iter().take(MAX_TASK_EXTRA_LINES) {
            // Verbatim, but never let a stored line inject a
            // component boundary the parser did not see.
            let clean: String = line.chars().filter(|c| !matches!(c, '\r' | '\n')).collect();
            out.push_str(&clean);
            out.push_str("\r\n");
        }
        out.push_str("END:VTODO\r\n");
    }
    out.push_str("END:VCALENDAR\r\n");
    out
}

// ---------------- free-slot planning ----------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WorkingHours {
    /// Minutes since midnight, start < end, same day.
    pub start_minute: u32,
    pub end_minute: u32,
    /// Monday-first flags.
    pub weekdays: [bool; 7],
}

impl Default for WorkingHours {
    fn default() -> Self {
        WorkingHours {
            start_minute: 9 * 60,
            end_minute: 17 * 60,
            weekdays: [true, true, true, true, true, false, false],
        }
    }
}

impl WorkingHours {
    pub fn validate(&self) -> Vec<String> {
        let mut problems = Vec::new();
        if self.start_minute >= self.end_minute {
            problems.push("working hours start must be before end".into());
        }
        if self.end_minute > 24 * 60 {
            problems.push("working hours end past midnight".into());
        }
        if !self.weekdays.iter().any(|d| *d) {
            problems.push("no working weekdays selected".into());
        }
        problems
    }

    fn includes(&self, date: Date) -> bool {
        // Weekday::index: check convention via from_index round
        // trip in tests; Monday-first array here.
        let idx = match date.weekday() {
            Weekday::Mon => 0,
            Weekday::Tue => 1,
            Weekday::Wed => 2,
            Weekday::Thu => 3,
            Weekday::Fri => 4,
            Weekday::Sat => 5,
            Weekday::Sun => 6,
        };
        self.weekdays[idx]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FreeSlot {
    pub start: DateTime,
    pub end: DateTime,
}

impl FreeSlot {
    pub fn minutes(&self) -> i64 {
        self.start.seconds_until(self.end) / 60
    }
}

/// Find up to `limit` free slots of at least `duration_minutes`
/// inside working hours between `from` and `to`, against the
/// store's busy spans. Slots are maximal gaps (clipped to the
/// working window and to `from`), earliest first; a gap longer
/// than the duration is returned whole so the caller can offer
/// start-time choices. Bounded scan: at most 366 days.
pub fn find_free_slots(
    store: &CalendarStore,
    from: DateTime,
    to: DateTime,
    duration_minutes: u32,
    hours: WorkingHours,
    limit: usize,
) -> Vec<FreeSlot> {
    if duration_minutes == 0 || limit == 0 || to <= from || !hours.validate().is_empty() {
        return Vec::new();
    }
    let busy = store.free_busy(from, to);
    let mut slots = Vec::new();
    let mut date = from.date;
    for _ in 0..366 {
        if date > to.date || slots.len() >= limit {
            break;
        }
        if hours.includes(date) {
            let win_start = DateTime::midnight(date)
                .add_minutes(i64::from(hours.start_minute))
                .max(from);
            let win_end = DateTime::midnight(date)
                .add_minutes(i64::from(hours.end_minute))
                .min(to);
            if win_end > win_start {
                let mut cursor = win_start;
                for (bs, be) in busy.iter().filter(|(s, e)| *e > win_start && *s < win_end) {
                    let gap_end = (*bs).min(win_end);
                    if gap_end > cursor
                        && cursor.seconds_until(gap_end) >= i64::from(duration_minutes) * 60
                    {
                        slots.push(FreeSlot {
                            start: cursor,
                            end: gap_end,
                        });
                        if slots.len() >= limit {
                            return slots;
                        }
                    }
                    if *be > cursor {
                        cursor = (*be).min(win_end);
                    }
                }
                if win_end > cursor
                    && cursor.seconds_until(win_end) >= i64::from(duration_minutes) * 60
                {
                    slots.push(FreeSlot {
                        start: cursor,
                        end: win_end,
                    });
                }
            }
        }
        date = date.add_days(1);
    }
    slots.truncate(limit);
    slots
}

/// Total busy minutes inside working hours in `[from, to)` —
/// the honest denominator for "how full is this week?".
pub fn busy_minutes_in_working_hours(
    store: &CalendarStore,
    from: DateTime,
    to: DateTime,
    hours: WorkingHours,
) -> i64 {
    if to <= from || !hours.validate().is_empty() {
        return 0;
    }
    let busy = store.free_busy(from, to);
    let mut total = 0i64;
    let mut date = from.date;
    for _ in 0..366 {
        if date > to.date {
            break;
        }
        if hours.includes(date) {
            let win_start = DateTime::midnight(date)
                .add_minutes(i64::from(hours.start_minute))
                .max(from);
            let win_end = DateTime::midnight(date)
                .add_minutes(i64::from(hours.end_minute))
                .min(to);
            for (bs, be) in &busy {
                let s = (*bs).max(win_start);
                let e = (*be).min(win_end);
                if e > s {
                    total += s.seconds_until(e) / 60;
                }
            }
        }
        date = date.add_days(1);
    }
    total
}

// ---------------- dependencies (Leap-7) ----------------

/// UIDs this task is blocked by: its `DEPENDS-ON` relations
/// whose target is missing or still open. A completed or
/// cancelled dependency no longer blocks.
pub fn task_blocked_by(tasks: &[Task], task: &Task) -> Vec<String> {
    task.relations
        .iter()
        .filter(|r| r.reltype == TaskRelType::DependsOn)
        .filter(|r| match tasks.iter().find(|t| t.uid == r.uid) {
            Some(dep) => dep.status.is_open(),
            None => true, // missing dependency blocks, named
        })
        .map(|r| r.uid.clone())
        .collect()
}

/// Open tasks with no unmet dependency, in due order
/// ([`sorted_tasks`] order) — the "what can I start now" list.
pub fn ready_tasks<'a>(tasks: &'a [Task], now: DateTime) -> Vec<&'a Task> {
    sorted_tasks(tasks, now)
        .into_iter()
        .filter(|t| t.status.is_open() && task_blocked_by(tasks, t).is_empty())
        .collect()
}

/// Dependency cycles among `DEPENDS-ON` edges (each returned
/// cycle is the uid path that loops, first == last). Bounded
/// DFS; a self-dependency is a one-node cycle. Empty means
/// the dependency graph is a DAG.
pub fn task_dependency_cycles(tasks: &[Task]) -> Vec<Vec<String>> {
    use std::collections::BTreeMap;
    let edges: BTreeMap<&str, Vec<&str>> = tasks
        .iter()
        .map(|t| {
            (
                t.uid.as_str(),
                t.relations
                    .iter()
                    .filter(|r| r.reltype == TaskRelType::DependsOn)
                    .map(|r| r.uid.as_str())
                    .collect(),
            )
        })
        .collect();
    #[derive(Clone, Copy, PartialEq)]
    enum Mark {
        Visiting,
        Done,
    }
    let mut marks: BTreeMap<&str, Mark> = BTreeMap::new();
    let mut cycles: Vec<Vec<String>> = Vec::new();
    fn dfs<'a>(
        node: &'a str,
        edges: &std::collections::BTreeMap<&'a str, Vec<&'a str>>,
        marks: &mut std::collections::BTreeMap<&'a str, Mark>,
        stack: &mut Vec<&'a str>,
        cycles: &mut Vec<Vec<String>>,
    ) {
        marks.insert(node, Mark::Visiting);
        stack.push(node);
        if let Some(nexts) = edges.get(node) {
            for next in nexts {
                if !edges.contains_key(next) {
                    continue; // missing target: blocked, not a cycle
                }
                match marks.get(next) {
                    Some(Mark::Visiting) => {
                        if let Some(pos) = stack.iter().position(|n| n == next) {
                            let mut cycle: Vec<String> =
                                stack[pos..].iter().map(|n| n.to_string()).collect();
                            cycle.push(next.to_string());
                            if cycles.len() < 64 && !cycles.contains(&cycle) {
                                cycles.push(cycle);
                            }
                        }
                    }
                    Some(Mark::Done) => {}
                    None => dfs(next, edges, marks, stack, cycles),
                }
            }
        }
        stack.pop();
        marks.insert(node, Mark::Done);
    }
    for uid in edges.keys() {
        if !marks.contains_key(uid) {
            dfs(uid, &edges, &mut marks, &mut Vec::new(), &mut cycles);
        }
    }
    cycles
}

// ---------------- CalDAV task sync planner (Leap-7) ----------------

/// Deterministic content hash of one task's ICS form
/// (FNV-1a 64, hex). Change detection only — not a security
/// hash, and never sent to a server as one.
pub fn task_content_hash(task: &Task) -> String {
    let body = write_tasks_ics(std::slice::from_ref(task));
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in body.bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{hash:016x}")
}

/// One resource in a remote CalDAV task collection, as a
/// `PROPFIND`/sync-collection round would report it. `uid`
/// and `content_hash` are known once the resource body has
/// been fetched/parsed; `None` means not yet fetched.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemoteTaskResource {
    pub href: String,
    pub etag: Option<String>,
    pub uid: Option<String>,
    pub content_hash: Option<String>,
}

/// One planned sync step for a task collection. A transport
/// executes these; the planner itself performs no I/O and
/// never plans a destructive step it cannot justify:
/// unknown remote resources download, deletes happen only
/// for uids the caller proves were synced before
/// (`known_hashes`) and are now gone locally.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TaskSyncAction {
    /// Conditional PUT of `body` (single-VTODO ICS) to
    /// `href`; `if_match` is the ETag to require, or `None`
    /// for create-only (`If-None-Match: *`).
    Upload {
        uid: String,
        href: String,
        body: String,
        if_match: Option<String>,
    },
    /// Fetch and import this remote resource.
    Download {
        href: String,
        uid: Option<String>,
    },
    /// Conditional DELETE of a previously-synced task that
    /// was deleted locally.
    Delete {
        href: String,
        uid: String,
        if_match: Option<String>,
    },
    /// Both sides changed since the last synced hash (or
    /// identity is ambiguous): a human/host must choose.
    Conflict {
        uid: String,
        href: String,
        reason: String,
    },
    Unchanged {
        uid: String,
    },
}

/// Percent-encode a task uid into a collection member name.
/// Anything outside unreserved characters is encoded, so a
/// hostile uid cannot traverse or inject path segments.
pub fn task_resource_href(collection_href: &str, uid: &str) -> String {
    let mut name = String::new();
    for byte in uid.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            name.push(byte as char);
        } else {
            name.push_str(&format!("%{byte:02X}"));
        }
    }
    if name.len() > 200 {
        // Truncating alone would collide distinct long UIDs
        // sharing a prefix onto one href (last upload wins);
        // bind the full UID in with a hash suffix instead.
        let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
        for byte in uid.bytes() {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
        name.truncate(180);
        name.push_str(&format!("-{hash:016x}"));
    }
    if name.is_empty() || name == "." || name == ".." {
        name = "task".to_string();
    }
    format!("{}/{name}.ics", collection_href.trim_end_matches('/'))
}

/// Plan one CalDAV task-collection sync round. `known_hashes`
/// is the caller's last-synced `(uid, content_hash)` record;
/// comparing local/remote hashes against it distinguishes
/// "I changed" (upload) from "they changed" (download) from
/// "both changed" (conflict). With no known hash and both
/// sides present but different, that is honestly a conflict.
pub fn plan_task_sync(
    collection_href: &str,
    local: &[Task],
    remote: &[RemoteTaskResource],
    known_hashes: &[(String, String)],
) -> Vec<TaskSyncAction> {
    use std::collections::BTreeMap;
    let known: BTreeMap<&str, &str> = known_hashes
        .iter()
        .map(|(u, h)| (u.as_str(), h.as_str()))
        .collect();
    let mut actions = Vec::new();
    let mut matched_remote: Vec<bool> = vec![false; remote.len()];
    // Ambiguous identity must never plan a write/delete:
    // duplicate UIDs on either side are conflicts, and a
    // local list past the cap must not make the tasks past
    // it look locally deleted (remote DELETEs).
    let mut local_counts: BTreeMap<&str, usize> = BTreeMap::new();
    for task in local {
        *local_counts.entry(task.uid.as_str()).or_default() += 1;
    }
    let mut remote_counts: BTreeMap<&str, usize> = BTreeMap::new();
    for res in remote {
        if let Some(uid) = &res.uid {
            *remote_counts.entry(uid.as_str()).or_default() += 1;
        }
    }
    let mut conflicted: Vec<&str> = Vec::new();
    for task in local.iter().take(MAX_TASKS) {
        let duplicate_local = local_counts[task.uid.as_str()] > 1;
        let duplicate_remote = remote_counts.get(task.uid.as_str()).copied().unwrap_or(0) > 1;
        if duplicate_local || duplicate_remote {
            for (idx, res) in remote.iter().enumerate() {
                if res.uid.as_deref() == Some(task.uid.as_str()) {
                    matched_remote[idx] = true;
                }
            }
            if !conflicted.contains(&task.uid.as_str()) {
                conflicted.push(task.uid.as_str());
                actions.push(TaskSyncAction::Conflict {
                    uid: task.uid.clone(),
                    href: remote
                        .iter()
                        .find(|r| r.uid.as_deref() == Some(task.uid.as_str()))
                        .map(|r| r.href.clone())
                        .unwrap_or_else(|| task_resource_href(collection_href, &task.uid)),
                    reason: if duplicate_local {
                        "duplicate task UID locally; identity is ambiguous".into()
                    } else {
                        "duplicate task UID remotely; identity is ambiguous".into()
                    },
                });
            }
            continue;
        }
        let local_hash = task_content_hash(task);
        let found = remote
            .iter()
            .enumerate()
            .find(|(_, r)| r.uid.as_deref() == Some(task.uid.as_str()));
        match found {
            None => actions.push(TaskSyncAction::Upload {
                uid: task.uid.clone(),
                href: task_resource_href(collection_href, &task.uid),
                body: write_tasks_ics(std::slice::from_ref(task)),
                if_match: None,
            }),
            Some((idx, res)) => {
                matched_remote[idx] = true;
                match (&res.content_hash, known.get(task.uid.as_str())) {
                    (Some(remote_hash), _) if *remote_hash == local_hash => {
                        actions.push(TaskSyncAction::Unchanged { uid: task.uid.clone() });
                    }
                    (Some(remote_hash), Some(known_hash)) => {
                        let local_changed = local_hash != *known_hash;
                        let remote_changed = remote_hash.as_str() != *known_hash;
                        if local_changed && remote_changed {
                            actions.push(TaskSyncAction::Conflict {
                                uid: task.uid.clone(),
                                href: res.href.clone(),
                                reason: "task changed locally and remotely since last sync".into(),
                            });
                        } else if local_changed {
                            actions.push(TaskSyncAction::Upload {
                                uid: task.uid.clone(),
                                href: res.href.clone(),
                                body: write_tasks_ics(std::slice::from_ref(task)),
                                if_match: res.etag.clone(),
                            });
                        } else {
                            actions.push(TaskSyncAction::Download {
                                href: res.href.clone(),
                                uid: Some(task.uid.clone()),
                            });
                        }
                    }
                    (Some(_), None) => actions.push(TaskSyncAction::Conflict {
                        uid: task.uid.clone(),
                        href: res.href.clone(),
                        reason: "task exists locally and remotely with different content and no sync record".into(),
                    }),
                    (None, _) => actions.push(TaskSyncAction::Download {
                        href: res.href.clone(),
                        uid: Some(task.uid.clone()),
                    }),
                }
            }
        }
    }
    for (idx, res) in remote.iter().enumerate() {
        if matched_remote[idx] {
            continue;
        }
        match &res.uid {
            // Present locally but past the planning cap (or a
            // duplicate): absence from the plan is not a
            // local deletion; never plan a remote DELETE.
            Some(uid)
                if known.contains_key(uid.as_str()) && local_counts.contains_key(uid.as_str()) =>
            {
                actions.push(TaskSyncAction::Conflict {
                    uid: uid.clone(),
                    href: res.href.clone(),
                    reason: "task is present locally but outside the sync planning cap; delete not planned"
                        .into(),
                });
            }
            // Previously synced, now deleted locally: delete.
            Some(uid) if known.contains_key(uid.as_str()) => {
                actions.push(TaskSyncAction::Delete {
                    href: res.href.clone(),
                    uid: uid.clone(),
                    if_match: res.etag.clone(),
                });
            }
            // Unknown remote task: download, never delete.
            other => actions.push(TaskSyncAction::Download {
                href: res.href.clone(),
                uid: other.clone(),
            }),
        }
    }
    actions
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Calendar, Event};

    fn dt(y: i32, m: u32, d: u32, h: u32, min: u32) -> DateTime {
        DateTime::at(Date::new(y, m, d).unwrap(), h, min)
    }

    #[test]
    fn vtodo_round_trip_preserves_fields_and_unknowns() {
        let doc = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VTODO\r\nUID:task-1\r\nSUMMARY:Buy milk\\, eggs\r\nSTATUS:IN-PROCESS\r\nPRIORITY:1\r\nPERCENT-COMPLETE:40\r\nDUE;VALUE=DATE:20261220\r\nCATEGORIES:Home,Errands\r\nX-CUSTOM-THING:keep-me\r\nBEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER:-PT15M\r\nEND:VALARM\r\nEND:VTODO\r\nBEGIN:VEVENT\r\nUID:ev-1\r\nSUMMARY:Not a task\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        let tasks = parse_tasks(doc, "cal-1");
        assert_eq!(tasks.len(), 1);
        let t = &tasks[0];
        assert_eq!(t.summary, "Buy milk, eggs");
        assert_eq!(t.status, TaskStatus::InProcess);
        assert_eq!(t.priority, 1);
        assert_eq!(t.percent_complete, 40);
        assert!(t.due_all_day);
        assert_eq!(
            t.categories,
            vec!["Home".to_string(), "Errands".to_string()]
        );
        assert!(t.extra.iter().any(|l| l.contains("X-CUSTOM-THING")));
        assert!(t.extra.iter().any(|l| l.contains("VALARM")));
        let written = write_tasks_ics(&tasks);
        let reparsed = parse_tasks(&written, "cal-1");
        assert_eq!(reparsed.len(), 1);
        assert_eq!(reparsed[0].summary, t.summary);
        assert_eq!(reparsed[0].due, t.due);
        assert!(written.contains("X-CUSTOM-THING:keep-me"));
        // No UID/summary: skipped, not half-imported.
        assert!(parse_tasks("BEGIN:VTODO\r\nSUMMARY:No uid\r\nEND:VTODO\r\n", "c").is_empty());
    }

    #[test]
    fn task_lifecycle_and_queries() {
        let now = dt(2026, 12, 18, 12, 0);
        let mut overdue = Task::new("t1", "c", "Overdue high");
        overdue.priority = 1;
        overdue.due = Some(dt(2026, 12, 17, 9, 0));
        let mut today = Task::new("t2", "c", "Due today");
        today.due = Some(dt(2026, 12, 18, 17, 0));
        let mut done = Task::new("t3", "c", "Done");
        done.due = Some(dt(2026, 12, 17, 9, 0));
        done.complete(now);
        assert_eq!(done.percent_complete, 100);
        assert!(done.completed_at.is_some());
        let tasks = vec![today.clone(), done, overdue];
        assert_eq!(overdue_tasks(&tasks, now).len(), 1);
        assert_eq!(
            tasks_due_on(&tasks, Date::new(2026, 12, 18).unwrap()).len(),
            1
        );
        let sorted = sorted_tasks(&tasks, now);
        assert_eq!(sorted[0].uid, "t1", "overdue open first");
        assert_eq!(sorted[2].uid, "t3", "closed last");
        let mut t = today;
        t.set_percent(50, None);
        assert_eq!(t.status, TaskStatus::InProcess);
        t.set_percent(100, Some(now));
        assert_eq!(t.status, TaskStatus::Completed);
        t.reopen();
        assert_eq!(t.status, TaskStatus::NeedsAction);
        assert_eq!(t.percent_complete, 0);
    }

    #[test]
    fn free_slots_respect_working_hours_and_busy() {
        // 2026-12-21 is a Monday.
        let mut store = CalendarStore::new();
        store.add_calendar(Calendar::new("c1", "Work", "#3366cc"));
        let mut ev = Event::new(
            "e1",
            "c1",
            "Standup block",
            dt(2026, 12, 21, 9, 0),
            dt(2026, 12, 21, 10, 30),
        );
        ev.busy = true;
        store.add_event(ev);
        let slots = find_free_slots(
            &store,
            dt(2026, 12, 21, 0, 0),
            dt(2026, 12, 23, 0, 0),
            60,
            WorkingHours::default(),
            10,
        );
        // Mon: 10:30-17:00; Tue: 9:00-17:00. Weekend excluded.
        assert_eq!(slots.len(), 2);
        assert_eq!(slots[0].start, dt(2026, 12, 21, 10, 30));
        assert_eq!(slots[0].minutes(), 390);
        assert_eq!(slots[1].start, dt(2026, 12, 22, 9, 0));
        assert_eq!(
            busy_minutes_in_working_hours(
                &store,
                dt(2026, 12, 21, 0, 0),
                dt(2026, 12, 23, 0, 0),
                WorkingHours::default()
            ),
            90
        );
        // Too-long duration finds nothing; invalid hours refuse.
        assert!(find_free_slots(
            &store,
            dt(2026, 12, 21, 0, 0),
            dt(2026, 12, 22, 0, 0),
            600,
            WorkingHours::default(),
            10
        )
        .is_empty());
        let bad = WorkingHours {
            start_minute: 17 * 60,
            end_minute: 9 * 60,
            ..WorkingHours::default()
        };
        assert!(!bad.validate().is_empty());
    }

    #[test]
    fn recurring_task_parse_write_and_complete_advances() {
        // Leap-5: RRULE is modelled, not parked in `extra`.
        let doc = "BEGIN:VCALENDAR\r\nBEGIN:VTODO\r\nUID:water\r\nSUMMARY:Water plants\r\nDTSTART:20261201T090000\r\nDUE:20261201T180000\r\nRRULE:FREQ=WEEKLY;COUNT=3\r\nEND:VTODO\r\nEND:VCALENDAR\r\n";
        let tasks = parse_tasks(doc, "cal-1");
        assert_eq!(tasks.len(), 1);
        let t = &tasks[0];
        let rule = t.recurrence.as_ref().expect("RRULE modelled");
        assert_eq!(rule.count, Some(3));
        assert!(!t.extra.iter().any(|l| l.starts_with("RRULE")));
        let written = write_tasks_ics(&tasks);
        assert!(written.contains("RRULE:FREQ=WEEKLY;COUNT=3"), "{written}");
        let reparsed = parse_tasks(&written, "cal-1");
        assert_eq!(reparsed[0].recurrence, t.recurrence);
        // Occurrence anchors and complete-and-advance.
        assert_eq!(
            t.occurrence_anchors_between(dt(2026, 12, 1, 0, 0), dt(2027, 1, 1, 0, 0)),
            vec![
                dt(2026, 12, 1, 9, 0),
                dt(2026, 12, 8, 9, 0),
                dt(2026, 12, 15, 9, 0)
            ]
        );
        let next = t
            .complete_recurring(dt(2026, 12, 1, 12, 0))
            .expect("second instance");
        assert_eq!(next.starts, Some(dt(2026, 12, 8, 9, 0)));
        assert_eq!(next.due, Some(dt(2026, 12, 8, 18, 0)));
        assert_eq!(next.status, TaskStatus::NeedsAction);
        assert_eq!(next.recurrence.as_ref().unwrap().count, Some(2));
        let third = next
            .complete_recurring(dt(2026, 12, 9, 12, 0))
            .expect("third instance");
        assert_eq!(third.starts, Some(dt(2026, 12, 15, 9, 0)));
        assert_eq!(third.recurrence.as_ref().unwrap().count, Some(1));
        // Series exhausted: no fourth instance.
        assert!(third.complete_recurring(dt(2026, 12, 15, 12, 0)).is_none());
        // DUE-only anchor (no DTSTART) advances the due date.
        let mut due_only = Task::new("rent", "cal-1", "Pay rent");
        due_only.due = Some(dt(2027, 1, 1, 9, 0));
        due_only.recurrence = Some(crate::model::RecurrenceRule::new(
            crate::model::Frequency::Monthly,
        ));
        let advanced = due_only
            .complete_recurring(dt(2027, 1, 1, 10, 0))
            .expect("monthly successor");
        assert_eq!(advanced.due, Some(dt(2027, 2, 1, 9, 0)));
        // Unparseable RRULE stays verbatim in extra; recurring
        // without an anchor is flagged, never guessed.
        let bad = parse_tasks(
            "BEGIN:VTODO\r\nUID:x\r\nSUMMARY:X\r\nRRULE:FREQ=DAILY;BYEASTER=1\r\nEND:VTODO\r\n",
            "cal-1",
        );
        assert!(bad[0].recurrence.is_none());
        assert!(bad[0].extra.iter().any(|l| l.starts_with("RRULE")));
        let mut unanchored = Task::new("u", "cal-1", "U");
        unanchored.recurrence = Some(crate::model::RecurrenceRule::new(
            crate::model::Frequency::Daily,
        ));
        assert!(unanchored
            .validate()
            .iter()
            .any(|p| p.contains("anchor the RRULE")));
        assert!(unanchored
            .complete_recurring(dt(2027, 1, 1, 0, 0))
            .is_none());
    }
    #[test]
    fn leap6_task_exdate_rdate_modelled_and_honoured() {
        let doc = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VTODO\r\nUID:water\r\n\
            SUMMARY:Water plants\r\nDTSTART:20261201T090000\r\nDUE:20261201T180000\r\n\
            RRULE:FREQ=WEEKLY;COUNT=4\r\n\
            EXDATE:20261208T090000,20261222T090000\r\n\
            RDATE:20261225T090000\r\nRDATE;VALUE=PERIOD:20261227T090000/20261227T100000\r\n\
            END:VTODO\r\nEND:VCALENDAR\r\n";
        let tasks = parse_tasks(doc, "cal-1");
        assert_eq!(tasks.len(), 1);
        let t = &tasks[0];
        assert_eq!(t.exdates.len(), 2);
        assert_eq!(t.rdates.len(), 2);
        assert!(t.extra.is_empty(), "modelled, not parked: {:?}", t.extra);
        let anchors = t.occurrence_anchors_between(dt(2026, 12, 1, 0, 0), dt(2027, 1, 31, 0, 0));
        assert_eq!(
            anchors,
            vec![
                dt(2026, 12, 1, 9, 0),
                dt(2026, 12, 15, 9, 0),
                dt(2026, 12, 25, 9, 0),
                dt(2026, 12, 27, 9, 0),
            ],
            "EXDATEs removed, RDATEs added"
        );
        // Round-trip keeps them modelled.
        let written = write_tasks_ics(&tasks);
        assert!(
            written.contains("EXDATE:20261208T090000,20261222T090000"),
            "{written}"
        );
        assert!(
            written.contains("RDATE:20261225T090000,20261227T090000"),
            "{written}"
        );
        let back = parse_tasks(&written, "cal-1");
        assert_eq!(back[0].exdates, t.exdates);
        assert_eq!(back[0].rdates, t.rdates);
        // Complete-and-advance skips the EXDATE successor and
        // prunes past values.
        let next = t.complete_recurring(dt(2026, 12, 1, 12, 0)).unwrap();
        assert_eq!(next.starts, Some(dt(2026, 12, 15, 9, 0)));
        assert_eq!(next.exdates, vec![dt(2026, 12, 22, 9, 0)]);
        // Skip/add helpers dedupe and flip intent.
        let mut t2 = t.clone();
        assert!(t2.skip_occurrence(dt(2026, 12, 15, 9, 0)));
        assert!(!t2.skip_occurrence(dt(2026, 12, 15, 9, 0)));
        assert!(t2.add_occurrence(dt(2026, 12, 15, 9, 0)));
        assert!(!t2.exdates.contains(&dt(2026, 12, 15, 9, 0)));
        // RDATE-only task: anchor plus RDATEs minus EXDATEs.
        let doc2 = "BEGIN:VTODO\r\nUID:once\r\nSUMMARY:Once\r\nDTSTART:20261201T090000\r\n\
            RDATE:20261203T090000\r\nEXDATE:20261201T090000\r\nEND:VTODO\r\n";
        let t3 = &parse_tasks(doc2, "cal-1")[0];
        assert_eq!(
            t3.occurrence_anchors_between(dt(2026, 12, 1, 0, 0), dt(2026, 12, 31, 0, 0)),
            vec![dt(2026, 12, 3, 9, 0)]
        );
        // A line with any bad value stays verbatim, unmodelled.
        let doc3 = "BEGIN:VTODO\r\nUID:bad\r\nSUMMARY:Bad\r\nDTSTART:20261201T090000\r\n\
            EXDATE:20261208T090000,not-a-date\r\nEND:VTODO\r\n";
        let t4 = &parse_tasks(doc3, "cal-1")[0];
        assert!(t4.exdates.is_empty());
        assert!(
            t4.extra.iter().any(|l| l.starts_with("EXDATE")),
            "{:?}",
            t4.extra
        );
        assert!(write_tasks_ics(std::slice::from_ref(t4)).contains("not-a-date"));
    }

    #[test]
    fn leap7_related_to_roundtrip_blocked_ready_cycles() {
        let doc = "BEGIN:VCALENDAR\r\nBEGIN:VTODO\r\nUID:parent\r\nSUMMARY:Parent\r\nEND:VTODO\r\n\
            BEGIN:VTODO\r\nUID:child\r\nSUMMARY:Child\r\nRELATED-TO:parent\r\n\
            RELATED-TO;RELTYPE=DEPENDS-ON:parent\r\nRELATED-TO;RELTYPE=DEPENDS-ON:ghost\r\n\
            RELATED-TO;RELTYPE=SIBLING:parent\r\nEND:VTODO\r\nEND:VCALENDAR\r\n";
        let tasks = parse_tasks(doc, "cal-1");
        assert_eq!(tasks.len(), 2);
        let child = &tasks[1];
        assert_eq!(child.relations.len(), 3, "{:?}", child.relations);
        assert!(
            child.extra.iter().any(|l| l.contains("SIBLING")),
            "unknown reltype verbatim"
        );
        let written = write_tasks_ics(&tasks);
        assert!(written.contains("RELATED-TO:parent"));
        assert!(written.contains("RELATED-TO;RELTYPE=DEPENDS-ON:ghost"));
        // Blocked by open parent + missing ghost; parent ready.
        let now = dt(2026, 12, 1, 0, 0);
        assert_eq!(
            task_blocked_by(&tasks, child),
            vec!["parent".to_string(), "ghost".to_string()]
        );
        assert_eq!(
            ready_tasks(&tasks, now)
                .iter()
                .map(|t| t.uid.as_str())
                .collect::<Vec<_>>(),
            vec!["parent"]
        );
        // Completing the parent unblocks that edge only.
        let mut done = tasks.clone();
        done[0].status = TaskStatus::Completed;
        assert_eq!(task_blocked_by(&done, &done[1]), vec!["ghost".to_string()]);
        assert!(task_dependency_cycles(&tasks).is_empty());
        // Cycle a -> b -> a is reported, self-loop too.
        let cyc =
            "BEGIN:VTODO\r\nUID:a\r\nSUMMARY:A\r\nRELATED-TO;RELTYPE=DEPENDS-ON:b\r\nEND:VTODO\r\n\
            BEGIN:VTODO\r\nUID:b\r\nSUMMARY:B\r\nRELATED-TO;RELTYPE=DEPENDS-ON:a\r\nEND:VTODO\r\n";
        let cycles = task_dependency_cycles(&parse_tasks(cyc, "c"));
        assert_eq!(cycles.len(), 1, "{cycles:?}");
        assert_eq!(cycles[0].first(), cycles[0].last());
    }

    #[test]
    fn leap7_task_sync_planner_decisions() {
        let mut local = Task::new("t1", "cal", "One");
        let known = vec![("t1".to_string(), task_content_hash(&local))];
        let remote = vec![RemoteTaskResource {
            href: "/cal/t1.ics".into(),
            etag: Some("\"e1\"".into()),
            uid: Some("t1".into()),
            content_hash: Some(task_content_hash(&local)),
        }];
        // Unchanged both sides.
        assert_eq!(
            plan_task_sync("/cal", &[local.clone()], &remote, &known),
            vec![TaskSyncAction::Unchanged { uid: "t1".into() }]
        );
        // Local edit only: conditional upload to existing href.
        local.summary = "One edited".into();
        let plan = plan_task_sync("/cal", &[local.clone()], &remote, &known);
        assert!(
            matches!(&plan[0], TaskSyncAction::Upload { href, if_match: Some(e), .. } if href == "/cal/t1.ics" && e == "\"e1\"")
        );
        // Both changed: conflict, no destructive plan.
        let mut remote2 = remote.clone();
        remote2[0].content_hash = Some("deadbeef".into());
        assert!(matches!(
            plan_task_sync("/cal", &[local.clone()], &remote2, &known)[0],
            TaskSyncAction::Conflict { .. }
        ));
        // Remote-only unknown downloads; known-but-deleted deletes;
        // local-only uploads create-only with sanitized href.
        let new_local = Task::new("../evil uid", "cal", "New");
        let remote3 = vec![
            RemoteTaskResource {
                href: "/cal/x.ics".into(),
                etag: None,
                uid: Some("x".into()),
                content_hash: None,
            },
            RemoteTaskResource {
                href: "/cal/gone.ics".into(),
                etag: Some("\"e9\"".into()),
                uid: Some("gone".into()),
                content_hash: Some("h".into()),
            },
        ];
        let known3 = vec![("gone".to_string(), "h".to_string())];
        let plan = plan_task_sync("/cal/", &[new_local], &remote3, &known3);
        assert!(
            matches!(&plan[0], TaskSyncAction::Upload { href, if_match: None, .. } if href == "/cal/..%2Fevil%20uid.ics"),
            "{plan:?}"
        );
        assert!(matches!(plan[1], TaskSyncAction::Download { .. }));
        assert!(matches!(&plan[2], TaskSyncAction::Delete { uid, .. } if uid == "gone"));
    }
}
