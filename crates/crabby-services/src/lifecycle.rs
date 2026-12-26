//! Service lifecycle logic: the runtime state machine, dependency
//! graph (start/stop order, cycle detection, failure propagation),
//! systemd dependency parsing, and restart policies with backoff.
//!
//! Everything here is pure decision logic over the model in the
//! crate root. It never starts or stops a real service by itself;
//! execution stays behind the confirmation gate + `run_action`,
//! which reports privilege failures honestly and never uses sudo.

use std::collections::{HashMap, HashSet};

use crate::{validate_service_id, Action, ServiceState};

// ------------------------------------------------------------ state machine

/// The runtime state a service enters when `action` is accepted from
/// `state`, or why the transition is invalid. This is the single
/// source of truth the UI/agent availability checks mirror:
/// e.g. you cannot pause a stopped service, resume one that is not
/// paused, or start one that is already running.
///
/// Enable/Disable change boot-time startup, not runtime state, so
/// they are rejected here rather than silently returning `state`.
pub fn transition(state: ServiceState, action: Action) -> Result<ServiceState, String> {
    use Action::*;
    use ServiceState::*;
    match (state, action) {
        (_, Enable | Disable) => Err(format!(
            "{} changes boot-time startup, not the runtime state",
            action.label()
        )),
        (Stopped | Failed | Exited, Start) => Ok(Starting),
        (Running, Start) => Err("already running".into()),
        (Paused, Start) => Err("paused; resume it instead of starting".into()),
        (Starting, Start) => Err("already starting".into()),
        (Running | Paused | Failed, Stop) => Ok(Stopping),
        (Stopped | Exited, Stop) => Err("not running".into()),
        (Stopping, Stop) => Err("already stopping".into()),
        // systemd/launchd restart also starts a stopped unit.
        (Running | Paused | Failed | Stopped | Exited, Restart) => Ok(Starting),
        (Running, Pause) => Ok(Paused),
        (Paused, Pause) => Err("already paused".into()),
        (_, Pause) => Err("only a running service can be paused".into()),
        (Paused, Resume) => Ok(Running),
        (_, Resume) => Err("only a paused service can be resumed".into()),
        (Unknown, _) => Err("state is unknown; refresh before acting".into()),
        (Starting | Stopping, _) => Err(format!(
            "service is {}; wait for it to settle",
            state.label().to_ascii_lowercase()
        )),
    }
}

/// Can `action` be attempted from `state` at all? (Backend/startup
/// restrictions such as masked/static are checked separately by
/// [`Action::availability`].)
pub fn can_transition(state: ServiceState, action: Action) -> bool {
    transition(state, action).is_ok()
}

// ------------------------------------------------------------ dependencies

/// Dependency lists parsed from `systemctl show <unit>` output.
/// `requires`/`wants` are pull-in dependencies; `after`/`before` are
/// ordering only. Keeping them distinct matters: an `After=` unit
/// that fails does not block this unit, a `Requires=` unit does.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UnitDependencies {
    /// True when input exceeded the line/entry caps and later
    /// entries were dropped: the lists are a prefix, not the whole
    /// truth, and callers must not treat missing deps as absent.
    pub truncated: bool,
    /// True when any token/line was dropped or malformed (invalid
    /// or suffixless id, bad separator grammar, duplicate key
    /// line), or the lists were truncated: the lists are not the
    /// whole truth even when `truncated` (caps only) is false.
    pub incomplete: bool,
    pub requires: Vec<String>,
    pub wants: Vec<String>,
    pub after: Vec<String>,
    pub before: Vec<String>,
    pub conflicts: Vec<String>,
}

pub fn parse_systemd_dependencies(show_text: &str) -> UnitDependencies {
    let mut deps = UnitDependencies::default();
    // Bounded, validated, de-duplicated: hostile `show` text must not
    // allocate an unbounded list or smuggle path/flag-shaped ids into
    // the graph (where they would read as missing-but-plausible deps).
    // Exact show grammar (proof147): unpadded `Key=` lines and
    // single-ASCII-space separated values. A padded key does not
    // claim ahead of the real line; a tab/NBSP/double-space join
    // mints no list at all.
    let mut seen_keys: HashSet<&str> = HashSet::new();
    let mut lines = show_text.split('\n');
    for line in lines.by_ref().take(4096) {
        let Some((key, value)) = line.split_once('=') else {
            // A bare recognised key with no `=` is garbled
            // dependency evidence, not an absent list.
            if matches!(
                line.trim_matches([' ', '\t']),
                "Requires" | "Wants" | "After" | "Before" | "Conflicts"
            ) {
                deps.incomplete = true;
            }
            continue;
        };
        if !matches!(key, "Requires" | "Wants" | "After" | "Before" | "Conflicts") {
            // A padded recognised key (` Requires=`, `Requires =`)
            // does not claim the key, but its tokens were dropped:
            // flag the reading incomplete rather than clean.
            if matches!(
                key.trim_matches([' ', '\t']),
                "Requires" | "Wants" | "After" | "Before" | "Conflicts"
            ) {
                deps.incomplete = true;
            }
            continue;
        }
        if !seen_keys.insert(key) {
            // Duplicate key line: its tokens are dropped
            // (first-wins anti-spoof), so this is not complete.
            deps.incomplete = true;
            continue;
        }
        let malformed = !value.is_empty()
            && (value.starts_with(' ')
                || value.ends_with(' ')
                || value.contains("  ")
                || value.chars().any(|c| c.is_whitespace() && c != ' '));
        if malformed {
            deps.incomplete = true;
        }
        let mut seen: HashSet<&str> = HashSet::new();
        let mut list: Vec<String> = Vec::new();
        if !malformed && !value.is_empty() {
            for v in value.split(' ') {
                if validate_service_id(v).is_ok() && v.contains('.') {
                    // A duplicate token carries no new information;
                    // dropping it is not incompleteness.
                    if seen.insert(v) {
                        if list.len() >= 256 {
                            deps.truncated = true;
                            deps.incomplete = true;
                            break;
                        }
                        list.push(v.to_string());
                    }
                } else {
                    // Invalid/suffixless token dropped: the list
                    // must not read as the complete dependency set.
                    deps.incomplete = true;
                }
            }
        }
        match key {
            "Requires" => deps.requires = list,
            "Wants" => deps.wants = list,
            "After" => deps.after = list,
            "Before" => deps.before = list,
            "Conflicts" => deps.conflicts = list,
            _ => {}
        }
    }
    if lines.any(|l| !l.is_empty()) {
        deps.truncated = true;
        deps.incomplete = true;
    }
    deps
}

/// A directed graph of hard dependencies: an edge A -> B means
/// "A needs B running before A can start" (systemd Requires= plus
/// ordering, Windows SCM DependOnService, launchd is flat).
#[derive(Clone, Debug, Default)]
pub struct DependencyGraph {
    deps: HashMap<String, Vec<String>>,
    /// Edge set for O(1) duplicate checks (a Vec scan per insert is
    /// quadratic on a unit with many dependencies).
    edges: HashSet<(String, String)>,
}

impl DependencyGraph {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_service(&mut self, id: &str) -> Result<(), String> {
        validate_service_id(id)?;
        self.deps.entry(id.to_string()).or_default();
        Ok(())
    }

    /// Record that `id` needs `dependency` running first.
    /// Self-dependencies and invalid ids are rejected; cycles are
    /// detected (with the offending path) by [`Self::start_order`].
    pub fn add_dependency(&mut self, id: &str, dependency: &str) -> Result<(), String> {
        validate_service_id(id)?;
        validate_service_id(dependency)?;
        if id == dependency {
            return Err(format!("{id} cannot depend on itself"));
        }
        self.deps.entry(dependency.to_string()).or_default();
        if self.edges.insert((id.to_string(), dependency.to_string())) {
            self.deps
                .entry(id.to_string())
                .or_default()
                .push(dependency.to_string());
        } else {
            self.deps.entry(id.to_string()).or_default();
        }
        Ok(())
    }

    pub fn dependencies_of(&self, id: &str) -> &[String] {
        self.deps.get(id).map(Vec::as_slice).unwrap_or(&[])
    }

    /// Services that directly depend on `id`.
    pub fn dependents_of(&self, id: &str) -> Vec<&str> {
        let mut out: Vec<&str> = self
            .deps
            .iter()
            .filter(|(_, ds)| ds.iter().any(|d| d == id))
            .map(|(k, _)| k.as_str())
            .collect();
        out.sort_unstable();
        out
    }

    /// Order in which `targets` and their transitive dependencies
    /// must start: every dependency before its dependents, each
    /// service once. Unknown targets and dependency cycles are
    /// errors naming the problem; nothing is silently dropped.
    pub fn start_order(&self, targets: &[&str]) -> Result<Vec<String>, String> {
        // Iterative DFS with an explicit stack + position map: a deep
        // chain (hostile unit set) must not overflow the call stack,
        // and cycle checks must not be a linear scan per node.
        #[derive(Clone, Copy, PartialEq)]
        enum Mark {
            Visiting,
            Done,
        }
        let mut order: Vec<String> = Vec::new();
        let mut marks: HashMap<&str, Mark> = HashMap::new();
        for target in targets {
            if !self.deps.contains_key(*target) {
                return Err(format!("unknown service {target}"));
            }
            if marks.get(target) == Some(&Mark::Done) {
                continue;
            }
            // (node, next dependency index)
            let mut stack: Vec<(&str, usize)> = vec![(target, 0)];
            let mut pos: HashMap<&str, usize> = HashMap::new();
            pos.insert(target, 0);
            marks.insert(target, Mark::Visiting);
            while let Some(&(node, idx)) = stack.last() {
                let deps = self.dependencies_of(node);
                if idx < deps.len() {
                    stack.last_mut().expect("stack non-empty").1 += 1;
                    let dep = deps[idx].as_str();
                    match marks.get(dep) {
                        Some(Mark::Done) => {}
                        Some(Mark::Visiting) => {
                            if let Some(&p) = pos.get(dep) {
                                let mut cycle: Vec<&str> =
                                    stack[p..].iter().map(|(n, _)| *n).collect();
                                cycle.push(dep);
                                return Err(format!("dependency cycle: {}", cycle.join(" -> ")));
                            }
                        }
                        None => {
                            if !self.deps.contains_key(dep) {
                                return Err(format!("unknown service {dep}"));
                            }
                            pos.insert(dep, stack.len());
                            marks.insert(dep, Mark::Visiting);
                            stack.push((dep, 0));
                        }
                    }
                } else {
                    stack.pop();
                    pos.remove(node);
                    marks.insert(node, Mark::Done);
                    order.push(node.to_string());
                }
            }
        }
        Ok(order)
    }

    /// Safe stop order for `targets` (+ transitive dependents that
    /// are in the graph): dependents stop before the services they
    /// need. This is the reverse of the start order of the whole
    /// affected set, restricted to services that are not already
    /// stopped/exited when `states` is provided.
    pub fn stop_order(
        &self,
        targets: &[&str],
        states: &HashMap<String, ServiceState>,
    ) -> Result<Vec<String>, String> {
        // Affected = targets + everything that transitively needs them.
        // Reverse index built once: dependents_of() per node rescans
        // every edge, which is quadratic on a large graph.
        let mut dependents: HashMap<&str, Vec<&str>> = HashMap::new();
        for (id, ds) in &self.deps {
            for d in ds {
                dependents.entry(d.as_str()).or_default().push(id.as_str());
            }
        }
        let mut affected: HashSet<String> = HashSet::new();
        let mut queue: Vec<String> = targets.iter().map(|s| s.to_string()).collect();
        while let Some(id) = queue.pop() {
            if !self.deps.contains_key(&id) {
                return Err(format!("unknown service {id}"));
            }
            if affected.insert(id.clone()) {
                if let Some(ds) = dependents.get(id.as_str()) {
                    queue.extend(ds.iter().map(|s| s.to_string()));
                }
            }
        }
        // Topologically sort only the affected subgraph: sorting
        // the whole closure pulled in sibling dependencies of
        // affected nodes (app->db, app->cache stopping db also
        // stopped cache, which does not depend on db).
        // Deterministic: HashSet iteration order must not leak into
        // the stop sequence for independent services.
        let mut affected_sorted: Vec<String> = affected.iter().cloned().collect();
        affected_sorted.sort_unstable();
        let mut sub = DependencyGraph::default();
        for id in &affected_sorted {
            sub.deps.entry(id.clone()).or_default();
            for d in self.dependencies_of(id) {
                if affected.contains(d) {
                    sub.add_dependency(id, d)?;
                }
            }
        }
        let affected_refs: Vec<&str> = affected_sorted.iter().map(String::as_str).collect();
        let mut order = sub.start_order(&affected_refs)?;
        order.reverse();
        // Known non-stoppable states are excluded; missing
        // evidence keeps the node planned (partial map).
        order.retain(|id| {
            !matches!(
                states.get(id),
                Some(
                    ServiceState::Stopped
                        | ServiceState::Exited
                        | ServiceState::Unknown
                        | ServiceState::Starting
                        | ServiceState::Stopping
                )
            )
        });
        Ok(order)
    }

    /// Which of `targets` (and their dependency closure) cannot
    /// start because a dependency is in `failed`: failure propagates
    /// to dependents, transitively. The failed services themselves
    /// are not listed (they are the cause, not the consequence).
    pub fn blocked_by_failure(
        &self,
        targets: &[&str],
        failed: &HashSet<String>,
    ) -> Result<Vec<String>, String> {
        let order = self.start_order(targets)?;
        let mut blocked: HashSet<String> = HashSet::new();
        for id in &order {
            if failed.contains(id) {
                continue;
            }
            if self
                .dependencies_of(id)
                .iter()
                .any(|d| failed.contains(d) || blocked.contains(d))
            {
                blocked.insert(id.clone());
            }
        }
        Ok(order
            .into_iter()
            .filter(|id| blocked.contains(id))
            .collect())
    }
}

/// One step of a start plan: start it, or skip it with the reason.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlannedStart {
    pub id: String,
    pub skip_reason: Option<String>,
}

/// Plan starting `targets`: dependencies first, already-running
/// services skipped, and anything whose dependency failed (or is
/// itself blocked) skipped with that reason instead of being
/// started into a known-broken state.
pub fn start_plan(
    graph: &DependencyGraph,
    targets: &[&str],
    states: &HashMap<String, ServiceState>,
) -> Result<Vec<PlannedStart>, String> {
    let order = graph.start_order(targets)?;
    let failed: HashSet<String> = states
        .iter()
        .filter(|(_, s)| **s == ServiceState::Failed)
        .map(|(id, _)| id.clone())
        .collect();
    let blocked: HashSet<String> = graph
        .blocked_by_failure(targets, &failed)?
        .into_iter()
        .collect();
    // Dependencies come first in `order`, so a dependency's skip
    // is known before its dependents are planned. Any dependency
    // that will not be running after this plan — paused, unknown,
    // transitional, or missing from the state evidence — blocks
    // dependents too; previously only failure propagated, so an
    // app was planned to start on top of a paused/absent db.
    let mut plan: Vec<PlannedStart> = Vec::with_capacity(order.len());
    // Ids already planned with a blocking skip (HashSet lookup;
    // scanning `plan` per dependency is quadratic on large graphs).
    let mut blocking: HashSet<String> = HashSet::new();
    for id in order {
        let dep_blocked = graph
            .dependencies_of(&id)
            .iter()
            .any(|dep| blocking.contains(dep));
        let skip_reason = if blocked.contains(&id) {
            Some("a dependency failed; fix it before starting this".into())
        } else if dep_blocked {
            Some("a dependency will not be running; resolve it before starting this".into())
        } else {
            match states.get(&id) {
                Some(ServiceState::Running) => Some("already running".into()),
                Some(ServiceState::Paused) => Some("paused; resume it instead of starting".into()),
                Some(ServiceState::Failed) => Some("failed; inspect its logs, then restart".into()),
                Some(ServiceState::Stopped | ServiceState::Exited) => None,
                Some(ServiceState::Starting | ServiceState::Stopping) => {
                    Some("state is transitional; wait for it to settle".into())
                }
                Some(ServiceState::Unknown) | None => {
                    Some("state is unknown; refresh before starting".into())
                }
            }
        };
        if skip_reason
            .as_deref()
            .is_some_and(|r| r != "already running")
        {
            blocking.insert(id.clone());
        }
        plan.push(PlannedStart { id, skip_reason });
    }
    Ok(plan)
}

// ------------------------------------------------------------ restart policy

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RestartMode {
    Never,
    OnFailure,
    OnSuccess,
    Always,
}

impl RestartMode {
    /// systemd `Restart=` values (on-abnormal/on-abort/on-watchdog
    /// count as failure restarts here; the distinction needs exit
    /// signal detail this model does not carry).
    pub fn parse_systemd(s: &str) -> Option<RestartMode> {
        // Exact value only: padded spellings are not systemd's.
        match s {
            "no" => Some(RestartMode::Never),
            "on-failure" | "on-abnormal" | "on-abort" | "on-watchdog" => {
                Some(RestartMode::OnFailure)
            }
            "on-success" => Some(RestartMode::OnSuccess),
            "always" => Some(RestartMode::Always),
            _ => None,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            RestartMode::Never => "Never",
            RestartMode::OnFailure => "On failure",
            RestartMode::OnSuccess => "On success",
            RestartMode::Always => "Always",
        }
    }
}

/// Restart policy with exponential backoff and a restart budget.
/// `reset_after_secs`: a run that stayed up at least this long
/// resets the consecutive-restart counter (a service that ran fine
/// for a day and then crashed once is not a crash loop).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RestartPolicy {
    pub mode: RestartMode,
    /// None = unlimited (still backoff-capped).
    pub max_restarts: Option<u32>,
    pub base_delay_secs: u64,
    pub max_delay_secs: u64,
    pub reset_after_secs: u64,
}

impl Default for RestartPolicy {
    fn default() -> Self {
        RestartPolicy {
            mode: RestartMode::OnFailure,
            max_restarts: Some(5),
            base_delay_secs: 1,
            max_delay_secs: 60,
            reset_after_secs: 300,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RestartDecision {
    Restart { delay_secs: u64, attempt: u32 },
    NoRestart { reason: String },
    GiveUp { reason: String },
}

impl RestartPolicy {
    /// A policy is only meaningful with a non-zero base delay and
    /// a cap at least the base: base 0 is a zero-delay restart
    /// loop, and max < base makes the stated cap a lie.
    pub fn validate(&self) -> Result<(), String> {
        if self.base_delay_secs == 0 {
            return Err("restart base delay must be at least 1s".into());
        }
        if self.max_delay_secs < self.base_delay_secs {
            return Err(format!(
                "restart max delay {}s is below base delay {}s",
                self.max_delay_secs, self.base_delay_secs
            ));
        }
        Ok(())
    }

    /// Delay before restart attempt `attempt` (1-based): base,
    /// doubling, capped at `max_delay_secs` (a hard ceiling, never
    /// raised to the base). Saturating so huge attempts cannot
    /// wrap; an unvalidated zero base/cap floors at 1s here so a
    /// struct literal can never mint a zero-delay loop, while
    /// [`Self::validate`]/[`Self::decide`] refuse it outright.
    pub fn delay_for_attempt(&self, attempt: u32) -> u64 {
        let shift = attempt.saturating_sub(1).min(32);
        self.base_delay_secs
            .max(1)
            .saturating_mul(1u64 << shift)
            .min(self.max_delay_secs.max(1))
    }

    /// Decide after an exit. `restarts_so_far` counts consecutive
    /// restarts; `uptime_secs` is how long this run stayed up.
    pub fn decide(
        &self,
        exit_success: bool,
        restarts_so_far: u32,
        uptime_secs: u64,
    ) -> RestartDecision {
        if let Err(e) = self.validate() {
            return RestartDecision::GiveUp {
                reason: format!("invalid restart policy ({e}); leaving it failed for a human"),
            };
        }
        let wanted = match self.mode {
            RestartMode::Never => false,
            RestartMode::OnFailure => !exit_success,
            RestartMode::OnSuccess => exit_success,
            RestartMode::Always => true,
        };
        if !wanted {
            return RestartDecision::NoRestart {
                reason: format!(
                    "policy is '{}' and the service exited {}",
                    self.mode.label(),
                    if exit_success {
                        "cleanly"
                    } else {
                        "with failure"
                    }
                ),
            };
        }
        let effective = if uptime_secs >= self.reset_after_secs && self.reset_after_secs > 0 {
            0
        } else {
            restarts_so_far
        };
        if let Some(max) = self.max_restarts {
            if effective >= max {
                return RestartDecision::GiveUp {
                    reason: format!(
                        "restart budget exhausted ({effective} consecutive restarts); \
                         leaving it failed for a human to inspect"
                    ),
                };
            }
        }
        let Some(attempt) = effective.checked_add(1) else {
            return RestartDecision::GiveUp {
                reason: "restart counter exhausted; leaving it failed for a human to inspect"
                    .into(),
            };
        };
        RestartDecision::Restart {
            delay_secs: self.delay_for_attempt(attempt),
            attempt,
        }
    }
}

/// Parse `Restart=` / `RestartSec=` from `systemctl show` text.
/// RestartSec may be `5`, `5s`, `1min 30s` style systemd spans;
/// plain seconds and `Ns`/`Nmin` are handled, anything else keeps
/// the default delay rather than guessing.
pub fn parse_restart_policy(show_text: &str) -> RestartPolicy {
    parse_restart_policy_checked(show_text).0
}

/// As [`parse_restart_policy`], plus whether input past the
/// 4096-line cap was dropped (a later Restart=/RestartSec= line
/// may have been missed, so the policy is a prefix reading).
pub fn parse_restart_policy_checked(show_text: &str) -> (RestartPolicy, bool) {
    // systemd's default is Restart=no: a missing/malformed
    // Restart= must not invent an on-failure rapid-restart policy.
    let mut policy = RestartPolicy {
        mode: RestartMode::Never,
        ..RestartPolicy::default()
    };
    // First occurrence wins (even when malformed): a duplicated
    // key later in hostile `show` text must not replace the real
    // restart mode/delay with a spoofed one.
    let mut seen: HashSet<&str> = HashSet::new();
    let mut unparseable_restart_sec = false;
    let mut lines = show_text.split('\n');
    for line in lines.by_ref().take(4096) {
        let Some((key, value)) = line.split_once('=') else {
            if matches!(line.trim(), "Restart" | "RestartSec") {
                unparseable_restart_sec = true;
            }
            continue;
        };
        if !matches!(key, "Restart" | "RestartSec") {
            if matches!(key.trim(), "Restart" | "RestartSec") {
                unparseable_restart_sec = true;
            }
            continue;
        }
        if !seen.insert(key) {
            unparseable_restart_sec = true;
            continue;
        }
        match key {
            "Restart" => {
                if let Some(mode) = RestartMode::parse_systemd(value) {
                    policy.mode = mode;
                } else {
                    unparseable_restart_sec = true;
                }
            }
            "RestartSec" => {
                if parse_systemd_span_secs_inner(value).is_none()
                    || parse_systemd_span_secs_inner(value).is_some_and(|(_, clamped)| clamped)
                {
                    // Present but unparseable/empty/clamped:
                    // signal incomplete instead of silently
                    // keeping the 1s default restart loop.
                    unparseable_restart_sec = true;
                    if parse_systemd_span_secs_inner(value).is_none() {
                        policy.base_delay_secs = 3600;
                        policy.max_delay_secs = policy.max_delay_secs.max(3600);
                    }
                }
                // Clamped variant: a syntactically valid huge span
                // must not collapse to the 1s default (rapid loop).
                if let Some(secs) = parse_systemd_span_secs_clamped(value) {
                    // RestartSec=0 / sub-second spans floor at 1s:
                    // a zero-delay restart loop is never intended.
                    let secs = secs.max(1);
                    policy.base_delay_secs = secs;
                    policy.max_delay_secs = policy.max_delay_secs.max(secs);
                }
            }
            _ => {}
        }
    }
    let truncated = lines.any(|l| !l.is_empty()) || unparseable_restart_sec;
    (policy, truncated)
}

/// Canonical unsigned spelling: digits only, no sign, no leading
/// zeros (`+5`/`05` are not spellings systemd prints).
fn parse_canonical_u64(s: &str) -> Option<u64> {
    if s.is_empty()
        || s.len() > 20
        || !s.bytes().all(|b| b.is_ascii_digit())
        || (s.len() > 1 && s.starts_with('0'))
    {
        return None;
    }
    s.parse().ok()
}

#[cfg(test)]
fn parse_systemd_span_secs(s: &str) -> Option<u64> {
    // Exact parser: an overflowing span is refused, not wrapped.
    match parse_systemd_span_secs_inner(s) {
        Some((secs, false)) => Some(secs),
        _ => None,
    }
}

fn parse_systemd_span_secs_clamped(s: &str) -> Option<u64> {
    parse_systemd_span_secs_inner(s).map(|(secs, _)| secs)
}

/// (seconds clamped to the sanity cap, exceeded-the-cap)
fn parse_systemd_span_secs_inner(s: &str) -> Option<(u64, bool)> {
    // A span past the sanity cap clamps to the cap instead of
    // failing: falling back to the 1s default would turn a huge
    // configured delay into a rapid restart loop.
    const MAX_SPAN_SECS: u64 = 366 * 86_400;
    if let Some(n) = parse_canonical_u64(s) {
        return Some((n.min(MAX_SPAN_SECS), n > MAX_SPAN_SECS));
    }
    if s.bytes().all(|b| b.is_ascii_digit()) && !s.is_empty() {
        // All digits but non-canonical/overflowing: leading zeros
        // are refused, a plain overflow clamps.
        return if s.len() > 1 && s.starts_with('0') {
            None
        } else {
            Some((MAX_SPAN_SECS, true))
        };
    }
    let mut total = 0u64;
    let mut any = false;
    let mut seen_units: HashSet<&str> = HashSet::new();
    for (i, part) in s.split(' ').enumerate() {
        if i >= 64 || part.is_empty() {
            return None;
        }
        // Full systemd span units; sub-second values ceil to 1s
        // (handled by the caller's floor), never collapse to a
        // guessed 1s-from-malformed or a zero delay. Longest
        // suffix first (`months`/`years` must not parse as `s`),
        // and the unit key is canonical so `1month 2months` or
        // `1y 1year` is a duplicate, not a sum. systemd defines
        // month = 30.44d and year = 365.25d; both clamp to the
        // sanity cap above like every other unit.
        let (num, unit, mult) = if let Some(n) = part.strip_suffix("months") {
            (n, "month", 2_630_016u64)
        } else if let Some(n) = part.strip_suffix("month") {
            (n, "month", 2_630_016)
        } else if let Some(n) = part.strip_suffix("years") {
            (n, "year", 31_557_600)
        } else if let Some(n) = part.strip_suffix("year") {
            (n, "year", 31_557_600)
        } else if let Some(n) = part.strip_suffix("seconds") {
            (n, "s", 1)
        } else if let Some(n) = part.strip_suffix("second") {
            (n, "s", 1)
        } else if let Some(n) = part.strip_suffix("sec") {
            (n, "s", 1)
        } else if let Some(n) = part.strip_suffix("minutes") {
            (n, "min", 60)
        } else if let Some(n) = part.strip_suffix("minute") {
            (n, "min", 60)
        } else if let Some(n) = part.strip_suffix("hours") {
            (n, "h", 3600)
        } else if let Some(n) = part.strip_suffix("hour") {
            (n, "h", 3600)
        } else if let Some(n) = part.strip_suffix("hr") {
            (n, "h", 3600)
        } else if let Some(n) = part.strip_suffix("days") {
            (n, "d", 86_400)
        } else if let Some(n) = part.strip_suffix("day") {
            (n, "d", 86_400)
        } else if let Some(n) = part.strip_suffix("weeks") {
            (n, "w", 604_800)
        } else if let Some(n) = part.strip_suffix("week") {
            (n, "w", 604_800)
        } else if let Some(n) = part.strip_suffix("usec") {
            (n, "us", 0)
        } else if let Some(n) = part.strip_suffix("msec") {
            (n, "ms", 0)
        } else if let Some(n) = part.strip_suffix("min") {
            (n, "min", 60)
        } else if let Some(n) = part.strip_suffix("ms") {
            (n, "ms", 0)
        } else if let Some(n) = part.strip_suffix("us") {
            (n, "us", 0)
        } else if let Some(n) = part.strip_suffix('M') {
            (n, "month", 2_630_016)
        } else if let Some(n) = part.strip_suffix('y') {
            (n, "year", 31_557_600)
        } else if let Some(n) = part.strip_suffix('m') {
            (n, "min", 60)
        } else if let Some(n) = part.strip_suffix('s') {
            (n, "s", 1)
        } else if let Some(n) = part.strip_suffix('h') {
            (n, "h", 3600)
        } else if let Some(n) = part.strip_suffix('d') {
            (n, "d", 86_400)
        } else {
            (part.strip_suffix('w')?, "w", 604_800)
        };
        // `5s 5s` is not a span systemd prints; refuse rather
        // than summing a spliced value.
        if !seen_units.insert(unit) {
            return None;
        }
        let n = match parse_canonical_u64(num) {
            Some(n) => n,
            None if !num.is_empty()
                && num.bytes().all(|b| b.is_ascii_digit())
                && !num.starts_with('0') =>
            {
                return Some((MAX_SPAN_SECS, true));
            }
            None => return None,
        };
        total = total.saturating_add(n.saturating_mul(mult));
        any = true;
    }
    any.then_some((total.min(MAX_SPAN_SECS), total > MAX_SPAN_SECS))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_machine_valid_and_invalid() {
        use Action::*;
        use ServiceState::*;
        assert_eq!(transition(Stopped, Start), Ok(Starting));
        assert_eq!(transition(Failed, Restart), Ok(Starting));
        assert_eq!(transition(Running, Pause), Ok(Paused));
        assert_eq!(transition(Paused, Resume), Ok(Running));
        assert_eq!(transition(Paused, Stop), Ok(Stopping));
        assert!(transition(Running, Start).is_err());
        assert!(transition(Stopped, Pause).is_err());
        assert!(transition(Running, Resume).is_err());
        assert!(transition(Stopped, Stop).is_err());
        assert!(transition(Unknown, Start).is_err());
        assert!(transition(Running, Enable).is_err());
        assert!(can_transition(Failed, Start));
    }

    fn graph() -> DependencyGraph {
        // app -> db, app -> cache, cache -> db, worker -> app
        let mut g = DependencyGraph::new();
        g.add_dependency("app.service", "db.service").unwrap();
        g.add_dependency("app.service", "cache.service").unwrap();
        g.add_dependency("cache.service", "db.service").unwrap();
        g.add_dependency("worker.service", "app.service").unwrap();
        g
    }

    #[test]
    fn start_order_dependencies_first_deduped() {
        let g = graph();
        let order = g.start_order(&["worker.service"]).unwrap();
        assert_eq!(order.last().unwrap(), "worker.service");
        let pos = |id: &str| order.iter().position(|x| x == id).unwrap();
        assert!(pos("db.service") < pos("cache.service"));
        assert!(pos("db.service") < pos("app.service"));
        assert!(pos("cache.service") < pos("app.service"));
        assert!(pos("app.service") < pos("worker.service"));
        assert_eq!(order.len(), 4);
        assert!(g.start_order(&["nope.service"]).is_err());
    }

    #[test]
    fn cycle_detection_names_the_path() {
        let mut g = DependencyGraph::new();
        g.add_dependency("a.service", "b.service").unwrap();
        g.add_dependency("b.service", "c.service").unwrap();
        g.add_dependency("c.service", "a.service").unwrap();
        let err = g.start_order(&["a.service"]).unwrap_err();
        assert!(err.contains("cycle"), "{err}");
        assert!(err.contains("a.service"), "{err}");
        assert!(g.add_dependency("x.service", "x.service").is_err());
        assert!(g.add_dependency("-evil", "a.service").is_err());
    }

    #[test]
    fn failure_propagates_to_dependents() {
        let g = graph();
        let failed: HashSet<String> = ["db.service".to_string()].into_iter().collect();
        let blocked = g.blocked_by_failure(&["worker.service"], &failed).unwrap();
        assert_eq!(
            blocked,
            vec!["cache.service", "app.service", "worker.service"]
        );
    }

    #[test]
    fn stop_order_dependents_first_skips_stopped() {
        let g = graph();
        let mut states = HashMap::new();
        states.insert("cache.service".to_string(), ServiceState::Stopped);
        let order = g.stop_order(&["db.service"], &states).unwrap();
        assert_eq!(order.first().unwrap(), "worker.service");
        assert_eq!(order.last().unwrap(), "db.service");
        assert!(!order.iter().any(|id| id == "cache.service"));
    }

    #[test]
    fn start_plan_skips_running_and_blocked() {
        let g = graph();
        let mut states = HashMap::new();
        states.insert("db.service".to_string(), ServiceState::Failed);
        states.insert("cache.service".to_string(), ServiceState::Running);
        let plan = start_plan(&g, &["app.service"], &states).unwrap();
        let by_id: HashMap<&str, &Option<String>> = plan
            .iter()
            .map(|p| (p.id.as_str(), &p.skip_reason))
            .collect();
        assert!(by_id["db.service"].is_some());
        // cache is running but blocked by failed db: blocked wins,
        // because starting app on top would still be wrong.
        assert!(by_id["cache.service"]
            .as_ref()
            .unwrap()
            .contains("dependency failed"));
        assert!(by_id["app.service"].is_some());
    }

    #[test]
    fn parse_dependencies_and_restart_policy() {
        let show = "Requires=network.target db.service\nWants=\nAfter=network.target\nBefore=shutdown.target\nRestart=on-failure\nRestartSec=5s\n";
        let deps = parse_systemd_dependencies(show);
        assert_eq!(deps.requires, vec!["network.target", "db.service"]);
        assert_eq!(deps.after, vec!["network.target"]);
        let policy = parse_restart_policy(show);
        assert_eq!(policy.mode, RestartMode::OnFailure);
        assert_eq!(policy.base_delay_secs, 5);
        assert_eq!(parse_systemd_span_secs("1min 30s"), Some(90));
        assert_eq!(parse_systemd_span_secs("soon"), None);
    }

    #[test]
    fn restart_backoff_budget_and_reset() {
        let p = RestartPolicy {
            mode: RestartMode::OnFailure,
            max_restarts: Some(3),
            base_delay_secs: 2,
            max_delay_secs: 10,
            reset_after_secs: 300,
        };
        assert_eq!(
            p.decide(false, 0, 5),
            RestartDecision::Restart {
                delay_secs: 2,
                attempt: 1
            }
        );
        assert_eq!(
            p.decide(false, 2, 5),
            RestartDecision::Restart {
                delay_secs: 8,
                attempt: 3
            }
        );
        assert!(matches!(
            p.decide(false, 3, 5),
            RestartDecision::GiveUp { .. }
        ));
        // Long healthy run resets the budget.
        assert_eq!(
            p.decide(false, 3, 86_400),
            RestartDecision::Restart {
                delay_secs: 2,
                attempt: 1
            }
        );
        // Clean exit under on-failure: no restart.
        assert!(matches!(
            p.decide(true, 0, 5),
            RestartDecision::NoRestart { .. }
        ));
        assert_eq!(p.delay_for_attempt(30), 10);
    }

    #[test]
    fn hostile_span_restart_and_deps_do_not_overflow_or_spoof() {
        assert_eq!(parse_systemd_span_secs("18446744073709551615h"), None);
        assert_eq!(parse_systemd_span_secs("18446744073709551615s 1s"), None);
        let p = RestartPolicy {
            max_restarts: None,
            ..RestartPolicy::default()
        };
        assert!(matches!(
            p.decide(false, u32::MAX, 0),
            RestartDecision::GiveUp { .. }
        ));
        // Exact single-space show grammar (proof147): the bound /
        // dedup / invalid-drop intent is pinned with canonical
        // separators; a double-space join mints no list at all.
        let many = format!(
            "Requires={}a.service ../../etc x.service x.service\nRequires=evil.service\n",
            "a.service ".repeat(999)
        );
        let d = parse_systemd_dependencies(&many);
        assert!(d.requires.len() <= 256);
        assert!(!d.requires.iter().any(|x| x.contains('/')));
        assert_eq!(d.requires.iter().filter(|x| *x == "x.service").count(), 1);
    }

    #[test]
    fn deep_dependency_chain_and_stop_order() {
        let mut g = DependencyGraph::new();
        let n = 20_000;
        for i in 0..n - 1 {
            g.add_dependency(&format!("s{i}.service"), &format!("s{}.service", i + 1))
                .unwrap();
        }
        let order = g.start_order(&["s0.service"]).unwrap();
        assert_eq!(order.len(), n);
        assert_eq!(order[0], format!("s{}.service", n - 1));
        let stop = g
            .stop_order(&[&format!("s{}.service", n - 1)], &HashMap::new())
            .unwrap();
        assert_eq!(stop.len(), n);
        assert_eq!(stop[0], "s0.service");
    }
    #[test]
    fn proof16_restart_policy_first_wins_and_huge_span_not_default() {
        // Duplicate keys: a later spoof must not replace the real policy.
        let p = parse_restart_policy("Restart=no\nRestart=always\nRestartSec=30s\nRestartSec=1s\n");
        assert_eq!(p.mode, RestartMode::Never);
        assert_eq!(p.base_delay_secs, 30);
        // Malformed first values also block later spoofs.
        let p = parse_restart_policy(
            "Restart=bogus\nRestart=always\nRestartSec=bogus\nRestartSec=1s\n",
        );
        assert_eq!(
            p.mode,
            RestartMode::Never,
            "systemd default (no restart) kept, spoof ignored"
        );
        assert_eq!(p.base_delay_secs, 3600);
        // An overflowing span must not collapse to the 1s default
        // (rapid restart loop); it clamps to a large delay.
        let p = parse_restart_policy("RestartSec=999999999999999999h\n");
        assert!(p.base_delay_secs >= 86_400, "{p:?}");
        // Non-canonical numbers are not systemd spans we guess at.
        assert_eq!(parse_systemd_span_secs("+5s"), None);
        assert_eq!(parse_systemd_span_secs("05s"), None);
        assert_eq!(parse_systemd_span_secs("5s 5s"), None);
    }
}

#[cfg(test)]
mod proof29_tests {
    use super::*;

    #[test]
    fn proof29_start_plan_dependency_skip_propagates() {
        for dep_state in [
            Some(ServiceState::Paused),
            Some(ServiceState::Unknown),
            Some(ServiceState::Starting),
            Some(ServiceState::Stopping),
            None,
        ] {
            let mut g = DependencyGraph::new();
            g.add_dependency("app.service", "db.service").unwrap();
            let mut states = HashMap::new();
            states.insert("app.service".to_string(), ServiceState::Stopped);
            if let Some(s) = dep_state {
                states.insert("db.service".to_string(), s);
            }
            let plan = start_plan(&g, &["app.service"], &states).unwrap();
            let app = plan.iter().find(|p| p.id == "app.service").unwrap();
            assert!(
                app.skip_reason.is_some(),
                "dep state {dep_state:?} must block dependent start: {plan:?}"
            );
        }
        // Running dependency does not block; stopped dependency is planned.
        let mut g = DependencyGraph::new();
        g.add_dependency("app.service", "db.service").unwrap();
        for dep in [
            ServiceState::Running,
            ServiceState::Stopped,
            ServiceState::Exited,
        ] {
            let states = HashMap::from([
                ("app.service".to_string(), ServiceState::Stopped),
                ("db.service".to_string(), dep),
            ]);
            let plan = start_plan(&g, &["app.service"], &states).unwrap();
            let app = plan.iter().find(|p| p.id == "app.service").unwrap();
            assert!(app.skip_reason.is_none(), "{dep:?}: {plan:?}");
        }
    }
}

#[cfg(test)]
mod proof147_tests {
    use super::*;

    #[test]
    fn proof147_show_exact_key_and_separator_grammar() {
        // Padded keys are not systemctl-show spelling and do not
        // claim the key ahead of the real line.
        let d = parse_systemd_dependencies(
            " Requires=evil.service\nRequires=db.service\nWants =evil.service\nWants=cache.service\n",
        );
        assert_eq!(d.requires, vec!["db.service"]);
        assert_eq!(d.wants, vec!["cache.service"]);
        // Only single ASCII spaces separate show list entries:
        // NBSP/tab/double-space/edge-space joins mint nothing.
        for bad in [
            "Requires=db.service\u{a0}cache.service\n",
            "Requires=db.service\tcache.service\n",
            "Requires=db.service  cache.service\n",
            "Requires= db.service\n",
            "Requires=db.service \n",
        ] {
            assert!(
                parse_systemd_dependencies(bad).requires.is_empty(),
                "{bad:?}"
            );
        }
        assert_eq!(
            parse_systemd_dependencies("Requires=db.service cache.service\n").requires,
            vec!["db.service", "cache.service"]
        );
        // Exact key, padded value: claims the key, mints no verdict,
        // and the later spoof is ignored (first-wins).
        let p =
            parse_restart_policy("Restart= always\nRestart=no\nRestartSec= 30s\nRestartSec=5s\n");
        assert_eq!(p.mode, RestartMode::Never);
        assert_eq!(p.base_delay_secs, 3600);
        let p = parse_restart_policy(" Restart=no\nRestart=always\n");
        assert_eq!(p.mode, RestartMode::Always);
        assert_eq!(RestartMode::parse_systemd(" always"), None);
        assert_eq!(RestartMode::parse_systemd("always "), None);
        assert_eq!(
            RestartMode::parse_systemd("always"),
            Some(RestartMode::Always)
        );
    }

    #[test]
    fn proof147_span_ascii_space_only() {
        assert_eq!(parse_systemd_span_secs("1min\u{a0}30s"), None);
        assert_eq!(parse_systemd_span_secs("1min\t30s"), None);
        assert_eq!(parse_systemd_span_secs("1min  30s"), None);
        assert_eq!(parse_systemd_span_secs(" 1min 30s"), None);
        assert_eq!(parse_systemd_span_secs("1min 30s "), None);
        assert_eq!(parse_systemd_span_secs("1min 30s"), Some(90));
    }
}

#[cfg(test)]
mod resume1_guard_tests {
    use super::*;
    #[test]
    fn stop_order_excludes_sibling_dependencies() {
        let mut g = DependencyGraph::default();
        g.add_dependency("app.service", "db.service").unwrap();
        g.add_dependency("app.service", "cache.service").unwrap();
        let order = g.stop_order(&["db.service"], &HashMap::new()).unwrap();
        assert_eq!(order, vec!["app.service", "db.service"]);
    }
    #[test]
    fn restart_policy_defaults_never_and_full_spans() {
        assert_eq!(parse_restart_policy("").mode, RestartMode::Never);
        assert_eq!(
            parse_restart_policy("Restart=bogus\n").mode,
            RestartMode::Never
        );
        let p = parse_restart_policy("Restart=on-failure\nRestartSec=1d\n");
        assert_eq!(p.base_delay_secs, 86_400);
        let p = parse_restart_policy("Restart=always\nRestartSec=0\n");
        assert_eq!(p.base_delay_secs, 1);
        let p = parse_restart_policy("Restart=always\nRestartSec=500ms\n");
        assert_eq!(p.base_delay_secs, 1);
    }
}

#[cfg(test)]
mod services3_resume1_tests {
    use super::*;

    #[test]
    fn stop_order_deterministic_for_independent_services() {
        let mut g = DependencyGraph::new();
        for id in ["z.service", "m.service", "a.service", "q.service"] {
            g.add_service(id).unwrap();
        }
        g.add_dependency("app.service", "db.service").unwrap();
        let targets = [
            "z.service",
            "m.service",
            "a.service",
            "q.service",
            "db.service",
        ];
        let first = g.stop_order(&targets, &HashMap::new()).unwrap();
        for _ in 0..8 {
            assert_eq!(g.stop_order(&targets, &HashMap::new()).unwrap(), first);
        }
        // Sorted start order reversed: independent ids descend,
        // app still stops before the db it needs.
        assert_eq!(
            first,
            vec![
                "z.service",
                "q.service",
                "m.service",
                "app.service",
                "db.service",
                "a.service"
            ]
        );
    }

    #[test]
    fn restart_policy_validation_and_hard_cap() {
        let zero_base = RestartPolicy {
            base_delay_secs: 0,
            ..RestartPolicy::default()
        };
        assert!(zero_base.validate().is_err());
        assert!(matches!(
            zero_base.decide(false, 0, 0),
            RestartDecision::GiveUp { .. }
        ));
        assert!(zero_base.delay_for_attempt(1) >= 1, "never zero-delay");
        let cap_below_base = RestartPolicy {
            base_delay_secs: 30,
            max_delay_secs: 10,
            ..RestartPolicy::default()
        };
        assert!(cap_below_base.validate().is_err());
        // Cap is a hard ceiling, not raised to the base.
        assert_eq!(cap_below_base.delay_for_attempt(1), 10);
        assert_eq!(cap_below_base.delay_for_attempt(5), 10);
        assert!(RestartPolicy::default().validate().is_ok());
        assert!(parse_restart_policy("Restart=always\nRestartSec=0\n")
            .validate()
            .is_ok());
    }

    #[test]
    fn parse_truncation_is_signalled() {
        let many: Vec<String> = (0..300).map(|i| format!("u{i}.service")).collect();
        let d = parse_systemd_dependencies(&format!("Requires={}\n", many.join(" ")));
        assert_eq!(d.requires.len(), 256);
        assert!(d.truncated);
        let d = parse_systemd_dependencies("Requires=db.service\n");
        assert!(!d.truncated);
        let filler = "X=y\n".repeat(5000);
        let d = parse_systemd_dependencies(&format!("{filler}Requires=db.service\n"));
        assert!(d.truncated);
        let (p, truncated) = parse_restart_policy_checked(&format!("{filler}Restart=always\n"));
        assert!(truncated);
        assert_eq!(p.mode, RestartMode::Never, "past-cap line not read");
        let (_, truncated) = parse_restart_policy_checked("Restart=always\n");
        assert!(!truncated);
    }

    #[test]
    fn start_plan_wide_graph_blocking_lookup() {
        // Wide fan-in: every dependent blocked by the paused root,
        // planned via the HashSet (behaviour pin for the refactor).
        let mut g = DependencyGraph::new();
        let mut states = HashMap::new();
        states.insert("root.service".to_string(), ServiceState::Paused);
        let mut targets: Vec<String> = Vec::new();
        for i in 0..200 {
            let id = format!("w{i}.service");
            g.add_dependency(&id, "root.service").unwrap();
            states.insert(id.clone(), ServiceState::Stopped);
            targets.push(id);
        }
        let refs: Vec<&str> = targets.iter().map(String::as_str).collect();
        let plan = start_plan(&g, &refs, &states).unwrap();
        assert_eq!(plan.len(), 201);
        assert!(plan.iter().all(|p| p.skip_reason.is_some()));
    }
}

#[cfg(test)]
mod services4_resume1_tests {
    use super::*;

    #[test]
    fn restart_sec_month_year_units_clamped() {
        assert_eq!(parse_systemd_span_secs("1month"), Some(2_630_016));
        assert_eq!(parse_systemd_span_secs("2months"), Some(5_260_032));
        assert_eq!(parse_systemd_span_secs("1M"), Some(2_630_016));
        assert_eq!(parse_systemd_span_secs("1y"), Some(31_557_600));
        assert_eq!(parse_systemd_span_secs("1year"), Some(31_557_600));
        assert_eq!(parse_systemd_span_secs("1years 1month"), None, "over cap");
        // Clamped variant (RestartSec path): huge month/year spans
        // clamp to the cap, never collapse to the 1s default.
        let p = parse_restart_policy("Restart=always\nRestartSec=100y\n");
        assert_eq!(p.base_delay_secs, 366 * 86_400);
        let p = parse_restart_policy("Restart=always\nRestartSec=1month\n");
        assert_eq!(p.base_delay_secs, 2_630_016);
        // Duplicate canonical units are not summed.
        assert_eq!(parse_systemd_span_secs("1month 2months"), None);
        assert_eq!(parse_systemd_span_secs("1y 1year"), None);
        assert_eq!(parse_systemd_span_secs("1M 1month"), None);
    }

    #[test]
    fn dependency_parse_incomplete_flag() {
        let d = parse_systemd_dependencies("Requires=db.service cache.service\n");
        assert!(!d.truncated && !d.incomplete, "{d:?}");
        // Duplicate token only: no information lost.
        let d = parse_systemd_dependencies("Requires=db.service db.service\n");
        assert!(!d.incomplete, "{d:?}");
        for bad in [
            "Requires=db.service ../../etc\n",
            "Requires=backup\n",
            "Requires=db.service\tcache.service\n",
            "Requires=db.service  cache.service\n",
            "Requires=db.service\nRequires=evil.service\n",
            " Requires=evil.service\nRequires=db.service\n",
            "Requires\n",
        ] {
            let d = parse_systemd_dependencies(bad);
            assert!(d.incomplete, "{bad:?} -> {d:?}");
        }
        // Cap truncation is also incomplete.
        let many: Vec<String> = (0..300).map(|i| format!("u{i}.service")).collect();
        let d = parse_systemd_dependencies(&format!("Requires={}\n", many.join(" ")));
        assert!(d.truncated && d.incomplete);
    }
}
