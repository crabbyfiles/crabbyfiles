//! Backup job dependency / order graph (Leap-39): recorded
//! jobs with dependencies, exclusive groups and estimated
//! minutes, shared by the health dialog, the `--job-deps`
//! CLI and the `job_deps_order` / `job_deps_record` agent
//! verbs.
//!
//! Honest scope: the graph is what was recorded in this
//! model. Ordering is a plan (waves, critical path, blocked
//! jobs named); nothing is scheduled or run and the daemon
//! does not enforce these dependencies yet. Persistence is
//! strict atomic owner-only (0600); symlink / corrupt /
//! oversized files are refused and bounds refuse rather
//! than clamp.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

pub const JOB_DEPS_FILE: &str = "job-deps.txt";
pub const MAX_JOB_DEPS_BYTES: usize = 256 * 1024;
pub const MAX_NODES: usize = 500;
pub const MAX_DEPS: usize = 64;
pub const MAX_MINUTES: u64 = 100_000;

fn valid_text(text: &str, what: &str) -> Result<(), String> {
    if text.trim().is_empty() || text.trim() != text {
        return Err(format!("job deps {what} is empty or padded"));
    }
    if text.chars().count() > 120 {
        return Err(format!("job deps {what} over 120 chars; refusing"));
    }
    if text.chars().any(|c| c.is_control()) || crate::has_invisible_format(text) {
        return Err(format!("job deps {what} holds control characters"));
    }
    let lower = text.to_ascii_lowercase();
    for marker in [
        "password=",
        "password:",
        "token=",
        "token:",
        "secret=",
        "secret:",
        "api_key=",
        "apikey=",
        "apikey:",
        "private key",
        "bearer ",
        "authorization:",
        "--token",
        "--password",
        "--secret",
        "--api-key",
    ] {
        if lower.contains(marker) {
            return Err(format!(
                "job deps {what} carries {marker} material; refusing to store secrets"
            ));
        }
    }
    if let Some(pos) = lower.find("://") {
        if lower[pos + 3..]
            .split('/')
            .next()
            .unwrap_or("")
            .contains('@')
        {
            return Err(format!(
                "{} {what} carries URL credentials; refusing to store secrets",
                "record"
            ));
        }
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JobNode {
    pub name: String,
    pub depends_on: Vec<String>,
    pub group: String,
    pub est_minutes: u64,
    pub enabled: bool,
}

impl JobNode {
    pub fn validate(&self) -> Result<(), String> {
        valid_text(&self.name, "job name")?;
        if !self.group.is_empty() {
            valid_text(&self.group, "exclusive group")?;
        }
        if self.est_minutes > MAX_MINUTES {
            return Err(format!(
                "job deps estimate for {:?} out of bounds; refusing",
                self.name
            ));
        }
        if self.depends_on.len() > MAX_DEPS {
            return Err(format!(
                "job {:?} names {} dependencies; refusing (max {MAX_DEPS})",
                self.name,
                self.depends_on.len()
            ));
        }
        let mut seen: HashSet<String> = HashSet::new();
        for dep in &self.depends_on {
            valid_text(dep, "dependency name")?;
            if dep.eq_ignore_ascii_case(&self.name) {
                return Err(format!("job {:?} depends on itself; refusing", self.name));
            }
            let key = dep.to_ascii_lowercase();
            if !seen.insert(key) {
                return Err(format!(
                    "job {:?} repeats dependency {dep:?}; refusing",
                    self.name
                ));
            }
        }
        Ok(())
    }
    /// Spec: `name:dep,dep:group:minutes:enabled`
    /// (deps and group may be empty).
    pub fn parse_spec(spec: &str) -> Result<JobNode, String> {
        let parts: Vec<&str> = spec.split(':').collect();
        if parts.len() != 5 {
            return Err(format!(
                "job node spec wants name:deps:group:minutes:enabled"
            ));
        }
        // Exact grammar (proof153): no trim repair, empty dep
        // segments poison, and enabled is the writer/decode
        // yes|no only (on/off aliases dropped).
        let node = JobNode {
            name: parts[0].to_string(),
            depends_on: if parts[1].is_empty() {
                Vec::new()
            } else {
                parts[1].split(',').map(str::to_string).collect()
            },
            group: parts[2].to_string(),
            est_minutes: crate::parse_canonical_u64(parts[3])
                .ok_or_else(|| format!("job node spec has a bad minute estimate"))?,
            enabled: match parts[4] {
                "yes" => true,
                "no" => false,
                other => return Err(format!("job node enabled wants yes or no, got {other:?}")),
            },
        };
        node.validate()?;
        Ok(node)
    }
    pub fn line(&self) -> String {
        format!(
            "{}: depends on [{}], group {}, ~{} min, {}",
            self.name,
            if self.depends_on.is_empty() {
                "nothing".to_string()
            } else {
                self.depends_on.join(", ")
            },
            if self.group.is_empty() {
                "none"
            } else {
                &self.group
            },
            self.est_minutes,
            if self.enabled { "enabled" } else { "disabled" }
        )
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct JobDepsBook {
    pub nodes: Vec<JobNode>,
}

impl JobDepsBook {
    /// Whole-book validation for save. Dependencies may name
    /// jobs recorded later (as `record`/decode allow), so this
    /// is not `validate_graph`; duplicates, invalid nodes and
    /// cycles refuse.
    pub fn validate(&self) -> Result<(), String> {
        if self.nodes.len() > MAX_NODES {
            return Err(format!(
                "job deps record {} jobs, over {MAX_NODES}; refusing",
                self.nodes.len()
            ));
        }
        let mut names: HashSet<String> = HashSet::new();
        for node in &self.nodes {
            node.validate()?;
            let key = node.name.to_ascii_lowercase();
            if !names.insert(key) {
                return Err(format!("job deps repeat job {:?}; refusing", node.name));
            }
        }
        if let Some(cycle) = self.find_cycle() {
            return Err(format!("dependency cycle {}; refusing", cycle.join(" -> ")));
        }
        Ok(())
    }
    /// Nodes spec: `name:deps:group:minutes:enabled;...`.
    pub fn parse_spec(spec: &str) -> Result<JobDepsBook, String> {
        if spec.is_empty() {
            return Err("job deps needs recorded jobs; refusing to invent a graph".into());
        }
        let mut book = JobDepsBook::default();
        for part in spec.split(';') {
            book.record(JobNode::parse_spec(part)?)?;
        }
        book.validate_graph()?;
        Ok(book)
    }

    pub fn get(&self, name: &str) -> Option<&JobNode> {
        self.nodes
            .iter()
            .find(|n| n.name.eq_ignore_ascii_case(name))
    }

    /// Record one node. Dependencies may name jobs recorded
    /// later (the order plan names unknown ones), but a
    /// cycle through recorded jobs refuses immediately.
    pub fn record(&mut self, node: JobNode) -> Result<String, String> {
        node.validate()?;
        if self.get(&node.name).is_some() {
            return Err(format!(
                "job {:?} is already in the dependency graph; refusing a duplicate",
                node.name
            ));
        }
        if self.nodes.len() >= MAX_NODES {
            return Err(format!("already {MAX_NODES} jobs in the graph; refusing"));
        }
        let line = node.line();
        self.nodes.push(node);
        if let Some(cycle) = self.find_cycle() {
            self.nodes.pop();
            return Err(format!(
                "dependency cycle {} ; refusing to record it",
                cycle.join(" -> ")
            ));
        }
        Ok(line)
    }

    /// Add one dependency edge to a recorded job
    /// (confirmation-gated by callers). Cycles, duplicates
    /// and unknown jobs refuse and change nothing.
    pub fn apply_link(&mut self, job: &str, dependency: &str) -> Result<Vec<String>, String> {
        valid_text(job, "job name")?;
        valid_text(dependency, "dependency name")?;
        if self.get(job).is_none() {
            return Err(format!(
                "job {job:?} is not in the dependency graph; refusing to guess it"
            ));
        }
        if self.get(dependency).is_none() {
            return Err(format!(
                "dependency {dependency:?} is not in the dependency graph; record it first"
            ));
        }
        if job.eq_ignore_ascii_case(dependency) {
            return Err(format!("job {job:?} cannot depend on itself; refusing"));
        }
        let node = self
            .nodes
            .iter_mut()
            .find(|n| n.name.eq_ignore_ascii_case(job))
            .expect("checked above");
        if node
            .depends_on
            .iter()
            .any(|d| d.eq_ignore_ascii_case(dependency))
        {
            return Err(format!(
                "job {job:?} already depends on {dependency:?}; refusing a duplicate edge"
            ));
        }
        if node.depends_on.len() >= MAX_DEPS {
            return Err(format!(
                "job {job:?} already names {MAX_DEPS} dependencies; refusing"
            ));
        }
        node.depends_on.push(dependency.to_string());
        if let Some(cycle) = self.find_cycle() {
            let node = self
                .nodes
                .iter_mut()
                .find(|n| n.name.eq_ignore_ascii_case(job))
                .expect("checked above");
            node.depends_on.pop();
            return Err(format!(
                "linking {job:?} after {dependency:?} closes the cycle {}; refusing, graph unchanged",
                cycle.join(" -> ")
            ));
        }
        Ok(vec![
            format!("Recorded: {job:?} now runs after {dependency:?} in this model."),
            self.summary(),
            "Plan only: nothing was scheduled or run and the daemon does not enforce this yet."
                .into(),
        ])
    }

    pub fn validate_graph(&self) -> Result<(), String> {
        // Folded-name set once instead of a linear `get` scan
        // per dependency edge; error order is unchanged.
        let known: HashSet<String> = self
            .nodes
            .iter()
            .map(|n| n.name.to_ascii_lowercase())
            .collect();
        for node in &self.nodes {
            node.validate()?;
            for dep in &node.depends_on {
                if !known.contains(&dep.to_ascii_lowercase()) {
                    return Err(format!(
                        "job {:?} depends on {dep:?}, which is not recorded; refusing an incomplete graph",
                        node.name
                    ));
                }
            }
        }
        if let Some(cycle) = self.find_cycle() {
            return Err(format!("dependency cycle {}", cycle.join(" -> ")));
        }
        Ok(())
    }

    fn find_cycle(&self) -> Option<Vec<String>> {
        // Iterative DFS with an explicit path for the report.
        // Folded-name indexes throughout: the previous form
        // rescanned `marks` and the node list (via `get`) and
        // cloned the dependency list on every DFS step, which
        // is cubic on a long chain. Root order, dependency
        // order, first-wins name resolution (duplicate folded
        // names resolve to the first node, exactly as `get`
        // did) and the spelled cycle path are unchanged.
        #[derive(Clone, Copy, PartialEq)]
        enum Mark {
            Visiting,
            Done,
        }
        let mut first_by_folded: HashMap<String, &JobNode> = HashMap::new();
        for node in &self.nodes {
            first_by_folded
                .entry(node.name.to_ascii_lowercase())
                .or_insert(node);
        }
        let mut marks: HashMap<String, Mark> = HashMap::new();
        for start in &self.nodes {
            let start_folded = start.name.to_ascii_lowercase();
            if marks.get(&start_folded) == Some(&Mark::Done) {
                continue;
            }
            // (folded name, spelled name, next dep index)
            let mut stack: Vec<(String, String, usize)> =
                vec![(start_folded.clone(), start.name.clone(), 0)];
            let mut path: Vec<String> = vec![start.name.clone()];
            let mut path_pos: HashMap<String, usize> = HashMap::new();
            path_pos.insert(start_folded.clone(), 0);
            marks.insert(start_folded, Mark::Visiting);
            while let Some((folded, _, next)) = stack.last_mut() {
                let deps = &first_by_folded[folded.as_str()].depends_on;
                if *next < deps.len() {
                    let dep = deps[*next].clone();
                    *next += 1;
                    let dep_folded = dep.to_ascii_lowercase();
                    if !first_by_folded.contains_key(&dep_folded) {
                        continue;
                    }
                    match marks.get(&dep_folded) {
                        Some(Mark::Visiting) => {
                            let at = path_pos[&dep_folded];
                            let mut cycle: Vec<String> = path[at..].to_vec();
                            cycle.push(dep);
                            return Some(cycle);
                        }
                        Some(Mark::Done) => {}
                        None => {
                            marks.insert(dep_folded.clone(), Mark::Visiting);
                            path_pos.insert(dep_folded.clone(), path.len());
                            path.push(dep.clone());
                            stack.push((dep_folded, dep, 0));
                        }
                    }
                } else {
                    let (finished, _, _) = stack.pop().expect("last_mut checked");
                    marks.insert(finished.clone(), Mark::Done);
                    path_pos.remove(&finished);
                    path.pop();
                }
            }
        }
        None
    }

    /// Order plan: waves of jobs whose dependencies are all
    /// in earlier waves, exclusive-group serialisation named,
    /// disabled/blocked jobs named, critical-path minutes.
    /// Refuses an incomplete or cyclic graph.
    pub fn order_plan(&self) -> Result<Vec<String>, String> {
        if self.nodes.is_empty() {
            return Err(
                "no jobs recorded in the dependency graph; refusing to invent an order".into(),
            );
        }
        self.validate_graph()?;
        let mut lines = vec![format!(
            "Backup job order plan: {} job(s) on recorded facts.",
            self.nodes.len()
        )];
        // Blocked: disabled, or depending (transitively) on a
        // disabled job.
        // Case-folded indexes throughout: the previous
        // rescans of `blocked`/`placed`/`longest` (and
        // `get`) inside the wave loop were cubic in the
        // node count. Discovery/placement order and every
        // emitted line are unchanged. Duplicate folded names
        // are not refused here (validate_graph does not check
        // them), and the old `get()` scan was first-wins, so
        // the index is first-wins too.
        let mut by_folded: HashMap<String, &JobNode> = HashMap::new();
        for node in &self.nodes {
            by_folded
                .entry(node.name.to_ascii_lowercase())
                .or_insert(node);
        }
        // Blocked propagation as earliest-scan events instead
        // of rescanning every node (folding every name and
        // dependency) per pass: a reverse-order chain took a
        // pass per node. The old scan visited entries in
        // order, pass after pass, with a name blocked in a
        // pass visible to later entries in that same pass;
        // an entry therefore blocks at the earliest
        // (pass, index) scan where it is disabled, names a
        // disabled first-match dependency, or names a
        // dependency blocked at an earlier scan. A min-heap
        // over those scan times finalises each folded name
        // once, in exactly the old discovery order (the
        // triggering entry's spelling is what is recorded).
        let folded: Vec<String> = self
            .nodes
            .iter()
            .map(|n| n.name.to_ascii_lowercase())
            .collect();
        let dep_folded: Vec<Vec<String>> = self
            .nodes
            .iter()
            .map(|n| {
                // Hash-set dedup preserving first-seen order:
                // a `contains` scan per dependency was
                // quadratic in a node's dependency count.
                let mut seen: HashSet<String> = HashSet::new();
                let mut deps: Vec<String> = Vec::new();
                for dep in &n.depends_on {
                    let d = dep.to_ascii_lowercase();
                    if seen.insert(d.clone()) {
                        deps.push(d);
                    }
                }
                deps
            })
            .collect();
        let mut dependents: HashMap<&str, Vec<usize>> = HashMap::new();
        for (i, deps) in dep_folded.iter().enumerate() {
            for dep in deps {
                dependents.entry(dep.as_str()).or_default().push(i);
            }
        }
        let mut blocked: Vec<String> = Vec::new();
        let mut blocked_folded: HashSet<String> = HashSet::new();
        {
            use std::cmp::Reverse;
            // (pass, entry index); entry index breaks ties in
            // scan order and identifies the triggering entry.
            let mut heap: std::collections::BinaryHeap<Reverse<(usize, usize)>> =
                std::collections::BinaryHeap::new();
            for (i, node) in self.nodes.iter().enumerate() {
                let static_bad = !node.enabled
                    || dep_folded[i]
                        .iter()
                        .any(|dep| by_folded.get(dep.as_str()).is_some_and(|d| !d.enabled));
                if static_bad {
                    heap.push(Reverse((0, i)));
                }
            }
            while let Some(Reverse((pass, i))) = heap.pop() {
                if !blocked_folded.insert(folded[i].clone()) {
                    continue;
                }
                blocked.push(self.nodes[i].name.clone());
                if let Some(entries) = dependents.get(folded[i].as_str()) {
                    for &entry in entries {
                        if blocked_folded.contains(&folded[entry]) {
                            continue;
                        }
                        let at = if entry > i { pass } else { pass + 1 };
                        heap.push(Reverse((at, entry)));
                    }
                }
            }
        }
        let runnable: Vec<usize> = (0..self.nodes.len())
            .filter(|&i| !blocked_folded.contains(&folded[i]))
            .collect();
        // Waves by Kahn indegree over folded names instead of
        // rescanning every runnable entry per wave (a chain
        // is one wave per job). A dependency is satisfied
        // when the first entry of its folded name is placed,
        // exactly the old `placed_folded` set; an entry whose
        // folded name was placed in an earlier wave without
        // it can never be placed (the old filter excluded it
        // forever) and is marked dead so the refusal still
        // fires. Ready entries keep runnable order per wave.
        let mut placed: Vec<String> = Vec::new();
        let mut wave = 0usize;
        {
            let mut remaining_deps: Vec<usize> = dep_folded.iter().map(|deps| deps.len()).collect();
            let mut is_placed = vec![false; self.nodes.len()];
            let mut is_dead = vec![false; self.nodes.len()];
            // `dependents` spans every entry, blocked ones
            // included, so wave admission must gate on
            // runnable: decrementing a blocked entry into
            // `ready` scheduled disabled jobs and, by
            // reaching the placed count early, silently
            // omitted runnable ones.
            let mut is_runnable = vec![false; self.nodes.len()];
            for &i in &runnable {
                is_runnable[i] = true;
            }
            let mut by_name: HashMap<&str, Vec<usize>> = HashMap::new();
            for &i in &runnable {
                by_name.entry(folded[i].as_str()).or_default().push(i);
            }
            let mut ready: Vec<usize> = runnable
                .iter()
                .copied()
                .filter(|&i| remaining_deps[i] == 0)
                .collect();
            while placed.len() < runnable.len() {
                if ready.is_empty() {
                    return Err("dependency graph cannot be ordered; refusing".into());
                }
                wave += 1;
                // An entry queued earlier in a satisfied-name
                // sweep can be marked dead later in that same
                // sweep (its folded-name twin placed in the
                // batch); retract it before taking the batch
                // so the refusal still fires instead of
                // scheduling the twin late.
                ready.retain(|&i| is_runnable[i] && !is_dead[i] && !is_placed[i]);
                if ready.is_empty() {
                    return Err("dependency graph cannot be ordered; refusing".into());
                }
                ready.sort_unstable();
                let batch = std::mem::take(&mut ready);
                let names: Vec<String> = batch
                    .iter()
                    .map(|&i| {
                        let node = &self.nodes[i];
                        if node.group.is_empty() {
                            node.name.clone()
                        } else {
                            format!("{} (group {})", node.name, node.group)
                        }
                    })
                    .collect();
                lines.push(format!("  wave {wave}: {}", names.join(", ")));
                // Exclusive groups inside one wave serialise.
                let mut groups: HashSet<&str> = HashSet::new();
                for &i in &batch {
                    let node = &self.nodes[i];
                    if !node.group.is_empty() && !groups.insert(node.group.as_str()) {
                        lines.push(format!(
                            "    note: exclusive group {:?} has more than one job in wave {wave}; they serialise within the wave",
                            node.group
                        ));
                    }
                }
                for &i in &batch {
                    is_placed[i] = true;
                    placed.push(self.nodes[i].name.clone());
                }
                // Hash-set dedup preserving batch order: a
                // `contains` scan was quadratic in wave width.
                let mut satisfied_seen: HashSet<&str> = HashSet::new();
                let mut satisfied_names: Vec<&str> = Vec::new();
                for &i in &batch {
                    if satisfied_seen.insert(folded[i].as_str()) {
                        satisfied_names.push(folded[i].as_str());
                    }
                }
                for name in satisfied_names {
                    if let Some(entries) = by_name.get(name) {
                        for &entry in entries {
                            if !is_placed[entry] {
                                is_dead[entry] = true;
                            }
                        }
                    }
                    if let Some(entries) = dependents.get(name) {
                        for &entry in entries {
                            if !is_runnable[entry] || is_placed[entry] || is_dead[entry] {
                                continue;
                            }
                            remaining_deps[entry] -= 1;
                            if remaining_deps[entry] == 0 {
                                ready.push(entry);
                            }
                        }
                    }
                }
            }
        }
        // Critical path over runnable jobs (longest chain of
        // estimates ending at each job).
        let mut longest: HashMap<String, u64> = HashMap::new();
        for name in &placed {
            let node = by_folded[name.to_ascii_lowercase().as_str()];
            let base = node
                .depends_on
                .iter()
                .filter_map(|d| longest.get(&d.to_ascii_lowercase()).copied())
                .max()
                .unwrap_or(0);
            // First-wins, as the old `longest.iter().find`
            // scan was, for duplicate folded names.
            longest
                .entry(name.to_ascii_lowercase())
                .or_insert(base + node.est_minutes);
        }
        let critical = longest.values().copied().max().unwrap_or(0);
        lines.push(format!(
            "Critical path estimate: ~{critical} min across {wave} wave(s) (recorded estimates only)."
        ));
        for name in &blocked {
            let node = by_folded[name.to_ascii_lowercase().as_str()];
            if !node.enabled {
                lines.push(format!("  blocked: {name:?} is disabled"));
            } else {
                lines.push(format!(
                    "  blocked: {name:?} depends on a disabled or blocked job"
                ));
            }
        }
        lines.push(
            "Plan only: nothing was scheduled or run and the daemon does not enforce these dependencies yet."
                .into(),
        );
        Ok(lines)
    }

    pub fn summary(&self) -> String {
        format!(
            "job deps: {} job(s), {} dependency edge(s), {} disabled",
            self.nodes.len(),
            self.nodes.iter().map(|n| n.depends_on.len()).sum::<usize>(),
            self.nodes.iter().filter(|n| !n.enabled).count()
        )
    }

    pub fn lines(&self, max: usize) -> Vec<String> {
        let mut lines = vec![self.summary()];
        if self.nodes.is_empty() {
            lines.push("No jobs recorded in the dependency graph yet.".into());
        }
        for node in self.nodes.iter().take(max) {
            lines.push(node.line());
        }
        match self.order_plan() {
            Ok(plan) => lines.extend(plan.into_iter().skip(1)),
            Err(e) => lines.push(format!("Order plan refused: {e}")),
        }
        lines
    }

    pub fn demo() -> JobDepsBook {
        JobDepsBook::parse_spec(
            "Documents::nightly:30:yes;Photos:Documents:nightly:45:yes;Archive:Photos::20:yes;Scratch::nightly:5:no;Report:Scratch::10:yes",
        )
        .expect("demo job deps are valid")
    }

    pub fn encode(&self) -> String {
        let mut out = String::from("crabby-backup-job-deps v1\n");
        for node in &self.nodes {
            out.push_str(&format!(
                "job: {}|{}|{}|{}|{}\n",
                esc(&node.name),
                node.depends_on
                    .iter()
                    .map(|d| esc(d))
                    .collect::<Vec<_>>()
                    .join(","),
                esc(&node.group),
                node.est_minutes,
                if node.enabled { "yes" } else { "no" }
            ));
        }
        out
    }

    pub fn decode(text: &str) -> Result<JobDepsBook, String> {
        // Refuse oversized input by name before scanning:
        // the file loader caps reads at the same bound,
        // and a direct decode of unbounded text must not
        // build (or quadratically re-scan) a huge book
        // only to refuse it in validate().
        if text.len() > MAX_JOB_DEPS_BYTES {
            return Err("job-deps file is too large".into());
        }
        let mut lines = text.lines();
        if lines.next() != Some("crabby-backup-job-deps v1") {
            return Err("job deps file has an unknown header".into());
        }
        let mut book = JobDepsBook::default();
        for line in lines {
            let Some(rest) = line.strip_prefix("job: ") else {
                return Err(format!("job deps file has an unknown record {line:?}"));
            };
            let parts: Vec<&str> = rest.split('|').collect();
            if parts.len() != 5 {
                return Err(format!("job deps record {line:?} is malformed"));
            }
            let mut depends_on: Vec<String> = Vec::new();
            if !parts[1].is_empty() {
                for dep in parts[1].split(',') {
                    depends_on.push(unesc(dep)?);
                }
            }
            book.record(JobNode {
                name: unesc(parts[0])?,
                depends_on,
                group: unesc(parts[2])?,
                est_minutes: crate::parse_canonical(parts[3])
                    .ok_or_else(|| "job deps record has a bad minute estimate".to_string())?,
                enabled: match parts[4] {
                    "yes" => true,
                    "no" => false,
                    other => return Err(format!("job deps enabled flag {other:?} is malformed")),
                },
            })?;
        }
        Ok(book)
    }
}

fn esc(text: &str) -> String {
    text.replace('%', "%25")
        .replace('|', "%7C")
        .replace(',', "%2C")
        .replace('\n', "%0A")
        .replace('\r', "%0D")
}

fn unesc(text: &str) -> Result<String, String> {
    // Strict inverse of esc(): only the canonical codes it
    // emits (%25/%7C/%2C/%0A/%0D) decode. Any other %XX (e.g. %2F for a
    // path separator, %00, lowercase spellings) is a forged
    // second spelling of a stored identity/path, refused
    // rather than silently rewritten.
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(idx) = rest.find('%') {
        out.push_str(&rest[..idx]);
        let code = rest[idx..]
            .get(..3)
            .ok_or_else(|| "bad escape at end of job_deps file".to_string())?;
        out.push(match code {
            "%25" => '%',
            "%7C" => '|',
            "%2C" => ',',
            "%0A" => '\n',
            "%0D" => '\r',
            _ => return Err(format!("non-canonical escape {code:?} in job_deps file")),
        });
        rest = &rest[idx + 3..];
    }
    out.push_str(rest);
    Ok(out)
}

pub fn job_deps_path(dir: &Path) -> PathBuf {
    dir.join(JOB_DEPS_FILE)
}

pub fn load_job_deps(dir: &Path) -> Result<Option<JobDepsBook>, String> {
    let path = job_deps_path(dir);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "job deps {} is not a regular non-symlink file; refusing",
            path.display()
        ));
    }
    let file = crate::open_regular_no_follow(&path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take(MAX_JOB_DEPS_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if buf.len() > MAX_JOB_DEPS_BYTES {
        return Err(format!("job deps file {} is too large", path.display()));
    }
    let text = String::from_utf8(buf)
        .map_err(|_| format!("job deps file {} is not UTF-8", path.display()))?;
    JobDepsBook::decode(&text).map(Some)
}

pub fn save_job_deps(dir: &Path, book: &JobDepsBook) -> Result<PathBuf, String> {
    // Validate + encode + prove the encoded form loads back,
    // all before touching the destination: a save must never
    // replace a readable book with an unreadable/oversize one.
    book.validate()?;
    let encoded = book.encode();
    if encoded.len() > MAX_JOB_DEPS_BYTES {
        return Err(format!(
            "encoded book is {} bytes, over the {MAX_JOB_DEPS_BYTES} load cap; refusing to save an unreadable book",
            encoded.len()
        ));
    }
    JobDepsBook::decode(&encoded)
        .map_err(|e| format!("refusing to save a book that would not load back: {e}"))?;
    // Refuse a symlinked destination directory: create_dir_all
    // would happily follow it and write outside the named tree.
    match fs::symlink_metadata(dir) {
        Ok(m) if m.file_type().is_symlink() || !m.is_dir() => {
            return Err(format!(
                "destination directory {} is not a real directory; refusing to save through it",
                dir.display()
            ));
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.to_string()),
    }
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    match fs::symlink_metadata(dir) {
        Ok(m) if m.is_dir() && !m.file_type().is_symlink() => {}
        _ => {
            return Err(format!(
                "destination directory {} is not a real directory; refusing",
                dir.display()
            ));
        }
    }
    let path = job_deps_path(dir);
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "job deps {} is not a regular non-symlink file; refusing to overwrite",
                path.display()
            ));
        }
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static SAVE_COUNTER: AtomicU64 = AtomicU64::new(0);
    let tmp = dir.join(format!(
        ".job-deps.tmp-{}-{}",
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
        let err = JobDepsBook::decode(&"x".repeat(MAX_JOB_DEPS_BYTES + 1)).unwrap_err();
        assert!(err.contains("too large"), "{err}");
    }

    use super::*;

    #[test]
    #[cfg(unix)]
    fn save_refuses_symlinked_destination_dir() {
        let base = std::env::temp_dir().join(format!(
            "crabby-backup-save-symlink-job-deps-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let real = base.join("real");
        fs::create_dir_all(&real).unwrap();
        let link = base.join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(save_job_deps(&link, &JobDepsBook::demo()).is_err());
        assert_eq!(
            fs::read_dir(&real).unwrap().count(),
            0,
            "nothing written through the link"
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn waves_critical_path_and_blocked_named() {
        let book = JobDepsBook::demo();
        let plan = book.order_plan().unwrap().join("\n");
        assert!(plan.contains("wave 1: Documents (group nightly)"), "{plan}");
        assert!(plan.contains("wave 2: Photos (group nightly)"), "{plan}");
        assert!(plan.contains("wave 3: Archive"), "{plan}");
        assert!(plan.contains("Critical path estimate: ~95 min"), "{plan}");
        assert!(plan.contains("blocked: \"Scratch\" is disabled"), "{plan}");
        assert!(
            plan.contains("blocked: \"Report\" depends on a disabled"),
            "{plan}"
        );
        assert!(plan.contains("Plan only"), "{plan}");
    }

    #[test]
    fn cycles_unknown_and_duplicate_edges_refuse() {
        let mut book = JobDepsBook::parse_spec("A::g:1:yes;B:A:g:1:yes").unwrap();
        assert!(book.apply_link("A", "B").is_err(), "cycle refuses");
        assert!(
            book.get("A").unwrap().depends_on.is_empty(),
            "graph unchanged"
        );
        assert!(book.apply_link("B", "A").is_err(), "duplicate edge");
        assert!(book.apply_link("A", "missing").is_err());
        assert!(
            JobDepsBook::parse_spec("A:B:g:1:yes").is_err(),
            "unknown dep"
        );
        assert!(JobNode::parse_spec("A:A:g:1:yes").is_err(), "self dep");
        assert!(book
            .record(JobNode::parse_spec("a::g:1:yes").unwrap())
            .is_err());
    }

    #[test]
    fn encode_decode_corrupt_and_persistence_0600() {
        let book = JobDepsBook::demo();
        assert_eq!(JobDepsBook::decode(&book.encode()).unwrap(), book);
        assert!(JobDepsBook::decode("nope\n").is_err());
        assert!(JobDepsBook::decode(&format!("{}junk\n", book.encode())).is_err());
        let dir =
            std::env::temp_dir().join(format!("crabby-backup-job-deps-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(load_job_deps(&dir).unwrap(), None);
        save_job_deps(&dir, &book).unwrap();
        assert_eq!(load_job_deps(&dir).unwrap(), Some(book.clone()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(job_deps_path(&dir))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
            let target = dir.join("elsewhere.txt");
            fs::write(&target, book.encode()).unwrap();
            fs::remove_file(job_deps_path(&dir)).unwrap();
            std::os::unix::fs::symlink(&target, job_deps_path(&dir)).unwrap();
            assert!(load_job_deps(&dir).is_err());
            assert!(save_job_deps(&dir, &book).is_err());
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn proof153_job_deps_spec_exact_no_trim_or_alias() {
        for bad in [
            " Documents::nightly:30:yes",
            "Documents: Photos:nightly:30:yes",
            "Documents:Photos,,Archive:nightly:30:yes",
            "Documents::nightly: 30:yes",
            "Documents::nightly:30: yes",
            // Writer/decode grammar is yes|no; on/off are aliases.
            "Documents::nightly:30:on",
            "Documents::nightly:30:off",
        ] {
            assert!(JobNode::parse_spec(bad).is_err(), "spec {bad:?}");
        }
        assert!(JobDepsBook::parse_spec("A::g:1:yes;;B::g:1:yes").is_err());
        assert!(JobDepsBook::parse_spec("A::g:1:yes; B::g:1:yes").is_err());
        assert!(JobDepsBook::parse_spec(" A::g:1:yes").is_err());
        assert!(JobNode::parse_spec("Documents::nightly:30:yes").is_ok());
    }
}

#[cfg(test)]
mod lane3_pinning_tests {
    use super::*;

    #[test]
    fn order_plan_waves_blocked_and_critical_path_unchanged() {
        let book = JobDepsBook::parse_spec(
            "Documents::nightly:30:yes;Photos:Documents:nightly:45:yes;Archive:Photos::20:yes;Scratch::nightly:5:no;Report:Scratch::10:yes;Notes::nightly:5:yes",
        )
        .unwrap();
        let lines = book.order_plan().unwrap();
        let text = lines.join("\n");
        assert!(
            text.contains("wave 1: Documents (group nightly), Notes (group nightly)"),
            "{text}"
        );
        assert!(
            text.contains("exclusive group \"nightly\" has more than one job in wave 1"),
            "{text}"
        );
        assert!(text.contains("wave 2: Photos (group nightly)"), "{text}");
        assert!(text.contains("wave 3: Archive"), "{text}");
        assert!(
            text.contains("Critical path estimate: ~95 min across 3 wave(s)"),
            "{text}"
        );
        assert!(text.contains("blocked: \"Scratch\" is disabled"), "{text}");
        assert!(
            text.contains("blocked: \"Report\" depends on a disabled or blocked job"),
            "{text}"
        );
    }

    #[test]
    fn order_plan_duplicate_folded_names_first_wins() {
        // Duplicate folded names differing in estimate: name
        // resolution was first-wins before indexing, so the
        // critical path uses the first node's 10 minutes.
        let node = |name: &str, est_minutes: u64, enabled: bool| JobNode {
            name: name.into(),
            depends_on: Vec::new(),
            group: String::new(),
            est_minutes,
            enabled,
        };
        let book = JobDepsBook {
            nodes: vec![node("Docs", 10, true), node("docs", 99, true)],
        };
        let text = book.order_plan().unwrap().join("\n");
        assert!(text.contains("wave 1: Docs, docs"), "{text}");
        assert!(text.contains("Critical path estimate: ~10 min"), "{text}");
    }

    #[test]
    fn duplicate_dependency_error_precedence_unchanged() {
        // Self-dependency on the second entry fires before the
        // duplicate check for that same entry.
        let err = JobNode::parse_spec("Docs:Photos,Docs::5:yes").unwrap_err();
        assert!(err.contains("depends on itself"), "{err}");
        let err = JobNode::parse_spec("Docs:Photos,photos::5:yes").unwrap_err();
        assert!(err.contains("repeats dependency"), "{err}");
    }

    #[test]
    fn chief0641_blocked_discovery_order_and_duplicate_semantics() {
        let node = |name: &str, deps: &[&str], enabled: bool| JobNode {
            name: name.into(),
            depends_on: deps.iter().map(|d| d.to_string()).collect(),
            group: String::new(),
            est_minutes: 5,
            enabled,
        };
        // Reverse chain: B blocks in pass 1 (disabled dep C),
        // C blocks in pass 1, A only in pass 2, so the
        // blocked lines keep B, C, A discovery order.
        let book = JobDepsBook {
            nodes: vec![
                node("A", &["B"], true),
                node("B", &["C"], true),
                node("C", &[], false),
                node("Solo", &[], true),
            ],
        };
        let text = book.order_plan().unwrap().join("\n");
        let at = |needle: &str| text.find(needle).unwrap();
        assert!(at("\"B\" depends") < at("\"C\" is disabled"), "{text}");
        assert!(at("\"C\" is disabled") < at("\"A\" depends"), "{text}");
        // Duplicate folded name placed in an earlier wave
        // than its twin: the twin can never be placed, so
        // the plan refuses instead of ordering it late.
        let book = JobDepsBook {
            nodes: vec![
                node("Docs", &["Photos"], true),
                node("docs", &[], true),
                node("Photos", &[], true),
            ],
        };
        assert!(book.order_plan().is_err());
        // Cycle spelling follows first-wins resolution: the
        // second "x" entry's dependency is never followed.
        let book = JobDepsBook {
            nodes: vec![
                node("X", &["y"], true),
                node("x", &[], true),
                node("Y", &["x"], true),
            ],
        };
        let err = book.validate_graph().unwrap_err();
        assert!(err.contains("X -> y -> x"), "{err}");
    }

    #[test]
    fn chief0741_blocked_and_dead_entries_never_enter_waves() {
        let node = |name: &str, deps: &[&str], enabled: bool| JobNode {
            name: name.into(),
            depends_on: deps.iter().map(|d| d.to_string()).collect(),
            group: String::new(),
            est_minutes: 5,
            enabled,
        };
        // Disabled B depends on A alongside runnable C, D:
        // B is blocked-listed only, and D is not silently
        // omitted by an early placed count.
        let book = JobDepsBook {
            nodes: vec![
                node("A", &[], true),
                node("B", &["A"], false),
                node("C", &["A"], true),
                node("D", &["C"], true),
            ],
        };
        let text = book.order_plan().unwrap().join("\n");
        assert!(text.contains("wave 1: A"), "{text}");
        assert!(text.contains("wave 2: C"), "{text}");
        assert!(text.contains("wave 3: D"), "{text}");
        assert!(!text.contains("wave 2: B"), "{text}");
        assert!(text.contains("blocked: \"B\" is disabled"), "{text}");
        // Dead duplicate twin queued before it is marked
        // dead in the same satisfied-name sweep (X before Y
        // in batch order): the plan refuses, as the old
        // placed-name filter did, instead of scheduling y.
        let book = JobDepsBook {
            nodes: vec![
                node("X", &[], true),
                node("Y", &[], true),
                node("y", &["X"], true),
            ],
        };
        assert!(book.order_plan().is_err());
    }
}
