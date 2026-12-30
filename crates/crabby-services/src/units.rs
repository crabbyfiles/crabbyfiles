//! Systemd unit depth beyond `.service`: unit kinds, template
//! instances, user-scope search paths, dependency-graph analysis,
//! timer calendar/timespan math, and a journal-tail plan/parser.
//!
//! Everything here is pure and read-only. Nothing executes
//! `systemctl`/`journalctl`: [`journal_tail_plan`] only builds the
//! argument vector a caller may run after its own confirmation, and
//! the graph/calendar functions only analyse unit files already read.
//! Calendar math is UTC; systemd `OnCalendar` is normally local time
//! and this crate has no timezone database, so results are labelled
//! UTC and must not be presented as local wall-clock elapses.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::PathBuf;

use crate::bundle::{redact_display_capped, sanitize_text};
use crate::unitfiles::UnitFile;
use crate::validate_service_id;

// ---------- unit names / kinds ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum UnitKind {
    Service,
    Socket,
    Timer,
    Path,
    Mount,
    Automount,
    Target,
    Slice,
    Scope,
    Device,
    Swap,
    Unknown,
}

impl UnitKind {
    pub fn suffix(self) -> &'static str {
        match self {
            UnitKind::Service => "service",
            UnitKind::Socket => "socket",
            UnitKind::Timer => "timer",
            UnitKind::Path => "path",
            UnitKind::Mount => "mount",
            UnitKind::Automount => "automount",
            UnitKind::Target => "target",
            UnitKind::Slice => "slice",
            UnitKind::Scope => "scope",
            UnitKind::Device => "device",
            UnitKind::Swap => "swap",
            UnitKind::Unknown => "",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            UnitKind::Service => "Service",
            UnitKind::Socket => "Socket",
            UnitKind::Timer => "Timer",
            UnitKind::Path => "Path",
            UnitKind::Mount => "Mount",
            UnitKind::Automount => "Automount",
            UnitKind::Target => "Target",
            UnitKind::Slice => "Slice",
            UnitKind::Scope => "Scope",
            UnitKind::Device => "Device",
            UnitKind::Swap => "Swap",
            UnitKind::Unknown => "Unknown",
        }
    }
    /// Kinds whose unit files this crate parses in depth.
    pub fn is_parsed_file_kind(self) -> bool {
        matches!(
            self,
            UnitKind::Service | UnitKind::Socket | UnitKind::Timer | UnitKind::Path
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnitName {
    pub id: String,
    /// Name before the suffix, e.g. `sshd`, `getty@tty1`, `getty@`.
    pub stem: String,
    pub kind: UnitKind,
    /// `getty` for `getty@tty1.service` / `getty@.service`.
    pub template: Option<String>,
    /// `tty1` for an instance; `None` for plain units and templates.
    pub instance: Option<String>,
    pub is_template: bool,
}

pub fn parse_unit_name(id: &str) -> Result<UnitName, String> {
    validate_service_id(id)?;
    let (stem, suffix) = id
        .rsplit_once('.')
        .ok_or_else(|| format!("unit name {id:?} has no .<kind> suffix"))?;
    if stem.is_empty() || suffix.is_empty() {
        return Err(format!("unit name {id:?} has an empty stem or suffix"));
    }
    let kind = match suffix {
        "service" => UnitKind::Service,
        "socket" => UnitKind::Socket,
        "timer" => UnitKind::Timer,
        "path" => UnitKind::Path,
        "mount" => UnitKind::Mount,
        "automount" => UnitKind::Automount,
        "target" => UnitKind::Target,
        "slice" => UnitKind::Slice,
        "scope" => UnitKind::Scope,
        "device" => UnitKind::Device,
        "swap" => UnitKind::Swap,
        _ => UnitKind::Unknown,
    };
    let (template, instance, is_template) = match stem.split_once('@') {
        Some((tpl, "")) => {
            if tpl.is_empty() {
                return Err(format!("unit name {id:?} has an empty template name"));
            }
            (Some(tpl.to_string()), None, true)
        }
        Some((tpl, inst)) => {
            if tpl.is_empty() || inst.contains('@') {
                return Err(format!("unit name {id:?} is not a valid instance name"));
            }
            (Some(tpl.to_string()), Some(inst.to_string()), false)
        }
        None => (None, None, false),
    };
    Ok(UnitName {
        id: id.to_string(),
        stem: stem.to_string(),
        kind,
        template,
        instance,
        is_template,
    })
}

/// Validate a template instance string before it is spliced into a
/// unit name or unit-file text. Refuses path separators, `..`,
/// specifier `%`, controls and shell metacharacters.
pub fn validate_instance(instance: &str) -> Result<(), String> {
    if instance.is_empty() || instance.len() > 128 {
        return Err("instance name is empty or too long".into());
    }
    if instance.contains("..")
        || !instance
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric())
        || !instance
            .chars()
            .last()
            .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
        || !instance
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':' | '\\'))
    {
        return Err(format!("refusing suspicious instance name {instance:?}"));
    }
    // The %I form is the \xHH-decoded instance: escapes must not
    // smuggle whitespace, '=', '/', quotes or other metacharacters
    // past the check above into generated unit text. Check the
    // raw decoded form: sanitising first would silently delete
    // a decoded NUL/control and bless the remainder.
    let unescaped = unescape_instance_raw(instance);
    if unescaped.is_empty()
        || unescaped.contains("..")
        || !unescaped
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':'))
    {
        return Err(format!(
            "refusing instance name {instance:?}: decoded form {unescaped:?} is not a plain instance"
        ));
    }
    Ok(())
}

/// Raw `\xHH` decoding without sanitising (validation use).
fn unescape_instance_raw(instance: &str) -> String {
    let b = instance.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\'
            && i + 3 < b.len()
            && b[i + 1] == b'x'
            && (b[i + 2] as char).is_ascii_hexdigit()
            && (b[i + 3] as char).is_ascii_hexdigit()
        {
            let v = u8::from_str_radix(&instance[i + 2..i + 4], 16).unwrap_or(b'?');
            out.push(v);
            i += 4;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Decode systemd `\xHH` escapes in an instance name (`%I` semantics).
pub fn unescape_instance(instance: &str) -> String {
    // Bounded work for a hostile direct call: the result is
    // sanitised to 256 chars below, so decoding megabytes of
    // escapes first is pure waste. Cut on a char boundary.
    let instance = if instance.len() > 4096 {
        let mut end = 4096;
        while !instance.is_char_boundary(end) {
            end -= 1;
        }
        &instance[..end]
    } else {
        instance
    };
    let b = instance.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\'
            && i + 3 < b.len()
            && b[i + 1] == b'x'
            && (b[i + 2] as char).is_ascii_hexdigit()
            && (b[i + 3] as char).is_ascii_hexdigit()
        {
            let v = u8::from_str_radix(&instance[i + 2..i + 4], 16).unwrap_or(b'?');
            out.push(v);
            i += 4;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    sanitize_text(&String::from_utf8_lossy(&out), 256)
}

#[derive(Clone, PartialEq, Eq)]
pub struct InstantiatedUnit {
    pub id: String,
    pub text: String,
    /// Specifiers left unexpanded because they need runtime context
    /// this crate does not have (e.g. `%H` hostname, `%u` user).
    pub unexpanded: Vec<String>,
}

/// Debug redacts the preview text line by line (hand-built
/// values bypass instantiate_template's redaction) and caps it.
impl std::fmt::Debug for InstantiatedUnit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let text: Vec<String> = self
            .text
            .lines()
            .take(128)
            .map(|l| redact_display_capped(l, 512, false))
            .collect();
        // id/unexpanded are pub hand-buildable strings too:
        // sanitize-only let a credential shape in either print
        // verbatim, and an unbounded unexpanded list printed
        // whole.
        let unexpanded: Vec<String> = self
            .unexpanded
            .iter()
            .take(64)
            .map(|u| redact_display_capped(u, 64, false))
            .collect();
        f.debug_struct("InstantiatedUnit")
            .field("id", &redact_display_capped(&self.id, 255, false))
            .field("text", &text.join("\n"))
            .field("unexpanded", &unexpanded)
            .finish()
    }
}

/// Expand a template unit (`foo@.service`) for one instance: unit id
/// plus `%i`/`%I`/`%p`/`%n`/`%N`/`%%` specifiers in the file text.
/// Plan/preview only — nothing is written or started.
pub fn instantiate_template(
    template_id: &str,
    instance: &str,
    text: &str,
) -> Result<InstantiatedUnit, String> {
    let name = parse_unit_name(template_id)?;
    if !name.is_template {
        return Err(format!(
            "{template_id:?} is not a template unit (foo@.service)"
        ));
    }
    validate_instance(instance)?;
    let tpl = name.template.clone().unwrap_or_default();
    let id = format!("{tpl}@{instance}.{}", name.kind.suffix());
    validate_service_id(&id)?;
    let stem = format!("{tpl}@{instance}");
    let unescaped = unescape_instance(instance);
    // Cap the pre-allocation too: output over the cap is refused
    // below, so reserving the full hostile input size is waste.
    let mut out = String::with_capacity(text.len().min(512 * 1024));
    let mut unexpanded: BTreeSet<String> = BTreeSet::new();
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '%' {
            out.push(c);
            if out.len() > 512 * 1024 {
                return Err("instantiated unit text exceeds the size cap".into());
            }
            continue;
        }
        match chars.next() {
            Some('%') => out.push('%'),
            Some('i') => out.push_str(instance),
            Some('I') => out.push_str(&unescaped),
            Some('p') => out.push_str(&tpl),
            Some('n') => out.push_str(&id),
            Some('N') => out.push_str(&stem),
            Some(other) => {
                // Distinct specifiers are bounded by the char
                // set, but a hostile text can name thousands:
                // cap the report list.
                if unexpanded.len() < 64 {
                    unexpanded.insert(format!("%{other}"));
                }
                out.push('%');
                out.push(other);
            }
            None => out.push('%'),
        }
        if out.len() > 512 * 1024 {
            return Err("instantiated unit text exceeds the size cap".into());
        }
    }
    // Preview text must not carry secrets verbatim: credential
    // directives are replaced whole, ExecStart/Description go
    // through the same redaction as every other display path.
    // Logical lines: a credential directive continued with
    // `\` carries its secret on the next physical line, and
    // comment lines can quote credentials verbatim. Both are
    // redacted, not just exact-key physical lines.
    // Join continuations into logical lines first: redacting
    // physical lines leaked `ExecStart=... --password=\` +
    // bare secret on the next line (no credential key there).
    let joined = out.replace("\\\r\n", " ").replace("\\\n", " ");
    let mut redacted: Vec<String> = Vec::new();
    for line in joined.lines() {
        let trimmed = line.trim_start_matches([' ', '\t']);
        let comment_body = trimmed
            .strip_prefix('#')
            .or_else(|| trimmed.strip_prefix(';'))
            .map(|b| b.trim_start_matches([' ', '\t']));
        let probe = comment_body.unwrap_or(trimmed);
        let mut replaced = None;
        if let Some((key, _)) = probe.split_once('=') {
            match key.trim_end_matches([' ', '\t']) {
                "Environment"
                | "LoadCredential"
                | "LoadCredentialEncrypted"
                | "SetCredential"
                | "SetCredentialEncrypted"
                | "ImportCredential" => {
                    replaced = Some(format!("{key}=<redacted>"));
                }
                k if k.starts_with("Exec") || k == "Description" => {
                    // Preview lines may exceed the 512 display
                    // cap; truncating an ExecStart preview
                    // silently hid its tail arguments.
                    replaced = Some(redact_display_capped(line, 8192, true));
                }
                _ => {}
            }
        }
        // Every other line (including comments) goes through
        // the same display pipeline, capped like the Exec
        // lines: free-text redaction returned clean-looking
        // lines verbatim, so a credential shape past its scan
        // prefix, behind format-char padding, or in a shape
        // only the supplement recognises rode into the preview
        // whole, control/format spoofing included.
        let line = replaced.unwrap_or_else(|| redact_display_capped(line, 8192, false));
        redacted.push(line);
    }
    let text = redacted.join("\n");
    Ok(InstantiatedUnit {
        id,
        text,
        unexpanded: unexpanded.into_iter().collect(),
    })
}

// ---------- scopes / search paths ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnitScope {
    System,
    User,
}

impl UnitScope {
    pub fn label(self) -> &'static str {
        match self {
            UnitScope::System => "system",
            UnitScope::User => "user",
        }
    }
    /// `systemctl` flag for this scope (`--user` or nothing).
    pub fn systemctl_args(self) -> &'static [&'static str] {
        match self {
            UnitScope::System => &[],
            UnitScope::User => &["--user"],
        }
    }
}

/// User-unit search path in systemd precedence order, built purely
/// from the supplied environment values so it is fixture-testable.
/// Non-absolute values are ignored (systemd ignores them too).
pub fn user_unit_dirs(
    home: Option<&str>,
    xdg_config_home: Option<&str>,
    xdg_data_home: Option<&str>,
    xdg_runtime_dir: Option<&str>,
) -> Vec<PathBuf> {
    let abs = |v: Option<&str>| -> Option<PathBuf> {
        // Control/format characters in an env-supplied path are
        // display spoofing (and never a real home/runtime dir):
        // refuse the value whole instead of carrying it into
        // every derived search path.
        v.filter(|v| {
            v.len() <= 4096
                && !v
                    .chars()
                    .any(|c| c.is_control() || crate::bundle::is_format_char(c))
        })
        .map(PathBuf::from)
        .filter(|p| {
            p.is_absolute() && !p.components().any(|c| c == std::path::Component::ParentDir)
        })
    };
    let mut out: Vec<PathBuf> = Vec::new();
    let mut push = |p: PathBuf| {
        if !out.contains(&p) {
            out.push(p);
        }
    };
    if let Some(cfg) = abs(xdg_config_home) {
        push(cfg.join("systemd/user"));
    } else if let Some(h) = abs(home) {
        push(h.join(".config/systemd/user"));
    }
    push(PathBuf::from("/etc/systemd/user"));
    if let Some(run) = abs(xdg_runtime_dir) {
        push(run.join("systemd/user"));
    }
    // Runtime units shipped by the system (systemd user search
    // path includes /run/systemd/user below the runtime dir).
    push(PathBuf::from("/run/systemd/user"));
    if let Some(data) = abs(xdg_data_home) {
        push(data.join("systemd/user"));
    } else if let Some(h) = abs(home) {
        push(h.join(".local/share/systemd/user"));
    }
    push(PathBuf::from("/usr/local/lib/systemd/user"));
    push(PathBuf::from("/usr/lib/systemd/user"));
    out
}

/// User-unit dirs from the live environment.
pub fn user_unit_dirs_from_env() -> Vec<PathBuf> {
    let get = |k: &str| std::env::var(k).ok();
    user_unit_dirs(
        get("HOME").as_deref(),
        get("XDG_CONFIG_HOME").as_deref(),
        get("XDG_DATA_HOME").as_deref(),
        get("XDG_RUNTIME_DIR").as_deref(),
    )
}

// ---------- dependency graph ----------

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GraphReport {
    /// Dependencies named by a unit but absent from the set.
    /// `(unit, missing)`; targets/slices are still reported so the
    /// caller can label them, never silently dropped.
    pub missing: Vec<(String, String)>,
    /// Ordering/requirement cycles, each a path back to its start.
    pub cycles: Vec<Vec<String>>,
    /// Conflict pairs where both sides are present.
    pub conflicts: Vec<(String, String)>,
    /// Deterministic start order honouring `After=` among present
    /// units; empty when a cycle makes an order impossible.
    pub start_order: Vec<String>,
    /// Reverse dependencies: unit -> units that require/want it.
    pub wanted_by_units: BTreeMap<String, Vec<String>>,
    /// True when the input was not analysed whole (unit/dep caps
    /// hit, over-long id/dep dropped): `start_order` is then
    /// suppressed (empty) rather than presenting a partial order
    /// as complete, and the lists are prefixes.
    pub truncated: bool,
    /// Report-list caps: the named list is a prefix of the full
    /// result. These alone do not suppress `start_order`.
    pub missing_truncated: bool,
    pub conflicts_truncated: bool,
    pub wanted_by_truncated: bool,
    /// Cycle reporting hit its cap; there may be more cycles
    /// than `cycles` shows (and `start_order` is suppressed).
    pub cycles_truncated: bool,
}

/// Input caps for [`analyse_graph`]: the caller may hand in an
/// arbitrarily large/hostile unit set (directly constructed
/// `UnitFile`s bypass the parser's own caps), and every phase
/// below clones ids/edges into the report. Units past the cap,
/// dependency entries past the per-list/total caps, and ids
/// longer than systemd's 255-byte unit-name limit are not
/// analysed. The caps sit well above a real unit set (and the
/// 20k-deep chain the iterative DFS is tested with).
const MAX_GRAPH_UNITS: usize = 32_768;
const MAX_GRAPH_DEPS_PER_LIST: usize = 1_024;
const MAX_GRAPH_DEPS_TOTAL: usize = 1_048_576;
const MAX_GRAPH_CYCLES: usize = 64;
/// Report-list entry caps (missing pairs, conflict pairs,
/// wanted-by pairs, total cycle-path nodes): a dense hostile
/// graph must not clone an unbounded report.
const MAX_GRAPH_REPORT_ENTRIES: usize = 4096;
const MAX_GRAPH_CYCLE_NODES: usize = 8192;

/// One unit's dependency lists, truncated to the caps above.
/// Every graph phase reads this same view, so a truncated edge
/// is absent consistently (never present for cycle detection
/// but absent from the start order, or vice versa).
struct GraphUnit<'a> {
    id: &'a str,
    kind: UnitKind,
    is_template: bool,
    aliases: &'a [String],
    requires: &'a [String],
    requisite: &'a [String],
    binds_to: &'a [String],
    wants: &'a [String],
    after: &'a [String],
    before: &'a [String],
    conflicts: &'a [String],
}

pub fn analyse_graph(units: &[UnitFile]) -> GraphReport {
    // Duplicate ids: first definition wins (systemd precedence).
    // Analysing both would double-count edges and let the later
    // copy silently overwrite the earlier one's dependencies.
    fn capped<'a>(list: &'a [String], budget: &mut usize, truncated: &mut bool) -> &'a [String] {
        let n = list.len().min(MAX_GRAPH_DEPS_PER_LIST).min(*budget);
        if n < list.len() {
            *truncated = true;
        }
        *budget -= n;
        &list[..n]
    }
    let mut seen_ids: HashSet<&str> = HashSet::new();
    let mut budget = MAX_GRAPH_DEPS_TOTAL;
    let mut input_truncated = false;
    let mut capped_units: Vec<GraphUnit<'_>> = Vec::new();
    let mut examined = 0usize;
    for u in units {
        examined += 1;
        if examined > MAX_GRAPH_UNITS * 2 {
            // Invalid/duplicate floods are examined work too;
            // cap total input, not only accepted units.
            input_truncated = true;
            break;
        }
        if capped_units.len() >= MAX_GRAPH_UNITS {
            // Units past the cap were not analysed; flag it
            // (conservatively, even if they might all be
            // duplicates) instead of silently presenting the
            // capped set as the whole graph.
            input_truncated = true;
            break;
        }
        let parsed_name = if u.id.len() <= 255 && crate::validate_service_id(&u.id).is_ok() {
            parse_unit_name(&u.id).ok()
        } else {
            None
        };
        if parsed_name
            .as_ref()
            .map_or(true, |n| n.kind == UnitKind::Unknown)
        {
            // An unvalidated id ("" from a refused parse, or a
            // directly constructed "../../etc") is not a graph
            // node; analysing it mints missing/edges for a unit
            // that cannot exist.
            input_truncated = true;
            continue;
        }
        if !seen_ids.insert(u.id.as_str()) {
            // Duplicate definitions: first wins, but the set was
            // not analysed whole.
            input_truncated = true;
            continue;
        }
        if u.incomplete {
            input_truncated = true;
        }
        let parsed_name = parsed_name.expect("validated above");
        capped_units.push(GraphUnit {
            id: u.id.as_str(),
            kind: parsed_name.kind,
            is_template: parsed_name.is_template,
            aliases: capped(&u.aliases, &mut budget, &mut input_truncated),
            requires: capped(&u.requires, &mut budget, &mut input_truncated),
            requisite: capped(&u.requisite, &mut budget, &mut input_truncated),
            binds_to: capped(&u.binds_to, &mut budget, &mut input_truncated),
            wants: capped(&u.wants, &mut budget, &mut input_truncated),
            after: capped(&u.after, &mut budget, &mut input_truncated),
            before: capped(&u.before, &mut budget, &mut input_truncated),
            conflicts: capped(&u.conflicts, &mut budget, &mut input_truncated),
        });
    }
    let units: &[GraphUnit<'_>] = &capped_units;
    let present: HashSet<&str> = units.iter().map(|u| u.id).collect();
    // Alias identity: [Install] Alias= / alias symlinks name
    // their unit. A dependency on the alias is a dependency on
    // the real unit, not a missing unit — unless the alias is
    // ambiguous (claimed twice, or shadowing a real id), which
    // fails closed as truncation.
    let mut alias_map: HashMap<&str, &str> = HashMap::new();
    let mut alias_ambiguous: HashSet<&str> = HashSet::new();
    for u in units {
        for alias in u.aliases {
            let alias = alias.as_str();
            // An alias names its unit under the same kind (and
            // template-ness): `Alias=foo.timer` on a service, or
            // a bare-template alias for a plain unit, is not an
            // identity a dependency can resolve through.
            let alias_name = if alias.len() <= 255 && crate::validate_service_id(alias).is_ok() {
                parse_unit_name(alias).ok()
            } else {
                None
            };
            if present.contains(alias)
                || alias_name.map_or(true, |n| n.kind != u.kind || n.is_template != u.is_template)
            {
                alias_ambiguous.insert(alias);
                continue;
            }
            match alias_map.get(alias) {
                Some(&real) if real != u.id => {
                    alias_ambiguous.insert(alias);
                }
                _ => {
                    alias_map.insert(alias, u.id);
                }
            }
        }
    }
    for alias in &alias_ambiguous {
        alias_map.remove(alias);
    }
    if !alias_ambiguous.is_empty() {
        input_truncated = true;
    }
    let resolve = |dep: &str| -> Option<&str> {
        present
            .get(dep)
            .copied()
            .or_else(|| alias_map.get(dep).copied())
    };
    let mut report = GraphReport {
        truncated: input_truncated,
        ..Default::default()
    };
    // Borrowed dedup sets: cloning every (unit, dep) pair into
    // the dedup structure is the blow-up the caps exist to
    // prevent; only the capped, sorted report entries clone.
    let mut missing_pairs: BTreeSet<(&str, &str)> = BTreeSet::new();
    let mut conflict_pairs: BTreeSet<(&str, &str)> = BTreeSet::new();
    let mut wanted_by: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for u in units {
        for dep in u
            .requires
            .iter()
            .chain(u.requisite.iter())
            .chain(u.binds_to.iter())
            .chain(u.wants.iter())
            .chain(u.after.iter())
            .chain(u.before.iter())
        {
            // Over-long dep names are not plausible unit ids;
            // cloning them into the report is the blow-up the
            // input caps exist to prevent. Dropping one is
            // truncation, not absence.
            if dep.len() > 255 || crate::validate_service_id(dep).is_err() {
                report.truncated = true;
            } else if resolve(dep.as_str()).is_none() {
                missing_pairs.insert((u.id, dep.as_str()));
            }
        }
        for dep in u
            .requires
            .iter()
            .chain(u.requisite.iter())
            .chain(u.binds_to.iter())
            .chain(u.wants.iter())
        {
            if let Some(real) = resolve(dep.as_str()) {
                wanted_by.entry(real).or_default().insert(u.id);
            }
        }
        for c in u.conflicts {
            if c.len() > 255 || crate::validate_service_id(c).is_err() {
                report.truncated = true;
            } else if let Some(c) = resolve(c.as_str()) {
                // Conflicts= is asymmetric in unit files; report
                // the normalised pair whichever side declares it
                // (the old u.id <= c guard dropped b->a pairs).
                let pair = if u.id < c { (u.id, c) } else { (c, u.id) };
                conflict_pairs.insert(pair);
            }
        }
    }
    // Cap report lists (sorted order, so the prefix is
    // deterministic) and flag each capped list.
    report.missing_truncated = missing_pairs.len() > MAX_GRAPH_REPORT_ENTRIES;
    report.missing = missing_pairs
        .into_iter()
        .take(MAX_GRAPH_REPORT_ENTRIES)
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .collect();
    report.conflicts_truncated = conflict_pairs.len() > MAX_GRAPH_REPORT_ENTRIES;
    report.conflicts = conflict_pairs
        .into_iter()
        .take(MAX_GRAPH_REPORT_ENTRIES)
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .collect();
    let wanted_total: usize = wanted_by.values().map(BTreeSet::len).sum();
    report.wanted_by_truncated = wanted_total > MAX_GRAPH_REPORT_ENTRIES;
    let mut wanted_room = MAX_GRAPH_REPORT_ENTRIES;
    for (unit, wanters) in wanted_by {
        if wanted_room == 0 {
            break;
        }
        let kept: Vec<String> = wanters
            .into_iter()
            .take(wanted_room)
            .map(str::to_string)
            .collect();
        wanted_room -= kept.len();
        if !kept.is_empty() {
            report.wanted_by_units.insert(unit.to_string(), kept);
        }
    }

    // Cycle detection over ordering edges (unit -> prerequisite):
    // After/Requires name prerequisites directly; `a Before=b`
    // makes `a` a prerequisite of `b`. Omitting Before (or self
    // edges) reported cyclic sets as orderable.
    let mut edges: HashMap<&str, Vec<&str>> = HashMap::new();
    for u in units {
        let mut deps: Vec<&str> = u
            .after
            .iter()
            .chain(u.requires.iter())
            .chain(u.requisite.iter())
            .chain(u.binds_to.iter())
            .filter_map(|d| resolve(d.as_str()))
            .collect();
        deps.sort();
        deps.dedup();
        edges.insert(u.id, deps);
    }
    for u in units {
        for dep in u.before {
            if let Some(real) = resolve(dep.as_str()) {
                edges.entry(real).or_default().push(u.id);
            }
        }
    }
    for deps in edges.values_mut() {
        deps.sort();
        deps.dedup();
    }
    #[derive(Clone, Copy, PartialEq)]
    enum Mark {
        Visiting,
        Done,
    }
    let mut marks: HashMap<&str, Mark> = HashMap::new();
    let mut seen_cycles: HashSet<Vec<&str>> = HashSet::new();
    let mut cycle_nodes = 0usize;
    let mut ids: Vec<&str> = units.iter().map(|u| u.id).collect();
    ids.sort();
    ids.dedup();
    // Iterative DFS: deep chains must not overflow the call stack,
    // and cycle extraction uses a position map, not a linear scan.
    for &root in &ids {
        if marks.contains_key(root) {
            continue;
        }
        let mut stack: Vec<(&str, usize)> = vec![(root, 0)];
        let mut pos: HashMap<&str, usize> = HashMap::new();
        pos.insert(root, 0);
        marks.insert(root, Mark::Visiting);
        while let Some(&(node, idx)) = stack.last() {
            let deps = edges.get(node).map(Vec::as_slice).unwrap_or(&[]);
            if idx < deps.len() {
                stack.last_mut().expect("stack non-empty").1 += 1;
                let dep = deps[idx];
                match marks.get(dep) {
                    Some(Mark::Visiting) => {
                        // Build the cycle path (borrowed) only
                        // while under the caps: a dense cyclic
                        // graph has a back edge per node, and
                        // materialising a path for each one past
                        // the cap is the quadratic blow-up the
                        // caps exist to stop. A back edge past
                        // the cap flags cycles_truncated instead
                        // of silently dropping the cycle.
                        if let Some(&p) = pos.get(dep) {
                            let cycle_len = stack.len() - p + 1;
                            if report.cycles.len() >= MAX_GRAPH_CYCLES
                                || cycle_nodes + cycle_len > MAX_GRAPH_CYCLE_NODES
                            {
                                report.cycles_truncated = true;
                            } else {
                                let mut cycle: Vec<&str> =
                                    stack[p..].iter().map(|(n, _)| *n).collect();
                                cycle.push(dep);
                                if seen_cycles.insert(cycle.clone()) {
                                    cycle_nodes += cycle.len();
                                    report
                                        .cycles
                                        .push(cycle.iter().map(|n| n.to_string()).collect());
                                }
                            }
                        }
                    }
                    Some(Mark::Done) => {}
                    None => {
                        pos.insert(dep, stack.len());
                        marks.insert(dep, Mark::Visiting);
                        stack.push((dep, 0));
                    }
                }
            } else {
                stack.pop();
                pos.remove(node);
                marks.insert(node, Mark::Done);
            }
        }
    }

    // A partial input or unreported cycle must not present a
    // partial order as complete: suppress start_order (the
    // truncated flags label why) instead of ordering the prefix.
    if report.cycles.is_empty() && !report.truncated && !report.cycles_truncated {
        // Kahn topological order over After edges only (ordering),
        // lexicographic tie-break for determinism.
        let mut indeg: BTreeMap<&str, usize> = ids.iter().map(|id| (*id, 0)).collect();
        let mut followers: HashMap<&str, Vec<&str>> = HashMap::new();
        let mut kahn_edges: BTreeSet<(&str, &str)> = BTreeSet::new();
        for u in units {
            for dep in u.after {
                if let Some(real) = resolve(dep.as_str()) {
                    kahn_edges.insert((real, u.id));
                }
            }
            for dep in u.before {
                if let Some(real) = resolve(dep.as_str()) {
                    kahn_edges.insert((u.id, real));
                }
            }
        }
        for (from, to) in kahn_edges {
            followers.entry(from).or_default().push(to);
            *indeg.entry(to).or_default() += 1;
        }
        let mut ready: BTreeSet<&str> = indeg
            .iter()
            .filter(|(_, d)| **d == 0)
            .map(|(id, _)| *id)
            .collect();
        let mut order: Vec<String> = Vec::new();
        while let Some(next) = ready.iter().next().copied() {
            ready.remove(next);
            order.push(next.to_string());
            if let Some(fs) = followers.get(next) {
                for f in fs {
                    if let Some(d) = indeg.get_mut(f) {
                        *d = d.saturating_sub(1);
                        if *d == 0 {
                            ready.insert(f);
                        }
                    }
                }
            }
        }
        if order.len() == ids.len() {
            report.start_order = order;
        }
    }
    report
}

// ---------- systemd timespans ----------

/// Parse a systemd time span (`2h 30min`, `15s`, `1w`, bare number =
/// seconds, `infinity`) into microseconds. `None` for garbage,
/// negatives or overflow.
pub fn parse_timespan_us(text: &str) -> Option<u128> {
    // Exact spelling, ASCII-space separators only: Unicode
    // trim/split repaired NBSP-glued spans and INFINITY
    // case-folded into the sentinel (proof166).
    let t = text;
    // Length/component caps: a hostile span must not make the
    // parser chew through megabytes of `1s 1s 1s …`.
    if t.len() > 1024 {
        return None;
    }
    if t == "infinity" {
        return Some(u128::MAX);
    }
    if t.starts_with(' ') || t.ends_with(' ') {
        return None;
    }
    if t.is_empty() || t.starts_with('-') {
        return None;
    }
    const UNITS: &[(&str, u128)] = &[
        ("usec", 1),
        ("us", 1),
        ("msec", 1_000),
        ("ms", 1_000),
        ("seconds", 1_000_000),
        ("second", 1_000_000),
        ("sec", 1_000_000),
        ("s", 1_000_000),
        ("minutes", 60_000_000),
        ("minute", 60_000_000),
        ("min", 60_000_000),
        ("m", 60_000_000),
        ("hours", 3_600_000_000),
        ("hour", 3_600_000_000),
        ("hr", 3_600_000_000),
        ("h", 3_600_000_000),
        ("days", 86_400_000_000),
        ("day", 86_400_000_000),
        ("d", 86_400_000_000),
        ("weeks", 604_800_000_000),
        ("week", 604_800_000_000),
        ("w", 604_800_000_000),
        // systemd defines month = 30.44d, year = 365.25d.
        ("months", 2_630_016_000_000),
        ("month", 2_630_016_000_000),
        ("M", 2_630_016_000_000),
        ("years", 31_557_600_000_000),
        ("year", 31_557_600_000_000),
        ("y", 31_557_600_000_000),
    ];
    let mut total: u128 = 0;
    let mut rest = t;
    let mut any = false;
    let mut components = 0usize;
    while !rest.trim_matches(' ').is_empty() {
        components += 1;
        if components > 64 {
            return None;
        }
        rest = rest.trim_start_matches(' ');
        let digits: usize = rest.chars().take_while(|c| c.is_ascii_digit()).count();
        // u128::MAX has 39 digits; longer digit runs refuse
        // without a giant parse.
        if digits == 0 || digits > 39 {
            return None;
        }
        let value: u128 = rest[..digits].parse().ok()?;
        rest = &rest[digits..];
        // Longest unit match wins; a bare trailing number is seconds.
        let unit = UNITS
            .iter()
            .filter(|(name, _)| rest.starts_with(name))
            .max_by_key(|(name, _)| name.len());
        let mult = match unit {
            Some((name, mult)) => {
                rest = &rest[name.len()..];
                *mult
            }
            None if rest.trim_matches(' ').is_empty() => 1_000_000,
            None => return None,
        };
        total = total.checked_add(value.checked_mul(mult)?)?;
        any = true;
    }
    // u128::MAX is the infinity sentinel; a finite span that
    // lands exactly on it must not read back as infinity.
    any.then_some(total).filter(|t| *t != u128::MAX)
}

pub fn format_timespan_us(us: u128) -> String {
    if us == u128::MAX {
        return "infinity".into();
    }
    if us == 0 {
        return "0s".into();
    }
    let mut rest = us;
    let mut parts: Vec<String> = Vec::new();
    for (name, size) in [
        ("w", 604_800_000_000u128),
        ("d", 86_400_000_000),
        ("h", 3_600_000_000),
        ("min", 60_000_000),
        ("s", 1_000_000),
        ("ms", 1_000),
        ("us", 1),
    ] {
        if rest >= size {
            parts.push(format!("{}{name}", rest / size));
            rest %= size;
        }
    }
    parts.join(" ")
}

// ---------- OnCalendar (UTC subset) ----------

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    foundation::time::days_from_civil(y.clamp(0, 9999), m.clamp(1, 12), d.clamp(1, 31))
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    // Clamp to year 0000..=9999 so hostile epochs cannot overflow.
    foundation::time::civil_from_days(z.clamp(-719_528, 2_932_896))
}

fn expand_field(field: &str, lo: u32, hi: u32) -> Option<BTreeSet<u32>> {
    if field.len() > 4096 {
        return None;
    }
    // Canonical digits only (`+1` is not a spelling systemd
    // prints or accepts in a calendar field) and no duplicate
    // values: `01,01` / `00..02,01` is garbled evidence, not a
    // schedule to silently de-duplicate into a clean one.
    let num = |s: &str| -> Option<u32> {
        (!s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
            .then(|| s.parse().ok())
            .flatten()
    };
    let mut out = BTreeSet::new();
    for part in field.split(',') {
        let (range, step) = match part.split_once('/') {
            Some((r, s)) => (r, Some(num(s).filter(|v| *v > 0)?)),
            None => (part, None),
        };
        let has_step = step.is_some();
        let step = step.unwrap_or(1);
        let (a, b) = if range == "*" {
            (lo, hi)
        } else if let Some((a, b)) = range.split_once("..") {
            (num(a)?, num(b)?)
        } else {
            let v: u32 = num(range)?;
            // systemd single-value step: `0/15` in the minute
            // field is 0,15,30,45 — the value is the start of
            // a stepped run to the field maximum, not a lone
            // value with a decorative step. Without a step it
            // stays a single value.
            (v, if has_step { hi } else { v })
        };
        if a < lo || b > hi || a > b {
            return None;
        }
        let mut v = a as u64;
        while v <= b as u64 {
            if !out.insert(v as u32) {
                return None;
            }
            v += step as u64;
            if out.len() > 4096 {
                return None;
            }
        }
    }
    (!out.is_empty()).then_some(out)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CalendarSpec {
    /// Weekdays Mon=0..Sun=6; `None` = every day.
    pub weekdays: Option<BTreeSet<u32>>,
    pub years: Option<BTreeSet<u32>>,
    pub months: BTreeSet<u32>,
    pub days: BTreeSet<u32>,
    pub hours: BTreeSet<u32>,
    pub minutes: BTreeSet<u32>,
    pub seconds: BTreeSet<u32>,
}

fn weekday_number(name: &str) -> Option<u32> {
    Some(match name {
        "Mon" => 0,
        "Tue" => 1,
        "Wed" => 2,
        "Thu" => 3,
        "Fri" => 4,
        "Sat" => 5,
        "Sun" => 6,
        _ => return None,
    })
}

fn parse_weekdays(field: &str) -> Option<BTreeSet<u32>> {
    let mut out = BTreeSet::new();
    for part in field.split(',') {
        if let Some((a, b)) = part.split_once("..") {
            let (a, b) = (weekday_number(a)?, weekday_number(b)?);
            if a > b {
                return None;
            }
            for d in a..=b {
                if !out.insert(d) {
                    return None;
                }
            }
        } else if !out.insert(weekday_number(part)?) {
            return None;
        }
    }
    (!out.is_empty()).then_some(out)
}

/// Parse the supported `OnCalendar` subset: aliases
/// (minutely/hourly/daily/weekly/monthly/quarterly/semiannually/
/// yearly), optional weekday list/range, `YYYY-MM-DD` with `*`,
/// lists, `a..b` ranges and `/step`, and `HH:MM[:SS]` likewise.
/// Timezone suffixes are refused rather than silently treated as UTC.
pub fn parse_on_calendar(spec: &str) -> Result<CalendarSpec, String> {
    if spec.len() > 512 {
        return Err("calendar spec is too long".into());
    }
    // ASCII-space token grammar only, no trim repair.
    if spec.starts_with(' ') || spec.ends_with(' ') {
        return Err("calendar spec is padded".into());
    }
    if spec.is_empty() {
        // An empty spec defaulted to daily midnight: a truncated
        // timer would silently gain a schedule.
        return Err("calendar spec is empty".into());
    }
    let alias = match spec {
        "minutely" => Some("*-*-* *:*:00"),
        "hourly" => Some("*-*-* *:00:00"),
        "daily" => Some("*-*-* 00:00:00"),
        "weekly" => Some("Mon *-*-* 00:00:00"),
        "monthly" => Some("*-*-01 00:00:00"),
        "quarterly" => Some("*-01,04,07,10-01 00:00:00"),
        "semiannually" => Some("*-01,07-01 00:00:00"),
        "yearly" | "annually" => Some("*-01-01 00:00:00"),
        _ => None,
    };
    let spec = alias.unwrap_or(spec);
    let mut weekdays = None;
    let mut date = None;
    let mut time = None;
    for token in spec.split(' ') {
        if token.is_empty() {
            return Err("calendar spec has empty token".into());
        }
        if token.contains(':') {
            if time.is_some() {
                return Err(format!("duplicate time in calendar spec {spec:?}"));
            }
            time = Some(token);
        } else if token.contains('-')
            && token
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_digit() || c == '*')
        {
            if date.is_some() {
                return Err(format!("duplicate date in calendar spec {spec:?}"));
            }
            date = Some(token);
        } else if parse_weekdays(token).is_some() {
            if weekdays.is_some() {
                return Err(format!("duplicate weekday in calendar spec {spec:?}"));
            }
            weekdays = parse_weekdays(token);
        } else {
            return Err(format!(
                "unsupported calendar token {token:?} (timezone suffixes are not modelled; specs are UTC here)"
            ));
        }
    }
    let (years, months, days) = match date {
        Some(d) => {
            let f: Vec<&str> = d.split('-').collect();
            if f.len() != 3 {
                return Err(format!("calendar date {d:?} is not YYYY-MM-DD"));
            }
            let years = if f[0] == "*" {
                None
            } else {
                Some(expand_field(f[0], 1970, 9999).ok_or("bad calendar year field")?)
            };
            (
                years,
                expand_field(f[1], 1, 12).ok_or("bad calendar month field")?,
                expand_field(f[2], 1, 31).ok_or("bad calendar day field")?,
            )
        }
        None => (None, (1..=12).collect(), (1..=31).collect()),
    };
    let (hours, minutes, seconds) = match time {
        Some(t) => {
            let f: Vec<&str> = t.split(':').collect();
            if f.len() < 2 || f.len() > 3 {
                return Err(format!("calendar time {t:?} is not HH:MM[:SS]"));
            }
            (
                expand_field(f[0], 0, 23).ok_or("bad calendar hour field")?,
                expand_field(f[1], 0, 59).ok_or("bad calendar minute field")?,
                if f.len() == 3 {
                    expand_field(f[2], 0, 59).ok_or("bad calendar second field")?
                } else {
                    [0].into_iter().collect()
                },
            )
        }
        None => (
            [0].into_iter().collect(),
            [0].into_iter().collect(),
            [0].into_iter().collect(),
        ),
    };
    Ok(CalendarSpec {
        weekdays,
        years,
        months,
        days,
        hours,
        minutes,
        seconds,
    })
}

impl CalendarSpec {
    /// Next elapse strictly after `after_epoch_secs`, in UTC.
    /// `None` if none matches (e.g. Feb 30, a fixed past year, or
    /// the next elapse would fall past 9999-12-31 23:59:59 UTC).
    ///
    /// The search walks candidate years/months/days directly
    /// (not a fixed day horizon), so a fixed future year and
    /// rare dates like Feb 29 across a non-leap century
    /// (2096 -> 2104) are found. A directly constructed spec is
    /// validated on entry: out-of-range or oversized sets refuse
    /// instead of driving an unbounded loop.
    pub fn next_elapse_utc(&self, after_epoch_secs: i64) -> Option<i64> {
        // Refuse epochs outside the modelled year range instead of
        // overflowing day/candidate arithmetic.
        if !(-62_167_219_200..=253_402_300_799).contains(&after_epoch_secs) {
            return None;
        }
        // Validate set sizes first (O(1)) so a hostile spec with
        // millions of entries refuses before any iteration, then
        // ranges/non-emptiness.
        fn valid_set(set: &BTreeSet<u32>, lo: u32, hi: u32) -> bool {
            !set.is_empty()
                && set.len() <= (hi - lo + 1) as usize
                && set.iter().all(|v| (lo..=hi).contains(v))
        }
        if let Some(wd) = &self.weekdays {
            if !valid_set(wd, 0, 6) {
                return None;
            }
        }
        if let Some(years) = &self.years {
            if !valid_set(years, 1970, 9999) {
                return None;
            }
        }
        if !valid_set(&self.months, 1, 12)
            || !valid_set(&self.days, 1, 31)
            || !valid_set(&self.hours, 0, 23)
            || !valid_set(&self.minutes, 0, 59)
            || !valid_set(&self.seconds, 0, 59)
        {
            return None;
        }

        let start_day = after_epoch_secs.div_euclid(86_400);
        let (start_year, _, _) = civil_from_days(start_day);
        let first_year = start_year.max(1970);
        if first_year > 9999 {
            return None;
        }
        // Candidate years in order: the fixed set (from the
        // current year on), or every year to 9999. The loop is
        // bounded by 8030 years x 12 months x 31 days of cheap
        // checks in the worst no-match case, with early exit on
        // the first match.
        fn days_in_month(year: i64, month: u32) -> u32 {
            match month {
                1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
                4 | 6 | 9 | 11 => 30,
                _ => {
                    if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 {
                        29
                    } else {
                        28
                    }
                }
            }
        }
        for year in first_year..=9999 {
            if let Some(years) = &self.years {
                if !years.contains(&(year as u32)) {
                    continue;
                }
            }
            for &month in &self.months {
                let dim = days_in_month(year, month);
                for &day_of_month in &self.days {
                    if day_of_month > dim {
                        continue;
                    }
                    let day = days_from_civil(year, month, day_of_month);
                    if day < start_day {
                        continue;
                    }
                    if let Some(wd) = &self.weekdays {
                        // Mon=0; epoch day was Thu.
                        let weekday = (day + 3).rem_euclid(7) as u32;
                        if !wd.contains(&weekday) {
                            continue;
                        }
                    }
                    // Times of day in order (BTreeSets are
                    // sorted); no materialised tod list.
                    for &h in &self.hours {
                        for &m in &self.minutes {
                            for &sec in &self.seconds {
                                let candidate = day
                                    .checked_mul(86_400)?
                                    .checked_add(h as i64 * 3600 + m as i64 * 60 + sec as i64)?;
                                // Reject elapses past the modelled
                                // maximum rather than wrapping or
                                // clamping into 9999.
                                if candidate > 253_402_300_799 {
                                    return None;
                                }
                                if candidate > after_epoch_secs {
                                    return Some(candidate);
                                }
                            }
                        }
                    }
                }
            }
        }
        None
    }
}

pub fn next_elapse_utc(spec: &str, after_epoch_secs: i64) -> Result<Option<i64>, String> {
    Ok(parse_on_calendar(spec)?.next_elapse_utc(after_epoch_secs))
}

/// Format epoch seconds as `YYYY-MM-DD HH:MM:SS UTC`.
pub fn format_epoch_utc(secs: i64) -> String {
    // Clamp to 0000-01-01..=9999-12-31 23:59:59 UTC.
    let secs = secs.clamp(-62_167_219_200, 253_402_300_799);
    let days = secs.div_euclid(86_400);
    let tod = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02} UTC",
        tod / 3600,
        (tod % 3600) / 60,
        tod % 60
    )
}

// ---------- journal tail (plan + parse, never execute) ----------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JournalTailPlan {
    pub program: &'static str,
    pub args: Vec<String>,
    pub note: String,
}

/// Build (never run) a `journalctl` argv for one service unit.
/// The unit id is validated as a runnable `.service` (instances
/// fine; targets/other kinds, bare templates, and colon or
/// backslash names refuse) and passed as a single argv element
/// after `--unit=`, so no shell or option injection is possible.
pub fn journal_tail_plan(
    unit: &str,
    scope: UnitScope,
    lines: usize,
    follow: bool,
) -> Result<JournalTailPlan, String> {
    validate_service_id(unit)?;
    let name = parse_unit_name(unit)?;
    if name.kind != UnitKind::Service
        || name.is_template
        || unit.contains(':')
        || unit.contains('\\')
    {
        return Err(format!(
            "refusing journal plan for {unit:?}: not a runnable .service unit"
        ));
    }
    if lines == 0 {
        // Clamping 0 to 1 silently ran a different plan than
        // the caller asked for.
        return Err("journal plan lines must be at least 1".into());
    }
    let lines = lines.min(10_000);
    let mut args: Vec<String> = Vec::new();
    if scope == UnitScope::User {
        args.push("--user".into());
    }
    args.push(format!("--unit={unit}"));
    args.push("--output=json".into());
    args.push("--no-pager".into());
    args.push(format!("--lines={lines}"));
    if follow {
        args.push("--follow".into());
    }
    Ok(JournalTailPlan {
        program: "journalctl",
        args,
        note: "plan only: run through the caller's confirmation/audit path; \
               journal access may need adm/systemd-journal group membership"
            .into(),
    })
}

#[derive(Clone, PartialEq, Eq)]
pub struct JournalEntry {
    pub epoch_us: Option<i64>,
    pub unit: String,
    /// Syslog priority 0 (emerg) .. 7 (debug); 6 when absent.
    pub priority: u8,
    pub message: String,
}

/// Debug redacts the message (hand-built entries bypass the
/// parser's redaction) instead of printing it verbatim.
impl std::fmt::Debug for JournalEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JournalEntry")
            .field("epoch_us", &self.epoch_us)
            .field("unit", &redact_display_capped(&self.unit, 255, false))
            .field("priority", &self.priority)
            .field("message", &redact_display_capped(&self.message, 2048, true))
            .finish()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum JournalValue {
    Str(String),
    Bare(String),
    Nested,
}

/// Top-level members of one journal JSON object. Nested fields are
/// never promoted to top level, and a duplicate top-level key makes
/// the whole line untrustworthy (`None`) instead of first-wins, so a
/// spoofed duplicate MESSAGE/PRIORITY cannot hide the real field.
/// String values are strict JSON strings: invalid escapes, lone
/// surrogates and raw control characters reject the line instead
/// of being silently repaired into a plausible message.
fn journal_top_level(line: &str) -> Option<Vec<(String, JournalValue)>> {
    let bytes = line.as_bytes();
    let mut pos = 0usize;
    let ws = |pos: &mut usize| {
        while bytes.get(*pos).is_some_and(|b| b.is_ascii_whitespace()) {
            *pos += 1;
        }
    };
    fn parse_string(s: &str, pos: &mut usize) -> Option<String> {
        let rest = s.get(*pos..)?.strip_prefix('"')?;
        let mut out = String::new();
        let mut chars = rest.chars();
        let mut consumed = 1usize;
        while let Some(c) = chars.next() {
            consumed += c.len_utf8();
            match c {
                '"' => {
                    *pos += consumed;
                    return Some(out);
                }
                '\\' => {
                    let e = chars.next()?;
                    consumed += e.len_utf8();
                    match e {
                        '"' => out.push('"'),
                        '\\' => out.push('\\'),
                        '/' => out.push('/'),
                        'b' => out.push('\u{8}'),
                        'f' => out.push('\u{c}'),
                        'n' => out.push('\n'),
                        't' => out.push('\t'),
                        'r' => out.push('\r'),
                        'u' => {
                            let hex: String = chars.by_ref().take(4).collect();
                            if hex.len() != 4 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                                return None;
                            }
                            consumed += 4;
                            let v = u32::from_str_radix(&hex, 16).ok()?;
                            if (0xd800..0xdc00).contains(&v) {
                                // High surrogate: only a following
                                // \uDC00-\uDFFF completes it.
                                let rest: String = chars.by_ref().take(6).collect();
                                consumed += rest.len();
                                let low = rest
                                    .strip_prefix("\\u")
                                    .filter(|h| {
                                        h.len() == 4 && h.bytes().all(|b| b.is_ascii_hexdigit())
                                    })
                                    .and_then(|h| u32::from_str_radix(h, 16).ok())
                                    .filter(|l| (0xdc00..0xe000).contains(l))?;
                                let c = 0x1_0000 + ((v - 0xd800) << 10) + (low - 0xdc00);
                                out.push(char::from_u32(c)?);
                            } else if (0xdc00..0xe000).contains(&v) {
                                return None; // lone low surrogate
                            } else {
                                out.push(char::from_u32(v)?);
                            }
                        }
                        _ => return None,
                    }
                }
                c if (c as u32) < 0x20 => return None,
                c => out.push(c),
            }
            if out.len() > 8192 {
                // Still consume to the closing quote via the caller
                // bound on line length; value is truncated as before.
                // (Journal messages are sanitised/capped downstream.)
            }
        }
        None
    }
    fn skip_ws(s: &str, pos: &mut usize) {
        while s
            .as_bytes()
            .get(*pos)
            .is_some_and(|b| b.is_ascii_whitespace())
        {
            *pos += 1;
        }
    }
    fn parse_bare(s: &str, pos: &mut usize) -> Option<String> {
        let bytes = s.as_bytes();
        let start = *pos;
        while bytes
            .get(*pos)
            .is_some_and(|b| !matches!(b, b',' | b'}' | b']') && !b.is_ascii_whitespace())
        {
            *pos += 1;
        }
        if start == *pos {
            return None;
        }
        // Bare values must be strict JSON literals/numbers;
        // `tru`/`01`/`+1` makes the whole line malformed
        // evidence, not a field to silently ignore.
        let bare = &s[start..*pos];
        let valid = matches!(bare, "true" | "false" | "null") || {
            let s = bare.strip_prefix('-').unwrap_or(bare);
            let (int, rest) = match s.find(['.', 'e', 'E']) {
                Some(i) => (&s[..i], &s[i..]),
                None => (s, ""),
            };
            let int_ok = int == "0"
                || (!int.is_empty()
                    && !int.starts_with('0')
                    && int.bytes().all(|b| b.is_ascii_digit()));
            let rest_ok = if let Some(frac) = rest.strip_prefix('.') {
                let (frac, exp) = match frac.find(['e', 'E']) {
                    Some(i) => (&frac[..i], &frac[i..]),
                    None => (frac, ""),
                };
                !frac.is_empty() && frac.bytes().all(|b| b.is_ascii_digit()) && exp_ok(exp)
            } else {
                exp_ok(rest)
            };
            fn exp_ok(exp: &str) -> bool {
                if exp.is_empty() {
                    return true;
                }
                let Some(digits) = exp[1..].strip_prefix(['+', '-']).or(Some(&exp[1..])) else {
                    return false;
                };
                !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
            }
            int_ok && rest_ok
        };
        valid.then(|| bare.to_string())
    }
    /// Strict JSON value at any depth. Bracket-counting the
    /// nested value accepted `[1 2]`, `{"a" 1}`, `[tru]` and
    /// trailing commas as a well-formed journal line; nested
    /// grammar, duplicate keys and member caps are checked
    /// here instead, and the value is still never promoted.
    fn parse_value(s: &str, pos: &mut usize, depth: usize) -> Option<JournalValue> {
        if depth > 128 {
            return None;
        }
        skip_ws(s, pos);
        match s.as_bytes().get(*pos) {
            Some(b'"') => Some(JournalValue::Str(parse_string(s, pos)?)),
            Some(b'{') => {
                *pos += 1;
                skip_ws(s, pos);
                if s.as_bytes().get(*pos) == Some(&b'}') {
                    *pos += 1;
                    return Some(JournalValue::Nested);
                }
                let mut keys: Vec<String> = Vec::new();
                loop {
                    skip_ws(s, pos);
                    let key = parse_string(s, pos)?;
                    if keys.contains(&key) {
                        return None;
                    }
                    keys.push(key);
                    if keys.len() > 256 {
                        return None;
                    }
                    skip_ws(s, pos);
                    if s.as_bytes().get(*pos) != Some(&b':') {
                        return None;
                    }
                    *pos += 1;
                    parse_value(s, pos, depth + 1)?;
                    skip_ws(s, pos);
                    match s.as_bytes().get(*pos) {
                        Some(b',') => *pos += 1,
                        Some(b'}') => {
                            *pos += 1;
                            return Some(JournalValue::Nested);
                        }
                        _ => return None,
                    }
                }
            }
            Some(b'[') => {
                *pos += 1;
                skip_ws(s, pos);
                if s.as_bytes().get(*pos) == Some(&b']') {
                    *pos += 1;
                    return Some(JournalValue::Nested);
                }
                let mut count = 0usize;
                loop {
                    parse_value(s, pos, depth + 1)?;
                    count += 1;
                    if count > 4096 {
                        return None;
                    }
                    skip_ws(s, pos);
                    match s.as_bytes().get(*pos) {
                        Some(b',') => *pos += 1,
                        Some(b']') => {
                            *pos += 1;
                            return Some(JournalValue::Nested);
                        }
                        _ => return None,
                    }
                }
            }
            Some(_) => Some(JournalValue::Bare(parse_bare(s, pos)?)),
            None => None,
        }
    }
    ws(&mut pos);
    if bytes.get(pos) != Some(&b'{') {
        return None;
    }
    pos += 1;
    let mut fields: Vec<(String, JournalValue)> = Vec::new();
    let mut first = true;
    loop {
        ws(&mut pos);
        if first && bytes.get(pos) == Some(&b'}') {
            pos += 1;
            break;
        }
        first = false;
        let key = parse_string(line, &mut pos)?;
        if fields.iter().any(|(k, _)| *k == key) {
            return None; // duplicate top-level key: fail closed
        }
        ws(&mut pos);
        if bytes.get(pos) != Some(&b':') {
            return None;
        }
        pos += 1;
        ws(&mut pos);
        let value = parse_value(line, &mut pos, 0)?;
        fields.push((key, value));
        if fields.len() > 256 {
            return None;
        }
        ws(&mut pos);
        match bytes.get(pos) {
            Some(b',') => pos += 1,
            Some(b'}') => {
                pos += 1;
                break;
            }
            _ => return None,
        }
    }
    ws(&mut pos);
    (pos == bytes.len()).then_some(fields)
}

/// Result of [`parse_journal_json_report`]: the entries plus how
/// much input was dropped, so a caller never mistakes a partial
/// or malformed journal read for a complete one.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct JournalParseReport {
    pub entries: Vec<JournalEntry>,
    /// Lines dropped: malformed/over-long lines, and lines past
    /// the entry/line caps.
    pub dropped: usize,
    /// True when a cap (10,000 entries / 20,000 lines) cut the
    /// input: later lines were counted in `dropped`, not parsed.
    pub truncated: bool,
}

/// Parse `journalctl --output=json` lines for one unit. Messages are
/// sanitised and credential-looking arguments redacted; malformed
/// lines are skipped, never guessed. Bounded to 10,000 entries.
pub fn parse_journal_json(text: &str) -> Vec<JournalEntry> {
    parse_journal_json_report(text).entries
}

/// As [`parse_journal_json`], keeping only entries for
/// `expected_unit`: a tail planned for one unit must not surface
/// another unit's entries as its own.
pub fn parse_journal_json_for_unit(text: &str, expected_unit: &str) -> Vec<JournalEntry> {
    parse_journal_json_report_for_unit(text, expected_unit).entries
}

/// As [`parse_journal_json_report`], keeping only entries for
/// `expected_unit`; other units' entries count as dropped.
pub fn parse_journal_json_report_for_unit(text: &str, expected_unit: &str) -> JournalParseReport {
    // Invalid expectation (incl. "") must not retain unitless
    // entries as belonging to it.
    if expected_unit.is_empty()
        || crate::validate_service_id(expected_unit).is_err()
        || parse_unit_name(expected_unit)
            .map_or(true, |n| n.kind == UnitKind::Unknown || n.is_template)
    {
        let mut report = parse_journal_json_report(text);
        report.dropped += report.entries.len();
        report.entries.clear();
        return report;
    }
    let mut report = parse_journal_json_report(text);
    let before = report.entries.len();
    report.entries.retain(|e| e.unit == expected_unit);
    report.dropped += before - report.entries.len();
    report
}

/// As [`parse_journal_json`], plus the dropped-line count and
/// whether a cap truncated the input.
pub fn parse_journal_json_report(text: &str) -> JournalParseReport {
    fn parse_line(line: &str) -> Option<JournalEntry> {
        if line.len() > 65_536 {
            return None;
        }
        let fields = journal_top_level(line)?;
        // journalctl emits these fields as JSON strings. A bare or
        // nested value is malformed evidence: MESSAGE/PRIORITY in
        // that shape reject the line (never downgrade an err to
        // info), and a malformed _SYSTEMD_UNIT must not fall back
        // to a spoofed UNIT.
        let field = |key: &str| fields.iter().find(|(k, _)| k == key).map(|(_, v)| v);
        let Some(JournalValue::Str(message)) = field("MESSAGE") else {
            return None;
        };
        let message = message.clone();
        let epoch_us = match field("__REALTIME_TIMESTAMP") {
            Some(JournalValue::Str(v)) => crate::parse_canonical_u64(v)
                .and_then(|us| i64::try_from(us).ok())
                // Past 9999-12-31 the modelled calendar cannot
                // name the time; keeping it would let time_utc
                // clamp a far-future stamp into a plausible one.
                .filter(|us| *us > 0 && *us <= 253_402_300_799_000_000),
            _ => None,
        };
        let priority = match field("PRIORITY") {
            None => 6,
            Some(JournalValue::Str(v)) => match crate::parse_canonical_u64(v) {
                Some(p) if p <= 7 => p as u8,
                // Out of range is malformed evidence; folding it
                // to info would downgrade a possible error.
                _ => return None,
            },
            Some(_) => return None,
        };
        let unit = match field("_SYSTEMD_UNIT")
            .or_else(|| field("_SYSTEMD_USER_UNIT"))
            .or_else(|| field("UNIT"))
        {
            // A unit identity that is not a valid unit id is
            // dropped, never carried as a free-form spoof string.
            Some(JournalValue::Str(u)) if crate::validate_service_id(u).is_ok() => u.clone(),
            _ => String::new(),
        };
        Some(JournalEntry {
            epoch_us,
            unit: redact_display_capped(&unit, 255, false),
            priority,
            // Through the display pipeline over the full 2048
            // range: it sanitises wide (format-char padding
            // cannot push a credential past the scan), scans
            // past the cap, then caps and verifies — the old
            // redact-then-sanitize order both truncated at the
            // redactor's scan prefix and let shapes it does
            // not recognise ride through.
            message: redact_display_capped(&message, 2048, true),
        })
    }

    let mut report = JournalParseReport::default();
    for (idx, line) in text.lines().enumerate() {
        if idx >= 20_000 || report.entries.len() >= 10_000 {
            // Past a cap: count, do not parse. Scanning the
            // remaining lines is linear in the input the caller
            // already holds; parsing them would not be bounded.
            report.truncated = true;
            report.dropped += 1;
            continue;
        }
        match parse_line(line) {
            Some(entry) => report.entries.push(entry),
            None => report.dropped += 1,
        }
    }
    report
}

impl JournalEntry {
    pub fn priority_label(&self) -> &'static str {
        match self.priority {
            0 => "emerg",
            1 => "alert",
            2 => "crit",
            3 => "err",
            4 => "warning",
            5 => "notice",
            6 => "info",
            7 => "debug",
            // Parser rejects >7; a hand-built entry must not
            // present an out-of-range priority as debug.
            _ => "unknown",
        }
    }
    pub fn time_utc(&self) -> Option<String> {
        self.epoch_us
            .map(|us| format_epoch_utc(us.div_euclid(1_000_000)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::unitfiles::parse_unit_file;

    #[test]
    fn unit_names_kinds_templates_instances() {
        let n = parse_unit_name("sshd.service").unwrap();
        assert_eq!(n.kind, UnitKind::Service);
        assert_eq!(n.template, None);
        let t = parse_unit_name("getty@.service").unwrap();
        assert!(t.is_template);
        assert_eq!(t.template.as_deref(), Some("getty"));
        let i = parse_unit_name("getty@tty1.service").unwrap();
        assert_eq!(i.instance.as_deref(), Some("tty1"));
        assert_eq!(
            parse_unit_name("backup.timer").unwrap().kind,
            UnitKind::Timer
        );
        assert_eq!(parse_unit_name("x.weird").unwrap().kind, UnitKind::Unknown);
        assert!(parse_unit_name("no-suffix").is_err());
        assert!(parse_unit_name("../evil.service").is_err());
        assert!(parse_unit_name("@tty1.service").is_err());
    }

    #[test]
    fn instantiate_expands_and_refuses_hostile() {
        let u = instantiate_template(
            "worker@.service",
            "queue-1",
            "[Service]\nExecStart=/bin/worker --queue %i --name %n --stem %N --tpl %p --pct %% --host %H\n",
        )
        .unwrap();
        assert_eq!(u.id, "worker@queue-1.service");
        assert!(u.text.contains("--queue queue-1"));
        assert!(u.text.contains("--name worker@queue-1.service"));
        assert!(u.text.contains("--pct %"));
        assert_eq!(u.unexpanded, vec!["%H"]);
        assert!(instantiate_template("worker@.service", "../etc", "x").is_err());
        assert!(instantiate_template("worker@.service", "a/b", "x").is_err());
        assert!(instantiate_template("worker@.service", "%i", "x").is_err());
        assert!(instantiate_template("plain.service", "x", "x").is_err());
        assert_eq!(unescape_instance("dev-sda\\x2d1"), "dev-sda-1");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn user_dirs_precedence_and_relative_ignored() {
        let dirs = user_unit_dirs(
            Some("/home/u"),
            Some("/home/u/.config"),
            None,
            Some("/run/user/1000"),
        );
        assert_eq!(dirs[0], PathBuf::from("/home/u/.config/systemd/user"));
        assert_eq!(dirs[1], PathBuf::from("/etc/systemd/user"));
        assert!(dirs.contains(&PathBuf::from("/run/user/1000/systemd/user")));
        assert!(dirs.contains(&PathBuf::from("/home/u/.local/share/systemd/user")));
        let rel = user_unit_dirs(Some("relative"), Some("also/relative"), None, None);
        assert!(rel.iter().all(|p| p.is_absolute()));
        assert_eq!(UnitScope::User.systemctl_args(), &["--user"]);
    }

    #[test]
    fn graph_missing_cycles_conflicts_order() {
        let units = vec![
            parse_unit_file(
                "a.service",
                "/x",
                "[Unit]\nAfter=b.service\nRequires=b.service\nConflicts=c.service\n",
            ),
            parse_unit_file("b.service", "/x", "[Unit]\nAfter=network.target\n"),
            parse_unit_file(
                "c.service",
                "/x",
                "[Unit]\nWants=a.service missing.service\n",
            ),
        ];
        let r = analyse_graph(&units);
        assert!(r
            .missing
            .contains(&("b.service".into(), "network.target".into())));
        assert!(r
            .missing
            .contains(&("c.service".into(), "missing.service".into())));
        assert_eq!(r.conflicts, vec![("a.service".into(), "c.service".into())]);
        assert_eq!(r.wanted_by_units["a.service"], vec!["c.service"]);
        assert!(r.cycles.is_empty());
        assert_eq!(r.start_order.first().map(String::as_str), Some("b.service"));

        let cyclic = vec![
            parse_unit_file("x.service", "/x", "[Unit]\nAfter=y.service\n"),
            parse_unit_file("y.service", "/x", "[Unit]\nAfter=x.service\n"),
        ];
        let r = analyse_graph(&cyclic);
        assert_eq!(r.cycles.len(), 1);
        assert!(r.start_order.is_empty(), "no fake order for a cycle");
    }

    #[test]
    fn timespans() {
        assert_eq!(parse_timespan_us("15s"), Some(15_000_000));
        assert_eq!(parse_timespan_us("2h 30min"), Some(9_000_000_000));
        assert_eq!(parse_timespan_us("1w"), Some(604_800_000_000));
        assert_eq!(parse_timespan_us("250ms"), Some(250_000));
        assert_eq!(parse_timespan_us("42"), Some(42_000_000));
        assert_eq!(parse_timespan_us("infinity"), Some(u128::MAX));
        assert_eq!(parse_timespan_us("-5s"), None);
        assert_eq!(parse_timespan_us("5fortnights"), None);
        assert_eq!(parse_timespan_us(""), None);
        assert_eq!(format_timespan_us(9_000_000_000), "2h 30min");
        assert_eq!(format_timespan_us(0), "0s");
    }

    #[test]
    fn calendar_next_elapse_utc() {
        // 2026-12-18 11:25:52 UTC (Friday).
        let after = days_from_civil(2026, 12, 18) * 86_400 + 11 * 3600 + 25 * 60 + 52;
        assert_eq!(
            format_epoch_utc(next_elapse_utc("daily", after).unwrap().unwrap()),
            "2026-12-19 00:00:00 UTC"
        );
        assert_eq!(
            format_epoch_utc(next_elapse_utc("Mon..Fri 09:00", after).unwrap().unwrap()),
            "2026-12-21 09:00:00 UTC",
            "Friday 09:00 already passed; next weekday is Monday"
        );
        assert_eq!(
            format_epoch_utc(next_elapse_utc("*-*-01 04:30:00", after).unwrap().unwrap()),
            "2027-01-01 04:30:00 UTC"
        );
        assert_eq!(
            format_epoch_utc(next_elapse_utc("hourly", after).unwrap().unwrap()),
            "2026-12-18 12:00:00 UTC"
        );
        // Leap day and impossible dates.
        let feb = days_from_civil(2027, 3, 1) * 86_400;
        assert_eq!(
            format_epoch_utc(next_elapse_utc("*-02-29 00:00", feb).unwrap().unwrap()),
            "2028-02-29 00:00:00 UTC"
        );
        assert_eq!(next_elapse_utc("*-02-30 00:00", after).unwrap(), None);
        assert!(parse_on_calendar("daily Europe/Berlin").is_err());
        assert!(parse_on_calendar("*-*-* 25:00").is_err());
        // Strictly after: exact elapse rolls to the next one.
        let exact = days_from_civil(2026, 12, 19) * 86_400;
        assert_eq!(
            next_elapse_utc("daily", exact).unwrap(),
            Some(exact + 86_400)
        );
    }

    #[test]
    fn journal_plan_and_parse() {
        let plan = journal_tail_plan("sshd.service", UnitScope::User, 50, true).unwrap();
        assert_eq!(plan.program, "journalctl");
        assert!(plan.args.contains(&"--user".to_string()));
        assert!(plan.args.contains(&"--unit=sshd.service".to_string()));
        assert!(plan.args.contains(&"--follow".to_string()));
        assert!(journal_tail_plan("--output=cat", UnitScope::System, 5, false).is_err());
        assert!(journal_tail_plan("a.service;rm", UnitScope::System, 5, false).is_err());

        let text = "{\"__REALTIME_TIMESTAMP\":\"1766051152000000\",\"PRIORITY\":\"3\",\"_SYSTEMD_UNIT\":\"sshd.service\",\"MESSAGE\":\"failed password=hunter2 for user\"}\nnot json\n{\"MESSAGE\":\"ok\",\"PRIORITY\":\"99\"}\n";
        let entries = parse_journal_json(text);
        // Out-of-range priority (99) rejects its line (proof64).
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].priority_label(), "err");
        assert!(!entries[0].message.contains("hunter2"));
        assert!(entries[0].time_utc().unwrap().ends_with("UTC"));
    }
}

#[cfg(test)]
mod hostile_tests {
    use super::*;
    use crate::unitfiles::parse_unit_file;
    #[test]
    fn before_self_conflict_and_duplicate_units_are_not_false_ready() {
        let units = vec![
            parse_unit_file(
                "a.service",
                "/x",
                "[Unit]\nBefore=b.service\nConflicts=a.service\n",
            ),
            parse_unit_file("b.service", "/x", "[Unit]\nBefore=a.service\n"),
            parse_unit_file("a.service", "/y", "[Unit]\nDescription=dupe\n"),
        ];
        let r = analyse_graph(&units);
        assert!(
            !r.cycles.is_empty(),
            "Before cycle/self-conflict missed: {r:?}"
        );
        assert!(r.start_order.is_empty());
        assert!(r
            .conflicts
            .contains(&("a.service".into(), "a.service".into())));
        let self_before = vec![parse_unit_file(
            "s.service",
            "/x",
            "[Unit]\nBefore=s.service\n",
        )];
        assert!(!analyse_graph(&self_before).cycles.is_empty());
    }
    #[test]
    fn deep_graph_and_instantiate_cap() {
        let n = 20_000;
        let units: Vec<UnitFile> = (0..n)
            .map(|i| {
                let mut u = UnitFile {
                    id: format!("s{i}.service"),
                    ..Default::default()
                };
                if i + 1 < n {
                    u.after = vec![format!("s{}.service", i + 1)];
                }
                u
            })
            .collect();
        let r = analyse_graph(&units);
        assert_eq!(r.start_order.len(), n);
        assert!(instantiate_template("w@.service", "x", &"a".repeat(600_000)).is_err());
        assert!(parse_on_calendar("*-*-* 00:00/4294967295").is_ok());
        assert!(parse_journal_json(
            "{\"x\":\"\\\"MESSAGE\\\":\\\"evil\\\"\",\"MESSAGE\":\"real\"}"
        )[0]
        .message
        .contains("real"));
    }
}

#[cfg(test)]
mod chunk3_epoch_tests {
    use super::{
        analyse_graph, format_epoch_utc, instantiate_template, next_elapse_utc, parse_on_calendar,
    };
    use crate::unitfiles::UnitFile;
    #[test]
    fn epoch_clamp_and_next_elapse_overflow() {
        assert!(format_epoch_utc(i64::MAX).starts_with("9999-12-31"));
        assert!(format_epoch_utc(i64::MIN).starts_with("0000-01-01"));
        assert_eq!(next_elapse_utc("daily", i64::MAX).unwrap(), None);
        assert_eq!(next_elapse_utc("daily", i64::MIN).unwrap(), None);
    }

    #[test]
    fn proof5_template_escape_and_calendar_and_conflicts() {
        // \xHH escapes must not smuggle argument injection into %I.
        assert!(instantiate_template(
            "foo@.service",
            r"a\x20--config\x3d\x2fetc\x2fevil",
            "[Service]\nExecStart=/bin/app --name=%I\n"
        )
        .is_err());
        assert!(instantiate_template(
            "foo@.service",
            "tty1",
            "[Service]\nExecStart=/bin/app --name=%I\n"
        )
        .is_ok());
        // Empty calendar spec is not a daily-midnight schedule.
        assert!(parse_on_calendar("").is_err());
        assert!(parse_on_calendar("   ").is_err());
        // Asymmetric Conflicts= is still a conflict pair.
        let a = UnitFile {
            id: "a.service".into(),
            ..Default::default()
        };
        let mut b = UnitFile {
            id: "b.service".into(),
            ..Default::default()
        };
        b.conflicts = vec!["a.service".into()];
        let report = analyse_graph(&[a.clone(), b.clone()]);
        assert_eq!(
            report.conflicts,
            vec![("a.service".to_string(), "b.service".to_string())]
        );
        // Mutual declaration is one pair, not two; a self-conflict
        // is reported as its own (a, a) pair.
        let mut a2 = a;
        a2.conflicts = vec!["b.service".into(), "a.service".into()];
        let report = analyse_graph(&[a2, b]);
        assert_eq!(
            report.conflicts,
            vec![
                ("a.service".to_string(), "a.service".to_string()),
                ("a.service".to_string(), "b.service".to_string())
            ]
        );
    }
}

#[cfg(test)]
mod proof23_tests {
    use super::*;
    #[test]
    fn proof23_journal_duplicate_and_nested_fields_do_not_spoof() {
        // Duplicate PRIORITY: first (debug) must not hide the real err.
        let dup = "{\"MESSAGE\":\"boom\",\"PRIORITY\":\"7\",\"PRIORITY\":\"3\"}";
        assert!(
            parse_journal_json(dup).is_empty(),
            "duplicate field line accepted"
        );
        // Nested object fields are not top-level journal fields.
        let nested = "{\"x\":{\"MESSAGE\":\"fake\",\"PRIORITY\":\"7\"},\"MESSAGE\":\"real\",\"PRIORITY\":\"3\"}";
        let e = parse_journal_json(nested);
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].message, "real");
        assert_eq!(e[0].priority, 3);
        let only_nested = "{\"x\":{\"MESSAGE\":\"fake\"}}";
        assert!(parse_journal_json(only_nested).is_empty());
    }
}

#[cfg(test)]
mod proof49_tests {
    use super::*;

    #[test]
    fn proof49_journal_malformed_not_downgraded_or_spoofed() {
        // Invalid JSON escape / raw control in a string: line skipped.
        assert!(parse_journal_json(r#"{"MESSAGE":"bad \x escape"}"#).is_empty());
        assert!(parse_journal_json("{\"MESSAGE\":\"bad\u{1}ctl\"}").is_empty());
        // Bare (non-string) MESSAGE is not journal evidence.
        assert!(parse_journal_json(r#"{"MESSAGE":123}"#).is_empty());
        assert!(parse_journal_json(r#"{"MESSAGE":true}"#).is_empty());
        // Malformed priority must not silently become info (6).
        assert!(parse_journal_json(r#"{"MESSAGE":"x","PRIORITY":"03"}"#).is_empty());
        assert!(parse_journal_json(r#"{"MESSAGE":"x","PRIORITY":3}"#).is_empty());
        assert!(parse_journal_json(r#"{"MESSAGE":"x","PRIORITY":"+3"}"#).is_empty());
        let ok = parse_journal_json(r#"{"MESSAGE":"x","PRIORITY":"3"}"#);
        assert_eq!(ok.len(), 1);
        assert_eq!(ok[0].priority, 3);
        // Non-canonical / negative timestamps are unknown, not epoch 0.
        for ts in ["+123", "-5", "0123"] {
            let e = parse_journal_json(&format!(
                r#"{{"MESSAGE":"x","__REALTIME_TIMESTAMP":"{ts}"}}"#
            ));
            assert_eq!(e.len(), 1, "{ts}");
            assert_eq!(e[0].epoch_us, None, "{ts}");
        }
        // A nested _SYSTEMD_UNIT must not fall back to a spoofed UNIT.
        let e =
            parse_journal_json(r#"{"MESSAGE":"x","_SYSTEMD_UNIT":{"a":1},"UNIT":"evil.service"}"#);
        assert_eq!(e[0].unit, "");
        // Valid surrogate pair decodes to the real character.
        let e = parse_journal_json(r#"{"MESSAGE":"hi \ud83d\ude00"}"#);
        assert_eq!(e[0].message, "hi \u{1f600}");
        // Lone surrogate is malformed JSON text for our purposes.
        assert!(parse_journal_json(r#"{"MESSAGE":"hi \ud83d x"}"#).is_empty());
    }

    #[test]
    fn proof49_timespan_infinity_sentinel_not_a_finite_value() {
        assert_eq!(parse_timespan_us("infinity"), Some(u128::MAX));
        assert_eq!(
            parse_timespan_us("340282366920938463463374607431768211455us"),
            None
        );
        assert_eq!(
            parse_timespan_us("340282366920938463463374607431768211454us"),
            Some(u128::MAX - 1)
        );
        assert_eq!(parse_timespan_us("1h 30min"), Some(5_400_000_000));
    }

    #[test]
    fn proof49_validate_instance_edges() {
        for bad in [
            ".",
            "-",
            ":",
            ".hidden",
            "trailing.",
            "a\\x00b",
            "a\\x07b",
            "_",
        ] {
            assert!(validate_instance(bad).is_err(), "{bad:?}");
        }
        for good in ["tty1", "a-b_c:1", "queue1"] {
            assert!(validate_instance(good).is_ok(), "{good:?}");
        }
    }
}

#[cfg(test)]
mod proof64_tests {
    use super::*;
    #[test]
    fn proof64_journal_bare_priority_unit_timestamp_strict() {
        // Invalid bare JSON values reject the line; valid bare
        // true/null/number in other fields is fine.
        assert!(parse_journal_json("{\"MESSAGE\":\"x\",\"X\":tru}").is_empty());
        assert!(parse_journal_json("{\"MESSAGE\":\"x\",\"X\":01}").is_empty());
        assert!(parse_journal_json("{\"MESSAGE\":\"x\",\"X\":+1}").is_empty());
        assert_eq!(
            parse_journal_json("{\"MESSAGE\":\"x\",\"X\":true,\"Y\":null,\"Z\":-1.5e3}").len(),
            1
        );
        // Out-of-range priority is malformed evidence, never info.
        assert!(parse_journal_json("{\"MESSAGE\":\"x\",\"PRIORITY\":\"99\"}").is_empty());
        // Unit identity must be a valid unit id or empty, never a
        // free-form spoof string; zero timestamp is unstamped.
        let e = parse_journal_json(
            "{\"MESSAGE\":\"x\",\"_SYSTEMD_UNIT\":\"evil unit\",\"__REALTIME_TIMESTAMP\":\"0\"}",
        );
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].unit, "");
        assert_eq!(e[0].epoch_us, None);
    }
    #[test]
    fn proof64_calendar_plus_and_duplicates_refused() {
        assert!(parse_on_calendar("*-*-* +1:00").is_err());
        assert!(parse_on_calendar("*-*-* 01,01:00").is_err());
        assert!(parse_on_calendar("*-*-* 00..02,01:00").is_err());
        assert!(parse_on_calendar("Mon,Mon *-*-* 00:00").is_err());
        assert!(parse_on_calendar("Mon..Wed,Tue *-*-* 00:00").is_err());
        assert!(parse_on_calendar("*-*-* 00:00/+2").is_err());
        assert!(parse_on_calendar("Mon *-*-* 01,02:00").is_ok());
    }
}

#[cfg(test)]
mod proof166_tests {
    use super::*;

    #[test]
    fn proof166_timespan_calendar_ascii_space_only() {
        // systemd spans/calendar specs are ASCII-space separated
        // with exact lowercase infinity; Unicode-whitespace
        // trim/split repaired NBSP-glued spellings systemd
        // refuses, and INFINITY case-folded into the sentinel.
        assert_eq!(parse_timespan_us("1h 30min"), Some(5_400_000_000));
        assert_eq!(parse_timespan_us("infinity"), Some(u128::MAX));
        for bad in [
            "1h\u{a0}30min",
            "\u{a0}1h",
            "1h\u{2028}30min",
            "INFINITY",
            "Infinity",
            " infinity",
            "infinity ",
        ] {
            assert_eq!(parse_timespan_us(bad), None, "{bad:?}");
        }
        assert!(parse_on_calendar("Mon *-*-* 00:00:00").is_ok());
        for bad in [
            "Mon\u{a0}*-*-* 00:00:00",
            " *-*-* 00:00:00",
            "*-*-* 00:00:00 ",
            "*-*-*\t00:00:00",
        ] {
            assert!(parse_on_calendar(bad).is_err(), "{bad:?}");
        }
    }
}

#[cfg(test)]
mod resume_services3_tests {
    use super::*;
    use crate::unitfiles::UnitFile;

    #[test]
    fn calendar_single_value_step_expands_to_field_max() {
        // systemd: `0/15` is a stepped run 0..max, not just {0}.
        let spec = parse_on_calendar("*-*-* *:0/15").unwrap();
        assert_eq!(spec.minutes, [0, 15, 30, 45].into_iter().collect());
        let spec = parse_on_calendar("*-*-* 2/6:5/20").unwrap();
        assert_eq!(spec.hours, [2, 8, 14, 20].into_iter().collect());
        assert_eq!(spec.minutes, [5, 25, 45].into_iter().collect());
        // No step stays a single value; range/wildcard steps unchanged.
        assert_eq!(
            parse_on_calendar("*-*-* 05:07").unwrap().minutes,
            [7].into_iter().collect()
        );
        assert_eq!(
            parse_on_calendar("*-*-* *:10..50/20").unwrap().minutes,
            [10, 30, 50].into_iter().collect()
        );
        assert_eq!(
            parse_on_calendar("*-*-* *:*/15").unwrap().minutes,
            [0, 15, 30, 45].into_iter().collect()
        );
        // Next elapse uses the expanded set.
        let after = days_from_civil(2026, 12, 18) * 86_400 + 11 * 3600 + 7 * 60;
        assert_eq!(
            format_epoch_utc(next_elapse_utc("*-*-* *:0/15", after).unwrap().unwrap()),
            "2026-12-18 11:15:00 UTC"
        );
        // Out-of-range start and zero step still refused.
        assert!(parse_on_calendar("*-*-* *:60/15").is_err());
        assert!(parse_on_calendar("*-*-* *:0/0").is_err());
    }

    #[test]
    fn graph_conflicts_dedup_and_input_caps() {
        // Repeated/mutual conflict declarations are one pair.
        let mut a = UnitFile {
            id: "a.service".into(),
            ..Default::default()
        };
        a.conflicts = vec!["b.service".to_string(); 100];
        let mut b = UnitFile {
            id: "b.service".into(),
            ..Default::default()
        };
        b.conflicts = vec!["a.service".to_string(); 100];
        assert_eq!(
            analyse_graph(&[a, b]).conflicts,
            vec![("a.service".to_string(), "b.service".to_string())]
        );
        // Per-list dep cap: 2000 wants entries analyse as 1024.
        let mut big = UnitFile {
            id: "big.service".into(),
            ..Default::default()
        };
        big.wants = (0..2000).map(|i| format!("m{i}.service")).collect();
        let r = analyse_graph(&[big]);
        assert_eq!(r.missing.len(), MAX_GRAPH_DEPS_PER_LIST);
        assert!(r.truncated, "dep cap must be flagged");
        assert!(r.start_order.is_empty(), "partial order suppressed");
        // Unit cap: units past MAX_GRAPH_UNITS are not analysed.
        let many: Vec<UnitFile> = (0..MAX_GRAPH_UNITS + 10)
            .map(|i| UnitFile {
                id: format!("u{i}.service"),
                ..Default::default()
            })
            .collect();
        let r = analyse_graph(&many);
        assert!(r.truncated, "unit cap must be flagged");
        assert!(r.start_order.is_empty(), "partial order suppressed");
        // Cycle report is capped even with a cycle per unit.
        let cyclic: Vec<UnitFile> = (0..200)
            .map(|i| {
                let mut u = UnitFile {
                    id: format!("c{i}.service"),
                    ..Default::default()
                };
                u.after = vec![format!("c{i}.service")];
                u
            })
            .collect();
        let r = analyse_graph(&cyclic);
        assert_eq!(r.cycles.len(), MAX_GRAPH_CYCLES);
        assert!(r.cycles_truncated);
        assert!(r.start_order.is_empty());
    }
}

#[cfg(test)]
mod services4_resume1_tests {
    use super::*;
    use crate::unitfiles::UnitFile;

    #[test]
    fn calendar_fixed_future_year_and_century_leap() {
        let after = days_from_civil(2026, 12, 18) * 86_400;
        assert_eq!(
            format_epoch_utc(next_elapse_utc("2035-06-15 09:30", after).unwrap().unwrap()),
            "2035-06-15 09:30:00 UTC"
        );
        // Feb 29 across the non-leap century: 2096 -> 2104.
        let after = days_from_civil(2096, 3, 1) * 86_400;
        assert_eq!(
            format_epoch_utc(next_elapse_utc("*-02-29 00:00", after).unwrap().unwrap()),
            "2104-02-29 00:00:00 UTC"
        );
        // Fixed past year: no elapse, not a clamped one.
        assert_eq!(next_elapse_utc("2020-01-01 00:00", after).unwrap(), None);
        // Past the modelled maximum refuses.
        let max = 253_402_300_799i64; // 9999-12-31 23:59:59 UTC
        assert_eq!(
            next_elapse_utc("9999-12-31 23:59:59", max - 1).unwrap(),
            Some(max)
        );
        assert_eq!(next_elapse_utc("9999-12-31 23:59:59", max).unwrap(), None);
        assert_eq!(next_elapse_utc("daily", max).unwrap(), None);
    }

    #[test]
    fn calendar_spec_validated_on_entry() {
        let after = days_from_civil(2026, 1, 1) * 86_400;
        let base = parse_on_calendar("daily").unwrap();
        assert!(base.next_elapse_utc(after).is_some());
        for spec in [
            CalendarSpec {
                hours: [24].into_iter().collect(),
                ..base.clone()
            },
            CalendarSpec {
                months: [0, 13].into_iter().collect(),
                ..base.clone()
            },
            CalendarSpec {
                days: [32].into_iter().collect(),
                ..base.clone()
            },
            CalendarSpec {
                minutes: BTreeSet::new(),
                ..base.clone()
            },
            CalendarSpec {
                weekdays: Some([7].into_iter().collect()),
                ..base.clone()
            },
            CalendarSpec {
                years: Some([10_000].into_iter().collect()),
                ..base.clone()
            },
            // Oversized set: refused by size, no unbounded loop.
            CalendarSpec {
                years: Some((0..100_000).collect()),
                ..base.clone()
            },
            CalendarSpec {
                seconds: (0..100_000).collect(),
                ..base.clone()
            },
        ] {
            assert_eq!(spec.next_elapse_utc(after), None, "{spec:?}");
        }
    }

    #[test]
    fn graph_report_caps_and_truncation_flags() {
        // Missing list capped + flagged; input itself complete,
        // so start_order over present units still stands.
        let mut units: Vec<UnitFile> = (0..100)
            .map(|i| {
                let mut u = UnitFile {
                    id: format!("u{i}.service"),
                    ..Default::default()
                };
                u.wants = (0..100).map(|j| format!("m{i}_{j}.service")).collect();
                u
            })
            .collect();
        let r = analyse_graph(&units);
        assert_eq!(r.missing.len(), MAX_GRAPH_REPORT_ENTRIES);
        assert!(r.missing_truncated);
        assert!(!r.truncated, "{r:?}");
        assert_eq!(r.start_order.len(), 100);
        // Wanted-by pairs capped + flagged.
        units.clear();
        let mut hub = UnitFile {
            id: "hub.service".into(),
            ..Default::default()
        };
        hub.wants = Vec::new();
        units.push(hub);
        for i in 0..5000 {
            let mut u = UnitFile {
                id: format!("w{i}.service"),
                ..Default::default()
            };
            u.wants = vec!["hub.service".into()];
            units.push(u);
        }
        let r = analyse_graph(&units);
        assert!(r.wanted_by_truncated, "{:?}", r.wanted_by_units.len());
        let total: usize = r.wanted_by_units.values().map(Vec::len).sum();
        assert_eq!(total, MAX_GRAPH_REPORT_ENTRIES);
        // Conflicts capped + flagged (dense mutual conflicts).
        let dense: Vec<UnitFile> = (0..100)
            .map(|i| {
                let mut u = UnitFile {
                    id: format!("d{i}.service"),
                    ..Default::default()
                };
                u.conflicts = (0..100).map(|j| format!("d{j}.service")).collect();
                u
            })
            .collect();
        let r = analyse_graph(&dense);
        assert_eq!(r.conflicts.len(), MAX_GRAPH_REPORT_ENTRIES);
        assert!(r.conflicts_truncated);
        // Clean graph: no flags.
        let clean = vec![UnitFile {
            id: "a.service".into(),
            ..Default::default()
        }];
        let r = analyse_graph(&clean);
        assert!(!r.truncated && !r.missing_truncated && !r.cycles_truncated);
        assert_eq!(r.start_order, vec!["a.service"]);
    }

    #[test]
    fn timespan_length_and_component_caps() {
        assert_eq!(parse_timespan_us("1h 30min"), Some(5_400_000_000));
        assert_eq!(
            parse_timespan_us(&vec!["1s"; 100].join(" ")),
            None,
            "component cap"
        );
        assert_eq!(parse_timespan_us(&"1".repeat(2000)), None, "length cap");
        assert_eq!(
            parse_timespan_us(&format!("{}s", "1".repeat(40))),
            None,
            "digit cap"
        );
        // At the caps still parses.
        assert!(parse_timespan_us(&vec!["1s"; 64].join(" ")).is_some());
    }

    #[test]
    fn journal_plan_rejects_non_service_template_colon_backslash() {
        assert!(journal_tail_plan("sshd.service", UnitScope::System, 5, false).is_ok());
        assert!(journal_tail_plan("worker@q1.service", UnitScope::System, 5, false).is_ok());
        for bad in [
            "poweroff.target",
            "backup.timer",
            "app.socket",
            "foo@.service",
            "a:b.service",
            "a\\b.service",
            "backup",
            "x.weird",
        ] {
            assert!(
                journal_tail_plan(bad, UnitScope::System, 5, false).is_err(),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn journal_report_counts_dropped_and_truncation() {
        let text = "{\"MESSAGE\":\"ok\"}\nnot json\n{\"MESSAGE\":123}\n{\"MESSAGE\":\"ok2\",\"PRIORITY\":\"99\"}\n";
        let r = parse_journal_json_report(text);
        assert_eq!(r.entries.len(), 1);
        assert_eq!(r.dropped, 3);
        assert!(!r.truncated);
        assert_eq!(parse_journal_json(text).len(), 1, "wrapper unchanged");
        // Entry cap: later lines counted dropped, truncated set.
        let many = "{\"MESSAGE\":\"x\"}\n".repeat(10_005);
        let r = parse_journal_json_report(&many);
        assert_eq!(r.entries.len(), 10_000);
        assert_eq!(r.dropped, 5);
        assert!(r.truncated);
        // Clean input: nothing dropped.
        let r = parse_journal_json_report("{\"MESSAGE\":\"x\"}\n");
        assert_eq!((r.entries.len(), r.dropped, r.truncated), (1, 0, false));
    }
}

#[cfg(test)]
mod services5_resume1_tests {
    use super::*;
    use crate::unitfiles::UnitFile;

    fn unit(id: &str) -> UnitFile {
        UnitFile {
            id: id.to_string(),
            ..Default::default()
        }
    }

    #[test]
    fn user_dirs_include_run_systemd_user() {
        let dirs = user_unit_dirs(Some("/home/u"), None, None, Some("/run/user/1000"));
        let run = PathBuf::from("/run/systemd/user");
        let runtime = PathBuf::from("/run/user/1000/systemd/user");
        assert!(dirs.contains(&run), "{dirs:?}");
        assert!(
            dirs.iter().position(|d| d == &runtime) < dirs.iter().position(|d| d == &run),
            "{dirs:?}"
        );
    }

    #[test]
    fn graph_invalid_duplicate_incomplete_and_alias() {
        let mut real = unit("real.service");
        real.aliases = vec!["alias.service".into()];
        let mut app = unit("app.service");
        app.requires = vec!["alias.service".into(), "../../etc".into()];
        app.after = vec!["alias.service".into()];
        let report = analyse_graph(&[real.clone(), app]);
        assert!(report.truncated, "invalid dep is truncation");
        assert!(report.missing.is_empty(), "{:?}", report.missing);
        assert_eq!(
            report
                .wanted_by_units
                .get("real.service")
                .map(Vec::as_slice),
            Some(["app.service".to_string()].as_slice())
        );
        assert!(report.start_order.is_empty());

        let dup = analyse_graph(&[real.clone(), real.clone()]);
        assert!(dup.truncated);
        let mut incomplete = unit("inc.service");
        incomplete.incomplete = true;
        assert!(analyse_graph(&[incomplete]).truncated);
        assert!(analyse_graph(&[unit("")]).truncated);
        assert!(analyse_graph(&[unit("../../etc")]).truncated);
    }

    #[test]
    fn journal_malformed_nested_trailing_and_expected_unit() {
        for bad in [
            "{\"x\":[}],\"MESSAGE\":\"real\",\"PRIORITY\":\"3\"}",
            "{\"MESSAGE\":\"x\",}",
        ] {
            assert!(parse_journal_json(bad).is_empty(), "{bad}");
        }
        let text = concat!(
            "{\"MESSAGE\":\"mine\",\"_SYSTEMD_USER_UNIT\":\"app.service\"}\n",
            "{\"MESSAGE\":\"theirs\",\"_SYSTEMD_UNIT\":\"other.service\"}\n"
        );
        let entries = parse_journal_json_for_unit(text, "app.service");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].message, "mine");
        let report = parse_journal_json_report_for_unit(text, "app.service");
        assert_eq!(report.dropped, 1);
    }

    #[test]
    fn template_redacts_credentials_and_caps_unexpanded() {
        let mut text = String::from(
            "[Service]\nEnvironment=PASSWORD=hunter2\nLoadCredential=token:hunter2\nExecStart=/bin/app --password=hunter2 %i\n",
        );
        for i in 0..200 {
            text.push_str(&format!("%{}", char::from_u32(0x100 + i).unwrap()));
        }
        let out = instantiate_template("app@.service", "one", &text).unwrap();
        assert!(!out.text.contains("hunter2"), "{}", out.text);
        assert!(out.text.contains("Environment=<redacted>"));
        assert!(out.unexpanded.len() <= 64);
    }

    #[test]
    fn journal_strict_nested_redaction_order_and_bounds() {
        for bad in [
            "{\"x\":[1 2],\"MESSAGE\":\"x\"}",
            "{\"x\":{\"a\" 1},\"MESSAGE\":\"x\"}",
            "{\"x\":[tru],\"MESSAGE\":\"x\"}",
            "{\"x\":[1,],\"MESSAGE\":\"x\"}",
            "{\"x\":{\"a\":1,\"a\":2},\"MESSAGE\":\"x\"}",
            "{\"x\":[01],\"MESSAGE\":\"x\"}",
        ] {
            assert!(parse_journal_json(bad).is_empty(), "{bad}");
        }
        assert_eq!(
            parse_journal_json("{\"x\":{\"a\":[1,true,null]},\"MESSAGE\":\"ok\"}").len(),
            1
        );
        // Format char as the credential separator: redaction
        // must see the raw message, not the sanitised join.
        let entries = parse_journal_json("{\"MESSAGE\":\"password\\u200bhunter2\"}");
        assert_eq!(entries.len(), 1);
        assert!(
            !entries[0].message.contains("hunter2"),
            "{}",
            entries[0].message
        );
        // Timestamp past the modelled calendar is absent, not
        // clamped into 9999 by time_utc.
        let entries = parse_journal_json(
            "{\"MESSAGE\":\"x\",\"__REALTIME_TIMESTAMP\":\"253402300800000000\"}",
        );
        assert_eq!(entries[0].epoch_us, None);
        let entries =
            parse_journal_json("{\"MESSAGE\":\"x\",\"__REALTIME_TIMESTAMP\":\"1700000000000000\"}");
        assert_eq!(entries[0].epoch_us, Some(1_700_000_000_000_000));
        // Hand-built out-of-range priority is not "debug".
        let entry = JournalEntry {
            epoch_us: None,
            unit: String::new(),
            priority: 9,
            message: String::new(),
        };
        assert_eq!(entry.priority_label(), "unknown");
        // Unknown-kind / template expectations retain nothing.
        let text = "{\"MESSAGE\":\"x\",\"_SYSTEMD_UNIT\":\"foo@.service\"}\n";
        assert!(parse_journal_json_for_unit(text, "foo@.service").is_empty());
        assert!(parse_journal_json_for_unit(text, "x.weird").is_empty());
    }

    #[test]
    fn graph_alias_kind_and_unknown_node_refused() {
        let mut real = unit("real.service");
        real.aliases = vec!["alias.timer".into(), "alias@.service".into()];
        let mut app = unit("app.service");
        app.requires = vec!["alias.timer".into(), "alias@.service".into()];
        let report = analyse_graph(&[real, app]);
        assert!(report.truncated, "{report:?}");
        assert_eq!(report.missing.len(), 2, "{:?}", report.missing);
        assert!(
            report.wanted_by_units.is_empty(),
            "{:?}",
            report.wanted_by_units
        );
        let report = analyse_graph(&[unit("x.weird")]);
        assert!(report.truncated);
        assert!(report.start_order.is_empty());
    }

    #[test]
    fn user_dirs_spoof_chars_and_unescape_cap() {
        let dirs = user_unit_dirs(Some("/home/u\u{202e}evil"), None, None, None);
        assert!(
            dirs.iter().all(|d| !d.to_string_lossy().contains("evil")),
            "{dirs:?}"
        );
        assert!(dirs.contains(&PathBuf::from("/etc/systemd/user")));
        assert!(unescape_instance(&"a".repeat(100_000)).chars().count() <= 256);
    }

    #[test]
    fn instantiate_strips_control_and_format_chars() {
        let out = instantiate_template(
            "app@.service",
            "one",
            "[Service]\nWorkingDirectory=/srv/\u{202e}evil\nExecStart=/bin/app %i\n",
        )
        .unwrap();
        assert!(!out.text.contains('\u{202e}'), "{}", out.text);
        assert!(out.text.contains("ExecStart=/bin/app one"), "{}", out.text);
    }
}

#[cfg(test)]
mod services_depth2_tests {
    use super::*;

    #[test]
    fn journal_message_redacted_over_full_display_cap() {
        // A credential past redact_exec's old 512 cap must be
        // redacted, and the message must not silently truncate
        // at 512 either.
        let filler = "x".repeat(600);
        let line = format!("{{\"MESSAGE\":\"{filler} password=hunter2 tail\",\"PRIORITY\":\"6\"}}");
        let entries = parse_journal_json(&line);
        assert_eq!(entries.len(), 1);
        assert!(
            !entries[0].message.contains("hunter2"),
            "{}",
            entries[0].message
        );
        assert!(
            entries[0].message.contains("tail"),
            "{}",
            entries[0].message
        );
        assert!(entries[0].message.chars().count() > 512);
        // Debug of a hand-built entry redacts too.
        let entry = JournalEntry {
            epoch_us: None,
            unit: "app.service".into(),
            priority: 6,
            message: "token=hunter2".into(),
        };
        assert!(!format!("{entry:?}").contains("hunter2"), "{entry:?}");
        let inst = InstantiatedUnit {
            id: "app@one.service".into(),
            text: "[Service]\nEnvironment=PASSWORD=hunter2\n".into(),
            unexpanded: Vec::new(),
        };
        assert!(!format!("{inst:?}").contains("hunter2"), "{inst:?}");
    }

    #[test]
    fn journal_plan_zero_lines_refused_not_clamped() {
        assert!(journal_tail_plan("sshd.service", UnitScope::System, 0, false).is_err());
        let plan = journal_tail_plan("sshd.service", UnitScope::System, 999_999, false).unwrap();
        assert!(plan.args.contains(&"--lines=10000".to_string()));
    }
}

#[cfg(test)]
mod services_residuals_tests {
    use super::*;

    const NONCE: &str = "hunter2nonce";
    const OPAQUE: &str = "hunter2opaque";
    const JWT_PAYLOAD: &str = "c2VjcmV0cGF5bG9hZA";
    const USERINFO: &str = "hunter2userinfo";

    fn supplement_text() -> String {
        format!(
            "Authorization: Digest username=\"u\", nonce=\"{NONCE}\", opaque=\"{OPAQUE}\" \
             eyJhbGciOiJIUzI1NiJ9.{JWT_PAYLOAD} https://user:{USERINFO}"
        )
    }

    fn assert_no_secrets(out: &str, what: &str) {
        for secret in [NONCE, OPAQUE, JWT_PAYLOAD, USERINFO, "hunter2"] {
            assert!(!out.contains(secret), "{what} leaked {secret}: {out:?}");
        }
    }

    #[test]
    fn instantiate_all_lines_and_debug_through_pipeline() {
        let pad = "\u{200b}".repeat(9000);
        let text = format!(
            "[Service]\nExecStart=/bin/app --user password=hunter2 %i\n\
             X-Custom={}\n# comment {}\nNote={pad}password=hunter2\n\
             Description={}\n",
            supplement_text(),
            supplement_text(),
            supplement_text()
        );
        let out = instantiate_template("app@.service", "one", &text).unwrap();
        assert_no_secrets(&out.text, "instantiate_template text");
        assert!(out.text.contains("ExecStart=/bin/app"), "{}", out.text);
        // Hand-built Debug: id and unexpanded are sinks too.
        let inst = InstantiatedUnit {
            id: "token=hunter2".into(),
            text: format!("line {}\n", supplement_text()),
            unexpanded: vec!["password=hunter2".into(), "%H".into()],
        };
        let dbg = format!("{inst:?}");
        assert_no_secrets(&dbg, "InstantiatedUnit Debug");
        assert!(dbg.contains("%H"), "{dbg}");
    }

    #[test]
    fn journal_parse_and_debug_through_pipeline() {
        let pad = "\\u200b".repeat(9000);
        let line = format!(
            "{{\"MESSAGE\":\"{pad}password=hunter2 --user password=hunter2 {}\",\"_SYSTEMD_UNIT\":\"app.service\",\"PRIORITY\":\"6\"}}",
            supplement_text().replace('"', "\\\"")
        );
        let entries = parse_journal_json(&line);
        assert_eq!(entries.len(), 1);
        assert_no_secrets(&entries[0].message, "journal message");
        assert_no_secrets(&format!("{:?}", entries[0]), "journal Debug");
        // Hand-built entry: unit is a sink too, not sanitize-only.
        let entry = JournalEntry {
            epoch_us: None,
            unit: "token=hunter2".into(),
            priority: 6,
            message: supplement_text(),
        };
        assert_no_secrets(&format!("{entry:?}"), "hand-built journal Debug");
    }
}
