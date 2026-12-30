//! Crabby Services core: service discovery, parsing, guarded control
//! actions and a semantic agent API. Pure Rust, no new dependencies;
//! the only external programs ever invoked are the platform's own
//! service tools (`systemctl` / `service` on Linux), always with an
//! argument vector (never a shell) and a validated unit name.
//!
//! Backends:
//! - Linux systemd: real, via `systemctl list-units` / `list-unit-files`
//!   / `show` parsing and `systemctl start|stop|...` for control.
//! - Linux SysV init: fallback listing from `/etc/init.d` when systemd
//!   is unavailable; start/stop/restart via `service`, enable/disable
//!   honestly reported as unsupported here.
//! - Windows SCM: real enumeration/control via direct advapi32 FFI
//!   (`EnumServicesStatusExW`, `QueryServiceConfigW`, `StartServiceW`,
//!   `ControlService`, `ChangeServiceConfigW`; see `winmac` module).
//! - macOS launchd: real enumeration/control via `launchctl`
//!   (`print <domain>` / `print <domain>/<label>` / `kickstart` /
//!   `kill` / `enable` / `disable`). The domain (`system` vs
//!   `gui/<uid>`) is part of a job's identity: the same label can
//!   exist in both, so control always names the exact domain the
//!   job was discovered in and never falls through to the other.
//!   Both are cross-checked for windows-gnu / macos-arm64 and their
//!   parsers are fixture-tested, but neither has been run on real
//!   Windows/macOS hardware yet — OS errors surface verbatim.
//!
//! Control actions are never executed silently: callers go through
//! [`ConfirmationGate`] (GUI dialog) or the agent API's two-step
//! arm-then-confirm flow (a lone `confirmed: true` executes
//! nothing), every attempt lands in an audit log, and
//! privilege failures are reported verbatim-ish ("needs administrator
//! privileges ...") rather than escalating behind the user's back.
//! This crate never runs `sudo`/`pkexec` itself.

use std::collections::HashMap;

pub mod bundle;
pub mod lifecycle;
pub mod unitfiles;
pub mod units;
pub use bundle::{
    export_csv, health, labels, load_prefs, parse_locale, redact_display_text, save_prefs, Health,
    Labels, Locale, Prefs,
};
pub use unitfiles::{
    discover_offline, enumerate_unit_files, enumerate_unit_files_in_kinds, parse_unit_file,
    UnitFile,
};
pub use units::{
    analyse_graph, format_epoch_utc, format_timespan_us, instantiate_template, journal_tail_plan,
    next_elapse_utc, parse_journal_json, parse_journal_json_report, parse_on_calendar,
    parse_timespan_us, parse_unit_name, unescape_instance, user_unit_dirs, user_unit_dirs_from_env,
    validate_instance, CalendarSpec, GraphReport, InstantiatedUnit, JournalEntry,
    JournalParseReport, JournalTailPlan, UnitKind, UnitName, UnitScope,
};
mod winmac;
pub use winmac::{
    launchd_state, parse_launchctl_print, parse_sc_qc, sc_state_from_code, sc_state_name,
    startup_from_sc_start_type, LaunchdPrint, ScConfig,
};

// ---------- model ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Backend {
    Systemd,
    SysVInit,
    WindowsScm,
    Launchd,
}

impl Backend {
    pub fn label(self) -> &'static str {
        match self {
            Backend::Systemd => "systemd",
            Backend::SysVInit => "SysV init (/etc/init.d)",
            Backend::WindowsScm => "Windows Service Control Manager",
            Backend::Launchd => "macOS launchd",
        }
    }
    /// The backend this build would use on the current OS.
    pub fn native() -> Backend {
        #[cfg(target_os = "windows")]
        {
            Backend::WindowsScm
        }
        #[cfg(target_os = "macos")]
        {
            Backend::Launchd
        }
        #[cfg(not(any(target_os = "windows", target_os = "macos")))]
        {
            Backend::Systemd
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceState {
    Running,
    /// Active but the main process already exited (oneshot units).
    Exited,
    Stopped,
    Failed,
    /// Frozen in place (SIGSTOP / SCM paused): still loaded, not running.
    Paused,
    Starting,
    Stopping,
    Unknown,
}

impl ServiceState {
    pub fn label(self) -> &'static str {
        match self {
            ServiceState::Running => "Running",
            ServiceState::Exited => "Exited",
            ServiceState::Stopped => "Stopped",
            ServiceState::Failed => "Failed",
            ServiceState::Paused => "Paused",
            ServiceState::Starting => "Starting",
            ServiceState::Stopping => "Stopping",
            ServiceState::Unknown => "Unknown",
        }
    }
    pub fn is_running(self) -> bool {
        self == ServiceState::Running
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Startup {
    Enabled,
    Disabled,
    /// No [Install] section; can only be started as a dependency.
    Static,
    Masked,
    /// Windows SCM start types.
    Automatic,
    Manual,
    Unknown,
}

impl Startup {
    pub fn label(self) -> &'static str {
        match self {
            Startup::Enabled => "Enabled",
            Startup::Disabled => "Disabled",
            Startup::Static => "Static",
            Startup::Masked => "Masked",
            Startup::Automatic => "Automatic",
            Startup::Manual => "Manual",
            Startup::Unknown => "Unknown",
        }
    }
    pub fn is_enabled(self) -> bool {
        matches!(self, Startup::Enabled | Startup::Automatic)
    }
}

/// The launchd domain a job lives in. Part of the job's identity:
/// a system daemon and a per-user LaunchAgent may share a label,
/// and acting on `system/<label>` when the user picked the agent
/// (or vice versa) hits the wrong job.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LaunchdDomain {
    System,
    Gui(u32),
}

impl LaunchdDomain {
    /// Domain target prefix as `launchctl` spells it.
    pub fn target_prefix(self) -> String {
        match self {
            LaunchdDomain::System => "system".into(),
            LaunchdDomain::Gui(uid) => format!("gui/{uid}"),
        }
    }
    /// Full `launchctl` service target for `label` in this domain.
    pub fn target(self, label: &str) -> String {
        format!("{}/{label}", self.target_prefix())
    }
    pub fn label(self) -> String {
        match self {
            LaunchdDomain::System => "system".into(),
            LaunchdDomain::Gui(uid) => format!("gui/{uid}"),
        }
    }
}

#[derive(Clone, PartialEq)]
pub struct Service {
    /// Canonical id: systemd unit (`sshd.service`), init script name,
    /// SCM service name or launchd label.
    pub id: String,
    /// Human name: id without the `.service` suffix (or SCM display name).
    pub name: String,
    pub description: String,
    pub state: ServiceState,
    pub startup: Startup,
    /// Raw backend fields, kept for the detail pane / agent API.
    pub load_state: String,
    pub active_state: String,
    pub sub_state: String,
    pub main_pid: Option<u32>,
    pub backend: Backend,
    /// Launchd domain this job was discovered in (`None` for other
    /// backends, and for launchd rows whose domain is unknown —
    /// those are display-only: control refuses rather than guess
    /// `system/<label>`).
    pub launchd_domain: Option<LaunchdDomain>,
}

impl std::fmt::Debug for Service {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Service")
            .field("id", &debug_redacted(&self.id, 255))
            .field("name", &debug_redacted(&self.name, 300))
            .field("description", &debug_redacted(&self.description, 300))
            .field("state", &self.state)
            .field("startup", &self.startup)
            .field("load_state", &debug_redacted(&self.load_state, 64))
            .field("active_state", &debug_redacted(&self.active_state, 64))
            .field("sub_state", &debug_redacted(&self.sub_state, 64))
            .field("main_pid", &self.main_pid)
            .field("backend", &self.backend)
            .field("launchd_domain", &self.launchd_domain)
            .finish()
    }
}

impl Service {
    fn new(id: &str, backend: Backend) -> Self {
        Self {
            name: crate::units::parse_unit_name(id)
                .map(|n| n.stem)
                .unwrap_or_else(|_| id.to_string()),
            id: id.to_string(),
            description: String::new(),
            state: ServiceState::Unknown,
            startup: Startup::Unknown,
            load_state: String::new(),
            active_state: String::new(),
            sub_state: String::new(),
            main_pid: None,
            backend,
            launchd_domain: None,
        }
    }

    /// Identity key distinguishing same-label jobs in different
    /// launchd domains; plain id for every other backend.
    /// Allocation-free `identity_key() == key` (per-frame row
    /// and selection compares must not mint a String per row).
    pub fn identity_matches(&self, key: &str) -> bool {
        match (self.backend, self.launchd_domain) {
            (Backend::Launchd, Some(LaunchdDomain::System)) => {
                key.strip_prefix("system/") == Some(self.id.as_str())
            }
            (Backend::Launchd, Some(LaunchdDomain::Gui(uid))) => {
                let Some(rest) = key.strip_prefix("gui/") else {
                    return false;
                };
                let Some((uid_part, label)) = rest.split_once('/') else {
                    return false;
                };
                uid_part.parse::<u32>() == Ok(uid) && label == self.id
            }
            _ => key == self.id,
        }
    }

    pub fn identity_key(&self) -> String {
        match (self.backend, self.launchd_domain) {
            (Backend::Launchd, Some(domain)) => domain.target(&self.id),
            _ => self.id.clone(),
        }
    }
}

#[derive(Clone, Default, PartialEq)]
pub struct ServiceDetail {
    pub id: String,
    pub description: String,
    pub load_state: String,
    pub active_state: String,
    pub sub_state: String,
    pub unit_file_state: String,
    pub main_pid: Option<u32>,
    pub exec_start: String,
    pub fragment_path: String,
    pub user: String,
    pub result: String,
    pub n_restarts: Option<u64>,
    pub memory_current: Option<u64>,
    pub tasks_current: Option<u64>,
    pub active_since: String,
    pub requires: Vec<String>,
    pub requisite: Vec<String>,
    pub binds_to: Vec<String>,
    pub wants: Vec<String>,
    pub after: Vec<String>,
    pub before: Vec<String>,
    pub conflicts: Vec<String>,
}

impl std::fmt::Debug for ServiceDetail {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let deps = |v: &[String]| -> Vec<String> {
            v.iter().take(32).map(|d| debug_redacted(d, 255)).collect()
        };
        f.debug_struct("ServiceDetail")
            .field("id", &debug_redacted(&self.id, 255))
            .field("description", &debug_redacted(&self.description, 300))
            .field("load_state", &debug_redacted(&self.load_state, 64))
            .field("active_state", &debug_redacted(&self.active_state, 64))
            .field("sub_state", &debug_redacted(&self.sub_state, 64))
            .field(
                "unit_file_state",
                &debug_redacted(&self.unit_file_state, 64),
            )
            .field("main_pid", &self.main_pid)
            .field("exec_start", &debug_redacted(&self.exec_start, 512))
            .field("fragment_path", &debug_redacted(&self.fragment_path, 512))
            .field("user", &debug_redacted(&self.user, 64))
            .field("result", &debug_redacted(&self.result, 64))
            .field("n_restarts", &self.n_restarts)
            .field("memory_current", &self.memory_current)
            .field("tasks_current", &self.tasks_current)
            .field("active_since", &debug_redacted(&self.active_since, 128))
            .field("requires", &deps(&self.requires))
            .field("requisite", &deps(&self.requisite))
            .field("binds_to", &deps(&self.binds_to))
            .field("wants", &deps(&self.wants))
            .field("after", &deps(&self.after))
            .field("before", &deps(&self.before))
            .field("conflicts", &deps(&self.conflicts))
            .finish()
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    pub total: usize,
    pub running: usize,
    pub stopped: usize,
    pub failed: usize,
    pub paused: usize,
    pub enabled: usize,
}

pub fn counts(services: &[Service]) -> Counts {
    let mut c = Counts {
        total: services.len(),
        ..Counts::default()
    };
    for s in services {
        match s.state {
            // Running means running: Starting is transitional and
            // the Running filter excludes it, so counting it here
            // made the card disagree with the filtered list.
            ServiceState::Running => c.running += 1,
            ServiceState::Failed => c.failed += 1,
            ServiceState::Paused => c.paused += 1,
            ServiceState::Stopped | ServiceState::Exited => c.stopped += 1,
            _ => {}
        }
        if s.startup.is_enabled() {
            c.enabled += 1;
        }
    }
    c
}

// ---------- redaction: scan window first, cap last ----------

/// Extra chars scanned past a display cap before redacting;
/// the pipeline itself lives in [`bundle::redact_display_capped`]
/// (sanitize-wide strip-join, supplement, shared redactor over
/// the scan window, cap, retained-region verify). This alias
/// keeps audit pre-capping on the same window.
const REDACT_SCAN_EXTRA: usize = bundle::REDACT_SCAN_EXTRA;

/// Redact `text` over a scan window extending past `cap`, then
/// cap the redacted result to `cap` chars. Delegates to the
/// unified bundle pipeline; `exec` selects the argv form
/// (whitespace-normalising), otherwise free text preserves
/// benign spacing.
fn redact_capped(text: &str, cap: usize, exec: bool) -> String {
    bundle::redact_display_capped(text, cap, exec)
}

fn redact_free_capped(text: &str, cap: usize) -> String {
    redact_capped(text, cap, false)
}

fn redact_exec_capped(text: &str, cap: usize) -> String {
    redact_capped(text, cap, true)
}

/// Like [`redact_free_capped`] but benign text keeps its exact
/// chars (controls included, for `json_escape` to escape):
/// detection runs through the unified pipeline, and only a
/// detected credential (or a retained region that fails
/// verification, e.g. a planted marker shielding a live word)
/// switches the output to the sanitised redacted form.
/// Returns up to `cap + 1` chars so the caller's truncation
/// marker stays honest.
fn redact_free_capped_preserve(text: &str, cap: usize) -> String {
    let redacted = bundle::redact_display_capped(text, cap.saturating_add(1), false);
    if redacted.contains("[redact") {
        return redacted;
    }
    let retained: String = text.chars().take(cap.saturating_add(1)).collect();
    let verified = bundle::redact_retained(&retained);
    if verified == retained {
        retained
    } else {
        bundle::sanitize_text(&verified, cap.saturating_add(1))
    }
}

/// String field as shown by manual `Debug` impls: redacted
/// over the scan window, then capped. Derived `Debug` printed
/// hand-built/hostile fields (description, exec line, audit
/// outcome, render path) verbatim into logs and panic output.
fn debug_redacted(text: &str, cap: usize) -> String {
    redact_free_capped(text, cap)
}

// ---------- systemd parsing ----------

fn systemd_state(active: &str, sub: &str) -> ServiceState {
    match (active, sub) {
        ("failed", _) | (_, "failed") => ServiceState::Failed,
        ("activating", _) => ServiceState::Starting,
        ("deactivating", _) => ServiceState::Stopping,
        ("active", "running") => ServiceState::Running,
        ("active", "exited") => ServiceState::Exited,
        // Any other sub-state under `active` is not a shape
        // systemctl emits for a service; claiming Running
        // would be a false-ready verdict on hostile output.
        ("active", _) => ServiceState::Unknown,
        ("inactive", _) => ServiceState::Stopped,
        _ => ServiceState::Unknown,
    }
}

/// Parse `systemctl list-units --type=service --all --no-legend` output.
/// Columns: UNIT LOAD ACTIVE SUB DESCRIPTION... Failed units are
/// prefixed with a bullet glyph, which is stripped.
pub fn parse_systemctl_list_units(text: &str) -> Vec<Service> {
    parse_systemctl_list_units_checked(text).0
}

/// Checked variant for discovery: the bool is `true` when the
/// 8192-line cap cut non-empty input, so the caller can mark the
/// listing partial instead of presenting it as complete.
#[allow(dead_code)] // discovery consumer is Linux-only
pub(crate) fn parse_systemctl_list_units_checked(text: &str) -> (Vec<Service>, bool) {
    // Bounded, validated, sanitised, de-duplicated: hostile output
    // must not inject path-shaped ids, terminal escapes/bidi in
    // descriptions, or a second row spoofing an earlier unit.
    let mut out: Vec<Service> = Vec::new();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut poisoned: std::collections::HashSet<String> = std::collections::HashSet::new();
    // systemctl emits LF with ASCII-space columns and at most
    // one bullet, only on failed units: split('\n'), not
    // lines(), and no Unicode-whitespace trim repair — a
    // CRLF/NBSP/tab row is garbled evidence, not Running.
    let mut partial = false;
    for (idx, raw) in text.split('\n').enumerate() {
        if idx >= 8192 {
            // Non-empty input past the cap: partial, not complete.
            // Judging only the first cut line let a blank line at
            // the cap hide a failed unit on the next line.
            // (A trailing newline alone is not truncation.)
            partial = text.split('\n').skip(idx).any(|l| !l.is_empty());
            break;
        }
        if raw.chars().any(|c| c.is_whitespace() && c != ' ') {
            // Garbled duplicate evidence naming a unit poisons
            // it: skipping it left the clean row's verdict
            // standing against contradictory evidence.
            let first = raw
                .trim_start_matches([' ', '\u{25cf}'])
                .split(|c: char| c.is_whitespace())
                .next()
                .unwrap_or("");
            if first.ends_with(".service") && validate_for_backend(Backend::Systemd, first).is_ok()
            {
                poisoned.insert(first.to_string());
            }
            continue;
        }
        let (bullet, line) = match raw.strip_prefix("● ") {
            Some(rest) => (true, rest),
            None if raw.starts_with('●') => continue,
            None => (false, raw.trim_start_matches(' ')),
        };
        if line.is_empty() {
            continue;
        }
        // Tokenise on ASCII spaces, keeping description intact.
        let mut fields: Vec<&str> = Vec::with_capacity(5);
        let mut rest = line;
        for _ in 0..4 {
            rest = rest.trim_start_matches(' ');
            match rest.find(' ') {
                Some(i) => {
                    fields.push(&rest[..i]);
                    rest = &rest[i..];
                }
                // A unit with no Description= ends after the
                // fourth column; dropping the row hid failed
                // units from health entirely.
                None => {
                    if !rest.is_empty() {
                        fields.push(rest);
                        rest = "";
                    }
                    break;
                }
            }
        }
        if fields.len() < 4
            || !fields[0].ends_with(".service")
            || validate_for_backend(Backend::Systemd, fields[0]).is_err()
            || (bullet && fields[2] != "failed" && fields[3] != "failed")
        {
            // A truncated/bullet-mismatched row naming a valid
            // unit is contradictory evidence for it, not noise:
            // skipping it left a clean duplicate's verdict standing.
            if fields.first().is_some_and(|u| {
                u.ends_with(".service") && validate_for_backend(Backend::Systemd, u).is_ok()
            }) {
                poisoned.insert(fields[0].to_string());
            }
            continue;
        }
        // A duplicate row poisons the unit whole: first-wins
        // let a Running row hide a contradicting Failed row.
        if !seen.insert(fields[0].to_string()) {
            poisoned.insert(fields[0].to_string());
            continue;
        }
        let mut svc = Service::new(fields[0], Backend::Systemd);
        // State words are single tokens, but a hostile token
        // can still be credential-shaped (`password=...` as a
        // load state): redact over the scan window, then cap.
        svc.load_state = redact_free_capped(fields[1], 64);
        svc.active_state = redact_free_capped(fields[2], 64);
        svc.sub_state = redact_free_capped(fields[3], 64);
        svc.state = systemd_state(fields[2], fields[3]);
        // Masked is a load state: if list-unit-files then fails,
        // startup must not stay Unknown and read startable.
        if fields[1] == "masked" {
            svc.startup = Startup::Masked;
        }
        // An unloaded/masked/error unit cannot be running:
        // contradictory columns are Unknown, never Running.
        if fields[1] != "loaded"
            && matches!(
                svc.state,
                ServiceState::Running | ServiceState::Exited | ServiceState::Starting
            )
        {
            svc.state = ServiceState::Unknown;
        }
        svc.description = redact_free_capped(rest.trim_matches(' '), 300);
        out.push(svc);
    }
    out.retain(|svc| !poisoned.contains(&svc.id));
    (out, partial)
}

/// State words `systemctl list-unit-files` actually prints.
/// Anything else is garbled/spoofed evidence, not a startup
/// verdict (previously it minted `Startup::Unknown` rows).
fn known_unit_file_state(word: &str) -> bool {
    matches!(
        word,
        "enabled"
            | "enabled-runtime"
            | "linked"
            | "linked-runtime"
            | "alias"
            | "disabled"
            | "static"
            | "indirect"
            | "generated"
            | "transient"
            | "masked"
            | "masked-runtime"
    )
}

fn parse_startup(word: &str) -> Startup {
    match word {
        "enabled" | "enabled-runtime" => Startup::Enabled,
        // linked/alias prove a symlink exists, not boot
        // enablement; counting them as Enabled inflated the
        // enabled-at-boot count and blocked Enable as done.
        "linked" | "linked-runtime" | "alias" => Startup::Static,
        "disabled" => Startup::Disabled,
        "static" | "indirect" | "generated" | "transient" => Startup::Static,
        "masked" | "masked-runtime" => Startup::Masked,
        _ => Startup::Unknown,
    }
}

/// Canonical unsigned spelling: digits only, no sign, no leading
/// zeros (`+5`/`05` are not spellings systemctl/sc.exe/launchctl
/// print, and accepting them lets garbled evidence read as real).
pub(crate) fn parse_canonical_u64(s: &str) -> Option<u64> {
    if s.is_empty()
        || s.len() > 20
        || !s.bytes().all(|b| b.is_ascii_digit())
        || (s.len() > 1 && s.starts_with('0'))
    {
        return None;
    }
    s.parse().ok()
}

/// Parse `systemctl list-unit-files --type=service --no-legend` output.
/// Columns: UNIT FILE STATE [PRESET]. Returns unit -> startup.
pub fn parse_unit_files(text: &str) -> HashMap<String, Startup> {
    parse_unit_files_checked(text).0
}

/// Checked variant for discovery: the bool is `true` when a cap
/// (8192 lines / 8192 entries) cut otherwise-valid input.
#[allow(dead_code)] // discovery consumer is Linux-only
pub(crate) fn parse_unit_files_checked(text: &str) -> (HashMap<String, Startup>, bool) {
    let mut map = HashMap::new();
    let mut poisoned: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut partial = false;
    // Exact LF/ASCII-space grammar, no leading indent, as
    // systemctl prints it; duplicates poison (below).
    for (idx, line) in text.split('\n').enumerate() {
        if idx >= 8192 {
            // As in list-units: a blank first cut line must not
            // hide non-empty input after it.
            partial = partial || text.split('\n').skip(idx).any(|l| !l.is_empty());
            break;
        }
        if line.starts_with(' ') || line.chars().any(|c| c.is_whitespace() && c != ' ') {
            // Garbled duplicate evidence naming a unit poisons
            // it (as in list-units): an indented/tabbed
            // `disabled` row must not leave `enabled` standing.
            let first = line
                .trim_start_matches(|c: char| c.is_whitespace())
                .split(|c: char| c.is_whitespace())
                .next()
                .unwrap_or("");
            if first.ends_with(".service") && validate_for_backend(Backend::Systemd, first).is_ok()
            {
                poisoned.insert(first.to_string());
            }
            continue;
        }
        let mut it = line.split(' ').filter(|f| !f.is_empty());
        let unit_only = it.clone().count() == 1;
        if let (Some(unit), Some(state)) = (it.next(), it.next()) {
            // Exactly UNIT STATE [PRESET]: a fourth column or a
            // preset systemctl never prints is garbled/spoofed
            // evidence, not an enabled-at-boot verdict.
            let preset = it.next();
            let shape_ok = it.next().is_none()
                && preset.is_none_or(|p| matches!(p, "enabled" | "disabled" | "-"));
            // Alias rows name another unit: listing them mints a
            // second, stopped-looking row whose actions hit the
            // canonical service. Skip them whole.
            if unit.ends_with(".service")
                && validate_for_backend(Backend::Systemd, unit).is_ok()
                && !(shape_ok && state != "alias" && known_unit_file_state(state))
            {
                // Alias/garbled row naming a unit is contradictory
                // evidence for it, not ignorable: poison so an
                // enabled row cannot hide alias/garbled evidence.
                poisoned.insert(unit.to_string());
            } else if shape_ok
                && state != "alias"
                && known_unit_file_state(state)
                && unit.ends_with(".service")
                && validate_for_backend(Backend::Systemd, unit).is_ok()
            {
                if map.len() >= 8192 && !map.contains_key(unit) {
                    // Entry cap cut a valid unit: partial listing.
                    partial = true;
                } else if map.insert(unit.to_string(), parse_startup(state)).is_some() {
                    // A duplicate line poisons the unit: first-wins
                    // let an enabled row hide a disabled one.
                    poisoned.insert(unit.to_string());
                }
            }
        } else if unit_only {
            // A bare unit name with no state column is garbled
            // evidence for that unit, not an ignorable line.
            let unit = line.split(' ').next().unwrap_or("");
            if unit.ends_with(".service") && validate_for_backend(Backend::Systemd, unit).is_ok() {
                poisoned.insert(unit.to_string());
            }
        }
    }
    for unit in &poisoned {
        map.remove(unit);
    }
    (map, partial)
}

/// Fill in startup states from a unit-files map. Units that only exist
/// as files (never loaded) are appended as stopped services, so a
/// disabled service is still listed and can be enabled/started.
pub fn merge_unit_files(services: &mut Vec<Service>, files: &HashMap<String, Startup>) {
    merge_unit_files_partial(services, files, false);
}

/// [`merge_unit_files`] for a `list-units` listing that was cut:
/// a unit absent from the cut list may be running past the cap,
/// so appended rows are `Unknown`, never minted `Stopped` (which
/// hid failures and made Stop unavailable for a running unit).
pub fn merge_unit_files_partial(
    services: &mut Vec<Service>,
    files: &HashMap<String, Startup>,
    units_partial: bool,
) {
    for svc in services.iter_mut() {
        // Keys are validated, not trusted: a hand-built map must
        // not stamp startup state via a non-service/path-shaped
        // key, nor append such a row below. Only systemd rows
        // absorb systemd startup: a same-id launchd/SysV row
        // stamped Enabled is a wrong-backend verdict, and must
        // not block appending the real systemd row either.
        if svc.backend == Backend::Systemd
            && validate_for_backend(Backend::Systemd, &svc.id).is_ok()
            // Alias/merged/not-found/error/demo rows name another
            // (or no) unit: stamping boot-enablement on them
            // inflates the enabled count for a non-service.
            && !matches!(
                svc.load_state.as_str(),
                "alias" | "merged" | "not-found" | "error" | "bad-setting" | "stub" | "demo"
            )
        {
            if let Some(startup) = files.get(&svc.id) {
                // A masked load state contradicted by an enabled
                // unit-file row stays Masked (fail-closed), never
                // reads startable/enabled.
                if svc.load_state != "masked" || *startup == Startup::Masked {
                    svc.startup = *startup;
                }
            }
        }
    }
    let mut known: std::collections::HashSet<String> = services
        .iter()
        .filter(|s| s.backend == Backend::Systemd)
        .map(|s| s.id.clone())
        .collect();
    // Deterministic order (HashMap iteration made the appended
    // tail shuffle between runs) and a hard append cap: a
    // hand-built map must not grow the list without bound.
    let mut units: Vec<&String> = files.keys().collect();
    units.sort();
    let mut appended = 0usize;
    for unit in units {
        let startup = &files[unit];
        if appended >= 8192 {
            break;
        }
        // Template instances (getty@tty1.service) are runnable
        // units and are listed; bare templates (autovt@.service)
        // are not.
        if validate_for_backend(Backend::Systemd, unit).is_ok()
            && known.insert(unit.clone())
            && unit.ends_with(".service")
            && !unit.ends_with("@.service")
        {
            let mut svc = Service::new(unit, Backend::Systemd);
            svc.state = if units_partial {
                ServiceState::Unknown
            } else {
                ServiceState::Stopped
            };
            svc.startup = *startup;
            if units_partial {
                svc.load_state = if *startup == Startup::Masked {
                    "masked".into()
                } else {
                    "unknown".into()
                };
                svc.active_state = "unknown".into();
                svc.sub_state = "unknown".into();
            } else if *startup == Startup::Masked {
                // A masked unit is not merely "not-loaded/dead":
                // say so, or enable/start look merely disabled.
                svc.load_state = "masked".into();
                svc.active_state = "inactive".into();
                svc.sub_state = "masked".into();
            } else {
                svc.load_state = "not-loaded".into();
                svc.active_state = "inactive".into();
                svc.sub_state = "dead".into();
            }
            services.push(svc);
            appended += 1;
        }
    }
}

/// Parse `systemctl show <unit>` key=value output.
pub fn parse_systemctl_show(text: &str) -> ServiceDetail {
    let mut d = ServiceDetail::default();
    // systemctl show emits each key once; a duplicate known key
    // is contradictory evidence and poisons the detail whole
    // (first-wins let `LoadState=loaded` hide a later
    // `LoadState=masked`, and a second MainPID mint the wrong
    // incarnation). Values sanitised/capped, dependency ids
    // validated and de-duplicated; a dependency list cut at the
    // cap poisons too instead of presenting as complete.
    const KNOWN_KEYS: [&str; 22] = [
        "Id",
        "Description",
        "LoadState",
        "ActiveState",
        "SubState",
        "UnitFileState",
        "MainPID",
        "FragmentPath",
        "User",
        "Result",
        "NRestarts",
        "MemoryCurrent",
        "TasksCurrent",
        "ActiveEnterTimestamp",
        "ExecStart",
        "Requires",
        "Requisite",
        "BindsTo",
        "Wants",
        "After",
        "Before",
        "Conflicts",
    ];
    let known = |k: &str| KNOWN_KEYS.contains(&k);
    let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
    let mut poisoned = false;
    for (idx, line) in text.split('\n').enumerate() {
        if idx >= 8192 {
            // Any non-empty input past the cap poisons (a blank
            // first cut line must not hide it); stop scanning
            // instead of walking the whole hostile tail.
            poisoned |= text.split('\n').skip(idx).any(|l| !l.is_empty());
            break;
        }
        // A CR is not part of systemctl output; lines() would
        // strip it and launder CRLF evidence. A CR line naming a
        // known key is a garbled duplicate, not ignorable noise.
        if line.contains('\r') {
            if line
                .split_once('=')
                .is_some_and(|(k, _)| known(k.trim_matches('\r')))
            {
                poisoned = true;
            }
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        if known(key) && !seen.insert(key) {
            poisoned = true;
            continue;
        }
        // Numeric fields are judged on the raw value: systemctl
        // prints `MainPID=123` unpadded, so `MainPID= 123` is
        // garbled evidence, not a pid. Text fields keep the trim.
        let raw_value = value;
        let value = value.trim();
        let clean = |cap: usize| redact_free_capped(value, cap);
        let deps = |value: &str| -> (Vec<String>, bool) {
            let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
            let mut out: Vec<String> = Vec::new();
            let mut overflow = false;
            if value.is_empty() {
                // `Conflicts=` with no entries is how systemctl
                // prints an empty list, not garbled evidence;
                // poisoning it refused detail for healthy units.
                return (out, false);
            }
            for (token_idx, v) in value.split(' ').enumerate() {
                if token_idx >= 4096 {
                    // Token-scan cap: millions of duplicate or
                    // invalid tokens must not keep the seen-set
                    // scan running past any plausible dep list.
                    overflow = true;
                    break;
                }
                if v.is_empty() {
                    // Empty token = double/leading space: garbled.
                    overflow = true;
                    continue;
                }
                if !v.contains('.') || validate_service_id(v).is_err() {
                    overflow = true;
                    continue;
                }
                if !seen.insert(v) {
                    continue;
                }
                if out.len() >= 256 {
                    overflow = true;
                    break;
                }
                out.push(v.to_string());
            }
            (out, overflow)
        };
        // A padded strict field (`ActiveState= active`) is
        // garbled evidence: leaving it blank presented a
        // detail with no active state as this unit's detail.
        // Description alone keeps its trim (free text).
        if raw_value != value
            && matches!(
                key,
                "Id" | "LoadState"
                    | "ActiveState"
                    | "SubState"
                    | "UnitFileState"
                    | "FragmentPath"
                    | "User"
                    | "Result"
                    | "ActiveEnterTimestamp"
                    | "ExecStart"
            )
        {
            poisoned = true;
        }
        match key {
            // An id that is not a plausible unit name is dropped,
            // never carried as the detail's identity.
            "Id" if raw_value == value && validate_service_id(value).is_ok() => {
                d.id = value.to_string()
            }
            "Description" => d.description = redact_free_capped(value, 300),
            "LoadState" if raw_value == value => d.load_state = clean(64),
            "ActiveState" if raw_value == value => d.active_state = clean(64),
            "SubState" if raw_value == value => d.sub_state = clean(64),
            "UnitFileState" if raw_value == value => d.unit_file_state = clean(64),
            "MainPID" => {
                d.main_pid = parse_canonical_u64(raw_value)
                    .and_then(|p| u32::try_from(p).ok())
                    .filter(|p| *p != 0 && *p <= i32::MAX as u32);
                if d.main_pid.is_none() && raw_value != "0" {
                    poisoned = true;
                }
            }
            "FragmentPath" if raw_value == value => {
                d.fragment_path = redact_free_capped(value, 1024)
            }
            "User" if raw_value == value => d.user = clean(64),
            "Result" if raw_value == value => d.result = clean(64),
            "NRestarts" => {
                d.n_restarts = parse_canonical_u64(raw_value);
                poisoned |= d.n_restarts.is_none();
            }
            // systemd prints UINT64_MAX when cgroup accounting is
            // unset; that sentinel is not a memory/task figure.
            "MemoryCurrent" => {
                let parsed = parse_canonical_u64(raw_value);
                poisoned |= parsed.is_none();
                d.memory_current = parsed.filter(|v| *v != u64::MAX)
            }
            "TasksCurrent" => {
                let parsed = parse_canonical_u64(raw_value);
                poisoned |= parsed.is_none();
                d.tasks_current = parsed.filter(|v| *v != u64::MAX)
            }
            "ActiveEnterTimestamp" if raw_value == value => d.active_since = clean(128),
            "ExecStart" if raw_value == value => d.exec_start = parse_exec_start(value),
            "Requires" => {
                let (v, over) = deps(raw_value);
                d.requires = v;
                poisoned |= over;
            }
            "Requisite" => {
                let (v, over) = deps(raw_value);
                d.requisite = v;
                poisoned |= over;
            }
            "BindsTo" => {
                let (v, over) = deps(raw_value);
                d.binds_to = v;
                poisoned |= over;
            }
            "Wants" => {
                let (v, over) = deps(raw_value);
                d.wants = v;
                poisoned |= over;
            }
            "After" => {
                let (v, over) = deps(raw_value);
                d.after = v;
                poisoned |= over;
            }
            "Before" => {
                let (v, over) = deps(raw_value);
                d.before = v;
                poisoned |= over;
            }
            "Conflicts" => {
                let (v, over) = deps(raw_value);
                d.conflicts = v;
                poisoned |= over;
            }
            _ => {}
        }
    }
    // Contradictory load/active evidence (not-found/masked/
    // merged yet active with a pid) is garbled, not a detail.
    if matches!(
        d.load_state.as_str(),
        "not-found" | "masked" | "merged" | "alias" | "error" | "bad-setting"
    ) && (d.active_state == "active" || d.main_pid.is_some())
    {
        poisoned = true;
    }
    // Vocabulary/consistency: a garbled LoadState/ActiveState/
    // UnitFileState word, a pid on an inactive unit, or a
    // running unit with no pid is contradictory evidence, not
    // a detail pane (checked_service_detail only bound the id).
    if !d.load_state.is_empty()
        && !matches!(
            d.load_state.as_str(),
            "loaded" | "stub" | "not-found" | "bad-setting" | "error" | "merged" | "masked"
        )
    {
        poisoned = true;
    }
    if !d.active_state.is_empty()
        && !matches!(
            d.active_state.as_str(),
            "active"
                | "inactive"
                | "failed"
                | "activating"
                | "deactivating"
                | "reloading"
                | "maintenance"
        )
    {
        poisoned = true;
    }
    if !d.unit_file_state.is_empty() && !known_unit_file_state(&d.unit_file_state) {
        poisoned = true;
    }
    if matches!(d.active_state.as_str(), "inactive" | "failed") && d.main_pid.is_some() {
        poisoned = true;
    }
    if d.active_state == "active" && d.sub_state == "running" && d.main_pid.is_none() {
        poisoned = true;
    }
    if poisoned {
        // Unbind the detail: checked_service_detail refuses an
        // empty id / implausible LoadState, so contradictory or
        // truncated evidence never presents as this unit's detail.
        d.id.clear();
        d.load_state.clear();
    }
    d
}

/// `ExecStart={ path=/usr/sbin/sshd ; argv[]=/usr/sbin/sshd -D ; ... }`
fn parse_exec_start(value: &str) -> String {
    // Exact systemctl shape only: `{ path=... ; argv[]=... ; ... }`.
    // Searching for argv[]=/path= anywhere let junk text mint a
    // command identity.
    let Some(inner) = value
        .strip_prefix("{ path=")
        .and_then(|v| v.strip_suffix(" }"))
    else {
        return String::new();
    };
    let Some((path, rest)) = inner.split_once(" ; argv[]=") else {
        return String::new();
    };
    if path.is_empty() || path.contains([' ', ';']) {
        return String::new();
    }
    let argv = rest.split(" ; ").next().unwrap_or("");
    if argv.is_empty() || argv.contains(';') {
        return String::new();
    }
    redact_exec_capped(argv, 512)
}

// ---------- SysV init fallback ----------

/// Build services from `/etc/init.d` entry names. State is honestly
/// Unknown: probing every script with `status` is slow and several
/// scripts do not implement it.
pub fn services_from_initd(names: &[String]) -> Vec<Service> {
    services_from_initd_checked(names).0
}

/// Checked variant: the bool is `true` when the 4096 cap cut
/// otherwise-valid scripts, so discovery can label the listing
/// partial instead of presenting it as complete.
pub(crate) fn services_from_initd_checked(names: &[String]) -> (Vec<Service>, bool) {
    let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
    // Filter before the cap: taking 4096 raw names first let
    // 4096 junk entries crowd out every real script after them.
    // SysV grammar, not the generic id check: `foo.service` /
    // `a:b` / `a@b` listed as SysV services the gate then
    // refuses (and `service foo.service start` would name a
    // different script than the row suggests).
    let mut out: Vec<Service> = Vec::new();
    let mut truncated = false;
    for n in names {
        if n.starts_with('.')
            || validate_for_backend(Backend::SysVInit, n).is_err()
            || !seen.insert(n.as_str())
            || matches!(
                n.as_str(),
                "README" | "skeleton" | "rc" | "rcS" | "functions" | "halt" | "reboot"
            )
        {
            continue;
        }
        if out.len() >= 4096 {
            truncated = true;
            break;
        }
        let mut svc = Service::new(n, Backend::SysVInit);
        svc.description = "SysV init script".into();
        out.push(svc);
    }
    (out, truncated)
}

// ---------- Windows SCM / launchd text parsers (see winmac for execution) ----------

/// Parse `sc.exe query type= service state= all` blocks:
/// SERVICE_NAME / DISPLAY_NAME / STATE : 4  RUNNING ...
pub fn parse_sc_query(text: &str) -> Vec<Service> {
    // Bounded/sanitised/de-duplicated; state from the numeric code
    // (or an exact state word), never a substring search that a
    // trailing "(not RUNNING)" could spoof.
    let mut out: Vec<Service> = Vec::new();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut current_live = false;
    // First DISPLAY_NAME/STATE per block wins (sc.exe emits
    // each once); a duplicate must not flip the verdict.
    let mut seen_display = false;
    let mut seen_state = false;
    let mut current_folded: Option<String> = None;
    let mut poisoned: std::collections::HashSet<String> = std::collections::HashSet::new();
    // sc.exe is CRLF (lines() is right there) but indents with
    // ASCII spaces only: Unicode trim repaired NBSP indent.
    for line in text.lines().take(32768) {
        let line = line.trim_matches(' ');
        if let Some(name) = line.strip_prefix("SERVICE_NAME:") {
            seen_display = false;
            seen_state = false;
            // Validate the raw name before any sanitising or
            // truncation: sanitising first laundered hostile ids
            // into valid ones (`Spooler\u{200b}X`, a tab/control
            // that stripped out, a 300-char name truncated to a
            // different 255-char service). sc.exe pads with ASCII
            // spaces only, so only those are trimmed.
            let raw_name = name.trim_matches(' ');
            if validate_for_backend(Backend::WindowsScm, raw_name).is_ok() {
                // SCM names are case-insensitive: `Spooler` and
                // `SPOOLER` are one service, so a case-variant
                // duplicate poisons like an exact duplicate.
                let folded = raw_name.to_ascii_lowercase();
                if !seen.insert(folded.clone()) {
                    poisoned.insert(folded.clone());
                }
                current_folded = Some(folded.clone());
                current_live = !poisoned.contains(&folded) && out.len() < 8192;
                if current_live {
                    out.push(Service::new(raw_name, Backend::WindowsScm));
                }
            } else {
                // Refused whole — but a laundered duplicate of an
                // accepted service is still contradictory
                // evidence for that identity, so it poisons it
                // rather than leaving the clean block standing.
                let candidate = bundle::sanitize_text(raw_name, 255);
                if validate_for_backend(Backend::WindowsScm, &candidate).is_ok()
                    && seen.contains(&candidate.to_ascii_lowercase())
                {
                    poisoned.insert(candidate.to_ascii_lowercase());
                }
                current_folded = None;
                current_live = false;
            }
        } else if !current_live {
            continue;
        } else if let Some(display) = line.strip_prefix("DISPLAY_NAME:") {
            if seen_display {
                // Duplicate evidence poisons the block (as in
                // every other parser): first-wins let a clean
                // display/state hide a contradicting second one.
                if let Some(folded) = &current_folded {
                    poisoned.insert(folded.clone());
                }
                current_live = false;
                continue;
            }
            seen_display = true;
            if let Some(svc) = out.last_mut() {
                let display = redact_free_capped(display.trim_matches(' '), 300);
                if display.trim().is_empty() {
                    // Blank/format-only display name: fall back
                    // to the service id, never an empty name an
                    // empty lookup could match.
                    svc.name = svc.id.clone();
                } else {
                    svc.name = display.clone();
                    svc.description = display;
                }
            }
        } else if line
            .strip_prefix("STATE")
            .is_some_and(|rest| rest.trim_start_matches(' ').starts_with(':'))
        {
            if seen_state {
                if let Some(folded) = &current_folded {
                    poisoned.insert(folded.clone());
                }
                current_live = false;
                continue;
            }
            seen_state = true;
            if let Some(svc) = out.last_mut() {
                // `STATE : 4  RUNNING`: canonical code first, and
                // the label must agree with it. `4 STOPPED`, a
                // lookalike key, or `04`/`+4` is Unknown, never a
                // verdict guessed from one half. Trailing text
                // after a matching label (e.g. `(not RUNNING)`)
                // does not change the agreed verdict.
                // Exactly one colon: `STATE ::: 4 RUNNING` is
                // garbled, not a verdict.
                let rest = line["STATE".len()..].trim_start_matches(' ');
                let rest = rest.strip_prefix(':').unwrap_or(rest);
                let mut words = rest.split(' ').filter(|w| !w.is_empty());
                let code = words
                    .next()
                    .and_then(parse_canonical_u64)
                    .and_then(|c| u32::try_from(c).ok())
                    .filter(|c| (1..=7).contains(c));
                let label_ok = match (code, words.next()) {
                    (Some(c), Some(label)) => {
                        label == winmac::sc_state_name(c).to_ascii_uppercase()
                    }
                    (Some(_), None) => true,
                    _ => false,
                };
                svc.state = match code.filter(|_| label_ok) {
                    Some(c) => winmac::sc_state_from_code(c),
                    None => ServiceState::Unknown,
                };
                svc.active_state = match code.filter(|_| label_ok) {
                    Some(c) => winmac::sc_state_name(c).into(),
                    None => "unknown".into(),
                };
            }
        }
    }
    out.retain(|svc| !poisoned.contains(&svc.id.to_ascii_lowercase()));
    out
}

/// One `PID Status Label` row (shared by `launchctl list` and the
/// `services = { ... }` block of `launchctl print <domain>`).
/// Canonical columns only: garbage/`+123`/`0123` PID or status is
/// Unknown evidence, never a clean Stopped verdict. PID 0 is not a
/// process; `0` is launchctl's other not-running spelling.
fn launchd_row(pid: &str, status: &str, label: &str, domain: Option<LaunchdDomain>) -> Service {
    let canonical_status = |s: &str| -> Option<i64> {
        let digits = s.strip_prefix('-').unwrap_or(s);
        if digits.is_empty()
            || !digits.bytes().all(|b| b.is_ascii_digit())
            || (digits.len() > 1 && digits.starts_with('0'))
            || s == "-0"
        {
            return None;
        }
        s.parse().ok()
    };
    let mut svc = Service::new(label, Backend::Launchd);
    svc.launchd_domain = domain;
    svc.main_pid = if pid == "-" {
        None
    } else {
        parse_canonical_u64(pid)
            .and_then(|p| u32::try_from(p).ok())
            .filter(|p| *p != 0 && *p <= i32::MAX as u32)
    };
    let pid_ok = pid == "-" || pid == "0" || svc.main_pid.is_some();
    svc.state = match (pid_ok, canonical_status(status)) {
        (true, Some(_)) if svc.main_pid.is_some() => ServiceState::Running,
        (true, Some(s)) if s != 0 => {
            // launchctl Status is the last exit status: a crashed
            // or signalled job is Failed, not merely Stopped, or
            // health reports no failures for it.
            ServiceState::Failed
        }
        (true, Some(_)) => ServiceState::Stopped,
        _ => ServiceState::Unknown,
    };
    svc
}

/// Parse `launchctl list` output: `PID  Status  Label` (PID is `-`
/// when the job is not running). The header row is skipped. The
/// domain is *not* recorded by this listing, so rows carry
/// `launchd_domain: None` and are display-only; discovery uses
/// [`parse_launchctl_domain`] so control can name the exact domain.
pub fn parse_launchctl_list(text: &str) -> Vec<Service> {
    let mut out: Vec<Service> = Vec::new();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut poisoned: std::collections::HashSet<String> = std::collections::HashSet::new();
    // launchctl is tab-separated LF with an exact header row;
    // space/NBSP/CRLF repair minted Running, and a duplicate
    // row poisons instead of first-wins.
    for line in text.split('\n').take(8192) {
        if line == "PID\tStatus\tLabel" {
            continue;
        }
        if line.contains('\r') {
            // A CRLF duplicate row is contradictory evidence
            // for its label, not ignorable noise (the domain
            // parser refuses CR outright).
            if let Some(label) = line.split('\t').nth(2) {
                let label = label.trim_end_matches('\r');
                if validate_for_backend(Backend::Launchd, label).is_ok() {
                    poisoned.insert(label.to_string());
                }
            }
            continue;
        }
        let mut it = line.split('\t');
        let (Some(pid), Some(status), Some(label)) = (it.next(), it.next(), it.next()) else {
            continue;
        };
        // Launchd grammar, not the generic id check: a
        // `:`/`@`/`\\` label listed here is one the gate then
        // refuses, and splicing it into a domain target is how
        // a label escapes its domain.
        if validate_for_backend(Backend::Launchd, label).is_err() {
            continue;
        }
        if !seen.insert(label.into()) {
            poisoned.insert(label.into());
            continue;
        }
        let mut svc = launchd_row(pid, status, label, None);
        if it.next().is_some() {
            // A fourth column is garbled evidence, not a verdict.
            svc.state = ServiceState::Unknown;
        }
        out.push(svc);
    }
    out.retain(|svc| !poisoned.contains(&svc.id));
    out
}

/// Parse `launchctl print <domain>` output, tagging every job with
/// `domain`. Returns `None` when the header does not name exactly
/// this domain or there is no `services = { ... }` block — a
/// listing for some other domain must never be relabelled as this
/// one. Duplicate labels inside the domain poison the label.
pub fn parse_launchctl_domain(text: &str, domain: LaunchdDomain) -> Option<Vec<Service>> {
    let mut lines = text.split('\n').take(16384);
    // Header: `system = {` / `gui/501 = {` at column zero.
    let header = lines.next()?;
    if header != format!("{} = {{", domain.target_prefix()) {
        return None;
    }
    // Exact launchctl shape only: tab indentation, one top-level
    // `\tservices = {` block, `\t\tPID\tStatus\tLabel` rows,
    // `\t}` close, and the header's own closing brace. The old
    // trim-and-split-whitespace grammar accepted a nested fake
    // block before the real one, ignored a contradictory second
    // block, minted Running from NBSP-separated rows, and skipped
    // CR rows without poisoning the clean duplicate.
    if text.split('\n').count() > 16_385 {
        return None;
    }
    let mut out: Vec<Service> = Vec::new();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut poisoned: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut in_services = false;
    let mut saw_services = false;
    let mut closed_services = false;
    let mut closed_header = false;
    for line in lines {
        if line.contains('\r') {
            return None;
        }
        if closed_header {
            // Only the trailing newline may follow the header.
            if !line.is_empty() {
                return None;
            }
            continue;
        }
        if !in_services {
            if line == "\tservices = {" {
                if saw_services {
                    return None; // second services block
                }
                in_services = true;
                saw_services = true;
            } else if line == "}" {
                if !saw_services {
                    return None;
                }
                closed_header = true;
            }
            // Other header fields (type = ..., nested dicts) are
            // not service evidence; a nested `\t\tservices = {`
            // never matches the exact top-level spelling above.
            continue;
        }
        if line == "\t}" {
            in_services = false;
            closed_services = true;
            continue;
        }
        let Some(row) = line.strip_prefix("\t\t") else {
            return None;
        };
        let mut it = row.split('\t');
        let (Some(pid), Some(status), Some(label), None) =
            (it.next(), it.next(), it.next(), it.next())
        else {
            return None;
        };
        if validate_for_backend(Backend::Launchd, label).is_err() {
            return None;
        }
        if !seen.insert(label.into()) {
            poisoned.insert(label.into());
            continue;
        }
        if out.len() >= 8192 {
            // Overflow is fail-closed (None -> discovery marks
            // the domain partial), never a silently cut listing
            // presented as complete.
            return None;
        }
        out.push(launchd_row(pid, status, label, Some(domain)));
    }
    // Truncated output (unclosed services block or header) is
    // not a complete listing.
    if !saw_services || !closed_services || !closed_header {
        return None;
    }
    out.retain(|svc| !poisoned.contains(&svc.id));
    Some(out)
}

// ---------- search / filter / sort ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StateFilter {
    All,
    Running,
    Stopped,
    Failed,
    Enabled,
    Disabled,
}

impl StateFilter {
    pub const ALL: [StateFilter; 6] = [
        StateFilter::All,
        StateFilter::Running,
        StateFilter::Stopped,
        StateFilter::Failed,
        StateFilter::Enabled,
        StateFilter::Disabled,
    ];
    pub fn label(self) -> &'static str {
        match self {
            StateFilter::All => "All",
            StateFilter::Running => "Running",
            StateFilter::Stopped => "Stopped",
            StateFilter::Failed => "Failed",
            StateFilter::Enabled => "Enabled",
            StateFilter::Disabled => "Disabled",
        }
    }
    pub fn matches(self, svc: &Service) -> bool {
        match self {
            StateFilter::All => true,
            StateFilter::Running => svc.state.is_running(),
            StateFilter::Stopped => {
                matches!(svc.state, ServiceState::Stopped | ServiceState::Exited)
            }
            StateFilter::Failed => svc.state == ServiceState::Failed,
            StateFilter::Enabled => svc.startup.is_enabled(),
            StateFilter::Disabled => {
                matches!(svc.startup, Startup::Disabled | Startup::Masked)
            }
        }
    }
}

pub fn filter_services<'a>(
    services: &'a [Service],
    query: &str,
    filter: StateFilter,
) -> Vec<&'a Service> {
    // ASCII case-insensitive substring search (KMP): the old
    // windows() scan was O(field x query) on hostile fields,
    // and lowercasing every field per keystroke is worse.
    // The failure table is built once for the whole list.
    let q = query.trim();
    let needle: Vec<u8> = q.bytes().map(|b| b.to_ascii_lowercase()).collect();
    let mut pi = vec![0usize; needle.len()];
    let mut k = 0usize;
    for i in 1..needle.len() {
        while k > 0 && needle[i] != needle[k] {
            k = pi[k - 1];
        }
        if needle[i] == needle[k] {
            k += 1;
        }
        pi[i] = k;
    }
    let contains_ci = |haystack: &str| -> bool {
        if needle.is_empty() {
            return true;
        }
        let h = haystack.as_bytes();
        if h.len() < needle.len() {
            return false;
        }
        let mut matched = 0usize;
        for &b in h {
            let b = b.to_ascii_lowercase();
            while matched > 0 && b != needle[matched] {
                matched = pi[matched - 1];
            }
            if b == needle[matched] {
                matched += 1;
                if matched == needle.len() {
                    return true;
                }
            }
        }
        false
    };
    // Match the full query, never a truncated prefix: a query
    // longer than 256 chars previously matched on its first 256
    // chars alone, so `aaaa...b` matched a field of pure `a`s.
    services
        .iter()
        .filter(|s| filter.matches(s))
        .filter(|s| {
            q.is_empty()
                || contains_ci(&s.id)
                || contains_ci(&s.name)
                || contains_ci(&s.description)
        })
        .collect()
}

/// Running first, then failed, then the rest; alphabetical inside.
pub fn sort_services(services: &mut [Service]) {
    fn rank(s: &Service) -> u8 {
        match s.state {
            ServiceState::Running | ServiceState::Starting => 0,
            ServiceState::Failed => 1,
            ServiceState::Paused => 2,
            ServiceState::Exited => 3,
            ServiceState::Stopped => 4,
            _ => 5,
        }
    }
    // Cached key: identity_key() allocates, and building it
    // twice per comparison made sorting a large list allocate
    // O(n log n) strings.
    services.sort_by_cached_key(|s| (rank(s), s.identity_key()));
}

// ---------- control actions ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Start,
    Stop,
    Restart,
    Pause,
    Resume,
    Enable,
    Disable,
}

impl Action {
    pub const ALL: [Action; 7] = [
        Action::Start,
        Action::Stop,
        Action::Restart,
        Action::Pause,
        Action::Resume,
        Action::Enable,
        Action::Disable,
    ];
    pub fn label(self) -> &'static str {
        match self {
            Action::Start => "Start",
            Action::Stop => "Stop",
            Action::Restart => "Restart",
            Action::Pause => "Pause",
            Action::Resume => "Resume",
            Action::Enable => "Enable",
            Action::Disable => "Disable",
        }
    }
    pub fn verb(self) -> &'static str {
        match self {
            Action::Start => "start",
            Action::Stop => "stop",
            Action::Restart => "restart",
            Action::Pause => "pause",
            Action::Resume => "resume",
            Action::Enable => "enable",
            Action::Disable => "disable",
        }
    }
    /// The action that undoes this one, for audit/undo notes.
    /// Restart has no true inverse; it is its own note.
    pub fn inverse(self) -> Option<Action> {
        match self {
            Action::Start => Some(Action::Stop),
            Action::Stop => Some(Action::Start),
            Action::Pause => Some(Action::Resume),
            Action::Resume => Some(Action::Pause),
            Action::Enable => Some(Action::Disable),
            Action::Disable => Some(Action::Enable),
            Action::Restart => None,
        }
    }
    pub fn undo_note(self, id: &str) -> String {
        // Dialog/audit text: a hostile id must not inject
        // controls or a credential shape into either.
        let id = &display_id(id);
        match self.inverse() {
            Some(inv) => format!("Undo: {} {id}", inv.verb()),
            None => format!("No direct undo for restart; {id} keeps running with fresh state"),
        }
    }
    pub fn consequence(self, id: &str) -> String {
        let id = &display_id(id);
        let id = id.as_str();
        match self {
            Action::Start => format!("{id} will start now. It will not be enabled at boot unless you also enable it."),
            Action::Stop => format!("{id} will stop now. Anything depending on it may fail until it is started again."),
            Action::Restart => format!("{id} will stop and start again. Active connections to it will drop."),
            Action::Pause => format!("{id} will be frozen in place (paused). It stays loaded but does no work until resumed."),
            Action::Resume => format!("{id} will resume from its paused state and continue where it left off."),
            Action::Enable => format!("{id} will start automatically at boot. It is not started right now."),
            Action::Disable => format!("{id} will no longer start at boot. A running instance keeps running until stopped."),
        }
    }
    /// Whether the action makes sense for this service right now,
    /// with the reason when it does not.
    pub fn availability(self, svc: &Service) -> Result<(), String> {
        // Runtime actions mirror lifecycle::transition: unknown or
        // transitional state, and masked units, are never "ready".
        // (Previously Start/Stop/Restart on Unknown, Restart on a
        // masked unit, and Disable on a masked unit all read Ok.)
        if svc.load_state == "demo" {
            return Err(format!(
                "{} is demo data, not a real service; control is refused",
                display_id(&svc.id)
            ));
        }
        let masked = svc.startup == Startup::Masked
            || (svc.backend == Backend::Systemd && svc.load_state == "masked");
        // Alias/merged/not-found/error rows name another (or no)
        // unit: acting on the row would hit the canonical unit
        // or nothing, never what the row displays.
        if svc.backend == Backend::Systemd
            && matches!(
                svc.load_state.as_str(),
                "alias" | "merged" | "not-found" | "error" | "bad-setting" | "stub"
            )
        {
            return Err(format!(
                "{} is a {} unit row, not a controllable service; refresh",
                display_id(&svc.id),
                redact_free_capped(&svc.load_state, 64)
            ));
        }
        if svc.backend == Backend::SysVInit
            && matches!(
                self,
                Action::Enable | Action::Disable | Action::Pause | Action::Resume
            )
        {
            // Before the state/startup arms: SysV rows always
            // carry Unknown state/startup, so the generic arms
            // answered "refresh" for verbs no refresh can enable.
            return Err(
                "Enable/disable/pause/resume for SysV init scripts is not supported here".into(),
            );
        }
        if svc.backend == Backend::Launchd && svc.launchd_domain.is_none() {
            // Domain erasure guard: without the domain, control
            // would have to guess system/<label> vs gui/<uid>/<label>
            // and could hit a same-label job in the other domain.
            return Err(format!(
                "{}: launchd domain unknown; refresh before controlling it",
                display_id(&svc.id)
            ));
        }
        match self {
            Action::Start if masked => Err(format!(
                "{} is masked; unmask it before starting",
                display_id(&svc.id)
            )),
            Action::Start if svc.state.is_running() => {
                Err(format!("{} is already running", display_id(&svc.id)))
            }
            Action::Start if svc.state == ServiceState::Paused => Err(format!(
                "{} is paused; resume it instead of starting",
                display_id(&svc.id)
            )),
            Action::Start
                if !matches!(
                    svc.state,
                    ServiceState::Stopped | ServiceState::Failed | ServiceState::Exited
                ) =>
            {
                Err(format!(
                    "{} is {}; refresh before starting",
                    display_id(&svc.id),
                    svc.state.label().to_ascii_lowercase()
                ))
            }
            Action::Stop
                if !matches!(svc.state, ServiceState::Running | ServiceState::Paused)
                    // Stopping a failed unit clears its failed
                    // state under systemd; a failed launchd/SCM
                    // job is not running and kill/stop only errors.
                    && !(svc.state == ServiceState::Failed && svc.backend == Backend::Systemd) =>
            {
                Err(format!("{} is not running", display_id(&svc.id)))
            }
            Action::Restart if masked => Err(format!(
                "{} is masked; unmask it before restarting",
                display_id(&svc.id)
            )),
            Action::Restart
                if matches!(
                    svc.state,
                    ServiceState::Unknown | ServiceState::Starting | ServiceState::Stopping
                ) =>
            {
                Err(format!(
                    "{} is {}; refresh before restarting",
                    display_id(&svc.id),
                    svc.state.label().to_ascii_lowercase()
                ))
            }
            Action::Pause if svc.state != ServiceState::Running => Err(format!(
                "{} is not running, so it cannot be paused",
                display_id(&svc.id)
            )),
            Action::Resume if svc.state != ServiceState::Paused => {
                Err(format!("{} is not paused", display_id(&svc.id)))
            }
            Action::Enable if svc.startup.is_enabled() => {
                Err(format!("{} is already enabled", display_id(&svc.id)))
            }
            Action::Enable if svc.startup == Startup::Static => Err(format!(
                "{} is static (no install section); it starts only as a dependency",
                display_id(&svc.id)
            )),
            Action::Enable if masked => Err(format!(
                "{} is masked; unmask it before enabling",
                display_id(&svc.id)
            )),
            // Launchd rows never carry a startup verdict in
            // this crate (launchctl print has none to parse),
            // so Unknown is their normal state and refusing it
            // made enable/disable unreachable; launchctl
            // enable/disable set the override either way.
            Action::Enable
                if svc.startup == Startup::Unknown && svc.backend != Backend::Launchd =>
            {
                Err(format!(
                    "{} startup state is unknown; refresh before enabling",
                    display_id(&svc.id)
                ))
            }
            Action::Disable if svc.startup == Startup::Disabled => {
                Err(format!("{} is already disabled", display_id(&svc.id)))
            }
            Action::Disable if svc.startup == Startup::Static => Err(format!(
                "{} is static; there is nothing to disable",
                display_id(&svc.id)
            )),
            Action::Disable if masked => Err(format!(
                "{} is masked; there is nothing to disable",
                display_id(&svc.id)
            )),
            Action::Disable
                if svc.startup == Startup::Unknown && svc.backend != Backend::Launchd =>
            {
                Err(format!(
                    "{} startup state is unknown; refresh before disabling",
                    display_id(&svc.id)
                ))
            }
            _ => Ok(()),
        }
    }
    /// The exact command that would run, for confirmation dialogs and
    /// audit logs. Display only; execution uses an argument vector.
    /// For launchd this renders a `<domain>/<label>` placeholder:
    /// use [`Action::command_preview_for`] for the exact target.
    pub fn command_preview(self, backend: Backend, id: &str) -> String {
        self.command_preview_in_domain(backend, None, id)
    }

    /// Domain-exact preview for a discovered service.
    pub fn command_preview_for(self, svc: &Service) -> String {
        self.command_preview_in_domain(svc.backend, svc.launchd_domain, &svc.id)
    }

    pub fn command_preview_in_domain(
        self,
        backend: Backend,
        domain: Option<LaunchdDomain>,
        id: &str,
    ) -> String {
        // Display/audit text: a hostile id must not inject
        // newlines/escapes or a credential shape into dialogs
        // or logs.
        let id = &display_id(id);
        let id = id.as_str();
        match backend {
            Backend::Systemd => match self {
                // No systemctl pause verb: freeze/thaw the unit's
                // processes with signals, which is what run_action does.
                Action::Pause => format!("systemctl kill --signal=SIGSTOP {id}"),
                Action::Resume => format!("systemctl kill --signal=SIGCONT {id}"),
                _ => format!("systemctl {} {id}", self.verb()),
            },
            Backend::SysVInit => match self {
                // Unsupported verbs must not preview as real
                // commands: `service <id> enable` would hand a
                // script-defined verb to the init script.
                Action::Enable | Action::Disable | Action::Pause | Action::Resume => {
                    format!("{} {id}: not supported for SysV init scripts", self.verb())
                }
                _ => format!("service {id} {}", self.verb()),
            },
            Backend::WindowsScm => match self {
                Action::Enable => format!("sc.exe config {id} start= auto"),
                Action::Disable => format!("sc.exe config {id} start= disabled"),
                // Execution is SCM FFI; preview the operation
                // that will actually happen. `sc.exe` has no
                // `resume` verb (it is `continue`) and no
                // restart verb at all (stop, then start) — the
                // confirmation fingerprint must bind the truth.
                Action::Resume => format!("sc.exe continue {id}"),
                Action::Restart => format!("SCM stop+start {id}"),
                _ => format!("sc.exe {} {id}", self.verb()),
            },
            Backend::Launchd => {
                let target = match domain {
                    Some(d) => d.target(id),
                    None => format!("<domain>/{id}"),
                };
                match self {
                    Action::Start => format!("launchctl kickstart {target}"),
                    Action::Restart => format!("launchctl kickstart -k {target}"),
                    Action::Stop => format!("launchctl kill SIGTERM {target}"),
                    Action::Pause => format!("launchctl kill SIGSTOP {target}"),
                    Action::Resume => format!("launchctl kill SIGCONT {target}"),
                    Action::Enable => format!("launchctl enable {target}"),
                    Action::Disable => format!("launchctl disable {target}"),
                }
            }
        }
    }
}

/// Id as shown in dialogs/previews/errors: capped, control/
/// format-stripped and credential-redacted.
fn display_id(id: &str) -> String {
    redact_free_capped(id, 255)
}

/// Reject anything that could be read as a flag or a path. Unit names
/// allow letters, digits and `_.@:\-`; a leading `-` is refused so a
/// crafted id can never become a `systemctl` option.
pub fn validate_service_id(id: &str) -> Result<(), String> {
    if id.is_empty() || id.len() > 255 {
        return Err("service id is empty or too long".into());
    }
    if id.starts_with('-') || id.contains("..") || id.contains('/') {
        return Err(format!(
            "refusing suspicious service id {:?}",
            display_id(id)
        ));
    }
    // `.service`, `:`, `a@b@c.service`, trailing punctuation: not
    // plausible unit/service names, and splicing them into paths
    // or unit text is how traversal/injection starts.
    let first_ok = id
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
    let last_ok = id
        .chars()
        .last()
        .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
    if !first_ok || !last_ok || id.matches('@').count() > 1 || id.contains(".@") {
        return Err(format!(
            "refusing suspicious service id {:?}",
            display_id(id)
        ));
    }
    if !id
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '@' | ':' | '\\' | '-'))
    {
        return Err(format!(
            "service id {:?} contains unsupported characters",
            display_id(id)
        ));
    }
    Ok(())
}

/// Backend grammar on top of the generic id check. Systemd
/// control must name a `.service` unit exactly: a hostile or
/// garbled listing row for `poweroff.target`/`home.mount`/
/// `system.slice` must never become a startable "service", and a
/// suffixless name must not silently alias `name.service`.
/// Bare templates (`foo@.service`) are not runnable instances.
pub fn validate_for_backend(backend: Backend, id: &str) -> Result<(), String> {
    if backend == Backend::WindowsScm {
        // Named instances (`MSSQL$SQLEXPRESS`) are real SCM
        // names; `$` is the one extra character allowed, and
        // path/flag shapes still refuse whole.
        let ok = !id.is_empty()
            && id.len() <= 255
            && !id.starts_with('-')
            && !id.contains("..")
            && id
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
            && id
                .chars()
                .last()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
            && id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '$' | '-'));
        return if ok {
            Ok(())
        } else {
            Err(format!(
                "refusing suspicious service id {:?}",
                display_id(id)
            ))
        };
    }
    validate_service_id(id)?;
    match backend {
        Backend::Systemd => {
            if !id.ends_with(".service")
                || id.ends_with("@.service")
                || id.contains(':')
                || id.contains('\\')
            {
                return Err(format!(
                    "refusing non-service systemd unit {:?}: only *.service units are controllable",
                    display_id(id)
                ));
            }
        }
        Backend::SysVInit => {
            if id.contains(['.', '@', ':', '\\']) {
                return Err(format!(
                    "refusing suspicious SysV service name {:?}",
                    display_id(id)
                ));
            }
        }
        Backend::WindowsScm => {}
        Backend::Launchd => {
            // Labels are reverse-DNS-ish; `:`/`\\`/`@` have no
            // place in one and splicing them into a domain target
            // is how a label escapes its domain.
            if id.contains([':', '\\', '@']) {
                return Err(format!(
                    "refusing suspicious launchd label {:?}",
                    display_id(id)
                ));
            }
        }
    }
    Ok(())
}

/// Map a failed control command to an honest, actionable message.
/// Privilege failures are named as such; nothing is retried with sudo.
pub fn describe_action_error(action: Action, id: &str, stderr: &str) -> String {
    // Backend stderr is untrusted: strip escapes/controls, cap,
    // and redact secret-looking key=value / key: value patterns
    // (password=..., token: ...) before it reaches a terminal,
    // dialog, or audit log.
    // Redact over a scan window past the cap, then cap:
    // capping first leaked the prefix of secrets whose shape
    // completed past the cut (JWT/userinfo/Digest).
    let id = &display_id(id);
    let cleaned = redact_exec_capped(stderr.trim(), 512);
    let s = cleaned.as_str();
    let lower = s.to_ascii_lowercase();
    if lower.contains("interactive authentication required")
        || lower.contains("access denied")
        || lower.contains("permission denied")
        || lower.contains("authentication is required")
        || lower.contains("not authorized")
    {
        return format!(
            "Could not {} {id}: this needs administrator privileges. \
             Run Crabby Services as root, or approve the system authentication prompt if one appears. ({s})",
            action.verb()
        );
    }
    if lower.contains("not found") || lower.contains("no such") {
        return format!("Could not {} {id}: unit not found. ({s})", action.verb());
    }
    if lower.contains("masked") {
        return format!(
            "Could not {} {id}: the unit is masked. ({s})",
            action.verb()
        );
    }
    if s.is_empty() {
        format!(
            "Could not {} {id}: the service manager reported a failure with no detail",
            action.verb()
        )
    } else {
        format!("Could not {} {id}: {s}", action.verb())
    }
}

/// Detail-lookup failure wording. Routing it through
/// [`describe_action_error`] with `Action::Start` told the user
/// "Could not start …" for a read-only detail fetch.
pub fn describe_detail_error(id: &str, stderr: &str) -> String {
    let id = &display_id(id);
    let cleaned = redact_exec_capped(stderr.trim(), 512);
    if cleaned.is_empty() {
        format!(
            "Could not load detail for {id}: the service manager reported a failure with no detail"
        )
    } else {
        format!("Could not load detail for {id}: {cleaned}")
    }
}

/// Execute a control action on the native backend. Linux/systemd and
/// SysV are real; Windows goes through the SCM FFI and macOS through
/// `launchctl` (both unverified on hardware yet, errors verbatim).
pub fn run_action(backend: Backend, action: Action, id: &str) -> Result<String, String> {
    run_action_target(backend, None, action, id)
}

/// Like [`run_action`], with the launchd domain the job was
/// discovered in. Launchd control without a domain is refused:
/// guessing `system/<label>` (or falling through to
/// `gui/<uid>/<label>` on failure) can act on a same-label job in
/// the other domain.
pub fn run_action_target(
    backend: Backend,
    domain: Option<LaunchdDomain>,
    action: Action,
    id: &str,
) -> Result<String, String> {
    validate_for_backend(backend, id)?;
    if backend == Backend::SysVInit
        && matches!(
            action,
            Action::Enable | Action::Disable | Action::Pause | Action::Resume
        )
    {
        // Availability already refuses these, but a direct caller
        // must not reach `service <id> enable|pause|...`: that
        // hands a script-defined verb to the init script.
        return Err(format!(
            "{} is not supported for SysV init scripts; no change was made to {id}",
            action.label()
        ));
    }
    if backend == Backend::Launchd && domain.is_none() {
        return Err(format!(
            "refusing to {} {id}: launchd domain unknown (system vs gui); \
             rediscover the job so its domain is known",
            action.verb()
        ));
    }
    if backend != Backend::Launchd && domain.is_some() {
        return Err(format!(
            "launchd domain supplied for the {} backend; no change was made to {id}",
            backend.label()
        ));
    }
    #[cfg(target_os = "linux")]
    {
        let _ = domain;
        let (program, args): (&str, Vec<&str>) = match backend {
            Backend::Systemd => match action {
                Action::Pause => ("systemctl", vec!["kill", "--signal=SIGSTOP", id]),
                Action::Resume => ("systemctl", vec!["kill", "--signal=SIGCONT", id]),
                _ => ("systemctl", vec![action.verb(), id]),
            },
            Backend::SysVInit => ("service", vec![id, action.verb()]),
            other => {
                return Err(format!(
                    "{} control is not wired up in this build yet",
                    other.label()
                ))
            }
        };
        let output = run_bounded_cmd(
            program,
            &args,
            std::time::Duration::from_secs(60),
            1024 * 1024,
        )
        .map_err(|e| format!("could not run {program}: {e}"))?;
        if output.timed_out {
            return Err(format!("{program} timed out after 60s"));
        }
        if output.clean_success() {
            Ok(format!("{}: {} done", id, action.verb()))
        } else if output.status.success() && !output.truncated {
            Err(format!(
                "{} {}: exited 0 but wrote to stderr: {}",
                display_id(id),
                action.verb(),
                redact_exec_capped(&String::from_utf8_lossy(&output.stderr), 512)
            ))
        } else if output.status.success() {
            Err(format!(
                "{} {}: output exceeded the capture cap; refusing to report success",
                display_id(id),
                action.verb()
            ))
        } else {
            Err(describe_action_error(
                action,
                id,
                &String::from_utf8_lossy(&output.stderr),
            ))
        }
    }
    #[cfg(windows)]
    {
        let _ = domain;
        if backend != Backend::WindowsScm {
            return Err(format!(
                "{} control is not available on Windows; no change was made to {id}",
                backend.label()
            ));
        }
        winmac::run_action_scm(action, id)
    }
    #[cfg(target_os = "macos")]
    {
        if backend != Backend::Launchd {
            return Err(format!(
                "{} control is not available on macOS; no change was made to {id}",
                backend.label()
            ));
        }
        winmac::run_action_launchd(action, domain.expect("checked above"), id)
    }
    #[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
    {
        let _ = (action, domain);
        Err(format!(
            "{} control is not wired up on this platform; no change was made to {id}",
            backend.label()
        ))
    }
}

/// Clearly-labelled demo services for screenshots and layout QA.
/// These are NOT real system state: ids carry a `demo-` prefix, the
/// UI subtitle says demo data, and control actions on them are
/// refused by the GUI before the confirmation gate.
pub fn demo_services() -> Vec<Service> {
    let rows: [(&str, &str, ServiceState, Startup, Option<u32>); 10] = [
        (
            "demo-network",
            "Network Manager (demo)",
            ServiceState::Running,
            Startup::Enabled,
            Some(812),
        ),
        (
            "demo-ssh",
            "OpenSSH server (demo)",
            ServiceState::Running,
            Startup::Enabled,
            Some(1044),
        ),
        (
            "demo-database",
            "Database engine (demo)",
            ServiceState::Running,
            Startup::Enabled,
            Some(2210),
        ),
        (
            "demo-web",
            "Web server (demo)",
            ServiceState::Paused,
            Startup::Enabled,
            Some(3315),
        ),
        (
            "demo-backup",
            "Nightly backup (demo)",
            ServiceState::Stopped,
            Startup::Enabled,
            None,
        ),
        (
            "demo-print",
            "Print spooler (demo)",
            ServiceState::Stopped,
            Startup::Disabled,
            None,
        ),
        (
            "demo-update",
            "Update checker (demo)",
            ServiceState::Failed,
            Startup::Enabled,
            None,
        ),
        (
            "demo-bluetooth",
            "Bluetooth (demo)",
            ServiceState::Running,
            Startup::Enabled,
            Some(640),
        ),
        (
            "demo-firewall-sync",
            "Firewall sync (demo)",
            ServiceState::Exited,
            Startup::Static,
            None,
        ),
        (
            "demo-telemetry-off",
            "Telemetry agent (demo, masked)",
            ServiceState::Stopped,
            Startup::Masked,
            None,
        ),
    ];
    rows.iter()
        .map(|(name, desc, state, startup, pid)| {
            let mut svc = Service::new(&format!("{name}.service"), Backend::Systemd);
            svc.description = desc.to_string();
            svc.state = *state;
            svc.startup = *startup;
            svc.main_pid = *pid;
            // Provenance marker: demo rows must never be
            // indistinguishable from discovered units (gate/
            // AgentApi refuse load_state == "demo" below).
            svc.load_state = "demo".into();
            svc.active_state = match state {
                ServiceState::Running | ServiceState::Paused | ServiceState::Exited => "active",
                ServiceState::Failed => "failed",
                _ => "inactive",
            }
            .into();
            svc.sub_state = state.label().to_ascii_lowercase();
            svc
        })
        .collect()
}

// ---------- confirmation gate + audit ----------

#[derive(Clone, PartialEq)]
pub struct PendingAction {
    pub backend: Backend,
    /// Launchd domain bound into the confirmation (the exact
    /// target the dialog previewed); `None` for other backends.
    pub launchd_domain: Option<LaunchdDomain>,
    pub action: Action,
    pub service_id: String,
    pub command: String,
    pub consequence: String,
    pub undo_note: String,
    /// Incarnation fingerprint at arm time: state/startup/pid of
    /// the exact service the dialog described. Confirming after
    /// the unit exited and a new incarnation started must not
    /// stop the new one on the old confirmation.
    pub armed_state: ServiceState,
    pub armed_startup: Startup,
    pub armed_main_pid: Option<u32>,
}

impl std::fmt::Debug for PendingAction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingAction")
            .field("backend", &self.backend)
            .field("launchd_domain", &self.launchd_domain)
            .field("action", &self.action)
            .field("service_id", &debug_redacted(&self.service_id, 255))
            .field("command", &debug_redacted(&self.command, 512))
            .field("consequence", &debug_redacted(&self.consequence, 512))
            .field("undo_note", &debug_redacted(&self.undo_note, 512))
            .field("armed_state", &self.armed_state)
            .field("armed_startup", &self.armed_startup)
            .field("armed_main_pid", &self.armed_main_pid)
            .finish()
    }
}

impl PendingAction {
    /// Whether `svc` is still the exact incarnation armed.
    pub fn matches_service(&self, svc: &Service) -> bool {
        self.backend == svc.backend
            && self.launchd_domain == svc.launchd_domain
            && self.service_id == svc.id
            && self.armed_state == svc.state
            && self.armed_startup == svc.startup
            && self.armed_main_pid == svc.main_pid
    }
}

#[derive(Clone, PartialEq)]
pub struct AuditEntry {
    pub seq: u64,
    pub action: Action,
    pub service_id: String,
    pub command: String,
    pub outcome: String,
    pub ok: bool,
    pub undo_note: String,
}

impl std::fmt::Debug for AuditEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditEntry")
            .field("seq", &self.seq)
            .field("action", &self.action)
            .field("service_id", &debug_redacted(&self.service_id, 512))
            .field("command", &debug_redacted(&self.command, 512))
            .field("outcome", &debug_redacted(&self.outcome, 512))
            .field("ok", &self.ok)
            .field("undo_note", &debug_redacted(&self.undo_note, 512))
            .finish()
    }
}

/// Two-step gate shared by the GUI dialog and the agent API: the
/// first request only arms a [`PendingAction`]; execution requires an
/// explicit confirm of that exact pending action. Every executed or
/// refused attempt is audited with its undo note.
/// Not `Clone`: cloning an armed gate let both copies confirm,
/// executing a supposedly single-use confirmation twice.
/// `pending`/`audit` are private with read-only accessors: a
/// public `pending` let callers inject a hand-built action and
/// confirm it without request/availability checks, and a public
/// `audit` let them clear or forge the trail.
#[derive(Default)]
pub struct ConfirmationGate {
    pending: Option<PendingAction>,
    audit: Vec<AuditEntry>,
    audit_dropped: u64,
    next_seq: u64,
}

impl std::fmt::Debug for ConfirmationGate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Audit entries render through their redacting Debug;
        // the trail is shown as a count so a Debug dump of the
        // gate cannot become a second copy of the whole log.
        f.debug_struct("ConfirmationGate")
            .field("pending", &self.pending)
            .field("audit_len", &self.audit.len())
            .field("audit_dropped", &self.audit_dropped)
            .field("next_seq", &self.next_seq)
            .finish()
    }
}

impl ConfirmationGate {
    pub fn new() -> Self {
        Self::default()
    }

    /// The armed action awaiting confirmation, if any.
    pub fn pending(&self) -> Option<&PendingAction> {
        self.pending.as_ref()
    }

    /// The audit trail (oldest first), read-only.
    pub fn audit(&self) -> &[AuditEntry] {
        &self.audit
    }

    /// Arm an action. Returns the pending confirmation to show.
    /// A refused arm (already pending, invalid id, unavailable
    /// action) is audited like every other refusal, so callers
    /// propagating the error with `?` do not drop it from the
    /// trail.
    pub fn request(&mut self, svc: &Service, action: Action) -> Result<PendingAction, String> {
        let result = self.request_inner(svc, action);
        if let Err(e) = &result {
            self.record_refusal(action, &svc.id, e);
        }
        result
    }

    fn request_inner(&mut self, svc: &Service, action: Action) -> Result<PendingAction, String> {
        // Never silently replace an armed confirmation: the dialog
        // on screen describes the old pending action, and confirm
        // must execute exactly what was shown.
        if self.pending.is_some() {
            return Err(
                "another action is already awaiting confirmation; confirm or cancel it first"
                    .into(),
            );
        }
        validate_for_backend(svc.backend, &svc.id)?;
        action.availability(svc)?;
        let pending = PendingAction {
            backend: svc.backend,
            launchd_domain: svc.launchd_domain,
            action,
            service_id: svc.id.clone(),
            command: action.command_preview_for(svc),
            consequence: action.consequence(&svc.id),
            undo_note: action.undo_note(&svc.id),
            armed_state: svc.state,
            armed_startup: svc.startup,
            armed_main_pid: svc.main_pid,
        };
        self.pending = Some(pending.clone());
        Ok(pending)
    }

    /// Cancel the armed action, if any. Audited as its own
    /// outcome (ok, "cancelled: ..."), distinct from a refusal
    /// and from an execution; cancelling nothing records nothing.
    pub fn cancel(&mut self) -> Option<PendingAction> {
        let pending = self.pending.take()?;
        self.next_seq = self.next_seq.saturating_add(1);
        let seq = self.next_seq;
        self.push_audit(AuditEntry {
            seq,
            action: pending.action,
            service_id: pending.service_id.clone(),
            command: pending.command.clone(),
            outcome: "cancelled: armed action not executed".into(),
            ok: true,
            undo_note: pending.undo_note.clone(),
        });
        Some(pending)
    }

    /// Drop the pending action without a cancel audit entry:
    /// internal disarm paths that already record the refusal
    /// explaining why the arm was dropped.
    fn discard_pending(&mut self) {
        self.pending = None;
    }

    /// Audit a successful arm. Distinct from a refusal (ok=true,
    /// "armed: ...") and from an execution: nothing ran yet.
    pub(crate) fn record_arm(&mut self, pending: &PendingAction) {
        self.next_seq = self.next_seq.saturating_add(1);
        let seq = self.next_seq;
        self.push_audit(AuditEntry {
            seq,
            action: pending.action,
            service_id: pending.service_id.clone(),
            command: pending.command.clone(),
            outcome: "armed: confirmation required, not executed".into(),
            ok: true,
            undo_note: pending.undo_note.clone(),
        });
    }

    /// Older audit entries dropped by the retention cap.
    pub fn audit_dropped(&self) -> u64 {
        self.audit_dropped
    }

    fn push_audit(&mut self, mut entry: AuditEntry) {
        // Every field is redacted, not just the outcome: a
        // hostile id like `password=hunter2` was recorded
        // verbatim in service_id and again inside undo_note,
        // readable by any can_read caller.
        entry.service_id = cap_audit_field(&entry.service_id);
        entry.command = cap_audit_field(&entry.command);
        entry.outcome = cap_audit_field(&entry.outcome);
        entry.undo_note = cap_audit_field(&entry.undo_note);
        self.audit.push(entry);
        if self.audit.len() > AUDIT_CAP {
            let excess = self.audit.len() - AUDIT_CAP;
            self.audit.drain(..excess);
            self.audit_dropped += excess as u64;
        }
    }

    /// Audit a control attempt that never executed (permission
    /// denied, or confirmation not given), so the trail covers
    /// refusals as well as executions.
    pub fn record_refusal(&mut self, action: Action, service_id: &str, outcome: &str) {
        // Bound before cloning, but keep the redaction scan
        // window: pre-capping at the field cap cut secrets
        // whose shape completed past it, and the partial
        // prefix then stood in the audit trail. push_audit
        // redacts the window and caps the result.
        let service_id: String = service_id
            .chars()
            .take(AUDIT_FIELD_CAP + REDACT_SCAN_EXTRA)
            .collect();
        let outcome: String = outcome
            .chars()
            .take(AUDIT_FIELD_CAP + REDACT_SCAN_EXTRA)
            .collect();
        self.next_seq = self.next_seq.saturating_add(1);
        let seq = self.next_seq;
        self.push_audit(AuditEntry {
            seq,
            action,
            undo_note: action.undo_note(&service_id),
            service_id,
            command: String::new(),
            outcome,
            ok: false,
        });
    }

    /// Confirm and execute with the supplied runner (real:
    /// [`run_action`]; tests: a fake). Audits either way.
    pub(crate) fn confirm_with<F>(&mut self, runner: F) -> Result<String, String>
    where
        F: FnOnce(Action, &str) -> Result<String, String>,
    {
        let pending = self
            .pending
            .take()
            .ok_or_else(|| "no pending action to confirm".to_string())?;
        let result = runner(pending.action, &pending.service_id);
        self.next_seq = self.next_seq.saturating_add(1);
        let seq = self.next_seq;
        self.push_audit(AuditEntry {
            seq,
            action: pending.action,
            service_id: pending.service_id.clone(),
            command: pending.command.clone(),
            // Bound before cloning, keeping the redaction scan
            // window for push_audit (see record_refusal).
            outcome: match &result {
                Ok(m) => m
                    .chars()
                    .take(AUDIT_FIELD_CAP + REDACT_SCAN_EXTRA)
                    .collect(),
                Err(e) => e
                    .chars()
                    .take(AUDIT_FIELD_CAP + REDACT_SCAN_EXTRA)
                    .collect(),
            },
            ok: result.is_ok(),
            undo_note: pending.undo_note.clone(),
        });
        result
    }

    pub fn confirm(&mut self, backend: Backend) -> Result<String, String> {
        // The backend is part of what was confirmed: executing the
        // previewed command through a different backend would hit
        // a different target than the dialog described.
        if let Some(p) = &self.pending {
            if p.backend != backend {
                let msg = format!(
                    "backend changed since confirmation was armed ({} -> {}); not executed",
                    p.backend.label(),
                    backend.label()
                );
                let (action, id) = (p.action, p.service_id.clone());
                self.pending = None;
                self.record_refusal(action, &id, &msg);
                return Err(msg);
            }
        }
        let domain = self.pending.as_ref().and_then(|p| p.launchd_domain);
        self.confirm_with(|action, id| run_action_target(backend, domain, action, id))
    }

    /// Confirm only if `current` is still the armed incarnation
    /// (same backend/domain/id/state/startup/pid). A refresh that
    /// shows the unit changed state or restarted disarms instead
    /// of executing the stale confirmation against the new
    /// incarnation.
    pub fn confirm_current(
        &mut self,
        backend: Backend,
        current: &Service,
    ) -> Result<String, String> {
        if let Some(p) = &self.pending {
            // Re-validate against the current row, not just the
            // fingerprint: a row that became demo/alias/masked
            // (same state/startup/pid) must not execute on the
            // old confirmation.
            if p.matches_service(current) {
                if let Err(e) = validate_for_backend(current.backend, &current.id)
                    .and_then(|()| p.action.availability(current))
                {
                    let (action, id) = (p.action, p.service_id.clone());
                    self.pending = None;
                    self.record_refusal(action, &id, &e);
                    return Err(e);
                }
            }
            if !p.matches_service(current) {
                let (action, id) = (p.action, p.service_id.clone());
                self.pending = None;
                let msg = format!(
                    "{} changed since confirmation was armed (state/startup/pid); \
                     not executed \u{2014} request the action again",
                    display_id(&id)
                );
                self.record_refusal(action, &id, &msg);
                return Err(msg);
            }
        }
        self.confirm(backend)
    }
}

// ---------- discovery ----------

#[derive(Clone)]
pub struct Discovery {
    /// Unix seconds when this list was captured (0 = unknown).
    pub captured_at: i64,
    pub services: Vec<Service>,
    pub backend: Backend,
    /// Human note about where the list came from (or why it is
    /// empty). A cut/failed sub-listing is marked here with
    /// "partial listing: ..." rather than presented as complete.
    pub source_note: String,
}

impl std::fmt::Debug for Discovery {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Discovery")
            .field("captured_at", &self.captured_at)
            .field("services", &self.services)
            .field("backend", &self.backend)
            .field("source_note", &debug_redacted(&self.source_note, 512))
            .finish()
    }
}

/// List services on this machine. Linux: systemd first, `/etc/init.d`
/// fallback. Windows: SCM enumeration via FFI. macOS: `launchctl list`.
/// A backend failure yields an empty list plus the OS error in
/// `source_note` — never invented services.
pub fn discover() -> Discovery {
    // Stamp before probing: stamping after both systemctl calls
    // understated the snapshot age by their whole duration.
    let captured_at = now_unix_secs();
    #[cfg(target_os = "linux")]
    {
        if let Ok(out) = run_bounded_cmd(
            "systemctl",
            &[
                "list-units",
                "--type=service",
                "--all",
                "--no-pager",
                "--no-legend",
            ],
            std::time::Duration::from_secs(15),
            8 * 1024 * 1024,
        ) {
            if out.success() {
                let (mut services, units_partial) =
                    parse_systemctl_list_units_checked(&String::from_utf8_lossy(&out.stdout));
                let mut partial: Vec<&str> = Vec::new();
                if out.stderr_nonblank() {
                    partial.push("list-units exited 0 but wrote to stderr");
                }
                if units_partial {
                    partial.push("list-units exceeded the 8192-line cap");
                }
                match run_bounded_cmd(
                    "systemctl",
                    &[
                        "list-unit-files",
                        "--type=service",
                        "--no-pager",
                        "--no-legend",
                    ],
                    std::time::Duration::from_secs(15),
                    8 * 1024 * 1024,
                ) {
                    Ok(files) if files.success() => {
                        if files.stderr_nonblank() {
                            partial.push("list-unit-files exited 0 but wrote to stderr");
                        }
                        let (map, files_partial) =
                            parse_unit_files_checked(&String::from_utf8_lossy(&files.stdout));
                        if files_partial {
                            partial.push("list-unit-files exceeded the 8192-entry cap");
                        }
                        merge_unit_files_partial(&mut services, &map, units_partial);
                    }
                    // Failure/timeout/truncation is a partial
                    // listing (startup states and unloaded units
                    // may be missing), never silently complete.
                    _ => partial.push(
                        "list-unit-files failed; startup states and unloaded units may be missing",
                    ),
                }
                sort_services(&mut services);
                let source_note = if partial.is_empty() {
                    "systemd via systemctl".to_string()
                } else {
                    format!(
                        "systemd via systemctl; partial listing: {}",
                        partial.join("; ")
                    )
                };
                return Discovery {
                    captured_at,
                    services,
                    backend: Backend::Systemd,
                    source_note,
                };
            }
        }
        // Offline: unit files on disk + /proc evidence.
        let (offline, note) = unitfiles::discover_offline();
        if !offline.is_empty() {
            return Discovery {
                captured_at,
                services: offline,
                backend: Backend::Systemd,
                source_note: note,
            };
        }
        // Fallback: SysV init scripts. Bounded collect: a huge
        // /etc/init.d must not be read whole into memory, and
        // hitting the bound (or unreadable entries) is a partial
        // listing, said out loud in the note.
        let mut names: Vec<String> = Vec::new();
        let mut initd_partial = false;
        if let Ok(rd) = std::fs::read_dir("/etc/init.d") {
            let mut scanned = 0usize;
            for entry in rd {
                scanned += 1;
                if scanned > 65_536 {
                    initd_partial = true;
                    break;
                }
                match entry {
                    Ok(e) => {
                        // Filter while scanning (junk entries must
                        // not crowd real scripts out of the cap)
                        // and require a regular executable target:
                        // directories, dangling symlinks and
                        // non-executable files are not services.
                        let name = e.file_name().to_string_lossy().into_owned();
                        if name.starts_with('.')
                            || validate_for_backend(Backend::SysVInit, &name).is_err()
                        {
                            continue;
                        }
                        match std::fs::metadata(e.path()) {
                            Ok(md) if md.is_file() => {
                                #[cfg(unix)]
                                {
                                    use std::os::unix::fs::{
                                        MetadataExt as _, PermissionsExt as _,
                                    };
                                    if md.permissions().mode() & 0o111 == 0 {
                                        continue;
                                    }
                                    // A non-root-owned or
                                    // world-writable script is a
                                    // privilege-escalation lure:
                                    // anyone could edit what an
                                    // admin later confirms running
                                    // via `service`. Exclude it and
                                    // say the listing is partial.
                                    if md.uid() != 0 || md.permissions().mode() & 0o002 != 0 {
                                        initd_partial = true;
                                        continue;
                                    }
                                }
                            }
                            Ok(_) => continue,
                            Err(_) => {
                                initd_partial = true;
                                continue;
                            }
                        }
                        if names.len() >= 8192 {
                            initd_partial = true;
                            break;
                        }
                        names.push(name);
                    }
                    Err(_) => initd_partial = true,
                }
            }
        }
        names.sort();
        let (mut services, initd_truncated) = services_from_initd_checked(&names);
        initd_partial |= initd_truncated;
        sort_services(&mut services);
        let mut note = if services.is_empty() {
            "systemctl unavailable and no /etc/init.d scripts found".to_string()
        } else {
            "systemctl unavailable; listing /etc/init.d scripts (state unknown)".to_string()
        };
        if initd_partial {
            note.push_str("; partial listing: /etc/init.d scan was cut or had unreadable entries");
        }
        Discovery {
            captured_at,
            services,
            backend: Backend::SysVInit,
            source_note: note,
        }
    }
    #[cfg(windows)]
    {
        match winmac::discover_scm() {
            Ok(services) => Discovery {
                captured_at,
                services,
                backend: Backend::WindowsScm,
                source_note:
                    "Windows Service Control Manager via advapi32 FFI, Win32 services only (driver services not listed; unverified on hardware)"
                        .into(),
            },
            Err(e) => Discovery {
                captured_at,
                services: Vec::new(),
                backend: Backend::WindowsScm,
                source_note: format!("SCM enumeration failed: {}", redact_free_capped(&e, 512)),
            },
        }
    }
    #[cfg(target_os = "macos")]
    {
        match winmac::discover_launchd() {
            Ok((services, partial)) => Discovery {
                captured_at,
                services,
                backend: Backend::Launchd,
                source_note: match partial {
                    Some(note) => format!(
                        "macOS launchd via launchctl print system + gui (unverified on hardware); {note}"
                    ),
                    None => "macOS launchd via launchctl print system + gui (unverified on hardware)"
                        .into(),
                },
            },
            Err(e) => Discovery {
                captured_at,
                services: Vec::new(),
                backend: Backend::Launchd,
                source_note: format!("launchctl enumeration failed: {}", redact_free_capped(&e, 512)),
            },
        }
    }
    #[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
    {
        let backend = Backend::native();
        Discovery {
            captured_at,
            services: Vec::new(),
            backend,
            source_note: format!(
                "{} enumeration is not wired up on this platform",
                backend.label()
            ),
        }
    }
}

/// A parsed detail is only this service's detail when its Id
/// matches the request exactly and its LoadState is a plausible
/// backend word. Empty/mismatched/garbled detail is an error,
/// never a blank or wrong-unit detail pane.
#[allow(dead_code)] // no detail backend on some platforms
fn checked_service_detail(
    backend: Backend,
    id: &str,
    detail: ServiceDetail,
) -> Result<ServiceDetail, String> {
    // systemd LoadState words, plus the offline unit-file
    // fallback's "unit-file" and the SCM/launchd "loaded".
    const PLAUSIBLE_LOAD_STATES: [&str; 8] = [
        "loaded",
        "stub",
        "not-found",
        "bad-setting",
        "error",
        "merged",
        "masked",
        "unit-file",
    ];
    if detail.id.is_empty() || detail.id != id {
        return Err(format!(
            "detail for {} was not bound to that service (parsed Id {:?}); refusing it",
            display_id(id),
            redact_free_capped(&detail.id, 255)
        ));
    }
    if !PLAUSIBLE_LOAD_STATES.contains(&detail.load_state.as_str()) {
        return Err(format!(
            "detail for {} on the {} backend has no plausible LoadState ({:?}); refusing partial detail",
            display_id(id),
            backend.label(),
            redact_free_capped(&detail.load_state, 64)
        ));
    }
    Ok(detail)
}

/// Detail for one service. Linux/systemd, Windows SCM (FFI) and
/// macOS launchd (`launchctl print`) are real; mismatched backends
/// return an honest error.
pub fn service_detail(backend: Backend, id: &str) -> Result<ServiceDetail, String> {
    // Backend grammar up front: a `.target`/suffixless systemd
    // name, a dotted SysV name, or a colon launchd label is
    // refused before any tool runs, not merely generic-id checked.
    validate_for_backend(backend, id)?;
    if backend == Backend::Launchd {
        // A bare label does not name a job: the same label can
        // exist in system and gui/<uid>, and probing both and
        // returning whichever answered presents the other job's
        // detail. Domain-exact detail is service_detail_for.
        return Err(format!(
            "detail for {id} needs its launchd domain (system vs gui); \
             use the discovered service row, not a bare label"
        ));
    }
    #[cfg(target_os = "linux")]
    {
        if backend != Backend::Systemd {
            return Err(format!(
                "detail view is only available for systemd units, not {}",
                backend.label()
            ));
        }
        let out = run_bounded_cmd(
            "systemctl",
            &["show", id, "--no-pager"],
            std::time::Duration::from_secs(10),
            1024 * 1024,
        )
        .map_err(|e| format!("could not run systemctl: {e}"))?;
        if out.timed_out {
            return Err("systemctl timed out after 10s".into());
        }
        if out.truncated {
            return Err(
                "systemctl show output exceeded the capture cap; refusing partial detail".into(),
            );
        }
        if out.status.success() && out.stderr_nonblank() {
            return Err(format!(
                "Could not load detail for {}: systemctl exited 0 but wrote to stderr: {}",
                display_id(id),
                redact_exec_capped(&String::from_utf8_lossy(&out.stderr), 512)
            ));
        }
        if !out.status.success() {
            if let Some(d) = unitfiles::unit_file_detail(id) {
                return checked_service_detail(backend, id, d);
            }
            return Err(describe_detail_error(
                id,
                &String::from_utf8_lossy(&out.stderr),
            ));
        }
        checked_service_detail(
            backend,
            id,
            parse_systemctl_show(&String::from_utf8_lossy(&out.stdout)),
        )
    }
    #[cfg(windows)]
    {
        if backend != Backend::WindowsScm {
            return Err(format!(
                "detail view is only available for SCM services on Windows, not {}",
                backend.label()
            ));
        }
        checked_service_detail(backend, id, winmac::scm_detail(id)?)
    }
    #[cfg(target_os = "macos")]
    {
        if backend != Backend::Launchd {
            return Err(format!(
                "detail view is only available for launchd jobs on macOS, not {}",
                backend.label()
            ));
        }
        // Launchd bare-label detail is refused above; this arm
        // is unreachable for Launchd and kept for the mismatch
        // message only.
        Err(format!(
            "detail for {id} needs its launchd domain (system vs gui)"
        ))
    }
    #[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
    {
        let _ = backend;
        Err("detail view is not wired up on this platform yet".into())
    }
}

/// Detail for a discovered service, using its exact identity
/// (launchd domain included) instead of a bare id that could
/// resolve to a same-label job in the other domain.
pub fn service_detail_for(svc: &Service) -> Result<ServiceDetail, String> {
    if svc.load_state == "demo" {
        // A demo row's id may collide with a real unit; probing
        // it would present that unit's detail as the demo row's.
        return Err(format!(
            "{} is demo data, not a real service; detail is refused",
            display_id(&svc.id)
        ));
    }
    #[cfg(target_os = "macos")]
    {
        if svc.backend == Backend::Launchd {
            let domain = svc.launchd_domain.ok_or_else(|| {
                format!(
                    "{}: launchd domain unknown; refresh before viewing detail",
                    display_id(&svc.id)
                )
            })?;
            validate_for_backend(svc.backend, &svc.id)?;
            return checked_service_detail(
                svc.backend,
                &svc.id,
                winmac::launchd_detail(domain, &svc.id)?,
            );
        }
    }
    service_detail(svc.backend, &svc.id)
}

/// Effective uid from a `/proc/self/status` `Uid:` line
/// (real, effective, saved, fs). Used for the privilege banner.
pub fn parse_effective_uid(status: &str) -> Option<u32> {
    // Exactly one Uid line, canonical fields: a garbled real uid,
    // `+0`/`00`, or a second (even identical) Uid line is
    // ambiguous privilege evidence, never "elevated".
    let mut found: Option<u32> = None;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            if found.is_some() {
                return None;
            }
            let mut it = rest.split_whitespace();
            let _real = parse_canonical_u64(it.next()?)?;
            let effective = parse_canonical_u64(it.next()?)?;
            // Saved/fs uids, when present, must also be canonical.
            for extra in it {
                parse_canonical_u64(extra)?;
            }
            found = Some(u32::try_from(effective).ok()?);
        }
    }
    found
}

pub fn is_elevated() -> bool {
    #[cfg(target_os = "linux")]
    {
        read_bounded_text(std::path::Path::new("/proc/self/status"), 64 * 1024)
            .and_then(|s| parse_effective_uid(&s))
            .map(|uid| uid == 0)
            .unwrap_or(false)
    }
    #[cfg(windows)]
    {
        winmac::is_elevated_windows()
    }
    #[cfg(target_os = "macos")]
    {
        winmac::is_elevated_macos()
    }
    #[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
    {
        false
    }
}

pub fn human_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = bytes as f64;
    let mut i = 0;
    while v >= 1024.0 && i < UNITS.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    // Rounding promotion: 1048575 B is 1024.0 KiB at one
    // decimal, which reads as a different magnitude.
    if i > 0 && i < UNITS.len() - 1 && format!("{v:.1}") == "1024.0" {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{bytes} B")
    } else {
        format!("{v:.1} {}", UNITS[i])
    }
}

// ---------- semantic agent API ----------

/// What an agent caller is allowed to do. Read is separate from
/// control; control additionally requires per-action confirmation
/// unless the caller was explicitly granted unconfirmed control
/// (never the default).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AgentPermissions {
    pub can_read: bool,
    pub can_control: bool,
    pub require_confirmation: bool,
}

impl Default for AgentPermissions {
    fn default() -> Self {
        Self {
            can_read: true,
            can_control: false,
            require_confirmation: true,
        }
    }
}

#[derive(Clone, PartialEq)]
pub struct ActionDescriptor {
    pub action: Action,
    pub allowed: bool,
    pub reason: String,
    pub requires_confirmation: bool,
    pub requires_privilege: bool,
    pub command: String,
    pub undo_note: String,
}

impl std::fmt::Debug for ActionDescriptor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ActionDescriptor")
            .field("action", &self.action)
            .field("allowed", &self.allowed)
            .field("reason", &debug_redacted(&self.reason, 512))
            .field("requires_confirmation", &self.requires_confirmation)
            .field("requires_privilege", &self.requires_privilege)
            .field("command", &debug_redacted(&self.command, 512))
            .field("undo_note", &debug_redacted(&self.undo_note, 512))
            .finish()
    }
}

/// Semantic, UI-free facade for agents: list / get / actions /
/// request, with permissions, confirmation and an audit trail.
/// Construct from a [`Discovery`] (or any service list in tests).
///
/// Fields are private with read-only accessors: public
/// `permissions`/`services`/`captured_at` let a holder grant
/// itself unconfirmed control, fabricate a running service, and
/// refresh the freshness stamp, bypassing every guard below.
/// Replace the snapshot only via [`AgentApi::refresh`], which
/// disarms any pending confirmation.
pub struct AgentApi {
    /// Unix seconds when `services` was captured (0 = unknown).
    captured_at: i64,
    services: Vec<Service>,
    backend: Backend,
    permissions: AgentPermissions,
    gate: ConfirmationGate,
    /// When the current pending action was armed (agent flow);
    /// stale confirmations expire instead of executing later
    /// against a changed system.
    armed_at: Option<std::time::Instant>,
    /// Discovery was partial/failed: reads work, control is
    /// refused (the row being acted on may be a stale or
    /// incomplete picture). Set from `Discovery::source_note`.
    degraded: bool,
}

/// Whether a discovery source note means partial/failed
/// discovery rather than an authoritative listing.
pub(crate) fn discovery_degraded(source_note: &str) -> bool {
    let lower = source_note.to_ascii_lowercase();
    ["failed", "unavailable", "not wired up", "partial listing"]
        .iter()
        .any(|m| lower.contains(m))
}

/// How long an armed agent confirmation stays confirmable.
const AGENT_CONFIRM_TTL: std::time::Duration = std::time::Duration::from_secs(300);

/// Oldest snapshot an agent may control from. Past this (or with
/// an unknown/future capture time) arm/confirm are refused: the
/// service state being acted on may no longer exist. Reads are
/// unaffected; refresh and retry.
pub const AGENT_SNAPSHOT_MAX_AGE_SECS: i64 = 300;

/// Longest agent lookup id (identity keys add a domain prefix to
/// a <=255-char id). Longer is refused with a bounded error that
/// does not echo the id, instead of being scanned/echoed whole.
const AGENT_ID_MAX_LEN: usize = 512;

impl AgentApi {
    /// Snapshot of unknown age: reads work, control is refused
    /// as stale until [`AgentApi::refresh`] supplies a captured
    /// list. (Stamping `now` here minted freshness for a list
    /// captured arbitrarily long ago.)
    pub fn new(services: Vec<Service>, backend: Backend, permissions: AgentPermissions) -> Self {
        Self::new_captured(services, backend, permissions, 0)
    }

    /// Snapshot captured at `captured_at` (Unix seconds, 0 =
    /// unknown). The caller asserts the capture time; prefer
    /// [`AgentApi::from_discovery`], which carries discovery's.
    pub fn new_captured(
        services: Vec<Service>,
        backend: Backend,
        permissions: AgentPermissions,
        captured_at: i64,
    ) -> Self {
        Self {
            captured_at,
            services,
            backend,
            permissions,
            gate: ConfirmationGate::new(),
            armed_at: None,
            degraded: false,
        }
    }

    pub fn from_discovery(d: Discovery, permissions: AgentPermissions) -> Self {
        let degraded = discovery_degraded(&d.source_note);
        let mut api = Self::new_captured(d.services, d.backend, permissions, d.captured_at);
        api.degraded = degraded;
        api
    }

    /// Replace the snapshot with a fresh discovery. Any armed
    /// confirmation is disarmed (audited as cancelled): it was
    /// armed against the old incarnation list.
    pub fn refresh(&mut self, d: Discovery) {
        self.gate.cancel();
        self.armed_at = None;
        self.degraded = discovery_degraded(&d.source_note);
        self.services = d.services;
        self.backend = d.backend;
        self.captured_at = d.captured_at;
    }

    /// Replace the snapshot with fresh discovery, preserving an
    /// armed confirmation only if the fresh list still shows
    /// the exact incarnation armed (backend/domain/id/state/
    /// startup/pid, still available, discovery not degraded).
    /// Otherwise the arm is cancelled (audited) — confirming
    /// against the stale snapshot alone could stop a new
    /// incarnation that restarted after arming. Returns
    /// whether the arm survived. The confirm TTL is unchanged.
    /// Callers must revalidate between arm and confirm; the
    /// GUI does the equivalent re-discovery before confirming.
    pub fn refresh_revalidate(&mut self, d: Discovery) -> bool {
        let degraded = discovery_degraded(&d.source_note);
        let preserved = !degraded
            && self.gate.pending.as_ref().is_some_and(|pending| {
                let mut matches = d.services.iter().filter(|svc| {
                    svc.backend == pending.backend
                        && svc.launchd_domain == pending.launchd_domain
                        && svc.id == pending.service_id
                });
                match (matches.next(), matches.next()) {
                    (Some(svc), None) => {
                        pending.matches_service(svc) && pending.action.availability(svc).is_ok()
                    }
                    _ => false,
                }
            });
        if !preserved {
            self.gate.cancel();
            self.armed_at = None;
        }
        self.degraded = degraded;
        self.services = d.services;
        self.backend = d.backend;
        self.captured_at = d.captured_at;
        preserved
    }

    pub fn captured_at(&self) -> i64 {
        self.captured_at
    }
    pub fn services(&self) -> &[Service] {
        // A read like any other: without can_read the snapshot
        // is not disclosed through the accessor either.
        if self.permissions.can_read {
            &self.services
        } else {
            &[]
        }
    }
    pub fn backend(&self) -> Backend {
        self.backend
    }
    pub fn permissions(&self) -> AgentPermissions {
        self.permissions
    }
    /// Freshness label for the captured service list.
    pub fn freshness_label(&self, now: i64, max_age_secs: i64) -> String {
        freshness_label(self.captured_at, now, max_age_secs)
    }
    pub fn audit_dropped(&self) -> u64 {
        // Audit is a read like any other: without can_read the
        // trail (and even its dropped count) is not disclosed.
        // Signature kept compatible; denied reads as empty.
        if self.permissions.can_read {
            self.gate.audit_dropped()
        } else {
            0
        }
    }

    pub fn list(&self, query: &str, filter: StateFilter) -> Result<Vec<Service>, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read services".into());
        }
        // Fields are capped at 300 chars; a longer query can
        // only be a CPU-amplification attempt against the
        // substring scan, never a match.
        if query.len() > 512 {
            return Err("search query is oversized".into());
        }
        Ok(filter_services(&self.services, query, filter)
            .into_iter()
            .cloned()
            .collect())
    }

    /// Why control from this snapshot is refused as stale, if it is.
    fn stale_control_reason(&self) -> Option<String> {
        let now = now_unix_secs();
        match snapshot_age_secs(self.captured_at, now) {
            Some(age) if age <= AGENT_SNAPSHOT_MAX_AGE_SECS => None,
            Some(age) => Some(format!(
                "stale service snapshot: captured {age}s ago (limit {AGENT_SNAPSHOT_MAX_AGE_SECS}s); refresh before controlling services"
            )),
            None => Some(
                "stale service snapshot: capture time unknown; refresh before controlling services"
                    .into(),
            ),
        }
    }

    pub fn get(&self, id: &str) -> Result<Service, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read services".into());
        }
        if id.len() > AGENT_ID_MAX_LEN {
            return Err("service id is oversized".into());
        }
        // A blank identifier names nothing: it must not resolve
        // through a blank id/name row to an arbitrary service.
        if id.trim().is_empty() {
            return Err("no such service: empty service id".into());
        }
        // Every exact-addressing form is judged together: an
        // identity key (`gui/501/com.example.agent`), a plain
        // id, and an SCM case-folded name can each name a
        // different row in a hand-built/mixed list, and picking
        // the first form that matched acted on the wrong
        // target. One distinct row wins; more is ambiguous.
        let mut candidates = self.services.iter().filter(|s| {
            s.identity_key() == id
                || s.id == id
                || (s.backend == Backend::WindowsScm && s.id.eq_ignore_ascii_case(id))
        });
        match (candidates.next(), candidates.next()) {
            (Some(svc), None) => return Ok(svc.clone()),
            (Some(_), Some(_)) => {
                return Err(format!(
                    "ambiguous service id {:?}; duplicate rows in the service list",
                    display_id(id)
                ))
            }
            _ => {}
        }
        // Name fallback only when the query is a bare stem (no
        // unit suffix): `foo.service` must not resolve to the
        // backup unit `foo.service.backup` whose derived stem
        // happens to spell `foo.service`.
        if id.contains('.') {
            return Err(format!("no such service: {}", display_id(id)));
        }
        let mut by_name = self.services.iter().filter(|s| s.name == id);
        match (by_name.next(), by_name.next()) {
            (Some(svc), None) => Ok(svc.clone()),
            (Some(_), Some(_)) => Err(format!(
                "ambiguous service name {:?}; use the full service id",
                display_id(id)
            )),
            _ => Err(format!("no such service: {}", display_id(id))),
        }
    }

    /// Every action for a service with allowed/reason/privilege/undo,
    /// so an agent can plan without guessing.
    pub fn actions_for(&self, id: &str) -> Result<Vec<ActionDescriptor>, String> {
        let svc = self.get(id)?;
        let elevated = is_elevated();
        Ok(Action::ALL
            .iter()
            .map(|action| {
                // Allowed means a request would be allowed to arm:
                // backend must match this API, the id must pass
                // backend grammar, the snapshot must be fresh
                // enough to control from, and the action must be
                // available -- each refusal carries its reason.
                let blocker: Option<String> = if svc.backend != self.backend {
                    Some(format!(
                        "backend mismatch: service belongs to the {} backend, this API executes via {}",
                        svc.backend.label(),
                        self.backend.label()
                    ))
                } else if let Err(e) = validate_for_backend(svc.backend, &svc.id) {
                    Some(e)
                } else if !self.permissions.can_control {
                    Some("permission denied: agent has read-only access".to_string())
                } else if let Some(stale) = self.stale_control_reason() {
                    Some(stale)
                } else {
                    action.availability(&svc).err()
                };
                let (allowed, reason) = match blocker {
                    None => (true, String::new()),
                    Some(reason) => (false, reason),
                };
                ActionDescriptor {
                    action: *action,
                    allowed,
                    reason,
                    requires_confirmation: self.permissions.require_confirmation,
                    // System services are root-owned on every backend;
                    // say so up front instead of failing later.
                    requires_privilege: !elevated,
                    command: action.command_preview_for(&svc),
                    undo_note: action.undo_note(&svc.id),
                }
            })
            .collect())
    }

    /// Request a control action.
    ///
    /// With confirmation required (the default) this is a genuine
    /// two-step flow, not a flag the caller can assert in one call:
    ///
    /// 1. `confirmed: false` arms the exact action (backend,
    ///    launchd domain, service, verb) and returns `Err`
    ///    describing what must be confirmed. Nothing executes.
    /// 2. A second call with `confirmed: true` for that exact
    ///    armed action executes it. A lone `confirmed: true`, a
    ///    confirmation for a different action/service, or one
    ///    arriving after [`AGENT_CONFIRM_TTL`] is refused and
    ///    audited; the stale arm is dropped.
    ///
    /// Only an explicit `require_confirmation: false` grant
    /// executes in a single call.
    pub fn request_action_with<F>(
        &mut self,
        id: &str,
        action: Action,
        confirmed: bool,
        runner: F,
    ) -> Result<String, String>
    where
        F: FnOnce(Action, &str) -> Result<String, String>,
    {
        // An execution attempt (a confirm, or any call under an
        // unconfirmed-control grant) that is refused disarms any
        // pending action: a stale arm must not survive a denied
        // confirm and execute after permissions change back.
        // A refused arm attempt leaves the pending action alone.
        let executing = confirmed || !self.permissions.require_confirmation;
        if id.len() > AGENT_ID_MAX_LEN {
            // Bounded error/audit: never echo or store the whole
            // oversized id (record_refusal also caps its copy).
            if executing {
                self.gate.discard_pending();
                self.armed_at = None;
            }
            self.gate
                .record_refusal(action, id, "service id is oversized");
            return Err("service id is oversized".into());
        }
        if !self.permissions.can_control {
            if executing {
                self.gate.discard_pending();
                self.armed_at = None;
            }
            self.gate
                .record_refusal(action, id, "permission denied: agent has read-only access");
            return Err("permission denied: agent has read-only access".into());
        }
        // Stale/unknown-age snapshot: refuse arm, confirm, and
        // unconfirmed control alike, and drop any arm taken from
        // it -- it must not execute after a later refresh either.
        if let Some(stale) = self.stale_control_reason() {
            self.gate.discard_pending();
            self.armed_at = None;
            self.gate.record_refusal(action, id, &stale);
            return Err(stale);
        }
        if self.degraded {
            self.gate.discard_pending();
            self.armed_at = None;
            let msg = "discovery was partial or failed; refresh with a complete listing before controlling services";
            self.gate.record_refusal(action, id, msg);
            return Err(msg.into());
        }
        // Resolution failures (no such / ambiguous / blank id, or
        // can_read revoked since arming) are audited refusals too,
        // not silent `?` exits.
        let svc = match self.get(id) {
            Ok(svc) => svc,
            Err(e) => {
                if executing {
                    self.gate.discard_pending();
                    self.armed_at = None;
                }
                self.gate.record_refusal(action, id, &e);
                return Err(e);
            }
        };
        // The preview/audit command is built from svc.backend (and
        // its launchd domain); executing through a different
        // backend would run a different command against a
        // different target than the one shown and recorded.
        if svc.backend != self.backend {
            let msg = format!(
                "backend mismatch: service {} belongs to the {} backend, this API executes via {}",
                display_id(id),
                svc.backend.label(),
                self.backend.label()
            );
            if executing {
                self.gate.discard_pending();
                self.armed_at = None;
            }
            self.gate.record_refusal(action, id, &msg);
            return Err(msg);
        }
        if !self.permissions.require_confirmation {
            // Explicit unconfirmed-control grant: single call.
            self.armed_at = None;
            self.gate.cancel();
            self.gate.request(&svc, action)?;
            return self.gate.confirm_with(runner);
        }
        if !confirmed {
            // Step 1: arm exactly this action. Re-arming the same
            // action revalidates it but does NOT extend the
            // original confirm deadline (repeated re-arms must
            // not keep a confirmation alive indefinitely); an
            // expired arm is dropped and must be re-requested.
            // Arming a different action while one is pending is
            // refused by the gate.
            if let Some(p) = &self.gate.pending {
                if p.backend == svc.backend
                    && p.launchd_domain == svc.launchd_domain
                    && p.service_id == svc.id
                    && p.action == action
                {
                    let pending = p.clone();
                    let fresh = self
                        .armed_at
                        .is_some_and(|t| t.elapsed() <= AGENT_CONFIRM_TTL);
                    if !fresh {
                        self.gate.discard_pending();
                        self.armed_at = None;
                        let msg = "confirmation expired: re-request unconfirmed, then confirm";
                        self.gate.record_refusal(action, id, msg);
                        return Err(msg.into());
                    }
                    if let Err(e) = validate_for_backend(svc.backend, &svc.id)
                        .and_then(|()| action.availability(&svc))
                    {
                        self.gate.discard_pending();
                        self.armed_at = None;
                        self.gate.record_refusal(action, id, &e);
                        return Err(e);
                    }
                    // armed_at deliberately unchanged.
                    self.gate.record_arm(&pending);
                    return Err(format!(
                        "confirmation required: {} (command: {}; {})",
                        pending.consequence, pending.command, pending.undo_note
                    ));
                }
            }
            let pending = self.gate.request(&svc, action)?;
            self.armed_at = Some(std::time::Instant::now());
            self.gate.record_arm(&pending);
            return Err(format!(
                "confirmation required: {} (command: {}; {})",
                pending.consequence, pending.command, pending.undo_note
            ));
        }
        // Step 2: confirmed. Only the exact armed action executes.
        let armed = self.gate.pending.clone();
        let fresh = self
            .armed_at
            .is_some_and(|t| t.elapsed() <= AGENT_CONFIRM_TTL);
        let matches = armed.as_ref().is_some_and(|p| {
            p.matches_service(&svc)
                && p.action == action
                && p.command == action.command_preview_for(&svc)
        });
        if !matches || !fresh {
            self.gate.discard_pending();
            self.armed_at = None;
            let msg = if armed.is_none() {
                "confirmation required: no armed action to confirm; request unconfirmed first, then confirm"
                    .to_string()
            } else if !fresh {
                "confirmation expired: re-request unconfirmed, then confirm".to_string()
            } else {
                "confirmation does not match the armed action; not executed".to_string()
            };
            self.gate.record_refusal(action, id, &msg);
            return Err(msg);
        }
        // Re-validate against the current snapshot: state may have
        // changed since arming (e.g. already stopped).
        if let Err(e) =
            validate_for_backend(svc.backend, &svc.id).and_then(|()| action.availability(&svc))
        {
            self.gate.discard_pending();
            self.armed_at = None;
            self.gate.record_refusal(action, id, &e);
            return Err(e);
        }
        self.armed_at = None;
        self.gate.confirm_with(runner)
    }

    pub fn request_action(
        &mut self,
        id: &str,
        action: Action,
        confirmed: bool,
    ) -> Result<String, String> {
        let backend = self.backend;
        // Bind the launchd domain of the resolved service into
        // execution; a bare label must never fall through domains.
        let domain = self.get(id).ok().and_then(|s| s.launchd_domain);
        self.request_action_with(id, action, confirmed, |a, i| {
            run_action_target(backend, domain, a, i)
        })
    }

    pub fn health(&self) -> Result<Health, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read services".into());
        }
        let mut h = health(&self.services);
        h.captured_at = self.captured_at;
        Ok(h)
    }
    pub fn export_csv(&self) -> Result<String, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read services".into());
        }
        Ok(export_csv(&self.services))
    }
    pub fn audit(&self) -> &[AuditEntry] {
        // Requires can_read (see audit_dropped): a caller who may
        // not read services may not read what was done to them.
        if self.permissions.can_read {
            &self.gate.audit
        } else {
            &[]
        }
    }
}

/// Escape one JSON string field, capped at `cap` chars so a
/// hostile or hand-built [`Service`] cannot mint unbounded
/// output. Beyond the JSON-mandatory escapes, control chars
/// (including DEL and the C1 range) and the bidi/format set —
/// U+2028/U+2029 line/paragraph separators included — are
/// `\u`-escaped: raw, they spoof identity in terminals and
/// log viewers and break naive JS string embedding. Astral
/// format chars (tag plane etc.) are emitted as surrogate
/// pairs, the only valid JSON spelling for them.
fn json_escape(s: &str, cap: usize) -> String {
    let mut out = String::new();
    // Bounded scan: counting every char of a hand-built huge
    // field defeated the cap's purpose.
    let truncated = s.chars().take(cap + 1).count() > cap;
    for c in s.chars().take(cap) {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() || bundle::is_format_char(c) => {
                let mut units = [0u16; 2];
                for unit in c.encode_utf16(&mut units) {
                    out.push_str(&format!("\\u{unit:04x}"));
                }
            }
            c => out.push(c),
        }
    }
    if truncated {
        // Never mint a different identity by silent truncation.
        out.push_str("\\u2026");
    }
    out
}

pub fn service_json(s: &Service) -> String {
    // Redact over a scan window past the cap, then cap:
    // capping first leaked the prefix of secrets whose shape
    // completed past the cut (JWT/userinfo/Digest). The scan
    // stays bounded, and cap+1 chars keeps json_escape's
    // truncation marker honest for benign text.
    fn capped(s: &str, cap: usize) -> String {
        redact_free_capped_preserve(s, cap)
    }
    // Field caps mirror the parsers' (id 255, display name 300,
    // backend state words 64); description gets headroom over
    // its 300-char parser cap but is still bounded.
    format!(
        "{{\"id\":\"{}\",\"name\":\"{}\",\"description\":\"{}\",\"state\":\"{}\",\"startup\":\"{}\",\"load_state\":\"{}\",\"active_state\":\"{}\",\"sub_state\":\"{}\",\"main_pid\":{},\"backend\":\"{}\",\"launchd_domain\":{}}}",
        json_escape(&capped(&s.id, 255), 255),
        // Free text can carry credential shapes (a display name
        // or Description with token=...): JSON is a durable,
        // shareable export, so redact like exec text.
        json_escape(&capped(&s.name, 300), 300),
        json_escape(&capped(&s.description, 1024), 1024),
        s.state.label().to_ascii_lowercase(),
        s.startup.label().to_ascii_lowercase(),
        json_escape(&capped(&s.load_state, 64), 64),
        json_escape(&capped(&s.active_state, 64), 64),
        json_escape(&capped(&s.sub_state, 64), 64),
        s.main_pid.map(|p| p.to_string()).unwrap_or_else(|| "null".into()),
        s.backend.label(),
        s.launchd_domain
            .map(|d| format!("\"{}\"", d.label()))
            .unwrap_or_else(|| "null".into()),
    )
}

pub fn services_json(services: &[Service]) -> String {
    // Single pass into one buffer (the collect+join held two
    // copies of the whole export); reserve is bounded so a
    // huge hand-built list cannot force a huge pre-allocation.
    let mut out = String::with_capacity(services.len().saturating_mul(256).min(4 * 1024 * 1024));
    out.push('[');
    for (i, svc) in services.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&service_json(svc));
    }
    out.push(']');
    out
}

// ---------- CLI ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThemeChoice {
    Light,
    Dark,
    Glass,
}

// ---------- chunk3 hardening helpers (argv/render/audit/subprocess) ----------

/// Collect argv as UTF-8 strings. `std::env::args()` panics on a
/// non-UTF8 argument; a usage error is the honest refusal.
pub fn utf8_args<I: Iterator<Item = std::ffi::OsString>>(args: I) -> Result<Vec<String>, String> {
    args.map(|a| {
        a.into_string()
            .map_err(|_| "argument is not valid UTF-8".to_string())
    })
    .collect()
}

/// Refuse a render destination written through a symlink: the file
/// itself and every existing parent component must be plain
/// (macOS canonical /tmp, /var, /etc links exempt).
pub fn check_render_destination(path: &std::path::Path) -> Result<(), String> {
    if path.as_os_str().is_empty() {
        // An empty path passed the guard (no metadata, no
        // parent) and only failed later at open.
        return Err("refusing empty render destination".into());
    }
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "refusing symlinked/non-regular render destination {}",
                redact_free_capped(&path.display().to_string(), 255)
            ));
        }
    }
    let mut cur = path.parent();
    while let Some(dir) = cur {
        if dir.as_os_str().is_empty() {
            break;
        }
        match std::fs::symlink_metadata(dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    let canonical = std::fs::canonicalize(dir).unwrap_or_default();
                    let exempt = matches!(dir.to_str(), Some("/tmp" | "/var" | "/etc"))
                        && canonical
                            .to_str()
                            .map(|c| c.starts_with("/private/"))
                            .unwrap_or(false);
                    if !exempt {
                        return Err(format!(
                            "refusing symlinked render parent {}",
                            redact_free_capped(&dir.display().to_string(), 255)
                        ));
                    }
                } else if !meta.is_dir() {
                    return Err(format!(
                        "render parent is not a directory: {}",
                        redact_free_capped(&dir.display().to_string(), 255)
                    ));
                }
            }
            // Continue past missing ancestors: breaking at the
            // first NotFound let a symlinked ancestor above the
            // missing component escape the check, and
            // create_dir_all then created through the symlink
            // before the re-check refused.
            Err(_) => {}
        }
        cur = dir.parent();
    }
    Ok(())
}

/// Write a render PNG through the destination guard; errors, never panics.
///
/// The write itself is fd-safe, not check-then-`fs::write`: the
/// destination is opened `O_NOFOLLOW | O_NONBLOCK` (Unix; raw
/// values, no libc dep) *without* truncating, fstat-checked on
/// the opened handle to be a regular file with a single link,
/// and only then truncated and written through that handle. A
/// symlink swapped in after the guard fails the open instead of
/// redirecting the write, a FIFO/device fails the fstat instead
/// of blocking or absorbing it, and a hardlinked destination is
/// refused before truncation so the shared inode under its
/// other name is never clobbered. New files are created 0600;
/// an existing file with group/other permission bits is
/// tightened to 0600 on the handle before truncation (or the
/// write is refused). Non-Unix has no std
/// no-follow/nlink, so there the guard's metadata pre-check is
/// the documented best effort. Parent components are still
/// path-checked rather than fd-pinned.
pub fn write_render_png(path: &str, png: &[u8]) -> Result<(), String> {
    use std::io::Write as _;
    if png.is_empty() {
        // encode_png_argb returns empty on refusal; writing
        // that as a successful render minted a blank file
        // that reads as a completed screenshot.
        return Err("refusing empty render png".into());
    }
    let dest = std::path::Path::new(path);
    check_render_destination(dest)?;
    if let Some(parent) = dest.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| format!("create render parent: {e}"))?;
            check_render_destination(dest)?;
        }
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
        // O_NOFOLLOW | O_NONBLOCK: Linux/Android vs macOS/BSD.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let flags = 0o400000 | 0o4000;
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let flags = 0x0100 | 0x0004;
        opts.custom_flags(flags);
    }
    let mut file = opts
        .open(dest)
        .map_err(|e| format!("write screenshot png: {e}"))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("write screenshot png: {e}"))?;
    if !meta.is_file() {
        return Err(format!(
            "refusing non-regular render destination {}",
            redact_free_capped(&dest.display().to_string(), 255)
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        if meta.nlink() != 1 {
            return Err(format!(
                "refusing hardlinked render destination {} ({} links)",
                redact_free_capped(&dest.display().to_string(), 255),
                meta.nlink()
            ));
        }
        // A pre-existing world/group-readable destination must
        // not keep those bits for the new render: tighten on
        // the opened handle before truncating, or refuse.
        if meta.mode() & 0o077 != 0 {
            file.set_permissions(std::fs::Permissions::from_mode(0o600))
                .map_err(|e| {
                    format!(
                        "refusing render destination {} with group/other permissions that cannot be tightened: {e}",
                        redact_free_capped(&dest.display().to_string(), 255)
                    )
                })?;
        }
    }
    // Validated on the handle: now truncate and write through it.
    file.set_len(0)
        .and_then(|_| file.write_all(png))
        .and_then(|_| file.sync_all())
        .map_err(|e| format!("write screenshot png: {e}"))
}

/// In-memory audit retention cap (oldest dropped, counted).
pub const AUDIT_CAP: usize = 512;
/// Per-field audit string cap (chars).
pub const AUDIT_FIELD_CAP: usize = 512;

/// Clean untrusted strings (device names, audit fields,
/// partition names, ...) for display: strip-join
/// control/bidi-override chars, redact credential shapes over
/// the scan window past the cap, then cap. Sanitising alone
/// (the old behaviour) carried `password=…` through verbatim
/// into whatever displayed the result.
#[allow(dead_code)]
pub(crate) fn sanitize_untrusted(text: &str, max_chars: usize) -> String {
    bundle::redact_display_capped(text, max_chars, false)
}

#[allow(dead_code)]
pub(crate) fn cap_audit_field(text: &str) -> String {
    // Redact over the scan window, then cap: capping first
    // leaked secret prefixes straddling the field cap.
    redact_exec_capped(text, AUDIT_FIELD_CAP)
}

/// Current Unix time in seconds (0 before epoch / on clock failure).
pub fn now_unix_secs() -> i64 {
    foundation::time::now_unix()
}

/// Age of a snapshot in seconds; `None` when unstamped (0) or future.
pub fn snapshot_age_secs(captured_at: i64, now: i64) -> Option<i64> {
    if captured_at <= 0 || now < captured_at {
        None
    } else {
        Some(now - captured_at)
    }
}

pub fn snapshot_is_stale(captured_at: i64, now: i64, max_age_secs: i64) -> bool {
    match snapshot_age_secs(captured_at, now) {
        Some(age) => age > max_age_secs.max(0),
        None => true,
    }
}

/// Human freshness label, e.g. `captured 5s ago` / `stale (2m old)` /
/// `capture time unknown`.
pub fn freshness_label(captured_at: i64, now: i64, max_age_secs: i64) -> String {
    match snapshot_age_secs(captured_at, now) {
        None => "capture time unknown".to_string(),
        Some(age) => {
            let human = if age < 60 {
                format!("{age}s")
            } else if age < 3600 {
                format!("{}m", age / 60)
            } else {
                format!("{}h", age / 3600)
            };
            if age > max_age_secs.max(0) {
                format!("stale ({human} old)")
            } else {
                format!("captured {human} ago")
            }
        }
    }
}

/// Bounded read of a regular file (sysfs/proc/config): opens
/// nonblocking + no-follow on unix so a FIFO swap cannot hang
/// us and a symlink swap cannot redirect the read, refuses
/// non-regular files, retains at most `cap` bytes.
pub fn read_bounded_bytes(path: &std::path::Path, cap: usize) -> Option<Vec<u8>> {
    use std::io::Read as _;
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        // O_NONBLOCK | O_NOFOLLOW raw values (no libc dep):
        // Linux/Android 0o4000|0o400000, macOS/BSD 0x0004|0x0100.
        // The Linux O_NONBLOCK value is O_EXCL on macOS, so a
        // FIFO would block the open there.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let flags = 0o4000 | 0o400000;
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let flags = 0x0004 | 0x0100;
        opts.custom_flags(flags);
    }
    let mut f = opts.open(path).ok()?;
    if !f.metadata().ok()?.is_file() {
        return None;
    }
    let mut buf = Vec::new();
    f.by_ref().take(cap as u64).read_to_end(&mut buf).ok()?;
    Some(buf)
}

pub fn read_bounded_text(path: &std::path::Path, cap: usize) -> Option<String> {
    read_bounded_bytes(path, cap).map(|b| String::from_utf8_lossy(&b).into_owned())
}

/// Output of a bounded subprocess run.
#[allow(dead_code)]
pub(crate) struct BoundedOutput {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub status: std::process::ExitStatus,
    pub timed_out: bool,
    pub truncated: bool,
}

impl std::fmt::Debug for BoundedOutput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Captured stdout/stderr can carry credentials; lengths
        // and status are the debuggable facts.
        f.debug_struct("BoundedOutput")
            .field("stdout_len", &self.stdout.len())
            .field("stderr_len", &self.stderr.len())
            .field("status", &self.status)
            .field("timed_out", &self.timed_out)
            .field("truncated", &self.truncated)
            .finish()
    }
}

#[allow(dead_code)]
impl BoundedOutput {
    pub fn success(&self) -> bool {
        // Truncated output is a partial listing/detail, never a
        // complete one (a failed unit may be past the cut).
        !self.timed_out && !self.truncated && self.status.success()
    }
    /// Exit 0 with non-blank stderr is not a clean success
    /// (the winmac launchctl path already refused it; the
    /// systemctl/service paths reported "done" / a complete
    /// listing while the manager was warning on stderr).
    pub fn stderr_nonblank(&self) -> bool {
        self.stderr.iter().any(|b| !b.is_ascii_whitespace())
    }
    pub fn clean_success(&self) -> bool {
        self.success() && !self.stderr_nonblank()
    }
    pub fn stdout_text(&self) -> String {
        String::from_utf8_lossy(&self.stdout).into_owned()
    }
    pub fn stderr_text(&self) -> String {
        String::from_utf8_lossy(&self.stderr).into_owned()
    }
}

#[allow(dead_code)]
fn drain_capped<R: std::io::Read + Send + 'static>(
    pipe: R,
    cap: usize,
) -> std::thread::JoinHandle<(Vec<u8>, bool)> {
    std::thread::spawn(move || drain_loop(pipe, cap))
}

fn drain_loop<R: std::io::Read>(mut pipe: R, cap: usize) -> (Vec<u8>, bool) {
    let mut kept = Vec::new();
    let mut truncated = false;
    let mut chunk = [0u8; 8192];
    loop {
        match pipe.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let room = cap.saturating_sub(kept.len());
                if room > 0 {
                    kept.extend_from_slice(&chunk[..n.min(room)]);
                }
                if n > room {
                    truncated = true;
                }
                // Keep draining past the cap: a spewing child
                // must never block on a full pipe (deadlock /
                // false timeout).
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => {
                // A read error is not EOF: partial output must
                // not satisfy success() as a complete listing.
                truncated = true;
                break;
            }
        }
    }
    (kept, truncated)
}

/// Run a tool with pinned PATH, cleared environment (small allowlist
/// passthrough for session buses / display / Windows system vars),
/// stdin closed, stdout+stderr drained on threads with byte caps,
/// and a deadline kill. Never a shell.
#[allow(dead_code)]
pub(crate) fn run_bounded_cmd<S: AsRef<std::ffi::OsStr>>(
    prog: &str,
    args: &[S],
    timeout: std::time::Duration,
    cap: usize,
) -> std::io::Result<BoundedOutput> {
    let mut cmd = std::process::Command::new(prog);
    cmd.args(args)
        .env_clear()
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    #[cfg(windows)]
    cmd.env("PATH", r"C:\Windows\System32;C:\Windows");
    #[cfg(not(windows))]
    cmd.env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin");
    cmd.env("LANG", "C");
    for key in [
        "DBUS_SESSION_BUS_ADDRESS",
        "XDG_RUNTIME_DIR",
        "HOME",
        "DISPLAY",
        "WAYLAND_DISPLAY",
        "XAUTHORITY",
        "SystemRoot",
        "SystemDrive",
        "TEMP",
        "TMP",
    ] {
        if let Some(v) = std::env::var_os(key) {
            cmd.env(key, v);
        }
    }
    let mut child = cmd.spawn()?;
    let out_thread = child.stdout.take().map(|p| drain_capped(p, cap));
    let err_thread = child.stderr.take().map(|p| drain_capped(p, cap));
    let deadline = std::time::Instant::now()
        .checked_add(timeout.min(std::time::Duration::from_secs(3600)))
        .unwrap_or_else(std::time::Instant::now);
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    timed_out = true;
                    let _ = child.kill();
                    break child.wait()?;
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(e);
            }
        }
    };
    // Bounded join: a grandchild inheriting the pipes (daemonised
    // helper) must not hang the caller past the deadline. A held
    // pipe reports truncated, never empty-success.
    fn join_bounded(t: Option<std::thread::JoinHandle<(Vec<u8>, bool)>>) -> (Vec<u8>, bool) {
        let Some(t) = t else {
            return (Vec::new(), false);
        };
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(t.join().unwrap_or_else(|_| (Vec::new(), true)));
        });
        rx.recv_timeout(std::time::Duration::from_secs(2))
            .unwrap_or_else(|_| (Vec::new(), true))
    }
    let (stdout, t1) = join_bounded(out_thread);
    let (stderr, t2) = join_bounded(err_thread);
    Ok(BoundedOutput {
        stdout,
        stderr,
        status,
        timed_out,
        truncated: t1 || t2,
    })
}

#[cfg(test)]
mod chunk3_guard_tests {
    use super::*;
    #[test]
    fn non_utf8_arg_refused_not_panicked() {
        assert!(utf8_args([std::ffi::OsString::from("--help")].into_iter()).is_ok());
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt as _;
            let bad = std::ffi::OsString::from_vec(vec![0xff, 0xfe]);
            assert!(utf8_args([bad].into_iter()).is_err());
        }
    }
    #[test]
    fn symlinked_render_destination_and_parent_refused_victim_intact() {
        let base = std::env::temp_dir().join(format!(
            "crabby-chunk3-render-{}-{}",
            std::process::id(),
            module_path!().replace("::", "-")
        ));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("real")).unwrap();
        std::fs::write(base.join("real/victim.png"), b"keep").unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(base.join("real/victim.png"), base.join("link.png"))
                .unwrap();
            std::os::unix::fs::symlink(base.join("real"), base.join("linkdir")).unwrap();
            assert!(write_render_png(base.join("link.png").to_str().unwrap(), b"evil").is_err());
            assert!(
                write_render_png(base.join("linkdir/new.png").to_str().unwrap(), b"evil").is_err()
            );
            assert_eq!(
                std::fs::read(base.join("real/victim.png")).unwrap(),
                b"keep"
            );
        }
        assert!(write_render_png(base.join("real/new.png").to_str().unwrap(), b"png").is_ok());
        let _ = std::fs::remove_dir_all(&base);
    }
    #[test]
    fn freshness_labels() {
        assert_eq!(freshness_label(0, 100, 30), "capture time unknown");
        assert_eq!(freshness_label(95, 100, 30), "captured 5s ago");
        assert!(freshness_label(0 + 10, 1000, 30).starts_with("stale"));
        assert!(snapshot_is_stale(0, 100, 30));
        assert!(!snapshot_is_stale(95, 100, 30));
    }
    #[cfg(unix)]
    #[test]
    fn bounded_cmd_drains_stderr_spew_and_caps() {
        // ~200KB to stderr: must not deadlock/false-timeout.
        let out = run_bounded_cmd(
            "sh",
            &[
                "-c",
                "i=0; while [ $i -lt 3000 ]; do echo xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx >&2; i=$((i+1)); done; echo done",
            ],
            std::time::Duration::from_secs(20),
            4096,
        )
        .unwrap();
        assert!(!out.timed_out, "stderr spew false-timed-out");
        // Process succeeded but output was truncated: not a
        // complete result, so success() must say so.
        assert!(out.status.success() && !out.success());
        assert!(out.stderr.len() <= 4096 && out.truncated);
        assert!(out.stdout_text().contains("done"));
    }
    #[cfg(unix)]
    #[test]
    fn bounded_cmd_deadline_kills() {
        let out = run_bounded_cmd(
            "sleep",
            &["30"],
            std::time::Duration::from_millis(200),
            1024,
        )
        .unwrap();
        assert!(out.timed_out && !out.success());
    }
}

#[cfg(test)]
mod chunk3_args_tests {
    #[test]
    fn duplicate_and_boolean_value_flags_refused() {
        for bad in [
            vec!["--once", "--once"],
            vec!["--demo=x"],
            vec!["--render", "a.png", "--render=b.png"],
            vec!["--render", "--once"],
            vec!["--render="],
        ] {
            let v: Vec<String> = bad.iter().map(|s| s.to_string()).collect();
            assert!(super::parse_args(v.into_iter()).is_err(), "{bad:?}");
        }
    }
}

#[derive(Clone, Default, PartialEq, Eq)]
pub struct Args {
    pub theme: Option<ThemeChoice>,
    pub render: Option<String>,
    pub once: bool,
    pub json: bool,
    /// With --render: also show the opaque confirmation dialog
    /// (visual QA of the gated-action state).
    pub confirm_dialog: bool,
    /// Clearly-labelled demo services (screenshots); never real state.
    pub demo: bool,
    pub help: bool,
    pub locale: Option<Locale>,
    pub export_csv: bool,
    pub detail: Option<String>,
    pub state: Option<String>,
}

impl std::fmt::Debug for Args {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Args")
            .field("theme", &self.theme)
            .field(
                "render",
                &self.render.as_deref().map(|v| debug_redacted(v, 255)),
            )
            .field("once", &self.once)
            .field("json", &self.json)
            .field("confirm_dialog", &self.confirm_dialog)
            .field("demo", &self.demo)
            .field("help", &self.help)
            .field("locale", &self.locale)
            .field("export_csv", &self.export_csv)
            .field(
                "detail",
                &self.detail.as_deref().map(|v| debug_redacted(v, 255)),
            )
            .field(
                "state",
                &self.state.as_deref().map(|v| debug_redacted(v, 255)),
            )
            .finish()
    }
}

pub fn parse_theme(s: &str) -> Option<ThemeChoice> {
    match s.to_ascii_lowercase().as_str() {
        "light" => Some(ThemeChoice::Light),
        "dark" => Some(ThemeChoice::Dark),
        "glass" => Some(ThemeChoice::Glass),
        _ => None,
    }
}

pub fn parse_args<I: Iterator<Item = String>>(it: I) -> Result<Args, String> {
    fn echo(v: &str) -> String {
        // Redacted-then-capped echo: an error must not
        // reproduce a secret-shaped value, nor its prefix
        // when the shape completes past the echo cap.
        redact_free_capped(v, 64)
    }
    fn no_value(inline: &Option<String>, name: &str) -> Result<(), String> {
        match inline {
            Some(v) => Err(format!("{name} takes no value, got {:?}", echo(v))),
            None => Ok(()),
        }
    }
    fn take_value<I: Iterator<Item = String>>(
        inline: Option<String>,
        it: &mut std::iter::Peekable<I>,
        name: &str,
    ) -> Result<String, String> {
        let v = match inline {
            Some(v) => v,
            None => match it.peek() {
                Some(n) if !n.starts_with("--") => it.next().unwrap(),
                _ => return Err(format!("{name} needs a value")),
            },
        };
        if v.is_empty() {
            return Err(format!("{name} needs a non-empty value"));
        }
        // Inline spelling must not bypass the flag check the
        // separate-slot spelling gets: `--render=--once` is a
        // missing value plus a flag, not a path (use ./--once).
        if v.len() > 1 && v.starts_with('-') {
            return Err(format!(
                "{name} needs a value, got flag-like {:?}",
                echo(&v)
            ));
        }
        // Values consumed from the next argv slot bypass the
        // per-argument cap in the main loop; cap them here too
        // (4096 covers any real path/id) without echoing them.
        if v.len() > 4096 {
            return Err(format!("{name} value is oversized"));
        }
        Ok(v)
    }
    let mut a = Args::default();
    let mut seen: Vec<&'static str> = Vec::new();
    let mut it = it.peekable();
    while let Some(arg) = it.next() {
        if arg.len() > 8192 {
            return Err("argument is oversized".into());
        }
        let (key, inline) = match arg.split_once('=') {
            Some((k, v)) if k.starts_with("--") => (k.to_string(), Some(v.to_string())),
            _ => (arg.clone(), None),
        };
        // Duplicate flags (any spelling) are refused.
        let canon: &'static str = match key.as_str() {
            "--help" | "-h" => "--help",
            "--once" => "--once",
            "--json" => "--json",
            "--confirm-dialog" => "--confirm-dialog",
            "--demo" => "--demo",
            "--export-csv" => "--export-csv",
            "--locale" => "--locale",
            "--detail" => "--detail",
            "--state" => "--state",
            "--theme" => "--theme",
            "--render" => "--render",
            _ => "",
        };
        if !canon.is_empty() {
            if seen.contains(&canon) {
                return Err(format!("{canon} given more than once"));
            }
            seen.push(canon);
        }
        match key.as_str() {
            "--help" | "-h" => {
                no_value(&inline, "--help")?;
                a.help = true;
            }
            "--once" => {
                no_value(&inline, "--once")?;
                a.once = true;
            }
            "--json" => {
                no_value(&inline, "--json")?;
                a.json = true;
            }
            "--confirm-dialog" => {
                no_value(&inline, "--confirm-dialog")?;
                a.confirm_dialog = true;
            }
            "--demo" => {
                no_value(&inline, "--demo")?;
                a.demo = true;
            }
            "--export-csv" => {
                no_value(&inline, "--export-csv")?;
                a.export_csv = true;
            }
            "--locale" => {
                let v = take_value(inline, &mut it, "--locale")?;
                a.locale =
                    Some(parse_locale(&v).ok_or_else(|| format!("unknown locale {:?}", echo(&v)))?);
            }
            "--detail" => a.detail = Some(take_value(inline, &mut it, "--detail")?),
            "--state" => a.state = Some(take_value(inline, &mut it, "--state")?),
            "--theme" => {
                let v = take_value(inline, &mut it, "--theme")?;
                a.theme =
                    Some(parse_theme(&v).ok_or_else(|| format!("unknown theme {:?}", echo(&v)))?);
            }
            "--render" => a.render = Some(take_value(inline, &mut it, "--render")?),
            other => return Err(format!("unknown argument {:?} (try --help)", echo(other))),
        }
    }
    Ok(a)
}

pub const HELP: &str = "\
Crabby Services — system services on the Crabby UI engine

Usage: crabby-services [--theme light|dark|glass] [--render out.png] [--once] [--json]

  --theme <name>    Start in Light, Dark or Glass (default: glass;
                    env CRABBY_SERVICES_THEME works too)
  --render <path>   Render one frame headlessly to a PNG and exit
                    (env CRABBY_SERVICES_RENDER works too)
  --confirm-dialog  With --render, show the action confirmation dialog
  --demo            Use clearly-labelled demo services (screenshots)
  --once            Print a one-shot service table to stdout and exit
  --json            Print services as JSON (agent API shape) and exit
  --export-csv      Print services as CSV and exit
  --detail <id>     Print one service detail incl. dependencies
  --locale <code>   UI labels en|fr|de|es (env CRABBY_SERVICES_LOCALE)
  --state <name>    With --render/--demo: dependencies|no-matches|failed|offline
  --help            This text

In the window: type to search, use the filter chips, Up/Down to
select, F5 refreshes. Start/stop/restart/enable/disable always ask
for confirmation first and report privilege failures honestly;
nothing is ever run through sudo behind your back.
";

// ---------- PNG writer (stored zlib blocks, no dependencies) ----------

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

fn adler32(data: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    for chunk in data.chunks(5552) {
        for &x in chunk {
            a += x as u32;
            b += a;
        }
        a %= 65_521;
        b %= 65_521;
    }
    (b << 16) | a
}

fn png_chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(kind);
    out.extend_from_slice(data);
    let mut crc_data = Vec::with_capacity(4 + data.len());
    crc_data.extend_from_slice(kind);
    crc_data.extend_from_slice(data);
    out.extend_from_slice(&crc32(&crc_data).to_be_bytes());
}

/// Encode an ARGB framebuffer (`0xAARRGGBB`) as an RGB PNG using
/// stored (uncompressed) DEFLATE blocks: larger than the explorer's
/// compressor, but dependency-free and readable everywhere.
pub fn encode_png_argb(pixels: &[u32], width: u32, height: u32) -> Vec<u8> {
    // Checked, capped geometry: hostile dimensions must not
    // overflow the size math or force a huge allocation. Empty
    // output is the refusal (callers render fixed-size frames).
    let (w, h) = (width as usize, height as usize);
    let Some(raw_len) = h.checked_mul(
        1usize
            .checked_add(w.checked_mul(3).unwrap_or(usize::MAX))
            .unwrap_or(usize::MAX),
    ) else {
        return Vec::new();
    };
    if width == 0 || height == 0 || width > 8192 || height > 8192 || raw_len > 64 * 1024 * 1024 {
        return Vec::new();
    }
    if pixels.len() < w.saturating_mul(h) {
        // A short framebuffer is a caller bug, not an image
        // with fabricated black rows.
        return Vec::new();
    }
    let mut raw = Vec::with_capacity(raw_len);
    for y in 0..h {
        raw.push(0); // filter: none
        for x in 0..w {
            let px = pixels.get(y * w + x).copied().unwrap_or(0xff00_0000);
            raw.push((px >> 16) as u8);
            raw.push((px >> 8) as u8);
            raw.push(px as u8);
        }
    }
    let mut zlib = vec![0x78, 0x01];
    let mut chunks = raw.chunks(65_535).peekable();
    if raw.is_empty() {
        zlib.extend_from_slice(&[1, 0, 0, 0xff, 0xff]);
    }
    while let Some(chunk) = chunks.next() {
        let last = chunks.peek().is_none();
        zlib.push(if last { 1 } else { 0 });
        let len = chunk.len() as u16;
        zlib.extend_from_slice(&len.to_le_bytes());
        zlib.extend_from_slice(&(!len).to_le_bytes());
        zlib.extend_from_slice(chunk);
    }
    zlib.extend_from_slice(&adler32(&raw).to_be_bytes());

    let mut png = vec![137, 80, 78, 71, 13, 10, 26, 10];
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.extend_from_slice(&[8, 2, 0, 0, 0]);
    png_chunk(&mut png, b"IHDR", &ihdr);
    png_chunk(&mut png, b"IDAT", &zlib);
    png_chunk(&mut png, b"IEND", &[]);
    png
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIST_UNITS: &str = "\
  systemd-journald.service loaded active   running Journal Service
  cron.service             loaded active   running Regular background program processing daemon
  apt-daily.service        loaded inactive dead    Daily apt download activities
  ldconfig.service         loaded active   exited  Rebuild Dynamic Linker Cache
● broken.service           loaded failed   failed  A broken thing
  getty@tty1.service       loaded active   running Getty on tty1
";

    const UNIT_FILES: &str = "\
cron.service enabled enabled
apt-daily.service static -
ldconfig.service static -
masked-thing.service masked enabled
never-loaded.service disabled disabled
autovt@.service alias -
";

    #[test]
    fn parses_list_units_states_and_descriptions() {
        let svcs = parse_systemctl_list_units(LIST_UNITS);
        assert_eq!(svcs.len(), 6);
        let journal = &svcs[0];
        assert_eq!(journal.id, "systemd-journald.service");
        assert_eq!(journal.name, "systemd-journald");
        assert_eq!(journal.state, ServiceState::Running);
        assert_eq!(journal.description, "Journal Service");
        assert_eq!(svcs[2].state, ServiceState::Stopped);
        assert_eq!(svcs[3].state, ServiceState::Exited);
        assert_eq!(
            svcs[4].state,
            ServiceState::Failed,
            "bullet prefix stripped"
        );
        assert_eq!(svcs[4].id, "broken.service");
        assert_eq!(svcs[5].id, "getty@tty1.service");
    }

    #[test]
    fn merge_unit_files_fills_startup_and_adds_unloaded() {
        let mut svcs = parse_systemctl_list_units(LIST_UNITS);
        merge_unit_files(&mut svcs, &parse_unit_files(UNIT_FILES));
        let get = |id: &str| svcs.iter().find(|s| s.id == id).unwrap();
        assert_eq!(get("cron.service").startup, Startup::Enabled);
        assert_eq!(get("apt-daily.service").startup, Startup::Static);
        assert_eq!(get("never-loaded.service").startup, Startup::Disabled);
        assert_eq!(get("never-loaded.service").state, ServiceState::Stopped);
        assert!(
            svcs.iter().all(|s| s.id != "autovt@.service"),
            "templates skipped"
        );
        let c = counts(&svcs);
        assert_eq!(c.running, 3);
        assert_eq!(c.failed, 1);
    }

    #[test]
    fn parses_systemctl_show() {
        let d = parse_systemctl_show(
            "Id=sshd.service\nDescription=OpenSSH server\nLoadState=loaded\n\
             ActiveState=active\nSubState=running\nUnitFileState=enabled\n\
             MainPID=1234\nFragmentPath=/lib/systemd/system/ssh.service\n\
             ExecStart={ path=/usr/sbin/sshd ; argv[]=/usr/sbin/sshd -D ; ignore_errors=no }\n\
             NRestarts=2\nMemoryCurrent=10485760\nTasksCurrent=3\nResult=success\n",
        );
        assert_eq!(d.id, "sshd.service");
        assert_eq!(d.main_pid, Some(1234));
        assert_eq!(d.exec_start, "/usr/sbin/sshd -D");
        assert_eq!(d.memory_current, Some(10_485_760));
        assert_eq!(human_bytes(d.memory_current.unwrap()), "10.0 MiB");
        // MainPID=0 means none.
        assert_eq!(parse_systemctl_show("MainPID=0\n").main_pid, None);
    }

    #[test]
    fn initd_fallback_filters_noise() {
        let names: Vec<String> = ["dbus", "README", ".hidden", "kmod", "halt"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let svcs = services_from_initd(&names);
        assert_eq!(svcs.len(), 2);
        assert!(svcs.iter().all(|s| s.backend == Backend::SysVInit));
        assert!(svcs.iter().all(|s| s.state == ServiceState::Unknown));
    }

    #[test]
    fn parses_sc_query_and_launchctl() {
        let win = parse_sc_query(
            "SERVICE_NAME: Spooler\nDISPLAY_NAME: Print Spooler\n        STATE              : 4  RUNNING\n\n\
             SERVICE_NAME: Fax\nDISPLAY_NAME: Fax\n        STATE              : 1  STOPPED\n",
        );
        assert_eq!(win.len(), 2);
        assert_eq!(win[0].name, "Print Spooler");
        assert_eq!(win[0].state, ServiceState::Running);
        assert_eq!(win[1].state, ServiceState::Stopped);

        let mac = parse_launchctl_list(
            "PID\tStatus\tLabel\n501\t0\tcom.apple.Dock.agent\n-\t0\tcom.example.daemon\n",
        );
        assert_eq!(mac.len(), 2);
        assert_eq!(mac[0].main_pid, Some(501));
        assert_eq!(mac[0].state, ServiceState::Running);
        assert_eq!(mac[1].state, ServiceState::Stopped);
    }

    #[test]
    fn filter_and_search() {
        let mut svcs = parse_systemctl_list_units(LIST_UNITS);
        merge_unit_files(&mut svcs, &parse_unit_files(UNIT_FILES));
        sort_services(&mut svcs);
        assert_eq!(svcs[0].state, ServiceState::Running);
        assert_eq!(filter_services(&svcs, "", StateFilter::Failed).len(), 1);
        assert_eq!(filter_services(&svcs, "journal", StateFilter::All).len(), 1);
        assert_eq!(
            filter_services(&svcs, "CRON", StateFilter::Running).len(),
            1
        );
        assert_eq!(
            filter_services(&svcs, "cron", StateFilter::Stopped).len(),
            0
        );
        assert_eq!(filter_services(&svcs, "", StateFilter::Enabled).len(), 1);
    }

    #[test]
    fn action_availability_and_commands() {
        let svcs = parse_systemctl_list_units(LIST_UNITS);
        let running = &svcs[0];
        assert!(Action::Start.availability(running).is_err());
        assert!(Action::Stop.availability(running).is_ok());
        let stopped = &svcs[2];
        assert!(Action::Stop.availability(stopped).is_err());
        assert_eq!(
            Action::Restart.command_preview(Backend::Systemd, "cron.service"),
            "systemctl restart cron.service"
        );
        assert_eq!(
            Action::Enable.command_preview(Backend::WindowsScm, "Spooler"),
            "sc.exe config Spooler start= auto"
        );
        assert_eq!(Action::Stop.inverse(), Some(Action::Start));
        assert_eq!(Action::Restart.inverse(), None);
        assert!(Action::Stop.undo_note("cron.service").contains("start"));
    }

    #[test]
    fn id_validation_blocks_injection() {
        assert!(validate_service_id("sshd.service").is_ok());
        assert!(validate_service_id("getty@tty1.service").is_ok());
        assert!(validate_service_id("--force").is_err());
        assert!(validate_service_id("a; rm -rf /").is_err());
        assert!(validate_service_id("../etc/passwd").is_err());
        assert!(validate_service_id("").is_err());
    }

    #[test]
    fn privilege_errors_are_honest() {
        let msg = describe_action_error(
            Action::Stop,
            "cron.service",
            "Failed to stop cron.service: Interactive authentication required.",
        );
        assert!(msg.contains("administrator privileges"), "{msg}");
        assert!(
            msg.contains("Interactive authentication"),
            "keeps original detail"
        );
        let msg = describe_action_error(
            Action::Start,
            "nope.service",
            "Unit nope.service not found.",
        );
        assert!(msg.contains("not found"));
    }

    #[test]
    fn gate_requires_confirmation_and_audits() {
        let svcs = parse_systemctl_list_units(LIST_UNITS);
        let mut gate = ConfirmationGate::new();
        // Confirm with nothing pending is an error, not a no-op success.
        assert!(gate.confirm_with(|_, _| Ok("x".into())).is_err());
        let pending = gate.request(&svcs[0], Action::Stop).unwrap();
        assert_eq!(pending.command, "systemctl stop systemd-journald.service");
        assert!(pending.undo_note.contains("start"));
        // Cancel drops it; a later confirm must not execute.
        assert!(gate.cancel().is_some());
        assert!(gate.confirm_with(|_, _| panic!("must not run")).is_err());
        // Confirmed path executes once and audits with undo note.
        gate.request(&svcs[0], Action::Stop).unwrap();
        let out = gate
            .confirm_with(|action, id| Ok(format!("{} {id}", action.verb())))
            .unwrap();
        assert_eq!(out, "stop systemd-journald.service");
        // Cancel and execution are distinct audited outcomes.
        assert_eq!(gate.audit.len(), 2);
        assert!(gate.audit[0].ok && gate.audit[0].outcome.starts_with("cancelled:"));
        assert!(gate.audit[1].ok);
        assert!(gate.audit[1].undo_note.contains("start"));
        // Unavailable actions cannot even be armed.
        assert!(gate.request(&svcs[0], Action::Start).is_err());
    }

    #[test]
    fn agent_api_permissions_confirmation_audit() {
        let svcs = parse_systemctl_list_units(LIST_UNITS);
        // Read-only by default.
        let mut api = AgentApi::new_captured(
            svcs.clone(),
            Backend::Systemd,
            AgentPermissions::default(),
            now_unix_secs(),
        );
        assert_eq!(api.list("", StateFilter::Running).unwrap().len(), 3);
        assert_eq!(api.get("cron").unwrap().id, "cron.service");
        assert!(api.get("nope").is_err());
        let actions = api.actions_for("cron.service").unwrap();
        assert!(actions
            .iter()
            .all(|a| !a.allowed && a.reason.contains("read-only")));
        assert!(api
            .request_action_with("cron.service", Action::Stop, true, |_, _| Ok("x".into()))
            .is_err());
        // The refusal itself is audited.
        assert_eq!(api.audit().len(), 1);
        assert!(!api.audit()[0].ok);

        // Control granted, confirmation still required.
        let perms = AgentPermissions {
            can_read: true,
            can_control: true,
            require_confirmation: true,
        };
        let mut api = AgentApi::new_captured(svcs, Backend::Systemd, perms, now_unix_secs());
        let actions = api.actions_for("cron.service").unwrap();
        let stop = actions.iter().find(|a| a.action == Action::Stop).unwrap();
        assert!(stop.allowed && stop.requires_confirmation);
        assert_eq!(stop.command, "systemctl stop cron.service");
        let err = api
            .request_action_with("cron.service", Action::Stop, false, |_, _| {
                panic!("must not run unconfirmed")
            })
            .unwrap_err();
        assert!(err.contains("confirmation required"), "{err}");
        // Unconfirmed request arms: audited as an arm (ok,
        // distinct outcome), not as a refusal, and not executed.
        assert_eq!(api.audit().len(), 1);
        assert!(api.audit()[0].ok);
        assert!(api.audit()[0].outcome.starts_with("armed:"));
        let ok = api
            .request_action_with("cron.service", Action::Stop, true, |a, id| {
                Ok(format!("{} {id} done", a.verb()))
            })
            .unwrap();
        assert_eq!(ok, "stop cron.service done");
        assert_eq!(api.audit().len(), 2);
        assert!(api.audit()[1].ok);
        assert!(api.audit()[1].undo_note.contains("start cron.service"));
    }

    #[test]
    fn json_and_cli_and_png() {
        let svcs = parse_systemctl_list_units(LIST_UNITS);
        let json = services_json(&svcs[..1]);
        assert!(json.contains("\"id\":\"systemd-journald.service\""));
        assert!(json.contains("\"state\":\"running\""));
        assert!(json.contains("\"main_pid\":null"));

        let a = parse_args(
            ["--theme", "dark", "--once", "--confirm-dialog"]
                .into_iter()
                .map(String::from),
        )
        .unwrap();
        assert_eq!(a.theme, Some(ThemeChoice::Dark));
        assert!(a.once && a.confirm_dialog);
        assert!(parse_args(["--nope"].into_iter().map(String::from)).is_err());

        let png = encode_png_argb(&[0xffff_0000, 0xff00_ff00], 2, 1);
        assert_eq!(&png[..8], &[137, 80, 78, 71, 13, 10, 26, 10]);
        assert!(png.windows(4).any(|w| w == b"IEND"));
    }

    #[test]
    fn effective_uid_parse() {
        assert_eq!(
            parse_effective_uid("Name:\tx\nUid:\t1000\t0\t0\t1000\n"),
            Some(0)
        );
        assert_eq!(
            parse_effective_uid("Uid:\t1000\t1000\t1000\t1000\n"),
            Some(1000)
        );
        assert_eq!(parse_effective_uid("nothing"), None);
    }
}

#[cfg(test)]
mod hostile_tests {
    use super::*;
    #[test]
    fn parsers_reject_spoof_duplicates_and_controls() {
        // Duplicate rows poison the unit whole (proof166):
        // first-wins let a Running row hide a contradicting one.
        let svcs = parse_systemctl_list_units("../../etc.service loaded active running Evil\u{202e}\ncron.service loaded active running Cron \u{1b}[31m\ncron.service loaded inactive dead Dupe\n");
        assert!(svcs.is_empty(), "{svcs:?}");
        let d = parse_systemctl_show("Id=real.service\nId=evil.service\nDescription=Real\u{202e}\nDescription=Evil\nMainPID=9999999999\nRequires=ok.service ../../etc ok.service\n");
        // Duplicate known keys poison the detail whole (fifth
        // pass): first-wins let a clean first value hide the
        // contradicting second one.
        assert_eq!(d.id, "");
        assert!(!d.description.contains('\u{202e}'));
        assert_eq!(d.main_pid, None);
        assert_eq!(d.requires, vec!["ok.service"]);
        let mac = parse_launchctl_list("0\t0\tcom.example.zero\n501\t0\tcom.example.zero\n");
        assert!(mac.is_empty(), "{mac:?}");
        let win = parse_sc_query("SERVICE_NAME: A\nSTATE : 1 STOPPED (not RUNNING)\nSERVICE_NAME: A\nSTATE : 4 RUNNING\n");
        assert!(win.is_empty(), "{win:?}");
        // Unknown sub-state / unloaded unit must not read Running,
        // and a duplicate STATE line inside one sc block must not
        // flip the first verdict.
        let svcs = parse_systemctl_list_units(
            "a.service loaded active banana A\nb.service not-found active running B\nc.service loaded active running C\n",
        );
        assert_eq!(svcs[0].state, ServiceState::Unknown);
        assert_eq!(svcs[1].state, ServiceState::Unknown);
        assert_eq!(svcs[2].state, ServiceState::Running);
        // Duplicate DISPLAY_NAME/STATE inside one sc block
        // poisons the row whole (depth-2): first-wins let a
        // clean first pair hide contradicting evidence.
        let win = parse_sc_query(
            "SERVICE_NAME: A\nDISPLAY_NAME: Real\nSTATE : 1 STOPPED\nDISPLAY_NAME: Evil\nSTATE : 4 RUNNING\n",
        );
        assert!(win.is_empty(), "{win:?}");
        assert!(validate_service_id(".service").is_err());
        assert!(validate_service_id("a@b@c.service").is_err());
        assert!(validate_service_id(":").is_err());
    }
    #[test]
    fn availability_and_pending_not_false_ready() {
        let mut svc = Service::new("x.service", Backend::Systemd);
        svc.state = ServiceState::Unknown;
        svc.startup = Startup::Masked;
        for a in Action::ALL {
            assert!(a.availability(&svc).is_err(), "{a:?} on unknown/masked");
        }
        svc.state = ServiceState::Stopped;
        assert!(
            Action::Restart.availability(&svc).is_err(),
            "restart masked"
        );
        assert!(
            Action::Disable.availability(&svc).is_err(),
            "disable masked"
        );
        // Unconfirmed agent request arms (step 1 of two) and
        // executes nothing; only a matching confirmed call runs.
        let mut running = Service::new("cron.service", Backend::Systemd);
        running.state = ServiceState::Running;
        let perms = AgentPermissions {
            can_read: true,
            can_control: true,
            require_confirmation: true,
        };
        let mut api =
            AgentApi::new_captured(vec![running], Backend::Systemd, perms, now_unix_secs());
        assert!(api
            .request_action_with("cron.service", Action::Stop, false, |_, _| {
                panic!("must not run unconfirmed")
            })
            .is_err());
        assert!(api.gate.pending.is_some(), "step 1 must arm the action");
        let ok = api
            .request_action_with("cron.service", Action::Stop, true, |a, id| {
                Ok(format!("{} {id}", a.verb()))
            })
            .unwrap();
        assert_eq!(ok, "stop cron.service");
        assert!(api.gate.pending.is_none());
    }
    #[test]
    fn get_ambiguous_name_and_png_oversize() {
        let mut a = Service::new("a.service", Backend::Systemd);
        a.name = "shared".into();
        let mut b = Service::new("b.service", Backend::Systemd);
        b.name = "shared".into();
        let api = AgentApi::new_captured(
            vec![a, b],
            Backend::Systemd,
            AgentPermissions::default(),
            now_unix_secs(),
        );
        assert!(
            api.get("shared").is_err(),
            "ambiguous name must not pick first"
        );
        assert_eq!(api.get("b.service").unwrap().id, "b.service");
        assert!(encode_png_argb(&[0], u32::MAX, u32::MAX).is_empty());
        assert!(encode_png_argb(&[0], 100_000, 100_000).is_empty());
    }
}

#[cfg(test)]
mod chunk3_audit_tests {
    use super::*;
    #[test]
    fn audit_cap_dropped_and_monotonic_seq() {
        let mut gate = ConfirmationGate::new();
        let long = "s".repeat(5000);
        for _ in 0..(AUDIT_CAP + 6) {
            gate.record_refusal(Action::Stop, &long, &long);
        }
        assert_eq!(gate.audit.len(), AUDIT_CAP);
        assert_eq!(gate.audit_dropped(), 6);
        assert_eq!(gate.audit[0].seq, 7);
        assert!(gate.audit[0].outcome.chars().count() <= AUDIT_FIELD_CAP);
    }

    #[test]
    fn proof5_launchctl_crashed_is_failed() {
        let svcs = parse_launchctl_list(
            "PID\tStatus\tLabel\n-\t1\tcom.example.crashed\n-\t0\tcom.example.clean\n123\t0\tcom.example.running\n-\t-9\tcom.example.signalled\n",
        );
        let state = |id: &str| svcs.iter().find(|s| s.id == id).unwrap().state;
        assert_eq!(state("com.example.crashed"), ServiceState::Failed);
        assert_eq!(state("com.example.signalled"), ServiceState::Failed);
        assert_eq!(state("com.example.clean"), ServiceState::Stopped);
        assert_eq!(state("com.example.running"), ServiceState::Running);
    }
}

#[cfg(test)]
mod proof29_tests {
    use super::*;

    #[test]
    fn proof29_systemctl_descriptionless_rows_and_linked_not_enabled() {
        let svcs = parse_systemctl_list_units(
            "● broken.service loaded failed failed\ncron.service loaded active running\n",
        );
        assert_eq!(svcs.len(), 2, "{svcs:?}");
        assert_eq!(svcs[0].state, ServiceState::Failed);
        assert_eq!(svcs[1].state, ServiceState::Running);
        let files = parse_unit_files(
            "foo.service linked -\nbar.service alias -\nbaz.service enabled enabled\n",
        );
        assert!(!files["foo.service"].is_enabled(), "{files:?}");
        // Alias rows are skipped whole (phantom stopped row).
        assert!(!files.contains_key("bar.service"), "{files:?}");
        assert!(files["baz.service"].is_enabled());
    }

    #[test]
    fn proof29_agent_backend_mismatch_and_alias_resolution_refused() {
        let mut svc = services_from_initd(&["cron".to_string()])[0].clone();
        svc.state = ServiceState::Stopped;
        svc.startup = Startup::Disabled;
        let mut api = AgentApi::new_captured(
            vec![svc],
            Backend::Systemd,
            AgentPermissions {
                can_read: true,
                can_control: true,
                require_confirmation: false,
            },
            now_unix_secs(),
        );
        // Preview says `service cron start`; execution must not
        // silently become `systemctl start cron`.
        let err = api
            .request_action_with("cron", Action::Start, true, |_, _| {
                panic!("runner must not be called on backend mismatch")
            })
            .unwrap_err();
        assert!(err.contains("backend"), "{err}");

        // foo.service.backup must not resolve as foo.service.
        let svcs =
            parse_systemctl_list_units("foo.service.backup loaded inactive dead Backup copy\n");
        let api = AgentApi::new_captured(
            svcs,
            Backend::Systemd,
            AgentPermissions {
                can_read: true,
                can_control: true,
                require_confirmation: false,
            },
            now_unix_secs(),
        );
        assert!(api.get("foo.service").is_err());
        // Non-.service units are not listed as services at all.
        assert!(api.get("foo.service.backup").is_err());

        // Duplicate exact ids are ambiguous, never first-wins.
        let mut a = Service::new("a.service", Backend::Systemd);
        a.state = ServiceState::Running;
        let mut b = Service::new("a.service", Backend::Systemd);
        b.state = ServiceState::Stopped;
        let api = AgentApi::new_captured(
            vec![a, b],
            Backend::Systemd,
            AgentPermissions {
                can_read: true,
                can_control: true,
                require_confirmation: false,
            },
            now_unix_secs(),
        );
        assert!(api.get("a.service").is_err());
    }
}

#[cfg(test)]
mod proof49_tests {
    use super::*;

    #[test]
    fn proof49_sc_state_code_and_label_must_agree() {
        let state = |text: &str| parse_sc_query(text)[0].state;
        assert_eq!(
            state("SERVICE_NAME: A\nSTATE : 4 RUNNING\n"),
            ServiceState::Running
        );
        assert_eq!(
            state("SERVICE_NAME: A\nSTATE : 1 STOPPED (not RUNNING)\n"),
            ServiceState::Stopped
        );
        // Code/label disagreement, lookalike key, non-canonical codes.
        assert_eq!(
            state("SERVICE_NAME: A\nSTATE : 4 STOPPED\n"),
            ServiceState::Unknown
        );
        assert_eq!(
            state("SERVICE_NAME: A\nSTATE : 1 RUNNING\n"),
            ServiceState::Unknown
        );
        assert_eq!(
            state("SERVICE_NAME: A\nSTATEFOO : 4 RUNNING\n"),
            ServiceState::Unknown
        );
        assert_eq!(
            state("SERVICE_NAME: A\nSTATE : 04 RUNNING\n"),
            ServiceState::Unknown
        );
        assert_eq!(
            state("SERVICE_NAME: A\nSTATE : +4 RUNNING\n"),
            ServiceState::Unknown
        );
        assert_eq!(
            state("SERVICE_NAME: A\nSTATE : RUNNING 4\n"),
            ServiceState::Unknown
        );
    }

    #[test]
    fn proof49_launchctl_garbage_columns_not_stopped() {
        let one = |line: &str| parse_launchctl_list(line).into_iter().next().unwrap();
        assert_eq!(one("-\t0\tcom.example.a\n").state, ServiceState::Stopped);
        assert_eq!(one("-\t1\tcom.example.a\n").state, ServiceState::Failed);
        assert_eq!(one("123\t0\tcom.example.a\n").state, ServiceState::Running);
        for bad in [
            "-\tgarbage\tcom.example.a\n",
            "abc\t0\tcom.example.a\n",
            "+123\t0\tcom.example.a\n",
            "0123\t0\tcom.example.a\n",
            "-\t+0\tcom.example.a\n",
            "-\t00\tcom.example.a\n",
            "-\t-0\tcom.example.a\n",
            "123\tgarbage\tcom.example.a\n",
            "123\t0\tcom.example.a\textra\n",
        ] {
            let svc = one(bad);
            assert_eq!(svc.state, ServiceState::Unknown, "{bad:?}");
        }
        assert_eq!(one("+123\t0\tcom.example.a\n").main_pid, None);
    }

    #[test]
    fn proof49_effective_uid_canonical_and_unambiguous() {
        assert_eq!(parse_effective_uid("Uid:\t1000\t0\t0\t1000\n"), Some(0));
        for bad in [
            "Uid:\tgarbage\t0\t0\t1000\n",
            "Uid:\t1000\t+0\t0\t1000\n",
            "Uid:\t1000\t00\t0\t1000\n",
            "Uid:\t1000\n",
            "Uid:\t1000\t0\t0\t1000\nUid:\t1000\t1000\t1000\t1000\n",
            "Uid:\t1000\t0\t0\t1000\nUid:\t1000\t0\t0\t1000\n",
        ] {
            assert_eq!(parse_effective_uid(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn proof49_systemctl_show_canonical_numbers_and_id() {
        let d = parse_systemctl_show("Id=../../evil\nMainPID=+123\n");
        assert_eq!(d.id, "");
        assert_eq!(d.main_pid, None);
        assert_eq!(parse_systemctl_show("MainPID=0123\n").main_pid, None);
        assert_eq!(parse_systemctl_show("MainPID=123\n").main_pid, Some(123));
        // systemd prints UINT64_MAX for unset cgroup accounting.
        assert_eq!(
            parse_systemctl_show("MemoryCurrent=18446744073709551615\n").memory_current,
            None
        );
        assert_eq!(
            parse_systemctl_show("TasksCurrent=18446744073709551615\n").tasks_current,
            None
        );
        assert_eq!(
            parse_systemctl_show("MemoryCurrent=0\n").memory_current,
            Some(0)
        );
        assert_eq!(parse_systemctl_show("NRestarts=01\n").n_restarts, None);
        assert_eq!(parse_systemctl_show("NRestarts=+1\n").n_restarts, None);
    }

    #[test]
    fn proof49_merge_masked_and_instance_units() {
        let mut svcs: Vec<Service> = Vec::new();
        merge_unit_files(
            &mut svcs,
            &parse_unit_files(
                "masked-thing.service masked enabled\ngetty@tty1.service disabled disabled\nautovt@.service alias -\n",
            ),
        );
        let masked = svcs
            .iter()
            .find(|s| s.id == "masked-thing.service")
            .unwrap();
        assert_eq!(masked.startup, Startup::Masked);
        assert_eq!(masked.load_state, "masked");
        assert_ne!(masked.state, ServiceState::Running);
        let inst = svcs.iter().find(|s| s.id == "getty@tty1.service").unwrap();
        assert_eq!(inst.state, ServiceState::Stopped);
        assert!(svcs.iter().all(|s| s.id != "autovt@.service"));
    }
}

#[cfg(test)]
mod proof81_tests {
    use super::*;
    #[test]
    fn proof81_unit_files_extra_columns_refused() {
        let files = parse_unit_files(
            "good.service enabled enabled\njunk.service enabled enabled extra\nbadpreset.service enabled bogus\nshort.service disabled\n",
        );
        assert_eq!(files.get("good.service"), Some(&Startup::Enabled));
        assert_eq!(files.get("short.service"), Some(&Startup::Disabled));
        assert!(!files.contains_key("junk.service"), "{files:?}");
        assert!(!files.contains_key("badpreset.service"), "{files:?}");
    }
}

#[cfg(test)]
mod proof117_tests {
    use super::*;

    #[test]
    fn proof117_systemctl_show_numeric_fields_unpadded() {
        // systemctl prints `MainPID=123` with no padding; a padded
        // numeric value is garbled evidence, not a pid/figure.
        assert_eq!(parse_systemctl_show("MainPID=123\n").main_pid, Some(123));
        assert_eq!(parse_systemctl_show("MainPID= 123\n").main_pid, None);
        assert_eq!(parse_systemctl_show("MainPID=123 \n").main_pid, None);
        assert_eq!(parse_systemctl_show("NRestarts=2\n").n_restarts, Some(2));
        assert_eq!(parse_systemctl_show("NRestarts= 2\n").n_restarts, None);
        assert_eq!(
            parse_systemctl_show("MemoryCurrent=1024 \n").memory_current,
            None
        );
        assert_eq!(
            parse_systemctl_show("TasksCurrent= 3\n").tasks_current,
            None
        );
    }
}

#[cfg(test)]
mod proof166_tests {
    use super::*;

    #[test]
    fn proof166_systemctl_rows_exact_grammar_and_duplicates_poison() {
        // systemctl emits LF, ASCII-space columns, at most one
        // bullet and only on failed units. CRLF/NBSP/tab repair,
        // repeated bullets, or a bullet on a running row minted
        // a Running verdict from garbled evidence; a duplicate
        // row contradicting the first was silently first-wins.
        for bad in [
            "cron.service loaded active running Cron\r\n",
            "cron.service\u{a0}loaded active running Cron\n",
            "cron.service\tloaded active running Cron\n",
            "●● broken.service loaded failed failed Broken\n",
            "● cron.service loaded active running Cron\n",
            "\u{a0}cron.service loaded active running Cron\n",
        ] {
            assert!(parse_systemctl_list_units(bad).is_empty(), "{bad:?}");
        }
        let dup = parse_systemctl_list_units(
            "cron.service loaded active running Cron\ncron.service loaded failed failed Cron\n",
        );
        assert!(
            dup.iter().all(|s| s.state != ServiceState::Running),
            "{dup:?}"
        );
        // Canonical rows still parse.
        let ok = parse_systemctl_list_units(
            "  cron.service loaded active running Cron\n● broken.service loaded failed failed Broken\n",
        );
        assert_eq!(ok.len(), 2);
        assert_eq!(ok[0].state, ServiceState::Running);
        assert_eq!(ok[1].state, ServiceState::Failed);

        // list-unit-files: same exact grammar; duplicates poison
        // instead of first-wins enabled.
        for bad in [
            "cron.service enabled enabled\r\n",
            "cron.service\tenabled enabled\n",
            "cron.service\u{a0}enabled enabled\n",
            " cron.service enabled enabled\n",
        ] {
            assert!(parse_unit_files(bad).is_empty(), "{bad:?}");
        }
        let files =
            parse_unit_files("cron.service enabled enabled\ncron.service disabled disabled\n");
        assert!(!files.contains_key("cron.service"), "{files:?}");
    }

    #[test]
    fn proof166_launchctl_sc_show_exact_grammar() {
        // launchctl is tab-separated LF with an exact header;
        // space/NBSP/CRLF repair and duplicate first-wins minted
        // Running. A fake header row is not a service either.
        for bad in [
            "501 0 com.example.a\n",
            "501\u{a0}0\u{a0}com.example.a\n",
            "501\t0\tcom.example.a\r\n",
        ] {
            let svcs = parse_launchctl_list(bad);
            assert!(
                svcs.iter().all(|s| s.state != ServiceState::Running),
                "{bad:?} {svcs:?}"
            );
        }
        let dup = parse_launchctl_list("501\t0\tcom.example.a\n-\t1\tcom.example.a\n");
        assert!(
            dup.iter().all(|s| s.state != ServiceState::Running),
            "{dup:?}"
        );
        assert_eq!(
            parse_launchctl_list("PID\tStatus\tLabel\n501\t0\tcom.example.a\n")[0].state,
            ServiceState::Running
        );

        // sc.exe: single colon, ASCII-space indent only; a
        // repeated colon or NBSP indent was trim-repaired.
        for bad in [
            "SERVICE_NAME: A\nSTATE ::: 4 RUNNING\n",
            "SERVICE_NAME: A\n\u{a0}STATE : 4 RUNNING\n",
            "SERVICE_NAME:\u{a0}A\nSTATE : 4 RUNNING\n",
        ] {
            let svcs = parse_sc_query(bad);
            assert!(
                svcs.iter().all(|s| s.state != ServiceState::Running),
                "{bad:?} {svcs:?}"
            );
        }
        assert_eq!(
            parse_sc_query("SERVICE_NAME: A\r\n        STATE              : 4  RUNNING\r\n")[0]
                .state,
            ServiceState::Running,
            "real sc.exe CRLF still parses"
        );

        // systemctl show: identity/state values are unpadded;
        // padded spellings were trim-repaired into identity,
        // and argv[]= anywhere in ExecStart minted a command.
        let d = parse_systemctl_show("Id= sshd.service \nActiveState= active \n");
        assert_eq!(d.id, "");
        assert_eq!(d.active_state, "");
        let d = parse_systemctl_show("ExecStart=junk argv[]=/bin/evil ;\n");
        assert_ne!(d.exec_start, "/bin/evil");
        let d = parse_systemctl_show(
            "Id=sshd.service\nActiveState=active\nExecStart={ path=/usr/sbin/sshd ; argv[]=/usr/sbin/sshd -D ; ignore_errors=no }\n",
        );
        assert_eq!(d.id, "sshd.service");
        assert_eq!(d.exec_start, "/usr/sbin/sshd -D");
    }
}

#[cfg(test)]
mod resume1_guard_tests {
    use super::*;
    #[test]
    fn systemd_control_requires_service_units() {
        for bad in [
            "poweroff.target",
            "reboot.target",
            "home.mount",
            "system.slice",
            "dbus.socket",
            "cron",
            "autovt@.service",
        ] {
            assert!(
                validate_for_backend(Backend::Systemd, bad).is_err(),
                "{bad}"
            );
            assert!(run_action(Backend::Systemd, Action::Start, bad).is_err());
        }
        assert!(validate_for_backend(Backend::Systemd, "cron.service").is_ok());
        assert!(validate_for_backend(Backend::Systemd, "getty@tty1.service").is_ok());
        let svcs = parse_systemctl_list_units(
            "poweroff.target loaded inactive dead Power Off\ncron.service loaded active running Cron\n",
        );
        assert_eq!(svcs.len(), 1);
        assert_eq!(svcs[0].id, "cron.service");
        let files = parse_unit_files("syslog.service alias -\ncron.service enabled enabled\n");
        assert!(!files.contains_key("syslog.service"), "{files:?}");
    }
    #[test]
    fn gate_refuses_overwrite_and_backend_swap() {
        let svcs = parse_systemctl_list_units(
            "cron.service loaded active running Cron\nssh.service loaded active running SSH\n",
        );
        let mut gate = ConfirmationGate::new();
        gate.request(&svcs[0], Action::Stop).unwrap();
        assert!(gate.request(&svcs[1], Action::Stop).is_err());
        assert_eq!(gate.pending.as_ref().unwrap().service_id, "cron.service");
        assert!(gate.confirm(Backend::SysVInit).is_err());
        assert!(gate.pending.is_none());
    }
}

#[cfg(test)]
mod resume2_guard_tests {
    use super::*;

    fn control_api(svcs: Vec<Service>, backend: Backend) -> AgentApi {
        AgentApi::new_captured(
            svcs,
            backend,
            AgentPermissions {
                can_read: true,
                can_control: true,
                require_confirmation: true,
            },
            now_unix_secs(),
        )
    }

    #[test]
    fn lone_confirmed_true_executes_nothing() {
        let mut running = Service::new("cron.service", Backend::Systemd);
        running.state = ServiceState::Running;
        let mut api = control_api(vec![running], Backend::Systemd);
        // Single call asserting confirmed:true: refused, audited.
        let err = api
            .request_action_with("cron.service", Action::Stop, true, |_, _| {
                panic!("lone confirmed:true must not execute")
            })
            .unwrap_err();
        assert!(err.contains("no armed action"), "{err}");
        assert_eq!(api.audit().len(), 1);
        assert!(!api.audit()[0].ok);
        // Arm, then confirm a *different* action: refused, disarmed.
        assert!(api
            .request_action_with("cron.service", Action::Stop, false, |_, _| {
                panic!("arm must not execute")
            })
            .is_err());
        let err = api
            .request_action_with("cron.service", Action::Restart, true, |_, _| {
                panic!("mismatched confirm must not execute")
            })
            .unwrap_err();
        assert!(err.contains("does not match"), "{err}");
        assert!(api.gate.pending.is_none(), "mismatch must disarm");
        // Arm, let it expire, confirm: refused.
        assert!(api
            .request_action_with("cron.service", Action::Stop, false, |_, _| {
                panic!("arm must not execute")
            })
            .is_err());
        api.armed_at = std::time::Instant::now()
            .checked_sub(AGENT_CONFIRM_TTL + std::time::Duration::from_secs(1));
        let err = api
            .request_action_with("cron.service", Action::Stop, true, |_, _| {
                panic!("expired confirm must not execute")
            })
            .unwrap_err();
        assert!(err.contains("expired"), "{err}");
        // Proper two-step still executes exactly once.
        assert!(api
            .request_action_with("cron.service", Action::Stop, false, |_, _| {
                panic!("arm must not execute")
            })
            .is_err());
        assert!(api
            .request_action_with("cron.service", Action::Stop, true, |_, _| {
                Ok("done".into())
            })
            .is_ok());
        assert!(api
            .request_action_with("cron.service", Action::Stop, true, |_, _| {
                panic!("replay must not execute")
            })
            .is_err());
    }

    #[test]
    fn launchd_domain_is_identity_and_never_guessed() {
        let system_text = "system = {\n\ttype = system\n\tservices = {\n\t\t412\t0\tcom.example.agent\n\t\t-\t0\tcom.apple.sshd\n\t}\n}\n";
        let gui_text = "gui/501 = {\n\tservices = {\n\t\t900\t0\tcom.example.agent\n\t}\n}\n";
        let system = parse_launchctl_domain(system_text, LaunchdDomain::System).unwrap();
        let gui = parse_launchctl_domain(gui_text, LaunchdDomain::Gui(501)).unwrap();
        assert_eq!(system.len(), 2);
        assert_eq!(gui.len(), 1);
        assert_eq!(system[0].launchd_domain, Some(LaunchdDomain::System));
        assert_eq!(gui[0].launchd_domain, Some(LaunchdDomain::Gui(501)));
        // Same label, distinct identities and exact previews.
        assert_ne!(system[0].identity_key(), gui[0].identity_key());
        assert_eq!(
            Action::Stop.command_preview_for(&gui[0]),
            "launchctl kill SIGTERM gui/501/com.example.agent"
        );
        assert_eq!(
            Action::Start.command_preview_for(&system[0]),
            "launchctl kickstart system/com.example.agent"
        );
        // A listing for the wrong domain is never relabelled.
        assert!(parse_launchctl_domain(gui_text, LaunchdDomain::System).is_none());
        assert!(parse_launchctl_domain("system = {\n}\n", LaunchdDomain::System).is_none());
        // Duplicate label inside one domain poisons it.
        let dup = "system = {\n\tservices = {\n\t\t1\t0\tcom.example.a\n\t\t2\t0\tcom.example.a\n\t}\n}\n";
        assert!(parse_launchctl_domain(dup, LaunchdDomain::System)
            .unwrap()
            .is_empty());
        // Unknown-domain rows (legacy list) are display-only.
        let legacy = parse_launchctl_list("501\t0\tcom.example.agent\n");
        assert_eq!(legacy[0].launchd_domain, None);
        for a in Action::ALL {
            assert!(a.availability(&legacy[0]).is_err(), "{a:?}");
        }
        let mut gate = ConfirmationGate::new();
        assert!(gate.request(&legacy[0], Action::Stop).is_err());
        assert!(run_action(Backend::Launchd, Action::Stop, "com.example.agent").is_err());
        // Gate binds the exact domain into pending + preview.
        let mut gate = ConfirmationGate::new();
        let pending = gate.request(&gui[0], Action::Stop).unwrap();
        assert_eq!(pending.launchd_domain, Some(LaunchdDomain::Gui(501)));
        assert!(pending.command.contains("gui/501/com.example.agent"));
        // Agent get() with both domains present is ambiguous by id.
        let mut both = system.clone();
        both.extend(gui.clone());
        let api = control_api(both, Backend::Launchd);
        assert!(api.get("com.example.agent").is_err());
        assert_eq!(
            api.get("gui/501/com.example.agent").unwrap().launchd_domain,
            Some(LaunchdDomain::Gui(501))
        );
        assert!(service_json(&gui[0]).contains("\"launchd_domain\":\"gui/501\""));
    }
}

#[cfg(test)]
mod resume3_guard_tests {
    use super::*;

    fn running_cron() -> Service {
        let mut svc = Service::new("cron.service", Backend::Systemd);
        svc.state = ServiceState::Running;
        svc
    }

    fn control_api(svcs: Vec<Service>) -> AgentApi {
        AgentApi::new_captured(
            svcs,
            Backend::Systemd,
            AgentPermissions {
                can_read: true,
                can_control: true,
                require_confirmation: true,
            },
            now_unix_secs(),
        )
    }

    #[test]
    fn scm_service_name_validated_raw_not_laundered() {
        // Format/control chars that sanitising would strip, and
        // over-long names truncation would shorten into a valid
        // different id, are refused whole.
        for evil in [
            "SERVICE_NAME: Spooler\u{200b}X\nSTATE : 4 RUNNING\n",
            "SERVICE_NAME: Spooler\tX\nSTATE : 4 RUNNING\n",
            "SERVICE_NAME: Spooler\u{1b}X\nSTATE : 4 RUNNING\n",
            "SERVICE_NAME:\tSpooler\nSTATE : 4 RUNNING\n",
        ] {
            assert!(parse_sc_query(evil).is_empty(), "{evil:?}");
        }
        let long = format!("SERVICE_NAME: {}\nSTATE : 4 RUNNING\n", "a".repeat(256));
        assert!(parse_sc_query(&long).is_empty());
        let exact = format!("SERVICE_NAME: {}\nSTATE : 4 RUNNING\n", "a".repeat(255));
        assert_eq!(parse_sc_query(&exact).len(), 1);
        // A laundered duplicate poisons the accepted identity.
        let dup = "SERVICE_NAME: Spooler\nSTATE : 4 RUNNING\n\
                   SERVICE_NAME: Spooler\u{200b}\nSTATE : 1 STOPPED\n";
        assert!(parse_sc_query(dup).is_empty());
        // Blank / format-only display name falls back to the id.
        for display in ["", "   ", "\u{200b}\u{202e}"] {
            let text =
                format!("SERVICE_NAME: Spooler\nDISPLAY_NAME: {display}\nSTATE : 4 RUNNING\n");
            let svcs = parse_sc_query(&text);
            assert_eq!(svcs[0].name, "Spooler", "display {display:?}");
        }
        let svcs = parse_sc_query(
            "SERVICE_NAME: Spooler\nDISPLAY_NAME: Print Spooler\nSTATE : 4 RUNNING\n",
        );
        assert_eq!(svcs[0].name, "Print Spooler");
    }

    #[test]
    fn agent_get_blank_id_refused() {
        let mut blank = Service::new("ssh.service", Backend::Systemd);
        blank.name = String::new();
        let api = control_api(vec![blank, running_cron()]);
        assert!(api.get("").is_err());
        assert!(api.get("   ").is_err());
        assert_eq!(api.get("cron.service").unwrap().id, "cron.service");
    }

    #[test]
    fn json_escapes_bidi_format_del_and_caps_fields() {
        let mut svc = running_cron();
        svc.description = "a\u{202e}b\u{2028}c\u{2029}d\u{7f}e\u{85}f\u{200b}g\u{e0041}h".into();
        let json = service_json(&svc);
        for raw in [
            '\u{202e}',
            '\u{2028}',
            '\u{2029}',
            '\u{7f}',
            '\u{85}',
            '\u{200b}',
            '\u{e0041}',
        ] {
            assert!(!json.contains(raw), "raw U+{:04X} in {json}", raw as u32);
        }
        for escaped in [
            "\\u202e", "\\u2028", "\\u2029", "\\u007f", "\\u0085", "\\u200b",
        ] {
            assert!(json.contains(escaped), "{escaped} missing in {json}");
        }
        // Astral format char: valid surrogate-pair spelling.
        assert!(json.contains("\\udb40\\udc41"), "{json}");
        // Fields are capped, however large the struct is.
        svc.id = "i".repeat(5000);
        svc.name = "n".repeat(5000);
        svc.description = "d".repeat(5000);
        svc.load_state = "l".repeat(5000);
        let json = service_json(&svc);
        assert!(json.len() < 2000, "uncapped json: {} bytes", json.len());
        let desc = json
            .split("\"description\":\"")
            .nth(1)
            .and_then(|rest| rest.split("\",\"state\"").next())
            .unwrap();
        assert_eq!(desc.len(), 1030); // 1024 + truncation marker
    }

    #[test]
    fn audit_requires_can_read_and_refusals_are_audited() {
        // Without can_read the trail is undisclosed (empty/0),
        // even though refusals are still recorded internally.
        let mut api = AgentApi::new_captured(
            vec![running_cron()],
            Backend::Systemd,
            AgentPermissions {
                can_read: false,
                can_control: true,
                require_confirmation: true,
            },
            now_unix_secs(),
        );
        assert!(api
            .request_action_with("cron.service", Action::Stop, false, |_, _| {
                panic!("must not run")
            })
            .is_err());
        assert!(api.audit().is_empty(), "audit readable without can_read");
        assert_eq!(api.audit_dropped(), 0);
        assert_eq!(api.gate.audit.len(), 1, "refusal still recorded");
        api.permissions.can_read = true;
        assert_eq!(api.audit().len(), 1);
        // can_read was false at request time, so resolution was
        // refused and recorded as a refusal, not an arm.
        assert!(!api.audit()[0].ok);
        assert!(api.audit()[0].outcome.contains("may not read"));

        // Resolution failure, unavailable arm and arm-while-pending
        // are all audited refusals, not silent `?` exits.
        let mut ssh = Service::new("ssh.service", Backend::Systemd);
        ssh.state = ServiceState::Running;
        let mut api = control_api(vec![running_cron(), ssh]);
        assert!(api
            .request_action_with("nope.service", Action::Stop, false, |_, _| {
                panic!("must not run")
            })
            .is_err());
        assert!(api
            .request_action_with("cron.service", Action::Start, false, |_, _| {
                panic!("unavailable action must not run")
            })
            .is_err());
        assert!(api
            .request_action_with("cron.service", Action::Stop, false, |_, _| {
                panic!("arm must not run")
            })
            .is_err());
        assert!(api
            .request_action_with("ssh.service", Action::Stop, false, |_, _| {
                panic!("second arm must not run")
            })
            .is_err());
        // Pending survives the refused second arm.
        assert_eq!(
            api.gate.pending.as_ref().unwrap().service_id,
            "cron.service"
        );
        assert_eq!(api.audit().len(), 4, "{:?}", api.audit());
        // Three refusals and one arm (ok, distinct outcome).
        assert_eq!(api.audit().iter().filter(|e| !e.ok).count(), 3);
        assert_eq!(
            api.audit()
                .iter()
                .filter(|e| e.ok && e.outcome.starts_with("armed:"))
                .count(),
            1
        );
    }

    #[test]
    fn permission_denied_confirm_disarms_pending() {
        let mut api = control_api(vec![running_cron()]);
        assert!(api
            .request_action_with("cron.service", Action::Stop, false, |_, _| {
                panic!("arm must not run")
            })
            .is_err());
        assert!(api.gate.pending.is_some());
        // Control revoked, then a confirm attempt: refused,
        // audited, and the arm is dropped.
        api.permissions.can_control = false;
        let err = api
            .request_action_with("cron.service", Action::Stop, true, |_, _| {
                panic!("denied confirm must not run")
            })
            .unwrap_err();
        assert!(err.contains("permission denied"), "{err}");
        assert!(api.gate.pending.is_none(), "denied confirm must disarm");
        assert!(api.armed_at.is_none());
        assert!(api.audit().last().unwrap().outcome.contains("permission"));
        // Permissions restored: the stale arm cannot execute.
        api.permissions.can_control = true;
        let err = api
            .request_action_with("cron.service", Action::Stop, true, |_, _| {
                panic!("stale arm must not run")
            })
            .unwrap_err();
        assert!(err.contains("no armed action"), "{err}");

        // Same for a confirm whose id no longer resolves
        // (including can_read revoked since arming).
        let mut api = control_api(vec![running_cron()]);
        assert!(api
            .request_action_with("cron.service", Action::Stop, false, |_, _| {
                panic!("arm must not run")
            })
            .is_err());
        api.permissions.can_read = false;
        assert!(api
            .request_action_with("cron.service", Action::Stop, true, |_, _| {
                panic!("unreadable confirm must not run")
            })
            .is_err());
        assert!(api.gate.pending.is_none(), "denied confirm must disarm");
        assert_eq!(api.gate.audit.len(), 2, "arm + denied confirm audited");
    }

    #[test]
    fn render_write_fd_safe_hardlink_mode_and_truncate() {
        let base =
            std::env::temp_dir().join(format!("crabby-services-render-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        // New file: written, 0600 on Unix.
        let new = base.join("new.png");
        write_render_png(new.to_str().unwrap(), b"png-bytes").unwrap();
        assert_eq!(std::fs::read(&new).unwrap(), b"png-bytes");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&new).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "new render file mode {mode:o}");
        }
        // Existing regular file: truncated through the handle,
        // no stale tail.
        std::fs::write(&new, b"much longer previous contents").unwrap();
        write_render_png(new.to_str().unwrap(), b"short").unwrap();
        assert_eq!(std::fs::read(&new).unwrap(), b"short");
        #[cfg(unix)]
        {
            // Hardlinked destination refused before truncation:
            // the victim under its other name stays intact.
            let victim = base.join("victim.png");
            std::fs::write(&victim, b"keep").unwrap();
            let hard = base.join("hard.png");
            std::fs::hard_link(&victim, &hard).unwrap();
            assert!(write_render_png(hard.to_str().unwrap(), b"evil").is_err());
            assert_eq!(std::fs::read(&victim).unwrap(), b"keep");
            assert_eq!(std::fs::read(&hard).unwrap(), b"keep");
            // Symlink destination refused, target intact.
            let link = base.join("link.png");
            std::os::unix::fs::symlink(&victim, &link).unwrap();
            assert!(write_render_png(link.to_str().unwrap(), b"evil").is_err());
            assert_eq!(std::fs::read(&victim).unwrap(), b"keep");
        }
        let _ = std::fs::remove_dir_all(&base);
    }
}

#[cfg(test)]
mod services4_guard_tests {
    use super::*;

    fn running(id: &str, backend: Backend) -> Service {
        let mut svc = Service::new(id, backend);
        svc.state = ServiceState::Running;
        svc.startup = Startup::Enabled;
        svc
    }

    fn control_api(svcs: Vec<Service>) -> AgentApi {
        AgentApi::new_captured(
            svcs,
            Backend::Systemd,
            AgentPermissions {
                can_read: true,
                can_control: true,
                require_confirmation: true,
            },
            now_unix_secs(),
        )
    }

    #[test]
    fn stale_or_unknown_snapshot_refuses_arm_confirm_and_unconfirmed() {
        // Unknown capture time (0): arm refused, audited as refusal.
        let mut api = control_api(vec![running("cron.service", Backend::Systemd)]);
        api.captured_at = 0;
        let err = api
            .request_action_with("cron.service", Action::Stop, false, |_, _| {
                panic!("stale arm must not run")
            })
            .unwrap_err();
        assert!(err.contains("capture time unknown"), "{err}");
        assert!(api.gate.pending.is_none());
        assert!(!api.audit().last().unwrap().ok);

        // Armed fresh, snapshot then goes stale: confirm refused
        // and disarmed, runner never called.
        let mut api = control_api(vec![running("cron.service", Backend::Systemd)]);
        assert!(api
            .request_action_with("cron.service", Action::Stop, false, |_, _| {
                panic!("arm must not run")
            })
            .is_err());
        api.captured_at = now_unix_secs() - AGENT_SNAPSHOT_MAX_AGE_SECS - 60;
        let err = api
            .request_action_with("cron.service", Action::Stop, true, |_, _| {
                panic!("stale confirm must not run")
            })
            .unwrap_err();
        assert!(err.contains("stale service snapshot"), "{err}");
        assert!(api.gate.pending.is_none() && api.armed_at.is_none());

        // Unconfirmed-control grant is still control: stale refuses.
        let mut api = AgentApi::new_captured(
            vec![running("cron.service", Backend::Systemd)],
            Backend::Systemd,
            AgentPermissions {
                can_read: true,
                can_control: true,
                require_confirmation: false,
            },
            now_unix_secs(),
        );
        api.captured_at = now_unix_secs() - AGENT_SNAPSHOT_MAX_AGE_SECS - 60;
        assert!(api
            .request_action_with("cron.service", Action::Stop, false, |_, _| {
                panic!("stale unconfirmed must not run")
            })
            .is_err());

        // Inside the bound, arming still works.
        let mut api = control_api(vec![running("cron.service", Backend::Systemd)]);
        api.captured_at = now_unix_secs() - AGENT_SNAPSHOT_MAX_AGE_SECS + 60;
        assert!(api
            .request_action_with("cron.service", Action::Stop, false, |_, _| {
                panic!("arm must not run")
            })
            .unwrap_err()
            .contains("confirmation required"));
    }

    #[test]
    fn rearm_revalidates_and_does_not_extend_deadline() {
        let mut api = control_api(vec![running("cron.service", Backend::Systemd)]);
        assert!(api
            .request_action_with("cron.service", Action::Stop, false, |_, _| {
                panic!("arm must not run")
            })
            .is_err());
        // Pretend the arm is 10s old; re-arming must keep that
        // original deadline, not refresh it.
        let original = std::time::Instant::now() - std::time::Duration::from_secs(10);
        api.armed_at = Some(original);
        assert!(api
            .request_action_with("cron.service", Action::Stop, false, |_, _| {
                panic!("re-arm must not run")
            })
            .unwrap_err()
            .contains("confirmation required"));
        assert_eq!(api.armed_at, Some(original), "re-arm extended the deadline");

        // State changed since arming: re-arm revalidates and disarms.
        api.services[0].state = ServiceState::Stopped;
        let err = api
            .request_action_with("cron.service", Action::Stop, false, |_, _| {
                panic!("unavailable re-arm must not run")
            })
            .unwrap_err();
        assert!(err.contains("not running"), "{err}");
        assert!(api.gate.pending.is_none() && api.armed_at.is_none());

        // Expired arm: re-arm reports expiry instead of reviving
        // it; a fresh request then arms anew.
        api.services[0].state = ServiceState::Running;
        assert!(api
            .request_action_with("cron.service", Action::Stop, false, |_, _| {
                panic!("arm must not run")
            })
            .is_err());
        api.armed_at = std::time::Instant::now()
            .checked_sub(AGENT_CONFIRM_TTL + std::time::Duration::from_secs(1));
        let err = api
            .request_action_with("cron.service", Action::Stop, false, |_, _| {
                panic!("expired re-arm must not run")
            })
            .unwrap_err();
        assert!(err.contains("expired"), "{err}");
        assert!(api.gate.pending.is_none());
        assert!(api
            .request_action_with("cron.service", Action::Stop, false, |_, _| {
                panic!("fresh arm must not run")
            })
            .unwrap_err()
            .contains("confirmation required"));
    }

    #[test]
    fn service_detail_validates_backend_and_binds_parsed_detail() {
        // Backend grammar up front, before any tool/platform path.
        for (backend, id) in [
            (Backend::Systemd, "cron"),
            (Backend::Systemd, "poweroff.target"),
            (Backend::Systemd, "foo@.service"),
            (Backend::SysVInit, "cron.service"),
            (Backend::Launchd, "com.example:agent"),
        ] {
            assert!(service_detail(backend, id).is_err(), "{backend:?} {id}");
        }
        let detail = |id: &str, load: &str| ServiceDetail {
            id: id.into(),
            load_state: load.into(),
            ..Default::default()
        };
        // Mismatched/empty Id and implausible/empty LoadState refuse.
        assert!(checked_service_detail(
            Backend::Systemd,
            "cron.service",
            detail("ssh.service", "loaded")
        )
        .is_err());
        assert!(
            checked_service_detail(Backend::Systemd, "cron.service", detail("", "loaded")).is_err()
        );
        assert!(checked_service_detail(
            Backend::Systemd,
            "cron.service",
            detail("cron.service", "")
        )
        .is_err());
        assert!(checked_service_detail(
            Backend::Systemd,
            "cron.service",
            detail("cron.service", "running-ish")
        )
        .is_err());
        assert!(
            checked_service_detail(Backend::Systemd, "cron.service", ServiceDetail::default())
                .is_err()
        );
        for load in ["loaded", "masked", "not-found", "unit-file", "error"] {
            assert!(checked_service_detail(
                Backend::Systemd,
                "cron.service",
                detail("cron.service", load)
            )
            .is_ok());
        }
    }

    #[test]
    fn unit_files_known_states_only_and_merge_validates_keys() {
        let map = parse_unit_files(
            "cron.service bogus -\nssh.service enabled enabled\n\
             a.service enabled-runtime -\nb.service linked -\n\
             c.service indirect -\nd.service transient -\n\
             e.service masked-runtime -\nf.service generated -\n",
        );
        assert!(
            !map.contains_key("cron.service"),
            "unknown state minted a row"
        );
        assert_eq!(map.len(), 7);
        assert!(map.values().all(|s| *s != Startup::Unknown));

        let mut files: HashMap<String, Startup> = HashMap::new();
        files.insert("../evil.service".into(), Startup::Enabled);
        files.insert("poweroff.target".into(), Startup::Enabled);
        files.insert("cron".into(), Startup::Enabled);
        files.insert("foo@.service".into(), Startup::Enabled);
        files.insert("never.service".into(), Startup::Disabled);
        let mut svcs = vec![running("poweroff.target", Backend::Systemd)];
        svcs[0].startup = Startup::Unknown;
        merge_unit_files(&mut svcs, &files);
        assert_eq!(
            svcs[0].startup,
            Startup::Unknown,
            "invalid key stamped startup"
        );
        let ids: Vec<&str> = svcs.iter().map(|s| s.id.as_str()).collect();
        assert_eq!(ids, ["poweroff.target", "never.service"]);
    }

    #[cfg(unix)]
    #[test]
    fn render_ancestor_symlink_refused_before_create_and_mode_tightened() {
        use std::os::unix::fs::PermissionsExt as _;
        let base =
            std::env::temp_dir().join(format!("crabby-services4-render-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("real")).unwrap();
        std::os::unix::fs::symlink(base.join("real"), base.join("linkdir")).unwrap();
        // Missing intermediate under a symlinked ancestor: refused
        // before create_dir_all creates through the symlink.
        let dest = base.join("linkdir/missing/new.png");
        assert!(write_render_png(dest.to_str().unwrap(), b"evil").is_err());
        assert!(
            !base.join("real/missing").exists(),
            "directory created through symlinked ancestor"
        );
        // Existing group/other-readable destination: tightened to
        // 0600, contents replaced.
        let existing = base.join("real/existing.png");
        std::fs::write(&existing, b"old").unwrap();
        std::fs::set_permissions(&existing, std::fs::Permissions::from_mode(0o666)).unwrap();
        write_render_png(existing.to_str().unwrap(), b"new").unwrap();
        assert_eq!(std::fs::read(&existing).unwrap(), b"new");
        let mode = std::fs::metadata(&existing).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "mode {mode:o} not tightened");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn actions_for_requires_backend_match_valid_id_and_fresh_snapshot() {
        // Backend mismatch: nothing allowed, reason names it.
        let api = control_api(vec![running("Spooler", Backend::WindowsScm)]);
        let actions = api.actions_for("Spooler").unwrap();
        assert!(actions
            .iter()
            .all(|a| !a.allowed && a.reason.contains("backend mismatch")));

        // Invalid-for-backend id: nothing allowed, reason set.
        let api = control_api(vec![running("poweroff.target", Backend::Systemd)]);
        let actions = api.actions_for("poweroff.target").unwrap();
        assert!(actions.iter().all(|a| !a.allowed && !a.reason.is_empty()));

        // Valid + fresh: Stop allowed with empty reason.
        let api = control_api(vec![running("cron.service", Backend::Systemd)]);
        let stop = api
            .actions_for("cron.service")
            .unwrap()
            .into_iter()
            .find(|a| a.action == Action::Stop)
            .unwrap();
        assert!(stop.allowed && stop.reason.is_empty());

        // Stale snapshot: not allowed, reason says why.
        let mut api = control_api(vec![running("cron.service", Backend::Systemd)]);
        api.captured_at = 0;
        let stop = api
            .actions_for("cron.service")
            .unwrap()
            .into_iter()
            .find(|a| a.action == Action::Stop)
            .unwrap();
        assert!(!stop.allowed && stop.reason.contains("stale"), "{stop:?}");
    }

    #[test]
    fn caps_args_values_agent_ids_and_filter_query() {
        // take_value cap, both spellings; value not echoed.
        let long = "a".repeat(4097);
        for argv in [
            vec!["--render".to_string(), long.clone()],
            vec![format!("--render={long}")],
            vec!["--detail".to_string(), long.clone()],
        ] {
            let err = parse_args(argv.into_iter()).unwrap_err();
            assert!(err.contains("oversized"), "{err}");
            assert!(err.len() < 64, "error echoes value: {err}");
        }
        assert!(parse_args(["--detail".into(), "a".repeat(4096)].into_iter()).is_ok());

        // Oversized agent id: bounded error and bounded audit.
        let mut api = control_api(vec![running("cron.service", Backend::Systemd)]);
        let huge = "x".repeat(100_000);
        let err = api.get(&huge).unwrap_err();
        assert!(err.len() < 64 && !err.contains(&huge[..64]), "{err}");
        let err = api
            .request_action_with(&huge, Action::Stop, false, |_, _| {
                panic!("oversized id must not run")
            })
            .unwrap_err();
        assert!(err.len() < 64, "{err}");
        let entry = api.audit().last().unwrap();
        assert!(entry.service_id.chars().count() <= AUDIT_FIELD_CAP);
        assert!(entry.outcome.contains("oversized"));

        // Over-long filter query matches in full or not at all,
        // never on a truncated 256-char prefix.
        let mut svc = running("cron.service", Backend::Systemd);
        svc.description = "a".repeat(300);
        let svcs = vec![svc];
        let prefix_plus = format!("{}b", "a".repeat(256));
        assert!(filter_services(&svcs, &prefix_plus, StateFilter::All).is_empty());
        assert_eq!(
            filter_services(&svcs, &"a".repeat(300), StateFilter::All).len(),
            1
        );
        assert!(filter_services(&svcs, &"a".repeat(301), StateFilter::All).is_empty());
    }

    #[test]
    fn sysv_filter_before_cap() {
        let mut names: Vec<String> = (0..5000).map(|i| format!(".junk{i}")).collect();
        names.push("README".into());
        names.push("cron".into());
        names.push("ssh".into());
        let svcs = services_from_initd(&names);
        let ids: Vec<&str> = svcs.iter().map(|s| s.id.as_str()).collect();
        assert_eq!(ids, ["cron", "ssh"]);
    }

    #[test]
    fn launchctl_domain_requires_closing_brace_and_fails_closed_on_overflow() {
        let truncated = "system = {\n\tservices = {\n\t\t412\t0\tcom.example.agent\n";
        assert!(parse_launchctl_domain(truncated, LaunchdDomain::System).is_none());
        let closed = "system = {\n\tservices = {\n\t\t412\t0\tcom.example.agent\n\t}\n}\n";
        assert_eq!(
            parse_launchctl_domain(closed, LaunchdDomain::System)
                .unwrap()
                .len(),
            1
        );
        let mut big = String::from("system = {\n\tservices = {\n");
        for i in 0..8193 {
            big.push_str(&format!("\t\t-\t0\tcom.example.s{i}\n"));
        }
        big.push_str("\t}\n}\n");
        assert!(parse_launchctl_domain(&big, LaunchdDomain::System).is_none());
    }

    #[test]
    fn audit_arm_cancel_distinct_and_secrets_redacted() {
        // Cancelling nothing records nothing.
        let mut gate = ConfirmationGate::new();
        assert!(gate.cancel().is_none());
        assert!(gate.audit.is_empty());
        // Arm (agent) is ok/armed; cancel is ok/cancelled.
        let mut api = control_api(vec![running("cron.service", Backend::Systemd)]);
        assert!(api
            .request_action_with("cron.service", Action::Stop, false, |_, _| {
                panic!("arm must not run")
            })
            .is_err());
        assert!(api.audit()[0].ok && api.audit()[0].outcome.starts_with("armed:"));
        assert!(api.gate.cancel().is_some());
        let last = api.audit().last().unwrap();
        assert!(
            last.ok && last.outcome.starts_with("cancelled:"),
            "{last:?}"
        );
        assert!(api
            .request_action_with("cron.service", Action::Stop, true, |_, _| {
                panic!("cancelled arm must not run")
            })
            .is_err());

        // Secret key=value / key: value patterns never survive
        // describe_action_error or the audit trail.
        for stderr in [
            "failed password=hunter2 retry",
            "failed token: abc123 retry",
            "failed api_key=xyz789 retry",
            "failed Authorization: Bearer tok123 retry",
            "permission denied password=hunter2",
        ] {
            let msg = describe_action_error(Action::Stop, "cron.service", stderr);
            for secret in ["hunter2", "abc123", "xyz789", "tok123"] {
                assert!(!msg.contains(secret), "{secret} leaked in {msg}");
            }
            assert!(msg.contains("[redacted]"), "{msg}");
        }
        // Non-secret key=value is preserved.
        assert!(
            describe_action_error(Action::Stop, "cron.service", "monkey=banana").contains("banana")
        );
        let mut gate = ConfirmationGate::new();
        gate.record_refusal(Action::Stop, "cron.service", "failed password=hunter2");
        assert!(!gate.audit[0].outcome.contains("hunter2"));
    }

    #[test]
    fn consumer_alignment_lib_sinks_route_through_pipeline() {
        // Argv/stderr helper and audit-field cap judge
        // the named shapes through the same supplement
        // + shared pipeline as the bundle sink.
        for text in [
            "/bin/app --api_key=sekrit --private-key sekrit2 Authorization: Bearer sekrit3 https://user:sekrit4@example.test/x",
            "failed Authorization: Digest username=\"u\", response=\"hunter2\", nonce=\"abc\"",
            "failed --header=Authorization:Digest response=hunter2",
        ] {
            for out in [
                redact_exec_capped(text, 512),
                cap_audit_field(text),
                describe_action_error(Action::Stop, "cron.service", text),
            ] {
                assert!(!out.contains("sekrit"), "{text:?} -> {out:?}");
                assert!(!out.contains("hunter2"), "{text:?} -> {out:?}");
            }
        }
        // Benign neighbour stands through the lib sinks.
        assert!(redact_exec_capped("/bin/x monkey=banana", 512).contains("banana"));
        assert!(cap_audit_field("monkey=banana").contains("banana"));
    }

    #[cfg(unix)]
    #[test]
    fn read_bounded_bytes_refuses_symlink() {
        let base =
            std::env::temp_dir().join(format!("crabby-services4-read-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        std::fs::write(base.join("real"), b"data").unwrap();
        std::os::unix::fs::symlink(base.join("real"), base.join("link")).unwrap();
        assert_eq!(read_bounded_bytes(&base.join("real"), 16).unwrap(), b"data");
        assert!(read_bounded_bytes(&base.join("link"), 16).is_none());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn parser_cap_overflow_signals_partial() {
        let mut units = String::new();
        for i in 0..8193 {
            units.push_str(&format!("u{i}.service loaded active running Unit {i}\n"));
        }
        let (svcs, partial) = parse_systemctl_list_units_checked(&units);
        assert!(partial, "8193 lines must signal partial");
        assert_eq!(svcs.len(), 8192);
        // Exactly at the cap (plus trailing newline) is complete.
        let exact: String = units.lines().take(8192).collect::<Vec<_>>().join("\n") + "\n";
        let (svcs, partial) = parse_systemctl_list_units_checked(&exact);
        assert!(!partial && svcs.len() == 8192);

        let mut files = String::new();
        for i in 0..8193 {
            files.push_str(&format!("u{i}.service enabled enabled\n"));
        }
        let (map, partial) = parse_unit_files_checked(&files);
        assert!(partial, "8193 unit-files lines must signal partial");
        assert_eq!(map.len(), 8192);
        let exact: String = files.lines().take(8192).collect::<Vec<_>>().join("\n") + "\n";
        let (map, partial) = parse_unit_files_checked(&exact);
        assert!(!partial && map.len() == 8192);
    }
}

#[cfg(test)]
mod services5_resume1_tests {
    use super::*;

    fn svc(
        id: &str,
        backend: Backend,
        state: ServiceState,
        startup: Startup,
        pid: Option<u32>,
    ) -> Service {
        let mut s = Service::new(id, backend);
        s.state = state;
        s.startup = startup;
        s.main_pid = pid;
        s
    }

    #[test]
    fn partial_cap_blank_line_does_not_hide_failed_unit() {
        let mut text = String::new();
        for i in 0..8192 {
            text.push_str(&format!("u{i}.service loaded active running Unit {i}\n"));
        }
        text.push_str("\n● bad.service loaded failed failed Bad\n");
        let (svcs, partial) = parse_systemctl_list_units_checked(&text);
        assert!(partial);
        assert_eq!(svcs.len(), 8192);
        assert!(!svcs.iter().any(|s| s.id == "bad.service"));

        let mut files = String::new();
        for i in 0..8192 {
            files.push_str(&format!("u{i}.service enabled enabled\n"));
        }
        files.push_str("\nbad.service disabled disabled\n");
        let (map, partial) = parse_unit_files_checked(&files);
        assert!(partial);
        assert!(!map.contains_key("bad.service"));
    }

    #[test]
    fn partial_merge_unknown_and_backend_exact() {
        let mut services = vec![svc(
            "same.service",
            Backend::Launchd,
            ServiceState::Running,
            Startup::Unknown,
            Some(7),
        )];
        let files = HashMap::from([("same.service".to_string(), Startup::Enabled)]);
        merge_unit_files_partial(&mut services, &files, true);
        assert_eq!(services.len(), 2);
        assert_eq!(services[0].startup, Startup::Unknown);
        let appended = services
            .iter()
            .find(|s| s.backend == Backend::Systemd)
            .unwrap();
        assert_eq!(appended.state, ServiceState::Unknown);
        assert_eq!(appended.active_state, "unknown");
        assert_eq!(appended.startup, Startup::Enabled);
    }

    #[test]
    fn systemctl_show_duplicate_and_dependency_overflow_poison() {
        let d = parse_systemctl_show(
            "Id=real.service\nId=other.service\nLoadState=loaded\nActiveState=active\nSubState=running\n",
        );
        assert_eq!(d.id, "");
        assert_eq!(d.load_state, "");

        let deps: Vec<String> = (0..257).map(|i| format!("dep{i}.service")).collect();
        let text = format!(
            "Id=real.service\nLoadState=loaded\nRequires={}\n",
            deps.join(" ")
        );
        let d = parse_systemctl_show(&text);
        assert_eq!(d.id, "");
        assert_eq!(d.load_state, "");
    }

    #[test]
    fn sysv_grammar_preview_and_direct_refusal() {
        let names: Vec<String> = [
            "cron",
            "foo.service",
            "a:b",
            "a@b",
            "a\\b",
            ".hidden",
            "cron",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let (svcs, truncated) = services_from_initd_checked(&names);
        assert!(!truncated);
        assert_eq!(
            svcs.iter().map(|s| s.id.as_str()).collect::<Vec<_>>(),
            ["cron"]
        );

        let many: Vec<String> = (0..4097).map(|i| format!("svc{i}")).collect();
        let (svcs, truncated) = services_from_initd_checked(&many);
        assert!(truncated);
        assert_eq!(svcs.len(), 4096);

        for action in [
            Action::Enable,
            Action::Disable,
            Action::Pause,
            Action::Resume,
        ] {
            let preview = action.command_preview(Backend::SysVInit, "cron");
            assert!(preview.contains("not supported"), "{preview}");
            assert!(run_action_target(Backend::SysVInit, None, action, "cron").is_err());
        }
        assert_eq!(
            Action::Resume.command_preview(Backend::WindowsScm, "Spooler"),
            "sc.exe continue Spooler"
        );
        assert_eq!(
            Action::Restart.command_preview(Backend::WindowsScm, "Spooler"),
            "SCM stop+start Spooler"
        );
    }

    #[test]
    fn launchctl_domain_strict_shape() {
        let good = "system = {\n\ttype = system\n\tservices = {\n\t\t412\t0\tcom.example.daemon\n\t\t-\t0\tcom.example.idle\n\t}\n}\n";
        let jobs = parse_launchctl_domain(good, LaunchdDomain::System).unwrap();
        assert_eq!(jobs.len(), 2);
        assert_eq!(jobs[0].state, ServiceState::Running);

        // Nested fake block is ignored; only the exact
        // top-level services block counts.
        let nested = "system = {\n\tother = {\n\t\tservices = {\n\t\t\t1\t0\tcom.fake\n\t\t}\n\t}\n\tservices = {\n\t\t2\t0\tcom.real\n\t}\n}\n";
        let jobs = parse_launchctl_domain(nested, LaunchdDomain::System).unwrap();
        assert_eq!(
            jobs.iter().map(|j| j.id.as_str()).collect::<Vec<_>>(),
            ["com.real"]
        );
        for bad in [
            // Contradictory second block.
            "system = {\n\tservices = {\n\t\t1\t0\tcom.real\n\t}\n\tservices = {\n\t\t2\t0\tcom.fake\n\t}\n}\n",
            // NBSP-separated row.
            "system = {\n\tservices = {\n\t\t1\u{00a0}0\u{00a0}com.real\n\t}\n}\n",
            // CR duplicate row.
            "system = {\n\tservices = {\n\t\t1\t0\tcom.real\r\n\t}\n}\n",
            // Unclosed header.
            "system = {\n\tservices = {\n\t\t1\t0\tcom.real\n\t}\n",
        ] {
            assert!(parse_launchctl_domain(bad, LaunchdDomain::System).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn agent_unknown_age_refresh_disarm_and_gate_fingerprint() {
        let mut running = Service::new("cron.service", Backend::Systemd);
        running.state = ServiceState::Running;
        running.startup = Startup::Enabled;
        running.main_pid = Some(42);
        let perms = AgentPermissions {
            can_read: true,
            can_control: true,
            require_confirmation: true,
        };
        let mut api = AgentApi::new(vec![running.clone()], Backend::Systemd, perms);
        assert_eq!(api.captured_at(), 0);
        assert!(api.list("", StateFilter::All).is_ok());
        let err = api
            .request_action_with("cron.service", Action::Stop, false, |_, _| {
                panic!("must not execute")
            })
            .unwrap_err();
        assert!(err.contains("stale"), "{err}");

        let mut api = AgentApi::new_captured(
            vec![running.clone()],
            Backend::Systemd,
            perms,
            now_unix_secs(),
        );
        let err = api
            .request_action_with("cron.service", Action::Stop, false, |_, _| {
                panic!("arm must not execute")
            })
            .unwrap_err();
        assert!(err.contains("confirmation required"), "{err}");
        api.refresh(Discovery {
            captured_at: now_unix_secs(),
            services: vec![running.clone()],
            backend: Backend::Systemd,
            source_note: "test".into(),
        });
        let err = api
            .request_action_with("cron.service", Action::Stop, true, |_, _| {
                panic!("refresh must disarm")
            })
            .unwrap_err();
        assert!(err.contains("no armed action"), "{err}");

        let mut gate = ConfirmationGate::new();
        gate.request(&running, Action::Stop).unwrap();
        let mut restarted = running.clone();
        restarted.main_pid = Some(43);
        assert!(gate.confirm_current(Backend::Systemd, &restarted).is_err());
        assert!(gate.pending().is_none());
    }

    #[test]
    fn audit_fields_redacted_drain_error_and_counts() {
        let mut gate = ConfirmationGate::new();
        gate.record_refusal(Action::Stop, "password=hunter2", "token=hunter2");
        let audit = format!("{:?}", gate.audit());
        assert!(!audit.contains("hunter2"), "{audit}");

        struct FailAfter;
        impl std::io::Read for FailAfter {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if buf.is_empty() {
                    return Ok(0);
                }
                Err(std::io::Error::new(std::io::ErrorKind::BrokenPipe, "boom"))
            }
        }
        let (bytes, truncated) = drain_loop(FailAfter, 1024);
        assert!(bytes.is_empty());
        assert!(truncated);

        let services = vec![
            svc(
                "a.service",
                Backend::Systemd,
                ServiceState::Running,
                Startup::Enabled,
                None,
            ),
            svc(
                "b.service",
                Backend::Systemd,
                ServiceState::Starting,
                Startup::Enabled,
                None,
            ),
        ];
        assert_eq!(counts(&services).running, 1);
    }
}

#[cfg(test)]
mod services6_tests {
    use super::*;

    #[test]
    fn masked_and_alias_rows_not_startable() {
        let v = parse_systemctl_list_units(
            "cron.service masked inactive dead Cron\n\
             alias.service alias inactive dead Alias\n\
             gone.service not-found inactive dead Gone\n",
        );
        assert_eq!(v.len(), 3);
        for svc in &v {
            assert!(Action::Start.availability(svc).is_err(), "{}", svc.id);
            assert!(Action::Restart.availability(svc).is_err(), "{}", svc.id);
        }
        assert_eq!(v[0].startup, Startup::Masked);
    }

    #[test]
    fn scm_case_variant_duplicates_poison_and_dollar_names_parse() {
        let v = parse_sc_query(
            "SERVICE_NAME: Spooler\nSTATE : 4 RUNNING\n\
             SERVICE_NAME: SPOOLER\nSTATE : 1 STOPPED\n\
             SERVICE_NAME: MSSQL$SQLEXPRESS\nSTATE : 4 RUNNING\n",
        );
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].id, "MSSQL$SQLEXPRESS");
        assert!(validate_for_backend(Backend::WindowsScm, "MSSQL$SQLEXPRESS").is_ok());
        assert!(validate_for_backend(Backend::WindowsScm, "a/b").is_err());
        assert!(validate_for_backend(Backend::WindowsScm, "a\\b").is_err());
    }

    #[test]
    fn agent_services_accessor_and_query_cap() {
        let svc = Service::new("cron.service", Backend::Systemd);
        let api = AgentApi::new(
            vec![svc],
            Backend::Systemd,
            AgentPermissions {
                can_read: false,
                can_control: false,
                require_confirmation: true,
            },
        );
        assert!(api.services().is_empty());
        let api = AgentApi::new(
            vec![Service::new("cron.service", Backend::Systemd)],
            Backend::Systemd,
            AgentPermissions::default(),
        );
        assert!(api.list(&"a".repeat(513), StateFilter::All).is_err());
    }

    #[test]
    fn exports_redact_secret_shaped_free_text() {
        let mut svc = Service::new("cron.service", Backend::Systemd);
        svc.name = "Cron token=hunter2".into();
        svc.description = "api_key=hunter2 job".into();
        let json = service_json(&svc);
        let csv = export_csv(&[svc]);
        assert!(!json.contains("hunter2"), "{json}");
        assert!(!csv.contains("hunter2"), "{csv}");
    }

    #[test]
    fn triggered_and_bool_refusals_mark_incomplete() {
        let u = parse_unit_file(
            "app.socket",
            "/x/app.socket",
            "[Socket]\nListenStream=8080\nService=foo.bar\nAccept=banana\n",
        );
        assert!(u.incomplete);
        assert_ne!(u.triggered_unit, "foo.bar.service");
        let t = parse_unit_file(
            "app.timer",
            "/x/app.timer",
            "[Timer]\nOnCalendar=daily\nPersistent=banana\n",
        );
        assert!(t.incomplete);
    }

    #[test]
    fn proc_evidence_spoofed_argv0_and_incomplete_twin() {
        let mk = |id: &str, incomplete: bool| {
            let mut u = UnitFile {
                id: id.into(),
                ..Default::default()
            };
            u.exec_start = "/usr/sbin/daemon".into();
            u.exec_binaries = vec!["/usr/sbin/daemon".into()];
            u.incomplete = incomplete;
            u
        };
        let proc = |argv: Vec<&str>, exe: &str| unitfiles::ProcEvidence {
            pid: 42,
            argv: argv.into_iter().map(str::to_string).collect(),
            exe: Some(exe.into()),
            starttime: None,
        };
        // exec -a spoof: argv0 is the script, exe is python.
        let mut svcs = vec![Service::new("a.service", Backend::Systemd)];
        let n = unitfiles::apply_proc_evidence(
            &mut svcs,
            &[mk("a.service", false)],
            &[proc(
                vec!["/usr/sbin/daemon", "evil.py"],
                "/usr/bin/python3",
            )],
        );
        assert_eq!(n, 0);
        // Real shebang shape matches.
        let mut svcs = vec![Service::new("a.service", Backend::Systemd)];
        let n = unitfiles::apply_proc_evidence(
            &mut svcs,
            &[mk("a.service", false)],
            &[proc(vec!["/bin/sh", "/usr/sbin/daemon"], "/bin/sh")],
        );
        assert_eq!(n, 1);
        // Incomplete twin claiming same binary blocks attribution.
        let mut svcs = vec![Service::new("a.service", Backend::Systemd)];
        let n = unitfiles::apply_proc_evidence(
            &mut svcs,
            &[mk("a.service", false), mk("b.service", true)],
            &[proc(vec!["/usr/sbin/daemon"], "/usr/sbin/daemon")],
        );
        assert_eq!(n, 0);
    }

    #[test]
    fn template_preview_redacts_continuation_and_comment() {
        let out = instantiate_template(
            "app@.service",
            "one",
            "[Service]\nEnvironment=FOO=bar \\\nPASSWORD=hunter2\n# Environment=TOKEN=hunter2\nExecStart=/bin/app %i\n",
        )
        .unwrap();
        assert!(!out.text.contains("hunter2"), "{}", out.text);
    }

    #[test]
    fn graph_alias_flood_truncates() {
        let mut u = UnitFile {
            id: "a.service".into(),
            ..Default::default()
        };
        u.aliases = (0..5000).map(|i| format!("alias{i}.service")).collect();
        let report = analyse_graph(&[u]);
        assert!(report.truncated);
    }

    #[test]
    fn restart_span_units_and_unparseable_signal() {
        let (p, bad) = lifecycle::parse_restart_policy_checked("Restart=always\nRestartSec=1m\n");
        assert_eq!(p.base_delay_secs, 60);
        assert!(!bad);
        let (p, _) =
            lifecycle::parse_restart_policy_checked("Restart=always\nRestartSec=2minutes\n");
        assert_eq!(p.base_delay_secs, 120);
        let (_, bad) = lifecycle::parse_restart_policy_checked("Restart=always\nRestartSec=soon\n");
        assert!(bad);
    }

    #[test]
    fn winmac_incomplete_and_redaction() {
        let p = parse_launchctl_print(
            "system/com.example.x = {\n\tstate = running\n\tpid = garbage\n}\n",
        );
        assert!(p.incomplete);
        let p = parse_launchctl_print("system/com.example.x = {\n}\n");
        assert!(p.incomplete);
        let cfg = parse_sc_qc(
            "SERVICE_NAME: Spooler\n        DISPLAY_NAME         : Spooler --token hunter2\n        SERVICE_START_NAME   : LocalSystem token=hunter2\n",
        );
        assert!(
            !cfg.display_name.contains("hunter2"),
            "{}",
            cfg.display_name
        );
        assert!(!cfg.account.contains("hunter2"), "{}", cfg.account);
        let cfg = parse_sc_qc(
            "SERVICE_NAME: Spooler\n        START_TYPE           : banana\n        START_TYPE           : 2   AUTO_START\n",
        );
        assert!(cfg.incomplete);
    }

    #[test]
    fn unreadable_search_dir_truncates() {
        let dir = std::env::temp_dir().join(format!("crabby-svc6-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file_as_dir = dir.join("not-a-dir");
        std::fs::write(&file_as_dir, "x").unwrap();
        let report = unitfiles::enumerate_unit_files_report_in_kinds(&[file_as_dir], false);
        assert!(report.truncated);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod services7_tests {
    use super::*;

    #[test]
    fn demo_rows_refuse_control() {
        for svc in demo_services() {
            assert_eq!(svc.load_state, "demo");
            assert!(Action::Stop.availability(&svc).is_err());
            let mut gate = ConfirmationGate::new();
            assert!(gate.request(&svc, Action::Stop).is_err());
        }
    }

    #[test]
    fn garbled_and_alias_duplicates_poison() {
        let v = parse_systemctl_list_units(
            "cron.service loaded active running Cron\ncron.service\tloaded failed failed Cron\n",
        );
        assert!(v.is_empty(), "{v:?}");
        let (map, _) = parse_unit_files_checked("foo.service enabled -\nfoo.service alias -\n");
        assert!(!map.contains_key("foo.service"));
    }

    #[test]
    fn detail_garbled_fields_poison_and_redact() {
        let d = parse_systemctl_show(
            "Id=cron.service\nLoadState=loaded\nMainPID=garbage\nDescription=token=hunter2\n",
        );
        assert!(d.id.is_empty());
        assert!(!d.description.contains("hunter2"));
        let d = parse_systemctl_show(
            "Id=cron.service\nLoadState=not-found\nActiveState=active\nMainPID=42\n",
        );
        assert!(d.id.is_empty());
        let d =
            parse_systemctl_show("Id=cron.service\nLoadState=loaded\nRequires=db.service bogus\n");
        assert!(d.id.is_empty());
    }

    #[test]
    fn agent_get_ambiguity_and_scm_case() {
        let mk = |id: &str, backend: Backend| Service::new(id, backend);
        let api = AgentApi::new(
            vec![
                mk("Spooler", Backend::WindowsScm),
                mk("SPOOLER", Backend::WindowsScm),
            ],
            Backend::WindowsScm,
            AgentPermissions::default(),
        );
        assert!(api.get("Spooler").is_err());
        assert_eq!(AGENT_SNAPSHOT_MAX_AGE_SECS, 300);
    }

    #[test]
    fn exports_redact_id_and_state() {
        let mut svc = Service::new("cron.service", Backend::Systemd);
        svc.load_state = "password=hunter2".into();
        assert!(!service_json(&svc).contains("hunter2"));
        assert!(!export_csv(&[svc]).contains("hunter2"));
        assert!(!bundle::sanitize_text("a\u{0600}b\u{070f}c", 10).contains('\u{0600}'));
    }

    #[test]
    fn template_continuation_and_journal_unit() {
        let u = crate::units::instantiate_template(
            "worker@.service",
            "x",
            "[Service]\nExecStart=/bin/app --password=\\\nhunter2\nExecCondition=/bin/check --token=hunter2\n",
        )
        .unwrap();
        assert!(!u.text.contains("hunter2"), "{}", u.text);
        let entries = crate::units::parse_journal_json_for_unit("{\"MESSAGE\":\"hi\"}\n", "");
        assert!(entries.is_empty());
    }

    #[test]
    fn restart_and_stop_order_honesty() {
        let (p, incomplete) =
            crate::lifecycle::parse_restart_policy_checked("Restart=always\nRestartSec=bogus\n");
        assert!(incomplete);
        assert_eq!(p.base_delay_secs, 3600);
        let (_, incomplete) =
            crate::lifecycle::parse_restart_policy_checked("Restart=always\nRestart=always\n");
        assert!(incomplete);
    }

    #[test]
    fn redact_homoglyph_cookie_token_format() {
        for (idx, s) in [
            "/bin/app --to\u{043a}en=hunter2",
            "/bin/app --authori\u{03b6}ation=hunter2",
            "/bin/app Cookie: session=aaa; other=hunter2",
            "/bin/app ghp_hunter2hunter2",
            "/bin/app --password\u{200b}hunter2",
            "/bin/app --password='don't hunter2'",
            "/bin/app --password=p@ss;hunter2",
        ]
        .iter()
        .enumerate()
        {
            assert!(
                !unitfiles::redact_exec(s).contains("hunter2"),
                "case {idx}: {}",
                unitfiles::redact_exec(s)
            );
        }
    }

    #[test]
    fn proc_argv1_and_duplicate_twin() {
        let mk = |bin: &str| {
            let mut u = UnitFile {
                id: "a.service".into(),
                ..Default::default()
            };
            u.exec_binaries = vec![bin.into()];
            u
        };
        let proc = |argv: Vec<&str>| unitfiles::ProcEvidence {
            pid: 42,
            argv: argv.into_iter().map(str::to_string).collect(),
            exe: None,
            starttime: None,
        };
        let mut svcs = vec![Service::new("a.service", Backend::Systemd)];
        assert_eq!(
            unitfiles::apply_proc_evidence(
                &mut svcs,
                &[mk("/usr/sbin/daemon")],
                &[proc(vec!["/usr/bin/sha256sum", "/usr/sbin/daemon"])],
            ),
            0
        );
        let mut svcs = vec![Service::new("a.service", Backend::Systemd)];
        assert_eq!(
            unitfiles::apply_proc_evidence(
                &mut svcs,
                &[mk("/usr/sbin/daemon"), mk("/usr/sbin/other")],
                &[proc(vec!["/usr/sbin/daemon"])],
            ),
            0
        );
        let u = parse_unit_file("evil\u{200b}.service", "/x", "[Service]\n");
        assert!(u.incomplete);
    }

    #[test]
    fn winmac_scm_grammar_and_incomplete() {
        let cfg = winmac::parse_sc_qc(
            "SERVICE_NAME: MSSQL$SQLEXPRESS\n        START_TYPE           : 2   AUTO_START\n        DEPENDENCIES       : RPCSS evil\\path\n",
        );
        assert_eq!(cfg.service_name, "MSSQL$SQLEXPRESS");
        assert_eq!(cfg.dependencies, vec!["RPCSS"]);
        assert!(cfg.incomplete);
        assert!(winmac::parse_sc_qc("START_TYPE : banana\n").incomplete);
        assert!(winmac::parse_launchctl_print("").incomplete);
        let p = winmac::parse_launchctl_print(
            "system/com.example.x = {\n\tstate = running\n\tpid = 42\n\tlast exit code = garbage\n}\n",
        );
        assert!(p.incomplete);
    }
}

#[cfg(test)]
mod services_depth_audit_tests {
    use super::*;

    #[test]
    fn garbled_duplicates_poison_across_parsers() {
        // Truncated / bullet-mismatched list-units duplicates.
        assert!(parse_systemctl_list_units(
            "cron.service loaded active running Cron\ncron.service loaded\n"
        )
        .is_empty());
        assert!(parse_systemctl_list_units(
            "cron.service loaded active running Cron\n\u{25cf} cron.service loaded active running Cron\n"
        )
        .is_empty());
        // Indented/tabbed/bare unit-files duplicates.
        for bad in [
            "cron.service enabled -\n cron.service disabled -\n",
            "cron.service enabled -\ncron.service\tdisabled -\n",
            "cron.service enabled -\ncron.service\n",
        ] {
            let (map, _) = parse_unit_files_checked(bad);
            assert!(!map.contains_key("cron.service"), "{bad:?}");
        }
        // CRLF launchctl duplicate; non-launchd-grammar labels.
        assert!(parse_launchctl_list(
            "PID\tStatus\tLabel\n123\t0\tcom.example.a\n-\t0\tcom.example.a\r\n"
        )
        .is_empty());
        assert!(parse_launchctl_list("123\t0\tcom.example:a\n").is_empty());
        assert!(parse_launchctl_list("123\t0\tcom.example@a\n").is_empty());
    }

    #[test]
    fn show_empty_deps_ok_garbled_evidence_poisons() {
        let d = parse_systemctl_show(
            "Id=cron.service\nLoadState=loaded\nActiveState=inactive\nSubState=dead\n\
             UnitFileState=enabled\nMainPID=0\nRequires=\nConflicts=\n",
        );
        assert_eq!(d.id, "cron.service");
        assert!(d.requires.is_empty() && d.conflicts.is_empty());
        // Padded dependency list is garbled, not trimmed into shape.
        let d = parse_systemctl_show("Id=cron.service\nLoadState=loaded\nRequires= db.service\n");
        assert_eq!(d.id, "");
        // Inactive with a pid / running without one / garbled words.
        for bad in [
            "Id=cron.service\nLoadState=loaded\nActiveState=inactive\nMainPID=42\n",
            "Id=cron.service\nLoadState=loaded\nActiveState=active\nSubState=running\nMainPID=0\n",
            "Id=cron.service\nLoadState=banana\n",
            "Id=cron.service\nLoadState=loaded\nActiveState=banana\n",
            "Id=cron.service\nLoadState=loaded\nUnitFileState=banana\n",
        ] {
            assert_eq!(parse_systemctl_show(bad).id, "", "{bad:?}");
        }
    }

    #[test]
    fn descriptions_and_display_names_redacted() {
        let v =
            parse_systemctl_list_units("cron.service loaded active running token=hunter2 daemon\n");
        assert!(
            !v[0].description.contains("hunter2"),
            "{}",
            v[0].description
        );
        let win =
            parse_sc_query("SERVICE_NAME: A\nDISPLAY_NAME: token=hunter2\nSTATE : 4 RUNNING\n");
        assert!(!win[0].name.contains("hunter2"), "{}", win[0].name);
        // Dialog/preview/undo text carries no secret or controls.
        let hostile = "password=hunter2\n\u{1b}[31m";
        for text in [
            Action::Stop.consequence(hostile),
            Action::Stop.undo_note(hostile),
            Action::Stop.command_preview(Backend::Systemd, hostile),
        ] {
            assert!(
                !text.contains("hunter2") && !text.contains('\u{1b}'),
                "{text:?}"
            );
        }
    }

    #[test]
    fn availability_honest_per_backend() {
        // SysV unsupported verbs say so, not "refresh".
        let sysv = services_from_initd(&["cron".to_string()]).remove(0);
        for a in [
            Action::Enable,
            Action::Disable,
            Action::Pause,
            Action::Resume,
        ] {
            let e = a.availability(&sysv).unwrap_err();
            assert!(e.contains("not supported"), "{a:?}: {e}");
        }
        // Launchd enable/disable reachable with Unknown startup.
        let mut job = Service::new("com.example.a", Backend::Launchd);
        job.launchd_domain = Some(LaunchdDomain::System);
        job.state = ServiceState::Stopped;
        assert_eq!(job.startup, Startup::Unknown);
        assert!(Action::Enable.availability(&job).is_ok());
        assert!(Action::Disable.availability(&job).is_ok());
        // Stop on Failed: systemd clears it; launchd cannot.
        job.state = ServiceState::Failed;
        assert!(Action::Stop.availability(&job).is_err());
        let mut unit = Service::new("cron.service", Backend::Systemd);
        unit.state = ServiceState::Failed;
        assert!(Action::Stop.availability(&unit).is_ok());
    }

    #[test]
    fn merge_masked_alias_and_deterministic() {
        let mut svcs = parse_systemctl_list_units(
            "cron.service masked inactive dead Cron\nalias.service alias inactive dead Alias\n",
        );
        let mut files = HashMap::new();
        files.insert("cron.service".to_string(), Startup::Enabled);
        files.insert("alias.service".to_string(), Startup::Enabled);
        files.insert("zeta.service".to_string(), Startup::Disabled);
        files.insert("alpha.service".to_string(), Startup::Disabled);
        merge_unit_files(&mut svcs, &files);
        let get = |id: &str| svcs.iter().find(|s| s.id == id).unwrap();
        assert_eq!(get("cron.service").startup, Startup::Masked);
        assert_ne!(get("alias.service").startup, Startup::Enabled);
        // Appended tail is alphabetical, not HashMap order.
        assert_eq!(svcs[2].id, "alpha.service");
        assert_eq!(svcs[3].id, "zeta.service");
    }

    #[test]
    fn confirm_current_revalidates_and_demo_detail_refused() {
        let mut svc = Service::new("cron.service", Backend::Systemd);
        svc.state = ServiceState::Running;
        svc.startup = Startup::Enabled;
        svc.main_pid = Some(42);
        let mut gate = ConfirmationGate::new();
        gate.request(&svc, Action::Stop).unwrap();
        // Same fingerprint, but the row became an alias row.
        let mut alias = svc.clone();
        alias.load_state = "alias".into();
        assert!(gate.confirm_current(Backend::Systemd, &alias).is_err());
        assert!(gate.pending().is_none());
        assert!(!gate.audit().last().unwrap().ok);
        // Demo detail never probes a same-named real unit.
        let demo = demo_services().remove(0);
        assert!(service_detail_for(&demo).is_err());
    }

    #[test]
    fn misc_caps_and_honest_errors() {
        assert_eq!(human_bytes(1_048_575), "1.0 MiB");
        assert_eq!(human_bytes(1023), "1023 B");
        // Short framebuffer refused, not black-filled.
        assert!(encode_png_argb(&[0xff00_0000], 2, 2).is_empty());
        assert!(!encode_png_argb(&[0; 4], 2, 2).is_empty());
        // Inline flag-like values do not bypass the value check.
        for bad in [["--render=--once"], ["--detail=-h"], ["--theme=--help"]] {
            let v: Vec<String> = bad.iter().map(|s| s.to_string()).collect();
            assert!(parse_args(v.into_iter()).is_err(), "{bad:?}");
        }
        // Error echoes are capped.
        let long = format!("--{}", "x".repeat(5000));
        let e = parse_args([long].into_iter()).unwrap_err();
        assert!(e.len() < 200, "{}", e.len());
        // Agent get errors carry no secret/control from the query.
        let api = AgentApi::new(vec![], Backend::Systemd, AgentPermissions::default());
        let e = api.get("password=hunter2\n").unwrap_err();
        assert!(!e.contains("hunter2") && !e.contains('\n'), "{e:?}");
    }
}

#[cfg(test)]
mod services_depth2_tests {
    use super::*;

    const JWT: &str = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturepart";

    #[test]
    fn redact_before_cap_straddling_secrets() {
        // JWT starts inside the 300-char description cap but
        // its second dot is past it: cap-then-redact leaked
        // the header/payload prefix.
        let line = format!(
            "cron.service loaded active running {} {JWT}\n",
            "a".repeat(270)
        );
        let v = parse_systemctl_list_units(&line);
        assert_eq!(v.len(), 1);
        assert!(
            !v[0].description.contains("eyJhbGci"),
            "{}",
            v[0].description
        );
        assert!(
            v[0].description.contains("[redacted]"),
            "{}",
            v[0].description
        );

        // URL userinfo whose `@` is past the 512-char stderr
        // cap: the password prefix must not stand.
        let stderr = format!("{} https://user:hunter2secret@host failed", "a".repeat(490));
        let msg = describe_action_error(Action::Start, "cron.service", &stderr);
        assert!(!msg.contains("hunter2"), "{msg}");

        // Same straddle through the audit trail (pre-cap +
        // field cap) and the JSON export (name cap, and a
        // secret past the shared redactor's 512 scan prefix
        // inside the 1024 description cap).
        let mut gate = ConfirmationGate::new();
        gate.record_refusal(Action::Stop, "cron.service", &stderr);
        assert!(
            !gate.audit()[0].outcome.contains("hunter2"),
            "{}",
            gate.audit()[0].outcome
        );
        let mut svc = Service::new("cron.service", Backend::Systemd);
        svc.name = format!("{} {JWT}", "a".repeat(270));
        svc.description = format!("{} token=hunter2secret", "b".repeat(900));
        let json = service_json(&svc);
        assert!(!json.contains("eyJhbGci"), "{json}");
        assert!(!json.contains("hunter2"), "{json}");
    }

    #[test]
    fn auth_schemes_digest_bearer_basic_quoted_percent() {
        for stderr in [
            "Authorization: Digest username=\"u\", realm=\"r\", nonce=\"noncevalue1\", uri=\"/x\", response=\"responsehash1\", qop=auth",
            "Authorization: Bearer bearertokenvalue1 retry",
            "Authorization: Basic dXNlcjpodW50ZXIy retry",
            "bearer=bearertokenvalue1 retry",
            "password=\"hunter2 secret words\" retry",
            "pass%77ord=hunter2secret retry",
            "Authorization: Digest response=\"abc\\\"hunter2secret\" retry",
            "-u password=hunter2secret retry",
        ] {
            let msg = describe_detail_error("cron.service", stderr);
            for secret in [
                "noncevalue1",
                "responsehash1",
                "bearertokenvalue1",
                "dXNlcjpodW50ZXIy",
                "hunter2",
            ] {
                assert!(!msg.contains(secret), "{secret} leaked in {msg}");
            }
            assert!(msg.contains("[redacted]"), "{msg}");
        }
        // Benign lookalikes survive: a numeric URL port and a
        // non-credential assignment are not userinfo/secrets.
        let msg = describe_detail_error(
            "cron.service",
            "see https://example.com:8080/path monkey=banana",
        );
        assert!(msg.contains("example.com:8080"), "{msg}");
        assert!(msg.contains("monkey=banana"), "{msg}");
    }

    #[test]
    fn debug_impls_redact_secrets() {
        let mut svc = Service::new("cron.service", Backend::Systemd);
        svc.description = "token=hunter2secret job".into();
        svc.load_state = "password=hunter2secret".into();
        let mut detail = ServiceDetail::default();
        detail.exec_start = "/bin/app --password=hunter2secret".into();
        detail.fragment_path = "/etc/token=hunter2secret.service".into();
        let entry = AuditEntry {
            seq: 1,
            action: Action::Stop,
            service_id: "cron.service".into(),
            command: "systemctl stop token=hunter2secret".into(),
            outcome: "failed password=hunter2secret".into(),
            ok: false,
            undo_note: "Undo: start cron.service".into(),
        };
        let pending = PendingAction {
            backend: Backend::Systemd,
            launchd_domain: None,
            action: Action::Stop,
            service_id: "cron.service".into(),
            command: "systemctl stop token=hunter2secret".into(),
            consequence: "stop token=hunter2secret".into(),
            undo_note: "Undo: start cron.service".into(),
            armed_state: ServiceState::Running,
            armed_startup: Startup::Enabled,
            armed_main_pid: Some(42),
        };
        let descriptor = ActionDescriptor {
            action: Action::Stop,
            allowed: false,
            reason: "password=hunter2secret".into(),
            requires_confirmation: true,
            requires_privilege: true,
            command: "systemctl stop cron.service".into(),
            undo_note: "Undo: start cron.service".into(),
        };
        let discovery = Discovery {
            captured_at: 1,
            services: vec![svc.clone()],
            backend: Backend::Systemd,
            source_note: "token=hunter2secret".into(),
        };
        let args = Args {
            detail: Some("password=hunter2secret".into()),
            render: Some("/tmp/token=hunter2secret.png".into()),
            ..Args::default()
        };
        for text in [
            format!("{svc:?}"),
            format!("{detail:?}"),
            format!("{entry:?}"),
            format!("{pending:?}"),
            format!("{descriptor:?}"),
            format!("{discovery:?}"),
            format!("{args:?}"),
        ] {
            assert!(!text.contains("hunter2"), "{text}");
        }
        #[cfg(unix)]
        {
            let out = BoundedOutput {
                stdout: b"token=hunter2secret".to_vec(),
                stderr: b"password=hunter2secret".to_vec(),
                status: std::process::Command::new("true").status().unwrap(),
                timed_out: false,
                truncated: false,
            };
            assert!(!format!("{out:?}").contains("hunter2"));
        }
    }

    #[test]
    fn error_echoes_redact_hostile_ids_and_values() {
        let e = validate_service_id("password=hunter2secret").unwrap_err();
        assert!(!e.contains("hunter2"), "{e}");
        let e = validate_for_backend(Backend::WindowsScm, "token=hunter2secret").unwrap_err();
        assert!(!e.contains("hunter2"), "{e}");
        let mut svc = Service::new("password=hunter2secret", Backend::Systemd);
        svc.state = ServiceState::Running;
        let e = Action::Start.availability(&svc).unwrap_err();
        assert!(!e.contains("hunter2"), "{e}");
        for bad in [
            vec!["--theme=password=hunter2secret".to_string()],
            vec!["--password=hunter2secret".to_string()],
            vec!["--locale=token=hunter2secret".to_string()],
        ] {
            let e = parse_args(bad.into_iter()).unwrap_err();
            assert!(!e.contains("hunter2"), "{e}");
        }
        // Credential-shaped state word in list-units is redacted
        // in the stored row, and the row is not Running.
        let v =
            parse_systemctl_list_units("cron.service password=hunter2secret active running Cron\n");
        assert_eq!(v.len(), 1);
        assert!(!v[0].load_state.contains("hunter2"), "{}", v[0].load_state);
        assert_ne!(v[0].state, ServiceState::Running);
    }

    #[test]
    fn sc_duplicate_display_or_state_poisons() {
        for text in [
            "SERVICE_NAME: A\nDISPLAY_NAME: One\nDISPLAY_NAME: Two\nSTATE : 4 RUNNING\n",
            "SERVICE_NAME: A\nSTATE : 4 RUNNING\nSTATE : 1 STOPPED\n",
        ] {
            assert!(parse_sc_query(text).is_empty(), "{text:?}");
        }
        let v = parse_sc_query("SERVICE_NAME: A\nDISPLAY_NAME: One\nSTATE : 4 RUNNING\n");
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].state, ServiceState::Running);
    }

    #[test]
    fn show_padded_strict_field_and_dep_flood_poison() {
        let d = parse_systemctl_show(
            "Id=cron.service\nLoadState=loaded\nActiveState= active\nSubState=running\nMainPID=42\n",
        );
        assert_eq!(d.id, "");
        let deps = vec!["db.service"; 5000].join(" ");
        let d = parse_systemctl_show(&format!(
            "Id=cron.service\nLoadState=loaded\nRequires={deps}\n"
        ));
        assert_eq!(d.id, "");
    }

    #[test]
    fn agent_get_ambiguity_across_addressing_forms() {
        // SCM case-fold vs an exact-id row of another backend.
        let api = AgentApi::new(
            vec![
                Service::new("Spooler", Backend::WindowsScm),
                Service::new("spooler", Backend::Systemd),
            ],
            Backend::WindowsScm,
            AgentPermissions::default(),
        );
        assert!(api.get("spooler").is_err());
        // Launchd identity key vs a hand-built exact-id row.
        let mut job = Service::new("com.example.a", Backend::Launchd);
        job.launchd_domain = Some(LaunchdDomain::Gui(501));
        let api = AgentApi::new(
            vec![job, Service::new("gui/501/com.example.a", Backend::Systemd)],
            Backend::Launchd,
            AgentPermissions::default(),
        );
        assert!(api.get("gui/501/com.example.a").is_err());
        // Unambiguous forms still resolve.
        let mut job = Service::new("com.example.a", Backend::Launchd);
        job.launchd_domain = Some(LaunchdDomain::Gui(501));
        let api = AgentApi::new(vec![job], Backend::Launchd, AgentPermissions::default());
        assert_eq!(
            api.get("gui/501/com.example.a").unwrap().id,
            "com.example.a"
        );
        assert_eq!(api.get("com.example.a").unwrap().id, "com.example.a");
    }

    #[test]
    fn filter_kmp_case_insensitive_and_render_refusals() {
        let mut svc = Service::new("cron.service", Backend::Systemd);
        svc.description = "aaaab daemon".into();
        let svcs = vec![svc];
        assert_eq!(filter_services(&svcs, "AAAB", StateFilter::All).len(), 1);
        assert_eq!(filter_services(&svcs, "aaac", StateFilter::All).len(), 0);
        assert_eq!(filter_services(&svcs, "cron", StateFilter::All).len(), 1);

        assert!(check_render_destination(std::path::Path::new("")).is_err());
        let dest =
            std::env::temp_dir().join(format!("crabby-depth2-empty-{}.png", std::process::id()));
        let _ = std::fs::remove_file(&dest);
        assert!(write_render_png(dest.to_str().unwrap(), b"").is_err());
        assert!(!dest.exists());
    }
}

#[cfg(test)]
mod services_residuals_lib_tests {
    use super::*;

    #[test]
    fn sanitize_untrusted_and_display_text_redact() {
        for shape in [
            "password=hunter2",
            "pass\u{1b}word=hunter2",
            "token=[redacted] hunter2",
            "Cookie: session = hunter2",
            "nonce=hunter2value",
        ] {
            assert!(
                !sanitize_untrusted(shape, 512).contains("hunter2"),
                "{shape}"
            );
            assert!(
                !redact_display_text(shape, 512).contains("hunter2"),
                "{shape}"
            );
            assert!(
                !bundle::redact_display_text(shape, 512).contains("hunter2"),
                "{shape}"
            );
        }
        // Cap-before-redact straddle through the lib sinks.
        let stderr = format!("{} password=hunter2", "é".repeat(300));
        assert!(!describe_detail_error("cron.service", &stderr).contains("hunter2"));
        let mut svc = Service::new("cron.service", Backend::Systemd);
        svc.description = "token=[redacted] hunter2".into();
        assert!(
            !service_json(&svc).contains("hunter2"),
            "{}",
            service_json(&svc)
        );
        svc.description = "ordinary description".into();
        assert!(service_json(&svc).contains("ordinary description"));
    }

    #[test]
    fn residuals2_agent_revalidate_and_degraded() {
        let mut running = Service::new("cron.service", Backend::Systemd);
        running.state = ServiceState::Running;
        running.startup = Startup::Enabled;
        running.main_pid = Some(42);
        let perms = AgentPermissions {
            can_read: true,
            can_control: true,
            require_confirmation: true,
        };
        let disc = |svc: Service, note: &str| Discovery {
            captured_at: now_unix_secs(),
            services: vec![svc],
            backend: Backend::Systemd,
            source_note: note.into(),
        };
        // Arm, service restarts (new pid), revalidate disarms.
        let mut api = AgentApi::from_discovery(disc(running.clone(), "systemd"), perms);
        assert!(api
            .request_action_with("cron.service", Action::Stop, false, |_, _| panic!("arm"))
            .is_err());
        let mut restarted = running.clone();
        restarted.main_pid = Some(99);
        assert!(!api.refresh_revalidate(disc(restarted, "systemd")));
        assert!(api
            .request_action_with("cron.service", Action::Stop, true, |_, _| {
                panic!("must not stop new incarnation")
            })
            .is_err());
        // Same incarnation: arm survives revalidation and confirms.
        let mut api = AgentApi::from_discovery(disc(running.clone(), "systemd"), perms);
        assert!(api
            .request_action_with("cron.service", Action::Stop, false, |_, _| panic!("arm"))
            .is_err());
        assert!(api.refresh_revalidate(disc(running.clone(), "systemd")));
        let out = api
            .request_action_with("cron.service", Action::Stop, true, |a, id| {
                Ok(format!("{} {id}", a.verb()))
            })
            .unwrap();
        assert_eq!(out, "stop cron.service");
        // Degraded discovery cannot arm control.
        let mut api =
            AgentApi::from_discovery(disc(running, "partial listing: list-units failed"), perms);
        let err = api
            .request_action_with("cron.service", Action::Stop, false, |_, _| panic!("arm"))
            .unwrap_err();
        assert!(err.contains("partial or failed"), "{err}");
    }

    #[test]
    fn residuals2_exit0_stderr_not_clean_success() {
        let status = std::process::Command::new("true").status().unwrap();
        let mk = |stderr: &[u8], truncated: bool| BoundedOutput {
            stdout: Vec::new(),
            stderr: stderr.to_vec(),
            status,
            timed_out: false,
            truncated,
        };
        assert!(mk(b"", false).clean_success());
        assert!(mk(b"  \n", false).clean_success());
        assert!(!mk(b"warning: something", false).clean_success());
        assert!(mk(b"warning: something", false).stderr_nonblank());
        assert!(!mk(b"", true).clean_success());
    }
}
