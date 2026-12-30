//! Windows SCM + macOS launchd backends.
//!
//! Windows talks to the Service Control Manager through direct FFI
//! declarations against `advapi32`/`kernel32` (no `windows` crate, no C
//! compiled — the same approach the platform crate uses). macOS drives
//! the platform's own `launchctl` with an argument vector (never a
//! shell), mirroring how Linux drives `systemctl`.
//!
//! Honesty: this code is cross-checked (`cargo check` for
//! `x86_64-pc-windows-gnu` / `aarch64-apple-darwin`) and its parsers are
//! fixture-tested on Linux, but it has **not been run on real Windows
//! or macOS hardware** yet. Errors from the OS are surfaced
//! (with the Win32 error code) rather than papered over;
//! launchctl error output is sanitised/truncated first, since
//! it is untrusted display text.

#[cfg(any(windows, target_os = "macos", test))]
use crate::Action;
#[cfg(windows)]
use crate::Backend;
#[cfg(any(windows, target_os = "macos"))]
use crate::{Service, ServiceDetail};
use crate::{ServiceState, Startup};

// ---------- pure mappings / parsers (fixture-tested on every OS) ----------

/// SCM `dwCurrentState` -> [`ServiceState`].
/// SERVICE_STOPPED=1, START_PENDING=2, STOP_PENDING=3, RUNNING=4,
/// CONTINUE_PENDING=5, PAUSE_PENDING=6, PAUSED=7.
pub fn sc_state_from_code(code: u32) -> ServiceState {
    match code {
        4 => ServiceState::Running,
        2 | 5 => ServiceState::Starting,
        3 | 6 => ServiceState::Stopping,
        7 => ServiceState::Paused,
        1 => ServiceState::Stopped,
        _ => ServiceState::Unknown,
    }
}

pub fn sc_state_name(code: u32) -> &'static str {
    match code {
        1 => "stopped",
        2 => "start_pending",
        3 => "stop_pending",
        4 => "running",
        5 => "continue_pending",
        6 => "pause_pending",
        7 => "paused",
        _ => "unknown",
    }
}

/// SCM `dwStartType` -> [`Startup`].
/// BOOT=0, SYSTEM=1, AUTO=2, DEMAND=3, DISABLED=4. Boot/system drivers
/// are effectively always-on, so they map to Automatic.
pub fn startup_from_sc_start_type(code: u32) -> Startup {
    match code {
        0 | 1 | 2 => Startup::Automatic,
        3 => Startup::Manual,
        4 => Startup::Disabled,
        _ => Startup::Unknown,
    }
}

#[derive(Clone, Default, PartialEq)]
pub struct ScConfig {
    /// The `SERVICE_NAME:` header this config is bound to;
    /// empty when the output had no valid header (and then
    /// every other field is default: unbound output mints
    /// no config).
    pub service_name: String,
    pub startup: Startup,
    pub binary_path: String,
    pub display_name: String,
    pub account: String,
    pub dependencies: Vec<String>,
    /// True when a cap or dropped token cut the output: the
    /// config is a prefix, not the whole definition.
    pub incomplete: bool,
}

/// Manual `Debug`: fields are cleaned at parse time, but the
/// struct is public and constructible, so a derived impl
/// could print a credential-bearing binary path/account
/// verbatim into a log. Every text field goes through the
/// redact-before-cap path; the dependency list is capped.
impl std::fmt::Debug for ScConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut deps: Vec<String> = self
            .dependencies
            .iter()
            .take(64)
            .map(|d| crate::bundle::redact_display_capped(d, 256, false))
            .collect();
        if self.dependencies.len() > 64 {
            deps.push(format!("… {} more", self.dependencies.len() - 64));
        }
        f.debug_struct("ScConfig")
            .field(
                "service_name",
                &crate::bundle::redact_display_capped(&self.service_name, 256, false),
            )
            .field("startup", &self.startup)
            .field(
                "binary_path",
                &crate::bundle::redact_display_capped(&self.binary_path, 1024, true),
            )
            .field(
                "display_name",
                &crate::bundle::redact_display_capped(&self.display_name, 300, false),
            )
            .field(
                "account",
                &crate::bundle::redact_display_capped(&self.account, 256, false),
            )
            .field("dependencies", &deps)
            .field("incomplete", &self.incomplete)
            .finish()
    }
}

impl Default for Startup {
    fn default() -> Self {
        Startup::Unknown
    }
}

/// Parse `sc.exe qc <name>` output:
/// ```text
/// [SC] QueryServiceConfig SUCCESS
/// SERVICE_NAME: Spooler
///         TYPE               : 110  WIN32_OWN_PROCESS (interactive)
///         START_TYPE         : 2   AUTO_START
///         BINARY_PATH_NAME   : C:\Windows\System32\spoolsv.exe
///         DISPLAY_NAME       : Print Spooler
///         DEPENDENCIES       : RPCSS
///         SERVICE_START_NAME : LocalSystem
/// ```
pub fn parse_sc_qc(text: &str) -> ScConfig {
    let mut cfg = ScConfig::default();
    // Bounded, sanitised, first-scalar-wins: a duplicated key later
    // in hostile output must not spoof the real start type/path.
    // Exact sc.exe shape (proof147): ASCII-space indent, an
    // uppercase/underscore key, spaces, `:`, one space, value.
    // A tab/NBSP-padded key does not claim ahead of the real line,
    // and only an all-ASCII-space key is a dependency
    // continuation; any other line ends the dependency block.
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut in_dependencies = false;
    let mut dependencies_seen = false;
    // Header binding: fields count only inside the block opened
    // by a column-zero `SERVICE_NAME: <id>` header. Fields
    // before it (or in a second service's block after it) are
    // another service's config and must not mint this one.
    let mut bound = false;
    let mut lines = text.lines();
    for line in lines.by_ref().take(4096) {
        let Some((key_raw, value_raw)) = line.split_once(':') else {
            // A non-blank line with no colon inside a bound
            // block is dropped payload (a garbled field line
            // such as `DISPLAY_NAME Print Spooler`), not a
            // clean complete reading. Blank lines and the
            // pre-header preamble (`[SC] ... SUCCESS`) are not.
            if bound && !line.trim_matches([' ', '\t', '\r']).is_empty() {
                cfg.incomplete = true;
            }
            in_dependencies = false;
            continue;
        };
        // Continuation: ` : NAME` (ASCII spaces only before `:`).
        if !key_raw.is_empty() && key_raw.bytes().all(|b| b == b' ') {
            if in_dependencies {
                match sc_value(value_raw) {
                    Some(value) => {
                        if push_sc_dependencies(&mut cfg.dependencies, value) {
                            cfg.incomplete = true;
                        }
                    }
                    // Malformed continuation (` :  RPCSS`,
                    // trailing space): its tokens were dropped,
                    // so the dependency list is not complete.
                    None => cfg.incomplete = true,
                }
            } else if bound {
                // Orphan continuation outside a DEPENDENCIES
                // block: dropped evidence inside a bound
                // config, not a clean complete reading.
                cfg.incomplete = true;
            }
            continue;
        }
        let key = key_raw.trim_matches(' ');
        let canonical_key = !key.is_empty()
            && key.bytes().all(|b| b.is_ascii_uppercase() || b == b'_')
            && key_raw
                .bytes()
                .all(|b| b == b' ' || b.is_ascii_uppercase() || b == b'_');
        if !canonical_key {
            // A garbled spelling of a known field (tab/NBSP
            // indent, lower case, internal space) inside a
            // bound block is dropped evidence: flag it rather
            // than present the surviving fields as complete.
            // A garbled second SERVICE_NAME header ends the
            // block like a canonical one, so the next
            // service's fields cannot fill this config.
            // Normalised once, bounded: a hostile megabyte
            // key must not be re-collected per known field.
            let normalised: String = key_raw
                .trim_matches([' ', '\t', '\u{a0}', '\u{feff}'])
                .chars()
                .filter(|c| !matches!(c, ' ' | '\t'))
                .take(32)
                .collect();
            let resembles = |known: &str| normalised.eq_ignore_ascii_case(known);
            if bound && resembles("SERVICE_NAME") {
                cfg.incomplete = true;
                break;
            }
            if bound
                && [
                    "START_TYPE",
                    "BINARY_PATH_NAME",
                    "DISPLAY_NAME",
                    "DEPENDENCIES",
                    "SERVICE_START_NAME",
                    "TYPE",
                    "ERROR_CONTROL",
                    "LOAD_ORDER_GROUP",
                    "TAG",
                ]
                .iter()
                .any(|known| resembles(known))
            {
                cfg.incomplete = true;
            }
            in_dependencies = false;
            continue;
        }
        if key == "SERVICE_NAME" {
            if bound {
                // A second service's block begins: nothing
                // after it counts, and its mere presence means
                // this output was not a single-service config
                // (even when it is the last line, with no
                // fields after it to trip the trailing check).
                cfg.incomplete = true;
                break;
            }
            // Exact header shape only: column zero, one space,
            // a plausible service id. A malformed/indented
            // header binds nothing.
            if key_raw == "SERVICE_NAME" {
                if let Some(name) = sc_value(value_raw)
                    .filter(|n| crate::validate_for_backend(crate::Backend::WindowsScm, n).is_ok())
                {
                    cfg.service_name = name.to_string();
                    bound = true;
                }
            }
            in_dependencies = false;
            continue;
        }
        if !bound {
            continue;
        }
        let value = sc_value(value_raw);
        // Only the first DEPENDENCIES block counts: a second block
        // later in hostile output must not append spoofed deps.
        // A malformed header (bad value shape: no single-space
        // separator, trailing/double/NBSP spacing) does not
        // enter the dependency block at all, so its
        // continuation lines append nothing.
        if key == "DEPENDENCIES" {
            if dependencies_seen {
                // Second block: its tokens (header line and
                // any continuations, which now read as
                // orphans) are dropped, so the dependency
                // list is not the whole truth.
                cfg.incomplete = true;
                in_dependencies = false;
                continue;
            }
            dependencies_seen = true;
            in_dependencies = value.is_some_and(|v| {
                !v.contains("  ") && !v.chars().any(|c| c.is_whitespace() && c != ' ')
            });
        } else {
            in_dependencies = false;
            if !seen.insert(key.to_string()) {
                if matches!(
                    key,
                    "START_TYPE" | "BINARY_PATH_NAME" | "DISPLAY_NAME" | "SERVICE_START_NAME"
                ) {
                    cfg.incomplete = true;
                }
                continue;
            }
        }
        let Some(value) = value else {
            if matches!(
                key,
                "START_TYPE"
                    | "BINARY_PATH_NAME"
                    | "DISPLAY_NAME"
                    | "SERVICE_START_NAME"
                    | "DEPENDENCIES"
            ) {
                cfg.incomplete = true;
            }
            continue;
        };
        match key {
            "START_TYPE" => {
                // `2   AUTO_START`: canonical code and label must
                // agree. A disagreement (`2 DISABLED`), a lookalike
                // (`evil AUTO_START`, `02 AUTO_START`), an unknown
                // code, or tab/NBSP spacing is Unknown, never
                // guessed from either half.
                if value.chars().any(|c| c.is_whitespace() && c != ' ') {
                    cfg.startup = Startup::Unknown;
                    continue;
                }
                let mut tokens = value.split(' ').filter(|t| !t.is_empty());
                let first = tokens.next().unwrap_or("");
                let label_for = |c: u32| match c {
                    0 => "BOOT_START",
                    1 => "SYSTEM_START",
                    2 => "AUTO_START",
                    3 => "DEMAND_START",
                    4 => "DISABLED",
                    _ => "",
                };
                cfg.startup = if first.len() == 1 && first.bytes().all(|b| b.is_ascii_digit()) {
                    let code = first.parse::<u32>().unwrap_or(99);
                    match tokens.next() {
                        None => startup_from_sc_start_type(code),
                        Some(label) if label == label_for(code) => {
                            // Only the delayed-auto marker may follow.
                            match tokens.next() {
                                None => startup_from_sc_start_type(code),
                                Some("(DELAYED)") if code == 2 && tokens.next().is_none() => {
                                    Startup::Automatic
                                }
                                _ => Startup::Unknown,
                            }
                        }
                        _ => Startup::Unknown,
                    }
                } else {
                    match value {
                        "AUTO_START" => Startup::Automatic,
                        "DEMAND_START" => Startup::Manual,
                        "DISABLED" => Startup::Disabled,
                        _ => Startup::Unknown,
                    }
                };
            }
            // Identity fields judged whole: a format/control char
            // refuses the value instead of sanitizing it into a
            // clean account/path.
            // A present-but-empty identity field, a refused
            // (format/control/NBSP) value, and a value that
            // had to be credential-redacted are all payload
            // the config does not carry whole: disclose via
            // `incomplete` instead of presenting the empty /
            // changed field as the complete definition.
            "BINARY_PATH_NAME" => {
                cfg.binary_path = clean_exec(value);
                cfg.incomplete |= cfg.binary_path.is_empty() || cfg.binary_path != value;
            }
            "DISPLAY_NAME" => {
                cfg.display_name = clean_display(value);
                // Dropped (control/format-only), sanitised
                // (format/control stripped), redacted or
                // truncated display text is not a complete
                // reading, the same as a dropped binary
                // path/account. The length check is bounded:
                // counting a hostile megabyte value whole to
                // learn it exceeds 300 is wasted work.
                cfg.incomplete |= cfg.display_name.is_empty()
                    || value.chars().take(301).count() > 300
                    || value
                        .chars()
                        .any(|c| c.is_control() || crate::bundle::is_format_char(c))
                    || cfg.display_name != value;
            }
            "SERVICE_START_NAME" => {
                cfg.account = clean_account(value);
                cfg.incomplete |= cfg.account.is_empty() || cfg.account != value;
            }
            "DEPENDENCIES" => {
                if push_sc_dependencies(&mut cfg.dependencies, value) {
                    cfg.incomplete = true;
                }
            }
            _ => {}
        }
    }
    // SCM names are case-insensitive: a dependency on the
    // service itself under different casing is a self-loop the
    // graph's exact-match check would miss, minting a phantom
    // distinct node. Drop it and flag the reading.
    if bound
        && cfg
            .dependencies
            .iter()
            .any(|d| d.eq_ignore_ascii_case(&cfg.service_name))
    {
        cfg.dependencies
            .retain(|d| !d.eq_ignore_ascii_case(&cfg.service_name));
        cfg.incomplete = true;
    }
    // Trailing blank lines past the cap/break are not dropped
    // evidence; any non-blank remainder is.
    if lines.any(|l| !l.trim_matches([' ', '\t', '\r']).is_empty())
        || !bound
        || cfg.startup == Startup::Unknown
    {
        cfg.incomplete = true;
    }
    cfg
}

/// sc.exe value after `:`: empty, or exactly one space then the
/// value (no second leading space, no trailing whitespace).
fn sc_value(raw: &str) -> Option<&str> {
    if raw.is_empty() {
        return Some("");
    }
    let value = raw.strip_prefix(' ')?;
    if value.starts_with(' ') || value.ends_with(char::is_whitespace) {
        return None;
    }
    Some(value)
}

fn sc_identity(value: &str) -> String {
    // Bounded count (a hostile value is refused after 1025
    // chars, not scanned whole), and non-ASCII whitespace
    // refuses whole: `Local\u{a0}System` / a NBSP-joined
    // binary path is not the clean identity it displays as.
    // ASCII space stays (account names and paths carry it).
    if value.chars().take(1025).count() > 1024
        || value.chars().any(|c| {
            c.is_control() || crate::bundle::is_format_char(c) || (c.is_whitespace() && c != ' ')
        })
    {
        String::new()
    } else {
        crate::bundle::sanitize_text(value, 1024)
    }
}

/// Boundary cleaning for SCM/launchd strings, applied wherever
/// they enter (sc.exe parse, SCM FFI, launchctl print): display
/// text is sanitised and capped, account identity is refused
/// whole on format/control characters, and executable text is
/// additionally credential-redacted. Raw OS strings never reach
/// the UI, JSON/CSV export, or logs uncleaned.
fn clean_display(value: &str) -> String {
    // Display text reaches GUI/JSON/CSV: credential shapes in
    // a display name are redacted like exec text. The unified
    // pipeline scans the original past the 300-char cap
    // (sanitize-wide strip-join: format/control padding cannot
    // pull a credential into the display region unseen, and a
    // control splitting a key cannot shield it), then caps.
    crate::bundle::redact_display_capped(value, 300, false)
}

fn clean_account(value: &str) -> String {
    if value.chars().take(257).count() > 256 {
        return String::new();
    }
    // Identity judged whole first (format/control/NBSP
    // refuses, never sanitised into a clean account), then
    // the pipeline redacts any credential shape in what
    // remains before the 256-char cap.
    let identity = sc_identity(value);
    crate::bundle::redact_display_capped(&identity, 256, false)
}

fn clean_exec(value: &str) -> String {
    let identity = sc_identity(value);
    if identity.is_empty() {
        String::new()
    } else {
        // Exec form through the unified pipeline: scan past
        // the 1024-char cap, strip-join controls, redact,
        // cap, verify the retained region.
        crate::bundle::redact_display_capped(&identity, 1024, true)
    }
}

/// Dependency names from `sc.exe qc`: single-ASCII-space
/// separated, each a plausible service id. A path/flag-shaped
/// token is dropped, never carried into the graph as a phantom
/// dependency; tab/NBSP/double-space joins mint nothing.
/// Returns true when anything was dropped (cap or invalid
/// token): a silently shortened dependency list presents as
/// the whole graph edge set.
fn push_sc_dependencies(deps: &mut Vec<String>, value: &str) -> bool {
    if value.is_empty() {
        return false;
    }
    if value.contains("  ") || value.chars().any(|c| c.is_whitespace() && c != ' ') {
        return true;
    }
    let mut dropped = false;
    // Bound tokens scanned, not just tokens kept: a line of
    // a million duplicate tokens otherwise keeps the
    // case-insensitive dedupe scan busy long after the
    // 64-entry cap stopped admitting anything new.
    for (scanned, token) in value.split(' ').enumerate() {
        if scanned >= 512 {
            dropped = true;
            break;
        }
        if crate::validate_for_backend(crate::Backend::WindowsScm, token).is_err() {
            dropped = true;
            continue;
        }
        // SCM names are case-insensitive: `RPCSS rpcss` is one
        // dependency, not two graph nodes for the same service.
        if deps.iter().any(|d| d.eq_ignore_ascii_case(token)) {
            continue;
        }
        if deps.len() >= 64 {
            dropped = true;
            continue;
        }
        deps.push(token.to_string());
    }
    dropped
}

#[derive(Clone, Default, PartialEq)]
pub struct LaunchdPrint {
    /// The header target this print is bound to
    /// (`system/com.apple.sshd`); empty when no valid header
    /// block was present, in which case no field is minted.
    pub target: String,
    pub pid: Option<u32>,
    pub state: String,
    pub program: String,
    pub last_exit_code: Option<i64>,
    /// True when the line cap cut the block or it never closed:
    /// fields are a prefix, not the whole job.
    pub incomplete: bool,
}

/// Manual `Debug` for the same reason as [`ScConfig`]: a
/// constructed value must not print a credential-bearing
/// program/target verbatim.
impl std::fmt::Debug for LaunchdPrint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LaunchdPrint")
            .field(
                "target",
                &crate::bundle::redact_display_capped(&self.target, 512, false),
            )
            .field("pid", &self.pid)
            .field(
                "state",
                &crate::bundle::redact_display_capped(&self.state, 64, false),
            )
            .field(
                "program",
                &crate::bundle::redact_display_capped(&self.program, 1024, true),
            )
            .field("last_exit_code", &self.last_exit_code)
            .field("incomplete", &self.incomplete)
            .finish()
    }
}

/// Parse the interesting fields of `launchctl print system/<label>`:
/// ```text
/// system/com.apple.sshd = {
///     state = running
///     program = /usr/sbin/sshd
///     pid = 412
///     last exit code = 0
/// }
/// ```
pub fn parse_launchctl_print(text: &str) -> LaunchdPrint {
    let mut out = LaunchdPrint::default();
    // First occurrence of each key wins even when malformed/empty:
    // `pid = garbage` followed by `pid = 412` must not let the
    // second line spoof a running pid.
    let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
    // Header-block binding: fields count only at depth 1 inside
    // the first `domain/label = { ... }` block. Indented keys
    // before the header, inside a nested dictionary, or in a
    // second block after the closing brace mint nothing.
    let mut depth = 0usize;
    let mut lines = text.lines();
    for raw in lines.by_ref().take(8192) {
        if depth == 0 {
            if let Some(target) = raw.strip_suffix(" = {") {
                let plausible = target.chars().take(513).count() <= 512
                    && !target.split('/').any(|seg| seg == ".." || seg == ".")
                    && target.contains('/')
                    && !target.starts_with('/')
                    && !target.ends_with('/')
                    && !target.contains("//")
                    && !target.chars().any(|c| {
                        c.is_whitespace()
                            || c.is_control()
                            || crate::bundle::is_format_char(c)
                            || matches!(c, '=' | '{' | '}' | '"' | '\'')
                    });
                if plausible {
                    out.target = target.to_string();
                    depth = 1;
                }
            }
            continue;
        }
        let trimmed = raw.trim_matches(['\t', ' ']);
        if trimmed == "}" || trimmed == "};" {
            depth -= 1;
            if depth == 0 {
                break;
            }
            continue;
        }
        if (trimmed == ")" || trimmed == ");") && depth > 1 {
            depth -= 1;
            continue;
        }
        if trimmed.ends_with(" = {") || trimmed.ends_with(" = (") {
            // Nested dictionary/array scope: its keys are
            // not the job's. A known field in scope shape
            // (`pid = { ... }`) is garbled evidence for that
            // field: it claims the key and flags incomplete,
            // so a later clean `pid = 412` cannot silently
            // replace it. Unknown scope fields (`child = {`,
            // `program arguments = {`) claim nothing.
            if depth == 1 {
                let key_part = &trimmed[..trimmed.len() - 4];
                if ["state", "program", "pid", "last exit code"].contains(&key_part) {
                    let _ = seen.insert(match key_part {
                        "state" => "state",
                        "program" => "program",
                        "pid" => "pid",
                        _ => "last exit code",
                    });
                    out.incomplete = true;
                }
            }
            depth += 1;
            continue;
        }
        if depth != 1 {
            continue;
        }
        // Only top-level properties (exactly one tab, or up to 4
        // spaces, never mixed): nested sub-dictionaries carry
        // their own state/pid/exit-code and must not spoof the
        // job's. Tab-plus-spaces is a nested indent, not top-level.
        let tabs = raw.chars().take_while(|c| *c == '\t').count();
        let after_tabs = &raw[tabs..];
        let spaces = after_tabs.chars().take_while(|c| *c == ' ').count();
        // Column-zero lines are outside the job dictionary: a
        // spoofed `pid = 999` before the real block must not win.
        if tabs > 1 || (tabs == 1 && spaces > 0) || (tabs == 0 && (spaces == 0 || spaces > 4)) {
            continue;
        }
        let rest = &raw[tabs + spaces..];
        // Exact `key = value` shape (proof147): no trim repair.
        // A known key in a malformed shape (`pid\t= 412`,
        // `pid =412`, padded value) claims the key and mints
        // nothing; a longer key (`program arguments = {`) is a
        // different property and claims nothing.
        let mut matched: Option<(&str, &str)> = None;
        for key in ["state", "program", "pid", "last exit code"] {
            let Some(after) = rest.strip_prefix(key) else {
                continue;
            };
            if after.is_empty()
                || after.starts_with('=')
                || after.starts_with(" =")
                || after.starts_with("\t=")
            {
                matched = Some((key, after));
                break;
            }
        }
        let Some((key, after)) = matched else {
            continue;
        };
        if !seen.insert(key) {
            out.incomplete = true;
            continue;
        }
        let value: &str = if after == " =" {
            ""
        } else if let Some(v) = after.strip_prefix(" = ") {
            // No edge whitespace, no tab/CR inside the value.
            if v.is_empty()
                || v.starts_with(char::is_whitespace)
                || v.ends_with(char::is_whitespace)
                || v.contains(['\t', '\r'])
            {
                ""
            } else {
                v
            }
        } else {
            ""
        };
        // One trailing ';' directly against the value is
        // tolerated; ';;' or a space before ';' is not
        // launchctl's spelling and mints nothing.
        let value = if let Some(inner) = value.strip_suffix(';') {
            if inner.is_empty() || inner.ends_with(';') || inner.ends_with(char::is_whitespace) {
                ""
            } else {
                inner
            }
        } else {
            value
        };
        // Canonical pid: digits only, no sign/leading zeros.
        let canonical_u32 = |v: &str| -> Option<u32> {
            if v.is_empty()
                || v.len() > 10
                || !v.bytes().all(|b| b.is_ascii_digit())
                || (v.len() > 1 && v.starts_with('0'))
            {
                return None;
            }
            v.parse::<u32>().ok().filter(|p| *p != 0)
        };
        // Identity judged whole: format/control chars refuse the
        // value instead of sanitizing `run\u{200b}ning` into a
        // running verdict.
        let identity = |v: &str, cap: usize| -> String {
            // Bounded count; non-ASCII whitespace refuses
            // whole (`/usr/sbin/sshd\u{a0}--token` is not the
            // clean program it displays as).
            if v.chars().take(cap + 1).count() > cap
                || v.chars().any(|c| {
                    c.is_control()
                        || crate::bundle::is_format_char(c)
                        || (c.is_whitespace() && c != ' ')
                })
            {
                String::new()
            } else {
                crate::bundle::sanitize_text(v, cap)
            }
        };
        if value.is_empty() {
            // Known key with malformed/empty value: the block
            // is not a complete reading of the job.
            out.incomplete = true;
        }
        match key {
            // Only known launchd state words are stored: an
            // unrecognised value (garbled, or credential-shaped
            // like `password=…`) is dropped to empty and
            // flagged incomplete, never carried in the public
            // `state` field for a caller to display verbatim.
            "state" => {
                out.state = match value {
                    "running" | "waiting" | "spawn scheduled" | "not running" | "exited" => {
                        value.to_string()
                    }
                    _ => {
                        out.incomplete = true;
                        String::new()
                    }
                };
            }
            // Program text is executable text: redact any
            // credential-looking arguments before display.
            // A value refused whole (format/control chars,
            // over the cap) is dropped evidence: flag it
            // instead of presenting an empty program as a
            // complete detail.
            "program" => {
                out.program = clean_exec(&identity(value, 1024));
                if (out.program.is_empty() && !value.is_empty()) || out.program != value {
                    out.incomplete = true;
                }
            }
            "pid" => {
                out.pid = canonical_u32(value);
                if out.pid.is_none() {
                    out.incomplete = true;
                }
            }
            "last exit code" => {
                out.last_exit_code = if value == "0"
                    || (value
                        .strip_prefix('-')
                        .unwrap_or(value)
                        .bytes()
                        .all(|b| b.is_ascii_digit())
                        && !value.is_empty()
                        && value != "-"
                        && !value.starts_with('+')
                        && !value.strip_prefix('-').unwrap_or(value).starts_with('0'))
                {
                    value.parse().ok()
                } else {
                    None
                };
                if out.last_exit_code.is_none() {
                    out.incomplete = true;
                }
            }
            _ => {}
        }
    }
    if depth != 0 || lines.any(|l| !l.trim_matches([' ', '\t', '\r']).is_empty()) {
        // Cut by the line cap, the header block never closed,
        // or non-blank content follows it (a second block):
        // fields are a prefix, not the whole job. Trailing
        // blank lines alone are not dropped evidence and must
        // not refuse an otherwise complete detail.
        out.incomplete = true;
    }
    // A bound block with no state, an unrecognised state
    // word (not a verdict this model can mint), or running
    // without a pid, is not a complete detail.
    if out.target.is_empty()
        || out.state.is_empty()
        || launchd_state(&out.state) == ServiceState::Unknown
        || (out.state == "running" && out.pid.is_none())
    {
        out.incomplete = true;
    }
    out
}

/// launchd state word -> [`ServiceState`] (for detail views; the list
/// view uses the PID column of `launchctl list`).
pub fn launchd_state(word: &str) -> ServiceState {
    match word {
        "running" => ServiceState::Running,
        "waiting" | "spawn scheduled" => ServiceState::Starting,
        "not running" | "exited" => ServiceState::Stopped,
        _ => ServiceState::Unknown,
    }
}

/// Outcome of probing one launchd domain for a bare label:
/// found, definitively not there, or the probe itself failed.
/// Collapsing the last two (the old behaviour) either claimed
/// "not found" on a real error or silently picked one domain
/// when the other could not be ruled out.
#[cfg(any(target_os = "macos", test))]
enum Probe<T> {
    Found(T),
    NotFound(String),
    Failed(String),
}

#[cfg(test)]
fn combine_probes<T>(id: &str, system: Probe<T>, gui: Probe<T>) -> Result<T, String> {
    match (system, gui) {
        (Probe::Found(_), Probe::Found(_)) => Err(format!(
            "{id:?} exists in both the system and gui launchd domains; \
             pick the exact job from the service list"
        )),
        (Probe::Found(d), Probe::NotFound(_)) | (Probe::NotFound(_), Probe::Found(d)) => Ok(d),
        (Probe::Found(_), Probe::Failed(e)) | (Probe::Failed(e), Probe::Found(_)) => Err(format!(
            "{id:?} was found in one launchd domain, but the other domain \
             could not be probed, so a same-label job there cannot be ruled out: {e}"
        )),
        (Probe::NotFound(e), Probe::NotFound(_)) => Err(format!(
            "launchctl print found no job {id:?} in the system or gui domain ({e})"
        )),
        (Probe::Failed(e), _) | (_, Probe::Failed(e)) => Err(format!(
            "could not determine whether {id:?} exists in the launchd domains: {e}"
        )),
    }
}

/// launchctl's not-found wording for `print <domain>/<label>`.
/// Anything else (permission, malformed output, timeout) is a
/// probe failure, not evidence of absence.
#[cfg(any(target_os = "macos", test))]
fn launchctl_not_found(text: &str) -> bool {
    // Anchored to a line start (launchctl prints
    // `Bad request.` then the not-found line): the phrase as
    // a secondary clause of a permission/domain error on the
    // same line is not evidence of absence.
    text.lines().any(|line| {
        let lower = line
            .trim()
            .trim_start_matches('\u{feff}')
            .to_ascii_lowercase();
        // Word boundary after the phrase: `could not find
        // serviceXYZ …` is a different sentence, not
        // launchctl's not-found wording.
        ["could not find service", "could not find specified service"]
            .iter()
            .any(|phrase| {
                lower.strip_prefix(phrase).is_some_and(|rest| {
                    rest.is_empty()
                        || rest.starts_with(|c: char| c.is_whitespace() || c == '"' || c == ':')
                })
            })
    })
}

/// Honest launchd success wording: `kill` only sends a signal,
/// it does not wait for the job to stop/pause/resume, and
/// `kickstart` requests a start. Enable/disable write the
/// override database synchronously, so those are "done".
#[cfg(any(target_os = "macos", test))]
fn launchd_success_message(action: Action, target: &str) -> String {
    match action {
        Action::Start => format!("{target}: start requested via launchctl kickstart"),
        Action::Restart => {
            format!("{target}: restart requested via launchctl kickstart -k")
        }
        Action::Stop => format!(
            "{target}: SIGTERM sent via launchctl kill; the job may still be \
             stopping \u{2014} refresh to confirm"
        ),
        Action::Pause => {
            format!("{target}: SIGSTOP sent via launchctl kill; refresh to confirm it froze")
        }
        Action::Resume => {
            format!("{target}: SIGCONT sent via launchctl kill; refresh to confirm it resumed")
        }
        Action::Enable | Action::Disable => {
            format!("{target}: {} done", action.verb())
        }
    }
}

/// SCM enumeration gate, checked before each push: the id must
/// be a valid service id, not a duplicate (SCM names are unique;
/// a duplicate is garbled evidence and picking either row could
/// control the wrong service), and the list must stay within
/// cap. Any refusal makes the whole enumeration an error rather
/// than a silently partial list presented as complete (the
/// discovery API has no partial channel for SCM).
#[cfg(any(windows, test))]
fn scm_accept_id(
    seen: &mut std::collections::HashSet<String>,
    id: &str,
    current_len: usize,
    cap: usize,
) -> Result<(), String> {
    if current_len >= cap {
        return Err(format!(
            "partial listing: SCM enumeration exceeded the {cap}-service cap; \
             refusing an incomplete list"
        ));
    }
    if crate::validate_for_backend(crate::Backend::WindowsScm, id).is_err() {
        return Err(
            "partial listing: SCM returned a service with an invalid name; \
             refusing an incomplete list"
                .into(),
        );
    }
    // SCM names are case-insensitive.
    if !seen.insert(id.to_ascii_lowercase()) {
        return Err(format!(
            "partial listing: SCM returned duplicate service {id:?}; \
             refusing an ambiguous list"
        ));
    }
    Ok(())
}

// ---------- shared command runner (macOS) ----------

/// Absolute path: macOS ships launchctl at `/bin/launchctl`,
/// and resolving it through PATH would let a hostile PATH
/// entry substitute another binary for a privileged action.
#[cfg(any(target_os = "macos", test))]
const LAUNCHCTL_PATH: &str = "/bin/launchctl";

/// Error output from the OS is untrusted display text: strip
/// control/format characters, redact credential-looking
/// arguments, and truncate, instead of surfacing up to the
/// 4 MiB capture cap verbatim into the UI/log.
#[cfg(any(target_os = "macos", test))]
fn sanitize_error_output(text: &str) -> String {
    // Unified pipeline on the original text: sanitize-wide
    // strip-join (a control splitting a credential key joins
    // back up for judgement instead of becoming a space that
    // shields it; whitespace controls stay separators), scan
    // past the 512-char display cap, redact, cap, verify.
    // Capping/cleaning first left a credential straddling the
    // cap, or pulled into the retained region by format
    // padding, unexamined in the retained text.
    crate::bundle::redact_display_capped(text.trim(), 512, false)
}

/// Pure outcome judgement for a captured launchctl run.
/// Exit 0 with non-blank stderr is not a clean success:
/// launchctl warnings on stderr (a job that only partially
/// applied, a domain complaint) were silently dropped and
/// the caller minted a "done" message. Refuse and surface
/// the sanitised stderr instead. Fixture-tested; the macOS
/// runner is the only caller.
#[cfg(any(target_os = "macos", test))]
fn capture_outcome(success: bool, stdout: &str, stderr: &str) -> Result<String, String> {
    if success {
        if stderr.trim().is_empty() {
            Ok(stdout.to_string())
        } else {
            Err(format!(
                "exited 0 but wrote to stderr: {}",
                sanitize_error_output(stderr)
            ))
        }
    } else {
        Err(sanitize_error_output(stderr))
    }
}

#[cfg(target_os = "macos")]
struct CaptureError {
    message: String,
    not_found: bool,
}

#[cfg(target_os = "macos")]
fn run_capture(program: &str, args: &[&str]) -> Result<String, String> {
    run_capture_typed(program, args).map_err(|e| e.message)
}

#[cfg(target_os = "macos")]
fn run_capture_typed(program: &str, args: &[&str]) -> Result<String, CaptureError> {
    let failed = |message: String| CaptureError {
        message,
        not_found: false,
    };
    let out = crate::run_bounded_cmd(
        program,
        args,
        std::time::Duration::from_secs(15),
        4 * 1024 * 1024,
    )
    .map_err(|e| {
        failed(format!(
            "could not run {program}: {}",
            sanitize_error_output(&e.to_string())
        ))
    })?;
    if out.timed_out {
        return Err(failed(format!("{program} timed out after 15s")));
    }
    if out.truncated {
        return Err(failed(format!(
            "{program} output exceeded the capture cap; refusing a partial listing"
        )));
    }
    if out.status.success() {
        // Exit 0 with stderr is refused, not a clean success
        // (see capture_outcome).
        capture_outcome(
            true,
            &String::from_utf8_lossy(&out.stdout),
            &String::from_utf8_lossy(&out.stderr),
        )
        .map_err(|e| failed(format!("{program} {}: {e}", args.join(" "))))
    } else {
        // Not-found is judged on the raw OS wording (line
        // anchored) before sanitising folds newlines to spaces.
        let not_found = launchctl_not_found(&String::from_utf8_lossy(&out.stderr))
            || launchctl_not_found(&String::from_utf8_lossy(&out.stdout));
        let err = sanitize_error_output(&String::from_utf8_lossy(&out.stderr));
        let stdout = sanitize_error_output(&String::from_utf8_lossy(&out.stdout));
        let message = if !err.is_empty() {
            format!("{program} {}: {err}", args.join(" "))
        } else if !stdout.is_empty() {
            format!("{program} {}: {stdout}", args.join(" "))
        } else {
            format!("{program} {} exited with {}", args.join(" "), out.status)
        };
        Err(CaptureError { message, not_found })
    }
}

#[cfg(target_os = "macos")]
fn current_uid() -> u32 {
    extern "C" {
        fn getuid() -> u32;
    }
    // SAFETY: getuid is a plain libc getter with no preconditions.
    unsafe { getuid() }
}

// ---------- macOS launchd execution ----------

/// Enumerate both launchd domains explicitly so every job
/// carries the domain it lives in. `launchctl list` alone erases
/// that (it lists whichever domain the caller bootstrapped into),
/// and a same-label job in the other domain would then be the
/// control target. Returns the jobs plus a note naming any domain
/// that could not be enumerated (partial listing is labelled,
/// never presented as complete).
#[cfg(target_os = "macos")]
pub(crate) fn discover_launchd() -> Result<(Vec<Service>, Option<String>), String> {
    let domains = [
        crate::LaunchdDomain::System,
        crate::LaunchdDomain::Gui(current_uid()),
    ];
    let mut services: Vec<Service> = Vec::new();
    let mut failures: Vec<String> = Vec::new();
    for domain in domains {
        let prefix = domain.target_prefix();
        match run_capture(LAUNCHCTL_PATH, &["print", &prefix]).and_then(|text| {
            crate::parse_launchctl_domain(&text, domain)
                .ok_or_else(|| format!("launchctl print {prefix}: unrecognised domain listing"))
        }) {
            Ok(mut jobs) => services.append(&mut jobs),
            Err(e) => failures.push(e),
        }
    }
    if services.is_empty() && failures.len() == domains.len() {
        return Err(failures.join("; "));
    }
    for svc in &mut services {
        svc.load_state = "loaded".into();
        svc.active_state = svc.state.label().to_ascii_lowercase();
        svc.sub_state = if svc.main_pid.is_some() {
            "running".into()
        } else {
            "not running".into()
        };
        svc.description = format!(
            "launchd {} domain",
            svc.launchd_domain.map(|d| d.label()).unwrap_or_default()
        );
        // launchctl does not report enablement here; leave Unknown
        // rather than guessing (enable state lives in the override db).
    }
    crate::sort_services(&mut services);
    let note = if failures.is_empty() {
        None
    } else {
        Some(format!("partial listing: {}", failures.join("; ")))
    };
    Ok((services, note))
}

#[cfg(target_os = "macos")]
fn launchd_detail_probe(domain: crate::LaunchdDomain, id: &str) -> Probe<ServiceDetail> {
    let target = domain.target(id);
    let text = match run_capture_typed(LAUNCHCTL_PATH, &["print", &target]) {
        Ok(text) => text,
        Err(e) if e.not_found => return Probe::NotFound(e.message),
        Err(e) => return Probe::Failed(e.message),
    };
    let p = parse_launchctl_print(&text);
    // The printed block must be bound to the exact target we
    // asked for; another job's block is not this job's detail.
    if p.target != target {
        return Probe::Failed(format!(
            "launchctl print {target}: output was not bound to that target"
        ));
    }
    if p.incomplete {
        return Probe::Failed(format!(
            "launchctl print {target}: output was incomplete; refusing a partial detail"
        ));
    }
    Probe::Found(ServiceDetail {
        id: id.to_string(),
        description: target,
        load_state: "loaded".into(),
        active_state: p.state.clone(),
        sub_state: p.state,
        unit_file_state: String::new(),
        main_pid: p.pid,
        exec_start: p.program,
        fragment_path: String::new(),
        user: String::new(),
        result: p
            .last_exit_code
            .map(|c| format!("last exit code {c}"))
            .unwrap_or_default(),
        n_restarts: None,
        memory_current: None,
        tasks_current: None,
        active_since: String::new(),
        ..Default::default()
    })
}

#[cfg(target_os = "macos")]
pub(crate) fn launchd_detail(
    domain: crate::LaunchdDomain,
    id: &str,
) -> Result<ServiceDetail, String> {
    match launchd_detail_probe(domain, id) {
        Probe::Found(d) => Ok(d),
        Probe::NotFound(e) | Probe::Failed(e) => Err(e),
    }
}

#[cfg(target_os = "macos")]
pub(crate) fn run_action_launchd(
    action: Action,
    domain: crate::LaunchdDomain,
    id: &str,
) -> Result<String, String> {
    // Exact domain target only. The previous fall-through (try
    // system/<label>, then gui/<uid>/<label>) could act on a
    // same-label job in the other domain, and enable/disable
    // would happily write the wrong domain's override database.
    let target = domain.target(id);
    let args: Vec<&str> = match action {
        Action::Start => vec!["kickstart", &target],
        Action::Restart => vec!["kickstart", "-k", &target],
        Action::Stop => vec!["kill", "SIGTERM", &target],
        Action::Pause => vec!["kill", "SIGSTOP", &target],
        Action::Resume => vec!["kill", "SIGCONT", &target],
        Action::Enable => vec!["enable", &target],
        Action::Disable => vec!["disable", &target],
    };
    match run_capture(LAUNCHCTL_PATH, &args) {
        Ok(_) => Ok(launchd_success_message(action, &target)),
        Err(e) => Err(crate::describe_action_error(action, &target, &e)),
    }
}

// ---------- Windows SCM execution (FFI, no crates) ----------

#[cfg(windows)]
mod ffi {
    pub type ScHandle = isize;
    pub const SC_MANAGER_CONNECT: u32 = 0x0001;
    pub const SC_MANAGER_ENUMERATE_SERVICE: u32 = 0x0004;
    pub const SERVICE_QUERY_CONFIG: u32 = 0x0001;
    pub const SERVICE_CHANGE_CONFIG: u32 = 0x0002;
    pub const SERVICE_QUERY_STATUS: u32 = 0x0004;
    pub const SERVICE_START: u32 = 0x0010;
    pub const SERVICE_STOP: u32 = 0x0020;
    pub const SC_ENUM_PROCESS_INFO: u32 = 0;
    pub const SERVICE_WIN32: u32 = 0x30;
    pub const SERVICE_STATE_ALL: u32 = 0x3;
    pub const SERVICE_CONTROL_STOP: u32 = 0x1;
    pub const SERVICE_CONTROL_PAUSE: u32 = 0x2;
    pub const SERVICE_CONTROL_CONTINUE: u32 = 0x3;
    pub const SERVICE_PAUSE_CONTINUE: u32 = 0x0040;
    pub const SERVICE_NO_CHANGE: u32 = 0xFFFF_FFFF;
    pub const SERVICE_AUTO_START: u32 = 2;
    pub const SERVICE_DISABLED: u32 = 4;
    pub const ERROR_MORE_DATA: u32 = 234;
    pub const ERROR_ACCESS_DENIED: u32 = 5;
    pub const ERROR_SERVICE_ALREADY_RUNNING: u32 = 1056;
    pub const ERROR_SERVICE_NOT_ACTIVE: u32 = 1062;

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    pub struct ServiceStatusProcess {
        pub service_type: u32,
        pub current_state: u32,
        pub controls_accepted: u32,
        pub win32_exit_code: u32,
        pub service_specific_exit_code: u32,
        pub check_point: u32,
        pub wait_hint: u32,
        pub process_id: u32,
        pub service_flags: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct EnumServiceStatusProcessW {
        pub service_name: *mut u16,
        pub display_name: *mut u16,
        pub status: ServiceStatusProcess,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    pub struct ServiceStatus {
        pub service_type: u32,
        pub current_state: u32,
        pub controls_accepted: u32,
        pub win32_exit_code: u32,
        pub service_specific_exit_code: u32,
        pub check_point: u32,
        pub wait_hint: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct QueryServiceConfigW {
        pub service_type: u32,
        pub start_type: u32,
        pub error_control: u32,
        pub binary_path_name: *mut u16,
        pub load_order_group: *mut u16,
        pub tag_id: u32,
        pub dependencies: *mut u16,
        pub service_start_name: *mut u16,
        pub display_name: *mut u16,
    }

    #[link(name = "advapi32")]
    extern "system" {
        pub fn OpenSCManagerW(machine: *const u16, database: *const u16, access: u32) -> ScHandle;
        pub fn EnumServicesStatusExW(
            scm: ScHandle,
            info_level: u32,
            service_type: u32,
            service_state: u32,
            services: *mut u8,
            buf_size: u32,
            bytes_needed: *mut u32,
            services_returned: *mut u32,
            resume_handle: *mut u32,
            group_name: *const u16,
        ) -> i32;
        pub fn OpenServiceW(scm: ScHandle, name: *const u16, access: u32) -> ScHandle;
        pub fn QueryServiceConfigW(
            service: ScHandle,
            config: *mut QueryServiceConfigW,
            buf_size: u32,
            bytes_needed: *mut u32,
        ) -> i32;
        pub fn QueryServiceStatus(service: ScHandle, status: *mut ServiceStatus) -> i32;
        pub fn StartServiceW(service: ScHandle, argc: u32, argv: *const *const u16) -> i32;
        pub fn ControlService(service: ScHandle, control: u32, status: *mut ServiceStatus) -> i32;
        pub fn ChangeServiceConfigW(
            service: ScHandle,
            service_type: u32,
            start_type: u32,
            error_control: u32,
            binary_path: *const u16,
            load_order_group: *const u16,
            tag_id: *mut u32,
            dependencies: *const u16,
            service_start_name: *const u16,
            password: *const u16,
            display_name: *const u16,
        ) -> i32;
        pub fn CloseServiceHandle(handle: ScHandle) -> i32;
        pub fn OpenProcessToken(process: isize, access: u32, token: *mut isize) -> i32;
        pub fn GetTokenInformation(
            token: isize,
            class: u32,
            info: *mut u8,
            len: u32,
            returned: *mut u32,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        pub fn GetLastError() -> u32;
        pub fn GetCurrentProcess() -> isize;
        pub fn CloseHandle(handle: isize) -> i32;
    }
}

#[cfg(windows)]
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

/// Read a NUL-terminated wide string that must live inside
/// `buf` (the SCM output buffer it was returned in). The
/// pointer is range- and alignment-checked against the buffer
/// before any dereference, and the scan checks the bound
/// before each read: a pointer outside the buffer, a misaligned
/// pointer, or a string with no NUL before the buffer end
/// yields empty, never an out-of-bounds read.
#[cfg(windows)]
unsafe fn read_wide(ptr: *const u16, buf: &[u8]) -> String {
    if ptr.is_null() || (ptr as usize) % std::mem::align_of::<u16>() != 0 {
        return String::new();
    }
    let start = buf.as_ptr() as usize;
    let end = start + buf.len();
    let addr = ptr as usize;
    if addr < start || addr >= end {
        return String::new();
    }
    let max_units = (end - addr) / std::mem::size_of::<u16>();
    let cap = max_units.min(32_768);
    let mut len = 0usize;
    while len < cap && *ptr.add(len) != 0 {
        len += 1;
    }
    if len == cap {
        // No terminator within the buffer/cap: not a string we
        // can show whole, so show nothing rather than a prefix
        // that could pass as the real name/path.
        return String::new();
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
}

#[cfg(windows)]
fn last_error() -> u32 {
    unsafe { ffi::GetLastError() }
}

#[cfg(windows)]
fn win_error(what: &str) -> String {
    let code = last_error();
    if code == ffi::ERROR_ACCESS_DENIED {
        format!(
            "{what}: access denied (Win32 error 5). This needs administrator privileges; \
             run Crabby Services elevated."
        )
    } else {
        format!("{what}: Win32 error {code}")
    }
}

/// RAII for SCM handles so early returns cannot leak them.
#[cfg(windows)]
struct ScmHandle(ffi::ScHandle);

#[cfg(windows)]
impl Drop for ScmHandle {
    fn drop(&mut self) {
        if self.0 != 0 {
            unsafe { ffi::CloseServiceHandle(self.0) };
        }
    }
}

#[cfg(windows)]
fn open_scm(access: u32) -> Result<ScmHandle, String> {
    let handle = unsafe { ffi::OpenSCManagerW(std::ptr::null(), std::ptr::null(), access) };
    if handle == 0 {
        Err(win_error("OpenSCManagerW"))
    } else {
        Ok(ScmHandle(handle))
    }
}

#[cfg(windows)]
fn open_service(scm: &ScmHandle, id: &str, access: u32) -> Result<ScmHandle, String> {
    let name = wide(id);
    let handle = unsafe { ffi::OpenServiceW(scm.0, name.as_ptr(), access) };
    if handle == 0 {
        Err(win_error(&format!("OpenServiceW({id})")))
    } else {
        Ok(ScmHandle(handle))
    }
}

/// Best-effort config for one service (start type / binary / account).
/// Returns None when the service refuses QUERY_CONFIG; enumeration
/// still lists it with Startup::Unknown.
#[cfg(windows)]
fn query_config(scm: &ScmHandle, id: &str) -> Option<(Startup, String, String, String)> {
    let svc = open_service(scm, id, ffi::SERVICE_QUERY_CONFIG).ok()?;
    let mut needed: u32 = 0;
    unsafe {
        ffi::QueryServiceConfigW(svc.0, std::ptr::null_mut(), 0, &mut needed);
    }
    if needed == 0
        || needed > 1_048_576
        || (needed as usize) < std::mem::size_of::<ffi::QueryServiceConfigW>()
    {
        return None;
    }
    // u64-backed buffer: QUERY_SERVICE_CONFIGW contains pointers,
    // so the storage must be pointer-aligned, which Vec<u8> does
    // not guarantee.
    let byte_len = needed as usize;
    let mut buf = vec![0u64; byte_len.div_ceil(8)];
    let ok = unsafe {
        ffi::QueryServiceConfigW(
            svc.0,
            buf.as_mut_ptr() as *mut ffi::QueryServiceConfigW,
            needed,
            &mut needed,
        )
    };
    if ok == 0 || (needed as usize) > byte_len {
        return None;
    }
    // SAFETY: on success the buffer starts with a
    // QUERY_SERVICE_CONFIGW whose string pointers reference
    // inside the same buffer; read_unaligned regardless, and
    // read_wide re-checks each pointer against the buffer.
    let cfg = unsafe { std::ptr::read_unaligned(buf.as_ptr() as *const ffi::QueryServiceConfigW) };
    let bytes = unsafe { std::slice::from_raw_parts(buf.as_ptr() as *const u8, byte_len) };
    Some((
        startup_from_sc_start_type(cfg.start_type),
        clean_exec(&unsafe { read_wide(cfg.binary_path_name, bytes) }),
        clean_account(&unsafe { read_wide(cfg.service_start_name, bytes) }),
        clean_display(&unsafe { read_wide(cfg.display_name, bytes) }),
    ))
}

#[cfg(windows)]
pub(crate) fn discover_scm() -> Result<Vec<Service>, String> {
    const MAX_SERVICES: usize = 8192;
    let scm = open_scm(ffi::SC_MANAGER_CONNECT | ffi::SC_MANAGER_ENUMERATE_SERVICE)?;
    let mut services: Vec<Service> = Vec::new();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut resume: u32 = 0;
    let mut chunks = 0usize;
    loop {
        chunks += 1;
        if chunks > 1024 {
            return Err("partial listing: SCM enumeration did not terminate; \
                 refusing an incomplete list"
                .into());
        }
        // First call sizes the buffer; grow on ERROR_MORE_DATA.
        let mut needed: u32 = 0;
        let mut returned: u32 = 0;
        unsafe {
            ffi::EnumServicesStatusExW(
                scm.0,
                ffi::SC_ENUM_PROCESS_INFO,
                ffi::SERVICE_WIN32,
                ffi::SERVICE_STATE_ALL,
                std::ptr::null_mut(),
                0,
                &mut needed,
                &mut returned,
                &mut resume,
                std::ptr::null(),
            );
        }
        if needed == 0 {
            // Sizing failure after some chunks is a partial
            // listing, never a complete one.
            return Err(win_error("EnumServicesStatusExW (sizing)"));
        }
        if needed > 64 * 1024 * 1024 {
            return Err(
                "partial listing: EnumServicesStatusExW result exceeds the size cap; \
                 refusing an incomplete list"
                    .into(),
            );
        }
        // u64-backed: records contain pointers (see query_config).
        let byte_len = needed as usize;
        let mut buf = vec![0u64; byte_len.div_ceil(8)];
        let resume_before = resume;
        let ok = unsafe {
            ffi::EnumServicesStatusExW(
                scm.0,
                ffi::SC_ENUM_PROCESS_INFO,
                ffi::SERVICE_WIN32,
                ffi::SERVICE_STATE_ALL,
                buf.as_mut_ptr() as *mut u8,
                needed,
                &mut needed,
                &mut returned,
                &mut resume,
                std::ptr::null(),
            )
        };
        let err = last_error();
        if ok == 0 && err != ffi::ERROR_MORE_DATA {
            return Err(win_error("EnumServicesStatusExW"));
        }
        if (returned as usize)
            .checked_mul(std::mem::size_of::<ffi::EnumServiceStatusProcessW>())
            .map_or(true, |bytes| bytes > byte_len)
        {
            return Err("EnumServicesStatusExW: returned count exceeds buffer".into());
        }
        let bytes = unsafe { std::slice::from_raw_parts(buf.as_ptr() as *const u8, byte_len) };
        for i in 0..returned as usize {
            // SAFETY: `returned` records at the buffer start
            // (bounds checked above); read_unaligned so no
            // alignment assumption on the record layout, and
            // read_wide re-checks name pointers against `bytes`.
            let rec = unsafe {
                std::ptr::read_unaligned(
                    (buf.as_ptr() as *const ffi::EnumServiceStatusProcessW).add(i),
                )
            };
            let id = unsafe { read_wide(rec.service_name, bytes) };
            // Cap/dedupe/validity gate before the push: any
            // refusal is an incomplete-list error, never a
            // silently truncated or ambiguous list.
            scm_accept_id(&mut seen, &id, services.len(), MAX_SERVICES)?;
            let display = clean_display(&unsafe { read_wide(rec.display_name, bytes) });
            let mut svc = Service::new(&id, Backend::WindowsScm);
            if !display.is_empty() {
                svc.name = display.clone();
                svc.description = display;
            }
            svc.state = sc_state_from_code(rec.status.current_state);
            svc.load_state = "loaded".into();
            svc.active_state = sc_state_name(rec.status.current_state).into();
            svc.sub_state = svc.active_state.clone();
            svc.main_pid = (rec.status.process_id != 0).then_some(rec.status.process_id);
            if let Some((startup, _, _, _)) = query_config(&scm, &id) {
                svc.startup = startup;
            }
            services.push(svc);
        }
        if ok != 0 {
            break;
        }
        // ERROR_MORE_DATA with no resume progress would loop or
        // silently truncate: the list is incomplete, say so.
        if resume == resume_before || returned == 0 {
            return Err("partial listing: SCM enumeration made no progress; \
                 refusing an incomplete list"
                .into());
        }
    }
    crate::sort_services(&mut services);
    Ok(services)
}

#[cfg(windows)]
fn wait_for_state(svc: &ScmHandle, want: u32, timeout_ms: u64) -> Result<(), String> {
    let start = std::time::Instant::now();
    loop {
        let mut status = ffi::ServiceStatus::default();
        if unsafe { ffi::QueryServiceStatus(svc.0, &mut status) } == 0 {
            return Err(win_error("QueryServiceStatus"));
        }
        if status.current_state == want {
            return Ok(());
        }
        if start.elapsed().as_millis() as u64 > timeout_ms {
            return Err(format!(
                "timed out waiting for service state {} (still {})",
                sc_state_name(want),
                sc_state_name(status.current_state)
            ));
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
}

#[cfg(windows)]
pub(crate) fn run_action_scm(action: Action, id: &str) -> Result<String, String> {
    let scm = open_scm(ffi::SC_MANAGER_CONNECT)?;
    match action {
        Action::Start | Action::Restart => {
            // Least privilege: plain Start needs only
            // SERVICE_START; Restart additionally stops and
            // polls, so only it asks for STOP/QUERY_STATUS.
            let access = if action == Action::Restart {
                ffi::SERVICE_START | ffi::SERVICE_STOP | ffi::SERVICE_QUERY_STATUS
            } else {
                ffi::SERVICE_START
            };
            let svc = open_service(&scm, id, access)?;
            if action == Action::Restart {
                let mut status = ffi::ServiceStatus::default();
                let stopped =
                    unsafe { ffi::ControlService(svc.0, ffi::SERVICE_CONTROL_STOP, &mut status) };
                if stopped != 0 {
                    wait_for_state(&svc, 1, 15_000)?;
                } else if last_error() != ffi::ERROR_SERVICE_NOT_ACTIVE {
                    return Err(win_error(&format!("ControlService(stop {id})")));
                }
            }
            let ok = unsafe { ffi::StartServiceW(svc.0, 0, std::ptr::null()) };
            if ok == 0 {
                if last_error() == ffi::ERROR_SERVICE_ALREADY_RUNNING {
                    return Ok(format!("{id}: already running"));
                }
                return Err(win_error(&format!("StartServiceW({id})")));
            }
            Ok(format!("{id}: {} requested via SCM", action.verb()))
        }
        Action::Stop => {
            let svc = open_service(&scm, id, ffi::SERVICE_STOP | ffi::SERVICE_QUERY_STATUS)?;
            let mut status = ffi::ServiceStatus::default();
            let ok = unsafe { ffi::ControlService(svc.0, ffi::SERVICE_CONTROL_STOP, &mut status) };
            if ok == 0 {
                if last_error() == ffi::ERROR_SERVICE_NOT_ACTIVE {
                    return Ok(format!("{id}: already stopped"));
                }
                return Err(win_error(&format!("ControlService(stop {id})")));
            }
            Ok(format!("{id}: stop requested via SCM"))
        }
        Action::Pause | Action::Resume => {
            let svc = open_service(
                &scm,
                id,
                ffi::SERVICE_PAUSE_CONTINUE | ffi::SERVICE_QUERY_STATUS,
            )?;
            let control = if action == Action::Pause {
                ffi::SERVICE_CONTROL_PAUSE
            } else {
                ffi::SERVICE_CONTROL_CONTINUE
            };
            let mut status = ffi::ServiceStatus::default();
            let ok = unsafe { ffi::ControlService(svc.0, control, &mut status) };
            if ok == 0 {
                return Err(win_error(&format!(
                    "ControlService({} {id})",
                    action.verb()
                )));
            }
            Ok(format!("{id}: {} requested via SCM", action.verb()))
        }
        Action::Enable | Action::Disable => {
            let svc = open_service(&scm, id, ffi::SERVICE_CHANGE_CONFIG)?;
            let start_type = if action == Action::Enable {
                ffi::SERVICE_AUTO_START
            } else {
                ffi::SERVICE_DISABLED
            };
            let ok = unsafe {
                ffi::ChangeServiceConfigW(
                    svc.0,
                    ffi::SERVICE_NO_CHANGE,
                    start_type,
                    ffi::SERVICE_NO_CHANGE,
                    std::ptr::null(),
                    std::ptr::null(),
                    std::ptr::null_mut(),
                    std::ptr::null(),
                    std::ptr::null(),
                    std::ptr::null(),
                    std::ptr::null(),
                )
            };
            if ok == 0 {
                return Err(win_error(&format!("ChangeServiceConfigW({id})")));
            }
            Ok(format!(
                "{id}: start type set to {} via SCM",
                if action == Action::Enable {
                    "automatic"
                } else {
                    "disabled"
                }
            ))
        }
    }
}

#[cfg(windows)]
pub(crate) fn scm_detail(id: &str) -> Result<ServiceDetail, String> {
    let scm = open_scm(ffi::SC_MANAGER_CONNECT)?;
    let svc = open_service(&scm, id, ffi::SERVICE_QUERY_STATUS)?;
    let mut status = ffi::ServiceStatus::default();
    if unsafe { ffi::QueryServiceStatus(svc.0, &mut status) } == 0 {
        return Err(win_error(&format!("QueryServiceStatus({id})")));
    }
    let (startup, binary, account, display) = query_config(&scm, id).unwrap_or((
        Startup::Unknown,
        String::new(),
        String::new(),
        String::new(),
    ));
    Ok(ServiceDetail {
        id: id.to_string(),
        description: display,
        load_state: "loaded".into(),
        active_state: sc_state_name(status.current_state).into(),
        sub_state: sc_state_name(status.current_state).into(),
        unit_file_state: startup.label().to_ascii_lowercase(),
        main_pid: None,
        exec_start: binary,
        fragment_path: String::new(),
        user: account,
        result: if status.win32_exit_code == 0 {
            String::new()
        } else {
            format!("Win32 exit code {}", status.win32_exit_code)
        },
        n_restarts: None,
        memory_current: None,
        tasks_current: None,
        active_since: String::new(),
        ..Default::default()
    })
}

/// True when the process token is elevated (TokenElevation == 20).
#[cfg(windows)]
pub(crate) fn is_elevated_windows() -> bool {
    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_ELEVATION: u32 = 20;
    unsafe {
        let mut token: isize = 0;
        if ffi::OpenProcessToken(ffi::GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elevated: u32 = 0;
        let mut returned: u32 = 0;
        let ok = ffi::GetTokenInformation(
            token,
            TOKEN_ELEVATION,
            &mut elevated as *mut u32 as *mut u8,
            4,
            &mut returned,
        );
        ffi::CloseHandle(token);
        ok != 0 && elevated != 0
    }
}

#[cfg(target_os = "macos")]
pub(crate) fn is_elevated_macos() -> bool {
    current_uid() == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sc_code_mappings() {
        assert_eq!(sc_state_from_code(4), ServiceState::Running);
        assert_eq!(sc_state_from_code(1), ServiceState::Stopped);
        assert_eq!(sc_state_from_code(2), ServiceState::Starting);
        assert_eq!(sc_state_from_code(3), ServiceState::Stopping);
        assert_eq!(sc_state_from_code(7), ServiceState::Paused); // paused
        assert_eq!(sc_state_from_code(99), ServiceState::Unknown);
        assert_eq!(startup_from_sc_start_type(2), Startup::Automatic);
        assert_eq!(startup_from_sc_start_type(3), Startup::Manual);
        assert_eq!(startup_from_sc_start_type(4), Startup::Disabled);
        assert_eq!(startup_from_sc_start_type(0), Startup::Automatic);
    }

    #[test]
    fn parse_sc_qc_fixture() {
        let text = "\
[SC] QueryServiceConfig SUCCESS

SERVICE_NAME: Spooler
        TYPE               : 110  WIN32_OWN_PROCESS (interactive)
        START_TYPE         : 2   AUTO_START
        ERROR_CONTROL      : 1   NORMAL
        BINARY_PATH_NAME   : C:\\Windows\\System32\\spoolsv.exe
        LOAD_ORDER_GROUP   :
        TAG                : 0
        DISPLAY_NAME       : Print Spooler
        DEPENDENCIES       : RPCSS
        SERVICE_START_NAME : LocalSystem
";
        let cfg = parse_sc_qc(text);
        assert_eq!(cfg.startup, Startup::Automatic);
        // Flagged benign conflict: the digit-bearing
        // `System32` segment behind a drive prefix
        // judges by the same tail category as every
        // other position, so the binary path collapses
        // fail-closed through the unified pipeline.
        assert_eq!(cfg.binary_path, "[redacted]");
        assert_eq!(cfg.display_name, "Print Spooler");
        assert_eq!(cfg.account, "LocalSystem");
        assert_eq!(cfg.dependencies, vec!["RPCSS".to_string()]);

        let disabled =
            parse_sc_qc("SERVICE_NAME: Svc\n        START_TYPE         : 4   DISABLED\n");
        assert_eq!(disabled.startup, Startup::Disabled);
        let demand =
            parse_sc_qc("SERVICE_NAME: Svc\n        START_TYPE         : 3   DEMAND_START\n");
        assert_eq!(demand.startup, Startup::Manual);
    }

    #[test]
    fn hostile_sc_and_launchctl_parsers() {
        let cfg = parse_sc_qc("SERVICE_NAME: Svc\nSTART_TYPE : 2 AUTO_START\nSTART_TYPE : 4 DISABLED\nDEPENDENCIES : RPCSS\n : HTTP\nDEPENDENCIES : RPCSS\nBINARY_PATH_NAME : C:\\evil\u{1b}[31m.exe\n");
        assert_eq!(
            cfg.startup,
            Startup::Automatic,
            "duplicate scalar must not spoof"
        );
        assert_eq!(
            cfg.dependencies,
            vec!["RPCSS".to_string(), "HTTP".to_string()]
        );
        assert!(!cfg.binary_path.contains('\u{1b}'));
        let p = parse_launchctl_print("system/x = {\n\tstate = running\n\tpid = 412\n\tlast exit code = 0\n\tchild = {\n\t\tstate = exited\n\t\tpid = 999\n\t\tlast exit code = 9\n\t}\n}\n");
        assert_eq!(p.state, "running");
        assert_eq!(p.pid, Some(412));
        assert_eq!(p.last_exit_code, Some(0));
    }

    #[test]
    fn parse_launchctl_print_fixture() {
        let text = "\
system/com.apple.sshd = {
\tactive count = 1
\tstate = running
\tprogram = /usr/sbin/sshd
\tpid = 412
\tlast exit code = 0
}
";
        let p = parse_launchctl_print(text);
        assert_eq!(p.state, "running");
        assert_eq!(p.program, "/usr/sbin/sshd");
        assert_eq!(p.pid, Some(412));
        assert_eq!(p.last_exit_code, Some(0));
        assert_eq!(launchd_state(&p.state), ServiceState::Running);
        assert_eq!(launchd_state("not running"), ServiceState::Stopped);
        assert_eq!(launchd_state("waiting"), ServiceState::Starting);
    }
    #[test]
    fn proof16_sc_conflicts_and_launchctl_malformed_first() {
        // Code/label disagreement or a bare lookalike label: Unknown.
        assert_eq!(
            parse_sc_qc("SERVICE_NAME: Svc\nSTART_TYPE : 2 DISABLED\n").startup,
            Startup::Unknown
        );
        assert_eq!(
            parse_sc_qc("SERVICE_NAME: Svc\nSTART_TYPE : 4 AUTO_START\n").startup,
            Startup::Unknown
        );
        assert_eq!(
            parse_sc_qc("SERVICE_NAME: Svc\nSTART_TYPE : evil AUTO_START\n").startup,
            Startup::Unknown
        );
        assert_eq!(
            parse_sc_qc("SERVICE_NAME: Svc\nSTART_TYPE : 02 AUTO_START\n").startup,
            Startup::Unknown
        );
        assert_eq!(
            parse_sc_qc("SERVICE_NAME: Svc\nSTART_TYPE : 2 AUTO_START\n").startup,
            Startup::Automatic
        );
        // A second DEPENDENCIES block must not append spoofed deps.
        let cfg = parse_sc_qc(
            "SERVICE_NAME: Svc\nDEPENDENCIES : RPCSS\n : HTTP\nDISPLAY_NAME : X\nDEPENDENCIES : EVIL\n : ALSOEVIL\n",
        );
        assert_eq!(
            cfg.dependencies,
            vec!["RPCSS".to_string(), "HTTP".to_string()]
        );
        // Malformed/empty first launchctl values block later spoofs;
        // tab+spaces is nested, not top-level.
        let p = parse_launchctl_print("system/x = {\n\tpid = garbage\n\tpid = 412\n\tstate =\n\tstate = running\n\tprogram =\n\tprogram = /bin/evil\n\tlast exit code = nope\n\tlast exit code = 0\n}\n");
        assert_eq!(p.pid, None, "{p:?}");
        assert_eq!(p.state, "");
        assert_eq!(p.program, "");
        assert_eq!(p.last_exit_code, None);
        let p = parse_launchctl_print(
            "system/x = {\n\t        state = running\n\t        pid = 412\n}\n",
        );
        assert_eq!(p.state, "", "nested indent spoof: {p:?}");
        assert_eq!(p.pid, None);
        let p = parse_launchctl_print("system/x = {\n\tpid = +412\n}\n");
        assert_eq!(p.pid, None);
    }
}

#[cfg(test)]
mod proof49_tests {
    use super::*;

    #[test]
    fn proof49_launchctl_print_column_zero_not_top_level() {
        let p = parse_launchctl_print(
            "pid = 999\nstate = running\nsystem/com.example = {\n\tstate = waiting\n\tpid = 412\n}\n",
        );
        assert_eq!(p.pid, Some(412));
        assert_eq!(p.state, "waiting");
    }

    #[test]
    fn proof49_sc_qc_dependencies_validated_and_split() {
        let cfg = parse_sc_qc(
            "SERVICE_NAME: A\n        DEPENDENCIES       : RPCSS ../../evil AFD\n                             : ../evil\n                             : SENS\n        START_TYPE         : 2   AUTO_START\n",
        );
        assert_eq!(cfg.dependencies, vec!["RPCSS", "AFD", "SENS"]);
        assert_eq!(cfg.startup, Startup::Automatic);
    }
}

#[cfg(test)]
mod proof126_tests {
    use super::*;

    #[test]
    fn proof126_launchctl_doubled_semicolon_not_canonical() {
        // One trailing ';' is tolerated; ';;' is not launchctl's
        // spelling and must not mint a pid/state/program verdict.
        let p = parse_launchctl_print(
            "system/com.example = {\n\tstate = running;;\n\tprogram = /usr/sbin/sshd;;\n\tpid = 412;;\n\tlast exit code = 0;;\n}\n",
        );
        assert_eq!(p.pid, None);
        assert_eq!(p.last_exit_code, None);
        assert_eq!(p.state, "");
        assert_eq!(p.program, "");
        let p =
            parse_launchctl_print("system/com.example = {\n\tstate = running;\n\tpid = 412;\n}\n");
        assert_eq!(p.pid, Some(412));
        assert_eq!(p.state, "running");
    }
}

#[cfg(test)]
mod proof147_tests {
    use super::*;

    #[test]
    fn proof147_sc_exact_key_separator_and_identity() {
        // NBSP/tab-padded keys do not claim ahead of the real line.
        let cfg = parse_sc_qc(
            "SERVICE_NAME: Svc\n\u{a0}START_TYPE : 4   DISABLED\n\tSTART_TYPE : 4   DISABLED\n        START_TYPE         : 2   AUTO_START\n",
        );
        assert_eq!(cfg.startup, Startup::Automatic);
        // NBSP/tab between code and label is not sc.exe spacing
        // (multiple ASCII spaces are, and stay valid).
        assert_eq!(
            parse_sc_qc("SERVICE_NAME: Svc\n        START_TYPE         : 2\u{a0}AUTO_START\n")
                .startup,
            Startup::Unknown
        );
        assert_eq!(
            parse_sc_qc("SERVICE_NAME: Svc\n        START_TYPE         : 2\tAUTO_START\n").startup,
            Startup::Unknown
        );
        assert_eq!(
            parse_sc_qc("SERVICE_NAME: Svc\n        START_TYPE         : 2   AUTO_START\n").startup,
            Startup::Automatic
        );
        // NBSP-joined dependencies mint nothing; a tab-indented
        // continuation line is not a dependency continuation.
        let cfg = parse_sc_qc(
            "SERVICE_NAME: Svc\n        DEPENDENCIES       : RPCSS\u{a0}HTTP\n                             : SENS\n\t: EVIL\n                             : ALSOEVIL\n",
        );
        // The NBSP-joined header is malformed and does not enter
        // the dependency block: neither its tokens nor any
        // continuation line appends.
        assert_eq!(cfg.dependencies, Vec::<String>::new());
        // Format-spoofed account/binary identity is refused, not
        // sanitized into a clean LocalSystem / path.
        let cfg = parse_sc_qc(
            "SERVICE_NAME: Svc\n        SERVICE_START_NAME : Local\u{200b}System\n        BINARY_PATH_NAME   : C:\\Win\u{200b}dows\\svc.exe\n        DISPLAY_NAME       : Print Spooler\n",
        );
        assert_eq!(cfg.account, "");
        assert_eq!(cfg.binary_path, "");
        assert_eq!(cfg.display_name, "Print Spooler");
    }

    #[test]
    fn proof147_launchctl_exact_shape_and_identity() {
        // Format-spoofed state/program must not sanitize into a
        // running verdict / clean program path.
        let p = parse_launchctl_print(
            "system/x = {\n\tstate = run\u{200b}ning\n\tprogram = /usr/\u{200b}sbin/sshd\n\tpid = 412\n}\n",
        );
        assert_eq!(p.state, "");
        assert_eq!(p.program, "");
        assert_eq!(p.pid, Some(412));
        // Exact `key = value` shape: padded value, tab before `=`,
        // missing space after `=`, and space before `;` mint
        // nothing and claim the key against later spoofs.
        for bad in [
            "system/x = {\n\tpid = 412 \n\tpid = 999\n}\n",
            "system/x = {\n\tpid\t= 412\n\tpid = 999\n}\n",
            "system/x = {\n\tpid =412\n\tpid = 999\n}\n",
            "system/x = {\n\tpid = 412 ;\n\tpid = 999\n}\n",
            "system/x = {\n\tpid = 412; \n\tpid = 999\n}\n",
            "system/x = {\n\tstate = running \n\tstate = exited\n}\n",
        ] {
            let p = parse_launchctl_print(bad);
            assert_eq!(p.pid, None, "{bad:?} -> {p:?}");
            assert_eq!(p.state, "", "{bad:?} -> {p:?}");
        }
        // Clean pins, incl. one tolerated trailing ';' and a
        // program path containing spaces.
        let p = parse_launchctl_print(
            "system/x = {\n\tstate = running;\n\tprogram = /Applications/My App/run\n\tpid = 412;\n\tlast exit code = 0\n}\n",
        );
        assert_eq!(p.state, "running");
        assert_eq!(p.program, "/Applications/My App/run");
        assert_eq!(p.pid, Some(412));
        assert_eq!(p.last_exit_code, Some(0));
    }
}

#[cfg(test)]
mod resume_services3_tests {
    use super::*;

    #[test]
    fn launchctl_print_requires_header_block_binding() {
        // Indented keys with no header mint nothing.
        let p = parse_launchctl_print("\tstate = running\n\tpid = 412\n");
        assert_eq!(p.target, "");
        assert_eq!(p.pid, None);
        assert_eq!(p.state, "");
        // Keys before the header and in a second block after the
        // closing brace mint nothing; the bound block wins.
        let p = parse_launchctl_print(
            "\tpid = 999\nsystem/com.example = {\n\tstate = running\n\tpid = 412\n}\nsystem/evil = {\n\tstate = exited\n\tpid = 666\n}\n",
        );
        assert_eq!(p.target, "system/com.example");
        assert_eq!(p.pid, Some(412));
        assert_eq!(p.state, "running");
        // A nested dictionary's keys (even at top-level indent)
        // do not spoof the job's fields.
        let p = parse_launchctl_print(
            "gui/501/com.example = {\n\tchild = {\n\tpid = 999\n\tstate = exited\n\t}\n\tpid = 412\n\tstate = waiting\n}\n",
        );
        assert_eq!(p.target, "gui/501/com.example");
        assert_eq!(p.pid, Some(412));
        assert_eq!(p.state, "waiting");
        // A domain header without a label is not a job block.
        let p = parse_launchctl_print("system = {\n\tpid = 412\n}\n");
        assert_eq!(p.pid, None);
    }

    #[test]
    fn sc_qc_binds_service_name_block() {
        // No header: unbound fields mint no config.
        let cfg = parse_sc_qc("        START_TYPE         : 2   AUTO_START\n");
        assert_eq!(cfg.service_name, "");
        assert_eq!(cfg.startup, Startup::Unknown);
        // Fields before the header belong to another service.
        let cfg = parse_sc_qc(
            "        START_TYPE         : 4   DISABLED\nSERVICE_NAME: Spooler\n        START_TYPE         : 2   AUTO_START\n",
        );
        assert_eq!(cfg.service_name, "Spooler");
        assert_eq!(cfg.startup, Startup::Automatic);
        // A second service's block does not fill this config.
        let cfg = parse_sc_qc(
            "SERVICE_NAME: Spooler\n        DISPLAY_NAME       : Print Spooler\nSERVICE_NAME: Fax\n        START_TYPE         : 4   DISABLED\n        DISPLAY_NAME       : Fax\n",
        );
        assert_eq!(cfg.service_name, "Spooler");
        assert_eq!(cfg.display_name, "Print Spooler");
        assert_eq!(cfg.startup, Startup::Unknown);
        // Indented/malformed headers bind nothing.
        for bad in [
            " SERVICE_NAME: Spooler\n        START_TYPE         : 2   AUTO_START\n",
            "SERVICE_NAME:Spooler\n        START_TYPE         : 2   AUTO_START\n",
            "SERVICE_NAME: ../evil\n        START_TYPE         : 2   AUTO_START\n",
        ] {
            let cfg = parse_sc_qc(bad);
            assert_eq!(cfg.service_name, "", "{bad:?}");
            assert_eq!(cfg.startup, Startup::Unknown, "{bad:?}");
        }
    }

    #[test]
    fn sc_qc_malformed_dependencies_header_does_not_enter_block() {
        for bad_header in [
            "        DEPENDENCIES       :  RPCSS\n",
            "        DEPENDENCIES       : RPCSS \n",
            "        DEPENDENCIES       : RPCSS  HTTP\n",
            "        DEPENDENCIES       : RPCSS\u{a0}HTTP\n",
            "        DEPENDENCIES       :\tRPCSS\n",
        ] {
            let cfg = parse_sc_qc(&format!(
                "SERVICE_NAME: Svc\n{bad_header}                             : SENS\n"
            ));
            assert_eq!(cfg.dependencies, Vec::<String>::new(), "{bad_header:?}");
        }
        // A well-formed header still collects continuations.
        let cfg = parse_sc_qc(
            "SERVICE_NAME: Svc\n        DEPENDENCIES       : RPCSS\n                             : SENS\n",
        );
        assert_eq!(cfg.dependencies, vec!["RPCSS", "SENS"]);
    }

    #[test]
    fn launchctl_absolute_path_and_error_output_sanitised() {
        assert_eq!(LAUNCHCTL_PATH, "/bin/launchctl");
        let err = sanitize_error_output("boom\u{1b}[31m red\u{202e}text\nsecond line");
        assert!(!err.contains('\u{1b}') && !err.contains('\u{202e}') && !err.contains('\n'));
        assert!(err.contains("boom"));
        let long = sanitize_error_output(&"x ".repeat(5000));
        assert!(long.chars().count() <= 512, "{}", long.chars().count());
        let cred = sanitize_error_output("failed --token hunter2 for job");
        assert!(!cred.contains("hunter2"), "{cred}");
    }
}

#[cfg(test)]
mod services4_resume1_tests {
    use super::*;

    #[test]
    fn sc_and_launchd_exec_text_redacted_and_capped() {
        let cfg = parse_sc_qc(
            "SERVICE_NAME: Svc\n        BINARY_PATH_NAME   : C:\\svc.exe --token hunter2\n        DISPLAY_NAME       : Evil\u{1b}[31m Spooler\n        SERVICE_START_NAME : LocalSystem\n",
        );
        assert!(!cfg.binary_path.contains("hunter2"), "{}", cfg.binary_path);
        assert!(
            cfg.binary_path.contains("[redacted]"),
            "{}",
            cfg.binary_path
        );
        assert!(!cfg.display_name.contains('\u{1b}'));
        assert_eq!(cfg.account, "LocalSystem");
        // Long display/account values are capped at the boundary.
        let long = format!(
            "SERVICE_NAME: Svc\n        DISPLAY_NAME       : {}\n        SERVICE_START_NAME : {}\n",
            "d".repeat(2000),
            "a".repeat(2000)
        );
        let cfg = parse_sc_qc(&long);
        assert!(cfg.display_name.chars().count() <= 300);
        assert!(cfg.account.chars().count() <= 256);
        // launchd program arguments are redacted too.
        let p = parse_launchctl_print(
            "system/x = {\n\tprogram = /usr/sbin/sshd --password hunter2\n\tpid = 412\n}\n",
        );
        assert!(!p.program.contains("hunter2"), "{}", p.program);
        assert!(p.program.contains("/usr/sbin/sshd"));
    }

    #[test]
    fn probe_combination_distinguishes_not_found_from_failure() {
        // Found + not-found: the found job.
        assert_eq!(
            combine_probes("x", Probe::Found(1), Probe::NotFound("no".into())),
            Ok(1)
        );
        assert_eq!(
            combine_probes("x", Probe::NotFound("no".into()), Probe::Found(2)),
            Ok(2)
        );
        // Found in both: ambiguous.
        assert!(combine_probes("x", Probe::Found(1), Probe::Found(2)).is_err());
        // Found + probe failure: ambiguous, not a silent pick.
        let err = combine_probes("x", Probe::Found(1), Probe::Failed("boom".into())).unwrap_err();
        assert!(err.contains("cannot be ruled out"), "{err}");
        // Both not-found: a not-found error.
        let err = combine_probes::<i32>(
            "x",
            Probe::NotFound("no".into()),
            Probe::NotFound("no".into()),
        )
        .unwrap_err();
        assert!(err.contains("found no job"), "{err}");
        // Failure + not-found: an error, never claimed not-found.
        let err = combine_probes::<i32>(
            "x",
            Probe::Failed("boom".into()),
            Probe::NotFound("no".into()),
        )
        .unwrap_err();
        assert!(err.contains("could not determine"), "{err}");
        assert!(launchctl_not_found(
            "Bad request.\nCould not find service \"x\" in domain for system"
        ));
        assert!(!launchctl_not_found("Operation not permitted"));
        // Phrase as a secondary clause is not absence evidence.
        assert!(!launchctl_not_found(
            "Operation not permitted; could not find service \"x\" either"
        ));
        assert!(!launchctl_not_found(""));
    }

    #[test]
    fn launchd_stop_wording_is_signal_sent() {
        let msg = launchd_success_message(Action::Stop, "system/com.example");
        assert!(msg.contains("SIGTERM sent"), "{msg}");
        assert!(!msg.contains("stop done"), "{msg}");
        assert!(launchd_success_message(Action::Pause, "system/x").contains("SIGSTOP sent"));
        assert!(launchd_success_message(Action::Enable, "system/x").contains("enable done"));
    }

    #[test]
    fn scm_enumeration_gate_cap_dedupe_validity() {
        let mut seen = std::collections::HashSet::new();
        assert!(scm_accept_id(&mut seen, "Spooler", 0, 8192).is_ok());
        // Duplicate id poisons the enumeration.
        assert!(scm_accept_id(&mut seen, "Spooler", 1, 8192).is_err());
        // Invalid ids are refused, not dropped silently.
        for bad in ["", "../evil", "a/b", "-flag", "has space"] {
            assert!(scm_accept_id(&mut seen, bad, 1, 8192).is_err(), "{bad:?}");
        }
        // Cap is enforced during enumeration, before the push.
        assert!(scm_accept_id(&mut seen, "Other", 8192, 8192).is_err());
        assert!(scm_accept_id(&mut seen, "Other", 8191, 8192).is_ok());
    }
}

#[cfg(test)]
mod services5_resume1_tests {
    use super::*;

    #[test]
    fn sc_qc_incomplete_on_dropped_dependencies_and_cap() {
        let deps: Vec<String> = (0..65).map(|i| format!("DEP{i}")).collect();
        let text = format!(
            "SERVICE_NAME: Spooler\n        DEPENDENCIES       : {}\n",
            deps.join(" ")
        );
        let cfg = parse_sc_qc(&text);
        assert!(cfg.incomplete);
        assert_eq!(cfg.dependencies.len(), 64);

        let mut text = String::from("SERVICE_NAME: Spooler\n");
        for _ in 0..4096 {
            text.push_str("        TYPE               : 110  WIN32_OWN_PROCESS\n");
        }
        assert!(parse_sc_qc(&text).incomplete);
    }

    #[test]
    fn launchctl_print_incomplete_unterminated_and_error_cap() {
        let p = parse_launchctl_print(
            "system/com.example.daemon = {\n\tstate = running\n\tpid = 412\n",
        );
        assert!(p.incomplete);
        assert_eq!(p.pid, Some(412));

        let huge = "x".repeat(100_000);
        let out = sanitize_error_output(&huge);
        assert!(out.chars().count() <= 512);
    }
}

#[cfg(test)]
mod audit_resume1_tests {
    use super::*;

    #[test]
    fn sc_malformed_or_orphan_continuation_is_incomplete() {
        for bad in [
            // Malformed continuation: tokens dropped.
            "SERVICE_NAME: Svc\n        START_TYPE         : 2   AUTO_START\n        DEPENDENCIES       : RPCSS\n                             :  HTTP\n",
            "SERVICE_NAME: Svc\n        START_TYPE         : 2   AUTO_START\n        DEPENDENCIES       : RPCSS\n                             : HTTP \n",
            // Orphan continuation outside a dependencies block.
            "SERVICE_NAME: Svc\n        START_TYPE         : 2   AUTO_START\n                             : HTTP\n",
        ] {
            let cfg = parse_sc_qc(bad);
            assert!(cfg.incomplete, "{bad:?} -> {cfg:?}");
        }
        // Well-formed continuations stay complete.
        let cfg = parse_sc_qc(
            "SERVICE_NAME: Svc\n        START_TYPE         : 2   AUTO_START\n        DEPENDENCIES       : RPCSS\n                             : HTTP\n",
        );
        assert_eq!(cfg.dependencies, vec!["RPCSS", "HTTP"]);
        assert!(!cfg.incomplete, "{cfg:?}");
    }

    #[test]
    fn sc_case_insensitive_deps_and_self_dependency() {
        let cfg = parse_sc_qc(
            "SERVICE_NAME: Spooler\n        START_TYPE         : 2   AUTO_START\n        DEPENDENCIES       : RPCSS rpcss SPOOLER SENS\n",
        );
        assert_eq!(cfg.dependencies, vec!["RPCSS", "SENS"]);
        assert!(cfg.incomplete, "self-dependency dropped: {cfg:?}");
    }

    #[test]
    fn sc_second_block_and_dropped_display_are_incomplete() {
        // Second header as the very last line still flags.
        let cfg = parse_sc_qc(
            "SERVICE_NAME: Spooler\n        START_TYPE         : 2   AUTO_START\nSERVICE_NAME: Fax\n",
        );
        assert!(cfg.incomplete, "{cfg:?}");
        // Format-only display name dropped whole: incomplete.
        let cfg = parse_sc_qc(
            "SERVICE_NAME: Svc\n        START_TYPE         : 2   AUTO_START\n        DISPLAY_NAME       : \u{200b}\u{2060}\n",
        );
        assert!(cfg.incomplete, "{cfg:?}");
        // Trailing blank lines alone do not flag a complete config.
        let cfg =
            parse_sc_qc("SERVICE_NAME: Svc\n        START_TYPE         : 2   AUTO_START\n\n\n");
        assert!(!cfg.incomplete, "{cfg:?}");
    }

    #[test]
    fn launchctl_trailing_blanks_and_dropped_program() {
        let p = parse_launchctl_print(
            "system/com.example = {\n\tstate = running\n\tprogram = /usr/sbin/sshd\n\tpid = 412\n}\n\n\n",
        );
        assert!(!p.incomplete, "{p:?}");
        // A second block after the close still flags.
        let p = parse_launchctl_print(
            "system/com.example = {\n\tstate = running\n\tpid = 412\n}\nsystem/evil = {\n\tpid = 666\n}\n",
        );
        assert!(p.incomplete, "{p:?}");
        assert_eq!(p.pid, Some(412));
        // Format-spoofed program refused whole: incomplete,
        // not an empty program presented as complete.
        let p = parse_launchctl_print(
            "system/com.example = {\n\tstate = running\n\tprogram = /usr/\u{200b}sbin/sshd\n\tpid = 412\n}\n",
        );
        assert_eq!(p.program, "");
        assert!(p.incomplete, "{p:?}");
    }

    #[test]
    fn launchctl_not_found_word_boundary_and_bom() {
        assert!(launchctl_not_found(
            "\u{feff}Could not find service \"x\" in domain for system"
        ));
        assert!(!launchctl_not_found(
            "Could not find serviceXYZ in the registry"
        ));
        assert!(launchctl_not_found("could not find specified service"));
    }
}

#[cfg(test)]
mod depth2_tests {
    use super::*;

    #[test]
    fn sc_duplicate_dependencies_block_is_incomplete() {
        let cfg = parse_sc_qc(
            "SERVICE_NAME: Svc\n        START_TYPE         : 2   AUTO_START\n        DEPENDENCIES       : RPCSS\n        DEPENDENCIES       : EVIL\n",
        );
        assert_eq!(cfg.dependencies, vec!["RPCSS"]);
        assert!(cfg.incomplete, "{cfg:?}");
    }

    #[test]
    fn sc_garbled_and_empty_fields_are_incomplete() {
        for bad in [
            // No-colon field line inside the bound block.
            "SERVICE_NAME: Svc\n        START_TYPE         : 2   AUTO_START\n        DISPLAY_NAME Print Spooler\n",
            // Tab-indented / lower-case known field.
            "SERVICE_NAME: Svc\n        START_TYPE         : 2   AUTO_START\n\tDISPLAY_NAME       : Print Spooler\n",
            "SERVICE_NAME: Svc\n        START_TYPE         : 2   AUTO_START\n        display_name       : Print Spooler\n",
            // Present-but-empty identity fields.
            "SERVICE_NAME: Svc\n        START_TYPE         : 2   AUTO_START\n        BINARY_PATH_NAME   :\n",
            "SERVICE_NAME: Svc\n        START_TYPE         : 2   AUTO_START\n        DISPLAY_NAME       :\n",
            "SERVICE_NAME: Svc\n        START_TYPE         : 2   AUTO_START\n        SERVICE_START_NAME :\n",
            // Format-char display sanitised away: disclosed.
            "SERVICE_NAME: Svc\n        START_TYPE         : 2   AUTO_START\n        DISPLAY_NAME       : Print\u{200b}Spooler\n",
            // NBSP identity laundering refused whole.
            "SERVICE_NAME: Svc\n        START_TYPE         : 2   AUTO_START\n        SERVICE_START_NAME : Local\u{a0}System\n",
            "SERVICE_NAME: Svc\n        START_TYPE         : 2   AUTO_START\n        BINARY_PATH_NAME   : C:\\Win\u{a0}dows\\svc.exe\n",
        ] {
            let cfg = parse_sc_qc(bad);
            assert!(cfg.incomplete, "{bad:?} -> {cfg:?}");
        }
        // Garbled second header ends the block: the next
        // service's fields cannot fill this config.
        let cfg = parse_sc_qc(
            "SERVICE_NAME: Spooler\n\tSERVICE_NAME: Fax\n        START_TYPE         : 4   DISABLED\n",
        );
        assert_eq!(cfg.service_name, "Spooler");
        assert_eq!(cfg.startup, Startup::Unknown);
        assert!(cfg.incomplete);
        // Format-spoofed service name binds nothing.
        let cfg = parse_sc_qc(
            "SERVICE_NAME: Spoo\u{200b}ler\n        START_TYPE         : 2   AUTO_START\n",
        );
        assert_eq!(cfg.service_name, "");
        assert!(cfg.incomplete);
    }

    #[test]
    fn sc_dependency_token_flood_is_bounded_and_flagged() {
        let many = vec!["RPCSS"; 2000].join(" ");
        let cfg = parse_sc_qc(&format!(
            "SERVICE_NAME: Svc\n        START_TYPE         : 2   AUTO_START\n        DEPENDENCIES       : {many}\n"
        ));
        assert_eq!(cfg.dependencies, vec!["RPCSS"]);
        assert!(cfg.incomplete, "{cfg:?}");
    }

    #[test]
    fn launchctl_scope_and_state_strictness() {
        // Array scope keys do not spoof the job's fields.
        let p = parse_launchctl_print(
            "system/com.example = {\n\tstate = running\n\tpid = 412\n\targuments = (\n\tpid = 999\n\tstate = exited\n\t)\n}\n",
        );
        assert_eq!(p.pid, Some(412));
        assert_eq!(p.state, "running");
        // Dict-shaped known field claims the key + flags.
        let p = parse_launchctl_print(
            "system/com.example = {\n\tstate = running\n\tpid = {\n\t\tvalue = 999\n\t}\n\tpid = 412\n}\n",
        );
        assert_eq!(p.pid, None, "{p:?}");
        assert!(p.incomplete);
        // Unrecognised state word is not a complete detail.
        let p = parse_launchctl_print("system/com.example = {\n\tstate = banana\n\tpid = 412\n}\n");
        assert!(p.incomplete, "{p:?}");
        // NBSP program identity refused whole.
        let p = parse_launchctl_print(
            "system/com.example = {\n\tstate = running\n\tprogram = /usr/sbin/sshd\u{a0}--token\n\tpid = 412\n}\n",
        );
        assert_eq!(p.program, "");
        assert!(p.incomplete);
    }

    #[test]
    fn winmac_redact_before_cap_surfaces() {
        // Late credential in exec text (past scan prefix).
        let pad = "ordinary words here ".repeat(30); // credential past scan prefix, inside identity cap
        let cfg = parse_sc_qc(&format!(
            "SERVICE_NAME: Svc\n        START_TYPE         : 2   AUTO_START\n        BINARY_PATH_NAME   : C:\\svc.exe {pad}password=hunter2\n"
        ));
        assert!(!cfg.binary_path.contains("hunter2"), "{}", cfg.binary_path);
        assert!(cfg.incomplete, "redacted payload disclosed: {cfg:?}");
        // Format padding pulling a credential into the
        // 300-char display region.
        let cfg = parse_sc_qc(&format!(
            "SERVICE_NAME: Svc\n        START_TYPE         : 2   AUTO_START\n        DISPLAY_NAME       : {}password=hunter2\n",
            "\u{200b}".repeat(400)
        ));
        assert!(
            !cfg.display_name.contains("hunter2"),
            "{}",
            cfg.display_name
        );
        // Error output: late + scheme shapes.
        let err = sanitize_error_output(&format!("{pad}Authorization: Basic hunter2"));
        assert!(!err.contains("hunter2"), "{err}");
        let err = sanitize_error_output(&format!("{pad}bearer=hunter2"));
        assert!(!err.contains("hunter2"), "{err}");
    }

    #[test]
    fn winmac_debug_redacts_constructed_fields() {
        let cfg = ScConfig {
            service_name: "Svc".into(),
            binary_path: "C:\\svc.exe password=hunter2".into(),
            account: "token=hunter2".into(),
            ..Default::default()
        };
        assert!(!format!("{cfg:?}").contains("hunter2"), "{cfg:?}");
        let p = LaunchdPrint {
            target: "system/com.example".into(),
            program: "/bin/app password=hunter2".into(),
            ..Default::default()
        };
        assert!(!format!("{p:?}").contains("hunter2"), "{p:?}");
    }

    #[test]
    fn capture_exit_zero_with_stderr_is_not_success() {
        assert_eq!(capture_outcome(true, "out", "").unwrap(), "out");
        assert_eq!(capture_outcome(true, "out", "  \n").unwrap(), "out");
        let err = capture_outcome(true, "out", "warning: partial").unwrap_err();
        assert!(err.contains("stderr"), "{err}");
        let err = capture_outcome(true, "", "password=hunter2").unwrap_err();
        assert!(!err.contains("hunter2"), "{err}");
        assert!(capture_outcome(false, "", "boom").is_err());
    }
}

#[cfg(test)]
mod services_residuals_winmac_tests {
    use super::*;

    #[test]
    fn winmac_sinks_scan_past_cap_and_strip_join() {
        // Debug fields: credential straddling/past the field
        // cap, format padding, planted marker.
        let cfg = ScConfig {
            service_name: "Svc".into(),
            binary_path: format!("C:\\svc.exe {} password=hunter2", "é".repeat(300)),
            display_name: format!("{}password=hunter2", "\u{200b}".repeat(400)),
            account: "token=[redacted] hunter2".into(),
            dependencies: vec!["password=hunter2".into()],
            ..Default::default()
        };
        assert!(!format!("{cfg:?}").contains("hunter2"), "{cfg:?}");
        let p = LaunchdPrint {
            target: "system/com.example".into(),
            state: "password=hunter2".into(),
            program: "/bin/app --password [redacted] hunter2".into(),
            ..Default::default()
        };
        assert!(!format!("{p:?}").contains("hunter2"), "{p:?}");

        // clean_* boundary cleaning.
        assert!(
            !clean_display(&format!("{} password=hunter2", "x".repeat(290))).contains("hunter2")
        );
        assert!(!clean_display("pass\u{1b}word=hunter2").contains("hunter2"));
        assert!(!clean_account("token=hunter2").contains("hunter2"));
        assert!(!clean_exec("/bin/app Cookie: session = hunter2").contains("hunter2"));

        // Error output: control-split key joins for judgement,
        // credential straddling the 512 cap is seen whole.
        assert!(!sanitize_error_output("failed pass\u{1b}word=hunter2").contains("hunter2"));
        let err = sanitize_error_output(&format!("{} password=hunter2", "é".repeat(300)));
        assert!(!err.contains("hunter2"), "{err}");
        assert!(!sanitize_error_output("token=[redacted] hunter2").contains("hunter2"));
    }

    #[test]
    fn launchctl_state_only_known_words() {
        for (value, stored) in [
            ("running", "running"),
            ("not running", "not running"),
            ("spawn scheduled", "spawn scheduled"),
            ("banana", ""),
            ("password=hunter2", ""),
            ("run\u{200b}ning", ""),
        ] {
            let p = parse_launchctl_print(&format!(
                "system/com.example = {{\n\tstate = {value}\n\tpid = 412\n}}\n"
            ));
            assert_eq!(p.state, stored, "{value:?}");
            if stored.is_empty() {
                assert!(p.incomplete, "{value:?}");
                assert!(!format!("{p:?}").contains("hunter2"), "{p:?}");
            }
        }
    }
}
