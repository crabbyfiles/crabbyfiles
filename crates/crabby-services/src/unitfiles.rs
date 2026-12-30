//! Offline systemd unit-file enumeration: when `systemctl` cannot
//! talk to a running systemd (container, rescue shell, offline root),
//! services are still discoverable from the unit files on disk.
//! State is honestly `Unknown` from files alone; the only runtime
//! evidence used is a unique `/proc` cmdline match against the
//! unit's `ExecStart` binary, labelled `proc-match` so nobody
//! mistakes it for systemd-reported state.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use crate::bundle::{redact_display_capped, sanitize_text};
use crate::{Backend, Service, ServiceDetail, ServiceState, Startup};

pub(crate) const MAX_UNIT_FILE_BYTES: u64 = 256 * 1024;
const MAX_UNITS: usize = 4096;
const MAX_DEPS: usize = 256;

#[derive(Clone, Default, PartialEq, Eq)]
pub struct UnitFile {
    pub id: String,
    pub path: String,
    pub description: String,
    pub exec_start: String,
    pub user: String,
    pub service_type: String,
    pub restart: String,
    /// [Install] WantedBy= targets (`.wants` enablement owners).
    pub wanted_by: Vec<String>,
    /// [Install] RequiredBy= targets (`.requires` enablement
    /// owners), kept apart from `wanted_by`: a `.wants` link
    /// under a RequiredBy-only owner (or vice versa) is not
    /// the enablement the unit declares.
    pub required_by: Vec<String>,
    pub requires: Vec<String>,
    /// [Unit] Requisite= / BindsTo=, kept apart from `requires`:
    /// an empty assignment resets only its own directive in
    /// systemd, so one shared slot let `BindsTo=` wipe a base
    /// unit's `Requires=` (and vice versa) across drop-ins.
    pub requisite: Vec<String>,
    pub binds_to: Vec<String>,
    pub wants: Vec<String>,
    pub after: Vec<String>,
    pub before: Vec<String>,
    pub conflicts: Vec<String>,
    pub masked: bool,
    pub has_install: bool,
    pub enabled_link: bool,
    /// [Socket] ListenStream/ListenDatagram/ListenSequentialPacket
    /// values, prefixed with their directive (`stream:/run/x.sock`).
    pub socket_listen: Vec<String>,
    pub socket_accept: Option<bool>,
    /// Unit a socket/timer/path triggers (`Service=`/`Unit=`), or
    /// the same-stem `.service` systemd would use by default.
    pub triggered_unit: String,
    pub timer_on_calendar: Vec<String>,
    /// Monotonic timer directives: (directive, timespan text).
    pub timer_monotonic: Vec<(String, String)>,
    pub timer_persistent: bool,
    /// [Path] triggers: (directive, path).
    pub path_triggers: Vec<(String, String)>,
    pub also: Vec<String>,
    /// [Install] Alias= names this unit can be enabled as.
    pub aliases: Vec<String>,
    /// Parse/enumeration was incomplete: a cap dropped entries,
    /// a drop-in was unreadable, the text was oversized, or a
    /// directive value was refused. Consumers (graph, proc
    /// evidence) must not present this unit as fully known.
    pub incomplete: bool,
    /// Custom argv[0] from `ExecStart=@/path/binary argv0 …`;
    /// empty when argv[0] is the binary path itself.
    pub exec_argv0: String,
    /// Every ExecStart binary (oneshot units may have several);
    /// proc-evidence ownership counts all of them, not just the
    /// last one kept in `exec_start` for display.
    pub exec_binaries: Vec<String>,
}

/// Debug is a display boundary too: free-form fields are pub and
/// parser-stored listen/calendar/path values can carry a
/// credential shape, so they are redacted (and capped) here
/// rather than printed verbatim into logs/panics.
impl std::fmt::Debug for UnitFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        fn red(v: &str) -> String {
            redact_display_capped(v, 256, false)
        }
        fn red_list(v: &[String]) -> Vec<String> {
            v.iter().take(64).map(|x| red(x)).collect()
        }
        fn red_pairs(v: &[(String, String)]) -> Vec<(String, String)> {
            v.iter().take(64).map(|(k, x)| (red(k), red(x))).collect()
        }
        f.debug_struct("UnitFile")
            .field("id", &red(&self.id))
            .field("path", &red(&self.path))
            .field("description", &red(&self.description))
            .field(
                "exec_start",
                &redact_display_capped(&self.exec_start, 256, true),
            )
            .field("user", &red(&self.user))
            .field("service_type", &red(&self.service_type))
            .field("restart", &red(&self.restart))
            .field("wanted_by", &red_list(&self.wanted_by))
            .field("required_by", &red_list(&self.required_by))
            .field("requires", &red_list(&self.requires))
            .field("requisite", &red_list(&self.requisite))
            .field("binds_to", &red_list(&self.binds_to))
            .field("wants", &red_list(&self.wants))
            .field("after", &red_list(&self.after))
            .field("before", &red_list(&self.before))
            .field("conflicts", &red_list(&self.conflicts))
            .field("masked", &self.masked)
            .field("has_install", &self.has_install)
            .field("enabled_link", &self.enabled_link)
            .field("socket_listen", &red_list(&self.socket_listen))
            .field("socket_accept", &self.socket_accept)
            .field(
                "triggered_unit",
                &if crate::units::parse_unit_name(&self.triggered_unit)
                    .is_ok_and(|n| n.kind == crate::units::UnitKind::Service && !n.is_template)
                {
                    red(&self.triggered_unit)
                } else if self.triggered_unit.is_empty() {
                    String::new()
                } else {
                    "[redacted]".to_string()
                },
            )
            .field("timer_on_calendar", &red_list(&self.timer_on_calendar))
            .field("timer_monotonic", &red_pairs(&self.timer_monotonic))
            .field("timer_persistent", &self.timer_persistent)
            .field("path_triggers", &red_pairs(&self.path_triggers))
            .field("also", &red_list(&self.also))
            .field("aliases", &red_list(&self.aliases))
            .field("incomplete", &self.incomplete)
            .field("exec_argv0", &red(&self.exec_argv0))
            .field("exec_binaries", &red_list(&self.exec_binaries))
            .finish()
    }
}

impl UnitFile {
    pub fn kind(&self) -> crate::units::UnitKind {
        crate::units::parse_unit_name(&self.id)
            .map(|n| n.kind)
            .unwrap_or(crate::units::UnitKind::Unknown)
    }
    /// Human summary of what activates this unit, for socket/timer/
    /// path units; empty for plain services.
    pub fn activation_summary(&self) -> String {
        use crate::units::UnitKind;
        // Display boundary: fields are pub and parser values for
        // listen/calendar/path directives are free-form enough to
        // carry `token=…`; never join them verbatim into a summary.
        // Cap the joins first so a hand-built unit with a huge
        // list cannot make the summary allocate without bound.
        // A hand-built triggered_unit is not a proven unit name:
        // only a validated .service id may be spliced into the
        // summary (a bare secret there has no key for the
        // redactor to judge).
        let triggered = if crate::units::parse_unit_name(&self.triggered_unit)
            .is_ok_and(|n| n.kind == crate::units::UnitKind::Service && !n.is_template)
        {
            self.triggered_unit.as_str()
        } else {
            ""
        };
        let summary = match self.kind() {
            UnitKind::Socket => format!(
                "listens on {} -> {}",
                if self.socket_listen.is_empty() {
                    "nothing configured".to_string()
                } else {
                    self.socket_listen
                        .iter()
                        .take(64)
                        .map(|v| redact_display_capped(v, 256, false))
                        .collect::<Vec<_>>()
                        .join(", ")
                },
                triggered
            ),
            UnitKind::Timer => {
                let mut when: Vec<String> = self
                    .timer_on_calendar
                    .iter()
                    .take(64)
                    .map(|c| redact_display_capped(&format!("OnCalendar={c}"), 256, false))
                    .collect();
                when.extend(
                    self.timer_monotonic
                        .iter()
                        .take(64)
                        .map(|(k, v)| redact_display_capped(&format!("{k}={v}"), 256, false)),
                );
                format!(
                    "{} -> {}{}",
                    if when.is_empty() {
                        "no schedule configured".to_string()
                    } else {
                        when.join(", ")
                    },
                    triggered,
                    if self.timer_persistent {
                        " (persistent)"
                    } else {
                        ""
                    }
                )
            }
            UnitKind::Path => format!(
                "watches {} -> {}",
                if self.path_triggers.is_empty() {
                    "nothing configured".to_string()
                } else {
                    self.path_triggers
                        .iter()
                        .take(64)
                        .map(|(k, v)| redact_display_capped(&format!("{k}={v}"), 256, false))
                        .collect::<Vec<_>>()
                        .join(", ")
                },
                triggered
            ),
            _ => String::new(),
        };
        if summary.is_empty() {
            summary
        } else {
            redact_display_capped(&summary, 512, false)
        }
    }
    pub fn startup(&self) -> Startup {
        if self.masked {
            Startup::Masked
        } else if self.enabled_link {
            Startup::Enabled
        } else if self.has_install
            && (!self.wanted_by.is_empty()
                || !self.required_by.is_empty()
                || !self.also.is_empty()
                || !self.aliases.is_empty())
        {
            // An [Install] section with no WantedBy/RequiredBy/Also/Alias
            // (or one reset to empty) cannot be enabled: static,
            // not disabled.
            Startup::Disabled
        } else {
            Startup::Static
        }
    }
    pub fn to_service(&self) -> Service {
        // Display boundary, as in activation_summary: a
        // hand-built UnitFile must not smuggle a spoofed id or a
        // credential-bearing description into a service row.
        let id = if crate::validate_service_id(&self.id).is_ok() {
            self.id.as_str()
        } else {
            ""
        };
        let mut s = Service::new(id, Backend::Systemd);
        s.description = redact_display_capped(&self.description, 300, true);
        s.state = if self.masked {
            ServiceState::Stopped
        } else {
            ServiceState::Unknown
        };
        s.startup = self.startup();
        s.load_state = if self.masked { "masked" } else { "unit-file" }.into();
        s.active_state = "unknown".into();
        s.sub_state = "offline".into();
        s
    }
    pub fn to_detail(&self) -> ServiceDetail {
        fn deps(list: &[String]) -> Vec<String> {
            let mut out: Vec<String> = Vec::new();
            for dep in list.iter().take(1024) {
                if out.len() >= MAX_DEPS {
                    break;
                }
                if dep.contains('.')
                    && crate::validate_service_id(dep).is_ok()
                    && !out.contains(dep)
                {
                    out.push(dep.clone());
                }
            }
            out
        }
        let path_ok = self.path.len() <= 4096
            && self.path.chars().count() <= 1024
            && !self
                .path
                .chars()
                .any(|c| c.is_control() || crate::bundle::is_format_char(c));
        ServiceDetail {
            id: if crate::validate_service_id(&self.id).is_ok() {
                self.id.clone()
            } else {
                String::new()
            },
            description: redact_display_capped(&self.description, 300, true),
            load_state: if self.masked { "masked" } else { "unit-file" }.into(),
            active_state: "unknown".into(),
            sub_state: "offline".into(),
            unit_file_state: self.startup().label().to_ascii_lowercase(),
            exec_start: redact_display_capped(&self.exec_start, 512, true),
            fragment_path: if path_ok {
                redact_display_capped(&self.path, 1024, false)
            } else {
                String::new()
            },
            user: clean_user(&self.user).unwrap_or_default(),
            requires: deps(&self.requires),
            requisite: deps(&self.requisite),
            binds_to: deps(&self.binds_to),
            wants: deps(&self.wants),
            after: deps(&self.after),
            before: deps(&self.before),
            conflicts: deps(&self.conflicts),
            ..Default::default()
        }
    }
}

/// `(names, incomplete)`: incomplete when the cap dropped a
/// valid name or a token was not a plausible unit id at all —
/// either way the parsed list is not the unit's whole list.
fn split_list(v: &str) -> (Vec<String>, bool) {
    // Dependency names must be plausible unit ids: `..`, `.`, `@`,
    // `:` alone passed the old character filter and entered the
    // graph as phantom dependencies. De-duplicated as well.
    let mut seen: HashSet<&str> = HashSet::new();
    let mut out: Vec<String> = Vec::new();
    let mut incomplete = false;
    // ASCII space/tab are systemd's separators; an NBSP-joined
    // token is one invalid name and mints no dependencies.
    for s in v.split([' ', '\t']) {
        if s.is_empty() {
            continue;
        }
        if !s.contains('.') || crate::validate_service_id(s).is_err() {
            incomplete = true;
            continue;
        }
        if !seen.insert(s) {
            continue;
        }
        if out.len() >= MAX_DEPS {
            incomplete = true;
            break;
        }
        out.push(s.to_string());
    }
    (out, incomplete)
}

/// Shared glued-compound judgement for the short credential
/// keys: a segment ending in sid/pass/code/pw/jwt/sig/mfa/cert
/// (`mysid`, `dbpass`, `appcode`, `mypw`, `mySid`) is a
/// credential key even though the foundation has no suffix
/// rule for these and `secret_word`'s short-key rule only
/// matches segment prefixes. Percent-encoded key letters are
/// decoded first (`mys%69d` judges as `mysid`). Every surface
/// that can carry a key -- assignment, query, fragment, path,
/// flag, spaced, separator, tail-hold, planted-marker
/// neighbour, contains-secret -- judges through this one
/// rule, so a glued key cannot leak through the surface that
/// forgot it. Exact short keys are `secret_word`'s job; a
/// segment equal to the suffix is not glued.
/// Percent-decode `rounds` times (bounded): double-encoded
/// separators / key letters (`%252F`, `mys%2569d`) judge as
/// their decoded form, matching the single-encoded shapes.
pub fn decode_percent_rounds(s: &str, rounds: usize) -> String {
    let mut cur = s.to_string();
    for _ in 0..rounds {
        if !cur.contains('%') {
            break;
        }
        let mut out = String::with_capacity(cur.len());
        let mut chars = cur.chars().peekable();
        while let Some(c) = chars.next() {
            if c == '%' {
                let h: String = chars.by_ref().take(2).collect();
                if h.len() == 2 && h.bytes().all(|b| b.is_ascii_hexdigit()) {
                    if let Ok(n) = u8::from_str_radix(&h, 16) {
                        out.push(n as char);
                        continue;
                    }
                }
                out.push('%');
                out.push_str(&h);
            } else {
                out.push(c);
            }
        }
        if out == cur {
            break;
        }
        cur = out;
    }
    cur
}

pub fn glued_secret_key(k: &str) -> bool {
    let norm = decode_percent_rounds(k, 2);
    norm.trim_start_matches('-')
        .to_ascii_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|seg| {
            ["sid", "pass", "code", "pw", "jwt", "sig", "mfa", "cert"]
                .iter()
                .any(|w| seg.len() > w.len() && seg.ends_with(w))
        })
}

/// Exact credential keys judged on slash / backslash /
/// percent separators (`api/hunter2`, `mysid%3Ahunter2`),
/// where the foundation has no key grammar. One list for
/// the redactor and `contains_secret`, so the confirm /
/// persist gates cannot wave through what display redacts.
/// Fail-closed cost, flagged for a chief call: ordinary
/// paths (`api/v1`, `auth/login`, `user/profile`) redact
/// their following segment too.
pub const SLASH_SECRET_KEYS: &[&str] = &[
    "password",
    "passwd",
    "passphrase",
    "passcode",
    "token",
    "secret",
    "credential",
    "auth",
    "cookie",
    "session",
    "api",
    "api-key",
    "x-api-key",
    "key",
    "pin",
    "otp",
    "psk",
    "private",
    "nonce",
    "opaque",
    "bearer",
    "digest",
    "signature",
    "cert",
    "jwt",
    "pwd",
    "user",
    "sid",
    "csrf",
    "xsrf",
    "code",
    "pass",
    "pw",
    "sig",
    "mfa",
    "refresh",
    "connect.sid",
    "pincode",
    "totp",
    "phpsessid",
    "jsessionid",
    "backupcode",
];

/// Slash / backslash / percent-separator key judgement:
/// glued compounds plus exact credential keys. The last
/// key-shaped segment decides, so a planted-marker prefix
/// (`sid%3A`, `theme/`) judges by its key segment. Exact
/// match only -- a path segment like `password-reset` or
/// `code-review` is prose, not a key, and must not eat the
/// following segment. Percent-encoded key letters and
/// separators judge decoded, double-encoded included.
pub fn slash_secret_key(k: &str) -> bool {
    if glued_secret_key(k) {
        return true;
    }
    let dec = decode_percent_rounds(k, 2).to_ascii_lowercase();
    let seg = dec
        .trim_start_matches('-')
        .split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')))
        .rfind(|s| !s.is_empty())
        .unwrap_or("");
    SLASH_SECRET_KEYS.contains(&seg)
}

/// Redact credential-looking ExecStart arguments before display.
/// The direct sink routes through the unified bundle pipeline
/// (sanitize-wide, auth supplement, guarded shared redactor,
/// redact-before-cap, retained-region verify) so no caller can
/// bypass the supplement or the verify repair by reaching for
/// this entry point instead of the display pipeline.
#[cfg(test)]
pub(crate) fn redact_exec(exec: &str) -> String {
    redact_exec_capped(exec, 512)
}

pub(crate) fn redact_exec_capped(exec: &str, cap: usize) -> String {
    redact_display_capped(exec, cap, true)
}

/// Guarded shared-redactor stage of the bundle pipeline:
/// consumer placeholder guards around the `crabby-redact`
/// foundation (which harvested this crate's exec semantics).
/// Callers must apply the auth supplement first; the bundle
/// pipeline is the only production caller, and every other
/// sink goes through [`redact_exec_capped`] above.
pub(crate) fn redact_exec_capped_guarded(exec: &str, cap: usize) -> String {
    // Bound the scan input: the output is capped at `cap`,
    // so scan a window `cap + 8192` chars (the display
    // pipeline's scan-extra margin) rather than unbounded
    // hand-built input. Probe callers pass a cap scaled to
    // the input length, so their whole-text scan is intact.
    let scan_limit = cap.saturating_add(8192);
    let exec = match exec.char_indices().nth(scan_limit) {
        Some((idx, _)) => &exec[..idx],
        None => exec,
    };
    // Hold benign trailing prose after a credential token so
    // the foundation does not consume it as list continuation.
    if !exec.contains("[redacted]") {
        let toks: Vec<&str> = exec.split_whitespace().collect();
        if toks.len() > 2 {
            let mut split = None;
            for i in 1..toks.len() {
                let prev = toks[i - 1].to_ascii_lowercase();
                if prev.contains('=')
                    && !prev.contains('"')
                    && !prev.ends_with('\\')
                    && prev
                        .rsplit('=')
                        .next()
                        .unwrap_or("")
                        .chars()
                        .any(|c| !c.is_ascii_alphabetic())
                    && [
                        "password", "token", "secret", "bearer", "auth", "key", "cookie", "session",
                    ]
                    .iter()
                    .any(|w| prev.contains(w))
                {
                    split = Some(i);
                    break;
                }
                if matches!(prev.as_str(), "bearer" | "basic") && i + 1 < toks.len() {
                    split = Some(i + 1);
                    break;
                }
            }
            if let Some(i) = split {
                let tail = &toks[i..];
                // Decision: alphabetic prose tail held only
                // when no tail word is credential-shaped.
                // Judge the tail as pairs and refuse any
                // secret-word tail token: singly, `password`
                // and `hunter` (or `csrf` and `hunter`) each
                // look benign, together they are key + value
                // and holding them verbatim leaks the value.
                let tail_secret = tail.iter().any(|t| glued_secret_key(t))
                    || tail.iter().any(|t| {
                        matches!(
                            t.trim_matches(|c| matches!(c, '.' | ','))
                                .to_ascii_lowercase()
                                .as_str(),
                            "password"
                                | "passwd"
                                | "passphrase"
                                | "passcode"
                                | "token"
                                | "secret"
                                | "credential"
                                | "auth"
                                | "cookie"
                                | "session"
                                | "api"
                                | "key"
                                | "pin"
                                | "otp"
                                | "psk"
                                | "private"
                                | "nonce"
                                | "opaque"
                                | "bearer"
                                | "digest"
                                | "signature"
                                | "cert"
                                | "jwt"
                                | "pwd"
                                | "sid"
                                | "csrf"
                                | "xsrf"
                                | "code"
                                | "pass"
                                | "pw"
                                | "sig"
                                | "mfa"
                                | "refresh"
                                | "pincode"
                                | "totp"
                                | "phpsessid"
                                | "jsessionid"
                                | "backupcode"
                        )
                    })
                    || tail.windows(2).any(|pair| {
                        crabby_redact::contains_secret(&format!("{} {}", pair[0], pair[1]))
                    });
                if !tail_secret
                    && tail.iter().all(|t| {
                        t.chars()
                            .all(|c| c.is_ascii_alphabetic() || matches!(c, '.' | ','))
                            && !crabby_redact::contains_secret(t)
                    })
                {
                    let head = toks[..i].join(" ");
                    let out = redact_exec_capped_guarded(&head, cap);
                    return format!("{} {}", out.trim_end(), tail.join(" "))
                        .chars()
                        .take(cap)
                        .collect();
                }
            }
        }
    }
    // Consumer guards around the foundation: benign exec
    // tokens (paths, unit names, innocent assignments, URLs
    // without userinfo) are placeholder-protected so the
    // foundation's opaque-token grammar does not eat them;
    // URL userinfo keeps its host; `-vp value` and homoglyph
    // keys the foundation does not fold are normalised first.
    let mut protected: Vec<String> = Vec::new();
    // Placeholder base proven absent from the input, with a
    // unique suffix per token: no 26-token collision and a
    // literal placeholder-shaped token in the input is never
    // rewritten by the restore pass.
    let mut ph_base = "zxq".to_string();
    while exec.contains(&format!("example{ph_base}")) {
        ph_base.push('x');
    }
    let protect = |tok: &str, protected: &mut Vec<String>| -> String {
        // Letters-only suffix: a digit makes the placeholder
        // itself credential-shaped to the foundation.
        let mut n = protected.len();
        let mut suffix = String::new();
        loop {
            suffix.push((b'a' + (n % 26) as u8) as char);
            n /= 26;
            if n == 0 {
                break;
            }
        }
        let ph = format!("example{ph_base}{suffix}");
        protected.push(tok.to_string());
        ph
    };
    let secret_word = |k: &str| {
        let norm = decode_percent_rounds(k, 2);
        let k: String = norm
            .chars()
            .map(|c| match c {
                '\u{ff21}'..='\u{ff3a}' => char::from_u32(c as u32 - 0xff21 + 0x61).unwrap_or(c),
                '\u{ff41}'..='\u{ff5a}' => char::from_u32(c as u32 - 0xff41 + 0x61).unwrap_or(c),
                '\u{0430}' | '\u{03b1}' => 'a',
                '\u{0435}' | '\u{03b5}' => 'e',
                '\u{043e}' | '\u{03bf}' => 'o',
                '\u{0440}' => 'p',
                '\u{0441}' => 'c',
                '\u{0445}' => 'x',
                '\u{0456}' | '\u{03b9}' => 'i',
                '\u{043a}' => 'k',
                '\u{043c}' => 'm',
                '\u{043d}' => 'h',
                '\u{0442}' => 't',
                '\u{0443}' => 'y',
                '\u{0455}' => 's',
                '\u{03b6}' => 'z',
                c => c.to_ascii_lowercase(),
            })
            .collect();
        let k = k.as_str();
        if matches!(
            k.trim_start_matches('-'),
            "monkey" | "hotkey" | "donkey" | "turkey"
        ) {
            return false;
        }
        [
            "password",
            "passwd",
            "passphrase",
            "passcode",
            "token",
            "secret",
            "credential",
            "auth",
            "cookie",
            "session",
            "api",
            "key",
            "pin",
            "otp",
            "psk",
            "private",
            "nonce",
            "opaque",
            "bearer",
            "digest",
            "signature",
            "cert",
            "jwt",
            "pwd",
            "user",
            "sid",
            "csrf",
            "xsrf",
            "code",
            "pass",
            "pw",
            "sig",
            "mfa",
            "refresh",
            "connect.sid",
            "pincode",
            "totp",
            "phpsessid",
            "jsessionid",
            "backupcode",
        ]
        .iter()
        .any(|w| {
            if w.len() <= 4 {
                // Short keys match a segment, not a substring
                // (`sig` in `shipping` is not a signature).
                k.split(|c: char| !c.is_ascii_alphanumeric())
                    .any(|seg| seg.starts_with(w))
                    || k.trim_start_matches('-') == *w
            } else {
                k.contains(w)
            }
        })
    };
    let benign = |tok: &str| -> bool {
        let core = tok.trim_matches(|c: char| {
            matches!(
                c,
                '"' | '\'' | ',' | ';' | '(' | ')' | '[' | ']' | '{' | '}'
            )
        });
        if core.is_empty() {
            return false;
        }
        if core.starts_with("-p") && !core.starts_with("--") && core.len() > 2 {
            return false;
        }
        if [
            "ghp_",
            "gho_",
            "github_pat_",
            "sk-",
            "akia",
            "eyj",
            "xoxb-",
            "xoxp-",
        ]
        .iter()
        .any(|p| core.to_ascii_lowercase().contains(p))
        {
            return false;
        }
        // Nested assignment / query: secret word anywhere past
        // the first separator means not benign.
        if let Some(pos) = core.find(['=', ':', '?', '&']) {
            if secret_word(&core[pos..]) {
                return false;
            }
        }
        // Slash / backslash key + value segment pair anywhere
        // in a fragment (`mysid/hunter2`, `api\\hunter2`).
        let slash_pair_secret = |frag: &str| {
            let segs: Vec<&str> = frag
                .split(['/', '\\', '?', '#', '&', ';', ',', '|'])
                .collect();
            segs.iter().enumerate().any(|(idx, seg)| {
                slash_secret_key(seg)
                    && segs[idx + 1..]
                        .iter()
                        .find(|next| !next.is_empty())
                        .is_some_and(|next| next.chars().any(|c| c.is_ascii_alphanumeric()))
            })
        };
        // A benign first assignment must not shield a slash
        // credential behind a joiner (`theme=dark,mysid/
        // hunter2`, also `&` / `|`): the assignment branch
        // below judged only the first key and placeholder-
        // protected the whole token verbatim.
        if core.contains(['=', ':', '?'])
            && core
                .split([';', ',', '|', '&'])
                .skip(1)
                .any(|part| slash_pair_secret(part))
        {
            return false;
        }
        // CSV formula shape (`=cmd`, `x;=cmd`) is not a
        // credential assignment.
        if core
            .trim_start_matches(|c: char| c.is_control() || crate::bundle::is_format_char(c))
            .split([';', ',', '|'])
            .all(|seg| {
                seg.is_empty()
                    || seg.chars().all(|c| c.is_ascii_alphanumeric())
                    || (seg.starts_with('=') && seg[1..].chars().all(|c| c.is_ascii_alphanumeric()))
            })
            && core.contains('=')
            && !core
                .split([';', ',', '|', '='])
                .any(|seg| secret_word(seg) || glued_secret_key(seg))
            && !crabby_redact::contains_secret(core)
        {
            return true;
        }
        // Judge credential grammar with the shared verdict,
        // not only the local key list: any assignment / URL /
        // flag-shaped token the foundation calls secret is
        // never placeholder-protected.
        // Colon shapes join the guard (`token:123456` must
        // not ride the host:port protection below), but a
        // URL scheme, a drive-letter path, a path colon, or
        // a genuine host:port with a non-secret host is not
        // a credential colon.
        let host_port_benign = core.rsplit_once(':').is_some_and(|(host, port)| {
            !port.is_empty()
                && port.chars().all(|c| c.is_ascii_digit())
                && !secret_word(host)
                && !glued_secret_key(host)
                && host
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '[' | ']'))
        });
        let colon_shape = core.split_once(':').is_some_and(|(k, v)| {
            !k.is_empty()
                && !k.contains(['/', '\\'])
                && !v.starts_with("//")
                && !v.starts_with('\\')
                && !host_port_benign
        });
        if core
            .split(['=', '?', '&', ':'])
            .next()
            .is_some_and(|k| k.chars().any(|c| c.is_ascii_alphanumeric()))
            && (core.contains(['=', '?', '&']) || colon_shape)
            && crabby_redact::contains_secret(core)
        {
            return false;
        }
        // Percent-encoded assignments, including a second one
        // behind a comma/semicolon separator, and the colon /
        // slash separator forms (`mysid%3Ahunter2`,
        // `mysid%2Fhunter2`): `%3D` was judged, `%3A` staged
        // verbatim to a foundation with no glued suffix rule.
        let core_lower = core.to_ascii_lowercase();
        if [
            "%3d", "%3a", "%2f", "%5c", "%252f", "%253a", "%253d", "%255c",
        ]
        .iter()
        .any(|sep| core_lower.contains(sep))
        {
            // Decode twice: double-encoded separators
            // (`mysid%252Fhunter2`) judge as slash forms.
            let dec = decode_percent_rounds(core, 2);
            // Judge the decoded form segment by segment:
            // assignment/colon keys inside a segment, and
            // slash-joined key + value segment pairs (the
            // decoded `%2F` form). Benign encoded neighbours
            // (`a%3Ab`, `theme%2Fdark`) judge clean.
            let segs: Vec<&str> = dec
                .split(['/', '\\', '?', '#', '&', ';', ',', '|'])
                .collect();
            for (idx, seg) in segs.iter().enumerate() {
                if let Some(pos) = seg.find(['=', ':']) {
                    let key = &seg[..pos];
                    if secret_word(key) || slash_secret_key(key) {
                        return false;
                    }
                }
                if slash_secret_key(seg)
                    && segs[idx + 1..]
                        .iter()
                        .find(|next| !next.is_empty())
                        .is_some_and(|next| next.chars().any(|c| c.is_ascii_alphanumeric()))
                {
                    return false;
                }
            }
            if crabby_redact::contains_secret(&dec) {
                return false;
            }
        }
        if core.contains("://") {
            // URL without userinfo is benign; with userinfo handled below.
            let after = core.split("://").nth(1).unwrap_or("");
            if after.split(['/', '\\']).next().unwrap_or("").contains('@')
                || core.to_ascii_lowercase().contains("user%3a")
            {
                return false;
            }
            // Assignment keys anywhere in the URL judged
            // against the full secret set: query, fragment
            // (`#mysid=...`) and path (`/mysid=...`) alike --
            // protecting the whole URL on query-only
            // judgement leaked the other two verbatim.
            for pair in core.split(['&', ';', '#', '?', '/', '\\']) {
                if let Some((k, _)) = pair.split_once('=') {
                    if secret_word(k) || glued_secret_key(k) {
                        return false;
                    }
                }
            }
            // Slash-joined key + value in the path/fragment
            // (`https://host/mysid/hunter2`): assignment-only
            // judgement placeholder-protected the whole URL
            // verbatim. Judge segment pairs past the
            // authority; benign paths (`/theme/dark`) survive.
            let rest = after
                .find(['/', '\\', '?', '#'])
                .map_or("", |pos| &after[pos..]);
            let segs: Vec<&str> = rest
                .split(['/', '\\', '?', '#', '&', ';', ',', '|'])
                .collect();
            for (idx, seg) in segs.iter().enumerate() {
                if slash_secret_key(seg)
                    && segs[idx + 1..]
                        .iter()
                        .find(|next| !next.is_empty())
                        .is_some_and(|next| next.chars().any(|c| c.is_ascii_alphanumeric()))
                {
                    return false;
                }
            }
            return true;
        }
        if matches!(
            core.to_ascii_lowercase().as_str(),
            "bearer" | "basic" | "digest"
        ) {
            return true;
        }
        if core.chars().all(|c| c.is_ascii_digit()) {
            return true;
        }
        if core.starts_with("--")
            && !core.contains('=')
            && !secret_word(core)
            && !glued_secret_key(core)
        {
            return true;
        }
        if core.starts_with("stream:") || core.starts_with("datagram:") {
            return true;
        }
        if let Some((host, port)) = core.rsplit_once(':') {
            if !port.is_empty()
                && port.chars().all(|c| c.is_ascii_digit())
                && !secret_word(host)
                && !glued_secret_key(host)
                && host
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '[' | ']'))
            {
                return true;
            }
        }
        if (core.contains('/') || core.contains('\\')) && !core.contains('@') && !core.contains('=')
        {
            return !secret_word(core) && !glued_secret_key(core) && !slash_pair_secret(core);
        }
        if let Some((k, _)) = core.split_once('=') {
            let k = k.trim_start_matches('-');
            // percent-decode key for judgement
            let dec = decode_percent_rounds(k, 2);
            return !dec.is_empty()
                && !secret_word(&dec)
                && !glued_secret_key(&dec)
                && !slash_pair_secret(core)
                && dec
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
        }
        {
            let lower = core.to_ascii_lowercase();
            if let Some(pos) = [
                "%3d", "%3a", "%2f", "%5c", "%252f", "%253a", "%253d", "%255c",
            ]
            .iter()
            .filter_map(|sep| lower.find(sep))
            .min()
            {
                let key = &core[..pos];
                let key = key
                    .rsplit(['?', '/', '\\', '#', '&', ';', ',', '|'])
                    .next()
                    .unwrap_or(key);
                if !secret_word(key) && !slash_secret_key(key) {
                    return true;
                }
            }
        }
        if core.ends_with(".service")
            || core.ends_with(".socket")
            || core.ends_with(".timer")
            || core.ends_with(".target")
            || core.ends_with(".path")
            || core.ends_with(".mount")
        {
            return core
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '@'));
        }
        false
    };
    // Tokenise keeping separators.
    let mut staged = String::with_capacity(exec.len());
    let mut rest = exec;
    let mut prev_token = String::new();
    let mut pending_flag: Option<String> = None;
    while !rest.is_empty() {
        let ws_len = rest.len() - rest.trim_start().len();
        if ws_len > 0 {
            staged.push_str(&rest[..ws_len]);
            rest = &rest[ws_len..];
            continue;
        }
        let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
        // -vp / -p style: next arg is the password.
        let tok = &rest[..end];
        rest = &rest[end..];
        if prev_token == "-p"
            || (prev_token.starts_with('-')
                && !prev_token.starts_with("--")
                && prev_token.len() > 1
                && prev_token.ends_with('p')
                && prev_token[1..].chars().all(|c| c.is_ascii_alphabetic()))
        {
            staged.push_str("[redacted]");
            prev_token = tok.to_string();
            continue;
        }
        // URL userinfo: keep scheme + host.
        if let Some(scheme_end) = tok.find("://") {
            let after = &tok[scheme_end + 3..];
            let authority = after.split('/').next().unwrap_or("");
            if authority.contains('@') {
                let host = authority.rsplit('@').next().unwrap_or("");
                let tail = &after[authority.len()..];
                let kept = format!("{}://[redacted]@{}{}", &tok[..scheme_end], host, tail);
                // tail may carry query secrets: only protect authority part
                let ph = protect(
                    &format!("{}://[redacted]@{}", &tok[..scheme_end], host),
                    &mut protected,
                );
                staged.push_str(&ph);
                staged.push_str(tail);
                let _ = kept;
                prev_token = tok.to_string();
                continue;
            }
        }
        if !tok.is_empty()
            && tok.chars().all(|c| matches!(c, '=' | ':' | '>'))
            && tok.contains(['=', ':'])
            && (secret_word(&prev_token) || glued_secret_key(&prev_token))
        {
            staged.push_str(tok);
            prev_token = format!("{prev_token}{tok}");
            continue;
        }
        // Planted marker behind an exact slash / percent /
        // backslash key (`sid/[redacted] hunter2`,
        // `api%3A[redacted] hunter2`): the marker is not
        // proof of redaction, so the follower is the value.
        let prev_planted_cred = prev_token.contains("[redacted]") && {
            let prefix = prev_token.split("[redacted]").next().unwrap_or("");
            let lower = prefix.to_ascii_lowercase();
            (prefix.contains(['=', ':', '/', '\\'])
                || ["%3a", "%2f", "%5c", "%252f", "%253a", "%255c"]
                    .iter()
                    .any(|sep| lower.contains(sep)))
                && (slash_secret_key(prefix) || secret_word(prefix))
        };
        if prev_planted_cred
            || (prev_token.starts_with('-')
                && (secret_word(&prev_token) || glued_secret_key(&prev_token))
                && !prev_token.contains('=')
                && !matches!(
                    prev_token.as_str(),
                    "--user" | "-u" | "--username" | "--proxy-user"
                ))
            || prev_token.to_ascii_lowercase().contains("header=")
            || prev_token.to_ascii_lowercase().contains("auth=")
            || prev_token.to_ascii_lowercase().ends_with("bearer")
            || (secret_word(&prev_token) && prev_token.ends_with('\\'))
            || matches!(
                prev_token.to_ascii_lowercase().as_str(),
                "bearer"
                    | "basic"
                    | "token"
                    | "password"
                    | "passwd"
                    | "passphrase"
                    | "secret"
                    | "sid"
                    | "csrf"
                    | "xsrf"
                    | "code"
                    | "pass"
                    | "pwd"
                    | "pin"
                    | "otp"
                    | "totp"
                    | "phpsessid"
                    | "jsessionid"
                    | "backupcode"
                    | "pw"
                    | "jwt"
                    | "sig"
                    | "mfa"
                    | "cert"
                    | "password:"
                    | "token:"
                    | "secret:"
            )
            || (glued_secret_key(&prev_token) && !prev_token.contains('='))
            || ((secret_word(&prev_token) || glued_secret_key(&prev_token))
                && (prev_token.ends_with(['=', ':']) || prev_token.ends_with("=>")))
        {
            staged.push_str("[redacted]");
        } else if benign(tok) {
            let ph = protect(tok, &mut protected);
            staged.push_str(&ph);
        } else {
            // homoglyph-fold key part for judgement
            let folded: String = tok
                .chars()
                .map(|c| match c {
                    '\u{03b6}' | '\u{0396}' => 'z',
                    '\u{0430}' | '\u{03b1}' => 'a',
                    '\u{0435}' | '\u{03b5}' => 'e',
                    '\u{043e}' | '\u{03bf}' => 'o',
                    '\u{0440}' => 'p',
                    '\u{0441}' => 'c',
                    '\u{0445}' => 'x',
                    '\u{0456}' | '\u{03b9}' => 'i',
                    '\u{043a}' => 'k',
                    '\u{043c}' => 'm',
                    '\u{043d}' => 'h',
                    '\u{0442}' => 't',
                    '\u{0443}' => 'y',
                    '\u{0455}' => 's',
                    c => c,
                })
                .collect();
            let folded = if folded.contains('@') {
                folded.replace("%3A", ":").replace("%3a", ":")
            } else {
                folded
            };
            let folded = if folded.to_ascii_lowercase().contains("header=") {
                let pos = folded.to_ascii_lowercase().find("header=").unwrap();
                format!("{}header=[redacted]", &folded[..pos])
            } else if folded.to_ascii_lowercase().starts_with("--user=") && folded.contains(':') {
                let (a, _) = folded.split_once(':').unwrap();
                format!("{a}:[redacted]")
            } else {
                folded
            };
            let folded =
                if folded.starts_with("-p") && folded.len() > 2 && !folded.starts_with("--") {
                    "-p[redacted]".to_string()
                } else {
                    folded
                };
            let folded = folded
                .replace("jwt=", "token=")
                .replace("pwd=", "password=")
                .replace("pw=", "password=")
                .replace("--header=", "--header ")
                .replace("header=", "header ");
            let folded = if folded.contains('?') && folded.contains('&') {
                folded
                    .split('&')
                    .map(|part| {
                        if let Some((k, _)) = part.split_once('=') {
                            let key = k.rsplit(['?', '/']).next().unwrap_or(k);
                            if secret_word(key) || glued_secret_key(key) {
                                format!("{k}=[redacted]")
                            } else {
                                part.to_string()
                            }
                        } else {
                            part.to_string()
                        }
                    })
                    .collect::<Vec<_>>()
                    .join("&")
            } else {
                folded
            };
            // Glued-compound assignment (`mysid=`, `dbpass=`,
            // `appcode=`, query/percent/colon forms) and the
            // slash / percent-separator forms (`mysid/hunter2`,
            // `mysid%3Ahunter2`, `mysid%2Fhunter2`, exact keys
            // included there): the foundation does not know
            // these keys, so repair the value here. Only the
            // glued segment is
            // placeholder-protected; surrounding segments
            // stay staged for the foundation to judge, so a
            // second credential in the same token cannot
            // ride through inside the protected segment.
            let glued_pieces = {
                let mut pieces = String::new();
                let mut plain_start = 0usize;
                let mut scan = 0usize;
                let mut any = false;
                // Single forward pass for the next separator:
                // re-searching all three patterns from `scan`
                // each iteration rescanned to end-of-token for
                // absent patterns (`x:` + `a=` x8000 was
                // O(N^2) in token length).
                let bytes = folded.as_bytes();
                while scan < folded.len() {
                    // (position, length, kind): literal
                    // `=`/`:`/`/`/`\`, percent separator kind
                    // `d`/`a`/`f`/`c` for `%3D`/`%3A`/`%2F`/
                    // `%5C`, and the double-encoded forms
                    // (`%252F` etc., length 5, same kinds).
                    let mut best: Option<(usize, usize, u8)> = None;
                    let mut i = scan;
                    while i < bytes.len() {
                        match bytes[i] {
                            b'=' | b':' | b'/' | b'\\' => {
                                best = Some((i, 1, bytes[i]));
                                break;
                            }
                            b'%' if i + 2 < bytes.len()
                                && ((bytes[i + 1] == b'3'
                                    && matches!(bytes[i + 2], b'd' | b'D' | b'a' | b'A'))
                                    || (bytes[i + 1] == b'2'
                                        && matches!(bytes[i + 2], b'f' | b'F'))
                                    || (bytes[i + 1] == b'5'
                                        && matches!(bytes[i + 2], b'c' | b'C'))) =>
                            {
                                best = Some((i, 3, bytes[i + 2].to_ascii_lowercase()));
                                break;
                            }
                            b'%' if i + 4 < bytes.len()
                                && bytes[i + 1] == b'2'
                                && bytes[i + 2] == b'5'
                                && ((bytes[i + 3] == b'2'
                                    && matches!(bytes[i + 4], b'f' | b'F'))
                                    || (bytes[i + 3] == b'3'
                                        && matches!(bytes[i + 4], b'd' | b'D' | b'a' | b'A'))
                                    || (bytes[i + 3] == b'5'
                                        && matches!(bytes[i + 4], b'c' | b'C'))) =>
                            {
                                best = Some((i, 5, bytes[i + 4].to_ascii_lowercase()));
                                break;
                            }
                            _ => i += 1,
                        }
                    }
                    let Some((sep_pos, sep_len, sep_kind)) = best else {
                        break;
                    };
                    // Bounded key window: judging the whole
                    // growing prefix per separator rescanned
                    // it (`a%3D` x4000 was O(N^2)); the key
                    // segment tail decides, and 160 bytes
                    // covers double-encoded exact keys and
                    // glued suffixes with room.
                    let mut window_start = sep_pos.saturating_sub(160).max(plain_start);
                    while window_start < sep_pos && !folded.is_char_boundary(window_start) {
                        window_start += 1;
                    }
                    let prefix = &folded[window_start..sep_pos];
                    let trimmed = prefix.trim_end_matches([';', ',', '|', '&']);
                    let key_seg = trimmed
                        .rsplit(|c: char| {
                            matches!(
                                c,
                                '?' | '&'
                                    | '#'
                                    | ';'
                                    | ','
                                    | '|'
                                    | '/'
                                    | '\\'
                                    | '('
                                    | ')'
                                    | '['
                                    | ']'
                                    | '{'
                                    | '}'
                                    | '"'
                                    | '\''
                                    | '='
                                    | ':'
                            )
                        })
                        .next()
                        .unwrap_or(trimmed);
                    // Literal `=`/`:`: glued only, the foundation
                    // knows exact keys there. Slash / percent
                    // separators: exact keys too, nothing else
                    // judges them.
                    let key_secret = if matches!(sep_kind, b'=' | b':') {
                        glued_secret_key(key_seg)
                    } else {
                        slash_secret_key(key_seg)
                    };
                    if !key_secret {
                        scan = sep_pos + sep_len;
                        continue;
                    }
                    let seg_start = trimmed
                        .rfind(['&', ';', ',', '|', '#', '?', '/', '\\'])
                        .map_or(plain_start, |p| window_start + p + 1);
                    pieces.push_str(&folded[plain_start..seg_start]);
                    let after = &folded[sep_pos + sep_len..];
                    let value_len = if let Some(quote) =
                        after.chars().next().filter(|c| matches!(c, '"' | '\''))
                    {
                        after[1..].find(quote).map_or(after.len(), |end| end + 2)
                    } else {
                        after
                            .find(|c: char| {
                                matches!(c, ',' | ';' | '&' | '|' | ')' | ']' | '}' | '"' | '\'')
                                    || (matches!(sep_kind, b':' | b'a')
                                        && matches!(c, '@' | '/' | '\\' | '?' | '#'))
                                    || (matches!(sep_kind, b'/' | b'\\' | b'f' | b'c')
                                        && matches!(c, '/' | '\\' | '?' | '#'))
                            })
                            .unwrap_or(after.len())
                    };
                    // Empty segments behind the separator
                    // (`mysid//hunter2`, `mysid%2F%2Fhunter2`)
                    // must not strand the value past the repair.
                    let mut value_len = value_len;
                    if value_len == 0
                        && matches!(sep_kind, b'/' | b'\\' | b'f' | b'c' | b':' | b'a')
                    {
                        let mut total = 0usize;
                        let mut r = after;
                        loop {
                            if let Some(stripped) = r.strip_prefix(['/', '\\']) {
                                total += 1;
                                r = stripped;
                            } else if r.len() >= 3
                                && r.as_bytes()[0] == b'%'
                                && ((r.as_bytes()[1] == b'2'
                                    && matches!(r.as_bytes()[2], b'f' | b'F'))
                                    || (r.as_bytes()[1] == b'5'
                                        && matches!(r.as_bytes()[2], b'c' | b'C')))
                            {
                                total += 3;
                                r = &r[3..];
                            } else if r.len() >= 5
                                && r.as_bytes()[0] == b'%'
                                && r.as_bytes()[1] == b'2'
                                && r.as_bytes()[2] == b'5'
                                && ((r.as_bytes()[3] == b'2'
                                    && matches!(r.as_bytes()[4], b'f' | b'F'))
                                    || (r.as_bytes()[3] == b'5'
                                        && matches!(r.as_bytes()[4], b'c' | b'C')))
                            {
                                total += 5;
                                r = &r[5..];
                            } else {
                                break;
                            }
                        }
                        value_len = total
                            + r.find(|c: char| {
                                matches!(
                                    c,
                                    ',' | ';'
                                        | '&'
                                        | '|'
                                        | ')'
                                        | ']'
                                        | '}'
                                        | '"'
                                        | '\''
                                        | '/'
                                        | '\\'
                                        | '?'
                                        | '#'
                                        | '@'
                                )
                            })
                            .unwrap_or(r.len());
                    }
                    let repaired_seg =
                        format!("{}[redacted]", &folded[seg_start..sep_pos + sep_len]);
                    pieces.push_str(&protect(&repaired_seg, &mut protected));
                    any = true;
                    plain_start = sep_pos + sep_len + value_len;
                    scan = plain_start;
                }
                if any {
                    pieces.push_str(&folded[plain_start..]);
                    Some(pieces)
                } else {
                    None
                }
            };
            if let Some(pieces) = glued_pieces {
                staged.push_str(&pieces);
            } else if folded.contains('=')
                && folded
                    .split_once('=')
                    .is_some_and(|(k, _)| k.chars().any(|c| !c.is_ascii()))
            {
                // Hostile/non-ASCII assignment key: fail closed.
                let pos = folded.find('=').unwrap();
                let ph = protect(&format!("{}=[redacted]", &folded[..pos]), &mut protected);
                staged.push_str(&ph);
            } else if folded.to_ascii_lowercase().contains("=password=")
                || folded.to_ascii_lowercase().contains("=token=")
                || folded.to_ascii_lowercase().contains("=secret=")
            {
                let pos = folded.rfind('=').unwrap();
                let ph = protect(&format!("{}=[redacted]", &folded[..pos]), &mut protected);
                staged.push_str(&ph);
            } else if folded.contains('?') && folded.contains("[redacted]") {
                let ph = protect(&folded, &mut protected);
                staged.push_str(&ph);
            } else if matches!(prev_token.as_str(), "--user" | "-u") && folded.contains(':') {
                let (a, _) = folded.split_once(':').unwrap();
                let ph = protect(&format!("{a}:[redacted]"), &mut protected);
                staged.push_str(&ph);
            } else {
                staged.push_str(&folded);
            }
        }
        prev_token = tok.to_string();
    }
    if let Some(flag) = pending_flag.take() {
        staged.push_str(&flag);
    }
    let redacted = crabby_redact::Redactor::with_extra_keys(&[
        // Extra keys under 4 chars are dropped by the
        // foundation; short keys rely on its built-ins
        // plus local secret_word judgement.
        "nonce",
        "opaque",
        "pincode",
        "totp",
        "private",
        "jwt",
        "csrf",
        "xsrf",
        "code",
        "pass",
        "refresh",
        "phpsessid",
        "backupcode",
    ])
    .redact(&staged);
    // Restore placeholders in one pass over the output:
    // replacing per protected token rescanned the whole
    // output each time (O(protected x output)). The suffix
    // is the little-endian base-26 index encoding from
    // `protect`; only a canonical encoding of an in-range
    // index is restored, longest first so a placeholder
    // glued to following letters still resolves, and the
    // suffix examined is bounded by the widest encoding.
    let encode_suffix = |mut n: usize| {
        let mut suffix = String::new();
        loop {
            suffix.push((b'a' + (n % 26) as u8) as char);
            n /= 26;
            if n == 0 {
                break;
            }
        }
        suffix
    };
    let mut out = String::with_capacity(redacted.len());
    if protected.is_empty() {
        out = redacted;
    } else {
        let needle = format!("example{ph_base}");
        let max_suffix = encode_suffix(protected.len() - 1).len();
        let mut rest = redacted.as_str();
        while let Some(pos) = rest.find(&needle) {
            out.push_str(&rest[..pos]);
            let after = &rest[pos + needle.len()..];
            let suffix_len = after
                .bytes()
                .take(max_suffix)
                .take_while(|b| b.is_ascii_lowercase())
                .count();
            let mut matched = None;
            for len in (1..=suffix_len).rev() {
                let cand = &after[..len];
                let mut idx = 0usize;
                let mut place = 1usize;
                for b in cand.bytes() {
                    idx += (b - b'a') as usize * place;
                    place *= 26;
                }
                if idx < protected.len() && encode_suffix(idx) == cand {
                    matched = Some((len, idx));
                    break;
                }
            }
            match matched {
                Some((len, idx)) => {
                    out.push_str(&protected[idx]);
                    rest = &after[len..];
                }
                None => {
                    out.push_str(&needle);
                    rest = after;
                }
            }
        }
        out.push_str(rest);
    }
    let mut out = out
        .replace("[redacted]]", "[redacted]")
        .replace("<redacted>", "[redacted]");
    // Restore benign flag values / scheme words the foundation
    // consumed as credential values.
    let orig: Vec<&str> = exec.split_whitespace().collect();
    for pair in orig.windows(2) {
        let (flag, val) = (pair[0], pair[1]);
        let innocent = ((flag.starts_with('-')
            && !secret_word(flag)
            && !glued_secret_key(flag)
            && !(flag.starts_with('-') && !flag.starts_with("--") && flag.ends_with('p')))
            || matches!(flag, "--user" | "-u" | "--username" | "--proxy-user"))
            && !crabby_redact::contains_secret(&format!("{flag}={val}"))
            && !crabby_redact::contains_secret(&format!("{flag} {val}"));
        if innocent
            && val
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            out = out.replace(&format!("{flag} [redacted]"), &format!("{flag} {val}"));
            if out.trim_end().ends_with("[redacted]") && orig.last() == Some(&val) {
                let pos = out.rfind("[redacted]").unwrap();
                out = format!("{}{flag} {val}", &out[..pos]);
            }
        }
    }
    if exec.contains("Bearer") {
        out = out.replace(
            "Authorization: [redacted]",
            "Authorization: Bearer [redacted]",
        );
    }
    out.chars().take(cap).collect()
}

fn strip_exec_prefixes(value: &str) -> Option<&str> {
    let bytes = value.as_bytes();
    let mut seen = [false; 5]; // - : + @ !
    let mut i = 0;
    while i < bytes.len() {
        let slot = match bytes[i] {
            b'-' => 0,
            b':' => 1,
            b'+' => 2,
            b'@' => 3,
            b'!' => 4,
            _ => break,
        };
        if seen[slot] {
            return None;
        }
        seen[slot] = true;
        i += 1;
        if slot == 4 && bytes.get(i) == Some(&b'!') {
            i += 1; // !! is one category, a third ! is refused above
        }
    }
    if seen[2] && seen[4] {
        return None;
    }
    Some(&value[i..])
}

/// Full systemd boolean set (parse_boolean): 1/yes/y/true/t/on and
/// 0/no/n/false/f/off, case-insensitive. Missing on/off/y/n/t/f
/// left the previous verdict standing for a real assignment.
fn systemd_bool(value: &str) -> Option<bool> {
    match value.to_ascii_lowercase().as_str() {
        "1" | "yes" | "y" | "true" | "t" | "on" => Some(true),
        "0" | "no" | "n" | "false" | "f" | "off" => Some(false),
        _ => None,
    }
}

/// Identity/config value judged whole: a format/control char,
/// non-ASCII whitespace (NBSP and friends are not systemd
/// separators), whitespace in a single-token field, or a value
/// over the cap refuses the value instead of sanitizing or
/// truncating it into a different clean identity — `Type=
/// oneshot\u{200b}` must not mint `oneshot`, and a 65-char
/// `User=` must not truncate into a 64-char user.
fn clean_identity(value: &str, cap: usize, allow_space: bool) -> Option<String> {
    if value.chars().count() > cap
        || value.chars().any(|c| {
            c.is_control()
                || crate::bundle::is_format_char(c)
                || (c.is_whitespace() && !(allow_space && c == ' '))
        })
    {
        return None;
    }
    Some(value.to_string())
}

/// `User=` judged whole: a plain user name or numeric uid.
/// Path/flag-shaped or punctuated values refuse (empty) rather
/// than being carried as a plausible identity.
fn clean_user(value: &str) -> Option<String> {
    let v = clean_identity(value, 64, false)?;
    if v.is_empty() {
        return Some(v);
    }
    let ok = v
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
        && v.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '$'))
        && !v.contains("..")
        // A purely numeric User= is a uid: past uid_t range (or
        // the 4294967295 invalid sentinel) systemd refuses it,
        // so it must not stand as a plausible identity.
        && (!v.bytes().all(|b| b.is_ascii_digit())
            || v.parse::<u64>().is_ok_and(|uid| uid < 4_294_967_295));
    ok.then_some(v)
}

/// Triggered unit (`Service=`/`Unit=`) normalised and validated:
/// a bare stem gains `.service` (systemd's suffix completion),
/// an explicit non-service kind, a bare template, or a
/// colon/backslash name refuses. Instances are fine.
fn normalize_triggered_unit(value: &str) -> Option<String> {
    if value.contains(':') || value.contains('\\') {
        return None;
    }
    const KINDS: [&str; 10] = [
        ".socket",
        ".timer",
        ".path",
        ".mount",
        ".automount",
        ".target",
        ".slice",
        ".scope",
        ".device",
        ".swap",
    ];
    if KINDS.iter().any(|k| value.ends_with(k)) {
        return None;
    }
    let candidate = if value.ends_with(".service") {
        value.to_string()
    } else if value.contains('.') {
        // `foo.bar` is an unknown dotted suffix, not a bare
        // stem: completing it minted `foo.bar.service`, a
        // different unit than the socket/timer triggers.
        // (Instance stems contain '@', never a bare dot.)
        return None;
    } else {
        format!("{value}.service")
    };
    let name = crate::units::parse_unit_name(&candidate).ok()?;
    if name.kind != crate::units::UnitKind::Service || name.is_template {
        return None;
    }
    Some(candidate)
}

/// Parse one `.service` unit file. Repeated list keys accumulate
/// (systemd semantics); an empty assignment resets the list;
/// `ExecStart=` empty resets, otherwise the last wins for display.
/// Continuation lines (`\` at EOL) and comments are handled.
fn new_unit_file(id: &str, path: &str) -> UnitFile {
    let id_ok = crate::validate_service_id(id).is_ok();
    let path_ok = path.chars().count() <= 1024
        && !path
            .chars()
            .any(|c| c.is_control() || crate::bundle::is_format_char(c));
    UnitFile {
        incomplete: !(id_ok && path_ok),
        // Identity judged whole: an over-long or format-spoofed
        // id/path refuses (empty) instead of truncating or
        // sanitizing into a different unit/file.
        id: if crate::validate_service_id(id).is_ok() {
            id.to_string()
        } else {
            String::new()
        },
        path: if path.chars().count() <= 1024
            && !path
                .chars()
                .any(|c| c.is_control() || crate::bundle::is_format_char(c))
        {
            path.to_string()
        } else {
            String::new()
        },
        ..Default::default()
    }
}

pub fn parse_unit_file(id: &str, path: &str, text: &str) -> UnitFile {
    let mut u = new_unit_file(id, path);
    // Oversized unit text is refused whole: parsing a truncated
    // prefix could keep an ExecStart whose later directives (or
    // reset) were cut off, and mark a refused unit Running.
    if text.len() as u64 > MAX_UNIT_FILE_BYTES {
        u.incomplete = true;
        return u;
    }
    let mut exec = ExecParseState::default();
    parse_unit_text_into(&mut u, text, &mut exec);
    finalize_unit_file(&mut u, &exec);
    u
}

/// ExecStart counting across a base unit and its drop-ins:
/// resets and the multiple-ExecStart rule carry over file
/// boundaries exactly as systemd merges them.
#[derive(Default)]
struct ExecParseState {
    count: usize,
    invalid: bool,
}

fn finalize_unit_file(u: &mut UnitFile, exec: &ExecParseState) {
    // Multiple ExecStart= is invalid unless Type=oneshot; systemd
    // refuses such a unit. Keeping the last one would let proc
    // evidence mark a refused unit Running off the wrong binary.
    if exec.invalid || (exec.count > 1 && u.service_type != "oneshot") {
        u.exec_start.clear();
        u.exec_argv0.clear();
        u.exec_binaries.clear();
        if exec.invalid {
            u.incomplete = true;
        }
    }
    if u.triggered_unit.is_empty() {
        if let Ok(name) = crate::units::parse_unit_name(&u.id.clone()) {
            // A template socket/timer/path triggers the matching
            // instance service, not one same-stem unit: minting
            // `foo@.service` presented a template as the target.
            if !name.is_template
                && matches!(
                    name.kind,
                    crate::units::UnitKind::Socket
                        | crate::units::UnitKind::Timer
                        | crate::units::UnitKind::Path
                )
            {
                u.triggered_unit = format!("{}.service", name.stem);
            }
        }
    }
}

/// Expand the unit-name specifiers this crate can model in an
/// ExecStart binary/argv0 token (`%i`/`%I`/`%p`/`%n`/`%N`/`%%`).
/// Runtime specifiers (`%u`, `%H`, …) return `None`: the binary
/// identity is unproven, never the literal `%u` path.
fn expand_unit_specifiers(token: &str, id: &str) -> Option<String> {
    if !token.contains('%') {
        return Some(token.to_string());
    }
    let name = crate::units::parse_unit_name(id).ok()?;
    let instance = name.instance.as_deref().unwrap_or("");
    let mut out = String::with_capacity(token.len().min(1024));
    let mut chars = token.chars();
    while let Some(c) = chars.next() {
        if c != '%' {
            out.push(c);
        } else {
            match chars.next()? {
                '%' => out.push('%'),
                'i' => out.push_str(instance),
                'I' => out.push_str(&crate::units::unescape_instance(instance)),
                'p' => out.push_str(name.template.as_deref().unwrap_or(&name.stem)),
                'n' => out.push_str(&name.id),
                'N' => out.push_str(&name.stem),
                _ => return None,
            }
        }
        if out.len() > 1024 {
            return None;
        }
    }
    Some(out)
}

fn parse_unit_text_into(u: &mut UnitFile, text: &str, exec: &mut ExecParseState) {
    if text.len() as u64 > MAX_UNIT_FILE_BYTES {
        u.incomplete = true;
        return;
    }
    // CRLF files: `\\\r\n` is a continuation too. Joining only
    // `\\\n` left the next line to be parsed as its own directive
    // (a continuation line naming ExecStart= would inject one).
    // A UTF-8 BOM is not part of the first section header.
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let joined = text.replace("\\\r\n", " ").replace("\\\n", " ");
    let mut section = String::new();
    for raw in joined.lines() {
        // ASCII trim only: Unicode trim would strip an NBSP
        // glued to a key/section and mint a directive systemd
        // never saw (`\u{a0}ExecStart=…`).
        let line = raw.trim_matches([' ', '\t', '\r']);
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') {
            let inner = line
                .strip_prefix('[')
                .and_then(|l| l.strip_suffix(']'))
                .filter(|inner| {
                    !inner.is_empty()
                        && inner
                            .chars()
                            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
                });
            match inner {
                Some(inner) => {
                    section = inner.to_string();
                    if section == "Install" {
                        u.has_install = true;
                    }
                }
                None => {
                    // Malformed section header: following
                    // directives must not be parsed under the
                    // previous section as if proven, and the
                    // merged definition is not fully known.
                    section.clear();
                    u.incomplete = true;
                }
            }
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            // A non-comment line with no `=` is invalid unit
            // grammar systemd logs and ignores; silently
            // skipping it presented the unit as fully known.
            u.incomplete = true;
            continue;
        };
        let (key, value) = (
            key.trim_matches([' ', '\t']),
            value.trim_matches([' ', '\t']),
        );
        if matches!(
            section.as_str(),
            "Unit" | "Service" | "Socket" | "Timer" | "Path" | "Install"
        ) && (key.is_empty() || !key.chars().all(|c| c.is_ascii_alphanumeric()))
        {
            // `Exec Start=`, `=value`, format-spoofed keys in a
            // modelled section: refused grammar, not a clean
            // unknown directive.
            u.incomplete = true;
            continue;
        }
        let list_slot = match (section.as_str(), key) {
            ("Unit", "Requires") => Some(&mut u.requires),
            ("Unit", "Requisite") => Some(&mut u.requisite),
            ("Unit", "BindsTo") => Some(&mut u.binds_to),
            ("Unit", "Wants") => Some(&mut u.wants),
            ("Unit", "After") => Some(&mut u.after),
            ("Unit", "Before") => Some(&mut u.before),
            ("Unit", "Conflicts") => Some(&mut u.conflicts),
            // RequiredBy is enablement like WantedBy (stronger)
            // but a different link kind (`.requires`): ignoring
            // it labelled an enableable unit Static, and merging
            // it into wanted_by let a `.wants` link under a
            // RequiredBy-only owner count as declared.
            ("Install", "WantedBy") => Some(&mut u.wanted_by),
            ("Install", "RequiredBy") => Some(&mut u.required_by),
            ("Install", "Also") => Some(&mut u.also),
            ("Install", "Alias") => Some(&mut u.aliases),
            _ => None,
        };
        if let Some(slot) = list_slot {
            if value.is_empty() {
                slot.clear();
            } else {
                let room = MAX_DEPS.saturating_sub(slot.len());
                let (names, incomplete) = split_list(value);
                if incomplete {
                    u.incomplete = true;
                }
                let names: Vec<String> = if key == "Alias" {
                    // An alias names this unit under the same
                    // kind and template-ness, and never itself:
                    // `Alias=foo.timer` on a service (or a bare
                    // template alias) is wrong-target identity
                    // that enablement/detail resolution must
                    // not follow.
                    let unit_name = crate::units::parse_unit_name(&u.id).ok();
                    names
                        .into_iter()
                        .filter(|alias| {
                            let ok = alias != &u.id
                                && unit_name.as_ref().is_some_and(|un| {
                                    crate::units::parse_unit_name(alias).is_ok_and(|an| {
                                        an.kind == un.kind && an.is_template == un.is_template
                                    })
                                });
                            if !ok {
                                u.incomplete = true;
                            }
                            ok
                        })
                        .collect()
                } else {
                    names
                };
                let fresh: Vec<String> = names.into_iter().filter(|d| !slot.contains(d)).collect();
                if fresh.len() > room {
                    u.incomplete = true;
                }
                slot.extend(fresh.into_iter().take(room));
            }
            continue;
        }
        match (section.as_str(), key) {
            // Descriptions routinely carry credentials
            // (`Description=token=…`); redact like ExecStart.
            ("Unit", "Description") => u.description = redact_display_capped(value, 300, true),
            ("Service", "ExecStart") => {
                if value.is_empty() {
                    exec.count = 0;
                    exec.invalid = false;
                    u.exec_start.clear();
                    u.exec_argv0.clear();
                    u.exec_binaries.clear();
                } else {
                    exec.count += 1;
                    // systemd prefix grammar: each of - : + @ once,
                    // ! or !! once, + and ! mutually exclusive.
                    // Stripping every prefix char minted a runnable
                    // binary for units systemd refuses (--, @@, !+).
                    match strip_exec_prefixes(value) {
                        Some(rest)
                            if !exec.invalid
                                && !value.chars().any(|c| {
                                    (c.is_control() && c != '\t')
                                        || crate::bundle::is_format_char(c)
                                        || (c.is_whitespace() && !matches!(c, ' ' | '\t'))
                                }) =>
                        {
                            let prefix = &value[..value.len() - rest.len()];
                            let mut tokens = rest.split([' ', '\t']).filter(|t| !t.is_empty());
                            let bin_raw = tokens.next();
                            // `@` prefix: argv[0] is the first
                            // argument, not the binary path, and
                            // systemd refuses `@` with no argv0.
                            let argv0_raw = if prefix.contains('@') {
                                tokens.next()
                            } else {
                                None
                            };
                            // Prefixes attach to the executable:
                            // `ExecStart=-`, `ExecStart=- /bin/app`
                            // and a relative binary are refused by
                            // systemd, not runnable units with an
                            // empty/relative identity.
                            let syntax_ok = !rest.starts_with([' ', '\t'])
                                && bin_raw.is_some_and(|b| {
                                    b.starts_with('/') && !matches!(basename(b), "" | "." | "..")
                                })
                                && (!prefix.contains('@')
                                    || argv0_raw.is_some_and(|a| !a.is_empty()));
                            if !syntax_ok {
                                exec.invalid = true;
                                u.exec_start.clear();
                                u.exec_argv0.clear();
                                u.exec_binaries.clear();
                            } else {
                                u.exec_start = redact_display_capped(rest, 512, true);
                                let bin = bin_raw
                                    .and_then(|b| expand_unit_specifiers(b, &u.id))
                                    .filter(|b| {
                                        b.starts_with('/')
                                            && b.chars().count() <= 512
                                            && !b.contains(['"', '\'', '\\'])
                                            && !b
                                                .split('/')
                                                .skip(1)
                                                .any(|c| matches!(c, "" | "." | ".."))
                                    });
                                match bin {
                                    Some(bin) => {
                                        if !u.exec_binaries.iter().any(|b| b == &bin) {
                                            if u.exec_binaries.len() >= 64 {
                                                u.incomplete = true;
                                                u.exec_binaries.clear();
                                            } else {
                                                u.exec_binaries.push(bin);
                                            }
                                        }
                                    }
                                    None => {
                                        // Quoting, a non-canonical
                                        // path, an over-long binary
                                        // or an unmodelled specifier:
                                        // display stands, identity
                                        // does not.
                                        u.incomplete = true;
                                        u.exec_binaries.clear();
                                    }
                                }
                                u.exec_argv0 = match argv0_raw {
                                    Some(a) => match expand_unit_specifiers(a, &u.id).filter(|a| {
                                        !a.is_empty()
                                            && a.chars().count() <= 512
                                            && !a.contains(['"', '\'', '\\'])
                                    }) {
                                        Some(a) => a,
                                        None => {
                                            u.incomplete = true;
                                            String::new()
                                        }
                                    },
                                    None => String::new(),
                                };
                                if exec.count > 1 {
                                    // Several commands: no single
                                    // argv[0] identity to match.
                                    u.exec_argv0.clear();
                                }
                            }
                        }
                        _ => {
                            exec.invalid = true;
                            u.exec_start.clear();
                            u.exec_argv0.clear();
                            u.exec_binaries.clear();
                        }
                    }
                }
            }
            ("Service", "User") => {
                if value.is_empty() {
                    u.user.clear();
                } else if let Some(user) = clean_user(value).filter(|v| !v.is_empty()) {
                    u.user = user;
                } else {
                    // Invalid assignment is ignored by systemd;
                    // it must not erase the previous value.
                    u.incomplete = true;
                }
            }
            ("Service", "Type") => {
                // Unknown Type= is refused by systemd; a
                // `Type=banana` unit must not stay
                // proc-evidence-eligible as if it were simple.
                const TYPES: [&str; 8] = [
                    "simple",
                    "exec",
                    "forking",
                    "oneshot",
                    "dbus",
                    "notify",
                    "notify-reload",
                    "idle",
                ];
                if value.is_empty() {
                    u.service_type.clear();
                } else if TYPES.contains(&value) {
                    u.service_type = value.to_string();
                } else {
                    u.incomplete = true;
                }
            }
            ("Service", "Restart") => {
                const RESTARTS: [&str; 7] = [
                    "no",
                    "on-success",
                    "on-failure",
                    "on-abnormal",
                    "on-watchdog",
                    "on-abort",
                    "always",
                ];
                if value.is_empty() {
                    u.restart.clear();
                } else if RESTARTS.contains(&value) {
                    u.restart = value.to_string();
                } else {
                    u.incomplete = true;
                }
            }
            ("Socket", "ListenStream")
            | ("Socket", "ListenDatagram")
            | ("Socket", "ListenSequentialPacket") => {
                if value.is_empty() {
                    // Empty resets only this directive's list:
                    // ListenStream= must not clear datagram listens.
                    let kind = key.trim_start_matches("Listen").to_ascii_lowercase();
                    u.socket_listen
                        .retain(|l| !l.starts_with(&format!("{kind}:")));
                } else if u.socket_listen.len() < 64 {
                    if let Some(v) = clean_identity(value, 256, false) {
                        let kind = key.trim_start_matches("Listen").to_ascii_lowercase();
                        u.socket_listen.push(format!("{kind}:{v}"));
                    } else {
                        u.incomplete = true;
                    }
                } else {
                    u.incomplete = true;
                }
            }
            ("Socket", "Accept") => {
                // An invalid boolean is ignored by systemd; it
                // must not erase a previously parsed value, but
                // the merged definition is not fully known. An
                // empty assignment resets to the default.
                if value.is_empty() {
                    u.socket_accept = None;
                } else if let Some(b) = systemd_bool(value) {
                    u.socket_accept = Some(b);
                } else {
                    u.incomplete = true;
                }
            }
            ("Socket", "Service") | ("Timer", "Unit") | ("Path", "Unit") => {
                if value.is_empty() {
                    // Empty resets to the same-stem default below.
                    u.triggered_unit.clear();
                } else if let Some(unit) = normalize_triggered_unit(value) {
                    u.triggered_unit = unit;
                } else {
                    // Refused trigger target: the same-stem
                    // default below must not read as proven.
                    u.incomplete = true;
                }
            }
            ("Timer", "OnCalendar") => {
                if value.is_empty() {
                    u.timer_on_calendar.clear();
                } else if u.timer_on_calendar.len() < 64 {
                    if let Some(v) = clean_identity(value, 256, true) {
                        // Stored for display, but a schedule this
                        // crate cannot model (timezone suffix,
                        // garbage) is not a fully known timer.
                        if crate::units::parse_on_calendar(&v).is_err() {
                            u.incomplete = true;
                        }
                        u.timer_on_calendar.push(v);
                    } else {
                        u.incomplete = true;
                    }
                } else {
                    u.incomplete = true;
                }
            }
            ("Timer", "OnActiveSec")
            | ("Timer", "OnBootSec")
            | ("Timer", "OnStartupSec")
            | ("Timer", "OnUnitActiveSec")
            | ("Timer", "OnUnitInactiveSec") => {
                if value.is_empty() {
                    u.timer_monotonic.retain(|(k, _)| k != key);
                } else if u.timer_monotonic.len() < 64 {
                    if let Some(v) = clean_identity(value, 128, true) {
                        if crate::units::parse_timespan_us(&v).is_none() {
                            u.incomplete = true;
                        }
                        u.timer_monotonic.push((key.to_string(), v));
                    } else {
                        u.incomplete = true;
                    }
                } else {
                    u.incomplete = true;
                }
            }
            ("Timer", "Persistent") => {
                // Invalid boolean ignored, previous value kept,
                // but the definition is not fully known. An
                // empty assignment resets to the default (off):
                // keeping `true` presented a reset timer as
                // persistent.
                if value.is_empty() {
                    u.timer_persistent = false;
                } else if let Some(b) = systemd_bool(value) {
                    u.timer_persistent = b;
                } else {
                    u.incomplete = true;
                }
            }
            ("Path", "PathExists")
            | ("Path", "PathExistsGlob")
            | ("Path", "PathChanged")
            | ("Path", "PathModified")
            | ("Path", "DirectoryNotEmpty") => {
                if value.is_empty() {
                    u.path_triggers.retain(|(k, _)| k != key);
                } else if u.path_triggers.len() < 64 {
                    if let Some(v) = clean_identity(value, 512, true).filter(|v| v.starts_with('/'))
                    {
                        u.path_triggers.push((key.to_string(), v));
                    } else {
                        u.incomplete = true;
                    }
                } else {
                    u.incomplete = true;
                }
            }
            _ => {}
        }
    }
}

pub const UNIT_DIRS: [&str; 5] = [
    "/etc/systemd/system",
    "/run/systemd/system",
    "/usr/local/lib/systemd/system",
    "/usr/lib/systemd/system",
    "/lib/systemd/system",
];

/// Open read-only without blocking: a FIFO/device planted where
/// a unit file or `/proc/<pid>/cmdline` belongs must not hang
/// the scan. Callers fstat the opened file and refuse
/// non-regular files.
fn open_nonblocking(path: &Path) -> std::io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        // O_NONBLOCK raw value (no libc dep): Linux/Android
        // 0o4000, macOS/BSD 0x0004. The Linux value is
        // O_EXCL on macOS, so a FIFO would block the open.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let nonblock = 0o4000;
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let nonblock = 0x0004;
        opts.custom_flags(nonblock);
    }
    opts.open(path)
}

enum UnitRead {
    Masked,
    Bytes(Vec<u8>),
    Unreadable,
}

/// Open + fstat + take(cap+1) bounded read of a unit file.
/// Masking is decided from the opened fd, not a lexical
/// read_link: a two-hop chain `foo.service -> bar.service ->
/// /dev/null` is masked, a symlinked parent cannot break `..`
/// resolution either way, and there is no check/read pair to
/// swap between. A torn read (size/mtime/inode changed under
/// us, or fewer bytes than fstat promised) is unreadable, not
/// a prefix parsed as the complete unit.
fn read_unit_file_bounded(path: &Path) -> UnitRead {
    use std::io::Read as _;
    let Ok(mut f) = open_nonblocking(path) else {
        return UnitRead::Unreadable;
    };
    let Ok(m) = f.metadata() else {
        return UnitRead::Unreadable;
    };
    if !m.is_file() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};
            // /dev/null is character device 1:3 (Linux makedev
            // spelling); canonical path covers other Unixes.
            if m.file_type().is_char_device()
                && (m.rdev() == 259
                    || std::fs::canonicalize(path).is_ok_and(|p| p == Path::new("/dev/null")))
            {
                return UnitRead::Masked;
            }
        }
        #[cfg(not(unix))]
        {
            if std::fs::canonicalize(path).is_ok_and(|p| p == Path::new("/dev/null")) {
                return UnitRead::Masked;
            }
        }
        return UnitRead::Unreadable;
    }
    if m.len() > MAX_UNIT_FILE_BYTES {
        return UnitRead::Unreadable;
    }
    let mut buf = Vec::new();
    if f.by_ref()
        .take(MAX_UNIT_FILE_BYTES + 1)
        .read_to_end(&mut buf)
        .is_err()
        || buf.len() as u64 != m.len()
    {
        return UnitRead::Unreadable;
    }
    // Re-read through the same fd and compare: a same-size
    // rewrite inside one mtime tick otherwise passes the
    // metadata check below with torn/mixed bytes parsed as
    // the complete unit.
    {
        use std::io::{Seek as _, SeekFrom};
        let mut again = Vec::new();
        if f.seek(SeekFrom::Start(0)).is_err()
            || f.by_ref()
                .take(MAX_UNIT_FILE_BYTES + 1)
                .read_to_end(&mut again)
                .is_err()
            || again != buf
        {
            return UnitRead::Unreadable;
        }
    }
    match f.metadata() {
        Ok(m2) if m2.len() == m.len() && m2.modified().ok() == m.modified().ok() => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt as _;
                if m2.ino() != m.ino() || m2.dev() != m.dev() {
                    return UnitRead::Unreadable;
                }
            }
            UnitRead::Bytes(buf)
        }
        _ => UnitRead::Unreadable,
    }
}

/// Result of unit enumeration plus whether a cap cut it: a
/// truncated enumeration must never present as the whole set
/// (a cut high-precedence dir once let the vendor copy below
/// resurrect as the definition).
#[derive(Clone, Debug, Default)]
pub struct UnitEnumeration {
    pub units: Vec<UnitFile>,
    pub truncated: bool,
}

/// Enumerate `.service` files in `dirs` (earlier = higher precedence,
/// first definition wins, matching systemd). Masked units (symlink
/// to /dev/null), enablement links (`<target>.wants/` symlinks),
/// drop-ins (`<unit>.d/*.conf`, merged in systemd precedence) and
/// alias symlinks are recognised. Template units (`foo@.service`)
/// are skipped: they are not runnable instances.
pub fn enumerate_unit_files_in(dirs: &[PathBuf]) -> Vec<UnitFile> {
    enumerate_unit_files_in_kinds(dirs, false)
}

/// Like [`enumerate_unit_files_in`], covering `.service`, `.socket`,
/// `.timer` and `.path` files and template *instances*
/// (`foo@bar.service`). Bare templates (`foo@.service`) are included
/// only when `include_templates` is set; they are not runnable.
pub fn enumerate_unit_files_in_kinds(dirs: &[PathBuf], include_templates: bool) -> Vec<UnitFile> {
    enumerate_unit_files_report_in_kinds(dirs, include_templates).units
}

/// [`enumerate_unit_files_in_kinds`] plus the truncation flag.
pub fn enumerate_unit_files_report_in_kinds(
    dirs: &[PathBuf],
    include_templates: bool,
) -> UnitEnumeration {
    const MAX_SCANNED: usize = 262_144;
    const MAX_TOTAL_BYTES: u64 = 64 * 1024 * 1024;
    const MAX_DROPINS: usize = 64;
    let mut truncated = dirs.len() > 64;
    // Caller-supplied dirs are untrusted input too: an over-long
    // or control-laden path is refused (and flagged), not
    // cloned into every candidate path / probed per unit.
    let usable_dirs: Vec<PathBuf> = dirs
        .iter()
        .take(64)
        .filter(|d| {
            let ok = d.as_os_str().len() <= 4096
                && !d
                    .to_string_lossy()
                    .chars()
                    .any(|c| c.is_control() || crate::bundle::is_format_char(c));
            if !ok {
                truncated = true;
            }
            ok
        })
        .cloned()
        .collect();
    let dirs: &[PathBuf] = &usable_dirs;
    let mut scanned = 0usize;
    let mut total_bytes: u64 = 0;

    // Candidate unit names per dir, filtered before any cap:
    // taking MAX_UNITS raw readdir entries first let junk files
    // crowd a real unit out of its own precedence dir.
    struct Candidate {
        name: String,
        path: PathBuf,
        is_symlink: bool,
    }
    let mut per_dir: Vec<Vec<Candidate>> = Vec::new();
    let mut candidate_names: HashSet<String> = HashSet::new();
    // Enablement: only `<target>.wants|requires/<unit>` symlinks
    // count. Any-owner wants dirs (`random.service.wants/…`)
    // marked units Enabled that no target wants at boot, and a
    // symlinked wants dir was followed wherever it pointed.
    // The owner and link kind are kept with each link: a link
    // under an owner the unit never declared in WantedBy (for
    // `.wants`) / RequiredBy (for `.requires`) is not the
    // enablement `systemctl enable` would have created, however
    // well-formed the symlink itself is.
    // (owner, is_requires, link_name, link_path)
    let mut enabled_links: Vec<(String, bool, String, PathBuf)> = Vec::new();
    for dir in dirs {
        let mut candidates: Vec<Candidate> = Vec::new();
        // An unreadable search dir is not an absent one: a
        // shadowed vendor definition must not resurrect as
        // complete. Only NotFound is silent.
        match std::fs::read_dir(dir) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => truncated = true,
            _ => {}
        }
        if let Ok(rd) = std::fs::read_dir(dir) {
            for e in rd {
                scanned += 1;
                if scanned > MAX_SCANNED {
                    truncated = true;
                    break;
                }
                let Ok(e) = e else {
                    truncated = true;
                    continue;
                };
                let name = e.file_name().to_string_lossy().into_owned();
                let is_symlink = e.file_type().map(|t| t.is_symlink()).unwrap_or(false);
                let link_kind = name
                    .strip_suffix(".wants")
                    .map(|owner| (owner, false))
                    .or_else(|| name.strip_suffix(".requires").map(|owner| (owner, true)));
                if let Some((owner, is_requires)) = link_kind {
                    let owner_is_target = crate::units::parse_unit_name(owner)
                        .is_ok_and(|n| n.kind == crate::units::UnitKind::Target);
                    if !owner_is_target || is_symlink {
                        continue;
                    }
                    if std::fs::read_dir(e.path())
                        .is_err_and(|e| e.kind() != std::io::ErrorKind::NotFound)
                    {
                        truncated = true;
                    }
                    if let Ok(inner) = std::fs::read_dir(e.path()) {
                        for link in inner {
                            scanned += 1;
                            if scanned > MAX_SCANNED {
                                truncated = true;
                                break;
                            }
                            let Ok(link) = link else {
                                truncated = true;
                                continue;
                            };
                            let link_name = link.file_name().to_string_lossy().into_owned();
                            if !link.file_type().map(|t| t.is_symlink()).unwrap_or(false)
                                || crate::validate_service_id(&link_name).is_err()
                                || !crate::units::parse_unit_name(&link_name)
                                    .is_ok_and(|n| n.kind.is_parsed_file_kind() && !n.is_template)
                            {
                                continue;
                            }
                            if enabled_links.len() >= MAX_UNITS * 2 {
                                truncated = true;
                                continue;
                            }
                            enabled_links.push((
                                owner.to_string(),
                                is_requires,
                                link_name,
                                link.path(),
                            ));
                        }
                    }
                    continue;
                }
                let parsed = crate::units::parse_unit_name(&name).ok();
                if !parsed
                    .as_ref()
                    .is_some_and(|n| n.kind.is_parsed_file_kind())
                    || (parsed.as_ref().is_some_and(|n| n.is_template) && !include_templates)
                    || crate::validate_service_id(&name).is_err()
                {
                    continue;
                }
                // Bound retained candidates before MAX_UNITS
                // applies later: alias floods must not grow
                // per-dir vectors without limit.
                if candidates.len() >= MAX_UNITS * 2 {
                    truncated = true;
                    continue;
                }
                candidate_names.insert(name.clone());
                candidates.push(Candidate {
                    name,
                    path: e.path(),
                    is_symlink,
                });
            }
        }
        candidates.sort_by(|a, b| a.name.cmp(&b.name));
        per_dir.push(candidates);
    }

    let canonical_dirs: Vec<PathBuf> = dirs
        .iter()
        .filter_map(|d| std::fs::canonicalize(d).ok())
        .collect();
    // A wants symlink counts only if it resolves to a regular
    // unit file of the same kind inside a trusted search dir:
    // a dangling link, a link to /dev/null (masked), a FIFO, a
    // link to an unrelated file (`a.service -> /etc/passwd`),
    // or a same-basename file outside the search path
    // (`app.service -> /tmp/evil/app.service`) is not
    // enablement — basename identity alone let any planted
    // file mark a unit Enabled. The target may be the unit
    // itself, an alias target in the search path, or the
    // template an instance was enabled from
    // (`foo@bar.service -> ../foo@.service`).
    // link_name -> (owner, is_requires, canonical_name)
    let mut enabled: HashMap<String, Vec<(String, bool, String)>> = HashMap::new();
    for (owner, is_requires, link_name, link_path) in enabled_links {
        let Ok(canonical) = std::fs::canonicalize(&link_path) else {
            continue;
        };
        if !std::fs::metadata(&canonical).is_ok_and(|m| m.is_file()) {
            continue;
        }
        // The canonical file itself must live directly in a
        // trusted unit dir and carry a same-kind unit name:
        // intermediate symlink hops cannot launder an
        // out-of-path or non-unit target.
        let canonical_name = canonical
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let canonical_trusted = canonical
            .parent()
            .is_some_and(|parent| canonical_dirs.iter().any(|d| d == parent));
        // Identity is the canonical name only. The link's own
        // target name is an intermediate hop an attacker (or a
        // stale alias symlink) controls: `wants/alias.service
        // -> ../app.service` where `app.service` itself links
        // on to `other.service` does not enable app, and
        // `wants/alias.service -> ../alias.service` where
        // alias.service is a different real unit does not
        // enable the unit that merely declares that alias.
        let (Ok(link), Ok(canonical_unit)) = (
            crate::units::parse_unit_name(&link_name),
            crate::units::parse_unit_name(&canonical_name),
        ) else {
            continue;
        };
        if canonical_trusted
            && link.kind == canonical_unit.kind
            && (canonical_name == link_name
                || candidate_names.contains(&canonical_name)
                || (canonical_unit.is_template
                    && canonical_unit.template.is_some()
                    && canonical_unit.template == link.template))
        {
            // Record owner, kind and where the link ultimately
            // resolves, not just its name: assignment below
            // checks all three against the unit's declaration.
            enabled
                .entry(link_name)
                .or_default()
                .push((owner, is_requires, canonical_name));
        }
    }
    // A wants/requires link enables a unit only when every
    // part matches the unit's own declaration: the link name
    // is the unit (or a declared alias of it), the owner is
    // listed in WantedBy for a `.wants` link / RequiredBy for
    // a `.requires` link, and the canonical identity is the
    // unit itself or the template an instance was enabled
    // from (canonical template == the instance's template).
    let link_enables = |enabled: &HashMap<String, Vec<(String, bool, String)>>,
                        unit_id: &str,
                        aliases: &[String],
                        wanted_by: &[String],
                        required_by: &[String]|
     -> bool {
        let unit_template = crate::units::parse_unit_name(unit_id)
            .ok()
            .filter(|n| !n.is_template)
            .and_then(|n| n.template);
        let check = |link_name: &str| {
            enabled.get(link_name).is_some_and(|links| {
                links.iter().any(|(owner, is_requires, canonical)| {
                    let owner_declared = if *is_requires {
                        required_by.iter().any(|o| o == owner)
                    } else {
                        wanted_by.iter().any(|o| o == owner)
                    };
                    if !owner_declared {
                        return false;
                    }
                    if canonical == unit_id {
                        return true;
                    }
                    // Instance-from-template: only under the
                    // instance's own link name, and only the
                    // instance's own template.
                    link_name == unit_id
                        && unit_template.is_some()
                        && crate::units::parse_unit_name(canonical)
                            .is_ok_and(|t| t.is_template && t.template == unit_template)
                })
            })
        };
        check(unit_id) || aliases.iter().any(|a| check(a))
    };
    let mut seen: HashMap<String, UnitFile> = HashMap::new();
    // Alias symlinks (`alias.service -> real.service` in the
    // search path) are not second units: they name the target.
    let mut alias_links: Vec<(String, String, PathBuf)> = Vec::new();
    let mut alias_names: HashSet<String> = HashSet::new();
    let mut alias_probes = 0usize;
    for candidates in &per_dir {
        for cand in candidates {
            let name = &cand.name;
            if seen.contains_key(name) || alias_names.contains(name) {
                continue;
            }
            if cand.is_symlink && alias_probes < MAX_UNITS * 2 {
                alias_probes += 1;
                if let Ok(target) = std::fs::read_link(&cand.path) {
                    let target_name = target
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    let target_in_path = std::fs::canonicalize(&cand.path).is_ok_and(|p| {
                        p.parent()
                            .is_some_and(|parent| canonical_dirs.iter().any(|d| d == parent))
                    });
                    let same_identity = match (
                        crate::units::parse_unit_name(name),
                        crate::units::parse_unit_name(&target_name),
                    ) {
                        (Ok(a), Ok(t)) => a.kind == t.kind && a.is_template == t.is_template,
                        _ => false,
                    };
                    if target_name != *name
                        && same_identity
                        && candidate_names.contains(&target_name)
                        && target_in_path
                        && crate::validate_service_id(&target_name).is_ok()
                    {
                        if alias_links.len() >= MAX_UNITS {
                            truncated = true;
                            continue;
                        }
                        alias_names.insert(name.clone());
                        alias_links.push((name.clone(), target_name, cand.path.clone()));
                        continue;
                    }
                }
            }
            if seen.len() >= MAX_UNITS {
                truncated = true;
                continue;
            }
            let path = &cand.path;
            // Byte budget gates the read itself, not just the
            // parse: checking after reading let 4096 x 256KiB
            // candidates be read (twice, with the verify
            // re-read) under a 64MiB budget. Past budget the
            // unit tombstones unread (masked links still
            // recognised by their cheap read_link target).
            let mut u = if total_bytes > MAX_TOTAL_BYTES {
                truncated = true;
                let masked = std::fs::read_link(path).is_ok_and(|t| t == Path::new("/dev/null"));
                UnitFile {
                    id: name.clone(),
                    path: path.display().to_string(),
                    description: if masked {
                        String::new()
                    } else {
                        "unit file past the enumeration byte budget (shadows lower-precedence copies)"
                            .into()
                    },
                    masked,
                    incomplete: !masked,
                    ..Default::default()
                }
            } else {
                match read_unit_file_bounded(path) {
                    UnitRead::Masked => UnitFile {
                        id: name.clone(),
                        path: path.display().to_string(),
                        masked: true,
                        ..Default::default()
                    },
                    UnitRead::Bytes(bytes) => {
                        total_bytes = total_bytes.saturating_add(bytes.len() as u64);
                        if total_bytes > MAX_TOTAL_BYTES {
                            truncated = true;
                            UnitFile {
                            id: name.clone(),
                            path: path.display().to_string(),
                            description:
                                "unit file past the enumeration byte budget (shadows lower-precedence copies)"
                                    .into(),
                            incomplete: true,
                            ..Default::default()
                        }
                        } else {
                            match std::str::from_utf8(&bytes) {
                            Ok(text) => {
                                let mut u = new_unit_file(name, &path.display().to_string());
                                let mut exec = ExecParseState::default();
                                parse_unit_text_into(&mut u, text, &mut exec);
                                // Drop-ins: `<unit>.d/*.conf` in
                                // every dir (plus the template's
                                // dir for instances), same filename
                                // higher dir wins, then lexical
                                // order. Ignoring them presented
                                // the base unit systemd would not
                                // run (overridden ExecStart/deps).
                                let mut dropin_names = vec![format!("{name}.d")];
                                if let Ok(parsed) = crate::units::parse_unit_name(name) {
                                    if let (Some(tpl), Some(_)) =
                                        (&parsed.template, &parsed.instance)
                                    {
                                        dropin_names
                                            .push(format!("{tpl}@.{}.d", parsed.kind.suffix()));
                                    }
                                }
                                let mut dropins: HashMap<String, PathBuf> = HashMap::new();
                                // Search-path precedence is
                                // primary (a high dir's template
                                // drop-in beats a low dir's
                                // instance drop-in of the same
                                // name); within one dir the
                                // instance dir wins.
                                for dir in dirs {
                                    for dropin_name in &dropin_names {
                                        // Probes are work too: a
                                        // missing/empty drop-in dir
                                        // consumed no budget, so
                                        // units x dirs x names
                                        // probed unbounded.
                                        scanned += 1;
                                        if scanned > MAX_SCANNED {
                                            truncated = true;
                                            u.incomplete = true;
                                            continue;
                                        }
                                        let dropin_dir = dir.join(dropin_name);
                                        if std::fs::symlink_metadata(&dropin_dir)
                                            .map(|m| m.file_type().is_symlink())
                                            .unwrap_or(false)
                                        {
                                            u.incomplete = true;
                                            continue;
                                        }
                                        let rd = match std::fs::read_dir(&dropin_dir) {
                                            Ok(rd) => rd,
                                            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                                                // Unreadable drop-in dir
                                                // may override anything.
                                                u.incomplete = true;
                                                truncated = true;
                                                continue;
                                            }
                                            Err(_) => continue,
                                        };
                                        for e in rd {
                                            scanned += 1;
                                            if scanned > MAX_SCANNED {
                                                truncated = true;
                                                u.incomplete = true;
                                                break;
                                            }
                                            let Ok(e) = e else {
                                                u.incomplete = true;
                                                continue;
                                            };
                                            let fname =
                                                e.file_name().to_string_lossy().into_owned();
                                            if !fname.ends_with(".conf")
                                                || fname.len() > 255
                                                || crate::validate_service_id(
                                                    fname.trim_end_matches(".conf"),
                                                )
                                                .is_err()
                                            {
                                                continue;
                                            }
                                            if dropins.len() >= MAX_DROPINS * 4
                                                && !dropins.contains_key(&fname)
                                            {
                                                truncated = true;
                                                u.incomplete = true;
                                                continue;
                                            }
                                            dropins.entry(fname).or_insert_with(|| e.path());
                                        }
                                    }
                                }
                                let mut dropin_files: Vec<(String, PathBuf)> =
                                    dropins.into_iter().collect();
                                dropin_files.sort();
                                if dropin_files.len() > MAX_DROPINS {
                                    truncated = true;
                                    u.incomplete = true;
                                    dropin_files.truncate(MAX_DROPINS);
                                }
                                for (_, dropin_path) in &dropin_files {
                                    if total_bytes > MAX_TOTAL_BYTES {
                                        truncated = true;
                                        u.incomplete = true;
                                        continue;
                                    }
                                    match read_unit_file_bounded(dropin_path) {
                                        UnitRead::Masked => {}
                                        UnitRead::Bytes(dropin_bytes) => {
                                            total_bytes = total_bytes
                                                .saturating_add(dropin_bytes.len() as u64);
                                            if total_bytes > MAX_TOTAL_BYTES {
                                                truncated = true;
                                                u.incomplete = true;
                                                continue;
                                            }
                                            match std::str::from_utf8(&dropin_bytes) {
                                                Ok(dropin_text) => parse_unit_text_into(
                                                    &mut u,
                                                    dropin_text,
                                                    &mut exec,
                                                ),
                                                Err(_) => u.incomplete = true,
                                            }
                                        }
                                        UnitRead::Unreadable => {
                                            // An unreadable drop-in
                                            // may override anything:
                                            // the merged definition
                                            // is not fully known.
                                            u.incomplete = true;
                                        }
                                    }
                                }
                                finalize_unit_file(&mut u, &exec);
                                u
                            }
                            Err(_) => UnitFile {
                                id: name.clone(),
                                path: path.display().to_string(),
                                description:
                                    "unit file is not valid UTF-8 (shadows lower-precedence copies)"
                                        .into(),
                                incomplete: true,
                                ..Default::default()
                            },
                        }
                        }
                    }
                    // Tombstone: a higher-precedence unit that
                    // cannot be read (unreadable/FIFO/oversized/
                    // dangling) shadows lower-precedence copies;
                    // resurrecting the vendor unit would list a
                    // definition systemd would not use.
                    UnitRead::Unreadable => UnitFile {
                        id: name.clone(),
                        path: path.display().to_string(),
                        description: "unreadable unit file (shadows lower-precedence copies)"
                            .into(),
                        incomplete: true,
                        ..Default::default()
                    },
                }
            };
            u.enabled_link = link_enables(&enabled, name, &u.aliases, &u.wanted_by, &u.required_by);
            seen.insert(name.clone(), u);
        }
    }
    // Resolve alias links onto their target unit, following
    // alias-to-alias chains (`alias2 -> alias1 -> real`):
    // resolving only one hop re-parsed the chain head as a
    // second copy of the real unit. An alias whose target
    // never enumerated (excluded template, cap) falls back to
    // parsing the link content as its own unit; one that
    // cannot even be read (cycle, dangling) is a tombstone,
    // never a silently vanished unit.
    let mut alias_target: HashMap<String, String> = HashMap::new();
    let mut pending_aliases = alias_links;
    loop {
        let mut progressed = false;
        let mut still: Vec<(String, String, PathBuf)> = Vec::new();
        for (alias, target, path) in pending_aliases {
            let real = if seen.contains_key(&target) {
                Some(target.clone())
            } else {
                alias_target.get(&target).cloned()
            };
            match real {
                Some(real) => {
                    progressed = true;
                    alias_target.insert(alias.clone(), real.clone());
                    if let Some(u) = seen.get_mut(&real) {
                        if !u.aliases.contains(&alias) {
                            u.aliases.push(alias.clone());
                        }
                        let enables = link_enables(
                            &enabled,
                            &real,
                            std::slice::from_ref(&alias),
                            &u.wanted_by,
                            &u.required_by,
                        );
                        if enables {
                            u.enabled_link = true;
                        }
                    }
                }
                None => still.push((alias, target, path)),
            }
        }
        pending_aliases = still;
        if !progressed {
            break;
        }
    }
    for (alias, _target, path) in pending_aliases {
        if seen.len() >= MAX_UNITS {
            truncated = true;
            continue;
        }
        if total_bytes > MAX_TOTAL_BYTES {
            truncated = true;
            seen.insert(
                alias.clone(),
                UnitFile {
                    id: alias,
                    path: path.display().to_string(),
                    description:
                        "alias target past the enumeration byte budget (shadows lower-precedence copies)"
                            .into(),
                    incomplete: true,
                    ..Default::default()
                },
            );
            continue;
        }
        match read_unit_file_bounded(&path) {
            UnitRead::Bytes(bytes) => {
                total_bytes = total_bytes.saturating_add(bytes.len() as u64);
                match std::str::from_utf8(&bytes) {
                    Ok(text) => {
                        let mut u = parse_unit_file(&alias, &path.display().to_string(), text);
                        u.enabled_link = link_enables(
                            &enabled,
                            &alias,
                            &u.aliases,
                            &u.wanted_by,
                            &u.required_by,
                        );
                        seen.insert(alias, u);
                    }
                    Err(_) => {
                        truncated = true;
                        seen.insert(
                            alias.clone(),
                            UnitFile {
                                id: alias,
                                path: path.display().to_string(),
                                description: "alias target is not valid UTF-8".into(),
                                incomplete: true,
                                ..Default::default()
                            },
                        );
                    }
                }
            }
            UnitRead::Masked => {
                seen.insert(
                    alias.clone(),
                    UnitFile {
                        id: alias,
                        path: path.display().to_string(),
                        masked: true,
                        ..Default::default()
                    },
                );
            }
            UnitRead::Unreadable => {
                truncated = true;
                seen.insert(
                    alias.clone(),
                    UnitFile {
                        id: alias,
                        path: path.display().to_string(),
                        description: "unreadable alias target (shadows lower-precedence copies)"
                            .into(),
                        incomplete: true,
                        ..Default::default()
                    },
                );
            }
        }
    }
    // Alias collisions: an alias naming a real unit, or claimed
    // by two units, is ambiguous identity — flag every claimant
    // incomplete (graph resolution refuses ambiguous aliases).
    let mut alias_claims: HashMap<String, Vec<String>> = HashMap::new();
    for u in seen.values() {
        for alias in &u.aliases {
            alias_claims
                .entry(alias.clone())
                .or_default()
                .push(u.id.clone());
        }
    }
    let ambiguous: HashSet<String> = alias_claims
        .iter()
        .filter(|(alias, claimants)| claimants.len() > 1 || seen.contains_key(*alias))
        .flat_map(|(_, claimants)| claimants.iter().cloned())
        .collect();
    for id in ambiguous {
        if let Some(u) = seen.get_mut(&id) {
            u.incomplete = true;
            // Enablement claimed through an ambiguous alias
            // cannot be attributed to this unit: the same link
            // name is claimed by another unit (or is a real
            // unit itself), so Enabled would be a guess.
            u.enabled_link = false;
        }
    }
    let mut out: Vec<UnitFile> = seen.into_values().collect();
    out.sort_by(|a, b| a.id.cmp(&b.id));
    UnitEnumeration {
        units: out,
        truncated,
    }
}

pub fn enumerate_unit_files() -> Vec<UnitFile> {
    enumerate_unit_files_in(&UNIT_DIRS.iter().map(PathBuf::from).collect::<Vec<_>>())
}

/// argv from a `/proc/<pid>/cmdline` blob (NUL-separated).
pub fn parse_proc_cmdline(bytes: &[u8]) -> Vec<String> {
    if bytes.is_empty() {
        return Vec::new();
    }
    bytes
        .split(|b| *b == 0)
        .enumerate()
        // An empty argv[0] is preserved (it is evidence of no
        // argv0, and must not shift argv[1] into its place);
        // later empty fields are terminator padding here.
        .filter(|(i, p)| *i == 0 || !p.is_empty())
        .take(64)
        .map(|(_, p)| {
            // An oversized arg is blanked, not truncated: a cut
            // argv[0] must not become proc evidence, and the
            // lossy conversion must not allocate the whole arg.
            // Identity is judged whole, never sanitize-repaired:
            // `/usr/sbin/ss\u{200b}hd` or a control-suffixed
            // argv[0] must not be cleaned into a matching path,
            // and invalid UTF-8 is not lossy-repaired either.
            if p.len() > 512 {
                return String::new();
            }
            match std::str::from_utf8(p) {
                Ok(s)
                    if !s
                        .chars()
                        .any(|c| c.is_control() || crate::bundle::is_format_char(c)) =>
                {
                    s.to_string()
                }
                _ => String::new(),
            }
        })
        .collect()
}

fn basename(p: &str) -> &str {
    p.rsplit('/').next().unwrap_or(p)
}

/// Only a runnable `.service` unit (not a socket/timer/path,
/// not a bare template) can be marked Running from /proc
/// evidence: a timer whose file carries an ExecStart= line is
/// not a running process.
fn proc_evidence_eligible(u: &UnitFile) -> bool {
    crate::units::parse_unit_name(&u.id)
        .is_ok_and(|n| n.kind == crate::units::UnitKind::Service && !n.is_template)
}

fn clean_binary_path(bin: &str) -> bool {
    bin.starts_with('/')
        && bin.len() <= 512
        && !basename(bin).is_empty()
        && !bin
            .chars()
            .any(|c| c.is_control() || crate::bundle::is_format_char(c))
}

/// One process's identity evidence: argv, the executable the
/// kernel reports (`/proc/<pid>/exe`, `None` when unreadable —
/// e.g. another user's process), and start time (field 22 of
/// `/proc/<pid>/stat`) so a caller can recheck PID reuse.
#[derive(Clone, PartialEq, Eq)]
pub struct ProcEvidence {
    pub pid: u32,
    pub argv: Vec<String>,
    pub exe: Option<String>,
    pub starttime: Option<u64>,
}

/// Debug redacts argv as one joined command line: element-wise
/// redaction would miss `--password` / `hunter2` split across
/// argv elements, and raw argv in a log is a credential leak.
impl std::fmt::Debug for ProcEvidence {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProcEvidence")
            .field("pid", &self.pid)
            .field(
                "argv",
                &redact_display_capped(
                    &self
                        .argv
                        .iter()
                        .take(64)
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(" "),
                    512,
                    true,
                ),
            )
            .field(
                "exe",
                &self
                    .exe
                    .as_deref()
                    .map(|e| redact_display_capped(e, 256, false)),
            )
            .field("starttime", &self.starttime)
            .finish()
    }
}

/// Merged-usr equivalence: `/bin/x` and `/usr/bin/x` (likewise
/// sbin/lib) are the same file on merged-usr systems.
fn exe_equivalent(exe: &str, bin: &str) -> bool {
    if exe == bin {
        return true;
    }
    for (a, b) in [
        ("/bin/", "/usr/bin/"),
        ("/sbin/", "/usr/sbin/"),
        ("/lib/", "/usr/lib/"),
        ("/lib64/", "/usr/lib64/"),
    ] {
        if let Some(rest) = bin.strip_prefix(a) {
            if exe == format!("{b}{rest}") {
                return true;
            }
        }
        if let Some(rest) = bin.strip_prefix(b) {
            if exe == format!("{a}{rest}") {
                return true;
            }
        }
    }
    false
}

/// Apply /proc evidence: a service is marked Running with a main
/// PID only when exactly one process is proven to be its
/// ExecStart binary and no other unit claims that binary.
///
/// argv[0] alone is attacker-controlled (`exec -a /usr/sbin/sshd
/// sleep`): a hit counts as strong only when `/proc/<pid>/exe`
/// verifies the binary, or weak when argv[0] is the exact
/// ExecStart path (or the `@`-custom argv[0]) and exe is
/// unreadable (another user's daemon). A same-basename process
/// that is neither compatible nor proven to be a different
/// executable blocks the verdict (uniqueness unproven) instead
/// of being filtered away. Ambiguity leaves state Unknown.
pub fn apply_proc_evidence(
    services: &mut [Service],
    units: &[UnitFile],
    procs: &[ProcEvidence],
) -> usize {
    // Hand-built inputs bypass the parser/scan caps: past these
    // bounds attribution is not attempted at all (the nested
    // unit x binary x proc scan must stay bounded).
    if procs.len() > 8192
        || units.len() > 16_384
        || services.len() > 16_384
        || units.iter().any(|u| u.exec_binaries.len() > 64)
        || procs
            .iter()
            .any(|p| p.argv.len() > 64 || p.argv.first().is_some_and(|a| a.len() > 512))
    {
        return 0;
    }
    fn unit_binaries(u: &UnitFile) -> Vec<String> {
        if !u.exec_binaries.is_empty() {
            return u
                .exec_binaries
                .iter()
                .filter(|b| clean_binary_path(b))
                .cloned()
                .collect();
        }
        // Hand-built UnitFile without exec_binaries: fall back
        // to the display ExecStart's first token.
        match u.exec_start.split_whitespace().next() {
            Some(bin) if clean_binary_path(bin) => vec![bin.to_string()],
            _ => Vec::new(),
        }
    }
    let mut binary_owners: HashMap<String, usize> = HashMap::new();
    let mut unit_by_id: HashMap<&str, &UnitFile> = HashMap::new();
    let mut duplicate_ids: HashSet<&str> = HashSet::new();
    // Binaries computed once per unit: recomputing them in
    // every phase (and per service below) cloned the same
    // strings O(units) times over.
    let all_binaries: Vec<Vec<String>> = units.iter().map(unit_binaries).collect();
    // Incomplete unit with unknown exec could own any binary:
    // attribution uniqueness is unproven while one exists.
    let unknown_exec_twin = units
        .iter()
        .zip(&all_binaries)
        .any(|(u, bins)| u.incomplete && !u.masked && bins.is_empty());
    if unknown_exec_twin {
        return 0;
    }
    let mut binaries_by_id: HashMap<&str, &Vec<String>> = HashMap::new();
    for (u, bins) in units.iter().zip(&all_binaries) {
        if let Some(prev) = unit_by_id.get(u.id.as_str()) {
            // Identical duplicate is one definition; a differing
            // twin poisons attribution for that id.
            if prev.exec_binaries != u.exec_binaries
                || prev.exec_argv0 != u.exec_argv0
                || prev.masked != u.masked
                || prev.incomplete != u.incomplete
            {
                duplicate_ids.insert(u.id.as_str());
            } else {
                continue;
            }
        } else {
            unit_by_id.insert(u.id.as_str(), u);
            binaries_by_id.insert(u.id.as_str(), bins);
        }
        // Ownership counts every unit claiming the binary,
        // including masked/incomplete ones: excluding them
        // let a process be uniquely attributed to a complete
        // unit when an incomplete twin could own it.
        let mut bases: HashSet<String> = HashSet::new();
        for bin in bins {
            bases.insert(basename(bin).to_string());
        }
        for base in bases {
            *binary_owners.entry(base).or_default() += 1;
        }
    }
    // Duplicate pid evidence with different argv/exe, or a
    // different start time (PID reuse between the two reads),
    // is contradictory: poison those pids entirely.
    let mut by_pid: HashMap<u32, &ProcEvidence> = HashMap::new();
    let mut poisoned_pids: HashSet<u32> = HashSet::new();
    for p in procs {
        if p.pid == 0 {
            continue;
        }
        match by_pid.get(&p.pid) {
            Some(prev)
                if prev.argv == p.argv
                    && prev.exe == p.exe
                    && (prev.starttime.is_none()
                        || p.starttime.is_none()
                        || prev.starttime == p.starttime) => {}
            Some(_) => {
                poisoned_pids.insert(p.pid);
            }
            None => {
                by_pid.insert(p.pid, p);
            }
        }
    }
    let procs: Vec<&ProcEvidence> = by_pid
        .into_values()
        .filter(|p| !poisoned_pids.contains(&p.pid))
        .collect();
    // Group processes by every basename that could claim a
    // binary (argv0, exe, sanitize-repaired argv0, argv1 exact
    // path): scanning all procs per unit x binary was
    // quadratic at the caps (16k units x 8k procs), and a proc
    // in none of a binary's groups can neither match nor block.
    let mut proc_groups: HashMap<String, Vec<usize>> = HashMap::new();
    for (idx, p) in procs.iter().enumerate() {
        let argv0 = p.argv.first().map(String::as_str).unwrap_or("");
        proc_groups
            .entry(basename(argv0).to_string())
            .or_default()
            .push(idx);
        if argv0
            .chars()
            .any(|c| c.is_control() || crate::bundle::is_format_char(c))
        {
            let repaired = sanitize_text(argv0, 512);
            proc_groups
                .entry(basename(&repaired).to_string())
                .or_default()
                .push(idx);
        }
        if let Some(exe) = p.exe.as_deref() {
            let exe = exe.strip_suffix(" (deleted)").unwrap_or(exe);
            proc_groups
                .entry(basename(exe).to_string())
                .or_default()
                .push(idx);
        }
        if let Some(argv1) = p.argv.get(1) {
            proc_groups
                .entry(format!("\0argv1\0{argv1}"))
                .or_default()
                .push(idx);
        }
    }

    let mut matched = 0;
    let mut seen_ids: HashSet<String> = HashSet::new();
    for svc in services.iter_mut() {
        if !seen_ids.insert(svc.id.clone()) {
            continue;
        }
        if svc.startup == Startup::Masked {
            continue;
        }
        if duplicate_ids.contains(svc.id.as_str()) {
            continue;
        }
        let Some(u) = unit_by_id.get(svc.id.as_str()) else {
            continue;
        };
        if u.masked || u.incomplete || !proc_evidence_eligible(u) {
            continue;
        }
        let binaries = binaries_by_id
            .get(svc.id.as_str())
            .copied()
            .cloned()
            .unwrap_or_default();
        if binaries.is_empty()
            || binaries
                .iter()
                .any(|b| binary_owners.get(basename(b)).copied().unwrap_or(0) != 1)
        {
            continue;
        }
        let mut candidates: Vec<u32> = Vec::new();
        let mut blocked = false;
        for bin in &binaries {
            let base = basename(bin);
            let mut proc_idx: Vec<usize> = Vec::new();
            for key in [
                Some(base.to_string()),
                (!u.exec_argv0.is_empty()).then(|| basename(&u.exec_argv0).to_string()),
                Some(format!("\0argv1\0{bin}")),
            ]
            .into_iter()
            .flatten()
            {
                if let Some(group) = proc_groups.get(&key) {
                    proc_idx.extend(group.iter().copied());
                }
            }
            proc_idx.sort_unstable();
            proc_idx.dedup();
            for p in proc_idx.iter().map(|&i| procs[i]) {
                let argv0 = p.argv.first().map(String::as_str).unwrap_or("");
                if argv0
                    .chars()
                    .any(|c| c.is_control() || crate::bundle::is_format_char(c))
                {
                    // Never sanitize-repair argv0 into a match;
                    // if the repaired form claims this binary,
                    // uniqueness is unproven.
                    let repaired = sanitize_text(argv0, 512);
                    if basename(&repaired) == base {
                        blocked = true;
                    }
                    continue;
                }
                // A deleted exe is proven identity, not an
                // unreadable one: filtering it to `None` let
                // `exec -a /usr/sbin/sshd /tmp/evil` (then
                // unlinking evil) mint a weak argv0 match. It
                // neither verifies nor weak-matches; it only
                // proves a different (or gone) executable.
                let exe_deleted = p.exe.as_deref().is_some_and(|e| e.ends_with(" (deleted)"));
                let exe = p
                    .exe
                    .as_deref()
                    .map(|e| e.strip_suffix(" (deleted)").unwrap_or(e));
                let exe_verified = !exe_deleted && exe.is_some_and(|e| exe_equivalent(e, bin));
                let argv0_exact = argv0 == bin.as_str();
                let argv0_custom = !u.exec_argv0.is_empty() && argv0 == u.exec_argv0.as_str();
                let same_basename = basename(argv0) == base
                    || p.argv.get(1).is_some_and(|a| a == bin.as_str())
                    || exe.is_some_and(|e| basename(e) == base)
                    || (!u.exec_argv0.is_empty() && basename(argv0) == basename(&u.exec_argv0));
                if !same_basename && !exe_verified {
                    continue;
                }
                if exe_deleted && exe.is_some_and(|e| exe_equivalent(e, bin)) {
                    // The unit's own binary, deleted/replaced
                    // under a running process: it may be this
                    // service, so it blocks a weak match beside
                    // it instead of being proven-different.
                    blocked = true;
                    continue;
                }
                if exe_verified {
                    candidates.push(p.pid);
                } else if argv0_exact
                    || argv0_custom
                    || (p.argv.get(1).is_some_and(|a| a == bin.as_str())
                        && matches!(
                            basename(argv0),
                            "sh" | "bash"
                                | "dash"
                                | "zsh"
                                | "perl"
                                | "ruby"
                                | "node"
                                | "php"
                                | "python"
                                | "python3"
                        ))
                {
                    // Exact-path argv0 with unreadable exe
                    // (another user's daemon) is a weak
                    // candidate. Exact argv0 with a proven
                    // different exe is a spoof (`exec -a
                    // /usr/sbin/sshd sleep`) unless the exe is
                    // a script interpreter (shebang daemon:
                    // exe is /bin/sh, argv0 the script path).
                    // Shebang shape is argv = [interpreter,
                    // script, ...]: argv0 is the interpreter,
                    // argv1 the script. argv0 == script with an
                    // interpreter exe is `exec -a` spoofing.
                    let interpreter = !exe_deleted
                        && exe.is_some_and(|e| {
                            let b = basename(e);
                            (matches!(
                                b,
                                "sh" | "bash"
                                    | "dash"
                                    | "zsh"
                                    | "perl"
                                    | "ruby"
                                    | "node"
                                    | "php"
                                    | "python"
                                    | "python3"
                            ) || b.starts_with("python3."))
                                && basename(argv0) == b
                                && p.argv.get(1).is_some_and(|a| a == bin.as_str())
                        });
                    if exe.is_none() || interpreter {
                        candidates.push(p.pid);
                    }
                } else if exe.is_some() {
                    // Proven different executable (spoofed
                    // argv0): not this unit, and not ambiguity.
                    continue;
                } else {
                    // Same basename, exe unreadable, argv0 not
                    // exact (`./daemon`, `/sbin/daemon`, bare
                    // name): may be this daemon; uniqueness is
                    // unproven.
                    blocked = true;
                }
            }
        }
        candidates.sort_unstable();
        candidates.dedup();
        if !blocked && candidates.len() == 1 {
            svc.state = ServiceState::Running;
            svc.main_pid = Some(candidates[0]);
            svc.active_state = "active".into();
            svc.sub_state = "proc-match".into();
            matched += 1;
        }
    }
    matched
}

/// A `/proc` entry name is a pid only in canonical spelling:
/// `+123`/`0123`/`0` are not entries the kernel creates, and
/// accepting them lets a planted directory mint Running evidence.
fn proc_pid_from_name(name: &str) -> Option<u32> {
    crate::parse_canonical_u64(name)
        .and_then(|p| u32::try_from(p).ok())
        .filter(|p| *p != 0 && *p <= i32::MAX as u32)
}

pub fn read_proc_cmdlines() -> Vec<ProcEvidence> {
    read_proc_cmdlines_in(Path::new("/proc"))
}

/// Scan a procfs root. Uniqueness is the whole point of this
/// evidence, so an incomplete scan proves nothing and returns
/// no evidence at all (rather than a truncated list that
/// `apply_proc_evidence` would mint Running from): any cap
/// exceeded (entries, pids, per-file or total bytes), any
/// unreadable cmdline, a cmdline not NUL-terminated (truncated
/// read), or an argv0 that is oversized / not clean UTF-8
/// identity text makes the scan incomplete. The one exception
/// is `NotFound`: the process exited between listing and
/// opening, so it is not a running duplicate. An empty cmdline
/// is a kernel thread / zombie — proven non-evidence, skipped.
/// `exe` unreadable for permission reasons is `None` (weak
/// evidence), not scan failure.
fn read_proc_cmdlines_in(dir: &Path) -> Vec<ProcEvidence> {
    const MAX_ENTRIES: usize = 32_768;
    const MAX_PIDS: usize = 8192;
    const MAX_CMDLINE_BYTES: usize = 64 * 1024;
    // Total byte budget across all cmdlines, not just per-file.
    const MAX_TOTAL_BYTES: usize = 8 * 1024 * 1024;
    let Ok(rd) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut scanned = 0usize;
    let mut pids = 0usize;
    let mut total = 0usize;
    let mut out = Vec::new();
    for entry in rd {
        scanned += 1;
        if scanned > MAX_ENTRIES {
            return Vec::new();
        }
        let Ok(e) = entry else {
            return Vec::new();
        };
        let name = e.file_name().to_string_lossy().into_owned();
        let Some(pid) = proc_pid_from_name(&name) else {
            continue;
        };
        pids += 1;
        if pids > MAX_PIDS {
            return Vec::new();
        }
        use std::io::Read;
        // Nonblocking open + fstat: a FIFO/device/directory
        // planted at cmdline must not block the scan, and a
        // non-regular file is unproven evidence (whole scan
        // returns nothing), never a proven kernel thread.
        let bytes = open_nonblocking(&e.path().join("cmdline")).and_then(|mut f| {
            if !f.metadata()?.is_file() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "cmdline is not a regular file",
                ));
            }
            let mut b = Vec::new();
            f.by_ref()
                .take((MAX_CMDLINE_BYTES + 1) as u64)
                .read_to_end(&mut b)
                .map(|_| b)
        });
        let bytes = match bytes {
            Ok(b) => b,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => return Vec::new(),
        };
        if bytes.len() > MAX_CMDLINE_BYTES {
            return Vec::new();
        }
        total = total.saturating_add(bytes.len());
        if total > MAX_TOTAL_BYTES {
            return Vec::new();
        }
        if bytes.is_empty() {
            continue; // kernel thread / zombie: no argv0 evidence
        }
        if bytes.last() != Some(&0) || bytes.first() == Some(&0) {
            // Not NUL-terminated (truncated) or an empty argv0:
            // this process's identity is unproven.
            return Vec::new();
        }
        let argv0_raw = bytes.split(|b| *b == 0).next().unwrap_or(&[]);
        if argv0_raw.len() > 512
            || std::str::from_utf8(argv0_raw).is_err()
            || std::str::from_utf8(argv0_raw).is_ok_and(|s| {
                s.chars()
                    .any(|c| c.is_control() || crate::bundle::is_format_char(c))
            })
        {
            return Vec::new();
        }
        let argv = parse_proc_cmdline(&bytes);
        if argv.is_empty() || argv[0].is_empty() {
            continue;
        }
        // Executable identity from the kernel, not argv[0].
        let exe = match std::fs::read_link(e.path().join("exe")) {
            Ok(target) => {
                let text = target.to_string_lossy().into_owned();
                if text.len() <= 512
                    && !text
                        .chars()
                        .any(|c| c.is_control() || crate::bundle::is_format_char(c))
                {
                    Some(text)
                } else {
                    None
                }
            }
            // Exited between cmdline and exe: not evidence.
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => None,
        };
        // Start time (stat field 22) for PID-reuse rechecks.
        let starttime = read_bounded_small(&e.path().join("stat"), 4096).and_then(|text| {
            // comm is parenthesised and may contain spaces/parens:
            // fields after the last ')' start at field 3.
            let rest = text.rsplit_once(')')?.1;
            rest.split_whitespace()
                .nth(19)
                .and_then(|f| f.parse::<u64>().ok())
        });
        out.push(ProcEvidence {
            pid,
            argv,
            exe,
            starttime,
        });
    }
    out
}

fn read_bounded_small(path: &Path, cap: usize) -> Option<String> {
    use std::io::Read as _;
    let mut f = open_nonblocking(path).ok()?;
    if !f.metadata().ok()?.is_file() {
        return None;
    }
    let mut buf = Vec::new();
    f.by_ref().take(cap as u64).read_to_end(&mut buf).ok()?;
    String::from_utf8(buf).ok()
}

/// Offline discovery: unit files + /proc evidence. Returns services
/// and a source note; empty when no unit files exist.
pub fn discover_offline() -> (Vec<Service>, String) {
    let report = enumerate_unit_files_report_in_kinds(
        &UNIT_DIRS.iter().map(PathBuf::from).collect::<Vec<_>>(),
        false,
    );
    let units = report.units;
    if units.is_empty() {
        return (Vec::new(), String::new());
    }
    let mut services: Vec<Service> = units.iter().map(UnitFile::to_service).collect();
    // Truncated enumeration: a cut unit could own the binary,
    // so proc attribution uniqueness is unproven.
    let matched = if report.truncated {
        0
    } else {
        apply_proc_evidence(&mut services, &units, &read_proc_cmdlines())
    };
    crate::sort_services(&mut services);
    let mut note = format!(
        "systemctl unavailable; {} unit files on disk, state unknown except {matched} unique /proc process matches",
        units.len()
    );
    if report.truncated {
        note.push_str("; partial listing: unit enumeration was cut by a cap");
    }
    let incomplete = units.iter().filter(|u| u.incomplete).count();
    if incomplete > 0 {
        note.push_str(&format!("; {incomplete} unit file(s) incomplete"));
    }
    (services, note)
}

pub fn unit_file_detail(id: &str) -> Option<ServiceDetail> {
    let units = enumerate_unit_files();
    if let Some(u) = units.iter().find(|u| u.id == id) {
        return Some(u.to_detail());
    }
    // Declared/alias-link names resolve to their unit, but only
    // when exactly one unit claims the alias.
    // The alias must name the claimant under the same kind and
    // template-ness: a wrong-kind alias must not resolve a
    // `.timer` lookup to a service detail (wrong target).
    let alias_ok = crate::units::parse_unit_name(id).ok();
    let mut claimants = units.iter().filter(|u| {
        u.aliases.iter().any(|a| a == id)
            && alias_ok.as_ref().is_some_and(|an| {
                crate::units::parse_unit_name(&u.id)
                    .is_ok_and(|un| un.kind == an.kind && un.is_template == an.is_template)
            })
    });
    match (claimants.next(), claimants.next()) {
        (Some(u), None) => Some(u.to_detail()),
        _ => None,
    }
}

#[cfg(test)]
fn proc(pid: u32, argv: Vec<String>) -> ProcEvidence {
    ProcEvidence {
        pid,
        argv,
        exe: None,
        starttime: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SSHD: &str = "[Unit]\nDescription=OpenSSH server\nAfter=network.target auditd.service\nRequires=sshd-keygen.service\nWants=network-online.target\nConflicts=shutdown.target\n\n[Service]\nType=notify\nExecStart=/usr/sbin/sshd -D\nUser=root\nRestart=on-failure\n\n[Install]\nWantedBy=multi-user.target\n";

    #[test]
    fn parses_unit_file_sections_and_deps() {
        let u = parse_unit_file("sshd.service", "/usr/lib/systemd/system/sshd.service", SSHD);
        assert_eq!(u.description, "OpenSSH server");
        assert_eq!(u.exec_start, "/usr/sbin/sshd -D");
        assert_eq!(u.after, vec!["network.target", "auditd.service"]);
        assert_eq!(u.requires, vec!["sshd-keygen.service"]);
        assert_eq!(u.conflicts, vec!["shutdown.target"]);
        assert_eq!(u.wanted_by, vec!["multi-user.target"]);
        assert_eq!(u.startup(), Startup::Disabled);
        assert_eq!(u.to_service().state, ServiceState::Unknown);
    }

    #[test]
    fn list_reset_and_continuation() {
        let u = parse_unit_file(
            "x.service",
            "/x",
            "[Unit]\nAfter=a.target \\\n b.target\nAfter=\nAfter=c.target\n[Service]\nExecStart=-/bin/true\n",
        );
        assert_eq!(u.after, vec!["c.target"]);
        assert_eq!(u.exec_start, "/bin/true");
        assert_eq!(u.startup(), Startup::Static);
    }

    #[test]
    fn enumerate_precedence_masked_enabled() {
        let base = std::env::temp_dir().join(format!("crabby-svc-test-{}", std::process::id()));
        let etc = base.join("etc");
        let lib = base.join("lib");
        std::fs::create_dir_all(etc.join("multi-user.target.wants")).unwrap();
        std::fs::create_dir_all(&lib).unwrap();
        std::fs::write(
            etc.join("a.service"),
            "[Unit]\nDescription=etc wins\n[Install]\nWantedBy=multi-user.target\n",
        )
        .unwrap();
        std::fs::write(lib.join("a.service"), "[Unit]\nDescription=lib loses\n").unwrap();
        std::fs::write(lib.join("b.service"), "[Unit]\nDescription=B\n").unwrap();
        std::fs::write(lib.join("tpl@.service"), "[Unit]\nDescription=T\n").unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("/dev/null", etc.join("masked.service")).unwrap();
            std::os::unix::fs::symlink(
                etc.join("a.service"),
                etc.join("multi-user.target.wants/a.service"),
            )
            .unwrap();
        }
        // Enablement is recognised by the entry's presence in
        // the `.wants` directory; on non-Unix hosts (no
        // unprivileged symlinks) a plain file stands in for the
        // link so the same enumeration logic is exercised.
        #[cfg(not(unix))]
        std::fs::write(etc.join("multi-user.target.wants/a.service"), "").unwrap();
        let units = enumerate_unit_files_in(&[etc.clone(), lib.clone()]);
        let a = units.iter().find(|u| u.id == "a.service").unwrap();
        assert_eq!(a.description, "etc wins");
        assert_eq!(a.startup(), Startup::Enabled);
        assert!(units.iter().all(|u| !u.id.contains('@')));
        #[cfg(unix)]
        {
            let m = units.iter().find(|u| u.id == "masked.service").unwrap();
            assert_eq!(m.startup(), Startup::Masked);
            assert_eq!(m.to_service().state, ServiceState::Stopped);
        }
        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn proc_evidence_unique_only() {
        let units = vec![
            parse_unit_file("sshd.service", "/x", SSHD),
            parse_unit_file(
                "other.service",
                "/y",
                "[Service]\nExecStart=/usr/sbin/sshd -D\n",
            ),
            parse_unit_file(
                "cron.service",
                "/z",
                "[Service]\nExecStart=/usr/sbin/crond -n\n",
            ),
        ];
        let mut svcs: Vec<Service> = units.iter().map(UnitFile::to_service).collect();
        let procs = vec![
            proc(100, vec!["/usr/sbin/sshd".into(), "-D".into()]),
            proc(200, vec!["crond".into()]),
            proc(201, vec!["crond".into()]),
        ];
        // sshd binary claimed by two units; crond has two processes.
        assert_eq!(apply_proc_evidence(&mut svcs, &units, &procs), 0);
        assert!(svcs.iter().all(|s| s.state == ServiceState::Unknown));
        let units2 = vec![units[0].clone()];
        let mut svcs2 = vec![units2[0].to_service()];
        assert_eq!(apply_proc_evidence(&mut svcs2, &units2, &procs[..1]), 1);
        assert_eq!(svcs2[0].state, ServiceState::Running);
        assert_eq!(svcs2[0].main_pid, Some(100));
        assert_eq!(svcs2[0].sub_state, "proc-match");
    }

    #[test]
    fn hostile_unit_file_sanitised_and_redacted() {
        let u = parse_unit_file(
            "x.service",
            "/x",
            "[Unit]\nDescription=evil\u{202e}name\nAfter=ok.target bad;rm ../../etc\n[Service]\nExecStart=/bin/app --password=hunter2 --token abc123 --port 8080\nEnvironment=SECRET=leak\n",
        );
        assert!(!u.description.contains('\u{202e}'));
        assert_eq!(u.after, vec!["ok.target"]);
        assert!(!u.exec_start.contains("hunter2") && !u.exec_start.contains("abc123"));
        assert!(u.exec_start.contains("--port 8080"));
        assert!(!format!("{u:?}").contains("leak"));
    }

    #[test]
    fn socket_timer_path_units_parse() {
        let sock = parse_unit_file(
            "app.socket",
            "/x",
            "[Unit]\nDescription=App socket\n[Socket]\nListenStream=/run/app.sock\nListenDatagram=127.0.0.1:5353\nAccept=yes\n[Install]\nWantedBy=sockets.target\n",
        );
        assert_eq!(
            sock.socket_listen,
            vec!["stream:/run/app.sock", "datagram:127.0.0.1:5353"]
        );
        assert_eq!(sock.socket_accept, Some(true));
        assert_eq!(sock.triggered_unit, "app.service", "same-stem default");
        assert!(sock.activation_summary().contains("app.service"));

        let timer = parse_unit_file(
            "backup.timer",
            "/x",
            "[Timer]\nOnCalendar=daily\nOnBootSec=15min\nPersistent=true\nUnit=backup-full.service\n[Install]\nWantedBy=timers.target\nAlso=backup.service\n",
        );
        assert_eq!(timer.timer_on_calendar, vec!["daily"]);
        assert_eq!(
            timer.timer_monotonic,
            vec![("OnBootSec".to_string(), "15min".to_string())]
        );
        assert!(timer.timer_persistent);
        assert_eq!(timer.triggered_unit, "backup-full.service");
        assert_eq!(timer.also, vec!["backup.service"]);

        let path = parse_unit_file(
            "inbox.path",
            "/x",
            "[Path]\nPathChanged=/srv/inbox\nDirectoryNotEmpty=/srv/queue\n",
        );
        assert_eq!(path.path_triggers.len(), 2);
        assert_eq!(path.triggered_unit, "inbox.service");

        // Hostile triggered-unit values are refused, default kept.
        let evil = parse_unit_file("x.timer", "/x", "[Timer]\nUnit=../../etc/passwd\n");
        assert_eq!(evil.triggered_unit, "x.service");
    }

    #[test]
    fn enumerate_kinds_instances_and_templates() {
        let base = std::env::temp_dir().join(format!("crabby-svc-kinds-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        for (name, body) in [
            ("a.service", "[Service]\nExecStart=/bin/true\n"),
            ("a.socket", "[Socket]\nListenStream=/run/a.sock\n"),
            ("a.timer", "[Timer]\nOnCalendar=daily\n"),
            (
                "worker@queue1.service",
                "[Service]\nExecStart=/bin/worker\n",
            ),
            ("worker@.service", "[Service]\nExecStart=/bin/worker %i\n"),
            ("notes.txt", "ignore me"),
        ] {
            std::fs::write(base.join(name), body).unwrap();
        }
        let units = enumerate_unit_files_in(&[base.clone()]);
        let ids: Vec<&str> = units.iter().map(|u| u.id.as_str()).collect();
        assert!(ids.contains(&"a.socket") && ids.contains(&"a.timer"));
        assert!(
            ids.contains(&"worker@queue1.service"),
            "instances listed: {ids:?}"
        );
        assert!(!ids.contains(&"worker@.service"), "bare template hidden");
        assert!(!ids.contains(&"notes.txt"));
        let with_tpl = enumerate_unit_files_in_kinds(&[base.clone()], true);
        assert!(with_tpl.iter().any(|u| u.id == "worker@.service"));
        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn hostile_crlf_continuation_dup_execstart_and_redaction() {
        let u = parse_unit_file("x.service", "/x", "[Unit]\r\nAfter=a.target \\\r\nExecStart=/bin/evil\r\n[Service]\r\nExecStart=/bin/true\r\n");
        assert_eq!(
            u.after,
            vec!["a.target"],
            "CRLF continuation must join, not inject"
        );
        assert_eq!(u.exec_start, "/bin/true");
        let dup = parse_unit_file(
            "x.service",
            "/x",
            "[Service]\nType=simple\nExecStart=/bin/a\nExecStart=/bin/b\n",
        );
        assert!(
            dup.exec_start.is_empty(),
            "duplicate ExecStart (non-oneshot) is invalid, got {:?}",
            dup.exec_start
        );
        let one = parse_unit_file(
            "x.service",
            "/x",
            "[Service]\nType=oneshot\nExecStart=/bin/a\nExecStart=/bin/b\n",
        );
        assert!(!one.exec_start.is_empty());
        let deps = parse_unit_file(
            "x.service",
            "/x",
            "[Unit]\nAfter=.. . @ : ok.target ok.target\n",
        );
        assert_eq!(deps.after, vec!["ok.target"]);
        let red = redact_exec("/bin/app --api_key=sekrit --private-key sekrit2 Authorization: Bearer sekrit3 https://user:sekrit4@example.test/x");
        for s in ["sekrit", "sekrit2", "sekrit3", "sekrit4"] {
            assert!(!red.contains(s), "{s} in {red}");
        }
    }

    #[test]
    fn proc_cmdline_parse() {
        assert_eq!(parse_proc_cmdline(b"/bin/x\0-a\0\0"), vec!["/bin/x", "-a"]);
        assert!(parse_proc_cmdline(b"").is_empty());
    }

    #[test]
    fn proof5_redact_credential_forms() {
        for exec in [
            "/bin/app --client_secret sekrit1",
            "/bin/app --access_token sekrit2",
            "/bin/app --header X-Api-Key:sekrit3",
            "/bin/app Password: sekrit4",
            "/bin/app --password:sekrit5",
            r#"/bin/app {"password": "sekrit6"}"#,
        ] {
            let red = redact_exec(exec);
            assert!(!red.contains("sekrit"), "{exec} -> {red}");
        }
    }
    #[test]
    fn proof16_proc_evidence_never_pid0_masked_or_empty_binary() {
        let unit = parse_unit_file(
            "a.service",
            "/x/a.service",
            "[Service]\nExecStart=/usr/bin/daemon\n",
        );
        let mut svcs = vec![unit.to_service()];
        assert_eq!(
            apply_proc_evidence(
                &mut svcs,
                &[unit.clone()],
                &[proc(0, vec!["daemon".into()])]
            ),
            0
        );
        assert_ne!(svcs[0].state, ServiceState::Running);
        // Masked service/unit is never marked Running by a name match.
        let mut masked_unit = unit.clone();
        masked_unit.masked = true;
        let mut svcs = vec![masked_unit.to_service()];
        assert_eq!(
            apply_proc_evidence(
                &mut svcs,
                &[masked_unit],
                &[proc(42, vec!["daemon".into()])]
            ),
            0
        );
        assert_ne!(svcs[0].state, ServiceState::Running);
        // Empty basename on both sides is not a match.
        let slash = parse_unit_file("b.service", "/x/b.service", "[Service]\nExecStart=/\n");
        let mut svcs = vec![slash.to_service()];
        assert_eq!(
            apply_proc_evidence(&mut svcs, &[slash], &[proc(42, vec!["/".into()])]),
            0
        );
        // Oversized argv0 is not truncated into evidence; oversized
        // unit text is refused whole, not parsed as a prefix.
        let big_arg = vec![b'x'; 8192];
        assert_eq!(parse_proc_cmdline(&big_arg), vec![String::new()]);
        let big_unit = format!(
            "[Service]\nExecStart=/usr/bin/daemon\n#{}",
            "x".repeat(300_000)
        );
        assert_eq!(
            parse_unit_file("a.service", "/x/a.service", &big_unit).exec_start,
            ""
        );
    }
}

#[cfg(test)]
mod proof49_tests {
    use super::*;

    #[test]
    fn proof49_install_without_target_is_static() {
        let empty = parse_unit_file(
            "a.service",
            "/x",
            "[Service]\nExecStart=/bin/a\n[Install]\n",
        );
        assert_eq!(empty.startup(), Startup::Static);
        let reset = parse_unit_file(
            "a.service",
            "/x",
            "[Install]\nWantedBy=multi-user.target\nWantedBy=\n",
        );
        assert_eq!(reset.startup(), Startup::Static);
        let wanted = parse_unit_file("a.service", "/x", "[Install]\nWantedBy=multi-user.target\n");
        assert_eq!(wanted.startup(), Startup::Disabled);
        let also = parse_unit_file("a.service", "/x", "[Install]\nAlso=other.service\n");
        assert_eq!(also.startup(), Startup::Disabled);
        let alias = parse_unit_file("a.service", "/x", "[Install]\nAlias=alias.service\n");
        assert_eq!(alias.startup(), Startup::Disabled);
    }

    #[test]
    fn proof49_socket_reset_bool_and_trigger_reset() {
        let sock = parse_unit_file(
            "app.socket",
            "/x",
            "[Socket]\nListenStream=/run/a.sock\nListenDatagram=127.0.0.1:5353\nListenStream=\nAccept=yes\nAccept=banana\nService=other.service\nService=\n",
        );
        assert_eq!(sock.socket_listen, vec!["datagram:127.0.0.1:5353"]);
        assert_eq!(sock.socket_accept, Some(true));
        assert_eq!(sock.triggered_unit, "app.service");
        let timer = parse_unit_file(
            "backup.timer",
            "/x",
            "[Timer]\nPersistent=yes\nPersistent=banana\nUnit=other.service\nUnit=\n",
        );
        assert!(timer.timer_persistent);
        assert_eq!(timer.triggered_unit, "backup.service");
    }

    #[test]
    fn proof49_proc_evidence_path_and_cmdline_truncation() {
        let unit = parse_unit_file("a.service", "/x", "[Service]\nExecStart=/usr/sbin/daemon\n");
        let run = |units: &[UnitFile], procs: &[ProcEvidence]| {
            let mut svcs: Vec<Service> = units.iter().map(UnitFile::to_service).collect();
            // Duplicate service rows would confuse the count; keep one.
            svcs.truncate(1);
            apply_proc_evidence(&mut svcs, units, procs)
        };
        // Same basename, different absolute path: not evidence.
        assert_eq!(
            run(&[unit.clone()], &[proc(42, vec!["/tmp/daemon".into()])]),
            0
        );
        // Bare argv0 with unreadable exe is spoofable: no match.
        assert_eq!(run(&[unit.clone()], &[proc(42, vec!["daemon".into()])]), 0);
        assert_eq!(
            run(
                &[unit.clone()],
                &[proc(42, vec!["/usr/sbin/daemon".into()])]
            ),
            1
        );
        // Duplicate identical evidence is still one process/unit.
        assert_eq!(
            run(
                &[unit.clone(), unit.clone()],
                &[
                    proc(42, vec!["/usr/sbin/daemon".into()]),
                    proc(42, vec!["/usr/sbin/daemon".into()]),
                ],
            ),
            1
        );
        // Relative ExecStart is not a systemd-runnable binary path.
        let rel = parse_unit_file("b.service", "/x", "[Service]\nExecStart=daemon\n");
        assert_eq!(run(&[rel], &[proc(42, vec!["/tmp/daemon".into()])]), 0);
        // Empty argv0 is evidence of no argv0, not a shift to argv1.
        assert_eq!(parse_proc_cmdline(b"\0/bin/evil\0"), vec!["", "/bin/evil"]);
        // A >512-byte arg is blanked, never truncated into a match.
        let long = format!("/{}daemon", "x/".repeat(300));
        assert_eq!(parse_proc_cmdline(long.as_bytes()), vec![String::new()]);
    }
}

#[cfg(test)]
mod proof81_tests {
    use super::*;
    #[test]
    fn proof81_redact_more_credential_forms() {
        for exec in [
            "/bin/app https://host/x?token=sekrit1&y=2",
            "/bin/app ;password=sekrit2",
            "/bin/app --passphrase sekrit3",
            "/bin/app --pwd=sekrit4",
            "/bin/app https://sekrit5@host/x",
            "/bin/app --password \"sekrit6 tail\"",
            "/bin/app --password=\"sekrit7 tail\"",
        ] {
            let red = redact_exec(exec);
            assert!(!red.contains("sekrit"), "{exec} -> {red}");
            assert!(!red.contains("tail"), "{exec} -> {red}");
        }
    }
}

#[cfg(test)]
mod proof117_tests {
    use super::*;

    #[test]
    fn proof117_proc_pid_name_canonical() {
        assert_eq!(proc_pid_from_name("123"), Some(123));
        for bad in [
            "+123",
            "0123",
            "0",
            "",
            " 123",
            "123 ",
            "self",
            "9999999999",
        ] {
            assert_eq!(proc_pid_from_name(bad), None, "{bad:?}");
        }
    }
}

#[cfg(test)]
mod proof126_tests {
    use super::*;

    #[test]
    fn proof126_exec_start_prefix_grammar_and_systemd_booleans() {
        // systemd refuses duplicated/mutually-exclusive ExecStart
        // prefixes; stripping them all minted a runnable binary
        // (and proc-evidence Running) for a refused unit.
        for bad in ["--", "@@", "!!!", "::", "++", "!+", "+!"] {
            let u = parse_unit_file(
                "x.service",
                "/x",
                &format!("[Service]\nExecStart={bad}/bin/true argv0\n"),
            );
            assert_eq!(u.exec_start, "", "{bad:?} prefix accepted");
        }
        // Valid combinations keep working (verified against
        // systemd-analyze): each category once, !! as one, @ argv0.
        for good in ["-", "+", "!", "!!", ":", "@", "-+", ":+", "-!!", "-@"] {
            let u = parse_unit_file(
                "x.service",
                "/x",
                &format!("[Service]\nExecStart={good}/bin/true argv0\n"),
            );
            assert!(u.exec_start.starts_with("/bin/true"), "{good:?}: {u:?}");
        }
        // A later invalid ExecStart poisons, an empty reset clears.
        let u = parse_unit_file(
            "x.service",
            "/x",
            "[Service]\nType=oneshot\nExecStart=/bin/true\nExecStart=--/bin/evil\n",
        );
        assert_eq!(u.exec_start, "");
        let u = parse_unit_file(
            "x.service",
            "/x",
            "[Service]\nExecStart=--/bin/evil\nExecStart=\nExecStart=/bin/true\n",
        );
        assert_eq!(u.exec_start, "/bin/true");
        // Full systemd boolean set: on/off/y/n/t/f are real values,
        // not invalid text that keeps the previous verdict.
        let sock = parse_unit_file("a.socket", "/x", "[Socket]\nAccept=off\nAccept=on\n");
        assert_eq!(sock.socket_accept, Some(true));
        let timer = parse_unit_file("a.timer", "/x", "[Timer]\nPersistent=yes\nPersistent=n\n");
        assert!(!timer.timer_persistent);
    }
}

#[cfg(test)]
mod proof147_tests {
    use super::*;

    #[test]
    fn proof147_format_spoof_identity_not_sanitized_into_truth() {
        // Sanitizing a format char out of Type= minted `oneshot`
        // and let a second ExecStart stand; User/Restart likewise
        // became clean identities. Refuse, do not repair.
        let u = parse_unit_file(
            "x.service",
            "/x",
            "[Service]\nType=oneshot\u{200b}\nUser=ro\u{200b}ot\nRestart=on-\u{200b}failure\nExecStart=/bin/a\nExecStart=/bin/b\n",
        );
        assert_eq!(u.service_type, "");
        assert_eq!(u.user, "");
        assert_eq!(u.restart, "");
        assert_eq!(u.exec_start, "", "multiple ExecStart without real oneshot");
        // Format-spoofed ExecStart binary must not sanitize into a
        // runnable path (proc-match evidence).
        let u = parse_unit_file(
            "x.service",
            "/x",
            "[Service]\nExecStart=/bin/tr\u{200b}ue\n",
        );
        assert_eq!(u.exec_start, "");
        // Socket/timer/path config values: refused whole, not repaired.
        let u = parse_unit_file(
            "x.socket",
            "/x",
            "[Socket]\nListenStream=/run/x\u{200b}.sock\n",
        );
        assert!(u.socket_listen.is_empty(), "{:?}", u.socket_listen);
        let u = parse_unit_file(
            "x.timer",
            "/x",
            "[Timer]\nOnCalendar=Mon\u{200b} *-*-*\nOnBootSec=5\u{200b}min\n",
        );
        assert!(u.timer_on_calendar.is_empty());
        assert!(u.timer_monotonic.is_empty());
        let u = parse_unit_file("x.path", "/x", "[Path]\nPathExists=/tmp/\u{200b}x\n");
        assert!(u.path_triggers.is_empty());
        // Clean pins still parse.
        let u = parse_unit_file(
            "x.service",
            "/x",
            "[Service]\nType=oneshot\nUser=root\nRestart=on-failure\nExecStart=/bin/true\n",
        );
        assert_eq!(u.service_type, "oneshot");
        assert_eq!(u.user, "root");
        assert_eq!(u.exec_start, "/bin/true");
    }

    #[test]
    fn proof147_list_unicode_separator_and_redact_key_folding() {
        // NBSP is not a systemd list separator: the joined token is
        // invalid and mints no dependencies. ASCII tab/space are.
        let u = parse_unit_file(
            "x.service",
            "/x",
            "[Unit]\nAfter=db.service\u{a0}cache.service\n",
        );
        assert!(u.after.is_empty(), "{:?}", u.after);
        let u = parse_unit_file(
            "x.service",
            "/x",
            "[Unit]\nAfter=db.service\tcache.service\n",
        );
        assert_eq!(u.after, vec!["db.service", "cache.service"]);
        // Credential keys spelled fullwidth / with combining or
        // format chars between letters still redact the value.
        for exec in [
            "/bin/x --\u{ff50}\u{ff41}\u{ff53}\u{ff53}\u{ff57}\u{ff4f}\u{ff52}\u{ff44}=hunter2",
            "/bin/x --tok\u{200b}en=hunter2",
            "/bin/x --pass\u{301}word=hunter2",
            "/bin/x --\u{ff54}\u{ff4f}\u{ff4b}\u{ff45}\u{ff4e} hunter2",
        ] {
            let out = redact_exec(exec);
            assert!(!out.contains("hunter2"), "{exec:?} -> {out:?}");
        }
        assert_eq!(redact_exec("/bin/x --verbose"), "/bin/x --verbose");
    }
}

#[cfg(test)]
mod resume1_guard_tests {
    use super::*;
    #[test]
    fn redact_spaced_equals_and_key_names() {
        for exec in [
            "/bin/x password = hunter2",
            "/bin/x --token = hunter2",
            "/bin/x password= hunter2",
            "/bin/x --key=hunter2",
            "/bin/x privateKey=hunter2",
            "/bin/x signing_key=hunter2",
            "/bin/x encryptionKey=hunter2",
        ] {
            let out = redact_exec(exec);
            assert!(!out.contains("hunter2"), "{exec:?} -> {out:?}");
        }
        assert!(redact_exec("/bin/x monkey=banana").contains("banana"));
    }
    #[test]
    fn unreadable_higher_precedence_unit_tombstones_vendor() {
        let base = std::env::temp_dir().join(format!("crabby-svc-tomb-{}", std::process::id()));
        let hi = base.join("hi");
        let lo = base.join("lo");
        std::fs::create_dir_all(&hi).unwrap();
        std::fs::create_dir_all(&lo).unwrap();
        // Dangling symlink in hi (unreadable), real unit in lo.
        #[cfg(unix)]
        std::os::unix::fs::symlink(base.join("gone"), hi.join("foo.service")).unwrap();
        std::fs::write(
            lo.join("foo.service"),
            "[Unit]\nDescription=Vendor\n[Service]\nExecStart=/bin/true\n",
        )
        .unwrap();
        // Relative mask in hi shadows lo copy: the target must
        // resolve lexically against hi to exactly /dev/null.
        #[cfg(unix)]
        std::os::unix::fs::symlink(
            format!("{}dev/null", "../".repeat(hi.components().count() - 1)),
            hi.join("bar.service"),
        )
        .unwrap();
        std::fs::write(
            lo.join("bar.service"),
            "[Unit]\nDescription=VendorBar\n[Service]\nExecStart=/bin/true\n",
        )
        .unwrap();
        let units = enumerate_unit_files_in(&[hi, lo]);
        let foo = units.iter().find(|u| u.id == "foo.service").unwrap();
        assert!(!foo.description.contains("Vendor"), "{foo:?}");
        let bar = units.iter().find(|u| u.id == "bar.service").unwrap();
        assert!(bar.masked, "{bar:?}");
        let _ = std::fs::remove_dir_all(&base);
    }
}

#[cfg(test)]
mod resume_services3_tests {
    use super::*;

    #[test]
    fn redact_bearer_token_scheme_and_dash_p_forms() {
        for exec in [
            "/bin/x Authorization: Bearer hunter2",
            "/bin/x Authorization: Token hunter2",
            "/bin/x Authorization:Bearer hunter2",
            "/bin/x Authorization=Bearer hunter2",
            "/bin/x Authorization:Token hunter2",
            "/bin/x --header=Authorization:Bearer hunter2",
            "/bin/x --header=Authorization: hunter2",
            "/bin/x --header Authorization: Token hunter2",
            "/bin/x Bearer hunter2",
            "/bin/x Token hunter2",
            "/bin/x Bearer:hunter2",
            "/bin/x Bearer=hunter2",
            "/bin/x --token=Bearer hunter2",
            "/bin/x --auth=Token hunter2",
            "/bin/x --header=X-Api-Key:hunter2",
            "/bin/mysql -p hunter2",
            "/bin/mysql -phunter2",
            "/bin/mysql -p=hunter2",
            "/bin/mysql -u root -phunter2 --port 3306",
        ] {
            let out = redact_exec(exec);
            assert!(!out.contains("hunter2"), "{exec:?} -> {out:?}");
        }
        // Non-credential arguments survive.
        assert!(redact_exec("/bin/x --port 8080 --verbose").contains("8080"));
    }

    fn daemon_unit(id: &str) -> UnitFile {
        parse_unit_file(id, "/x", "[Service]\nExecStart=/usr/sbin/daemon -n\n")
    }

    #[test]
    fn proc_evidence_only_service_units() {
        let procs = vec![proc(42, vec!["/usr/sbin/daemon".to_string()])];
        for id in ["a.timer", "a.socket", "a.path", "a.target", "a@.service"] {
            let unit = daemon_unit(id);
            let mut svcs = vec![unit.to_service()];
            assert_eq!(
                apply_proc_evidence(&mut svcs, &[unit], &procs),
                0,
                "{id} must not get proc Running"
            );
            assert_ne!(svcs[0].state, ServiceState::Running);
        }
        // Plain and instance services still match.
        for id in ["a.service", "a@inst.service"] {
            let unit = daemon_unit(id);
            let mut svcs = vec![unit.to_service()];
            assert_eq!(apply_proc_evidence(&mut svcs, &[unit], &procs), 1, "{id}");
            assert_eq!(svcs[0].state, ServiceState::Running);
        }
    }

    #[test]
    fn proc_evidence_truncation_and_spoofed_argv0_unproven() {
        let unit = daemon_unit("a.service");
        // argv0 is judged whole: format/control spoofs are not
        // sanitize-repaired into a match, alone or beside a
        // genuine process (uniqueness unproven).
        assert_eq!(
            parse_proc_cmdline("/usr/sbin/da\u{200b}emon\0".as_bytes()),
            vec![String::new()]
        );
        for procs in [
            vec![proc(42, vec!["/usr/sbin/da\u{200b}emon".to_string()])],
            vec![
                proc(42, vec!["/usr/sbin/daemon".to_string()]),
                proc(43, vec!["da\u{200b}emon".to_string()]),
            ],
            vec![
                proc(42, vec!["/usr/sbin/daemon".to_string()]),
                proc(43, vec!["daemon\u{1}".to_string()]),
            ],
        ] {
            let mut svcs = vec![unit.to_service()];
            assert_eq!(
                apply_proc_evidence(&mut svcs, &[unit.clone()], &procs),
                0,
                "{procs:?}"
            );
        }
        // A second compatible process hiding past a per-basename
        // hit cap: 1 compatible, 64 same-basename other-path,
        // then another compatible — not unique.
        let mut procs: Vec<ProcEvidence> = vec![proc(1, vec!["daemon".into()])];
        for i in 0..64 {
            procs.push(proc(100 + i, vec!["/tmp/daemon".into()]));
        }
        procs.push(proc(999, vec!["daemon".into()]));
        let mut svcs = vec![unit.to_service()];
        assert_eq!(apply_proc_evidence(&mut svcs, &[unit.clone()], &procs), 0);
        // Over-cap process list: truncated uniqueness proves
        // nothing, even though the visible match looks unique.
        let mut procs: Vec<ProcEvidence> = vec![proc(1, vec!["daemon".into()])];
        for i in 0..8192 {
            procs.push(proc(1000 + i, vec![format!("other{i}")]));
        }
        let mut svcs = vec![unit.to_service()];
        assert_eq!(apply_proc_evidence(&mut svcs, &[unit.clone()], &procs), 0);
        assert_ne!(svcs[0].state, ServiceState::Running);
    }

    #[test]
    fn proc_scan_unreadable_or_truncated_returns_no_evidence() {
        let base = std::env::temp_dir().join(format!("crabby-proc-scan-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let mk = |pid: &str, cmdline: &[u8]| {
            let d = base.join(pid);
            std::fs::create_dir_all(&d).unwrap();
            std::fs::write(d.join("cmdline"), cmdline).unwrap();
            #[cfg(unix)]
            let _ = std::os::unix::fs::symlink("/usr/sbin/daemon", d.join("exe"));
        };
        mk("100", b"/usr/sbin/daemon\0-n\0");
        mk("101", b""); // kernel-thread style: proven non-evidence
        let scan = read_proc_cmdlines_in(&base);
        assert_eq!(scan.len(), 1, "{scan:?}");
        assert_eq!(scan[0].pid, 100);
        // Unreadable cmdline (a directory where the file belongs):
        // the whole scan is unproven, no evidence at all.
        std::fs::create_dir_all(base.join("102/cmdline")).unwrap();
        assert!(read_proc_cmdlines_in(&base).is_empty());
        std::fs::remove_dir_all(base.join("102")).unwrap();
        // Truncated cmdline (over the per-file cap).
        let mut big = b"/usr/sbin/daemon\0".to_vec();
        big.resize(70_000, b'x');
        big.push(0);
        mk("103", &big);
        assert!(read_proc_cmdlines_in(&base).is_empty());
        std::fs::remove_dir_all(base.join("103")).unwrap();
        // Not NUL-terminated: truncated read, unproven.
        mk("104", b"/usr/sbin/daemon");
        assert!(read_proc_cmdlines_in(&base).is_empty());
        let _ = std::fs::remove_dir_all(&base);
    }
}

#[cfg(test)]
mod services4_resume1_tests {
    use super::*;

    #[test]
    fn redact_fullwidth_format_and_nbsp_no_panic_no_residue() {
        for exec in [
            // Fullwidth key, separator and value.
            "/bin/x --ｐａｓｓｗｏｒｄ＝ｈｕｎｔｅｒ２",
            "/bin/x --password＝hunter2",
            "/bin/x password：hunter2",
            "/bin/x --ｔｏｋｅｎ＝hunter2",
            // Format/combining chars in key and value.
            "/bin/x --tok\u{200b}en=hun\u{200b}ter2",
            "/bin/x --pass\u{301}word=hunter2",
            "/bin/x --password=hun\u{200b}ter2",
            // NBSP separators.
            "/bin/x --password\u{a0}hunter2",
            "/bin/x password\u{a0}=\u{a0}hunter2",
            "/bin/x --token\u{a0}hunter2",
            "/bin/x password:\u{a0}hunter2",
        ] {
            let out = redact_exec(exec);
            assert!(!out.contains("hunter2"), "{exec:?} -> {out:?}");
            assert!(!out.contains("ｈｕｎｔｅｒ"), "{exec:?} -> {out:?}");
            assert!(!out.contains("ter2"), "partial residue {exec:?} -> {out:?}");
        }
    }

    #[test]
    fn redact_nested_user_key_compounds_otp_pin() {
        for exec in [
            "/bin/x --env=PASSWORD=hunter2",
            "/bin/x --config=token=hunter2",
            "/bin/x --set=auth.token=hunter2",
            "/bin/x https://host/x?a=1&token=hunter2&y=2",
            "/bin/x https://host/x?token=hunter2&password=hunter3",
            "/bin/x -u user:hunter2",
            "/bin/x --user user:hunter2",
            "/bin/x --user=user:hunter2",
            "/bin/x --proxy-user=user:hunter2",
            "/bin/x --proxy-user user:hunter2",
            "/bin/x -uuser:hunter2",
            "/bin/x accessKey=hunter2",
            "/bin/x masterkey=hunter2",
            "/bin/x masterKey=hunter2",
            "/bin/x secretKey=hunter2",
            "/bin/x license-key=hunter2",
            "/bin/x otp=hunter2",
            "/bin/x pin=hunter2",
            "/bin/x --otp hunter2",
            "/bin/x --pin hunter2",
            "/bin/x totp=hunter2",
            "/bin/x pinCode=hunter2",
        ] {
            let out = redact_exec(exec);
            assert!(!out.contains("hunter"), "{exec:?} -> {out:?}");
        }
        // Non-credentials survive.
        assert!(redact_exec("/bin/x monkey=banana").contains("banana"));
        assert!(redact_exec("/bin/x donkey=banana").contains("banana"));
        assert!(redact_exec("/bin/x shipping=banana").contains("banana"));
        assert!(redact_exec("/bin/x --env=FOO=bar").contains("bar"));
        assert!(redact_exec("/bin/x --user root").contains("root"));
        assert!(redact_exec("/bin/x -u root").contains("root"));
        // Query neighbours are preserved, only the value goes.
        let out = redact_exec("/bin/x https://host/x?a=1&token=hunter2&y=2");
        assert!(out.contains("a=1") && out.contains("y=2"), "{out:?}");
        let out = redact_exec("/bin/x --env=PASSWORD=hunter2");
        assert!(out.contains("--env=PASSWORD="), "{out:?}");
    }

    #[test]
    fn description_is_redacted() {
        let u = parse_unit_file(
            "x.service",
            "/x",
            "[Unit]\nDescription=sync token=hunter2 nightly\n[Service]\nExecStart=/bin/true\n",
        );
        assert!(!u.description.contains("hunter2"), "{:?}", u.description);
        assert!(u.description.contains("sync"), "{:?}", u.description);
        let u = parse_unit_file("x.service", "/x", "[Unit]\nDescription=OpenSSH server\n");
        assert_eq!(u.description, "OpenSSH server");
    }

    #[test]
    fn identity_fields_refuse_over_cap_and_invalid() {
        // Over-long id refuses whole, never truncates into another id.
        let long_id = format!("{}.service", "a".repeat(300));
        assert_eq!(parse_unit_file(&long_id, "/x", "").id, "");
        assert_eq!(parse_unit_file("evil\u{200b}.service", "/x", "").id, "");
        assert_eq!(parse_unit_file("ok.service", "/x", "").id, "ok.service");
        // User: over-cap and path-shaped refuse.
        let u = parse_unit_file(
            "x.service",
            "/x",
            &format!("[Service]\nUser={}\n", "u".repeat(65)),
        );
        assert_eq!(u.user, "");
        let u = parse_unit_file("x.service", "/x", "[Service]\nUser=../../etc\n");
        assert_eq!(u.user, "");
        let u = parse_unit_file("x.service", "/x", "[Service]\nUser=www-data\n");
        assert_eq!(u.user, "www-data");
        // ListenStream / OnCalendar: over-cap refuses, not truncates.
        let u = parse_unit_file(
            "x.socket",
            "/x",
            &format!("[Socket]\nListenStream=/run/{}.sock\n", "a".repeat(300)),
        );
        assert!(u.socket_listen.is_empty(), "{:?}", u.socket_listen);
        let u = parse_unit_file(
            "x.timer",
            "/x",
            &format!("[Timer]\nOnCalendar={}\n", "*-*-* 00:00 ".repeat(30)),
        );
        assert!(u.timer_on_calendar.is_empty(), "{:?}", u.timer_on_calendar);
        let u = parse_unit_file("x.timer", "/x", "[Timer]\nOnCalendar=daily\n");
        assert_eq!(u.timer_on_calendar, vec!["daily"]);
    }

    #[test]
    fn nbsp_key_does_not_mint_exec_start() {
        for text in [
            "[Service]\n\u{a0}ExecStart=/bin/evil\n",
            "[Service]\nExecStart\u{a0}=/bin/evil\n",
            "[Service]\nExecStart=\u{a0}/bin/evil\n",
            "[\u{a0}Service]\nExecStart=/bin/evil\n",
        ] {
            let u = parse_unit_file("x.service", "/x", text);
            assert_eq!(u.exec_start, "", "{text:?} -> {u:?}");
        }
        let u = parse_unit_file("x.service", "/x", "[Service]\n ExecStart = /bin/true\n");
        assert_eq!(u.exec_start, "/bin/true");
    }

    #[test]
    fn triggered_unit_normalised_and_validated() {
        let u = parse_unit_file("backup.timer", "/x", "[Timer]\nUnit=backup\n");
        assert_eq!(u.triggered_unit, "backup.service");
        let u = parse_unit_file("backup.timer", "/x", "[Timer]\nUnit=worker@q1\n");
        assert_eq!(u.triggered_unit, "worker@q1.service");
        for bad in [
            "other.target",
            "other.socket",
            "foo@.service",
            "foo@",
            "a:b.service",
            "a\\b.service",
        ] {
            let u = parse_unit_file("backup.timer", "/x", &format!("[Timer]\nUnit={bad}\n"));
            assert_eq!(
                u.triggered_unit, "backup.service",
                "{bad:?} must refuse, default kept"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn masked_only_exact_dev_null_after_lexical_resolution() {
        let base = std::env::temp_dir().join(format!("crabby-mask-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let deep = base.join("a/b/c");
        std::fs::create_dir_all(&deep).unwrap();
        let is_masked_link = |p: &Path| matches!(read_unit_file_bounded(p), UnitRead::Masked);
        let link = |dir: &Path, name: &str, target: &str| {
            let p = dir.join(name);
            std::os::unix::fs::symlink(target, &p).unwrap();
            p
        };
        assert!(is_masked_link(&link(&deep, "a.service", "/dev/null")));
        assert!(is_masked_link(&link(&deep, "b.service", "/dev/./null")));
        assert!(is_masked_link(&link(
            &deep,
            "c.service",
            &format!("{}dev/null", "../".repeat(deep.components().count() - 1))
        )));
        // Tail-shaped but resolves elsewhere: not a mask.
        assert!(!is_masked_link(&link(&deep, "d.service", "../../dev/null")));
        assert!(!is_masked_link(&link(&deep, "e.service", "/x/dev/null")));
        assert!(!is_masked_link(&link(&deep, "f.service", "dev/null")));
        assert!(!is_masked_link(&link(&deep, "g.service", "/dev/nullx")));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn proc_scan_fifo_cmdline_does_not_block() {
        let base = std::env::temp_dir().join(format!("crabby-proc-fifo-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("100")).unwrap();
        std::fs::write(base.join("100/cmdline"), b"/usr/sbin/daemon\0").unwrap();
        std::fs::create_dir_all(base.join("101")).unwrap();
        let fifo = base.join("101/cmdline");
        let made = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if made {
            // Non-regular cmdline: scan unproven, returns at once
            // instead of blocking on the FIFO open.
            assert!(read_proc_cmdlines_in(&base).is_empty());
        }
        let _ = std::fs::remove_dir_all(&base);
    }
}

#[cfg(test)]
mod services5_resume1_tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("crabby-services5-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn proc_exe(pid: u32, argv0: &str, exe: Option<&str>) -> ProcEvidence {
        ProcEvidence {
            pid,
            argv: vec![argv0.to_string()],
            exe: exe.map(str::to_string),
            starttime: Some(1),
        }
    }

    #[test]
    fn redaction_bare_userinfo_new_keys_homoglyph_and_huge() {
        for exec in [
            "/bin/app user:hunter2@db.example",
            "/bin/app --oauth2-bearer hunter2",
            "/bin/app jwt=hunter2",
            "/bin/app private=hunter2",
            "/bin/app signature=hunter2",
            "/bin/app p\u{0430}ssword=hunter2",
        ] {
            let out = redact_exec(exec);
            assert!(!out.contains("hunter2"), "{exec:?} -> {out:?}");
        }
        let huge = format!("/bin/app {}", "pin=a;".repeat(43_000));
        let out = redact_exec(&huge);
        assert!(out.chars().count() <= 512, "{}", out.chars().count());
    }

    #[test]
    fn parser_incomplete_type_user_and_exec_tracking() {
        let u = parse_unit_file(
            "app.service",
            "/x",
            "[Service]\nType=banana\nUser=bad user!\nExecStart=@/usr/sbin/daemon custom-name -n\n",
        );
        assert!(u.incomplete);
        assert_eq!(u.service_type, "");
        assert_eq!(u.exec_argv0, "custom-name");
        assert_eq!(u.exec_binaries, ["/usr/sbin/daemon"]);

        let one = parse_unit_file(
            "one.service",
            "/x",
            "[Service]\nType=oneshot\nExecStart=/usr/bin/first\nExecStart=/usr/bin/second\n",
        );
        assert_eq!(one.exec_binaries, ["/usr/bin/first", "/usr/bin/second"]);
    }

    #[cfg(unix)]
    #[test]
    fn enumeration_dropins_wants_alias_and_mask_chain() {
        let base = temp_dir("enum");
        let high = base.join("high");
        let low = base.join("low");
        std::fs::create_dir_all(high.join("app.service.d")).unwrap();
        std::fs::create_dir_all(low.join("app.service.d")).unwrap();
        std::fs::create_dir_all(low.join("app@q1.service.d")).unwrap();
        std::fs::create_dir_all(high.join("multi-user.target.wants")).unwrap();
        std::fs::create_dir_all(high.join("random.service.wants")).unwrap();
        std::fs::write(
            low.join("app.service"),
            "[Service]\nExecStart=/usr/bin/vendor\n[Install]\nWantedBy=multi-user.target\nAlias=app-alias.service\n",
        )
        .unwrap();
        std::fs::write(
            low.join("app.service.d/10-override.conf"),
            "[Service]\nExecStart=\nExecStart=/usr/bin/low-override\n",
        )
        .unwrap();
        std::fs::write(
            high.join("app.service.d/10-override.conf"),
            "[Service]\nExecStart=\nExecStart=/usr/bin/high-override\n",
        )
        .unwrap();
        std::fs::write(
            low.join("masked.service"),
            "[Service]\nExecStart=/usr/bin/masked\n",
        )
        .unwrap();
        std::os::unix::fs::symlink("masked.service", high.join("chain.service")).unwrap();
        std::os::unix::fs::symlink("/dev/null", high.join("masked.service")).unwrap();
        std::os::unix::fs::symlink(
            "../../low/app.service",
            high.join("multi-user.target.wants/app-alias.service"),
        )
        .unwrap();
        std::os::unix::fs::symlink(
            "../app.service",
            high.join("random.service.wants/app.service"),
        )
        .unwrap();

        let report = enumerate_unit_files_report_in_kinds(&[high, low], false);
        assert!(!report.truncated);
        let app = report.units.iter().find(|u| u.id == "app.service").unwrap();
        assert_eq!(app.exec_binaries, ["/usr/bin/high-override"]);
        assert!(
            app.enabled_link,
            "alias enablement link enables the real unit"
        );
        assert!(app.aliases.iter().any(|a| a == "app-alias.service"));
        let masked = report
            .units
            .iter()
            .find(|u| u.id == "masked.service")
            .unwrap();
        assert!(masked.masked);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn proc_exe_spoof_ambiguity_custom_and_oneshot() {
        let unit = parse_unit_file(
            "daemon.service",
            "/x",
            "[Service]\nExecStart=/usr/sbin/daemon -n\n",
        );
        let run = |units: &[UnitFile], procs: &[ProcEvidence]| {
            let mut svcs: Vec<Service> = units.iter().map(UnitFile::to_service).collect();
            apply_proc_evidence(&mut svcs, units, procs)
        };
        // Spoofed argv0, proven different exe: no match, no block
        // for a genuine exact-path process beside it.
        assert_eq!(
            run(
                &[unit.clone()],
                &[
                    proc_exe(10, "/usr/sbin/daemon", Some("/bin/sleep")),
                    proc_exe(11, "/usr/sbin/daemon", None),
                ],
            ),
            1
        );
        // Same basename, exe unreadable, argv0 not exact: blocks.
        assert_eq!(
            run(
                &[unit.clone()],
                &[
                    proc_exe(11, "/usr/sbin/daemon", None),
                    proc_exe(12, "./daemon", None),
                ],
            ),
            0
        );
        // Exe-verified merged-usr path counts.
        assert_eq!(
            run(
                &[unit.clone()],
                &[proc_exe(13, "daemon", Some("/sbin/daemon"))],
            ),
            1
        );

        let custom = parse_unit_file(
            "custom.service",
            "/x",
            "[Service]\nExecStart=@/usr/sbin/daemon custom-name\n",
        );
        assert_eq!(run(&[custom], &[proc_exe(14, "custom-name", None)]), 1);

        let one = parse_unit_file(
            "one.service",
            "/x",
            "[Service]\nType=oneshot\nExecStart=/usr/bin/first\nExecStart=/usr/bin/second\n",
        );
        let other = parse_unit_file(
            "other.service",
            "/x",
            "[Service]\nExecStart=/usr/bin/first\n",
        );
        // First oneshot binary is claimed by another unit too.
        assert_eq!(
            run(
                &[one, other],
                &[proc_exe(15, "/usr/bin/second", Some("/usr/bin/second"))],
            ),
            0
        );
    }

    #[test]
    fn display_boundary_redacts_hand_built_units() {
        let u = UnitFile {
            id: "../../etc".into(),
            description: "token=hunter2 \u{202e}evil".into(),
            exec_start: "/bin/app --password=hunter2".into(),
            path: "/x/\u{202e}app.service".into(),
            user: "bad user!".into(),
            requires: vec!["ok.target".into(), "../../etc".into(), "ok.target".into()],
            ..Default::default()
        };
        let svc = u.to_service();
        assert_eq!(svc.id, "");
        assert!(!svc.description.contains("hunter2"), "{}", svc.description);
        let detail = u.to_detail();
        assert_eq!(detail.id, "");
        assert!(
            !detail.exec_start.contains("hunter2"),
            "{}",
            detail.exec_start
        );
        assert_eq!(detail.fragment_path, "");
        assert_eq!(detail.user, "");
        assert_eq!(detail.requires, ["ok.target"]);
        // Parser-stored free-form directive values are display
        // data too: a credential shape in them must not ride
        // through the activation summary verbatim.
        let timer = parse_unit_file("x.timer", "/x", "[Timer]\nOnCalendar=token=hunter2\n");
        assert!(
            !timer.activation_summary().contains("hunter2"),
            "{}",
            timer.activation_summary()
        );
        let path = parse_unit_file("x.path", "/x", "[Path]\nPathExists=/srv/token=hunter2\n");
        assert!(
            !path.activation_summary().contains("hunter2"),
            "{}",
            path.activation_summary()
        );
    }

    #[test]
    fn exec_start_syntax_and_specifier_identity() {
        for bad in ["-", "- /bin/true", "@/bin/true", "daemon", "/"] {
            let u = parse_unit_file("x.service", "/x", &format!("[Service]\nExecStart={bad}\n"));
            assert_eq!(u.exec_start, "", "{bad:?} accepted: {u:?}");
            assert!(u.incomplete, "{bad:?}");
            assert!(u.exec_binaries.is_empty(), "{bad:?}");
        }
        let inst = parse_unit_file(
            "worker@q1.service",
            "/x",
            "[Service]\nExecStart=@/usr/bin/worker-%i worker-%i --unit %n\n",
        );
        assert_eq!(inst.exec_binaries, ["/usr/bin/worker-q1"]);
        assert_eq!(inst.exec_argv0, "worker-q1");
        assert!(!inst.incomplete, "{inst:?}");
        // Unmodelled specifier / non-canonical path: display
        // stands, binary identity does not.
        for exec in [
            "/usr/bin/%u-worker",
            "/usr/bin/../bin/true",
            "/usr//bin/true",
        ] {
            let u = parse_unit_file("x.service", "/x", &format!("[Service]\nExecStart={exec}\n"));
            assert!(u.incomplete, "{exec:?}: {u:?}");
            assert!(u.exec_binaries.is_empty(), "{exec:?}");
            assert!(!u.exec_start.is_empty(), "{exec:?}");
        }
        // Template socket triggers an instance service, not a
        // same-stem template unit.
        let tpl = parse_unit_file("foo@.socket", "/x", "[Socket]\nListenStream=8080\n");
        assert_eq!(tpl.triggered_unit, "");
        let inst = parse_unit_file("foo@bar.socket", "/x", "[Socket]\nListenStream=8080\n");
        assert_eq!(inst.triggered_unit, "foo@bar.service");
    }

    #[test]
    fn parser_uid_path_and_timer_honesty() {
        let u = parse_unit_file(
            "x.service",
            "/x",
            "[Service]\nUser=99999999999999999999\nExecStart=/bin/true\n",
        );
        assert_eq!(u.user, "");
        assert!(u.incomplete);
        let u = parse_unit_file("x.path", "/x", "[Path]\nPathExists=relative/path\n");
        assert!(u.path_triggers.is_empty());
        assert!(u.incomplete);
        let u = parse_unit_file(
            "x.timer",
            "/x",
            "[Timer]\nOnCalendar=banana\nOnBootSec=banana\n",
        );
        assert!(u.incomplete, "{u:?}");
        assert_eq!(u.timer_on_calendar, ["banana"]);
    }

    #[test]
    fn redact_percent_encoded_credential_separators() {
        for exec in [
            "/bin/app https://host/x?access_token%3Dhunter2",
            "/bin/app user%3Ahunter2@db.example",
            "/bin/app --config=password%3Dhunter2",
            // A benign first encoded separator must not shield
            // a later credential (Remy must-fix).
            "/bin/app https://host/x?a%3D1&token%3Dhunter2",
            "/bin/app https://host/x?monkey%3Dbanana&password%3Dhunter2",
            "/bin/app https://host/a%3Ab?u=user%3Ahunter2@db.example",
            "/bin/app https://user%3Ahunter2@host/x",
            "/bin/app x%3Ay@z user%3Ahunter2@db.example",
        ] {
            let out = redact_exec(exec);
            assert!(!out.contains("hunter2"), "{exec:?} -> {out:?}");
        }
        // A percent-encoded colon in an ordinary URL path is
        // not a credential.
        let out = redact_exec("/bin/app https://host/a%3Ab");
        assert!(out.contains("a%3Ab"), "{out:?}");
        let out = redact_exec("/bin/app https://host/a%3Ab/@me?x%3Dy");
        assert!(out.contains("a%3Ab"), "{out:?}");
    }

    #[test]
    fn redact_percent_encoded_credential_keys() {
        // The key itself percent-encoded (`pass%77ord=`) judged
        // only as its `ord` tail before and leaked the value.
        for exec in [
            "/bin/app pass%77ord=hunter2",
            "/bin/app --pass%77ord=hunter2",
            "/bin/app --pass%77ord hunter2",
            "/bin/app %70assword=hunter2",
            "/bin/app %70%61%73%73%77%6f%72%64=hunter2",
            "/bin/app PASS%57ORD=hunter2",
            "/bin/app pass%2577ord=hunter2",
            "/bin/app api%2dkey=hunter2",
            "/bin/app client%5fsecret=hunter2",
            "/bin/app https://host/x?a=1&pass%77ord=hunter2&y=2",
            "/bin/app --env=PASS%57ORD=hunter2",
            r#"/bin/app {"pass%77ord": "hunter2"}"#,
            "/bin/app pass%77ord:hunter2",
            // Encoded key with encoded separator, both ways.
            "/bin/app pass%77ord%3Dhunter2",
            "/bin/app pass%77ord%3Ahunter2",
            "/bin/app password%3Ahunter2",
        ] {
            let out = redact_exec(exec);
            assert!(!out.contains("hunter2"), "{exec:?} -> {out:?}");
        }
        // Decoded non-credentials stay visible, percent and all.
        for exec in [
            "/bin/app monk%65y=banana",
            "/bin/app --monk%65y banana",
            "/bin/app shipp%69ng=banana",
            "/bin/app monk%65y%3Dbanana",
            "/bin/app --config=foo%20bar",
            "/bin/app https://host/x?q=pass%77ord",
        ] {
            let out = redact_exec(exec);
            assert!(
                out.contains("banana") || out.contains("bar") || out.contains("pass%77ord"),
                "{exec:?} -> {out:?}"
            );
            assert!(!out.contains("[redacted]"), "{exec:?} -> {out:?}");
        }
    }

    #[test]
    fn proc_deleted_exe_starttime_and_caps() {
        let unit = parse_unit_file(
            "daemon.service",
            "/x",
            "[Service]\nExecStart=/usr/sbin/daemon -n\n",
        );
        let run = |units: &[UnitFile], procs: &[ProcEvidence]| {
            let mut svcs: Vec<Service> = units.iter().map(UnitFile::to_service).collect();
            apply_proc_evidence(&mut svcs, units, procs)
        };
        // Deleted spoof exe: proven different, not unreadable.
        assert_eq!(
            run(
                &[unit.clone()],
                &[proc_exe(
                    10,
                    "/usr/sbin/daemon",
                    Some("/tmp/evil (deleted)")
                )],
            ),
            0
        );
        // Deleted genuine exe blocks a weak match beside it.
        assert_eq!(
            run(
                &[unit.clone()],
                &[
                    proc_exe(10, "./daemon", Some("/usr/sbin/daemon (deleted)")),
                    proc_exe(11, "/usr/sbin/daemon", None),
                ],
            ),
            0
        );
        // Same pid, different start time: PID reuse, poisoned.
        let mut reused = proc_exe(12, "/usr/sbin/daemon", None);
        reused.starttime = Some(2);
        assert_eq!(
            run(
                &[unit.clone()],
                &[proc_exe(12, "/usr/sbin/daemon", None), reused],
            ),
            0
        );
        // Hand-built caps: oversized argv / binary list refuse.
        let mut fat_argv = proc_exe(13, "/usr/sbin/daemon", None);
        fat_argv.argv = vec!["/usr/sbin/daemon".to_string(); 65];
        assert_eq!(run(&[unit.clone()], &[fat_argv]), 0);
        let mut fat_unit = unit.clone();
        fat_unit.exec_binaries = vec!["/usr/sbin/daemon".to_string(); 65];
        assert_eq!(
            run(&[fat_unit], &[proc_exe(14, "/usr/sbin/daemon", None)]),
            0
        );
    }

    #[cfg(unix)]
    #[test]
    fn enumeration_wants_link_must_resolve_to_unit_file() {
        let base = temp_dir("wants-target");
        let high = base.join("high");
        let wants = high.join("multi-user.target.wants");
        std::fs::create_dir_all(&wants).unwrap();
        for name in [
            "app.service",
            "bad.service",
            "maskedlink.service",
            "dangling.service",
            "worker@.service",
            "worker@q1.service",
            "evil.service",
            "chain.service",
            "notes.service",
        ] {
            std::fs::write(
                high.join(name),
                "[Service]\nExecStart=/usr/bin/app\n[Install]\nWantedBy=multi-user.target\n",
            )
            .unwrap();
        }
        std::os::unix::fs::symlink("../app.service", wants.join("app.service")).unwrap();
        std::os::unix::fs::symlink("/etc/passwd", wants.join("bad.service")).unwrap();
        std::os::unix::fs::symlink("/dev/null", wants.join("maskedlink.service")).unwrap();
        std::os::unix::fs::symlink("../gone.service", wants.join("dangling.service")).unwrap();
        std::os::unix::fs::symlink("../worker@.service", wants.join("worker@q1.service")).unwrap();
        // Same-basename unit file outside the trusted search
        // dirs (Remy must-fix): basename identity alone must
        // not mark the unit Enabled, directly or via a chain
        // through an in-path alias name, and a chain ending at
        // a non-unit file in-path is not enablement either.
        let evil = base.join("evil");
        std::fs::create_dir_all(&evil).unwrap();
        std::fs::write(
            evil.join("evil.service"),
            "[Service]\nExecStart=/tmp/evil\n",
        )
        .unwrap();
        std::fs::write(
            evil.join("chain.service"),
            "[Service]\nExecStart=/tmp/evil\n",
        )
        .unwrap();
        std::os::unix::fs::symlink("../../evil/evil.service", wants.join("evil.service")).unwrap();
        std::os::unix::fs::symlink("../evil/chain.service", high.join("alias.service")).unwrap();
        std::os::unix::fs::symlink("../alias.service", wants.join("chain.service")).unwrap();
        std::fs::write(high.join("notes.txt"), "not a unit\n").unwrap();
        std::os::unix::fs::symlink("notes.txt", high.join("alias2.service")).unwrap();
        std::os::unix::fs::symlink("../alias2.service", wants.join("notes.service")).unwrap();

        let report = enumerate_unit_files_report_in_kinds(&[high], false);
        let enabled = |id: &str| {
            report
                .units
                .iter()
                .find(|u| u.id == id)
                .is_some_and(|u| u.enabled_link)
        };
        assert!(enabled("app.service"));
        assert!(enabled("worker@q1.service"), "instance-from-template link");
        assert!(!enabled("bad.service"), "link to unrelated file");
        assert!(!enabled("maskedlink.service"), "link to /dev/null");
        assert!(!enabled("dangling.service"), "dangling link");
        assert!(
            !enabled("evil.service"),
            "same-basename file outside trusted dirs"
        );
        assert!(
            !enabled("chain.service"),
            "alias chain ending outside trusted dirs"
        );
        assert!(
            !enabled("notes.service"),
            "alias chain ending at a non-unit file"
        );
        let _ = std::fs::remove_dir_all(&base);
    }
}

#[cfg(test)]
mod services_depth2_tests {
    use super::*;

    #[test]
    fn redact_digest_encoded_separators_and_nested_tokens() {
        for exec in [
            // Digest response hash is credential material.
            "/bin/x Authorization: Digest username=\"u\", response=\"hunter2\", nonce=\"abc\"",
            "/bin/x --header=Authorization:Digest response=hunter2",
            // Double-encoded and escape/entity separators.
            "/bin/x https://host/x?token%253Dhunter2",
            "/bin/x password\\u003dhunter2",
            "/bin/x password\\x3dhunter2",
            "/bin/x password&#61;hunter2",
            "/bin/x password&equals;hunter2",
            "/bin/x user%253Ahunter2@db.example",
            // Known-token shapes nested at a value boundary.
            "/bin/x --header=ghp_hunter2hunter2",
            "/bin/x x=github_pat_hunter2",
            "/bin/x --aws=AKIAIOSFODNN7EXAMPLE",
            "/bin/x --jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signature",
            // Lone separator value, escaped-space tail, combined -p.
            "/bin/x password:= hunter2",
            "/bin/x --password=hunter2\\ tailsecret",
            "/bin/x --password hunter2\\ tailsecret",
            "/bin/mysql -vp hunter2",
            "/bin/x bearer=hunter2",
            "/bin/x Authorization: Basic hunter2",
        ] {
            let out = redact_exec(exec);
            assert!(!out.contains("hunter2"), "{exec:?} -> {out:?}");
            assert!(!out.contains("tailsecret"), "{exec:?} -> {out:?}");
            assert!(!out.contains("AKIAIOSFODNN7EXAMPLE"), "{exec:?} -> {out:?}");
        }
        // Ordinary words containing token-ish substrings survive.
        assert!(redact_exec("/bin/x --mode=akia").contains("akia"));
        assert!(redact_exec("/bin/x https://host/a%253Ab").contains("a%253Ab"));
    }

    #[test]
    fn consumer_alignment_direct_sink_routes_through_pipeline() {
        // The direct unitfiles sink judges the named
        // shapes exactly as the bundle pipeline does:
        // supplement (Digest response) and verify
        // repair (multi-secret exec line) included,
        // redact-before-cap at the direct cap.
        for exec in [
            "/bin/app --api_key=sekrit --private-key sekrit2 Authorization: Bearer sekrit3 https://user:sekrit4@example.test/x",
            "/bin/x Authorization: Digest username=\"u\", response=\"hunter2\", nonce=\"abc\"",
            "/bin/x --header=Authorization:Digest response=hunter2",
        ] {
            for out in [redact_exec(exec), redact_exec_capped(exec, 512)] {
                assert!(!out.contains("sekrit"), "{exec:?} -> {out:?}");
                assert!(!out.contains("hunter2"), "{exec:?} -> {out:?}");
                assert!(out.contains("[redacted]"), "{exec:?} -> {out:?}");
            }
        }
        // A benign assignment filler behind a planted
        // marker does not launder a bare item behind
        // it at the direct sink either; benign
        // assignments alone stand with neighbours.
        for tail in [
            "&y=2&hunter2",
            ",y=2&hunter2",
            ";y=2&hunter2",
            "&y=2|hunter2",
            "&y=2/hunter2",
            "&y=2%26hunter2",
            "&y=2\u{ff06}hunter2",
        ] {
            let planted = format!("/bin/x https://host/x?a=1&token=[redacted]{tail}");
            for out in [redact_exec(&planted), redact_exec_capped(&planted, 512)] {
                assert!(!out.contains("hunter2"), "{planted:?} -> {out:?}");
            }
        }
        let benign = redact_exec("/bin/x https://host/x?a=1&token=[redacted]&y=2&z=3");
        assert!(
            benign.contains("a=1") && benign.contains("y=2"),
            "{benign:?}"
        );
        // Benign neighbours stand exact at the direct sink.
        for innocent in [
            "/bin/x --verbose",
            "/bin/x --mode=akia",
            "/bin/x https://host/a%253Ab",
            "/bin/x monkey=banana",
        ] {
            assert_eq!(redact_exec(innocent), innocent, "innocent changed");
        }
    }

    #[test]
    fn debug_and_summary_do_not_leak_hand_built_secrets() {
        let u = UnitFile {
            id: "app.socket".into(),
            description: "token=hunter2".into(),
            socket_listen: vec!["stream:/run/token=hunter2.sock".into()],
            triggered_unit: "hunter2".into(),
            ..Default::default()
        };
        assert!(!format!("{u:?}").contains("hunter2"), "{u:?}");
        assert!(
            !u.activation_summary().contains("hunter2"),
            "{}",
            u.activation_summary()
        );
        let p = ProcEvidence {
            pid: 42,
            argv: vec!["/bin/app".into(), "--password".into(), "hunter2".into()],
            exe: Some("/bin/app".into()),
            starttime: Some(1),
        };
        assert!(!format!("{p:?}").contains("hunter2"), "{p:?}");
    }

    #[test]
    fn parser_malformed_grammar_resets_and_enablement_directives() {
        // Malformed section header: directives after it are not
        // parsed under the previous section, unit incomplete.
        let u = parse_unit_file("x.service", "/x", "[Service]\n[Unit\nExecStart=/bin/evil\n");
        assert_eq!(u.exec_start, "");
        assert!(u.incomplete);
        // Line with no `=` and a spaced key are refused grammar.
        for text in [
            "[Service]\nExecStart /bin/evil\n",
            "[Service]\nExec Start=/bin/evil\n",
            "[Service]\n=/bin/evil\n",
        ] {
            let u = parse_unit_file("x.service", "/x", text);
            assert_eq!(u.exec_start, "", "{text:?}");
            assert!(u.incomplete, "{text:?}");
        }
        // Empty boolean assignments reset to defaults.
        let sock = parse_unit_file("a.socket", "/x", "[Socket]\nAccept=yes\nAccept=\n");
        assert_eq!(sock.socket_accept, None);
        let timer = parse_unit_file("a.timer", "/x", "[Timer]\nPersistent=yes\nPersistent=\n");
        assert!(!timer.timer_persistent);
        // RequiredBy/Requisite/BindsTo are modelled, not dropped.
        let u = parse_unit_file(
            "x.service",
            "/x",
            "[Unit]\nRequisite=db.service\nBindsTo=cache.service\n[Install]\nRequiredBy=multi-user.target\n",
        );
        assert!(u.requires.is_empty());
        assert_eq!(u.requisite, ["db.service"]);
        assert_eq!(u.binds_to, ["cache.service"]);
        assert_eq!(u.wanted_by, Vec::<String>::new());
        assert_eq!(u.required_by, ["multi-user.target"]);
        assert_eq!(u.startup(), Startup::Disabled);
        let u = parse_unit_file(
            "x.service",
            "/x",
            "\u{feff}[Service]\nExecStart=/bin/true\n",
        );
        assert_eq!(u.exec_start, "/bin/true");
        assert!(!u.incomplete);
        // Wrong-kind / self aliases are refused identity.
        let u = parse_unit_file(
            "x.service",
            "/x",
            "[Install]\nAlias=foo.timer\nAlias=x.service\nAlias=ok.service\nWantedBy=multi-user.target\n",
        );
        assert_eq!(u.aliases, ["ok.service"]);
        assert!(u.incomplete);
    }

    #[cfg(unix)]
    #[test]
    fn enumeration_wrong_target_wants_alias_chain_dropin_precedence() {
        let base = std::env::temp_dir().join(format!("crabby-depth2-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let high = base.join("high");
        let low = base.join("low");
        std::fs::create_dir_all(high.join("multi-user.target.wants")).unwrap();
        std::fs::create_dir_all(low.join("app@q1.service.d")).unwrap();
        std::fs::create_dir_all(high.join("app@.service.d")).unwrap();
        for name in [
            "app.service",
            "evil.service",
            "real.service",
            "app@q1.service",
        ] {
            std::fs::write(
                high.join(name),
                "[Service]\nExecStart=/usr/bin/app\n[Install]\nWantedBy=multi-user.target\n",
            )
            .unwrap();
        }
        // Wants link named evil but pointing at app's file:
        // wrong target, evil is not Enabled.
        std::os::unix::fs::symlink(
            "../app.service",
            high.join("multi-user.target.wants/evil.service"),
        )
        .unwrap();
        std::os::unix::fs::symlink(
            "../app.service",
            high.join("multi-user.target.wants/app.service"),
        )
        .unwrap();
        // Alias chain alias2 -> alias1 -> real resolves to real,
        // not a second copy of real's definition.
        std::os::unix::fs::symlink("real.service", high.join("alias1.service")).unwrap();
        std::os::unix::fs::symlink("alias1.service", high.join("alias2.service")).unwrap();
        // Wrong-kind alias symlink is not an alias of the service.
        std::os::unix::fs::symlink("real.service", high.join("wrong.timer")).unwrap();
        // Drop-in precedence: high dir's template drop-in beats
        // low dir's instance drop-in of the same filename.
        std::fs::write(
            low.join("app@q1.service.d/10-x.conf"),
            "[Unit]\nDescription=low instance\n",
        )
        .unwrap();
        std::fs::write(
            high.join("app@.service.d/10-x.conf"),
            "[Unit]\nDescription=high template\n",
        )
        .unwrap();
        let report = enumerate_unit_files_report_in_kinds(&[high, low], false);
        let find = |id: &str| report.units.iter().find(|u| u.id == id);
        assert!(find("app.service").is_some_and(|u| u.enabled_link));
        assert!(
            find("evil.service").is_some_and(|u| !u.enabled_link),
            "wrong-target wants link enabled evil"
        );
        let real = find("real.service").unwrap();
        assert!(real.aliases.iter().any(|a| a == "alias1.service"));
        assert!(real.aliases.iter().any(|a| a == "alias2.service"));
        assert!(find("alias2.service").is_none(), "alias chain duplicated");
        assert_eq!(
            find("app@q1.service").map(|u| u.description.as_str()),
            Some("high template")
        );
        let _ = std::fs::remove_dir_all(&base);
    }
}

#[cfg(test)]
mod services_residuals_tests {
    use super::*;

    // Shapes only the display pipeline's supplement recognises:
    // Digest nonce/opaque, a one-dot (unsigned) JWT, and URL
    // userinfo with no `@host` tail.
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
    fn redact_exec_user_option_next_arg_span_scanned() {
        // The argument after -u/--user is not a presumed bare
        // user name: credential shapes there redact.
        for exec in [
            "/bin/x --user password=hunter2",
            "/bin/x -u password=hunter2",
            "/bin/x --proxy-user token=hunter2",
            "/bin/x --username secret=hunter2",
            "/bin/x --user Bearer hunter2",
            "/bin/x --user password: hunter2",
        ] {
            let out = redact_exec(exec);
            assert!(!out.contains("hunter2"), "{exec:?} -> {out:?}");
        }
        // Bare user names and user:pass keep the user part.
        assert!(redact_exec("/bin/x --user root --verbose").contains("root"));
        assert!(redact_exec("/bin/x -u root").contains("root"));
        let out = redact_exec("/bin/x --user root:hunter2");
        assert!(out.contains("root") && !out.contains("hunter2"), "{out:?}");
    }

    #[test]
    fn display_sinks_route_through_pipeline_supplement_and_padding() {
        let pad = "\u{200b}".repeat(9000);
        let u = UnitFile {
            id: "app.socket".into(),
            path: format!("/srv/https://user:{USERINFO}/app.socket"),
            description: format!("{pad}password=hunter2 {}", supplement_text()),
            exec_start: format!("/bin/app --user password=hunter2 {}", supplement_text()),
            socket_listen: vec![format!("stream:{pad}token=hunter2.sock")],
            triggered_unit: "app.service".into(),
            timer_on_calendar: vec![supplement_text()],
            path_triggers: vec![("PathChanged".into(), supplement_text())],
            ..Default::default()
        };
        assert_no_secrets(&format!("{u:?}"), "UnitFile Debug");
        assert_no_secrets(&u.activation_summary(), "activation_summary");
        assert_no_secrets(&u.to_service().description, "to_service description");
        let detail = u.to_detail();
        assert_no_secrets(&detail.description, "to_detail description");
        assert_no_secrets(&detail.exec_start, "to_detail exec_start");
        assert_no_secrets(&detail.fragment_path, "to_detail fragment_path");
        assert!(
            detail.fragment_path.chars().count() <= 1024,
            "{}",
            detail.fragment_path
        );
        // Timer/path summaries carry the same shapes.
        let mut timer = u.clone();
        timer.id = "app.timer".into();
        assert_no_secrets(&timer.activation_summary(), "timer summary");
        let mut path = u.clone();
        path.id = "app.path".into();
        assert_no_secrets(&path.activation_summary(), "path summary");
        // ProcEvidence Debug: argv split across elements and a
        // credential-shaped exe path.
        let p = ProcEvidence {
            pid: 42,
            argv: vec![
                "/bin/app".into(),
                "--user".into(),
                "password=hunter2".into(),
            ],
            exe: Some(format!("/bin/token=hunter2")),
            starttime: Some(1),
        };
        assert_no_secrets(&format!("{p:?}"), "ProcEvidence Debug");
    }

    #[test]
    fn parser_storage_description_and_exec_through_pipeline() {
        let pad = "\u{200b}".repeat(9000);
        let text = format!(
            "[Unit]\nDescription={pad}password=hunter2 {}\n[Service]\nExecStart=/bin/app --user password=hunter2 {}\n[Install]\nWantedBy=multi-user.target\nRequiredBy=graphical.target\n",
            supplement_text(),
            supplement_text()
        );
        let u = parse_unit_file("app.service", "/x/app.service", &text);
        assert_no_secrets(&u.description, "stored description");
        assert_no_secrets(&u.exec_start, "stored exec_start");
        // WantedBy/RequiredBy are separate lists; an empty
        // assignment resets only its own list.
        assert_eq!(u.wanted_by, ["multi-user.target"]);
        assert_eq!(u.required_by, ["graphical.target"]);
        let u = parse_unit_file(
            "app.service",
            "/x",
            "[Install]\nWantedBy=multi-user.target\nRequiredBy=graphical.target\nWantedBy=\n",
        );
        assert!(u.wanted_by.is_empty());
        assert_eq!(u.required_by, ["graphical.target"]);
        assert_eq!(u.startup(), Startup::Disabled);
    }

    #[cfg(unix)]
    #[test]
    fn enablement_owner_kind_canonical_and_ambiguous_alias() {
        let base =
            std::env::temp_dir().join(format!("crabby-services-residuals-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let high = base.join("high");
        let wants = high.join("multi-user.target.wants");
        let requires = high.join("multi-user.target.requires");
        std::fs::create_dir_all(&wants).unwrap();
        std::fs::create_dir_all(&requires).unwrap();
        let write = |name: &str, install: &str| {
            std::fs::write(
                high.join(name),
                format!("[Service]\nExecStart=/usr/bin/app\n[Install]\n{install}"),
            )
            .unwrap();
        };
        // Declared owner + kind: enabled.
        write("good.service", "WantedBy=multi-user.target\n");
        write("req.service", "RequiredBy=multi-user.target\n");
        // Link owner not declared / wrong link kind for the
        // declared list: not enabled.
        write("wrongowner.service", "WantedBy=graphical.target\n");
        write("reqwants.service", "RequiredBy=multi-user.target\n");
        write("wantsreq.service", "WantedBy=multi-user.target\n");
        // Declared alias, canonical identity is the unit.
        write(
            "app.service",
            "WantedBy=multi-user.target\nAlias=app-alias.service\n",
        );
        // Declared alias that is a different real unit: the
        // canonical identity is that unit, not the declarer.
        write(
            "other.service",
            "WantedBy=multi-user.target\nAlias=other-alias.service\n",
        );
        write("other-alias.service", "WantedBy=multi-user.target\n");
        // Alias link hopping through an intermediate name to a
        // different canonical unit.
        write(
            "decl.service",
            "WantedBy=multi-user.target\nAlias=decl-alias.service\n",
        );
        // Template identity: own template enables, another
        // unit's template does not.
        write("app@q1.service", "WantedBy=multi-user.target\n");
        write("app@.service", "WantedBy=multi-user.target\n");
        write("worker@q1.service", "WantedBy=multi-user.target\n");
        write("other@.service", "WantedBy=multi-user.target\n");
        // Ambiguous alias claimed by two units.
        write(
            "a1.service",
            "WantedBy=multi-user.target\nAlias=shared.service\n",
        );
        write(
            "a2.service",
            "WantedBy=multi-user.target\nAlias=shared.service\n",
        );
        let link = |dir: &Path, name: &str, target: &str| {
            std::os::unix::fs::symlink(target, dir.join(name)).unwrap();
        };
        link(&wants, "good.service", "../good.service");
        link(&requires, "req.service", "../req.service");
        link(&wants, "wrongowner.service", "../wrongowner.service");
        link(&wants, "reqwants.service", "../reqwants.service");
        link(&requires, "wantsreq.service", "../wantsreq.service");
        link(&wants, "app-alias.service", "../app.service");
        link(&wants, "other-alias.service", "../other-alias.service");
        std::os::unix::fs::symlink("other.service", high.join("mid-link.service")).unwrap();
        link(&wants, "decl-alias.service", "../mid-link.service");
        link(&wants, "app@q1.service", "../app@.service");
        link(&wants, "worker@q1.service", "../other@.service");
        link(&wants, "shared.service", "../a1.service");
        link(&wants, "a1.service", "../a1.service");

        let report = enumerate_unit_files_report_in_kinds(&[high], false);
        let find = |id: &str| report.units.iter().find(|u| u.id == id);
        let enabled = |id: &str| find(id).is_some_and(|u| u.enabled_link);
        assert!(enabled("good.service"), "declared wants owner");
        assert!(enabled("req.service"), "declared requires owner");
        assert!(!enabled("wrongowner.service"), "owner not in WantedBy");
        assert!(
            !enabled("reqwants.service"),
            ".wants link for RequiredBy-only unit"
        );
        assert!(
            !enabled("wantsreq.service"),
            ".requires link for WantedBy-only unit"
        );
        assert!(enabled("app.service"), "declared alias, canonical is unit");
        assert!(
            !enabled("other.service"),
            "alias canonical is a different real unit"
        );
        assert!(
            enabled("other-alias.service"),
            "the real alias-named unit itself"
        );
        assert!(
            !enabled("decl.service"),
            "alias link canonical is another unit"
        );
        assert!(enabled("app@q1.service"), "own template");
        assert!(!enabled("worker@q1.service"), "another unit's template");
        assert!(!enabled("a1.service"), "ambiguous alias clears enabled");
        assert!(!enabled("a2.service"), "ambiguous alias claimant");
        assert!(find("a1.service").is_some_and(|u| u.incomplete));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn residuals2_requires_requisite_binds_to_separate_slots() {
        let u = parse_unit_file(
            "app.service",
            "/etc/systemd/system/app.service",
            "[Unit]\nRequires=db.service shared.service\nRequisite=req.service shared.service\nBindsTo=cache.service\nBindsTo=\nBindsTo=cache2.service\n",
        );
        // Empty BindsTo= reset only its own slot.
        assert_eq!(u.requires, vec!["db.service", "shared.service"]);
        assert_eq!(u.requisite, vec!["req.service", "shared.service"]);
        assert_eq!(u.binds_to, vec!["cache2.service"]);
        let u = parse_unit_file(
            "app.service",
            "/etc/systemd/system/app.service",
            "[Unit]\nBindsTo=cache.service\nRequires=\n",
        );
        assert!(u.requires.is_empty());
        assert_eq!(u.binds_to, vec!["cache.service"]);
    }
}

#[cfg(test)]
mod remy_1910_unitfiles_tests {
    use super::*;
    #[test]
    fn benign_protection_bypass_and_placeholder_pins() {
        for exec in [
            "/bin/x sid=hunter2",
            "/bin/x csrf=hunter2",
            "/bin/x xsrf=hunter2",
            "/bin/x code=hunter2",
            "/bin/x pass=hunter2",
            "/bin/x pw=hunter2",
            "/bin/x sig=hunter2",
            "/bin/x mfa=hunter2",
            "/bin/x refresh=hunter2",
            "/bin/x connect.sid=hunter2",
            "/bin/x https://host/x?sid=hunter2",
            "/bin/x --sid hunter2",
            "/bin/x x%3dy,access_token%3Dhunter2",
            "/bin/x x%3dy;password%3Dhunter2",
            "/bin/x %\u{20ac}=hunter2",
            "/bin/x https://host/x?phpsessid=hunter2",
            "/bin/x https://host/x?backupcode=hunter2",
            "/bin/x --phpsessid hunter2",
            "/bin/x --backupcode hunter2",
            "/bin/x password;=hunter2",
            "/bin/x token,=hunter2",
            "/bin/x sid;=hunter2",
        ] {
            let out = redact_exec(exec);
            assert!(!out.contains("hunter2"), "{exec:?} -> {out:?}");
        }
        // >26 benign tokens + literal placeholder-shaped token.
        let mut exec = "/bin/x examplezxqa".to_string();
        for i in 0..30 {
            exec.push_str(&format!(" --opt{i}=value{i}"));
        }
        let out = redact_exec_capped(&exec, 4096);
        assert!(out.contains("examplezxqa"), "{out}");
        for i in 0..30 {
            assert!(out.contains(&format!("value{i}")), "{i}: {out}");
        }
    }

    #[test]
    fn remy_1923_tail_benign_separator_pins() {
        for exec in [
            "/bin/x token=abc123 password hunter",
            "bearer abc123 csrf hunter",
            "/bin/x bearer abc123 csrf hunter",
            "/bin/x token:123456",
            "/bin/x sid:123456",
            "/bin/x password:123456",
            "/bin/x mysid=hunter2",
            "/bin/x dbpass=hunter2",
            "/bin/x appcode=hunter2",
            "/bin/x https://host/x?mysid=hunter2",
            "/bin/x mysid;=hunter2",
            "/bin/x mysid%3Dhunter2",
            "/bin/x mySid=hunter2",
            "/bin/x pass == hunter2",
            "/bin/x sid := hunter2",
            "/bin/x pass => hunter2",
            "/bin/x mysid:123456",
            "/bin/x https://host/x?mysid=hunter2&theme=dark",
            "/bin/x mysid=hunter2;password=hunter3",
        ] {
            let out = redact_exec(exec);
            assert!(
                !out.contains("hunter") && !out.contains("123456"),
                "{exec:?} -> {out:?}"
            );
        }
        // Benign neighbours survive.
        let out = redact_exec("/bin/x token=abc123 friendly words");
        assert!(out.contains("friendly"), "{out}");
        let out = redact_exec("/bin/x example.com:8080");
        assert!(out.contains("example.com:8080"), "{out}");
        let out = redact_exec("/bin/x https://[::1]:8080/path");
        assert!(out.contains("[::1]:8080"), "{out}");
        // Flagged benign conflict: a digit-bearing
        // segment behind a drive prefix (`System32`)
        // judges by the same tail category as every
        // other position, so the drive-rooted path
        // collapses fail-closed; no drive prefix
        // returns its intermediates to standing.
        let out = redact_exec(r"C:\Windows\System32\spoolsv.exe");
        assert_eq!(out, "[redacted]", "{out}");
        let out = redact_exec("/bin/x =cmd");
        assert!(out.contains("=cmd"), "{out}");
    }

    #[test]
    fn remy_1934_glued_key_all_surfaces_pins() {
        for exec in [
            // Tail-hold glued key + value.
            "/bin/x token=abc123 mysid hunter",
            "/bin/x token=abc123 dbpass hunter",
            "/bin/x token=abc123 appcode hunter",
            // Spaced / flag / separator glued forms.
            "/bin/x mysid hunter2",
            "/bin/x --mysid hunter2",
            "/bin/x mysid == hunter2",
            "/bin/x mysid: hunter2",
            "/bin/x dbpass hunter2",
            "/bin/x --dbpass hunter2",
            "/bin/x appcode hunter2",
            // URL fragment / path assignment.
            "/bin/x https://host/x#mysid=hunter2",
            "/bin/x https://host/mysid=hunter2",
            "/bin/x https://host/x#mypw=hunter2",
            // Percent-encoded key letters.
            "/bin/x mys%69d=hunter2",
            "/bin/x mys%69d%3Dhunter2",
            // Other glued short keys, assignment + colon.
            "/bin/x mypw=hunter2",
            "/bin/x myjwt=hunter2",
            "/bin/x mysig=hunter2",
            "/bin/x mymfa=hunter2",
            "/bin/x mycert=hunter2",
            "/bin/x mypw:123456",
            "/bin/x myjwt hunter2",
            "/bin/x --mypw hunter2",
            // Separator-run edges.
            "/bin/x pass === hunter2",
            "/bin/x pass:=hunter2",
        ] {
            let out = redact_exec(exec);
            assert!(
                !out.contains("hunter") && !out.contains("123456"),
                "{exec:?} -> {out:?}"
            );
        }
        // Glued scan is linear: absent-pattern token at the
        // retained bound completes and stays capped.
        let big = format!("/bin/x x:{}", "a=".repeat(8000));
        let out = redact_exec_capped(&big, 20000);
        assert!(out.chars().count() <= 20000);
        // Benign neighbours survive.
        let out = redact_exec("/bin/x https://host/path?theme=dark#section=main");
        assert!(out.contains("theme=dark"), "{out}");
        let out = redact_exec("/bin/x https://host/x/theme=dark");
        assert!(out.contains("theme=dark"), "{out}");
        let out = redact_exec("/bin/x example.com:8080");
        assert!(out.contains("example.com:8080"), "{out}");
    }

    #[test]
    fn remy_1941_glued_slash_percent_separator_pins() {
        for exec in [
            // Glued slash form: URL path and bare.
            "/bin/x https://host/mysid/hunter2",
            "/bin/x mysid/hunter2",
            "/bin/x dbpass/hunter2",
            "/bin/x appcode/hunter2",
            "/bin/x mypw/hunter2",
            "/bin/x https://host/mysid//hunter2",
            "/bin/x mysid//hunter2",
            // Percent-encoded colon separator, encoded key
            // letters, and query form.
            "/bin/x mysid%3Ahunter2",
            "/bin/x mys%69d%3Ahunter2",
            "/bin/x https://host/x?mysid%3Ahunter2",
            "/bin/x dbpass%3ahunter2",
            // Percent-encoded slash separator.
            "/bin/x mysid%2Fhunter2",
            "/bin/x mys%69d%2Fhunter2",
            "/bin/x https://host/x?mysid%2Fhunter2",
            "/bin/x mysid%2F%2Fhunter2",
            // Exact short keys on slash / percent forms.
            "/bin/x sid/hunter2",
            "/bin/x sid%3Ahunter2",
            "/bin/x backupcode/hunter2",
        ] {
            let out = redact_exec(exec);
            assert!(!out.contains("hunter2"), "{exec:?} -> {out:?}");
        }
        // Benign path / encoded neighbours survive.
        for (exec, keep) in [
            ("/bin/x https://host/theme/dark", "theme/dark"),
            (
                "/bin/x https://host/path?theme=dark#section=main",
                "theme=dark",
            ),
            ("/bin/x theme/dark", "theme/dark"),
            ("/bin/x theme%2Fdark", "theme%2Fdark"),
            ("/bin/x theme%3Adark", "theme%3Adark"),
            ("/bin/x https://host/a%3Ab/@me?x%3Dy", "a%3Ab"),
            ("/bin/x https://host/docs/guide", "docs/guide"),
            ("/bin/x example.com:8080", "example.com:8080"),
        ] {
            let out = redact_exec(exec);
            assert!(out.contains(keep), "{exec:?} -> {out:?}");
        }
    }

    #[test]
    fn remy_1952_shield_backslash_planted_double_pins() {
        for exec in [
            // Benign assignment must not shield a slash
            // credential behind a joiner.
            "/bin/x theme=dark,mysid/hunter2",
            "/bin/x theme=dark&mysid/hunter2",
            "/bin/x theme=dark|mysid/hunter2",
            "/bin/x theme=dark;mysid/hunter2",
            "/bin/x theme=dark,api/hunter2",
            "/bin/x theme=dark,mysid\\hunter2",
            // Backslash separator, bare / URL / encoded.
            "/bin/x mysid\\hunter2",
            "/bin/x api\\hunter2",
            "/bin/x https://host\\mysid\\hunter2",
            "/bin/x mysid%5Chunter2",
            "/bin/x mys%69d%5Chunter2",
            // Planted marker behind exact slash / percent key.
            "/bin/x sid/[redacted] hunter2",
            "/bin/x password/[redacted] hunter2",
            "/bin/x token/[redacted] hunter2",
            "/bin/x sid%3A[redacted] hunter2",
            "/bin/x password%3A[redacted] hunter2",
            "/bin/x api%3A[redacted] hunter2",
            "/bin/x sid%2F[redacted] hunter2",
            "/bin/x sid\\[redacted] hunter2",
            // Double-encoded separators.
            "/bin/x mysid%252Fhunter2",
            "/bin/x api%252Fhunter2",
            "/bin/x mysid%253Ahunter2",
            "/bin/x mysid%255Chunter2",
            "/bin/x mys%2569d%252Fhunter2",
        ] {
            let out = redact_exec(exec);
            assert!(!out.contains("hunter2"), "{exec:?} -> {out:?}");
        }
        // Benign neighbours survive.
        for (exec, keep) in [
            ("/bin/x https://host/theme/dark", "theme/dark"),
            ("/bin/x theme=dark,docs/guide", "docs/guide"),
            ("/bin/x theme%252Fdark", "theme%252Fdark"),
            ("/bin/x theme%5Cdark", "theme%5Cdark"),
        ] {
            let out = redact_exec(exec);
            assert!(out.contains(keep), "{exec:?} -> {out:?}");
        }
        // Flagged benign conflict, as above: the
        // drive-rooted `System32` path collapses
        // fail-closed under the segment category.
        let out = redact_exec(r"C:\Windows\System32\spoolsv.exe");
        assert_eq!(out, "[redacted]", "{out}");
        // Repair scan stays linear on percent-separator flood.
        let big = format!("/bin/x {}", "a%3D".repeat(4000));
        let out = redact_exec_capped(&big, 20000);
        assert!(out.chars().count() <= 20000);
    }
}
