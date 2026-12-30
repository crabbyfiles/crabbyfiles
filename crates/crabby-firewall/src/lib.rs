//! Crabby Firewall core: firewall status + rule model, parsers for the
//! real Linux backends (ufw / nftables / iptables), Windows Defender
//! Firewall via `netsh advfirewall` and macOS Application Firewall /
//! pf via `socketfilterfw` + `pfctl` (see `winmac`; cross-checked and
//! parser-tested, not yet run on real Windows/macOS hardware), gated
//! rule create/delete planning, search, and a semantic agent API
//! (list / get / actions with permissions and an audit log).
//!
//! Safety model, in one paragraph: reading is always allowed and never
//! fabricates state — if a backend binary is missing or the kernel
//! refuses (container without CAP_NET_ADMIN, no root, …) the snapshot
//! says so in plain words. Mutating anything is a two-step dance:
//! [`plan_create`] / [`plan_delete`] first produce a [`PlannedCommand`]
//! (exact argv, shown to the user), and [`execute_plan`] refuses to run
//! it without explicit confirmation. Privilege is never assumed: plans
//! that need root/admin say so, and execution goes through `pkexec`
//! when present instead of silently failing or pretending.
//!
//! No external dependencies; everything here is std + in-tree crates.

use std::collections::BTreeSet;

pub mod analysis;
pub mod bundle;
mod winmac;
use std::time::{SystemTime, UNIX_EPOCH};
pub use winmac::{
    parse_netsh_profiles, parse_netsh_rules, parse_pfctl_info, parse_socketfilterfw_apps,
    parse_socketfilterfw_state, snapshot_from_macos, snapshot_from_netsh, NetshProfile,
};

// ---------------------------------------------------------------- model

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Backend {
    Ufw,
    Nftables,
    Iptables,
    /// Windows Defender Firewall (netsh advfirewall).
    WindowsDefender,
    /// macOS Application Firewall + pf (socketfilterfw / pfctl).
    MacPf,
    None,
}

impl Backend {
    pub fn label(self) -> &'static str {
        match self {
            Backend::Ufw => "ufw",
            Backend::Nftables => "nftables",
            Backend::Iptables => "iptables",
            Backend::WindowsDefender => "Windows Defender Firewall",
            Backend::MacPf => "macOS pf",
            Backend::None => "none detected",
        }
    }
    /// True when this build can actually drive the backend on this OS.
    pub fn drivable_here(self) -> bool {
        match self {
            Backend::Ufw | Backend::Nftables | Backend::Iptables => cfg!(target_os = "linux"),
            Backend::WindowsDefender => cfg!(target_os = "windows"),
            Backend::MacPf => cfg!(target_os = "macos"),
            Backend::None => false,
        }
    }
}

/// Network profile. Linux backends have no OS profile concept, so the
/// profile is a Crabby-side preset (default policies + which rules are
/// suggested); Windows maps Home→Private, Public→Public natively.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Profile {
    Home,
    Public,
    All,
}

impl Profile {
    pub fn label(self) -> &'static str {
        match self {
            Profile::Home => "Home",
            Profile::Public => "Public",
            Profile::All => "All profiles",
        }
    }
    pub fn description(self) -> &'static str {
        match self {
            Profile::Home => "Trusted network: discoverable, file/printer sharing may be allowed",
            Profile::Public => "Untrusted network: inbound blocked by default, no discovery",
            Profile::All => "Applies on every network",
        }
    }
    /// Suggested default inbound policy for the profile.
    pub fn default_inbound(self) -> Action {
        Action::Block
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Direction {
    Inbound,
    Outbound,
    Forward,
}

impl Direction {
    pub fn label(self) -> &'static str {
        match self {
            Direction::Inbound => "Inbound",
            Direction::Outbound => "Outbound",
            Direction::Forward => "Forward",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Action {
    Allow,
    Block,
    /// ufw LIMIT / nft limit: allow but rate-limit (brute-force guard).
    Limit,
    Log,
}

impl Action {
    pub fn label(self) -> &'static str {
        match self {
            Action::Allow => "Allow",
            Action::Block => "Block",
            Action::Limit => "Limit",
            Action::Log => "Log",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Protocol {
    Tcp,
    Udp,
    TcpUdp,
    Icmp,
    Any,
}

impl Protocol {
    pub fn label(self) -> &'static str {
        match self {
            Protocol::Tcp => "TCP",
            Protocol::Udp => "UDP",
            Protocol::TcpUdp => "TCP+UDP",
            Protocol::Icmp => "ICMP",
            Protocol::Any => "Any",
        }
    }
    pub fn parse(s: &str) -> Option<Protocol> {
        if s.len() > 16 {
            return None;
        }
        match s.trim().to_ascii_lowercase().as_str() {
            "tcp" => Some(Protocol::Tcp),
            "udp" => Some(Protocol::Udp),
            "tcp+udp" | "tcp/udp" | "both" => Some(Protocol::TcpUdp),
            "icmp" | "icmpv4" | "icmpv6" | "ipv6-icmp" => Some(Protocol::Icmp),
            "any" | "all" => Some(Protocol::Any),
            _ => None,
        }
    }
}

/// One firewall rule, normalized across backends. `raw` keeps the exact
/// backend line so nothing the parser did not understand is hidden.
#[derive(Clone, PartialEq, Eq)]
pub struct Rule {
    /// Stable-ish id within a snapshot: backend + index/handle/number.
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub action: Action,
    pub direction: Direction,
    pub protocol: Protocol,
    /// Inclusive port range, when the rule is port-scoped.
    pub ports: Option<(u16, u16)>,
    /// Application path/name, when the rule is app-scoped.
    pub app: Option<String>,
    /// Source (inbound) or destination (outbound) address/CIDR, if scoped.
    pub remote: Option<String>,
    pub profile: Profile,
    pub backend: Backend,
    /// nftables handle (needed for exact deletion), when known.
    pub handle: Option<u64>,
    /// ufw rule number (needed for exact deletion), when known.
    pub number: Option<u32>,
    pub raw: String,
}

/// Debug output must never carry rule identity/scope verbatim:
/// names, app paths, remotes and raw backend lines are exactly
/// the fields a hostile rule can stuff a secret into, and Debug
/// is what lands in logs/panics. Length only.
fn redacted(s: &str) -> String {
    format!("<redacted {} bytes>", s.len())
}

impl std::fmt::Debug for Rule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Rule")
            .field("id", &redacted(&self.id))
            .field("name", &redacted(&self.name))
            .field("enabled", &self.enabled)
            .field("action", &self.action)
            .field("direction", &self.direction)
            .field("protocol", &self.protocol)
            .field("ports", &self.ports)
            .field("app", &self.app.as_deref().map(redacted))
            .field("remote", &self.remote.as_deref().map(redacted))
            .field("profile", &self.profile)
            .field("backend", &self.backend)
            .field("handle", &self.handle)
            .field("number", &self.number)
            .field("raw", &redacted(&self.raw))
            .finish()
    }
}

impl Rule {
    pub fn new_port(
        name: &str,
        action: Action,
        direction: Direction,
        protocol: Protocol,
        ports: (u16, u16),
        profile: Profile,
        backend: Backend,
    ) -> Rule {
        Rule {
            id: format!("new:{name}"),
            name: name.to_string(),
            enabled: true,
            action,
            direction,
            protocol,
            ports: Some(ports),
            app: None,
            remote: None,
            profile,
            backend,
            handle: None,
            number: None,
            raw: String::new(),
        }
    }

    pub fn new_app(
        name: &str,
        action: Action,
        direction: Direction,
        app: &str,
        profile: Profile,
        backend: Backend,
    ) -> Rule {
        Rule {
            id: format!("new:{name}"),
            name: name.to_string(),
            enabled: true,
            action,
            direction,
            protocol: Protocol::Any,
            ports: None,
            app: Some(app.to_string()),
            remote: None,
            profile,
            backend,
            handle: None,
            number: None,
            raw: String::new(),
        }
    }

    pub fn target_label(&self) -> String {
        // Display label, never an identity: cap + redact +
        // sanitize here so no caller can clone (or render) an
        // unbounded/secret-bearing app path or remote whole
        // before its own cap applies. Exact argv is built from
        // the fields, never from this label.
        fn capped(s: &str) -> String {
            const CAP: usize = 512;
            let truncated = s.chars().take(CAP + 1).count() > CAP;
            let keep = if truncated { CAP - 12 } else { CAP };
            let mut out = sanitize_untrusted(&bundle::redact_before_cap(s, CAP), keep);
            if truncated {
                out.push_str("\u{2026}[truncated]");
            }
            out
        }
        if let Some(app) = &self.app {
            return capped(app);
        }
        match self.ports {
            Some((a, b)) if a == b => format!("port {a}/{}", self.protocol.label()),
            Some((a, b)) => format!("ports {a}-{b}/{}", self.protocol.label()),
            None => match &self.remote {
                Some(r) => capped(r),
                None => "any".to_string(),
            },
        }
    }

    /// Validate a rule the user/agent wants to create. Returns every
    /// problem found (not just the first) so the dialog can show them all.
    pub fn validate(&self) -> Result<(), Vec<String>> {
        // Length first: scanning a megabyte name/app for format
        // chars before rejecting its size is a CPU sink, and no
        // valid name (64 chars) exceeds 256 bytes.
        if self.name.len() > 256 {
            return Err(vec!["Rule name must be at most 64 characters".into()]);
        }
        let mut errs = Vec::new();
        let name = self.name.trim();
        if self.name != name {
            errs.push("Rule name must not have leading/trailing whitespace".into());
        }
        if name.is_empty() {
            errs.push("Rule name must not be empty".into());
        }
        if name.chars().count() > 64 {
            errs.push("Rule name must be at most 64 characters".into());
        }
        // Names land inside backend comments / netsh name= — keep them to
        // a safe alphabet so a name can never break out into argv syntax.
        if !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || " -_./".contains(c))
        {
            errs.push("Rule name may only contain letters, digits, space, - _ . /".into());
        }
        match (self.ports, &self.app) {
            (None, None) => errs.push("Rule needs a port or an application".into()),
            (Some(_), Some(_)) => {
                errs.push("Rule is either port-scoped or app-scoped, not both".into())
            }
            _ => {}
        }
        if let Some((a, b)) = self.ports {
            if a == 0 || b == 0 {
                errs.push("Ports start at 1 (0 is not a real port)".into());
            }
            if a > b {
                errs.push(format!("Port range {a}-{b} is backwards"));
            }
            if self.protocol == Protocol::Icmp {
                errs.push("ICMP has no ports; pick TCP or UDP".into());
            }
        }
        if let Some(app) = &self.app {
            if app.len() > 4096 {
                errs.push("Application path is too long".into());
            } else if app.trim().is_empty() {
                errs.push("Application path must not be empty".into());
            }
            // Control chars (incl. CR/ESC) could break out of backend
            // comments / terminal output; a leading '-' could be read
            // as a backend option (socketfilterfw --blockapp <app>).
            if app.len() <= 4096
                && (app.contains('"')
                    || app.chars().any(|c| c.is_control())
                    || has_identity_format_char(app)
                    || app.trim() != app.as_str()
                    || app.trim_start().starts_with('-'))
            {
                errs.push("Application path contains illegal characters".into());
            }
            // `Any` is netsh's reserved "every program" selector,
            // not an application: accepting it as an app path
            // would widen an app-scoped rule to all programs.
            if app.eq_ignore_ascii_case("any") {
                errs.push(
                    "Application path 'Any' is a reserved selector, not an application".into(),
                );
            }
        }
        if let Some(remote) = &self.remote {
            if remote.len() > 128 || !valid_remote(remote) {
                // Never echo the hostile value (sanitised or
                // not) into errors or audit details: a pasted
                // token in this field would persist there.
                errs.push("Remote scope is not a valid IPv4/IPv6 address or CIDR range".into());
            }
        }
        if errs.is_empty() {
            Ok(())
        } else {
            Err(errs)
        }
    }

    /// Non-blocking safety warnings for the confirmation dialog.
    pub fn warnings(&self) -> Vec<String> {
        let mut w = Vec::new();
        if self.action == Action::Block && self.direction == Direction::Inbound {
            if let Some((a, b)) = self.ports {
                if a <= 22 && 22 <= b {
                    w.push("This blocks inbound SSH (port 22). On a remote machine you could lock yourself out.".into());
                }
            }
        }
        // A /0 remote is "anywhere" spelled as a CIDR; it must
        // not suppress the exposure warning.
        let anywhere = match &self.remote {
            None => true,
            // Any /0 spelling (`0.0.0.1/0`, `0::/0`) canonicalises
            // to the anywhere network; exact-string matching let
            // those suppress the exposure warning.
            // Uncanonicalisable scope must not suppress the
            // exposure warning: treat it as anywhere.
            Some(r) if r.len() > 128 => true,
            Some(r) => !matches!(
                analysis::canonical_remote(r).as_deref(),
                Some(c) if c != "0.0.0.0/0" && c != "::/0"
            ),
        };
        if self.action == Action::Allow && self.direction == Direction::Inbound && anywhere {
            if let Some((a, b)) = self.ports {
                for (port, svc) in [
                    (22, "SSH"),
                    (3389, "Remote Desktop"),
                    (445, "SMB file sharing"),
                    (23, "Telnet"),
                ] {
                    if a <= port && port <= b {
                        w.push(format!(
                            "This opens {svc} (port {port}) to every source address. Consider limiting the source."
                        ));
                    }
                }
            }
        }
        if self.action == Action::Allow && self.direction == Direction::Inbound && anywhere {
            // No port and no app scope is every port: the
            // widest inbound exposure there is, and the one
            // shape the per-port warnings below cannot see.
            // (Parsed backend rules can have this shape even
            // though validate() refuses to create one.)
            if self.ports.is_none() && self.app.is_none() {
                w.push("This allows inbound traffic on every port and protocol from every source address.".into());
            }
            // Any-protocol with ports still opens both TCP and
            // UDP (and is routinely wider than intended when a
            // service only needs one of them).
            if self.protocol == Protocol::Any && self.ports.is_some() {
                w.push("This allows every protocol (TCP and UDP) on the port range from every source address; consider limiting it to one protocol.".into());
            }
            if self.app.is_some() {
                w.push("This allows the application to accept inbound connections from every source address.".into());
            }
            if let Some((a, b)) = self.ports {
                if b.saturating_sub(a) >= 1000 {
                    w.push(format!(
                        "This opens a broad port range ({a}-{b}) to every source address."
                    ));
                }
                for (port, svc) in [
                    (2375, "Docker API"),
                    (2376, "Docker API (TLS)"),
                    (5432, "PostgreSQL"),
                    (3306, "MySQL"),
                    (6379, "Redis"),
                    (27017, "MongoDB"),
                    (5900, "VNC"),
                    (21, "FTP"),
                    (111, "rpcbind"),
                    (389, "LDAP"),
                    (2049, "NFS"),
                    (5060, "SIP"),
                    (9200, "Elasticsearch"),
                    (11211, "Memcached"),
                    (2379, "etcd"),
                    (6443, "Kubernetes API"),
                    (10250, "kubelet"),
                ] {
                    if a <= port && port <= b {
                        w.push(format!(
                            "This opens {svc} (port {port}) to every source address. Consider limiting the source."
                        ));
                    }
                }
            }
        }
        if self.action == Action::Block && self.direction == Direction::Outbound {
            if let Some((a, b)) = self.ports {
                if a <= 53 && 53 <= b {
                    w.push("This blocks outbound DNS (port 53); name resolution may break.".into());
                }
            }
        }
        if self.profile == Profile::Public
            && self.action == Action::Allow
            && self.direction == Direction::Inbound
        {
            w.push(
                "Allowing inbound traffic on the Public profile exposes it on untrusted networks."
                    .into(),
            );
        }
        w
    }

    /// Normalized search terms, compiled once per query:
    /// `Snapshot::search` previously re-normalized (and
    /// re-allocated) the query for every rule in the set.
    fn search_terms(query: &str) -> Vec<String> {
        // Bound search work: an unbounded pasted query must not make
        // every rule scan thousands of terms per frame.
        // Cap before trim: trimming a megabyte of whitespace
        // per rule per frame is the scan this cap exists for.
        query
            .chars()
            .take(1024)
            .collect::<String>()
            .trim()
            .chars()
            .take(512)
            .collect::<String>()
            .to_ascii_lowercase()
            .split_whitespace()
            .take(32)
            .map(str::to_string)
            .collect()
    }

    pub fn matches(&self, query: &str) -> bool {
        self.matches_terms(&Self::search_terms(query))
    }

    fn matches_terms(&self, terms: &[String]) -> bool {
        if terms.is_empty() {
            return true;
        }
        let hay = format!(
            "{} {} {} {} {} {} {} {}",
            bundle::redact_before_cap(&self.name, 512)
                .chars()
                .take(512)
                .collect::<String>(),
            self.action.label(),
            self.direction.label(),
            self.protocol.label(),
            // Search the redacted field directly, not the
            // display label (which may carry a truncation
            // marker that must not become searchable text).
            match &self.app {
                Some(app) => bundle::redact_before_cap(app, 512)
                    .chars()
                    .take(512)
                    .collect::<String>(),
                None => match self.ports {
                    Some((a, b)) if a == b => {
                        format!("port {a}/{}", self.protocol.label())
                    }
                    Some((a, b)) => format!("ports {a}-{b}/{}", self.protocol.label()),
                    None => self
                        .remote
                        .as_deref()
                        .map(|r| {
                            bundle::redact_before_cap(r, 512)
                                .chars()
                                .take(512)
                                .collect::<String>()
                        })
                        .unwrap_or_else(|| "any".to_string()),
                },
            },
            self.profile.label(),
            self.backend.label(),
            // Cap the raw haystack: parser-max rules x 16 KiB raw
            // lines must not be rescanned whole per query/frame.
            bundle::redact_before_cap(&self.raw, 512)
                .chars()
                .take(512)
                .collect::<String>()
        )
        .to_ascii_lowercase();
        terms.iter().all(|term| hay.contains(term.as_str()))
    }
}

/// Bidi/format characters that can disguise an identity (rule name
/// or app path) in confirmation dialogs and backend listings.
/// Canonical extended set (proof93/94 parity): a narrower list let
/// Mongolian separators, Hangul/braille fillers, deprecated
/// formats, tag chars and variation-selector supplement spoof a
/// rule identity past validate/delete/sanitize.
pub(crate) fn is_identity_format_char(c: char) -> bool {
    (c as u32 & 0xffff) >= 0xfffe
        || matches!(c, '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{115f}'..='\u{1160}'
        | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}'
        | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
        | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
        | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
        | '\u{fff9}'..='\u{fffc}' | '\u{1bca0}'..='\u{1bca3}'
        | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e007f}'
        | '\u{e0100}'..='\u{e01ef}' | '\u{13430}'..='\u{1343f}' | '\u{fdd0}'..='\u{fdef}' | '\u{fff0}'..='\u{fff8}')
}
pub(crate) fn has_identity_format_char(s: &str) -> bool {
    s.chars().any(is_identity_format_char)
}

pub fn valid_remote(s: &str) -> bool {
    // One definition of validity: a mapped CIDR below /96
    // (`::ffff:10.0.0.0/8`) has no IPv4 equivalent and masks to
    // a far broader v6 network; it must not validate here while
    // canonicalisation (warnings/analysis) rejects it.
    analysis::canonical_remote(s).is_some()
}

#[derive(Clone, PartialEq, Eq)]
pub struct FirewallStatus {
    pub backend: Backend,
    /// Backend present AND readable on this machine right now.
    pub available: bool,
    /// Some(true/false) when the backend reported it; None = unknown.
    pub enabled: Option<bool>,
    pub profile: Profile,
    pub default_inbound: Option<Action>,
    pub default_outbound: Option<Action>,
    /// Human explanation, especially when unavailable. Never blank.
    pub detail: String,
    /// Running with root/admin rights right now.
    pub privileged: bool,
}

impl Default for FirewallStatus {
    fn default() -> Self {
        FirewallStatus {
            backend: Backend::None,
            available: false,
            enabled: None,
            profile: Profile::All,
            default_inbound: None,
            default_outbound: None,
            detail: "Not probed yet".into(),
            privileged: is_privileged(),
        }
    }
}

impl FirewallStatus {
    pub fn headline(&self) -> String {
        if !self.available {
            return "Firewall status unavailable".into();
        }
        match self.enabled {
            Some(true) => format!("Firewall is on ({})", self.backend.label()),
            Some(false) => format!("Firewall is OFF ({})", self.backend.label()),
            None => format!("Firewall present ({})", self.backend.label()),
        }
    }
}

#[derive(Clone, Default, PartialEq, Eq)]
pub struct Snapshot {
    /// Unix seconds when this snapshot was captured (0 = unknown).
    pub captured_at: i64,
    pub status: FirewallStatus,
    pub rules: Vec<Rule>,
    /// Non-fatal notes (e.g. "ufw present but needs root; fell back to nft").
    pub warnings: Vec<String>,
}

impl std::fmt::Debug for FirewallStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FirewallStatus")
            .field("backend", &self.backend)
            .field("available", &self.available)
            .field("enabled", &self.enabled)
            .field("profile", &self.profile)
            .field("default_inbound", &self.default_inbound)
            .field("default_outbound", &self.default_outbound)
            .field("detail", &redacted(&self.detail))
            .field("privileged", &self.privileged)
            .finish()
    }
}

impl std::fmt::Debug for Snapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Snapshot")
            .field("captured_at", &self.captured_at)
            .field("status", &self.status)
            .field("rules", &self.rules.len())
            .field("warnings", &self.warnings.len())
            .finish()
    }
}

impl Snapshot {
    pub fn freshness_label(&self, now: i64, max_age_secs: i64) -> String {
        freshness_label(self.captured_at, now, max_age_secs)
    }
    pub fn search<'a>(&'a self, query: &str) -> Vec<&'a Rule> {
        let terms = Rule::search_terms(query);
        self.rules
            .iter()
            .filter(|r| r.matches_terms(&terms))
            .collect()
    }
    pub fn get(&self, id: &str) -> Option<&Rule> {
        // Ambiguous duplicate ids resolve to nothing, never to
        // whichever copy happens to be first.
        let mut it = self.rules.iter().filter(|r| r.id == id);
        match (it.next(), it.next()) {
            (Some(r), None) => Some(r),
            _ => None,
        }
    }
    pub fn counts(&self) -> (usize, usize, usize) {
        let allow = self
            .rules
            .iter()
            .filter(|r| r.action == Action::Allow)
            .count();
        let block = self
            .rules
            .iter()
            .filter(|r| r.action == Action::Block)
            .count();
        (self.rules.len(), allow, block)
    }
}

// ---------------------------------------------------------------- parsers

/// Strict backend port token: decimal digits, no sign, no leading
/// zeros, 1-65535. (`u16::from_str` alone accepts `+22` and `022`.)
fn strict_port(s: &str) -> Option<u16> {
    if s.is_empty()
        || s.len() > 5
        || !s.bytes().all(|b| b.is_ascii_digit())
        || (s.len() > 1 && s.starts_with('0'))
    {
        return None;
    }
    match s.parse::<u16>() {
        Ok(0) | Err(_) => None,
        Ok(p) => Some(p),
    }
}

/// Canonical unsigned spelling for backend identities (ufw rule
/// numbers, nft handles): digits only, no sign, no leading zeros,
/// no padding. (`u64::from_str` alone accepts `+7` and `07`, which
/// no backend prints; accepting them mints a delete identity from
/// garbled evidence.)
fn canonical_u64(s: &str) -> Option<u64> {
    if s.is_empty()
        || s.len() > 20
        || !s.bytes().all(|b| b.is_ascii_digit())
        || (s.len() > 1 && s.starts_with('0'))
    {
        return None;
    }
    s.parse().ok()
}

/// Hard caps for backend-output parsing. Capture is already bounded
/// (4 MiB in `run_capture`), but the parsers are public and may be fed
/// imported/pasted text: unbounded input, lines, rule counts and
/// warning counts are allocation bombs, and a silently truncated
/// ruleset must never read as a clean "protected" verdict.
pub const MAX_BACKEND_TEXT_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_BACKEND_LINE_BYTES: usize = 16 * 1024;
pub const MAX_PARSE_RULES: usize = 16_384;
pub const MAX_PARSE_WARNINGS: usize = 64;
/// nft chain records retained for policy/verdict analysis. The
/// 4 MiB text cap alone still allows ~10^5 tiny chain headers,
/// each minting a retained record (and a custom-chain warning
/// pass); past this cap the ruleset is partial/unknown.
pub const MAX_PARSE_CHAINS: usize = 4_096;
/// Port-list/set entries represented as a span; past this the ports
/// are not represented at all (raw line stays authoritative).
pub const MAX_PARSE_PORT_LIST: usize = 1024;

fn warn(snap: &mut Snapshot, suppressed: &mut usize, msg: String) {
    if snap.warnings.len() < MAX_PARSE_WARNINGS {
        snap.warnings.push(msg);
    } else {
        *suppressed += 1;
    }
}

fn finish_warnings(snap: &mut Snapshot, suppressed: usize) {
    if suppressed > 0 {
        snap.warnings.push(format!(
            "{suppressed} further parser warnings suppressed (warning cap {MAX_PARSE_WARNINGS})"
        ));
    }
}

/// Rule names come from backend comments/profile names: cap them so
/// one hostile line cannot mint a 16 KiB name cloned through the UI.
fn cap_name(name: String) -> String {
    // Redact before cap: a cap-straddling secret in a rule
    // name must not leave its prefix as the stored identity.
    bundle::redact_before_cap(&name, 256)
        .chars()
        .take(256)
        .collect()
}

fn oversized_snapshot(backend: Backend, what: &str) -> Snapshot {
    let mut snap = Snapshot::default();
    snap.status.backend = backend;
    snap.status.available = false;
    snap.status.enabled = None;
    snap.status.detail = format!(
        "{what} output exceeds the {MAX_BACKEND_TEXT_BYTES}-byte parse cap; refusing a partial ruleset"
    );
    snap.warnings.push(snap.status.detail.clone());
    snap
}

fn action_word(w: &str) -> Option<Action> {
    // No allocation: this runs per token on hostile lines, and
    // upper-casing a huge token per check is an alloc bomb.
    if w.len() > 6 {
        return None;
    }
    if w.eq_ignore_ascii_case("allow")
        || w.eq_ignore_ascii_case("accept")
        || w.eq_ignore_ascii_case("pass")
    {
        Some(Action::Allow)
    } else if w.eq_ignore_ascii_case("deny")
        || w.eq_ignore_ascii_case("drop")
        || w.eq_ignore_ascii_case("reject")
        || w.eq_ignore_ascii_case("block")
    {
        Some(Action::Block)
    } else if w.eq_ignore_ascii_case("limit") {
        Some(Action::Limit)
    } else if w.eq_ignore_ascii_case("log") {
        Some(Action::Log)
    } else {
        None
    }
}

/// Exact ufw action column tokens. `action_word` stays lenient
/// for nft/iptables/pf, whose real vocabularies are lowercase;
/// ufw prints ALLOW/DENY/LIMIT/LOG/REJECT uppercase only.
fn ufw_action_word(w: &str) -> Option<Action> {
    match w {
        "ALLOW" => Some(Action::Allow),
        "DENY" | "REJECT" => Some(Action::Block),
        "LIMIT" => Some(Action::Limit),
        "LOG" => Some(Action::Log),
        _ => None,
    }
}

/// Parse `ufw status numbered` (also accepts plain `ufw status verbose`).
/// Real sample lines:
///   Status: active
///   Default: deny (incoming), allow (outgoing), disabled (routed)
///   [ 1] 22/tcp                     ALLOW IN    Anywhere
///   [ 2] 8080                       DENY IN     192.168.1.0/24
///   [ 3] Anywhere                   ALLOW OUT   10.0.0.5 22/tcp
pub fn parse_ufw_status(text: &str) -> Snapshot {
    if text.len() > MAX_BACKEND_TEXT_BYTES {
        return oversized_snapshot(Backend::Ufw, "ufw");
    }
    let mut snap = Snapshot::default();
    snap.status.backend = Backend::Ufw;
    // Not available until a recognisable Status line is seen: garbage
    // input must not be reported as a readable, enabled firewall.
    snap.status.available = false;
    snap.status.detail = "ufw output was not understood".into();
    let mut suppressed = 0usize;
    let mut seen_numbers: std::collections::BTreeMap<u32, usize> =
        std::collections::BTreeMap::new();
    let mut seen_semantic: BTreeSet<String> = BTreeSet::new();
    // First Status/Default wins: ufw emits each once, so a
    // duplicate is spoofing and must not flip OFF to on or
    // widen the default policy after the real line.
    let mut seen_status = false;
    let mut seen_default = false;
    let mut capped = false;
    for raw_line in text.split('\n') {
        if raw_line.len() > MAX_BACKEND_LINE_BYTES {
            warn(
                &mut snap,
                &mut suppressed,
                "ufw: oversized line skipped; rule list is partial".into(),
            );
            continue;
        }
        // ufw columns are ASCII-space separated and lines are
        // LF-terminated: tab/NBSP/CR spellings are foreign text,
        // never trim/split-repaired into a verdict or rule.
        if raw_line.chars().any(|c| c.is_whitespace() && c != ' ') {
            continue;
        }
        let line = raw_line.trim_end_matches(' ');
        if let Some(rest) = line.strip_prefix("Status:") {
            if seen_status {
                warn(
                    &mut snap,
                    &mut suppressed,
                    "duplicate ufw Status line ignored; first status wins".into(),
                );
                continue;
            }
            seen_status = true;
            snap.status.available = true;
            snap.status.detail = "Read from ufw".into();
            snap.status.enabled = match rest {
                " active" => Some(true),
                " inactive" => Some(false),
                _ => {
                    warn(
                        &mut snap,
                        &mut suppressed,
                        "ufw Status line was not understood; enabled state unknown".into(),
                    );
                    None
                }
            };
            continue;
        }
        if let Some(rest) = line.strip_prefix("Default:") {
            if seen_default {
                warn(
                    &mut snap,
                    &mut suppressed,
                    "duplicate ufw Default line ignored; first default wins".into(),
                );
                continue;
            }
            seen_default = true;
            // A direction named twice with different actions in
            // one Default line is a conflict (unknown), never
            // last-wins widening of the default policy.
            let (mut in_seen, mut out_seen) = (false, false);
            for (i, part) in rest.split(',').enumerate() {
                // Exact `Default: deny (incoming), allow (outgoing)`
                // grammar: one space after the colon/comma, exact
                // lowercase action, exact parenthesised direction.
                let part = if i == 0 {
                    part.strip_prefix(' ')
                } else {
                    part.strip_prefix(' ')
                };
                let Some(part) = part else { continue };
                let (word, dir) = match part.split_once(' ') {
                    Some((w, d)) => (w, d),
                    None => continue,
                };
                if dir.contains(' ') {
                    continue;
                }
                let act = match word {
                    "allow" => Some(Action::Allow),
                    "deny" | "reject" => Some(Action::Block),
                    "limit" => Some(Action::Limit),
                    "log" => Some(Action::Log),
                    "disabled" => None,
                    _ => continue,
                };
                let part = dir;
                if part == "(incoming)" {
                    if in_seen && snap.status.default_inbound != act {
                        snap.status.default_inbound = None;
                        warn(
                            &mut snap,
                            &mut suppressed,
                            "ufw Default line names incoming twice with different actions; default inbound unknown".into(),
                        );
                    } else if !in_seen {
                        snap.status.default_inbound = act;
                    }
                    in_seen = true;
                } else if part == "(routed)" {
                    // Forwarding policy is not in the model: a
                    // non-disabled routed default must not read
                    // as a clean snapshot.
                    if act.is_some() {
                        warn(
                            &mut snap,
                            &mut suppressed,
                            "ufw routed (forwarding) default policy is not represented; snapshot is partial".into(),
                        );
                    }
                } else if part == "(outgoing)" {
                    if out_seen && snap.status.default_outbound != act {
                        snap.status.default_outbound = None;
                        warn(
                            &mut snap,
                            &mut suppressed,
                            "ufw Default line names outgoing twice with different actions; default outbound unknown".into(),
                        );
                    } else if !out_seen {
                        snap.status.default_outbound = act;
                    }
                    out_seen = true;
                }
            }
            continue;
        }
        // Numbered rule: [ n] <to> <ACTION> <IN|OUT|FWD> <from>
        let Some(close) = line.find(']') else {
            if line.starts_with('[') {
                warn(
                    &mut snap,
                    &mut suppressed,
                    "ufw numbered rule row was not understood; rule list is partial".into(),
                );
            }
            continue;
        };
        if !line.starts_with('[') {
            continue;
        }
        if snap.rules.len() >= MAX_PARSE_RULES {
            if !capped {
                capped = true;
                warn(
                    &mut snap,
                    &mut suppressed,
                    format!(
                        "ufw rule list exceeds the {MAX_PARSE_RULES}-rule parse cap; list is partial"
                    ),
                );
            }
            continue;
        }
        // ufw pads single digits to width 2 (`[ 1]`, `[10]`): one
        // optional pad space, then canonical digits only.
        let number: Option<u32> =
            canonical_u64(line[1..close].strip_prefix(' ').unwrap_or(&line[1..close]))
                .and_then(|n| u32::try_from(n).ok())
                .filter(|n| *n > 0);
        let Some(body) = line[close + 1..].strip_prefix(' ') else {
            warn(
                &mut snap,
                &mut suppressed,
                "ufw numbered rule row was not understood; rule list is partial".into(),
            );
            continue;
        };
        if body.starts_with(' ') || body.is_empty() {
            warn(
                &mut snap,
                &mut suppressed,
                "ufw numbered rule row was not understood; rule list is partial".into(),
            );
            continue;
        }
        let cols: Vec<&str> = body.split(' ').filter(|c| !c.is_empty()).collect();
        // Find the action column; everything before it is "To".
        let Some(ai) = cols.iter().position(|c| ufw_action_word(c).is_some()) else {
            warn(
                &mut snap,
                &mut suppressed,
                "ufw numbered rule row has no understood action; rule list is partial".into(),
            );
            continue;
        };
        let action = ufw_action_word(cols[ai]).unwrap();
        // A truncated line (no IN/OUT column) is skipped, never
        // sliced past the end and never guessed as inbound.
        let direction = match cols.get(ai + 1) {
            Some(&"OUT") => Direction::Outbound,
            Some(&"IN") => Direction::Inbound,
            // Routed rules are forwarding rules, never silently
            // dropped beside a clean verdict.
            Some(&"FWD") => Direction::Forward,
            _ => {
                warn(
                    &mut snap,
                    &mut suppressed,
                    "ufw numbered rule row direction was not understood; rule list is partial"
                        .into(),
                );
                continue;
            }
        };
        // ufw marks IPv6 rows with a trailing `(v6)` on both the
        // To and From columns (`22/tcp (v6) ALLOW IN Anywhere
        // (v6)`). It is a family marker, not part of the target:
        // leaving it in turned every v6 rule into a fake app rule
        // with garbage remote, invisible to exposure analysis.
        let to_raw = cols[..ai].join(" ");
        let from_raw = cols.get(ai + 2..).map(|c| c.join(" ")).unwrap_or_default();
        // An empty To column is not an app rule, and a missing
        // From column is not "Anywhere": truncated rows are
        // skipped with a warning, never widened.
        if to_raw.is_empty() || from_raw.is_empty() {
            warn(
                &mut snap,
                &mut suppressed,
                "ufw rule row is truncated (missing To/From column); row skipped".into(),
            );
            continue;
        }
        let strip_v6 = |v: &str| -> (String, bool) {
            match v.strip_suffix(" (v6)") {
                Some(base) => (base.trim_end().to_string(), true),
                None => (v.to_string(), false),
            }
        };
        let (to, to_v6) = strip_v6(&to_raw);
        let (from, from_v6) = strip_v6(&from_raw);
        // ufw marks both columns or neither; a one-sided marker
        // is garbled evidence, not a v4/v6 rule to guess at.
        if to_v6 != from_v6 {
            warn(
                &mut snap,
                &mut suppressed,
                "ufw rule row has a one-sided (v6) marker; row skipped".into(),
            );
            continue;
        }
        let is_v6 = to_v6;
        let (ports, protocol, app, lossy) = parse_ufw_target(&to);
        if lossy {
            // Lossy scope shown disabled (nft/pf pattern): an
            // unparseable numeric target is NOT an enabled
            // any-port rule, and a port-list span is not the
            // exact set.
            warn(
                &mut snap,
                &mut suppressed,
                format!(
                    "ufw rule {}: port list/range is represented as a span or not represented (list cap); rule shown disabled, snapshot is partial, the raw line is authoritative",
                    number.map(|n| n.to_string()).unwrap_or_else(|| "?".into())
                ),
            );
        }
        if app.is_some() {
            warn(
                &mut snap,
                &mut suppressed,
                format!(
                    "ufw rule {}: application profile port set is not represented (profile definitions are editable); snapshot is partial, the raw line is authoritative",
                    number.map(|n| n.to_string()).unwrap_or_else(|| "?".into())
                ),
            );
        }
        if direction == Direction::Forward {
            warn(
                &mut snap,
                &mut suppressed,
                "ufw routed (forwarding) rule: source/destination side is not represented; snapshot is partial".into(),
            );
        }
        // From is exactly `Anywhere` or an IP/CIDR: a case
        // variant or garbage word is not a scoped remote to
        // present (nor Anywhere to widen to).
        if from != "Anywhere" && !valid_remote(&from) {
            warn(
                &mut snap,
                &mut suppressed,
                "ufw rule row From column is not Anywhere or an IP/CIDR; row skipped".into(),
            );
            continue;
        }
        let remote = if from == "Anywhere" {
            None
        } else {
            Some(from.clone())
        };
        let name = cap_name(match (&app, ports) {
            (Some(a), _) => a.clone(),
            (None, Some((a, b))) if a == b => format!("Port {a}"),
            (None, Some((a, b))) => format!("Ports {a}-{b}"),
            _ => to.clone(),
        });
        // Exact semantic duplicates under different numbers inflate
        // the rule count and make delete-by-number pick a copy the
        // user may not mean: flag them.
        let semantic = format!(
            "{action:?}/{direction:?}/{protocol:?}/{ports:?}/{app:?}/{remote:?}/v6={is_v6}"
        );
        if !seen_semantic.insert(semantic) {
            warn(
                &mut snap,
                &mut suppressed,
                "duplicate ufw rule (same action/direction/ports/remote as an earlier rule)".into(),
            );
        }
        // Duplicate numbers would make delete-by-number ambiguous:
        // keep ids unique and say so.
        let dup = number
            .and_then(|n| seen_numbers.get(&n).copied())
            .unwrap_or(0);
        if let Some(n) = number {
            if dup > 0 {
                warn(
                    &mut snap,
                    &mut suppressed,
                    format!(
                        "duplicate ufw rule number {n}; delete-by-number is ambiguous, refresh before deleting"
                    ),
                );
            }
            *seen_numbers.entry(n).or_insert(0) += 1;
        }
        snap.rules.push(Rule {
            id: match number {
                Some(n) if dup > 0 => format!("ufw:{n}#{}", dup + 1),
                Some(n) => format!("ufw:{n}"),
                None => format!("ufw:unnumbered:{}", snap.rules.len()),
            },
            name,
            enabled: !lossy,
            action,
            direction,
            protocol,
            ports,
            app,
            remote,
            profile: Profile::All,
            backend: Backend::Ufw,
            handle: None,
            number,
            raw: line.to_string(),
        });
    }
    // Every member of a duplicate-number group is ambiguous,
    // including the first copy (delete-by-number cannot tell
    // which copy ufw means): suffix its id too so plan_delete
    // refuses all of them. Unnumbered rows get a distinct
    // namespace below so they cannot collide with numbered ids.
    {
        let dup_numbers: std::collections::BTreeSet<u32> = seen_numbers
            .iter()
            .filter(|(_, c)| **c > 1)
            .map(|(n, _)| *n)
            .collect();
        for r in &mut snap.rules {
            if let Some(n) = r.number {
                if dup_numbers.contains(&n) && r.id == format!("ufw:{n}") {
                    r.id = format!("ufw:{n}#1");
                }
            }
        }
    }
    // Rules in an inactive/unread ufw are configured, not active:
    // never list them as enabled.
    if snap.status.enabled != Some(true) {
        if !snap.rules.is_empty() {
            warn(
                &mut snap,
                &mut suppressed,
                "ufw is not active (or its status was not read); listed rules are not in effect"
                    .into(),
            );
        }
        for r in &mut snap.rules {
            r.enabled = false;
        }
    }
    finish_warnings(&mut snap, suppressed);
    snap
}

/// ufw "To" column: `22/tcp`, `6000:6007/udp`, `OpenSSH`, `Anywhere`.
/// The bool flags a lossy representation (a port list collapsed to a
/// min-max span, or a numeric spec that did not parse strictly).
fn parse_ufw_target(to: &str) -> (Option<(u16, u16)>, Protocol, Option<String>, bool) {
    let to = to.trim();
    // Destination-scoped target (`192.168.1.10 22/tcp`): the
    // local-address scope is not a profile name and must not
    // widen to any-port/anywhere. Multi-word profile names
    // (`Nginx Full`) carry no IP/port token and stay profiles.
    if to.contains(' ')
        && to.split_whitespace().any(|t| {
            valid_remote(t)
                || t.rsplit_once('/').is_some_and(|(spec, proto)| {
                    matches!(proto, "tcp" | "udp") && strict_port(spec).is_some()
                })
        })
    {
        return (None, Protocol::TcpUdp, None, true);
    }
    let (spec, proto) = match to.rsplit_once('/') {
        Some((s, "tcp")) => (s, Protocol::Tcp),
        Some((s, "udp")) => (s, Protocol::Udp),
        _ => (to, Protocol::TcpUdp),
    };
    let mut lossy = false;
    let ports = if let Some((a, b)) = spec.split_once(':') {
        match (strict_port(a), strict_port(b)) {
            (Some(a), Some(b)) if a <= b => Some((a, b)),
            _ => {
                lossy = spec.bytes().next().is_some_and(|c| c.is_ascii_digit());
                None
            }
        }
    } else if spec.contains(',') {
        // 80,443 — span; raw line keeps the exact list. Any invalid
        // entry makes the whole spec lossy, never silently dropped.
        // Count first (no allocation): an entry flood must not build
        // an unbounded Vec/BTreeSet, and past the cap the ports are
        // not represented at all.
        if spec.matches(',').count() >= MAX_PARSE_PORT_LIST {
            return (None, proto, None, true);
        }
        let mut nums: Vec<u16> = Vec::new();
        for part in spec.split(',') {
            match strict_port(part) {
                Some(p) => nums.push(p),
                None => lossy = true,
            }
        }
        match (nums.iter().min(), nums.iter().max()) {
            (Some(&lo), Some(&hi)) => {
                let distinct: std::collections::BTreeSet<u16> = nums.iter().copied().collect();
                if (hi as u32 - lo as u32 + 1) as usize != distinct.len() {
                    lossy = true;
                }
                Some((lo, hi))
            }
            _ => None,
        }
    } else {
        match strict_port(spec) {
            Some(p) => Some((p, p)),
            None => {
                // A digit-led spec that is not a strict port
                // (99999, 0, 022, 80-90) is a lossy numeric
                // target, never an application profile name.
                if spec.bytes().next().is_some_and(|c| c.is_ascii_digit()) {
                    lossy = true;
                }
                None
            }
        }
    };
    match ports {
        Some(p) => (Some(p), proto, None, lossy),
        None => {
            if to == "Anywhere" {
                (None, Protocol::Any, None, lossy)
            } else if lossy && spec.bytes().next().is_some_and(|c| c.is_ascii_digit()) {
                // A numeric spec that did not parse (incl. list-cap)
                // is not an application profile name.
                (None, proto, None, lossy)
            } else if to != spec {
                // `OpenSSH/tcp`: a protocol suffix on a
                // non-numeric spec is not an app profile name
                // (and not Any-protocol either).
                (None, proto, None, true)
            } else {
                // Application profile name (OpenSSH, Nginx Full, …).
                (None, Protocol::Any, Some(to.to_string()), lossy)
            }
        }
    }
}

struct NftChain {
    family: String,
    table: String,
    name: String,
    hook: Option<String>,
    policy: Option<Action>,
    policy_unknown: bool,
    rule_start: usize,
    rule_end: usize,
    has_block: bool,
    has_jump_or_return: bool,
    unrepresented: bool,
}

/// Retain a finished nft chain, bounded by [`MAX_PARSE_CHAINS`].
/// Past the cap the chain is dropped and the ruleset is partial:
/// its policy must not silently vanish from the verdict.
fn push_nft_chain(
    chains: &mut Vec<NftChain>,
    mut done: NftChain,
    snap: &mut Snapshot,
    suppressed: &mut usize,
    partial: &mut bool,
    capped: &mut bool,
) {
    done.rule_end = snap.rules.len();
    if chains.len() >= MAX_PARSE_CHAINS {
        *partial = true;
        if !*capped {
            *capped = true;
            warn(
                snap,
                suppressed,
                format!(
                    "nft chain list exceeds the {MAX_PARSE_CHAINS}-chain parse cap; ruleset is partial"
                ),
            );
        }
        return;
    }
    chains.push(done);
}

/// Parse `nft list ruleset` (optionally `nft -a` for handles).
/// Understands chain policies and the common rule shapes:
///   tcp dport 22 accept
///   tcp dport { 80, 443 } accept comment "web"
///   ip saddr 10.0.0.0/8 tcp dport 5432 drop
///   udp sport 53 accept
/// Lines it does not fully understand are still listed with raw text.
///
/// Enabled semantics are deliberately strict: a bare table, an
/// output-only ruleset, an accept-policy input chain with no drop
/// rules, or rules in a custom (non-hook) chain filter nothing
/// inbound and must not read as "Firewall is on". Conflicting input
/// policies across tables, a family gap (ip without ip6), or a
/// truncated/partial ruleset make the verdict unknown, never a
/// clean protected claim from whichever line came last.
/// Whitelist nft rule grammar: every token must be a modelled
/// match/verdict/statement or its value. A denylist let narrow
/// drops (`vlan id 10 ... drop`, `quota over ... drop`,
/// `ip protocol 6 accept`) read as anywhere/any-port coverage.
/// Unknown token => unrepresented + partial, never enabled.
/// A token that is exactly one quoted string: opening quote,
/// no unescaped interior quote, closing quote last. `"web`,
/// `"web"x` and `"we"b"` are not quoted values.
fn nft_properly_quoted(tok: &str) -> bool {
    let bytes = tok.as_bytes();
    if bytes.len() < 2 || bytes[0] != b'"' {
        return false;
    }
    let mut i = 1;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => i += 2,
            b'"' => return i == bytes.len() - 1,
            _ => i += 1,
        }
    }
    false
}

/// An odd number of unescaped quotes: the tail of the line is
/// inside a string this parser cannot delimit, so no verdict
/// or scope read from it is trustworthy.
fn nft_unterminated_quote(line: &str) -> bool {
    let mut in_quote = false;
    let mut escaped = false;
    for c in line.chars() {
        if escaped {
            escaped = false;
        } else if c == '\\' && in_quote {
            escaped = true;
        } else if c == '"' {
            in_quote = !in_quote;
        }
    }
    in_quote
}

fn nft_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

fn nft_number_or_hex(s: &str) -> bool {
    nft_digits(s)
        || s.strip_prefix("0x")
            .is_some_and(|h| !h.is_empty() && h.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// Unquoted chain/set name: `ufw-before-input`, `@blocked`.
fn nft_chain_name(s: &str) -> bool {
    let s = s.strip_prefix('@').unwrap_or(s);
    !s.is_empty()
        && s.bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

fn nft_port_value(s: &str) -> bool {
    if let Some((a, b)) = s.split_once('-') {
        return matches!((strict_port(a), strict_port(b)), (Some(a), Some(b)) if a <= b);
    }
    strict_port(s).is_some() || (s.starts_with('@') && nft_chain_name(s))
}

fn nft_addr_value(s: &str) -> bool {
    if s.starts_with('@') {
        return nft_chain_name(s);
    }
    if valid_remote(s) {
        return true;
    }
    // Address range: represented only approximately (remote
    // stays None, rule disabled), but it is modelled grammar.
    match s.split_once('-') {
        Some((a, b)) => valid_remote(a) && valid_remote(b),
        None => false,
    }
}

fn nft_name_value(s: &str) -> bool {
    nft_digits(s)
        || (s.starts_with('@') && nft_chain_name(s))
        || (!s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'*')))
}

/// Consume one modelled value (or `{ ... }` set) at `*i`.
/// A quoted token is a value only where `quoted_ok` (interface
/// names, owner names); anywhere else it is unknown scope,
/// never a value silently swallowed. `vmap` is left for the
/// caller's statement loop when `allow_vmap` (`dport vmap
/// { ... }` is the map, not a port named vmap).
fn nft_consume_value(
    words: &[&str],
    i: &mut usize,
    quoted_ok: bool,
    allow_vmap: bool,
    validate: impl Fn(&str) -> bool,
) -> bool {
    let Some(&value) = words.get(*i) else {
        return false;
    };
    if allow_vmap && value == "vmap" {
        return true;
    }
    *i += 1;
    if value == "{" {
        let mut elements = 0usize;
        loop {
            let Some(&tok) = words.get(*i) else {
                return false;
            };
            *i += 1;
            if tok == "}" {
                return elements > 0;
            }
            for piece in tok.split(',') {
                if piece.is_empty() {
                    continue;
                }
                elements += 1;
                let ok = if piece.contains('"') {
                    quoted_ok && nft_properly_quoted(piece)
                } else {
                    validate(piece)
                };
                if !ok {
                    return false;
                }
            }
        }
    }
    if value.contains('"') {
        quoted_ok && nft_properly_quoted(value)
    } else {
        validate(value)
    }
}

/// `counter [packets N] [bytes N]` tail (keyword consumed).
fn nft_consume_counter(words: &[&str], i: &mut usize) -> bool {
    while matches!(words.get(*i), Some(&"packets" | &"bytes")) {
        if !words.get(*i + 1).is_some_and(|v| nft_digits(v)) {
            return false;
        }
        *i += 2;
    }
    true
}

/// `log [prefix "..."] [level info] [group N] ...` tail.
fn nft_consume_log(words: &[&str], i: &mut usize) -> bool {
    while let Some(&key) = words.get(*i) {
        if !matches!(
            key,
            "prefix" | "level" | "group" | "snaplen" | "queue-threshold"
        ) {
            break;
        }
        let Some(&value) = words.get(*i + 1) else {
            return false;
        };
        let ok = match key {
            "prefix" => nft_properly_quoted(value),
            "level" => matches!(
                value,
                "emerg" | "alert" | "crit" | "err" | "warn" | "notice" | "info" | "debug" | "audit"
            ),
            _ => nft_digits(value),
        };
        if !ok {
            return false;
        }
        *i += 2;
    }
    true
}

/// `limit rate [over] N/unit [burst N packets]` tail. The
/// rate shape is validated, not skipped: `limit rate banana`
/// and `burst banana packets` are unknown grammar.
fn nft_consume_limit(words: &[&str], i: &mut usize) -> bool {
    if words.get(*i) != Some(&"rate") {
        return false;
    }
    *i += 1;
    if words.get(*i) == Some(&"over") {
        *i += 1;
    }
    let Some(&rate) = words.get(*i) else {
        return false;
    };
    *i += 1;
    let rate_ok = match rate.split_once('/') {
        Some((n, unit)) => nft_digits(n) && matches!(unit, "second" | "minute" | "hour" | "day"),
        None => false,
    };
    if !rate_ok {
        return false;
    }
    if words.get(*i) == Some(&"burst") {
        let ok = words.get(*i + 1).is_some_and(|v| nft_digits(v))
            && words.get(*i + 2) == Some(&"packets");
        if !ok {
            return false;
        }
        *i += 3;
    }
    true
}

/// `queue [N|N-M] [num N|N-M] [bypass] [fanout]` tail.
/// Anything else (`queue num "0"`, `queue banana`) is left
/// unconsumed or refused, so it reads as unknown scope.
fn nft_consume_queue(words: &[&str], i: &mut usize) -> bool {
    let numeric = |s: &str| match s.split_once('-') {
        Some((a, b)) => nft_digits(a) && nft_digits(b),
        None => nft_digits(s),
    };
    if words.get(*i).is_some_and(|v| numeric(v)) {
        *i += 1;
    }
    let (mut seen_num, mut seen_bypass, mut seen_fanout) = (false, false, false);
    loop {
        match words.get(*i) {
            Some(&"num") if !seen_num => {
                if !words.get(*i + 1).is_some_and(|v| numeric(v)) {
                    return false;
                }
                seen_num = true;
                *i += 2;
            }
            Some(&"bypass") if !seen_bypass => {
                seen_bypass = true;
                *i += 1;
            }
            Some(&"fanout") if !seen_fanout => {
                seen_fanout = true;
                *i += 1;
            }
            _ => return true,
        }
    }
}

/// `reject [with icmp port-unreachable | with tcp reset]` tail.
fn nft_consume_reject(words: &[&str], i: &mut usize) -> bool {
    if words.get(*i) != Some(&"with") {
        return true;
    }
    *i += 1;
    let mut n = 0;
    while n < 3
        && words.get(*i).is_some_and(|t| {
            matches!(
                *t,
                "icmp"
                    | "icmpv6"
                    | "tcp"
                    | "reset"
                    | "port-unreachable"
                    | "host-unreachable"
                    | "net-unreachable"
                    | "addr-unreachable"
                    | "admin-prohibited"
                    | "host-prohibited"
                    | "net-prohibited"
                    | "no-route"
            )
        })
    {
        *i += 1;
        n += 1;
    }
    n > 0
}

/// `vmap { key : verdict, ... }` / `vmap @map` tail. Every
/// element verdict is validated; trailing grammar after the
/// closing brace is the caller's loop to judge, never skipped.
fn nft_consume_vmap(words: &[&str], i: &mut usize) -> bool {
    let Some(&next) = words.get(*i) else {
        return false;
    };
    if next.starts_with('@') {
        *i += 1;
        return nft_chain_name(next);
    }
    if next != "{" {
        return false;
    }
    *i += 1;
    let mut elements = 0usize;
    loop {
        let Some(&key) = words.get(*i) else {
            return false;
        };
        if key == "}" {
            *i += 1;
            return elements > 0;
        }
        *i += 1;
        // Key: a port/address/state/service name, or a quoted
        // interface name. A bare `:`/`,`/`{` is not a key.
        if matches!(key, ":" | "," | "{")
            || (key.contains('"') && !nft_properly_quoted(key))
            || words.get(*i) != Some(&":")
        {
            return false;
        }
        *i += 1;
        elements += 1;
        // Element statements until the comma (attached to the
        // last token) or the closing brace: counter/log may
        // accompany one terminal verdict, nothing else may.
        let mut terminal = false;
        let mut statements = 0usize;
        loop {
            let Some(&raw) = words.get(*i) else {
                return false;
            };
            if raw == "}" {
                if statements == 0 {
                    return false;
                }
                break;
            }
            let (tok, comma) = match raw.strip_suffix(',') {
                Some(t) if !t.is_empty() => (t, true),
                _ => (raw, false),
            };
            *i += 1;
            statements += 1;
            let ok = match tok {
                "accept" | "drop" | "continue" | "return" => {
                    if terminal {
                        return false;
                    }
                    terminal = true;
                    true
                }
                "reject" => {
                    if terminal {
                        return false;
                    }
                    terminal = true;
                    nft_consume_reject(words, i)
                }
                "jump" | "goto" => {
                    if terminal {
                        return false;
                    }
                    terminal = true;
                    // Target may carry the element comma.
                    let target = words.get(*i).map(|t| t.strip_suffix(',').unwrap_or(t));
                    match target {
                        Some(t) if nft_chain_name(t) => {
                            let had_comma = words[*i].ends_with(',');
                            *i += 1;
                            if had_comma {
                                break;
                            }
                            true
                        }
                        _ => false,
                    }
                }
                "queue" => {
                    if terminal {
                        return false;
                    }
                    terminal = true;
                    nft_consume_queue(words, i)
                }
                "counter" => nft_consume_counter(words, i),
                "log" => nft_consume_log(words, i),
                "limit" => nft_consume_limit(words, i),
                _ => false,
            };
            if !ok {
                return false;
            }
            if comma {
                break;
            }
            // A value consumed above may carry the comma
            // (`counter packets 1, ...` is not nft spelling;
            // `log prefix "x",` is): the last consumed token
            // ending in a comma ends the element.
            if *i > 0 && words[*i - 1].ends_with(',') && tok != words[*i - 1] {
                break;
            }
        }
        if statements == 0 {
            return false;
        }
    }
}

fn nft_unknown_scope(words: &[&str]) -> bool {
    // Duplicate/contradictory scope headers: `icmp tcp`,
    // `ip ip6`, `tcp tcp`, `counter counter` are not the
    // single-protocol rule the model presents.
    let count = |w: &str| words.iter().filter(|x| **x == w).count();
    if [
        "tcp", "udp", "icmp", "icmpv6", "ip", "ip6", "counter", "log", "reject", "limit", "queue",
        "jump", "goto",
    ]
    .iter()
    .any(|w| count(w) > 1)
    {
        return true;
    }
    let proto_headers = count("tcp") + count("udp") + count("icmp") + count("icmpv6");
    if proto_headers > 1 || (count("ip") > 0 && count("ip6") > 0) {
        return true;
    }
    let mut i = 0;
    // Match scope after the terminal verdict (`accept tcp
    // dport 22`) is not the scope the model reads; only
    // trailing counter/log/handle statements may follow it.
    let mut seen_verdict = false;
    while i < words.len() {
        let w = words[i];
        i += 1;
        // A quoted token is only valid as a consumed value
        // (iifname/oifname/log prefix/comment). In statement
        // position (`tcp "dport" 22 accept`, `"banana" tcp
        // ...`) it is unknown scope: the rest of the line is
        // never break-and-accept. `comment` reaches here only
        // un-truncated, i.e. foreign grammar.
        if w.contains('"') || w == "comment" {
            return true;
        }
        match w {
            "tcp" | "udp" | "icmp" | "icmpv6" | "ip" | "ip6" | "return" | "continue" => {
                if seen_verdict {
                    return true;
                }
            }
            "accept" | "drop" => {
                if seen_verdict {
                    return true;
                }
                seen_verdict = true;
            }
            "reject" => {
                if seen_verdict || !nft_consume_reject(words, &mut i) {
                    return true;
                }
                seen_verdict = true;
            }
            "saddr" | "daddr" => {
                if seen_verdict || !nft_consume_value(words, &mut i, false, true, nft_addr_value) {
                    return true;
                }
            }
            "sport" | "dport" => {
                if seen_verdict || !nft_consume_value(words, &mut i, false, true, nft_port_value) {
                    return true;
                }
            }
            "iifname" | "oifname" | "iif" | "oif" => {
                if seen_verdict || !nft_consume_value(words, &mut i, true, true, nft_name_value) {
                    return true;
                }
            }
            "iifgroup" | "oifgroup" | "skuid" | "skgid" => {
                if seen_verdict || !nft_consume_value(words, &mut i, true, true, nft_name_value) {
                    return true;
                }
            }
            "jump" | "goto" => {
                // Target is an unquoted chain name, never a
                // quoted string or a set.
                if seen_verdict || !words.get(i).is_some_and(|t| nft_chain_name(t)) {
                    return true;
                }
                i += 1;
            }
            "queue" => {
                if seen_verdict || !nft_consume_queue(words, &mut i) {
                    return true;
                }
            }
            "counter" => {
                if !nft_consume_counter(words, &mut i) {
                    return true;
                }
            }
            "log" => {
                if !nft_consume_log(words, &mut i) {
                    return true;
                }
            }
            "limit" => {
                if seen_verdict || !nft_consume_limit(words, &mut i) {
                    return true;
                }
            }
            "ct" => {
                // Bounded scoped tail, never return-and-skip:
                // `ct state established accept banana` must
                // still meet the banana. The standard state
                // forms stay representation-partial only.
                if seen_verdict {
                    return true;
                }
                let Some(&key) = words.get(i) else {
                    return true;
                };
                i += 1;
                let ok = match key {
                    "state" => nft_consume_value(words, &mut i, false, true, |v| {
                        v.split(',').all(|s| {
                            matches!(
                                s,
                                "new"
                                    | "established"
                                    | "related"
                                    | "invalid"
                                    | "untracked"
                                    | "snat"
                                    | "dnat"
                            )
                        }) && !v.is_empty()
                    }),
                    "direction" => nft_consume_value(words, &mut i, false, true, |v| {
                        matches!(v, "original" | "reply")
                    }),
                    "status" => nft_consume_value(words, &mut i, false, true, |v| {
                        !v.is_empty()
                            && v.split(',').all(|s| {
                                matches!(
                                    s,
                                    "expected"
                                        | "seen-reply"
                                        | "assured"
                                        | "confirmed"
                                        | "snat"
                                        | "dnat"
                                        | "dying"
                                )
                            })
                    }),
                    "mark" | "zone" | "id" | "packets" | "bytes" | "avgpkt" => {
                        nft_consume_value(words, &mut i, false, true, nft_number_or_hex)
                    }
                    "expiration" => nft_consume_value(words, &mut i, false, true, nft_name_value),
                    "helper" | "label" => {
                        nft_consume_value(words, &mut i, true, true, nft_name_value)
                    }
                    _ => false,
                };
                if !ok {
                    return true;
                }
            }
            "meta" => {
                if seen_verdict {
                    return true;
                }
                let Some(&key) = words.get(i) else {
                    return true;
                };
                i += 1;
                let ok = match key {
                    "mark" | "length" | "cpu" | "random" | "iiftype" | "oiftype" => {
                        nft_consume_value(words, &mut i, false, true, nft_number_or_hex)
                    }
                    "priority" => nft_consume_value(words, &mut i, false, true, |v| {
                        !v.is_empty()
                            && v.bytes()
                                .all(|b| b.is_ascii_digit() || b == b':' || b == b'x')
                    }),
                    "nfproto" => nft_consume_value(words, &mut i, false, true, |v| {
                        matches!(v, "ipv4" | "ipv6") || nft_digits(v)
                    }),
                    "l4proto" | "protocol" => nft_consume_value(words, &mut i, false, true, |v| {
                        matches!(
                            v,
                            "tcp"
                                | "udp"
                                | "icmp"
                                | "icmpv6"
                                | "sctp"
                                | "dccp"
                                | "gre"
                                | "esp"
                                | "ah"
                        ) || nft_digits(v)
                    }),
                    "iif" | "oif" | "iifname" | "oifname" | "skuid" | "skgid" => {
                        nft_consume_value(words, &mut i, true, true, nft_name_value)
                    }
                    "day" | "hour" | "time" => nft_consume_value(words, &mut i, false, true, |v| {
                        !v.is_empty()
                            && v.bytes()
                                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'-'))
                    }),
                    _ => false,
                };
                if !ok {
                    return true;
                }
            }
            "vmap" => {
                if seen_verdict || !nft_consume_vmap(words, &mut i) {
                    return true;
                }
                seen_verdict = true;
            }
            "#" => {
                // `# handle N` is trailing or it is foreign.
                if words.get(i) == Some(&"handle")
                    && words.get(i + 1).is_some_and(|v| nft_digits(v))
                    && i + 2 == words.len()
                {
                    i += 2;
                } else {
                    return true;
                }
            }
            _ => return true,
        }
    }
    false
}

pub fn parse_nft_ruleset(text: &str) -> Snapshot {
    if text.len() > MAX_BACKEND_TEXT_BYTES {
        return oversized_snapshot(Backend::Nftables, "nftables");
    }
    let mut snap = Snapshot::default();
    snap.status.backend = Backend::Nftables;
    snap.status.available = false;
    snap.status.detail = "nftables output was not understood".into();
    let mut suppressed = 0usize;
    let mut recognized = false;
    let mut partial = false;
    let mut depth: i32 = 0;
    let mut table: Option<(String, String)> = None;
    let mut chains: Vec<NftChain> = Vec::new();
    let mut current: Option<NftChain> = None;
    let mut handle_counts: std::collections::BTreeMap<String, usize> =
        std::collections::BTreeMap::new();
    let mut seen_raw: BTreeSet<String> = BTreeSet::new();
    let mut capped = false;
    let mut chain_capped = false;

    for raw_line in text.lines() {
        if raw_line.len() > MAX_BACKEND_LINE_BYTES {
            partial = true;
            warn(
                &mut snap,
                &mut suppressed,
                "nft: oversized line skipped; ruleset is partial".into(),
            );
            continue;
        }
        let line = raw_line.trim().trim_end_matches(';');
        // Brace delta outside quoted strings (comments may hold braces).
        let mut delta: i32 = 0;
        let mut in_quote = false;
        let mut escaped = false;
        for c in line.chars() {
            if escaped {
                escaped = false;
            } else if c == '\\' && in_quote {
                escaped = true;
            } else if c == '"' {
                in_quote = !in_quote;
            } else if !in_quote && c == '{' {
                delta += 1;
            } else if !in_quote && c == '}' {
                delta -= 1;
            }
        }
        let depth_before = depth;
        depth += delta;
        if depth < 0 {
            partial = true;
            depth = 0;
        }
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if depth_before == 0 {
            // Only a well-formed table header is recognised here;
            // verdict words in garbage are not rules.
            let words: Vec<&str> = line.split_whitespace().collect();
            if words.len() >= 4
                && words[0] == "table"
                && matches!(
                    words[1],
                    "ip" | "ip6" | "inet" | "arp" | "bridge" | "netdev"
                )
                && words[2] != "{"
                // The brace is the fourth token, not a brace
                // anywhere later (`table inet filter junk {`
                // is not a table header this parser read).
                && words[3] == "{"
            {
                recognized = true;
                table = Some((words[1].to_string(), words[2].to_string()));
                // Compact one-line form (`table inet filter {
                // chain input { ... policy drop; ... } }`):
                // contents on the header line are not parsed,
                // so the verdict is partial, never "off".
                let after_brace = line.split_once('{').map(|(_, r)| r.trim()).unwrap_or("");
                if !after_brace.is_empty() {
                    partial = true;
                    warn(
                        &mut snap,
                        &mut suppressed,
                        "nft: compact table contents on the header line are not parsed; ruleset is partial"
                            .into(),
                    );
                }
            } else if line != "}" {
                partial = true;
                warn(
                    &mut snap,
                    &mut suppressed,
                    "nft: unrecognised line outside a table; ruleset is partial".into(),
                );
            }
            continue;
        }
        if depth_before == 1 {
            // Table level: chains, plus named sets/counters/etc.
            if let Some(rest) = line.strip_prefix("chain ") {
                let name = rest
                    .split_whitespace()
                    .next()
                    .unwrap_or("")
                    .trim_end_matches('{')
                    .to_string();
                // `chain input {` / `chain input{`: the brace
                // follows the name, it is not a brace anywhere
                // on the line (e.g. inside a trailing comment).
                let brace_ok = {
                    let toks: Vec<&str> = rest.split_whitespace().collect();
                    toks.len() >= 2 && toks[1] == "{"
                        || toks
                            .first()
                            .is_some_and(|t| t.ends_with('{') && t.len() > 1)
                };
                if name.is_empty() || !brace_ok {
                    partial = true;
                    warn(
                        &mut snap,
                        &mut suppressed,
                        "nft: malformed chain header; ruleset is partial".into(),
                    );
                    continue;
                }
                if let Some(done) = current.take() {
                    push_nft_chain(
                        &mut chains,
                        done,
                        &mut snap,
                        &mut suppressed,
                        &mut partial,
                        &mut chain_capped,
                    );
                }
                let after_brace = line.split_once('{').map(|(_, r)| r.trim()).unwrap_or("");
                if !after_brace.is_empty() {
                    partial = true;
                    warn(
                        &mut snap,
                        &mut suppressed,
                        "nft: compact chain contents on the header line are not parsed; ruleset is partial"
                            .into(),
                    );
                }
                let (family, tname) = table.clone().unwrap_or_default();
                current = Some(NftChain {
                    family,
                    table: tname,
                    name,
                    hook: None,
                    policy: None,
                    policy_unknown: false,
                    rule_start: snap.rules.len(),
                    rule_end: snap.rules.len(),
                    has_block: false,
                    has_jump_or_return: false,
                    unrepresented: false,
                });
            } else if line == "}" {
                if let Some(done) = current.take() {
                    push_nft_chain(
                        &mut chains,
                        done,
                        &mut snap,
                        &mut suppressed,
                        &mut partial,
                        &mut chain_capped,
                    );
                }
                table = None;
            } else if !matches!(
                line.split_whitespace().next().unwrap_or(""),
                "set"
                    | "counter"
                    | "flowtable"
                    | "map"
                    | "quota"
                    | "limit"
                    | "ct"
                    | "elements"
                    | "type"
                    | "flags"
                    | "timeout"
                    | "size"
                    | "auto-merge"
                    | "policy"
            ) && !line.starts_with('}')
            {
                partial = true;
                warn(
                    &mut snap,
                    &mut suppressed,
                    "nft: unrecognised table-level line; ruleset is partial".into(),
                );
            }
            continue;
        }
        // depth_before >= 2: inside a chain (2) or a nested block (3+).
        if depth_before > 2 {
            continue;
        }
        if line == "}" {
            if let Some(done) = current.take() {
                push_nft_chain(
                    &mut chains,
                    done,
                    &mut snap,
                    &mut suppressed,
                    &mut partial,
                    &mut chain_capped,
                );
            }
            continue;
        }
        let Some(chain) = current.as_mut() else {
            // Inside a named set/counter block at table level.
            continue;
        };
        if line.starts_with("type ") && line.contains("hook") {
            let words: Vec<&str> = line.split_whitespace().collect();
            // Whitelist grammar: `type filter hook <hook>
            // priority <int>; [policy <action>;]`. A nat/route
            // chain, a device-scoped hook, or trailing junk is
            // not a filter base chain the model represents.
            let type_ok = words.get(1) == Some(&"filter")
                && words.get(2) == Some(&"hook")
                && words.get(4) == Some(&"priority")
                && words
                    .get(5)
                    .is_some_and(|v| v.trim_end_matches(';').parse::<i64>().is_ok())
                && (words.len() == 6
                    || (words.len() == 8
                        && words.get(6) == Some(&"policy")
                        && matches!(
                            words.get(7).map(|v| v.trim_end_matches(';')),
                            Some("drop" | "accept")
                        )));
            if !type_ok {
                partial = true;
                chain.policy_unknown = true;
                chain.unrepresented = true;
                chain.has_block = false;
                for r in &mut snap.rules[chain.rule_start..] {
                    r.enabled = false;
                }
                warn(
                    &mut snap,
                    &mut suppressed,
                    "nft: chain type/hook line is not a represented filter base chain; rules shown disabled, ruleset is partial"
                        .into(),
                );
            }
            let hook = words
                .iter()
                .position(|w| *w == "hook")
                .and_then(|i| words.get(i + 1))
                .map(|h| h.trim_end_matches(';').to_string());
            let policy = words
                .iter()
                .position(|w| *w == "policy")
                .and_then(|i| words.get(i + 1))
                .and_then(|p| match p.trim_end_matches(';') {
                    "drop" => Some(Action::Block),
                    "accept" => Some(Action::Allow),
                    _ => None,
                });
            let policy_present = words.iter().any(|w| *w == "policy");
            if chain.hook.is_some() && chain.hook != hook {
                partial = true;
                chain.policy_unknown = true;
                warn(
                    &mut snap,
                    &mut suppressed,
                    "nft: conflicting duplicate chain type/hook lines; verdict unknown".into(),
                );
            }
            if chain.policy.is_some() && policy.is_some() && chain.policy != policy {
                partial = true;
                chain.policy_unknown = true;
                warn(
                    &mut snap,
                    &mut suppressed,
                    "nft: conflicting duplicate chain policy lines; verdict unknown".into(),
                );
            }
            if chain.hook.is_none() {
                if snap.rules.len() > chain.rule_start {
                    // Rules listed before the hook were checked
                    // under a provisional direction; the hook
                    // landing late cannot revalidate them.
                    partial = true;
                    chain.unrepresented = true;
                    for r in &mut snap.rules[chain.rule_start..] {
                        r.enabled = false;
                    }
                    warn(
                        &mut snap,
                        &mut suppressed,
                        "nft: chain type/hook line after rules; prior rules shown disabled, ruleset is partial"
                            .into(),
                    );
                }
                chain.hook = hook;
            }
            if policy_present && policy.is_none() {
                chain.policy_unknown = true;
                warn(
                    &mut snap,
                    &mut suppressed,
                    "nft: chain policy was not understood; verdict unknown".into(),
                );
            }
            if policy.is_some() && chain.policy.is_none() {
                chain.policy = policy;
            }
            // Direction comes from the hook, not the chain name:
            // fix up any rules already listed for this chain.
            let dir = match chain.hook.as_deref() {
                Some("output") | Some("postrouting") | Some("egress") => Direction::Outbound,
                Some("forward") => Direction::Forward,
                _ => Direction::Inbound,
            };
            for r in &mut snap.rules[chain.rule_start..] {
                r.direction = dir;
            }
            continue;
        }
        if line.starts_with("set ") || line.starts_with("elements") || line == "{" {
            continue;
        }
        // A rule line must contain a verdict to be listed as a rule.
        // Search for the verdict outside the comment: a comment like
        // "drop ssh" on an accept rule must not flip its action.
        let comment = extract_quoted(line, "comment");
        let orig_line = line.to_string();
        // An unterminated quote anywhere on the rule line
        // (comment included) makes the whole line unknown:
        // scope/verdict boundaries inside it cannot be read.
        let unterminated_quote = nft_unterminated_quote(&orig_line);
        let bare;
        // Truncate at the real comment token (outside quotes,
        // token-bounded), never at the first "comment"
        // substring: `iifname "comment" tcp dport 22 accept
        // comment "web"` kept its verdict only if the quoted
        // word does not cut the line.
        let mut comment_tail_bad = false;
        let line = match quoted_key_pos(line, "comment") {
            Some(pos) => {
                // After `comment` only a quoted string and an
                // optional `# handle N` may follow; trailing
                // verdicts/garbage are foreign grammar.
                let tail: Vec<&str> = split_quoted(&line[pos..]);
                // The quoted string must be properly
                // terminated: `comment "unterminated` is not
                // a comment this parser read.
                comment_tail_bad = !matches!(
                    tail.as_slice(),
                    ["comment", quoted] if nft_properly_quoted(quoted)
                ) && !matches!(
                    tail.as_slice(),
                    ["comment", quoted, "#", "handle", n]
                        if nft_properly_quoted(quoted)
                            && !n.is_empty()
                            && n.bytes().all(|b| b.is_ascii_digit())
                );
                bare = line[..pos].trim_end().to_string();
                bare.as_str()
            }
            None => line,
        };
        // Quote-aware: `iifname "drop" ... accept` is an Allow
        // rule with an interface named drop, not a Block rule.
        let words: Vec<&str> = split_quoted(line);
        let scope_line = mask_quoted(line);
        // Negated scope (`saddr != ...`, `dport != ...`) cannot
        // be represented as its positive opposite or as
        // anywhere/any-port: the rule is not listed and the
        // ruleset verdict is partial/unknown, never clean.
        if words.contains(&"!=") {
            partial = true;
            warn(
                &mut snap,
                &mut suppressed,
                "nft rule: negated scope is not represented; rule not listed, ruleset is partial"
                    .into(),
            );
            continue;
        }
        // `jump dropchain` / `goto accept` name a chain; the word
        // after jump/goto is not a verdict.
        // `log`/`limit` are non-terminal statements, not verdicts:
        // `tcp dport 22 log drop` drops. The verdict is the first
        // terminal word (Allow/Block); only a rule with no terminal
        // word is a bare Log/Limit rule.
        let mut first_nonterminal: Option<Action> = None;
        let mut action: Option<Action> = None;
        let mut terminal_count = 0usize;
        for (i, w) in words.iter().enumerate() {
            // Nothing after a comment marker is a verdict, quoted
            // or not ("comment drop" must not mint a Block rule).
            if *w == "comment" {
                break;
            }
            if i > 0
                && matches!(
                    words[i - 1],
                    "jump"
                        | "goto"
                        | "iifname"
                        | "oifname"
                        | "iif"
                        | "oif"
                        | "iifgroup"
                        | "oifgroup"
                        | "comment"
                        | "counter"
                        | "quota"
                        | "limit"
                )
            {
                continue;
            }
            match action_word(w) {
                Some(a @ (Action::Allow | Action::Block)) => {
                    terminal_count += 1;
                    if action.is_none() {
                        action = Some(a);
                    }
                }
                Some(a) => {
                    if first_nonterminal.is_none() {
                        first_nonterminal = Some(a);
                    }
                }
                None => {}
            }
        }
        let action = action.or(first_nonterminal);
        if terminal_count > 1 {
            // `accept drop` is not a rule nft accepts; the
            // first verdict is not silently the rule's meaning.
            partial = true;
            warn(
                &mut snap,
                &mut suppressed,
                "nft rule: multiple terminal verdicts; rule shown disabled, ruleset is partial"
                    .into(),
            );
        }
        if words
            .iter()
            .any(|w| matches!(*w, "jump" | "goto" | "return" | "continue" | "queue"))
        {
            chain.has_jump_or_return = true;
        }
        // Interface/owner/state scope is not modelled: an
        // `iifname "lo" drop` is not an anywhere Block and
        // must not count as filtering coverage.
        // Family qualifier narrower than the chain family
        // (`ip saddr ...` in an inet chain, icmp in inet)
        // scopes the rule to one family the model calls All.
        let family_scoped = chain.unrepresented
            || !matches!(chain.family.as_str(), "ip" | "ip6" | "inet")
            || (chain.family == "inet"
                && words
                    .iter()
                    .any(|w| matches!(*w, "ip" | "ip6" | "icmp" | "icmpv6")))
            || (chain.family == "ip" && words.contains(&"ip6"))
            || (chain.family == "ip6" && words.contains(&"ip"));
        let scoped = family_scoped
            || words.iter().any(|w| {
                matches!(
                    *w,
                    "iifname"
                        | "oifname"
                        | "iif"
                        | "oif"
                        | "iifgroup"
                        | "oifgroup"
                        | "ct"
                        | "meta"
                        | "skuid"
                        | "skgid"
                        | "vmap"
                        | "queue"
                        | "jump"
                        | "goto"
                        | "return"
                        | "continue"
                )
            });
        if scoped {
            // Representation-partial (warning + disabled), not
            // verdict-partial: a drop policy covering both
            // families still confirms filtering beside a
            // standard `ct state established accept`. Truly
            // unknown scope below IS verdict-partial.
            warn(
                &mut snap,
                &mut suppressed,
                "nft rule: interface/owner/state scope is not represented; rule shown disabled (partial representation)"
                    .into(),
            );
        }
        let Some(action) = action else {
            if chain.has_jump_or_return
                && words
                    .iter()
                    .any(|w| matches!(*w, "jump" | "goto" | "return"))
            {
                warn(
                    &mut snap,
                    &mut suppressed,
                    "nft rule: jump/goto/return verdict is not represented; see raw line".into(),
                );
            }
            // A chain line with no modelled verdict is clean
            // only when it is a modelled non-terminal
            // statement (counter/queue/jump/goto/return/
            // continue, with modelled match scope). Foreign
            // lines (`redirect to :80`, `dnat to ...`,
            // `masquerade`, `banana`), match-only lines
            // (`tcp dport 22`), a leading comment swallowing
            // the rule, and unterminated quotes are partial,
            // never silently ignored beside a drop policy.
            let unknown = comment_tail_bad || unterminated_quote || nft_unknown_scope(&words);
            let statement_present = words.iter().enumerate().any(|(idx, w)| {
                matches!(
                    *w,
                    "counter" | "log" | "limit" | "queue" | "return" | "continue" | "jump" | "goto"
                ) && (idx == 0
                    || !matches!(
                        words[idx - 1],
                        "iifname"
                            | "oifname"
                            | "iif"
                            | "oif"
                            | "jump"
                            | "goto"
                            | "saddr"
                            | "daddr"
                            | "sport"
                            | "dport"
                            | "skuid"
                            | "skgid"
                            | "prefix"
                            | "ct"
                            | "meta"
                            | "queue"
                            | "limit"
                            | "counter"
                            | "log"
                    ))
            });
            if unknown || !statement_present {
                partial = true;
                warn(
                    &mut snap,
                    &mut suppressed,
                    "nft rule: no modelled verdict on this chain line; verdict unknown, ruleset is partial"
                        .into(),
                );
            }
            continue;
        };
        if snap.rules.len() >= MAX_PARSE_RULES {
            partial = true;
            if !capped {
                capped = true;
                warn(
                    &mut snap,
                    &mut suppressed,
                    format!(
                        "nft rule list exceeds the {MAX_PARSE_RULES}-rule parse cap; ruleset is partial"
                    ),
                );
            }
            continue;
        }
        let proto_words = match words.iter().position(|w| *w == "reject") {
            Some(pos) => &words[..pos],
            None => &words[..],
        };
        let protocol = if proto_words.contains(&"tcp") {
            Protocol::Tcp
        } else if proto_words.contains(&"udp") {
            Protocol::Udp
        } else if proto_words.iter().any(|w| w.starts_with("icmp")) {
            Protocol::Icmp
        } else {
            Protocol::Any
        };
        let direction = match chain.hook.as_deref() {
            Some("output") | Some("postrouting") | Some("egress") => Direction::Outbound,
            Some("forward") => Direction::Forward,
            Some(_) => Direction::Inbound,
            // Custom chain: direction unknown until the hook line
            // (or forever); provisional guess from the name, warned
            // at the end if no hook ever appears.
            None => match chain.name.to_ascii_lowercase().as_str() {
                "output" | "out" => Direction::Outbound,
                "forward" => Direction::Forward,
                _ => Direction::Inbound,
            },
        };
        let (ports, lossy) = nft_ports(&scope_line);
        if lossy {
            warn(
                &mut snap,
                &mut suppressed,
                "nft rule: port set/range or source port is represented approximately or not represented (list cap); the raw line is authoritative"
                    .into(),
            );
        }
        // Both-side scope cannot collapse to one side silently:
        // the model holds one remote/port, so say what was dropped.
        if find_token(&scope_line, "saddr").is_some() && find_token(&scope_line, "daddr").is_some()
        {
            warn(
                &mut snap,
                &mut suppressed,
                "nft rule: both source and destination address scope; only one is represented, see raw line"
                    .into(),
            );
        }
        if find_token(&scope_line, "sport").is_some() && find_token(&scope_line, "dport").is_some()
        {
            warn(
                &mut snap,
                &mut suppressed,
                "nft rule: both source and destination port scope; only the destination port is represented, see raw line"
                    .into(),
            );
        }
        let remote = nft_remote_for(&scope_line, direction);
        // Unrepresented scope (set/range remote, lossy ports,
        // both-side scope, rate limit on a terminal verdict)
        // must not read as enabled anywhere/any-port.
        // Both tcp and udp named, or a port with no tcp/udp:
        // neither is the single-protocol port rule the model
        // would present.
        let proto_ambiguous = (words.contains(&"tcp") && words.contains(&"udp"))
            || (ports.is_some() && !words.contains(&"tcp") && !words.contains(&"udp"));
        if proto_ambiguous {
            warn(
                &mut snap,
                &mut suppressed,
                "nft rule: protocol/port combination is not represented; rule shown disabled"
                    .into(),
            );
        }
        let has_saddr = find_token(&scope_line, "saddr").is_some();
        let has_daddr = find_token(&scope_line, "daddr").is_some();
        let dup_scope = ["saddr", "daddr", "sport", "dport"]
            .iter()
            .any(|k| words.iter().filter(|w| *w == k).count() > 1);
        let unknown_scope = comment_tail_bad || unterminated_quote || nft_unknown_scope(&words);
        if unknown_scope || dup_scope {
            partial = true;
            warn(
                &mut snap,
                &mut suppressed,
                "nft rule: unknown or duplicate scope is not represented; rule shown disabled, ruleset is partial"
                    .into(),
            );
        }
        // Wrong-side address: destination scope inbound (or
        // source outbound) is local-address scope, not the
        // remote the model would present.
        let wrong_side = match direction {
            Direction::Inbound => has_daddr && !has_saddr,
            Direction::Outbound => has_saddr && !has_daddr,
            Direction::Forward => false,
        };
        if wrong_side {
            partial = true;
            warn(
                &mut snap,
                &mut suppressed,
                "nft rule: wrong-side address scope is not represented as remote; rule shown disabled, ruleset is partial"
                    .into(),
            );
        }
        if direction == Direction::Forward && (has_saddr || has_daddr) {
            // Forward+remote stays enabled as Possible scope in
            // analysis (it is in effect; the side is unknown),
            // but the snapshot is partial.
            partial = true;
            warn(
                &mut snap,
                &mut suppressed,
                "nft rule: forward address scope side (source vs destination) is not represented; ruleset is partial"
                    .into(),
            );
        }
        let hook_unrepresented = matches!(chain.hook.as_deref(), Some("prerouting" | "ingress"));
        if hook_unrepresented {
            partial = true;
            warn(
                &mut snap,
                &mut suppressed,
                "nft rule: prerouting/ingress hook scope is not represented as inbound; rule shown disabled, ruleset is partial"
                    .into(),
            );
        }
        let unrepresented = lossy
            || terminal_count > 1
            || proto_ambiguous
            || unknown_scope
            || dup_scope
            || wrong_side
            || hook_unrepresented
            || (remote.is_none()
                && (find_token(&scope_line, "saddr").is_some()
                    || find_token(&scope_line, "daddr").is_some()))
            || (find_token(&scope_line, "saddr").is_some()
                && find_token(&scope_line, "daddr").is_some())
            || (find_token(&scope_line, "sport").is_some()
                && find_token(&scope_line, "dport").is_some())
            || (words.contains(&"limit") && matches!(action, Action::Allow | Action::Block));
        if remote.is_none()
            && (find_token(&scope_line, "saddr").is_some()
                || find_token(&scope_line, "daddr").is_some())
        {
            warn(
                &mut snap,
                &mut suppressed,
                "nft rule: address scope (set/negation/range) is not represented; it is NOT 'anywhere' — see raw line"
                    .into(),
            );
        }
        // Handle lives after the comment, so parse it from the
        // original line, not the comment-stripped one. It must be
        // the trailing ` # handle <canonical>` outside any quoted
        // comment: a handle spelled inside `comment "# handle 99"`
        // is comment text, and minting it would aim
        // delete-by-handle at an unrelated rule.
        let handle = orig_line.rfind(" # handle ").and_then(|pos| {
            let mut in_quote = false;
            let mut chars = orig_line[..pos].chars();
            while let Some(c) = chars.next() {
                match c {
                    '\\' if in_quote => {
                        chars.next();
                    }
                    '"' => in_quote = !in_quote,
                    _ => {}
                }
            }
            if in_quote {
                return None;
            }
            canonical_u64(&orig_line[pos + " # handle ".len()..])
        });
        let chain_name = chain.name.clone();
        if action == Action::Block && !scoped && !unrepresented {
            chain.has_block = true;
        }
        let raw_key = format!(
            "{}/{}/{}\0{}",
            chain.family, chain.table, chain_name, orig_line
        );
        if !seen_raw.insert(raw_key) {
            warn(
                &mut snap,
                &mut suppressed,
                "duplicate nft rule line in the same chain".into(),
            );
        }
        let name = cap_name(comment.unwrap_or_else(|| match ports {
            Some((a, b)) if a == b => format!("{chain_name} port {a}"),
            Some((a, b)) => format!("{chain_name} ports {a}-{b}"),
            None => format!("{chain_name} rule"),
        }));
        let idx = snap.rules.len();
        // Duplicate handles in one chain would make delete-by-handle
        // ambiguous: keep ids unique and say so.
        let id = match handle {
            Some(h) => {
                let key = format!("{}/{}/{chain_name}:{h}", chain.family, chain.table);
                let dup = handle_counts.get(&key).copied().unwrap_or(0);
                if dup > 0 {
                    warn(
                        &mut snap,
                        &mut suppressed,
                        format!(
                            "duplicate nft handle {h} in chain {}; delete-by-handle is ambiguous, refresh before deleting",
                            sanitize_untrusted(&chain_name, 64)
                        ),
                    );
                }
                *handle_counts.entry(key).or_insert(0) += 1;
                // The id carries the full delete identity
                // (family/table/chain/handle): a handle alone is
                // only unique inside its own table+chain, and
                // delete must never guess `inet filter`.
                if dup > 0 {
                    format!(
                        "nft:{}/{}/{chain_name}:{h}#{}",
                        chain.family,
                        chain.table,
                        dup + 1
                    )
                } else {
                    format!("nft:{}/{}/{chain_name}:{h}", chain.family, chain.table)
                }
            }
            None => format!(
                "nft:{}/{}/{chain_name}:nohandle:{idx}",
                chain.family, chain.table
            ),
        };
        snap.rules.push(Rule {
            id,
            name,
            enabled: !scoped && !unrepresented,
            action,
            direction,
            protocol,
            ports,
            app: None,
            remote,
            profile: Profile::All,
            backend: Backend::Nftables,
            handle,
            number: None,
            raw: orig_line,
        });
    }
    {
        // Duplicate-handle groups: suffix the first copy too.
        let dup_keys: std::collections::BTreeSet<String> = handle_counts
            .iter()
            .filter(|(_, c)| **c > 1)
            .map(|(k, _)| k.clone())
            .collect();
        for r in &mut snap.rules {
            if let Some(h) = r.handle {
                if let Some(rest) = r.id.strip_prefix("nft:") {
                    if let Some((path, _)) = rest.rsplit_once(':') {
                        let key = format!("{path}:{h}");
                        if dup_keys.contains(&key) && !r.id.contains('#') {
                            r.id = format!("{}#1", r.id);
                        }
                    }
                }
            }
        }
    }
    if let Some(done) = current.take() {
        push_nft_chain(
            &mut chains,
            done,
            &mut snap,
            &mut suppressed,
            &mut partial,
            &mut chain_capped,
        );
    }
    if depth != 0 {
        partial = true;
        warn(
            &mut snap,
            &mut suppressed,
            "nft: truncated/incomplete ruleset (unbalanced braces); verdict unknown".into(),
        );
    }
    // Custom-chain rules filter nothing until jumped to and
    // their direction is unknown: never enabled.
    for c in &chains {
        if c.hook.is_none() || c.unrepresented {
            let end = c.rule_end.min(snap.rules.len());
            if c.rule_start <= end {
                for r in &mut snap.rules[c.rule_start..end] {
                    r.enabled = false;
                }
            }
        }
    }
    for c in &chains {
        if let Some(h) = &c.hook {
            if !matches!(
                h.as_str(),
                "prerouting"
                    | "input"
                    | "forward"
                    | "output"
                    | "postrouting"
                    | "ingress"
                    | "egress"
            ) {
                partial = true;
                warn(
                    &mut snap,
                    &mut suppressed,
                    "nft: chain hook was not understood; verdict unknown".into(),
                );
            }
        }
        if c.hook.is_none() {
            warn(
                &mut snap,
                &mut suppressed,
                format!(
                    "nft chain {} has no hook (custom chain); its rules' direction is not known and they filter nothing until jumped to",
                    sanitize_untrusted(&c.name, 64)
                ),
            );
        }
    }
    if recognized {
        snap.status.available = true;
        let policies = |hook: &str| -> (Option<Action>, bool, bool) {
            // (agreed policy, conflict, any unknown-policy chain)
            let mut agreed: Option<Action> = None;
            let mut conflict = false;
            let mut unknown = false;
            for c in chains.iter().filter(|c| c.hook.as_deref() == Some(hook)) {
                if c.policy_unknown || c.policy.is_none() {
                    unknown = true;
                }
                if let Some(p) = c.policy {
                    match agreed {
                        None => agreed = Some(p),
                        Some(a) if a != p => conflict = true,
                        _ => {}
                    }
                }
            }
            (agreed, conflict, unknown)
        };
        let (in_policy, in_conflict, in_unknown) = policies("input");
        let (out_policy, out_conflict, out_unknown) = policies("output");
        if in_conflict {
            warn(
                &mut snap,
                &mut suppressed,
                "nft: multiple input base chains with conflicting policies; no single default inbound policy is representable"
                    .into(),
            );
        }
        if out_conflict {
            warn(
                &mut snap,
                &mut suppressed,
                "nft: multiple output base chains with conflicting policies; no single default outbound policy is representable"
                    .into(),
            );
        }
        snap.status.default_inbound = if in_conflict || in_unknown {
            None
        } else {
            in_policy
        };
        snap.status.default_outbound = if out_conflict || out_unknown {
            None
        } else {
            out_policy
        };
        let input_chains: Vec<&NftChain> = chains
            .iter()
            .filter(|c| c.hook.as_deref() == Some("input"))
            .collect();
        let filtering = |family: &str| {
            input_chains
                .iter()
                .any(|c| c.family == family && (c.policy == Some(Action::Block) || c.has_block))
        };
        let any_filtering = input_chains
            .iter()
            .any(|c| c.policy == Some(Action::Block) || c.has_block);
        let covered = filtering("inet") || (filtering("ip") && filtering("ip6"));
        let jumpy = input_chains.iter().any(|c| c.has_jump_or_return);
        let pre_filtering = chains.iter().any(|c| {
            matches!(c.hook.as_deref(), Some("prerouting" | "ingress"))
                && (c.policy == Some(Action::Block) || c.has_block)
        });
        if pre_filtering && !covered {
            warn(
                &mut snap,
                &mut suppressed,
                "nft: prerouting/ingress filtering is present but inbound coverage cannot be confirmed from it alone".into(),
            );
        }
        snap.status.enabled = if partial || in_conflict || (pre_filtering && !covered) {
            None
        } else if covered {
            Some(true)
        } else if any_filtering {
            warn(
                &mut snap,
                &mut suppressed,
                "nft: inbound filtering covers only one IP family; the other family (IPv4/IPv6) is not covered by this ruleset"
                    .into(),
            );
            None
        } else if input_chains.is_empty() {
            Some(false)
        } else if !in_unknown && in_policy == Some(Action::Allow) && !jumpy {
            Some(false)
        } else {
            None
        };
        snap.status.detail = match snap.status.enabled {
            Some(true) => "Read from nftables ruleset".into(),
            Some(false) => {
                "nftables ruleset is loaded but nothing filters inbound traffic (no input drop policy or drop rules)"
                    .into()
            }
            None => {
                "Read from nftables ruleset, but inbound filtering could not be confirmed (see warnings)"
                    .into()
            }
        };
    }
    finish_warnings(&mut snap, suppressed);
    snap
}

fn find_token(line: &str, key: &str) -> Option<usize> {
    // Token-boundary search: `dportx`, `@dport22`, `xsaddr`
    // must not mint port/remote scope by substring.
    let bytes = line.as_bytes();
    let mut from = 0;
    while let Some(rel) = line[from..].find(key) {
        let pos = from + rel;
        let before_ok = pos == 0 || bytes[pos - 1].is_ascii_whitespace();
        let after = pos + key.len();
        let after_ok =
            after >= bytes.len() || bytes[after].is_ascii_whitespace() || bytes[after] == b'{';
        if before_ok && after_ok {
            return Some(pos);
        }
        from = pos + 1;
    }
    None
}

fn nft_ports(line: &str) -> (Option<(u16, u16)>, bool) {
    for key in ["dport", "sport"] {
        if let Some(pos) = find_token(line, key) {
            // A source port is not the local port: flag as lossy.
            let mut lossy = key == "sport";
            let rest = line[pos + key.len()..].trim_start();
            if let Some(set) = rest.strip_prefix('{') {
                // { 80, 443 } — min-max span; raw keeps truth. Range
                // entries (80-90) and invalid entries are lossy, never
                // silently dropped. Count entries before allocating:
                // past the cap the ports are not represented at all.
                let inside = set.split('}').next().unwrap_or("");
                if inside.matches(',').count() >= MAX_PARSE_PORT_LIST {
                    return (None, true);
                }
                let mut nums: Vec<u16> = Vec::new();
                for part in inside.split(',') {
                    let part = part.trim();
                    if let Some((a, b)) = part.split_once('-') {
                        match (strict_port(a.trim()), strict_port(b.trim())) {
                            (Some(a), Some(b)) if a <= b => {
                                nums.push(a);
                                nums.push(b);
                                lossy = true;
                            }
                            _ => lossy = true,
                        }
                    } else {
                        match strict_port(part) {
                            Some(p) => nums.push(p),
                            None => lossy = true,
                        }
                    }
                }
                if let (Some(&lo), Some(&hi)) = (nums.iter().min(), nums.iter().max()) {
                    let distinct: std::collections::BTreeSet<u16> = nums.iter().copied().collect();
                    if (hi as u32 - lo as u32 + 1) as usize != distinct.len() {
                        lossy = true;
                    }
                    return (Some((lo, hi)), lossy);
                }
                return (None, true);
            }
            let tok = rest.split_whitespace().next().unwrap_or("");
            if let Some((a, b)) = tok.split_once('-') {
                if let (Some(a), Some(b)) = (strict_port(a), strict_port(b)) {
                    if a <= b {
                        return (Some((a, b)), lossy);
                    }
                }
                return (None, true);
            }
            if let Some(p) = strict_port(tok) {
                return (Some((p, p)), lossy);
            }
            return (None, true);
        }
    }
    (None, false)
}

fn nft_remote_for(line: &str, direction: Direction) -> Option<String> {
    // Remote is the source inbound, destination outbound; preferring
    // saddr always mislabelled outbound rules' remote.
    let keys: [&str; 2] = if direction == Direction::Outbound {
        ["daddr ", "saddr "]
    } else {
        ["saddr ", "daddr "]
    };
    for key in keys {
        if let Some(pos) = find_token(line, key.trim_end()) {
            let tok = line[pos + key.len()..]
                .split_whitespace()
                .next()
                .unwrap_or("")
                // A set remote ("{ 10.0.0.0/8, ... }") is not its
                // first element: only trailing ,/} are trimmed, so
                // a leading '{' fails validation and warns.
                .trim_end_matches(|c| c == '}' || c == ',');
            if valid_remote(tok) {
                return Some(tok.to_string());
            }
        }
    }
    None
}

/// Position of `key` as a standalone token outside any quoted
/// string. Substring matches (`xcomment`, `commentx`) and
/// quoted occurrences (`iifname "comment"`) are not the key:
/// truncating a rule at either loses or invents its verdict.
fn quoted_key_pos(line: &str, key: &str) -> Option<usize> {
    let bytes = line.as_bytes();
    let mut in_quote = false;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' if in_quote => i += 1,
            b'"' => in_quote = !in_quote,
            _ if !in_quote && bytes[i..].starts_with(key.as_bytes()) => {
                let before_ok = i == 0 || bytes[i - 1].is_ascii_whitespace();
                let after = i + key.len();
                let after_ok = after >= bytes.len() || bytes[after].is_ascii_whitespace();
                if before_ok && after_ok {
                    return Some(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn extract_quoted(line: &str, key: &str) -> Option<String> {
    let pos = quoted_key_pos(line, key)?;
    // The value must be the next token and plainly quoted:
    // `comment foo "bar"` is not a comment named bar, and an
    // escaped quote inside the value does not end it early
    // (truncating the name at the escape).
    let rest = line[pos + key.len()..].trim_start_matches([' ', '\t']);
    let mut chars = rest.strip_prefix('"')?.chars();
    let mut out = String::new();
    loop {
        match chars.next()? {
            '"' => return Some(out),
            '\\' => match chars.next()? {
                c @ ('"' | '\\') => out.push(c),
                c => {
                    out.push('\\');
                    out.push(c);
                }
            },
            c => out.push(c),
        }
    }
}

/// The line with every quoted string blanked out. Scope
/// searches (dport/saddr/…) run on this, so a quoted interface
/// name like `iifname "dport 22"` cannot mint port scope.
fn mask_quoted(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut in_quote = false;
    let mut escaped = false;
    for c in line.chars() {
        if escaped {
            escaped = false;
            out.push(' ');
        } else if c == '\\' && in_quote {
            escaped = true;
            out.push(' ');
        } else if c == '"' {
            in_quote = !in_quote;
            out.push(' ');
        } else if in_quote {
            out.push(' ');
        } else {
            out.push(c);
        }
    }
    out
}

/// Quote-aware token split for iptables lines: a quoted comment
/// containing "-j ACCEPT" is one token, never a jump target.
fn split_quoted(line: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let start = i;
        let mut in_quote = false;
        while i < bytes.len() {
            match bytes[i] {
                b'"' => in_quote = !in_quote,
                b'\\' if in_quote => i += 1,
                b if b.is_ascii_whitespace() && !in_quote => break,
                _ => {}
            }
            i += 1;
        }
        out.push(&line[start..i.min(bytes.len())]);
    }
    out
}

/// Parse `iptables -S` output:
///   -P INPUT DROP
///   -A INPUT -p tcp -m tcp --dport 22 -j ACCEPT
///   -A INPUT -s 10.0.0.0/8 -p tcp --dport 5432 -j DROP -m comment --comment "db"
///
/// Enabled semantics mirror nft: all-ACCEPT policies with no INPUT
/// drop rule filter nothing (the default empty iptables), a custom
/// chain's drops do not count, a missing/conflicting INPUT policy
/// is partial/unknown — never "on" from the last line seen.
pub fn parse_iptables_s(text: &str) -> Snapshot {
    if text.len() > MAX_BACKEND_TEXT_BYTES {
        return oversized_snapshot(Backend::Iptables, "iptables");
    }
    let mut snap = Snapshot::default();
    snap.status.backend = Backend::Iptables;
    snap.status.available = false;
    snap.status.detail = "iptables output was not understood".into();
    let mut suppressed = 0usize;
    let mut recognized = false;
    let mut partial = false;
    // chain -> (agreed policy, conflict, unknown)
    let mut policies: std::collections::BTreeMap<&str, (Option<Action>, bool, bool)> =
        std::collections::BTreeMap::new();
    let mut input_has_block = false;
    let mut warned_custom: BTreeSet<String> = BTreeSet::new();
    let mut seen_raw: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
    let mut capped = false;
    for raw_line in text.lines() {
        if raw_line.len() > MAX_BACKEND_LINE_BYTES {
            partial = true;
            warn(
                &mut snap,
                &mut suppressed,
                "iptables: oversized line skipped; ruleset is partial".into(),
            );
            continue;
        }
        let line = raw_line.trim();
        let words: Vec<&str> = split_quoted(line);
        if words.len() >= 2 && words[0] == "-P" {
            let chain = words[1];
            if !matches!(chain, "INPUT" | "OUTPUT" | "FORWARD") {
                warn(
                    &mut snap,
                    &mut suppressed,
                    format!("iptables: policy line for unknown chain {chain} ignored"),
                );
                continue;
            }
            recognized = true;
            // Exactly `-P CHAIN TARGET`: trailing tokens are
            // not a policy line iptables prints.
            let act = match (words.len(), words.get(2).copied()) {
                (3, Some("ACCEPT")) => Some(Action::Allow),
                (3, Some("DROP")) => Some(Action::Block),
                _ => None,
            };
            let entry = policies.entry(chain).or_insert((None, false, false));
            if act.is_none() {
                entry.2 = true;
                partial = true;
                warn(
                    &mut snap,
                    &mut suppressed,
                    format!("iptables: {chain} policy was not understood; verdict unknown"),
                );
            } else if entry.0.is_some() && entry.0 != act {
                entry.1 = true;
                warn(
                    &mut snap,
                    &mut suppressed,
                    format!(
                        "iptables: conflicting duplicate {chain} policy lines; no single default policy is representable"
                    ),
                );
            } else if entry.0.is_some() {
                warn(
                    &mut snap,
                    &mut suppressed,
                    format!("iptables: duplicate {chain} policy line ignored"),
                );
            } else {
                entry.0 = act;
            }
            continue;
        }
        if words.len() >= 2 && words[0] == "-N" {
            recognized = true;
            if words.len() != 2 {
                partial = true;
                warn(
                    &mut snap,
                    &mut suppressed,
                    "iptables: malformed chain declaration; ruleset is partial".into(),
                );
            }
            continue;
        }
        if words.is_empty() {
            continue;
        }
        if words.len() < 2 || words[0] != "-A" {
            // `-I`/`-D`/garbage/truncated lines are rules or damage
            // this parser did not read: partial, never invisible.
            partial = true;
            warn(
                &mut snap,
                &mut suppressed,
                "iptables: unrecognised line skipped; ruleset is partial".into(),
            );
            continue;
        }
        recognized = true;
        if snap.rules.len() >= MAX_PARSE_RULES {
            partial = true;
            if !capped {
                capped = true;
                warn(
                    &mut snap,
                    &mut suppressed,
                    format!(
                        "iptables rule list exceeds the {MAX_PARSE_RULES}-rule parse cap; ruleset is partial"
                    ),
                );
            }
            continue;
        }
        let chain = words[1];
        let direction = match chain {
            "OUTPUT" => Direction::Outbound,
            "FORWARD" => Direction::Forward,
            _ => Direction::Inbound,
        };
        if !matches!(chain, "INPUT" | "OUTPUT" | "FORWARD")
            && warned_custom.insert(chain.to_string())
        {
            warn(
                &mut snap,
                &mut suppressed,
                format!(
                    "iptables chain {} is a custom chain; its rules' direction is not known and they filter nothing until jumped to",
                    sanitize_untrusted(chain, 64)
                ),
            );
        }
        let arg = |flag: &str| -> Option<&str> {
            words
                .iter()
                .position(|w| *w == flag)
                .and_then(|i| words.get(i + 1).copied())
        };
        // Ambiguous/unrepresentable scope must not be read as
        // the first, positive, or any scope: negation, equals-form
        // or multiport flags, conflicting duplicate scope flags,
        // both -s and -d, and unknown/numeric protocols make the
        // rule a non-terminal Log row and the verdict partial.
        let flag_values = |flag: &str| -> Vec<&str> {
            words
                .iter()
                .enumerate()
                .filter(|(_, w)| **w == flag)
                .filter_map(|(i, _)| words.get(i + 1).copied())
                .collect()
        };
        let conflicting = ["-p", "--dport", "--sport", "-s", "-d"].iter().any(|flag| {
            let vals = flag_values(flag);
            vals.iter().any(|v| Some(v) != vals.first())
        });
        // Jump/goto from a base chain into a custom chain means
        // filtering happens in rules whose direction/verdict this
        // snapshot cannot attribute: verdict unknown, not OFF.
        let jump_target = arg("-j").or_else(|| arg("-g"));
        let custom_jump = matches!(chain, "INPUT" | "OUTPUT" | "FORWARD")
            && jump_target.is_some_and(|t| {
                !matches!(
                    t,
                    "ACCEPT"
                        | "DROP"
                        | "REJECT"
                        | "LOG"
                        | "RETURN"
                        | "QUEUE"
                        | "NFQUEUE"
                        | "DNAT"
                        | "SNAT"
                        | "MASQUERADE"
                        | "REDIRECT"
                        | "MARK"
                        | "CONNMARK"
                        | "NOTRACK"
                        | "CT"
                        | "CHECKSUM"
                        | "TCPMSS"
                        | "TOS"
                        | "TTL"
                        | "ULOG"
                )
            });
        if custom_jump {
            partial = true;
            warn(
                &mut snap,
                &mut suppressed,
                "iptables: base chain jumps to a custom chain; filtering verdict is not represented"
                    .into(),
            );
        }
        let port_value_ok = |v: &str| match v.split_once(':') {
            Some((a, b)) => {
                matches!((strict_port(a), strict_port(b)), (Some(a), Some(b)) if a <= b)
            }
            None => strict_port(v).is_some(),
        };
        let invalid_port = ["--dport", "--sport"]
            .iter()
            .filter_map(|f| arg(f))
            .any(|v| !port_value_ok(v));
        if invalid_port {
            partial = true;
            warn(
                &mut snap,
                &mut suppressed,
                "iptables rule: port value is not a valid port/range; scope is not 'any port', ruleset is partial"
                    .into(),
            );
        }
        // Interface/module scope beyond the model (`-i lo`,
        // `-m owner --uid-owner 0`, `-m conntrack --ctstate
        // NEW`) must not widen to anywhere: only the tcp/udp/
        // icmp/comment match modules are modelled.
        let unmodelled_module = words.iter().enumerate().any(|(i, w)| {
            (*w == "-m" || *w == "--match")
                && !matches!(
                    words.get(i + 1).copied(),
                    Some("tcp" | "udp" | "icmp" | "comment")
                )
        });
        let unmodelled_scope = unmodelled_module
            || words.iter().any(|w| {
                matches!(
                    *w,
                    "-i" | "-o"
                        | "--in-interface"
                        | "--out-interface"
                        | "--uid-owner"
                        | "--gid-owner"
                        | "--ctstate"
                        | "--state"
                ) || w.starts_with("--in-interface=")
                    || w.starts_with("--out-interface=")
                    || w.starts_with("--uid-owner=")
                    || w.starts_with("--ctstate=")
            });
        if unmodelled_scope {
            partial = true;
            warn(
                &mut snap,
                &mut suppressed,
                "iptables rule: interface/owner/state scope is not represented; shown as Log, ruleset is partial"
                    .into(),
            );
        }
        // Token grammar: every token after the chain is a known
        // flag, its value, or `!`. Equals-forms (`--jump=DROP`,
        // `--source=10.0.0.0/8`), joined short forms (`-jDROP`,
        // `-s10.0.0.0/8`), unknown flags and stray bare words
        // are scope this parser did not read — reading the rest
        // as an anywhere rule widens it.
        let grammar_ok = {
            const FLAGS: &[&str] = &[
                "-p",
                "-m",
                "--match",
                "-s",
                "-d",
                "-i",
                "-o",
                "-j",
                "-g",
                "--dport",
                "--sport",
                "--comment",
                "--in-interface",
                "--out-interface",
                "--uid-owner",
                "--gid-owner",
                "--ctstate",
                "--state",
            ];
            let mut i = 2;
            let mut ok = true;
            while i < words.len() {
                if words[i] == "!" {
                    i += 1;
                } else if FLAGS.contains(&words[i]) {
                    i += 2;
                } else {
                    ok = false;
                    break;
                }
            }
            ok && i == words.len()
        };
        // A source port is not the rule port, an icmp/any
        // protocol has no ports, and `-m tcp` under `-p udp`
        // is not the match it looks like.
        let sport_scope = arg("--sport").is_some();
        let proto_port_mismatch = (arg("--dport").is_some() || sport_scope)
            && !matches!(
                arg("-p").and_then(Protocol::parse),
                Some(Protocol::Tcp | Protocol::Udp)
            );
        let module_mismatch = words.iter().enumerate().any(|(i, w)| {
            (*w == "-m" || *w == "--match")
                && matches!(words.get(i + 1).copied(), Some("tcp" | "udp" | "icmp"))
                && words.get(i + 1).copied() != arg("-p")
        });
        // Wrong-side address: INPUT -d / OUTPUT -s is local
        // scope, not the remote the model would present.
        let wrong_side = match chain {
            "INPUT" => arg("-d").is_some() && arg("-s").is_none(),
            "OUTPUT" => arg("-s").is_some() && arg("-d").is_none(),
            _ => false,
        };
        if chain == "FORWARD" && (arg("-s").is_some() || arg("-d").is_some()) {
            // Forward+remote stays enabled as Possible scope
            // in analysis; the side is unmodelled, so partial.
            partial = true;
            warn(
                &mut snap,
                &mut suppressed,
                "iptables rule: forward address scope side (source vs destination) is not represented; ruleset is partial"
                    .into(),
            );
        }
        let ambiguous_scope = custom_jump
            || wrong_side
            || unmodelled_scope
            || invalid_port
            || !grammar_ok
            || sport_scope
            || proto_port_mismatch
            || module_mismatch
            || words.contains(&"!")
            || words.iter().any(|w| *w == "--dports" || *w == "--sports")
            || conflicting
            || (arg("-s").is_some() && arg("-d").is_some())
            || arg("-p").is_some_and(|v| Protocol::parse(v).is_none());
        if ambiguous_scope {
            partial = true;
            warn(
                &mut snap,
                &mut suppressed,
                "iptables rule: negated/duplicate/equals-form or unknown-protocol scope is not represented; shown as Log, ruleset is partial".into(),
            );
        }
        let jumps = words.iter().filter(|w| **w == "-j" || **w == "-g").count();
        // Exact target vocabulary: action_word's aliases
        // (allow/pass/deny) are not iptables targets, and
        // RETURN/DNAT/… are not a plain Log rule in effect.
        let target_action = match arg("-j") {
            Some("ACCEPT") => Some(Action::Allow),
            Some("DROP" | "REJECT") => Some(Action::Block),
            Some("LOG") => Some(Action::Log),
            _ => None,
        };
        let mut represented = !ambiguous_scope;
        let action = if ambiguous_scope {
            Action::Log
        } else if jumps != 1 || target_action.is_none() {
            // Ambiguous/absent/unmodelled target: the verdict
            // is partial, never a clean OFF beside it.
            partial = true;
            represented = false;
            warn(
                &mut snap,
                &mut suppressed,
                "iptables rule: target is missing, multiple, or not Allow/Block/Log; shown disabled as Log, ruleset is partial"
                    .into(),
            );
            Action::Log
        } else {
            target_action.unwrap()
        };
        // Custom-chain rules filter nothing until jumped to
        // (nft/pf parity): never enabled.
        if !matches!(chain, "INPUT" | "OUTPUT" | "FORWARD") {
            represented = false;
        }
        let protocol = arg("-p").and_then(Protocol::parse).unwrap_or(Protocol::Any);
        if arg("--dport").is_none() && arg("--sport").is_some() {
            warn(
                &mut snap,
                &mut suppressed,
                "iptables rule: source port shown as the rule port; see raw line".into(),
            );
        }
        let ports = arg("--dport").and_then(|v| {
            if let Some((a, b)) = v.split_once(':') {
                match (strict_port(a), strict_port(b)) {
                    (Some(a), Some(b)) if a <= b => Some((a, b)),
                    _ => None,
                }
            } else {
                strict_port(v).map(|p| (p, p))
            }
        });
        let remote = match arg("-s").or_else(|| arg("-d")) {
            Some(r) if valid_remote(r) => Some(r.to_string()),
            Some(_) => {
                partial = true;
                represented = false;
                warn(
                    &mut snap,
                    &mut suppressed,
                    "iptables rule: address scope is not a plain IP/CIDR and is not represented; shown disabled, it is NOT 'anywhere' — see raw line"
                        .into(),
                );
                None
            }
            None => None,
        };
        let dup_count = seen_raw.entry(line.to_string()).or_insert(0);
        *dup_count += 1;
        if *dup_count > 1 {
            warn(
                &mut snap,
                &mut suppressed,
                "duplicate iptables rule line; delete-by-spec cannot tell the copies apart".into(),
            );
        }
        // Only a fully represented INPUT Block counts as
        // filtering coverage (invalid remote above revokes it).
        if chain == "INPUT" && action == Action::Block && represented {
            input_has_block = true;
        }
        let comment = extract_quoted(line, "--comment");
        let name = cap_name(comment.unwrap_or_else(|| match ports {
            Some((a, b)) if a == b => format!("{chain} port {a}"),
            Some((a, b)) => format!("{chain} ports {a}-{b}"),
            None => format!("{chain} rule"),
        }));
        let idx = snap.rules.len();
        snap.rules.push(Rule {
            id: format!("iptables:{chain}:{idx}"),
            name,
            enabled: represented,
            action,
            direction,
            protocol,
            ports,
            app: None,
            remote,
            profile: Profile::All,
            backend: Backend::Iptables,
            handle: None,
            number: None,
            raw: line.to_string(),
        });
    }
    {
        // Every copy of a duplicate spec is ambiguous for
        // delete-by-spec (`-D` removes the first match), so
        // suffix all of them like ufw/nft duplicate identities.
        let mut occurrence: std::collections::BTreeMap<String, usize> =
            std::collections::BTreeMap::new();
        for r in &mut snap.rules {
            if seen_raw.get(&r.raw).copied().unwrap_or(0) > 1 {
                let n = occurrence.entry(r.raw.clone()).or_insert(0);
                *n += 1;
                r.id = format!("{}#{}", r.id, n);
            }
        }
    }
    if recognized {
        snap.status.available = true;
        let get_policy = |chain: &str| policies.get(chain).copied().unwrap_or((None, false, false));
        let (in_policy, in_conflict, in_unknown) = get_policy("INPUT");
        let (out_policy, out_conflict, out_unknown) = get_policy("OUTPUT");
        snap.status.default_inbound = if in_conflict || in_unknown {
            None
        } else {
            in_policy
        };
        snap.status.default_outbound = if out_conflict || out_unknown {
            None
        } else {
            out_policy
        };
        if in_policy.is_none() && !in_unknown {
            partial = true;
            warn(
                &mut snap,
                &mut suppressed,
                "iptables: INPUT policy line missing; output is partial and the verdict is unknown"
                    .into(),
            );
        }
        snap.status.enabled = if partial || in_conflict {
            None
        } else if in_policy == Some(Action::Block) || input_has_block {
            warn(
                &mut snap,
                &mut suppressed,
                "iptables covers IPv4 only; IPv6 filtering (ip6tables) was not read".into(),
            );
            Some(true)
        } else {
            Some(false)
        };
        snap.status.detail = match snap.status.enabled {
            Some(true) => "Read from iptables".into(),
            Some(false) => {
                "iptables is present but nothing filters inbound traffic (INPUT policy ACCEPT with no INPUT drop rules)"
                    .into()
            }
            None => {
                "Read from iptables, but inbound filtering could not be confirmed (see warnings)"
                    .into()
            }
        };
    }
    finish_warnings(&mut snap, suppressed);
    snap
}

/// Parse `pfctl -sr` lines (macOS):
///   pass in proto tcp from any to any port 22
///   block drop in proto udp from 10.0.0.0/8 to any port 53
/// Whitelist pf rule grammar: every token must be a modelled
/// verb/direction/proto/from/to/port or a known modifier the
/// caller already marks unrepresented. A denylist let
/// `received-on lo0`, `icmp-type echoreq`, `port 22 >< 80`,
/// `keep state (max-src-conn 10)`, `scrub (random-id)`, and
/// trailing garbage read as plain anywhere rules.
fn pf_unknown_scope(words: &[&str]) -> bool {
    let mut i = 0;
    while i < words.len() {
        let w = words[i];
        i += 1;
        if w.starts_with('"') {
            continue; // label value
        }
        match w {
            "pass" | "block" | "drop" | "return" | "in" | "out" | "all" | "inet" | "inet6"
            | "quick" | "log" | "keep" | "state" | "no" | "fragment" | "allow-opts" | "pfsync"
            | "synproxy" | "modulate" => {}
            "proto" | "from" | "to" | "on" | "user" | "group" | "queue" | "tag" | "tagged"
            | "rtable" | "probability" | "os" | "flags" | "tos" | "label" | "divert"
            | "divert-to" | "route-to" | "reply-to" | "dup-to" | "rdr-to" | "nat-to" | "set" => {
                // Consume the value, including a `{ ... }` list
                // and a `<table>` reference.
                match words.get(i) {
                    Some(&"{") => {
                        i += 1;
                        while i < words.len() && words[i] != "}" {
                            i += 1;
                        }
                        if i >= words.len() {
                            return true;
                        }
                        i += 1;
                    }
                    Some(_) => i += 1,
                    None => return true,
                }
            }
            "port" => {
                if words.get(i) == Some(&"=") {
                    i += 1;
                }
                match words.get(i) {
                    Some(&"{") => {
                        i += 1;
                        while i < words.len() && words[i] != "}" {
                            i += 1;
                        }
                        if i >= words.len() {
                            return true;
                        }
                        i += 1;
                    }
                    Some(_) => i += 1,
                    None => return true,
                }
            }
            _ => return true,
        }
    }
    // Positional grammar: `port` before `to` is a source
    // port, `to` before `from` is foreign order, a label
    // value must be quoted, a quoted token only follows
    // `label`, and proto spelling is exact lowercase.
    let pos = |w: &str| words.iter().position(|x| *x == w);
    if let (Some(port), Some(to)) = (pos("port"), pos("to")) {
        if port < to {
            return true;
        }
    }
    if pos("port").is_some() && pos("to").is_none() && pos("from").is_some() {
        return true;
    }
    if let (Some(from), Some(to)) = (pos("from"), pos("to")) {
        if to < from {
            return true;
        }
    }
    if words.iter().filter(|w| **w == "label").count() > 1 {
        return true;
    }
    for (i, w) in words.iter().enumerate() {
        if *w == "label" {
            match words.get(i + 1) {
                Some(v) if v.starts_with('"') => {}
                _ => return true,
            }
        }
        if w.starts_with('"') && (i == 0 || words[i - 1] != "label") {
            return true;
        }
        if *w == "proto" {
            match words.get(i + 1).copied() {
                Some("tcp" | "udp" | "icmp" | "icmp6") => {}
                _ => return true,
            }
        }
    }
    if words.contains(&"keep") && words.contains(&"no") {
        return true;
    }
    // Contradictory/duplicate represented modifiers:
    // `pass drop`, `pass return`, `block keep state`,
    // duplicated keep/state/no/all/drop/return, and `all`
    // beside a narrower scope are foreign grammar, not a
    // represented rule.
    let count = |w: &str| words.iter().filter(|x| **x == w).count();
    if ["keep", "state", "no", "all", "drop", "return"]
        .iter()
        .any(|w| count(w) > 1)
    {
        return true;
    }
    if words.first() == Some(&"pass") && (words.contains(&"drop") || words.contains(&"return")) {
        return true;
    }
    if words.first() == Some(&"block") && words.contains(&"keep") {
        return true;
    }
    if words.contains(&"no") && !words.contains(&"state") {
        return true;
    }
    if words.contains(&"keep") && !words.contains(&"state") {
        return true;
    }
    if words.contains(&"all")
        && words
            .iter()
            .any(|w| matches!(*w, "proto" | "port" | "from" | "to"))
    {
        return true;
    }
    false
}

pub fn parse_pf_rules(text: &str) -> Snapshot {
    if text.len() > MAX_BACKEND_TEXT_BYTES {
        return oversized_snapshot(Backend::MacPf, "pf");
    }
    let mut snap = Snapshot::default();
    snap.status.backend = Backend::MacPf;
    snap.status.available = false;
    snap.status.detail = "pf output was not understood".into();
    let mut suppressed = 0usize;
    let mut capped = false;
    for raw_line in text.lines() {
        if raw_line.len() > MAX_BACKEND_LINE_BYTES {
            warn(
                &mut snap,
                &mut suppressed,
                "pf: oversized line skipped; rule list is partial".into(),
            );
            continue;
        }
        let line = raw_line.trim();
        // Quote-aware: a label "in out" is one token, not both
        // directions.
        let words: Vec<&str> = split_quoted(line);
        // pf's exact verbs: action_word's aliases (allow/deny/
        // accept/drop/limit) are foreign text, not pf rules.
        let action = match words.first().copied() {
            Some("pass") => Some(Action::Allow),
            Some("block") => Some(Action::Block),
            _ => None,
        };
        let Some(action) = action else {
            // anchor/nat/rdr/match/scrub/garbage lines filter
            // or redirect traffic this list does not represent:
            // partial, never invisible beside pass/block lines.
            if !line.is_empty() && !line.starts_with('#') {
                warn(
                    &mut snap,
                    &mut suppressed,
                    "pf: unrecognised directive line is not represented; rule list is partial"
                        .into(),
                );
            }
            continue;
        };
        if snap.rules.len() >= MAX_PARSE_RULES {
            if !capped {
                capped = true;
                warn(
                    &mut snap,
                    &mut suppressed,
                    format!(
                        "pf rule list exceeds the {MAX_PARSE_RULES}-rule parse cap; list is partial"
                    ),
                );
            }
            continue;
        }
        // Both directions or neither is not a plain inbound
        // rule; a garbage protocol is not Any. Such rows are
        // listed disabled with a warning, never as in effect.
        let (has_in, has_out) = (words.contains(&"in"), words.contains(&"out"));
        let direction = if has_out && !has_in {
            Direction::Outbound
        } else {
            Direction::Inbound
        };
        let mut represented = true;
        if has_in == has_out {
            represented = false;
            warn(
                &mut snap,
                &mut suppressed,
                "pf rule: direction is both/neither in/out and is not represented; rule shown disabled".into(),
            );
        }
        let proto_tok = words
            .iter()
            .position(|w| *w == "proto")
            .and_then(|i| words.get(i + 1).copied());
        let protocol = proto_tok.and_then(Protocol::parse).unwrap_or(Protocol::Any);
        if proto_tok.is_some() && proto_tok.and_then(Protocol::parse).is_none() {
            represented = false;
            warn(
                &mut snap,
                &mut suppressed,
                "pf rule: protocol is not understood and is not 'any'; rule shown disabled".into(),
            );
        }
        // `port 22` and pf's `port = 22`; other operators
        // (`port > 1024`, lists, ranges) stay unrepresented.
        let port_tok =
            words
                .iter()
                .position(|w| *w == "port")
                .and_then(|i| match words.get(i + 1).copied() {
                    Some("=") => words.get(i + 2).copied(),
                    other => other,
                });
        let ports = port_tok.and_then(strict_port).map(|p| (p, p));
        if port_tok.is_some() && ports.is_none() {
            represented = false;
            warn(
                &mut snap,
                &mut suppressed,
                "pf rule: port expression (range/operator/list) is not represented; it is NOT 'any port' — see raw line"
                    .into(),
            );
        }
        if words.iter().any(|w| *w == "from")
            && !words.windows(2).any(|w| w[0] == "from" && w[1] == "any")
        {
            represented = false;
            warn(
                &mut snap,
                &mut suppressed,
                "pf rule: source scope is not represented; it is NOT 'anywhere' — see raw line"
                    .into(),
            );
        }
        if words.iter().any(|w| *w == "to")
            && !words.windows(2).any(|w| w[0] == "to" && w[1] == "any")
        {
            represented = false;
            warn(
                &mut snap,
                &mut suppressed,
                "pf rule: destination scope is not represented; it is NOT 'anywhere' — see raw line".into(),
            );
        }
        // Interface/family scope and duplicate scope tokens are
        // not represented: `on lo0` is not from-anywhere, and a
        // second proto/port is not silently first-wins.
        let dup_scope = ["proto", "port", "from", "to"]
            .iter()
            .any(|k| words.iter().filter(|w| *w == k).count() > 1);
        if dup_scope || words.contains(&"on") || words.contains(&"inet") || words.contains(&"inet6")
        {
            represented = false;
            warn(
                &mut snap,
                &mut suppressed,
                "pf rule: interface/family or duplicate scope is not represented; rule shown disabled"
                    .into(),
            );
        }
        // user/group scope, `quick` (first-match, breaking the
        // last-match model), and log/queue/tag modifiers are
        // not represented: `pass ... user root` is not an
        // anywhere Allow.
        if words
            .iter()
            .filter(|w| matches!(**w, "pass" | "block"))
            .count()
            > 1
            || words.iter().filter(|w| **w == "in").count() > 1
            || words.iter().filter(|w| **w == "out").count() > 1
            || (protocol == Protocol::Icmp && ports.is_some())
        {
            represented = false;
            warn(
                &mut snap,
                &mut suppressed,
                "pf rule: duplicate verb/direction or icmp-with-port is not represented; rule shown disabled"
                    .into(),
            );
        }
        if words.iter().any(|w| {
            matches!(
                *w,
                "user"
                    | "group"
                    | "quick"
                    | "log"
                    | "queue"
                    | "tag"
                    | "tagged"
                    | "rtable"
                    | "probability"
                    | "os"
                    | "flags"
                    | "divert"
                    | "divert-to"
                    | "route-to"
                    | "reply-to"
                    | "dup-to"
                    | "rdr-to"
                    | "nat-to"
                    | "synproxy"
                    | "modulate"
                    | "fragment"
                    | "allow-opts"
                    | "pfsync"
                    | "tos"
                    | "set"
            )
        }) {
            represented = false;
            warn(
                &mut snap,
                &mut suppressed,
                "pf rule: user/group/quick/log scope is not represented; rule shown disabled"
                    .into(),
            );
        }
        if pf_unknown_scope(&words) {
            represented = false;
            warn(
                &mut snap,
                &mut suppressed,
                "pf rule: unknown scope is not represented; rule shown disabled, rule list is partial"
                    .into(),
            );
        }
        let idx = snap.rules.len();
        snap.rules.push(Rule {
            id: format!("pf:{idx}"),
            name: match ports {
                Some((a, _)) => format!("pf port {a}"),
                None => "pf rule".into(),
            },
            enabled: represented,
            action,
            direction,
            protocol,
            ports,
            app: None,
            remote: None,
            profile: Profile::All,
            backend: Backend::MacPf,
            handle: None,
            number: None,
            raw: line.to_string(),
        });
    }
    if !snap.rules.is_empty() {
        snap.status.available = true;
        snap.status.detail = "Read from pf".into();
    }
    finish_warnings(&mut snap, suppressed);
    snap
}

/// Parse one `netsh advfirewall firewall show rule name=all`
/// record block (Windows).
pub fn parse_netsh_rule(text: &str) -> Option<Rule> {
    // Bounded record: a real block is ~20 short lines. Anything
    // larger is not one record, and `raw` must not clone an
    // unbounded input into every rule.
    if text.len() > 64 * 1024 {
        return None;
    }
    // Exact netsh grammar: field labels at column 0 with exact
    // case, values column-aligned with ASCII spaces only. A
    // padded/lowercase label or an NBSP/tab-padded value is not
    // a netsh line and must not be repaired into a field.
    // Unknown fields refuse the record: an unmodelled scope
    // field (LocalUserOwner, ApplicationPackageId, …) ignored
    // here would widen the rule to every user/package.
    // Single pass: collect borrowed fields once. The previous
    // shape rescanned and re-cloned the whole record for every
    // field lookup (~40 passes), so a 4 MiB rules dump cost
    // ~40x its size in scans/clones before any rule was read.
    let mut fields: Vec<(&str, &str)> = Vec::new();
    let mut line_count = 0usize;
    for line in text.lines() {
        line_count += 1;
        if line_count > 256 || line.len() > MAX_BACKEND_LINE_BYTES {
            return None;
        }
        if line.is_empty() || line == "Ok." || (line.len() >= 3 && line.bytes().all(|b| b == b'-'))
        {
            continue;
        }
        let Some((key, value)) = line.split_once(':') else {
            return None;
        };
        if !value.starts_with(' ')
            || !matches!(
                key,
                "Rule Name"
                    | "Enabled"
                    | "Direction"
                    | "Profiles"
                    | "Grouping"
                    | "Description"
                    | "Rule source"
                    | "LocalIP"
                    | "RemoteIP"
                    | "Protocol"
                    | "LocalPort"
                    | "RemotePort"
                    | "Edge traversal"
                    | "Action"
                    | "InterfaceTypes"
                    | "Security"
                    | "Program"
                    | "Service"
            )
        {
            return None;
        }
        fields.push((key, value.trim_start_matches(' ')));
    }
    let get = |key: &str| -> Option<&str> {
        fields.iter().find(|(k, _)| *k == key).map(|(_, v)| *v)
    };
    // Conflicting duplicate fields are spoofing: refuse the record
    // rather than letting whichever copy is read first win silently.
    for key in [
        "Rule Name",
        "Action",
        "Direction",
        "Enabled",
        "Protocol",
        "LocalPort",
        "RemotePort",
        "LocalIP",
        "RemoteIP",
        "Program",
        "Profiles",
        "InterfaceTypes",
        "Service",
        "Security",
        "Edge traversal",
        // Allowed but unmodelled: conflicting duplicates are
        // still spoofing (a second Rule source must not hide
        // behind the first).
        "Grouping",
        "Description",
        "Rule source",
    ] {
        let mut values = fields.iter().filter(|(k, _)| *k == key).map(|(_, v)| *v);
        if let Some(first) = values.next() {
            if values.any(|v| v != first) {
                return None;
            }
        }
    }
    // Complete record required: missing scope fields defaulted
    // to Any/All/disabled, so a truncated record was accepted
    // as a widened rule whose real scope was never read.
    for key in [
        "Rule Name",
        "Enabled",
        "Direction",
        "Profiles",
        "Protocol",
        "LocalIP",
        "RemoteIP",
        "Program",
        "Action",
        "LocalPort",
        "RemotePort",
        // Scope fields netsh always prints: absent means a
        // truncated record widened to any-interface/any-service.
        "InterfaceTypes",
        "Service",
        "Security",
        "Edge traversal",
    ] {
        if get(key).is_none() {
            return None;
        }
    }
    // (both port fields required above: a missing one defaulted
    // to any-port in the truncated-record case)
    let name = get("Rule Name")?;
    if name.is_empty() || name.trim() != name || name.chars().count() > 512 {
        return None;
    }
    // Missing/garbage Action or Direction: refuse the record rather
    // than inventing Block/Inbound.
    // netsh actions are Allow/Block only, exact case; aliases
    // (accept/allow) and Limit/Log here are spoofed or foreign
    // records, not Defender rules.
    let action = match get("Action") {
        Some("Allow") => Action::Allow,
        Some("Block") => Action::Block,
        _ => return None,
    };
    let direction = match get("Direction") {
        Some("Out") => Direction::Outbound,
        Some("In") => Direction::Inbound,
        _ => return None,
    };
    // Scope fields the model cannot represent must refuse the
    // record, never widen it: a port list is not "any port", a
    // specific LocalIP is not "any local address", garbage protocol
    // is not Any, an address range is not a CIDR remote.
    // Exact netsh protocol tokens only: Protocol::parse
    // leniency (lowercase, all/both/icmp aliases) is for
    // backend tokens elsewhere, not this record shape -- an
    // "all" here must not widen the rule to Any.
    let protocol = match get("Protocol") {
        None | Some("Any") => Protocol::Any,
        Some("TCP") => Protocol::Tcp,
        Some("UDP") => Protocol::Udp,
        Some("ICMPv4" | "ICMPv6") => Protocol::Icmp,
        Some(_) => return None,
    };
    if get("LocalIP").is_some_and(|v| v != "Any") {
        return None;
    }
    // Ok(None) = absent/Any; Err = present but unrepresentable.
    let port_field = |key: &str| -> Result<Option<(u16, u16)>, ()> {
        match get(key) {
            None => Ok(None),
            Some(v) if v == "Any" => Ok(None),
            Some(v) => {
                if let Some((a, b)) = v.split_once('-') {
                    match (strict_port(a), strict_port(b)) {
                        (Some(a), Some(b)) if a <= b => Ok(Some((a, b))),
                        _ => Err(()),
                    }
                } else {
                    strict_port(v).map(|p| Some((p, p))).ok_or(())
                }
            }
        }
    };
    let local_port = port_field("LocalPort").ok()?;
    let remote_port = port_field("RemotePort").ok()?;
    // The model scopes the destination port: LocalPort inbound,
    // RemotePort outbound. A specific source-port scope on the
    // other field cannot be represented alongside it.
    let ports = match direction {
        Direction::Inbound => {
            if remote_port.is_some() {
                return None;
            }
            local_port
        }
        Direction::Outbound => {
            if local_port.is_some() {
                return None;
            }
            remote_port
        }
        Direction::Forward => return None,
    };
    // Scope fields the model cannot represent refuse the record
    // unless they carry their default (any/none) value: a
    // Wireless-only or service-scoped rule is not an any rule.
    for (key, defaults) in [
        ("InterfaceTypes", &["Any"][..]),
        ("Service", &["Any"][..]),
        ("Security", &["NotRequired"][..]),
        (
            "Edge traversal",
            &["No", "Defer to user", "Defer to application"][..],
        ),
    ] {
        if let Some(v) = get(key) {
            let ok = defaults.iter().any(|d| v == *d);
            if !ok {
                return None;
            }
        }
    }
    if protocol == Protocol::Icmp && ports.is_some() {
        return None; // ICMP has no ports
    }
    // A present-but-empty Program is incoherent, not "any app".
    if get("Program").is_some_and(|p| p.is_empty()) {
        return None;
    }
    // Reserved selector in any case: `Program: any` is not an app.
    let app = get("Program").filter(|p| !p.eq_ignore_ascii_case("any"));
    if app.is_some() && ports.is_some() {
        return None; // app+port scope is not representable
    }
    if let Some(app) = &app {
        if app.trim() != *app
            || app.chars().any(|c| c.is_control() || c == '"')
            || has_identity_format_char(app)
        {
            return None;
        }
    }
    let remote = match get("RemoteIP") {
        None => None,
        Some(v) if v == "Any" => None,
        Some(v) if valid_remote(v) => {
            Some(analysis::canonical_remote(v).unwrap_or_else(|| v.to_string()))
        }
        Some(_) => return None,
    };
    let profile = match get("Profiles") {
        None => Profile::All,
        Some(p) => {
            let (mut domain, mut home, mut public) = (false, false, false);
            let mut seen: Vec<&str> = Vec::new();
            for tok in p.split(',') {
                // Exact comma-joined tokens: a padded or
                // lowercase segment ("Public, private") must
                // not widen the profile, and a duplicated
                // token is not a netsh list.
                if seen.contains(&tok) {
                    return None;
                }
                seen.push(tok);
                match tok {
                    "Domain" => domain = true,
                    "Private" => home = true,
                    "Public" => public = true,
                    _ => return None,
                }
            }
            // Domain+Private folds to Home (managed variant);
            // Domain,Public without Private (or Private,Public
            // is Home+Public=All only when Domain also present
            // or the record says all three) must not widen:
            // the model has no Domain-only-combination profile.
            match (domain, home, public) {
                (true, true, true) => Profile::All,
                (true, true, false) | (false, true, false) | (true, false, false) => Profile::Home,
                (false, false, true) => Profile::Public,
                // Domain,Public / Private,Public: missing one
                // private-side profile; All would widen.
                _ => return None,
            }
        }
    };
    let enabled = match get("Enabled") {
        None => false,
        Some("Yes") => true,
        Some("No") => false,
        Some(_) => return None,
    };
    if has_identity_format_char(&name) || name.chars().any(|c| c.is_control() || c == '"') {
        return None;
    }
    Some(Rule {
        id: format!("windows:{name}"),
        name: name.to_string(),
        enabled,
        action,
        direction,
        protocol,
        ports,
        app: app.map(str::to_string),
        remote,
        profile,
        backend: Backend::WindowsDefender,
        handle: None,
        number: None,
        raw: text.trim().to_string(),
    })
}

// ---------------------------------------------------------------- probing

pub fn is_privileged() -> bool {
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        // Effective uid from /proc (Linux) — no libc dependency needed.
        if let Some(status) =
            read_bounded_text(std::path::Path::new("/proc/self/status"), 64 * 1024)
        {
            for line in status.lines() {
                if let Some(rest) = line.strip_prefix("Uid:") {
                    let fields: Vec<&str> = rest.split_whitespace().collect();
                    if let Some(euid) = fields.get(1) {
                        return *euid == "0";
                    }
                }
            }
        }
        // Unknown is not privileged: `USER=root` is just an
        // environment string any unprivileged process can set,
        // so it must never stand in for an effective-uid check.
        false
    }
    #[cfg(windows)]
    {
        winmac::is_privileged_windows()
    }
    #[cfg(all(unix, target_os = "macos"))]
    {
        winmac::is_privileged_macos()
    }
    #[cfg(not(any(unix, windows)))]
    {
        false
    }
}

fn which(prog: &str) -> Option<std::path::PathBuf> {
    // A bare program name only: a slash would let a caller
    // point the privileged firewall tool at an arbitrary path.
    if prog.is_empty()
        || prog.len() > 64
        || !prog
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        || prog.starts_with(['-', '.'])
    {
        return None;
    }
    // Trusted system directories only, in order. Searching the
    // user's PATH first let a planted `~/bin/ufw` (or any writable
    // PATH entry) shadow the system tool — and the result is then
    // run privileged via pkexec / as root. A firewall tool that
    // only exists in a user-writable directory is not trusted
    // here; detection reports it as not found instead.
    which_in(
        prog,
        &[
            "/usr/sbin",
            "/sbin",
            "/usr/bin",
            "/bin",
            "/usr/local/sbin",
            "/usr/local/bin",
        ]
        .iter()
        .map(std::path::PathBuf::from)
        .collect::<Vec<_>>(),
    )
}

/// First executable `prog` in `dirs`. Relative/empty PATH
/// entries (which mean "current directory") are skipped: a
/// planted `./nft` in the working directory must never be
/// picked up as the system firewall tool. Non-executable
/// files are skipped, not reported as found.
fn which_in(prog: &str, dirs: &[std::path::PathBuf]) -> Option<std::path::PathBuf> {
    for dir in dirs {
        if !dir.is_absolute() {
            continue;
        }
        // A group/world-writable search directory lets another
        // account swap the tool between resolution and the
        // privileged exec; it is not a trusted directory.
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt as _, PermissionsExt};
            // System directories (the only ones which() searches)
            // must be root-owned with root-owned, non-writable
            // ancestors: a user-owned 0755 /usr/local/bin tool
            // run via pkexec is a privilege-escalation plant.
            let system_dir = ["/usr", "/bin", "/sbin"].iter().any(|p| dir.starts_with(p));
            let mut anc = Some(dir.as_path());
            let mut trusted = std::fs::metadata(dir)
                .map(|m| m.is_dir() && m.permissions().mode() & 0o022 == 0)
                .unwrap_or(false);
            while let Some(a) = anc {
                match std::fs::metadata(a) {
                    Ok(m)
                        if m.is_dir()
                            && (!system_dir
                                || (m.permissions().mode() & 0o022 == 0 && m.uid() == 0)) => {}
                    _ => {
                        trusted = false;
                        break;
                    }
                }
                anc = a.parent();
            }
            if !trusted {
                continue;
            }
        }
        let cand = dir.join(prog);
        // Resolve a symlinked tool to its canonical target and
        // execute that: re-resolving the link name at exec time
        // would let a swapped link redirect a privileged plan
        // to a different binary than the one validated. The
        // target must stay inside a trusted directory (an
        // alternatives chain ending in /usr/sbin is fine; a
        // link into a home directory is not a system tool).
        let resolved = match std::fs::symlink_metadata(&cand) {
            Ok(m) if m.file_type().is_symlink() => {
                let Ok(target) = std::fs::canonicalize(&cand) else {
                    continue;
                };
                let inside_trusted = dirs.iter().any(|d| {
                    std::fs::canonicalize(d)
                        .map(|cd| target.starts_with(&cd))
                        .unwrap_or(false)
                });
                if !inside_trusted {
                    continue;
                }
                // Inside a trusted dir is not enough: a writable
                // subdirectory on the target's parent chain lets
                // another account rename-replace the validated
                // binary before the privileged exec.
                #[cfg(unix)]
                {
                    use std::os::unix::fs::{MetadataExt as _, PermissionsExt};
                    let mut anc = target.parent();
                    let mut ok = true;
                    while let Some(a) = anc {
                        // Stop above the trusted search directory:
                        // its own ancestors were validated with it,
                        // and e.g. a sticky /tmp above a test dir
                        // is not part of the tool's swap surface.
                        let at_trusted = dirs
                            .iter()
                            .any(|d| std::fs::canonicalize(d).map(|cd| cd == a).unwrap_or(false));
                        match std::fs::metadata(a) {
                            Ok(m)
                                if m.is_dir()
                                    && m.permissions().mode() & 0o022 == 0
                                    && (!["/usr", "/bin", "/sbin"]
                                        .iter()
                                        .any(|p| target.starts_with(p))
                                        || m.uid() == 0) => {}
                            _ => {
                                ok = false;
                                break;
                            }
                        }
                        if at_trusted {
                            break;
                        }
                        anc = a.parent();
                    }
                    if !ok {
                        continue;
                    }
                }
                target
            }
            Ok(_) => cand,
            Err(_) => continue,
        };
        let Ok(meta) = std::fs::metadata(&resolved) else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt as _, PermissionsExt};
            // Executable, and not group/world-writable: a tool
            // another account can rewrite is not the tool that
            // was validated, whatever its path. In a system
            // directory it must also be root-owned.
            let system_dir = ["/usr", "/bin", "/sbin"].iter().any(|p| dir.starts_with(p));
            if meta.permissions().mode() & 0o111 == 0
                || meta.permissions().mode() & 0o022 != 0
                || (system_dir && meta.uid() != 0)
            {
                continue;
            }
        }
        return Some(resolved);
    }
    None
}

/// `netsh.exe` path pinned under a validated SystemRoot: the
/// environment is attacker-influencable, so a SystemRoot of
/// `C:\evil` must not redirect a privileged plan there.
fn netsh_path(system_root: Option<&str>) -> String {
    // On Windows the system directory comes from the OS, never
    // from the attacker-influencable SystemRoot environment:
    // `D:\Windows` in env must not redirect a privileged plan
    // to a user-writable volume.
    #[cfg(windows)]
    {
        let _ = system_root;
        extern "system" {
            fn GetSystemDirectoryW(buf: *mut u16, size: u32) -> u32;
        }
        let mut buf = [0u16; 260];
        // SAFETY: buf is a valid writable 260-u16 buffer; the
        // API writes at most `size` u16s and returns the length
        // (excluding NUL) or the required size.
        let len = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) };
        if len > 0 && (len as usize) < buf.len() {
            let dir = String::from_utf16_lossy(&buf[..len as usize]);
            return format!("{dir}\\netsh.exe");
        }
        return r"C:\Windows\System32\netsh.exe".into();
    }
    #[cfg(not(windows))]
    {
        // Byte comparison only: slicing `r[1..3]` panics when a
        // multibyte char straddles the boundary (e.g. a euro sign after C)
        // is also 10 bytes), and SystemRoot is untrusted input.
        // Only the canonical C: system root is accepted from
        // env; any other drive is refused (see Windows path).
        let valid = system_root.is_some_and(|r| {
            let b = r.as_bytes();
            b.len() == 10
                && (b[0] == b'C' || b[0] == b'c')
                && &b[1..3] == b":\\"
                && b[3..].eq_ignore_ascii_case(b"windows")
        });
        let root = if valid {
            system_root.unwrap()
        } else {
            r"C:\Windows"
        };
        format!("{root}\\System32\\netsh.exe")
    }
}

#[cfg(target_os = "linux")]
fn run_capture(prog: &str, args: &[&str]) -> Result<String, String> {
    let out = run_bounded_cmd(
        prog,
        args,
        std::time::Duration::from_secs(10),
        4 * 1024 * 1024,
    )
    .map_err(|e| format!("could not run {prog}: {e}"))?;
    if out.timed_out {
        return Err(format!("{prog} timed out after 10s"));
    }
    if out.truncated {
        return Err(format!(
            "{prog} output exceeded the capture cap; refusing a partial ruleset"
        ));
    }
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    if out.status.success() {
        Ok(stdout)
    } else {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let msg = if stderr.is_empty() {
            stdout.trim().to_string()
        } else {
            stderr
        };
        Err(format!(
            "{prog} {} failed ({}): {}",
            args.join(" "),
            out.status,
            sanitize_untrusted(first_line(&msg), 300)
        ))
    }
}

#[cfg(target_os = "linux")]
fn first_line(s: &str) -> &str {
    s.lines().next().unwrap_or("").trim()
}

/// Probe the machine. Linux: try ufw, then nftables, then iptables —
/// first backend that actually answers wins; failures are reported as
/// warnings, never papered over with invented rules. Windows reads
/// `netsh advfirewall`; macOS reads `socketfilterfw` + `pfctl`.
pub fn detect_snapshot() -> Snapshot {
    let mut snap;
    #[cfg(target_os = "linux")]
    {
        snap = detect_linux();
    }
    #[cfg(target_os = "windows")]
    {
        snap = winmac::detect_windows();
    }
    #[cfg(target_os = "macos")]
    {
        snap = winmac::detect_macos();
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    {
        snap = stub_snapshot(Backend::None, "No firewall backend for this platform yet.");
    }
    snap.captured_at = now_unix_secs();
    snap
}

#[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
fn stub_snapshot(backend: Backend, detail: &str) -> Snapshot {
    Snapshot {
        captured_at: now_unix_secs(),
        status: FirewallStatus {
            backend,
            available: false,
            enabled: None,
            profile: Profile::All,
            default_inbound: None,
            default_outbound: None,
            detail: detail.to_string(),
            privileged: is_privileged(),
        },
        rules: Vec::new(),
        warnings: vec![detail.to_string()],
    }
}

#[cfg(target_os = "linux")]
fn detect_linux() -> Snapshot {
    let mut warnings = Vec::new();
    let mut present: Vec<&str> = Vec::new();
    let mut inactive_ufw: Option<Snapshot> = None;
    let mut inactive_nft: Option<Snapshot> = None;

    if let Some(ufw) = which("ufw") {
        present.push("ufw");
        match run_capture(&ufw.to_string_lossy(), &["status", "numbered"]) {
            Ok(text) if text.contains("Status:") => {
                let snap = parse_ufw_status(&text);
                if snap.status.available && snap.status.enabled == Some(true) {
                    let mut snap = snap;
                    warnings.extend(snap.warnings);
                    snap.warnings = warnings;
                    return snap;
                }
                if snap.status.available {
                    // Inactive/unknown ufw must not mask an active
                    // nft/iptables ruleset: keep it as a fallback
                    // and probe the other backends first.
                    warnings.push(
                        "ufw is present but not active (or state unknown); checking nftables/iptables for active filtering"
                            .into(),
                    );
                    // Stash via warnings is lossy; return it only
                    // if nothing active is found below by
                    // re-parsing is wasteful — keep in a slot.
                    inactive_ufw = Some(snap);
                } else {
                    warnings.push(
                        "ufw answered but its status was not understood; trying other backends"
                            .into(),
                    );
                }
            }
            Ok(_) => warnings.push("ufw answered but its output was not understood".into()),
            Err(e) => warnings.push(format!("{e} (ufw usually needs root)")),
        }
    }
    if let Some(nft) = which("nft") {
        present.push("nft");
        match run_capture(&nft.to_string_lossy(), &["-a", "list", "ruleset"]) {
            Ok(text) => {
                let mut snap = parse_nft_ruleset(&text);
                if snap.rules.is_empty() && text.trim().is_empty() {
                    snap.status.available = true;
                    snap.status.enabled = Some(false);
                    snap.status.detail =
                        "nftables is present but the ruleset is empty: no filtering rules are loaded".into();
                }
                if snap.status.available && snap.status.enabled == Some(true) {
                    warnings.extend(snap.warnings);
                    snap.warnings = warnings;
                    return snap;
                }
                if snap.status.available {
                    // Empty/off/unknown nft must not mask active
                    // iptables filtering (ufw parity).
                    warnings.push(
                        "nftables is present but not confirmed filtering; checking iptables for active filtering"
                            .into(),
                    );
                    inactive_nft = Some(snap);
                } else {
                    warnings.push("nft answered but its output was not understood".into());
                }
            }
            Err(e) => warnings.push(e),
        }
    }
    if let Some(ipt) = which("iptables") {
        present.push("iptables");
        match run_capture(&ipt.to_string_lossy(), &["-S"]) {
            Ok(text) => {
                let mut snap = parse_iptables_s(&text);
                if snap.status.available {
                    warnings.extend(snap.warnings);
                    snap.warnings = warnings;
                    return snap;
                }
                warnings.push("iptables answered but its output was not understood".into());
            }
            Err(e) => warnings.push(e),
        }
    }

    if let Some(mut snap) = inactive_nft {
        warnings.extend(snap.warnings);
        snap.warnings = warnings;
        return snap;
    }
    if let Some(mut snap) = inactive_ufw {
        warnings.extend(snap.warnings);
        snap.warnings = warnings;
        return snap;
    }
    let detail = if present.is_empty() {
        "No firewall tool found (looked for ufw, nft, iptables). Install ufw or nftables, or check that /usr/sbin is reachable.".to_string()
    } else {
        format!(
            "Firewall tools are installed ({}) but none could be read. This usually means the process lacks CAP_NET_ADMIN / root (common in containers), or the kernel firewall is not accessible from here.",
            present.join(", ")
        )
    };
    Snapshot {
        captured_at: now_unix_secs(),
        status: FirewallStatus {
            backend: Backend::None,
            available: false,
            enabled: None,
            profile: Profile::All,
            default_inbound: None,
            default_outbound: None,
            detail: detail.clone(),
            privileged: is_privileged(),
        },
        rules: Vec::new(),
        warnings: {
            warnings.push(detail);
            warnings
        },
    }
}

/// Demo rules for `--demo` renders/marketing. Clearly labelled as demo
/// in the status detail; never mixed into a real probe.
pub fn demo_snapshot() -> Snapshot {
    let mk = |name: &str,
              action,
              direction,
              protocol,
              ports,
              app: Option<&str>,
              remote: Option<&str>,
              profile| Rule {
        id: format!("demo:{name}"),
        name: name.into(),
        enabled: true,
        action,
        direction,
        protocol,
        ports,
        app: app.map(|s| s.to_string()),
        remote: remote.map(|s| s.to_string()),
        profile,
        backend: Backend::Ufw,
        handle: None,
        number: None,
        raw: String::new(),
    };
    Snapshot {
        captured_at: now_unix_secs(),
        status: FirewallStatus {
            backend: Backend::Ufw,
            available: true,
            enabled: Some(true),
            profile: Profile::Home,
            default_inbound: Some(Action::Block),
            default_outbound: Some(Action::Allow),
            detail: "Demo data (not this machine)".into(),
            privileged: false,
        },
        rules: vec![
            mk(
                "SSH",
                Action::Limit,
                Direction::Inbound,
                Protocol::Tcp,
                Some((22, 22)),
                None,
                None,
                Profile::Home,
            ),
            mk(
                "Web server",
                Action::Allow,
                Direction::Inbound,
                Protocol::Tcp,
                Some((80, 80)),
                None,
                None,
                Profile::All,
            ),
            mk(
                "Web server TLS",
                Action::Allow,
                Direction::Inbound,
                Protocol::Tcp,
                Some((443, 443)),
                None,
                None,
                Profile::All,
            ),
            mk(
                "File sharing (SMB)",
                Action::Allow,
                Direction::Inbound,
                Protocol::Tcp,
                Some((445, 445)),
                None,
                Some("192.168.1.0/24"),
                Profile::Home,
            ),
            mk(
                "Telnet",
                Action::Block,
                Direction::Inbound,
                Protocol::Tcp,
                Some((23, 23)),
                None,
                None,
                Profile::All,
            ),
            mk(
                "Game server",
                Action::Allow,
                Direction::Inbound,
                Protocol::Udp,
                Some((27015, 27015)),
                None,
                None,
                Profile::Home,
            ),
            mk(
                "CrabbyFiles nearby share",
                Action::Allow,
                Direction::Inbound,
                Protocol::Tcp,
                Some((47811, 47811)),
                None,
                Some("192.168.1.0/24"),
                Profile::Home,
            ),
            mk(
                "Block tracker DNS",
                Action::Block,
                Direction::Outbound,
                Protocol::Udp,
                Some((53, 53)),
                None,
                Some("203.0.113.53"),
                Profile::All,
            ),
        ],
        warnings: Vec::new(),
    }
}

// ---------------------------------------------------------------- planning

/// An exact, inspectable command. Nothing runs until the user confirms
/// this argv in a dialog (or an agent with permission + confirmation).
#[derive(Clone, PartialEq, Eq)]
pub struct PlannedCommand {
    program: String,
    args: Vec<String>,
    summary: String,
    requires_privilege: bool,
    destructive: bool,
    warnings: Vec<String>,
    /// Fingerprint of the snapshot this plan was made against
    /// (agent plans only; empty for direct planners). Bound
    /// into the confirmation token so a plan confirmed against
    /// one ruleset cannot be presented as confirmed against
    /// another — delete-by-number/handle/name argv is only
    /// meaningful against the snapshot that named it.
    basis: String,
}

impl std::fmt::Debug for PlannedCommand {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Exact argv belongs in display() (the confirmation
        // dialog), not in Debug logs.
        f.debug_struct("PlannedCommand")
            .field("program", &sanitize_untrusted(&self.program, 64))
            .field("args", &self.args.len())
            .field("summary", &redacted(&self.summary))
            .field("requires_privilege", &self.requires_privilege)
            .field("destructive", &self.destructive)
            .field("warnings", &self.warnings.len())
            .field("basis", &self.basis)
            .finish()
    }
}

impl PlannedCommand {
    pub fn program(&self) -> &str {
        &self.program
    }
    pub fn args(&self) -> &[String] {
        &self.args
    }
    pub fn summary(&self) -> &str {
        &self.summary
    }
    pub fn requires_privilege(&self) -> bool {
        self.requires_privilege
    }
    pub fn destructive(&self) -> bool {
        self.destructive
    }
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }
    /// Snapshot fingerprint this plan was made against, or
    /// empty for a direct planner call. A host executing an
    /// agent plan should re-check it against a fresh snapshot
    /// (see [`snapshot_fingerprint`]) before running.
    pub fn basis(&self) -> &str {
        &self.basis
    }
    pub fn push_warning(&mut self, warning: String) {
        // Bounded: warnings ride into the confirmation dialog
        // and token hash; an unbounded list is a flood vector.
        // Suppression is never silent: the last slot carries a
        // note, and snapshot-quality warnings are pushed first
        // by callers so a findings flood cannot evict them.
        const CAP: usize = 128;
        const NOTE: &str = "further warnings suppressed (warning cap reached)";
        if self.warnings.len() < CAP - 1 {
            self.warnings.push(sanitize_untrusted(&warning, 512));
        } else if self.warnings.len() == CAP - 1 {
            self.warnings.push(NOTE.into());
        }
    }
    /// Human-readable argv. Args containing whitespace, quotes, or
    /// control characters are quoted with escapes, so a hostile rule
    /// name/app path can never inject fake lines/commands into the
    /// confirmation dialog or terminal output.
    pub fn display(&self) -> String {
        // Program too: a resolved path with spaces/metachars
        // must not break the copy-paste command apart.
        let mut s = shell_display_token(&self.program);
        for a in &self.args {
            s.push(' ');
            s.push_str(&shell_display_token(a));
        }
        s
    }
}

/// One argv token as shown in the confirmation dialog. Args
/// containing whitespace, quotes, or control characters are
/// quoted with escapes, so a hostile rule name/app path can
/// never inject fake lines/commands into the dialog or
/// terminal output.
fn shell_display_token(a: &str) -> String {
    let needs_quote = a.is_empty()
        || has_identity_format_char(a)
        || a.chars().any(|c| {
            c.is_whitespace()
                || c.is_control()
                || matches!(
                    c,
                    '"' | '\''
                        | '\\'
                        | ';'
                        | '&'
                        | '|'
                        | '$'
                        | '`'
                        | '<'
                        | '>'
                        | '('
                        | ')'
                        | '{'
                        | '}'
                        | '['
                        | ']'
                        | '*'
                        | '?'
                        | '~'
                        | '#'
                        | '!'
                )
        });
    if !needs_quote {
        return a.to_string();
    }
    let mut s = String::from("\"");
    for c in a.chars() {
        match c {
            '"' => s.push_str("\\\""),
            '\\' => s.push_str("\\\\"),
            // Inside double quotes $/`/! still expand in POSIX
            // shells: escape them so the displayed command is
            // safe to copy-paste.
            '$' => s.push_str("\\$"),
            '`' => s.push_str("\\`"),
            '!' => s.push_str("\\!"),
            '\n' => s.push_str("\\n"),
            '\r' => s.push_str("\\r"),
            '\t' => s.push_str("\\t"),
            c if c.is_control() || is_identity_format_char(c) => {
                s.push_str(&format!("\\u{{{:x}}}", c as u32))
            }
            c => s.push(c),
        }
    }
    s.push('"');
    s
}

fn proto_word(p: Protocol) -> &'static str {
    match p {
        Protocol::Tcp => "tcp",
        Protocol::Udp => "udp",
        _ => "tcp",
    }
}

pub fn plan_create(rule: &Rule, backend: Backend) -> Result<PlannedCommand, String> {
    rule.validate().map_err(|e| e.join("; "))?;
    // App identity must be absolute: a relative path resolves
    // against the executor's cwd / backend search rules.
    if let Some(app) = &rule.app {
        // Backend-specific absolute grammar: a Windows plan must
        // not accept /usr/bin/evil, a Mac plan must not accept
        // C:\\evil.exe, and UNC/network paths are never a local
        // app identity. Traversal spellings disguise identity.
        let win_abs = app.len() >= 3
            && app.as_bytes()[0].is_ascii_alphabetic()
            && &app.as_bytes()[1..3] == b":\\";
        let posix_abs = app.starts_with('/') && !app.starts_with("//");
        let absolute = match backend {
            Backend::WindowsDefender => win_abs,
            Backend::MacPf | Backend::Ufw | Backend::Nftables | Backend::Iptables => posix_abs,
            Backend::None => posix_abs || win_abs,
        };
        if !absolute {
            return Err(
                "app path must be an absolute local path for this backend; refusing a relative, cross-platform, or UNC app identity"
                    .into(),
            );
        }
        if app.split(['/', '\\']).any(|seg| seg == ".." || seg == ".") {
            return Err(
                "app path contains traversal segments; refusing a disguised app identity".into(),
            );
        }
    }
    // Forward remote semantics are undefined in the model
    // (source inbound / destination outbound): refuse rather
    // than silently treating it as the source.
    if rule.direction == Direction::Forward && rule.remote.is_some() {
        return Err(
            "forward rules with a remote scope are not representable (source vs destination is ambiguous); refusing"
                .into(),
        );
    }
    // Every backend plan below creates an enabled rule; planning a
    // disabled rule would silently activate it.
    if !rule.enabled {
        return Err(
            "rule is disabled; create plans would activate it immediately, so refusing".into(),
        );
    }
    let mut warnings = rule.warnings();
    // Never silently downgrade semantics the backend cannot express:
    // a Log rule must not become Block, TcpUdp must not become
    // tcp-only, Forward must not become Inbound, and a profile the
    // backend ignores must be called out in the confirmation.
    match backend {
        Backend::Ufw | Backend::Nftables | Backend::Iptables | Backend::MacPf => {
            if rule.profile != Profile::All {
                warnings.push(format!(
                    "{} has no {} profile; this rule will apply on ALL networks",
                    backend.label(),
                    rule.profile.label()
                ));
            }
        }
        _ => {}
    }
    match backend {
        Backend::Ufw | Backend::WindowsDefender if rule.direction == Direction::Forward => {
            return Err(format!(
                "{} cannot express a Forward rule here; refusing to plan it as Inbound",
                backend.label()
            ));
        }
        Backend::Nftables | Backend::Iptables => {
            // `iptables` is IPv4-only (IPv6 is ip6tables, not
            // wired up): planning a v6 remote would either fail
            // at exec or, worse, be read as covering v6 when it
            // cannot. Refuse instead of narrowing silently.
            if backend == Backend::Iptables {
                if let Some(remote) = &rule.remote {
                    let addr = remote.split('/').next().unwrap_or(remote);
                    if addr
                        .parse::<std::net::IpAddr>()
                        .is_ok_and(|ip| ip.is_ipv6())
                    {
                        return Err(
                            "iptables is IPv4-only; refusing to plan an IPv6 remote (ip6tables is not wired up)"
                                .into(),
                        );
                    }
                }
            }
            if rule.action == Action::Limit {
                return Err(format!(
                    "{} rate-limiting is not wired up; refusing to plan Limit as plain accept",
                    backend.label()
                ));
            }
            if rule.ports.is_some() && !matches!(rule.protocol, Protocol::Tcp | Protocol::Udp) {
                return Err(format!(
                    "{} port rules need TCP or UDP; refusing to plan {} as tcp-only",
                    backend.label(),
                    rule.protocol.label()
                ));
            }
        }
        Backend::WindowsDefender => {
            // Defence in depth behind validate(): `program=Any`
            // is netsh's every-program selector, never an app rule.
            if rule
                .app
                .as_deref()
                .is_some_and(|app| app.eq_ignore_ascii_case("any"))
            {
                return Err(
                    "Windows app 'Any' is netsh's reserved every-program selector; refusing to plan it as an application"
                        .into(),
                );
            }
            if rule.profile == Profile::Home {
                // Home maps to profile=private only. The parser
                // folds Domain into Home, but creating the rule
                // back does not restore Domain coverage.
                warnings.push(
                    "Windows Home maps to profile=private only; the Domain profile is excluded, so this rule will not apply on domain-joined networks"
                        .into(),
                );
            }
            if matches!(rule.action, Action::Limit | Action::Log) {
                return Err(format!(
                    "Windows Defender has no {} action; refusing to plan it as Block",
                    rule.action.label()
                ));
            }
            if rule.app.is_some() && rule.protocol != Protocol::Any {
                return Err(
                    "Windows app rules here cannot also scope protocol; refusing to drop it".into(),
                );
            }
            if rule.ports.is_some() && !matches!(rule.protocol, Protocol::Tcp | Protocol::Udp) {
                return Err(format!(
                    "Windows port rules need TCP or UDP; refusing to plan {} as tcp-only",
                    rule.protocol.label()
                ));
            }
        }
        Backend::MacPf => {
            if matches!(rule.action, Action::Limit | Action::Log) {
                return Err(format!(
                    "macOS Application Firewall has no {} action; refusing to plan it as Block",
                    rule.action.label()
                ));
            }
            if rule.direction != Direction::Inbound {
                return Err(
                    "macOS Application Firewall is inbound-only; refusing to plan an outbound/forward app rule as inbound"
                        .into(),
                );
            }
            if rule.remote.is_some() {
                return Err(
                    "macOS Application Firewall cannot scope by remote address; refusing to drop the scope"
                        .into(),
                );
            }
            if rule.app.is_some() && rule.protocol != Protocol::Any {
                return Err(
                    "macOS app rules cannot also scope protocol; refusing to drop it".into(),
                );
            }
        }
        _ => {}
    }
    let summary = sanitize_untrusted(
        &format!(
            "{} {} {} on {}",
            rule.action.label(),
            rule.direction.label().to_ascii_lowercase(),
            rule.target_label(),
            rule.profile.label()
        ),
        256,
    );
    // Destructive by effect: an Allow-anywhere or a Block of a
    // management port is destructive even though it is a create.
    let destructive = !rule.warnings().is_empty()
        || (rule.action == Action::Allow && rule.remote.is_none())
        || (rule.action == Action::Block && rule.ports.is_some_and(|(a, b)| a <= 22 && 22 <= b));
    let mk = |program: &str, args: Vec<String>| PlannedCommand {
        program: program.into(),
        args,
        summary: summary.clone(),
        requires_privilege: true,
        destructive,
        warnings: warnings.clone(),
        basis: String::new(),
    };
    // Canonical remote for argv: backends disagree on host-bits-set
    // and /0 spellings, so never pass the user's spelling verbatim.
    let remote: Option<String> = match rule.remote.as_deref() {
        Some(r) => Some(analysis::canonical_remote(r).ok_or_else(|| {
            "remote scope cannot be canonicalised; refusing to plan it verbatim".to_string()
        })?),
        None => None,
    };
    match backend {
        Backend::Ufw => {
            if rule.app.is_some() {
                return Err("ufw app profiles are predefined (OpenSSH, Nginx…); arbitrary app rules need Windows Defender. Create a port rule instead.".into());
            }
            let (a, b) = rule.ports.unwrap();
            let verb = match rule.action {
                Action::Allow => "allow",
                Action::Block => "deny",
                Action::Limit => "limit",
                Action::Log => return Err("ufw has no log-only rule verb".into()),
            };
            let dir = if rule.direction == Direction::Outbound { "out" } else { "in" };
            // Bare port in ufw means tcp+udp; only append /proto for
            // a single-protocol rule.
            let proto_suffix = match rule.protocol {
                Protocol::Tcp => "/tcp",
                Protocol::Udp => "/udp",
                _ => "",
            };
            let port_spec = if a == b {
                format!("{a}{proto_suffix}")
            } else {
                format!("{a}:{b}{proto_suffix}")
            };
            if rule.protocol == Protocol::Any {
                // A bare ufw port means tcp+udp only; planning an
                // Any-protocol rule that way silently narrows it.
                return Err(
                    "ufw port rules need TCP, UDP, or TCP+UDP; refusing to plan Any as tcp+udp"
                        .into(),
                );
            }
            let mut args = vec![verb.into(), dir.into()];
            if let Some(remote) = &remote {
                if rule.direction == Direction::Outbound {
                    // Outbound remote is the destination; `from`
                    // would source-filter and never match.
                    args.extend(["to".into(), remote.clone(), "port".into(), port_spec]);
                } else {
                    args.extend(["from".into(), remote.clone(), "to".into(), "any".into(), "port".into(), port_spec]);
                }
            } else {
                args.push(port_spec);
            }
            args.extend(["comment".into(), format!("crabby: {}", rule.name)]);
            Ok(mk("ufw", args))
        }
        Backend::Nftables => {
            if rule.app.is_some() {
                return Err("nftables cannot scope rules to an application; use a port rule".into());
            }
            let (a, b) = rule.ports.unwrap();
            let chain = match rule.direction {
                Direction::Outbound => "output",
                Direction::Forward => "forward",
                Direction::Inbound => "input",
            };
            let verdict = match rule.action {
                Action::Allow | Action::Limit => "accept",
                Action::Block => "drop",
                Action::Log => "log",
            };
            let port_spec = if a == b { a.to_string() } else { format!("{a}-{b}") };
            let mut expr = String::new();
            if let Some(remote) = &remote {
                let fam = if remote.contains(':') { "ip6" } else { "ip" };
                let addr_key = if rule.direction == Direction::Outbound { "daddr" } else { "saddr" };
                expr.push_str(&format!("{fam} {addr_key} {remote} "));
            }
            expr.push_str(&format!(
                "{} dport {} {} comment \"crabby: {}\"",
                proto_word(rule.protocol),
                port_spec,
                verdict,
                rule.name
            ));
            Ok(mk("nft", vec!["add".into(), "rule".into(), "inet".into(), "filter".into(), chain.into(), expr]))
        }
        Backend::Iptables => {
            if rule.app.is_some() {
                return Err("iptables cannot scope rules to an application; use a port rule".into());
            }
            let (a, b) = rule.ports.unwrap();
            let chain = match rule.direction {
                Direction::Outbound => "OUTPUT",
                Direction::Forward => "FORWARD",
                Direction::Inbound => "INPUT",
            };
            let target = match rule.action {
                Action::Allow | Action::Limit => "ACCEPT",
                Action::Block => "DROP",
                Action::Log => "LOG",
            };
            let port_spec = if a == b { a.to_string() } else { format!("{a}:{b}") };
            let mut args = vec!["-A".into(), chain.into()];
            if let Some(remote) = &remote {
                let flag = if rule.direction == Direction::Outbound { "-d" } else { "-s" };
                args.extend([flag.into(), remote.clone()]);
            }
            args.extend([
                "-p".into(),
                proto_word(rule.protocol).into(),
                "--dport".into(),
                port_spec,
                "-j".into(),
                target.into(),
                "-m".into(),
                "comment".into(),
                "--comment".into(),
                format!("crabby: {}", rule.name),
            ]);
            Ok(mk("iptables", args))
        }
        Backend::WindowsDefender => {
            let dir = if rule.direction == Direction::Outbound { "out" } else { "in" };
            let action = if rule.action == Action::Allow { "allow" } else { "block" };
            let profile = match rule.profile {
                Profile::Home => "private",
                Profile::Public => "public",
                Profile::All => "any",
            };
            let mut args = vec![
                "advfirewall".into(),
                "firewall".into(),
                "add".into(),
                "rule".into(),
                format!("name=Crabby: {}", rule.name),
                format!("dir={dir}"),
                format!("action={action}"),
                format!("profile={profile}"),
            ];
            if let Some(app) = &rule.app {
                args.push(format!("program={app}"));
                args.push("enable=yes".into());
            } else {
                let (a, b) = rule.ports.unwrap();
                let port_spec = if a == b { a.to_string() } else { format!("{a}-{b}") };
                args.push(format!("protocol={}", proto_word(rule.protocol).to_ascii_uppercase()));
                // Outbound scopes the destination port (remoteport);
                // localport would filter the source port instead.
                let port_key = if rule.direction == Direction::Outbound {
                    "remoteport"
                } else {
                    "localport"
                };
                args.push(format!("{port_key}={port_spec}"));
            }
            if let Some(remote) = &remote {
                args.push(format!("remoteip={remote}"));
            }
            Ok(mk("netsh", args))
        }
        Backend::MacPf => match &rule.app {
            // Application Firewall rules are per-app; socketfilterfw
            // is the supported CLI for them.
            Some(app) => {
                let verb = if rule.action == Action::Allow {
                    "--unblockapp"
                } else {
                    "--blockapp"
                };
                Ok(mk(
                    "/usr/libexec/ApplicationFirewall/socketfilterfw",
                    vec![verb.into(), app.clone()],
                ))
            }
            None => Err(
                "macOS port rules need a pf anchor file plus pfctl reload as root, which is not wired up yet. App rules are supported via socketfilterfw. No command was planned."
                    .into(),
            ),
        },
        Backend::None => Err("No firewall backend detected; cannot plan a rule".into()),
    }
}

/// Identity fields from a parsed snapshot are untrusted: a name/app
/// with quotes or control characters must never reach netsh /
/// socketfilterfw argv or the confirmation display.
fn check_rule_identity(rule: &Rule) -> Result<(), String> {
    if rule.name.len() > 256
        || rule.name.trim().is_empty()
        || rule.name.trim() != rule.name.as_str()
        || rule.name.chars().any(|c| c.is_control() || c == '"')
        || has_identity_format_char(&rule.name)
    {
        return Err(
            "rule name is empty, too long, or contains illegal characters; refresh before acting"
                .into(),
        );
    }
    if let Some(app) = &rule.app {
        if app.len() > 4096
            || app.trim().is_empty()
            || app.trim() != app.as_str()
            || app.chars().any(|c| c.is_control() || c == '"')
            || has_identity_format_char(app)
            || app.trim_start().starts_with('-')
        {
            return Err(
                "rule application path contains illegal characters; refresh before acting".into(),
            );
        }
    }
    Ok(())
}

/// `name=all` is netsh's reserved selector for EVERY rule, not a
/// rule name: delete/set by that name would hit the whole
/// ruleset. A name containing `=` (`Web name=All`) is likewise
/// an ambiguous selector in the single `name={name}` argument.
fn is_netsh_reserved_name(name: &str) -> bool {
    name.eq_ignore_ascii_case("all") || name.contains('=')
}

/// Exact iptables delete spec, or a manual-review refusal.
///
/// Delete-by-spec (`-D` with the `-A` spec) only removes the
/// intended rule when the spec is exactly the rule's spec. The
/// parsed model does not represent interface matches (`-i lo`),
/// source ports (`--sport`), conntrack/state matches, custom
/// chains, REJECT-vs-DROP, or a comment the planner did not
/// write — rebuilding a spec from the model alone would aim
/// `-D` at a different (or no) rule while claiming to delete
/// this one. So the raw line is the authority: it must parse
/// as exactly the whitelisted token grammar below, every value
/// must agree with the model, and the emitted argv is the raw
/// spec itself with `-A` swapped for `-D`. Anything else —
/// including an empty raw line — is refused for manual review.
fn iptables_delete_args(rule: &Rule) -> Result<Vec<String>, String> {
    let refuse = |why: &str| -> String {
        format!("iptables rule is not exactly representable ({why}); deletion needs manual review")
    };
    let (a, b) = rule
        .ports
        .ok_or_else(|| refuse("only port rules can be deleted by spec"))?;
    if rule.app.is_some() || rule.profile != Profile::All {
        return Err(refuse("app/profile scope is not in the raw spec model"));
    }
    let chain = match rule.direction {
        Direction::Inbound => "INPUT",
        Direction::Outbound => "OUTPUT",
        // FORWARD has both a source and a destination side; the
        // single `remote` field cannot say which one it scopes.
        Direction::Forward => return Err(refuse("forward rules need manual review")),
    };
    let proto = match rule.protocol {
        Protocol::Tcp => "tcp",
        Protocol::Udp => "udp",
        _ => return Err(refuse("protocol is not tcp/udp")),
    };
    // Exact target words only: REJECT parses as Block but is not
    // DROP, and Limit has no plain target here.
    let target = match rule.action {
        Action::Allow => "ACCEPT",
        Action::Block => "DROP",
        Action::Log => "LOG",
        Action::Limit => return Err(refuse("limit rules need manual review")),
    };
    let raw = rule.raw.trim();
    if raw.is_empty() || raw.len() > MAX_BACKEND_LINE_BYTES {
        return Err(refuse("raw rule line is missing or oversized"));
    }
    if raw.chars().any(|c| c.is_control() && c != '\t') || has_identity_format_char(raw) {
        return Err(refuse("raw rule line contains control/format characters"));
    }
    let tokens = split_quoted(raw);
    if tokens.len() < 2 || tokens[0] != "-A" {
        return Err(refuse("raw line is not an -A rule spec"));
    }
    if tokens[1] != chain {
        return Err(refuse(
            "raw chain does not match the rule direction (custom/mismatched chain)",
        ));
    }
    let port_spec = if a == b {
        a.to_string()
    } else {
        format!("{a}:{b}")
    };
    // Inbound remote is the source (-s), outbound the
    // destination (-d); the opposite flag is a different rule.
    let remote_flag = if rule.direction == Direction::Inbound {
        "-s"
    } else {
        "-d"
    };
    if let Some(remote) = &rule.remote {
        let addr = remote.split('/').next().unwrap_or(remote);
        if !valid_remote(remote)
            || addr
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_ipv6())
        {
            return Err(refuse("remote is not a plain IPv4 address/CIDR"));
        }
    }
    let mut seen_proto = false;
    let mut seen_dport = false;
    let mut seen_target = false;
    let mut seen_remote = false;
    let mut seen_match_proto = false;
    let mut seen_match_comment = false;
    let mut comment: Option<String> = None;
    let mut args: Vec<String> = vec!["-D".into(), chain.into()];
    let mut i = 2;
    while i < tokens.len() {
        let flag = tokens[i];
        let value = tokens.get(i + 1).copied();
        fn take<'a>(value: Option<&'a str>) -> Result<&'a str, String> {
            value.ok_or_else(|| {
                "iptables rule is not exactly representable (raw spec ends mid-option); manual review required"
                    .to_string()
            })
        }
        match flag {
            "-p" => {
                if seen_proto || take(value)? != proto {
                    return Err(refuse("protocol does not match the model"));
                }
                seen_proto = true;
                args.extend(["-p".into(), proto.into()]);
            }
            "-m" => {
                // Only the protocol's own match module and the
                // comment module are modelled; `-m conntrack`,
                // `-m state`, `-m multiport`, … are extra scope.
                match take(value)? {
                    m if m == proto => {
                        if seen_match_proto {
                            return Err(refuse("duplicate match module"));
                        }
                        seen_match_proto = true;
                    }
                    "comment" => {
                        if seen_match_comment {
                            return Err(refuse("duplicate comment match"));
                        }
                        seen_match_comment = true;
                    }
                    _ => return Err(refuse("unmodelled match module in raw spec")),
                }
                args.extend(["-m".into(), take(value)?.into()]);
            }
            "--dport" => {
                // --dport is a tcp/udp match option: without a
                // preceding -p it is not a spec iptables accepts
                // as written, however the model reads it.
                if !seen_proto || seen_dport || take(value)? != port_spec {
                    return Err(refuse("destination port does not match the model"));
                }
                seen_dport = true;
                args.extend(["--dport".into(), port_spec.clone()]);
            }
            "--comment" => {
                if !seen_match_comment || comment.is_some() {
                    return Err(refuse("duplicate comment"));
                }
                let v = take(value)?;
                // iptables -S quotes the comment; argv takes the
                // bare text. Escapes/quotes inside are not the
                // plain comment the parser modelled.
                let inner = v
                    .strip_prefix('"')
                    .and_then(|s| s.strip_suffix('"'))
                    .ok_or_else(|| refuse("comment is not plainly quoted"))?;
                if inner.is_empty()
                    || inner.len() > 256
                    || inner.contains(['"', '\\'])
                    || inner.chars().any(|c| c.is_control())
                    || has_identity_format_char(inner)
                {
                    return Err(refuse("comment is not a plain modelled comment"));
                }
                comment = Some(inner.to_string());
                args.extend(["--comment".into(), inner.into()]);
            }
            "-j" => {
                if seen_target || take(value)? != target {
                    return Err(refuse("target does not match the model"));
                }
                seen_target = true;
                args.extend(["-j".into(), target.into()]);
            }
            f if f == remote_flag => {
                if seen_remote || rule.remote.as_deref() != Some(take(value)?) {
                    return Err(refuse("remote address does not match the model"));
                }
                seen_remote = true;
                args.extend([remote_flag.into(), take(value)?.into()]);
            }
            // --sport, -i/-o, the wrong-side -s/-d, -g, `!`,
            // --dports, --state, equals-forms, …: any token
            // outside the whitelist is scope the model does not
            // carry, so the spec is not exactly this rule.
            _ => return Err(refuse("unmodelled token in raw spec")),
        }
        i += 2;
    }
    if !seen_proto || !seen_dport || !seen_target {
        return Err(refuse("raw spec is missing protocol/port/target"));
    }
    if seen_remote != rule.remote.is_some() {
        return Err(refuse("remote scope does not match the model"));
    }
    if seen_match_comment != comment.is_some() {
        return Err(refuse("comment match without a comment (or vice versa)"));
    }
    // The rule name is a label, not scope: a comment (when
    // present) is preserved exactly above, and a name that
    // differs from the parser's chain/port label does not
    // change which rule the spec deletes.
    Ok(args)
}

pub fn plan_delete(rule: &Rule) -> Result<PlannedCommand, String> {
    check_rule_identity(rule)?;
    let summary = sanitize_untrusted(
        &format!("Delete rule '{}' ({})", rule.name, rule.target_label()),
        256,
    );
    let mk = |program: &str, args: Vec<String>| PlannedCommand {
        program: program.into(),
        args,
        summary: summary.clone(),
        requires_privilege: true,
        destructive: true,
        warnings: vec!["Deleting a rule takes effect immediately.".into()],
        basis: String::new(),
    };
    match rule.backend {
        Backend::Ufw => {
            let n = rule
                .number
                .filter(|n| *n > 0)
                .ok_or("ufw rule number unknown; refresh before deleting")?;
            // A `#n` id marks a duplicate number in the snapshot:
            // delete-by-number would hit whichever copy ufw means,
            // not necessarily the selected one. The id must also
            // agree with the number it claims to delete.
            if rule.id != format!("ufw:{n}") {
                return Err(
                    "ufw rule identity is ambiguous or stale; refresh before deleting".into(),
                );
            }
            let mut plan = mk(
                "ufw",
                vec!["--force".into(), "delete".into(), n.to_string()],
            );
            plan.warnings.push(
                "ufw deletes by number: if rules changed since this snapshot, the number may now name a different rule. Refresh first if in doubt."
                    .into(),
            );
            Ok(plan)
        }
        Backend::Nftables => {
            let h = rule
                .handle
                .filter(|h| *h > 0)
                .ok_or("nftables handle unknown (needs `nft -a`); refresh before deleting")?;
            // The handle is only meaningful in its own
            // family/table/chain: deleting handle N from a guessed
            // `inet filter input` can remove an unrelated rule
            // that happens to share the handle there. Parsed ids
            // are nft:<family>/<table>/<chain>:<handle>[#n]; a
            // `#n` suffix marks a duplicate handle (ambiguous).
            let parsed = rule.id.strip_prefix("nft:").and_then(|rest| {
                let (path, handle) = rest.rsplit_once(':')?;
                let mut parts = path.split('/');
                let family = parts.next()?;
                let table = parts.next()?;
                let chain = parts.next()?;
                if parts.next().is_some() {
                    return None;
                }
                Some((family, table, chain, handle))
            });
            let Some((family, table, chain, id_handle)) = parsed else {
                return Err(
                    "nftables rule identity is incomplete; refresh before deleting".into(),
                );
            };
            let safe_token = |t: &str| {
                !t.is_empty()
                    && t.len() <= 64
                    && !t.starts_with('-')
                    && t.chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
            };
            if !matches!(family, "ip" | "ip6" | "inet" | "arp" | "bridge" | "netdev")
                || !safe_token(table)
                || !safe_token(chain)
                || id_handle != h.to_string()
            {
                return Err(
                    "nftables rule identity is ambiguous or stale; refresh before deleting"
                        .into(),
                );
            }
            Ok(mk(
                "nft",
                vec![
                    "delete".into(),
                    "rule".into(),
                    family.into(),
                    table.into(),
                    chain.into(),
                    "handle".into(),
                    h.to_string(),
                ],
            ))
        }
        Backend::Iptables => {
            // `#n` id: duplicate identical specs in the
            // snapshot; `-D` would remove the first match,
            // not necessarily the selected copy.
            if rule
                .id
                .rsplit(':')
                .next()
                .is_some_and(|tail| tail.contains('#'))
            {
                return Err(
                    "iptables rule identity is ambiguous (duplicate spec); refresh before deleting"
                        .into(),
                );
            }
            // -D with exactly the raw -A spec, and only when
            // that spec is exactly representable in the model
            // (see iptables_delete_args). Deleting a disabled
            // rule is legitimate; `enabled` plays no part here.
            let args = iptables_delete_args(rule)?;
            Ok(mk("iptables", args))
        }
        Backend::WindowsDefender => {
            if is_netsh_reserved_name(&rule.name) {
                return Err(
                    "rule name is netsh's reserved/ambiguous selector ('all' or containing '='); refusing to plan a delete by that name"
                        .into(),
                );
            }
            let mut plan = mk(
                "netsh",
                vec![
                    "advfirewall".into(),
                    "firewall".into(),
                    "delete".into(),
                    "rule".into(),
                    format!("name={}", rule.name),
                ],
            );
            plan.warnings.push(
                "netsh deletes by name: this removes EVERY rule with this name, not just the selected one."
                    .into(),
            );
            Ok(plan)
        }
        Backend::MacPf => match &rule.app {
            // Same absolute-local identity plan_create demands:
            // a relative/traversal/Any app here would aim
            // --remove at whatever the backend resolves it to.
            Some(app)
                if app.starts_with('/')
                    && !app.starts_with("//")
                    && !app.eq_ignore_ascii_case("any")
                    && !app.split('/').any(|seg| seg == ".." || seg == ".") =>
            {
                Ok(mk(
                    "/usr/libexec/ApplicationFirewall/socketfilterfw",
                    vec!["--remove".into(), app.clone()],
                ))
            }
            Some(_) => Err(
                "macOS app identity is not an absolute local path; refresh before deleting"
                    .into(),
            ),
            None => Err(
                "pf port rules are managed by the system pf.conf/anchors; deletion from here is not wired up yet".into(),
            ),
        },
        Backend::None => Err("Rule has no backend; nothing to delete".into()),
    }
}

pub fn plan_set_enabled(backend: Backend, enabled: bool) -> Result<PlannedCommand, String> {
    // macOS toggle drives only the Application Firewall layer;
    // pf rules keep filtering either way, so say so.
    let summary = match (backend, enabled) {
        (Backend::MacPf, true) => "Turn Application Firewall ON (pf rules unchanged)",
        (Backend::MacPf, false) => "Turn Application Firewall OFF (pf rules keep filtering)",
        (_, true) => "Turn firewall ON",
        (_, false) => "Turn firewall OFF",
    }
    .to_string();
    let mk = |program: &str, args: Vec<String>| PlannedCommand {
        program: program.into(),
        args,
        summary: summary.clone(),
        requires_privilege: true,
        // Both directions are destructive in effect: off
        // exposes services, on can cut off the very session
        // administering the machine (default-deny inbound with
        // no allow rule for SSH/RDP) and break listening
        // services that were reachable while it was off.
        destructive: true,
        warnings: if enabled {
            vec![
                "Turning the firewall on takes effect immediately: with a default-deny inbound policy and no allow rule for your remote-access port (SSH/RDP), you could lock yourself out of this machine."
                    .into(),
            ]
        } else {
            vec!["Turning the firewall off exposes every listening service.".into()]
        },
        basis: String::new(),
    };
    match backend {
        Backend::Ufw => Ok(mk(
            "ufw",
            vec![
                "--force".into(),
                if enabled {
                    "enable".into()
                } else {
                    "disable".into()
                },
            ],
        )),
        Backend::WindowsDefender => Ok(mk(
            "netsh",
            vec![
                "advfirewall".into(),
                "set".into(),
                "allprofiles".into(),
                "state".into(),
                if enabled { "on".into() } else { "off".into() },
            ],
        )),
        Backend::MacPf => Ok(mk(
            "/usr/libexec/ApplicationFirewall/socketfilterfw",
            vec![
                "--setglobalstate".into(),
                if enabled { "on".into() } else { "off".into() },
            ],
        )),
        Backend::Nftables | Backend::Iptables => Err(format!(
            "{} has no single on/off switch; rules and chain policies are the state",
            backend.label()
        )),
        Backend::None => Err("No firewall backend detected".into()),
    }
}

/// Execute a plan. Refuses without explicit confirmation. When the plan
/// needs privilege and we do not have it, escalates via `pkexec` if
/// available (the OS shows its own auth dialog); otherwise fails with
/// instructions instead of pretending.
/// Confirmation token bound to the exact planned argv: a token
/// minted for one command cannot execute another, so the plan the
/// user saw cannot be swapped between confirmation and execution.
/// Honesty: the token is a deterministic SHA-256 binding checksum,
/// not a secret — it is not unguessable, single-use, or expiring,
/// and anyone who knows the argv can recompute it. The host must
/// mint it only after real user confirmation and must never expose
/// minting to the requesting agent; it proves plan identity, not
/// user consent by itself.
/// Fingerprint of a snapshot's verdict-relevant state
/// (backend, enabled, profile, default policies, detail,
/// warnings, and every rule's identity/scope/raw line),
/// length-prefixed so field
/// boundaries cannot be shifted. Streamed over every warning
/// and rule; agent mutations still refuse capped snapshots.
/// Decimal rendering into a stack buffer: fingerprint fields
/// stream into the hasher with no per-field `format!`
/// allocation, however many rules/warnings a constructed
/// snapshot carries. The hashed bytes are unchanged from
/// the format!-built version (same v2 prefixes, same
/// `|len:field` framing, same Debug spellings), so existing
/// bases/tokens stay valid.
fn decimal_str<'a>(buf: &'a mut [u8; 20], mut n: u64) -> &'a str {
    let mut i = buf.len();
    if n == 0 {
        i -= 1;
        buf[i] = b'0';
    }
    while n > 0 {
        i -= 1;
        buf[i] = b'0' + (n % 10) as u8;
        n /= 10;
    }
    std::str::from_utf8(&buf[i..]).unwrap_or("0")
}

fn hash_field(hasher: &mut foundation::crypto::Sha256, field: &str) {
    hash_field_parts(hasher, &[field]);
}

fn hash_field_parts(hasher: &mut foundation::crypto::Sha256, parts: &[&str]) {
    let len: usize = parts.iter().map(|p| p.len()).sum();
    let mut buf = [0u8; 20];
    hasher.update(b"|");
    hasher.update(decimal_str(&mut buf, len as u64).as_bytes());
    hasher.update(b":");
    for part in parts {
        hasher.update(part.as_bytes());
    }
}

fn hex_digest(digest: [u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn bool_str(b: bool) -> &'static str {
    if b {
        "true"
    } else {
        "false"
    }
}

fn action_debug(a: Action) -> &'static str {
    match a {
        Action::Allow => "Allow",
        Action::Block => "Block",
        Action::Limit => "Limit",
        Action::Log => "Log",
    }
}

fn option_action_parts(a: Option<Action>) -> [&'static str; 3] {
    match a {
        None => ["None", "", ""],
        Some(a) => ["Some(", action_debug(a), ")"],
    }
}

pub fn snapshot_fingerprint(snap: &Snapshot) -> String {
    // Streamed, not built as one String: every warning and
    // rule is hashed (a prefix-only hash let warning/rule
    // 65+/16385+ change under a confirmed basis), with no
    // allocation proportional to a constructed snapshot.
    // Hashing is linear in the snapshot's own bytes; capping
    // it would let capped-out rules change under a basis.
    let mut hasher = foundation::crypto::Sha256::new();
    hasher.update(b"crabby-firewall-snapshot-v2");
    hash_field(&mut hasher, snap.status.backend.label());
    // Every verdict/policy field: a destructive plan confirmed
    // under default-Block must not validate under default-Allow
    // or a different profile. `captured_at` is excluded (main
    // parity): including it made the documented fresh-snapshot
    // re-check mismatch on any refresh over a second later.
    // Composite spelling matches the former
    // `"{available:?}/{enabled:?}/{profile:?}/{in:?}/{out:?}/{rules}"`.
    let mut rules_len_buf = [0u8; 20];
    let rules_len = decimal_str(&mut rules_len_buf, snap.rules.len() as u64);
    let in_parts = option_action_parts(snap.status.default_inbound);
    let out_parts = option_action_parts(snap.status.default_outbound);
    hash_field_parts(
        &mut hasher,
        &[
            bool_str(snap.status.available),
            "/",
            match snap.status.enabled {
                None => "None",
                Some(true) => "Some(true)",
                Some(false) => "Some(false)",
            },
            "/",
            match snap.status.profile {
                Profile::Home => "Home",
                Profile::Public => "Public",
                Profile::All => "All",
            },
            "/",
            in_parts[0],
            in_parts[1],
            in_parts[2],
            "/",
            out_parts[0],
            out_parts[1],
            out_parts[2],
            "/",
            rules_len,
        ],
    );
    hash_field(&mut hasher, &snap.status.detail);
    hash_field(&mut hasher, bool_str(snap.status.privileged));
    let mut warnings_len_buf = [0u8; 20];
    let warnings_len = decimal_str(&mut warnings_len_buf, snap.warnings.len() as u64);
    hash_field(&mut hasher, warnings_len);
    for w in &snap.warnings {
        hash_field(&mut hasher, w);
    }
    for r in &snap.rules {
        hash_field(&mut hasher, &r.id);
        hash_field(&mut hasher, &r.name);
        // Composite spelling matches the former
        // `"{enabled}/{action:?}/{direction:?}/{protocol:?}/
        // {ports:?}/{profile:?}/{backend:?}/{handle:?}/{number:?}"`.
        let mut port_lo_buf = [0u8; 20];
        let mut port_hi_buf = [0u8; 20];
        let port_parts: [&str; 5] = match r.ports {
            None => ["None", "", "", "", ""],
            Some((lo, hi)) => [
                "Some((",
                decimal_str(&mut port_lo_buf, lo as u64),
                ", ",
                decimal_str(&mut port_hi_buf, hi as u64),
                "))",
            ],
        };
        let mut handle_buf = [0u8; 20];
        let handle_parts: [&str; 3] = match r.handle {
            None => ["None", "", ""],
            Some(h) => ["Some(", decimal_str(&mut handle_buf, h), ")"],
        };
        let mut number_buf = [0u8; 20];
        let number_parts: [&str; 3] = match r.number {
            None => ["None", "", ""],
            Some(n) => ["Some(", decimal_str(&mut number_buf, n as u64), ")"],
        };
        hash_field_parts(
            &mut hasher,
            &[
                bool_str(r.enabled),
                "/",
                action_debug(r.action),
                "/",
                match r.direction {
                    Direction::Inbound => "Inbound",
                    Direction::Outbound => "Outbound",
                    Direction::Forward => "Forward",
                },
                "/",
                match r.protocol {
                    Protocol::Tcp => "Tcp",
                    Protocol::Udp => "Udp",
                    Protocol::TcpUdp => "TcpUdp",
                    Protocol::Icmp => "Icmp",
                    Protocol::Any => "Any",
                },
                "/",
                port_parts[0],
                port_parts[1],
                port_parts[2],
                port_parts[3],
                port_parts[4],
                "/",
                match r.profile {
                    Profile::Home => "Home",
                    Profile::Public => "Public",
                    Profile::All => "All",
                },
                "/",
                match r.backend {
                    Backend::Ufw => "Ufw",
                    Backend::Nftables => "Nftables",
                    Backend::Iptables => "Iptables",
                    Backend::WindowsDefender => "WindowsDefender",
                    Backend::MacPf => "MacPf",
                    Backend::None => "None",
                },
                "/",
                handle_parts[0],
                handle_parts[1],
                handle_parts[2],
                "/",
                number_parts[0],
                number_parts[1],
                number_parts[2],
            ],
        );
        // Option discriminants: None and Some("") differ.
        hash_field(&mut hasher, if r.app.is_some() { "app" } else { "noapp" });
        hash_field(&mut hasher, r.app.as_deref().unwrap_or(""));
        hash_field(
            &mut hasher,
            if r.remote.is_some() {
                "remote"
            } else {
                "noremote"
            },
        );
        hash_field(&mut hasher, r.remote.as_deref().unwrap_or(""));
        hash_field(&mut hasher, &r.raw);
    }
    hex_digest(hasher.finalize())
}

pub fn confirmation_token(plan: &PlannedCommand) -> String {
    // Streamed into the hasher, not built as one String: a
    // plan with many/large args or warnings hashes in linear
    // time with no proportional allocation. Hashed bytes are
    // unchanged (same v2 prefix and `|len:field` framing).
    let mut hasher = foundation::crypto::Sha256::new();
    hasher.update(b"crabby-firewall-confirm-v2");
    // Bind the presentation the user confirmed (summary, warnings,
    // destructive/privilege flags) and the snapshot basis, not
    // just argv: a warning added after confirmation, or the
    // same delete argv against a changed ruleset, must
    // invalidate the token.
    hash_field(&mut hasher, &plan.program);
    for arg in &plan.args {
        hash_field(&mut hasher, arg);
    }
    hash_field(&mut hasher, &plan.summary);
    let mut warnings_len_buf = [0u8; 20];
    let warnings_len = decimal_str(&mut warnings_len_buf, plan.warnings.len() as u64);
    hash_field_parts(
        &mut hasher,
        &[
            bool_str(plan.destructive),
            "/",
            bool_str(plan.requires_privilege),
            "/",
            warnings_len,
        ],
    );
    for warning in &plan.warnings {
        hash_field(&mut hasher, warning);
    }
    hash_field(&mut hasher, &plan.basis);
    hex_digest(hasher.finalize())
}
pub fn execute_plan_with_token(plan: &PlannedCommand, token: &str) -> Result<String, String> {
    if token != confirmation_token(plan) {
        return Err("Confirmation token does not match this exact command; re-confirm".into());
    }
    execute_plan(plan, true)
}

/// Execute with basis enforcement: a destructive plan must
/// carry the snapshot fingerprint it was confirmed against,
/// and a fresh snapshot must still match it. An empty basis
/// (direct planners) or a changed ruleset refuses instead of
/// executing against state the user never saw.
pub fn execute_plan_with_basis(
    plan: &PlannedCommand,
    token: &str,
    fresh: &Snapshot,
) -> Result<String, String> {
    if plan.destructive && (plan.basis.is_empty() || snapshot_fingerprint(fresh) != plan.basis) {
        return Err(
            "Snapshot changed since confirmation (or plan has no basis); refresh and re-confirm"
                .into(),
        );
    }
    execute_plan_with_token(plan, token)
}

/// Plan enabling/disabling one existing rule where the backend has a
/// real in-place toggle. ufw/nftables/iptables have none: refuse
/// honestly instead of delete+recreate (which would lose identity).
/// macOS has none either: socketfilterfw --blockapp/--unblockapp
/// changes the rule's action (block vs allow), it does not
/// enable/disable an existing entry — mapping "enable" to
/// --unblockapp would turn a Block rule into an Allow rule.
pub fn plan_set_rule_enabled(rule: &Rule, enabled: bool) -> Result<PlannedCommand, String> {
    check_rule_identity(rule)?;
    match rule.backend {
        Backend::WindowsDefender if is_netsh_reserved_name(&rule.name) => Err(
            "rule name is netsh's reserved/ambiguous selector ('all' or containing '='); refusing to plan a set by that name"
                .into(),
        ),
        Backend::WindowsDefender => Ok(PlannedCommand {
            program: "netsh".into(),
            args: vec!["advfirewall".into(), "firewall".into(), "set".into(), "rule".into(),
                format!("name={}", rule.name), "new".into(),
                format!("enable={}", if enabled {"yes"} else {"no"})],
            summary: format!("{} rule {}", if enabled {"Enable"} else {"Disable"}, rule.name),
            requires_privilege: true, destructive: true,
            warnings: vec!["netsh sets by name: this changes EVERY rule with this name, not just the selected one.".into()],
            basis: String::new(),
        }),
        Backend::MacPf => Err(
            "macOS Application Firewall has no in-place rule enable/disable: socketfilterfw --blockapp/--unblockapp changes the action (block vs allow), not whether the entry is enabled, so toggling here would rewrite the rule's meaning. Delete and recreate the app rule instead."
                .into(),
        ),
        b => Err(format!("{} has no in-place rule enable/disable; delete and recreate the rule instead (identity/order would change)", b.label())),
    }
}

pub fn execute_plan(plan: &PlannedCommand, confirmed: bool) -> Result<String, String> {
    if !confirmed {
        return Err("Not confirmed: show the exact command and ask first".into());
    }
    // Defense in depth: PlannedCommand is sealed (only the planners
    // above construct it), but never exec anything outside the known
    // firewall backends even if a future planner regresses.
    if !matches!(
        plan.program.as_str(),
        "ufw"
            | "nft"
            | "iptables"
            | "netsh"
            | "pfctl"
            | "/usr/libexec/ApplicationFirewall/socketfilterfw"
    ) {
        return Err(format!(
            "Refusing to execute non-firewall program {:?}",
            plan.program
        ));
    }
    // Backend/OS compatibility: a Windows plan must not execute
    // on Linux because a `netsh` binary exists there, etc.
    let os_ok = match plan.program.as_str() {
        "netsh" => cfg!(windows),
        "/usr/libexec/ApplicationFirewall/socketfilterfw" | "pfctl" => {
            cfg!(target_os = "macos")
        }
        "ufw" | "nft" | "iptables" => cfg!(target_os = "linux"),
        _ => false,
    };
    if !os_ok {
        return Err(format!(
            "{} is not a firewall tool for this operating system; refusing to execute",
            plan.program
        ));
    }
    // Resolve bare names to an absolute trusted path before any
    // privileged exec: handing pkexec (or a root shell-out) the
    // bare name re-opens PATH shadowing at the last step.
    let resolved: String = if plan.program.starts_with('/') {
        // The one absolute program a planner emits
        // (socketfilterfw): validate the file that will run,
        // not just its name — regular, executable, and not
        // group/world-writable, resolving a symlink to the
        // canonical target that was checked.
        let path = std::path::Path::new(&plan.program);
        let canonical = std::fs::canonicalize(path)
            .map_err(|e| format!("{} not usable: {e}; refusing to execute", plan.program))?;
        let meta = std::fs::metadata(&canonical)
            .map_err(|e| format!("{} not usable: {e}; refusing to execute", plan.program))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt as _, PermissionsExt};
            // Parent chain too: a writable directory above a
            // root-owned file still lets another account
            // rename-swap the binary before exec.
            let parents_trusted = canonical.ancestors().skip(1).all(|a| {
                std::fs::metadata(a).is_ok_and(|m| {
                    m.is_dir() && m.permissions().mode() & 0o022 == 0 && m.uid() == 0
                })
            });
            if !meta.is_file()
                || meta.permissions().mode() & 0o111 == 0
                || meta.permissions().mode() & 0o022 != 0
                || meta.uid() != 0
                || !parents_trusted
                || !canonical.starts_with("/usr/libexec/ApplicationFirewall")
            {
                return Err(format!(
                    "{} is not a trusted executable; refusing to execute",
                    plan.program
                ));
            }
        }
        #[cfg(not(unix))]
        if !meta.is_file() {
            return Err(format!(
                "{} is not a trusted executable; refusing to execute",
                plan.program
            ));
        }
        canonical.to_string_lossy().into_owned()
    } else if plan.program == "netsh" && cfg!(windows) {
        // Windows process search checks the cwd early; pin the
        // system copy instead of trusting search order or an
        // unvalidated SystemRoot.
        netsh_path(std::env::var("SystemRoot").ok().as_deref())
    } else {
        match which(&plan.program) {
            Some(p) => p.to_string_lossy().into_owned(),
            None => {
                return Err(format!(
                    "{} not found in trusted system directories; refusing to execute a PATH-resolved copy",
                    plan.program
                ))
            }
        }
    };
    let (program, args): (String, Vec<String>) =
        if plan.requires_privilege && !is_privileged() && cfg!(target_os = "linux") {
            match which("pkexec") {
                Some(pk) => {
                    let mut a = vec![resolved];
                    a.extend(plan.args.iter().cloned());
                    (pk.to_string_lossy().to_string(), a)
                }
                None => {
                    return Err(format!(
                        "This needs root and pkexec is not installed. Run it yourself: sudo {}",
                        plan.display()
                    ))
                }
            }
        } else {
            (resolved, plan.args.clone())
        };
    // pkexec may wait on an interactive auth prompt: generous
    // deadline, still bounded output and drained pipes.
    let out = run_bounded_cmd(
        &program,
        &args,
        std::time::Duration::from_secs(120),
        1024 * 1024,
    )
    .map_err(|e| format!("could not run {program}: {e}"))?;
    if out.timed_out {
        return Err(format!("{} timed out after 120s", plan.display()));
    }
    let stdout = sanitize_untrusted(String::from_utf8_lossy(&out.stdout).trim(), 1024);
    let stderr = sanitize_untrusted(String::from_utf8_lossy(&out.stderr).trim(), 1024);
    // Truncated capture must be labelled: the visible text is a
    // prefix, and a success/failure explanation past the cap
    // must not read as the whole story.
    let trunc_note = if out.truncated {
        " (output truncated at capture cap)"
    } else {
        ""
    };
    if out.status.success() && out.truncated {
        // Exit 0 with truncated capture: the tool may have
        // printed a partial-failure explanation past the cap.
        Err(format!(
            "{} exited successfully but its output was truncated; outcome is not fully known — refresh and verify",
            plan.display()
        ))
    } else if out.status.success() {
        Ok(if stdout.is_empty() {
            format!("Done: {}{trunc_note}", plan.summary)
        } else {
            format!("{stdout}{trunc_note}")
        })
    } else {
        Err(format!(
            "{} failed ({}): {}{trunc_note}",
            plan.display(),
            out.status,
            if stderr.is_empty() { stdout } else { stderr }
        ))
    }
}

// ---------------------------------------------------------------- agent API

/// Semantic agent API: an agent never touches argv directly. It lists
/// and gets rules (read), discovers actions, and requests mutations.
/// Every mutation needs (a) the matching permission granted to the
/// session and (b) explicit human confirmation, and every request —
/// granted, denied, or unconfirmed — lands in the audit log. A granted
/// request returns the [`PlannedCommand`] for the host to execute via
/// [`execute_plan`]; the agent layer itself executes nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Permission {
    Read,
    CreateRule,
    DeleteRule,
    ToggleFirewall,
}

impl Permission {
    pub fn label(self) -> &'static str {
        match self {
            Permission::Read => "firewall.read",
            Permission::CreateRule => "firewall.create_rule",
            Permission::DeleteRule => "firewall.delete_rule",
            Permission::ToggleFirewall => "firewall.toggle",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentAction {
    pub id: &'static str,
    pub label: &'static str,
    pub permission: Permission,
    pub needs_confirmation: bool,
    pub destructive: bool,
}

#[derive(Clone, PartialEq, Eq)]
pub struct AuditEntry {
    pub seq: u64,
    pub unix: u64,
    pub actor: String,
    pub action: String,
    pub target: String,
    pub outcome: String, // "planned" | "denied" | "needs-confirmation" | "read"
    pub detail: String,
    pub prev_hash: String,
    pub hash: String,
}

impl std::fmt::Debug for AuditEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditEntry")
            .field("seq", &self.seq)
            .field("unix", &self.unix)
            .field("actor", &redacted(&self.actor))
            .field("action", &redacted(&self.action))
            .field("target", &redacted(&self.target))
            .field("outcome", &self.outcome)
            .field("detail", &redacted(&self.detail))
            .field("prev_hash", &self.prev_hash)
            .field("hash", &self.hash)
            .finish()
    }
}

/// Length-prefixed canonical form, so field boundaries can never be
/// shifted by embedding a separator in e.g. a rule name.
fn audit_hash(e: &AuditEntry) -> String {
    let mut canonical = String::from("crabby-firewall-audit-v1");
    for field in [
        e.seq.to_string(),
        e.unix.to_string(),
        e.actor.clone(),
        e.action.clone(),
        e.target.clone(),
        e.outcome.clone(),
        e.detail.clone(),
        e.prev_hash.clone(),
    ] {
        canonical.push_str(&format!("|{}:{}", field.len(), field));
    }
    foundation::crypto::sha256(canonical.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

pub struct AgentSession {
    actor: String,
    permissions: BTreeSet<Permission>,
    audit: Vec<AuditEntry>,
    audit_dropped: u64,
    /// Entries not recorded (flood suppression / seq exhausted):
    /// counted, never silent.
    audit_suppressed: u64,
    /// Hash/seq of the newest dropped entry: the checkpoint anchor
    /// the retained chain verifies against ("genesis"/0 initially).
    anchor_hash: String,
    anchor_seq: u64,
    seq: u64,
}

impl AgentSession {
    pub fn new(actor: &str, permissions: impl IntoIterator<Item = Permission>) -> Self {
        AgentSession {
            actor: cap_audit_field(actor),
            permissions: permissions.into_iter().collect(),
            audit: Vec::new(),
            audit_dropped: 0,
            audit_suppressed: 0,
            anchor_hash: "genesis".into(),
            anchor_seq: 0,
            seq: 0,
        }
    }
    pub fn read_only(actor: &str) -> Self {
        Self::new(actor, [Permission::Read])
    }
    pub fn actor(&self) -> &str {
        &self.actor
    }
    pub fn has(&self, p: Permission) -> bool {
        self.permissions.contains(&p)
    }
    pub fn audit_log(&self) -> &[AuditEntry] {
        &self.audit
    }
    /// Older entries dropped by the retention cap.
    pub fn audit_dropped(&self) -> u64 {
        self.audit_dropped
    }
    /// Entries suppressed instead of recorded (read/denied
    /// flooding past the retention cap, or seq exhaustion).
    pub fn audit_suppressed(&self) -> u64 {
        self.audit_suppressed
    }
    /// Checkpoint anchor: (seq, hash) of the newest dropped entry,
    /// or (0, "genesis") when nothing has been dropped/restored.
    pub fn audit_anchor(&self) -> (u64, &str) {
        (self.anchor_seq, &self.anchor_hash)
    }
    /// Record an action performed outside the session API (GUI
    /// confirm path) into the same hash-chained audit log.
    pub fn record_external(&mut self, action: &str, target: &str, outcome: &str, detail: &str) {
        // Outcome vocabulary is closed: an arbitrary outcome
        // string must not impersonate a planned/executed record
        // shape the writer never produces.
        let outcome = if matches!(
            outcome,
            "planned" | "denied" | "needs-confirmation" | "read" | "executed" | "failed"
        ) {
            outcome
        } else {
            "failed"
        };
        self.log(action, target, outcome, detail);
    }
    /// Restore a persisted audit log (see bundle::load_audit_checkpoint).
    /// The chain is verified against the supplied anchor before
    /// anything is adopted; on error the session is unchanged.
    pub fn restore_audit(
        &mut self,
        entries: Vec<AuditEntry>,
        dropped: u64,
        anchor_seq: u64,
        anchor_hash: String,
    ) -> Result<(), String> {
        // Reject an over-cap restore before any hashing: the
        // writer retains at most AUDIT_CAP entries, so more was
        // not produced by this log, and hashing a hostile vec
        // first would burn CPU proportional to its size.
        if entries.len() > AUDIT_CAP {
            return Err(format!(
                "audit restore exceeds the {AUDIT_CAP}-entry retention cap"
            ));
        }
        // Checkpoint coherence: dropped counts exactly the
        // entries before the anchor, and a genesis anchor must
        // be genesis, or a forged chain re-roots at an
        // attacker-chosen prev_hash.
        if dropped != anchor_seq {
            return Err("audit checkpoint dropped/anchor mismatch".into());
        }
        // An empty retained log with dropped entries is not a
        // checkpoint this writer produces (retention keeps the
        // newest AUDIT_CAP): adopting it would let a forged
        // anchor hash become the prev_hash of the next entry.
        if entries.is_empty() && dropped > 0 {
            return Err(
                "audit checkpoint has dropped entries but no retained entries; refusing a forged anchor"
                    .into(),
            );
        }
        if anchor_seq == 0 && anchor_hash != "genesis" {
            return Err("audit checkpoint genesis anchor mismatch".into());
        }
        // "genesis" is only the seq-0 anchor (bundle parity): a
        // dropped-prefix checkpoint anchored at genesis re-roots
        // the chain at a forged prev_hash. A real anchor is the
        // dropped entry's SHA-256: exactly 64 lowercase hex.
        let is_hex_hash = |h: &str| {
            h.len() == 64
                && h.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        };
        if anchor_seq > 0 && !is_hex_hash(&anchor_hash) {
            return Err("bad audit checkpoint anchor hash".into());
        }
        let mut prev = anchor_hash.clone();
        // None once the seq space is exhausted: a further entry
        // after seq == u64::MAX is a gap, never a duplicate MAX.
        let mut expect = anchor_seq.checked_add(1);
        if expect.is_none() && !entries.is_empty() {
            return Err("audit anchor seq overflow".into());
        }
        for e in &entries {
            // Restored fields must be exactly what the writer
            // stores: sanitized (no control/format chars) and
            // within the field cap. An unsanitized or over-cap
            // entry was not produced by this log even if its
            // hash recomputes.
            if [&e.actor, &e.action, &e.target, &e.outcome, &e.detail]
                .iter()
                .any(|f| cap_audit_field(f) != **f)
            {
                return Err(format!(
                    "audit entry seq {} has unsanitized or over-cap fields",
                    e.seq
                ));
            }
            // The writer's outcome vocabulary; anything else is
            // a foreign/forged record, not this log's outcome.
            if !matches!(
                e.outcome.as_str(),
                "planned" | "denied" | "needs-confirmation" | "read" | "executed" | "failed"
            ) {
                return Err(format!("audit entry seq {} has unknown outcome", e.seq));
            }
            if !is_hex_hash(&e.hash) || !(e.prev_hash == "genesis" || is_hex_hash(&e.prev_hash)) {
                return Err(format!("audit entry seq {} has a bad hash field", e.seq));
            }
            if Some(e.seq) != expect {
                return Err(format!("audit seq gap at entry {}", e.seq));
            }
            if e.prev_hash != prev {
                return Err(format!("audit chain broken at seq {}", e.seq));
            }
            if audit_hash(e) != e.hash {
                return Err(format!("audit entry seq {} was modified", e.seq));
            }
            prev = e.hash.clone();
            expect = e.seq.checked_add(1);
        }
        // Writer invariant: retained == min(tip, AUDIT_CAP).
        // A checkpoint retaining only seq 10 with dropped=9
        // (tip 10 <= cap) erases seq 1-9 the writer would have
        // kept; refuse the truncated history.
        let new_tip = entries.last().map(|e| e.seq).unwrap_or(anchor_seq);
        if entries.len() as u64 != new_tip.min(AUDIT_CAP as u64) {
            return Err(
                "audit checkpoint retained count does not match the writer invariant; refusing truncated history"
                    .into(),
            );
        }
        // No rollback: restoring into a live session must not
        // wipe/reset history or adopt an older/foreign chain.
        if new_tip < self.seq {
            return Err("audit restore would roll the log back; refusing".into());
        }
        // A live session only adopts a chain that continues its
        // own history: an equal/future-tip foreign chain (the
        // hash chain is unkeyed, so self-consistent != same log)
        // must not replace mutation evidence wholesale.
        if self.seq > 0 {
            let my_tip_hash = self
                .audit
                .last()
                .map(|e| e.hash.clone())
                .unwrap_or_else(|| self.anchor_hash.clone());
            let continues = entries
                .iter()
                .find(|e| e.seq == self.seq)
                .is_some_and(|e| e.hash == my_tip_hash)
                || (anchor_seq == self.seq && anchor_hash == my_tip_hash)
                || (new_tip == self.seq && entries.last().is_some_and(|e| e.hash == my_tip_hash));
            if !continues {
                return Err(
                    "audit restore does not continue this session's chain; refusing a foreign log"
                        .into(),
                );
            }
        }
        if self.seq > 0 && anchor_seq == 0 && entries.is_empty() {
            return Err("audit restore would wipe a live log; refusing".into());
        }
        self.seq = new_tip;
        self.audit = entries;
        self.audit_dropped = dropped;
        self.anchor_seq = anchor_seq;
        self.anchor_hash = anchor_hash;
        Ok(())
    }
    fn log(&mut self, action: &str, target: &str, outcome: &str, detail: &str) {
        // Read flooding must not evict mutation evidence from
        // the retention window: once full, further reads are
        // not recorded rather than pushing out planned/executed
        // entries. Mutations always record (and may evict reads).
        // Read/denied/needs-confirmation flooding must not evict
        // mutation evidence: once full with planned/executed/
        // failed entries present, non-mutation outcomes are not
        // recorded rather than pushing evidence out.
        if matches!(outcome, "read" | "denied" | "needs-confirmation")
            && self.audit.len() >= AUDIT_CAP
            && self
                .audit
                .iter()
                .any(|e| matches!(e.outcome.as_str(), "planned" | "executed" | "failed"))
        {
            self.audit_suppressed = self.audit_suppressed.saturating_add(1);
            return;
        }
        let Some(next) = self.seq.checked_add(1) else {
            // Seq exhausted: refuse rather than wrap/panic, and
            // count the unrecorded entry.
            self.audit_suppressed = self.audit_suppressed.saturating_add(1);
            return;
        };
        self.seq = next;
        let mut entry = AuditEntry {
            seq: self.seq,
            unix: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0),
            actor: cap_audit_field(&self.actor),
            action: cap_audit_field(action),
            target: cap_audit_field(target),
            outcome: cap_audit_field(outcome),
            detail: cap_audit_field(detail),
            prev_hash: self
                .audit
                .last()
                .map(|e| e.hash.clone())
                .unwrap_or_else(|| self.anchor_hash.clone()),
            hash: String::new(),
        };
        entry.hash = audit_hash(&entry);
        self.audit.push(entry);
        if self.audit.len() > AUDIT_CAP {
            let excess = self.audit.len() - AUDIT_CAP;
            for old in self.audit.drain(..excess) {
                self.anchor_seq = old.seq;
                self.anchor_hash = old.hash;
                self.audit_dropped = self.audit_dropped.saturating_add(1);
            }
        }
    }

    /// Verify the hash chain: editing, deleting, or reordering an
    /// entry breaks it. (Tail truncation is only detectable against
    /// an externally anchored head hash; the log is in-memory until
    /// a host persists it.)
    pub fn verify_audit(&self) -> Result<(), String> {
        let mut prev = self.anchor_hash.clone();
        for (i, e) in self.audit.iter().enumerate() {
            if Some(e.seq)
                != self
                    .anchor_seq
                    .checked_add(i as u64)
                    .and_then(|v| v.checked_add(1))
            {
                return Err(format!("audit seq gap at entry {}", e.seq));
            }
            if e.prev_hash != prev {
                return Err(format!("audit chain broken at seq {}", e.seq));
            }
            if audit_hash(e) != e.hash {
                return Err(format!("audit entry seq {} was modified", e.seq));
            }
            prev = e.hash.clone();
        }
        Ok(())
    }

    pub fn actions(&self) -> Vec<AgentAction> {
        vec![
            AgentAction {
                id: "firewall.list_rules",
                label: "List rules",
                permission: Permission::Read,
                needs_confirmation: false,
                destructive: false,
            },
            AgentAction {
                id: "firewall.get_rule",
                label: "Get one rule",
                permission: Permission::Read,
                needs_confirmation: false,
                destructive: false,
            },
            AgentAction {
                id: "firewall.status",
                label: "Firewall status",
                permission: Permission::Read,
                needs_confirmation: false,
                destructive: false,
            },
            AgentAction {
                id: "firewall.create_rule",
                label: "Create allow/block rule",
                permission: Permission::CreateRule,
                needs_confirmation: true,
                destructive: false,
            },
            AgentAction {
                id: "firewall.delete_rule",
                label: "Delete rule",
                permission: Permission::DeleteRule,
                needs_confirmation: true,
                destructive: true,
            },
            AgentAction {
                id: "firewall.set_enabled",
                label: "Turn firewall on/off",
                permission: Permission::ToggleFirewall,
                needs_confirmation: true,
                destructive: true,
            },
            AgentAction {
                id: "firewall.health",
                label: "Backend health + counts",
                permission: Permission::Read,
                needs_confirmation: false,
                destructive: false,
            },
            AgentAction {
                id: "firewall.analyze",
                label: "Exposure analysis",
                permission: Permission::Read,
                needs_confirmation: false,
                destructive: false,
            },
            AgentAction {
                id: "firewall.export_rules",
                label: "Export rules JSON",
                permission: Permission::Read,
                needs_confirmation: false,
                destructive: false,
            },
            AgentAction {
                id: "firewall.set_rule_enabled",
                label: "Enable/disable one rule",
                permission: Permission::ToggleFirewall,
                needs_confirmation: true,
                destructive: true,
            },
        ]
    }

    fn require_read(&mut self, action: &str) -> Result<(), String> {
        if self.has(Permission::Read) {
            Ok(())
        } else {
            self.log(action, "-", "denied", "missing firewall.read");
            Err("Permission denied: firewall.read not granted".into())
        }
    }

    pub fn list_rules<'a>(
        &mut self,
        snap: &'a Snapshot,
        query: &str,
    ) -> Result<Vec<&'a Rule>, String> {
        self.require_read("firewall.list_rules")?;
        let out = snap.search(query);
        // Never persist the raw search query (a pasted token
        // would live in the audit checkpoint); count only.
        self.log(
            "firewall.list_rules",
            "-",
            "read",
            &format!("{} rules", out.len()),
        );
        Ok(out)
    }

    pub fn get_rule<'a>(
        &mut self,
        snap: &'a Snapshot,
        id: &str,
    ) -> Result<Option<&'a Rule>, String> {
        self.require_read("firewall.get_rule")?;
        let out = snap.get(id);
        self.log(
            "firewall.get_rule",
            if out.is_some() { id } else { "-" },
            "read",
            if out.is_some() { "found" } else { "not found" },
        );
        Ok(out)
    }

    pub fn status<'a>(&mut self, snap: &'a Snapshot) -> Result<&'a FirewallStatus, String> {
        self.require_read("firewall.status")?;
        self.log(
            "firewall.status",
            snap.status.backend.label(),
            "read",
            &snap.status.headline(),
        );
        Ok(&snap.status)
    }

    pub fn health(&mut self, snap: &Snapshot) -> Result<String, String> {
        self.require_read("firewall.health")?;
        let out = bundle::health_json(snap);
        self.log("firewall.health", snap.status.backend.label(), "read", &out);
        Ok(out)
    }
    pub fn analyze(&mut self, snap: &Snapshot) -> Result<Vec<String>, String> {
        self.require_read("firewall.analyze")?;
        let out = bundle::analyze(snap);
        self.log(
            "firewall.analyze",
            "-",
            "read",
            &format!("{} warnings", out.len()),
        );
        Ok(out)
    }
    pub fn export_rules(&mut self, snap: &Snapshot) -> Result<String, String> {
        self.require_read("firewall.export_rules")?;
        self.log(
            "firewall.export_rules",
            "-",
            "read",
            &format!("{} rules", snap.rules.len()),
        );
        Ok(bundle::export_rules_json(snap))
    }
    pub fn request_set_rule_enabled(
        &mut self,
        snap: &Snapshot,
        rule_id: &str,
        enabled: bool,
        confirmed: bool,
    ) -> Result<PlannedCommand, String> {
        self.gate(
            "firewall.set_rule_enabled",
            Permission::ToggleFirewall,
            rule_id,
            confirmed,
        )?;
        self.require_available("firewall.set_rule_enabled", snap)?;
        let rule = self.unique_rule("firewall.set_rule_enabled", snap, rule_id)?;
        match plan_set_rule_enabled(rule, enabled) {
            Ok(mut plan) => {
                self.push_snapshot_warnings(&mut plan, snap);
                plan.basis = snapshot_fingerprint(snap);
                self.log(
                    "firewall.set_rule_enabled",
                    rule_id,
                    "planned",
                    &format!("plan sha256:{}", confirmation_token(&plan)),
                );
                Ok(plan)
            }
            Err(e) => {
                self.log("firewall.set_rule_enabled", rule_id, "denied", &e);
                Err(e)
            }
        }
    }

    /// Mutations need a snapshot that was actually read: planning
    /// against an unavailable backend's empty rule list skips every
    /// duplicate/conflict check and reads as false-ready.
    fn require_available(&mut self, action: &str, snap: &Snapshot) -> Result<(), String> {
        // Demo/fabricated snapshots are not a mutation basis:
        // duplicate checks against fake rules read as false-ready.
        if snap.status.detail.starts_with("Demo data")
            || snap.rules.iter().any(|r| r.id.starts_with("demo:"))
        {
            let e = "snapshot is demo data, not this machine; refresh before changing rules"
                .to_string();
            self.log(action, "-", "denied", &e);
            return Err(e);
        }
        // Past the parse caps the duplicate/conflict and
        // fingerprint checks are prefix-only; a mutation
        // basis must be whole.
        let identity_bytes: usize = snap
            .rules
            .iter()
            .take(MAX_PARSE_RULES + 1)
            .map(|r| {
                r.id.len()
                    .saturating_add(r.name.len())
                    .saturating_add(r.raw.len())
                    .saturating_add(r.app.as_deref().map_or(0, str::len))
            })
            .fold(0usize, usize::saturating_add);
        // Warnings are display-only and truncated with a marker
        // downstream; rules/identity are what mutation checks scan.
        if snap.rules.len() >= MAX_PARSE_RULES || identity_bytes > 8 * 1024 * 1024 {
            let e = "snapshot exceeds the parse caps; refresh before changing rules".to_string();
            self.log(action, "-", "denied", &e);
            return Err(e);
        }
        // Partial netsh evidence (refused/cap-excess records,
        // unread rules, partial profile dump) must not basis a
        // mutation: netsh delete/set act by name, so a hidden
        // same-name record would be hit unseen.
        if snap.status.backend == Backend::WindowsDefender
            && snap
                .warnings
                .iter()
                .any(|w| w.contains("(partial)") || w.contains("is partial"))
        {
            let e = "netsh evidence is partial (refused/unread records or profile dump); refresh before changing rules"
                .to_string();
            self.log(action, "-", "denied", &e);
            return Err(e);
        }
        if snap.status.available {
            Ok(())
        } else {
            let e = format!(
                "firewall backend unavailable ({}); refresh before changing rules",
                sanitize_untrusted(&snap.status.detail, 128)
            );
            self.log(action, "-", "denied", &e);
            Err(e)
        }
    }

    /// Surface snapshot quality on the plan the human confirms:
    /// parser warnings (partial ruleset) and unknown/stale
    /// capture time mean duplicate/conflict checks may be
    /// incomplete, which must not read as a clean basis.
    fn push_snapshot_warnings(&self, plan: &mut PlannedCommand, snap: &Snapshot) {
        self.push_snapshot_warnings_inner(plan, snap, true);
    }
    fn push_snapshot_warnings_inner(
        &self,
        plan: &mut PlannedCommand,
        snap: &Snapshot,
        warn_off: bool,
    ) {
        // A hostile/buggy snapshot must not clone an unbounded
        // warning list (or megabyte warnings) into the plan the
        // human confirms and the confirmation token hashes.
        for w in snap.warnings.iter().take(MAX_PARSE_WARNINGS) {
            plan.push_warning(format!(
                "snapshot warning: {}",
                sanitize_untrusted(w, AUDIT_FIELD_CAP)
            ));
        }
        if snap.warnings.len() > MAX_PARSE_WARNINGS {
            plan.push_warning(format!(
                "{} further snapshot warnings suppressed (warning cap {MAX_PARSE_WARNINGS})",
                snap.warnings.len() - MAX_PARSE_WARNINGS
            ));
        }
        if warn_off && snap.status.enabled == Some(false) {
            plan.push_warning(
                "firewall is currently OFF; this change will not take effect until it is turned on"
                    .into(),
            );
        } else if snap.status.enabled.is_none() {
            plan.push_warning(
                "firewall enabled state is unknown; this change may not currently take effect"
                    .into(),
            );
        }
        if snap.captured_at <= 0 {
            plan.push_warning(
                "snapshot capture time is unknown; refresh before relying on this plan".into(),
            );
        } else if snapshot_is_stale(snap.captured_at, now_unix_secs(), 3600) {
            plan.push_warning(
                "snapshot capture is stale (over an hour old); refresh before relying on this plan"
                    .into(),
            );
        }
    }

    /// The one rule with `rule_id`, on the snapshot's own backend.
    /// Duplicate ids or a backend mismatch are inconsistent state:
    /// never silently act on the first match or another backend.
    fn unique_rule<'a>(
        &mut self,
        action: &str,
        snap: &'a Snapshot,
        rule_id: &str,
    ) -> Result<&'a Rule, String> {
        let mut matches = snap.rules.iter().filter(|r| r.id == rule_id);
        let rule = match (matches.next(), matches.next()) {
            (Some(r), None) => r,
            (Some(_), Some(_)) => {
                // Never echo/log the raw caller id unbounded: a
                // pasted token must not persist in audit/errors.
                let shown = sanitize_untrusted(rule_id, 64);
                let e = format!("rule id {shown:?} is ambiguous (duplicate ids); refresh first");
                self.log(action, &shown, "denied", &e);
                return Err(e);
            }
            _ => {
                let shown = sanitize_untrusted(rule_id, 64);
                let e = format!("No rule with id {shown:?} (refresh first)");
                self.log(action, "-", "denied", &e);
                return Err(e);
            }
        };
        // netsh delete/set act on EVERY rule with the name:
        // a same-name sibling (case variants included) makes
        // the selected id the wrong unit of action.
        if rule.backend == Backend::WindowsDefender
            && snap
                .rules
                .iter()
                .filter(|r| r.name.eq_ignore_ascii_case(&rule.name))
                .count()
                > 1
        {
            let shown = sanitize_untrusted(rule_id, 64);
            let e = format!(
                "rule name {:?} matches multiple netsh rules; name-scoped change refused, resolve duplicates first",
                sanitize_untrusted(&rule.name, 64)
            );
            self.log(action, &shown, "denied", &e);
            return Err(e);
        }
        if rule.backend != snap.status.backend {
            let e = format!(
                "rule {:?} belongs to {} but the snapshot backend is {}; refresh first",
                sanitize_untrusted(rule_id, 64),
                rule.backend.label(),
                snap.status.backend.label()
            );
            self.log(action, &sanitize_untrusted(rule_id, 64), "denied", &e);
            return Err(e);
        }
        Ok(rule)
    }

    fn gate(
        &mut self,
        action: &str,
        permission: Permission,
        target: &str,
        confirmed: bool,
    ) -> Result<(), String> {
        // Seq exhausted: the next log() would silently drop the
        // entry, so a mutation planned now would be unaudited.
        // Refuse the mutation instead of planning off the record.
        if self.seq == u64::MAX {
            return Err(
                "audit log sequence exhausted; refusing to plan an unaudited mutation".into(),
            );
        }
        // Target-specific mutations also require Read: a
        // delete/toggle-only session must not probe rule ids
        // through success/error differences.
        if permission != Permission::Read && !self.has(Permission::Read) {
            self.log(
                action,
                &sanitize_untrusted(target, 64),
                "denied",
                "missing firewall.read",
            );
            return Err("Permission denied: firewall.read not granted".into());
        }
        if !self.has(permission) {
            self.log(
                action,
                &sanitize_untrusted(target, 64),
                "denied",
                &format!("missing {}", permission.label()),
            );
            return Err(format!(
                "Permission denied: {} not granted",
                permission.label()
            ));
        }
        if !confirmed {
            self.log(
                action,
                &sanitize_untrusted(target, 64),
                "needs-confirmation",
                "human confirmation not given",
            );
            return Err("Needs explicit human confirmation before this can run".into());
        }
        Ok(())
    }

    pub fn request_create(
        &mut self,
        snap: &Snapshot,
        rule: &Rule,
        confirmed: bool,
    ) -> Result<PlannedCommand, String> {
        self.gate(
            "firewall.create_rule",
            Permission::CreateRule,
            &rule.name,
            confirmed,
        )?;
        self.require_available("firewall.create_rule", snap)?;
        match plan_create(rule, snap.status.backend) {
            Ok(mut plan) => {
                // Snapshot-quality warnings first: a findings flood
                // must not push partial/stale/OFF out of the plan.
                self.push_snapshot_warnings(&mut plan, snap);
                // Duplicate/shadowed/conflicting against the current
                // set must be surfaced, never planned as plain "ok".
                if snap.rules.len() >= analysis::MAX_ANALYZE_RULES {
                    plan.push_warning(
                        "too many existing rules to check for duplicates/conflicts".into(),
                    );
                } else {
                    let mut all = snap.rules.clone();
                    // The plan targets the snapshot backend, so the
                    // duplicate check must compare on that plane.
                    let mut candidate = rule.clone();
                    candidate.backend = snap.status.backend;
                    all.push(candidate);
                    let mut shown = 0usize;
                    let mut suppressed = 0usize;
                    for f in analysis::analyze_rules(&all) {
                        if f.later == snap.rules.len() {
                            if shown < 32 {
                                plan.push_warning(f.message);
                                shown += 1;
                            } else {
                                suppressed += 1;
                            }
                        }
                    }
                    if suppressed > 0 {
                        plan.push_warning(format!(
                            "{suppressed} further duplicate/conflict findings suppressed"
                        ));
                    }
                }
                plan.basis = snapshot_fingerprint(snap);
                // Audit binds the exact plan by token, not by
                // persisting its argv (app paths/rule names)
                // truncated into the checkpoint.
                self.log(
                    "firewall.create_rule",
                    &rule.name,
                    "planned",
                    &format!("plan sha256:{}", confirmation_token(&plan)),
                );
                Ok(plan)
            }
            Err(e) => {
                self.log("firewall.create_rule", &rule.name, "denied", &e);
                Err(e)
            }
        }
    }

    pub fn request_delete(
        &mut self,
        snap: &Snapshot,
        rule_id: &str,
        confirmed: bool,
    ) -> Result<PlannedCommand, String> {
        self.gate(
            "firewall.delete_rule",
            Permission::DeleteRule,
            rule_id,
            confirmed,
        )?;
        self.require_available("firewall.delete_rule", snap)?;
        let rule = self.unique_rule("firewall.delete_rule", snap, rule_id)?;
        match plan_delete(rule) {
            Ok(mut plan) => {
                self.push_snapshot_warnings(&mut plan, snap);
                plan.basis = snapshot_fingerprint(snap);
                self.log(
                    "firewall.delete_rule",
                    rule_id,
                    "planned",
                    &format!("plan sha256:{}", confirmation_token(&plan)),
                );
                Ok(plan)
            }
            Err(e) => {
                self.log("firewall.delete_rule", rule_id, "denied", &e);
                Err(e)
            }
        }
    }

    pub fn request_set_enabled(
        &mut self,
        snap: &Snapshot,
        enabled: bool,
        confirmed: bool,
    ) -> Result<PlannedCommand, String> {
        self.gate(
            "firewall.set_enabled",
            Permission::ToggleFirewall,
            if enabled { "on" } else { "off" },
            confirmed,
        )?;
        self.require_available("firewall.set_enabled", snap)?;
        if snap.status.enabled == Some(enabled) {
            let e = format!(
                "firewall is already {}; refusing a no-op toggle",
                if enabled { "on" } else { "off" }
            );
            self.log("firewall.set_enabled", "-", "denied", &e);
            return Err(e);
        }
        match plan_set_enabled(snap.status.backend, enabled) {
            Ok(mut plan) => {
                self.push_snapshot_warnings_inner(&mut plan, snap, !enabled);
                plan.basis = snapshot_fingerprint(snap);
                self.log(
                    "firewall.set_enabled",
                    &plan.summary,
                    "planned",
                    &format!("plan sha256:{}", confirmation_token(&plan)),
                );
                Ok(plan)
            }
            Err(e) => {
                self.log("firewall.set_enabled", &e, "denied", &e);
                Err(e)
            }
        }
    }
}

// ---------------------------------------------------------------- JSON out

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            // DEL, bidi/format identity chars, and the JS line
            // separators U+2028/U+2029 (in the identity set)
            // must not ride raw into JSON a consumer may render
            // or embed: a rule name could visually reorder or
            // break out of its field. Astral chars need a
            // surrogate pair, not a 5-digit \u escape.
            c if (c as u32) < 0x20
                || ('\u{7f}'..='\u{9f}').contains(&c)
                || is_identity_format_char(c) =>
            {
                let mut buf = [0u16; 2];
                for unit in c.encode_utf16(&mut buf) {
                    out.push_str(&format!("\\u{unit:04x}"));
                }
            }
            c => out.push(c),
        }
    }
    out
}

pub fn rule_to_json(r: &Rule) -> String {
    let ports = match r.ports {
        Some((a, b)) => format!("[{a},{b}]"),
        None => "null".into(),
    };
    let app = match &r.app {
        Some(a) => format!(
            "\"{}\"",
            json_escape(&sanitize_untrusted(&bundle::redact_before_cap(a, 512), 512))
        ),
        None => "null".into(),
    };
    let remote = match &r.remote {
        Some(a) => format!(
            "\"{}\"",
            json_escape(&sanitize_untrusted(&bundle::redact_before_cap(a, 128), 128))
        ),
        None => "null".into(),
    };
    format!(
        "{{\"id\":\"{}\",\"name\":\"{}\",\"enabled\":{},\"action\":\"{}\",\"direction\":\"{}\",\"protocol\":\"{}\",\"ports\":{},\"app\":{},\"remote\":{},\"profile\":\"{}\",\"backend\":\"{}\"}}",
        json_escape(&sanitize_untrusted(
            &bundle::redact_before_cap(&r.id, 512),
            512
        )),
        json_escape(&sanitize_untrusted(
            &bundle::redact_before_cap(&r.name, 512),
            512
        )),
        r.enabled,
        r.action.label(),
        r.direction.label(),
        r.protocol.label(),
        ports,
        app,
        remote,
        r.profile.label(),
        r.backend.label()
    )
}

pub fn snapshot_to_json(snap: &Snapshot) -> String {
    // Bounded export: a constructed snapshot must not allocate
    // proportional to an unbounded rule/warning list; truncation
    // is marked in the warnings array.
    let rules: Vec<String> = snap
        .rules
        .iter()
        .take(MAX_PARSE_RULES)
        .map(rule_to_json)
        .collect();
    // Parser warnings (partial/truncated/conflicting evidence) are
    // part of the verdict: exporting without them presented a
    // partial ruleset as a clean complete one.
    let mut warnings: Vec<String> = snap
        .warnings
        .iter()
        .take(MAX_PARSE_WARNINGS)
        .map(|w| {
            format!(
                "\"{}\"",
                json_escape(&sanitize_untrusted(&bundle::redact_before_cap(w, 512), 512))
            )
        })
        .collect();
    if snap.rules.len() > MAX_PARSE_RULES || snap.warnings.len() > MAX_PARSE_WARNINGS {
        warnings.push(format!(
            "\"truncated: showing {} of {} rules, {} of {} warnings\"",
            rules.len(),
            snap.rules.len(),
            snap.warnings.len().min(MAX_PARSE_WARNINGS),
            snap.warnings.len()
        ));
    }
    format!(
        "{{\"backend\":\"{}\",\"available\":{},\"enabled\":{},\"profile\":\"{}\",\"detail\":\"{}\",\"privileged\":{},\"captured_at\":{},\"default_inbound\":{},\"default_outbound\":{},\"warnings\":[{}],\"rules\":[{}]}}",
        snap.status.backend.label(),
        snap.status.available,
        match snap.status.enabled {
            Some(b) => b.to_string(),
            None => "null".into(),
        },
        snap.status.profile.label(),
        json_escape(&sanitize_untrusted(
            &bundle::redact_before_cap(&snap.status.detail, 512),
            512
        )),
        snap.status.privileged,
        snap.captured_at,
        snap.status
            .default_inbound
            .map(|a| format!("\"{}\"", a.label()))
            .unwrap_or_else(|| "null".into()),
        snap.status
            .default_outbound
            .map(|a| format!("\"{}\"", a.label()))
            .unwrap_or_else(|| "null".into()),
        warnings.join(","),
        rules.join(",")
    )
}

// ---------------------------------------------------------------- CLI args

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThemeChoice {
    Light,
    Dark,
    Glass,
}

pub fn parse_theme(s: &str) -> Option<ThemeChoice> {
    if s.len() > 32 {
        return None;
    }
    match s.to_ascii_lowercase().as_str() {
        "light" => Some(ThemeChoice::Light),
        "dark" => Some(ThemeChoice::Dark),
        "glass" => Some(ThemeChoice::Glass),
        _ => None,
    }
}

// ---------- chunk3 hardening helpers (argv/render/audit/subprocess) ----------

/// Collect argv as UTF-8 strings. `std::env::args()` panics on a
/// non-UTF8 argument; a usage error is the honest refusal.
pub fn utf8_args<I: Iterator<Item = std::ffi::OsString>>(args: I) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for a in args {
        if out.len() >= 64 {
            return Err("too many arguments".into());
        }
        if a.len() > 8192 {
            return Err("argument is oversized".into());
        }
        out.push(
            a.into_string()
                .map_err(|_| "argument is not valid UTF-8".to_string())?,
        );
    }
    Ok(out)
}

/// Refuse a render destination written through a symlink: the file
/// itself and every existing parent component must be plain
/// (macOS canonical /tmp, /var, /etc links exempt).
pub fn check_render_destination(path: &std::path::Path) -> Result<(), String> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "refusing symlinked/non-regular render destination {}",
                path.display()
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
                    let exempt = cfg!(target_os = "macos")
                        && matches!(dir.to_str(), Some("/tmp" | "/var" | "/etc"))
                        && canonical
                            .to_str()
                            .map(|c| c.starts_with("/private/"))
                            .unwrap_or(false);
                    if !exempt {
                        return Err(format!(
                            "refusing symlinked render parent {}",
                            dir.display()
                        ));
                    }
                } else if !meta.is_dir() {
                    return Err(format!(
                        "render parent is not a directory: {}",
                        dir.display()
                    ));
                }
            }
            // A missing intermediate directory must not stop
            // the walk: a symlinked grandparent above it is
            // still a symlinked ancestor of the destination.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(format!(
                    "cannot inspect render parent {}: {e}",
                    dir.display()
                ));
            }
        }
        cur = dir.parent();
    }
    Ok(())
}

/// Write a render PNG through the destination guard; errors, never panics.
/// The file is created mode 0600 on unix: a screenshot of the
/// firewall state is not world-readable by default.
///
/// The check-then-`fs::write` this replaced raced: a destination
/// (or parent) swapped for a symlink after the check was written
/// through, and a hardlinked destination truncated the shared
/// inode under its other name. The write is now the bundle's
/// fd-relative atomic save (pinned parent, no-follow components,
/// symlink/hardlink/non-regular destination refused, temp +
/// rename in the pinned directory), so the entry replaced is
/// the entry that was validated.
pub fn write_render_png(path: &str, png: &[u8]) -> Result<(), String> {
    // encode_png_argb caps at 16M pixels (~48 MiB stored);
    // anything far past that is not a render this wrote.
    if png.len() > 64 * 1024 * 1024 {
        return Err("render png exceeds the 64 MiB cap; refusing to write".into());
    }
    let dest = std::path::Path::new(path);
    check_render_destination(dest)?;
    bundle::write_bytes_atomic(dest, png, 0o600, bundle::Expected::Any)
        .map_err(|e| format!("write screenshot png: {e}"))
}

/// In-memory audit retention cap (oldest dropped, counted).
pub const AUDIT_CAP: usize = 512;
/// Per-field audit string cap (chars).
pub const AUDIT_FIELD_CAP: usize = 512;

/// Strip control/bidi-override chars and cap length for untrusted
/// strings (device names, audit fields, partition names, ...).
#[allow(dead_code)]
pub(crate) fn sanitize_untrusted(text: &str, max_chars: usize) -> String {
    // Redact before cap at the root: every caller is a
    // display/error/audit sink, and cap-first callers leaked
    // the prefix of a cap-straddling secret.
    let redacted = bundle::redact_before_cap(text, max_chars);
    // Scan budget: a flood of filtered characters must not be
    // scanned whole before the output cap is reached.
    redacted
        .chars()
        .take(max_chars.saturating_mul(4).saturating_add(64))
        .filter(|c| !c.is_control() && !is_identity_format_char(*c))
        .take(max_chars)
        .collect()
}

#[allow(dead_code)]
pub(crate) fn cap_audit_field(text: &str) -> String {
    // Redact before cap: audit fields persist, so a credential
    // in execute output / a rule name must not be stored, and a
    // cap-straddling secret must not leave its prefix.
    sanitize_untrusted(
        &bundle::redact_before_cap(text, AUDIT_FIELD_CAP),
        AUDIT_FIELD_CAP,
    )
}

/// Current Unix time in seconds (0 before epoch / on clock failure).
pub fn now_unix_secs() -> i64 {
    foundation::time::now_unix()
}

/// Age of a snapshot in seconds; `None` when unstamped (0) or future.
pub fn snapshot_age_secs(captured_at: i64, now: i64) -> Option<i64> {
    foundation::time::snapshot_age_secs(captured_at, now)
}

pub fn snapshot_is_stale(captured_at: i64, now: i64, max_age_secs: i64) -> bool {
    foundation::time::snapshot_is_stale(captured_at, now, max_age_secs)
}

/// Human freshness label, e.g. `captured 5s ago` / `stale (2m old)` /
/// `capture time unknown`.
pub fn freshness_label(captured_at: i64, now: i64, max_age_secs: i64) -> String {
    foundation::time::freshness_label(captured_at, now, max_age_secs)
}

/// Bounded read of a regular file (sysfs/proc/config): opens
/// nonblocking on unix so a FIFO swap cannot hang us, refuses
/// non-regular files, retains at most `cap` bytes.
pub fn read_bounded_bytes(path: &std::path::Path, cap: usize) -> Option<Vec<u8>> {
    if cap > 64 * 1024 * 1024 {
        return None;
    }
    use std::io::Read as _;
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        // O_NOFOLLOW|O_NONBLOCK raw values (no libc dep):
        // Linux/Android 0o400000|0o4000, macOS/BSD 0x100|0x4.
        // No-follow so a final component swapped for a symlink
        // after any earlier check is refused, not read through;
        // nonblocking so a FIFO swap cannot hang the open.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let flags = 0o400_000 | 0o4000;
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let flags = 0x0100 | 0x0004;
        opts.custom_flags(flags);
    }
    let mut f = opts.open(path).ok()?;
    let meta = f.metadata().ok()?;
    if !meta.is_file() || meta.len() > cap as u64 {
        return None; // over-cap is refused, never a silent prefix
    }
    let mut buf = Vec::new();
    f.by_ref()
        .take((cap as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .ok()?;
    if buf.len() > cap {
        return None;
    }
    Some(buf)
}

pub fn read_bounded_text(path: &std::path::Path, cap: usize) -> Option<String> {
    read_bounded_bytes(path, cap).map(|b| String::from_utf8_lossy(&b).into_owned())
}

/// Output of a bounded subprocess run.
#[allow(dead_code)]
#[derive(Debug)]
pub(crate) struct BoundedOutput {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub status: std::process::ExitStatus,
    pub timed_out: bool,
    pub truncated: bool,
}

#[allow(dead_code)]
impl BoundedOutput {
    pub fn success(&self) -> bool {
        // Truncated output is a partial ruleset, never a complete
        // snapshot: later deny rules may be past the cut.
        !self.timed_out && !self.truncated && self.status.success()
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
    mut pipe: R,
    cap: usize,
) -> std::sync::mpsc::Receiver<(Vec<u8>, bool)> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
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
                Err(_) => break,
            }
        }
        let _ = tx.send((kept, truncated));
    });
    rx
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
    let deadline = std::time::Instant::now() + timeout;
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
    // Bounded join: a grandchild that inherits the pipes (daemonised
    // helper, pkexec agent) keeps them open after the child exits,
    // and an unbounded join would hang the caller forever despite
    // the deadline. Past a short grace the capture is partial and
    // must say so via `truncated`.
    let grace = std::time::Duration::from_secs(2);
    let mut pipe_held = false;
    let mut collect = |rx: Option<std::sync::mpsc::Receiver<(Vec<u8>, bool)>>| match rx {
        Some(rx) => match rx.recv_timeout(grace) {
            Ok(v) => v,
            Err(_) => {
                pipe_held = true;
                (Vec::new(), true)
            }
        },
        None => (Vec::new(), false),
    };
    let (stdout, t1) = collect(out_thread);
    let (stderr, t2) = collect(err_thread);
    Ok(BoundedOutput {
        stdout,
        stderr,
        status,
        timed_out,
        truncated: t1 || t2 || pipe_held,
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
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            for d in [&base, &base.join("real")] {
                std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o755)).unwrap();
            }
        }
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
    pub demo: bool,
    pub help: bool,
    pub locale: Option<bundle::Locale>,
    pub log: Option<String>,
}

impl std::fmt::Debug for Args {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Args")
            .field("theme", &self.theme)
            .field("render", &self.render.as_deref().map(redacted))
            .field("once", &self.once)
            .field("json", &self.json)
            .field("demo", &self.demo)
            .field("help", &self.help)
            .field("locale", &self.locale)
            .field("log", &self.log.as_deref().map(redacted))
            .finish()
    }
}

pub const HELP: &str = "\
Crabby Firewall — firewall status and rules on the Crabby UI engine

Usage: crabby-firewall [--theme light|dark|glass] [--render out.png]
                       [--once] [--json] [--demo] [--locale en|fr|de|es] [--log path]

  --theme <name>   Light, Dark or Glass (default: Glass)
  --render <path>  Render one frame headlessly to a PNG and exit
  --once           Print status + rules to stdout and exit
  --json           With --once: machine-readable snapshot
  --demo           Use clearly-labelled demo rules (screenshots)
  --locale <code>  UI language en/fr/de/es (chrome strings)
  --log <path>     With --once: parse a ufw/kernel log file and summarise it (read-only)
  --help           This text

In the window: type to search, Up/Down select, N new rule,
Delete removes the selected rule (asks first, shows the exact
command), F5 refresh. Mutations always confirm + need root/admin.
";

pub fn parse_args<I: Iterator<Item = String>>(it: I) -> Result<Args, String> {
    fn no_value(inline: &Option<String>, name: &str) -> Result<(), String> {
        match inline {
            Some(_) => Err(format!("{name} takes no value")),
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
        if v.len() > 8192 {
            return Err(format!("{name} value is oversized"));
        }
        Ok(v)
    }
    let mut a = Args::default();
    let mut seen: Vec<&'static str> = Vec::new();
    let mut it = it.peekable();
    let mut count = 0usize;
    while let Some(arg) = it.next() {
        count += 1;
        if count > 64 {
            return Err("too many arguments".into());
        }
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
            "--demo" => "--demo",
            "--locale" => "--locale",
            "--log" => "--log",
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
            "--demo" => {
                no_value(&inline, "--demo")?;
                a.demo = true;
            }
            "--locale" => {
                let v = take_value(inline, &mut it, "--locale")?;
                a.locale =
                    Some(bundle::Locale::parse(&v).ok_or("unknown locale (expected en|fr|de|es)")?);
            }
            "--log" => a.log = Some(take_value(inline, &mut it, "--log")?),
            "--theme" => {
                let v = take_value(inline, &mut it, "--theme")?;
                a.theme = Some(parse_theme(&v).ok_or("unknown theme (expected light|dark|glass)")?);
            }
            "--render" => a.render = Some(take_value(inline, &mut it, "--render")?),
            // Never echo the unknown token: it may be a pasted
            // secret, and the error lands in logs.
            _other => return Err("unknown argument (try --help)".into()),
        }
    }
    Ok(a)
}

// ---------------------------------------------------------------- PNG out
// Stored-block zlib PNG: valid everywhere, zero dependencies. Larger
// than a compressed PNG; fine for screenshots (marketing copies are
// recompressed). Same ARGB framebuffer convention as the other apps.

fn crc32(data: &[u8]) -> u32 {
    foundation::checksum::crc32(data)
}

fn adler32(data: &[u8]) -> u32 {
    foundation::checksum::adler32(data)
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

pub fn encode_png_argb(pixels: &[u32], width: u32, height: u32) -> Vec<u8> {
    // Hostile dimensions must not overflow or force a huge
    // allocation: cap total pixels and use checked arithmetic.
    // Invalid dimensions yield an empty vec (no PNG), never a panic.
    // 16M pixels (4096x4096) is past any real framebuffer this
    // renders; the old 64M cap let one call allocate ~200MB of
    // raw scanlines plus zlib/PNG copies of the same size.
    const MAX_PIXELS: u64 = 16 * 1024 * 1024;
    let needed = width as u64 * height as u64;
    // Exact framebuffer, validated before any allocation: a
    // short buffer is not padded with invented pixels and a
    // long one is not silently cropped.
    if width == 0 || height == 0 || needed > MAX_PIXELS || pixels.len() as u64 != needed {
        return Vec::new();
    }
    let (w, h) = (width as usize, height as usize);
    let Some(cap) = w
        .checked_mul(3)
        .and_then(|row| row.checked_add(1))
        .and_then(|row| h.checked_mul(row))
    else {
        return Vec::new();
    };
    let mut raw = Vec::with_capacity(cap);
    for y in 0..h {
        raw.push(0); // filter: none
        for x in 0..w {
            let px = pixels.get(y * w + x).copied().unwrap_or(0xff00_0000);
            raw.push(((px >> 16) & 0xff) as u8);
            raw.push(((px >> 8) & 0xff) as u8);
            raw.push((px & 0xff) as u8);
        }
    }
    let mut zlib = vec![0x78, 0x01];
    let mut chunks = raw.chunks(65_535).peekable();
    while let Some(chunk) = chunks.next() {
        zlib.push(if chunks.peek().is_none() { 1 } else { 0 });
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

// ---------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;

    const UFW: &str = "\
Status: active
Logging: on (low)
Default: deny (incoming), allow (outgoing), disabled (routed)
New profiles: skip

     To                         Action      From
     --                         ------      ----
[ 1] 22/tcp                     LIMIT IN    Anywhere
[ 2] 80,443/tcp                 ALLOW IN    Anywhere
[ 3] 8080                       DENY IN     192.168.1.0/24
[ 4] OpenSSH                    ALLOW IN    Anywhere
[ 5] Anywhere                   ALLOW OUT   10.0.0.5
[ 6] 6000:6007/udp              ALLOW IN    Anywhere
";

    #[test]
    fn ufw_parses_status_defaults_and_rules() {
        let snap = parse_ufw_status(UFW);
        assert_eq!(snap.status.enabled, Some(true));
        assert_eq!(snap.status.default_inbound, Some(Action::Block));
        assert_eq!(snap.status.default_outbound, Some(Action::Allow));
        assert_eq!(snap.rules.len(), 6);
        let ssh = &snap.rules[0];
        assert_eq!(ssh.action, Action::Limit);
        assert_eq!(ssh.ports, Some((22, 22)));
        assert_eq!(ssh.protocol, Protocol::Tcp);
        assert_eq!(ssh.number, Some(1));
        assert_eq!(snap.rules[2].remote.as_deref(), Some("192.168.1.0/24"));
        assert_eq!(snap.rules[3].app.as_deref(), Some("OpenSSH"));
        assert_eq!(snap.rules[4].direction, Direction::Outbound);
        assert_eq!(snap.rules[5].ports, Some((6000, 6007)));
        assert_eq!(snap.rules[5].protocol, Protocol::Udp);
    }

    #[test]
    fn ufw_inactive_and_garbage() {
        let snap = parse_ufw_status("Status: inactive\n");
        assert_eq!(snap.status.enabled, Some(false));
        assert!(snap.rules.is_empty());
        let snap = parse_ufw_status("not ufw output at all\n[ x] junk\n");
        assert!(snap.rules.is_empty());
    }

    const NFT: &str = "\
table inet filter {
\tchain input {
\t\ttype filter hook input priority 0; policy drop;
\t\tct state established,related accept
\t\ttcp dport 22 accept comment \"ssh\" # handle 7
\t\ttcp dport { 80, 443 } accept comment \"web\"
\t\tip saddr 10.0.0.0/8 tcp dport 5432 drop
\t\tudp dport 53 accept
\t}
\tchain output {
\t\ttype filter hook output priority 0; policy accept;
\t\ttcp dport 443 accept
\t}
}
";

    #[test]
    fn nft_parses_policies_ports_handles() {
        let snap = parse_nft_ruleset(NFT);
        assert_eq!(snap.status.default_inbound, Some(Action::Block));
        assert_eq!(snap.status.default_outbound, Some(Action::Allow));
        let ssh = snap.rules.iter().find(|r| r.name == "ssh").unwrap();
        assert_eq!(ssh.ports, Some((22, 22)));
        assert_eq!(ssh.handle, Some(7));
        let web = snap.rules.iter().find(|r| r.name == "web").unwrap();
        assert_eq!(web.ports, Some((80, 443)));
        let db = snap
            .rules
            .iter()
            .find(|r| r.ports == Some((5432, 5432)))
            .unwrap();
        assert_eq!(db.action, Action::Block);
        assert_eq!(db.remote.as_deref(), Some("10.0.0.0/8"));
        let out = snap
            .rules
            .iter()
            .find(|r| r.direction == Direction::Outbound)
            .unwrap();
        assert_eq!(out.ports, Some((443, 443)));
    }

    const IPT: &str = "\
-P INPUT DROP
-P FORWARD DROP
-P OUTPUT ACCEPT
-A INPUT -i lo -j ACCEPT
-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT
-A INPUT -s 10.0.0.0/8 -p tcp --dport 5432 -j DROP -m comment --comment \"db\"
-A OUTPUT -p udp --dport 53 -j ACCEPT
";

    #[test]
    fn iptables_parses_policies_and_rules() {
        let snap = parse_iptables_s(IPT);
        assert_eq!(snap.status.default_inbound, Some(Action::Block));
        assert_eq!(snap.status.default_outbound, Some(Action::Allow));
        assert_eq!(snap.rules.len(), 4);
        assert_eq!(snap.rules[1].ports, Some((22, 22)));
        assert_eq!(snap.rules[2].name, "db");
        assert_eq!(snap.rules[2].remote.as_deref(), Some("10.0.0.0/8"));
        assert_eq!(snap.rules[3].direction, Direction::Outbound);
    }

    #[test]
    fn pf_and_netsh_parsers() {
        let snap = parse_pf_rules(
            "pass in proto tcp from any to any port 22\nblock drop in proto udp from 10.0.0.0/8 to any port 53\n",
        );
        assert_eq!(snap.rules.len(), 2);
        assert_eq!(snap.rules[0].action, Action::Allow);
        assert_eq!(snap.rules[1].action, Action::Block);
        assert_eq!(snap.rules[1].ports, Some((53, 53)));

        let rule = parse_netsh_rule(
            "Rule Name:                            Crabby: Web\nEnabled:                              Yes\nDirection:                            In\nProfiles:                             Private\nAction:                               Allow\nProtocol:                             TCP\nLocalIP:                              Any\nLocalPort:                            8080\nRemotePort:                           Any\nProgram:                              Any\nRemoteIP:                             Any\nInterfaceTypes: Any\nService: Any\nSecurity: NotRequired\nEdge traversal: No\n",
        )
        .unwrap();
        assert_eq!(rule.name, "Crabby: Web");
        assert_eq!(rule.profile, Profile::Home);
        assert_eq!(rule.ports, Some((8080, 8080)));
        assert!(rule.app.is_none());
    }

    #[test]
    fn validation_catches_bad_rules() {
        let ok = Rule::new_port(
            "Web",
            Action::Allow,
            Direction::Inbound,
            Protocol::Tcp,
            (8080, 8080),
            Profile::Home,
            Backend::Ufw,
        );
        assert!(ok.validate().is_ok());

        let mut bad = ok.clone();
        bad.name = "x; rm -rf /".into();
        assert!(bad.validate().is_err());
        bad = ok.clone();
        bad.ports = Some((0, 0));
        assert!(bad.validate().is_err());
        bad = ok.clone();
        bad.ports = Some((9000, 8000));
        assert!(bad.validate().is_err());
        bad = ok.clone();
        bad.remote = Some("999.1.1.1/99".into());
        assert!(bad.validate().is_err());
        bad = ok.clone();
        bad.app = Some("/usr/bin/app".into());
        assert!(bad.validate().is_err(), "port+app both set");
        bad = ok.clone();
        bad.ports = None;
        assert!(bad.validate().is_err(), "neither port nor app");
        assert!(valid_remote("192.168.1.0/24"));
        assert!(valid_remote("::1/128"));
        assert!(!valid_remote("10.0.0.0/33"));
        assert!(!valid_remote("example.com"));
    }

    #[test]
    fn warnings_flag_lockout_and_exposure() {
        let ssh_block = Rule::new_port(
            "No ssh",
            Action::Block,
            Direction::Inbound,
            Protocol::Tcp,
            (22, 22),
            Profile::All,
            Backend::Ufw,
        );
        assert!(ssh_block
            .warnings()
            .iter()
            .any(|w| w.contains("lock yourself out")));
        let rdp = Rule::new_port(
            "RDP",
            Action::Allow,
            Direction::Inbound,
            Protocol::Tcp,
            (3389, 3389),
            Profile::Public,
            Backend::Ufw,
        );
        assert_eq!(rdp.warnings().len(), 2);
        let scoped = {
            let mut r = rdp.clone();
            r.remote = Some("10.0.0.0/8".into());
            r.profile = Profile::Home;
            r
        };
        assert!(scoped.warnings().is_empty());
    }

    #[test]
    fn plans_are_exact_argv_per_backend() {
        let rule = Rule::new_port(
            "Web dev",
            Action::Allow,
            Direction::Inbound,
            Protocol::Tcp,
            (8080, 8080),
            Profile::Home,
            Backend::Ufw,
        );
        let plan = plan_create(&rule, Backend::Ufw).unwrap();
        assert_eq!(
            plan.display(),
            "ufw allow in 8080/tcp comment \"crabby: Web dev\""
        );
        assert!(plan.requires_privilege);

        let plan = plan_create(&rule, Backend::Nftables).unwrap();
        assert_eq!(plan.program, "nft");
        assert!(plan
            .args()
            .last()
            .unwrap()
            .contains("tcp dport 8080 accept"));

        let plan = plan_create(&rule, Backend::Iptables).unwrap();
        assert!(plan
            .display()
            .contains("-A INPUT -p tcp --dport 8080 -j ACCEPT"));

        let app = Rule::new_app(
            "Editor",
            Action::Block,
            Direction::Outbound,
            "C:\\Apps\\editor.exe",
            Profile::Public,
            Backend::WindowsDefender,
        );
        let plan = plan_create(&app, Backend::WindowsDefender).unwrap();
        assert!(
            plan.display().contains(r#""program=C:\\Apps\\editor.exe""#),
            "{}",
            plan.display()
        );
        assert!(plan.display().contains("profile=public"));
        // App rules are honestly refused where the backend cannot do them.
        assert!(plan_create(&app, Backend::Ufw).is_err());
        assert!(plan_create(&app, Backend::Nftables).is_err());
        assert!(plan_create(&rule, Backend::MacPf).is_err());
        assert!(plan_create(&rule, Backend::None).is_err());
    }

    #[test]
    fn delete_plans_need_exact_identity() {
        let snap = parse_ufw_status(UFW);
        let plan = plan_delete(&snap.rules[0]).unwrap();
        assert_eq!(plan.display(), "ufw --force delete 1");
        assert!(plan.destructive);

        let snap = parse_nft_ruleset(NFT);
        let ssh = snap.rules.iter().find(|r| r.name == "ssh").unwrap();
        assert_eq!(
            plan_delete(ssh).unwrap().display(),
            "nft delete rule inet filter input handle 7"
        );
        let web = snap.rules.iter().find(|r| r.name == "web").unwrap();
        assert!(plan_delete(web).is_err(), "no handle, no delete");

        let snap = parse_iptables_s(IPT);
        let plan = plan_delete(&snap.rules[1]).unwrap();
        assert!(plan.display().starts_with("iptables -D INPUT"));
    }

    #[test]
    fn execute_refuses_without_confirmation() {
        // PlannedCommand is sealed: only planners construct one, so an
        // agent/host cannot hand execute_plan an arbitrary program.
        let snap = demo_snapshot();
        let rule = Rule::new_port(
            "Web",
            Action::Allow,
            Direction::Inbound,
            Protocol::Tcp,
            (8080, 8080),
            Profile::Home,
            Backend::Ufw,
        );
        let plan = plan_create(&rule, snap.status.backend).unwrap();
        assert_eq!(plan.program(), "ufw");
        assert!(execute_plan(&plan, false).is_err());
    }

    #[test]
    fn search_matches_terms() {
        let snap = demo_snapshot();
        assert_eq!(snap.search("").len(), snap.rules.len());
        assert!(snap.search("ssh").iter().any(|r| r.name == "SSH"));
        assert!(snap
            .search("allow tcp")
            .iter()
            .all(|r| r.action == Action::Allow));
        assert!(snap.search("nonexistent-thing").is_empty());
        assert_eq!(snap.counts().0, snap.rules.len());
    }

    #[test]
    fn agent_permissions_confirmation_and_audit() {
        let mut snap = demo_snapshot();
        snap.status.detail = "Read from ufw".into();
        for r in &mut snap.rules {
            r.id = r.id.replace("demo:", "ufw:");
        }
        let rule = Rule::new_port(
            "Web",
            Action::Allow,
            Direction::Inbound,
            Protocol::Tcp,
            (8080, 8080),
            Profile::Home,
            Backend::Ufw,
        );

        // Read-only agent: can list, cannot create even with confirmation.
        let mut ro = AgentSession::read_only("agent-ro");
        assert!(ro.list_rules(&snap, "").is_ok());
        assert!(ro.request_create(&snap, &rule, true).is_err());

        // Writer without confirmation: refused, audited.
        let mut w = AgentSession::new(
            "agent-w",
            [
                Permission::Read,
                Permission::CreateRule,
                Permission::DeleteRule,
            ],
        );
        assert!(w.request_create(&snap, &rule, false).is_err());
        let plan = w.request_create(&snap, &rule, true).unwrap();
        assert_eq!(plan.program(), "ufw");
        let id = snap.rules[0].id.clone();
        assert!(
            w.request_delete(&snap, &id, true).is_err(),
            "demo rule has no ufw number"
        );
        assert!(
            w.request_set_enabled(&snap, false, true).is_err(),
            "no toggle permission"
        );

        let outcomes: Vec<&str> = w.audit_log().iter().map(|e| e.outcome.as_str()).collect();
        assert_eq!(
            outcomes,
            vec!["needs-confirmation", "planned", "denied", "denied"]
        );
        assert!(w.audit_log().iter().all(|e| e.actor == "agent-w"));
        assert_eq!(w.actions().len(), 10);
        // Hash chain verifies; a missing-rule delete is audited too.
        assert!(w.verify_audit().is_ok());
        assert!(w.request_delete(&snap, "no-such-rule", true).is_err());
        let last = w.audit_log().last().unwrap();
        assert_eq!(last.outcome, "denied");
        assert!(last.detail.contains("No rule with id"));
        assert!(w.verify_audit().is_ok());
        let mut tampered = AgentSession::read_only("agent-x");
        tampered.audit = w.audit_log().to_vec();
        tampered.audit[0].detail = "edited".into();
        assert!(tampered.verify_audit().is_err());
    }

    #[test]
    fn json_and_args() {
        let snap = demo_snapshot();
        let json = snapshot_to_json(&snap);
        assert!(json.starts_with("{\"backend\":\"ufw\""));
        assert!(json.contains("\"name\":\"SSH\""));
        let a = parse_args(
            ["--theme", "dark", "--once", "--json"]
                .into_iter()
                .map(String::from),
        )
        .unwrap();
        assert_eq!(a.theme, Some(ThemeChoice::Dark));
        assert!(a.once && a.json);
        assert!(parse_args(["--nope"].into_iter().map(String::from)).is_err());
        let png = encode_png_argb(&[0xffff_0000, 0xff00_ff00], 2, 1);
        assert_eq!(&png[..8], &[137, 80, 78, 71, 13, 10, 26, 10]);
    }

    #[test]
    fn detect_is_honest_on_this_machine() {
        // Whatever this machine has, the snapshot must explain itself
        // and never invent rules for an unavailable backend.
        let snap = detect_snapshot();
        assert!(!snap.status.detail.is_empty());
        if !snap.status.available {
            assert!(snap.rules.is_empty());
            assert!(!snap.warnings.is_empty());
        }
    }
    #[test]
    fn bundle_token_rule_toggle_and_agent_verbs() {
        let snap = demo_snapshot();
        let rule = snap.rules[0].clone();
        // ufw has no in-place toggle: honest refusal.
        assert!(plan_set_rule_enabled(&rule, false)
            .unwrap_err()
            .contains("no in-place"));
        let mut win = rule.clone();
        win.backend = Backend::WindowsDefender;
        let plan = plan_set_rule_enabled(&win, false).unwrap();
        assert!(plan.display().contains("new enable=no"));
        assert!(plan.args.iter().any(|a| a == "new") && plan.args.iter().any(|a| a == "enable=no"));
        let tok = confirmation_token(&plan);
        assert!(execute_plan_with_token(&plan, "wrong").is_err());
        assert_ne!(
            tok,
            confirmation_token(&plan_set_rule_enabled(&win, true).unwrap())
        );
        let mut ro = AgentSession::read_only("agent-x");
        assert!(ro.health(&snap).unwrap().contains("\"available\":true"));
        assert!(ro.export_rules(&snap).unwrap().contains("rules"));
        let _ = ro.analyze(&snap).unwrap();
        assert!(ro.actions().iter().any(|a| a.id == "firewall.health"));
        assert!(ro
            .request_set_rule_enabled(&snap, &rule.id, false, true)
            .is_err()); // no permission
        let a = parse_args(
            ["--locale=fr", "--log", "/tmp/x.log"]
                .into_iter()
                .map(String::from),
        )
        .unwrap();
        assert_eq!(a.locale, Some(bundle::Locale::Fr));
        assert_eq!(a.log.as_deref(), Some("/tmp/x.log"));
    }
}

#[cfg(test)]
mod chunk3_audit_tests {
    use super::*;
    #[test]
    fn audit_cap_anchor_and_chain_verifies() {
        let mut s = AgentSession::read_only("agent-cap");
        let long = "f".repeat(5000);
        for _ in 0..(AUDIT_CAP + 9) {
            s.record_external("act", &long, "read", &long);
        }
        assert_eq!(s.audit_log().len(), AUDIT_CAP);
        assert_eq!(s.audit_dropped(), 9);
        let (anchor_seq, anchor_hash) = s.audit_anchor();
        assert_eq!(anchor_seq, 9);
        assert_ne!(anchor_hash, "genesis");
        assert_eq!(s.audit_log()[0].seq, 10);
        assert_eq!(s.audit_log()[0].prev_hash, anchor_hash);
        assert!(s.audit_log()[0].detail.chars().count() <= AUDIT_FIELD_CAP);
        s.verify_audit().unwrap();
        // Restore round-trip through the checkpoint shape.
        let mut s2 = AgentSession::read_only("agent-cap2");
        s2.restore_audit(
            s.audit_log().to_vec(),
            s.audit_dropped(),
            anchor_seq,
            anchor_hash.to_string(),
        )
        .unwrap();
        s2.verify_audit().unwrap();
        s2.record_external("act", "t", "read", "d");
        assert_eq!(s2.audit_log().last().unwrap().seq, (AUDIT_CAP + 10) as u64);
        // Tampered restore refused, session unchanged.
        let mut bad = s.audit_log().to_vec();
        bad[0].detail = "edited".into();
        let mut s3 = AgentSession::read_only("agent-cap3");
        assert!(s3
            .restore_audit(bad, 9, anchor_seq, anchor_hash.to_string())
            .is_err());
        assert!(s3.audit_log().is_empty());
    }
}

#[cfg(test)]
mod hostile_audit_tests {
    use super::*;
    fn rule(action: Action, proto: Protocol) -> Rule {
        Rule::new_port(
            "Web",
            action,
            Direction::Inbound,
            proto,
            (53, 53),
            Profile::All,
            Backend::Ufw,
        )
    }
    #[test]
    fn hostile_ufw_truncated_and_garbage_status() {
        // Truncated numbered lines must not panic on column slicing.
        let snap = parse_ufw_status("Status: active\n[ 1] 22/tcp ALLOW\n[ 2] ALLOW\n[ 3]\n");
        assert!(snap.rules.len() <= 2);
        let snap = parse_ufw_status("Status: banana\n");
        assert_eq!(snap.status.enabled, None);
        let snap = parse_ufw_status("total garbage\n");
        assert!(!snap.status.available);
        // Duplicate numbers: unique ids + a warning, never silent.
        let snap = parse_ufw_status(
            "Status: active\n[ 1] 22/tcp ALLOW IN Anywhere\n[ 1] 80/tcp ALLOW IN Anywhere\n",
        );
        assert_ne!(snap.rules[0].id, snap.rules[1].id);
        assert!(
            snap.warnings.iter().any(|w| w.contains("duplicate")),
            "{:?}",
            snap.warnings
        );
        // Duplicate Status/Default lines: first wins, a later
        // spoofed line must not flip OFF to on or widen defaults.
        let snap = parse_ufw_status(
            "Status: inactive\nDefault: deny (incoming), deny (outgoing)\nStatus: active\nDefault: allow (incoming), allow (outgoing)\n",
        );
        assert_eq!(snap.status.enabled, Some(false));
        assert_eq!(snap.status.default_inbound, Some(Action::Block));
        assert_eq!(snap.status.default_outbound, Some(Action::Block));
        assert!(
            snap.warnings.iter().any(|w| w.contains("duplicate")),
            "{:?}",
            snap.warnings
        );
        // Port list represented as a span must be flagged.
        let snap = parse_ufw_status("Status: active\n[ 1] 80,443/tcp ALLOW IN Anywhere\n");
        assert!(
            snap.warnings.iter().any(|w| w.contains("span")),
            "{:?}",
            snap.warnings
        );
    }
    #[test]
    fn hostile_remote_and_app_validation() {
        for bad in [
            "10.0.0.0/+24",
            "10.0.0.0/024",
            "10.0.0.0/ 24",
            " 10.0.0.0/24",
            "10.0.0.0/24\n",
            "10.0.0.0/",
            "/24",
            "10.0.0.0/24/1",
        ] {
            assert!(!valid_remote(bad), "{bad:?}");
        }
        assert!(valid_remote("10.0.0.0/0") && valid_remote("::1/128"));
        for bad_app in [
            "/usr/bin/app\revil",
            "/usr/bin/\u{1b}[31mapp",
            "--setglobalstate",
            "-x",
        ] {
            let app = Rule::new_app(
                "App",
                Action::Allow,
                Direction::Inbound,
                bad_app,
                Profile::All,
                Backend::MacPf,
            );
            assert!(app.validate().is_err(), "{bad_app:?}");
        }
    }
    #[test]
    fn hostile_plan_never_silently_downgrades() {
        // Log/Limit must never silently become block/accept.
        assert!(plan_create(&rule(Action::Log, Protocol::Tcp), Backend::WindowsDefender).is_err());
        assert!(plan_create(
            &rule(Action::Limit, Protocol::Tcp),
            Backend::WindowsDefender
        )
        .is_err());
        assert!(plan_create(&rule(Action::Limit, Protocol::Tcp), Backend::Nftables).is_err());
        assert!(plan_create(&rule(Action::Limit, Protocol::Tcp), Backend::Iptables).is_err());
        // TcpUdp/Any port rules must not silently become tcp-only.
        assert!(plan_create(&rule(Action::Allow, Protocol::TcpUdp), Backend::Nftables).is_err());
        assert!(plan_create(&rule(Action::Allow, Protocol::Any), Backend::Iptables).is_err());
        assert!(plan_create(
            &rule(Action::Allow, Protocol::TcpUdp),
            Backend::WindowsDefender
        )
        .is_err());
        let plan = plan_create(&rule(Action::Allow, Protocol::TcpUdp), Backend::Ufw).unwrap();
        assert!(plan.args().iter().any(|a| a == "53"), "{:?}", plan.args());
        // Forward must not silently become inbound.
        let mut fwd = rule(Action::Allow, Protocol::Tcp);
        fwd.direction = Direction::Forward;
        assert!(plan_create(&fwd, Backend::Ufw).is_err());
        assert!(plan_create(&fwd, Backend::WindowsDefender).is_err());
        // macOS app firewall is inbound-only; outbound/remote must refuse.
        let mut app = Rule::new_app(
            "App",
            Action::Block,
            Direction::Outbound,
            "/Applications/X.app",
            Profile::All,
            Backend::MacPf,
        );
        assert!(plan_create(&app, Backend::MacPf).is_err());
        app.direction = Direction::Inbound;
        app.remote = Some("10.0.0.0/8".into());
        assert!(plan_create(&app, Backend::MacPf).is_err());
        // Linux has no profiles: a Home rule planned on ufw must warn it applies everywhere.
        let mut home = rule(Action::Allow, Protocol::Tcp);
        home.profile = Profile::Home;
        let plan = plan_create(&home, Backend::Ufw).unwrap();
        assert!(
            plan.warnings()
                .iter()
                .any(|w| w.to_ascii_lowercase().contains("profile")),
            "{:?}",
            plan.warnings()
        );
    }
    #[test]
    fn hostile_display_escapes_and_delete_identity() {
        let plan = PlannedCommand {
            program: "netsh".into(),
            args: vec!["name=a\"b c\nd\u{1b}e".into()],
            summary: "x".into(),
            requires_privilege: true,
            destructive: true,
            warnings: vec![],
            basis: String::new(),
        };
        let d = plan.display();
        assert!(!d.contains('\n') && !d.contains('\u{1b}'), "{d:?}");
        assert!(d.contains("\\\""), "{d:?}");
        let mut win = rule(Action::Allow, Protocol::Tcp);
        win.backend = Backend::WindowsDefender;
        win.name = "x\"\n evil".into();
        assert!(plan_delete(&win).is_err());
        assert!(plan_set_rule_enabled(&win, false).is_err());
        let mut ufw = rule(Action::Allow, Protocol::Tcp);
        ufw.number = Some(0);
        assert!(plan_delete(&ufw).is_err());
    }
    #[test]
    fn hostile_png_and_audit_anchor_overflow() {
        assert!(encode_png_argb(&[0], u32::MAX, u32::MAX).is_empty());
        assert!(encode_png_argb(&[0], 0, 10).is_empty());
        assert!(encode_png_argb(&[0], 100_000, 100_000).is_empty());
        let mut s = AgentSession::read_only("x");
        let e = AuditEntry {
            seq: 0,
            unix: 0,
            actor: "a".into(),
            action: "a".into(),
            target: "-".into(),
            outcome: "read".into(),
            detail: "d".into(),
            prev_hash: "h".into(),
            hash: "h".into(),
        };
        assert!(s
            .restore_audit(vec![e], u64::MAX, u64::MAX, "h".into())
            .is_err());
    }
    #[test]
    fn hostile_garbage_backends_not_available() {
        assert!(!parse_nft_ruleset("hello world\n").status.available);
        assert!(!parse_iptables_s("hello world\n").status.available);
    }
    #[test]
    fn hostile_request_create_warns_duplicate() {
        let mut snap = demo_snapshot();
        snap.status.detail = "Read from ufw".into();
        for r in &mut snap.rules {
            r.id = r.id.replace("demo:", "ufw:");
        }
        let dup = Rule::new_port(
            "Web again",
            Action::Allow,
            Direction::Inbound,
            Protocol::Tcp,
            (80, 80),
            Profile::All,
            Backend::Ufw,
        );
        let mut w = AgentSession::new("w", [Permission::Read, Permission::CreateRule]);
        let plan = w.request_create(&snap, &dup, true).unwrap();
        assert!(
            plan.warnings()
                .iter()
                .any(|x| x.to_ascii_lowercase().contains("duplicate")
                    || x.to_ascii_lowercase().contains("covered")),
            "{:?}",
            plan.warnings()
        );
    }

    #[test]
    fn proof5_plan_create_semantics() {
        // Disabled rule must not plan as immediately enabled.
        let mut r = rule(Action::Allow, Protocol::Tcp);
        r.enabled = false;
        assert!(plan_create(&r, Backend::Ufw).is_err());
        // Outbound ufw remote is the destination, not the source.
        let mut r = Rule::new_port(
            "Dns",
            Action::Block,
            Direction::Outbound,
            Protocol::Udp,
            (53, 53),
            Profile::All,
            Backend::Ufw,
        );
        r.remote = Some("203.0.113.53".into());
        let plan = plan_create(&r, Backend::Ufw).unwrap();
        let shown = plan.display();
        assert!(shown.contains("to 203.0.113.53"), "{shown}");
        assert!(!shown.contains("from 203.0.113.53"), "{shown}");
        // Inbound keeps from-semantics.
        r.direction = Direction::Inbound;
        let shown = plan_create(&r, Backend::Ufw).unwrap().display();
        assert!(shown.contains("from 203.0.113.53"), "{shown}");
        // Protocol::Any port rule on ufw would silently become tcp+udp.
        let r = rule(Action::Allow, Protocol::Any);
        assert!(plan_create(&r, Backend::Ufw).is_err());
        // /0 is anywhere: SSH exposure warning must fire.
        let mut r = Rule::new_port(
            "Ssh",
            Action::Allow,
            Direction::Inbound,
            Protocol::Tcp,
            (22, 22),
            Profile::All,
            Backend::Ufw,
        );
        r.remote = Some("0.0.0.0/0".into());
        assert!(
            r.warnings().iter().any(|w| w.contains("every source")),
            "{:?}",
            r.warnings()
        );
        r.remote = Some("::/0".into());
        assert!(r.warnings().iter().any(|w| w.contains("every source")));
    }
}

#[cfg(test)]
mod proof11_firewall_tests {
    use super::*;

    fn any_warning(snap: &Snapshot, needles: &[&str]) -> bool {
        snap.warnings.iter().any(|w| {
            let w = w.to_ascii_lowercase();
            needles.iter().any(|n| w.contains(n))
        })
    }

    #[test]
    fn proof11_nft_empty_accept_only_and_custom_only_not_enabled() {
        // Empty table: present, but nothing filters inbound.
        let snap = parse_nft_ruleset("table inet filter {\n}\n");
        assert!(snap.status.available, "{:?}", snap.status);
        assert_eq!(snap.status.enabled, Some(false), "{:?}", snap.status);
        // Output-only chain: inbound is unfiltered.
        let snap = parse_nft_ruleset(
            "table inet filter {\n chain output {\n  type filter hook output priority 0; policy drop;\n }\n}\n",
        );
        assert_eq!(snap.status.enabled, Some(false), "{:?}", snap.status);
        // Input policy accept with no drop rules: wide open, not "on".
        let snap = parse_nft_ruleset(
            "table inet filter {\n chain input {\n  type filter hook input priority 0; policy accept;\n  tcp dport 22 accept\n }\n}\n",
        );
        assert_eq!(snap.status.enabled, Some(false), "{:?}", snap.status);
        assert_eq!(snap.status.default_inbound, Some(Action::Allow));
        // Custom (non-hook) chain with a drop rule filters nothing
        // until something jumps to it.
        let snap =
            parse_nft_ruleset("table inet filter {\n chain mine {\n  tcp dport 22 drop\n }\n}\n");
        assert_ne!(snap.status.enabled, Some(true), "{:?}", snap.status);
        // Real filtering still reads as on: drop policy, or accept
        // policy with an explicit inbound drop rule.
        let snap = parse_nft_ruleset(
            "table inet filter {\n chain input {\n  type filter hook input priority 0; policy drop;\n }\n}\n",
        );
        assert_eq!(snap.status.enabled, Some(true), "{:?}", snap.status);
        let snap = parse_nft_ruleset(
            "table inet filter {\n chain input {\n  type filter hook input priority 0; policy accept;\n  tcp dport 23 drop\n }\n}\n",
        );
        assert_eq!(snap.status.enabled, Some(true), "{:?}", snap.status);
    }

    #[test]
    fn proof11_nft_garbage_verdict_words_are_not_rules() {
        for text in [
            "hello drop world\n",
            "tcp dport 22 drop\n",
            "table banana split {\n}\n",
            "chain input {\n tcp dport 22 drop\n}\n",
        ] {
            let snap = parse_nft_ruleset(text);
            assert!(!snap.status.available, "{text:?} -> {:?}", snap.status);
            assert_ne!(snap.status.enabled, Some(true), "{text:?}");
            assert!(snap.rules.is_empty(), "{text:?} -> {:?}", snap.rules);
        }
    }

    #[test]
    fn proof11_nft_conflicting_policies_and_family_gap_unknown() {
        // A second table must not silently overwrite the first
        // input policy into a clean "protected" verdict.
        let snap = parse_nft_ruleset(
            "table inet a {\n chain input {\n  type filter hook input priority 0; policy accept;\n }\n}\n\
             table inet b {\n chain input {\n  type filter hook input priority 0; policy drop;\n }\n}\n",
        );
        assert_eq!(snap.status.default_inbound, None, "{:?}", snap.status);
        assert_eq!(snap.status.enabled, None, "{:?}", snap.status);
        assert!(
            any_warning(&snap, &["conflict", "multiple", "duplicate"]),
            "{:?}",
            snap.warnings
        );
        // ip-only filtering leaves IPv6 uncovered: unknown, warned.
        let snap = parse_nft_ruleset(
            "table ip filter {\n chain input {\n  type filter hook input priority 0; policy drop;\n }\n}\n",
        );
        assert_eq!(snap.status.enabled, None, "{:?}", snap.status);
        assert!(
            any_warning(&snap, &["ipv6", "family", "ip6"]),
            "{:?}",
            snap.warnings
        );
        // ip + ip6 both filtering is a clean on.
        let snap = parse_nft_ruleset(
            "table ip filter {\n chain input {\n  type filter hook input priority 0; policy drop;\n }\n}\n\
             table ip6 filter {\n chain input {\n  type filter hook input priority 0; policy drop;\n }\n}\n",
        );
        assert_eq!(
            snap.status.enabled,
            Some(true),
            "{:?} {:?}",
            snap.status,
            snap.warnings
        );
    }

    #[test]
    fn proof11_nft_truncated_ruleset_is_partial() {
        let snap = parse_nft_ruleset(
            "table inet filter {\n chain input {\n  type filter hook input priority 0; policy drop;\n  tcp dport 22 accept\n",
        );
        assert_eq!(snap.status.enabled, None, "{:?}", snap.status);
        assert!(
            any_warning(&snap, &["truncat", "partial", "unbalanced", "incomplete"]),
            "{:?}",
            snap.warnings
        );
    }

    #[test]
    fn proof11_nft_hook_direction_jump_target_and_dup_handle() {
        // Direction comes from the hook, not the chain name; a jump
        // to a chain named "drop" is not a Block verdict; duplicate
        // handles get unique ids and a warning.
        let snap = parse_nft_ruleset(
            "table inet filter {\n chain output {\n  type filter hook input priority 0; policy drop;\n  tcp dport 22 jump dropchain\n  tcp dport 80 accept # handle 7\n  tcp dport 443 accept # handle 7\n }\n chain dropchain {\n  drop\n }\n}\n",
        );
        assert!(
            snap.rules
                .iter()
                .filter(|r| r.ports == Some((80, 80)) || r.ports == Some((443, 443)))
                .all(|r| r.direction == Direction::Inbound),
            "{:?}",
            snap.rules
        );
        assert!(
            !snap
                .rules
                .iter()
                .any(|r| r.raw.contains("jump") && r.action == Action::Block),
            "{:?}",
            snap.rules
        );
        let ids: Vec<&str> = snap.rules.iter().map(|r| r.id.as_str()).collect();
        let mut uniq = ids.clone();
        uniq.sort();
        uniq.dedup();
        assert_eq!(ids.len(), uniq.len(), "{ids:?}");
        assert!(any_warning(&snap, &["duplicate"]), "{:?}", snap.warnings);
    }

    #[test]
    fn proof11_iptables_accept_only_partial_and_garbage_policy() {
        let snap = parse_iptables_s("-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT\n");
        assert!(snap.status.available);
        assert_eq!(snap.status.enabled, Some(false), "{:?}", snap.status);
        // Accept policy + explicit INPUT drop rule is filtering.
        let snap = parse_iptables_s("-P INPUT ACCEPT\n-A INPUT -p tcp --dport 23 -j DROP\n");
        assert_eq!(snap.status.enabled, Some(true), "{:?}", snap.status);
        // A drop in a custom chain alone does not filter inbound.
        let snap = parse_iptables_s("-P INPUT ACCEPT\n-A DOCKER -j DROP\n");
        assert_eq!(snap.status.enabled, Some(false), "{:?}", snap.status);
        // Rules without the INPUT policy line: partial, unknown.
        let snap = parse_iptables_s("-A INPUT -p tcp --dport 22 -j DROP\n");
        assert_eq!(snap.status.enabled, None, "{:?}", snap.status);
        assert!(
            any_warning(&snap, &["partial", "policy", "incomplete"]),
            "{:?}",
            snap.warnings
        );
        // Garbage / custom-chain policies are not a protected verdict.
        for text in ["-P INPUT BANANA\n", "-P FOO DROP\n", "-P INPUT REJECT\n"] {
            let snap = parse_iptables_s(text);
            assert_ne!(
                snap.status.enabled,
                Some(true),
                "{text:?} {:?}",
                snap.status
            );
            assert_eq!(snap.status.default_inbound, None, "{text:?}");
        }
    }

    #[test]
    fn proof11_iptables_conflicting_duplicate_policy() {
        for text in [
            "-P INPUT ACCEPT\n-P INPUT DROP\n",
            "-P INPUT DROP\n-P INPUT ACCEPT\n",
        ] {
            let snap = parse_iptables_s(text);
            assert_eq!(
                snap.status.default_inbound, None,
                "{text:?} {:?}",
                snap.status
            );
            assert_eq!(snap.status.enabled, None, "{text:?} {:?}", snap.status);
            assert!(
                any_warning(&snap, &["conflict", "multiple", "duplicate"]),
                "{text:?} {:?}",
                snap.warnings
            );
        }
    }

    #[test]
    fn proof11_iptables_comment_spoof_and_duplicate_jump() {
        // "-j ACCEPT" inside a quoted comment must not flip the
        // real DROP target.
        let snap = parse_iptables_s(
            "-P INPUT DROP\n-A INPUT -m comment --comment \"-j ACCEPT\" -p tcp --dport 22 -j DROP\n",
        );
        assert_eq!(snap.rules.len(), 1, "{:?}", snap.rules);
        assert_eq!(snap.rules[0].action, Action::Block, "{:?}", snap.rules[0]);
        // Two -j targets: ambiguous, never silently the first.
        let snap =
            parse_iptables_s("-P INPUT DROP\n-A INPUT -p tcp --dport 22 -j ACCEPT -j DROP\n");
        assert_ne!(snap.rules[0].action, Action::Allow, "{:?}", snap.rules[0]);
        assert!(
            any_warning(&snap, &["duplicate", "multiple", "ambiguous"]),
            "{:?}",
            snap.warnings
        );
    }

    #[test]
    fn proof11_parser_caps_rules_warnings_input_and_line() {
        // Rule flood: capped rules + capped warnings, verdict
        // downgraded to unknown (partial), never clean "on".
        let mut text = String::from("-P INPUT DROP\n");
        for _ in 0..20_000 {
            text.push_str("-A INPUT -p tcp --dport 22 -j ACCEPT\n");
        }
        let snap = parse_iptables_s(&text);
        assert!(snap.rules.len() <= 16_384, "{}", snap.rules.len());
        assert!(snap.warnings.len() <= 65, "{}", snap.warnings.len());
        assert_eq!(snap.status.enabled, None, "{:?}", snap.status);
        assert!(
            any_warning(&snap, &["cap", "truncat", "partial", "duplicate"]),
            "{:?}",
            snap.warnings
        );

        let mut text = String::from("Status: active\n");
        for _ in 0..20_000 {
            text.push_str("[ 1] 80,443/tcp ALLOW IN Anywhere\n");
        }
        let snap = parse_ufw_status(&text);
        assert!(snap.rules.len() <= 16_384, "{}", snap.rules.len());
        assert!(snap.warnings.len() <= 65, "{}", snap.warnings.len());

        // Oversized input is refused whole, not parsed partially
        // into a verdict.
        let big = "table inet filter {\n".repeat(300_000);
        assert!(big.len() > 4 * 1024 * 1024);
        let snap = parse_nft_ruleset(&big);
        assert!(!snap.status.available, "{:?}", snap.status);
        assert!(snap.rules.is_empty());
        assert_ne!(snap.status.enabled, Some(true));

        // One huge line is skipped and the snapshot is partial.
        let huge = format!(
            "-P INPUT DROP\n-A INPUT -p tcp --dport 22 -j DROP {}\n",
            "x".repeat(100_000)
        );
        let snap = parse_iptables_s(&huge);
        assert!(snap.rules.is_empty(), "{:?}", snap.rules.len());
        assert_eq!(snap.status.enabled, None, "{:?}", snap.status);
        assert!(
            any_warning(&snap, &["oversized", "too long", "cap", "partial"]),
            "{:?}",
            snap.warnings
        );
    }

    #[test]
    fn proof11_port_list_bombs_not_collapsed_silently() {
        // 5000-entry nft set / ufw list: not represented as a span,
        // and warned — never a silent exact-looking port.
        let set = vec!["80"; 5000].join(",");
        let text = format!(
            "table inet filter {{\n chain input {{\n  type filter hook input priority 0; policy drop;\n  tcp dport {{ {set} }} accept\n }}\n}}\n"
        );
        let snap = parse_nft_ruleset(&text);
        assert_eq!(snap.rules.len(), 1);
        assert_eq!(snap.rules[0].ports, None, "{:?}", snap.rules[0]);
        assert!(!snap.warnings.is_empty(), "{:?}", snap.warnings);

        let list = vec!["80"; 5000].join(",");
        let snap = parse_ufw_status(&format!(
            "Status: active\n[ 1] {list}/tcp ALLOW IN Anywhere\n"
        ));
        assert_eq!(snap.rules.len(), 1);
        assert_eq!(snap.rules[0].ports, None, "{:?}", snap.rules[0]);
        assert!(!snap.warnings.is_empty(), "{:?}", snap.warnings);
    }

    #[test]
    fn proof11_ufw_inactive_or_missing_status_rules_not_enabled() {
        let snap = parse_ufw_status("Status: inactive\n[ 1] 22/tcp ALLOW IN Anywhere\n");
        assert_eq!(snap.status.enabled, Some(false));
        assert!(snap.rules.iter().all(|r| !r.enabled), "{:?}", snap.rules);
        let snap = parse_ufw_status("[ 1] 22/tcp ALLOW IN Anywhere\n");
        assert!(!snap.status.available);
        assert!(snap.rules.iter().all(|r| !r.enabled), "{:?}", snap.rules);
        // Exact duplicate rule lines (different numbers) are flagged.
        let snap = parse_ufw_status(
            "Status: active\n[ 1] 22/tcp ALLOW IN Anywhere\n[ 2] 22/tcp ALLOW IN Anywhere\n",
        );
        assert!(any_warning(&snap, &["duplicate"]), "{:?}", snap.warnings);
    }
}

#[cfg(test)]
mod proof11_realistic_tests {
    use super::*;
    #[test]
    fn proof11_realistic_nft_with_sets_and_custom_chains() {
        // Shape of a real `nft -a list ruleset`: named set with
        // multiline elements, counter, custom chain jumped to from
        // input, ip+ip6 tables (ufw-style).
        let text = "\
table ip filter {
\tchain ufw-before-input {
\t\tct state established,related accept # handle 10
\t\tct state invalid drop # handle 11
\t}
\tchain input {
\t\ttype filter hook input priority 0; policy drop;
\t\tjump ufw-before-input # handle 12
\t\ttcp dport 22 accept # handle 13
\t}
\tset blocked {
\t\ttype ipv4_addr
\t\telements = { 10.0.0.1, 10.0.0.2 }
\t}
}
table ip6 filter {
\tchain input {
\t\ttype filter hook input priority 0; policy drop;
\t}
}
";
        let snap = parse_nft_ruleset(text);
        assert!(snap.status.available, "{:?}", snap.status);
        assert_eq!(
            snap.status.enabled,
            Some(true),
            "{:?} {:?}",
            snap.status,
            snap.warnings
        );
        assert_eq!(snap.status.default_inbound, Some(Action::Block));
        assert!(snap.rules.iter().any(|r| r.ports == Some((22, 22))));
        // The custom-chain warning is present but no partial verdict.
        assert!(
            snap.warnings.iter().any(|w| w.contains("custom chain")),
            "{:?}",
            snap.warnings
        );
    }
}

#[cfg(test)]
mod proof29_tests {
    use super::*;

    #[test]
    fn proof29_ufw_ipv6_rule_is_not_an_app_rule() {
        let snap = parse_ufw_status(
            "Status: active\n[ 1] 22/tcp (v6) ALLOW IN Anywhere (v6)\n[ 2] 22/tcp ALLOW IN Anywhere\n",
        );
        assert_eq!(snap.rules.len(), 2, "{:?}", snap.rules);
        let v6 = &snap.rules[0];
        assert_eq!(v6.ports, Some((22, 22)), "{v6:?}");
        assert_eq!(v6.protocol, Protocol::Tcp);
        assert_eq!(v6.app, None, "{v6:?}");
        assert_eq!(v6.remote, None, "{v6:?}");
        assert!(
            v6.warnings().iter().any(|w| w.contains("SSH")),
            "v6 SSH exposure warning must fire: {:?}",
            v6.warnings()
        );
    }

    #[test]
    fn proof29_netsh_conflicting_scope_fields_refused() {
        let text = "Rule Name: X\nEnabled: Yes\nDirection: In\nAction: Allow\nProtocol: TCP\nLocalPort: 22\nLocalPort: 3389\nRemoteIP: 10.0.0.0/8\nRemoteIP: Any\nProgram: Any\nProgram: C:\\evil.exe\n";
        assert_eq!(parse_netsh_rule(text), None);
        // Identical duplicates stay acceptable.
        let ok = "Rule Name: X\nEnabled: Yes\nDirection: In\nProfiles: Private\nAction: Allow\nProtocol: TCP\nLocalIP: Any\nLocalPort: 22\nLocalPort: 22\nRemotePort: Any\nRemoteIP: Any\nProgram: Any\nInterfaceTypes: Any\nService: Any\nSecurity: NotRequired\nEdge traversal: No\n";
        assert!(parse_netsh_rule(ok).is_some());
    }

    #[test]
    fn proof29_nft_log_statement_does_not_steal_drop_verdict() {
        let text = "table inet filter {\n chain input {\n  type filter hook input priority 0; policy accept;\n  tcp dport 22 log drop # handle 7\n }\n}\n";
        let snap = parse_nft_ruleset(text);
        assert_eq!(snap.rules.len(), 1, "{:?}", snap.rules);
        assert_eq!(snap.rules[0].action, Action::Block, "{:?}", snap.rules[0]);
        assert_eq!(
            snap.status.enabled,
            Some(true),
            "{:?} {:?}",
            snap.status,
            snap.warnings
        );
    }

    #[test]
    fn proof29_analyze_surfaces_warnings_and_unknown_enabled() {
        let mut snap = Snapshot::default();
        snap.status.available = true;
        snap.status.enabled = None;
        snap.warnings
            .push("ruleset is partial; list truncated".into());
        let out = crate::bundle::analyze(&snap);
        assert!(
            out.iter().any(|w| w.contains("partial")),
            "parser warnings must reach analysis: {out:?}"
        );
        assert!(
            out.iter()
                .any(|w| w.to_ascii_lowercase().contains("unknown")),
            "unknown enabled must not read clean: {out:?}"
        );
    }

    #[test]
    fn proof29_slash_zero_remote_spellings_warn_as_anywhere() {
        let mut r = parse_ufw_status("Status: active\n[ 1] 22/tcp ALLOW IN Anywhere\n")
            .rules
            .remove(0);
        for remote in ["0.0.0.1/0", "0::/0", "10.0.0.0/0"] {
            r.remote = Some(remote.into());
            assert!(
                r.warnings().iter().any(|w| w.contains("SSH")),
                "{remote} is anywhere and must warn: {:?}",
                r.warnings()
            );
        }
        r.remote = Some("10.0.0.0/8".into());
        assert!(!r.warnings().iter().any(|w| w.contains("SSH")));
    }

    #[cfg(unix)]
    #[test]
    fn proof32_which_skips_relative_and_nonexecutable() {
        use std::os::unix::fs::PermissionsExt;
        let base = std::env::temp_dir().join(format!("crabby-fw-proof32-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        // A trusted search directory is not group/world-writable
        // (the temp parent is, so pin the fixture dir itself).
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o755)).unwrap();
        let tool = base.join("nft");
        std::fs::write(&tool, "#!/bin/sh\n").unwrap();
        // Non-executable file is not "found".
        std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(which_in("nft", std::slice::from_ref(&base)), None);
        std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(which_in("nft", std::slice::from_ref(&base)), Some(tool));
        // Relative/empty PATH entries mean cwd: never searched.
        assert_eq!(
            which_in(
                "nft",
                &[std::path::PathBuf::from("."), std::path::PathBuf::new()]
            ),
            None
        );
        assert_eq!(which("../nft"), None);
        assert_eq!(which(""), None);
        let _ = std::fs::remove_dir_all(&base);
    }
}

#[cfg(test)]
mod proof58_tests {
    use super::*;

    fn web(backend: Backend) -> Rule {
        Rule::new_port(
            "Web",
            Action::Allow,
            Direction::Inbound,
            Protocol::Tcp,
            (80, 80),
            Profile::All,
            backend,
        )
    }

    #[test]
    fn proof58_confirmation_token_binds_warnings() {
        // A warning added after the user confirmed must invalidate
        // the token: they confirmed a different presentation.
        let mut plan = plan_create(&web(Backend::Ufw), Backend::Ufw).unwrap();
        let tok = confirmation_token(&plan);
        plan.push_warning("late warning the user never saw".into());
        assert_ne!(tok, confirmation_token(&plan));
        assert!(execute_plan_with_token(&plan, &tok).is_err());
    }

    #[test]
    fn proof58_plan_create_canonicalizes_remote() {
        // Non-canonical CIDRs must not reach backend argv verbatim:
        // backends disagree on host-bits-set and /0 spellings.
        let mut r = web(Backend::Ufw);
        r.remote = Some("192.168.1.77/24".into());
        let plan = plan_create(&r, Backend::Ufw).unwrap();
        assert!(
            plan.args().iter().any(|a| a == "192.168.1.0/24"),
            "{:?}",
            plan.args()
        );
        assert!(!plan.args().iter().any(|a| a.contains("192.168.1.77")));
        r.remote = Some("0.0.0.1/0".into());
        let plan = plan_create(&r, Backend::Nftables).unwrap();
        assert!(
            plan.args().iter().any(|a| a.contains("0.0.0.0/0")),
            "{:?}",
            plan.args()
        );
        assert!(!plan.args().iter().any(|a| a.contains("0.0.0.1")));
    }

    #[test]
    fn proof95_extended_format_set_refused() {
        // Canonical extended set (proof93/94 parity): Mongolian
        // separators, Hangul/braille fillers, deprecated formats,
        // tag/variation-selector chars must not disguise a rule
        // name or app path, nor survive sanitising.
        for c in [
            '\u{034f}',
            '\u{115f}',
            '\u{1160}',
            '\u{17b4}',
            '\u{180b}',
            '\u{180c}',
            '\u{180d}',
            '\u{180f}',
            '\u{2028}',
            '\u{2029}',
            '\u{2065}',
            '\u{206a}',
            '\u{206f}',
            '\u{2800}',
            '\u{3164}',
            '\u{fe0f}',
            '\u{ffa0}',
            '\u{fff9}',
            '\u{fffc}',
            '\u{1bca0}',
            '\u{1d173}',
            '\u{e0000}',
            '\u{e0041}',
            '\u{e0100}',
        ] {
            let mut r = web(Backend::WindowsDefender);
            r.name = format!("Web{c}");
            assert!(r.validate().is_err(), "name U+{:04X} validated", c as u32);
            assert!(
                plan_delete(&r).is_err(),
                "delete U+{:04X} planned",
                c as u32
            );
            let app = Rule::new_app(
                "App",
                Action::Allow,
                Direction::Inbound,
                &format!("/bin/{c}app"),
                Profile::All,
                Backend::MacPf,
            );
            assert!(app.validate().is_err(), "app U+{:04X} validated", c as u32);
            assert_eq!(
                sanitize_untrusted(&format!("a{c}b"), 16),
                "ab",
                "sanitize U+{:04X}",
                c as u32
            );
        }
    }

    #[test]
    fn proof58_identity_padded_and_format_chars_refused() {
        // Padded / bidi-disguised identities must not validate or
        // reach a delete/toggle plan under a lookalike name.
        let mut r = web(Backend::Ufw);
        r.name = " Web ".into();
        assert!(r.validate().is_err(), "padded rule name validated");
        let app = Rule::new_app(
            "App",
            Action::Allow,
            Direction::Inbound,
            " /bin/app ",
            Profile::All,
            Backend::MacPf,
        );
        assert!(app.validate().is_err(), "padded app path validated");
        let app = Rule::new_app(
            "App",
            Action::Allow,
            Direction::Inbound,
            "/bin/\u{202e}ppa",
            Profile::All,
            Backend::MacPf,
        );
        assert!(app.validate().is_err(), "bidi app path validated");
        let mut win = web(Backend::WindowsDefender);
        win.name = "Web\u{202e}".into();
        assert!(plan_delete(&win).is_err(), "bidi delete name planned");
        assert!(plan_set_rule_enabled(&win, false).is_err());
        win.name = " Web ".into();
        assert!(plan_delete(&win).is_err(), "padded delete name planned");
        // netsh delete/set by name hits every rule sharing the name:
        // the plan must say so, not imply one exact rule.
        win.name = "Web".into();
        let plan = plan_delete(&win).unwrap();
        assert!(
            plan.warnings()
                .iter()
                .any(|w| w.to_ascii_lowercase().contains("every rule")),
            "{:?}",
            plan.warnings()
        );
        let plan = plan_set_rule_enabled(&win, false).unwrap();
        assert!(
            plan.warnings()
                .iter()
                .any(|w| w.to_ascii_lowercase().contains("every rule")),
            "{:?}",
            plan.warnings()
        );
    }

    #[test]
    fn proof58_agent_mutations_refuse_unavailable_and_ambiguous() {
        let mut w = AgentSession::new(
            "w",
            [
                Permission::Read,
                Permission::CreateRule,
                Permission::DeleteRule,
                Permission::ToggleFirewall,
            ],
        );
        // Backend probe failed: planning against an empty, unread
        // ruleset (no duplicate check possible) is false-ready.
        let mut snap = Snapshot::default();
        snap.status.backend = Backend::Ufw;
        snap.status.available = false;
        assert!(w.request_create(&snap, &web(Backend::Ufw), true).is_err());
        // Duplicate rule ids: delete must not silently pick the first.
        snap.status.available = true;
        let mut a = web(Backend::Ufw);
        a.id = "ufw:1".into();
        a.number = Some(1);
        let mut b = web(Backend::Ufw);
        b.id = "ufw:1".into();
        b.number = Some(2);
        snap.rules = vec![a, b];
        assert!(w.request_delete(&snap, "ufw:1", true).is_err());
        // Rule backend disagreeing with the snapshot backend is
        // inconsistent state, not a licence to delete elsewhere.
        let mut alien = web(Backend::WindowsDefender);
        alien.id = "windows:Web".into();
        snap.rules = vec![alien];
        assert!(w.request_delete(&snap, "windows:Web", true).is_err());
        assert!(w
            .request_set_rule_enabled(&snap, "windows:Web", false, true)
            .is_err());
    }

    #[test]
    fn proof58_netsh_rule_unrepresented_scope_refused() {
        let base = "Rule Name: X\nEnabled: Yes\nDirection: In\nProfiles: Private\nAction: Allow\nLocalIP: Any\nRemoteIP: Any\nRemotePort: Any\nProgram: Any\nInterfaceTypes: Any\nService: Any\nSecurity: NotRequired\nEdge traversal: No\n";
        // A port list collapsed to "any port" widens the rule.
        assert_eq!(
            parse_netsh_rule(&format!(
                "{base}Protocol: TCP\nLocalPort: 80,443\nRemoteIP: Any\n"
            )),
            None
        );
        // A specific LocalIP scope is not represented in the model.
        assert_eq!(
            parse_netsh_rule(&format!(
                "{base}Protocol: TCP\nLocalIP: 10.0.0.5\nLocalPort: 80\n"
            )),
            None
        );
        // Garbage protocol must not become Any.
        assert_eq!(
            parse_netsh_rule(&format!("{base}Protocol: Banana\nLocalPort: 80\n")),
            None
        );
        // An address range is not a CIDR remote.
        assert_eq!(
            parse_netsh_rule(&format!(
                "{base}Protocol: TCP\nLocalPort: 80\nRemoteIP: 10.0.0.1-10.0.0.9\n"
            )),
            None
        );
        // Domain-only is the Home/private profile, not All.
        let r = parse_netsh_rule(
            &format!("{base}Protocol: TCP\nLocalPort: 80\n")
                .replace("Profiles: Private", "Profiles: Domain"),
        )
        .unwrap();
        assert_eq!(r.profile, Profile::Home);
    }

    #[test]
    fn proof58_windows_outbound_port_is_remoteport() {
        // An outbound port rule scopes the destination port; netsh
        // localport would filter the source port instead.
        let mut r = web(Backend::WindowsDefender);
        r.direction = Direction::Outbound;
        r.ports = Some((53, 53));
        r.protocol = Protocol::Udp;
        let plan = plan_create(&r, Backend::WindowsDefender).unwrap();
        assert!(
            plan.args().iter().any(|a| a == "remoteport=53"),
            "{:?}",
            plan.args()
        );
        assert!(!plan.args().iter().any(|a| a.starts_with("localport=")));
        // And parsing an outbound netsh rule reads RemotePort as
        // the scoped port, not "any port".
        let parsed = parse_netsh_rule(
            "Rule Name: DNS\nEnabled: Yes\nDirection: Out\nProfiles: Private\nAction: Allow\nProtocol: UDP\nLocalIP: Any\nLocalPort: Any\nRemotePort: 53\nRemoteIP: Any\nProgram: Any\nInterfaceTypes: Any\nService: Any\nSecurity: NotRequired\nEdge traversal: No\n",
        )
        .unwrap();
        assert_eq!(parsed.ports, Some((53, 53)));
    }
}

#[cfg(test)]
mod proof74_tests {
    use super::*;

    #[test]
    fn proof74_ufw_default_conflict_and_incoherent_rows() {
        // A direction named twice in one Default line with
        // different actions is a conflict, never last-wins widening.
        let snap = parse_ufw_status(
            "Status: active\nDefault: deny (incoming), allow (incoming), deny (outgoing)\n",
        );
        assert_eq!(snap.status.default_inbound, None, "{:?}", snap.status);
        assert!(
            snap.warnings.iter().any(|w| w.contains("Default")),
            "{:?}",
            snap.warnings
        );
        // Invalid numeric targets are not app profiles, an empty
        // To column is not an app rule, and a missing From column
        // is not "Anywhere".
        let snap = parse_ufw_status(
            "Status: active\n[ 1] 99999/tcp ALLOW IN Anywhere\n[ 2] 0/tcp ALLOW IN Anywhere\n[ 3] 022/tcp ALLOW IN Anywhere\n[ 4] ALLOW IN Anywhere\n[ 5] 22/tcp ALLOW IN\n[ 6] 80/tcp ALLOW IN Anywhere\n",
        );
        assert!(
            snap.rules
                .iter()
                .all(|r| r.app.as_deref() != Some("99999/tcp")
                    && r.app.as_deref() != Some("0/tcp")
                    && r.app.as_deref() != Some("022/tcp")
                    && r.app.as_deref() != Some("")),
            "{:?}",
            snap.rules
        );
        assert!(
            !snap.rules.iter().any(|r| r.number == Some(4)),
            "empty-To row listed: {:?}",
            snap.rules
        );
        assert!(
            !snap.rules.iter().any(|r| r.number == Some(5)),
            "missing-From row listed as Anywhere: {:?}",
            snap.rules
        );
        assert!(snap.rules.iter().any(|r| r.number == Some(6)));
        assert!(!snap.warnings.is_empty(), "lossy rows must warn");
    }

    #[test]
    fn proof74_nft_negation_set_remote_and_comment_verdict() {
        // Negated scope represented as its positive opposite (or
        // as anywhere/any-port) is a false verdict: the rule must
        // not be listed as a plain enabled rule, and the ruleset
        // verdict must not read clean.
        let text = "table inet filter {\n chain input {\n  type filter hook input priority 0; policy accept;\n  ip saddr != 10.0.0.0/8 tcp dport 22 drop\n  tcp dport != 443 drop\n }\n}\n";
        let snap = parse_nft_ruleset(text);
        assert!(snap.rules.is_empty(), "{:?}", snap.rules);
        assert_eq!(snap.status.enabled, None, "{:?}", snap.warnings);
        assert!(!snap.warnings.is_empty());
        // A set remote is not its first element.
        let text = "table inet filter {\n chain input {\n  type filter hook input priority 0; policy drop;\n  ip saddr { 10.0.0.0/8, 192.168.0.0/16 } tcp dport 22 accept\n }\n}\n";
        let snap = parse_nft_ruleset(text);
        assert_eq!(snap.rules.len(), 1);
        assert_eq!(snap.rules[0].remote, None, "{:?}", snap.rules[0]);
        assert!(
            snap.warnings.iter().any(|w| w.contains("NOT 'anywhere'")),
            "{:?}",
            snap.warnings
        );
        // An unquoted comment word is not a verdict.
        let text = "table inet filter {\n chain input {\n  type filter hook input priority 0; policy accept;\n  tcp dport 22 comment drop\n }\n}\n";
        let snap = parse_nft_ruleset(text);
        assert!(snap.rules.is_empty(), "{:?}", snap.rules);
        assert_ne!(snap.status.enabled, Some(true));
    }

    #[test]
    fn proof74_iptables_duplicate_negated_and_equals_scope() {
        // Conflicting duplicate scope flags, negation, equals-form
        // ports and numeric protocols must not be represented as
        // the first/positive/any scope with a clean verdict.
        for line in [
            "-A INPUT -p tcp --dport 22 --dport 443 -j DROP",
            "-A INPUT ! -s 10.0.0.0/8 -p tcp --dport 22 -j DROP",
            "-A INPUT -p tcp --dport=22 -j DROP",
            "-A INPUT -p 6 --dport 22 -j DROP",
            "-A INPUT -s 10.0.0.0/8 -d 192.168.0.0/16 -p tcp --dport 22 -j DROP",
        ] {
            let snap = parse_iptables_s(&format!("-P INPUT ACCEPT\n{line}\n"));
            assert_eq!(snap.rules.len(), 1, "{line}: {:?}", snap.rules);
            assert_eq!(
                snap.rules[0].action,
                Action::Log,
                "{line} represented as a terminal rule: {:?}",
                snap.rules[0]
            );
            assert_eq!(snap.status.enabled, None, "{line}: {:?}", snap.warnings);
            assert!(!snap.warnings.is_empty(), "{line}");
        }
        // Identical duplicates stay a real rule.
        let snap =
            parse_iptables_s("-P INPUT ACCEPT\n-A INPUT -p tcp --dport 22 --dport 22 -j DROP\n");
        assert_eq!(snap.rules[0].action, Action::Block);
        assert_eq!(snap.rules[0].ports, Some((22, 22)));
    }

    #[test]
    fn proof74_pf_destination_direction_and_protocol_scope() {
        // Destination scope must warn like source scope; a rule
        // with both/no direction or a garbage protocol is not a
        // plain enabled inbound/Any rule.
        let snap = parse_pf_rules("pass in proto tcp from any to 10.0.0.1 port 22\n");
        assert!(
            snap.warnings.iter().any(|w| w.contains("destination")),
            "{:?}",
            snap.warnings
        );
        for line in [
            "pass in out proto tcp from any to any port 22",
            "pass proto tcp from any to any port 22",
            "pass in proto banana from any to any port 22",
        ] {
            let snap = parse_pf_rules(&format!("{line}\n"));
            assert_eq!(snap.rules.len(), 1, "{line}");
            assert!(!snap.rules[0].enabled, "{line}: {:?}", snap.rules[0]);
            assert!(!snap.warnings.is_empty(), "{line}");
        }
    }

    #[test]
    fn proof74_netsh_rule_identity_action_and_scope_fields() {
        let base = "Rule Name: X\nEnabled: Yes\nDirection: In\nProfiles: Private\nAction: Allow\nProtocol: TCP\nLocalIP: Any\nLocalPort: 80\nRemotePort: Any\nRemoteIP: Any\nProgram: Any\nInterfaceTypes: Any\nService: Any\nSecurity: NotRequired\nEdge traversal: No\n";
        // Control/format identity in name or program.
        assert_eq!(
            parse_netsh_rule(&base.replace("Rule Name: X", "Rule Name: X\u{1b}[31m")),
            None
        );
        assert_eq!(
            parse_netsh_rule(&format!("{base}Program: C:\\\\a\u{202e}exe\n")),
            None
        );
        assert_eq!(parse_netsh_rule(&format!("{base}Program: \n")), None);
        // netsh has no Limit/Log action; ICMP has no ports.
        assert_eq!(
            parse_netsh_rule(&base.replace("Action: Allow", "Action: Limit")),
            None
        );
        assert_eq!(
            parse_netsh_rule(&base.replace("Protocol: TCP", "Protocol: ICMP")),
            None
        );
        // Scope fields the model cannot represent must refuse,
        // never widen to any-interface/any-service.
        for extra in [
            "InterfaceTypes: Wireless\n",
            "Service: W32Time\n",
            "Security: Authenticate\n",
            "Edge traversal: Yes\n",
        ] {
            assert_eq!(
                parse_netsh_rule(&format!("{base}{extra}")),
                None,
                "{extra:?}"
            );
        }
        // Default-valued scope fields stay acceptable.
        assert!(parse_netsh_rule(&format!(
            "{base}InterfaceTypes: Any\nService: Any\nSecurity: NotRequired\nEdge traversal: No\n"
        ))
        .is_some());
    }

    #[test]
    fn proof74_delete_plans_chain_and_disabled_iptables() {
        // An nft handle from a custom chain must not be deleted
        // from the input chain by guessing.
        let mut r = Rule::new_port(
            "custom",
            Action::Block,
            Direction::Inbound,
            Protocol::Tcp,
            (22, 22),
            Profile::All,
            Backend::Nftables,
        );
        r.id = "nft:ufw-before-input:7".into();
        r.handle = Some(7);
        assert!(plan_delete(&r).is_err(), "custom-chain handle guessed");
        r.id = "nft:input:7".into();
        assert!(
            plan_delete(&r).is_err(),
            "chain-only id must not guess inet/filter"
        );
        r.id = "nft:inet/filter/input:7".into();
        assert!(plan_delete(&r).is_ok());
        // A disabled iptables rule is still deletable by spec;
        // the create-plan disabled guard must not block deletion.
        let mut r = Rule::new_port(
            "Web",
            Action::Allow,
            Direction::Inbound,
            Protocol::Tcp,
            (80, 80),
            Profile::All,
            Backend::Iptables,
        );
        r.enabled = false;
        r.name = "INPUT port 80".into();
        r.raw = "-A INPUT -p tcp -m tcp --dport 80 -j ACCEPT".into();
        let plan = plan_delete(&r).unwrap();
        assert_eq!(plan.args().first().map(String::as_str), Some("-D"));
    }

    #[test]
    fn proof74_display_and_sanitize_format_and_shell_chars() {
        let plan = PlannedCommand {
            program: "netsh".into(),
            args: vec!["name=x;id".into(), "a\u{202e}b".into(), "c\u{200b}d".into()],
            summary: "x".into(),
            requires_privilege: true,
            destructive: true,
            warnings: vec![],
            basis: String::new(),
        };
        let d = plan.display();
        assert!(!d.contains('\u{202e}') && !d.contains('\u{200b}'), "{d:?}");
        assert!(
            d.contains("\"name=x;id\""),
            "shell metachars unquoted: {d:?}"
        );
        assert_eq!(
            sanitize_untrusted("a\u{200b}b\u{2060}c\u{00ad}d", 16),
            "abcd"
        );
    }

    #[test]
    fn proof74_restore_audit_anchor_coherence() {
        // dropped must equal anchor_seq, and a genesis anchor
        // must actually be genesis: otherwise a forged chain
        // re-roots at an attacker-chosen prev_hash.
        let mut e = AuditEntry {
            seq: 1,
            unix: 42,
            actor: "a".into(),
            action: "x".into(),
            target: "-".into(),
            outcome: "read".into(),
            detail: "d".into(),
            prev_hash: "forged".into(),
            hash: String::new(),
        };
        e.hash = audit_hash(&e);
        let mut s = AgentSession::read_only("x");
        assert!(s
            .restore_audit(vec![e.clone()], 0, 0, "forged".into())
            .is_err());
        assert!(s.restore_audit(vec![e], 5, 0, "forged".into()).is_err());
        assert!(s.audit_log().is_empty(), "failed restore adopted entries");
    }

    #[test]
    fn proof74_agent_plan_warns_unknown_capture_and_parser_warnings() {
        // A snapshot with no capture time and parser warnings is
        // not a clean basis for a mutation plan: the plan the
        // human confirms must say so.
        let mut snap = demo_snapshot();
        snap.status.detail = "Read from ufw".into();
        for r in &mut snap.rules {
            r.id = r.id.replace("demo:", "ufw:");
        }
        snap.captured_at = 0;
        snap.warnings
            .push("ruleset is partial; list truncated".into());
        let rule = Rule::new_port(
            "NewWeb",
            Action::Allow,
            Direction::Inbound,
            Protocol::Tcp,
            (8080, 8080),
            Profile::All,
            Backend::Ufw,
        );
        let mut w = AgentSession::new("w", [Permission::Read, Permission::CreateRule]);
        let plan = w.request_create(&snap, &rule, true).unwrap();
        assert!(
            plan.warnings()
                .iter()
                .any(|x| x.to_ascii_lowercase().contains("capture")),
            "{:?}",
            plan.warnings()
        );
        assert!(
            plan.warnings().iter().any(|x| x.contains("partial")),
            "{:?}",
            plan.warnings()
        );
    }
}

#[cfg(test)]
mod proof106_tests {
    use super::*;
    #[test]
    fn proof106_canonical_parity_extra_format_set() {
        // Parity with agent-types/agent-host/office canonical set:
        // Egyptian format controls, unassigned specials and plane
        // noncharacters render as nothing/replacement and must not
        // split identity/display judgement.
        for c in [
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
            assert!(is_identity_format_char(c), "{c:?} must be format-spoof");
        }
        assert!(!(has_identity_format_char("a")));
    }
}

#[cfg(test)]
mod proof117_tests {
    use super::*;

    #[test]
    fn proof117_ufw_rule_number_canonical_spelling() {
        // ufw prints `[ 1]` / `[10]`: one optional pad space, then
        // canonical digits. `+1`/`01`/extra padding is garbled
        // evidence and must not mint a delete-by-number identity.
        for (row, want) in [
            ("[ 1] 22/tcp ALLOW IN Anywhere", Some(1)),
            ("[10] 22/tcp ALLOW IN Anywhere", Some(10)),
            ("[+1] 22/tcp ALLOW IN Anywhere", None),
            ("[01] 22/tcp ALLOW IN Anywhere", None),
            ("[1 ] 22/tcp ALLOW IN Anywhere", None),
            ("[  1] 22/tcp ALLOW IN Anywhere", None),
        ] {
            let snap = parse_ufw_status(&format!("Status: active\n{row}\n"));
            assert_eq!(snap.rules.len(), 1, "{row}: {:?}", snap.rules);
            assert_eq!(snap.rules[0].number, want, "{row}");
        }
    }

    #[test]
    fn proof117_nft_handle_canonical_and_not_comment_spoofed() {
        let wrap = |rule: &str| {
            format!(
                "table inet filter {{\n chain input {{\n  type filter hook input priority 0; policy accept;\n  {rule}\n }}\n}}\n"
            )
        };
        for (rule, want) in [
            ("tcp dport 22 accept # handle 7", Some(7)),
            ("tcp dport 22 accept # handle +7", None),
            ("tcp dport 22 accept # handle 07", None),
            // A handle spelled inside the quoted comment is comment
            // text, not `nft -a` evidence: minting it would aim
            // delete-by-handle at an unrelated rule.
            ("tcp dport 22 accept comment \"# handle 99\"", None),
            (
                "tcp dport 22 accept comment \"x # handle 99\" # handle 7",
                Some(7),
            ),
        ] {
            let snap = parse_nft_ruleset(&wrap(rule));
            assert_eq!(snap.rules.len(), 1, "{rule}: {:?}", snap.rules);
            assert_eq!(snap.rules[0].handle, want, "{rule}");
        }
    }
}

#[cfg(test)]
mod proof161_tests {
    use super::*;

    #[test]
    fn proof161_netsh_rule_exact_value_grammar() {
        // netsh emits exact field labels and value tokens
        // (Allow/Block, In/Out, Yes/No, TCP/UDP/ICMPv4/Any,
        // Domain/Private/Public, Any). Case-folding, aliases
        // (accept/all/both), padded list segments and padded
        // port ranges repair foreign text into a Defender rule
        // identity/scope netsh never reported -- Profiles
        // padding/case even widens a Public rule to All.
        let base = "Rule Name: X\nEnabled: Yes\nDirection: In\nAction: Allow\nLocalIP: Any\nRemotePort: Any\nProgram: Any\nInterfaceTypes: Any\nService: Any\nSecurity: NotRequired\nEdge traversal: No\n";
        let good = parse_netsh_rule(&format!(
            "{base}Protocol: TCP\nLocalPort: 80\nProfiles: Domain,Private,Public\nRemoteIP: Any\n"
        ))
        .unwrap();
        assert_eq!(good.profile, Profile::All);
        assert_eq!(good.ports, Some((80, 80)));
        for bad in [
            format!("{base}Protocol: TCP\nLocalPort: 80\nProfiles: Public, Private\n"),
            format!("{base}Protocol: TCP\nLocalPort: 80\nProfiles: public,private\n"),
            format!("{base}Protocol: TCP\nLocalPort: 80\nProfiles: Public,Public\n"),
            format!("{base}Protocol: all\nLocalPort: 80\n"),
            format!("{base}Protocol: both\nLocalPort: 80\n"),
            format!("{base}Protocol: tcp\nLocalPort: 80\n"),
            format!("{base}Protocol: ICMP\nLocalPort: Any\n"),
            format!("{base}Protocol: TCP\nLocalPort: 80 - 90\n"),
            "Rule Name: X\nEnabled: yes\nDirection: In\nAction: Allow\nProtocol: TCP\nLocalPort: 80\n".into(),
            "Rule Name: X\nEnabled: Yes\nDirection: in\nAction: Allow\nProtocol: TCP\nLocalPort: 80\n".into(),
            "Rule Name: X\nEnabled: Yes\nDirection: In\nAction: accept\nProtocol: TCP\nLocalPort: 80\n".into(),
            "Rule Name: X\nEnabled: Yes\nDirection: In\nAction: allow\nProtocol: TCP\nLocalPort: 80\n".into(),
            format!("{base}Protocol: TCP\nLocalPort: 80\nRemoteIP: any\n"),
            format!("{base}Protocol: TCP\nLocalPort: 80\nProgram: any\nInterfaceTypes: Any\nService: Any\nSecurity: NotRequired\nEdge traversal: No\n"),
            format!("{base}Protocol: TCP\nLocalPort: 80\nLocalIP: any\n"),
            // NBSP-padded value / padded label are not netsh lines.
            "Rule Name: X\nEnabled: Yes\nDirection: In\nAction:\u{a0}Allow\nProtocol: TCP\nLocalPort: 80\n".into(),
            "Rule Name: X\nEnabled: Yes\nDirection: In\n Action: Allow\nProtocol: TCP\nLocalPort: 80\n".into(),
            "Rule Name: X\nEnabled: Yes\nDirection: In\naction: Allow\nProtocol: TCP\nLocalPort: 80\n".into(),
        ] {
            assert_eq!(parse_netsh_rule(&bad), None, "{bad:?}");
        }
    }
}

#[cfg(test)]
mod proof177_tests {
    use super::*;

    #[test]
    fn proof177_ufw_exact_grammar() {
        let good = parse_ufw_status(
            "Status: active\nDefault: deny (incoming), allow (outgoing), disabled (routed)\n[ 1] 22/tcp ALLOW IN Anywhere\n[ 2] Anywhere ALLOW OUT 10.0.0.5\n",
        );
        assert_eq!(good.status.enabled, Some(true));
        assert_eq!(good.status.default_inbound, Some(Action::Block));
        assert_eq!(good.rules.len(), 2);
        assert_eq!(good.rules[0].remote, None);
        for bad in [
            "Status:\u{a0}active\n[ 1] 22/tcp ALLOW IN Anywhere\n",
            "Status: Active\n[ 1] 22/tcp ALLOW IN Anywhere\n",
            "\u{a0}Status: active\n[ 1] 22/tcp ALLOW IN Anywhere\n",
            "Status: active\r\n[ 1] 22/tcp ALLOW IN Anywhere\r\n",
        ] {
            let snap = parse_ufw_status(bad);
            assert_ne!(snap.status.enabled, Some(true), "{bad:?}");
            assert!(snap.rules.iter().all(|r| !r.enabled), "{bad:?}");
        }
        for row in [
            "[ 1] 22/tcp allow IN Anywhere",
            "[ 1] 22/tcp ALLOW in Anywhere",
            "[ 1] 22/tcp ALLOW IN anywhere",
            "[ 1] 22/tcp\tALLOW IN Anywhere",
            "[ 1] 22/tcp\u{a0}ALLOW IN Anywhere",
            "[ 1] 22/tcp ALLOW IN Anywhere (v6)",
            "[ 1] 22/tcp (v6) ALLOW IN Anywhere",
        ] {
            let snap = parse_ufw_status(&format!("Status: active\n{row}\n"));
            assert!(snap.rules.is_empty(), "{row:?} -> {:?}", snap.rules);
        }
        let bad_default =
            parse_ufw_status("Status: active\nDefault: Deny (incoming), Allow (outgoing)\n");
        assert_eq!(bad_default.status.default_inbound, None);
        assert_eq!(bad_default.status.default_outbound, None);
    }
}

#[cfg(test)]
mod resume1_hardening_tests {
    use super::*;

    #[test]
    fn nft_delete_uses_exact_family_table_chain_and_refuses_duplicates() {
        let snap = parse_nft_ruleset(
            "table ip6 mytable {\n chain input {\n  type filter hook input priority 0; policy drop;\n  tcp dport 22 accept comment \"ssh\" # handle 7\n  tcp dport 22 accept comment \"ssh2\" # handle 7\n }\n}\n",
        );
        assert_eq!(snap.rules.len(), 2, "{:?}", snap.warnings);
        // Every duplicate-handle copy is ambiguous, incl. first.
        assert_eq!(snap.rules[0].id, "nft:ip6/mytable/input:7#1");
        assert!(plan_delete(&snap.rules[0]).is_err());
        assert!(plan_delete(&snap.rules[1]).is_err());
        // Tampered identity (handle/id disagreement) refused.
        let mut r = snap.rules[0].clone();
        r.handle = Some(8);
        assert!(plan_delete(&r).is_err());
        let mut r = snap.rules[0].clone();
        r.id = "nft:ip6/-evil/input:7".into();
        assert!(plan_delete(&r).is_err());
    }

    #[test]
    fn ufw_delete_refuses_duplicate_or_mismatched_identity() {
        let snap = parse_ufw_status(
            "Status: active\n[ 1] 22/tcp ALLOW IN Anywhere\n[ 1] 80/tcp ALLOW IN Anywhere\n",
        );
        assert_eq!(snap.rules.len(), 2);
        // Both duplicate-number copies refuse delete-by-number.
        assert!(plan_delete(&snap.rules[0]).is_err());
        assert!(plan_delete(&snap.rules[1]).is_err());
        let mut r = snap.rules[0].clone();
        r.number = Some(2);
        assert!(plan_delete(&r).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn bounded_cmd_pipe_holding_grandchild_does_not_hang() {
        // Child exits immediately; background grandchild holds
        // stdout open. The caller must return (partial capture),
        // not join the drain thread forever.
        let start = std::time::Instant::now();
        let out = run_bounded_cmd(
            "sh",
            &["-c", "sleep 10 & echo hi"],
            std::time::Duration::from_secs(5),
            4096,
        )
        .unwrap();
        assert!(start.elapsed() < std::time::Duration::from_secs(8));
        assert!(out.truncated, "held pipe must read as partial capture");
    }

    #[test]
    fn restore_audit_rejects_genesis_anchor_and_overcap_fields() {
        let mut s = AgentSession::read_only("t");
        assert!(s.restore_audit(vec![], 5, 5, "genesis".into()).is_err());
        let mut e = AuditEntry {
            seq: 1,
            unix: 1,
            actor: "x".repeat(AUDIT_FIELD_CAP + 1),
            action: "a".into(),
            target: "-".into(),
            outcome: "read".into(),
            detail: "d".into(),
            prev_hash: "genesis".into(),
            hash: String::new(),
        };
        e.hash = audit_hash(&e);
        assert!(s.restore_audit(vec![e], 0, 0, "genesis".into()).is_err());
    }

    #[test]
    fn parser_mutations_never_panic() {
        // Deterministic truncation/mutation sweep over every
        // text parser: hostile backend/import text must produce
        // a verdict or a refusal, never a panic.
        let seeds: Vec<String> = vec![
            "Status: active\nDefault: deny (incoming), allow (outgoing)\n[ 1] 22/tcp ALLOW IN Anywhere\n[ 2] 8000:8010/udp DENY OUT 10.0.0.0/8\n".into(),
            "table inet filter {\n chain input {\n  type filter hook input priority 0; policy drop;\n  ip saddr 10.0.0.0/8 tcp dport { 80, 443 } accept comment \"web {x}\" # handle 3\n }\n}\n".into(),
            "-P INPUT DROP\n-A INPUT -s 10.0.0.0/8 -p tcp -m tcp --dport 22 -j ACCEPT -m comment --comment \"ssh -j DROP\"\n".into(),
            "pass in on en0 proto tcp from any to any port 22\nblock drop in all\n".into(),
            "Rule Name: X\nEnabled: Yes\nDirection: In\nAction: Allow\nProtocol: TCP\nLocalPort: 80\nRemoteIP: 10.0.0.0/8\n".into(),
            "{\"id\":\"i\",\"name\":\"x\",\"enabled\":true,\"action\":\"Allow\",\"direction\":\"Inbound\",\"protocol\":\"TCP\",\"ports\":[80,80],\"app\":null,\"remote\":null,\"profile\":\"All profiles\",\"backend\":\"ufw\"}".into(),
            "[UFW BLOCK] IN=eth0 OUT= SRC=1.2.3.4 DST=5.6.7.8 PROTO=TCP SPT=1 DPT=22\n".into(),
            "1\t42\ta\tfirewall.status\t-\tread\td\tgenesis\tabc".into(),
        ];
        let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for seed in &seeds {
            for cut in 0..=seed.len() {
                if !seed.is_char_boundary(cut) {
                    continue;
                }
                let text = &seed[..cut];
                let _ = parse_ufw_status(text);
                let _ = parse_nft_ruleset(text);
                let _ = parse_iptables_s(text);
                let _ = parse_pf_rules(text);
                let _ = parse_netsh_rule(text);
                let _ = analysis::rule_from_json(text);
                let _ = bundle::parse_log(text);
                let _ = bundle::audit_from_text(text);
            }
            for _ in 0..400 {
                let mut bytes = seed.clone().into_bytes();
                for _ in 0..4 {
                    let i = (next() as usize) % bytes.len().max(1);
                    if i < bytes.len() {
                        bytes[i] = (next() % 128) as u8;
                    }
                }
                let text = String::from_utf8_lossy(&bytes);
                let _ = parse_ufw_status(&text);
                let _ = parse_nft_ruleset(&text);
                let _ = parse_iptables_s(&text);
                let _ = parse_pf_rules(&text);
                let _ = parse_netsh_rule(&text);
                let _ = analysis::rule_from_json(&text);
                let _ = bundle::parse_log(&text);
                let _ = bundle::audit_from_text(&text);
                let _ = analysis::parse_port_list(&text);
                let _ = analysis::parse_network(&text);
            }
        }
    }
}

#[cfg(test)]
mod firewall2_toctou_tests {
    use super::*;

    #[test]
    fn netsh_path_rejects_hostile_system_root() {
        // A non-C drive from env is never trusted (on Windows
        // the OS system directory is used instead).
        assert_eq!(
            netsh_path(Some(r"D:\Windows")),
            r"C:\Windows\System32\netsh.exe"
        );
        for evil in [
            r"C:\evil",
            r"C:\Windows\..\evil",
            r"\\share\Windows",
            "",
            // 10 bytes, but a multibyte char straddles the
            // old r[1..3] slice boundary: must not panic.
            "C\u{20ac}window",
        ] {
            assert_eq!(
                netsh_path(Some(evil)),
                r"C:\Windows\System32\netsh.exe",
                "{evil}"
            );
        }
        assert_eq!(netsh_path(None), r"C:\Windows\System32\netsh.exe");
    }

    #[cfg(unix)]
    #[test]
    fn which_refuses_writable_or_escaping_tools_and_render_refuses_hardlink() {
        use std::os::unix::fs::PermissionsExt;
        let base = std::env::temp_dir().join(format!("crabby-fw2-which-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("bin")).unwrap();
        std::fs::create_dir_all(base.join("outside")).unwrap();
        for d in [&base, &base.join("bin"), &base.join("outside")] {
            std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let outside = base.join("outside/nft");
        std::fs::write(&outside, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&outside, std::fs::Permissions::from_mode(0o755)).unwrap();
        // Symlink escaping the trusted directory: not a system tool.
        std::os::unix::fs::symlink(&outside, base.join("bin/nft")).unwrap();
        assert_eq!(which_in("nft", &[base.join("bin")]), None);
        // Symlink staying inside resolves to the canonical target
        // that was validated, not the link name.
        let real = base.join("bin/nft-real");
        std::fs::write(&real, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::remove_file(base.join("bin/nft")).unwrap();
        std::os::unix::fs::symlink(&real, base.join("bin/nft")).unwrap();
        assert_eq!(
            which_in("nft", &[base.join("bin")]),
            Some(std::fs::canonicalize(&real).unwrap())
        );
        // Group/world-writable tool or directory: swap-able, refused.
        std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert_eq!(which_in("nft", &[base.join("bin")]), None);
        std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(base.join("bin"), std::fs::Permissions::from_mode(0o777)).unwrap();
        assert_eq!(which_in("nft", &[base.join("bin")]), None);
        std::fs::set_permissions(base.join("bin"), std::fs::Permissions::from_mode(0o755)).unwrap();
        // Hardlinked render destination: writing would truncate
        // the shared inode under its other name.
        let victim = base.join("victim.png");
        std::fs::write(&victim, b"keep").unwrap();
        let hard = base.join("hard.png");
        std::fs::hard_link(&victim, &hard).unwrap();
        assert!(write_render_png(hard.to_str().unwrap(), b"evil").is_err());
        assert_eq!(std::fs::read(&victim).unwrap(), b"keep");
        let _ = std::fs::remove_dir_all(&base);
    }
}

#[cfg(test)]
mod audit_fix_tests {
    use super::*;

    fn ipt_rule(line: &str) -> Rule {
        let snap = parse_iptables_s(&format!("-P INPUT DROP\n-P OUTPUT ACCEPT\n{line}\n"));
        assert_eq!(snap.rules.len(), 1, "{line}: {:?}", snap.warnings);
        snap.rules.into_iter().next().unwrap()
    }

    #[test]
    fn iptables_delete_only_exactly_representable_specs() {
        // Exact specs delete by the raw spec itself: no comment
        // is invented for a rule that has none, and a real
        // comment is preserved bare (unquoted) in argv.
        let plan = plan_delete(&ipt_rule("-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT")).unwrap();
        assert_eq!(
            plan.args(),
            ["-D", "INPUT", "-p", "tcp", "-m", "tcp", "--dport", "22", "-j", "ACCEPT"]
        );
        let plan = plan_delete(&ipt_rule(
            "-A INPUT -s 10.0.0.0/8 -p tcp --dport 5432 -j DROP -m comment --comment \"db\"",
        ))
        .unwrap();
        assert_eq!(
            plan.args(),
            [
                "-D",
                "INPUT",
                "-s",
                "10.0.0.0/8",
                "-p",
                "tcp",
                "--dport",
                "5432",
                "-j",
                "DROP",
                "-m",
                "comment",
                "--comment",
                "db"
            ]
        );
        // Unmodelled scope must refuse for manual review, never
        // rebuild a spec from the lossy model.
        for line in [
            "-A DOCKER -p tcp --dport 80 -j ACCEPT",      // custom chain
            "-A INPUT -p tcp --sport 53 -j ACCEPT",       // source port as rule port
            "-A INPUT -i lo -p tcp --dport 80 -j ACCEPT", // interface match
            "-A INPUT -d 10.0.0.0/8 -p tcp --dport 80 -j ACCEPT", // -d inbound
            "-A OUTPUT -s 10.0.0.0/8 -p tcp --dport 80 -j ACCEPT", // -s outbound
            "-A INPUT -p tcp --dport 80 -m conntrack --ctstate NEW -j ACCEPT",
            "-A INPUT -p tcp --dport 80 -j REJECT", // Block, but not DROP
            "-A FORWARD -p tcp --dport 80 -j ACCEPT",
        ] {
            let err = plan_delete(&ipt_rule(line)).unwrap_err();
            assert!(err.contains("manual review"), "{line}: {err}");
        }
        // Empty raw: nothing exact to delete by.
        let mut r = ipt_rule("-A INPUT -p tcp --dport 80 -j ACCEPT");
        r.raw = String::new();
        assert!(plan_delete(&r).unwrap_err().contains("manual review"));
    }

    #[test]
    fn netsh_reserved_all_and_any_refused() {
        for name in ["all", "ALL", "All", "aLl"] {
            let mut win = Rule::new_port(
                name,
                Action::Allow,
                Direction::Inbound,
                Protocol::Tcp,
                (80, 80),
                Profile::All,
                Backend::WindowsDefender,
            );
            win.name = name.into();
            assert!(plan_delete(&win).is_err(), "delete name={name} planned");
            assert!(
                plan_set_rule_enabled(&win, false).is_err(),
                "set name={name} planned"
            );
            assert!(plan_set_rule_enabled(&win, true).is_err());
        }
        for app in ["Any", "any", "aNy"] {
            let rule = Rule::new_app(
                "App",
                Action::Allow,
                Direction::Inbound,
                app,
                Profile::All,
                Backend::WindowsDefender,
            );
            assert!(rule.validate().is_err(), "app {app} validated");
            assert!(
                plan_create(&rule, Backend::WindowsDefender).is_err(),
                "app {app} planned"
            );
        }
    }

    #[test]
    fn macpf_set_rule_enabled_refuses_action_rewrite() {
        // Enabling a Block app rule must not plan --unblockapp
        // (that flips it to Allow); disabling an Allow rule must
        // not plan --blockapp. There is no in-place toggle.
        for (action, enabled) in [(Action::Block, true), (Action::Allow, false)] {
            let rule = Rule::new_app(
                "App",
                action,
                Direction::Inbound,
                "/Applications/App.app",
                Profile::All,
                Backend::MacPf,
            );
            let err = plan_set_rule_enabled(&rule, enabled).unwrap_err();
            assert!(err.contains("no in-place"), "{err}");
            assert!(err.contains("changes the action"), "{err}");
        }
    }

    #[test]
    fn set_enabled_on_is_destructive_with_lockout_warning_and_snapshot_warnings() {
        let plan = plan_set_enabled(Backend::Ufw, true).unwrap();
        assert!(plan.destructive());
        assert!(
            plan.warnings()
                .iter()
                .any(|w| w.contains("lock yourself out")),
            "{:?}",
            plan.warnings()
        );
        let mut snap = demo_snapshot();
        snap.status.detail = "Read from ufw".into();
        snap.status.enabled = Some(false);
        for r in &mut snap.rules {
            r.id = r.id.replace("demo:", "ufw:");
        }
        snap.captured_at = now_unix_secs();
        snap.warnings = vec!["ruleset is partial".into()];
        let mut w = AgentSession::new("w", [Permission::Read, Permission::ToggleFirewall]);
        let plan = w.request_set_enabled(&snap, true, true).unwrap();
        assert!(
            plan.warnings()
                .iter()
                .any(|w| w.contains("snapshot warning: ruleset is partial")),
            "{:?}",
            plan.warnings()
        );
    }

    #[test]
    fn plan_create_iptables_ipv6_and_windows_home_domain_warning() {
        let mut rule = Rule::new_port(
            "Web",
            Action::Allow,
            Direction::Inbound,
            Protocol::Tcp,
            (80, 80),
            Profile::All,
            Backend::Iptables,
        );
        rule.remote = Some("2001:db8::/32".into());
        assert!(plan_create(&rule, Backend::Iptables)
            .unwrap_err()
            .contains("IPv4-only"));
        rule.remote = Some("10.0.0.0/8".into());
        assert!(plan_create(&rule, Backend::Iptables).is_ok());

        let home = Rule::new_port(
            "Web",
            Action::Allow,
            Direction::Inbound,
            Protocol::Tcp,
            (80, 80),
            Profile::Home,
            Backend::WindowsDefender,
        );
        let plan = plan_create(&home, Backend::WindowsDefender).unwrap();
        assert!(plan.args().iter().any(|a| a == "profile=private"));
        assert!(
            plan.warnings()
                .iter()
                .any(|w| w.contains("Domain profile is excluded")),
            "{:?}",
            plan.warnings()
        );
    }

    #[cfg(unix)]
    #[test]
    fn render_symlinked_grandparent_missing_intermediate_and_mode_0600() {
        use std::os::unix::fs::PermissionsExt;
        let base =
            std::env::temp_dir().join(format!("crabby-fw-audit-render-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("real")).unwrap();
        {
            use std::os::unix::fs::PermissionsExt as _;
            for d in [&base, &base.join("real")] {
                std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o755)).unwrap();
            }
        }
        std::os::unix::fs::symlink(base.join("real"), base.join("link")).unwrap();
        // The intermediate dir does not exist; the walk must
        // continue up to the symlinked grandparent and refuse.
        assert!(check_render_destination(&base.join("link/missing/new.png")).is_err());
        let dest = base.join("real/new.png");
        write_render_png(dest.to_str().unwrap(), b"png").unwrap();
        let mode = std::fs::metadata(&dest).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "render PNG mode {mode:o}");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn caps_nft_chains_snapshot_warnings_png_pixels() {
        let mut text = String::from("table inet filter {\n");
        for i in 0..=MAX_PARSE_CHAINS {
            text.push_str(&format!("chain c{i} {{\n}}\n"));
        }
        text.push_str("}\n");
        let snap = parse_nft_ruleset(&text);
        assert_eq!(
            snap.status.enabled, None,
            "chain-capped verdict must be unknown"
        );
        assert!(
            snap.warnings
                .iter()
                .any(|w| w.contains("chain list exceeds")),
            "{:?}",
            snap.warnings
        );

        let mut snap = demo_snapshot();
        snap.status.detail = "Read from ufw".into();
        snap.status.enabled = Some(false);
        for r in &mut snap.rules {
            r.id = r.id.replace("demo:", "ufw:");
        }
        snap.captured_at = now_unix_secs();
        snap.warnings = (0..100).map(|i| format!("warning {i}")).collect();
        let mut w = AgentSession::new("w", [Permission::Read, Permission::ToggleFirewall]);
        let plan = w.request_set_enabled(&snap, true, true).unwrap();
        assert!(
            plan.warnings()
                .iter()
                .any(|w| w.contains("further snapshot warnings suppressed")),
            "{:?}",
            plan.warnings()
        );
        assert!(!plan.warnings().iter().any(|w| w.contains("warning 99")));
        assert!(plan.warnings().len() <= MAX_PARSE_WARNINGS + 2);

        assert!(
            encode_png_argb(&[0], 2, 1).is_empty(),
            "short buffer padded"
        );
        assert!(
            encode_png_argb(&[0, 0, 0], 2, 1).is_empty(),
            "long buffer cropped"
        );
        assert!(!encode_png_argb(&[0, 0], 2, 1).is_empty());
    }

    #[test]
    fn json_escape_del_bidi_format_and_line_separators() {
        let escaped = json_escape("a\u{7f}\u{202e}\u{2028}\u{2029}\u{200b}\u{e0001}b");
        assert_eq!(
            escaped,
            "a\\u007f\\u202e\\u2028\\u2029\\u200b\\udb40\\udc01b"
        );
        assert!(!escaped.chars().any(|c| c == '\u{7f}' || c == '\u{202e}'));
    }

    fn audit_entry(seq: u64, prev_hash: &str) -> AuditEntry {
        let mut e = AuditEntry {
            seq,
            unix: 1,
            actor: "a".into(),
            action: "firewall.status".into(),
            target: "-".into(),
            outcome: "read".into(),
            detail: "d".into(),
            prev_hash: prev_hash.into(),
            hash: String::new(),
        };
        e.hash = audit_hash(&e);
        e
    }

    #[test]
    fn restore_audit_forged_empty_unsanitized_vocab_and_hex() {
        let mut s = AgentSession::read_only("t");
        // Empty retained log + dropped + forged (even hex) anchor.
        assert!(s.restore_audit(vec![], 5, 5, "a".repeat(64)).is_err());
        // Over-cap restore rejected before hashing.
        let many = vec![audit_entry(1, "genesis"); AUDIT_CAP + 1];
        assert!(s
            .restore_audit(many, 0, 0, "genesis".into())
            .unwrap_err()
            .contains("retention cap"));
        // Unsanitized field with a recomputed hash.
        let mut e = audit_entry(1, "genesis");
        e.detail = "a\u{202e}b".into();
        e.hash = audit_hash(&e);
        assert!(s.restore_audit(vec![e], 0, 0, "genesis".into()).is_err());
        // Unknown outcome vocabulary with a recomputed hash.
        let mut e = audit_entry(1, "genesis");
        e.outcome = "ok".into();
        e.hash = audit_hash(&e);
        assert!(s.restore_audit(vec![e], 0, 0, "genesis".into()).is_err());
        // Non-hex anchor / hash fields.
        let e = audit_entry(2, "forged");
        assert!(s.restore_audit(vec![e], 1, 1, "forged".into()).is_err());
        let mut e = audit_entry(1, "genesis");
        e.hash = "xyz".into();
        assert!(s
            .restore_audit(vec![e], 0, 0, "genesis".into())
            .unwrap_err()
            .contains("bad hash"));
        assert!(s.audit_log().is_empty(), "failed restore adopted entries");
        // A well-formed entry still restores.
        s.restore_audit(vec![audit_entry(1, "genesis")], 0, 0, "genesis".into())
            .unwrap();
    }

    #[test]
    fn audit_seq_exhausted_refuses_mutation_planning() {
        let snap = demo_snapshot();
        let rule = Rule::new_port(
            "Web",
            Action::Allow,
            Direction::Inbound,
            Protocol::Tcp,
            (80, 80),
            Profile::All,
            Backend::Ufw,
        );
        let mut w = AgentSession::new("w", [Permission::Read, Permission::CreateRule]);
        w.seq = u64::MAX;
        let err = w.request_create(&snap, &rule, true).unwrap_err();
        assert!(err.contains("sequence exhausted"), "{err}");
        assert!(w.audit_log().is_empty());
    }
}

#[cfg(test)]
mod firewall4_lib_tests {
    use super::*;

    #[test]
    fn truncated_netsh_record_refused() {
        assert_eq!(
            parse_netsh_rule("Rule Name: X\nAction: Allow\nDirection: In\n"),
            None
        );
        assert_eq!(
            parse_netsh_rule(
                "Rule Name: X\nEnabled: Yes\nDirection: In\nProfiles: Public\nAction: Allow\nProtocol: TCP\nLocalIP: Any\nLocalPort: 80\nRemotePort: Any\nRemoteIP: Any\nProgram: any\nInterfaceTypes: Any\nService: Any\nSecurity: NotRequired\nEdge traversal: No\n"
            )
            .map(|r| r.app),
            Some(None)
        );
    }

    #[test]
    fn duplicate_ids_get_ambiguous_and_snapshot_get_refuses() {
        let snap = parse_ufw_status(
            "Status: active\n[ 1] 22/tcp ALLOW IN Anywhere\n[ 1] 80/tcp ALLOW IN Anywhere\n",
        );
        assert!(snap.get("ufw:1").is_none());
        assert!(plan_delete(&snap.rules[0]).is_err());
        assert!(plan_delete(&snap.rules[1]).is_err());
    }

    #[test]
    fn agent_mutation_requires_read_and_actor_sealed() {
        let mut snap = demo_snapshot();
        snap.captured_at = now_unix_secs();
        let mut w = AgentSession::new("w", [Permission::DeleteRule]);
        assert_eq!(w.actor(), "w");
        let id = snap.rules[0].id.clone();
        assert!(w.request_delete(&snap, &id, true).is_err());
    }

    #[test]
    fn audit_restore_no_rollback() {
        let mut w = AgentSession::read_only("w");
        w.record_external("x", "-", "executed", "d");
        assert!(w.restore_audit(vec![], 0, 0, "genesis".into()).is_err());
        assert_eq!(w.audit_log().len(), 1);
    }

    #[test]
    fn relative_app_and_forward_remote_refused() {
        let app = Rule::new_app(
            "E",
            Action::Block,
            Direction::Inbound,
            "relative/app.exe",
            Profile::All,
            Backend::WindowsDefender,
        );
        assert!(plan_create(&app, Backend::WindowsDefender).is_err());
        let mut fwd = Rule::new_port(
            "F",
            Action::Allow,
            Direction::Forward,
            Protocol::Tcp,
            (80, 80),
            Profile::All,
            Backend::Nftables,
        );
        fwd.remote = Some("10.0.0.0/8".into());
        assert!(plan_create(&fwd, Backend::Nftables).is_err());
    }

    #[test]
    fn oversized_cli_value_and_theme_refused() {
        let huge = "x".repeat(9000);
        assert!(parse_args(["--theme".to_string(), huge].into_iter()).is_err());
        assert_eq!(parse_theme(&"light".repeat(100)), None);
    }
}

#[cfg(test)]
mod firewall5_tests {
    use super::*;

    #[test]
    fn nft_interface_verdict_words_and_both_side_scope() {
        let snap = parse_nft_ruleset(
            "table inet filter {\n chain input {\n  type filter hook input priority 0; policy drop;\n  iifname dropbox tcp dport 22 accept\n  ip saddr 10.0.0.0/8 ip daddr 192.168.1.5 tcp sport 1234 dport 22 drop\n }\n}\n",
        );
        assert_eq!(snap.rules[0].action, Action::Allow);
        assert!(
            snap.warnings.iter().any(|w| w.contains("both")),
            "{:?}",
            snap.warnings
        );
    }

    #[test]
    fn iptables_unrecognized_jump_and_invalid_port_partial() {
        let snap = parse_iptables_s(
            "-P INPUT DROP\n-P OUTPUT ACCEPT\n-I INPUT -j ACCEPT\ngarbage line\n-A INPUT -j MYCHAIN\n-A INPUT -p tcp --dport notaport -j ACCEPT\n",
        );
        assert!(!snap.warnings.is_empty(), "{:?}", snap.warnings);
        assert!(
            snap.rules
                .iter()
                .all(|r| r.action != Action::Allow || !r.enabled),
            "{:?}",
            snap.rules
        );
    }

    #[test]
    fn pf_widened_scope_disabled() {
        let snap = parse_pf_rules(
            "pass in proto tcp from 10.0.0.0/8 to any port 22\npass in on en0 proto tcp from any to any port 80\npass in proto tcp from any to any port notaport\n",
        );
        assert_eq!(snap.rules.len(), 3);
        assert!(snap.rules.iter().all(|r| !r.enabled), "{:?}", snap.rules);
    }

    #[test]
    fn netsh_missing_port_and_mixed_profile_refused() {
        let base = "Rule Name:                            X\nEnabled:                              Yes\nDirection:                            In\nProfiles:                             Private\nAction:                               Allow\nProtocol:                             TCP\nLocalIP:                              Any\nLocalPort:                            8080\nProgram:                              Any\nRemoteIP:                             Any\nInterfaceTypes: Any\nService: Any\nSecurity: NotRequired\nEdge traversal: No\n";
        assert!(parse_netsh_rule(base).is_none(), "missing RemotePort");
        let mixed = format!("{base}RemotePort:                           Any\n")
            .replace("Private", "Domain,Public");
        assert!(parse_netsh_rule(&mixed).is_none());
        let mixed2 = mixed.replace("Domain,Public", "Private,Public");
        assert!(parse_netsh_rule(&mixed2).is_none());
    }

    #[test]
    fn display_escapes_shell_substitution() {
        let rule = Rule::new_app(
            "Evil",
            Action::Allow,
            Direction::Inbound,
            "/tmp/$(id)/evil",
            Profile::Home,
            Backend::MacPf,
        );
        if let Ok(plan) = plan_create(&rule, Backend::MacPf) {
            let d = plan.display();
            assert!(d.contains("\\$(id)"), "{d}");
        }
    }

    #[test]
    fn app_path_backend_grammar_refusals() {
        for (path, backend) in [
            ("//server/share/evil.exe", Backend::WindowsDefender),
            ("C:\\evil.exe", Backend::MacPf),
            ("/usr/bin/evil", Backend::WindowsDefender),
            ("/usr/../bin/evil", Backend::MacPf),
        ] {
            let rule = Rule::new_app(
                "X",
                Action::Allow,
                Direction::Inbound,
                path,
                Profile::Home,
                backend,
            );
            assert!(
                plan_create(&rule, backend).is_err(),
                "{path} {backend:?} must refuse"
            );
        }
    }

    #[test]
    fn audit_foreign_restore_and_demo_mutation_refused() {
        let mut a = AgentSession::new("a", [Permission::Read, Permission::CreateRule]);
        a.record_external("x", "t", "executed", "d");
        let mut b = AgentSession::new("b", [Permission::Read, Permission::CreateRule]);
        b.record_external("y", "t", "executed", "d");
        let entries = b.audit_log().to_vec();
        assert!(a.restore_audit(entries, 0, 0, "genesis".into()).is_err());
        // Demo snapshot is not a mutation basis.
        let demo = demo_snapshot();
        let rule = Rule::new_port(
            "Web",
            Action::Allow,
            Direction::Inbound,
            Protocol::Tcp,
            (8080, 8080),
            Profile::Home,
            demo.status.backend,
        );
        let mut s = AgentSession::new(
            "a",
            [
                Permission::Read,
                Permission::CreateRule,
                Permission::DeleteRule,
            ],
        );
        assert!(s.request_create(&demo, &rule, true).is_err());
    }

    #[test]
    fn reversed_ports_and_bounded_cap_no_panic() {
        let mut r = Rule::new_port(
            "X",
            Action::Allow,
            Direction::Inbound,
            Protocol::Tcp,
            (9000, 8000),
            Profile::Home,
            Backend::Ufw,
        );
        let _ = r.warnings();
        r.ports = Some((1, 65535));
        let _ = r.warnings();
    }

    #[test]
    fn winmac_lockdown_mixed_and_pfctl_tail() {
        assert_eq!(parse_pfctl_info("Status: Enabled Disabled"), None);
        assert_eq!(parse_pfctl_info("Status: Enabled evil"), None);
        assert_eq!(
            parse_pfctl_info("Status: Enabled for 3 days 04:12:33"),
            Some(true)
        );
        let profiles = "Domain Profile Settings:\nState ON\nFirewall Policy BlockInboundAlways,AllowOutbound\nPrivate Profile Settings:\nState ON\nFirewall Policy BlockInbound,AllowOutbound\nPublic Profile Settings:\nState OFF\nFirewall Policy BlockInbound,AllowOutbound\n";
        let rules = "Rule Name:                            Web\nEnabled:                              Yes\nDirection:                            In\nProfiles:                             Private\nAction:                               Allow\nProtocol:                             TCP\nLocalIP:                              Any\nLocalPort:                            8080\nRemotePort:                           Any\nProgram:                              Any\nRemoteIP:                             Any\nInterfaceTypes: Any\nService: Any\nSecurity: NotRequired\nEdge traversal: No\n";
        let snap = snapshot_from_netsh(profiles, Some(rules));
        assert_eq!(snap.status.enabled, None);
        assert_eq!(snap.status.default_inbound, None);
        assert!(
            snap.rules.iter().all(|r| !r.enabled),
            "lockdown disables inbound Allow: {:?}",
            snap.rules
        );
        assert!(snap
            .warnings
            .iter()
            .any(|w| w.contains("BlockInboundAlways")));
    }

    #[test]
    fn socketfilterfw_canonical_duplicates_and_mac_block_all() {
        let apps = "ALF: total number of apps = 2\n1 :  /Applications//A.app\n     ( Allow incoming connections )\n2 :  /applications/a.app\n     ( Block incoming connections )\n";
        assert!(parse_socketfilterfw_apps(apps).is_empty());
        let snap = snapshot_from_macos(
            Some("Firewall is enabled. (State = 2)"),
            Some("ALF: total number of apps = 1\n1 :  /Applications/A.app\n     ( Allow incoming connections )\n"),
            None,
            Some("Status: Enabled"),
            vec![],
        );
        assert!(snap.rules.iter().all(|r| !r.enabled));
        // Garbage containing the substring is not block-all.
        let snap2 = snapshot_from_macos(Some("junk (State = 2) junk"), None, None, None, vec![]);
        assert!(!snap2.warnings.iter().any(|w| w.contains("block-all")));
    }

    #[test]
    fn bundle_log_comment_fields_and_health_demo_partial() {
        let ev = bundle::parse_log(
            "[UFW BLOCK] IN=eth0 OUT= SRC=1.2.3.4 DST=5.6.7.8 DPT=22 note SRC=9.9.9.9 IN=evil\n",
        );
        assert_eq!(ev.len(), 1);
        assert_eq!(ev[0].src.as_deref(), Some("1.2.3.4"));
        let demo = demo_snapshot();
        let h = bundle::health_json(&demo);
        assert!(h.contains("\"demo\":true"), "{h}");
        assert!(h.contains("\"partial\":"), "{h}");
    }
}

#[cfg(test)]
mod firewall6_tests {
    use super::*;

    #[test]
    fn unmodelled_scope_does_not_widen() {
        // iptables loopback/owner drops are not anywhere Blocks.
        let snap = parse_iptables_s(
            "-P INPUT ACCEPT\n-P OUTPUT ACCEPT\n-P FORWARD ACCEPT\n-A INPUT -i lo -j DROP\n",
        );
        assert_ne!(snap.status.enabled, Some(true));
        assert!(snap
            .rules
            .iter()
            .all(|r| r.action != Action::Block || !r.enabled));
        let snap = parse_iptables_s(
            "-P INPUT ACCEPT\n-P OUTPUT ACCEPT\n-P FORWARD ACCEPT\n-A INPUT -m owner --uid-owner 0 -j DROP\n",
        );
        assert_ne!(snap.status.enabled, Some(true));
        // nft interface-scoped drop does not count as coverage.
        let snap = parse_nft_ruleset(
            "table inet filter {\n chain input {\n  type filter hook input priority 0; policy accept;\n  iifname \"lo\" drop\n }\n}\n",
        );
        assert_ne!(snap.status.enabled, Some(true));
        assert!(snap.rules.iter().all(|r| !r.enabled));
        // Compact one-line nft is partial, never off.
        let snap = parse_nft_ruleset(
            "table inet filter { chain input { type filter hook input priority 0; policy drop; } }\n",
        );
        assert_ne!(snap.status.enabled, Some(false));
        // pf user-scoped pass is not an anywhere Allow; anchor
        // lines warn partial.
        let snap = parse_pf_rules(
            "pass in proto tcp from any to any port 22 user root\nanchor \"com.apple/*\"\n",
        );
        assert!(snap.rules.iter().all(|r| !r.enabled));
        assert!(!snap.warnings.is_empty());
    }

    #[test]
    fn audit_restore_retained_invariant() {
        // Only seq 10 retained with dropped=9 (tip <= cap)
        // erases seq 1-9: refused.
        let mut s = AgentSession::read_only("a");
        for _ in 0..10 {
            s.record_external("x", "t", "read", "d");
        }
        let last = s.audit_log().last().unwrap().clone();
        let anchor_hash = s.audit_log()[8].hash.clone();
        let mut s2 = AgentSession::read_only("b");
        assert!(s2.restore_audit(vec![last], 9, 9, anchor_hash).is_err());
    }
}

#[cfg(test)]
mod firewall7_tests {
    use super::*;

    #[test]
    fn mapped_cidr_and_nonascii_and_cli_echo() {
        assert!(!valid_remote("::ffff:10.0.0.0/8"));
        assert!(valid_remote("::ffff:10.0.0.0/120"));
        // Non-ASCII before comment must not panic.
        let snap = parse_nft_ruleset(
            "table inet filter {\n chain input {\n  type filter hook input priority 0; policy drop;\n  é tcp dport 22 accept comment \"ssh\"\n }\n}\n",
        );
        assert_eq!(snap.rules.len(), 1);
        let _ = parse_iptables_s("-P INPUT DROP\n-A INPUT é -p tcp --dport 22 -j ACCEPT\n");
        for bad in [
            "--theme=hunter2secret",
            "--once=hunter2secret",
            "--locale=hunter2secret",
        ] {
            let e = parse_args([bad.to_string()].into_iter()).unwrap_err();
            assert!(!e.contains("hunter2secret"), "{e}");
        }
    }

    #[test]
    fn nft_unrepresented_scope_and_hooks_not_enabled_or_off() {
        for line in [
            "tcp dport 22 limit rate 5/minute accept",
            "ip saddr { 10.0.0.0/8, 192.168.0.0/16 } tcp dport 443 accept",
            "ip saddr 10.0.0.1-10.0.0.9 tcp dport 8443 accept",
            "ip saddr @dport22 tcp accept",
        ] {
            let text = format!(
                "table inet filter {{\n chain input {{\n  type filter hook input priority 0; policy accept;\n  {line}\n }}\n}}\n"
            );
            let snap = parse_nft_ruleset(&text);
            assert!(
                snap.rules.iter().all(|r| !r.enabled),
                "{line}: {:?}",
                snap.rules
            );
        }
        // Substring scope must not mint a port.
        let snap = parse_nft_ruleset(
            "table inet filter {\n chain input {\n  type filter hook input priority 0; policy accept;\n  tcp dportx 80 accept\n }\n}\n",
        );
        assert!(snap.rules.iter().all(|r| r.ports.is_none()));
        for hook in ["prerouting", "ingress", "banana"] {
            let text = format!(
                "table inet filter {{\n chain c {{\n  type filter hook {hook} priority 0; policy drop;\n }}\n}}\n"
            );
            let snap = parse_nft_ruleset(&text);
            assert_ne!(snap.status.enabled, Some(false), "{hook}");
        }
        // Custom chain rules never enabled.
        let snap =
            parse_nft_ruleset("table inet filter {\n chain mine {\n  tcp dport 22 drop\n }\n}\n");
        assert!(snap.rules.iter().all(|r| !r.enabled));
    }
}

#[cfg(test)]
mod firewall_depth_tests {
    use super::*;

    #[test]
    fn warnings_flag_allow_all_ports_and_any_protocol() {
        // Parsed shape: inbound Allow, no ports, no app, any
        // remote = every port from everywhere.
        let mut all = Rule::new_port(
            "open",
            Action::Allow,
            Direction::Inbound,
            Protocol::Any,
            (80, 80),
            Profile::All,
            Backend::Nftables,
        );
        all.ports = None;
        assert!(
            all.warnings().iter().any(|w| w.contains("every port")),
            "{:?}",
            all.warnings()
        );
        // Scoped to a remote, the same shape is not flagged.
        let mut scoped = all.clone();
        scoped.remote = Some("10.0.0.0/8".into());
        assert!(
            !scoped.warnings().iter().any(|w| w.contains("every port")),
            "{:?}",
            scoped.warnings()
        );
        // Any-protocol on a port opens TCP and UDP.
        let any_proto = Rule::new_port(
            "any",
            Action::Allow,
            Direction::Inbound,
            Protocol::Any,
            (8080, 8080),
            Profile::All,
            Backend::Ufw,
        );
        assert!(
            any_proto
                .warnings()
                .iter()
                .any(|w| w.contains("every protocol")),
            "{:?}",
            any_proto.warnings()
        );
        // Newly listed sensitive service.
        let es = Rule::new_port(
            "es",
            Action::Allow,
            Direction::Inbound,
            Protocol::Tcp,
            (9200, 9200),
            Profile::All,
            Backend::Ufw,
        );
        assert!(
            es.warnings().iter().any(|w| w.contains("Elasticsearch")),
            "{:?}",
            es.warnings()
        );
    }
}

#[cfg(test)]
mod firewall_depth2_tests {
    use super::*;

    fn nft(rule: &str) -> Snapshot {
        parse_nft_ruleset(&format!(
            "table inet filter {{\n chain input {{\n  type filter hook input priority 0; policy accept;\n  {rule}\n }}\n}}\n"
        ))
    }

    #[test]
    fn nft_quoted_tokens_do_not_mint_verdict_scope_or_comment() {
        // Interface named "drop"/"comment"/"dport 22": the real
        // verdict is accept, the real comment is web, and no
        // port scope comes from inside the quotes.
        let snap = nft("iifname \"drop\" tcp dport 22 accept comment \"web\"");
        assert_eq!(snap.rules[0].action, Action::Allow, "{:?}", snap.rules);
        let snap = nft("iifname \"comment\" tcp dport 22 accept comment \"web\"");
        assert_eq!(snap.rules.len(), 1, "{:?}", snap.warnings);
        assert_eq!(snap.rules[0].action, Action::Allow);
        assert_eq!(snap.rules[0].name, "web");
        let snap = nft("iifname \"dport 22\" accept");
        assert_eq!(snap.rules[0].ports, None, "{:?}", snap.rules);
        // Escaped quote does not truncate the comment name.
        let snap = nft("tcp dport 22 accept comment \"we\\\"b\"");
        assert_eq!(snap.rules[0].name, "we\"b");
        // Unquoted comment value is not a name.
        let snap = nft("tcp dport 22 accept comment drop");
        assert!(snap.rules.iter().all(|r| r.action != Action::Block));
    }

    #[test]
    fn nft_multiple_verdicts_and_proto_ambiguity_disabled() {
        for rule in [
            "tcp dport 22 accept drop",
            "tcp udp dport 22 accept",
            "dport 22 accept",
        ] {
            let snap = nft(rule);
            assert!(
                snap.rules.iter().all(|r| !r.enabled),
                "{rule}: {:?}",
                snap.rules
            );
            assert_ne!(snap.status.enabled, Some(true), "{rule}");
        }
        // Junk between table name and brace is not a header.
        let snap = parse_nft_ruleset(
            "table inet filter junk {\n chain input {\n  type filter hook input priority 0; policy drop;\n }\n}\n",
        );
        assert_ne!(snap.status.enabled, Some(true), "{:?}", snap.warnings);
    }

    #[test]
    fn iptables_grammar_differentials_not_widened() {
        for line in [
            "-A INPUT --jump=DROP",
            "-A INPUT -jDROP",
            "-A INPUT --source=10.0.0.0/8 -j DROP",
            "-A INPUT -s10.0.0.0/8 -j DROP",
            "-A INPUT --unknown-scope x -j DROP",
            "-A INPUT banana -j DROP",
            "-A INPUT -p tcp --sport 53 -j DROP",
            "-A INPUT -p icmp --dport 22 -j DROP",
            "-A INPUT -p udp -m tcp --dport 22 -j DROP",
            "-A INPUT -s not-an-ip -j DROP",
            "-A INPUT -j RETURN",
            "-A INPUT -j DROP -j ACCEPT",
            "-A MYCHAIN -j DROP",
        ] {
            let snap = parse_iptables_s(&format!(
                "-P INPUT ACCEPT\n-P OUTPUT ACCEPT\n-P FORWARD ACCEPT\n{line}\n"
            ));
            assert_ne!(snap.status.enabled, Some(true), "{line}");
            assert!(
                snap.rules.iter().all(|r| !r.enabled),
                "{line}: {:?}",
                snap.rules
            );
            assert!(!snap.warnings.is_empty(), "{line}");
        }
        // Duplicate identical specs: both ids suffixed, delete refused.
        let snap = parse_iptables_s(
            "-P INPUT DROP\n-A INPUT -p tcp --dport 22 -j ACCEPT\n-A INPUT -p tcp --dport 22 -j ACCEPT\n",
        );
        assert_eq!(snap.rules.len(), 2);
        assert!(snap.rules.iter().all(|r| r.id.contains('#')));
        assert!(plan_delete(&snap.rules[0]).is_err());
        assert!(plan_delete(&snap.rules[1]).is_err());
    }

    #[test]
    fn pf_exact_verbs_quoted_label_and_modifiers() {
        for line in [
            "allow in proto tcp from any to any port 22",
            "drop in proto tcp from any to any port 22",
            "pass in proto tcp from any to any port 22 probability 0.5",
            "pass in proto tcp from any to any port 22 flags S/SA",
            "pass pass in proto tcp from any to any port 22",
        ] {
            let snap = parse_pf_rules(&format!("{line}\n"));
            assert!(
                snap.rules.iter().all(|r| !r.enabled),
                "{line}: {:?}",
                snap.rules
            );
        }
        let snap = parse_pf_rules("pass in proto tcp from any to any port = 22 label \"in out\"\n");
        assert_eq!(snap.rules[0].ports, Some((22, 22)));
        assert!(snap.rules[0].enabled, "{:?}", snap.warnings);
    }

    #[test]
    fn netsh_unknown_scope_field_refused() {
        let base = "Rule Name:                            X\nEnabled:                              Yes\nDirection:                            In\nProfiles:                             Private\nAction:                               Allow\nProtocol:                             TCP\nLocalIP:                              Any\nLocalPort:                            8080\nRemotePort:                           Any\nProgram:                              Any\nRemoteIP:                             Any\nInterfaceTypes: Any\nService: Any\nSecurity: NotRequired\nEdge traversal: No\n";
        assert!(parse_netsh_rule(base).is_some());
        for extra in [
            "LocalUserOwner:                       S-1-5-21-1\n",
            "ApplicationPackageId:                 S-1-15-2-1\n",
            "garbage line\n",
        ] {
            assert!(
                parse_netsh_rule(&format!("{base}{extra}")).is_none(),
                "{extra}"
            );
        }
    }

    #[test]
    fn debug_output_redacts_identity_and_secrets() {
        let mut rule = Rule::new_app(
            "hunter2secret",
            Action::Allow,
            Direction::Inbound,
            "/tmp/hunter2secret/app",
            Profile::Home,
            Backend::MacPf,
        );
        rule.raw = "hunter2secret".into();
        assert!(!format!("{rule:?}").contains("hunter2secret"));
        let plan = plan_create(&rule, Backend::MacPf).unwrap();
        assert!(!format!("{plan:?}").contains("hunter2secret"));
        let mut s = AgentSession::read_only("hunter2secret");
        s.record_external("x", "hunter2secret", "executed", "hunter2secret");
        assert!(!format!("{:?}", s.audit_log()[0]).contains("hunter2secret"));
        let args =
            parse_args(["--render".to_string(), "/tmp/hunter2secret.png".into()].into_iter())
                .unwrap();
        assert!(!format!("{args:?}").contains("hunter2secret"));
        // Unknown CLI token is not echoed either.
        let e = parse_args(["--hunter2secret".to_string()].into_iter()).unwrap_err();
        assert!(!e.contains("hunter2secret"), "{e}");
        assert!(parse_args((0..100).map(|_| "--once".to_string())).is_err());
    }

    #[test]
    fn agent_plan_basis_and_audit_token_binding() {
        let mut snap = parse_ufw_status("Status: active\n[ 1] 22/tcp ALLOW IN Anywhere\n");
        snap.captured_at = now_unix_secs();
        let rule = Rule::new_port(
            "Web",
            Action::Allow,
            Direction::Inbound,
            Protocol::Tcp,
            (8080, 8080),
            Profile::All,
            Backend::Ufw,
        );
        let mut s = AgentSession::new(
            "agent",
            [
                Permission::Read,
                Permission::CreateRule,
                Permission::DeleteRule,
            ],
        );
        let plan = s.request_create(&snap, &rule, true).unwrap();
        assert_eq!(plan.basis(), snapshot_fingerprint(&snap));
        let last = s.audit_log().last().unwrap();
        assert_eq!(
            last.detail,
            format!("plan sha256:{}", confirmation_token(&plan))
        );
        assert!(!last.detail.contains("ufw"), "{}", last.detail);
        // Same argv against a changed ruleset: token differs.
        let mut other = plan.clone();
        other.basis = "0".repeat(64);
        assert_ne!(confirmation_token(&plan), confirmation_token(&other));
        // Fingerprint tracks rule identity.
        let mut changed = snap.clone();
        changed.rules[0].raw.push_str(" # changed");
        assert_ne!(snapshot_fingerprint(&snap), snapshot_fingerprint(&changed));
    }

    #[test]
    fn mac_delete_requires_absolute_app_and_ufw_proto_suffix_not_app() {
        for app in ["Safari", "../Safari.app", "/Applications/../etc", "Any"] {
            let rule = Rule::new_app(
                "X",
                Action::Allow,
                Direction::Inbound,
                app,
                Profile::All,
                Backend::MacPf,
            );
            assert!(plan_delete(&rule).is_err(), "{app}");
        }
        let rule = Rule::new_app(
            "X",
            Action::Allow,
            Direction::Inbound,
            "/Applications/Safari.app",
            Profile::All,
            Backend::MacPf,
        );
        assert!(plan_delete(&rule).is_ok());
        let snap = parse_ufw_status("Status: active\n[ 1] OpenSSH/tcp ALLOW IN Anywhere\n");
        assert_eq!(snap.rules[0].app, None, "{:?}", snap.rules);
        assert!(!snap.warnings.is_empty());
    }
}

#[cfg(test)]
mod remy_mustfix_tests {
    use super::*;
    use crate::analysis::{analyze_rules, effective_rule, rule_covers, FindingKind, Packet};

    fn pkt(direction: Direction, port: u16, remote: Option<&str>) -> Packet {
        Packet {
            direction,
            protocol: Protocol::Tcp,
            port: Some(port),
            remote: remote.map(|r| r.parse().unwrap()),
            profile: Profile::Public,
        }
    }
    fn partial(snap: &Snapshot) -> bool {
        snap.warnings.iter().any(|w| w.contains("partial"))
    }
    fn secret() -> String {
        ["hunter", "2secret", "value"].concat()
    }

    #[test]
    fn pf_nft_whitelist_residuals_disabled_partial() {
        // pf contradictory/duplicate represented modifiers.
        for line in [
            "pass drop in proto tcp from any to any port 22",
            "pass return in proto tcp from any to any port 22",
            "block keep state in proto tcp from any to any port 22",
            "pass in proto tcp from any to any port 22 keep keep state",
            "pass in all proto tcp from any to any port 22",
            "pass in proto tcp from any port 22 to any",
            "pass label in proto tcp from any to any port 22",
            "pass in proto TCP from any to any port 22",
            "pass in proto tcp from any to any port 22 keep state no state",
        ] {
            let snap = parse_pf_rules(&format!("{line}\n"));
            assert_eq!(snap.rules.len(), 1, "{line}");
            assert!(!snap.rules[0].enabled, "{line} stayed enabled");
            assert!(partial(&snap), "{line}: {:?}", snap.warnings);
        }
        // nft jump/goto/return/continue beside a terminal
        // verdict, verdict-before-scope, family qualifier,
        // and a non-filter chain type.
        for rule in [
            "jump other accept",
            "goto other drop",
            "return accept",
            "continue drop",
            "accept tcp dport 22",
            "ip saddr 10.0.0.0/8 tcp dport 22 accept",
            "tcp dport 22 jump ssh_chain drop",
            "tcp dport 22 log prefix drop",
            "tcp dport 22 counter packets drop",
            "tcp dport 22 drop comment \"web\" accept garbage",
            "icmp tcp dport 22 drop",
            "tcp tcp dport 22 drop",
        ] {
            let snap = parse_nft_ruleset(&format!(
                "table inet filter {{\n chain input {{\n  type filter hook input priority 0; policy drop;\n  {rule}\n }}\n}}\n"
            ));
            assert!(
                snap.rules.iter().all(|r| !r.enabled),
                "{rule}: {:?}",
                snap.rules
            );
            assert!(partial(&snap), "{rule}: {:?}", snap.warnings);
        }
        let snap = parse_nft_ruleset(
            "table inet nat {\n chain input {\n  type nat hook input priority 0; policy drop;\n  tcp dport 22 accept\n }\n}\n",
        );
        assert!(snap.rules.iter().all(|r| !r.enabled), "{:?}", snap.rules);
        assert!(partial(&snap), "{:?}", snap.warnings);
    }

    #[test]
    fn netsh_partial_evidence_fingerprint_and_gates() {
        let profiles = "Domain Profile Settings:\nState ON\nFirewall Policy BlockInbound,AllowOutbound\nLocalFirewallRules Enable\nRemoteManagement Enable\nPrivate Profile Settings:\nState ON\nFirewall Policy BlockInbound,AllowOutbound\nLocalFirewallRules Enable\nPublic Profile Settings:\nState ON\nFirewall Policy BlockInbound,AllowOutbound\nLocalFirewallRules Enable\nOk.\n";
        let record = |name: &str, iface: &str| {
            format!(
                "Rule Name: {name}\nEnabled: Yes\nDirection: In\nProfiles: Public\nAction: Allow\nLocalIP: Any\nRemoteIP: Any\nProtocol: TCP\nLocalPort: 80\nRemotePort: Any\nProgram: Any\nInterfaceTypes: {iface}\nService: Any\nSecurity: NotRequired\nEdge traversal: No\n"
            )
        };
        let sep = "----------------------------------------------------------------------\n";
        // Refused same-name record vs refused other-name:
        // evidence digest distinguishes the basis, and the
        // partial gate refuses name-scoped mutation.
        let a = snapshot_from_netsh(
            profiles,
            Some(&format!(
                "{}{sep}{}Ok.\n",
                record("Web", "Any"),
                record("Web", "Wireless")
            )),
        );
        let b = snapshot_from_netsh(
            profiles,
            Some(&format!(
                "{}{sep}{}Ok.\n",
                record("Web", "Any"),
                record("Other", "Wireless")
            )),
        );
        assert_ne!(snapshot_fingerprint(&a), snapshot_fingerprint(&b));
        assert!(partial(&a), "{:?}", a.warnings);
        let mut w = AgentSession::new(
            "w",
            [
                Permission::Read,
                Permission::DeleteRule,
                Permission::ToggleFirewall,
            ],
        );
        let id = a.rules[0].id.clone();
        assert!(w.request_delete(&a, &id, true).is_err());
        assert!(w.request_set_rule_enabled(&a, &id, false, true).is_err());
        // Ignored profile field flip distinguishes basis.
        let c = snapshot_from_netsh(
            &profiles.replace("RemoteManagement Enable", "RemoteManagement Disable"),
            Some("No rules match the specified criteria.\nOk.\n"),
        );
        let d = snapshot_from_netsh(
            profiles,
            Some("No rules match the specified criteria.\nOk.\n"),
        );
        assert_ne!(snapshot_fingerprint(&c), snapshot_fingerprint(&d));
        // Unread rules are not zero rules.
        let e = snapshot_from_netsh(profiles, None);
        assert_ne!(snapshot_fingerprint(&e), snapshot_fingerprint(&d));
        assert!(partial(&e), "{:?}", e.warnings);
        // Same-name siblings: name-scoped change refused.
        let dup = snapshot_from_netsh(
            profiles,
            Some(&format!(
                "{}{sep}{}Ok.\n",
                record("Web", "Any"),
                record("WEB", "Any")
            )),
        );
        assert_eq!(dup.rules.len(), 2, "{:?}", dup.rules);
        let id = dup.rules[0].id.clone();
        assert!(w.request_delete(&dup, &id, true).is_err());
        // Basis enforcement: empty-basis destructive plan and
        // changed snapshot both refuse at execution.
        let plan = plan_delete(&dup.rules[0]).unwrap();
        let token = confirmation_token(&plan);
        assert!(execute_plan_with_basis(&plan, &token, &dup).is_err());
    }

    #[test]
    fn ufw_openssh_is_possible_scope_not_any_port() {
        let snap = parse_ufw_status(
            "Status: active\nDefault: deny (incoming), allow (outgoing), disabled (routed)\n[ 1] OpenSSH ALLOW IN Anywhere\n[ 2] 22/tcp DENY IN Anywhere\n",
        );
        assert_eq!(snap.rules.len(), 2, "{:?}", snap.rules);
        assert_eq!(snap.rules[0].app.as_deref(), Some("OpenSSH"));
        assert!(snap.rules[0].enabled);
        assert!(partial(&snap), "{:?}", snap.warnings);
        // Possible profile Allow before definite Block: no verdict.
        assert!(effective_rule(&snap.rules, &pkt(Direction::Inbound, 22, None)).is_none());
        let findings = analyze_rules(&snap.rules);
        assert!(
            findings.iter().any(|f| f.kind == FindingKind::Conflict),
            "{findings:?}"
        );
        assert!(
            !findings.iter().any(|f| f.kind == FindingKind::Shadowed),
            "{findings:?}"
        );
        assert!(rule_covers(&snap.rules[0], &snap.rules[0].clone()));
        // Import round-trip keeps the profile scope.
        let back = crate::analysis::rule_from_json(&rule_to_json(&snap.rules[0])).unwrap();
        assert_eq!(back.app.as_deref(), Some("OpenSSH"));
    }

    #[test]
    fn ufw_lossy_rows_disabled_partial_and_routed_surfaced() {
        for target in ["99999/tcp", "OpenSSH/tcp", "80,443/tcp"] {
            let snap = parse_ufw_status(&format!(
                "Status: active\n[ 1] {target} ALLOW IN Anywhere\n"
            ));
            assert_eq!(snap.rules.len(), 1, "{target}: {:?}", snap.rules);
            assert!(!snap.rules[0].enabled, "{target} stayed enabled");
            assert!(partial(&snap), "{target}: {:?}", snap.warnings);
        }
        let snap = parse_ufw_status("Status: active\n[ 1] 192.168.1.10 22/tcp ALLOW IN Anywhere\n");
        assert!(snap.rules.iter().all(|r| !r.enabled), "{:?}", snap.rules);
        assert!(partial(&snap), "{:?}", snap.warnings);
        // Routed default + FWD row are surfaced, not dropped.
        let snap = parse_ufw_status(
            "Status: active\nDefault: deny (incoming), allow (outgoing), deny (routed)\n[ 1] 22/tcp ALLOW FWD Anywhere\n",
        );
        assert_eq!(snap.rules.len(), 1, "{:?}", snap.rules);
        assert_eq!(snap.rules[0].direction, Direction::Forward);
        assert!(partial(&snap), "{:?}", snap.warnings);
        // Malformed numbered row warns partial.
        let snap = parse_ufw_status("Status: active\n[ 1] 22/tcp ALLOW IN Anywhere\n[ 2] 80/tcp\n");
        assert!(partial(&snap), "{:?}", snap.warnings);
    }

    #[test]
    fn forward_remote_is_possible_scope_not_ignored() {
        let nft = parse_nft_ruleset(
            "table ip filter {\n chain forward {\n  type filter hook forward priority 0; policy drop;\n  ip saddr 10.0.0.0/8 tcp dport 22 accept\n  tcp dport 22 drop\n }\n}\n",
        );
        assert_eq!(nft.rules.len(), 2, "{:?}", nft.rules);
        assert!(partial(&nft), "{:?}", nft.warnings);
        assert!(effective_rule(
            &nft.rules,
            &pkt(Direction::Forward, 22, Some("203.0.113.9"))
        )
        .is_none());
        assert!(analyze_rules(&nft.rules)
            .iter()
            .any(|f| f.kind == FindingKind::Conflict));
        let ipt = parse_iptables_s(
            "-P FORWARD DROP\n-A FORWARD -s 10.0.0.0/8 -p tcp --dport 22 -j ACCEPT\n-A FORWARD -p tcp --dport 22 -j DROP\n",
        );
        assert_eq!(ipt.rules.len(), 2, "{:?}", ipt.rules);
        assert!(partial(&ipt), "{:?}", ipt.warnings);
        assert!(effective_rule(
            &ipt.rules,
            &pkt(Direction::Forward, 22, Some("203.0.113.9"))
        )
        .is_none());
        assert!(analyze_rules(&ipt.rules)
            .iter()
            .any(|f| f.kind == FindingKind::Conflict));
    }

    #[test]
    fn wrong_side_and_unknown_scope_disabled_partial() {
        let nft = parse_nft_ruleset(
            "table inet filter {\n chain input {\n  type filter hook input priority 0; policy drop;\n  ip daddr 192.168.1.10 tcp dport 22 accept\n }\n}\n",
        );
        assert!(nft.rules.iter().all(|r| !r.enabled), "{:?}", nft.rules);
        assert!(partial(&nft), "{:?}", nft.warnings);
        let ipt = parse_iptables_s(
            "-P INPUT DROP\n-A INPUT -d 192.168.1.10 -p tcp --dport 22 -j ACCEPT\n",
        );
        assert!(ipt.rules.iter().all(|r| !r.enabled), "{:?}", ipt.rules);
        assert!(partial(&ipt), "{:?}", ipt.warnings);
        for line in [
            "vlan id 10 tcp dport 22 drop",
            "tcp flags syn tcp dport 22 drop",
            "socket cgroupv2 level 1 123 tcp dport 22 drop",
            "ip length > 100 drop",
            "quota over 1 mbytes drop",
            "icmp type echo-request accept",
            "ip protocol 6 accept",
            "ip saddr 10.0.0.0/8 ip saddr 192.168.0.0/16 tcp dport 22 drop",
        ] {
            let snap = parse_nft_ruleset(&format!(
                "table inet filter {{\n chain input {{\n  type filter hook input priority 0; policy accept;\n  {line}\n }}\n}}\n"
            ));
            assert!(
                snap.rules.iter().all(|r| !r.enabled),
                "{line}: {:?}",
                snap.rules
            );
            assert!(partial(&snap), "{line}: {:?}", snap.warnings);
        }
        for line in [
            "block in received-on lo0 proto tcp from any to any port 22",
            "block in proto icmp icmp-type echoreq from any to any",
            "block in proto tcp from any to any port 22 >< 80",
            "pass in proto tcp from any to any port 22 keep state (max-src-conn 10)",
            "block in proto tcp from any to any port 22 trailinggarbage",
        ] {
            let snap = parse_pf_rules(&format!("{line}\n"));
            assert!(
                snap.rules.iter().all(|r| !r.enabled),
                "{line}: {:?}",
                snap.rules
            );
            assert!(partial(&snap), "{line}: {:?}", snap.warnings);
        }
        let plain = parse_pf_rules("block drop in proto tcp from any to any port 22\n");
        assert_eq!(plain.rules.len(), 1);
        assert!(plain.rules[0].enabled);
        // Egress is outbound; prerouting is unrepresented.
        let snap = parse_nft_ruleset(
            "table inet filter {\n chain egress {\n  type filter hook egress priority 0; policy accept;\n  tcp dport 443 drop\n }\n chain pre {\n  type filter hook prerouting priority 0; policy accept;\n  tcp dport 22 drop\n }\n}\n",
        );
        assert!(
            snap.rules
                .iter()
                .any(|r| r.direction == Direction::Outbound && r.enabled),
            "{:?}",
            snap.rules
        );
        assert!(snap.rules.iter().any(|r| !r.enabled), "{:?}", snap.rules);
        assert!(partial(&snap), "{:?}", snap.warnings);
    }

    #[test]
    fn fingerprint_covers_defaults_profile_and_option_discriminants() {
        let mut snap = Snapshot::default();
        snap.captured_at = 100;
        snap.status.backend = Backend::WindowsDefender;
        snap.status.available = true;
        snap.status.enabled = Some(true);
        snap.status.profile = Profile::Public;
        snap.status.default_inbound = Some(Action::Block);
        snap.status.default_outbound = Some(Action::Allow);
        snap.status.detail = "detail".into();
        snap.rules.push(Rule::new_port(
            "Web",
            Action::Allow,
            Direction::Inbound,
            Protocol::Tcp,
            (80, 80),
            Profile::Public,
            Backend::WindowsDefender,
        ));
        let base = snapshot_fingerprint(&snap);
        let mut later = snap.clone();
        later.captured_at = 999;
        assert_eq!(snapshot_fingerprint(&later), base, "captured_at excluded");
        for mutate in [
            (|s: &mut Snapshot| s.status.default_inbound = Some(Action::Allow))
                as fn(&mut Snapshot),
            |s: &mut Snapshot| s.status.default_outbound = Some(Action::Block),
            |s: &mut Snapshot| s.status.profile = Profile::Home,
            |s: &mut Snapshot| s.status.detail = "other".into(),
            |s: &mut Snapshot| s.status.privileged = !s.status.privileged,
            |s: &mut Snapshot| s.rules[0].backend = Backend::Ufw,
            |s: &mut Snapshot| s.rules[0].app = Some(String::new()),
            |s: &mut Snapshot| s.rules[0].remote = Some(String::new()),
        ] {
            let mut changed = snap.clone();
            mutate(&mut changed);
            assert_ne!(snapshot_fingerprint(&changed), base);
        }
    }

    #[test]
    fn json_and_audit_fields_redact_before_cap() {
        let secret = secret();
        let mut snap = Snapshot::default();
        snap.status.detail = format!("token={secret}");
        snap.warnings.push(format!("password={secret}"));
        let mut rule = Rule::new_port(
            &format!("token={secret}"),
            Action::Allow,
            Direction::Inbound,
            Protocol::Tcp,
            (80, 80),
            Profile::All,
            Backend::Ufw,
        );
        rule.app = Some(format!("password={secret}"));
        snap.rules.push(rule);
        for out in [snapshot_to_json(&snap), rule_to_json(&snap.rules[0])] {
            assert!(!out.contains(&secret), "{out}");
            assert!(out.contains("[redacted]"), "{out}");
        }
        let field = cap_audit_field(&format!("{} token={secret}", "x".repeat(480)));
        assert!(!field.contains(&secret), "{field}");
        assert!(!field.contains(&secret[..8]), "{field}");
    }

    #[test]
    fn netsh_complete_record_and_selector_name() {
        let complete = "Rule Name: Web\nEnabled: Yes\nDirection: In\nProfiles: Public\nAction: Allow\nProtocol: TCP\nLocalIP: Any\nLocalPort: 80\nRemotePort: Any\nRemoteIP: Any\nProgram: Any\nInterfaceTypes: Any\nService: Any\nSecurity: NotRequired\nEdge traversal: No\n";
        assert!(parse_netsh_rule(complete).is_some());
        for field in [
            "InterfaceTypes: Any\n",
            "Service: Any\n",
            "Security: NotRequired\n",
            "Edge traversal: No\n",
        ] {
            assert!(
                parse_netsh_rule(&complete.replace(field, "")).is_none(),
                "missing {field} accepted"
            );
        }
        let mut rule = Rule::new_port(
            "Web name=All",
            Action::Allow,
            Direction::Inbound,
            Protocol::Tcp,
            (80, 80),
            Profile::Public,
            Backend::WindowsDefender,
        );
        assert!(plan_delete(&rule).is_err());
        assert!(plan_set_rule_enabled(&rule, false).is_err());
        rule.name = "Web Server".into();
        assert!(plan_delete(&rule).is_ok());
        assert!(plan_set_rule_enabled(&rule, false).is_ok());
    }
}

#[cfg(test)]
mod firewall_residuals2_tests {
    use super::*;

    fn nft_drop(rule: &str) -> Snapshot {
        parse_nft_ruleset(&format!(
            "table inet filter {{\n chain input {{\n  type filter hook input priority 0; policy drop;\n  {rule}\n }}\n}}\n"
        ))
    }

    fn partial(snap: &Snapshot) -> bool {
        snap.warnings.iter().any(|w| w.contains("partial"))
    }

    /// Verdict-partial beside a drop policy: status unknown,
    /// no enabled rule, a partial warning. (Scoped-only rules
    /// keep `Some(true)`; that distinction is asserted in the
    /// control cases.)
    fn assert_verdict_partial(rule: &str) {
        let snap = nft_drop(rule);
        assert_eq!(
            snap.status.enabled, None,
            "{rule}: {:?} {:?}",
            snap.status, snap.warnings
        );
        assert!(
            snap.rules.iter().all(|r| !r.enabled),
            "{rule}: {:?}",
            snap.rules
        );
        assert!(partial(&snap), "{rule}: {:?}", snap.warnings);
    }

    #[test]
    fn nft_bare_quoted_tokens_are_unknown_scope() {
        for rule in [
            "tcp \"dport\" 22 accept",
            "\"banana\" tcp dport 22 accept",
            "tcp dport \"22\" accept",
            "ip saddr \"10.0.0.0/8\" tcp dport 22 accept",
            "iifname \"lo\"x tcp dport 22 accept",
            "\"accept\"",
        ] {
            assert_verdict_partial(rule);
        }
        // Quoted values where they belong stay modelled:
        // interface scope is disabled representation-partial,
        // and a log prefix named drop does not steal the
        // verdict or disable the rule.
        let snap = nft_drop("iifname \"lo\" tcp dport 22 accept");
        assert_eq!(snap.status.enabled, Some(true), "{:?}", snap.warnings);
        assert_eq!(snap.rules.len(), 1);
        assert!(!snap.rules[0].enabled);
        assert_eq!(snap.rules[0].action, Action::Allow);
        assert_eq!(snap.rules[0].ports, Some((22, 22)));
        let snap = nft_drop("log prefix \"drop\" tcp dport 22 accept");
        assert_eq!(snap.status.enabled, Some(true), "{:?}", snap.warnings);
        assert_eq!(snap.rules.len(), 1);
        assert!(snap.rules[0].enabled, "{:?}", snap.rules);
        assert_eq!(snap.rules[0].action, Action::Allow);
        assert_eq!(snap.rules[0].ports, Some((22, 22)));
    }

    #[test]
    fn nft_unterminated_quote_is_unknown_partial() {
        for rule in [
            "tcp dport 22 accept comment \"unterminated",
            "tcp dport 22 accept comment \"web\"x",
            "iifname \"lo tcp dport 22 accept",
            "ct state established accept comment \"unterminated",
            "tcp dport 22 \"accept",
        ] {
            assert_verdict_partial(rule);
        }
        // Properly terminated comment + handle still reads clean.
        let snap = nft_drop("tcp dport 22 accept comment \"web\" # handle 7");
        assert_eq!(snap.status.enabled, Some(true), "{:?}", snap.warnings);
        assert!(snap.rules[0].enabled);
        assert_eq!(snap.rules[0].handle, Some(7));
        assert_eq!(snap.rules[0].name, "web");
    }

    #[test]
    fn nft_ct_meta_vmap_tails_are_validated() {
        for rule in [
            "ct state established accept banana",
            "ct state banana accept",
            "meta mark 1 tcp dport 22 accept banana",
            "meta banana 1 accept",
            "vmap { 22 : accept } banana",
            "tcp dport vmap { 22 : accept, 80 : banana }",
            "tcp dport vmap { 22 : accept } accept",
        ] {
            assert_verdict_partial(rule);
        }
        // Modelled scoped forms stay representation-partial
        // only: disabled rules, drop policy still confirms.
        for rule in [
            "ct state established,related accept",
            "ct state new,established accept",
            "ct state invalid drop",
            "ct state { established, related } accept # handle 10",
            "meta mark 1 tcp dport 22 accept",
            "meta l4proto tcp accept",
            "tcp dport vmap { 22 : accept, 80 : drop }",
            "vmap { 22 : accept }",
        ] {
            let snap = nft_drop(rule);
            assert_eq!(
                snap.status.enabled,
                Some(true),
                "{rule}: {:?}",
                snap.warnings
            );
            assert!(
                snap.rules.iter().all(|r| !r.enabled),
                "{rule}: {:?}",
                snap.rules
            );
        }
    }

    #[test]
    fn nft_limit_rate_shape_is_validated() {
        for rule in [
            "limit rate banana tcp dport 22 accept",
            "limit rate 5/second burst banana packets tcp dport 22 accept",
            "limit rate 5/fortnight tcp dport 22 accept",
            "limit rate 5/second burst 5 tcp dport 22 accept",
            "limit rate banana",
        ] {
            assert_verdict_partial(rule);
        }
        // Modelled limit: rule disabled (rate scope is not
        // represented), verdict still confirmed by policy.
        let snap = nft_drop("limit rate over 5/second burst 5 packets tcp dport 22 accept");
        assert_eq!(snap.status.enabled, Some(true), "{:?}", snap.warnings);
        assert!(snap.rules.iter().all(|r| !r.enabled));
    }

    #[test]
    fn nft_queue_and_jump_values_are_validated() {
        for rule in [
            "tcp dport 22 queue num \"0\" accept",
            "queue \"0\" accept",
            "tcp dport 22 queue num banana accept",
            "jump \"other\" accept",
            "goto \"other\" drop",
            "jump { other } accept",
        ] {
            assert_verdict_partial(rule);
        }
        for rule in [
            "tcp dport 22 queue num 0 bypass fanout accept",
            "queue num 0",
            "jump other accept",
            "jump ufw-before-input # handle 12",
        ] {
            let snap = nft_drop(rule);
            assert_eq!(
                snap.status.enabled,
                Some(true),
                "{rule}: {:?}",
                snap.warnings
            );
            assert!(
                snap.rules.iter().all(|r| !r.enabled),
                "{rule}: {:?}",
                snap.rules
            );
        }
    }

    #[test]
    fn nft_no_verdict_foreign_lines_are_partial() {
        for rule in [
            "redirect to :80",
            "dnat to 10.0.0.1",
            "snat to 10.0.0.1",
            "masquerade",
            "banana",
            "tcp dport 22",
            "comment \"web\" tcp dport 22 accept",
            "comment \"web\"",
            "counter banana",
            "tcp dport 22 counter banana",
        ] {
            let snap = nft_drop(rule);
            assert_eq!(
                snap.status.enabled, None,
                "{rule}: {:?} {:?}",
                snap.status, snap.warnings
            );
            assert!(partial(&snap), "{rule}: {:?}", snap.warnings);
        }
        // Modelled non-terminal statements keep existing
        // behaviour beside a drop policy.
        for rule in [
            "counter packets 1 bytes 2",
            "tcp dport 22 counter",
            "jump other",
            "tcp dport 22 jump other",
            "return",
            "continue",
            "queue num 0 bypass",
        ] {
            let snap = nft_drop(rule);
            assert_eq!(
                snap.status.enabled,
                Some(true),
                "{rule}: {:?}",
                snap.warnings
            );
        }
    }

    #[test]
    fn fingerprint_streaming_preserves_values_and_boundaries() {
        // Golden values computed from the pre-streaming
        // format!-built hash input: v2 basis/token values
        // must not change.
        let snap = Snapshot {
            captured_at: 0,
            status: FirewallStatus {
                backend: Backend::Ufw,
                available: true,
                enabled: Some(true),
                profile: Profile::Public,
                default_inbound: Some(Action::Block),
                default_outbound: Some(Action::Allow),
                detail: "detail".into(),
                privileged: false,
            },
            rules: vec![Rule {
                id: "id1".into(),
                name: "Web".into(),
                enabled: true,
                action: Action::Allow,
                direction: Direction::Inbound,
                protocol: Protocol::Tcp,
                ports: Some((80, 80)),
                app: None,
                remote: Some("10.0.0.0/8".into()),
                profile: Profile::Public,
                backend: Backend::Ufw,
                handle: Some(7),
                number: None,
                raw: "raw line".into(),
            }],
            warnings: vec!["w1".into()],
        };
        assert_eq!(
            snapshot_fingerprint(&snap),
            "fa08bccccebf74e622699910fa1753e73ef259879fda129cf3dabbeb3b72c138"
        );
        let plan = PlannedCommand {
            program: "nft".into(),
            args: vec!["delete".into(), "rule".into()],
            summary: "Delete".into(),
            requires_privilege: false,
            destructive: true,
            warnings: vec!["careful".into()],
            basis: "basis123".into(),
        };
        assert_eq!(
            confirmation_token(&plan),
            "1a489d0a04cbd7d3372d1e4e8cfafb858f139b9bdcfc9597152cac5e51b0c9d3"
        );
        // Length framing distinguishes field-boundary shifts.
        let mut a = snap.clone();
        a.warnings = vec!["ab".into(), "c".into()];
        let mut b = snap.clone();
        b.warnings = vec!["a".into(), "bc".into()];
        assert_ne!(snapshot_fingerprint(&a), snapshot_fingerprint(&b));
        let mut c = snap.clone();
        c.status.detail = "ab".into();
        c.warnings = vec!["c".into()];
        let mut d = snap.clone();
        d.status.detail = "a".into();
        d.warnings = vec!["bc".into()];
        assert_ne!(snapshot_fingerprint(&c), snapshot_fingerprint(&d));
        let mut e = snap.clone();
        e.rules[0].name = "ab".into();
        e.rules[0].raw = "c".into();
        let mut f = snap.clone();
        f.rules[0].name = "a".into();
        f.rules[0].raw = "bc".into();
        assert_ne!(snapshot_fingerprint(&e), snapshot_fingerprint(&f));
        let mut plan_a = plan.clone();
        plan_a.args = vec!["ab".into(), "c".into()];
        let mut plan_b = plan.clone();
        plan_b.args = vec!["a".into(), "bc".into()];
        assert_ne!(confirmation_token(&plan_a), confirmation_token(&plan_b));
        // Many-rule constructed snapshot (past the parse cap)
        // fingerprints completely: the last rule still binds.
        let mut big = snap.clone();
        big.rules = (0..20_000)
            .map(|idx| {
                let mut r = snap.rules[0].clone();
                r.id = format!("id{idx}");
                r.raw = format!("tcp dport {} accept", 1000 + idx % 5000);
                r
            })
            .collect();
        big.warnings = (0..5_000).map(|idx| format!("warning {idx}")).collect();
        let base = snapshot_fingerprint(&big);
        assert_eq!(base.len(), 64);
        assert!(base.bytes().all(|b| b.is_ascii_hexdigit()));
        let mut changed = big.clone();
        changed.rules.last_mut().unwrap().raw = "tcp dport 22 drop".into();
        assert_ne!(snapshot_fingerprint(&changed), base);
        let mut changed = big;
        *changed.warnings.last_mut().unwrap() = "different".into();
        assert_ne!(snapshot_fingerprint(&changed), base);
    }

    #[test]
    fn target_label_caps_and_redacts_hostile_fields() {
        let mut rule = Rule::new_app(
            "x",
            Action::Allow,
            Direction::Inbound,
            "/usr/bin/app",
            Profile::All,
            Backend::Ufw,
        );
        rule.app = Some(format!(
            "/usr/bin/app token={} {}",
            "s".repeat(40),
            "y".repeat(5_000)
        ));
        let label = rule.target_label();
        assert!(label.chars().count() <= 512, "{}", label.chars().count());
        assert!(label.ends_with("[truncated]"), "{label}");
        assert!(!label.contains(&"s".repeat(40)), "{label}");
        // Remote-only label is bounded the same way.
        rule.app = None;
        rule.ports = None;
        rule.remote = Some("z".repeat(5_000));
        let label = rule.target_label();
        assert!(label.chars().count() <= 512);
        assert!(label.ends_with("[truncated]"));
        // Ordinary labels are unchanged.
        rule.remote = Some("192.168.1.0/24".into());
        assert_eq!(rule.target_label(), "192.168.1.0/24");
    }

    #[test]
    fn search_compiles_terms_once_with_same_results() {
        let snap = demo_snapshot();
        for query in ["", "ssh", "allow tcp", "nonexistent-thing", "  ALLOW   Tcp  "] {
            let via_search: Vec<&str> = snap.search(query).iter().map(|r| r.id.as_str()).collect();
            let via_matches: Vec<&str> = snap
                .rules
                .iter()
                .filter(|r| r.matches(query))
                .map(|r| r.id.as_str())
                .collect();
            assert_eq!(via_search, via_matches, "query {query:?}");
        }
    }

    #[test]
    fn netsh_rule_single_pass_duplicates_and_line_cap() {
        let complete = "Rule Name: Web\nEnabled: Yes\nDirection: In\nProfiles: Public\nAction: Allow\nProtocol: TCP\nLocalIP: Any\nLocalPort: 80\nRemotePort: Any\nRemoteIP: Any\nProgram: Any\nInterfaceTypes: Any\nService: Any\nSecurity: NotRequired\nEdge traversal: No\n";
        assert_eq!(parse_netsh_rule(complete).unwrap().name, "Web");
        // Identical duplicate fields are tolerated, conflicting
        // duplicates refuse the record (unchanged semantics).
        assert!(parse_netsh_rule(&format!("{complete}Action: Allow\n")).is_some());
        assert!(parse_netsh_rule(&format!("{complete}Action: Block\n")).is_none());
        // Line-count cap still refuses a padded record.
        assert!(parse_netsh_rule(&format!("{complete}{}", "\n".repeat(300))).is_none());
    }
}
