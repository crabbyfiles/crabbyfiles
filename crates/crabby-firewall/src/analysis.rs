//! Rule-set analysis: port-spec parsing, CIDR containment, evaluation
//! (first-match for ufw/nft/iptables, block-precedence for Windows
//! Defender, last-match for macOS pf), duplicate / shadowed /
//! redundant / conflicting rule
//! detection, local reordering, and JSON import (the inverse of
//! [`crate::rule_to_json`]).
//!
//! Honesty notes: everything here is pure analysis of a rule list.
//! Reordering with [`move_rule`] changes only the local list order; it
//! does NOT change the operating system's firewall. Applying any of
//! this to a real backend still goes through the privileged,
//! confirmation-gated plan/execute path in the crate root, and no
//! function here claims a rule was applied.

use std::net::IpAddr;

use crate::{Action, Backend, Direction, Profile, Protocol, Rule};

// ------------------------------------------------------------ port specs

/// Parse one port spec: `"443"` or an inclusive range `"8000-8010"`.
/// Port 0 and backwards ranges are rejected, as is any non-digit junk
/// (so a spec can never smuggle backend argv syntax).
pub fn parse_port_spec(spec: &str) -> Result<(u16, u16), String> {
    // Length cap before any scanning: the longest canonical spec is
    // "65535-65535"; generous outer padding is still bounded.
    if spec.len() > 128 {
        return Err("port spec is too long".into());
    }
    let spec = spec.trim();
    if spec.is_empty() {
        return Err("port spec is empty".into());
    }
    // Outer padding is UI leniency; internal whitespace/format
    // chars ("8000 - 8010") are not a canonical port spec.
    if spec
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || crate::is_identity_format_char(c))
    {
        return Err("port spec contains whitespace or format characters".into());
    }
    let parse_one = |s: &str| -> Result<u16, String> {
        let s = s.trim();
        // Strict decimal: no sign, no leading zeros, bounded length.
        // The error never echoes the (possibly huge) hostile input.
        if s.is_empty()
            || s.len() > 5
            || !s.bytes().all(|b| b.is_ascii_digit())
            || (s.len() > 1 && s.starts_with('0'))
        {
            return Err("not a port number (1-65535, no leading zeros)".into());
        }
        let n: u32 = s.parse().map_err(|_| "not a port number".to_string())?;
        if n == 0 || n > 65535 {
            return Err(format!("port {n} is out of range (1-65535)"));
        }
        Ok(n as u16)
    };
    match spec.split_once('-') {
        None => {
            let p = parse_one(spec)?;
            Ok((p, p))
        }
        Some((a, b)) => {
            let (a, b) = (parse_one(a)?, parse_one(b)?);
            if a > b {
                return Err(format!("port range {a}-{b} is backwards"));
            }
            Ok((a, b))
        }
    }
}

/// Parse a comma list such as `"80,443,8000-8010"` into ranges,
/// rejecting duplicates/overlaps so the UI can show one clear error.
/// Hard cap on port-list entries: overlap checking stays
/// O(n log n) (sort + adjacent scan), never quadratic in input size.
pub const MAX_PORT_LIST: usize = 1024;

pub fn parse_port_list(spec: &str) -> Result<Vec<(u16, u16)>, String> {
    // Total-length cap as well as the entry cap: 1024 maximal specs
    // plus separators fit well inside this.
    if spec.len() > 16 * 1024 {
        return Err("port list is too long".into());
    }
    if spec.matches(',').count() >= MAX_PORT_LIST {
        return Err(format!("port list has more than {MAX_PORT_LIST} entries"));
    }
    let mut out: Vec<(u16, u16)> = Vec::new();
    for part in spec.split(',') {
        out.push(parse_port_spec(part)?);
    }
    if out.is_empty() {
        return Err("port list is empty".into());
    }
    out.sort_unstable();
    for w in out.windows(2) {
        if w[1].0 <= w[0].1 {
            return Err(format!(
                "port range {}-{} overlaps an earlier entry",
                w[1].0, w[1].1
            ));
        }
    }
    Ok(out)
}

// ------------------------------------------------------------ networks

/// Parse `addr[/prefix]` into (masked network address, prefix length).
/// A bare address is a host route (/32 or /128).
/// Strict CIDR prefix: decimal digits only, no sign, no leading
/// zeros (`+24` / `024` are garbage, not a prefix).
pub(crate) fn parse_prefix_strict(p: &str) -> Option<u32> {
    if p.is_empty()
        || p.len() > 3
        || !p.bytes().all(|b| b.is_ascii_digit())
        || (p.len() > 1 && p.starts_with('0'))
    {
        return None;
    }
    p.parse().ok()
}

/// IPv4-mapped IPv6 (`::ffff:a.b.c.d`) is the same host as the IPv4
/// address; normalise it so family checks cannot be dodged by
/// respelling an IPv4 remote/packet as IPv6 (or vice versa).
fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => ip,
        },
        v4 => v4,
    }
}

pub fn parse_network(s: &str) -> Option<(IpAddr, u8)> {
    // Padded text is not a network spelling: trim leniency here
    // canonicalised spoofed backend text into a trusted remote.
    if s.is_empty()
        || s.len() > 64
        || s.trim() != s
        || s.chars().any(|c| c.is_whitespace() || c.is_control())
        || crate::has_identity_format_char(s)
    {
        return None;
    }
    let (addr, prefix) = match s.split_once('/') {
        Some((a, p)) => (a, Some(u8::try_from(parse_prefix_strict(p)?).ok()?)),
        None => (s, None),
    };
    let ip: IpAddr = addr.parse().ok()?;
    // IPv4-mapped IPv6 normalises to IPv4. A mapped network with a
    // prefix shorter than /96 also covers non-mapped IPv6 space and
    // has no IPv4 equivalent, so it is rejected, not widened.
    if let IpAddr::V6(v6) = ip {
        if let Some(v4) = v6.to_ipv4_mapped() {
            let prefix = prefix.unwrap_or(128);
            if prefix < 96 {
                return None;
            }
            let prefix = prefix - 96;
            return Some((mask_ip(IpAddr::V4(v4), prefix), prefix));
        }
    }
    let max = if ip.is_ipv4() { 32 } else { 128 };
    let prefix = prefix.unwrap_or(max);
    if prefix > max {
        return None;
    }
    Some((mask_ip(ip, prefix), prefix))
}

fn mask_ip(ip: IpAddr, prefix: u8) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => {
            let bits = u32::from(v4);
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix)
            };
            IpAddr::V4((bits & mask).into())
        }
        IpAddr::V6(v6) => {
            let bits = u128::from(v6);
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - prefix)
            };
            IpAddr::V6((bits & mask).into())
        }
    }
}

/// The canonical (host bits cleared) spelling, e.g.
/// `192.168.1.77/24` -> `192.168.1.0/24`. Backends disagree about
/// non-canonical CIDRs; the UI should show/store the canonical form.
pub fn canonical_remote(s: &str) -> Option<String> {
    let (net, prefix) = parse_network(s)?;
    let max = if net.is_ipv4() { 32 } else { 128 };
    if prefix == max {
        Some(net.to_string())
    } else {
        Some(format!("{net}/{prefix}"))
    }
}

pub fn is_canonical_remote(s: &str) -> bool {
    // Strict: padded text is not the canonical spelling.
    canonical_remote(s).is_some_and(|c| c == s)
}

/// Does network `outer` fully contain network `inner`?
/// `None` means "any address" and contains everything; a scoped
/// network never contains "any". IPv4 and IPv6 never contain each other.
pub fn remote_contains(outer: Option<&str>, inner: Option<&str>) -> bool {
    // "Any" contains every *valid* scope, never an unparsable one:
    // claiming containment of junk would let analysis cover a rule
    // whose scope nobody understood.
    if let Some(inner) = inner {
        if parse_network(inner).is_none() {
            return false;
        }
    }
    let Some(outer) = outer else { return true };
    let Some(inner) = inner else { return false };
    let (Some((onet, opfx)), Some((inet, ipfx))) = (parse_network(outer), parse_network(inner))
    else {
        return false;
    };
    if onet.is_ipv4() != inet.is_ipv4() || opfx > ipfx {
        return false;
    }
    mask_ip(inet, opfx) == onet
}

/// Do two remote scopes share at least one address?
pub fn remote_overlaps(a: Option<&str>, b: Option<&str>) -> bool {
    remote_contains(a, b) || remote_contains(b, a)
}

pub fn remote_contains_ip(remote: Option<&str>, ip: IpAddr) -> bool {
    let ip = normalize_ip(ip);
    match remote {
        None => true,
        Some(r) => match parse_network(r) {
            Some((net, pfx)) => net.is_ipv4() == ip.is_ipv4() && mask_ip(ip, pfx) == net,
            None => false,
        },
    }
}

// ------------------------------------------------------------ coverage

/// Does protocol `a` match every packet protocol `b` matches?
pub fn protocol_covers(a: Protocol, b: Protocol) -> bool {
    match a {
        Protocol::Any => true,
        Protocol::TcpUdp => matches!(b, Protocol::Tcp | Protocol::Udp | Protocol::TcpUdp),
        _ => a == b,
    }
}

pub fn protocol_overlaps(a: Protocol, b: Protocol) -> bool {
    protocol_covers(a, b) || protocol_covers(b, a)
}

fn profile_covers(a: Profile, b: Profile) -> bool {
    a == Profile::All || a == b
}

/// Profiles overlap when either is All or they are equal. (Conflict
/// detection needs overlap, not coverage: a Home rule and an
/// All-profiles rule do collide on Home.)
fn profile_overlaps(a: Profile, b: Profile) -> bool {
    a == Profile::All || b == Profile::All || a == b
}

/// Scope coverage, deliberately conservative: a port rule only covers
/// port rules, an app rule only covers the same app. Cross-scope
/// coverage (app rule vs port rule) depends on which process owns a
/// socket, which a static list cannot know, so it is never claimed.
/// App identity: exact, except Windows Defender rules where
/// paths are case-insensitive. Case-folding on Linux would
/// claim `/Bin/App` shadows the distinct `/bin/app`.
fn same_app(a: &Rule, b: &Rule, x: &str, y: &str) -> bool {
    if a.backend == Backend::WindowsDefender && b.backend == Backend::WindowsDefender {
        x.eq_ignore_ascii_case(y)
    } else {
        x == y
    }
}

fn scope_covers(a: &Rule, b: &Rule) -> bool {
    match (&a.app, &b.app) {
        (Some(x), Some(y)) => same_app(a, b, x, y),
        (None, None) => match (a.ports, b.ports) {
            (Some((a1, a2)), Some((b1, b2))) => a1 <= b1 && b2 <= a2,
            (None, _) => true,
            (Some(_), None) => false,
        },
        _ => false,
    }
}

/// A rule whose scope fields are mutually coherent and
/// representable. Incoherent rules (port 0, backwards range,
/// app+port, ICMP ports, invalid remote, no backend) match no
/// well-defined packet set, so they neither cover nor are covered.
/// Backend-expressibility: a rule the named backend cannot
/// express matches no well-defined packet set on that plane
/// (Windows Forward/Limit/Log, Mac Limit/Log/outbound/
/// remote-scope, Linux app scope, iptables IPv6 remote:
/// iptables is the IPv4 tool, ip6tables is a different plane
/// this model does not claim). A Forward rule with a remote
/// scope is likewise unrepresentable in this model: the remote
/// could be the source or the destination, and cover/effective
/// claims built on either reading could be wrong.
pub(crate) fn backend_coherent(r: &Rule) -> bool {
    if r.direction == Direction::Forward && r.remote.is_some() {
        return false;
    }
    match r.backend {
        Backend::None => false,
        Backend::WindowsDefender => {
            !matches!(r.action, Action::Limit | Action::Log) && r.direction != Direction::Forward
        }
        Backend::MacPf => {
            !matches!(r.action, Action::Limit | Action::Log)
                && r.direction == Direction::Inbound
                && r.remote.is_none()
        }
        // UFW application profiles (OpenSSH, Nginx Full) are a
        // real app-scoped plane whose port set lives in the
        // editable profile definition: coherent as app scope
        // (Possible match, same-profile cover), never guessed
        // as a port range and never invisible. nftables has
        // no app scope.
        Backend::Ufw => true,
        Backend::Nftables => r.app.is_none(),
        Backend::Iptables => {
            r.app.is_none()
                && r.remote
                    .as_deref()
                    .is_none_or(|remote| parse_network(remote).is_some_and(|(ip, _)| ip.is_ipv4()))
        }
    }
}

fn coherent_rule(r: &Rule) -> bool {
    backend_coherent(r)
        && !(r.app.is_some() && r.ports.is_some())
        && r.ports.is_none_or(|(a, b)| a >= 1 && a <= b)
        && !(r.protocol == Protocol::Icmp && r.ports.is_some())
        && r.app.as_deref().is_none_or(|app| {
            app.len() <= 4096
                && !app.is_empty()
                && app.trim() == app
                && !app.chars().any(|c| c.is_control() || c == '"')
                && !crate::has_identity_format_char(app)
        })
        && r.remote.as_deref().is_none_or(crate::valid_remote)
}

/// True when every packet `b` could match is already matched by `a`
/// (assuming `a` comes first). Direction must be identical: an inbound
/// rule never shadows an outbound one. Disabled and non-terminal
/// (`Log`, and `Limit` whose rate-limit verdict does not settle the
/// packet the way Allow/Block do) rules cover nothing. This is a
/// scope-coverage primitive; [`analyze_rules`] additionally refuses
/// to turn coverage into a shadow/conflict finding on backends that
/// are not first-match (Windows Defender, macOS pf).
pub fn rule_covers(a: &Rule, b: &Rule) -> bool {
    // Different backends are different enforcement planes.
    a.enabled
        && b.enabled
        && a.action != Action::Log
        && a.action != Action::Limit
        && coherent_rule(a)
        && coherent_rule(b)
        && a.backend == b.backend
        && a.direction == b.direction
        && profile_covers(a.profile, b.profile)
        // Protocol coverage in packet space, not label space:
        // a port-scoped Any rule matches exactly TCP+UDP, so a
        // TCP+UDP rule covers it (and vice versa), which label
        // coverage (`protocol_covers`) denied in one direction.
        && proto_mask(a.protocol, a.ports.is_some())
            & proto_mask(b.protocol, b.ports.is_some())
            == proto_mask(b.protocol, b.ports.is_some())
        && scope_covers(a, b)
        && remote_contains(a.remote.as_deref(), b.remote.as_deref())
}

fn same_scope(a: &Rule, b: &Rule) -> bool {
    a.direction == b.direction
        && a.profile == b.profile
        && a.protocol == b.protocol
        && a.ports == b.ports
        && match (&a.app, &b.app) {
            (Some(x), Some(y)) => same_app(a, b, x, y),
            (None, None) => true,
            _ => false,
        }
        && match (&a.remote, &b.remote) {
            (Some(x), Some(y)) => {
                canonical_remote(x).is_some() && canonical_remote(x) == canonical_remote(y)
            }
            (None, None) => true,
            _ => false,
        }
}

// ------------------------------------------------------------ findings

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FindingKind {
    /// Identical scope and verdict as an earlier enabled rule.
    Duplicate,
    /// Fully covered by an earlier rule with the same verdict:
    /// unreachable, but harmless.
    Redundant,
    /// Fully covered by an earlier rule with a different verdict:
    /// this rule can never take effect. Usually a mistake.
    Shadowed,
    /// Partially overlaps an earlier rule with a different verdict:
    /// the outcome depends on order for the overlapping traffic.
    Conflict,
}

impl FindingKind {
    pub fn label(self) -> &'static str {
        match self {
            FindingKind::Duplicate => "Duplicate",
            FindingKind::Redundant => "Redundant",
            FindingKind::Shadowed => "Shadowed (never applies)",
            FindingKind::Conflict => "Order-dependent conflict",
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct RuleFinding {
    pub kind: FindingKind,
    /// Index of the earlier rule.
    pub earlier: usize,
    /// Index of the affected later rule.
    pub later: usize,
    pub message: String,
}
impl std::fmt::Debug for RuleFinding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // `message` is a pub field carrying rule names: redact
        // secrets before capping, never dump it whole.
        let message =
            crate::sanitize_untrusted(&crate::bundle::redact_before_cap(&self.message, 256), 256);
        f.debug_struct("RuleFinding")
            .field("kind", &self.kind)
            .field("earlier", &self.earlier)
            .field("later", &self.later)
            .field("message", &message)
            .finish()
    }
}

/// Pairwise analysis is inherently O(n^2); cap the work so a hostile
/// or merely huge ruleset cannot make analysis (called per UI frame)
/// unbounded. Rules past the cap are not analysed — callers that
/// surface findings must say so (see `bundle::analyze`).
pub const MAX_ANALYZE_RULES: usize = 4096;

/// Parsed remote scope: `None` = any, `Some(None)` = unparsable
/// (contains/overlaps nothing), `Some(Some(net))` = a network.
/// Precomputed once per rule so the pairwise loop never re-parses
/// CIDR strings O(n^2) times.
type ParsedRemote = Option<Option<(IpAddr, u8)>>;

fn contains_parsed(outer: ParsedRemote, inner: ParsedRemote) -> bool {
    // An unparsable inner scope is contained by nothing, not
    // even "any" (mirrors remote_contains).
    if inner == Some(None) {
        return false;
    }
    let Some(outer) = outer else { return true };
    let Some(inner) = inner else { return false };
    let (Some((onet, opfx)), Some((inet, ipfx))) = (outer, inner) else {
        return false;
    };
    onet.is_ipv4() == inet.is_ipv4() && opfx <= ipfx && mask_ip(inet, opfx) == onet
}

/// Sanitise a rule name for a finding message: secrets are
/// redacted before the cap (a name like `token=...` must not
/// leak its first 64 chars), control, bidi/format and quote
/// characters are escaped (a hostile name must not forge
/// extra finding lines or disguise itself) and the result is capped.
fn sanitize_name_for_message(name: &str) -> String {
    const MAX: usize = 64;
    let redacted = crate::bundle::redact_before_cap(name, MAX);
    let mut out = String::new();
    let mut chars = redacted.chars();
    for c in chars.by_ref().take(MAX) {
        if c.is_control() || c == '\'' || c == '\\' || crate::is_identity_format_char(c) {
            out.push_str(&format!("\\u{{{:x}}}", c as u32));
        } else {
            out.push(c);
        }
    }
    if chars.next().is_some() {
        out.push_str("...");
    }
    out
}

// ------------------------------------------------------------ union cover

/// One cell of a later rule's packet space, for union-coverage
/// analysis: a rule can be unreachable even when no *single*
/// earlier rule covers it, if earlier terminal rules jointly
/// cover it (Allow 80-90 + Allow 91-100 before Block 80-100;
/// TCP + UDP before TCP+UDP; two /25s before their /24;
/// Home + Public before All-profiles). Single-cover analysis
/// reported those as mere order-dependent conflicts, understating
/// a rule that can never take effect.
#[derive(Clone, Copy)]
struct CoverCell {
    /// Bitmask: Home = 1, Public = 2.
    profiles: u8,
    /// Bitmask of concrete protocol atoms: TCP = 1, UDP = 2,
    /// ICMP = 4, every other IP protocol = 8.
    protos: u8,
    ports: (u16, u16),
    remote: ParsedRemote,
}

#[derive(Clone, Copy)]
struct CoverCandidate {
    idx: usize,
    cell: CoverCell,
}

fn profile_mask(p: Profile) -> u8 {
    match p {
        Profile::Home => 1,
        Profile::Public => 2,
        Profile::All => 3,
    }
}

/// Concrete protocol atoms a rule can match. A port-scoped rule
/// matches only TCP/UDP packets (ICMP and other protocols have
/// no ports; see `match_state`), so `Any` + ports is TCP+UDP,
/// while portless `Any` also covers ICMP and other protocols —
/// TCP + UDP + ICMP therefore never covers portless `Any`.
fn proto_mask(p: Protocol, has_ports: bool) -> u8 {
    let mask = match p {
        Protocol::Tcp => 1,
        Protocol::Udp => 2,
        Protocol::TcpUdp => 3,
        Protocol::Icmp => 4,
        Protocol::Any => 15,
    };
    if has_ports {
        mask & 3
    } else {
        mask
    }
}

fn cover_cell(r: &Rule, remote: ParsedRemote) -> CoverCell {
    CoverCell {
        profiles: profile_mask(r.profile),
        protos: proto_mask(r.protocol, r.ports.is_some()),
        ports: r.ports.unwrap_or((1, u16::MAX)),
        remote,
    }
}

fn cell_covers(cand: &CoverCell, cell: &CoverCell) -> bool {
    cand.profiles & cell.profiles == cell.profiles
        && cand.protos & cell.protos == cell.protos
        && cand.ports.0 <= cell.ports.0
        && cell.ports.1 <= cand.ports.1
        && contains_parsed(cand.remote, cell.remote)
}

fn cell_overlaps(a: &CoverCell, b: &CoverCell) -> bool {
    a.profiles & b.profiles != 0
        && a.protos & b.protos != 0
        && a.ports.0 <= b.ports.1
        && b.ports.0 <= a.ports.1
        && (contains_parsed(a.remote, b.remote) || contains_parsed(b.remote, a.remote))
}

/// Split a remote scope into two halves whose union is the
/// original. `None` (any address) splits by family; a network
/// splits into its two subnets. A host route cannot split.
fn split_remote(remote: ParsedRemote) -> Option<(ParsedRemote, ParsedRemote)> {
    match remote {
        None => Some((
            Some(Some(("0.0.0.0".parse().ok()?, 0))),
            Some(Some(("::".parse().ok()?, 0))),
        )),
        Some(Some((ip, prefix))) => {
            let max: u8 = if ip.is_ipv4() { 32 } else { 128 };
            if prefix >= max {
                return None;
            }
            let second = match ip {
                IpAddr::V4(v4) => IpAddr::V4((u32::from(v4) | (1u32 << (31 - prefix))).into()),
                IpAddr::V6(v6) => IpAddr::V6((u128::from(v6) | (1u128 << (127 - prefix))).into()),
            };
            Some((
                Some(Some((ip, prefix + 1))),
                Some(Some((second, prefix + 1))),
            ))
        }
        Some(None) => None,
    }
}

/// Exact union-coverage check by recursive cell subdivision:
/// a cell is covered when one candidate covers it whole, or
/// both halves of a split along a dimension where some
/// overlapping candidate is partial are covered. The node
/// budget bounds the work; exhausting it (or finding an
/// uncovered sub-cell) means no coverage is claimed — the
/// check fails closed toward *not* reporting a shadow.
fn union_covers(
    cell: CoverCell,
    cands: &[CoverCandidate],
    budget: &mut usize,
    contributors: &mut Vec<usize>,
) -> bool {
    if *budget == 0 {
        return false;
    }
    *budget -= 1;
    if let Some(c) = cands.iter().find(|c| cell_covers(&c.cell, &cell)) {
        if !contributors.contains(&c.idx) {
            contributors.push(c.idx);
        }
        return true;
    }
    let Some(c) = cands.iter().find(|c| cell_overlaps(&c.cell, &cell)) else {
        return false;
    };
    let cand = c.cell;
    let (mut a, mut b) = (cell, cell);
    if cand.profiles & cell.profiles != cell.profiles {
        a.profiles = cell.profiles & cand.profiles;
        b.profiles = cell.profiles & !cand.profiles;
    } else if cand.protos & cell.protos != cell.protos {
        a.protos = cell.protos & cand.protos;
        b.protos = cell.protos & !cand.protos;
    } else if cand.ports.0 > cell.ports.0 {
        // Overlapping but starting inside the cell.
        a.ports = (cell.ports.0, cand.ports.0 - 1);
        b.ports = (cand.ports.0, cell.ports.1);
    } else if cand.ports.1 < cell.ports.1 {
        a.ports = (cell.ports.0, cand.ports.1);
        b.ports = (cand.ports.1 + 1, cell.ports.1);
    } else {
        // Only the remote scope can still be partial: the
        // candidate network sits strictly inside the cell's.
        let Some((r1, r2)) = split_remote(cell.remote) else {
            return false;
        };
        a.remote = r1;
        b.remote = r2;
    }
    union_covers(a, cands, budget, contributors) && union_covers(b, cands, budget, contributors)
}

/// Candidates considered per later rule and subdivision nodes
/// per check: both caps only ever *withhold* a union finding,
/// never mint one, and keep analysis bounded on hostile lists.
const MAX_UNION_CANDIDATES: usize = 64;
const MAX_UNION_NODES: usize = 512;

/// If the earlier terminal candidates jointly cover `later`,
/// return the contributing rule indices (in rule order).
fn union_contributors(
    later: &Rule,
    later_remote: ParsedRemote,
    cands: &[CoverCandidate],
) -> Option<Vec<usize>> {
    let target = cover_cell(later, later_remote);
    // Cheap necessary conditions first, so the subdivision
    // only runs when coverage is at least dimensionally
    // possible: profile/protocol atom unions and the merged
    // port-interval union must each cover the target's.
    let profiles = cands.iter().fold(0u8, |m, c| m | c.cell.profiles);
    let protos = cands.iter().fold(0u8, |m, c| m | c.cell.protos);
    if profiles & target.profiles != target.profiles || protos & target.protos != target.protos {
        return None;
    }
    let mut intervals: Vec<(u16, u16)> = cands.iter().map(|c| c.cell.ports).collect();
    intervals.sort_unstable();
    let mut reach = target.ports.0;
    for (lo, hi) in intervals {
        if lo > reach {
            break;
        }
        reach = reach.max(hi.saturating_add(1));
        if reach > target.ports.1 {
            break;
        }
    }
    if reach <= target.ports.1 {
        return None;
    }
    let mut budget = MAX_UNION_NODES;
    let mut contributors = Vec::new();
    if union_covers(target, cands, &mut budget, &mut contributors) {
        contributors.sort_unstable();
        Some(contributors)
    } else {
        None
    }
}

/// Analyse an ordered rule list. Shadow/conflict findings assume
/// first-match semantics (ufw/nft/iptables), so they are never
/// emitted for Windows Defender (block takes precedence over allow
/// regardless of order: a later Block is not shadowed by an earlier
/// Allow) or macOS pf (last match wins). Same-verdict duplicate /
/// redundant findings remain valid on those backends: removing the
/// later copy changes nothing. Disabled rules neither shadow nor
/// are reported. `Log` rules are non-terminal in both positions
/// (a later Log still logs; it is never "shadowed"), and an earlier
/// `Limit` covers nothing. On first-match planes a later rule
/// jointly covered by several earlier terminal rules (split by
/// port range, protocol, profile, or CIDR) is likewise reported
/// shadowed/redundant, not merely conflicting; union coverage
/// is never claimed on Windows/pf, from `Limit`/`Log`
/// contributors, or past bounded candidate/node caps. At most
/// one finding is reported per
/// later rule (the earliest covering rule wins; conflicts are only
/// reported when nothing fully covers the rule). At most
/// [`MAX_ANALYZE_RULES`] rules are analysed.
pub fn analyze_rules(rules: &[Rule]) -> Vec<RuleFinding> {
    let rules = &rules[..rules.len().min(MAX_ANALYZE_RULES)];
    let parsed: Vec<ParsedRemote> = rules
        .iter()
        .map(|r| r.remote.as_deref().map(parse_network))
        .collect();
    // Coherence precomputed once per rule, not once per pair.
    let coherent: Vec<bool> = rules.iter().map(coherent_rule).collect();
    // App identity interned once per rule: pairwise string
    // compares of 4096-byte app paths were quadratic in bytes.
    let app_ids: Vec<Option<usize>> = {
        let mut map: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
        rules
            .iter()
            .enumerate()
            .map(|(i, r)| {
                r.app.as_ref().map(|app| {
                    // Never clone unbounded app strings: disabled/
                    // incoherent/over-cap apps get a unique id
                    // (they cover nothing) without interning.
                    if !r.enabled || !coherent[i] || app.len() > 4096 {
                        return usize::MAX - i;
                    }
                    let key = if r.backend == Backend::WindowsDefender {
                        app.to_ascii_lowercase()
                    } else {
                        app.clone()
                    };
                    let next = map.len();
                    *map.entry(key).or_insert(next)
                })
            })
            .collect()
    };
    let scope_covers_id = |a: &Rule, ai: usize, b: &Rule, bi: usize| -> bool {
        match (app_ids[ai], app_ids[bi]) {
            (Some(x), Some(y)) => x == y,
            (None, None) => match (a.ports, b.ports) {
                (Some((a1, a2)), Some((b1, b2))) => a1 <= b1 && b2 <= a2,
                (None, _) => true,
                (Some(_), None) => false,
            },
            _ => false,
        }
    };
    let scope_overlaps_id = |a: &Rule, ai: usize, b: &Rule, bi: usize| -> bool {
        if (a.protocol == Protocol::Icmp && b.ports.is_some())
            || (b.protocol == Protocol::Icmp && a.ports.is_some())
        {
            return false;
        }
        match (app_ids[ai], app_ids[bi]) {
            (Some(x), Some(y)) => x == y,
            (None, None) => match (a.ports, b.ports) {
                (Some((a1, a2)), Some((b1, b2))) => a1 <= b2 && b1 <= a2,
                _ => true,
            },
            // App scope and port scope are different layers
            // (macOS ALF app verdict vs pf port verdict): an
            // app rule between two identical port rules does
            // not make the later copy load-bearing, and vice
            // versa. UFW is the exception: an application
            // profile IS a port set on the same first-match
            // plane, so OpenSSH-Allow vs Block-22 overlap is
            // a real conflict, not silence.
            _ => a.backend == Backend::Ufw || b.backend == Backend::Ufw,
        }
    };
    let first_match_plane = |b: Backend| !matches!(b, Backend::WindowsDefender | Backend::MacPf);
    let mut findings = Vec::new();
    // Rules already found fully covered (duplicate / redundant /
    // shadowed): they never decide a packet, so they must not
    // be cited as the covering, conflicting, or union rule for
    // a later rule. A shadowed Allow between a Block and a
    // later Block otherwise minted a false conflict ("over-
    // lapping traffic follows the earlier rule") for traffic
    // the first Block already decides, and a union-redundant
    // rule was named as the single coverer of a later rule its
    // own coverers jointly shadow. Skipping them also stops
    // duplicate copies from exhausting the union candidate cap.
    let mut unreachable = vec![false; rules.len()];
    for (j, later) in rules.iter().enumerate() {
        if !later.enabled || later.action == Action::Log {
            continue;
        }
        // Incoherent scope (forward+remote, app+port, invalid
        // remote) can never be covered or cover, but it can
        // conflict: skipping it entirely read as "matches
        // nothing" and minted definite verdicts past it.
        let mut conflict: Option<RuleFinding> = None;
        let mut covered = false;
        // Earlier terminal rules overlapping `later`, for the
        // union-coverage check after the single-cover scan.
        // First-match planes only: on Windows (block precedence)
        // and pf (last match) joint coverage by earlier rules
        // does not make a later rule unreachable the same way,
        // so no union claim is made there. `Limit`/`Log` are
        // non-terminal and never count toward coverage.
        let mut union_cands: Vec<CoverCandidate> = Vec::new();
        // Latest intervening opposite-action rule overlapping
        // `later`, computed once per later rule: rescanning
        // i+1..j for every cover candidate made pf analysis
        // cubic (Block x2047 / Allow / Block x2048).
        let latest_pf_opposite: Option<usize> = if later.backend == Backend::MacPf {
            rules[..j]
                .iter()
                .enumerate()
                .rev()
                .find(|(mi, mid)| {
                    mid.enabled
                        && coherent[*mi]
                        && mid.backend == later.backend
                        && mid.direction == later.direction
                        && !matches!(mid.action, Action::Log | Action::Limit)
                        && mid.action != later.action
                        && profile_overlaps(mid.profile, later.profile)
                        && protocol_overlaps(mid.protocol, later.protocol)
                        && scope_overlaps_id(mid, *mi, later, j)
                        && (contains_parsed(parsed[*mi], parsed[j])
                            || contains_parsed(parsed[j], parsed[*mi]))
                })
                .map(|(mi, _)| mi)
        } else {
            None
        };
        for (i, earlier) in rules.iter().enumerate().take(j) {
            if !earlier.enabled || earlier.action == Action::Log || unreachable[i] {
                continue;
            }
            // A Limit covers nothing (over-rate traffic falls
            // through), but it does conflict: some matching
            // traffic is rate-allowed before the later verdict.
            // Different verdicts on a non-first-match backend are
            // decided by that backend's precedence, not by order:
            // no shadowed/conflict claim is made for such pairs.
            // pf is last-match: a same-verdict earlier rule does
            // NOT make the later copy removable when an opposite
            // rule between them overlaps the later scope (Block /
            // Allow / Block: removing the last Block opens it).
            // Cover candidate first: the pf intervening scan is
            // O(n) per pair and must not run for pairs that do
            // not even cover (that made analysis cubic).
            let cover_candidate = coherent[i]
                && coherent[j]
                && earlier.action != Action::Limit
                && earlier.backend == later.backend
                && earlier.direction == later.direction
                && profile_covers(earlier.profile, later.profile)
                // Packet-space protocol coverage, as in
                // `rule_covers`: TCP+UDP covers Any-with-ports.
                && proto_mask(earlier.protocol, earlier.ports.is_some())
                    & proto_mask(later.protocol, later.ports.is_some())
                    == proto_mask(later.protocol, later.ports.is_some())
                && scope_covers_id(earlier, i, later, j)
                && contains_parsed(parsed[i], parsed[j]);
            // Union cells model ports as a range (portless =
            // 1-65535): only port-scope vs port-scope or
            // same-app pairs may enter, or an OpenSSH profile
            // would union-"shadow" every port rule.
            if union_cands.len() < MAX_UNION_CANDIDATES
                && coherent[i]
                && coherent[j]
                && ((earlier.app.is_none() && later.app.is_none())
                    || (earlier.app.is_some() && app_ids[i].is_some() && app_ids[i] == app_ids[j]))
                && matches!(earlier.action, Action::Allow | Action::Block)
                && first_match_plane(earlier.backend)
                && earlier.backend == later.backend
                && earlier.direction == later.direction
                && profile_overlaps(earlier.profile, later.profile)
                && scope_overlaps_id(earlier, i, later, j)
            {
                let cand = CoverCandidate {
                    idx: i,
                    cell: cover_cell(earlier, parsed[i]),
                };
                if cell_overlaps(&cand.cell, &cover_cell(later, parsed[j])) {
                    union_cands.push(cand);
                }
            }
            let pf_intervening_opposite = cover_candidate
                && earlier.backend == Backend::MacPf
                && earlier.action == later.action
                && latest_pf_opposite.is_some_and(|mi| mi > i);
            let order_decides = (earlier.action == later.action && !pf_intervening_opposite)
                || first_match_plane(earlier.backend);
            if order_decides && cover_candidate {
                let kind = if earlier.action == later.action {
                    if same_scope(earlier, later) {
                        FindingKind::Duplicate
                    } else {
                        FindingKind::Redundant
                    }
                } else {
                    FindingKind::Shadowed
                };
                findings.push(RuleFinding {
                    kind,
                    earlier: i,
                    later: j,
                    message: format!(
                        "'{}' ({}) is {} by earlier rule '{}' ({}): {}",
                        sanitize_name_for_message(&later.name),
                        later.action.label(),
                        match kind {
                            FindingKind::Duplicate => "a duplicate of",
                            FindingKind::Redundant => "already covered by",
                            _ => "shadowed",
                        },
                        sanitize_name_for_message(&earlier.name),
                        earlier.action.label(),
                        match kind {
                            FindingKind::Shadowed =>
                                "it can never take effect; move it above or remove it",
                            _ => "removing it changes nothing",
                        },
                    ),
                });
                covered = true;
                unreachable[j] = true;
                break;
            }
            if conflict.is_none()
                && earlier.action != later.action
                // Limit before Allow: under-rate is allowed,
                // over-rate falls through to the Allow. The
                // verdict is Allow either way, not a conflict.
                && !(earlier.action == Action::Limit && later.action == Action::Allow)
                && earlier.action != Action::Log
                && first_match_plane(earlier.backend)
                && earlier.backend == later.backend
                && earlier.direction == later.direction
                && profile_overlaps(earlier.profile, later.profile)
                && protocol_overlaps(earlier.protocol, later.protocol)
                && scope_overlaps_id(earlier, i, later, j)
                && (contains_parsed(parsed[i], parsed[j])
                    || contains_parsed(parsed[j], parsed[i])
                    // Forward+remote: the unmodelled other side
                    // may overlap any remote scope.
                    || (earlier.direction == Direction::Forward && earlier.remote.is_some())
                    || (later.direction == Direction::Forward && later.remote.is_some()))
            {
                conflict = Some(RuleFinding {
                    kind: FindingKind::Conflict,
                    earlier: i,
                    later: j,
                    message: format!(
                        "'{}' ({}) partially overlaps earlier '{}' ({}); \
                         overlapping traffic follows the earlier rule",
                        sanitize_name_for_message(&later.name),
                        later.action.label(),
                        sanitize_name_for_message(&earlier.name),
                        earlier.action.label(),
                    ),
                });
            }
        }
        if !covered && !union_cands.is_empty() {
            if let Some(contributors) = union_contributors(later, parsed[j], &union_cands) {
                // Jointly covered by earlier terminal rules:
                // the later rule can never take effect. All
                // contributors sharing its verdict makes it
                // redundant; any different verdict (including a
                // later Limit, which no terminal rule shares)
                // makes it shadowed.
                let kind = if contributors
                    .iter()
                    .all(|&i| rules[i].action == later.action)
                {
                    FindingKind::Redundant
                } else {
                    FindingKind::Shadowed
                };
                let names: Vec<String> = contributors
                    .iter()
                    .take(3)
                    .map(|&i| format!("'{}'", sanitize_name_for_message(&rules[i].name)))
                    .collect();
                let mut who = names.join(", ");
                if contributors.len() > 3 {
                    who.push_str(&format!(" and {} more", contributors.len() - 3));
                }
                let message = if contributors.len() == 1 {
                    format!(
                        "'{}' ({}) is {} by earlier rule {} ({}): {}",
                        sanitize_name_for_message(&later.name),
                        later.action.label(),
                        match kind {
                            FindingKind::Redundant => "already covered",
                            _ => "shadowed",
                        },
                        who,
                        rules[contributors[0]].action.label(),
                        match kind {
                            FindingKind::Shadowed =>
                                "it can never take effect; move it above or remove it",
                            _ => "removing it changes nothing",
                        },
                    )
                } else {
                    format!(
                        "'{}' ({}) is {} by the combination of {} earlier rules ({}): \
                         together they match every packet it could match; {}",
                        sanitize_name_for_message(&later.name),
                        later.action.label(),
                        match kind {
                            FindingKind::Redundant => "already covered",
                            _ => "shadowed",
                        },
                        contributors.len(),
                        who,
                        match kind {
                            FindingKind::Shadowed =>
                                "it can never take effect; move it above or remove it",
                            _ => "removing it changes nothing",
                        },
                    )
                };
                findings.push(RuleFinding {
                    kind,
                    earlier: contributors[0],
                    later: j,
                    message,
                });
                covered = true;
                unreachable[j] = true;
            }
        }
        if !covered {
            if let Some(f) = conflict {
                findings.push(f);
            }
        }
    }
    findings
}

// ------------------------------------------------------------ evaluation

/// A packet/flow to test against a rule list ("would this be allowed?").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Packet {
    pub direction: Direction,
    /// Concrete protocol: Tcp, Udp or Icmp (TcpUdp/Any never match).
    pub protocol: Protocol,
    pub port: Option<u16>,
    pub remote: Option<IpAddr>,
    pub profile: Profile,
}

/// How a rule relates to a packet given only the known fields.
#[derive(Clone, Copy, PartialEq, Eq)]
enum MatchState {
    /// Definitely matches.
    Definite,
    /// Could match: an app-scoped rule (the packet does not say
    /// which process owns it) or a remote-scoped rule when the
    /// packet remote is unknown.
    Possible,
    /// Definitely does not match a known field.
    No,
}

fn match_state(r: &Rule, packet: &Packet) -> MatchState {
    // Limit is non-terminal: under-rate traffic is allowed,
    // over-rate falls through to later rules, so a matching
    // Limit leaves the verdict unknown exactly like a possible
    // match (never the deciding rule).
    if !r.enabled
        || r.action == Action::Log
        || r.direction != packet.direction
        || !profile_covers(r.profile, packet.profile)
        || !protocol_covers(r.protocol, packet.protocol)
    {
        return MatchState::No;
    }
    // Incoherent scope (forward+remote, UFW profile handled as
    // app scope, app+port, invalid remote, backend-inexpressible
    // shape) is UNKNOWN scope, not "matches nothing": it can
    // only ever be a Possible match, so a definite verdict is
    // never claimed past it. Known-field exclusions that do
    // not depend on the unmodelled dimension still apply.
    let coherent = coherent_rule(r);
    if r.app.is_none() {
        let ports_valid = r.ports.is_none_or(|(a, b)| a >= 1 && a <= b);
        if ports_valid && r.protocol != Protocol::Icmp {
            match (r.ports, packet.port) {
                (Some((a, b)), Some(p)) if !(a <= p && p <= b) => return MatchState::No,
                (Some(_), None) => return MatchState::No,
                _ => {}
            }
        }
    }
    let remote_unknown_side = r.direction == Direction::Forward && r.remote.is_some();
    let remote_invalid = r
        .remote
        .as_deref()
        .is_some_and(|remote| !crate::valid_remote(remote));
    let remote_state = if remote_unknown_side || remote_invalid {
        MatchState::Possible
    } else {
        match packet.remote {
            Some(ip) => {
                if remote_contains_ip(r.remote.as_deref(), ip) {
                    MatchState::Definite
                } else {
                    MatchState::No
                }
            }
            // Unknown remote: a remote-scoped rule may or may not match.
            None if r.remote.is_some() => MatchState::Possible,
            None => MatchState::Definite,
        }
    };
    if remote_state == MatchState::No {
        return MatchState::No;
    }
    if r.app.is_some()
        || remote_state == MatchState::Possible
        || r.action == Action::Limit
        || !coherent
    {
        MatchState::Possible
    } else {
        MatchState::Definite
    }
}

/// The enabled, terminal rule that decides `packet`, under the
/// backend's own semantics: first match for ufw/nft/iptables,
/// block-precedence for Windows Defender (a matching Block wins
/// over an Allow regardless of order), last match for macOS pf.
/// `Log` rules are skipped (non-terminal).
///
/// `None` means no definite verdict is representable: either no
/// rule matched (the profile default policy decides), the packet
/// itself is incoherent, the list mixes backends (two enforcement
/// planes), or an app-scoped / remote-scoped rule that could match
/// the known fields leaves the outcome unknown (e.g. an app Allow
/// before a port Block: the packet may belong to that app).
pub fn effective_rule<'a>(rules: &'a [Rule], packet: &Packet) -> Option<&'a Rule> {
    if !matches!(
        packet.protocol,
        Protocol::Tcp | Protocol::Udp | Protocol::Icmp
    ) {
        return None; // a real packet has one concrete protocol
    }
    if packet.profile == Profile::All || packet.port == Some(0) {
        // Profile::All is a rule scope, not a concrete packet
        // profile, and port 0 is not a real packet port.
        return None;
    }
    // ICMP has no port; a TCP/UDP packet always has one. An
    // incoherent packet has no well-defined verdict.
    match packet.protocol {
        Protocol::Icmp if packet.port.is_some() => return None,
        Protocol::Tcp | Protocol::Udp if packet.port.is_none() => return None,
        _ => {}
    }
    if rules.len() > MAX_ANALYZE_RULES {
        return None; // verdict over an unbounded list is not claimed
    }
    // A mixed-backend list is two enforcement planes; there is no
    // single verdict across them. App rules count: they are part
    // of their plane even though a packet cannot confirm them.
    let mut plane: Option<Backend> = None;
    for r in rules
        .iter()
        .filter(|r| r.enabled && r.action != Action::Log)
    {
        match plane {
            None => plane = Some(r.backend),
            Some(b) if b != r.backend => return None,
            _ => {}
        }
    }
    let backend = plane?;
    let states: Vec<MatchState> = rules.iter().map(|r| match_state(r, packet)).collect();
    match backend {
        Backend::WindowsDefender => {
            // Block precedence: a definite Block decides the packet
            // even if an Allow (definite or merely possible) also
            // matches. Without one, a definite Allow decides
            // unless a possible Block could also match; a
            // possible Allow (app/remote-scoped) does not change
            // the verdict, exactly as on macOS below.
            if let Some(r) = rules
                .iter()
                .zip(&states)
                .find(|(r, st)| **st == MatchState::Definite && r.action == Action::Block)
                .map(|(r, _)| r)
            {
                return Some(r);
            }
            if rules
                .iter()
                .zip(&states)
                .any(|(r, st)| *st == MatchState::Possible && r.action != Action::Allow)
            {
                return None;
            }
            rules
                .iter()
                .zip(&states)
                .find(|(_, st)| **st == MatchState::Definite)
                .map(|(r, _)| r)
        }
        Backend::MacPf => {
            // Two layers share this backend: Application Firewall
            // per-app rules (Possible: packet has no app identity)
            // and pf port rules (Definite). An app Block anywhere
            // overrides a pf Allow for that app, so a definite
            // Allow with any opposite Possible is unknown; a
            // definite Block decides regardless. A same-action
            // Possible does not change the verdict.
            let last_definite = states.iter().rposition(|st| *st == MatchState::Definite)?;
            let verdict = rules[last_definite].action;
            if verdict == Action::Allow
                && rules
                    .iter()
                    .zip(&states)
                    .any(|(r, st)| *st == MatchState::Possible && r.action != verdict)
            {
                return None;
            }
            Some(&rules[last_definite])
        }
        _ => {
            // First match wins; a possible match before the
            // first definite one leaves the verdict unknown
            // only when its verdict differs (a possible app
            // Allow before a definite port Allow is Allow
            // either way; a possible Limit still blocks the
            // claim, since its rate-limit effect is unknown).
            let mut possible: Vec<Action> = Vec::new();
            for (r, st) in rules.iter().zip(&states) {
                match st {
                    MatchState::Definite => {
                        return if possible.iter().all(|a| *a == r.action) {
                            Some(r)
                        } else {
                            None
                        };
                    }
                    MatchState::Possible => possible.push(r.action),
                    MatchState::No => {}
                }
            }
            None
        }
    }
}

// ------------------------------------------------------------ ordering

/// Move the rule at `from` to position `to` in the local list.
/// This is list editing only: it does not touch the OS firewall,
/// and backends that support reorder still need a privileged,
/// confirmed apply step before the new order means anything.
pub fn move_rule(rules: &mut Vec<Rule>, from: usize, to: usize) -> Result<(), String> {
    if from >= rules.len() || to >= rules.len() {
        return Err(format!(
            "cannot move rule {from} to {to}: list has {} rules",
            rules.len()
        ));
    }
    if from == to {
        return Ok(());
    }
    let rule = rules.remove(from);
    rules.insert(to, rule);
    Ok(())
}

// ------------------------------------------------------------ JSON import

/// Minimal JSON value reader for exactly the shape [`crate::rule_to_json`]
/// emits (flat object, string/bool/null/[u16,u16] values). Not a
/// general JSON parser; anything outside that shape is an error.
struct JsonReader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonReader<'a> {
    fn ws(&mut self) {
        // JSON whitespace only: is_ascii_whitespace also
        // admits form feed, which is not JSON.
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\n' | b'\r')
        {
            self.pos += 1;
        }
    }
    fn peek(&mut self) -> Option<u8> {
        self.ws();
        self.bytes.get(self.pos).copied()
    }
    fn expect(&mut self, b: u8) -> Result<(), String> {
        if self.peek() == Some(b) {
            self.pos += 1;
            Ok(())
        } else {
            Err(format!("expected '{}' at byte {}", b as char, self.pos))
        }
    }
    fn string(&mut self) -> Result<String, String> {
        self.expect(b'"')?;
        let mut out = String::new();
        loop {
            let b = *self.bytes.get(self.pos).ok_or("unterminated JSON string")?;
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let e = *self.bytes.get(self.pos).ok_or("unterminated escape")?;
                    self.pos += 1;
                    match e {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'u' => {
                            let hex = self
                                .bytes
                                .get(self.pos..self.pos + 4)
                                .ok_or("short \\u escape")?;
                            let hex = std::str::from_utf8(hex).map_err(|_| "bad \\u escape")?;
                            if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                                return Err("bad \\u escape".into());
                            }
                            let code =
                                u32::from_str_radix(hex, 16).map_err(|_| "bad \\u escape")?;
                            self.pos += 4;
                            if (0xD800..0xDC00).contains(&code) {
                                // High surrogate: a low-surrogate
                                // \u escape must follow.
                                if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                    return Err("lone high surrogate in \\u escape".into());
                                }
                                let hex2 = self
                                    .bytes
                                    .get(self.pos + 2..self.pos + 6)
                                    .ok_or("short \\u escape")?;
                                let hex2 =
                                    std::str::from_utf8(hex2).map_err(|_| "bad \\u escape")?;
                                if !hex2.bytes().all(|b| b.is_ascii_hexdigit()) {
                                    return Err("bad \\u escape".into());
                                }
                                let low =
                                    u32::from_str_radix(hex2, 16).map_err(|_| "bad \\u escape")?;
                                if !(0xDC00..0xE000).contains(&low) {
                                    return Err("bad low surrogate in \\u escape".into());
                                }
                                self.pos += 6;
                                let c = 0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00);
                                out.push(char::from_u32(c).ok_or("bad \\u code point")?);
                            } else {
                                out.push(char::from_u32(code).ok_or("bad \\u code point")?);
                            }
                        }
                        _ => return Err("unknown JSON escape".into()),
                    }
                }
                b if b < 0x20 => return Err("raw control character in JSON string".into()),
                _ => {
                    // Reassemble UTF-8: copy the full char.
                    let start = self.pos - 1;
                    let mut end = self.pos;
                    while end < self.bytes.len() && (self.bytes[end] & 0xC0) == 0x80 {
                        end += 1;
                    }
                    let s = std::str::from_utf8(&self.bytes[start..end])
                        .map_err(|_| "invalid UTF-8 in JSON string")?;
                    out.push_str(s);
                    self.pos = end;
                }
            }
        }
    }
    fn literal(&mut self, lit: &str) -> Result<(), String> {
        self.ws();
        if self.bytes[self.pos..].starts_with(lit.as_bytes()) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err(format!("expected {lit} at byte {}", self.pos))
        }
    }
    fn number(&mut self) -> Result<u32, String> {
        self.ws();
        let start = self.pos;
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
            self.pos += 1;
        }
        if start == self.pos {
            return Err(format!("expected number at byte {start}"));
        }
        if self.pos - start > 1 && self.bytes[start] == b'0' {
            return Err("leading zeros are not valid JSON numbers".into());
        }
        std::str::from_utf8(&self.bytes[start..self.pos])
            .unwrap()
            .parse()
            .map_err(|_| "number out of range".to_string())
    }
}

fn backend_from_label(s: &str) -> Option<Backend> {
    match s {
        "ufw" => Some(Backend::Ufw),
        "nftables" => Some(Backend::Nftables),
        "iptables" => Some(Backend::Iptables),
        "Windows Defender Firewall" => Some(Backend::WindowsDefender),
        "macOS pf" => Some(Backend::MacPf),
        "none detected" => Some(Backend::None),
        _ => None,
    }
}

/// Bounded, escaped excerpt of an untrusted value for an error
/// message: errors must never echo an unbounded hostile string,
/// and secrets are redacted before the cap so an excerpt cannot
/// leak the first half of a credential that straddles it.
fn error_excerpt(s: &str) -> String {
    const MAX: usize = 32;
    let redacted = crate::bundle::redact_before_cap(s, MAX);
    let mut out = String::from("'");
    let mut chars = redacted.chars();
    for c in chars.by_ref().take(MAX) {
        if c.is_control() || c == '\'' || c == '\\' || crate::is_identity_format_char(c) {
            out.push_str(&format!("\\u{{{:x}}}", c as u32));
        } else {
            out.push(c);
        }
    }
    if chars.next().is_some() {
        out.push_str("...");
    }
    out.push('\'');
    out
}

/// Mint a fresh local id for an imported rule. The supplied id is
/// never adopted: it may name an existing OS rule (`windows:...`)
/// that this import is not. The id is namespaced `import:`, carries
/// a content hash (FNV-1a over the rule fields, no hash crate) and
/// a process counter so repeated imports stay distinct.
fn mint_import_id(rule: &Rule, supplied: &str) -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(1);
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    let mut feed = |bytes: &[u8]| {
        for &b in bytes {
            hash ^= u64::from(b);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
        hash ^= 0xff;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    };
    // Per-process 128-bit OS-CSPRNG nonce: without it the
    // counter restarts at 1 and re-importing the same rule in
    // a new session mints the identical id, making id-addressed
    // operations ambiguous across sessions. Time+pid was
    // predictable (and collides across pid namespaces at equal
    // clock readings), letting a planted id pre-claim the
    // import's identity; the fallback below is uniqueness-only
    // and used only if the OS RNG is unavailable.
    {
        use std::sync::OnceLock;
        static NONCE: OnceLock<u128> = OnceLock::new();
        let nonce = *NONCE.get_or_init(crate::bundle::os_random_u128);
        feed(&nonce.to_be_bytes());
    }
    feed(rule.name.as_bytes());
    feed(rule.action.label().as_bytes());
    feed(rule.direction.label().as_bytes());
    feed(rule.protocol.label().as_bytes());
    feed(rule.profile.label().as_bytes());
    feed(rule.backend.label().as_bytes());
    feed(if rule.enabled { b"1" } else { b"0" });
    if let Some((a, b)) = rule.ports {
        feed(&a.to_be_bytes());
        feed(&b.to_be_bytes());
    }
    if let Some(app) = &rule.app {
        feed(app.as_bytes());
    }
    if let Some(remote) = &rule.remote {
        feed(remote.as_bytes());
    }
    loop {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let id = format!("import:{hash:016x}-{n}");
        if id != supplied {
            return id;
        }
    }
}

/// Import one rule from [`crate::rule_to_json`] output. The imported
/// rule is validated with [`Rule::validate`]; backend handles/numbers
/// are not part of the JSON shape and come back as `None`, and the
/// supplied id is discarded in favour of a freshly minted local
/// `import:` id, so an imported rule is a new-rule template, never
/// a claim about (or alias for) an existing OS rule.
pub fn rule_from_json(text: &str) -> Result<Rule, String> {
    if text.len() > 64 * 1024 {
        return Err("rule JSON exceeds 64 KiB limit".into());
    }
    let mut r = JsonReader {
        bytes: text.as_bytes(),
        pos: 0,
    };
    let mut id = None;
    let mut name = None;
    let mut enabled = None;
    let mut action = None;
    let mut direction = None;
    let mut protocol = None;
    let mut ports = None;
    let mut app = None;
    let mut remote = None;
    let mut profile = None;
    let mut backend = None;
    // Fields whose value may legitimately be null still must be
    // present: a truncated import must not default to an enabled,
    // all-profiles rule.
    let (mut seen_ports, mut seen_app, mut seen_remote) = (false, false, false);

    r.expect(b'{')?;
    if r.peek() == Some(b'}') {
        r.pos += 1;
    } else {
        let mut seen: Vec<String> = Vec::new();
        loop {
            let key = r.string()?;
            // Duplicate keys must never silently overwrite (a second
            // "action" flipping Allow->Block is exactly the attack).
            if seen.contains(&key) {
                return Err(format!("duplicate rule field {}", error_excerpt(&key)));
            }
            seen.push(key.clone());
            r.expect(b':')?;
            match key.as_str() {
                "id" => id = Some(r.string()?),
                "name" => name = Some(r.string()?),
                "enabled" => {
                    if r.literal("true").is_ok() {
                        enabled = Some(true);
                    } else {
                        r.literal("false")?;
                        enabled = Some(false);
                    }
                }
                "action" => {
                    action = Some(match r.string()?.as_str() {
                        "Allow" => Action::Allow,
                        "Block" => Action::Block,
                        "Limit" => Action::Limit,
                        "Log" => Action::Log,
                        other => return Err(format!("unknown action {}", error_excerpt(&other))),
                    })
                }
                "direction" => {
                    direction = Some(match r.string()?.as_str() {
                        "Inbound" => Direction::Inbound,
                        "Outbound" => Direction::Outbound,
                        "Forward" => Direction::Forward,
                        other => {
                            return Err(format!("unknown direction {}", error_excerpt(&other)))
                        }
                    })
                }
                "protocol" => {
                    // Inverse of rule_to_json: exact label spellings
                    // only, like every other field. Protocol::parse
                    // leniency (padded/lowercase/aliases) is for
                    // backend tokens, not this JSON shape.
                    let s = r.string()?;
                    protocol = Some(match s.as_str() {
                        "TCP" => Protocol::Tcp,
                        "UDP" => Protocol::Udp,
                        "TCP+UDP" => Protocol::TcpUdp,
                        "ICMP" => Protocol::Icmp,
                        "Any" => Protocol::Any,
                        _ => return Err(format!("unknown protocol {}", error_excerpt(&s))),
                    });
                }
                "ports" => {
                    seen_ports = true;
                    if r.literal("null").is_err() {
                        r.expect(b'[')?;
                        let a = r.number()?;
                        r.expect(b',')?;
                        let b = r.number()?;
                        r.expect(b']')?;
                        let conv =
                            |n: u32| u16::try_from(n).map_err(|_| format!("port {n} out of range"));
                        ports = Some((conv(a)?, conv(b)?));
                    }
                }
                "app" => {
                    seen_app = true;
                    if r.literal("null").is_err() {
                        app = Some(r.string()?);
                    }
                }
                "remote" => {
                    seen_remote = true;
                    if r.literal("null").is_err() {
                        remote = Some(r.string()?);
                    }
                }
                "profile" => {
                    profile = Some(match r.string()?.as_str() {
                        "Home" => Profile::Home,
                        "Public" => Profile::Public,
                        // Exact Profile::label() only, like
                        // protocol: the "All" alias is not
                        // the shape rule_to_json emits.
                        "All profiles" => Profile::All,
                        other => return Err(format!("unknown profile {}", error_excerpt(&other))),
                    })
                }
                "backend" => {
                    let s = r.string()?;
                    backend = Some(
                        backend_from_label(&s)
                            .ok_or_else(|| format!("unknown backend {}", error_excerpt(&s)))?,
                    );
                }
                other => return Err(format!("unknown rule field {}", error_excerpt(&other))),
            }
            match r.peek() {
                Some(b',') => r.pos += 1,
                Some(b'}') => {
                    r.pos += 1;
                    break;
                }
                _ => return Err(format!("expected ',' or '}}' at byte {}", r.pos)),
            }
        }
    }
    if r.peek().is_some() {
        return Err("trailing data after rule JSON".into());
    }
    if let Some(id) = &id {
        if id.is_empty()
            || id.trim() != id.as_str()
            || id.len() > 256
            || id.chars().any(|c| c.is_control())
            || crate::has_identity_format_char(id)
        {
            return Err(
                "rule id is empty, padded, too long, or contains control/format characters".into(),
            );
        }
    }
    if !(seen_ports && seen_app && seen_remote) {
        return Err("rule JSON is missing ports/app/remote fields".into());
    }
    let name = name.ok_or("rule JSON has no name")?;
    // The supplied id must be present and well-formed (shape
    // check above) but is never adopted as the rule's identity.
    let supplied_id = id.ok_or("rule JSON has no id")?;
    // Bound the remote error here: Rule::validate echoes the value,
    // and an imported remote may be tens of KiB of junk. An
    // IPv4-mapped IPv6 remote normalises to its IPv4 form.
    let remote = match remote {
        Some(r) => match canonical_remote(&r) {
            // Always store the canonical form: backends disagree
            // on host-bits CIDRs (192.168.1.77/24), and the UI /
            // analysis must not diverge from what was imported.
            Some(canon) if r.len() <= 64 => Some(canon),
            _ => {
                return Err(format!(
                    "remote {} is not a valid IPv4/IPv6 address or CIDR range",
                    error_excerpt(&r)
                ))
            }
        },
        None => None,
    };
    let mut rule = Rule {
        id: String::new(), // minted below, once the content is known
        name,
        enabled: enabled.ok_or("rule JSON has no enabled field")?,
        action: action.ok_or("rule JSON has no action")?,
        direction: direction.ok_or("rule JSON has no direction")?,
        protocol: protocol.ok_or("rule JSON has no protocol")?,
        ports,
        app,
        remote,
        profile: profile.ok_or("rule JSON has no profile")?,
        backend: match backend.ok_or("rule JSON has no backend")? {
            Backend::None => return Err("rule JSON backend is none detected".into()),
            b => b,
        },
        handle: None,
        number: None,
        raw: String::new(),
    };
    rule.validate().map_err(|errs| {
        // Bounded/sanitised/redacted: validate messages must
        // not echo an unbounded or secret-bearing hostile field
        // into the import error (redaction precedes the cap).
        errs.iter()
            .take(8)
            .map(|e| crate::sanitize_untrusted(&crate::bundle::redact_before_cap(e, 128), 128))
            .collect::<Vec<_>>()
            .join("; ")
    })?;
    // Backend coherence: a template the named backend cannot
    // express (Windows Limit/Log/Forward, ufw app scope) must
    // not import as if analysis could treat it as real.
    let incoherent = !backend_coherent(&rule);
    if incoherent {
        return Err(format!(
            "{} rules cannot express this action/direction/app combination",
            rule.backend.label()
        ));
    }
    rule.id = mint_import_id(&rule, &supplied_id);
    Ok(rule)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rule_to_json;

    fn port_rule(name: &str, action: Action, ports: (u16, u16)) -> Rule {
        Rule::new_port(
            name,
            action,
            Direction::Inbound,
            Protocol::Tcp,
            ports,
            Profile::All,
            Backend::Ufw,
        )
    }

    #[test]
    fn port_specs() {
        assert_eq!(parse_port_spec("443"), Ok((443, 443)));
        assert_eq!(parse_port_spec(" 8000-8010 "), Ok((8000, 8010)));
        assert!(parse_port_spec("0").is_err());
        assert!(parse_port_spec("65536").is_err());
        assert!(parse_port_spec("90-80").is_err());
        assert!(parse_port_spec("80; rm -rf /").is_err());
        assert!(parse_port_spec("").is_err());
        assert_eq!(
            parse_port_list("443,80,8000-8010").unwrap(),
            vec![(80, 80), (443, 443), (8000, 8010)]
        );
        assert!(parse_port_list("80-90,85").is_err());
    }

    #[test]
    fn cidr_containment_and_canonical() {
        assert!(remote_contains(
            Some("192.168.0.0/16"),
            Some("192.168.1.0/24")
        ));
        assert!(!remote_contains(
            Some("192.168.1.0/24"),
            Some("192.168.0.0/16")
        ));
        assert!(remote_contains(None, Some("10.0.0.1")));
        assert!(!remote_contains(Some("10.0.0.0/8"), None));
        assert!(remote_contains(
            Some("2001:db8::/32"),
            Some("2001:db8:1::1")
        ));
        assert!(!remote_contains(Some("0.0.0.0/0"), Some("::1")));
        assert_eq!(
            canonical_remote("192.168.1.77/24").as_deref(),
            Some("192.168.1.0/24")
        );
        assert!(is_canonical_remote("192.168.1.0/24"));
        assert!(!is_canonical_remote("192.168.1.77/24"));
        assert_eq!(canonical_remote("not-an-ip"), None);
    }

    #[test]
    fn shadowed_redundant_duplicate_conflict() {
        let rules = vec![
            port_rule("allow-web", Action::Allow, (80, 443)),
            port_rule("block-https", Action::Block, (443, 443)), // shadowed
            port_rule("allow-http", Action::Allow, (80, 80)),    // redundant
            port_rule("allow-web-2", Action::Allow, (80, 443)),  // duplicate
            port_rule("block-part", Action::Block, (400, 500)),  // conflict
        ];
        let f = analyze_rules(&rules);
        let kinds: Vec<(usize, FindingKind)> = f.iter().map(|x| (x.later, x.kind)).collect();
        assert_eq!(
            kinds,
            vec![
                (1, FindingKind::Shadowed),
                (2, FindingKind::Redundant),
                (3, FindingKind::Duplicate),
                (4, FindingKind::Conflict),
            ]
        );
    }

    #[test]
    fn disabled_and_log_rules_do_not_shadow() {
        let mut off = port_rule("off-block", Action::Block, (1, 65535));
        off.enabled = false;
        let log = port_rule("log-all", Action::Log, (1, 65535));
        let allow = port_rule("allow-ssh", Action::Allow, (22, 22));
        assert!(analyze_rules(&[off, log, allow]).is_empty());
    }

    #[test]
    fn direction_and_profile_scope_coverage() {
        let mut out = port_rule("out-block", Action::Block, (1, 65535));
        out.direction = Direction::Outbound;
        let allow = port_rule("allow-ssh", Action::Allow, (22, 22));
        assert!(analyze_rules(&[out, allow.clone()]).is_empty());

        let mut home = port_rule("home-allow", Action::Allow, (1, 65535));
        home.profile = Profile::Home;
        let mut public_block = port_rule("public-block", Action::Block, (22, 22));
        public_block.profile = Profile::Public;
        assert!(analyze_rules(&[home, public_block]).is_empty());
    }

    #[test]
    fn proof48_app_scope_case_sensitive_off_windows() {
        let mut a = Rule::new_app(
            "a",
            Action::Block,
            Direction::Inbound,
            "/Bin/App",
            Profile::All,
            Backend::Ufw,
        );
        let mut b = Rule::new_app(
            "b",
            Action::Allow,
            Direction::Inbound,
            "/bin/app",
            Profile::All,
            Backend::Ufw,
        );
        assert!(!rule_covers(&a, &b), "distinct Linux paths must not shadow");
        a.backend = Backend::WindowsDefender;
        b.backend = Backend::WindowsDefender;
        a.app = Some("C:\\Bin\\App.exe".into());
        b.app = Some("c:\\bin\\app.exe".into());
        assert!(rule_covers(&a, &b), "Windows paths are case-insensitive");
    }

    #[test]
    fn effective_rule_first_match() {
        let mut lan = port_rule("lan-ssh", Action::Allow, (22, 22));
        lan.remote = Some("192.168.0.0/16".into());
        let block = port_rule("block-ssh", Action::Block, (22, 22));
        let rules = vec![lan, block];
        let pkt = |ip: &str| Packet {
            direction: Direction::Inbound,
            protocol: Protocol::Tcp,
            port: Some(22),
            remote: Some(ip.parse().unwrap()),
            profile: Profile::Home,
        };
        assert_eq!(
            effective_rule(&rules, &pkt("192.168.1.5")).unwrap().name,
            "lan-ssh"
        );
        assert_eq!(
            effective_rule(&rules, &pkt("203.0.113.9")).unwrap().name,
            "block-ssh"
        );
        let udp = Packet {
            protocol: Protocol::Udp,
            ..pkt("192.168.1.5")
        };
        assert!(effective_rule(&rules, &udp).is_none());
    }

    #[test]
    fn move_rule_reorders_locally() {
        let mut rules = vec![
            port_rule("a", Action::Allow, (80, 80)),
            port_rule("b", Action::Block, (81, 81)),
            port_rule("c", Action::Allow, (82, 82)),
        ];
        move_rule(&mut rules, 2, 0).unwrap();
        let names: Vec<&str> = rules.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, vec!["c", "a", "b"]);
        assert!(move_rule(&mut rules, 0, 9).is_err());
    }

    #[test]
    fn json_round_trip_port_and_app_rules() {
        let mut r = port_rule("allow-https", Action::Allow, (443, 443));
        r.remote = Some("192.168.0.0/16".into());
        r.profile = Profile::Home;
        let back = rule_from_json(&rule_to_json(&r)).unwrap();
        assert_eq!(back.name, r.name);
        assert_eq!(back.ports, r.ports);
        assert_eq!(back.remote, r.remote);
        assert_eq!(back.profile, Profile::Home);
        assert_eq!(back.backend, Backend::Ufw);
        assert_eq!(back.handle, None);
        // The supplied id is never adopted (see mint_import_id).
        assert!(back.id.starts_with("import:"), "{}", back.id);
        assert_ne!(back.id, r.id);

        let app = Rule::new_app(
            "browser",
            Action::Allow,
            Direction::Outbound,
            "/usr/bin/firefox",
            Profile::All,
            Backend::WindowsDefender,
        );
        let back = rule_from_json(&rule_to_json(&app)).unwrap();
        assert_eq!(back.app.as_deref(), Some("/usr/bin/firefox"));
        assert_eq!(back.backend, Backend::WindowsDefender);
    }

    #[test]
    fn json_import_rejects_junk_and_invalid_rules() {
        assert!(rule_from_json("not json").is_err());
        assert!(rule_from_json("{}").is_err());
        assert!(rule_from_json(
            r#"{"name":"x","action":"Allow","direction":"Inbound","protocol":"TCP","ports":[0,0],"app":null,"remote":null}"#
        )
        .is_err());
        assert!(rule_from_json(
            r#"{"name":"x","action":"Allow","direction":"Inbound","protocol":"TCP","ports":[80,80],"app":null,"remote":"999.1.1.1"}"#
        )
        .is_err());
        assert!(rule_from_json(
            r#"{"name":"x","action":"Allow","direction":"Inbound","protocol":"TCP","ports":[80,80],"evil":1}"#
        )
        .is_err());
    }

    #[test]
    fn hostile_port_and_network_parsing() {
        for bad in ["0443", "+443", "443-0444", "0x1bb"] {
            assert!(parse_port_spec(bad).is_err(), "{bad:?}");
        }
        let huge = "9".repeat(100_000);
        let err = parse_port_spec(&huge).unwrap_err();
        assert!(err.len() < 120, "error echoes hostile input: {}", err.len());
        let many = (1..=2000)
            .map(|i| i.to_string())
            .collect::<Vec<_>>()
            .join(",");
        assert!(
            parse_port_list(&many).is_err(),
            "unbounded port list accepted"
        );
        assert!(parse_port_list("80,80").is_err());
        for bad in ["10.0.0.0/+24", "10.0.0.0/024", "10.0.0.0/24x"] {
            assert_eq!(parse_network(bad), None, "{bad:?}");
        }
    }
    #[test]
    fn hostile_conflict_profile_overlap_and_packet_proto() {
        let mut earlier = port_rule("home-allow", Action::Allow, (80, 90));
        earlier.profile = Profile::Home;
        let later = port_rule("block-part", Action::Block, (85, 100));
        let f = analyze_rules(&[earlier, later]);
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!(f[0].kind, FindingKind::Conflict);
        let rules = vec![port_rule("web", Action::Allow, (80, 80))];
        let pkt = Packet {
            direction: Direction::Inbound,
            protocol: Protocol::TcpUdp,
            port: Some(80),
            remote: None,
            profile: Profile::All,
        };
        assert!(
            effective_rule(&rules, &pkt).is_none(),
            "non-concrete packet protocol matched"
        );
    }
    #[test]
    fn hostile_json_duplicates_controls_and_surrogates() {
        assert!(rule_from_json(r#"{"name":"x","action":"Allow","action":"Block","direction":"Inbound","protocol":"TCP","ports":[80,80]}"#).is_err());
        assert!(rule_from_json(r#"{"name":"x","action":"Allow","direction":"Inbound","protocol":"TCP","ports":[80,80],"ports":null}"#).is_err());
        assert!(rule_from_json(r#"{"name":"x","action":"Allow","direction":"Inbound","protocol":"TCP","ports":[080,80]}"#).is_err());
        let bad = format!("{{\"name\":\"x\",\"action\":\"Allow\",\"direction\":\"Inbound\",\"protocol\":\"Any\",\"app\":\"/bin/a{}b\"}}", '\u{1}');
        assert!(rule_from_json(&bad).is_err());
        assert!(rule_from_json(r#"{"id":"a\nb","name":"x","action":"Allow","direction":"Inbound","protocol":"TCP","ports":[80,80]}"#).is_err());
        let r = rule_from_json(r#"{"id":"i","name":"x","enabled":true,"action":"Allow","direction":"Inbound","protocol":"Any","ports":null,"app":"/bin/\ud83d\ude00","remote":null,"profile":"All profiles","backend":"macOS pf"}"#).unwrap();
        assert_eq!(r.app.as_deref(), Some("/bin/\u{1f600}"));
    }
}

#[cfg(test)]
mod proof23_tests {
    use super::*;
    #[test]
    fn proof23_truncated_rule_json_does_not_default_enabled_all_profiles() {
        // Missing enabled/profile/backend/ports/app/remote must not
        // silently become an enabled, all-profiles rule.
        let truncated = r#"{"name":"x","action":"Allow","direction":"Inbound","protocol":"TCP"}"#;
        assert!(rule_from_json(truncated).is_err());
        let no_enabled = r#"{"id":"i","name":"x","action":"Allow","direction":"Inbound","protocol":"TCP","ports":[80,80],"app":null,"remote":null,"profile":"Home","backend":"ufw"}"#;
        assert!(rule_from_json(no_enabled).is_err());
    }
}

#[cfg(test)]
mod proof58_tests {
    use super::*;

    fn rule(name: &str, action: Action, backend: Backend) -> Rule {
        Rule::new_port(
            name,
            action,
            Direction::Inbound,
            Protocol::Tcp,
            (80, 80),
            Profile::All,
            backend,
        )
    }

    #[test]
    fn proof58_canonical_remote_whitespace_not_canonical() {
        // Padded text is not the canonical spelling, even though the
        // lenient network parser trims before parsing.
        assert!(!is_canonical_remote(" 192.168.1.0/24"));
        assert!(!is_canonical_remote("192.168.1.0/24 "));
        assert!(!is_canonical_remote("\t192.168.1.1\n"));
        assert!(is_canonical_remote("192.168.1.0/24"));
    }

    #[test]
    fn proof58_effective_rule_nonconcrete_packet() {
        let mut home = rule("home-web", Action::Allow, Backend::Ufw);
        home.profile = Profile::Home;
        home.ports = Some((0, 80));
        let rules = vec![home];
        // Profile::All is a rule scope, not a concrete packet profile:
        // a Home-only rule must not decide an "all profiles" packet.
        let pkt = Packet {
            direction: Direction::Inbound,
            protocol: Protocol::Tcp,
            port: Some(80),
            remote: None,
            profile: Profile::All,
        };
        assert!(effective_rule(&rules, &pkt).is_none());
        // Port 0 is not a real packet port.
        let pkt = Packet {
            profile: Profile::Home,
            port: Some(0),
            ..pkt
        };
        assert!(effective_rule(&rules, &pkt).is_none());
    }

    #[test]
    fn proof58_cross_backend_rules_do_not_shadow() {
        // Different backends are different enforcement planes: a ufw
        // allow does not make an nftables block unreachable.
        let a = rule("ufw-allow", Action::Allow, Backend::Ufw);
        let b = rule("nft-block", Action::Block, Backend::Nftables);
        assert!(!rule_covers(&a, &b));
        assert!(analyze_rules(&[a, b]).is_empty());
    }
}

#[cfg(test)]
mod proof74_tests {
    use super::*;

    fn rule(name: &str, action: Action, backend: Backend) -> Rule {
        Rule::new_port(
            name,
            action,
            Direction::Inbound,
            Protocol::Tcp,
            (80, 80),
            Profile::All,
            backend,
        )
    }

    #[test]
    fn proof74_padded_network_and_internal_port_space_refused() {
        // Trim leniency must not canonicalise padded backend text
        // into a trusted remote, nor accept spaced port ranges.
        assert_eq!(parse_network(" 192.168.1.0/24"), None);
        assert_eq!(parse_network("192.168.1.0/24\n"), None);
        assert_eq!(canonical_remote("\t192.168.1.1"), None);
        assert!(parse_port_spec("8000 - 8010").is_err());
        assert!(parse_port_spec("80\u{200b}").is_err());
        assert_eq!(parse_port_spec(" 443 "), Ok((443, 443)));
    }

    #[test]
    fn proof74_disabled_log_and_incoherent_rules_do_not_cover() {
        let later = rule("later", Action::Block, Backend::Ufw);
        let mut earlier = rule("earlier", Action::Allow, Backend::Ufw);
        earlier.enabled = false;
        assert!(!rule_covers(&earlier, &later), "disabled rule covers");
        earlier.enabled = true;
        earlier.action = Action::Log;
        assert!(!rule_covers(&earlier, &later), "non-terminal Log covers");
        earlier.action = Action::Allow;
        earlier.ports = Some((0, 80));
        assert!(!rule_covers(&earlier, &later), "port 0 scope covers");
        earlier.ports = Some((80, 80));
        earlier.app = Some("/bin/app".into());
        assert!(!rule_covers(&earlier, &later), "app+port scope covers");
        earlier.app = None;
        earlier.backend = Backend::None;
        let mut later_none = later.clone();
        later_none.backend = Backend::None;
        assert!(!rule_covers(&earlier, &later_none), "backend-less covers");
        // Analysis must not report an incoherent later rule as
        // shadowed, nor let an incoherent earlier rule shadow.
        let mut bad_later = rule("bad", Action::Block, Backend::Ufw);
        bad_later.ports = Some((90, 80));
        assert!(analyze_rules(&[rule("a", Action::Allow, Backend::Ufw), bad_later]).is_empty());
    }

    #[test]
    fn proof74_effective_rule_packet_and_plane_coherence() {
        let rules = vec![rule("web", Action::Allow, Backend::Ufw)];
        let pkt = |protocol, port| Packet {
            direction: Direction::Inbound,
            protocol,
            port,
            remote: None,
            profile: Profile::Home,
        };
        // ICMP has no port; TCP/UDP packets always have one.
        assert!(effective_rule(&rules, &pkt(Protocol::Icmp, Some(80))).is_none());
        assert!(effective_rule(&rules, &pkt(Protocol::Tcp, None)).is_none());
        assert!(effective_rule(&rules, &pkt(Protocol::Tcp, Some(80))).is_some());
        // A mixed-backend list is two enforcement planes: no single
        // first-match verdict is representable.
        let mixed = vec![
            rule("ufw-web", Action::Allow, Backend::Ufw),
            rule("nft-web", Action::Block, Backend::Nftables),
        ];
        assert!(effective_rule(&mixed, &pkt(Protocol::Tcp, Some(80))).is_none());
    }

    #[test]
    fn proof74_json_import_identity_and_backend_coherence() {
        let base = |id: &str, backend: &str| {
            format!(
                "{{\"id\":\"{id}\",\"name\":\"x\",\"enabled\":true,\"action\":\"Allow\",\"direction\":\"Inbound\",\"protocol\":\"TCP\",\"ports\":[80,80],\"app\":null,\"remote\":null,\"profile\":\"All profiles\",\"backend\":\"{backend}\"}}"
            )
        };
        assert!(
            rule_from_json(&base("", "ufw")).is_err(),
            "empty id imported"
        );
        assert!(
            rule_from_json(&base(" x ", "ufw")).is_err(),
            "padded id imported"
        );
        assert!(
            rule_from_json(&base("x\\u202e", "ufw")).is_err(),
            "bidi id imported"
        );
        assert!(
            rule_from_json(&base("x", "none detected")).is_err(),
            "backend-less rule imported as a template"
        );
        assert!(rule_from_json(&base("x", "ufw")).is_ok());
    }
}

#[cfg(test)]
mod proof126_tests {
    use super::*;

    #[test]
    fn proof126_rule_json_protocol_canonical_label_only() {
        // rule_from_json is the inverse of rule_to_json, whose
        // protocol spellings are the labels; padded/lowercase/
        // alias spellings are not that shape (every other field
        // already requires its exact label).
        let base = |proto: &str| {
            // ICMP has no ports; scope it by app instead.
            let (ports, app) = if proto == "ICMP" {
                ("null", "\"/usr/bin/ping\"")
            } else {
                ("[80,80]", "null")
            };
            let backend = if proto == "ICMP" { "macOS pf" } else { "ufw" };
            format!(
                "{{\"id\":\"x\",\"name\":\"x\",\"enabled\":true,\"action\":\"Allow\",\"direction\":\"Inbound\",\"protocol\":\"{proto}\",\"ports\":{ports},\"app\":{app},\"remote\":null,\"profile\":\"All profiles\",\"backend\":\"{backend}\"}}"
            )
        };
        for bad in [" tcp ", "tcp", "both", "all", "TCP/UDP", "icmpv6"] {
            assert!(rule_from_json(&base(bad)).is_err(), "{bad:?} imported");
        }
        for good in ["TCP", "UDP", "TCP+UDP", "ICMP", "Any"] {
            assert!(rule_from_json(&base(good)).is_ok(), "{good:?} refused");
        }
    }
}

#[cfg(test)]
mod proof158_tests {
    use super::*;

    #[test]
    fn proof158_rule_json_profile_label_and_json_whitespace_exact() {
        // rule_to_json emits Profile::label() ("All profiles");
        // the "All" alias is not that shape. Form feed is not
        // JSON whitespace (space/tab/LF/CR only), so a document
        // padded with it is not JSON this importer may accept.
        let base = |profile: &str| {
            format!(
                "{{\"id\":\"x\",\"name\":\"x\",\"enabled\":true,\"action\":\"Allow\",\"direction\":\"Inbound\",\"protocol\":\"TCP\",\"ports\":[80,80],\"app\":null,\"remote\":null,\"profile\":\"{profile}\",\"backend\":\"ufw\"}}"
            )
        };
        assert!(rule_from_json(&base("All profiles")).is_ok());
        assert!(
            rule_from_json(&base("All")).is_err(),
            "alias profile imported"
        );
        let ff = format!("\u{c}{}", base("All profiles"));
        assert!(
            rule_from_json(&ff).is_err(),
            "form-feed padded JSON imported"
        );
        let pretty = format!("  {}\n", base("All profiles"));
        assert!(rule_from_json(&pretty).is_ok());
    }
}

#[cfg(test)]
mod backend_semantics_tests {
    use super::*;

    fn rule(name: &str, action: Action, backend: Backend, ports: (u16, u16)) -> Rule {
        Rule::new_port(
            name,
            action,
            Direction::Inbound,
            Protocol::Tcp,
            ports,
            Profile::All,
            backend,
        )
    }
    fn pkt(port: u16) -> Packet {
        Packet {
            direction: Direction::Inbound,
            protocol: Protocol::Tcp,
            port: Some(port),
            remote: Some("203.0.113.9".parse().unwrap()),
            profile: Profile::Public,
        }
    }

    #[test]
    fn windows_block_precedence_and_mac_last_match_not_shadowed() {
        for backend in [Backend::WindowsDefender, Backend::MacPf] {
            let rules = vec![
                rule("allow-all", Action::Allow, backend, (1, 65535)),
                rule("block-ssh", Action::Block, backend, (22, 22)),
                rule("block-part", Action::Block, backend, (20, 30)),
            ];
            let f = analyze_rules(&rules);
            assert!(
                f.iter()
                    .all(|x| x.kind != FindingKind::Shadowed && x.kind != FindingKind::Conflict),
                "{backend:?}: first-match finding on a non-first-match backend: {f:?}"
            );
            // Same-verdict duplicates are still reported.
            let dup = vec![
                rule("a", Action::Allow, backend, (80, 80)),
                rule("b", Action::Allow, backend, (80, 80)),
            ];
            assert_eq!(analyze_rules(&dup)[0].kind, FindingKind::Duplicate);
        }
        // Windows: the later Block decides despite the earlier Allow.
        let win = vec![
            rule(
                "allow-all",
                Action::Allow,
                Backend::WindowsDefender,
                (1, 65535),
            ),
            rule(
                "block-ssh",
                Action::Block,
                Backend::WindowsDefender,
                (22, 22),
            ),
        ];
        assert_eq!(effective_rule(&win, &pkt(22)).unwrap().name, "block-ssh");
        assert_eq!(effective_rule(&win, &pkt(80)).unwrap().name, "allow-all");
        // macOS pf: last match wins, in both orders.
        let mac = vec![
            rule("block-ssh", Action::Block, Backend::MacPf, (22, 22)),
            rule("allow-all", Action::Allow, Backend::MacPf, (1, 65535)),
        ];
        assert_eq!(effective_rule(&mac, &pkt(22)).unwrap().name, "allow-all");
        let mac = vec![
            rule("allow-all", Action::Allow, Backend::MacPf, (1, 65535)),
            rule("block-ssh", Action::Block, Backend::MacPf, (22, 22)),
        ];
        assert_eq!(effective_rule(&mac, &pkt(22)).unwrap().name, "block-ssh");
    }

    #[test]
    fn limit_covers_nothing_and_later_log_no_finding() {
        let limit = rule("limit-all", Action::Limit, Backend::Ufw, (1, 65535));
        let block = rule("block-ssh", Action::Block, Backend::Ufw, (22, 22));
        assert!(!rule_covers(&limit, &block));
        // Limit covers nothing, but it conflicts: over-rate
        // traffic falls through, under-rate is allowed.
        let f = analyze_rules(&[limit, block]);
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!(f[0].kind, FindingKind::Conflict);
        let allow = rule("allow-all", Action::Allow, Backend::Ufw, (1, 65535));
        let log = rule("log-ssh", Action::Log, Backend::Ufw, (22, 22));
        assert!(
            analyze_rules(&[allow, log]).is_empty(),
            "a later non-terminal Log is not shadowed/conflicting"
        );
    }

    #[test]
    fn effective_rule_unknown_when_app_or_remote_could_match() {
        // App Allow before port Block: the packet may be that app's.
        let app = Rule::new_app(
            "browser",
            Action::Allow,
            Direction::Inbound,
            "/usr/bin/browser",
            Profile::All,
            Backend::MacPf,
        );
        let block = rule("block-https", Action::Block, Backend::MacPf, (443, 443));
        // ALF Allow cannot override a definite pf Block.
        assert_eq!(
            effective_rule(&[app.clone(), block.clone()], &pkt(443))
                .unwrap()
                .name,
            "block-https"
        );
        // ALF Block makes a definite pf Allow unknown.
        let mut app_block = app.clone();
        app_block.action = Action::Block;
        let allow = rule("allow-https", Action::Allow, Backend::MacPf, (443, 443));
        assert!(effective_rule(&[app_block, allow], &pkt(443)).is_none());
        // An app rule that cannot match known fields does not block.
        let mut outbound_app = app.clone();
        outbound_app.direction = Direction::Outbound;
        assert_eq!(
            effective_rule(&[outbound_app, block.clone()], &pkt(443))
                .unwrap()
                .name,
            "block-https"
        );
        // Remote-scoped rule + unknown packet remote: unknown.
        let mut lan = rule("lan-https", Action::Allow, Backend::Ufw, (443, 443));
        lan.remote = Some("192.168.0.0/16".into());
        let unknown_remote = Packet {
            remote: None,
            ..pkt(443)
        };
        assert!(effective_rule(&[lan, block], &unknown_remote).is_none());
        // Windows: a possible app Allow cannot override a definite
        // Block, but a possible app Block makes an Allow unknown.
        let mut win_app = app.clone();
        win_app.backend = Backend::WindowsDefender;
        let win_block = rule(
            "block-https",
            Action::Block,
            Backend::WindowsDefender,
            (443, 443),
        );
        assert_eq!(
            effective_rule(&[win_app.clone(), win_block], &pkt(443))
                .unwrap()
                .name,
            "block-https"
        );
        win_app.action = Action::Block;
        let win_allow = rule(
            "allow-https",
            Action::Allow,
            Backend::WindowsDefender,
            (443, 443),
        );
        assert!(effective_rule(&[win_allow, win_app], &pkt(443)).is_none());
        // macOS: a possible match after the last definite one is
        // unknown; before it, the definite last match decides.
        let mut mac_app = app;
        mac_app.backend = Backend::MacPf;
        let mac_block = rule("block-https", Action::Block, Backend::MacPf, (443, 443));
        assert_eq!(
            effective_rule(&[mac_block.clone(), mac_app.clone()], &pkt(443))
                .unwrap()
                .name,
            "block-https"
        );
        assert_eq!(
            effective_rule(&[mac_app, mac_block], &pkt(443))
                .unwrap()
                .name,
            "block-https"
        );
    }

    #[test]
    fn finding_messages_sanitize_and_truncate_names() {
        let evil = format!("a\nb\u{202e}c'{}", "x".repeat(500));
        let rules = vec![
            rule(&evil, Action::Allow, Backend::Ufw, (1, 65535)),
            rule("block-ssh", Action::Block, Backend::Ufw, (22, 22)),
        ];
        let f = analyze_rules(&rules);
        assert_eq!(f.len(), 1);
        assert!(!f[0].message.contains('\n'), "{}", f[0].message);
        assert!(!f[0].message.contains('\u{202e}'), "{}", f[0].message);
        assert!(f[0].message.len() < 220, "{}", f[0].message.len());
        assert!(f[0].message.contains("\\u{a}"), "{}", f[0].message);
    }

    #[test]
    fn json_import_mints_fresh_id_and_bounds_errors() {
        let text = r#"{"id":"windows:Web","name":"x","enabled":true,"action":"Allow","direction":"Inbound","protocol":"TCP","ports":[80,80],"app":null,"remote":"::ffff:192.168.1.0/120","profile":"All profiles","backend":"ufw"}"#;
        let a = rule_from_json(text).unwrap();
        let b = rule_from_json(text).unwrap();
        assert!(a.id.starts_with("import:"), "{}", a.id);
        assert_ne!(a.id, "windows:Web");
        assert_ne!(a.id, b.id, "repeated imports must stay distinct");
        assert_eq!(a.remote.as_deref(), Some("192.168.1.0/24"));
        // Unknown values are excerpted, never echoed unbounded.
        let huge = "y".repeat(10_000);
        let bad = format!(
            "{{\"id\":\"i\",\"name\":\"x\",\"enabled\":true,\"action\":\"{huge}\",\"direction\":\"Inbound\",\"protocol\":\"TCP\",\"ports\":[80,80],\"app\":null,\"remote\":null,\"profile\":\"Home\",\"backend\":\"ufw\"}}"
        );
        let err = rule_from_json(&bad).unwrap_err();
        assert!(err.len() < 120, "error echoes hostile input: {}", err.len());
        let bad_remote = format!(
            "{{\"id\":\"i\",\"name\":\"x\",\"enabled\":true,\"action\":\"Allow\",\"direction\":\"Inbound\",\"protocol\":\"TCP\",\"ports\":[80,80],\"app\":null,\"remote\":\"{huge}\",\"profile\":\"Home\",\"backend\":\"ufw\"}}"
        );
        let err = rule_from_json(&bad_remote).unwrap_err();
        assert!(err.len() < 160, "remote error unbounded: {}", err.len());
    }

    #[test]
    fn mapped_ipv6_normalizes_and_port_specs_capped() {
        assert_eq!(
            canonical_remote("::ffff:192.168.1.77/120").as_deref(),
            Some("192.168.1.0/24")
        );
        assert_eq!(
            canonical_remote("::ffff:192.168.1.77").as_deref(),
            Some("192.168.1.77")
        );
        assert!(!is_canonical_remote("::ffff:192.168.1.77"));
        assert_eq!(parse_network("::ffff:192.168.1.0/95"), None);
        assert!(remote_contains(
            Some("192.168.0.0/16"),
            Some("::ffff:192.168.1.0/120")
        ));
        assert!(remote_contains_ip(
            Some("192.168.0.0/16"),
            "::ffff:192.168.1.5".parse().unwrap()
        ));
        assert!(parse_port_spec(&"9".repeat(10_000)).is_err());
        assert!(parse_port_spec(&format!("{}443", " ".repeat(10_000))).is_err());
        assert!(parse_port_list(&"80,".repeat(10_000)).is_err());
        assert_eq!(parse_port_spec(" 443 "), Ok((443, 443)));
    }
}

#[cfg(test)]
mod firewall4_tests {
    use super::*;

    fn r(name: &str, action: Action, backend: Backend, ports: (u16, u16)) -> Rule {
        Rule::new_port(
            name,
            action,
            Direction::Inbound,
            Protocol::Tcp,
            ports,
            Profile::All,
            backend,
        )
    }

    #[test]
    fn pf_duplicate_with_intervening_opposite_not_removable() {
        let rules = vec![
            r("b1", Action::Block, Backend::MacPf, (22, 22)),
            r("a", Action::Allow, Backend::MacPf, (22, 22)),
            r("b2", Action::Block, Backend::MacPf, (22, 22)),
        ];
        assert!(
            analyze_rules(&rules)
                .iter()
                .all(|f| f.kind != FindingKind::Duplicate),
            "removing last pf Block would open SSH"
        );
        let adjacent = vec![
            r("b1", Action::Block, Backend::MacPf, (22, 22)),
            r("b2", Action::Block, Backend::MacPf, (22, 22)),
        ];
        assert_eq!(analyze_rules(&adjacent)[0].kind, FindingKind::Duplicate);
    }

    #[test]
    fn limit_is_not_terminal_and_conflicts() {
        let rules = vec![
            r("lim", Action::Limit, Backend::Ufw, (22, 22)),
            r("blk", Action::Block, Backend::Ufw, (22, 22)),
        ];
        let pkt = Packet {
            direction: Direction::Inbound,
            protocol: Protocol::Tcp,
            port: Some(22),
            remote: None,
            profile: Profile::Home,
        };
        assert!(effective_rule(&rules, &pkt).is_none());
        assert_eq!(analyze_rules(&rules)[0].kind, FindingKind::Conflict);
    }

    #[test]
    fn import_canonical_remote_and_backend_coherence() {
        let ok = r#"{"id":"x","name":"x","enabled":true,"action":"Allow","direction":"Inbound","protocol":"TCP","ports":[80,80],"app":null,"remote":"192.168.1.77/24","profile":"All profiles","backend":"ufw"}"#;
        assert_eq!(
            rule_from_json(ok).unwrap().remote.as_deref(),
            Some("192.168.1.0/24")
        );
        let win_limit = ok
            .replace("\"Allow\"", "\"Limit\"")
            .replace("\"ufw\"", "\"Windows Defender\"");
        assert!(rule_from_json(&win_limit).is_err());
        // Repeated imports mint distinct ids.
        assert_ne!(
            rule_from_json(ok).unwrap().id,
            rule_from_json(ok).unwrap().id
        );
    }

    #[test]
    fn pf_partial_overlap_intervening_opposite_not_removable() {
        // Partial port overlap: Allow 25-35 between Block 20-30
        // copies. Removing the last Block opens 25-30.
        let rules = vec![
            r("b1", Action::Block, Backend::MacPf, (20, 30)),
            r("a", Action::Allow, Backend::MacPf, (25, 35)),
            r("b2", Action::Block, Backend::MacPf, (20, 30)),
        ];
        assert!(analyze_rules(&rules)
            .iter()
            .all(|f| f.kind != FindingKind::Duplicate));
        // Partial protocol overlap: TcpUdp Allow between Tcp Blocks.
        let mut mid = r("a", Action::Allow, Backend::MacPf, (22, 22));
        mid.protocol = Protocol::TcpUdp;
        let rules = vec![
            r("b1", Action::Block, Backend::MacPf, (22, 22)),
            mid,
            r("b2", Action::Block, Backend::MacPf, (22, 22)),
        ];
        assert!(analyze_rules(&rules)
            .iter()
            .all(|f| f.kind != FindingKind::Duplicate));
        // Partial profile overlap: Home Allow between All Blocks
        // (later narrowed to Home so the earlier covers it).
        let mut mid = r("a", Action::Allow, Backend::MacPf, (22, 22));
        mid.profile = Profile::Home;
        let mut later = r("b2", Action::Block, Backend::MacPf, (22, 22));
        later.profile = Profile::Home;
        let rules = vec![r("b1", Action::Block, Backend::MacPf, (22, 22)), mid, later];
        assert!(analyze_rules(&rules)
            .iter()
            .all(|f| f.kind != FindingKind::Duplicate));
        // Disjoint controls still report the duplicate:
        // suppression is overlap-shaped, not blanket.
        for mid in [
            r("a", Action::Allow, Backend::MacPf, (31, 40)),
            {
                let mut m = r("a", Action::Allow, Backend::MacPf, (22, 22));
                m.protocol = Protocol::Udp;
                m
            },
            {
                let mut m = r("a", Action::Allow, Backend::MacPf, (22, 22));
                m.profile = Profile::Public;
                m
            },
        ] {
            let mut later = r("b2", Action::Block, Backend::MacPf, (22, 22));
            let mut earlier = r("b1", Action::Block, Backend::MacPf, (22, 22));
            if mid.profile == Profile::Public {
                later.profile = Profile::Home;
                earlier.profile = Profile::Home;
            }
            let rules = vec![earlier, mid, later];
            assert!(
                analyze_rules(&rules)
                    .iter()
                    .any(|f| f.kind == FindingKind::Duplicate),
                "disjoint intervening rule must not suppress duplicate"
            );
        }
    }

    #[test]
    fn pf_app_rule_between_port_duplicates_still_removable() {
        // App-layer verdict does not make the later pf port
        // copy load-bearing (and vice versa).
        let mut app_allow = Rule::new_app(
            "app",
            Action::Allow,
            Direction::Inbound,
            "/Applications/X.app",
            Profile::All,
            Backend::MacPf,
        );
        app_allow.protocol = Protocol::Tcp;
        let rules = vec![
            r("b1", Action::Block, Backend::MacPf, (443, 443)),
            app_allow,
            r("b2", Action::Block, Backend::MacPf, (443, 443)),
        ];
        assert!(analyze_rules(&rules)
            .iter()
            .any(|f| f.kind == FindingKind::Duplicate));
    }

    #[test]
    fn limit_before_allow_is_not_a_conflict() {
        let rules = vec![
            r("lim", Action::Limit, Backend::Ufw, (22, 22)),
            r("allow", Action::Allow, Backend::Ufw, (22, 22)),
        ];
        assert!(analyze_rules(&rules).is_empty());
    }

    #[test]
    fn iptables_ipv6_remote_is_incoherent() {
        let mut rule = r("v6", Action::Block, Backend::Iptables, (22, 22));
        rule.remote = Some("::1".into());
        assert!(!backend_coherent(&rule));
        rule.remote = Some("192.0.2.1".into());
        assert!(backend_coherent(&rule));
        assert!(!contains_parsed(None, Some(None)));
    }

    #[test]
    fn remote_contains_junk_and_icmp_disjoint() {
        assert!(!remote_contains(None, Some("junk")));
        assert!(!remote_overlaps(None, Some("junk")));
        let mut any_ports = r("any", Action::Allow, Backend::Ufw, (80, 80));
        any_ports.protocol = Protocol::Any;
        let mut icmp = r("icmp", Action::Block, Backend::Ufw, (80, 80));
        icmp.protocol = Protocol::Icmp;
        icmp.ports = None;
        icmp.app = Some("/usr/bin/ping".into());
        assert!(analyze_rules(&[any_ports, icmp]).is_empty());
    }
}

#[cfg(test)]
mod firewall_depth_tests {
    use super::*;

    fn r(name: &str, action: Action, ports: (u16, u16)) -> Rule {
        Rule::new_port(
            name,
            action,
            Direction::Inbound,
            Protocol::Tcp,
            ports,
            Profile::All,
            Backend::Ufw,
        )
    }

    fn kinds(rules: &[Rule]) -> Vec<FindingKind> {
        analyze_rules(rules).iter().map(|f| f.kind).collect()
    }

    #[test]
    fn union_port_split_shadows_and_redundant() {
        // No single earlier rule covers 80-100; jointly they do.
        let rules = vec![
            r("a", Action::Allow, (80, 90)),
            r("b", Action::Allow, (91, 100)),
            r("late", Action::Block, (80, 100)),
        ];
        let f = analyze_rules(&rules);
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!(f[0].kind, FindingKind::Shadowed);
        assert_eq!(f[0].later, 2);
        assert!(
            f[0].message.contains("combination of 2"),
            "{}",
            f[0].message
        );
        // Same verdict throughout: redundant, not shadowed.
        let rules = vec![
            r("a", Action::Allow, (80, 90)),
            r("b", Action::Allow, (91, 100)),
            r("late", Action::Allow, (80, 100)),
        ];
        assert_eq!(kinds(&rules), vec![FindingKind::Redundant]);
        // Mixed earlier verdicts still make the later rule
        // unreachable.
        let rules = vec![
            r("a", Action::Allow, (80, 90)),
            r("b", Action::Block, (91, 100)),
            r("late", Action::Allow, (80, 100)),
        ];
        assert_eq!(kinds(&rules), vec![FindingKind::Shadowed]);
        // A one-port gap in the union is only a conflict.
        let rules = vec![
            r("a", Action::Allow, (80, 89)),
            r("b", Action::Allow, (91, 100)),
            r("late", Action::Block, (80, 100)),
        ];
        assert_eq!(kinds(&rules), vec![FindingKind::Conflict]);
    }

    #[test]
    fn union_protocol_profile_and_cidr_splits() {
        // TCP + UDP jointly cover TCP+UDP.
        let mut udp = r("udp", Action::Allow, (53, 53));
        udp.protocol = Protocol::Udp;
        let mut both = r("both", Action::Block, (53, 53));
        both.protocol = Protocol::TcpUdp;
        let rules = vec![r("tcp", Action::Allow, (53, 53)), udp, both];
        assert_eq!(kinds(&rules), vec![FindingKind::Shadowed]);
        // Home + Public jointly cover All profiles.
        let mut home = r("home", Action::Allow, (22, 22));
        home.profile = Profile::Home;
        let mut public = r("public", Action::Allow, (22, 22));
        public.profile = Profile::Public;
        let rules = vec![home, public, r("late", Action::Block, (22, 22))];
        assert_eq!(kinds(&rules), vec![FindingKind::Shadowed]);
        // Two /25s jointly cover their /24; one /25 does not.
        let scoped = |name: &str, action: Action, remote: &str| {
            let mut rule = r(name, action, (22, 22));
            rule.remote = Some(remote.into());
            rule
        };
        let rules = vec![
            scoped("lo", Action::Allow, "10.0.0.0/25"),
            scoped("hi", Action::Allow, "10.0.0.128/25"),
            scoped("late", Action::Block, "10.0.0.0/24"),
        ];
        assert_eq!(kinds(&rules), vec![FindingKind::Shadowed]);
        let rules = vec![
            scoped("lo", Action::Allow, "10.0.0.0/25"),
            scoped("late", Action::Block, "10.0.0.0/24"),
        ];
        assert_eq!(kinds(&rules), vec![FindingKind::Conflict]);
        // Both families' /0 jointly cover "any remote"; the
        // IPv4 /0 alone leaves IPv6 uncovered.
        let rules = vec![
            scoped("v4", Action::Allow, "0.0.0.0/0"),
            scoped("v6", Action::Allow, "::/0"),
            r("late", Action::Block, (22, 22)),
        ];
        assert_eq!(kinds(&rules), vec![FindingKind::Shadowed]);
        let rules = vec![
            scoped("v4", Action::Allow, "0.0.0.0/0"),
            r("late", Action::Block, (22, 22)),
        ];
        assert_eq!(kinds(&rules), vec![FindingKind::Conflict]);
    }

    #[test]
    fn union_any_protocol_semantics() {
        // Any-with-ports matches TCP/UDP only, so a single
        // TCP+UDP rule covers it (pairwise protocol_covers
        // cannot express this).
        let mut tcpudp = r("tcpudp", Action::Allow, (80, 80));
        tcpudp.protocol = Protocol::TcpUdp;
        let mut any_ports = r("any", Action::Block, (80, 80));
        any_ports.protocol = Protocol::Any;
        assert_eq!(kinds(&[tcpudp, any_ports]), vec![FindingKind::Shadowed]);
        // Portless Any also covers other IP protocols: TCP +
        // UDP + ICMP do not jointly cover it.
        let portless = |name: &str, action: Action, protocol: Protocol| {
            let mut rule = r(name, action, (80, 80));
            rule.protocol = protocol;
            rule.ports = None;
            rule
        };
        let rules = vec![
            portless("tcp", Action::Allow, Protocol::Tcp),
            portless("udp", Action::Allow, Protocol::Udp),
            portless("icmp", Action::Allow, Protocol::Icmp),
            portless("any", Action::Block, Protocol::Any),
        ];
        assert!(
            !kinds(&rules).contains(&FindingKind::Shadowed),
            "{:?}",
            analyze_rules(&rules)
        );
    }

    #[test]
    fn union_never_claimed_from_limit_disabled_or_non_first_match() {
        // Limit is non-terminal: over-rate traffic falls
        // through to the later Block, so no shadow.
        let rules = vec![
            r("lim", Action::Limit, (80, 90)),
            r("b", Action::Allow, (91, 100)),
            r("late", Action::Block, (80, 100)),
        ];
        assert!(
            !kinds(&rules).contains(&FindingKind::Shadowed),
            "{:?}",
            analyze_rules(&rules)
        );
        // A disabled contributor covers nothing.
        let mut off = r("off", Action::Allow, (91, 100));
        off.enabled = false;
        let rules = vec![
            r("a", Action::Allow, (80, 90)),
            off,
            r("late", Action::Block, (80, 100)),
        ];
        assert_eq!(kinds(&rules), vec![FindingKind::Conflict]);
        // Windows block-precedence: joint earlier Allows do
        // not shadow a later Block.
        let win = |name: &str, action: Action, ports: (u16, u16)| {
            let mut rule = r(name, action, ports);
            rule.backend = Backend::WindowsDefender;
            rule
        };
        let rules = vec![
            win("a", Action::Allow, (80, 90)),
            win("b", Action::Allow, (91, 100)),
            win("late", Action::Block, (80, 100)),
        ];
        assert!(
            analyze_rules(&rules).is_empty(),
            "{:?}",
            analyze_rules(&rules)
        );
        // Direction still separates planes.
        let mut out = r("out", Action::Allow, (91, 100));
        out.direction = Direction::Outbound;
        let rules = vec![
            r("a", Action::Allow, (80, 90)),
            out,
            r("late", Action::Block, (80, 100)),
        ];
        assert_eq!(kinds(&rules), vec![FindingKind::Conflict]);
    }

    #[test]
    fn union_later_limit_is_shadowed_by_terminal_cover() {
        let rules = vec![
            r("a", Action::Allow, (80, 90)),
            r("b", Action::Allow, (91, 100)),
            r("lim", Action::Limit, (80, 100)),
        ];
        assert_eq!(kinds(&rules), vec![FindingKind::Shadowed]);
    }
}

#[cfg(test)]
mod firewall_depth2_tests {
    use super::*;

    fn r(name: &str, action: Action, ports: (u16, u16)) -> Rule {
        Rule::new_port(
            name,
            action,
            Direction::Inbound,
            Protocol::Tcp,
            ports,
            Profile::All,
            Backend::Ufw,
        )
    }

    #[test]
    fn shadowed_rule_mints_no_false_conflict() {
        // The middle Allow is shadowed by the first Block, so
        // it cannot conflict with the later Block: overlapping
        // traffic follows the first Block, not the Allow.
        let rules = vec![
            r("block", Action::Block, (80, 90)),
            r("shadowed-allow", Action::Allow, (80, 90)),
            r("later-block", Action::Block, (85, 95)),
        ];
        let f = analyze_rules(&rules);
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!(f[0].kind, FindingKind::Shadowed);
        assert_eq!(f[0].later, 1);
    }

    #[test]
    fn union_redundant_rule_is_not_named_single_coverer() {
        // The third Allow is union-redundant; the later Block
        // is shadowed by the combination of the first two, not
        // by the unreachable third rule alone.
        let rules = vec![
            r("lo", Action::Allow, (80, 90)),
            r("hi", Action::Allow, (91, 100)),
            r("union", Action::Allow, (80, 100)),
            r("late", Action::Block, (80, 100)),
        ];
        let f = analyze_rules(&rules);
        assert_eq!(f.len(), 2, "{f:?}");
        assert_eq!(f[1].kind, FindingKind::Shadowed);
        assert!(
            f[1].message.contains("combination of 2"),
            "{}",
            f[1].message
        );
    }

    #[test]
    fn duplicates_do_not_exhaust_union_candidate_cap() {
        let mut rules = vec![r("lo", Action::Allow, (80, 90))];
        for i in 0..70 {
            rules.push(r(&format!("dup{i}"), Action::Allow, (80, 90)));
        }
        rules.push(r("hi", Action::Allow, (91, 100)));
        rules.push(r("late", Action::Block, (80, 100)));
        let f = analyze_rules(&rules);
        let last = f.last().unwrap();
        assert_eq!(last.kind, FindingKind::Shadowed, "{f:?}");
        assert_eq!(last.later, rules.len() - 1);
    }

    #[test]
    fn tcpudp_covers_any_with_ports() {
        let mut both = r("both", Action::Allow, (53, 53));
        both.protocol = Protocol::TcpUdp;
        let mut any = r("any", Action::Block, (53, 53));
        any.protocol = Protocol::Any;
        assert!(rule_covers(&both, &any));
        assert!(rule_covers(&any, &both));
        let f = analyze_rules(&[both, any]);
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!(f[0].kind, FindingKind::Shadowed);
    }

    #[test]
    fn forward_remote_is_incoherent_and_not_importable() {
        let mut fwd = r("fwd", Action::Allow, (80, 80));
        fwd.direction = Direction::Forward;
        fwd.remote = Some("10.0.0.0/8".into());
        fwd.backend = Backend::Nftables;
        assert!(!rule_covers(&fwd, &fwd.clone()));
        let text = r#"{"id":"x","name":"x","enabled":true,"action":"Allow","direction":"Forward","protocol":"TCP","ports":[80,80],"app":null,"remote":"10.0.0.0/8","profile":"All profiles","backend":"nftables"}"#;
        assert!(rule_from_json(text).is_err());
    }

    #[test]
    fn same_action_possible_match_keeps_verdict() {
        let pkt = Packet {
            direction: Direction::Inbound,
            protocol: Protocol::Tcp,
            port: Some(443),
            remote: Some("203.0.113.9".parse().unwrap()),
            profile: Profile::Public,
        };
        // Windows: possible app Allow + definite port Allow.
        let mut app = Rule::new_app(
            "browser",
            Action::Allow,
            Direction::Inbound,
            "/usr/bin/browser",
            Profile::All,
            Backend::WindowsDefender,
        );
        let mut win_allow = r("allow-https", Action::Allow, (443, 443));
        win_allow.backend = Backend::WindowsDefender;
        assert_eq!(
            effective_rule(&[win_allow, app.clone()], &pkt)
                .unwrap()
                .name,
            "allow-https"
        );
        // First-match: possible app Allow before definite Allow.
        app.backend = Backend::MacPf;
        let mut mac_allow = r("allow-https", Action::Allow, (443, 443));
        mac_allow.backend = Backend::MacPf;
        // (macOS already behaved this way; pin it.)
        assert!(effective_rule(&[app, mac_allow], &pkt).is_some());
        // First-match Linux: remote-scoped Allow with unknown
        // packet remote before a definite Allow.
        let mut lan = r("lan", Action::Allow, (443, 443));
        lan.remote = Some("192.168.0.0/16".into());
        let unknown_remote = Packet {
            remote: None,
            ..pkt
        };
        assert_eq!(
            effective_rule(
                &[lan, r("allow-https", Action::Allow, (443, 443))],
                &unknown_remote
            )
            .unwrap()
            .name,
            "allow-https"
        );
        // A possible Limit still leaves the outcome unknown.
        let lim = r("lim", Action::Limit, (443, 443));
        assert!(
            effective_rule(&[lim, r("allow-https", Action::Allow, (443, 443))], &pkt).is_none()
        );
    }

    #[test]
    fn finding_names_and_errors_redact_secrets_before_cap() {
        let secret = "hunter2hunter2hunter2";
        let rules = vec![
            r(&format!("token={secret}"), Action::Allow, (1, 65535)),
            r("block-ssh", Action::Block, (22, 22)),
        ];
        let f = analyze_rules(&rules);
        assert_eq!(f.len(), 1);
        assert!(!f[0].message.contains(secret), "{}", f[0].message);
        assert!(f[0].message.contains("[redacted]"), "{}", f[0].message);
        assert!(!format!("{f:?}").contains(secret));
        // Unknown import values are excerpted redacted.
        let bad = format!(
            "{{\"id\":\"i\",\"name\":\"x\",\"enabled\":true,\"action\":\"token={secret}\",\"direction\":\"Inbound\",\"protocol\":\"TCP\",\"ports\":[80,80],\"app\":null,\"remote\":null,\"profile\":\"Home\",\"backend\":\"ufw\"}}"
        );
        let err = rule_from_json(&bad).unwrap_err();
        assert!(!err.contains(secret), "{err}");
    }
}
