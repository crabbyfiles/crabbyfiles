//! Windows Defender Firewall (netsh) + macOS (Application Firewall /
//! pf) backends.
//!
//! Both drive the platform's own tools with an argument vector (never
//! a shell), always by absolute path: `netsh.exe` under a validated
//! SystemRoot on Windows, `/usr/libexec/ApplicationFirewall/
//! socketfilterfw` and `/sbin/pfctl` on macOS (never a PATH lookup a
//! planted binary could win). Parsers are pure and fixture-tested on Linux; execution is
//! cross-checked for `x86_64-pc-windows-gnu` / `aarch64-apple-darwin`
//! but **not yet run on real Windows/macOS hardware**. Tool failures
//! (missing admin rights for pfctl, localized netsh output, ...) are
//! surfaced as warnings with an unavailable/partial snapshot rather
//! than invented rules.
//!
//! Known limitation: `netsh` output is localized on non-English
//! Windows; the parser understands the English field labels. When no
//! rules parse but netsh answered, the snapshot says so explicitly.

use crate::{
    parse_netsh_rule, parse_pf_rules, Action, Backend, Direction, FirewallStatus, Profile,
    Protocol, Rule, Snapshot, MAX_BACKEND_LINE_BYTES, MAX_BACKEND_TEXT_BYTES, MAX_PARSE_RULES,
};

/// Bounded, escaped excerpt of untrusted tool/error text for a
/// warning or error message: control/bidi/format characters are
/// escaped and the result is capped, so hostile output cannot forge
/// extra log lines or flood the UI.
fn sanitize_excerpt(text: &str, max_chars: usize) -> String {
    let mut out = String::new();
    let mut chars = text.chars();
    for c in chars.by_ref().take(max_chars) {
        if c.is_control() || c == '\\' || c == '"' || crate::is_identity_format_char(c) {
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

/// Cap/sanitise every warning a snapshot carries, whoever produced it.
fn bounded_warnings(warnings: Vec<String>) -> Vec<String> {
    // Count cap too, with a truncation marker: length-only
    // bounding let a hostile producer flood the snapshot.
    let total = warnings.len();
    let keep = if total > 64 { 63 } else { 64 };
    let mut out: Vec<String> = warnings
        .into_iter()
        .take(keep)
        .map(|w| sanitize_excerpt(&w, 300))
        .collect();
    if total > 64 {
        out.push(format!("…[truncated: showing 63 of {total} warnings]"));
    }
    out
}

// ---------- netsh parsers ----------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetshProfile {
    pub profile: Profile,
    /// Exact section heading identity ("Domain"/"Private"/"Public"):
    /// Domain and Private both model as Home, and encounter order
    /// must not decide which is which in detail output.
    pub heading: &'static str,
    pub state_on: Option<bool>,
    pub default_inbound: Option<Action>,
    pub default_outbound: Option<Action>,
    /// BlockInboundAlways: inbound Allow rules are overridden.
    pub lockdown: bool,
}

/// Exact netsh policy token -> (is_inbound, action). Lookalikes
/// (`AllowInboundEvil`) are not policy tokens.
fn policy_token(word: &str) -> Option<(bool, Action, bool)> {
    // No trim: a padded segment is not a policy token.
    // BlockInboundAlways is lockdown, not plain BlockInbound:
    // it overrides inbound Allow rules.
    Some(match word {
        "BlockInbound" => (true, Action::Block, false),
        "BlockInboundAlways" => (true, Action::Block, true),
        "AllowInbound" => (true, Action::Allow, false),
        "BlockOutbound" => (false, Action::Block, false),
        "AllowOutbound" => (false, Action::Allow, false),
        _ => return None,
    })
}

/// Parse `netsh advfirewall show allprofiles`:
/// ```text
/// Domain Profile Settings:
/// ----------------------------------------------------------------------
/// State                                 ON
/// Firewall Policy                       BlockInbound,AllowOutbound
/// ...
/// Private Profile Settings:
/// State                                 ON
/// Firewall Policy                       BlockInbound,AllowOutbound
/// Public Profile Settings:
/// State                                 OFF
/// ```
pub fn parse_netsh_profiles(text: &str) -> Vec<NetshProfile> {
    parse_netsh_profiles_detailed(text).0
}

/// As [`parse_netsh_profiles`], plus whether the dump was
/// partial (duplicate/unknown/lookalike section, oversized
/// line, unknown policy token): three clean sections beside a
/// poisoned fourth must not read as a complete dump.
fn parse_netsh_profiles_detailed(text: &str) -> (Vec<NetshProfile>, bool) {
    if text.len() > MAX_BACKEND_TEXT_BYTES {
        return (Vec::new(), true);
    }
    let mut partial = false;
    let mut out: Vec<NetshProfile> = Vec::new();
    let mut seen_headings: Vec<String> = Vec::new();
    // Inside a duplicated section: its fields are ignored whole, so
    // a repeated Public section cannot flip the real OFF to ON.
    let mut in_duplicate = false;
    // First State/Policy line per profile wins even when malformed
    // or conflicting (value stays unknown, later lines are spoofs).
    let mut state_seen: Vec<usize> = Vec::new();
    let mut policy_seen: Vec<usize> = Vec::new();
    for line in text.lines() {
        if line.len() > MAX_BACKEND_LINE_BYTES {
            partial = true;
            // An oversized heading-like line poisons its section,
            // and an oversized State/Policy line still counts as
            // that field's first (unreadable) occurrence: a later
            // clean line must not mint the verdict it hid.
            let lower = line.to_ascii_lowercase();
            if lower.contains("profile settings") {
                in_duplicate = true;
            } else if !in_duplicate && !out.is_empty() {
                let idx = out.len() - 1;
                if line.starts_with("State") && !state_seen.contains(&idx) {
                    state_seen.push(idx);
                }
                if line.starts_with("Firewall Policy") && !policy_seen.contains(&idx) {
                    policy_seen.push(idx);
                }
            }
            continue;
        }
        // Exact netsh lines: no trim repair of a padded
        // heading/state line into a profile verdict.
        let lower = line.to_ascii_lowercase();
        // Heading-like but not an exact heading (missing colon,
        // padded, case variant, trailing junk, singular
        // "Setting"): poison the section. Its State/Policy lines
        // belong to no trusted profile and must not be attributed
        // to the previous section either.
        let stripped = lower.trim_start_matches(|c: char| !c.is_ascii_alphanumeric());
        let heading_like = lower.contains("profile settings")
            || stripped.starts_with("domain profile")
            || stripped.starts_with("private profile")
            || stripped.starts_with("public profile");
        let exact_heading = matches!(
            line,
            "Public Profile Settings:" | "Private Profile Settings:" | "Domain Profile Settings:"
        );
        if heading_like && !exact_heading {
            partial = true;
            in_duplicate = true;
            continue;
        }
        if lower.ends_with("profile settings:") {
            // Exact headings only: a lookalike ("PublicEvil ..."),
            // a case variant, or an unknown section must not
            // mint a profile verdict (its fields are ignored).
            let (profile, heading) = match line {
                "Public Profile Settings:" => (Profile::Public, "Public"),
                // Domain is the managed variant of Private for our model.
                "Private Profile Settings:" => (Profile::Home, "Private"),
                "Domain Profile Settings:" => (Profile::Home, "Domain"),
                _ => {
                    partial = true;
                    in_duplicate = true;
                    continue;
                }
            };
            if seen_headings.iter().any(|h| h == line) {
                partial = true;
                in_duplicate = true;
                continue;
            }
            seen_headings.push(line.to_string());
            in_duplicate = false;
            if out.len() >= 64 {
                partial = true;
                in_duplicate = true;
                continue;
            }
            out.push(NetshProfile {
                profile,
                heading,
                state_on: None,
                default_inbound: None,
                default_outbound: None,
                lockdown: false,
            });
            continue;
        }
        if in_duplicate || out.is_empty() {
            continue;
        }
        let idx = out.len() - 1;
        // A tab/padded State or Firewall Policy line is that
        // field's first occurrence even though unreadable: a
        // later clean line must not mint the verdict it hid.
        if line.starts_with("State")
            && line[5..].starts_with(|c: char| !c.is_ascii_alphanumeric())
            && !line[5..].starts_with(' ')
        {
            if !state_seen.contains(&idx) {
                state_seen.push(idx);
            }
            continue;
        }
        if line.starts_with("Firewall Policy")
            && line["Firewall Policy".len()..].starts_with(|c: char| !c.is_ascii_alphanumeric())
            && !line["Firewall Policy".len()..].starts_with(' ')
        {
            if !policy_seen.contains(&idx) {
                policy_seen.push(idx);
            }
            continue;
        }
        let cur = &mut out[idx];
        // Exact label: `StateON`/`StateEvil ON` are not the field,
        // and the value column is ASCII spaces with exact
        // ON/OFF (no case-fold or NBSP/tab repair).
        if let Some(rest) = line.strip_prefix("State").filter(|r| r.starts_with(' ')) {
            if state_seen.contains(&idx) {
                continue;
            }
            state_seen.push(idx);
            match rest.trim_start_matches(' ') {
                "ON" => cur.state_on = Some(true),
                "OFF" => cur.state_on = Some(false),
                _ => {}
            }
        } else if let Some(rest) = line
            .strip_prefix("Firewall Policy")
            .filter(|r| r.starts_with(' '))
        {
            if policy_seen.contains(&idx) {
                continue;
            }
            policy_seen.push(idx);
            // "BlockInbound,AllowOutbound": exact tokens only, and a
            // direction named twice with different actions is
            // conflicting evidence (unknown), never last-wins.
            let (mut inbound, mut outbound) = (None, None);
            let (mut inbound_conflict, mut outbound_conflict) = (false, false);
            let mut unknown_token = false;
            for part in rest.trim_start_matches(' ').split(',') {
                match policy_token(part) {
                    Some((true, a, lockdown)) => {
                        if inbound.is_some_and(|x| x != a) {
                            inbound_conflict = true;
                        }
                        inbound = Some(a);
                        if lockdown {
                            cur.lockdown = true;
                        }
                    }
                    Some((false, a, _)) => {
                        if outbound.is_some_and(|x| x != a) {
                            outbound_conflict = true;
                        }
                        outbound = Some(a);
                    }
                    // An unknown/empty token is conflicting
                    // evidence; the recognised half must not
                    // survive as a clean policy verdict.
                    None => {
                        unknown_token = true;
                        partial = true;
                    }
                }
            }
            cur.default_inbound = if inbound_conflict || unknown_token {
                None
            } else {
                inbound
            };
            cur.default_outbound = if outbound_conflict || unknown_token {
                None
            } else {
                outbound
            };
        }
    }
    (out, partial)
}

/// Parse `netsh advfirewall firewall show rule name=all` (many record
/// blocks separated by dashed lines). Duplicate rule names are common
/// on Windows, so every id carries its 1-based record index
/// (`windows:{name}#{n}`): uniqueness never depends on the name, and
/// a name containing `#` or differing only by case cannot collide
/// with another record's id.
pub fn parse_netsh_rules(text: &str) -> Vec<Rule> {
    parse_netsh_rules_detailed(text).0
}

/// As [`parse_netsh_rules`], plus partial-list warnings (oversized
/// text, a poisoned over-cap block, the rule cap) for snapshots:
/// a truncated rule list must never present as complete.
fn parse_netsh_rules_detailed(text: &str) -> (Vec<Rule>, Vec<String>) {
    if text.len() > MAX_BACKEND_TEXT_BYTES {
        return (
            Vec::new(),
            vec![format!(
                "netsh rule output exceeds the {MAX_BACKEND_TEXT_BYTES}-byte parse cap; rule list refused (partial)"
            )],
        );
    }
    let mut rules: Vec<Rule> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
    let mut block = String::new();
    // A block that hit the size cap (or held an oversized line) is
    // poisoned whole: parsing its truncated head could mint a rule
    // whose restricting fields were in the discarded tail.
    let mut block_poisoned = false;
    let mut poisoned_blocks = 0usize;
    let mut cap_warned = false;
    // 1-based record index for ids: dropped records still
    // consume their index, so surviving ids do not shift.
    let mut record_idx = 0usize;
    let flush = |block: &str,
                 poisoned: bool,
                 rules: &mut Vec<Rule>,
                 poisoned_blocks: &mut usize,
                 cap_warned: &mut bool,
                 warnings: &mut Vec<String>,
                 record_idx: &mut usize| {
        if block.contains("Rule Name:") {
            *record_idx += 1;
        }
        if !block.contains("Rule Name:") {
            // A poisoned block with no readable Rule Name (the
            // name line itself was oversized) is still a dropped
            // record: count it, never silently vanish it. Garbage
            // preamble material likewise marks the list partial.
            if poisoned || !block.trim().is_empty() {
                *poisoned_blocks += 1;
            }
            return;
        }
        if poisoned {
            *poisoned_blocks += 1;
            return;
        }
        if rules.len() >= MAX_PARSE_RULES {
            if !*cap_warned {
                *cap_warned = true;
                warnings.push(format!(
                    "netsh rule list exceeds the {MAX_PARSE_RULES}-rule parse cap; list is partial"
                ));
            }
            return;
        }
        if let Some(mut rule) = parse_netsh_rule(block) {
            rule.id = format!("windows:{}#{}", rule.name, *record_idx);
            rules.push(rule);
        } else {
            // A rejected record is a dropped rule (possibly a
            // Block): the list is partial, never silently complete.
            *poisoned_blocks += 1;
        }
    };
    for line in text.lines() {
        // netsh prints "Rule Name: X" at column 0, then a dashed
        // separator, then the fields — records split on a
        // column-0 Rule Name only. An indented lookalike inside a
        // record is data (and rejected by the record parser), not
        // a new record boundary.
        if line.starts_with("Rule Name:") {
            if block.contains("Rule Name:") || block_poisoned || !block.trim().is_empty() {
                flush(
                    &block,
                    block_poisoned,
                    &mut rules,
                    &mut poisoned_blocks,
                    &mut cap_warned,
                    &mut warnings,
                    &mut record_idx,
                );
            }
            // A fresh record also clears any poisoned preamble.
            block.clear();
            block_poisoned = false;
        }
        if line.len() > MAX_BACKEND_LINE_BYTES {
            block_poisoned = true;
            continue;
        }
        // One record block is small; an unbounded block (no Rule
        // Name separator) must not clone the whole input, and a
        // block that outgrows the cap is poisoned, not truncated
        // into a parseable head.
        if block.len() + line.len() + 1 <= 64 * 1024 {
            if !block_poisoned {
                block.push_str(line);
                block.push('\n');
            }
        } else {
            block_poisoned = true;
        }
    }
    flush(
        &block,
        block_poisoned,
        &mut rules,
        &mut poisoned_blocks,
        &mut cap_warned,
        &mut warnings,
        &mut record_idx,
    );
    if poisoned_blocks > 0 {
        warnings.push(format!(
            "{poisoned_blocks} netsh rule record(s) were refused (oversized or unparsable); rule list is partial"
        ));
    }
    (rules, warnings)
}

/// Build a snapshot from netsh profile + rule text. Pure.
///
/// The enabled verdict requires all three profile sections
/// (Domain, Private, Public) with known state: a partial dump is
/// `enabled: None` plus a warning, never a guess from whichever
/// section happened to parse. Domain and Private both map to
/// [`Profile::Home`], so a complete dump has two Home entries; a
/// Home rule is in effect only when both are ON (the model cannot
/// tell a Domain-scoped rule from a Private-scoped one), a Public
/// rule only when Public is ON, and an All-profiles rule only when
/// every profile is ON. A rule whose profile is OFF or unknown is
/// shown disabled (configured, not in effect). The snapshot's
/// default policies are set only when all three profiles agree;
/// `show allprofiles` does not say which profile is current, so no
/// current profile is guessed (`Profile::All` = not determined).
pub fn snapshot_from_netsh(profiles_text: &str, rules_text: Option<&str>) -> Snapshot {
    let (profiles, profiles_partial) = parse_netsh_profiles_detailed(profiles_text);
    let (mut rules, mut warnings) = match rules_text {
        Some(text) => parse_netsh_rules_detailed(text),
        None => (Vec::new(), Vec::new()),
    };
    let home: Vec<&NetshProfile> = profiles
        .iter()
        .filter(|p| p.profile == Profile::Home)
        .collect();
    let public: Vec<&NetshProfile> = profiles
        .iter()
        .filter(|p| p.profile == Profile::Public)
        .collect();
    let complete =
        home.len() == 2 && public.len() == 1 && profiles.iter().all(|p| p.state_on.is_some());
    // Current profile is not determined: mixed ON/OFF is
    // unknown (the current profile could be the OFF one), not
    // "on because some profile is".
    let enabled = if complete && profiles.iter().all(|p| p.state_on == Some(true)) {
        Some(true)
    } else if complete && profiles.iter().all(|p| p.state_on == Some(false)) {
        Some(false)
    } else {
        None
    };
    let home_on = home.len() == 2 && home.iter().all(|p| p.state_on == Some(true));
    let public_on = public.len() == 1 && public[0].state_on == Some(true);
    let all_on = complete && profiles.iter().all(|p| p.state_on == Some(true));
    let lockdown = profiles.iter().any(|p| p.lockdown);
    for r in &mut rules {
        let profile_on = match r.profile {
            Profile::Home => home_on,
            Profile::Public => public_on,
            Profile::All => all_on,
        };
        r.enabled = r.enabled && profile_on;
        // BlockInboundAlways overrides inbound Allow rules on
        // the lockdown profile; current profile unknown, so no
        // inbound Allow is shown in effect.
        if lockdown && r.direction == Direction::Inbound && r.action == Action::Allow {
            r.enabled = false;
        }
    }
    if lockdown {
        warnings.push(
            "a profile uses BlockInboundAlways (lockdown): inbound Allow rules are overridden and shown disabled"
                .into(),
        );
    }
    if complete && enabled.is_none() {
        warnings.push(
            "netsh profiles are mixed ON/OFF and the current profile is not determined; enabled state is unknown"
                .into(),
        );
    }
    // Defaults only on unanimous agreement across all three
    // profiles; a single profile's policy is not the snapshot's.
    let agreed = |pick: fn(&NetshProfile) -> Option<Action>| -> Option<Action> {
        // Defaults are in effect only when every profile is ON;
        // reporting them while OFF/mixed is Protected-when-not.
        if !all_on {
            return None;
        }
        let first = pick(&profiles[0])?;
        profiles
            .iter()
            .all(|p| pick(p) == Some(first))
            .then_some(first)
    };
    if profiles.is_empty() {
        if profiles_text.len() > MAX_BACKEND_TEXT_BYTES {
            warnings.push(format!(
                "netsh profile output exceeds the {MAX_BACKEND_TEXT_BYTES}-byte parse cap; profile state refused (partial)"
            ));
        } else {
            warnings.push(
                "netsh answered but no profile sections were understood (localized Windows output is not parsed yet)"
                    .into(),
            );
        }
    } else if !complete {
        warnings.push(
            "netsh profile dump is partial (Domain, Private and Public with known state are required); firewall enabled state is unknown and rules on OFF/unknown profiles are shown disabled"
                .into(),
        );
    } else if profiles_partial {
        warnings.push(
            "netsh profile dump contained duplicate/unknown sections or unknown policy tokens beside the three profiles; dump is partial"
                .into(),
        );
    }
    if let Some(text) = rules_text {
        if rules.is_empty() && text.contains("Rule Name") && warnings.is_empty() {
            warnings.push("netsh listed rules but none could be parsed".into());
        }
    }
    let detail = if profiles.is_empty() {
        "Read from netsh advfirewall (profile state not understood)".to_string()
    } else {
        let parts: Vec<String> = profiles
            .iter()
            .map(|p| {
                let label = p.heading;
                format!(
                    "{} {}",
                    label,
                    match p.state_on {
                        Some(true) => "ON",
                        Some(false) => "OFF",
                        None => "unknown",
                    }
                )
            })
            .collect();
        format!(
            "Windows Defender Firewall via netsh advfirewall: {} (current profile not determined; unverified on hardware)",
            parts.join(", ")
        )
    };
    Snapshot {
        captured_at: crate::now_unix_secs(),
        status: FirewallStatus {
            backend: Backend::WindowsDefender,
            // Garbage in, unavailable out — never a readable-looking
            // snapshot with invented state.
            available: !profiles.is_empty() || !rules.is_empty(),
            enabled,
            profile: Profile::All,
            default_inbound: agreed(|p| p.default_inbound),
            default_outbound: agreed(|p| p.default_outbound),
            detail,
            privileged: crate::is_privileged(),
        },
        rules,
        warnings: bounded_warnings(warnings),
    }
}

// ---------- macOS parsers ----------

/// `socketfilterfw --getglobalstate`:
/// "Firewall is enabled. (State = 1)" / "Firewall is disabled. (State = 0)"
/// State 2 = block all incoming.
///
/// Anchored to the whole output (one optional trailing newline):
/// the tool prints exactly one line, so prose/state fragments
/// embedded in other text, conflicting extra lines, case variants
/// or padded spellings are foreign text, not a verdict.
pub fn parse_socketfilterfw_state(text: &str) -> Option<bool> {
    if text.len() > MAX_BACKEND_LINE_BYTES {
        return None;
    }
    let line = text.strip_suffix('\n').unwrap_or(text);
    let line = line.strip_suffix('\r').unwrap_or(line);
    match line {
        "Firewall is enabled. (State = 1)" | "Firewall is enabled. (State = 2)" => Some(true),
        "Firewall is disabled. (State = 0)" => Some(false),
        _ => None,
    }
}

/// `socketfilterfw --listapps`:
/// ```text
/// ALF: total number of apps = 2
///
/// 1 :  /Applications/Safari.app
///      ( Allow incoming connections )
///
/// 2 :  /usr/libexec/sshd-keygen-wrapper
///      ( Block incoming connections )
/// ```
///
/// Strict shape: the declared total is the first non-empty line,
/// rows are numbered sequentially `1..=total`, each verdict binds
/// to the app row directly above it (a blank, oversized or garbage
/// line breaks the pairing), and the parsed count must equal the
/// total. Anything else is partial output, reported as such by
/// snapshots instead of presenting a truncated list as complete.
pub fn parse_socketfilterfw_apps(text: &str) -> Vec<Rule> {
    parse_socketfilterfw_apps_detailed(text).0
}

fn parse_socketfilterfw_apps_detailed(text: &str) -> (Vec<Rule>, Vec<String>) {
    if text.len() > MAX_BACKEND_TEXT_BYTES {
        return (
            Vec::new(),
            vec![format!(
                "socketfilterfw app list exceeds the {MAX_BACKEND_TEXT_BYTES}-byte parse cap; list refused (partial)"
            )],
        );
    }
    let mut rules: Vec<Rule> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
    let mut partial = false;
    let mut total: Option<u32> = None;
    let mut expected: u32 = 1;
    let mut rows_seen: u32 = 0;
    let mut pending_app: Option<String> = None;
    let mut started = false; // first non-empty line seen
    for raw_line in text.lines() {
        if raw_line.len() > MAX_BACKEND_LINE_BYTES {
            // Oversized line: breaks any pending pairing and makes
            // the list partial; it is never skipped silently.
            partial = true;
            pending_app = None;
            started = true;
            continue;
        }
        // Exact listapps grammar: ASCII spaces only. Tab/NBSP
        // padding is foreign text, never trim-repaired into a
        // total, row, path or verdict.
        if raw_line.chars().any(|c| c.is_whitespace() && c != ' ') {
            partial = true;
            pending_app = None;
            started = true;
            continue;
        }
        let line = raw_line.trim_end_matches(' ');
        if line.is_empty() {
            // A blank line breaks the app/verdict pairing.
            if pending_app.take().is_some() {
                partial = true;
            }
            continue;
        }
        if total.is_none() {
            // The total must be the first non-empty line; rows or
            // garbage before it mean this is not listapps output
            // we can trust a count from.
            let parsed = line
                .strip_prefix("ALF: total number of apps = ")
                .filter(|v| {
                    !v.is_empty()
                        && v.bytes().all(|b| b.is_ascii_digit())
                        && !(v.len() > 1 && v.starts_with('0'))
                })
                .and_then(|v| v.parse::<u32>().ok());
            match parsed {
                Some(n) if !started => {
                    total = Some(n);
                    started = true;
                    if n as usize > MAX_PARSE_RULES {
                        partial = true;
                    }
                    continue;
                }
                _ => {
                    return (
                        Vec::new(),
                        vec![
                            "socketfilterfw app list did not start with a valid ALF total; list refused (partial)"
                                .into(),
                        ],
                    );
                }
            }
        }
        started = true;
        if line.starts_with("ALF: total number of apps") {
            // A second total is spoofed/conflicting output.
            partial = true;
            pending_app = None;
            continue;
        }
        if let Some((num, rest)) = line.split_once(" :  ") {
            let strict_num = !num.is_empty()
                && num.bytes().all(|b| b.is_ascii_digit())
                && !(num.len() > 1 && num.starts_with('0'))
                && num.parse::<u32>().is_ok_and(|n| n > 0);
            if strict_num && rest.starts_with('/') && raw_line.ends_with(' ') {
                // Trailing-space app identity must not be
                // trim-repaired into a different app.
                partial = true;
                pending_app = None;
                continue;
            }
            if strict_num && rest.starts_with('/') {
                let n: u32 = num.parse().unwrap_or(0);
                if pending_app.take().is_some() {
                    partial = true; // previous row never got a verdict
                }
                if n != expected || total.is_some_and(|t| n > t) {
                    // Out-of-sequence / beyond-total row: refused,
                    // and the list is partial. `expected` does not
                    // advance, so the in-sequence remainder can
                    // still parse.
                    partial = true;
                    continue;
                }
                expected += 1;
                rows_seen += 1;
                let app = rest;
                // Control/format chars in a path can disguise
                // which app a rule belongs to; such a row is
                // skipped, as is a path with no app name.
                let name = app.rsplit('/').next().unwrap_or("");
                if name.is_empty()
                    || name == ".."
                    || name == "."
                    || app.contains("/./")
                    || app.contains("/../")
                    || app.ends_with("/..")
                    || app.ends_with("/.")
                    || app.ends_with(' ')
                    || app
                        .chars()
                        .any(|c| c.is_control() || (c.is_whitespace() && c != ' '))
                    || crate::has_identity_format_char(app)
                {
                    partial = true;
                    pending_app = None;
                } else {
                    pending_app = Some(app.to_string());
                }
                continue;
            }
        }
        let verdict_line = line.trim_start_matches(' ');
        if verdict_line.contains("incoming connections") {
            // Exact parenthesised verdict only: substring matching
            // read `Disallow`/`Not allowed` as Allow, and doubled
            // or missing parens are not the tool's verdict line.
            let action = match verdict_line {
                "( Block incoming connections )" => Some(Action::Block),
                "( Allow incoming connections )" => Some(Action::Allow),
                _ => None,
            };
            match (action, pending_app.take()) {
                (Some(action), Some(app)) => {
                    if rules.len() >= MAX_PARSE_RULES {
                        partial = true;
                        continue;
                    }
                    let name = app.rsplit('/').next().unwrap_or(&app).to_string();
                    rules.push(Rule {
                        id: format!("macapp:{app}"),
                        name,
                        enabled: true,
                        action,
                        direction: Direction::Inbound,
                        protocol: Protocol::Any,
                        ports: None,
                        app: Some(app),
                        remote: None,
                        profile: Profile::All,
                        backend: Backend::MacPf,
                        handle: None,
                        number: None,
                        raw: line.to_string(),
                    });
                }
                _ => partial = true,
            }
            continue;
        }
        // Any other non-empty line is garbage in this grammar: it
        // breaks the pairing and makes the list partial.
        partial = true;
        pending_app = None;
    }
    let Some(total) = total else {
        // Empty / blank-only output has no total to trust.
        return (
            Vec::new(),
            vec![
                "socketfilterfw app list did not start with a valid ALF total; list refused (partial)"
                    .into(),
            ],
        );
    };
    if pending_app.is_some() {
        partial = true;
    }
    // One app, one verdict: differing duplicate rows are
    // ambiguous evidence (neither copy stands); identical
    // copies collapse to the single rule they repeat.
    // Duplicate identity is canonical: `//` respellings and
    // case variants (case-insensitive APFS) are the same app;
    // contradictory verdicts for it are ambiguous, neither stands.
    let canon = |app: &str| -> String {
        let mut out = String::new();
        let mut prev_slash = false;
        for c in app.chars() {
            if c == '/' {
                if prev_slash {
                    continue;
                }
                prev_slash = true;
            } else {
                prev_slash = false;
            }
            out.extend(c.to_lowercase());
        }
        out
    };
    let mut ambiguous: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let mut verdict_by_app: std::collections::BTreeMap<String, Action> =
        std::collections::BTreeMap::new();
    for r in &rules {
        if let Some(app) = &r.app {
            let key = canon(app);
            match verdict_by_app.get(&key) {
                Some(prev) if *prev != r.action => {
                    ambiguous.insert(key);
                }
                _ => {
                    verdict_by_app.insert(key, r.action);
                }
            }
        }
    }
    rules.retain(|r| {
        r.app
            .as_ref()
            .is_none_or(|a| !ambiguous.contains(&canon(a)))
    });
    let mut seen_apps: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    rules.retain(|r| match &r.app {
        Some(app) => seen_apps.insert(canon(app)),
        None => true,
    });
    if rows_seen != total || rules.len() as u64 != u64::from(total) {
        partial = true;
    }
    if partial {
        warnings.push(format!(
            "socketfilterfw app list is partial: parsed {} of {total} declared app(s)",
            rules.len()
        ));
    }
    (rules, warnings)
}

/// `pfctl -s info` first line: "Status: Enabled for 3 days 04:12:33"
/// or "Status: Disabled".
///
/// Only the first non-empty line is the verdict: a tabbed,
/// oversized or otherwise malformed first line poisons the reading
/// (unknown), and later lines — including a spoofed second
/// `Status:` tail — are statistics, never a second verdict.
pub fn parse_pfctl_info(text: &str) -> Option<bool> {
    if text.len() > MAX_BACKEND_TEXT_BYTES {
        return None;
    }
    let line = text.lines().find(|l| !l.is_empty())?;
    if line.len() > MAX_BACKEND_LINE_BYTES {
        return None;
    }
    // Exact `Status: Enabled` grammar: one ASCII space, exact
    // case, and an ASCII-space/end boundary after the verdict
    // word. Tabs, NBSP or format chars glued to the word are not
    // the tool's line.
    let rest = line.strip_prefix("Status: ")?.trim_end_matches(' ');
    if rest.starts_with(' ') || rest.chars().any(|c| c.is_whitespace() && c != ' ') {
        return None;
    }
    // Tail grammar: only pfctl's own duration/status words and
    // digits/colons; arbitrary junk or format chars after the
    // verdict are not the tool's line.
    // Whitelist pfctl's real tail: "for N day(s) HH:MM:SS"
    // (Enabled only). Arbitrary words ("Enabled Disabled",
    // "Enabled evil") are foreign text, not a verdict.
    let tail_ok = |tail: &str| {
        if tail.is_empty() {
            return true;
        }
        // "for N day(s) [HH:MM:SS] [Debug: Level]" with single
        // spaces; a doubled space yields an empty part and fails.
        let parts: Vec<&str> = tail.split(' ').collect();
        if parts.iter().any(|w| w.is_empty()) {
            return false;
        }
        let mut i = 0;
        if parts.get(i) == Some(&"for") {
            if parts.len() < 3
                || parts[1].is_empty()
                || !parts[1].bytes().all(|b| b.is_ascii_digit())
                || !matches!(parts[2], "day" | "days")
            {
                return false;
            }
            i = 3;
            if let Some(t) = parts.get(i) {
                if t.contains(':') {
                    let seg: Vec<&str> = t.split(':').collect();
                    if seg.len() != 3
                        || !seg
                            .iter()
                            .all(|x| x.len() == 2 && x.bytes().all(|b| b.is_ascii_digit()))
                    {
                        return false;
                    }
                    i += 1;
                }
            }
        }
        if parts.get(i) == Some(&"Debug:") {
            i += 1;
            match parts.get(i) {
                Some(level)
                    if matches!(
                        *level,
                        "None" | "Urgent" | "Misc" | "Loud" | "Route" | "Table" | "Synproxy"
                    ) =>
                {
                    i += 1;
                }
                _ => return false,
            }
        }
        i == parts.len() && i > 0
    };
    let word = |w: &str| {
        rest.strip_prefix(w).is_some_and(|tail| {
            tail.is_empty() || (tail.starts_with(' ') && tail_ok(tail.trim_start_matches(' ')))
        })
    };
    if word("Enabled") {
        Some(true)
    } else if rest == "Disabled" {
        Some(false)
    } else {
        None
    }
}

/// Build a macOS snapshot from whatever could be read. Pure; the
/// caller supplies `None` + a warning for each unreadable source.
pub fn snapshot_from_macos(
    global_state: Option<&str>,
    listapps: Option<&str>,
    pf_rules: Option<&str>,
    pf_info: Option<&str>,
    mut warnings: Vec<String>,
) -> Snapshot {
    let app_fw = global_state.and_then(parse_socketfilterfw_state);
    let pf_on = pf_info.and_then(parse_pfctl_info);
    // Enabled only on positive evidence from a layer, disabled
    // only when both layers are known off: one layer off with the
    // other unknown (e.g. app firewall off, pf unreadable) is
    // unknown, not off.
    // Both layers on = on; both off = off; one on/one off or
    // unknown is partial protection, reported unknown.
    let enabled = match (app_fw, pf_on) {
        (Some(true), Some(true)) => Some(true),
        (Some(false), Some(false)) => Some(false),
        _ => None,
    };
    if global_state.is_some() && app_fw.is_none() {
        warnings.push("socketfilterfw global state was not understood".into());
    }
    if pf_info.is_some() && pf_on.is_none() {
        warnings.push("pfctl status was not understood".into());
    }
    let mut pf_available = false;
    let (mut rules, app_warnings) = match listapps {
        Some(text) => parse_socketfilterfw_apps_detailed(text),
        None => (Vec::new(), Vec::new()),
    };
    // Garbage/partial app lists warn; they never pass silently.
    warnings.extend(app_warnings);
    // Rules from a layer that is off (or whose state is unknown)
    // are configured, not in effect — same rule as inactive ufw.
    if app_fw != Some(true) {
        for r in &mut rules {
            r.enabled = false;
        }
    }
    if let Some(text) = pf_rules {
        let pf = parse_pf_rules(text);
        // pf parser warnings (partial/oversized/not-represented)
        // are part of the verdict; dropping them presented a
        // partial pf ruleset as complete.
        pf_available = pf.status.available;
        warnings.extend(pf.warnings);
        let mut pf_rules_parsed = pf.rules;
        if pf_on != Some(true) {
            for r in &mut pf_rules_parsed {
                r.enabled = false;
            }
        }
        rules.extend(pf_rules_parsed);
    }
    if listapps.is_none() {
        warnings
            .push("socketfilterfw app list not read; app rules may be missing (partial)".into());
    }
    if pf_rules.is_none() {
        warnings.push("pf rule list not read; pf rules may be missing (partial)".into());
    }
    if rules.len() > crate::MAX_PARSE_RULES {
        rules.truncate(crate::MAX_PARSE_RULES);
        warnings.push(format!(
            "macOS rule list exceeds the {}-rule parse cap; list truncated (partial)",
            crate::MAX_PARSE_RULES
        ));
    }
    // Available only on parsed evidence: supplied-but-ununderstood
    // text is unavailable, not a readable-looking snapshot.
    let available = app_fw.is_some() || pf_on.is_some() || pf_available;
    if !available && warnings.is_empty() {
        warnings.push("Neither socketfilterfw nor pfctl could be understood".into());
    }
    let block_all = global_state.is_some_and(|t| {
        let line = t.strip_suffix('\n').unwrap_or(t);
        let line = line.strip_suffix('\r').unwrap_or(line);
        line == "Firewall is enabled. (State = 2)"
    });
    if block_all {
        // Block-all overrides inbound Allow rules at both
        // layers (per-app ALF and pf port rules): leaving pf
        // Allows enabled counted them as exposure under
        // block-all.
        for r in &mut rules {
            if r.direction == Direction::Inbound && r.action == Action::Allow {
                r.enabled = false;
            }
        }
    }
    if block_all {
        warnings.push(
            "macOS Application Firewall is in block-all-incoming mode (State = 2), stricter than ordinary ON"
                .into(),
        );
    }
    let detail = format!(
        "macOS Application Firewall {} / pf {} via socketfilterfw+pfctl (unverified on hardware)",
        match app_fw {
            Some(true) if block_all => "ON (block all incoming)",
            Some(true) => "ON",
            Some(false) => "OFF",
            None => "unknown",
        },
        match pf_on {
            Some(true) => "enabled",
            Some(false) => "disabled",
            None => "unknown (pfctl usually needs root)",
        },
    );
    Snapshot {
        captured_at: crate::now_unix_secs(),
        status: FirewallStatus {
            backend: Backend::MacPf,
            available,
            enabled,
            profile: Profile::All,
            default_inbound: None,
            default_outbound: None,
            detail,
            privileged: crate::is_privileged(),
        },
        rules,
        warnings: bounded_warnings(warnings),
    }
}

// ---------- execution ----------

#[cfg(any(windows, target_os = "macos"))]
fn run_capture(prog: &str, args: &[&str]) -> Result<String, String> {
    let out = crate::run_bounded_cmd(
        prog,
        args,
        std::time::Duration::from_secs(15),
        4 * 1024 * 1024,
    )
    .map_err(|e| format!("could not run {prog}: {e}"))?;
    if out.timed_out {
        return Err(format!("{prog} timed out after 15s"));
    }
    if out.truncated {
        return Err(format!(
            "{prog} output exceeded the capture cap; refusing a partial ruleset"
        ));
    }
    if !out.status.success() {
        // Status first: a failing tool with invalid stdout is a
        // tool failure, not a UTF-8 refusal masking it.
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout_lossy = String::from_utf8_lossy(&out.stdout);
        let msg = if stderr.trim().is_empty() {
            stdout_lossy.trim()
        } else {
            stderr.trim()
        };
        let msg = if msg.is_empty() { "no output" } else { msg };
        return Err(format!(
            "{prog} {} failed ({}): {}",
            args.join(" "),
            out.status,
            sanitize_excerpt(msg.lines().next().unwrap_or("").trim(), 200)
        ));
    }
    // Strict UTF-8: lossy decoding would repair invalid bytes
    // into replacement characters a parser might then read as a
    // verdict the tool never printed.
    String::from_utf8(out.stdout)
        .map_err(|_| format!("{prog} output was not valid UTF-8; refusing to parse it"))
}

/// `netsh.exe` pinned under a validated SystemRoot, mirroring the
/// crate root's private `netsh_path` (not visible from here): the
/// environment is attacker-influencable, so a SystemRoot of
/// `C:\evil` must not redirect execution, and a bare `netsh`
/// PATH lookup must never decide which binary runs.
#[cfg(any(windows, test))]
fn validated_netsh_path(system_root: Option<&str>) -> String {
    let valid = system_root.is_some_and(|r| {
        let b = r.as_bytes();
        b.len() == 10
            // Only C: — a planted D:\Windows\System32\netsh.exe
            // on a user-writable volume must not run (parity with
            // the plan path's GetSystemDirectoryW rule).
            && (b[0] == b'C' || b[0] == b'c')
            && &b[1..3] == b":\\"
            && b[3..].eq_ignore_ascii_case(b"windows")
    });
    let root = if valid {
        system_root.unwrap()
    } else {
        r"C:\Windows"
    };
    format!(r"{root}\System32\netsh.exe")
}

#[cfg(windows)]
pub(crate) fn detect_windows() -> Snapshot {
    let netsh = validated_netsh_path(std::env::var("SystemRoot").ok().as_deref());
    match run_capture(&netsh, &["advfirewall", "show", "allprofiles"]) {
        Ok(profiles) => {
            let (rules, mut warnings) = match run_capture(
                &netsh,
                &["advfirewall", "firewall", "show", "rule", "name=all"],
            ) {
                Ok(text) => (Some(text), Vec::new()),
                Err(e) => (None, vec![format!("Rule list not read: {e}")]),
            };
            let mut snap = snapshot_from_netsh(&profiles, rules.as_deref());
            snap.warnings.append(&mut warnings);
            snap.warnings = bounded_warnings(snap.warnings);
            snap
        }
        Err(e) => Snapshot {
            captured_at: crate::now_unix_secs(),
            status: FirewallStatus {
                backend: Backend::WindowsDefender,
                available: false,
                enabled: None,
                profile: Profile::All,
                default_inbound: None,
                default_outbound: None,
                detail: format!("Windows Defender Firewall could not be read: {e}"),
                privileged: crate::is_privileged(),
            },
            rules: Vec::new(),
            warnings: bounded_warnings(vec![e]),
        },
    }
}

#[cfg(target_os = "macos")]
pub(crate) fn detect_macos() -> Snapshot {
    const SOCKETFILTERFW: &str = "/usr/libexec/ApplicationFirewall/socketfilterfw";
    let mut warnings = Vec::new();
    let mut grab = |prog: &str, args: &[&str], what: &str| -> Option<String> {
        match run_capture(prog, args) {
            Ok(t) => Some(t),
            Err(e) => {
                warnings.push(format!("{what} not read: {e}"));
                None
            }
        }
    };
    let global = grab(
        SOCKETFILTERFW,
        &["--getglobalstate"],
        "Application Firewall state",
    );
    let apps = grab(
        SOCKETFILTERFW,
        &["--listapps"],
        "Application Firewall app list",
    );
    // Absolute path, like socketfilterfw: never a PATH lookup.
    let pf_info = grab("/sbin/pfctl", &["-s", "info"], "pf status");
    let pf_rules = grab("/sbin/pfctl", &["-sr"], "pf rules");
    snapshot_from_macos(
        global.as_deref(),
        apps.as_deref(),
        pf_rules.as_deref(),
        pf_info.as_deref(),
        warnings,
    )
}

/// Windows token elevation (TokenElevation == 20) via advapi32 FFI.
#[cfg(windows)]
pub(crate) fn is_privileged_windows() -> bool {
    #[link(name = "advapi32")]
    extern "system" {
        fn OpenProcessToken(process: isize, access: u32, token: *mut isize) -> i32;
        fn GetTokenInformation(
            token: isize,
            class: u32,
            info: *mut u8,
            len: u32,
            returned: *mut u32,
        ) -> i32;
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> isize;
        fn CloseHandle(handle: isize) -> i32;
    }
    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_ELEVATION: u32 = 20;
    unsafe {
        let mut token: isize = 0;
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elevated: u32 = 0;
        let mut returned: u32 = 0;
        let ok = GetTokenInformation(
            token,
            TOKEN_ELEVATION,
            &mut elevated as *mut u32 as *mut u8,
            4,
            &mut returned,
        );
        CloseHandle(token);
        ok != 0 && elevated != 0
    }
}

#[cfg(target_os = "macos")]
pub(crate) fn is_privileged_macos() -> bool {
    extern "C" {
        fn geteuid() -> u32;
    }
    // Effective uid, not real uid: a setuid-root helper is
    // privileged for pfctl even when launched by a normal user.
    // SAFETY: geteuid is a plain libc getter with no preconditions.
    unsafe { geteuid() == 0 }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROFILES: &str = "\
Domain Profile Settings:
----------------------------------------------------------------------
State                                 ON
Firewall Policy                       BlockInbound,AllowOutbound
LocalFirewallRules                    N/A (GPO-store only)
InboundUserNotification               Enable

Private Profile Settings:
----------------------------------------------------------------------
State                                 ON
Firewall Policy                       BlockInbound,AllowOutbound

Public Profile Settings:
----------------------------------------------------------------------
State                                 OFF
Firewall Policy                       BlockInbound,AllowOutbound
Ok.
";

    const RULES: &str = "\
Rule Name:                            Core Networking - DNS (UDP-Out)
----------------------------------------------------------------------
Enabled:                              Yes
Direction:                            Out
Profiles:                             Domain,Private,Public
Grouping:                             Core Networking
LocalIP:                              Any
RemoteIP:                             Any
Protocol:                             UDP
LocalPort:                            Any
RemotePort:                           53
Edge traversal:                       No
Program:                              Any
Action:                               Allow

Rule Name:                            Crabby: SSH
----------------------------------------------------------------------
Enabled:                              Yes
Direction:                            In
Profiles:                             Private
LocalIP:                              Any
RemoteIP:                             192.168.1.0/24
Protocol:                             TCP
LocalPort:                            22
RemotePort:                           Any
Program:                              Any
Action:                               Allow

Rule Name:                            Crabby: SSH
----------------------------------------------------------------------
Enabled:                              No
Direction:                            In
Profiles:                             Public
LocalIP:                              Any
RemoteIP:                             Any
Protocol:                             TCP
LocalPort:                            2222
RemotePort:                           Any
RemoteIP:                             Any
Program:                              Any
Action:                               Block
Ok.
";

    #[test]
    fn netsh_profiles_and_rules_fixture() {
        let profiles = parse_netsh_profiles(PROFILES);
        assert_eq!(profiles.len(), 3);
        assert_eq!(profiles[0].profile, Profile::Home); // Domain
        assert_eq!(profiles[0].state_on, Some(true));
        assert_eq!(profiles[0].default_inbound, Some(Action::Block));
        assert_eq!(profiles[0].default_outbound, Some(Action::Allow));
        assert_eq!(profiles[2].profile, Profile::Public);
        assert_eq!(profiles[2].state_on, Some(false));

        let rules = parse_netsh_rules(RULES);
        assert_eq!(rules.len(), 3);
        assert_eq!(rules[0].direction, Direction::Outbound);
        assert_eq!(rules[0].protocol, Protocol::Udp);
        assert_eq!(rules[1].ports, Some((22, 22)));
        assert_eq!(rules[1].profile, Profile::Home);
        assert_eq!(rules[1].remote.as_deref(), Some("192.168.1.0/24"));
        // Every id carries its record index; disabled state is kept.
        assert_eq!(rules[0].id, "windows:Core Networking - DNS (UDP-Out)#1");
        assert_eq!(rules[1].id, "windows:Crabby: SSH#2");
        assert_eq!(rules[2].id, "windows:Crabby: SSH#3");
        assert!(!rules[2].enabled);
        assert_eq!(rules[2].action, Action::Block);

        let snap = snapshot_from_netsh(PROFILES, Some(RULES));
        assert!(snap.status.available);
        // Mixed ON/OFF, current profile unknown: enabled unknown.
        assert_eq!(snap.status.enabled, None);
        assert_eq!(snap.rules.len(), 3);
        // Public is OFF: the All-profiles rule is not in effect,
        // the Private (Home) rule is. Defaults agree on all three
        // profiles, so they are reported; no current profile is
        // guessed.
        assert!(!snap.rules[0].enabled);
        assert!(snap.rules[1].enabled);
        // Defaults not reported while a profile is OFF.
        assert_eq!(snap.status.default_inbound, None);
        assert_eq!(snap.status.default_outbound, None);
        assert_eq!(snap.status.profile, Profile::All);
    }

    #[test]
    fn netsh_all_off_and_unparsed() {
        let off = PROFILES.replace("ON", "OFF");
        assert_eq!(snapshot_from_netsh(&off, None).status.enabled, Some(false));
        let snap = snapshot_from_netsh("garbage", None);
        assert_eq!(snap.status.enabled, None);
        assert!(!snap.warnings.is_empty());
    }

    #[test]
    fn macos_parsers_fixture() {
        assert_eq!(
            parse_socketfilterfw_state("Firewall is enabled. (State = 1)"),
            Some(true)
        );
        assert_eq!(
            parse_socketfilterfw_state("Firewall is disabled. (State = 0)"),
            Some(false)
        );
        assert_eq!(
            parse_socketfilterfw_state("Firewall is enabled. (State = 2)"),
            Some(true),
            "block-all counts as on"
        );
        // Anchored to the whole output: fragments are not verdicts.
        assert_eq!(parse_socketfilterfw_state("State = 2"), None);
        assert_eq!(
            parse_socketfilterfw_state("Firewall is enabled. (State = 1)\nextra"),
            None
        );
        assert_eq!(parse_socketfilterfw_state("???"), None);

        let apps = "\
ALF: total number of apps = 2

1 :  /Applications/Safari.app
     ( Allow incoming connections )

2 :  /usr/libexec/sshd-keygen-wrapper
     ( Block incoming connections )
";
        let rules = parse_socketfilterfw_apps(apps);
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0].action, Action::Allow);
        assert_eq!(rules[0].app.as_deref(), Some("/Applications/Safari.app"));
        assert_eq!(rules[1].action, Action::Block);
        assert_eq!(rules[1].direction, Direction::Inbound);

        assert_eq!(
            parse_pfctl_info("Status: Enabled for 3 days 04:12:33 Debug: Urgent"),
            Some(true)
        );
        assert_eq!(parse_pfctl_info("Status: Disabled"), Some(false));

        let snap = snapshot_from_macos(
            Some("Firewall is enabled. (State = 1)"),
            Some(apps),
            Some("pass in proto tcp from any to any port 22\nblock drop in proto udp from any to any port 53"),
            None,
            vec!["pf status not read: pfctl: /dev/pf: Permission denied".into()],
        );
        assert!(snap.status.available);
        // ALF on, pf unknown: partial, enabled unknown.
        assert_eq!(snap.status.enabled, None);
        assert_eq!(snap.rules.len(), 4, "2 app rules + 2 pf rules");
        assert_eq!(snap.warnings.len(), 1);
    }

    #[test]
    fn hostile_socketfilterfw_unknown_action_and_duplicates() {
        let apps = "ALF: total number of apps = 3\n1 :  /Applications/A.app\n     ( Frobnicate incoming connections )\n2 :  /Applications/B.app\n     ( Allow incoming connections )\n3 :  /Applications/B.app\n     ( Block incoming connections )\n";
        let rules = parse_socketfilterfw_apps(apps);
        assert_eq!(
            rules.len(),
            0,
            "unknown action must not default to Allow, and the              differing B duplicates are ambiguous: {rules:?}"
        );
        assert!(!snapshot_from_netsh("garbage", None).status.available);
    }

    #[test]
    fn proof5_socketfilterfw_state_exact_token() {
        assert_eq!(
            parse_socketfilterfw_state("Firewall is enabled. (State = 1)"),
            Some(true)
        );
        assert_eq!(
            parse_socketfilterfw_state("Firewall is disabled. (State = 0)"),
            Some(false)
        );
        // State = 10/20/01 are not states 1/2/0.
        assert_eq!(parse_socketfilterfw_state("(State = 10)"), None);
        assert_eq!(parse_socketfilterfw_state("(State = 20)"), None);
        assert_eq!(parse_socketfilterfw_state("(State = 01)"), None);
    }
    #[test]
    fn proof16_netsh_duplicate_profile_and_exact_labels() {
        // A repeated Public section must not flip OFF to ON.
        let dup = "Public Profile Settings:\nState OFF\nFirewall Policy BlockInbound,AllowOutbound\nPublic Profile Settings:\nState ON\nFirewall Policy AllowInbound,AllowOutbound\n";
        let profiles = parse_netsh_profiles(dup);
        assert_eq!(profiles.len(), 1, "{profiles:?}");
        assert_eq!(profiles[0].state_on, Some(false));
        // A single-profile dump is partial: enabled is unknown,
        // never guessed from the one section that parsed.
        let snap = snapshot_from_netsh(dup, None);
        assert_eq!(snap.status.enabled, None);
        assert!(!snap.warnings.is_empty());
        // Lookalike labels / policy tokens are not the real fields.
        let evil = "Public Profile Settings:\nStateON\nStateEvil ON\nFirewall PolicyEvil AllowInbound,AllowOutbound\nFirewall Policy AllowInboundEvil,BlockOutboundEvil\n";
        let p = parse_netsh_profiles(evil);
        assert_eq!(p[0].state_on, None, "{p:?}");
        assert_eq!(p[0].default_inbound, None);
        assert_eq!(p[0].default_outbound, None);
        // Conflicting directions in one policy line: unknown, not last-wins.
        let conflict = "Public Profile Settings:\nState ON\nFirewall Policy BlockInbound,AllowInbound,AllowOutbound,BlockOutbound\n";
        let p = parse_netsh_profiles(conflict);
        assert_eq!(p[0].default_inbound, None, "{p:?}");
        assert_eq!(p[0].default_outbound, None);
    }

    #[test]
    fn proof16_macos_conflicting_state_evidence_is_unknown() {
        assert_eq!(
            parse_socketfilterfw_state("Firewall is enabled. Firewall is disabled."),
            None
        );
        assert_eq!(
            parse_socketfilterfw_state("Firewall is disabled. (State = 1)"),
            None
        );
        assert_eq!(
            parse_socketfilterfw_state("Firewall is enabled. (State = 0)"),
            None
        );
        assert_eq!(parse_socketfilterfw_state("(State = 1) (State = 0)"), None);
        assert_eq!(parse_socketfilterfw_state("(State = 1abc)"), None);
        assert_eq!(parse_socketfilterfw_state("Firewall is enabledx"), None);
        assert_eq!(parse_pfctl_info("Status: EnabledEvil"), None);
        assert_eq!(parse_pfctl_info("Status: DisabledEvil"), None);
        // Only the first non-empty line is the verdict; a spoofed
        // Status tail is statistics, not a second verdict.
        assert_eq!(
            parse_pfctl_info("Status: Disabled\nStatus: Enabled"),
            Some(false)
        );
        assert_eq!(parse_pfctl_info("Status:\tEnabled"), None);
        assert_eq!(parse_pfctl_info("garbage\nStatus: Enabled"), None);
        // A verdict naming both actions, and a bidi/control app path, are skipped.
        let apps = "ALF: total number of apps = 3\n1 :  /Applications/A.app\n     ( Allow and Block incoming connections )\n2 :  /Applications/B\u{202e}gpj.app\n     ( Allow incoming connections )\n3 :  /Applications/C.app\n     ( Block incoming connections )\n";
        let rules = parse_socketfilterfw_apps(apps);
        assert_eq!(rules.len(), 1, "{rules:?}");
        assert_eq!(rules[0].name, "C.app");
    }
}

#[cfg(test)]
mod proof29_tests {
    use super::*;

    #[test]
    fn proof29_socketfilterfw_disallow_is_never_allow() {
        let apps = "ALF: total number of apps = 3\n1 :  /Applications/A.app\n     ( Disallow incoming connections )\n2 :  /Applications/B.app\n     ( Not allowed incoming connections )\n3 :  /Applications/C.app\n     ( Allow incoming connections )\n";
        let rules = parse_socketfilterfw_apps(apps);
        assert!(
            rules.iter().all(|r| r.name == "C.app"),
            "negated verdicts must not become Allow rules: {rules:?}"
        );
        assert_eq!(rules.len(), 1);
    }

    #[test]
    fn proof29_macos_snapshot_keeps_pf_warnings_and_disabled_layer_rules_off() {
        let long = "x".repeat(crate::MAX_BACKEND_LINE_BYTES + 10);
        let pf = format!("pass in proto tcp from any to any port 22\n{long}\n");
        let snap = snapshot_from_macos(
            Some("Firewall is disabled. (State = 0)"),
            Some("ALF: total number of apps = 1\n1 :  /Applications/A.app\n     ( Allow incoming connections )\n"),
            Some(&pf),
            Some("Status: Disabled"),
            vec![],
        );
        assert_eq!(snap.status.enabled, Some(false));
        assert!(
            snap.warnings.iter().any(|w| w.contains("pf")),
            "pf parser warnings must survive: {:?}",
            snap.warnings
        );
        assert!(
            snap.rules.iter().all(|r| !r.enabled),
            "rules from disabled layers are not in effect: {:?}",
            snap.rules
        );
    }
}

#[cfg(test)]
mod proof58_tests {
    use super::*;

    #[test]
    fn proof58_netsh_lookalike_profile_heading_not_a_profile() {
        // Only the exact Domain/Private/Public headings are netsh
        // profiles; a lookalike heading must not mint an ON verdict.
        for text in [
            "PublicEvil Profile Settings:\nState ON\n",
            "Foo Profile Settings:\nState ON\n",
            "Privatex Profile Settings:\nState ON\n",
        ] {
            assert!(parse_netsh_profiles(text).is_empty(), "{text:?}");
            assert!(!snapshot_from_netsh(text, None).status.available);
        }
    }

    #[test]
    fn proof58_macos_garbage_sources_not_available() {
        // Sources that were supplied but understood by no parser are
        // unavailable, never a readable-looking snapshot.
        let snap = snapshot_from_macos(
            Some("total garbage"),
            None,
            Some("also garbage\n"),
            Some("nonsense"),
            vec![],
        );
        assert!(!snap.status.available, "{:?}", snap.status);
        assert_eq!(snap.status.enabled, None);
        assert!(!snap.warnings.is_empty(), "{:?}", snap.warnings);
    }
}

#[cfg(test)]
mod proof74_tests {
    use super::*;

    #[test]
    fn proof74_netsh_policy_unknown_token_and_duplicate_heading() {
        // An unknown policy token is conflicting evidence: the
        // recognised half must not survive as a clean verdict.
        let p = parse_netsh_profiles(
            "Public Profile Settings:\nState ON\nFirewall Policy BlockInbound,Evil,AllowOutbound\n",
        );
        assert_eq!(p[0].default_inbound, None, "{p:?}");
        assert_eq!(p[0].default_outbound, None, "{p:?}");
        // A repeated heading still cannot flip the first verdict.
        let dup = "Private Profile Settings:\nState OFF\nPrivate Profile Settings:\nState ON\n";
        let profiles = parse_netsh_profiles(dup);
        assert_eq!(profiles.len(), 1, "{profiles:?}");
        assert_eq!(profiles[0].state_on, Some(false));
    }

    #[test]
    fn proof74_netsh_rules_not_enabled_when_profiles_off() {
        let snap = snapshot_from_netsh(
            "Domain Profile Settings:\nState OFF\nPrivate Profile Settings:\nState OFF\nPublic Profile Settings:\nState OFF\n",
            Some(
                "Rule Name: Web\nEnabled: Yes\nDirection: In\nProfiles: Public\nAction: Allow\nProtocol: TCP\nLocalIP: Any\nLocalPort: 80\nRemotePort: Any\nRemoteIP: Any\nProgram: Any\n",
            ),
        );
        assert_eq!(snap.status.enabled, Some(false));
        assert_eq!(snap.rules.len(), 1);
        assert!(
            !snap.rules[0].enabled,
            "rule in an OFF firewall listed as in effect: {:?}",
            snap.rules[0]
        );
    }

    #[test]
    fn proof74_socketfilterfw_state_boundaries_and_app_identity() {
        // "State = 1.5" is not state 1, and a phrase glued to a
        // preceding word is not the tool's verdict line.
        assert_eq!(parse_socketfilterfw_state("(State = 1.5)"), None);
        assert_eq!(parse_socketfilterfw_state("(State = 1,000)"), None);
        assert_eq!(parse_socketfilterfw_state("xfirewall is enabled."), None);
        assert_eq!(
            parse_socketfilterfw_state("Firewall is enabled. (State = 1)"),
            Some(true)
        );
        // Full identity-format set, strict numbering, exact
        // parenthesised verdict, and a real app name.
        let apps = "ALF: total number of apps = 2\n1 :  /Applications/A\u{200b}.app\n     ( Allow incoming connections )\n2 :  /Applications/E.app\n     ( Block incoming connections )\n";
        let rules = parse_socketfilterfw_apps(apps);
        assert_eq!(rules.len(), 1, "{rules:?}");
        assert_eq!(rules[0].name, "E.app");
    }
}

#[cfg(test)]
mod proof126_tests {
    use super::*;

    #[test]
    fn proof126_socketfilterfw_row_binding() {
        // Duplicate row numbers, rows beyond the declared total,
        // and a verdict separated from its app row by other output
        // must not mint rules; the well-formed row still parses.
        let apps = "ALF: total number of apps = 2\n\n1 :  /Applications/A.app\n     ( Allow incoming connections )\n1 :  /Applications/Evil.app\n     ( Allow incoming connections )\n3 :  /Applications/Beyond.app\n     ( Allow incoming connections )\n2 :  /Applications/B.app\nsome other output\n     ( Block incoming connections )\n";
        let rules = parse_socketfilterfw_apps(apps);
        assert_eq!(rules.len(), 1, "{rules:?}");
        assert_eq!(rules[0].name, "A.app");
    }
}

#[cfg(test)]
mod proof161_tests {
    use super::*;

    #[test]
    fn proof161_netsh_profiles_exact_grammar() {
        // netsh profile sections are exact headings with exact
        // ON/OFF and comma-joined policy tokens. Case-folding a
        // heading/state or trim-repairing a padded policy
        // segment mints an enabled/default-policy verdict from
        // text netsh never emitted.
        let good = parse_netsh_profiles(
            "Public Profile Settings:\nState ON\nFirewall Policy BlockInbound,AllowOutbound\n",
        );
        assert_eq!(good.len(), 1);
        assert_eq!(good[0].state_on, Some(true));
        assert_eq!(good[0].default_inbound, Some(Action::Block));
        for bad in [
            "public profile settings:\nState ON\n",
            "Public Profile Settings:\nState on\n",
            "Public Profile Settings:\nState\u{a0}ON\n",
            "\u{a0}Public Profile Settings:\nState ON\n",
        ] {
            let p = parse_netsh_profiles(bad);
            assert!(
                p.iter().all(|x| x.state_on != Some(true)),
                "{bad:?} -> {p:?}"
            );
        }
        let padded = parse_netsh_profiles(
            "Public Profile Settings:\nState ON\nFirewall Policy BlockInbound, AllowOutbound\n",
        );
        assert_eq!(padded[0].default_outbound, None, "{padded:?}");
        assert_eq!(padded[0].default_inbound, None, "{padded:?}");
    }
}

#[cfg(test)]
mod proof177_tests {
    use super::*;

    #[test]
    fn proof177_macos_state_pfctl_exact_grammar() {
        assert_eq!(
            parse_socketfilterfw_state("Firewall is enabled. (State = 1)"),
            Some(true)
        );
        assert_eq!(parse_pfctl_info("Status: Enabled"), Some(true));
        for bad in [
            "FIREWALL IS ENABLED. (State = 1)",
            "Firewall is enabled. (state = 1)",
            "Firewall is enabled. (State =\u{a0}1)",
            "Firewall is enabled. (State = 1\u{a0})",
            "\u{a0}Firewall is enabled.",
            "Firewall is enabled\u{200b}.",
            "Firewall  is  enabled.",
        ] {
            assert_eq!(parse_socketfilterfw_state(bad), None, "{bad:?}");
        }
        for bad in [
            "Status: enabled",
            "Status:\u{a0}Enabled",
            "Status:Enabled",
            "\u{a0}Status: Enabled",
            "Status: Enabled\u{200b}evil",
            "Status: Enabled\u{a0}for 3 days",
            "status: Enabled",
        ] {
            assert_eq!(parse_pfctl_info(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn proof177_socketfilterfw_padding_and_duplicate_app() {
        let good = "ALF: total number of apps = 1\n\n1 :  /Applications/A.app\n     ( Allow incoming connections )\n";
        assert_eq!(parse_socketfilterfw_apps(good).len(), 1);
        for bad in [
            "ALF: total number of apps =\u{a0}1\n1 :  /Applications/A.app\n     ( Allow incoming connections )\n",
            "ALF: total number of apps = 1\n\u{a0}1 :  /Applications/A.app\n     ( Allow incoming connections )\n",
            "ALF: total number of apps = 1\n1 :\t/Applications/A.app\n     ( Allow incoming connections )\n",
            "ALF: total number of apps = 1\n1 :  /Applications/A.app\u{a0}\n     ( Allow incoming connections )\n",
            "ALF: total number of apps = 1\n1 :  /Applications/A.app\n\t( Allow incoming connections )\n",
            "ALF: total number of apps = 1\n1 :  /Applications/A.app\n     ( allow incoming connections )\n",
        ] {
            assert!(parse_socketfilterfw_apps(bad).is_empty(), "{bad:?}");
        }
        // Same app with differing verdicts is ambiguous: neither
        // copy may stand. Identical copies collapse to one.
        let conflict = "ALF: total number of apps = 3\n1 :  /Applications/B.app\n     ( Allow incoming connections )\n2 :  /Applications/B.app\n     ( Block incoming connections )\n3 :  /Applications/C.app\n     ( Allow incoming connections )\n";
        let rules = parse_socketfilterfw_apps(conflict);
        assert_eq!(rules.len(), 1, "{rules:?}");
        assert_eq!(rules[0].name, "C.app");
        let identical = "ALF: total number of apps = 2\n1 :  /Applications/B.app\n     ( Allow incoming connections )\n2 :  /Applications/B.app\n     ( Allow incoming connections )\n";
        assert_eq!(parse_socketfilterfw_apps(identical).len(), 1);
    }
}

#[cfg(test)]
mod hardening_tests {
    use super::*;

    const COMPLETE: &str = "\
Domain Profile Settings:
State                                 ON
Firewall Policy                       BlockInbound,AllowOutbound
Private Profile Settings:
State                                 ON
Firewall Policy                       BlockInbound,AllowOutbound
Public Profile Settings:
State                                 OFF
Firewall Policy                       BlockInbound,AllowOutbound
";

    fn netsh_rule(name: &str, profiles: &str) -> String {
        format!(
            "Rule Name: {name}\nEnabled: Yes\nDirection: In\nProfiles: {profiles}\nProtocol: TCP\nLocalIP: Any\nLocalPort: 80\nRemotePort: Any\nRemoteIP: Any\nProgram: Any\nAction: Allow\n"
        )
    }

    #[test]
    fn netsh_partial_dump_enabled_unknown_and_profile_rules() {
        // Private ON, Public OFF, Domain present: the Public rule
        // is configured but not in effect; the Private rule is.
        let rules = format!(
            "{}\n{}",
            netsh_rule("Pub", "Public"),
            netsh_rule("Priv", "Private")
        );
        let snap = snapshot_from_netsh(COMPLETE, Some(&rules));
        assert_eq!(snap.status.enabled, None);
        assert!(!snap.rules[0].enabled, "public rule on OFF profile");
        assert!(snap.rules[1].enabled, "private rule on ON profile");
        // Partial dump (no Domain): enabled unknown + warning,
        // defaults unknown, All/Home rules disabled.
        let partial = "\
Private Profile Settings:
State ON
Firewall Policy BlockInbound,AllowOutbound
Public Profile Settings:
State ON
Firewall Policy BlockInbound,AllowOutbound
";
        let rules = format!(
            "{}\n{}\n{}",
            netsh_rule("All", "Domain,Private,Public"),
            netsh_rule("Home", "Private"),
            netsh_rule("Pub", "Public")
        );
        let snap = snapshot_from_netsh(partial, Some(&rules));
        assert_eq!(snap.status.enabled, None);
        assert!(
            snap.warnings.iter().any(|w| w.contains("partial")),
            "{:?}",
            snap.warnings
        );
        assert_eq!(snap.status.default_inbound, None);
        assert!(!snap.rules[0].enabled, "All needs every profile ON");
        assert!(!snap.rules[1].enabled, "Home needs Domain+Private known ON");
        assert!(snap.rules[2].enabled, "Public is known ON");
        // Disagreeing defaults are unknown, not the first profile's.
        let disagree = COMPLETE.replace(
            "Public Profile Settings:\nState                                 OFF\nFirewall Policy                       BlockInbound,AllowOutbound",
            "Public Profile Settings:\nState                                 OFF\nFirewall Policy                       AllowInbound,AllowOutbound",
        );
        let snap = snapshot_from_netsh(&disagree, None);
        assert_eq!(snap.status.default_inbound, None);
        assert_eq!(snap.status.default_outbound, None);
    }

    #[test]
    fn netsh_heading_poisoning_and_id_uniqueness() {
        // A malformed heading poisons its section: the State under
        // it is not attributed to the previous (real) section.
        let text = "\
Private Profile Settings:
State OFF
Public Profile Settings
State ON
Domain Profile Settings:
State ON
";
        let profiles = parse_netsh_profiles(text);
        assert_eq!(profiles.len(), 2, "{profiles:?}");
        assert_eq!(profiles[0].state_on, Some(false));
        assert!(profiles.iter().all(|p| p.profile != Profile::Public));
        assert_eq!(snapshot_from_netsh(text, None).status.enabled, None);
        // Case-variant and padded headings poison too.
        for bad in [
            "public profile settings:\nState ON\n",
            " Public Profile Settings:\nState ON\n",
            "Public Profile Settings: extra\nState ON\n",
        ] {
            assert!(parse_netsh_profiles(bad).is_empty(), "{bad:?}");
        }
        // Ids: always indexed, unique even for #-names and
        // case-only differences.
        let rules = format!(
            "{}\n{}\n{}\n{}",
            netsh_rule("Web#2", "Public"),
            netsh_rule("Web", "Public"),
            netsh_rule("web", "Public"),
            netsh_rule("Web", "Public")
        );
        let parsed = parse_netsh_rules(&rules);
        let ids: std::collections::BTreeSet<&str> = parsed.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(ids.len(), parsed.len(), "{parsed:?}");
        assert!(parsed.iter().all(|r| r.id.contains('#')));
    }

    #[test]
    fn netsh_block_splitting_and_poisoned_block_partial() {
        // Indented Rule Name is not a record boundary.
        let text = format!(
            "{}\n  Rule Name: Evil\nGrouping: Evil\n",
            netsh_rule("Real", "Public")
        );
        let parsed = parse_netsh_rules(&text);
        assert_eq!(parsed.len(), 1, "{parsed:?}");
        assert_eq!(parsed[0].name, "Real");
        // An over-cap block is poisoned whole (not parsed from its
        // truncated head) and the snapshot warns the list is partial.
        let filler = "Grouping: ".to_string() + &"x".repeat(1024) + "\n";
        let big = format!(
            "Rule Name: Big\nEnabled: Yes\nDirection: In\nProfiles: Public\nProtocol: TCP\nLocalPort: 80\nAction: Allow\n{}",
            filler.repeat(80)
        );
        let text = format!("{big}\n{}", netsh_rule("Small", "Public"));
        let snap = snapshot_from_netsh(COMPLETE, Some(&text));
        assert_eq!(snap.rules.len(), 1, "{:?}", snap.rules);
        assert_eq!(snap.rules[0].name, "Small");
        assert!(
            snap.warnings.iter().any(|w| w.contains("partial")),
            "{:?}",
            snap.warnings
        );
    }

    #[test]
    fn socketfilterfw_total_sequence_and_count() {
        // No total first: refused with a warning, not parsed.
        let snap = snapshot_from_macos(
            Some("Firewall is enabled. (State = 1)"),
            Some("1 :  /Applications/A.app\n     ( Allow incoming connections )\n"),
            None,
            Some("Status: Disabled"),
            vec![],
        );
        assert!(snap.rules.is_empty());
        assert!(
            snap.warnings.iter().any(|w| w.contains("ALF total")),
            "{:?}",
            snap.warnings
        );
        // Out-of-sequence row and count != total: partial warning.
        let apps = "ALF: total number of apps = 3\n1 :  /Applications/A.app\n     ( Allow incoming connections )\n3 :  /Applications/C.app\n     ( Block incoming connections )\n";
        let (rules, warnings) = parse_socketfilterfw_apps_detailed(apps);
        assert_eq!(rules.len(), 1);
        assert!(
            warnings.iter().any(|w| w.contains("partial")),
            "{warnings:?}"
        );
        // Blank line between app and verdict breaks the pairing.
        let apps = "ALF: total number of apps = 1\n1 :  /Applications/A.app\n\n     ( Allow incoming connections )\n";
        assert!(parse_socketfilterfw_apps(apps).is_empty());
        // Oversized line clears pending.
        let long = "x".repeat(crate::MAX_BACKEND_LINE_BYTES + 1);
        let apps = format!(
            "ALF: total number of apps = 1\n1 :  /Applications/A.app\n{long}\n     ( Allow incoming connections )\n"
        );
        assert!(parse_socketfilterfw_apps(&apps).is_empty());
        // Exact count: no warning.
        let apps = "ALF: total number of apps = 1\n1 :  /Applications/A.app\n     ( Allow incoming connections )\n";
        let (rules, warnings) = parse_socketfilterfw_apps_detailed(apps);
        assert_eq!(rules.len(), 1);
        assert!(warnings.is_empty(), "{warnings:?}");
    }

    #[test]
    fn macos_enabled_unknown_and_garbage_listapps_warns() {
        // App firewall off + pf unknown: unknown, not off.
        let snap = snapshot_from_macos(
            Some("Firewall is disabled. (State = 0)"),
            Some("total garbage"),
            None,
            None,
            vec![],
        );
        assert_eq!(snap.status.enabled, None);
        assert!(
            snap.warnings.iter().any(|w| w.contains("ALF total")),
            "garbage listapps must warn: {:?}",
            snap.warnings
        );
        // App on + pf unknown is partial: unknown; both off is off.
        let snap = snapshot_from_macos(
            Some("Firewall is enabled. (State = 1)"),
            None,
            None,
            None,
            vec![],
        );
        assert_eq!(snap.status.enabled, None);
        let snap = snapshot_from_macos(
            Some("Firewall is disabled. (State = 0)"),
            None,
            None,
            Some("Status: Disabled"),
            vec![],
        );
        assert_eq!(snap.status.enabled, Some(false));
    }

    #[test]
    fn pfctl_first_line_poisoning() {
        assert_eq!(
            parse_pfctl_info("\n\nStatus: Enabled for 1 days"),
            Some(true)
        );
        let long = format!(
            "Status: Enabled {}",
            "x".repeat(crate::MAX_BACKEND_LINE_BYTES)
        );
        assert_eq!(parse_pfctl_info(&long), None, "oversized first line");
        assert_eq!(parse_pfctl_info("Status: Enabled\tDebug: Urgent"), None);
        assert_eq!(parse_pfctl_info(" Status: Enabled"), None);
    }

    #[test]
    fn excerpt_and_netsh_path_validation() {
        let evil = format!("a\nb\u{202e}{}", "x".repeat(1000));
        let out = sanitize_excerpt(&evil, 200);
        assert!(!out.contains('\n') && !out.contains('\u{202e}'));
        assert!(out.len() < 260, "{}", out.len());
        assert_eq!(
            validated_netsh_path(Some(r"D:\Windows")),
            r"C:\Windows\System32\netsh.exe"
        );
        for bad in [r"C:\evil", "netsh", r"C:\Windows\..\evil", ""] {
            assert_eq!(
                validated_netsh_path(Some(bad)),
                r"C:\Windows\System32\netsh.exe",
                "{bad:?}"
            );
        }
        assert_eq!(validated_netsh_path(None), r"C:\Windows\System32\netsh.exe");
    }
}

#[cfg(test)]
mod firewall4_winmac_tests {
    use super::*;

    #[test]
    fn oversized_rule_name_record_counted_partial() {
        let big = format!("Rule Name: {}\nEnabled: Yes\n", "x".repeat(20_000));
        let good = "Rule Name: Web\nEnabled: Yes\nDirection: In\nProfiles: Public\nProtocol: TCP\nLocalIP: Any\nLocalPort: 80\nRemotePort: Any\nRemoteIP: Any\nProgram: Any\nAction: Allow\n";
        let (rules, warnings) = parse_netsh_rules_detailed(&format!("{big}\n{good}"));
        assert_eq!(rules.len(), 1);
        assert!(
            warnings.iter().any(|w| w.contains("partial")),
            "{warnings:?}"
        );
    }

    #[test]
    fn validated_netsh_path_non_ascii_no_panic() {
        assert_eq!(
            validated_netsh_path(Some("C:\u{e9}123456")),
            r"C:\Windows\System32\netsh.exe"
        );
    }

    #[test]
    fn pfctl_junk_tail_refused() {
        assert_eq!(parse_pfctl_info("Status: Enabled \u{202e}junk!"), None);
        assert_eq!(
            parse_pfctl_info("Status: Enabled for 3 days 04:12:33"),
            Some(true)
        );
    }
}

#[cfg(test)]
mod firewall6_tests {
    use super::*;

    const PROFILES_ON: &str = "\
Domain Profile Settings:
State                                 ON
Firewall Policy                       BlockInbound,AllowOutbound

Private Profile Settings:
State                                 ON
Firewall Policy                       BlockInbound,AllowOutbound

Public Profile Settings:
State                                 ON
Firewall Policy                       BlockInbound,AllowOutbound
Ok.
";

    #[test]
    fn duplicate_profile_section_warns_partial() {
        let dup = format!(
            "{PROFILES_ON}\nPublic Profile Settings:\nState                                 OFF\nFirewall Policy                       AllowInbound,AllowOutbound\n"
        );
        let snap = snapshot_from_netsh(&dup, None);
        assert_eq!(snap.status.enabled, Some(true));
        assert!(
            snap.warnings.iter().any(|w| w.contains("partial")),
            "{:?}",
            snap.warnings
        );
    }

    #[test]
    fn block_all_disables_pf_allows() {
        let snap = snapshot_from_macos(
            Some("Firewall is enabled. (State = 2)\n"),
            None,
            Some("pass in proto tcp from any to any port 22\nblock drop in proto tcp from any to any port 23\n"),
            Some("Status: Enabled\n"),
            Vec::new(),
        );
        let pf_allow = snap
            .rules
            .iter()
            .find(|r| r.action == Action::Allow)
            .expect("pf allow listed");
        assert!(
            !pf_allow.enabled,
            "pf Allow must not read enabled under block-all"
        );
    }
}

#[cfg(test)]
mod firewall7_winmac_tests {
    use super::*;

    #[test]
    fn caps_missing_sources_and_trailing_space() {
        assert_eq!(bounded_warnings(vec!["x".into(); 100]).len(), 64);
        let snap = snapshot_from_macos(
            Some("Firewall is enabled. (State = 1)\n"),
            None,
            None,
            Some("Status: Enabled\n"),
            Vec::new(),
        );
        assert!(snap.warnings.iter().any(|w| w.contains("not read")));
        let (rules, warnings) = parse_socketfilterfw_apps_detailed(
            "ALF: total number of apps = 1\n1 :  /Applications/Foo.app \n     ( Allow incoming connections )\n",
        );
        assert!(rules.is_empty() && !warnings.is_empty());
    }
}
