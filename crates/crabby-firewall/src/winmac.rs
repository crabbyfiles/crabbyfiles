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

/// Whether an identity field (rule name, app path) itself carries
/// a credential-looking assignment: such a record is refused
/// rather than stored, because id/name/app are echoed verbatim in
/// the UI, JSON, and `Debug` output.
fn has_secret_assignment(text: &str) -> bool {
    // Judged by the exact pipeline that redacts display
    // text (contains/redact parity), so a stored identity
    // can never carry a shape display would have withheld.
    crate::bundle::contains_secret(text)
}

/// Bounded, escaped excerpt of untrusted tool/error text for a
/// warning or error message: credential-looking values are
/// redacted, control/bidi/format characters are escaped, and the
/// *output* (escapes included) is capped at `max_chars`, so
/// hostile output cannot forge extra log lines, echo a secret,
/// or flood the UI through escape expansion.
fn sanitize_excerpt(text: &str, max_chars: usize) -> String {
    // Redact an oversized head BEFORE the cap: capping to
    // max+1 first left a URL userinfo / quoted value whose
    // terminator lay past the prefix unrecognised, with its
    // secret head inside the output.
    let redacted = crate::bundle::redact_before_cap(text, max_chars);
    let mut out = String::new();
    // Bounded checks only: counting the whole hostile text,
    // then recounting `out` per character, made this excerpt
    // an unbounded scan plus quadratic in the cap.
    let mut truncated = text.chars().take(max_chars.saturating_add(1)).count() > max_chars;
    let mut out_chars = 0usize;
    for c in redacted.chars() {
        let piece = if c.is_control() || c == '\\' || c == '"' || crate::is_identity_format_char(c)
        {
            format!("\\u{{{:x}}}", c as u32)
        } else {
            c.to_string()
        };
        let piece_chars = piece.chars().count();
        if out_chars + piece_chars > max_chars {
            truncated = true;
            break;
        }
        out_chars += piece_chars;
        out.push_str(&piece);
    }
    if truncated {
        out.push_str("...");
    }
    out
}

/// Cap/sanitise every warning a snapshot carries, whoever produced it.
fn bounded_warnings(warnings: Vec<String>) -> Vec<String> {
    // Count cap too, with a truncation marker: length-only
    // bounding let a hostile producer flood the snapshot.
    // Identical warnings collapse first, so a flood of copies
    // cannot evict the one distinct warning behind them; the
    // scan itself is capped so a huge producer vec is not
    // sanitised whole.
    let total = warnings.len();
    let mut out: Vec<String> = Vec::new();
    for w in warnings.iter().take(4096) {
        let w = sanitize_excerpt(w, 300);
        if !out.contains(&w) {
            out.push(w);
            if out.len() >= 63 {
                break;
            }
        }
    }
    if total > out.len() {
        let shown = out.len();
        out.push(format!("…[truncated: showing {shown} of {total} warnings]"));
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
    /// `LocalFirewallRules Disable`: locally-defined rules are
    /// not applied on this profile (the active-store list may
    /// omit configured local rules).
    pub local_rules_disabled: bool,
    /// `LocalFirewallRules N/A (GPO-store only)`: only
    /// Group-Policy rules apply on this profile.
    pub gpo_store_only: bool,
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
    let mut local_seen: Vec<usize> = Vec::new();
    // netsh ends the dump with an exact `Ok.` line: anything
    // non-empty after it is a spoofed tail, not more profiles.
    let mut seen_ok = false;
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
                if line.starts_with("LocalFirewallRules") && !local_seen.contains(&idx) {
                    local_seen.push(idx);
                }
            }
            continue;
        }
        if seen_ok {
            if !line.is_empty() {
                partial = true;
            }
            continue;
        }
        if line == "Ok." {
            seen_ok = true;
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
                local_rules_disabled: false,
                gpo_store_only: false,
            });
            continue;
        }
        if in_duplicate || out.is_empty() {
            // Garbage before the first section is partial output,
            // even when three clean sections follow it.
            if out.is_empty()
                && !in_duplicate
                && !line.is_empty()
                && !(line.len() >= 3 && line.bytes().all(|b| b == b'-'))
            {
                partial = true;
            }
            continue;
        }
        let idx = out.len() - 1;
        // A tab/padded State or Firewall Policy line is that
        // field's first occurrence even though unreadable: a
        // later clean line must not mint the verdict it hid.
        for (label, seen) in [
            ("State", &mut state_seen),
            ("Firewall Policy", &mut policy_seen),
            ("LocalFirewallRules", &mut local_seen),
        ] {
            if line.starts_with(label)
                && line[label.len()..].starts_with(|c: char| !c.is_ascii_alphanumeric())
                && !line[label.len()..].starts_with(' ')
            {
                if seen.contains(&idx) {
                    partial = true; // duplicate field line
                } else {
                    seen.push(idx);
                }
                // The unknown-line check below rejects this
                // malformed label and poisons the section.
                break;
            }
        }
        // Blank lines and the dashed separator carry no verdict.
        if line.is_empty() || (line.len() >= 3 && line.bytes().all(|b| b == b'-')) {
            continue;
        }
        // The Logging subsection ends the profile fields: a
        // State/Policy line after it belongs to no profile.
        if line == "Logging:" {
            in_duplicate = true;
            continue;
        }
        // Strict section grammar: only netsh's known profile
        // fields may appear. An unknown line (a spoofed section
        // title, a hostile extra field) poisons the rest of the
        // section so its following State/Policy lines cannot be
        // attributed to this profile, and marks the dump partial
        // even when it trails a complete section.
        let known_field = [
            "State",
            "Firewall Policy",
            "LocalFirewallRules",
            "LocalConSecRules",
            "InboundUserNotification",
            "RemoteManagement",
            "UnicastResponseToMulticast",
            "LogAllowedConnections",
            "LogDroppedConnections",
            "FileName",
            "MaxFileSize",
        ]
        .iter()
        .any(|label| {
            line.strip_prefix(*label)
                .is_some_and(|rest| rest.starts_with(' '))
        });
        if !known_field {
            partial = true;
            in_duplicate = true;
            continue;
        }
        if !line.starts_with("State ")
            && !line.starts_with("Firewall Policy ")
            && !line.starts_with("LocalFirewallRules ")
        {
            continue; // known field the model does not use
        }
        let cur = &mut out[idx];
        // Exact label: `StateON`/`StateEvil ON` are not the field,
        // and the value column is ASCII spaces with exact
        // ON/OFF (no case-fold or NBSP/tab repair).
        if let Some(rest) = line.strip_prefix("State").filter(|r| r.starts_with(' ')) {
            if state_seen.contains(&idx) {
                partial = true; // duplicate field: first wins, dump partial
                continue;
            }
            state_seen.push(idx);
            match rest.trim_start_matches(' ') {
                "ON" => cur.state_on = Some(true),
                "OFF" => cur.state_on = Some(false),
                _ => partial = true,
            }
        } else if let Some(rest) = line
            .strip_prefix("LocalFirewallRules")
            .filter(|r| r.starts_with(' '))
        {
            if local_seen.contains(&idx) {
                partial = true;
                continue;
            }
            local_seen.push(idx);
            match rest.trim_start_matches(' ') {
                "Enable" => {}
                "Disable" => cur.local_rules_disabled = true,
                "N/A (GPO-store only)" => cur.gpo_store_only = true,
                _ => partial = true,
            }
        } else if let Some(rest) = line
            .strip_prefix("Firewall Policy")
            .filter(|r| r.starts_with(' '))
        {
            if policy_seen.contains(&idx) {
                partial = true;
                continue;
            }
            policy_seen.push(idx);
            // "BlockInbound,AllowOutbound": exact tokens only, and a
            // direction named twice with different actions is
            // conflicting evidence (unknown), never last-wins.
            let (mut inbound, mut outbound) = (None, None);
            let (mut inbound_conflict, mut outbound_conflict) = (false, false);
            let mut token_count = 0usize;
            let mut unknown_token = false;
            for part in rest.trim_start_matches(' ').split(',') {
                token_count += 1;
                match policy_token(part) {
                    Some((true, a, lockdown)) => {
                        // A direction named twice at all (even
                        // identically) is not netsh's pair grammar.
                        if inbound.is_some() {
                            inbound_conflict = true;
                        }
                        inbound = Some(a);
                        if lockdown {
                            cur.lockdown = true;
                        }
                    }
                    Some((false, a, _)) => {
                        if outbound.is_some() {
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
            // Exactly one inbound and one outbound token: a
            // lone half-policy is partial evidence, and the
            // recognised half must not stand as the default.
            let pair_ok = token_count == 2 && inbound.is_some() && outbound.is_some();
            if !pair_ok {
                partial = true;
            }
            cur.default_inbound = if inbound_conflict || unknown_token || !pair_ok {
                None
            } else {
                inbound
            };
            cur.default_outbound = if outbound_conflict || unknown_token || !pair_ok {
                None
            } else {
                outbound
            };
        }
    }
    // A section missing State/Firewall Policy/LocalFirewallRules
    // is partial evidence: absent policy must not read as a
    // known default, absent LocalFirewallRules not as Enable.
    for idx in 0..out.len() {
        if !state_seen.contains(&idx) || !policy_seen.contains(&idx) || !local_seen.contains(&idx) {
            partial = true;
        }
    }
    (out, partial)
}

/// Short digest of raw backend evidence. Refused records,
/// ignored profile fields, unknown policy tokens and other
/// unmodelled evidence collapse to generic warnings; binding
/// the digest into the snapshot detail (hence both
/// fingerprints) means a materially different ruleset cannot
/// validate a basis minted against another one. Digest only:
/// the evidence itself may carry secrets and is never echoed.
fn evidence_digest(text: &str) -> String {
    let hash = foundation::crypto::sha256(text.as_bytes());
    hash.iter().take(8).map(|b| format!("{b:02x}")).collect()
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
    // Exact zero-rules answer is complete evidence of an empty
    // list; empty/blank output is not (a truncated capture and
    // "no rules" must not read the same).
    let non_empty: Vec<&str> = text.lines().filter(|l| !l.is_empty()).collect();
    if non_empty == ["No rules match the specified criteria."]
        || non_empty == ["No rules match the specified criteria.", "Ok."]
    {
        return (Vec::new(), Vec::new());
    }
    if text.trim().is_empty() {
        return (
            Vec::new(),
            vec!["netsh rule output was empty; rule list is partial".into()],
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
            // A credential-looking name/program is refused whole:
            // id/name/app are echoed verbatim, so storing the
            // record would echo the secret with it.
            if has_secret_assignment(&rule.name)
                || rule.app.as_deref().is_some_and(has_secret_assignment)
            {
                *poisoned_blocks += 1;
                return;
            }
            rule.id = format!("windows:{}#{}", rule.name, *record_idx);
            // `raw` is the whole multi-line record, including
            // fields the record parser does not validate
            // (Grouping, …): bound, escape, and redact it so a
            // hostile field cannot forge log lines or echo a
            // secret through Debug/UI/JSON.
            rule.raw = sanitize_excerpt(&rule.raw, 1024);
            rules.push(rule);
        } else {
            // A rejected record is a dropped rule (possibly a
            // Block): the list is partial, never silently complete.
            *poisoned_blocks += 1;
        }
    };
    // Exact `Ok.` terminates the dump: records after it are a
    // spoofed tail and are dropped as partial, never appended.
    let mut seen_ok = false;
    let mut after_ok_garbage = false;
    let mut after_ok_record = false;
    for line in text.lines() {
        if seen_ok {
            if line.starts_with("Rule Name:") {
                poisoned_blocks += 1;
                record_idx += 1;
                after_ok_record = true;
            } else if !line.is_empty() && !after_ok_record {
                after_ok_garbage = true;
            }
            continue;
        }
        if line == "Ok." {
            seen_ok = true;
            continue;
        }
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
    if after_ok_garbage {
        poisoned_blocks += 1;
    }
    if seen_ok && record_idx == 0 && poisoned_blocks == 0 {
        // `Ok.` alone is not evidence of zero rules.
        poisoned_blocks += 1;
    }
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
        // Unread rules are not zero rules.
        None => (
            Vec::new(),
            vec!["netsh rule list was not read; rules may be missing (partial)".into()],
        ),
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
    // Lockdown/local-rules restrictions are scoped to the
    // profile that declares them and only bite while that
    // profile is ON: a lockdown Public profile that is OFF
    // must not disable a Private rule, and vice versa.
    let scoped = |profile: Profile, pick: fn(&NetshProfile) -> bool| {
        profiles
            .iter()
            .any(|p| p.profile == profile && p.state_on == Some(true) && pick(p))
    };
    let lockdown_home = scoped(Profile::Home, |p| p.lockdown);
    let lockdown_public = scoped(Profile::Public, |p| p.lockdown);
    let local_off_home = scoped(Profile::Home, |p| {
        p.local_rules_disabled || p.gpo_store_only
    });
    let local_off_public = scoped(Profile::Public, |p| {
        p.local_rules_disabled || p.gpo_store_only
    });
    for r in &mut rules {
        let profile_on = match r.profile {
            Profile::Home => home_on,
            Profile::Public => public_on,
            Profile::All => all_on,
        };
        r.enabled = r.enabled && profile_on;
        // LocalFirewallRules Disable / GPO-store-only does not
        // disable the listed (active-store) rules; it means
        // locally-configured rules may exist that are neither
        // applied nor listed, which the warning below states.
        // BlockInboundAlways overrides inbound Allow rules on
        // the lockdown profile only.
        let lockdown = match r.profile {
            Profile::Home => lockdown_home,
            Profile::Public => lockdown_public,
            Profile::All => lockdown_home || lockdown_public,
        };
        if lockdown && r.direction == Direction::Inbound && r.action == Action::Allow {
            r.enabled = false;
        }
    }
    if lockdown_home || lockdown_public {
        warnings.push(
            "a profile uses BlockInboundAlways (lockdown): inbound Allow rules on that profile are overridden and shown disabled"
                .into(),
        );
    }
    if local_off_home || local_off_public {
        warnings.push(
            "a profile reports LocalFirewallRules Disable or GPO-store only; locally-configured rules on that profile may not be applied or listed (partial)"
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
    let evidence = format!(
        "evidence profiles={} rules={}",
        evidence_digest(profiles_text),
        rules_text.map_or_else(|| "not-read".to_string(), evidence_digest)
    );
    let detail = if profiles.is_empty() {
        format!("Read from netsh advfirewall (profile state not understood); {evidence}")
    } else {
        // Per-profile policy is encoded, not collapsed: which
        // profile allows inbound / locks down is verdict state
        // a destructive plan's basis must distinguish, even
        // when the agreed defaults are None.
        let parts: Vec<String> = profiles
            .iter()
            .map(|p| {
                let label = p.heading;
                let act = |a: Option<crate::Action>| match a {
                    Some(crate::Action::Allow) => "allow",
                    Some(crate::Action::Block) => "block",
                    Some(crate::Action::Limit) => "limit",
                    Some(crate::Action::Log) => "log",
                    None => "unknown",
                };
                format!(
                    "{} {} in={} out={}{}{}{}",
                    label,
                    match p.state_on {
                        Some(true) => "ON",
                        Some(false) => "OFF",
                        None => "unknown",
                    },
                    act(p.default_inbound),
                    act(p.default_outbound),
                    if p.lockdown { " lockdown" } else { "" },
                    if p.local_rules_disabled {
                        " local-rules-off"
                    } else {
                        ""
                    },
                    if p.gpo_store_only { " gpo-only" } else { "" },
                )
            })
            .collect();
        format!(
            "Windows Defender Firewall via netsh advfirewall: {} (current profile not determined; unverified on hardware; {evidence})",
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

/// Canonical identity of a macOS app path for duplicate
/// detection. APFS comparison is case-insensitive and
/// normalization-insensitive, and `/private/{var,tmp,etc}` plus
/// Data-volume firmlinks alias the same files, so respellings
/// (`Café` NFC vs NFD, fullwidth `Ａ`, `/private/tmp/…` vs
/// `/tmp/…`, `//`) are one app: contradictory verdicts for them
/// are ambiguous, never two rules that look identical.
fn mac_app_canon(app: &str) -> String {
    fn fold(c: char, out: &mut String) {
        let cp = c as u32;
        if matches!(cp, 0x300..=0x36f | 0x1ab0..=0x1aff | 0x1dc0..=0x1dff | 0x20d0..=0x20ff | 0xfe20..=0xfe2f)
        {
            return;
        }
        if (0xff01..=0xff5e).contains(&cp) {
            if let Some(ascii) = char::from_u32(cp - 0xfee0) {
                out.extend(ascii.to_lowercase());
                return;
            }
        }
        let base = match c {
            'À'..='Å' | 'à'..='å' | 'Ā' | 'ā' | 'Ă' | 'ă' | 'Ą' | 'ą' | 'Å' => "a",
            'Æ' | 'æ' => "ae",
            'Ç' | 'ç' | 'Ć' | 'ć' | 'Ĉ' | 'ĉ' | 'Ċ' | 'ċ' | 'Č' | 'č' => "c",
            'Ð' | 'ð' | 'Ď' | 'ď' | 'Đ' | 'đ' => "d",
            'È'..='Ë' | 'è'..='ë' | 'Ē' | 'ē' | 'Ĕ' | 'ĕ' | 'Ė' | 'ė' | 'Ę' | 'ę' | 'Ě' | 'ě' => {
                "e"
            }
            'Ĝ' | 'ĝ' | 'Ğ' | 'ğ' | 'Ġ' | 'ġ' | 'Ģ' | 'ģ' => "g",
            'Ĥ' | 'ĥ' | 'Ħ' | 'ħ' => "h",
            'Ì'..='Ï' | 'ì'..='ï' | 'Ĩ' | 'ĩ' | 'Ī' | 'ī' | 'Ĭ' | 'ĭ' | 'Į' | 'į' | 'İ' | 'ı' => {
                "i"
            }
            'Ĵ' | 'ĵ' => "j",
            'Ķ' | 'ķ' | 'K' => "k",
            'Ĺ' | 'ĺ' | 'Ļ' | 'ļ' | 'Ľ' | 'ľ' | 'Ŀ' | 'ŀ' | 'Ł' | 'ł' => "l",
            'Ñ' | 'ñ' | 'Ń' | 'ń' | 'Ņ' | 'ņ' | 'Ň' | 'ň' | 'Ŋ' | 'ŋ' => "n",
            'Ò'..='Ö' | 'Ø' | 'ò'..='ö' | 'ø' | 'Ō' | 'ō' | 'Ŏ' | 'ŏ' | 'Ő' | 'ő' => {
                "o"
            }
            'Œ' | 'œ' => "oe",
            'Ŕ' | 'ŕ' | 'Ŗ' | 'ŗ' | 'Ř' | 'ř' => "r",
            'Ś' | 'ś' | 'Ŝ' | 'ŝ' | 'Ş' | 'ş' | 'Š' | 'š' | 'ſ' => "s",
            'ß' => "ss",
            'Ţ' | 'ţ' | 'Ť' | 'ť' | 'Ŧ' | 'ŧ' => "t",
            'Þ' | 'þ' => "th",
            'Ù'..='Ü'
            | 'ù'..='ü'
            | 'Ũ'
            | 'ũ'
            | 'Ū'
            | 'ū'
            | 'Ŭ'
            | 'ŭ'
            | 'Ů'
            | 'ů'
            | 'Ű'
            | 'ű'
            | 'Ų'
            | 'ų' => "u",
            'Ŵ' | 'ŵ' => "w",
            'Ý' | 'ý' | 'ÿ' | 'Ŷ' | 'ŷ' | 'Ÿ' => "y",
            'Ź' | 'ź' | 'Ż' | 'ż' | 'Ž' | 'ž' => "z",
            'ﬀ' => "ff",
            'ﬁ' => "fi",
            'ﬂ' => "fl",
            'ﬃ' => "ffi",
            'ﬄ' => "ffl",
            'ﬅ' | 'ﬆ' => "st",
            _ => {
                out.extend(c.to_lowercase());
                return;
            }
        };
        out.push_str(base);
    }
    let mut out = String::new();
    let mut prev_slash = false;
    for c in app.chars() {
        if c == '/' {
            if prev_slash {
                continue;
            }
            prev_slash = true;
            out.push('/');
        } else {
            prev_slash = false;
            fold(c, &mut out);
        }
    }
    for alias in ["/private/var", "/private/tmp", "/private/etc"] {
        if out == alias || out.starts_with(&format!("{alias}/")) {
            out = out["/private".len()..].to_string();
            break;
        }
    }
    if let Some(rest) = out.strip_prefix("/system/volumes/data") {
        if ["/applications", "/library", "/users", "/opt", "/usr/local"]
            .iter()
            .any(|root| rest == *root || rest.starts_with(&format!("{root}/")))
        {
            out = rest.to_string();
        }
    }
    out
}

/// As [`parse_socketfilterfw_apps`], plus partial warnings and
/// whether a valid ALF total was understood at all (a parsed
/// zero-app list is still evidence the backend answered).
fn parse_socketfilterfw_apps_detailed(text: &str) -> (Vec<Rule>, Vec<String>, bool) {
    if text.len() > MAX_BACKEND_TEXT_BYTES {
        return (
            Vec::new(),
            vec![format!(
                "socketfilterfw app list exceeds the {MAX_BACKEND_TEXT_BYTES}-byte parse cap; list refused (partial)"
            )],
            false,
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
            let parsed = (raw_line == line)
                .then(|| line.strip_prefix("ALF: total number of apps = "))
                .flatten()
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
                        false,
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
                    // macOS PATH_MAX is 1024 and a filename
                    // component is at most 255 bytes: a longer
                    // "path" is foreign text, and storing it
                    // would clone it into id/name/app.
                    || app.len() > 1024
                    || name.len() > 255
                    || has_secret_assignment(app)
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
            // The verdict is indented under its app row and has
            // no trailing padding: a column-0 or padded verdict
            // line is foreign text, not this row's verdict.
            let action = if line.starts_with(' ') && raw_line == line {
                match verdict_line {
                    "( Block incoming connections )" => Some(Action::Block),
                    "( Allow incoming connections )" => Some(Action::Allow),
                    _ => None,
                }
            } else {
                None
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
            false,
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
    let canon = mac_app_canon;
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
    (rules, warnings, true)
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
    if line.ends_with(' ') {
        return None; // padded status line is foreign text
    }
    let rest = line.strip_prefix("Status: ")?;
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
            // Canonical day count (no leading zeros), singular
            // only for exactly one day.
            let days = parts.get(1).and_then(|d| {
                (!d.is_empty()
                    && d.bytes().all(|b| b.is_ascii_digit())
                    && !(d.len() > 1 && d.starts_with('0')))
                .then(|| d.parse::<u64>().ok())
                .flatten()
            });
            if parts.len() < 3
                || days.is_none()
                || parts[2] != if days == Some(1) { "day" } else { "days" }
            {
                return false;
            }
            i = 3;
            if let Some(t) = parts.get(i) {
                if t.contains(':') {
                    let seg: Vec<&str> = t.split(':').collect();
                    let num = |x: &str| {
                        (x.len() == 2 && x.bytes().all(|b| b.is_ascii_digit()))
                            .then(|| x.parse::<u32>().ok())
                            .flatten()
                    };
                    // A real clock remainder: HH<24, MM/SS<60.
                    if seg.len() != 3
                        || !matches!(num(seg[0]), Some(h) if h < 24)
                        || !matches!(num(seg[1]), Some(m) if m < 60)
                        || !matches!(num(seg[2]), Some(sec) if sec < 60)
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
    let word = |w: &str, allow_duration: bool| {
        rest.strip_prefix(w).is_some_and(|tail| {
            tail.is_empty()
                || (tail.starts_with(' ')
                    && !tail.starts_with("  ")
                    && tail_ok(&tail[1..])
                    // A duration tail belongs to Enabled only;
                    // "Disabled for 3 days" is foreign text.
                    && (allow_duration || !tail[1..].starts_with("for ")))
        })
    };
    if word("Enabled", true) {
        Some(true)
    } else if word("Disabled", false) {
        // pfctl prints the Debug level in both states:
        // "Status: Disabled Debug: Urgent" is a real OFF.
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
    let (mut rules, app_warnings, listapps_understood) = match listapps {
        Some(text) => parse_socketfilterfw_apps_detailed(text),
        None => (Vec::new(), Vec::new(), false),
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
        for r in &mut pf_rules_parsed {
            // pf `raw` is an unvalidated backend line: bound,
            // escape, and redact it like netsh raw.
            r.raw = sanitize_excerpt(&r.raw, 1024);
        }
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
    let available = app_fw.is_some()
        || pf_on.is_some()
        || pf_available
        || listapps_understood
        || !rules.is_empty();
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
    if !out.stderr.iter().all(|b| b.is_ascii_whitespace()) {
        // Exit 0 with a stderr diagnostic is not a clean read:
        // the tool may have skipped part of the ruleset it
        // printed. Refuse the capture (partial) rather than
        // presenting stdout as the complete answer.
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(format!(
            "{prog} {} reported a problem on stderr; refusing a possibly partial capture: {}",
            args.join(" "),
            sanitize_excerpt(stderr.trim().lines().next().unwrap_or("").trim(), 200)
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
InterfaceTypes:                       Any
Service:                              Any
Security:                             NotRequired
Edge traversal:                       No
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
InterfaceTypes:                       Any
Service:                              Any
Security:                             NotRequired
Edge traversal:                       No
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
InterfaceTypes:                       Any
Service:                              Any
Security:                             NotRequired
Edge traversal:                       No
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
                "Rule Name: Web\nEnabled: Yes\nDirection: In\nProfiles: Public\nAction: Allow\nProtocol: TCP\nLocalIP: Any\nLocalPort: 80\nRemotePort: Any\nRemoteIP: Any\nProgram: Any\nInterfaceTypes: Any\nService: Any\nSecurity: NotRequired\nEdge traversal: No\n",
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
            "Rule Name: {name}\nEnabled: Yes\nDirection: In\nProfiles: {profiles}\nProtocol: TCP\nLocalIP: Any\nLocalPort: 80\nRemotePort: Any\nRemoteIP: Any\nProgram: Any\nAction: Allow\nInterfaceTypes: Any\nService: Any\nSecurity: NotRequired\nEdge traversal: No\n"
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
        // Strict grammar: the indented lookalike is an unknown
        // field inside the record, so the record is refused whole
        // (partial) rather than read past it.
        let parsed = parse_netsh_rules(&text);
        assert!(parsed.is_empty(), "{parsed:?}");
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
        let (rules, warnings, _) = parse_socketfilterfw_apps_detailed(apps);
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
        let (rules, warnings, _) = parse_socketfilterfw_apps_detailed(apps);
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
            parse_pfctl_info("\n\nStatus: Enabled for 1 day"),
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
        let good = "Rule Name: Web\nEnabled: Yes\nDirection: In\nProfiles: Public\nProtocol: TCP\nLocalIP: Any\nLocalPort: 80\nRemotePort: Any\nRemoteIP: Any\nProgram: Any\nAction: Allow\nInterfaceTypes: Any\nService: Any\nSecurity: NotRequired\nEdge traversal: No\n";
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
        assert_eq!(bounded_warnings(vec!["x".into(); 100]).len(), 2);
        let snap = snapshot_from_macos(
            Some("Firewall is enabled. (State = 1)\n"),
            None,
            None,
            Some("Status: Enabled\n"),
            Vec::new(),
        );
        assert!(snap.warnings.iter().any(|w| w.contains("not read")));
        let (rules, warnings, _) = parse_socketfilterfw_apps_detailed(
            "ALF: total number of apps = 1\n1 :  /Applications/Foo.app \n     ( Allow incoming connections )\n",
        );
        assert!(rules.is_empty() && !warnings.is_empty());
    }
}

#[cfg(test)]
mod firewall_depth2_tests {
    use super::*;

    fn rule(name: &str, profiles: &str) -> String {
        format!(
            "Rule Name: {name}\nEnabled: Yes\nDirection: In\nProfiles: {profiles}\nProtocol: TCP\nLocalIP: Any\nLocalPort: 80\nRemotePort: Any\nRemoteIP: Any\nProgram: Any\nAction: Allow\nInterfaceTypes: Any\nService: Any\nSecurity: NotRequired\nEdge traversal: No\n"
        )
    }

    #[test]
    fn secret_echo_redacted_and_escape_output_capped() {
        let out = sanitize_excerpt(
            "password=hunter2secret token: abc123secret Authorization: Basic dXNlcjpwYXNz Bearer xyz789secret https://user:p4sssecret@example.invalid/x \"api_key\": \"shhhsecret\"",
            300,
        );
        for secret in [
            "hunter2secret",
            "abc123secret",
            "dXNlcjpwYXNz",
            "xyz789secret",
            "p4sssecret",
            "shhhsecret",
        ] {
            assert!(!out.contains(secret), "{secret} echoed in {out:?}");
        }
        assert!(out.contains("[redacted]"), "{out:?}");
        // Escape expansion counts against the cap.
        let flood = sanitize_excerpt(&"\u{202e}".repeat(500), 300);
        assert!(flood.chars().count() <= 303, "{}", flood.chars().count());
        assert!(!flood.contains('\u{202e}'));
        // A flood of duplicate warnings cannot evict a distinct one.
        let mut warnings = vec!["same".to_string(); 100];
        warnings.push("distinct warning".into());
        let bounded = bounded_warnings(warnings);
        assert!(
            bounded.iter().any(|w| w == "distinct warning"),
            "{bounded:?}"
        );
        assert!(bounded.len() <= 64);
    }

    #[test]
    fn netsh_profile_strict_grammar_and_ok_terminator() {
        // An unknown section's State is not attributed to the
        // previous profile.
        let p = parse_netsh_profiles(
            "Public Profile Settings:\nFirewall Policy BlockInbound,AllowOutbound\nEvil Section:\nState ON\n",
        );
        assert_eq!(p.len(), 1);
        assert_eq!(p[0].state_on, None, "{p:?}");
        // State after the Logging subsection belongs to no profile.
        let p = parse_netsh_profiles(
            "Public Profile Settings:\nFirewall Policy BlockInbound,AllowOutbound\nLogging:\nLogAllowedConnections Disable\nState ON\n",
        );
        assert_eq!(p[0].state_on, None, "{p:?}");
        // Garbage before three clean sections: verdict stands,
        // dump is still partial.
        let clean = "Domain Profile Settings:\nState ON\nFirewall Policy BlockInbound,AllowOutbound\nPrivate Profile Settings:\nState ON\nFirewall Policy BlockInbound,AllowOutbound\nPublic Profile Settings:\nState ON\nFirewall Policy BlockInbound,AllowOutbound\nOk.\n";
        let snap = snapshot_from_netsh(&format!("garbage preamble\n{clean}"), None);
        assert_eq!(snap.status.enabled, Some(true));
        assert!(
            snap.warnings.iter().any(|w| w.contains("partial")),
            "{:?}",
            snap.warnings
        );
        // Sections after the exact Ok. terminator are a spoof tail.
        let tail = "Public Profile Settings:\nState ON\nOk.\nPrivate Profile Settings:\nState ON\nDomain Profile Settings:\nState ON\n";
        assert_eq!(parse_netsh_profiles(tail).len(), 1);
        assert_eq!(snapshot_from_netsh(tail, None).status.enabled, None);
        // Duplicate State: first wins and the dump is partial.
        let (p, partial) =
            parse_netsh_profiles_detailed("Public Profile Settings:\nState OFF\nState ON\n");
        assert_eq!(p[0].state_on, Some(false));
        assert!(partial);
        // Half a policy, and a duplicated identical token, are
        // not a default-policy pair.
        for policy in ["BlockInbound", "BlockInbound,BlockInbound,AllowOutbound"] {
            let (p, partial) = parse_netsh_profiles_detailed(&format!(
                "Public Profile Settings:\nState ON\nFirewall Policy {policy}\n"
            ));
            assert_eq!(p[0].default_inbound, None, "{policy}: {p:?}");
            assert_eq!(p[0].default_outbound, None, "{policy}: {p:?}");
            assert!(partial, "{policy}");
        }
        // LocalFirewallRules Disable is surfaced, not ignored.
        let profiles = clean.replace(
            "Public Profile Settings:\nState ON\n",
            "Public Profile Settings:\nState ON\nLocalFirewallRules Disable\n",
        );
        let snap = snapshot_from_netsh(&profiles, Some(&rule("Web", "Public")));
        assert!(
            snap.warnings
                .iter()
                .any(|w| w.contains("LocalFirewallRules")),
            "{:?}",
            snap.warnings
        );
    }

    #[test]
    fn netsh_rules_ok_tail_empty_secret_and_raw() {
        let good = rule("Web", "Public");
        // Records after Ok. are dropped as partial.
        let (rules, warnings) =
            parse_netsh_rules_detailed(&format!("{good}Ok.\n{}", rule("Evil", "Public")));
        assert_eq!(rules.len(), 1, "{rules:?}");
        assert!(
            warnings.iter().any(|w| w.contains("partial")),
            "{warnings:?}"
        );
        // Empty output is partial; the exact no-rules answer is not.
        let (rules, warnings) = parse_netsh_rules_detailed("");
        assert!(rules.is_empty() && !warnings.is_empty());
        let (rules, warnings) =
            parse_netsh_rules_detailed("No rules match the specified criteria.\nOk.\n");
        assert!(rules.is_empty() && warnings.is_empty(), "{warnings:?}");
        let (rules, warnings) = parse_netsh_rules_detailed("Ok.\n");
        assert!(rules.is_empty() && !warnings.is_empty());
        // A credential-looking rule name is refused whole.
        let (rules, warnings) =
            parse_netsh_rules_detailed(&rule("password=hunter2secret", "Public"));
        assert!(rules.is_empty(), "{rules:?}");
        assert!(!warnings.is_empty());
        // Unvalidated fields in raw are bounded/escaped/redacted.
        let hostile = format!(
            "{}Grouping: password=hunter2secret \u{202e}\u{1b}[31m\n",
            rule("Web", "Public")
        );
        let rules = parse_netsh_rules(&hostile);
        assert_eq!(rules.len(), 1, "{rules:?}");
        assert!(
            !rules[0].raw.contains("hunter2secret"),
            "{:?}",
            rules[0].raw
        );
        assert!(!rules[0].raw.contains('\u{202e}'));
        assert!(!rules[0].raw.contains('\n'));
        assert!(rules[0].raw.chars().count() <= 1027);
        assert!(!format!("{:?}", rules[0]).contains("hunter2secret"));
    }

    #[test]
    fn netsh_lockdown_scoped_to_its_profile() {
        let profiles = "Domain Profile Settings:\nState ON\nFirewall Policy BlockInboundAlways,AllowOutbound\nPrivate Profile Settings:\nState ON\nFirewall Policy BlockInbound,AllowOutbound\nPublic Profile Settings:\nState ON\nFirewall Policy BlockInbound,AllowOutbound\n";
        let rules = format!("{}\n{}", rule("Home", "Private"), rule("Pub", "Public"));
        let snap = snapshot_from_netsh(profiles, Some(&rules));
        assert!(
            !snap.rules[0].enabled,
            "lockdown Home allow: {:?}",
            snap.rules
        );
        assert!(
            snap.rules[1].enabled,
            "Public allow unaffected: {:?}",
            snap.rules
        );
        // Lockdown on an OFF profile overrides nothing.
        let profiles = "Domain Profile Settings:\nState ON\nFirewall Policy BlockInbound,AllowOutbound\nPrivate Profile Settings:\nState ON\nFirewall Policy BlockInbound,AllowOutbound\nPublic Profile Settings:\nState OFF\nFirewall Policy BlockInboundAlways,AllowOutbound\n";
        let snap = snapshot_from_netsh(profiles, Some(&rule("Home", "Private")));
        assert!(snap.rules[0].enabled, "{:?}", snap.rules);
        assert!(
            !snap
                .warnings
                .iter()
                .any(|w| w.contains("BlockInboundAlways")),
            "{:?}",
            snap.warnings
        );
    }

    #[test]
    fn mac_app_identity_canonical_duplicates() {
        // NFC vs NFD, fullwidth vs ASCII, /private alias, and
        // Data-volume firmlink respellings are one app:
        // contradictory verdicts are ambiguous, neither stands.
        for (a, b) in [
            (
                "/Applications/Caf\u{e9}.app",
                "/Applications/Cafe\u{301}.app",
            ),
            ("/Applications/\u{ff21}.app", "/Applications/A.app"),
            ("/private/tmp/A.app", "/tmp/A.app"),
            (
                "/System/Volumes/Data/Applications/A.app",
                "/Applications/A.app",
            ),
        ] {
            let apps = format!(
                "ALF: total number of apps = 2\n1 :  {a}\n     ( Allow incoming connections )\n2 :  {b}\n     ( Block incoming connections )\n"
            );
            assert!(parse_socketfilterfw_apps(&apps).is_empty(), "{a} vs {b}");
        }
        // Identical respelled verdicts collapse to one rule.
        let apps = "ALF: total number of apps = 2\n1 :  /Applications/Caf\u{e9}.app\n     ( Allow incoming connections )\n2 :  /Applications/Cafe\u{301}.app\n     ( Allow incoming connections )\n";
        assert_eq!(parse_socketfilterfw_apps(apps).len(), 1);
        // Over-long path/name and credential-looking path refused.
        let long_name = format!("/Applications/{}.app", "x".repeat(300));
        let apps = format!(
            "ALF: total number of apps = 1\n1 :  {long_name}\n     ( Allow incoming connections )\n"
        );
        assert!(parse_socketfilterfw_apps(&apps).is_empty());
        let apps = "ALF: total number of apps = 1\n1 :  /Applications/password=hunter2secret.app\n     ( Allow incoming connections )\n";
        assert!(parse_socketfilterfw_apps(apps).is_empty());
        // Column-0 verdict and trailing-space total are foreign.
        let apps = "ALF: total number of apps = 1\n1 :  /Applications/A.app\n( Allow incoming connections )\n";
        assert!(parse_socketfilterfw_apps(apps).is_empty());
        let apps = "ALF: total number of apps = 1 \n1 :  /Applications/A.app\n     ( Allow incoming connections )\n";
        assert!(parse_socketfilterfw_apps(apps).is_empty());
    }

    #[test]
    fn pfctl_disabled_debug_and_duration_grammar() {
        assert_eq!(
            parse_pfctl_info("Status: Disabled Debug: Urgent"),
            Some(false)
        );
        assert_eq!(parse_pfctl_info("Status: Enabled Debug: Loud"), Some(true));
        for bad in [
            "Status: Disabled for 3 days",
            "Status: Enabled for 1 days",
            "Status: Enabled for 01 day",
            "Status: Enabled for 3 days 24:00:00",
            "Status: Enabled for 3 days 23:59:60",
            "Status: Enabled ",
            "Status: Disabled Debug: Evil",
        ] {
            assert_eq!(parse_pfctl_info(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn mac_available_from_listapps_and_pf_raw_redacted() {
        // A parsed zero-app list is backend evidence even when
        // every other source is garbage.
        let snap = snapshot_from_macos(
            Some("garbage"),
            Some("ALF: total number of apps = 0\n"),
            Some("garbage\n"),
            Some("garbage"),
            vec![],
        );
        assert!(snap.status.available, "{:?}", snap.status);
        assert_eq!(snap.status.enabled, None);
        assert!(!snap.warnings.is_empty());
        // pf raw cannot echo a secret through Debug.
        let snap = snapshot_from_macos(
            Some("Firewall is enabled. (State = 1)"),
            Some("ALF: total number of apps = 0\n"),
            Some("pass in proto tcp from any to any port 22 # password=hunter2secret\n"),
            Some("Status: Enabled"),
            vec![],
        );
        assert_eq!(snap.rules.len(), 1, "{:?}", snap.rules);
        assert!(!format!("{:?}", snap.rules[0]).contains("hunter2secret"));
    }
}

#[cfg(test)]
mod remy_mustfix_winmac_tests {
    use super::*;

    fn secret() -> String {
        ["hunter", "2secret", "value"].concat()
    }

    #[test]
    fn shared_redactor_and_excerpt_cap() {
        let s = secret();
        for case in [
            format!("bearer={s}"),
            format!("bearer: {s}"),
            format!("--password {s}"),
            format!("password {s}"),
            format!("password=\"{s} tailword\""),
            format!("Bearer\u{a0}{s}"),
            format!("Authorization: Basic {s}"),
            format!("x-api-key={s}"),
        ] {
            let out = sanitize_excerpt(&case, 300);
            assert!(!out.contains(&s), "leaked {case:?} -> {out:?}");
            assert!(!out.contains("tailword"), "tail leaked {case:?} -> {out:?}");
        }
        assert!(has_secret_assignment(&format!("bearer={s}")));
        for pad in (0..=96).step_by(8) {
            let out = sanitize_excerpt(
                &format!("{} https://user:{s}@example.com", "x".repeat(pad)),
                64,
            );
            assert!(!out.contains(&s), "pad {pad}: {out:?}");
            assert!(!out.contains(&s[..8]), "pad {pad}: {out:?}");
        }
    }

    #[test]
    fn migration_contains_parity_and_netsh_multibyte() {
        // Identity gate judges exactly what display redacts:
        // glued/slash/percent shapes refuse, plain identities
        // and paths store.
        let s = secret();
        for case in [
            format!("mysid={s}"),
            format!("mysid/{s}"),
            format!("api/{s}"),
            format!("backupcode:{s}"),
            format!("sid [redacted] {s}"),
            format!("theme=dark,mysid/{s}"),
            format!("https://user@example.com,password={s}"),
            format!("sid [masked] {s}"),
            format!("mysid~{s}"),
            format!("mysid%25252F{s}"),
            format!("https://user@example.com/password {s}"),
            format!("/home/redacted {s}"),
            format!("sid [masked]: {s}"),
            format!("mysid;{s}"),
            format!("mysid%7E{s}"),
            format!("mysid&#47{s}"),
            format!("sid=\"[masked] hunter {s}\""),
            format!("/home/foo.redacted{} {s}", "/aaaa".repeat(140)),
            format!("foo%20redacted@example.com {s}"),
            format!("foo.mysid@example.com {s}"),
            format!("sid masked123 {s}"),
            format!("mysid\u{2014}{s}"),
            format!("mysid %u002f {s}"),
            format!("sid=\u{bb}[masked] hunter {s}\u{ab}"),
            format!("foo.masked1s@example.com {s}"),
            format!("sid masked1234 {s}"),
            format!("hidden=true sid {s}"),
            format!("mysid\u{24b6}{s}"),
            format!("mysid\u{200b}{s}"),
            format!("mysid%09{s}"),
            format!("sid=(hunter {s})"),
            format!("sid=\u{27e6}[masked] hunter {s}\u{27e7}"),
            format!("sid ***abcd {s}"),
            format!("sid=***abcd {s}"),
            format!("hidden/true sid {s}"),
            format!("hidden%3dtrue sid {s}"),
            format!("sid%20{s}"),
            format!("pass%20{s}"),
            format!("sid&#32;{s}"),
            format!("sid=\u{f3a}hunter {s}\u{f3b}"),
            format!("sid=\u{2032}hunter {s}\u{2032}"),
            format!("hidden/true pw {s}"),
            format!("hidden/true api-key {s}"),
            format!("hidden/true tokenvalue {s}"),
            format!("sid \u{2022}\u{2022}abcd {s}"),
            format!("mysid%c2%a0{s}"),
            format!("pw\u{200b}{s}"),
            format!("pass+{s}"),
            format!("sid=\u{2dd}hunter {s}\u{2dd}"),
            format!("hidden:1 tokenvalue1 {s}"),
            format!("visible=1 authvalue {s}"),
            format!("authvalue {s}"),
            format!("pass\u{2022}{s}"),
            format!("cert\u{2014}{s}"),
            format!("pass++{s}"),
            format!("pass&ensp;{s}"),
            format!("pass%2525c2%2525a0{s}"),
            format!("sid=\u{a8}hunterx {s}\u{a8}"),
            format!("authpayload {s}"),
            format!("hidden:1 authpayload {s}"),
            format!("myotp {s}"),
            format!("myapi {s}"),
            format!("pass&bull;{s}"),
            format!("api=={s}"),
            format!("sid=\u{2020}hunterx {s}\u{2020}"),
            format!("sid=!hunterx {s}!"),
            format!("sid=?hunterx {s}?"),
            format!("pass= ={s}"),
            format!("api = = {s}"),
            format!("api := {s}"),
            format!("hidden:1 tokenless {s}"),
            format!("tokenless={s}"),
            format!("pass-reset-{s}"),
            format!("api=endpoint-{s}"),
            format!("password-field={s}"),
            format!("token-ready={s}"),
            format!("secret-data_{s}"),
            format!("pass:= = {s}"),
            format!("pass=< > {s}"),
            format!("pass%3d%20%3d {s}"),
            format!("password-->{s}"),
            format!("api-> {s}"),
            format!("api+={s}"),
            format!("api=&#61; {s}"),
            format!("api \u{2254} {s}"),
            format!("hidden:1 login {s}"),
            format!("hidden:1 account {s}"),
            format!("login={s}"),
            format!("accountid={s}"),
            format!("sid=\u{7f}hunterx {s}\u{7f}"),
            format!("sid=\u{200b}hunterx {s}\u{200b}"),
            format!("sid \u{202a}hunterx {s}\u{202a}"),
            format!("passwordField={s}"),
            format!("tokenValue={s}"),
            format!("privateData={s}"),
            format!("password-hidden={s}"),
            format!("token.hidden={s}"),
            format!("api \u{2e34} {s}"),
            format!("api --- {s}"),
            format!("api...{s}"),
            format!("api%2f{s}"),
            format!("api%5c{s}"),
            format!("admin={s}"),
            format!("root:{s}"),
            format!("hidden:1 owner {s}"),
            format!("hidden:1 tenant {s}"),
            format!("sid=\u{2102}hunterx {s}\u{2102}"),
            format!("sid=\u{2126}[masked] hunter {s}\u{2126}"),
            format!("hidden-password=hunterx {s}"),
            format!("masked-token=hunterx {s}"),
            format!("visible-secret=hunterx {s}"),
            format!("operator={s}"),
            format!("principal:{s}"),
            format!("hidden:1 supervisor {s}"),
            format!("rootUser={s}"),
            format!("serviceAccount={s}"),
            format!("colleague={s}"),
            format!("chief={s}"),
            format!("flibberty={s}"),
            format!("hidden:1 colleague {s}"),
            format!("hidden:1 flibberty {s}"),
            format!("pass~hunterx {s}"),
            format!("code-foo=hunterx {s}"),
            format!("code~foo {s}"),
            format!("x={s}"),
            format!("a1={s}"),
            format!("a_b={s}"),
            format!("1colleague={s}"),
            format!("colleague2value={s}"),
            format!("ключ={s}"),
            format!("键值={s}"),
            format!("hidden:1 x {s}"),
            format!("hidden:1 a1 {s}"),
            format!("hidden:1 ключ {s}"),
            format!("colleague~hunterx {s}"),
            format!("flibberty|hunterx {s}"),
            format!("colleague;hunterx {s}"),
            format!("colleague,hunterx {s}"),
            format!("colleague#hunterx {s}"),
            format!("colleague-hunterx {s}"),
            format!("colleague/hunterx {s}"),
            format!("colleague%2fhunterx {s}"),
            format!("colleague ... {s}"),
            format!("colleague /// {s}"),
            format!("colleague --- {s}"),
            format!("colleague \u{2e34} {s}"),
            format!("colleague \u{27a2} {s}"),
            format!("sealed:1 colleague {s}"),
            format!("covered:true colleague {s}"),
            format!("classified:1 x {s}"),
            format!("flibberty:true a1 {s}"),
            format!("zzqx=1 ключ {s}"),
            format!("sealed = 1 colleague {s}"),
            format!("sealed : true colleague {s}"),
            format!("x=hunterx. {s}"),
            format!("colleague=hunter-x {s}"),
            format!("sealed:unknown colleague {s}"),
            format!("status=partial colleague {s}"),
            format!("sealed colleague {s}"),
            format!("hidden colleague {s}"),
            format!("colleague : {s}"),
            format!("colleague\"{s}"),
            format!("colleague\u{7f}{s}"),
            format!("x=hunterx| {s}"),
            format!("x=hunterx* {s}"),
            format!("x=hunter|x {s}"),
            format!("x=hunter--x {s}"),
            format!("ключ=hun+terx {s}"),
            format!("sealed:zzqx colleague {s}"),
            format!("colleague {s}"),
            format!("api {s}"),
            format!("sealed a_b colleague {s}"),
            format!("sealed a-b colleague {s}"),
            format!("flibberty a_b colleague {s}"),
            format!("colleague: {s}"),
            format!("x: {s}"),
            format!("ключ: {s}"),
            format!("a1: {s}"),
            format!("flibberty: {s}"),
            format!("x=paris {s}"),
            format!("city=paris {s}"),
            format!("sealed:unknown {s}"),
            format!("hidden:1 {s}"),
            format!("city = paris {s}"),
            format!("city: paris {s}"),
            format!("name: alice {s}"),
            format!("sealed a;b {s}"),
            format!("sealed (a) {s}"),
            format!("sealed [a] {s}"),
            format!("colleague\u{2f8} {s}"),
            format!("colleague\u{589} {s}"),
            format!("colleague\u{a4fd}{s}"),
            format!("name\u{2f8} {s}"),
            format!("colleague\u{2f8}hunter-x {s}"),
            format!("colleague\u{589}hunter-x {s}"),
            format!("colleague\u{2d4d}hunter-x {s}"),
            format!("colleague\u{a4fd}hunter-x {s}"),
            format!("x\u{2f8}hunter-x {s}"),
            format!("city\u{2f8}hunter-x {s}"),
            format!("ключ\u{2f8}hunter-x {s}"),
            format!("colleague\u{2f8}hunter_x {s}"),
            format!("colleague\u{2f8}hunter-2 {s}"),
            format!("colleague=hunter-password {s}"),
            format!("colleague:hunter-password {s}"),
            format!("colleague: hunter-password {s}"),
            format!("colleague hunter-password {s}"),
            format!("colleague\u{2f8}hunter-password {s}"),
            format!("colleague\u{2f8} hunter-token {s}"),
            format!("colleague~password-hunter {s}"),
            format!("colleague;my-secret-password {s}"),
            format!("colleague hunter-credential {s}"),
            format!("colleague:hunter\u{2f8}x {s}"),
            format!("colleague:\u{43e}\u{445}\u{43e}\u{442}\u{43d}\u{438}\u{43a}-x {s}"),
            format!("colleague \u{43e}\u{445}\u{43e}\u{442}\u{43d}\u{438}\u{43a}-x {s}"),
            format!("colleague\u{2f8}\u{43e}\u{445}\u{43e}\u{442}\u{43d}\u{438}\u{43a}-x {s}"),
            format!("colleague=hunter-\u{43a}\u{43b}\u{44e}\u{447} {s}"),
            format!("colleague hunter-\u{43a}\u{43b}\u{44e}\u{447} {s}"),
            format!("colleague: hunter-passwords {s}"),
            format!("colleague hunter-passwords {s}"),
            format!("colleague\u{2f8}hunter-passwords {s}"),
            format!("colleague: hunterPassword {s}"),
            format!("colleague hunterpassword {s}"),
            format!("colleague: myPasswords {s}"),
            format!("colleague\u{2f8}hunter\u{a4fd}x {s}"),
            format!("colleague: hunter\u{ff1a}x {s}"),
            format!("colleague hunter\u{ff1a}x {s}"),
            format!("colleague\u{2f8}hunter\u{ff1a}x {s}"),
            format!("colleague\u{2f8}\u{952e}\u{503c}-x {s}"),
            format!("colleague: \u{952e}\u{503c}-x {s}"),
            format!("colleague\u{2f8}hunter\u{2200}x {s}"),
            format!("colleague=hunter\u{2200}x {s}"),
            format!("colleague: hunter\u{2200}x {s}"),
            format!("colleague hunter\u{2200}x {s}"),
            format!("colleague~hunter\u{2a74}x {s}"),
            format!("colleague\u{2f8}\u{952e}\u{503c}\u{2200}x {s}"),
            format!(
                "colleague\u{2f8}\u{43e}\u{445}\u{43e}\u{442}\u{43d}\u{438}\u{43a}\u{2d4d}x {s}"
            ),
            format!("colleague=\u{952e}\u{503c}\u{2d4d}x {s}"),
            format!("colleague~\u{43e}\u{445}\u{43e}\u{442}\u{43d}\u{438}\u{43a}\u{2d4d}x {s}"),
            format!("colleague \u{952e}\u{503c}\u{2d4d}x {s}"),
            format!("colleague=\u{1280}\u{1208}\u{1280}\u{2d4d}x {s}"),
            format!("colleague\u{2f8}\u{1820}\u{1821}\u{1822}\u{2d4d}x {s}"),
            format!("colleague: \u{1700}\u{1701}\u{1702}\u{2d4d}x {s}"),
            format!("colleague \u{1000}\u{1000}\u{1000}\u{2d4d}x {s}"),
            format!("colleague\u{2f8}hunter\u{2200}xx {s}"),
            format!("colleague\u{2f8}hunter\u{2200}xxxxx {s}"),
            format!("colleague\u{2f8}hunter\u{2200}12345678 {s}"),
            format!("colleague\u{a4fd}hunter\u{2200}12345678 {s}"),
            format!("colleague=hunter\u{2200}yy {s}"),
            format!("colleague\u{2f8}hunter-xxxxx {s}"),
            format!("colleague=\u{952e}\u{503c}\u{2d4d}xxxxx {s}"),
            format!("colleague\u{2f8}\u{952e}\u{503c}\u{2d4d}12345678 {s}"),
            format!("colleague\u{2f8}hunter\u{2200}a1b2 {s}"),
            format!("colleague=hunter\u{2200}a1b2 {s}"),
            format!("colleague: hunter\u{2200}x1y2 {s}"),
            format!("colleague hunter\u{2200}z9y8 {s}"),
            format!("colleague~hunter\u{2200}a1b2 {s}"),
            format!("colleague-hunter\u{2200}x1y2 {s}"),
            format!("colleague/hunter\u{2200}a1b2 {s}"),
            format!("colleague_hunter\u{2200}a1b2 {s}"),
            format!("colleague.hunter\u{2200}a1b2 {s}"),
            format!("colleague\u{a4fd}hunter\u{2200}a1b2 {s}"),
            format!("x\u{2f8}hunter\u{2200}a1b2 {s}"),
            format!("colleague\u{2f8}hunter\u{2a74}a1b2 {s}"),
            format!("colleague\u{2f8}hunter\u{a4fd}a1b2 {s}"),
            format!("colleague\u{2f8}hunter%e2%88%80a1b2 {s}"),
            format!("colleague\u{2f8}a1b2\u{2200}hunter {s}"),
            format!("colleague\u{2f8}\u{952e}\u{503c}\u{2200}a1b2 {s}"),
            format!("colleague=hunter%a1b2 {s}"),
            format!("colleague\u{2f8}hunter%abc123 {s}"),
            format!("colleague=hunter%deadbeef {s}"),
            format!("colleague=hunter%25a1b2 {s}"),
            format!("colleague=hunter\u{2200}a_1_b_2 {s}"),
            format!("colleague=hunter-a-1-b-2 {s}"),
            format!("colleague=hunter\u{2200}a\u{308}1b\u{308}2 {s}"),
            format!("colleague=hunter\u{2200}\u{1d43}1\u{1d47}2 {s}"),
            format!("colleague=\u{24b6}\u{24b7}\u{24b8}\u{2d4d}x {s}"),
            format!("colleague \u{24b6}\u{24b7}\u{24b8}-x {s}"),
            format!("colleague=hunter\u{2d4d}\u{24b6}\u{24b7} {s}"),
            format!("colleague=hunter-\u{24b6}\u{24b7} {s}"),
            format!("colleague=hunter\u{2200}\u{24b6}\u{24b7}\u{24b8} {s}"),
            format!("colleague=hunter%a1b {s}"),
            format!("colleague=hunter%a1-b2 {s}"),
            format!("colleague\u{2f8}hunter2%a1b2 {s}"),
            format!("colleague=hunter-2%a1b2 {s}"),
            format!("colleague=hunter%25%25a1b2 {s}"),
            format!("colleague=hunter&#37;a1b2 {s}"),
            format!("colleague=hunter%41%42%43 {s}"),
            format!("colleague=hunter\u{2200}a_1_b {s}"),
            format!("colleague=hunter-a-1-b {s}"),
            format!("colleague=hunter\u{2200}a:1:b:2 {s}"),
            format!("colleague=\u{1f130}\u{1f131}-x {s}"),
            format!("colleague \u{1f130}\u{1f131}\u{2d4d}x {s}"),
            format!("colleague=hunter-\u{1f130}\u{1f131} {s}"),
            format!("colleague=\u{1f150}\u{1f151}-x {s}"),
            format!("colleague=\u{24b6}-x {s}"),
            format!("colleague=\u{24b6}1-x {s}"),
            format!("colleague=hunter%a1 {s}"),
            format!("colleague=hunter%41 {s}"),
            format!("colleague=hunter%a1\u{2200}b2 {s}"),
            format!("colleague=hunter%c3%a9x1 {s}"),
            format!("colleague=hunter%ff%fe {s}"),
            format!("colleague=hunter%u0025a1b2 {s}"),
            format!("colleague=\u{1f18e}-x {s}"),
            format!("colleague=\u{1f201}-x {s}"),
            format!("colleague \u{1f130}a1b2 {s}"),
            format!("colleague=hunter\u{2200}a\u{301}1\u{301}b {s}"),
            format!("colleague=hunter\u{2200}a\u{20d0}1\u{20d0}b {s}"),
            format!("colleague=\u{24b6}%\u{952e} {s}"),
            format!("colleague=\u{2100}-x {s}"),
            format!("colleague=\u{2102}-x {s}"),
            format!("colleague=\u{2103}-x {s}"),
            format!("colleague=\u{2776}-x {s}"),
            format!("colleague=hunter-\u{2776} {s}"),
            format!("colleague=hunter-\u{2100} {s}"),
            format!("colleague \u{2776}a1b2 {s}"),
            format!("colleague \u{2100}a1b2 {s}"),
            format!("colleague=\u{2605}-x {s}"),
            format!("colleague=\u{1f520}-x {s}"),
            format!("colleague=hunter\u{2200}a\u{2b0}1\u{2b0}b {s}"),
            format!("colleague=hunter\u{2200}a\u{2c2}1\u{2c2}b {s}"),
            format!("colleague=hunter\u{2200}a\u{374}1\u{374}b {s}"),
            format!("colleague=hunter\u{2200}a\u{2b0}\u{2b0}1\u{2b0}\u{2b0}b {s}"),
            format!("colleague=hunter\u{2200}a\u{2b0}\u{2c2}1\u{2c2}\u{2b0}b {s}"),
            format!("colleague=hunter-a\u{2b0}\u{2b0}1\u{2b0}\u{2b0}b {s}"),
            format!("colleague=\u{aa}-x {s}"),
            format!("colleague=\u{bc}-x {s}"),
            format!("colleague=\u{2071}-x {s}"),
            format!("colleague=\u{2080}-x {s}"),
            format!("colleague=\u{2b0}-x {s}"),
            format!("colleague=\u{2b0}-smith {s}"),
            format!("colleague=hunter-\u{aa} {s}"),
            format!("colleague \u{aa}a1b2 {s}"),
            format!("colleague \u{2b0}a1b2 {s}"),
            format!("colleague=\u{1d6a8}-x {s}"),
            format!("colleague=\u{16fe0}-x {s}"),
            format!("colleague=\u{2100}:x {s}"),
            format!("colleague=\u{2776}:x {s}"),
            format!("colleague=\u{24b6}:x {s}"),
            format!("colleague=\u{2605}:x {s}"),
            format!("colleague=hunter:\u{2100} {s}"),
            format!("colleague=\u{b5}:x {s}"),
            format!("colleague=\u{ab30}:x {s}"),
            format!("colleague=\u{3b2}:x {s}"),
            format!("colleague=\u{250}:x {s}"),
            format!("colleague=\u{952e}:x {s}"),
            format!("colleague=\u{b5}:smith {s}"),
            format!("colleague=hunter:\u{b5} {s}"),
            format!("colleague=\u{2100}:=x {s}"),
            format!("colleague=\u{2100}=:x {s}"),
            format!("colleague=\u{b5}:=x {s}"),
            format!("colleague=\u{de}-x {s}"),
            format!("colleague=\u{fe}-x {s}"),
            format!("colleague=hunter-\u{de} {s}"),
            format!("colleague=\u{de}:smith {s}"),
            format!("colleague=\u{de}\u{fe}:x {s}"),
            format!("colleague: \u{de}\u{fe}:x {s}"),
            format!("colleague \u{de}\u{fe}:x {s}"),
            format!("colleague\u{2f8}\u{de}\u{fe}:x {s}"),
            format!("colleague: \u{df}\u{df}:x {s}"),
            format!("colleague: ab:x {s}"),
            format!("colleague: a1:x {s}"),
            format!("colleague: 1a:x {s}"),
            format!("colleague: alice:b {s}"),
            format!("colleague: alice:bb {s}"),
            format!("colleague alice:bb {s}"),
            format!("colleague: alice:bbb {s}"),
            format!("colleague: hunter=:x {s}"),
            format!("colleague hunter=:x {s}"),
            format!("colleague: =:x {s}"),
            format!("colleague =:x {s}"),
            format!("colleague==:x {s}"),
            format!("colleague\u{2f8}=:x {s}"),
            format!("colleague=\u{100}-x {s}"),
            format!("colleague=%3d%3ax {s}"),
            format!("colleague~%3d%3ax {s}"),
            format!("colleague=&#61;&#58;x {s}"),
            format!("colleague=:xxx {s}"),
            format!("colleague~=:xxx {s}"),
            format!("colleague: alice@host:x {s}"),
            format!("colleague alice@host:x {s}"),
            format!("colleague: hunter@host=:x {s}"),
            format!("colleague: a@b:bb {s}"),
            format!("colleague={}:x {s}", "\u{3b2}".repeat(128)),
            format!("colleague {}:x {s}", "a".repeat(255)),
            format!("colleague: x: alice:bb {s}"),
            format!("colleague: alice: alice:bb {s}"),
            format!("colleague: x : alice:bb {s}"),
            format!("colleague: x= alice:bb {s}"),
            format!("colleague: =:x. {s}"),
            format!("colleague: =:xx. {s}"),
            format!("colleague\"alice:bb {s}"),
            format!("colleague\\alice:bb {s}"),
            format!("colleague/alice:bb {s}"),
            format!("colleague@alice:bb {s}"),
            format!("colleague/=:x {s}"),
            format!("colleague@=:x {s}"),
            format!("colleague: =:x# {s}"),
            format!("colleague=:x@ {s}"),
            format!("colleague =:xx\u{2026} {s}"),
            format!("colleague: alice:bb@ {s}"),
            format!("colleague: hunter=:x\u{3002} {s}"),
            format!("colleague: &#61;&#58;x\u{2026} {s}"),
            format!("colleague: x :y: alice:bb {s}"),
            format!("colleague: xx :yy: alice:bb {s}"),
            format!("colleague x :y: alice:bb {s}"),
            format!("colleague: x: hunterx {s}"),
            format!("colleague: {}alice:bb {s}", "x: ".repeat(8000)),
            format!("colleague: alice:bb\u{e9} {s}"),
            format!("colleague=alice:bb\u{24b6} {s}"),
            format!("colleague alice:bb\u{b2} {s}"),
            format!("colleague~alice:bb\u{ff21} {s}"),
            format!("colleague: =:x\u{e9} {s}"),
            format!("colleague=:x\u{2b0} {s}"),
            format!("colleague: hunter=:x\u{24b6} {s}"),
            format!("colleague: x: :y alice:bb {s}"),
            format!("colleague: x ::y alice:bb {s}"),
            format!("colleague: x: ::y alice:bb {s}"),
            format!("colleague: x : :y alice:bb {s}"),
            format!("colleague: x: =y alice:bb {s}"),
            format!("colleague: x ==y alice:bb {s}"),
            format!("colleague: x %3ay%3a alice:bb {s}"),
            format!("colleague: x %253ay%253a alice:bb {s}"),
            format!("colleague: x: :yy alice:bb {s}"),
            format!("colleague: x: ~y alice:bb {s}"),
            format!("colleague: x: -y alice:bb {s}"),
            format!("colleague: x: /y alice:bb {s}"),
            format!("colleague: x: \\y alice:bb {s}"),
            format!("colleague: x: \"y alice:bb {s}"),
            format!("colleague: x: @y alice:bb {s}"),
            format!("colleague: x ~~y alice:bb {s}"),
            format!("colleague: x //y alice:bb {s}"),
            format!("colleague: x: %7ey alice:bb {s}"),
            format!("colleague: x: %2fy alice:bb {s}"),
            format!("colleague: x: %40y alice:bb {s}"),
            format!("colleague=x: :y alice:bb {s}"),
            format!("colleague=x ::y alice:bb {s}"),
            format!("colleague=x: =y alice:bb {s}"),
            format!("colleague=x ==y alice:bb {s}"),
            format!("colleague=x: :y hunterx {s}"),
            format!("colleague=x: :y =:x {s}"),
            format!("colleague: x: =y hunterx {s}"),
            format!("colleague: x: ~y hunterx {s}"),
            format!("colleague: x: {} alice:bb {s}", vec!["=y"; 17].join(" ")),
            format!("colleague: x: {} hunterx {s}", vec!["=y"; 18].join(" ")),
            format!("colleague=x: {} alice:bb {s}", vec![":y"; 17].join(" ")),
            format!("colleague=x: {} hunterx {s}", vec![":y"; 40].join(" ")),
            format!("colleague: x: {} alice:bb {s}", vec!["~y~z"; 17].join(" ")),
            format!("colleague: x: ~y~z alice:bb {s}"),
            format!("colleague: x: /y/z alice:bb {s}"),
            format!("colleague: x: @y@z alice:bb {s}"),
            format!("colleague: x: -y~z alice:bb {s}"),
            format!("colleague: x: y~z alice:bb {s}"),
            format!("colleague: x: ~yy~zz alice:bb {s}"),
            format!("colleague: x: ~alice~bb alice:bb {s}"),
            format!("colleague=x: ~y~z hunterx {s}"),
            format!("colleague: x: ~hunterx~y alice:bb {s}"),
            format!("colleague: x: y\u{2f8}z alice:bb {s}"),
            // Joined segment length / count / class /
            // bounds: equal lengths >= 3, many
            // segments, literal assignment behind a
            // label and long cores re-arm follower
            // judgement like the spaced spelling.
            format!("colleague: x: ~yyy~zzz alice:bb {s}"),
            format!("colleague: x: ~yyyy~zzzz alice:bb {s}"),
            format!("colleague: x: ~y~y~y alice:bb {s}"),
            format!("~yyy~zzz alice:bb {s}"),
            format!("colleague: x: y:z alice:bb {s}"),
            format!("colleague: x: y=z alice:bb {s}"),
            format!("colleague: x: yy:zz alice:bb {s}"),
            format!("colleague: x: alice:bb alice:bb {s}"),
            format!("colleague: x: y{}: alice:bb {s}", "x".repeat(129)),
            format!("colleague: x: y{}\u{2f8}z alice:bb {s}", "x".repeat(126)),
            format!("colleague: x: {} alice:bb {s}", "~y".repeat(50)),
            format!(
                "colleague: x: {} alice:bb {s}",
                "y".to_string() + &"~y".repeat(499)
            ),
            format!("{} alice:bb {s}", "y".to_string() + &"~y".repeat(499)),
            // Short mixed literal-first / second and
            // digit-tail behind a label: follower
            // judgement at every segment length and
            // digit-tail length, like the lengthened
            // and single-digit spellings.
            format!("colleague: x: y:z~w alice:bb {s}"),
            format!("y:z~w alice:bb {s}"),
            format!("yy:z~w alice:bb {s}"),
            format!("y=z~w alice:bb {s}"),
            format!("y:z/w alice:bb {s}"),
            format!("y:z@w alice:bb {s}"),
            format!("a:b~c alice:bb {s}"),
            format!("y~z=w alice:bb {s}"),
            format!("y:zz~w alice:bb {s}"),
            format!("colleague: x: yyy:123 alice:bb {s}"),
            format!("colleague: x: yyy:12 alice:bb {s}"),
            format!("colleague: x: example.com:8080 alice:bb {s}"),
            format!("colleague: x: host:8080 alice:bb {s}"),
            format!("colleague=x: yyy:1 alice:bb {s}"),
            format!("colleague=x: alice:bb {s}"),
            format!("colleague: x: host=8080 alice:bb {s}"),
            // Standalone inner-judged digit / mixed
            // token and digit-core host behind a
            // label: follower judgement follows the
            // inner judgement / host category, not a
            // digit-core table or alphabetic gate.
            format!("y:1=2 alice:bb {s}"),
            format!("yyy:123.456 alice:bb {s}"),
            format!("yyy:123a alice:bb {s}"),
            format!("yyy:a123 alice:bb {s}"),
            format!("yyy:12a3 alice:bb {s}"),
            format!("colleague: x: 127.0.0.1:8080 alice:bb {s}"),
            format!("colleague: x: 1.2.3:8080 alice:bb {s}"),
            format!("colleague: x: [::1]:8080 alice:bb {s}"),
            format!("colleague: x: ::1 alice:bb {s}"),
            format!("colleague = 127.0.0.1:8080 alice:bb {s}"),
            // Equals-joined outer label, digit script
            // and digit-tail length: follower judgement
            // must not depend on outer spelling, digit
            // script or tail length.
            format!("colleague=127.0.0.1:8080 alice:bb {s}"),
            format!("colleague=1.2.3:8080 alice:bb {s}"),
            format!("colleague=fe80::1:8080 alice:bb {s}"),
            format!("colleague=y:1=2 alice:bb {s}"),
            format!("colleague=host:8080 alice:bb {s}"),
            format!("colleague%3d127.0.0.1:8080 alice:bb {s}"),
            format!("yyy:\u{661}\u{662}\u{663}a alice:bb {s}"),
            format!("yyy:\u{661}\u{662}\u{663}a hunterx {s}"),
            format!("yyy:\u{ff11}\u{ff12}\u{ff13}a alice:bb {s}"),
            format!("y:12=34 alice:bb {s}"),
            format!("y=1=2 alice:bb {s}"),
            format!("y=12:34 alice:bb {s}"),
            format!("y:1:2 alice:bb {s}"),
            // Outer spelling, digit-tail script and
            // mixed digit groups: follower judgement
            // follows the inner judgement / separator
            // category, not the outer spelling.
            format!("colleague=hunterx alice:bb {s}"),
            format!("colleague==y:z alice:bb {s}"),
            format!("colleague===y:z alice:bb {s}"),
            format!("colleague:127.0.0.1:8080 alice:bb {s}"),
            format!("colleague:1.2.3:8080 alice:bb {s}"),
            format!("colleague%3a127.0.0.1:8080 alice:bb {s}"),
            format!("colleague&#58;127.0.0.1:8080 alice:bb {s}"),
            format!("yyy:\u{967}\u{968}\u{969} alice:bb {s}"),
            format!("yyy:\u{9e7}\u{9e8}\u{9e9} alice:bb {s}"),
            format!("y:1~2 alice:bb {s}"),
            format!("y:1/2 alice:bb {s}"),
            format!("y:1@2 alice:bb {s}"),
            format!("y:1-2 alice:bb {s}"),
            format!("y:1+2 alice:bb {s}"),
            // Short-head digit-script inner and
            // identity-ordinary intermediate:
            // follower judgement at every head
            // length, tail length and digit script,
            // and through an ordinary intermediate
            // behind a judged value.
            format!("y:123a alice:bb {s}"),
            format!("yy:123a alice:bb {s}"),
            format!("abc:123a alice:bb {s}"),
            format!("y:\u{967}\u{968}\u{969}a hunterx {s}"),
            format!("yy:\u{967}\u{968}\u{969}a alice:bb {s}"),
            format!("y:\u{967}\u{968}a hunterx {s}"),
            format!("y:\u{967}a alice:bb {s}"),
            format!("y:\u{9e7}\u{9e8}\u{9e9}a alice:bb {s}"),
            format!("colleague=hunterx alice:smith alice:bb {s}"),
            format!("colleague: hunterx alice:smith alice:bb {s}"),
            format!("x=hunterx theme=dark alice:bb {s}"),
            format!("x=hunterx user@example.com alice:bb {s}"),
            format!("colleague=hunterx alice:smith bob:jones alice:bb {s}"),
            format!("y:123a alice:smith alice:bb {s}"),
            // Digit head, bracket-IP intermediate and
            // e-mail intermediate: follower / chain
            // judgement across head class,
            // intermediate shape and outer spelling.
            format!("1:1=2 alice:bb {s}"),
            format!("12:1=2 alice:bb {s}"),
            format!("123:1=2 alice:bb {s}"),
            format!("1:123.456 alice:bb {s}"),
            format!("1:=1 alice:bb {s}"),
            format!("12:=1 hunterx {s}"),
            format!("1:123a alice:bb {s}"),
            format!("12:123a alice:bb {s}"),
            format!("123:456a alice:bb {s}"),
            format!("1:\u{967}\u{968}\u{969}a alice:bb {s}"),
            format!("1:1~2 alice:bb {s}"),
            format!("12=34:56 alice:bb {s}"),
            format!("colleague: hunterx [::1]:8080 alice:bb {s}"),
            format!("colleague: hunterx [::1]:8080 hunterx {s}"),
            format!("colleague hunterx [::1]:8080 alice:bb {s}"),
            format!("colleague: hunterx [1:2:3]:8080 alice:bb {s}"),
            format!("y:123a user@example.com alice:bb {s}"),
            format!("y:123a a@b.co alice:bb {s}"),
            format!("y:\u{967}\u{968}\u{969}a user@example.com alice:bb {s}"),
            format!("y:z~w user@example.com alice:bb {s}"),
            format!("1:123a user@example.com alice:bb {s}"),
            // Letter-first alphanumeric value class:
            // judged chain through identity, e-mail,
            // bracket and host intermediates, at every
            // head and tail spelling.
            format!("y:a123 alice:smith alice:bb {s}"),
            format!("y:a1 alice:smith alice:bb {s}"),
            format!("y:ab12 alice:smith alice:bb {s}"),
            format!("yy:a123 alice:smith alice:bb {s}"),
            format!("1:a123 alice:smith alice:bb {s}"),
            format!("colleague:a123 alice:smith alice:bb {s}"),
            format!("y:a\u{967}\u{968}\u{969} alice:smith alice:bb {s}"),
            format!("y:a123 user@example.com alice:bb {s}"),
            format!("y:a123 a@b.co alice:bb {s}"),
            format!("y:a123 [::1]:8080 alice:bb {s}"),
            format!("y:a123 example.com:8080 alice:bb {s}"),
            format!("y:a123 alice:smith alice:smith alice:bb {s}"),
            // Dotted segmented tail, non-ASCII
            // tail/head behind an equals / separator
            // intermediate, outer label forms and
            // head length: same judged chain.
            format!("y:a.1 alice:smith alice:bb {s}"),
            format!("y:a.1 user@example.com alice:bb {s}"),
            format!("y:a.1 [::1]:8080 alice:bb {s}"),
            format!("y:a123.456 alice:smith alice:bb {s}"),
            format!("y:a\u{967}\u{968}\u{969} y=z alice:bb {s}"),
            format!("y:a\u{b2} y=z alice:bb {s}"),
            format!("\u{fe}y:a123 y=z alice:bb {s}"),
            format!("y:a123\u{fe} y=z alice:bb {s}"),
            format!("y:a\u{967}\u{968}\u{969} ~ alice:bb {s}"),
            format!("colleague: y:a123 [::1]:8080 alice:bb {s}"),
            format!("colleague: y:a123 user@example.com alice:bb {s}"),
            format!("colleague: x=y:a123 alice:smith alice:bb {s}"),
            format!("x=y:a123 alice:smith alice:bb {s}"),
            format!("{}:a123 alice:smith alice:bb {s}", "y".repeat(300)),
            // Outer label + equals / separator
            // intermediate: judged chain in either
            // tail order or script, nested heads
            // included.
            format!("colleague: y:a123 y=z alice:bb {s}"),
            format!("colleague: y:a123 ~ alice:bb {s}"),
            format!("colleague: y:a\u{b2} y=z alice:bb {s}"),
            format!("colleague: y:a\u{967}\u{968}\u{969} y=z alice:bb {s}"),
            format!("x: y:a\u{b2} ~ alice:bb {s}"),
            format!("note: y:a\u{b2} = alice:bb {s}"),
            format!("colleague: x/y:123a y=z alice:bb {s}"),
            format!("colleague: x~y:123a y=z alice:bb {s}"),
            format!("colleague: x=y:123a y=z alice:bb {s}"),
            format!("colleague: y:123a y=z alice:bb {s}"),
            format!("colleague: hunterx y=z alice:bb {s}"),
            format!("colleague: y:a123 y=z y=w alice:bb {s}"),
            format!("colleague: {}:a123 y=z alice:bb {s}", "y".repeat(300)),
            // Numeric / mixed / exponent equals
            // intermediate, and the colon status
            // spelling: same judged chain.
            format!("colleague: y:a123 1=2 alice:bb {s}"),
            format!("colleague: y:a123 y=1 alice:bb {s}"),
            format!("colleague: y:a123 a1=2 alice:bb {s}"),
            format!("colleague: y:a123 1a=2 alice:bb {s}"),
            format!("colleague: y:a123 00=00 alice:bb {s}"),
            format!("colleague: y:a123 1e2=3 alice:bb {s}"),
            format!("colleague: y:a123 y=1e2 alice:bb {s}"),
            format!("colleague: hunterx 1=2 alice:bb {s}"),
            format!("colleague: y:123a y=1 alice:bb {s}"),
            format!("colleague: y:a123 111=222 alice:bb {s}"),
            format!("colleague: y:a123 y=a1b2 alice:bb {s}"),
            format!("colleague: y:a123 y=1e10 alice:bb {s}"),
            format!("colleague: y:a123 y:1 alice:bb {s}"),
            format!("colleague: y:a123 sealed:1 alice:bb {s}"),
            // Non-ASCII mixed segment at any run
            // length / count, and the
            // nested-assignment judged head: same
            // judged chain in every sink.
            format!("colleague: y:a123 \u{fe}123456=2 alice:bb {s}"),
            format!("colleague: y:a123 1111\u{fe}=2 alice:bb {s}"),
            format!("colleague: y:a123 1234\u{fe}\u{fe}\u{fe}\u{fe}=2 alice:bb {s}"),
            format!("colleague: hunterx y=\u{fe}1\u{fe}1\u{fe}1 alice:bb {s}"),
            format!("colleague: y:123a y=\u{fe}1\u{fe}1\u{fe}1 alice:bb {s}"),
            format!("colleague: y:a123 a123456=2 alice:bb {s}"),
            format!("colleague: hunterx y=a1a1a1 alice:bb {s}"),
            format!("colleague: y:1=2 y=1e2 alice:bb {s}"),
            format!("colleague: y:1=2 user@example.com alice:bb {s}"),
            format!("colleague: x=y:1=2 y=1e2 alice:bb {s}"),
            format!("colleague: y:12=34 y=1e2 alice:bb {s}"),
            format!("colleague: x=1=2 y=1e2 alice:bb {s}"),
            format!("colleague: y:a=b y=1e2 alice:bb {s}"),
            format!("colleague: y:\u{967}=\u{968} y=1e2 alice:bb {s}"),
            format!("colleague: example.com:8080 y=1e2 alice:bb {s}"),
            // Digit / bracket joined host behind an
            // outer label, and nested assignment
            // with a mixed final segment: same
            // judged chain in every sink.
            format!("colleague: 127.0.0.1:8080 y=1e2 alice:bb {s}"),
            format!("colleague: 127.0.0.1:8080 user@example.com alice:bb {s}"),
            format!("colleague: 1.2.3:8080 a@b.co alice:bb {s}"),
            format!("colleague: [::1]:8080 y=1e2 alice:bb {s}"),
            format!("colleague: [::1]:8080 ~ alice:bb {s}"),
            format!("colleague: 127.0.0.1=8080 y=1e2 alice:bb {s}"),
            format!("colleague: theme=dark=1a y=1e2 alice:bb {s}"),
            format!("colleague: theme=dark=a1 y=1e2 alice:bb {s}"),
            format!("colleague: a=b=2c y=1e2 alice:bb {s}"),
            format!("colleague: a=b=c2 user@example.com alice:bb {s}"),
            format!("colleague: x=theme=v2 y=1e2 alice:bb {s}"),
            format!("colleague: theme=dark=123456a y=1e2 alice:bb {s}"),
            // Spaced outer label / trailing
            // separator on the judged head: same
            // judged chain in every sink.
            format!("colleague = theme=dark=1a y=1e2 alice:bb {s}"),
            format!("colleague : theme=dark=1a y=1e2 alice:bb {s}"),
            format!("x = a=b=2c y=1e2 alice:bb {s}"),
            format!("colleague = theme=dark=1 y=1e2 alice:bb {s}"),
            format!("colleague = y:a123 y=1e2 alice:bb {s}"),
            format!("colleague = y:1=2 y=1e2 alice:bb {s}"),
            format!("colleague ~ theme=dark=1a y=1e2 alice:bb {s}"),
            format!("colleague = theme=dark=1a user@example.com alice:bb {s}"),
            format!("theme=dark=1a_ y=1e2 alice:bb {s}"),
            format!("theme=dark=1a- y=1e2 alice:bb {s}"),
            format!("theme=dark=1a~ y=1e2 alice:bb {s}"),
            format!("theme=dark=1a/ y=1e2 alice:bb {s}"),
            format!("y:a123_ y=1e2 alice:bb {s}"),
            format!("y:a123/ y=1e2 alice:bb {s}"),
            format!("y:a123%2f y=1e2 alice:bb {s}"),
            format!("theme=dark=1a. y=1e2 alice:bb {s}"),
            // Leading separator on a nested head,
            // colon lead plus trailing separator,
            // and a modifier-colon alphanumeric
            // head: same judged chain in every sink.
            format!("=theme=dark=1a y=1e2 alice:bb {s}"),
            format!("==theme=dark=1a y=1e2 alice:bb {s}"),
            format!("=a=b=2c y=1e2 alice:bb {s}"),
            format!("%3dtheme=dark=1a y=1e2 alice:bb {s}"),
            format!("=theme=dark=1a user@example.com alice:bb {s}"),
            format!("colleague = :theme=dark=1a y=1e2 alice:bb {s}"),
            format!("colleague = =theme=dark=1a y=1e2 alice:bb {s}"),
            format!(":theme=dark=1a_ y=1e2 alice:bb {s}"),
            format!(":theme=dark=1a/ y=1e2 alice:bb {s}"),
            format!(":theme=dark=1a. y=1e2 alice:bb {s}"),
            format!("y\u{2f8}a123 y=1e2 alice:bb {s}"),
            format!("y\u{2f8}123a y=1e2 alice:bb {s}"),
            format!("abc\u{2f8}ab12 y=1e2 alice:bb {s}"),
            format!("colleague = y\u{2f8}a123 y=1e2 alice:bb {s}"),
            format!("y\u{2236}a123 y=1e2 alice:bb {s}"),
            format!("y%cb%b8a123 y=1e2 alice:bb {s}"),
            // Colon-like separator material by
            // category (triangular colon,
            // presentation forms, script
            // punctuation, astral spellings) and
            // the nested spelling: same judged
            // chain in every sink.
            format!("y\u{2d0}a123 y=1e2 alice:bb {s}"),
            format!("y\u{2d0}123a y=1e2 alice:bb {s}"),
            format!("colleague = y\u{2d0}a123 y=1e2 alice:bb {s}"),
            format!("theme\u{2d0}dark\u{2d0}1a y=1e2 alice:bb {s}"),
            format!("y\u{205a}a123 y=1e2 alice:bb {s}"),
            format!("y\u{fe13}a123 y=1e2 alice:bb {s}"),
            format!("y\u{fe30}a123 y=1e2 alice:bb {s}"),
            format!("y\u{a4fd}a123 y=1e2 alice:bb {s}"),
            format!("y\u{16ec}a123 y=1e2 alice:bb {s}"),
            format!("y\u{2982}a123 y=1e2 alice:bb {s}"),
            format!("y\u{1804}a123 y=1e2 alice:bb {s}"),
            format!("y\u{10a50}a123 y=1e2 alice:bb {s}"),
            format!("y\u{16af5}a123 y=1e2 alice:bb {s}"),
            format!("y\u{11c3f}a123 y=1e2 alice:bb {s}"),
            format!("y\u{589}a123 y=1e2 alice:bb {s}"),
            format!("y\u{b7}a123 y=1e2 alice:bb {s}"),
            format!("y%cb%90a123 y=1e2 alice:bb {s}"),
            // Colon-like material inside the math
            // blocks (proportion, colon equals,
            // vertical ellipsis, double colon
            // equal, neighbours and generic math
            // separator material) and the nested
            // spelling: same judged chain in
            // every sink.
            format!("y\u{2237}a123 y=1e2 alice:bb {s}"),
            format!("y\u{2254}a123 y=1e2 alice:bb {s}"),
            format!("y\u{22ee}a123 y=1e2 alice:bb {s}"),
            format!("y\u{2a74}a123 y=1e2 alice:bb {s}"),
            format!("y\u{2255}a123 y=1e2 alice:bb {s}"),
            format!("y\u{223a}a123 y=1e2 alice:bb {s}"),
            format!("y\u{2af6}a123 y=1e2 alice:bb {s}"),
            format!("y\u{2212}a123 y=1e2 alice:bb {s}"),
            format!("y\u{2248}a123 y=1e2 alice:bb {s}"),
            format!("colleague = y\u{2237}a123 y=1e2 alice:bb {s}"),
            format!("theme\u{2237}dark\u{2237}1a y=1e2 alice:bb {s}"),
            format!("y%e2%88%b7a123 y=1e2 alice:bb {s}"),
            // Fullwidth percent folds to the ASCII
            // percent class and must not lose its
            // judged-chain judgement: nested,
            // spaced-outer and encoded spellings
            // judge like ASCII `y%a123`.
            format!("y\u{ff05}a123 y=1e2 alice:bb {s}"),
            format!("y\u{ff05}123a y=1e2 alice:bb {s}"),
            format!("theme\u{ff05}dark\u{ff05}1a y=1e2 alice:bb {s}"),
            format!("colleague = y\u{ff05}a123 y=1e2 alice:bb {s}"),
            format!("y%ef%bc%85a123 y=1e2 alice:bb {s}"),
            format!("y\u{fe6a}a123 y=1e2 alice:bb {s}"),
        ] {
            assert!(has_secret_assignment(&case), "gate parity {case:?}");
            assert!(!sanitize_excerpt(&case, 300).contains(&s));
        }
        for innocent in [
            "user@example.com",
            "/home/user/app",
            "/private/tmp/A.app",
            "code=200",
            "city=paris",
            "owner=alice",
            "user=alice",
            "host=localhost",
            "path=/tmp/foo",
            "title=hello",
            "file=report",
            "role=admin",
            "branch=develop",
            "format=json",
            "level=high",
            "color=blue",
            "job=teacher",
            "region=europe",
            "label=important",
            "username=alice",
            "hostname=localhost",
            "user = alice",
            "username = alice",
            "well-known",
            "theme/dark",
            "colleague: x: ~y~z paris",
            "colleague: x: ~y~z alice:smith",
            "TERM=xterm-256color",
            "PWD=/home/alice/project",
            "OLDPWD=/home/alice",
            "XDG_SESSION_TYPE=tty",
            "DESKTOP_SESSION=gnome",
            "font-size=14px",
            "margin=10px",
            "zone=us-central1-a",
            "discount=50%off",
            "name=alice%a1b2",
            "coverage=99%25",
            "name=alice_1_b_2",
            "limit=100m",
            "request=250m",
            "- name: alice",
            "key: value",
            "sign-up form",
            "log-in page",
            "third-party tool",
            "user-friendly design",
            "team-spirited player",
            "hello world",
            "colleague page",
            "city: paris",
            "colleague: paris",
            "sealed a_b colleague paris",
            "city=paris trail file",
            "city = paris trail file",
            "sealed a;b paris",
            "name\u{589} alice",
            "key\u{205a} value",
            "y\u{2d0}abc",
            "12\u{2d0}30",
            "theme\u{2d0}dark\u{2d0}blue",
            "name\u{2d0}alice-smith",
            "y\u{2237}abc",
            "12\u{2237}30",
            "theme\u{2237}dark\u{2237}blue",
            "name\u{2237}alice-smith",
            "key\u{2237} value",
            "y\u{ff05}abc",
            "12\u{ff05}30",
            "theme\u{ff05}dark\u{ff05}blue",
            "name\u{ff05}alice-smith",
            "key\u{ff05} value",
            "y~a123",
            "y-a123",
            "name\u{2f8}alice",
            "name\u{2f8}alice-smith",
            "city\u{2f8}new-york",
            "name\u{2d4d}alice-smith",
            "colleague\u{ff0b}hunterx",
            "name\u{ff0b}alice",
            "name:alice-smith",
            "name: alice-smith",
            "city:new-york",
            "colleague:alice-smith",
            "colleague alice-smith",
            "password-reset",
            "example.com/password-reset",
            "name:\u{430}\u{43b}\u{438}\u{441}\u{430}-\u{441}\u{43c}\u{438}\u{440}\u{43d}\u{43e}\u{432}\u{430}",
            "name: alice-passwords",
            "name: alicePassword",
            "colleague: authentication",
            "colleague: secretary",
            "name: alice\u{ff1a}smith",
            "name\u{2f8}alice\u{2200}smith",
            "name: alice\u{2200}smith",
            "name: \u{10d0}\u{10d1}\u{10d2}-\u{10d0}\u{10d1}\u{10d2}\u{10d3}",
            "name: \u{1200}\u{1208}-\u{1280}\u{1218}",
            "hunter\u{2200}hunter",
            "alice\u{2200}smith",
            "alice-smith-1",
            "us-east-1",
            "paris-2",
            "colleague=hunter-abc123",
            "colleague\u{2f8}hunter-abc123",
            "colleague=hunter\u{2200}abc123",
            "colleague\u{2f8}hunter\u{2200}ab12",
            "colleague\u{2f8}hunter\u{2200}sha256",
            "colleague=hunter\u{2200}2fa",
            "name\u{2f8}alice\u{2200}abc123",
            "colleague=a1b2",
            "discount=50%off",
            "name=alice%a1b2",
            "name=alice_1_b_2",
            "zone=us_1_east_2",
            "name=alice%a1",
            "name=alice%41",
            "discount=50%a1",
            "name=\u{1f18e}-smith",
            "name=alice\u{2200}a\u{301}1\u{301}b",
            "name=\u{2100}-smith",
            "name=\u{2776}-smith",
            "name=alice\u{2200}a\u{2b0}1\u{2b0}b",
            "name=\u{2b0}-smith",
            "name=alice\u{2200}a\u{2b0}\u{2b0}1\u{2b0}\u{2b0}b",
            "name=\u{aa}-smith",
            "name=\u{bc}-smith",
            "name=\u{2100}:smith",
            "name=\u{aa}:smith",
            "name=\u{b5}:smith",
            "name=\u{b5}-smith",
            "name=\u{3b2}:smith",
            "name=\u{952e}:smith",
            "name=\u{de}-smith",
            "name=\u{de}:smith",
            "name=\u{2100}:=smith",
            "sealed:unknown",
            "example.com:8080",
            "city:\u{43f}\u{430}\u{440}\u{438}\u{436}",
            "colleague=\u{aa}smith",
            "colleague=\u{aa}ab1",
            "colleague=\u{20ac}100",
            "alice:bb",
            "\u{de}\u{fe}:x",
            "key:value",
            "colleague: alice:smith",
            "colleague: alice:dark",
            "colleague: lang:en",
            "colleague: 12:30",
            "colleague: =:smith",
            "name: \u{b5}:smith",
            "colleague=caf%C3%A9",
            "colleague=hello%20world",
            "colleague=%3d%3asmith",
            "colleague alice@example.com",
            "colleague+alice:bb",
            "city: paris alice:bb",
            "colleague: alice@host:smith",
            "colleague: alice@example.com:8080",
            "colleague: =:smith#",
            "colleague: alice:smith#",
            "name=\u{b5}:smith#",
            "colleague: x :y: alice:smith",
            "colleague: x: paris",
            "colleague: alice:smith\u{e9}",
            "name=\u{b5}:smith\u{e9}",
            "colleague: x: :y paris",
            "colleague: x: :y alice:smith",
            "colleague: x: ~y paris",
            "colleague: x: ~y alice:smith",
            "colleague: x: =y paris",
            "colleague=x: :y paris",
            "colleague=x ::y alice:smith",
            "y:z alice:bb",
            "alice:bb alice:bb",
            "colleague: x: alice:smith alice:bb",
            "discount=50%off alice:bb",
            "y:z~w paris",
            "colleague: x: yyy:123 paris",
            "example.com:8080 alice:bb",
            "colleague=x: paris",
            "127.0.0.1:8080 alice:bb",
            "colleague: x: 127.0.0.1:8080 paris",
            "yyy=123a alice:bb",
            "version=1~2 alice:bb",
            "colleague=127.0.0.1:8080 paris",
            "colleague=paris alice:bb",
            "city=paris:france alice:bb",
            "theme=dark=blue alice:bb",
            "yyy:\u{661}\u{662}\u{663} alice:bb",
            "yyy=\u{661}\u{662}\u{663}a alice:bb",
            "colleague=alice:smith alice:bb",
            "colleague==paris alice:bb",
            "colleague:127.0.0.1:8080 paris",
            "yyy:123 alice:bb",
            "y=1~2 alice:bb",
            "range=1~10 alice:bb",
            "y:123a paris",
            "y:a1 alice:bb",
            "alice:smith alice:bb",
            "colleague: alice:smith alice:bb",
            "sealed:unknown alice:smith alice:bb",
            "12:30 paris",
            "12:30 alice:bb",
            "y:a1 alice:bb",
            "y:a123 alice:bb",
            "y:a123 alice:smith paris",
            "y:abc alice:smith alice:bb",
            "y=a123 alice:smith alice:bb",
            "12:30:45 alice:bb",
            "[::1]:8080 alice:bb",
            "colleague: x: user@example.com alice:bb",
            "user@example.com alice:bb",
            "y:a.1 alice:bb",
            "y:a.1 alice:smith paris",
            "colleague: y:a123 [::1]:8080 paris",
            "y:a\u{967}\u{968}\u{969} y=z paris",
            "colleague: y:a123 y=z paris",
            "colleague: y:a123 ~ paris",
            "colleague: y:a123 = paris",
            "colleague: y:a123 1=2 paris",
            "colleague: y:a123 y=1e2 paris",
            "colleague: y:a123 y:1 paris",
            "colleague: y:a123 \u{fe}123456=2 paris",
            "colleague: y:1=2 y=1e2 paris",
            "colleague: y:1=2 user@example.com paris",
            "colleague: theme=dark=blue y=1e2 alice:bb",
            "colleague: y:dark=blue y=1e2 alice:bb",
            "colleague: example.com:8080 y=1e2 paris",
            "colleague: 127.0.0.1:8080 y=1e2 paris",
            "colleague: [::1]:8080 ~ paris",
            "127.0.0.1:8080 y=1e2 alice:bb",
            "colleague: 12:30 y=1e2 alice:bb",
            "colleague: theme=dark=1a y=1e2 paris",
            "colleague: x=theme=v2 y=1e2 paris",
            "colleague = theme=dark=1a y=1e2 paris",
            "colleague = y:a123 y=1e2 paris",
            "theme=dark=1a_ y=1e2 paris",
            "y:a123/ y=1e2 paris",
            "colleague = theme=dark=blue y=1e2 alice:bb",
            "=theme=dark=blue y=1e2 alice:bb",
            "=theme=dark=1a y=1e2 paris",
            "y\u{2f8}a123 y=1e2 paris",
            "y\u{2f8}abc y=1e2 alice:bb",
            "12\u{2f8}30 y=1e2 alice:bb",
        ] {
            assert!(
                !has_secret_assignment(innocent),
                "gate innocent {innocent:?}"
            );
            assert_eq!(sanitize_excerpt(innocent, 300), innocent);
        }
        // Localized/multibyte netsh output never panics the
        // parsers or the excerpt sink (#1804 netsh crash).
        let hostile = "État du profil\nState ON\nRègle: éééé password=hunter2\n%€=x\nOk.\n";
        let _ = parse_netsh_profiles(hostile);
        let _ = parse_netsh_rules(hostile);
        let snap = snapshot_from_netsh(hostile, Some(hostile));
        assert!(!format!("{:?}", snap.status).contains("hunter2"));
        assert!(!sanitize_excerpt(hostile, 64).contains("hunter2"));
    }

    #[test]
    fn netsh_detail_distinguishes_per_profile_policy() {
        let profiles = |domain: &str, public: &str| {
            format!(
                "Domain Profile Settings:\nState ON\nFirewall Policy {domain}\nPrivate Profile Settings:\nState ON\nFirewall Policy BlockInbound,AllowOutbound\nPublic Profile Settings:\nState ON\nFirewall Policy {public}\nOk.\n"
            )
        };
        let a = snapshot_from_netsh(
            &profiles("AllowInbound,AllowOutbound", "BlockInbound,AllowOutbound"),
            None,
        );
        let b = snapshot_from_netsh(
            &profiles("BlockInbound,AllowOutbound", "AllowInbound,AllowOutbound"),
            None,
        );
        assert!(
            a.status.detail.contains("Domain ON in=allow"),
            "{}",
            a.status.detail
        );
        assert!(
            b.status.detail.contains("Public ON in=allow"),
            "{}",
            b.status.detail
        );
        assert_ne!(a.status.detail, b.status.detail);
        assert_ne!(
            crate::snapshot_fingerprint(&a),
            crate::snapshot_fingerprint(&b)
        );
        let lock_a = snapshot_from_netsh(
            &profiles(
                "BlockInboundAlways,AllowOutbound",
                "BlockInbound,AllowOutbound",
            ),
            None,
        );
        let lock_b = snapshot_from_netsh(
            &profiles(
                "BlockInbound,AllowOutbound",
                "BlockInboundAlways,AllowOutbound",
            ),
            None,
        );
        assert!(
            lock_a.status.detail.contains("lockdown"),
            "{}",
            lock_a.status.detail
        );
        assert_ne!(lock_a.status.detail, lock_b.status.detail);
        assert_ne!(
            crate::snapshot_fingerprint(&lock_a),
            crate::snapshot_fingerprint(&lock_b)
        );
    }

    #[test]
    fn sanitize_excerpt_bounded_on_hostile_flood() {
        let flood = "\u{1b}".repeat(100_000);
        let out = sanitize_excerpt(&flood, 300);
        assert!(out.chars().count() <= 303, "{}", out.chars().count());
        assert!(out.ends_with("..."), "{out}");
        assert_eq!(sanitize_excerpt("plain text", 300), "plain text");
    }
}
