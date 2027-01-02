//! Settings complete-OS depth: Group Policy Editor — local
//! policy model.
//!
//! The classic `gpedit.msc` edits administrative-template
//! policies in two scopes: Computer Configuration and User
//! Configuration, each policy Not Configured / Enabled /
//! Disabled (some carrying a value). Computer scope wins over
//! user scope for the same policy. This module is the pure
//! model an editor page drives: a small honest catalog of
//! policies Crabby actually honours, per-scope state, effective
//! resolution with the winning scope named, and bounded text
//! serialization. It performs no I/O: applying policy is the
//! settings backend's job, and policies Crabby does not honour
//! are not listed as if they worked.

pub const MAX_TEXT_BYTES: usize = 64 * 1024;
pub const MAX_VALUE_LEN: usize = 512;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyScope {
    Computer,
    User,
}

impl PolicyScope {
    pub fn slug(self) -> &'static str {
        match self {
            PolicyScope::Computer => "computer",
            PolicyScope::User => "user",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            PolicyScope::Computer => "Computer Configuration",
            PolicyScope::User => "User Configuration",
        }
    }
    pub fn from_slug(s: &str) -> Option<PolicyScope> {
        match s {
            "computer" => Some(PolicyScope::Computer),
            "user" => Some(PolicyScope::User),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyKind {
    /// Enabled / Disabled only.
    Toggle,
    /// Enabled carries one of a fixed choice list.
    Choice(&'static [&'static str]),
    /// Enabled carries a bounded integer in range.
    Number { min: i64, max: i64 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PolicyDef {
    pub id: &'static str,
    pub title: &'static str,
    pub category: &'static str,
    pub kind: PolicyKind,
    /// What Enabled does, in user-visible words.
    pub enabled_effect: &'static str,
}

/// Policies Crabby honours today. Deliberately small and real:
/// every entry maps to a settings backend behaviour, unlike a
/// copied Windows template list that would mostly be inert.
pub const POLICY_CATALOG: &[PolicyDef] = &[
    PolicyDef {
        id: "agent.access",
        title: "Allow agent access to settings",
        category: "Agent",
        kind: PolicyKind::Toggle,
        enabled_effect: "The agent-native API may read and (with confirmation) change settings",
    },
    PolicyDef {
        id: "agent.confirm-sensitive",
        title: "Require confirmation for sensitive agent actions",
        category: "Agent",
        kind: PolicyKind::Toggle,
        enabled_effect: "Sensitive typed actions always need host confirmation",
    },
    PolicyDef {
        id: "privacy.telemetry",
        title: "Allow diagnostic data collection",
        category: "Privacy",
        kind: PolicyKind::Toggle,
        enabled_effect: "Diagnostics may be collected (Crabby ships none by default)",
    },
    PolicyDef {
        id: "privacy.location",
        title: "Allow location access",
        category: "Privacy",
        kind: PolicyKind::Choice(&["off", "apps-only", "system-wide"]),
        enabled_effect: "Location is shared at the chosen level",
    },
    PolicyDef {
        id: "update.channel",
        title: "Update channel",
        category: "Update",
        kind: PolicyKind::Choice(&["stable", "preview"]),
        enabled_effect: "Updates come from the chosen channel",
    },
    PolicyDef {
        id: "update.active-hours",
        title: "Active hours length (restart protection)",
        category: "Update",
        kind: PolicyKind::Number { min: 1, max: 18 },
        enabled_effect: "Restarts are deferred during this many active hours",
    },
    PolicyDef {
        id: "security.lock-timeout",
        title: "Lock screen after inactivity (minutes)",
        category: "Security",
        kind: PolicyKind::Number { min: 1, max: 240 },
        enabled_effect: "The session locks after this many idle minutes",
    },
    PolicyDef {
        id: "security.require-signin-wake",
        title: "Require sign-in on wake",
        category: "Security",
        kind: PolicyKind::Toggle,
        enabled_effect: "Waking from sleep requires authentication",
    },
    PolicyDef {
        id: "apps.install-unknown",
        title: "Allow installing apps from unknown sources",
        category: "Apps",
        kind: PolicyKind::Toggle,
        enabled_effect: "Sideloaded packages may be installed after a warning",
    },
    PolicyDef {
        id: "network.metered-default",
        title: "Treat new networks as metered",
        category: "Network",
        kind: PolicyKind::Toggle,
        enabled_effect: "Background data is limited on newly joined networks",
    },
];

pub fn policy_def(id: &str) -> Option<&'static PolicyDef> {
    POLICY_CATALOG.iter().find(|d| d.id == id)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PolicyState {
    NotConfigured,
    Enabled(Option<String>),
    Disabled,
}

impl PolicyState {
    pub fn label(&self) -> String {
        match self {
            PolicyState::NotConfigured => "Not Configured".into(),
            PolicyState::Enabled(None) => "Enabled".into(),
            PolicyState::Enabled(Some(v)) => format!("Enabled ({v})"),
            PolicyState::Disabled => "Disabled".into(),
        }
    }
    pub fn is_configured(&self) -> bool {
        !matches!(self, PolicyState::NotConfigured)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PolicyError {
    UnknownPolicy(String),
    ValueRequired(String),
    ValueNotAllowed { id: String, value: String },
    ValueOutOfRange { id: String, value: i64 },
    TextTooLong(usize),
}

impl std::fmt::Display for PolicyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PolicyError::UnknownPolicy(id) => write!(
                f,
                "unknown policy: {id:?}",
                id = crate::core::bounded_echo(&id)
            ),
            PolicyError::ValueRequired(id) => write!(
                f,
                "policy {id:?} needs a value when enabled",
                id = crate::core::bounded_echo(&id)
            ),
            PolicyError::ValueNotAllowed { id, value } => {
                write!(
                    f,
                    "value {value:?} is not allowed for policy {id:?}",
                    value = crate::core::bounded_echo(&value),
                    id = crate::core::bounded_echo(&id)
                )
            }
            PolicyError::ValueOutOfRange { id, value } => {
                write!(
                    f,
                    "value {value} is out of range for policy {id:?}",
                    id = crate::core::bounded_echo(&id)
                )
            }
            PolicyError::TextTooLong(n) => write!(f, "text is {n} bytes (max {MAX_TEXT_BYTES})"),
        }
    }
}
impl std::error::Error for PolicyError {}

fn validate(def: &PolicyDef, state: &PolicyState) -> Result<(), PolicyError> {
    if let PolicyState::Enabled(value) = state {
        match def.kind {
            PolicyKind::Toggle => {
                if let Some(v) = value {
                    return Err(PolicyError::ValueNotAllowed {
                        id: def.id.into(),
                        value: v.clone(),
                    });
                }
            }
            PolicyKind::Choice(choices) => match value {
                None => return Err(PolicyError::ValueRequired(def.id.into())),
                Some(v) if !choices.contains(&v.as_str()) => {
                    return Err(PolicyError::ValueNotAllowed {
                        id: def.id.into(),
                        value: v.clone(),
                    });
                }
                _ => {}
            },
            PolicyKind::Number { min, max } => match value {
                None => return Err(PolicyError::ValueRequired(def.id.into())),
                Some(v) => {
                    let n: i64 = v.parse().map_err(|_| PolicyError::ValueNotAllowed {
                        id: def.id.into(),
                        value: v.clone(),
                    })?;
                    if n < min || n > max {
                        return Err(PolicyError::ValueOutOfRange {
                            id: def.id.into(),
                            value: n,
                        });
                    }
                }
            },
        }
        if let Some(v) = value {
            if v.len() > MAX_VALUE_LEN || v.chars().any(|c| c.is_control()) {
                return Err(PolicyError::ValueNotAllowed {
                    id: def.id.into(),
                    value: v.clone(),
                });
            }
        }
    }
    Ok(())
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PolicySet {
    /// (scope, policy id, state) in insertion order; only
    /// configured policies are stored.
    pub entries: Vec<(PolicyScope, String, PolicyState)>,
}

impl PolicySet {
    pub fn get(&self, scope: PolicyScope, id: &str) -> PolicyState {
        // `entries` is pub, so a forged entry can carry a
        // state `set` would have refused (a Toggle with a
        // value, a value with control characters, an unknown
        // id). Only entries that pass the same validation as
        // `set` count; anything else reads Not Configured
        // rather than becoming the effective policy.
        let Some(def) = policy_def(id) else {
            return PolicyState::NotConfigured;
        };
        self.entries
            .iter()
            .filter(|(s, i, _)| *s == scope && i == id)
            .map(|(_, _, st)| st)
            .find(|st| st.is_configured() && validate(def, st).is_ok())
            .cloned()
            .unwrap_or(PolicyState::NotConfigured)
    }

    pub fn set(
        &mut self,
        scope: PolicyScope,
        id: &str,
        state: PolicyState,
    ) -> Result<(), PolicyError> {
        let def = policy_def(id).ok_or_else(|| PolicyError::UnknownPolicy(id.into()))?;
        validate(def, &state)?;
        self.entries.retain(|(s, i, _)| !(*s == scope && i == id));
        if state.is_configured() {
            self.entries.push((scope, id.to_string(), state));
        }
        Ok(())
    }

    /// Effective state: a configured Computer policy wins over
    /// the User scope, matching Group Policy precedence. The
    /// winning scope is returned so the UI can say why.
    pub fn effective(&self, id: &str) -> (PolicyState, Option<PolicyScope>) {
        let computer = self.get(PolicyScope::Computer, id);
        if computer.is_configured() {
            return (computer, Some(PolicyScope::Computer));
        }
        let user = self.get(PolicyScope::User, id);
        if user.is_configured() {
            return (user, Some(PolicyScope::User));
        }
        (PolicyState::NotConfigured, None)
    }

    /// Policies configured in both scopes with different states —
    /// the user-scope entry is shadowed and worth surfacing.
    pub fn shadowed(&self) -> Vec<String> {
        let mut out = Vec::new();
        for def in POLICY_CATALOG {
            let c = self.get(PolicyScope::Computer, def.id);
            let u = self.get(PolicyScope::User, def.id);
            if c.is_configured() && u.is_configured() && c != u {
                out.push(def.id.to_string());
            }
        }
        out
    }

    pub fn configured_count(&self, scope: PolicyScope) -> usize {
        // Count what `get` would honour, not raw (possibly
        // forged or duplicated) entries.
        POLICY_CATALOG
            .iter()
            .filter(|def| self.get(scope, def.id).is_configured())
            .count()
    }

    pub fn to_text(&self) -> String {
        // Serialize only entries `get` would honour, first
        // valid entry per scope+id. A forged value carrying
        // a newline must not inject a second policy line
        // that flips the reloaded state, and a forged
        // duplicate must not sort ahead of the real entry.
        let mut seen: Vec<(PolicyScope, &str)> = Vec::new();
        let mut lines: Vec<String> = self
            .entries
            .iter()
            .filter(|(scope, id, state)| {
                state.is_configured()
                    && policy_def(id).is_some_and(|def| validate(def, state).is_ok())
                    && !seen.contains(&(*scope, id.as_str()))
                    && {
                        seen.push((*scope, id.as_str()));
                        true
                    }
            })
            .map(|(scope, id, state)| {
                let value = match state {
                    PolicyState::Enabled(Some(v)) => format!("enabled:{v}"),
                    PolicyState::Enabled(None) => "enabled".into(),
                    PolicyState::Disabled => "disabled".into(),
                    PolicyState::NotConfigured => "not-configured".into(),
                };
                format!("policy.{}.{id}={value}", scope.slug())
            })
            .collect();
        lines.sort();
        lines.join("\n")
    }

    pub fn from_text(text: &str) -> Result<(PolicySet, usize), PolicyError> {
        if text.len() > MAX_TEXT_BYTES {
            return Err(PolicyError::TextTooLong(text.len()));
        }
        let mut set = PolicySet::default();
        let mut skipped = 0usize;
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let ok = (|| {
                let (key, value) = line.split_once('=')?;
                let rest = key.strip_prefix("policy.")?;
                let (scope, id) = rest.split_once('.')?;
                let scope = PolicyScope::from_slug(scope)?;
                // Policy ids contain a dot themselves; `id` is
                // everything after the scope segment.
                let state = match value {
                    "disabled" => PolicyState::Disabled,
                    "enabled" => PolicyState::Enabled(None),
                    _ => PolicyState::Enabled(Some(value.strip_prefix("enabled:")?.to_string())),
                };
                // A duplicate scope+id line is corrupt, not
                // last-wins: an appended `=enabled` must not
                // silently flip an earlier `=disabled` past
                // the gate's fail-closed-on-corrupt check.
                // The first line stands; the duplicate counts
                // as skipped.
                if set.get(scope, id).is_configured() {
                    return None;
                }
                set.set(scope, id, state).ok()?;
                Some(())
            })();
            if ok.is_none() {
                skipped += 1;
            }
        }
        Ok((set, skipped))
    }
}

/// Page preferences rendered as the Group Policy rows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicySettings {
    pub set: PolicySet,
    /// Scope the editor opens on.
    pub open_scope: PolicyScope,
}

impl Default for PolicySettings {
    fn default() -> Self {
        PolicySettings {
            set: PolicySet::default(),
            open_scope: PolicyScope::Computer,
        }
    }
}

impl PolicySettings {
    pub fn to_text(&self) -> String {
        let mut lines = vec![format!("policy.open_scope={}", self.open_scope.slug())];
        let set = self.set.to_text();
        if !set.is_empty() {
            lines.push(set);
        }
        lines.join("\n")
    }

    /// Counted parse for the backend boundary: oversize is
    /// an error (never silently an empty, unconfigured set),
    /// a garbage scope is counted, and corrupt policy lines
    /// add to the count so gates can fail closed.
    pub fn from_text_counted(text: &str) -> Result<(PolicySettings, usize), String> {
        if text.len() > MAX_TEXT_BYTES + 4096 {
            return Err(format!(
                "policy settings text is {} bytes (max {})",
                text.len(),
                MAX_TEXT_BYTES + 4096
            ));
        }
        let mut s = PolicySettings::default();
        let mut skipped = 0usize;
        let mut seen_open_scope = false;
        let mut rest = Vec::new();
        for line in text.lines() {
            match line.trim().split_once('=') {
                Some(("policy.open_scope", v)) => match PolicyScope::from_slug(v.trim()) {
                    // Duplicate open_scope is corrupt like any
                    // duplicate policy line: first stands.
                    Some(scope) if !seen_open_scope => {
                        seen_open_scope = true;
                        s.open_scope = scope;
                    }
                    _ => skipped += 1,
                },
                _ => rest.push(line),
            }
        }
        let (set, set_skipped) =
            PolicySet::from_text(&rest.join("\n")).map_err(|e| e.to_string())?;
        s.set = set;
        skipped += set_skipped;
        Ok((s, skipped))
    }

    /// Lossy convenience parse; backend uses counted.
    pub fn from_text(text: &str) -> PolicySettings {
        Self::from_text_counted(text)
            .map(|(s, _)| s)
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computer_scope_wins_and_shadowing_reported() {
        let mut set = PolicySet::default();
        set.set(
            PolicyScope::User,
            "privacy.telemetry",
            PolicyState::Enabled(None),
        )
        .unwrap();
        let (state, scope) = set.effective("privacy.telemetry");
        assert_eq!(state, PolicyState::Enabled(None));
        assert_eq!(scope, Some(PolicyScope::User));
        set.set(
            PolicyScope::Computer,
            "privacy.telemetry",
            PolicyState::Disabled,
        )
        .unwrap();
        let (state, scope) = set.effective("privacy.telemetry");
        assert_eq!(state, PolicyState::Disabled);
        assert_eq!(scope, Some(PolicyScope::Computer));
        assert_eq!(set.shadowed(), vec!["privacy.telemetry".to_string()]);
        // Clearing computer scope un-shadows the user entry.
        set.set(
            PolicyScope::Computer,
            "privacy.telemetry",
            PolicyState::NotConfigured,
        )
        .unwrap();
        assert!(set.shadowed().is_empty());
        assert_eq!(set.configured_count(PolicyScope::Computer), 0);
    }

    #[test]
    fn value_validation_per_kind() {
        let mut set = PolicySet::default();
        assert!(matches!(
            set.set(PolicyScope::User, "nope", PolicyState::Disabled),
            Err(PolicyError::UnknownPolicy(_))
        ));
        assert!(matches!(
            set.set(
                PolicyScope::User,
                "update.channel",
                PolicyState::Enabled(None)
            ),
            Err(PolicyError::ValueRequired(_))
        ));
        assert!(matches!(
            set.set(
                PolicyScope::User,
                "update.channel",
                PolicyState::Enabled(Some("nightly".into()))
            ),
            Err(PolicyError::ValueNotAllowed { .. })
        ));
        assert!(matches!(
            set.set(
                PolicyScope::User,
                "security.lock-timeout",
                PolicyState::Enabled(Some("9999".into()))
            ),
            Err(PolicyError::ValueOutOfRange { .. })
        ));
        assert!(matches!(
            set.set(
                PolicyScope::User,
                "agent.access",
                PolicyState::Enabled(Some("yes".into()))
            ),
            Err(PolicyError::ValueNotAllowed { .. })
        ));
        set.set(
            PolicyScope::User,
            "update.channel",
            PolicyState::Enabled(Some("preview".into())),
        )
        .unwrap();
    }

    #[test]
    fn text_round_trip_and_bounds() {
        let mut s = PolicySettings::default();
        s.set
            .set(
                PolicyScope::Computer,
                "security.lock-timeout",
                PolicyState::Enabled(Some("15".into())),
            )
            .unwrap();
        s.set
            .set(PolicyScope::User, "agent.access", PolicyState::Disabled)
            .unwrap();
        assert_eq!(PolicySettings::from_text(&s.to_text()), s);
        let (set, skipped) = PolicySet::from_text(
            "policy.user.agent.access=disabled\npolicy.user.bogus=disabled\ngarbage",
        )
        .unwrap();
        assert_eq!(set.entries.len(), 1);
        assert_eq!(skipped, 2);
        assert!(PolicySet::from_text(&"x".repeat(MAX_TEXT_BYTES + 1)).is_err());
    }
}

// ------------------------------------------------------------ native rows

impl PolicySettings {
    /// Native Settings rows. The open-scope id matches the
    /// serialized text key; configured policies render as info
    /// rows with computer-over-user precedence stated.
    pub fn rows(&self) -> Vec<crate::settings::Row> {
        use crate::settings::{row_choice, row_info};
        let mut rows = vec![
            row_choice(
                "policy.open_scope",
                "Editor opens on",
                "Which scope the policy editor shows first; stored preference",
                &[("computer", "Computer"), ("user", "User")],
                self.open_scope.slug(),
            ),
            row_info(
                "policy.configured_count",
                "Configured policies",
                "Only policies Crabby actually honours are offered; computer scope wins over user scope",
                format!(
                    "{} configured",
                    self.set.configured_count(PolicyScope::Computer)
                        + self.set.configured_count(PolicyScope::User)
                ),
            ),
        ];
        // Rows come from the catalog via `get`, so a forged
        // entry (unknown id, invalid value) cannot mint a
        // row or smuggle text into a row id.
        for scope in [PolicyScope::Computer, PolicyScope::User] {
            for def in POLICY_CATALOG {
                if self.set.get(scope, def.id).is_configured() {
                    rows.push(row_info(
                        &format!("policy.entry.{}.{}", scope.slug(), def.id),
                        def.id,
                        scope.label(),
                        "Configured".into(),
                    ));
                }
            }
        }
        rows
    }
}

#[cfg(test)]
mod rows_tests {
    use super::*;

    #[test]
    fn rows_keep_text_key() {
        let rows = PolicySettings::default().rows();
        assert!(rows.iter().any(|r| r.id == "policy.open_scope"));
    }
}

#[cfg(test)]
mod integrity_tests {
    use super::*;

    #[test]
    fn counted_parse_corrupt_lines_and_oversize() {
        let (s, skipped) = PolicySettings::from_text_counted(
            "policy.open_scope=banana\npolicy.computer.agent.access=banana\n",
        )
        .unwrap();
        assert_eq!(skipped, 2);
        assert_eq!(s.set.entries.len(), 0);
        assert!(PolicySettings::from_text_counted(&"x".repeat(MAX_TEXT_BYTES + 4097)).is_err());
        // A valid disabled policy parses clean.
        let (s, skipped) =
            PolicySettings::from_text_counted("policy.computer.agent.access=disabled\n").unwrap();
        assert_eq!(skipped, 0);
        assert_eq!(s.set.effective("agent.access").0, PolicyState::Disabled);
    }
}

#[cfg(test)]
mod proof3_tests {
    use super::*;
    #[test]
    fn duplicate_policy_lines_are_corrupt_not_last_wins() {
        let text = "policy.computer.agent.access=disabled\npolicy.computer.agent.access=enabled\n";
        let (set, skipped) = PolicySet::from_text(text).unwrap();
        assert!(
            skipped >= 1,
            "duplicate must count as skipped, got {skipped}"
        );
        assert_eq!(
            set.effective("agent.access").0,
            PolicyState::Disabled,
            "first (denying) line must stand"
        );
        let (settings, skipped) = PolicySettings::from_text_counted(
            "policy.open_scope=user\npolicy.open_scope=computer\n",
        )
        .unwrap();
        assert!(skipped >= 1);
        assert_eq!(settings.open_scope, PolicyScope::User);
    }
}

#[cfg(test)]
mod proof5_tests {
    use super::*;
    #[test]
    fn proof5_forged_entries_cannot_inject_policy_lines() {
        let mut set = PolicySet::default();
        // Direct pub-field forgery: value smuggles a second line
        // that sorts first and would flip the reloaded state.
        set.entries.push((
            PolicyScope::Computer,
            "agent.access".into(),
            PolicyState::Enabled(Some("x\npolicy.computer.agent.access=disabled".into())),
        ));
        let (reloaded, _) = PolicySet::from_text(&set.to_text()).unwrap();
        assert_ne!(
            reloaded.effective("agent.access").0,
            PolicyState::Disabled,
            "injected line flipped effective policy: {:?}",
            set.to_text()
        );
        // The forged entry itself is not a valid effective state.
        assert_ne!(
            set.effective("agent.access").0,
            PolicyState::Enabled(Some("x\npolicy.computer.agent.access=disabled".into()))
        );
    }
}

/// Most forged entries the bounded digest and change counts
/// inspect. The catalog is small, so a valid set needs at
/// most two entries per catalog policy; anything beyond this
/// cap is reported as truncated instead of scanned.
pub const MAX_SCANNED_POLICY_ENTRIES: usize = 64;

/// Counts-only digest of a policy set, computed over a
/// bounded prefix of its entries with the same validation
/// `get` honours (first valid configured entry per scope
/// and policy wins). Policy values are never copied into
/// the digest, so it is safe to log or announce.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PolicyBoundedDigest {
    pub entries: usize,
    pub scanned_entries: usize,
    pub truncated: bool,
    pub computer_configured: usize,
    pub user_configured: usize,
    pub enabled: usize,
    pub disabled: usize,
    /// Catalog policies configured in both scopes with
    /// different states, among scanned entries.
    pub shadowed: usize,
    /// Scanned entries that are unknown, invalid, or not
    /// configured, and so never take effect.
    pub ineffective_entries: usize,
    /// Scanned entries repeating an earlier valid configured
    /// scope-and-policy pair.
    pub duplicate_entries: usize,
}

impl PolicyBoundedDigest {
    /// Fixed-label, counts-only announcement. No policy id
    /// or value from the set can appear in it.
    pub fn announcement(&self) -> String {
        format!(
            "Group policy: {} computer policies and {} user policies \
             configured; {} shadowed.",
            self.computer_configured, self.user_configured, self.shadowed,
        )
    }
}

/// Signed count changes between two policy sets, derived
/// from their bounded scans. Counts only: no ids or values.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PolicyChangeCounts {
    pub computer_configured_delta: i64,
    pub user_configured_delta: i64,
    /// Catalog policies whose effective state differs.
    pub effective_changed: usize,
    /// Catalog policies that gained an effective state.
    pub became_configured: usize,
    /// Catalog policies that lost their effective state.
    pub became_unconfigured: usize,
    /// Catalog policies whose winning scope differs.
    pub winner_scope_changed: usize,
}

impl PolicyChangeCounts {
    pub fn is_unchanged(&self) -> bool {
        *self == PolicyChangeCounts::default()
    }
}

/// First valid configured state per catalog policy, per
/// scope, from the capped entry prefix. Index-aligned with
/// `POLICY_CATALOG`; the outer vector is `[computer, user]`.
fn capped_policy_states(set: &PolicySet) -> [Vec<Option<PolicyState>>; 2] {
    let mut states = [
        vec![None; POLICY_CATALOG.len()],
        vec![None; POLICY_CATALOG.len()],
    ];
    for (scope, id, state) in set.entries.iter().take(MAX_SCANNED_POLICY_ENTRIES) {
        if !state.is_configured() {
            continue;
        }
        let Some(index) = POLICY_CATALOG.iter().position(|def| def.id == id) else {
            continue;
        };
        let Some(def) = POLICY_CATALOG.get(index) else {
            continue;
        };
        if validate(def, state).is_err() {
            continue;
        }
        let slot = match scope {
            PolicyScope::Computer => 0,
            PolicyScope::User => 1,
        };
        if let Some(cell) = states[slot].get_mut(index) {
            if cell.is_none() {
                *cell = Some(state.clone());
            }
        }
    }
    states
}

fn capped_effective(
    states: &[Vec<Option<PolicyState>>; 2],
    index: usize,
) -> (Option<&PolicyState>, Option<PolicyScope>) {
    if let Some(Some(state)) = states[0].get(index) {
        return (Some(state), Some(PolicyScope::Computer));
    }
    if let Some(Some(state)) = states[1].get(index) {
        return (Some(state), Some(PolicyScope::User));
    }
    (None, None)
}

impl PolicySet {
    /// Bounded digest: at most `MAX_SCANNED_POLICY_ENTRIES`
    /// entries are inspected, however long the forged entry
    /// list is.
    pub fn bounded_digest(&self) -> PolicyBoundedDigest {
        let states = capped_policy_states(self);
        let mut digest = PolicyBoundedDigest {
            entries: self.entries.len(),
            scanned_entries: self.entries.len().min(MAX_SCANNED_POLICY_ENTRIES),
            truncated: self.entries.len() > MAX_SCANNED_POLICY_ENTRIES,
            ..PolicyBoundedDigest::default()
        };
        for (slot, scope_states) in states.iter().enumerate() {
            for state in scope_states.iter().flatten() {
                if slot == 0 {
                    digest.computer_configured += 1;
                } else {
                    digest.user_configured += 1;
                }
                match state {
                    PolicyState::Enabled(_) => digest.enabled += 1,
                    PolicyState::Disabled => digest.disabled += 1,
                    PolicyState::NotConfigured => {}
                }
            }
        }
        for index in 0..POLICY_CATALOG.len() {
            let computer = states[0].get(index).and_then(|state| state.as_ref());
            let user = states[1].get(index).and_then(|state| state.as_ref());
            if let (Some(computer), Some(user)) = (computer, user) {
                if computer != user {
                    digest.shadowed += 1;
                }
            }
        }
        let mut seen: Vec<(PolicyScope, usize)> = Vec::new();
        for (scope, id, state) in self.entries.iter().take(MAX_SCANNED_POLICY_ENTRIES) {
            let valid_index = if state.is_configured() {
                POLICY_CATALOG
                    .iter()
                    .position(|def| def.id == id)
                    .filter(|index| {
                        POLICY_CATALOG
                            .get(*index)
                            .is_some_and(|def| validate(def, state).is_ok())
                    })
            } else {
                None
            };
            match valid_index {
                Some(index) if seen.contains(&(*scope, index)) => {
                    digest.duplicate_entries += 1;
                }
                Some(index) => seen.push((*scope, index)),
                None => digest.ineffective_entries += 1,
            }
        }
        digest
    }

    /// Count changes from `self` to `other`, via each set's
    /// bounded scan. Deterministic and total for empty or
    /// oversized forged entry lists.
    pub fn change_counts(&self, other: &PolicySet) -> PolicyChangeCounts {
        let before_states = capped_policy_states(self);
        let after_states = capped_policy_states(other);
        let count = |states: &[Vec<Option<PolicyState>>; 2], slot: usize| {
            states[slot].iter().flatten().count()
        };
        let delta = |before: usize, after: usize| {
            let before = i64::try_from(before).unwrap_or(i64::MAX);
            let after = i64::try_from(after).unwrap_or(i64::MAX);
            after.saturating_sub(before)
        };
        let mut change = PolicyChangeCounts {
            computer_configured_delta: delta(count(&before_states, 0), count(&after_states, 0)),
            user_configured_delta: delta(count(&before_states, 1), count(&after_states, 1)),
            ..PolicyChangeCounts::default()
        };
        for index in 0..POLICY_CATALOG.len() {
            let (before, before_scope) = capped_effective(&before_states, index);
            let (after, after_scope) = capped_effective(&after_states, index);
            if before != after {
                change.effective_changed += 1;
            }
            match (before, after) {
                (None, Some(_)) => change.became_configured += 1,
                (Some(_), None) => change.became_unconfigured += 1,
                _ => {}
            }
            if before_scope != after_scope {
                change.winner_scope_changed += 1;
            }
        }
        change
    }
}

#[cfg(test)]
mod digest_tests {
    use super::*;

    #[test]
    fn bounded_digest_empty_and_counts_only() {
        let empty = PolicySet::default();
        assert_eq!(empty.bounded_digest(), PolicyBoundedDigest::default());
        assert!(empty.change_counts(&empty).is_unchanged());

        let mut set = PolicySet::default();
        set.set(
            PolicyScope::Computer,
            "privacy.location",
            PolicyState::Enabled(Some("apps-only".into())),
        )
        .unwrap();
        set.set(PolicyScope::User, "privacy.location", PolicyState::Disabled)
            .unwrap();
        let digest = set.bounded_digest();
        assert_eq!(digest.computer_configured, 1);
        assert_eq!(digest.user_configured, 1);
        assert_eq!(digest.enabled, 1);
        assert_eq!(digest.disabled, 1);
        assert_eq!(digest.shadowed, 1);
        assert!(!digest.announcement().contains("apps-only"));
        assert!(!format!("{digest:?}").contains("apps-only"));
    }

    #[test]
    fn bounded_digest_caps_oversized_forged_entries() {
        let mut set = PolicySet::default();
        for _ in 0..(MAX_SCANNED_POLICY_ENTRIES + 10) {
            set.entries.push((
                PolicyScope::Computer,
                "agent.access".into(),
                PolicyState::Enabled(Some("secret-value-xyz".into())),
            ));
        }
        set.entries.push((
            PolicyScope::User,
            "unknown.policy".into(),
            PolicyState::Disabled,
        ));
        let digest = set.bounded_digest();
        assert_eq!(digest.entries, MAX_SCANNED_POLICY_ENTRIES + 11);
        assert_eq!(digest.scanned_entries, MAX_SCANNED_POLICY_ENTRIES);
        assert!(digest.truncated);
        // Every scanned entry is an invalid Toggle-with-value.
        assert_eq!(digest.computer_configured, 0);
        assert_eq!(digest.ineffective_entries, MAX_SCANNED_POLICY_ENTRIES);
        assert!(!format!("{digest:?}").contains("secret"));

        let mut duplicates = PolicySet::default();
        for _ in 0..5 {
            duplicates.entries.push((
                PolicyScope::User,
                "privacy.telemetry".into(),
                PolicyState::Disabled,
            ));
        }
        let digest = duplicates.bounded_digest();
        assert_eq!(digest.user_configured, 1);
        assert_eq!(digest.duplicate_entries, 4);
    }

    #[test]
    fn change_counts_tracks_effective_and_winner_changes() {
        let mut before = PolicySet::default();
        before
            .set(
                PolicyScope::User,
                "privacy.telemetry",
                PolicyState::Enabled(None),
            )
            .unwrap();
        let mut after = PolicySet::default();
        after
            .set(
                PolicyScope::Computer,
                "privacy.telemetry",
                PolicyState::Disabled,
            )
            .unwrap();
        after
            .set(
                PolicyScope::User,
                "update.channel",
                PolicyState::Enabled(Some("preview".into())),
            )
            .unwrap();
        let change = before.change_counts(&after);
        assert_eq!(change.computer_configured_delta, 1);
        assert_eq!(change.user_configured_delta, 0);
        assert_eq!(change.effective_changed, 2);
        assert_eq!(change.became_configured, 1);
        assert_eq!(change.became_unconfigured, 0);
        assert_eq!(change.winner_scope_changed, 2);
        assert_eq!(after.change_counts(&before).became_unconfigured, 1);
    }
}
