//! Tab lifecycle and memory-saver planning (Leap-11): which
//! background tabs may be discarded to free memory, in what
//! order, under what protections, and in what order discarded
//! tabs come back.
//!
//! What is real here: an idle-detection policy (balanced /
//! aggressive, per-site custom idle thresholds and
//! never-discard exceptions), discard eligibility with every
//! protection reason collected for display (active, pinned,
//! audible, form-dirty, camera/microphone capture, screen
//! share, active download, DevTools open, private, loading,
//! internal page, crashed, recently-restored grace, site
//! exception), a memory-budget planner (idle sweep first, then
//! budget-pressure candidates only until the projected total
//! fits the budget; per-pass and minimum-live-tab caps), a
//! discard registry with per-tab lifecycle state, a restore
//! planner (user-clicked first, then pinned, then most
//! recently active; eager cap plus stagger delays so a session
//! restore does not reload everything at once), lifetime
//! statistics, a bounded event log, and a corruption-tolerant
//! line format for the policy plus site exceptions.
//!
//! Relationship to neighbours: [`crate::session`] owns the tab
//! strip itself (a discarded tab stays in the strip with its
//! URL, title, stacks, zoom and scroll intact, so this module
//! deliberately stores no URLs or titles of its own -- there is
//! nothing here that could leak browsing history), and
//! [`crate::restore`] owns multi-window snapshots and crash
//! recovery. Discarding is the in-session complement: the host
//! drops the rendered page/engine state for a discarded tab
//! and re-renders from the session record on restore.
//!
//! Honest limits: this is the model and planner. The GUI still
//! has to feed real signals (audible, form-dirty, capture,
//! measured per-tab memory), drop engine state when a plan is
//! applied, paint the discarded-tab affordance, and call
//! [`MemorySaver::note_activity`] as tabs are used. Memory
//! figures are planning estimates (see [`TabMemorySample`]),
//! never presented as measured resident memory. The discard
//! registry and statistics are in-memory only: after a relaunch
//! tabs come back through session restore, not from here, so
//! only the policy and site exceptions persist
//! ([`MemorySaver::to_text`]). No telemetry: statistics and
//! events never leave the device and carry no URLs.

use crate::session::{host_key, Session};

/// Hard caps so hostile or corrupt input cannot allocate
/// unbounded state (same spirit as the session/restore caps).
pub const MAX_SITE_EXCEPTIONS: usize = 200;
pub const MAX_TRACKED_TABS: usize = 500;
pub const MAX_LIFECYCLE_EVENTS: usize = 500;
pub const MAX_PLAN_INPUTS: usize = 1_000;
pub const MAX_EXCEPTION_PATTERN_CHARS: usize = 253;
const MAX_POLICY_TEXT_BYTES: usize = 256 * 1024;
const MAX_POLICY_LINES: usize = 1_000;

/// Idle threshold bounds. Below a minute discarding thrashes;
/// above a week is indistinguishable from never.
pub const MIN_IDLE_THRESHOLD_SECS: i64 = 60;
pub const MAX_IDLE_THRESHOLD_SECS: i64 = 7 * 24 * 60 * 60;
pub const DEFAULT_IDLE_THRESHOLD_SECS: i64 = 30 * 60;
/// A tab restored moments ago must not be re-discarded by the
/// next automatic pass even if its last-active stamp is old.
pub const DEFAULT_RESTORE_GRACE_SECS: i64 = 5 * 60;
pub const MAX_RESTORE_GRACE_SECS: i64 = 24 * 60 * 60;
/// Planning estimate for a tab with no host memory sample.
/// Labelled an estimate wherever it surfaces; it exists so the
/// budget planner can rank tabs, not as a measurement claim.
pub const DEFAULT_TAB_EST_BYTES: u64 = 48 * 1024 * 1024;
/// Ceiling for any single tab estimate, so one hostile sample
/// cannot dominate (or overflow) budget arithmetic.
pub const MAX_TAB_EST_BYTES: u64 = 4 * 1024 * 1024 * 1024;
pub const MIN_MEMORY_BUDGET_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_MEMORY_BUDGET_BYTES: u64 = 1024 * 1024 * 1024 * 1024;
pub const MAX_DISCARDS_PER_PASS: usize = 100;
pub const MAX_EAGER_RESTORES: usize = 50;
/// Stagger between eager restores in one batch, and its cap:
/// reloading fifty tabs in the same instant is its own
/// memory/CPU spike.
pub const RESTORE_STAGGER_MS: u64 = 150;
pub const MAX_RESTORE_DELAY_MS: u64 = 3_000;

/// How eagerly idle tabs are discarded. Hard protections
/// (active, audible, form-dirty, capture, ...) apply in every
/// mode; the mode only scales the idle threshold and how far
/// budget pressure may reach below it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SaverMode {
    Off,
    Balanced,
    Aggressive,
}

impl SaverMode {
    pub fn name(self) -> &'static str {
        match self {
            SaverMode::Off => "off",
            SaverMode::Balanced => "balanced",
            SaverMode::Aggressive => "aggressive",
        }
    }
    pub fn from_name(name: &str) -> Option<SaverMode> {
        Some(match name.trim().to_ascii_lowercase().as_str() {
            "off" => SaverMode::Off,
            "balanced" => SaverMode::Balanced,
            "aggressive" => SaverMode::Aggressive,
            _ => return None,
        })
    }
    /// Divisor applied to the configured idle threshold.
    fn idle_divisor(self) -> i64 {
        match self {
            SaverMode::Off => 1,
            SaverMode::Balanced => 1,
            SaverMode::Aggressive => 2,
        }
    }
    /// Under memory-budget pressure, how far below the
    /// effective idle threshold the planner may reach. Balanced
    /// reaches to half the threshold; aggressive to an eighth.
    /// Protections are never overridden either way.
    fn pressure_divisor(self) -> i64 {
        match self {
            SaverMode::Off => 1,
            SaverMode::Balanced => 2,
            SaverMode::Aggressive => 8,
        }
    }
}

/// Memory-saver settings. Construct through a preset or
/// `Default`, then mutate fields; every entry point runs
/// [`MemorySaverPolicy::sanitize`] first, so out-of-range
/// values from a corrupt profile or hostile caller are clamped
/// rather than trusted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemorySaverPolicy {
    pub mode: SaverMode,
    pub idle_threshold_secs: i64,
    /// Soft ceiling for the estimated total of live tabs.
    /// `None` means idle sweeping only, no budget pressure.
    pub memory_budget_bytes: Option<u64>,
    pub max_discards_per_pass: usize,
    /// Never discard below this many live tabs (the active tab
    /// is always protected on top of this).
    pub min_live_tabs: usize,
    pub restore_grace_secs: i64,
    pub protect_pinned: bool,
    pub protect_audible: bool,
    pub protect_form_dirty: bool,
    pub protect_media_capture: bool,
    pub protect_private: bool,
    /// How many tabs a restore batch may reload eagerly; the
    /// rest stay discarded until clicked (lazy).
    pub eager_restore_limit: usize,
}

impl Default for MemorySaverPolicy {
    fn default() -> Self {
        Self::balanced()
    }
}

impl MemorySaverPolicy {
    pub fn off() -> Self {
        Self {
            mode: SaverMode::Off,
            ..Self::balanced()
        }
    }
    pub fn balanced() -> Self {
        Self {
            mode: SaverMode::Balanced,
            idle_threshold_secs: DEFAULT_IDLE_THRESHOLD_SECS,
            memory_budget_bytes: None,
            max_discards_per_pass: 20,
            min_live_tabs: 1,
            restore_grace_secs: DEFAULT_RESTORE_GRACE_SECS,
            protect_pinned: true,
            protect_audible: true,
            protect_form_dirty: true,
            protect_media_capture: true,
            protect_private: true,
            eager_restore_limit: 5,
        }
    }
    pub fn aggressive() -> Self {
        Self {
            mode: SaverMode::Aggressive,
            idle_threshold_secs: DEFAULT_IDLE_THRESHOLD_SECS,
            max_discards_per_pass: 50,
            eager_restore_limit: 3,
            ..Self::balanced()
        }
    }
    pub fn enabled(&self) -> bool {
        self.mode != SaverMode::Off
    }
    /// Clamp every field into its sane range. Idempotent.
    pub fn sanitize(&mut self) {
        self.idle_threshold_secs = self
            .idle_threshold_secs
            .clamp(MIN_IDLE_THRESHOLD_SECS, MAX_IDLE_THRESHOLD_SECS);
        self.memory_budget_bytes = self
            .memory_budget_bytes
            .map(|b| b.clamp(MIN_MEMORY_BUDGET_BYTES, MAX_MEMORY_BUDGET_BYTES));
        self.max_discards_per_pass = self.max_discards_per_pass.clamp(1, MAX_DISCARDS_PER_PASS);
        self.min_live_tabs = self.min_live_tabs.min(MAX_TRACKED_TABS);
        self.restore_grace_secs = self.restore_grace_secs.clamp(0, MAX_RESTORE_GRACE_SECS);
        self.eager_restore_limit = self.eager_restore_limit.clamp(1, MAX_EAGER_RESTORES);
    }
    /// Idle seconds required before an automatic discard,
    /// after the mode scaling. `pressure` is the budget-pressure
    /// reach (only used when the live estimate is over budget).
    pub fn effective_idle_threshold(&self, pressure: bool) -> i64 {
        let base = self
            .idle_threshold_secs
            .clamp(MIN_IDLE_THRESHOLD_SECS, MAX_IDLE_THRESHOLD_SECS)
            / self.mode.idle_divisor();
        let scaled = if pressure {
            base / self.mode.pressure_divisor()
        } else {
            base
        };
        scaled.max(MIN_IDLE_THRESHOLD_SECS)
    }
}

/// Why a tab was discarded. Recorded in the registry, the
/// event log and the statistics; carries no page data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiscardReason {
    /// Idle at or past the effective threshold.
    IdleTimeout,
    /// Not yet idle, discarded because the live estimate was
    /// over the memory budget (still past the pressure floor).
    BudgetPressure,
    /// Explicit per-tab request (user or agent). Bypasses the
    /// mode, the idle threshold and site exceptions, never a
    /// hard protection.
    Manual,
}

impl DiscardReason {
    pub fn name(self) -> &'static str {
        match self {
            DiscardReason::IdleTimeout => "idle_timeout",
            DiscardReason::BudgetPressure => "budget_pressure",
            DiscardReason::Manual => "manual",
        }
    }
}

/// One reason a tab must not be discarded right now. Evaluation
/// collects all of them so the UI can explain a kept tab fully
/// instead of showing only the first blocker.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProtectionReason {
    Active,
    Pinned,
    Audible,
    FormDirty,
    MediaCapture,
    ScreenShare,
    DownloadActive,
    DevToolsOpen,
    Private,
    Loading,
    InternalPage,
    /// Nothing to free: the renderer already died. The host
    /// should offer reload, not discard.
    Crashed,
    RecentlyRestored,
    SiteException,
}

impl ProtectionReason {
    pub fn name(self) -> &'static str {
        match self {
            ProtectionReason::Active => "active",
            ProtectionReason::Pinned => "pinned",
            ProtectionReason::Audible => "audible",
            ProtectionReason::FormDirty => "form_dirty",
            ProtectionReason::MediaCapture => "media_capture",
            ProtectionReason::ScreenShare => "screen_share",
            ProtectionReason::DownloadActive => "download_active",
            ProtectionReason::DevToolsOpen => "devtools_open",
            ProtectionReason::Private => "private",
            ProtectionReason::Loading => "loading",
            ProtectionReason::InternalPage => "internal_page",
            ProtectionReason::Crashed => "crashed",
            ProtectionReason::RecentlyRestored => "recently_restored",
            ProtectionReason::SiteException => "site_exception",
        }
    }
    /// Short user-facing explanation for settings/tab UI.
    pub fn explanation(self) -> &'static str {
        match self {
            ProtectionReason::Active => "this is the active tab",
            ProtectionReason::Pinned => "pinned tabs are kept loaded",
            ProtectionReason::Audible => "the tab is playing audio",
            ProtectionReason::FormDirty => "the tab has unsaved form input",
            ProtectionReason::MediaCapture => "the tab is using the camera or microphone",
            ProtectionReason::ScreenShare => "the tab is sharing the screen",
            ProtectionReason::DownloadActive => "a download from this tab is in progress",
            ProtectionReason::DevToolsOpen => "developer tools are open for this tab",
            ProtectionReason::Private => "private tabs are kept loaded",
            ProtectionReason::Loading => "the tab is still loading",
            ProtectionReason::InternalPage => "internal pages use negligible memory",
            ProtectionReason::Crashed => "the tab already crashed; reload it instead",
            ProtectionReason::RecentlyRestored => "the tab was just restored",
            ProtectionReason::SiteException => "this site is set to always stay loaded",
        }
    }
}

/// Host-measured (or host-estimated) memory for one tab. Every
/// field is optional because the shell may only know some of
/// them; [`TabMemorySample::estimate_bytes`] folds what exists
/// into one planning figure and falls back to
/// [`DEFAULT_TAB_EST_BYTES`] when nothing is known.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TabMemorySample {
    /// Whole-renderer figure when the host can measure it;
    /// wins over the component sum.
    pub renderer_bytes: Option<u64>,
    pub js_heap_bytes: Option<u64>,
    pub image_bytes: u64,
    pub dom_nodes: u64,
}

impl TabMemorySample {
    pub fn estimate_bytes(&self) -> u64 {
        if let Some(renderer) = self.renderer_bytes {
            return renderer.clamp(1, MAX_TAB_EST_BYTES);
        }
        let heap = self.js_heap_bytes.unwrap_or(0).min(MAX_TAB_EST_BYTES);
        let images = self.image_bytes.min(MAX_TAB_EST_BYTES);
        // Rough per-node cost (layout + style + DOM object).
        let dom = self.dom_nodes.min(10_000_000).saturating_mul(512);
        if heap == 0 && images == 0 && dom == 0 {
            return DEFAULT_TAB_EST_BYTES;
        }
        // Fixed renderer/document overhead under the components.
        (16 * 1024 * 1024u64)
            .saturating_add(heap)
            .saturating_add(images)
            .saturating_add(dom)
            .clamp(1, MAX_TAB_EST_BYTES)
    }
}

/// Signals the host (GUI/engine) knows about a tab that the
/// session model does not. All default to the safe value
/// (`false` / no sample); a host that cannot detect a signal
/// yet leaves it `false`, which is why the agent facade --
/// which has none of these -- documents its narrower view.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TabHostSignals {
    pub audible: bool,
    pub form_dirty: bool,
    pub media_capture: bool,
    pub screen_share: bool,
    pub download_active: bool,
    pub devtools_open: bool,
    pub private: bool,
    pub loading: bool,
    pub crashed: bool,
    pub memory: TabMemorySample,
}

/// Everything the planner needs about one tab. Built by hand
/// for multi-window hosts, or from a [`Session`] through
/// [`MemorySaver::signals_from_session`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TabSignals {
    pub tab_id: u64,
    pub url: String,
    pub pinned: bool,
    pub active: bool,
    /// Member of a collapsed tab group: a stronger discard
    /// candidate (score bonus), never a protection.
    pub group_collapsed: bool,
    /// Last user-visible activity (activation, navigation,
    /// input). `None` means unknown, which the planner treats
    /// as "just active" -- unknown age never discards.
    pub last_active_unix: Option<i64>,
    pub host: TabHostSignals,
}

impl TabSignals {
    pub fn new(tab_id: u64, url: impl Into<String>) -> Self {
        Self {
            tab_id,
            url: url.into(),
            pinned: false,
            active: false,
            group_collapsed: false,
            last_active_unix: None,
            host: TabHostSignals::default(),
        }
    }
    fn is_internal(&self) -> bool {
        let url = self.url.trim_start();
        url.len() >= 9 && url.as_bytes()[..9].eq_ignore_ascii_case(b"crabby://")
    }
}

/// What a per-site exception does. `CustomIdle` replaces the
/// policy threshold for matching tabs (longer keeps a work app
/// loaded, shorter sheds a heavy dashboard sooner); protections
/// still apply on top of either kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExceptionKind {
    NeverDiscard,
    CustomIdle { secs: i64 },
}

impl ExceptionKind {
    pub fn name(self) -> &'static str {
        match self {
            ExceptionKind::NeverDiscard => "never_discard",
            ExceptionKind::CustomIdle { .. } => "custom_idle",
        }
    }
}

/// One per-site rule. `pattern` is a normalized exact host
/// (`mail.example.com`, `localhost`) or a single leading
/// wildcard (`*.example.com`, matching any subdomain depth but
/// not the bare host). See [`normalize_exception_pattern`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SiteException {
    pub pattern: String,
    pub kind: ExceptionKind,
}

impl SiteException {
    pub fn matches_host(&self, host: &str) -> bool {
        // In-place fold; a pattern carrying ASCII uppercase
        // never matched the lowered host and still does not
        // (patterns are normalized lowercased at intake).
        let host = host.trim().trim_end_matches('.');
        if let Some(suffix) = self.pattern.strip_prefix("*.") {
            !suffix.bytes().any(|b| b.is_ascii_uppercase())
                && host.len() > suffix.len() + 1
                && host.as_bytes()[host.len() - suffix.len()..]
                    .eq_ignore_ascii_case(suffix.as_bytes())
                && host.as_bytes()[host.len() - suffix.len() - 1] == b'.'
        } else {
            !self.pattern.bytes().any(|b| b.is_ascii_uppercase())
                && host.eq_ignore_ascii_case(&self.pattern)
        }
    }
    fn specificity(&self) -> (bool, usize) {
        // Exact beats wildcard; longer wildcard suffix wins.
        (!self.pattern.starts_with("*."), self.pattern.len())
    }
}

/// Normalize user/agent input into an exception pattern, or
/// refuse it. Accepts a bare host, `*.host`, or a full URL
/// (scheme, userinfo, port, path, query and fragment are
/// stripped, so credentials in a pasted URL never persist).
/// Refuses: empty, `*` alone, wildcards anywhere but the
/// leading label, `*.tld` (too broad), wildcard over an IPv4
/// address, underscores, percent-escapes, whitespace/control
/// characters, non-ASCII (IDN must arrive as punycode), labels
/// over 63 chars or starting/ending with a hyphen, and totals
/// over 253 chars.
pub fn normalize_exception_pattern(input: &str) -> Option<String> {
    if input.len() > 2_048 {
        return None;
    }
    let mut text = input.trim().to_ascii_lowercase();
    if text.is_empty() || text.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    if let Some(pos) = text.find("://") {
        text.drain(..pos + 3);
    }
    // Path/query/fragment off first so an '@' or ':' inside
    // them cannot confuse the authority parse.
    let authority_end = text.find(['/', '?', '#']).unwrap_or(text.len());
    text.truncate(authority_end);
    if let Some(pos) = text.rfind('@') {
        text = text[pos + 1..].to_string();
    }
    // Port: strip `:digits` (bracketed IPv6 keeps its colons
    // inside the brackets and is handled as an exact host).
    if text.starts_with('[') {
        let close = text.find(']')?;
        let host = &text[1..close];
        if host.is_empty()
            || !host
                .chars()
                .all(|c| c.is_ascii_hexdigit() || c == ':' || c == '.')
        {
            return None;
        }
        return Some(host.to_string());
    }
    if text.matches(':').count() >= 2 {
        // Bare IPv6 exact host (the stored form of a bracketed
        // literal); a wildcard over it is refused by the label
        // checks below because of the colons.
        if text
            .chars()
            .all(|c| c.is_ascii_hexdigit() || c == ':' || c == '.')
            && (!text.starts_with(':') || text.starts_with("::"))
        {
            return Some(text);
        }
        return None;
    }
    if let Some(pos) = text.rfind(':') {
        let (host, port) = text.split_at(pos);
        if port.len() > 1 && port[1..].chars().all(|c| c.is_ascii_digit()) {
            text = host.to_string();
        } else {
            return None;
        }
    }
    let text = text.trim_end_matches('.').to_string();
    let (wildcard, host) = match text.strip_prefix("*.") {
        Some(rest) => (true, rest.to_string()),
        None => (false, text),
    };
    if host.is_empty() || host.len() > MAX_EXCEPTION_PATTERN_CHARS {
        return None;
    }
    if !host
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
    {
        return None;
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.iter().any(|label| {
        label.is_empty() || label.len() > 63 || label.starts_with('-') || label.ends_with('-')
    }) {
        return None;
    }
    if wildcard {
        // `*.com` would exempt half the web; require a real
        // registrable-looking suffix, and never wildcard an IP.
        if labels.len() < 2 {
            return None;
        }
        if labels
            .iter()
            .all(|label| label.chars().all(|c| c.is_ascii_digit()))
        {
            return None;
        }
        Some(format!("*.{host}"))
    } else {
        Some(host)
    }
}

/// What triggered an evaluation. `Automatic` is the idle
/// sweep; `BudgetPressure` is the planner reaching below the
/// idle threshold because the live estimate is over budget;
/// `Manual` is an explicit per-tab request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiscardTrigger {
    Automatic,
    BudgetPressure,
    Manual,
}

/// Eligibility verdict for one tab at one instant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Eligible,
    /// At least one protection applies; see the evaluation's
    /// protection list.
    Protected,
    /// No protection, but not idle long enough yet.
    NotIdle,
    AlreadyDiscarded,
    /// Automatic evaluation while the saver is off.
    Disabled,
}

impl Verdict {
    pub fn name(self) -> &'static str {
        match self {
            Verdict::Eligible => "eligible",
            Verdict::Protected => "protected",
            Verdict::NotIdle => "not_idle",
            Verdict::AlreadyDiscarded => "already_discarded",
            Verdict::Disabled => "disabled",
        }
    }
}

/// Full eligibility answer for one tab: verdict, every
/// protection that applies, idle age versus requirement, the
/// memory estimate, and the planner score (higher discards
/// sooner; only meaningful when eligible).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Evaluation {
    pub tab_id: u64,
    pub verdict: Verdict,
    pub protections: Vec<ProtectionReason>,
    pub idle_secs: i64,
    pub required_idle_secs: i64,
    pub est_bytes: u64,
    pub score: u64,
    /// The exception that matched, if any (pattern only).
    pub matched_exception: Option<String>,
}

/// One tab the planner chose to discard, in discard order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlannedDiscard {
    pub tab_id: u64,
    pub reason: DiscardReason,
    pub idle_secs: i64,
    pub est_saved_bytes: u64,
    pub score: u64,
}

/// One tab the planner kept, with the reason it survived the
/// pass (for settings UI and agent explanations).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeptTab {
    pub tab_id: u64,
    pub verdict: Verdict,
    pub protections: Vec<ProtectionReason>,
    pub idle_secs: i64,
    pub required_idle_secs: i64,
    pub est_bytes: u64,
}

/// A discard plan: ordered discards plus full accounting.
/// `projected_est_bytes` is the estimated live total after
/// applying every planned discard; `shortfall_bytes` is how
/// far over budget the browser remains even after the plan
/// (protections and caps can make the budget unreachable, and
/// the plan says so instead of overriding them).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscardPlan {
    pub discards: Vec<PlannedDiscard>,
    pub kept: Vec<KeptTab>,
    pub total_est_bytes: u64,
    pub projected_est_bytes: u64,
    pub est_saved_bytes: u64,
    pub budget_bytes: Option<u64>,
    pub over_budget: bool,
    pub shortfall_bytes: u64,
    /// Inputs beyond [`MAX_PLAN_INPUTS`] that were ignored.
    pub truncated_inputs: usize,
    /// Repeated tab ids in the input (first occurrence wins).
    pub duplicate_inputs: usize,
}

impl DiscardPlan {
    pub fn protected_count(&self) -> usize {
        self.kept
            .iter()
            .filter(|k| k.verdict == Verdict::Protected)
            .count()
    }
    pub fn not_idle_count(&self) -> usize {
        self.kept
            .iter()
            .filter(|k| k.verdict == Verdict::NotIdle)
            .count()
    }
}

/// Outcome of applying a plan against fresh signals.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ApplyReport {
    pub discarded: Vec<u64>,
    pub est_saved_bytes: u64,
    /// Planned tabs that became protected (or not-idle under
    /// an automatic reason) between planning and applying.
    pub skipped_changed: Vec<u64>,
    pub skipped_already_discarded: Vec<u64>,
}

/// Lifecycle state of one tracked tab.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LifecycleState {
    Live,
    Discarded {
        since_unix: i64,
        reason: DiscardReason,
        est_saved_bytes: u64,
    },
}

impl LifecycleState {
    pub fn is_discarded(&self) -> bool {
        matches!(self, LifecycleState::Discarded { .. })
    }
    pub fn name(&self) -> &'static str {
        match self {
            LifecycleState::Live => "live",
            LifecycleState::Discarded { .. } => "discarded",
        }
    }
}

/// Per-tab lifecycle record. No URL or title: the session
/// strip owns those, including while discarded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TabLifecycle {
    pub tab_id: u64,
    pub state: LifecycleState,
    pub last_active_unix: Option<i64>,
    pub last_restored_unix: Option<i64>,
    pub times_discarded: u32,
    pub times_restored: u32,
    /// Completed discarded time across all discard/restore
    /// cycles (an in-progress discard is not counted yet).
    pub total_discarded_secs: i64,
}

/// Lifetime counters. Estimates are labelled estimates; counts
/// and durations are exact. In-memory only, never transmitted.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LifecycleStats {
    pub discards_total: u64,
    pub restores_total: u64,
    pub idle_discards: u64,
    pub budget_discards: u64,
    pub manual_discards: u64,
    pub est_bytes_saved_total: u64,
    pub est_bytes_reloaded_total: u64,
    pub total_discarded_secs: i64,
    pub longest_discard_secs: i64,
    pub last_discard_unix: Option<i64>,
    pub last_restore_unix: Option<i64>,
}

impl LifecycleStats {
    /// Mean idle age is not tracked; this is the mean
    /// completed discarded duration, 0 before any restore.
    pub fn avg_discarded_secs(&self) -> i64 {
        if self.restores_total == 0 {
            0
        } else {
            self.total_discarded_secs / self.restores_total as i64
        }
    }
}

/// One bounded-log lifecycle event. Tab id and figures only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LifecycleEventKind {
    Discarded {
        reason: DiscardReason,
        est_saved_bytes: u64,
    },
    Restored {
        discarded_for_secs: i64,
        est_reloaded_bytes: u64,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LifecycleEvent {
    pub at_unix: i64,
    pub tab_id: u64,
    pub kind: LifecycleEventKind,
}

impl LifecycleEvent {
    pub fn name(&self) -> &'static str {
        match self.kind {
            LifecycleEventKind::Discarded { .. } => "discarded",
            LifecycleEventKind::Restored { .. } => "restored",
        }
    }
}

/// Why a restore was requested; drives batch ordering.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RestoreTrigger {
    /// The user clicked the discarded tab: always first.
    UserClicked,
    /// Pinned tabs coming back with a session.
    PinnedAuto,
    /// Bulk session/window restore.
    SessionRestore,
    /// Agent-requested restore.
    Agent,
}

impl RestoreTrigger {
    fn rank(self) -> u8 {
        match self {
            RestoreTrigger::UserClicked => 0,
            RestoreTrigger::PinnedAuto => 1,
            RestoreTrigger::Agent => 2,
            RestoreTrigger::SessionRestore => 3,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            RestoreTrigger::UserClicked => "user_clicked",
            RestoreTrigger::PinnedAuto => "pinned_auto",
            RestoreTrigger::SessionRestore => "session_restore",
            RestoreTrigger::Agent => "agent",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RestoreRequest {
    pub tab_id: u64,
    pub trigger: RestoreTrigger,
    pub pinned: bool,
    pub last_active_unix: Option<i64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlannedRestore {
    pub tab_id: u64,
    pub trigger: RestoreTrigger,
    /// Suggested delay before starting this reload, staggering
    /// the batch (see [`RESTORE_STAGGER_MS`]).
    pub delay_ms: u64,
    pub est_reloaded_bytes: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RestoreSkipReason {
    NotDiscarded,
    UnknownTab,
    Duplicate,
}

impl RestoreSkipReason {
    pub fn name(self) -> &'static str {
        match self {
            RestoreSkipReason::NotDiscarded => "not_discarded",
            RestoreSkipReason::UnknownTab => "unknown_tab",
            RestoreSkipReason::Duplicate => "duplicate",
        }
    }
}

/// Ordered restore batch: `eager` reloads now (staggered),
/// `lazy` stays discarded until clicked, `skipped` accounts
/// for every other request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestoreBatchPlan {
    pub eager: Vec<PlannedRestore>,
    pub lazy: Vec<PlannedRestore>,
    pub skipped: Vec<(u64, RestoreSkipReason)>,
    pub est_reloaded_bytes: u64,
}

/// Result of restoring one discarded tab.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RestoreOutcome {
    pub tab_id: u64,
    pub discarded_for_secs: i64,
    pub est_reloaded_bytes: u64,
    pub times_restored: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RestoreError {
    UnknownTab,
    NotDiscarded,
}

impl RestoreError {
    pub fn message(self) -> &'static str {
        match self {
            RestoreError::UnknownTab => "tab is not tracked by the memory saver",
            RestoreError::NotDiscarded => "tab is not discarded",
        }
    }
}

/// Counts-only summary for settings UI and the agent facade:
/// no URLs, titles or hostnames.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemorySaverSummary {
    pub mode: SaverMode,
    pub idle_threshold_secs: i64,
    pub effective_idle_threshold_secs: i64,
    pub memory_budget_bytes: Option<u64>,
    pub tracked_tabs: usize,
    pub discarded_tabs: usize,
    pub live_tracked_tabs: usize,
    pub est_saved_bytes_now: u64,
    pub site_exceptions: usize,
    pub stats: LifecycleStats,
}

/// Load accounting for [`MemorySaver::from_text`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PolicyLoadReport {
    pub exceptions_loaded: usize,
    pub lines_skipped: usize,
    pub truncated: bool,
}

/// The memory saver: policy, site exceptions, discard
/// registry, statistics and event log. Hosts own one per
/// profile (multi-window hosts share it; tab ids must be
/// unique across windows, as they are in [`Session`]).
#[derive(Clone, Debug)]
pub struct MemorySaver {
    pub policy: MemorySaverPolicy,
    exceptions: Vec<SiteException>,
    tabs: Vec<TabLifecycle>,
    stats: LifecycleStats,
    events: Vec<LifecycleEvent>,
}

impl Default for MemorySaver {
    fn default() -> Self {
        Self::new()
    }
}

impl MemorySaver {
    pub fn new() -> Self {
        Self {
            policy: MemorySaverPolicy::default(),
            exceptions: Vec::new(),
            tabs: Vec::new(),
            stats: LifecycleStats::default(),
            events: Vec::new(),
        }
    }

    pub fn with_policy(policy: MemorySaverPolicy) -> Self {
        let mut saver = Self::new();
        saver.policy = policy;
        saver.policy.sanitize();
        saver
    }

    // ---- site exceptions ----

    pub fn exceptions(&self) -> &[SiteException] {
        &self.exceptions
    }

    /// Add or replace the exception for a pattern (input is
    /// normalized; a full URL is accepted and reduced to its
    /// host). Returns the stored pattern, or `None` when the
    /// input is refused or the cap is reached by other rules.
    pub fn add_exception(&mut self, input: &str, kind: ExceptionKind) -> Option<String> {
        let pattern = normalize_exception_pattern(input)?;
        let kind = match kind {
            ExceptionKind::CustomIdle { secs } => ExceptionKind::CustomIdle {
                secs: secs.clamp(MIN_IDLE_THRESHOLD_SECS, MAX_IDLE_THRESHOLD_SECS),
            },
            other => other,
        };
        if let Some(existing) = self.exceptions.iter_mut().find(|e| e.pattern == pattern) {
            existing.kind = kind;
            return Some(pattern);
        }
        if self.exceptions.len() >= MAX_SITE_EXCEPTIONS {
            return None;
        }
        self.exceptions.push(SiteException {
            pattern: pattern.clone(),
            kind,
        });
        self.exceptions.sort_by(|a, b| a.pattern.cmp(&b.pattern));
        Some(pattern)
    }

    pub fn remove_exception(&mut self, input: &str) -> bool {
        let Some(pattern) = normalize_exception_pattern(input) else {
            return false;
        };
        let before = self.exceptions.len();
        self.exceptions.retain(|e| e.pattern != pattern);
        self.exceptions.len() != before
    }

    /// The exception governing a host: exact match beats
    /// wildcard, longer wildcard suffix beats shorter.
    pub fn exception_for_host(&self, host: &str) -> Option<&SiteException> {
        self.exceptions
            .iter()
            .filter(|e| e.matches_host(host))
            .max_by_key(|e| e.specificity())
    }

    pub fn exception_for_url(&self, url: &str) -> Option<&SiteException> {
        let host = host_key(url)?;
        self.exception_for_host(&host)
    }

    // ---- activity and registry ----

    fn entry_mut(&mut self, tab_id: u64) -> Option<&mut TabLifecycle> {
        if let Some(pos) = self.tabs.iter().position(|t| t.tab_id == tab_id) {
            return Some(&mut self.tabs[pos]);
        }
        if self.tabs.len() >= MAX_TRACKED_TABS {
            // Evict the oldest live, never-discarded record to
            // make room; discarded records are never evicted
            // silently (their state is user-visible).
            let evict = self
                .tabs
                .iter()
                .enumerate()
                .filter(|(_, t)| !t.state.is_discarded())
                .min_by_key(|(_, t)| t.last_active_unix.unwrap_or(i64::MIN))
                .map(|(i, _)| i)?;
            self.tabs.remove(evict);
        }
        self.tabs.push(TabLifecycle {
            tab_id,
            state: LifecycleState::Live,
            last_active_unix: None,
            last_restored_unix: None,
            times_discarded: 0,
            times_restored: 0,
            total_discarded_secs: 0,
        });
        self.tabs.last_mut()
    }

    /// Record user-visible activity on a tab (activation,
    /// navigation, input, audible start). Monotonic: a clock
    /// step backwards never makes a tab look older. Activity
    /// on a discarded tab is the host's cue to restore it;
    /// this only stamps the time.
    pub fn note_activity(&mut self, tab_id: u64, now: i64) {
        if let Some(entry) = self.entry_mut(tab_id) {
            entry.last_active_unix = Some(match entry.last_active_unix {
                Some(prev) => prev.max(now),
                None => now,
            });
        }
    }

    pub fn lifecycle(&self, tab_id: u64) -> Option<&TabLifecycle> {
        self.tabs.iter().find(|t| t.tab_id == tab_id)
    }

    pub fn is_discarded(&self, tab_id: u64) -> bool {
        self.lifecycle(tab_id)
            .is_some_and(|t| t.state.is_discarded())
    }

    pub fn discarded_tab_ids(&self) -> Vec<u64> {
        self.tabs
            .iter()
            .filter(|t| t.state.is_discarded())
            .map(|t| t.tab_id)
            .collect()
    }

    pub fn tracked_count(&self) -> usize {
        self.tabs.len()
    }

    /// Forget a closed tab. Returns whether it was discarded
    /// (closing a discarded tab frees nothing further).
    pub fn note_tab_closed(&mut self, tab_id: u64) -> bool {
        let was = self.is_discarded(tab_id);
        self.tabs.retain(|t| t.tab_id != tab_id);
        was
    }

    /// Drop registry records for tabs that no longer exist
    /// (window closed, session replaced). Returns the count.
    pub fn prune_to_live_ids(&mut self, live_ids: &[u64]) -> usize {
        let before = self.tabs.len();
        self.tabs.retain(|t| live_ids.contains(&t.tab_id));
        before - self.tabs.len()
    }

    pub fn stats(&self) -> &LifecycleStats {
        &self.stats
    }

    pub fn events(&self) -> &[LifecycleEvent] {
        &self.events
    }

    fn push_event(&mut self, event: LifecycleEvent) {
        if self.events.len() >= MAX_LIFECYCLE_EVENTS {
            self.events.remove(0);
        }
        self.events.push(event);
    }

    pub fn summary(&self) -> MemorySaverSummary {
        let discarded: Vec<&TabLifecycle> = self
            .tabs
            .iter()
            .filter(|t| t.state.is_discarded())
            .collect();
        MemorySaverSummary {
            mode: self.policy.mode,
            idle_threshold_secs: self.policy.idle_threshold_secs,
            effective_idle_threshold_secs: self.policy.effective_idle_threshold(false),
            memory_budget_bytes: self.policy.memory_budget_bytes,
            tracked_tabs: self.tabs.len(),
            discarded_tabs: discarded.len(),
            live_tracked_tabs: self.tabs.len() - discarded.len(),
            est_saved_bytes_now: discarded
                .iter()
                .map(|t| match t.state {
                    LifecycleState::Discarded {
                        est_saved_bytes, ..
                    } => est_saved_bytes,
                    LifecycleState::Live => 0,
                })
                .sum(),
            site_exceptions: self.exceptions.len(),
            stats: self.stats.clone(),
        }
    }

    /// Build planner signals from a session plus host extras
    /// keyed by tab id. Last-active comes from the registry,
    /// falling back to `now` (unknown age reads as just-used,
    /// never as ancient). Group-collapsed is resolved from the
    /// session's groups.
    pub fn signals_from_session(
        &self,
        session: &Session,
        extras: &[(u64, TabHostSignals)],
        now: i64,
    ) -> Vec<TabSignals> {
        session
            .tabs()
            .iter()
            .enumerate()
            .map(|(index, tab)| {
                let host = extras
                    .iter()
                    .find(|(id, _)| *id == tab.id)
                    .map(|(_, signals)| *signals)
                    .unwrap_or_default();
                TabSignals {
                    tab_id: tab.id,
                    url: tab.current.url.clone(),
                    pinned: tab.pinned,
                    active: index == session.active_index(),
                    group_collapsed: tab
                        .group_id
                        .and_then(|gid| session.group(gid))
                        .is_some_and(|g| g.collapsed),
                    last_active_unix: Some(
                        self.lifecycle(tab.id)
                            .and_then(|t| t.last_active_unix)
                            .unwrap_or(now),
                    ),
                    host,
                }
            })
            .collect()
    }

    // ---- eligibility ----

    /// Evaluate one tab. Collects every protection that
    /// applies, in a stable order, even when the verdict is
    /// already decided, so explanations are complete.
    pub fn evaluate(&self, signals: &TabSignals, trigger: DiscardTrigger, now: i64) -> Evaluation {
        let mut policy = self.policy.clone();
        policy.sanitize();
        let est_bytes = signals.host.memory.estimate_bytes();
        let idle_secs = match signals.last_active_unix.or_else(|| {
            self.lifecycle(signals.tab_id)
                .and_then(|t| t.last_active_unix)
        }) {
            // Unknown age or a future stamp (clock skew) reads
            // as just-used: never discard on missing evidence.
            Some(last) => now.saturating_sub(last).max(0),
            None => 0,
        };
        let exception = self.exception_for_url(&signals.url);
        let matched_exception = exception.map(|e| e.pattern.clone());
        let required_idle_secs = match exception.map(|e| e.kind) {
            Some(ExceptionKind::CustomIdle { secs }) => {
                let scaled = secs.clamp(MIN_IDLE_THRESHOLD_SECS, MAX_IDLE_THRESHOLD_SECS)
                    / policy.mode.idle_divisor();
                let scaled = if trigger == DiscardTrigger::BudgetPressure {
                    scaled / policy.mode.pressure_divisor()
                } else {
                    scaled
                };
                scaled.max(MIN_IDLE_THRESHOLD_SECS)
            }
            _ => policy.effective_idle_threshold(trigger == DiscardTrigger::BudgetPressure),
        };

        let mut protections = Vec::new();
        if signals.active {
            protections.push(ProtectionReason::Active);
        }
        if signals.pinned && policy.protect_pinned {
            protections.push(ProtectionReason::Pinned);
        }
        if signals.host.audible && policy.protect_audible {
            protections.push(ProtectionReason::Audible);
        }
        if signals.host.form_dirty && policy.protect_form_dirty {
            protections.push(ProtectionReason::FormDirty);
        }
        if signals.host.media_capture && policy.protect_media_capture {
            protections.push(ProtectionReason::MediaCapture);
        }
        if signals.host.screen_share && policy.protect_media_capture {
            protections.push(ProtectionReason::ScreenShare);
        }
        if signals.host.download_active {
            protections.push(ProtectionReason::DownloadActive);
        }
        if signals.host.devtools_open {
            protections.push(ProtectionReason::DevToolsOpen);
        }
        if signals.host.private && policy.protect_private {
            protections.push(ProtectionReason::Private);
        }
        if signals.host.loading {
            protections.push(ProtectionReason::Loading);
        }
        if signals.is_internal() {
            protections.push(ProtectionReason::InternalPage);
        }
        if signals.host.crashed {
            protections.push(ProtectionReason::Crashed);
        }
        if trigger != DiscardTrigger::Manual {
            if let Some(restored) = self
                .lifecycle(signals.tab_id)
                .and_then(|t| t.last_restored_unix)
            {
                if now.saturating_sub(restored).max(0) < policy.restore_grace_secs {
                    protections.push(ProtectionReason::RecentlyRestored);
                }
            }
            if matches!(exception.map(|e| e.kind), Some(ExceptionKind::NeverDiscard)) {
                protections.push(ProtectionReason::SiteException);
            }
        }

        let score = {
            let idle_minutes = (idle_secs / 60).clamp(0, 60 * 24 * 7) as u64;
            let mib = est_bytes / (1024 * 1024);
            idle_minutes
                .saturating_mul(2)
                .saturating_add(mib)
                .saturating_add(if signals.group_collapsed { 30 } else { 0 })
        };

        let verdict = if self.is_discarded(signals.tab_id) {
            Verdict::AlreadyDiscarded
        } else if trigger != DiscardTrigger::Manual && !policy.enabled() {
            Verdict::Disabled
        } else if !protections.is_empty() {
            Verdict::Protected
        } else if trigger != DiscardTrigger::Manual && idle_secs < required_idle_secs {
            Verdict::NotIdle
        } else {
            Verdict::Eligible
        };

        Evaluation {
            tab_id: signals.tab_id,
            verdict,
            protections,
            idle_secs,
            required_idle_secs,
            est_bytes,
            score,
            matched_exception,
        }
    }

    // ---- planning ----

    /// Plan one automatic pass over `signals`. Tier 1 is the
    /// idle sweep (every eligible tab, best score first, under
    /// the per-pass and minimum-live caps). Tier 2 runs only
    /// when a budget is set and the projected total is still
    /// over it: budget-pressure candidates (idle past the
    /// reduced pressure floor, protections intact) are added
    /// only until the projection fits. Deterministic: score,
    /// then estimate, then idle age, then tab id.
    pub fn plan(&self, signals: &[TabSignals], now: i64) -> DiscardPlan {
        let mut policy = self.policy.clone();
        policy.sanitize();
        let truncated_inputs = signals.len().saturating_sub(MAX_PLAN_INPUTS);
        let mut seen: Vec<u64> = Vec::new();
        let mut duplicate_inputs = 0usize;
        let mut unique: Vec<&TabSignals> = Vec::new();
        for entry in signals.iter().take(MAX_PLAN_INPUTS) {
            if seen.contains(&entry.tab_id) {
                duplicate_inputs += 1;
            } else {
                seen.push(entry.tab_id);
                unique.push(entry);
            }
        }

        let evaluations: Vec<Evaluation> = unique
            .iter()
            .map(|s| self.evaluate(s, DiscardTrigger::Automatic, now))
            .collect();
        // Live total excludes already-discarded tabs (their
        // estimate is already saved, not spendable again).
        let total_est_bytes: u64 = evaluations
            .iter()
            .filter(|e| e.verdict != Verdict::AlreadyDiscarded)
            .map(|e| e.est_bytes)
            .sum();
        let live_count = evaluations
            .iter()
            .filter(|e| e.verdict != Verdict::AlreadyDiscarded)
            .count();
        let over_budget = policy
            .memory_budget_bytes
            .is_some_and(|budget| total_est_bytes > budget);

        let mut candidates: Vec<(Evaluation, DiscardReason)> = evaluations
            .iter()
            .filter(|e| e.verdict == Verdict::Eligible)
            .map(|e| (e.clone(), DiscardReason::IdleTimeout))
            .collect();
        if over_budget && policy.enabled() {
            for entry in &unique {
                let pressure = self.evaluate(entry, DiscardTrigger::BudgetPressure, now);
                if pressure.verdict == Verdict::Eligible
                    && !candidates.iter().any(|(c, _)| c.tab_id == pressure.tab_id)
                {
                    candidates.push((pressure, DiscardReason::BudgetPressure));
                }
            }
        }
        // Idle tier before pressure tier; within a tier, best
        // score first with stable tie-breaks.
        candidates.sort_by(|a, b| {
            let tier = |r: DiscardReason| match r {
                DiscardReason::IdleTimeout => 0,
                _ => 1,
            };
            tier(a.1)
                .cmp(&tier(b.1))
                .then(b.0.score.cmp(&a.0.score))
                .then(b.0.est_bytes.cmp(&a.0.est_bytes))
                .then(b.0.idle_secs.cmp(&a.0.idle_secs))
                .then(a.0.tab_id.cmp(&b.0.tab_id))
        });

        let mut discards: Vec<PlannedDiscard> = Vec::new();
        let mut projected = total_est_bytes;
        for (eval, reason) in &candidates {
            if discards.len() >= policy.max_discards_per_pass {
                break;
            }
            if live_count - discards.len() <= policy.min_live_tabs {
                break;
            }
            // Pressure discards stop as soon as the budget
            // fits; the idle sweep above them does not (those
            // tabs are idle regardless of budget).
            if *reason == DiscardReason::BudgetPressure {
                if let Some(budget) = policy.memory_budget_bytes {
                    if projected <= budget {
                        break;
                    }
                }
            }
            projected = projected.saturating_sub(eval.est_bytes);
            discards.push(PlannedDiscard {
                tab_id: eval.tab_id,
                reason: *reason,
                idle_secs: eval.idle_secs,
                est_saved_bytes: eval.est_bytes,
                score: eval.score,
            });
        }

        let kept: Vec<KeptTab> = evaluations
            .iter()
            .filter(|e| !discards.iter().any(|d| d.tab_id == e.tab_id))
            .map(|e| KeptTab {
                tab_id: e.tab_id,
                // An eligible tab left behind by a cap reads as
                // kept-by-cap through the plan accounting; its
                // verdict stays Eligible so callers can tell.
                verdict: e.verdict,
                protections: e.protections.clone(),
                idle_secs: e.idle_secs,
                required_idle_secs: e.required_idle_secs,
                est_bytes: e.est_bytes,
            })
            .collect();
        let est_saved_bytes: u64 = discards.iter().map(|d| d.est_saved_bytes).sum();
        let shortfall_bytes = policy
            .memory_budget_bytes
            .map(|budget| projected.saturating_sub(budget))
            .unwrap_or(0);
        DiscardPlan {
            discards,
            kept,
            total_est_bytes,
            projected_est_bytes: projected,
            est_saved_bytes,
            budget_bytes: policy.memory_budget_bytes,
            over_budget,
            shortfall_bytes,
            truncated_inputs,
            duplicate_inputs,
        }
    }

    fn record_discard(&mut self, planned: &PlannedDiscard, now: i64) -> bool {
        let Some(entry) = self.entry_mut(planned.tab_id) else {
            return false;
        };
        if entry.state.is_discarded() {
            return false;
        }
        entry.state = LifecycleState::Discarded {
            since_unix: now,
            reason: planned.reason,
            est_saved_bytes: planned.est_saved_bytes,
        };
        entry.times_discarded = entry.times_discarded.saturating_add(1);
        self.stats.discards_total = self.stats.discards_total.saturating_add(1);
        match planned.reason {
            DiscardReason::IdleTimeout => {
                self.stats.idle_discards = self.stats.idle_discards.saturating_add(1)
            }
            DiscardReason::BudgetPressure => {
                self.stats.budget_discards = self.stats.budget_discards.saturating_add(1)
            }
            DiscardReason::Manual => {
                self.stats.manual_discards = self.stats.manual_discards.saturating_add(1)
            }
        }
        self.stats.est_bytes_saved_total = self
            .stats
            .est_bytes_saved_total
            .saturating_add(planned.est_saved_bytes);
        self.stats.last_discard_unix = Some(now);
        self.push_event(LifecycleEvent {
            at_unix: now,
            tab_id: planned.tab_id,
            kind: LifecycleEventKind::Discarded {
                reason: planned.reason,
                est_saved_bytes: planned.est_saved_bytes,
            },
        });
        true
    }

    /// Apply a plan, re-evaluating each planned tab against
    /// fresh signals first: a tab that started playing audio,
    /// gained form input, or became active between planning
    /// and applying is skipped, never discarded on stale
    /// evidence. Planned tabs missing from `fresh` are also
    /// skipped (closed or unknown). The host drops engine
    /// state for the ids in the report.
    pub fn apply_plan(
        &mut self,
        plan: &DiscardPlan,
        fresh: &[TabSignals],
        now: i64,
    ) -> ApplyReport {
        let mut report = ApplyReport::default();
        for planned in &plan.discards {
            if self.is_discarded(planned.tab_id) {
                report.skipped_already_discarded.push(planned.tab_id);
                continue;
            }
            let Some(signals) = fresh.iter().find(|s| s.tab_id == planned.tab_id) else {
                report.skipped_changed.push(planned.tab_id);
                continue;
            };
            let trigger = match planned.reason {
                DiscardReason::Manual => DiscardTrigger::Manual,
                DiscardReason::BudgetPressure => DiscardTrigger::BudgetPressure,
                DiscardReason::IdleTimeout => DiscardTrigger::Automatic,
            };
            let eval = self.evaluate(signals, trigger, now);
            if eval.verdict != Verdict::Eligible {
                report.skipped_changed.push(planned.tab_id);
                continue;
            }
            // Re-price with the fresh estimate.
            let repriced = PlannedDiscard {
                est_saved_bytes: eval.est_bytes,
                idle_secs: eval.idle_secs,
                score: eval.score,
                ..planned.clone()
            };
            if self.record_discard(&repriced, now) {
                report.est_saved_bytes = report
                    .est_saved_bytes
                    .saturating_add(repriced.est_saved_bytes);
                report.discarded.push(planned.tab_id);
            } else {
                report.skipped_already_discarded.push(planned.tab_id);
            }
        }
        report
    }

    /// Discard one tab on explicit request. Bypasses the mode,
    /// idle threshold and site exceptions; hard protections
    /// still refuse, with the full evaluation as the error so
    /// the caller can explain.
    pub fn discard_tab(
        &mut self,
        signals: &TabSignals,
        now: i64,
    ) -> Result<PlannedDiscard, Evaluation> {
        let eval = self.evaluate(signals, DiscardTrigger::Manual, now);
        if eval.verdict != Verdict::Eligible {
            return Err(eval);
        }
        let planned = PlannedDiscard {
            tab_id: signals.tab_id,
            reason: DiscardReason::Manual,
            idle_secs: eval.idle_secs,
            est_saved_bytes: eval.est_bytes,
            score: eval.score,
        };
        if self.record_discard(&planned, now) {
            Ok(planned)
        } else {
            Err(self.evaluate(signals, DiscardTrigger::Manual, now))
        }
    }

    // ---- restore ----

    /// Mark a discarded tab live again. Stamps activity and
    /// the restore time (which starts the re-discard grace),
    /// and folds the completed discarded duration into the
    /// statistics. The host re-renders from the session record.
    pub fn restore_tab(&mut self, tab_id: u64, now: i64) -> Result<RestoreOutcome, RestoreError> {
        let Some(entry) = self.tabs.iter_mut().find(|t| t.tab_id == tab_id) else {
            return Err(RestoreError::UnknownTab);
        };
        let (since, est) = match entry.state {
            LifecycleState::Discarded {
                since_unix,
                est_saved_bytes,
                ..
            } => (since_unix, est_saved_bytes),
            LifecycleState::Live => return Err(RestoreError::NotDiscarded),
        };
        let discarded_for = now.saturating_sub(since).max(0);
        entry.state = LifecycleState::Live;
        entry.last_active_unix = Some(now);
        entry.last_restored_unix = Some(now);
        entry.times_restored = entry.times_restored.saturating_add(1);
        entry.total_discarded_secs = entry.total_discarded_secs.saturating_add(discarded_for);
        let times_restored = entry.times_restored;
        self.stats.restores_total = self.stats.restores_total.saturating_add(1);
        self.stats.est_bytes_reloaded_total =
            self.stats.est_bytes_reloaded_total.saturating_add(est);
        self.stats.total_discarded_secs = self
            .stats
            .total_discarded_secs
            .saturating_add(discarded_for);
        self.stats.longest_discard_secs = self.stats.longest_discard_secs.max(discarded_for);
        self.stats.last_restore_unix = Some(now);
        self.push_event(LifecycleEvent {
            at_unix: now,
            tab_id,
            kind: LifecycleEventKind::Restored {
                discarded_for_secs: discarded_for,
                est_reloaded_bytes: est,
            },
        });
        Ok(RestoreOutcome {
            tab_id,
            discarded_for_secs: discarded_for,
            est_reloaded_bytes: est,
            times_restored,
        })
    }

    /// Order a restore batch: user-clicked first (request
    /// order among themselves), then pinned, then agent, then
    /// bulk session restores; inside a tier, pinned first,
    /// then most recently active, then tab id. The first
    /// `eager_restore_limit` reload eagerly with stagger
    /// delays; the rest are lazy. Planning does not mutate.
    pub fn plan_restore(&self, requests: &[RestoreRequest]) -> RestoreBatchPlan {
        let mut policy = self.policy.clone();
        policy.sanitize();
        let mut seen: Vec<u64> = Vec::new();
        let mut skipped: Vec<(u64, RestoreSkipReason)> = Vec::new();
        let mut accepted: Vec<(usize, RestoreRequest, u64)> = Vec::new();
        for (order, request) in requests.iter().take(MAX_PLAN_INPUTS).enumerate() {
            if seen.contains(&request.tab_id) {
                skipped.push((request.tab_id, RestoreSkipReason::Duplicate));
                continue;
            }
            seen.push(request.tab_id);
            match self.lifecycle(request.tab_id) {
                None => skipped.push((request.tab_id, RestoreSkipReason::UnknownTab)),
                Some(entry) => match entry.state {
                    LifecycleState::Live => {
                        skipped.push((request.tab_id, RestoreSkipReason::NotDiscarded))
                    }
                    LifecycleState::Discarded {
                        est_saved_bytes, ..
                    } => accepted.push((order, *request, est_saved_bytes)),
                },
            }
        }
        accepted.sort_by(|a, b| {
            a.1.trigger
                .rank()
                .cmp(&b.1.trigger.rank())
                .then(match a.1.trigger {
                    // Clicked tabs keep click order.
                    RestoreTrigger::UserClicked => a.0.cmp(&b.0),
                    _ => {
                        b.1.pinned
                            .cmp(&a.1.pinned)
                            .then(
                                b.1.last_active_unix
                                    .unwrap_or(i64::MIN)
                                    .cmp(&a.1.last_active_unix.unwrap_or(i64::MIN)),
                            )
                            .then(a.1.tab_id.cmp(&b.1.tab_id))
                    }
                })
        });
        let mut eager = Vec::new();
        let mut lazy = Vec::new();
        let mut est_reloaded_bytes = 0u64;
        for (pos, (_, request, est)) in accepted.into_iter().enumerate() {
            let planned = PlannedRestore {
                tab_id: request.tab_id,
                trigger: request.trigger,
                delay_ms: (pos as u64)
                    .saturating_mul(RESTORE_STAGGER_MS)
                    .min(MAX_RESTORE_DELAY_MS),
                est_reloaded_bytes: est,
            };
            if pos < policy.eager_restore_limit {
                est_reloaded_bytes = est_reloaded_bytes.saturating_add(est);
                eager.push(planned);
            } else {
                lazy.push(planned);
            }
        }
        RestoreBatchPlan {
            eager,
            lazy,
            skipped,
            est_reloaded_bytes,
        }
    }

    /// Apply the eager part of a restore batch. Lazy tabs stay
    /// discarded. Returns the outcomes actually restored.
    pub fn apply_restore_plan(&mut self, plan: &RestoreBatchPlan, now: i64) -> Vec<RestoreOutcome> {
        plan.eager
            .iter()
            .filter_map(|planned| self.restore_tab(planned.tab_id, now).ok())
            .collect()
    }

    // ---- persistence (policy + exceptions only) ----

    /// Serialize the policy and site exceptions. The registry,
    /// statistics and events are deliberately not persisted:
    /// after a relaunch, tabs return through session restore
    /// and start live, so a persisted "discarded" flag would
    /// be a lie about engine state.
    pub fn to_text(&self) -> String {
        let mut policy = self.policy.clone();
        policy.sanitize();
        let flags = u8::from(policy.protect_pinned)
            | (u8::from(policy.protect_audible) << 1)
            | (u8::from(policy.protect_form_dirty) << 2)
            | (u8::from(policy.protect_media_capture) << 3)
            | (u8::from(policy.protect_private) << 4);
        let mut out = String::from("crabby-memory-saver\t1\n");
        out.push_str(&format!("mode\t{}\n", policy.mode.name()));
        out.push_str(&format!("idle\t{}\n", policy.idle_threshold_secs));
        out.push_str(&format!(
            "budget\t{}\n",
            policy.memory_budget_bytes.unwrap_or(0)
        ));
        out.push_str(&format!("max-per-pass\t{}\n", policy.max_discards_per_pass));
        out.push_str(&format!("min-live\t{}\n", policy.min_live_tabs));
        out.push_str(&format!("grace\t{}\n", policy.restore_grace_secs));
        out.push_str(&format!("eager\t{}\n", policy.eager_restore_limit));
        out.push_str(&format!("protect\t{flags}\n"));
        for exception in &self.exceptions {
            match exception.kind {
                ExceptionKind::NeverDiscard => {
                    out.push_str(&format!("exception\t{}\tnever\n", exception.pattern));
                }
                ExceptionKind::CustomIdle { secs } => {
                    out.push_str(&format!("exception\t{}\tidle\t{secs}\n", exception.pattern));
                }
            }
        }
        out
    }

    /// Load policy + exceptions from [`MemorySaver::to_text`]
    /// output. Corruption-tolerant: unknown keys, malformed
    /// values and invalid patterns are skipped and counted,
    /// every number is clamped through `sanitize`, and input
    /// size/line counts are capped. A missing or wrong header
    /// still loads what parses (forward tolerance), except an
    /// oversized input, which loads nothing.
    pub fn from_text(text: &str) -> (Self, PolicyLoadReport) {
        let mut saver = Self::new();
        let mut report = PolicyLoadReport::default();
        if text.len() > MAX_POLICY_TEXT_BYTES {
            report.truncated = true;
            return (saver, report);
        }
        for (index, line) in text.lines().enumerate() {
            if index >= MAX_POLICY_LINES {
                report.truncated = true;
                break;
            }
            let line = line.trim_end_matches('\r');
            if line.is_empty() {
                continue;
            }
            let fields: Vec<&str> = line.split('\t').collect();
            let parsed = match fields.as_slice() {
                ["crabby-memory-saver", "1"] => true,
                ["mode", name] => match SaverMode::from_name(name) {
                    Some(mode) => {
                        saver.policy.mode = mode;
                        true
                    }
                    None => false,
                },
                ["idle", value] => match value.parse::<i64>() {
                    Ok(secs) => {
                        saver.policy.idle_threshold_secs = secs;
                        true
                    }
                    Err(_) => false,
                },
                ["budget", value] => match value.parse::<u64>() {
                    Ok(0) => {
                        saver.policy.memory_budget_bytes = None;
                        true
                    }
                    Ok(bytes) => {
                        saver.policy.memory_budget_bytes = Some(bytes);
                        true
                    }
                    Err(_) => false,
                },
                ["max-per-pass", value] => match value.parse::<usize>() {
                    Ok(n) => {
                        saver.policy.max_discards_per_pass = n;
                        true
                    }
                    Err(_) => false,
                },
                ["min-live", value] => match value.parse::<usize>() {
                    Ok(n) => {
                        saver.policy.min_live_tabs = n;
                        true
                    }
                    Err(_) => false,
                },
                ["grace", value] => match value.parse::<i64>() {
                    Ok(secs) => {
                        saver.policy.restore_grace_secs = secs;
                        true
                    }
                    Err(_) => false,
                },
                ["eager", value] => match value.parse::<usize>() {
                    Ok(n) => {
                        saver.policy.eager_restore_limit = n;
                        true
                    }
                    Err(_) => false,
                },
                ["protect", value] => match value.parse::<u8>() {
                    Ok(flags) if flags <= 0b1_1111 => {
                        saver.policy.protect_pinned = flags & 1 != 0;
                        saver.policy.protect_audible = flags & 2 != 0;
                        saver.policy.protect_form_dirty = flags & 4 != 0;
                        saver.policy.protect_media_capture = flags & 8 != 0;
                        saver.policy.protect_private = flags & 16 != 0;
                        true
                    }
                    _ => false,
                },
                ["exception", pattern, "never"] => saver
                    .add_exception(pattern, ExceptionKind::NeverDiscard)
                    .is_some(),
                ["exception", pattern, "idle", secs] => match secs.parse::<i64>() {
                    Ok(secs) => saver
                        .add_exception(pattern, ExceptionKind::CustomIdle { secs })
                        .is_some(),
                    Err(_) => false,
                },
                _ => false,
            };
            if !parsed {
                report.lines_skipped += 1;
            }
        }
        saver.policy.sanitize();
        report.exceptions_loaded = saver.exceptions.len();
        (saver, report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::NavEntry;

    const NOW: i64 = 1_700_000_000;

    fn idle_tab(id: u64, idle_secs: i64) -> TabSignals {
        let mut signals = TabSignals::new(id, format!("https://site{id}.example.com/page"));
        signals.last_active_unix = Some(NOW - idle_secs);
        signals
    }

    fn test_saver() -> MemorySaver {
        // 10-minute threshold keeps test arithmetic readable.
        let mut saver = MemorySaver::new();
        saver.policy.idle_threshold_secs = 600;
        saver
    }

    #[test]
    fn idle_threshold_and_unknown_age() {
        let saver = test_saver();
        let young = saver.evaluate(&idle_tab(1, 599), DiscardTrigger::Automatic, NOW);
        assert_eq!(young.verdict, Verdict::NotIdle);
        assert_eq!(young.required_idle_secs, 600);
        let old = saver.evaluate(&idle_tab(1, 600), DiscardTrigger::Automatic, NOW);
        assert_eq!(old.verdict, Verdict::Eligible);
        // Unknown age and future stamps never discard.
        let mut unknown = idle_tab(2, 99_999);
        unknown.last_active_unix = None;
        assert_eq!(
            saver
                .evaluate(&unknown, DiscardTrigger::Automatic, NOW)
                .verdict,
            Verdict::NotIdle
        );
        let future = idle_tab(3, -5_000);
        let eval = saver.evaluate(&future, DiscardTrigger::Automatic, NOW);
        assert_eq!(eval.idle_secs, 0);
        assert_eq!(eval.verdict, Verdict::NotIdle);
        // Aggressive halves the threshold, floored at a minute.
        let mut aggressive = test_saver();
        aggressive.policy.mode = SaverMode::Aggressive;
        assert_eq!(
            aggressive
                .evaluate(&idle_tab(1, 300), DiscardTrigger::Automatic, NOW)
                .verdict,
            Verdict::Eligible
        );
        aggressive.policy.idle_threshold_secs = 60;
        assert_eq!(aggressive.policy.effective_idle_threshold(false), 60);
        // Off disables automatic, not manual.
        let mut off = test_saver();
        off.policy.mode = SaverMode::Off;
        assert_eq!(
            off.evaluate(&idle_tab(1, 99_999), DiscardTrigger::Automatic, NOW)
                .verdict,
            Verdict::Disabled
        );
        assert_eq!(
            off.evaluate(&idle_tab(1, 0), DiscardTrigger::Manual, NOW)
                .verdict,
            Verdict::Eligible
        );
    }

    #[test]
    fn every_protection_is_collected() {
        let saver = test_saver();
        let mut tab = idle_tab(1, 99_999);
        tab.active = true;
        tab.pinned = true;
        tab.host.audible = true;
        tab.host.form_dirty = true;
        tab.host.media_capture = true;
        tab.host.screen_share = true;
        tab.host.download_active = true;
        tab.host.devtools_open = true;
        tab.host.private = true;
        tab.host.loading = true;
        let eval = saver.evaluate(&tab, DiscardTrigger::Automatic, NOW);
        assert_eq!(eval.verdict, Verdict::Protected);
        for reason in [
            ProtectionReason::Active,
            ProtectionReason::Pinned,
            ProtectionReason::Audible,
            ProtectionReason::FormDirty,
            ProtectionReason::MediaCapture,
            ProtectionReason::ScreenShare,
            ProtectionReason::DownloadActive,
            ProtectionReason::DevToolsOpen,
            ProtectionReason::Private,
            ProtectionReason::Loading,
        ] {
            assert!(eval.protections.contains(&reason), "{}", reason.name());
            assert!(!reason.explanation().is_empty());
        }
        // Manual discard still refuses hard protections.
        assert_eq!(
            saver.evaluate(&tab, DiscardTrigger::Manual, NOW).verdict,
            Verdict::Protected
        );
        // Internal pages and crashed tabs are never discarded.
        let mut internal = idle_tab(2, 99_999);
        internal.url = "crabby://history".into();
        assert!(saver
            .evaluate(&internal, DiscardTrigger::Manual, NOW)
            .protections
            .contains(&ProtectionReason::InternalPage));
        let mut crashed = idle_tab(3, 99_999);
        crashed.host.crashed = true;
        assert!(saver
            .evaluate(&crashed, DiscardTrigger::Manual, NOW)
            .protections
            .contains(&ProtectionReason::Crashed));
        // Turning a protection off in policy frees the tab.
        let mut relaxed = test_saver();
        relaxed.policy.protect_pinned = false;
        relaxed.policy.protect_audible = false;
        let mut pinned_audible = idle_tab(4, 99_999);
        pinned_audible.pinned = true;
        pinned_audible.host.audible = true;
        assert_eq!(
            relaxed
                .evaluate(&pinned_audible, DiscardTrigger::Automatic, NOW)
                .verdict,
            Verdict::Eligible
        );
    }

    #[test]
    fn exception_patterns_normalize_and_refuse_hostile() {
        assert_eq!(
            normalize_exception_pattern("https://user:secret@Mail.Example.COM:8443/inbox?x=1")
                .as_deref(),
            Some("mail.example.com")
        );
        assert_eq!(
            normalize_exception_pattern("*.Example.com.").as_deref(),
            Some("*.example.com")
        );
        assert_eq!(
            normalize_exception_pattern("localhost:3000").as_deref(),
            Some("localhost")
        );
        assert_eq!(
            normalize_exception_pattern("[2001:db8::1]:8080").as_deref(),
            Some("2001:db8::1")
        );
        for hostile in [
            "",
            "*",
            "*.com",
            "*.192.168.1.1",
            "exam ple.com",
            "exam_ple.com",
            "-bad.example.com",
            "bad-.example.com",
            "a..example.com",
            "example.com:abc",
            "https://exa%6dple.com",
            "münchen.example",
            "*.*.example.com",
            "example.*.com",
            &"a".repeat(300),
            &format!("{}.example.com", "a".repeat(64)),
            "example.com\n.evil.com",
        ] {
            assert_eq!(normalize_exception_pattern(hostile), None, "{hostile:?}");
        }
    }

    #[test]
    fn exceptions_match_exact_over_wildcard_and_gate_discard() {
        let mut saver = test_saver();
        saver
            .add_exception("*.example.com", ExceptionKind::NeverDiscard)
            .unwrap();
        saver
            .add_exception(
                "mail.example.com",
                ExceptionKind::CustomIdle { secs: 3_600 },
            )
            .unwrap();
        // Exact beats wildcard: mail gets the custom threshold.
        let mut mail = idle_tab(1, 700);
        mail.url = "https://mail.example.com/inbox".into();
        let eval = saver.evaluate(&mail, DiscardTrigger::Automatic, NOW);
        assert_eq!(eval.verdict, Verdict::NotIdle);
        assert_eq!(eval.required_idle_secs, 3_600);
        assert_eq!(eval.matched_exception.as_deref(), Some("mail.example.com"));
        // Other subdomains are never discarded automatically,
        // but an explicit manual discard still wins.
        let mut docs = idle_tab(2, 99_999);
        docs.url = "https://docs.example.com/".into();
        let eval = saver.evaluate(&docs, DiscardTrigger::Automatic, NOW);
        assert_eq!(eval.verdict, Verdict::Protected);
        assert!(eval.protections.contains(&ProtectionReason::SiteException));
        assert_eq!(
            saver.evaluate(&docs, DiscardTrigger::Manual, NOW).verdict,
            Verdict::Eligible
        );
        // Wildcard does not match the bare host.
        let mut bare = idle_tab(3, 99_999);
        bare.url = "https://example.com/".into();
        assert_eq!(
            saver
                .evaluate(&bare, DiscardTrigger::Automatic, NOW)
                .verdict,
            Verdict::Eligible
        );
        // Replace + remove + cap behaviour.
        saver
            .add_exception("mail.example.com", ExceptionKind::NeverDiscard)
            .unwrap();
        assert_eq!(saver.exceptions().len(), 2);
        assert!(saver.remove_exception("https://mail.example.com/x"));
        assert!(!saver.remove_exception("mail.example.com"));
        assert!(!saver.remove_exception("not a host!!"));
    }

    #[test]
    fn plan_orders_by_score_and_respects_caps() {
        let mut saver = test_saver();
        saver.policy.max_discards_per_pass = 2;
        let mut active = idle_tab(1, 99_999);
        active.active = true;
        let mut heavy = idle_tab(2, 700);
        heavy.host.memory.renderer_bytes = Some(400 * 1024 * 1024);
        let mut collapsed = idle_tab(3, 700);
        collapsed.group_collapsed = true;
        let plain = idle_tab(4, 700);
        let young = idle_tab(5, 10);
        let plan = saver.plan(&[active, plain, collapsed, heavy, young], NOW);
        // Heavy first (memory), collapsed second (bonus), cap 2.
        let ids: Vec<u64> = plan.discards.iter().map(|d| d.tab_id).collect();
        assert_eq!(ids, vec![2, 3]);
        assert!(plan
            .discards
            .iter()
            .all(|d| d.reason == DiscardReason::IdleTimeout));
        assert_eq!(plan.protected_count(), 1);
        assert_eq!(plan.not_idle_count(), 1);
        // The eligible-but-capped tab is kept with verdict kept.
        assert!(plan
            .kept
            .iter()
            .any(|k| k.tab_id == 4 && k.verdict == Verdict::Eligible));
        assert_eq!(
            plan.projected_est_bytes,
            plan.total_est_bytes - plan.est_saved_bytes
        );
        // Minimum-live floor stops the sweep.
        saver.policy.max_discards_per_pass = 20;
        saver.policy.min_live_tabs = 4;
        let plan = saver.plan(
            &[
                idle_tab(1, 9_999),
                idle_tab(2, 9_999),
                idle_tab(3, 9_999),
                idle_tab(4, 9_999),
                idle_tab(5, 9_999),
            ],
            NOW,
        );
        assert_eq!(plan.discards.len(), 1);
        // Duplicates and truncation are accounted, not fatal.
        let dup = saver.plan(&[idle_tab(1, 9_999), idle_tab(1, 9_999)], NOW);
        assert_eq!(dup.duplicate_inputs, 1);
        let many: Vec<TabSignals> = (0..MAX_PLAN_INPUTS as u64 + 5)
            .map(|i| idle_tab(i + 1, 9_999))
            .collect();
        let plan = saver.plan(&many, NOW);
        assert_eq!(plan.truncated_inputs, 5);
    }

    #[test]
    fn budget_pressure_reaches_below_idle_but_never_through_protection() {
        let mut saver = test_saver();
        // Budget fits roughly two default tabs.
        saver.policy.memory_budget_bytes = Some(100 * 1024 * 1024);
        saver.policy.min_live_tabs = 1;
        let mut active = idle_tab(1, 0);
        active.active = true;
        // 200s idle: below the 600s threshold, past the
        // balanced pressure floor of 300s? No: 200 < 300, so
        // tab 2 survives; tab 3 at 400s is pressure-eligible.
        let young = idle_tab(2, 200);
        let mid = idle_tab(3, 400);
        let mut audible = idle_tab(4, 400);
        audible.host.audible = true;
        let plan = saver.plan(&[active, young, mid, audible], NOW);
        assert!(plan.over_budget);
        let ids: Vec<u64> = plan.discards.iter().map(|d| d.tab_id).collect();
        assert_eq!(ids, vec![3]);
        assert_eq!(plan.discards[0].reason, DiscardReason::BudgetPressure);
        // Still over budget: shortfall is reported honestly.
        assert!(plan.shortfall_bytes > 0);
        assert!(plan
            .kept
            .iter()
            .any(|k| k.tab_id == 4 && k.protections.contains(&ProtectionReason::Audible)));
        // Under budget, no pressure tier at all.
        saver.policy.memory_budget_bytes = Some(10 * 1024 * 1024 * 1024);
        let plan = saver.plan(&[idle_tab(3, 400)], NOW);
        assert!(!plan.over_budget);
        assert!(plan.discards.is_empty());
        // Aggressive pressure floor is an eighth of threshold.
        saver.policy.mode = SaverMode::Aggressive;
        saver.policy.memory_budget_bytes = Some(64 * 1024 * 1024);
        let mut active = idle_tab(1, 0);
        active.active = true;
        let plan = saver.plan(&[active, idle_tab(2, 100), idle_tab(3, 100)], NOW);
        // Both pressure candidates go: one discard still
        // leaves the projection (96 MiB) over the 64 MiB budget.
        assert_eq!(plan.discards.len(), 2);
        assert_eq!(plan.discards[0].reason, DiscardReason::BudgetPressure);
    }

    #[test]
    fn apply_rechecks_fresh_signals_and_tracks_stats() {
        let mut saver = test_saver();
        // No active tab in these synthetic signals, so the
        // minimum-live floor would otherwise keep one tab.
        saver.policy.min_live_tabs = 0;
        let tabs = vec![idle_tab(1, 9_999), idle_tab(2, 9_999), idle_tab(3, 9_999)];
        let plan = saver.plan(&tabs, NOW);
        assert_eq!(plan.discards.len(), 3);
        // Tab 2 started playing audio after planning; tab 3
        // closed. Only tab 1 may be discarded.
        let mut fresh = vec![idle_tab(1, 9_999), idle_tab(2, 9_999)];
        fresh[1].host.audible = true;
        let report = saver.apply_plan(&plan, &fresh, NOW);
        assert_eq!(report.discarded, vec![1]);
        assert_eq!(report.skipped_changed.len(), 2);
        assert!(saver.is_discarded(1));
        assert_eq!(saver.stats().discards_total, 1);
        assert_eq!(saver.stats().idle_discards, 1);
        assert_eq!(report.est_saved_bytes, DEFAULT_TAB_EST_BYTES);
        // Re-applying is a no-op for the discarded tab.
        let report = saver.apply_plan(&plan, &fresh, NOW);
        assert!(report.discarded.is_empty());
        assert_eq!(report.skipped_already_discarded, vec![1]);
        // Already-discarded verdict and summary accounting.
        assert_eq!(
            saver
                .evaluate(&idle_tab(1, 9_999), DiscardTrigger::Automatic, NOW)
                .verdict,
            Verdict::AlreadyDiscarded
        );
        let summary = saver.summary();
        assert_eq!(summary.discarded_tabs, 1);
        assert_eq!(summary.est_saved_bytes_now, DEFAULT_TAB_EST_BYTES);
        // Events carry ids and figures only.
        assert_eq!(saver.events().len(), 1);
        assert_eq!(saver.events()[0].name(), "discarded");
    }

    #[test]
    fn discard_restore_cycle_grace_and_errors() {
        let mut saver = test_saver();
        // Manual discard of a young tab works; active refuses.
        let young = idle_tab(1, 5);
        let planned = saver.discard_tab(&young, NOW).unwrap();
        assert_eq!(planned.reason, DiscardReason::Manual);
        assert!(saver.discard_tab(&young, NOW).is_err());
        let mut active = idle_tab(2, 9_999);
        active.active = true;
        let err = saver.discard_tab(&active, NOW).unwrap_err();
        assert!(err.protections.contains(&ProtectionReason::Active));
        // Restore folds duration into stats and starts grace.
        let outcome = saver.restore_tab(1, NOW + 3_600).unwrap();
        assert_eq!(outcome.discarded_for_secs, 3_600);
        assert_eq!(saver.stats().restores_total, 1);
        assert_eq!(saver.stats().avg_discarded_secs(), 3_600);
        assert_eq!(saver.stats().longest_discard_secs, 3_600);
        assert_eq!(saver.restore_tab(1, NOW), Err(RestoreError::NotDiscarded));
        assert_eq!(saver.restore_tab(99, NOW), Err(RestoreError::UnknownTab));
        // Within grace, automatic re-discard is protected even
        // with an ancient last-active stamp.
        let mut stale = idle_tab(1, 99_999);
        stale.last_active_unix = Some(NOW - 99_999);
        let eval = saver.evaluate(&stale, DiscardTrigger::Automatic, NOW + 3_700);
        assert!(eval
            .protections
            .contains(&ProtectionReason::RecentlyRestored));
        // After grace it is eligible again.
        let eval = saver.evaluate(
            &stale,
            DiscardTrigger::Automatic,
            NOW + 3_600 + DEFAULT_RESTORE_GRACE_SECS + 1,
        );
        assert_eq!(eval.verdict, Verdict::Eligible);
        // Closing a discarded tab forgets it.
        saver.discard_tab(&idle_tab(5, 0), NOW).unwrap();
        assert!(saver.note_tab_closed(5));
        assert!(!saver.is_discarded(5));
        assert_eq!(saver.prune_to_live_ids(&[1]), 0);
    }

    #[test]
    fn restore_batch_orders_eager_lazy_and_skips() {
        let mut saver = test_saver();
        saver.policy.eager_restore_limit = 2;
        for id in 1..=4 {
            saver.discard_tab(&idle_tab(id, 0), NOW).unwrap();
        }
        saver.note_activity(9, NOW); // tracked but live
        let requests = vec![
            RestoreRequest {
                tab_id: 3,
                trigger: RestoreTrigger::SessionRestore,
                pinned: false,
                last_active_unix: Some(NOW - 100),
            },
            RestoreRequest {
                tab_id: 2,
                trigger: RestoreTrigger::SessionRestore,
                pinned: true,
                last_active_unix: Some(NOW - 9_999),
            },
            RestoreRequest {
                tab_id: 4,
                trigger: RestoreTrigger::UserClicked,
                pinned: false,
                last_active_unix: None,
            },
            RestoreRequest {
                tab_id: 1,
                trigger: RestoreTrigger::SessionRestore,
                pinned: false,
                last_active_unix: Some(NOW - 50),
            },
            RestoreRequest {
                tab_id: 1,
                trigger: RestoreTrigger::SessionRestore,
                pinned: false,
                last_active_unix: None,
            },
            RestoreRequest {
                tab_id: 9,
                trigger: RestoreTrigger::SessionRestore,
                pinned: false,
                last_active_unix: None,
            },
            RestoreRequest {
                tab_id: 77,
                trigger: RestoreTrigger::SessionRestore,
                pinned: false,
                last_active_unix: None,
            },
        ];
        let plan = saver.plan_restore(&requests);
        // Clicked first, then pinned; eager cap 2.
        let eager: Vec<u64> = plan.eager.iter().map(|p| p.tab_id).collect();
        assert_eq!(eager, vec![4, 2]);
        assert_eq!(plan.eager[0].delay_ms, 0);
        assert_eq!(plan.eager[1].delay_ms, RESTORE_STAGGER_MS);
        // Lazy: most recently active first (tab 1 over tab 3).
        let lazy: Vec<u64> = plan.lazy.iter().map(|p| p.tab_id).collect();
        assert_eq!(lazy, vec![1, 3]);
        assert_eq!(plan.skipped.len(), 3);
        assert!(plan.skipped.contains(&(1, RestoreSkipReason::Duplicate)));
        assert!(plan.skipped.contains(&(9, RestoreSkipReason::NotDiscarded)));
        assert!(plan.skipped.contains(&(77, RestoreSkipReason::UnknownTab)));
        // Applying restores only the eager part.
        let outcomes = saver.apply_restore_plan(&plan, NOW + 60);
        assert_eq!(outcomes.len(), 2);
        assert!(!saver.is_discarded(4));
        assert!(saver.is_discarded(1));
    }

    #[test]
    fn memory_estimate_components_and_hostile_samples() {
        assert_eq!(
            TabMemorySample::default().estimate_bytes(),
            DEFAULT_TAB_EST_BYTES
        );
        let measured = TabMemorySample {
            renderer_bytes: Some(123_456),
            ..Default::default()
        };
        assert_eq!(measured.estimate_bytes(), 123_456);
        let hostile = TabMemorySample {
            renderer_bytes: Some(u64::MAX),
            js_heap_bytes: Some(u64::MAX),
            image_bytes: u64::MAX,
            dom_nodes: u64::MAX,
        };
        assert_eq!(hostile.estimate_bytes(), MAX_TAB_EST_BYTES);
        let components = TabMemorySample {
            renderer_bytes: None,
            js_heap_bytes: Some(10 * 1024 * 1024),
            image_bytes: 5 * 1024 * 1024,
            dom_nodes: 1_000,
        };
        assert_eq!(
            components.estimate_bytes(),
            16 * 1024 * 1024 + 15 * 1024 * 1024 + 512_000
        );
        assert_eq!(
            TabMemorySample {
                renderer_bytes: Some(0),
                ..Default::default()
            }
            .estimate_bytes(),
            1
        );
    }

    #[test]
    fn policy_sanitize_clamps_hostile_values() {
        let mut policy = MemorySaverPolicy {
            mode: SaverMode::Balanced,
            idle_threshold_secs: -5,
            memory_budget_bytes: Some(1),
            max_discards_per_pass: 0,
            min_live_tabs: usize::MAX,
            restore_grace_secs: i64::MAX,
            protect_pinned: true,
            protect_audible: true,
            protect_form_dirty: true,
            protect_media_capture: true,
            protect_private: true,
            eager_restore_limit: 0,
        };
        policy.sanitize();
        assert_eq!(policy.idle_threshold_secs, MIN_IDLE_THRESHOLD_SECS);
        assert_eq!(policy.memory_budget_bytes, Some(MIN_MEMORY_BUDGET_BYTES));
        assert_eq!(policy.max_discards_per_pass, 1);
        assert_eq!(policy.min_live_tabs, MAX_TRACKED_TABS);
        assert_eq!(policy.restore_grace_secs, MAX_RESTORE_GRACE_SECS);
        assert_eq!(policy.eager_restore_limit, 1);
    }

    #[test]
    fn text_roundtrip_and_corruption_tolerance() {
        let mut saver = test_saver();
        saver.policy.mode = SaverMode::Aggressive;
        saver.policy.memory_budget_bytes = Some(512 * 1024 * 1024);
        saver.policy.protect_private = false;
        saver
            .add_exception("*.example.com", ExceptionKind::NeverDiscard)
            .unwrap();
        saver
            .add_exception(
                "mail.example.org",
                ExceptionKind::CustomIdle { secs: 7_200 },
            )
            .unwrap();
        let text = saver.to_text();
        // No URLs, titles or registry state in the file.
        assert!(!text.contains("http"));
        let (loaded, report) = MemorySaver::from_text(&text);
        assert_eq!(report.lines_skipped, 0);
        assert_eq!(report.exceptions_loaded, 2);
        assert_eq!(loaded.policy, saver.policy);
        assert_eq!(loaded.exceptions(), saver.exceptions());
        // Corrupt lines are skipped and counted; good lines load.
        let corrupt = format!(
            "{text}mode\tbanana\nidle\tnot-a-number\nexception\tbad host!!\tnever\n\
             exception\tok.example.net\tidle\t999999999\nprotect\t99\nunknown\tkey\n"
        );
        let (loaded, report) = MemorySaver::from_text(&corrupt);
        assert_eq!(report.lines_skipped, 5);
        assert_eq!(loaded.policy.mode, SaverMode::Aggressive);
        // Oversized custom idle is clamped on load.
        let ok = loaded.exception_for_host("ok.example.net").unwrap();
        assert_eq!(
            ok.kind,
            ExceptionKind::CustomIdle {
                secs: MAX_IDLE_THRESHOLD_SECS
            }
        );
        // Oversized input loads nothing.
        let big = "x".repeat(MAX_POLICY_TEXT_BYTES + 1);
        let (loaded, report) = MemorySaver::from_text(&big);
        assert!(report.truncated);
        assert_eq!(loaded.exceptions().len(), 0);
        // Empty input is a default saver, not an error.
        let (loaded, report) = MemorySaver::from_text("");
        assert_eq!(loaded.policy, MemorySaverPolicy::default());
        assert_eq!(report.lines_skipped, 0);
    }

    #[test]
    fn signals_from_session_wires_pinned_active_groups_and_activity() {
        let mut session = Session::new();
        session.open_tab(NavEntry::new("https://example.com/", "Example"), true);
        let example_id = session.active().id;
        session.open_tab(NavEntry::new("https://example.org/", "Org"), false);
        let org_id = session.tabs()[2].id;
        session.toggle_pin(0);
        let mut saver = test_saver();
        saver.note_activity(example_id, NOW - 9_999);
        let extras = vec![(
            org_id,
            TabHostSignals {
                audible: true,
                ..Default::default()
            },
        )];
        let signals = saver.signals_from_session(&session, &extras, NOW);
        assert_eq!(signals.len(), 3);
        let example = signals.iter().find(|s| s.tab_id == example_id).unwrap();
        assert!(example.active);
        assert_eq!(example.last_active_unix, Some(NOW - 9_999));
        let org = signals.iter().find(|s| s.tab_id == org_id).unwrap();
        assert!(org.host.audible);
        // Unknown activity reads as now, not ancient.
        assert_eq!(org.last_active_unix, Some(NOW));
        let start = signals.iter().find(|s| s.pinned).unwrap();
        assert!(start.url.starts_with("crabby://"));
        // note_activity is monotonic under clock skew.
        saver.note_activity(example_id, NOW - 20_000);
        assert_eq!(
            saver.lifecycle(example_id).unwrap().last_active_unix,
            Some(NOW - 9_999)
        );
    }

    #[test]
    fn registry_caps_and_event_log_are_bounded() {
        let mut saver = test_saver();
        for id in 1..=(MAX_TRACKED_TABS as u64 + 10) {
            saver.note_activity(id, NOW + id as i64);
        }
        assert_eq!(saver.tracked_count(), MAX_TRACKED_TABS);
        // Discarded records are not evicted to make room.
        let mut saver = test_saver();
        saver.discard_tab(&idle_tab(1, 0), NOW).unwrap();
        for id in 2..=(MAX_TRACKED_TABS as u64 + 5) {
            saver.note_activity(id, NOW + id as i64);
        }
        assert!(saver.is_discarded(1));
        // Event log rings at the cap.
        let mut saver = test_saver();
        for round in 0..(MAX_LIFECYCLE_EVENTS as i64 / 2 + 10) {
            saver.discard_tab(&idle_tab(1, 0), NOW + round * 2).unwrap();
            saver.restore_tab(1, NOW + round * 2 + 1).unwrap();
        }
        assert_eq!(saver.events().len(), MAX_LIFECYCLE_EVENTS);
        assert_eq!(
            saver.stats().discards_total,
            (MAX_LIFECYCLE_EVENTS / 2 + 10) as u64
        );
    }
}
