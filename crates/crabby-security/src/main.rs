//! Crabby Security Center — standalone app on the Crabby UI engine
//! (own platform/render/text/theme crates, no frameworks, no new
//! dependencies, no emojis: icons are vector-drawn).
//!
//! Honest by design: this is not an antivirus. It shows what
//! read-only probes verified, labels the rest "not verified",
//! hashes/quarantines files, runs ClamAV only when installed, and
//! gates agent access behind deny-by-default scopes with a
//! tamper-evident audit log.
//!
//!   crabby-security [--theme light|dark|glass]
//!   crabby-security --render out.png [--page overview|scan|privacy|agent|vault]
//!   crabby-security --once | --json | --hash FILE | --scan FILE
//!   crabby-security --totp-enroll ID | --totp-verify ID
//!     (master password, then code for verify, on stdin only;
//!     see `totp_verify` for the fail-closed contract)
//! Env equivalents: CRABBY_SEC_THEME, CRABBY_SEC_RENDER.
//! CRABBY_SEC_RENDER_SIZE=2560x1440|1366x768 sizes the frame;
//! CRABBY_SEC_STATE=empty|error|loading forces that state
//! in-frame (render/demo only); CRABBY_SEC_ACCENT=
//! coral|teal|navy picks the accent token (command-pill dot
//! cycles it live). All strict-validated.

use std::cell::RefCell;
use std::collections::HashMap;
use std::time::{Duration, Instant};

use crabby_security::i18n::{category_label, status_label, tr, Locale};
use crabby_security::*;
use crabby_suite_ui::chrome as suite;
use crabby_suite_ui::chrome::Hits;
use crabby_suite_ui::{
    app_palette, app_palette_with_accent, border_alpha, ink_alpha, load_shared_accent, scrim_alpha,
    shadow_alpha, sidebar_token, wash_alpha, A11yKey, A11yKeyOutcome, AccentChoice, HitMeta,
    SuiteA11y,
};
use crabby_suite_ui::{
    breakpoint, content, control_token, dialog, elevation, hover_fill, icon_token, panel_size,
    radius_token, row_pitch, space_token, stroke, type_token, HoverFades,
};
use crabby_text::{AlphaBitmap, Font};
use foundation::{Color, Point, Rect};
use platform::{create_window, Event, Key, MouseButton, WindowConfig};
use render::framebuffer::{DamageRect, DamageSet};
use render::{Framebuffer, Painter};
use ui::{LiveRegion, Role, Theme, ThemeKind};

/// Broken-pipe-safe stdout: `println!` panics on EPIPE
/// (`--once | head -1`). EPIPE is tolerated; any other write
/// error (ENOSPC on a redirected file, EIO) exits nonzero —
/// a `--json` that wrote nothing must not report success.
fn stdout_write(result: std::io::Result<()>) {
    if let Err(e) = result {
        if e.kind() != std::io::ErrorKind::BrokenPipe {
            eprintln!("crabby-security: cannot write to stdout: {e}");
            std::process::exit(1);
        }
    }
}
macro_rules! outln {
    () => {{
        use std::io::Write;
        stdout_write(writeln!(std::io::stdout().lock()));
    }};
    ($($arg:tt)*) => {{
        use std::io::Write;
        stdout_write(writeln!(std::io::stdout().lock(), $($arg)*));
    }};
}
macro_rules! out {
    ($($arg:tt)*) => {{
        use std::io::Write;
        stdout_write(write!(std::io::stdout().lock(), $($arg)*));
    }};
}

// ---------- shared design tokens (no local palette fork) ----------
// Every surface/ink/accent below resolves from the shared
// `AppPalette` (`color.*`) plus the suite `Pal` semantic
// tokens (good/warn/danger/info); this app only chooses which
// shared token fills which role.
// AccentChoice, load_shared_accent (shared
// `appearance.accent`) and app_palette_with_accent are
// shared crabby-suite-ui tokens, not a per-app copy;
// the per-app CRABBY_<APP>_ACCENT env still wins.

/// `motion.*` adoption: sidebar/command-bar hover now
/// fades via the shared suite-ui `HoverFades` /
/// `hover_fill` helper (`motion.hover-in` 120ms /
/// `motion.hover-out` 180ms; reduced motion snaps;
/// slot category 0 = sidebar pages, 1 = command-bar
/// theme buttons 0..2 and refresh at 16), ticked by the event
/// loop, which caps its wait at the frame interval
/// while a fade animates. The event-loop sleep cap
/// below remains a wakeup bound — how long the loop
/// may sleep before rechecking tick/expiry state with
/// no following event — not a transition duration, so
/// it stays a named local constant rather than
/// borrowing a motion token with the wrong meaning.
const TICK_WAKEUP_CAP: Duration = Duration::from_millis(250);

/// Render/demo forced UI state (live refresh is synchronous,
/// so loading never claims async progress in the real app).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum UiState {
    Normal,
    Empty,
    Error,
    Loading,
}
impl UiState {
    fn from_name(s: &str) -> Option<Self> {
        match s {
            "empty" => Some(UiState::Empty),
            "error" => Some(UiState::Error),
            "loading" => Some(UiState::Loading),
            _ => None,
        }
    }
}

/// Map the shared `AppPalette` onto the engine `Theme` roles
/// every page/dialog already draws from, so one token change
/// lifts the whole app. Density metrics (radius/spacing) stay
/// the shared suite values from `theme_for`.
fn security_theme(kind: ThemeKind, accent: AccentChoice) -> Theme {
    let pal = app_palette_with_accent(kind, accent);
    let suite_pal = suite::palette(kind);
    let (accent_fill, accent_ink) = (pal.accent, pal.accent_ink);
    let mut t = suite::theme_for(kind);
    t.background = pal.bg_bottom;
    t.surface = pal.sidebar;
    t.content = pal.card;
    t.control = pal.teal_soft;
    t.control_hover = pal.teal_soft;
    t.control_pressed = pal.teal_soft;
    t.surface_hover = pal.teal_soft;
    t.surface_selected = pal.teal_soft;
    t.border = pal.line;
    t.text = pal.ink;
    t.text_muted = pal.muted;
    t.text_faint = pal.muted;
    t.accent = accent_ink;
    t.accent_hover = accent_fill;
    t.accent_pressed = accent_fill;
    t.accent_text = pal.on_accent;
    t.focus_ring = suite_pal.focus;
    t.divider = pal.line;
    t.shadow = pal.shadow;
    t.danger = suite_pal.danger;
    t
}

/// Semantic status ink from shared suite tokens.
fn sem(kind: ThemeKind) -> (Color, Color, Color, Color, Color) {
    let pal = suite::palette(kind);
    let app = app_palette(kind);
    (pal.good, pal.warn, pal.danger, app.muted, pal.info)
}

// ---------- text (same glyph-cache approach as the explorer/shell) ----------
struct Text {
    font: Option<Font>,
    cache: RefCell<HashMap<(char, u32), (AlphaBitmap, f32)>>,
}
impl Text {
    fn load() -> Self {
        // Shared density/scale/text settings (Shell/Explorer
        // Settings) drive this app's text, buttons and rows.
        static DENSITY_ONCE: std::sync::Once = std::sync::Once::new();
        DENSITY_ONCE.call_once(|| {
            crabby_suite_ui::load_and_publish_density();
        });
        Self {
            font: crabby_text::load_ui_font(),
            cache: RefCell::new(HashMap::new()),
        }
    }
    fn width(&self, s: &str, size: f32) -> f32 {
        let size = size * crabby_suite_ui::current_density().text();
        self.font
            .as_ref()
            .map(|f| f.measure(s, size))
            .unwrap_or(s.len() as f32 * size * 0.55)
    }
    fn draw(&self, p: &mut Painter, s: &str, x: f32, baseline: f32, size: f32, color: Color) {
        let size = size * crabby_suite_ui::current_density().text();
        let Some(font) = &self.font else { return };
        let k = p.scale();
        let ds = size * k;
        let mut pen = x;
        for ch in s.chars() {
            let key = (ch, (ds * 16.0).round() as u32);
            let mut cache = self.cache.borrow_mut();
            if !cache.contains_key(&key) {
                // Bounded cache: hostile text (paths, evidence)
                // must not grow glyph memory without limit.
                if cache.len() >= 4096 {
                    cache.clear();
                }
                let gid = font.glyph_id(ch);
                let adv = font.advance(gid) * size / font.units_per_em() as f32;
                cache.insert(key, (font.rasterize(gid, ds), adv));
            }
            let (bmp, adv) = &cache[&key];
            let adv = *adv;
            p.glyph_at(
                bmp,
                pen + bmp.left as f32 / k,
                baseline - bmp.top as f32 / k,
                color,
            );
            drop(cache);
            pen += adv;
        }
    }
    fn draw_center(
        &self,
        p: &mut Painter,
        s: &str,
        cx: f32,
        baseline: f32,
        size: f32,
        color: Color,
    ) {
        self.draw(p, s, cx - self.width(s, size) / 2.0, baseline, size, color);
    }
    fn fit(&self, s: &str, size: f32, max: f32) -> String {
        if self.width(s, size) <= max {
            return s.into();
        }
        // Incremental widths (Font::measure is additive per
        // char, no kerning) and a hard scan cap: the old
        // clone-and-remeasure loop was quadratic in hostile
        // text length and copied secrets once per character.
        let ellipsis = self.width("…", size);
        let mut out = String::new();
        let mut acc = 0.0f32;
        let mut buf = [0u8; 4];
        for ch in s.chars().take(8192) {
            let w = self.width(ch.encode_utf8(&mut buf), size);
            if acc + w + ellipsis > max {
                break;
            }
            acc += w;
            out.push(ch);
        }
        out.push('…');
        out
    }
    /// Greedy word wrap, at most `max_lines` lines (last one ellipsized).
    fn wrap(&self, s: &str, size: f32, max_w: f32, max_lines: usize) -> Vec<String> {
        let mut lines: Vec<String> = Vec::new();
        let mut cur = String::new();
        // Bound total work per draw: hostile error/evidence
        // text must not make wrap scan megabytes per frame.
        // Overflow is marked with the truncation ellipsis.
        let mut budget = 8192usize;
        let mut input_truncated = false;
        for word in s.split_whitespace() {
            if budget == 0 {
                input_truncated = true;
                break;
            }
            let capped: String;
            let word = if word.len() > budget {
                capped = word.chars().take(budget).collect();
                input_truncated = true;
                budget = 0;
                &capped
            } else {
                budget -= word.len();
                word
            };
            let trial = if cur.is_empty() {
                word.to_string()
            } else {
                format!("{cur} {word}")
            };
            if self.width(&trial, size) <= max_w {
                cur = trial;
            } else {
                if !cur.is_empty() {
                    lines.push(std::mem::take(&mut cur));
                }
                cur = word.to_string();
                if lines.len() == max_lines {
                    break;
                }
            }
        }
        let mut truncated = input_truncated;
        if lines.len() < max_lines && !cur.is_empty() {
            lines.push(cur);
        } else if !cur.is_empty() {
            truncated = true;
        }
        // Every line fitted (a single long word must not
        // overflow), and dropped words are marked.
        for line in lines.iter_mut() {
            *line = self.fit(line, size, max_w);
        }
        if truncated {
            if let Some(last) = lines.last_mut() {
                if !last.ends_with('…') {
                    *last = self.fit(&format!("{last} …"), size, max_w);
                    if !last.ends_with('…') {
                        last.push('…');
                    }
                }
            }
        }
        lines
    }
}

// ---------- app state ----------
#[derive(Clone, Copy, PartialEq, Eq)]
enum Page {
    Overview,
    Scan,
    Privacy,
    Agent,
    Vault,
}
impl Page {
    const ALL: [Page; 5] = [
        Page::Overview,
        Page::Scan,
        Page::Privacy,
        Page::Agent,
        Page::Vault,
    ];
    fn label_in(self, locale: Locale) -> &'static str {
        tr(
            locale,
            match self {
                Page::Overview => "page.overview",
                Page::Scan => "page.scan",
                Page::Privacy => "page.privacy",
                Page::Agent => "page.agent",
                Page::Vault => "page.vault",
            },
        )
    }
    fn subtitle_key(self) -> &'static str {
        match self {
            Page::Overview => "subtitle.overview",
            Page::Scan => "subtitle.scan",
            Page::Privacy => "subtitle.privacy",
            Page::Agent => "subtitle.agent",
            Page::Vault => "subtitle.vault",
        }
    }
    fn from_id(s: &str) -> Page {
        match s {
            "scan" => Page::Scan,
            "privacy" => Page::Privacy,
            "agent" => Page::Agent,
            "vault" => Page::Vault,
            _ => Page::Overview,
        }
    }
}

enum Dialog {
    Info {
        title: String,
        body: String,
    },
    /// Write-scope grant confirmation, expiring 120 seconds
    /// after it was opened (unix seconds): a dialog left open
    /// must not become a standing approval.
    ConfirmGrant(AgentScope, u64, u64),
    /// In-window TOTP enroll/verify entry (see `totp_gui`):
    /// masked fields, wiped on submit/cancel/drop, verified
    /// through the same core as the headless path.
    Totp(totp_gui::TotpEntryForm),
    /// In-window vault create/unlock (see `vault_gui`): masked
    /// master-password fields; once unlocked the same dialog
    /// shows entry summaries (secrets masked unless explicitly
    /// revealed for 15 seconds), reveal/edit/delete actions,
    /// add-entry fields and a Lock button, and auto-locks
    /// after 5 minutes idle. Dropping the form (close, or
    /// Escape with nothing layered open) wipes its secrets.
    Vault(vault_gui::VaultForm),
}

struct App {
    theme: Theme,
    accent: AccentChoice,
    ui_state: UiState,
    /// Cached overview recommendations, recomputed only when
    /// the report fingerprint changes (draw is per-frame).
    rec_cache: RefCell<Option<(u64, Vec<Recommendation>)>>,
    locale: Locale,
    a11y: SuiteA11y,
    hits: Hits,
    last_announced: String,
    page: Page,
    report: ProtectionReport,
    policy: AgentPolicy,
    privacy: PrivacySettings,
    engine: ScanEngine,
    quarantine: QuarantineStore,
    audit: AuditLog,
    last_scan: Option<ScanResult>,
    hover: Point,
    /// Per-element sidebar/command-bar hover fades via
    /// the shared suite-ui `HoverFades` (`motion.hover-in`
    /// 120ms / `motion.hover-out` 180ms; reduced motion
    /// snaps).
    hover_fades: HoverFades,
    status: String,
    dialog: Option<Dialog>,
    /// Durable state dir; `None` = session-only (no home found, or
    /// persisted state failed verification and must not be
    /// overwritten until the user investigates).
    state_dir: Option<std::path::PathBuf>,
    /// Locked-vault header read from the state dir, if a vault
    /// file exists there. Header only: no password is asked for
    /// and nothing is decrypted to show this page.
    vault_header: Option<Result<vault::VaultHeader, String>>,
    /// Persisted state failed verification at load (or on a
    /// refresh reload): the vault page must not claim "no vault
    /// yet" or offer Create over state it could not read.
    state_load_failed: bool,
    /// In-memory state has changes that are not durably saved
    /// (a persist failed, or session-only). `refresh` only
    /// reloads persisted state when this is false, so a reload
    /// can never discard unsaved mutations.
    state_dirty: bool,
    /// Last password from the generator card (in memory only,
    /// never persisted), and when it was generated (unix
    /// seconds) for the 120-second auto-wipe.
    generated_password: Option<String>,
    generated_password_at: Option<u64>,
    /// Armed quarantine: (path, sha256, size, expiry unix, armed unix).
    /// The first Quarantine click arms for 120 seconds showing
    /// the path; only a second click on the same unchanged
    /// file inside the window moves it.
    quarantine_arm: Option<(std::path::PathBuf, String, u64, u64, u64)>,
    /// Held-entry count maintained on mutation, so redraws do
    /// not rescan the registry.
    held_count: usize,
    /// Audit chain verification cached by (entry count, head
    /// hash): verifying is O(n) hashes and must not run per
    /// redraw.
    audit_verify_cache: RefCell<Option<(usize, String, bool)>>,
    /// Generation fingerprint of the persisted state as loaded
    /// (or last saved by this window): save refuses if another
    /// writer changed the on-disk generation since.
    loaded_fingerprint: Option<String>,
}

/// Read only the sealed vault header from the state dir, if a
/// vault file exists there. Asks for no password and decrypts
/// nothing; used at startup and to refresh the vault page
/// after a create/unlock re-seals the file.
///
/// Existence is judged by `symlink_metadata`, never
/// `Path::exists` (which follows links): a dangling symlink,
/// directory, FIFO, or other non-regular file at the vault
/// path is present-but-unreadable — reported through
/// `load_sealed`'s refusal wording, consistent with the vault
/// core — not absent. Only a genuinely missing path is `None`
/// ("no vault yet"); an inspection error is likewise reported
/// rather than treated as absence, so the page never offers a
/// fresh create over something it could not inspect.
fn read_vault_header(
    state_dir: Option<&std::path::Path>,
) -> Option<Result<vault::VaultHeader, String>> {
    state_dir.and_then(|dir| {
        let path = dir.join("vault.crabvault");
        match std::fs::symlink_metadata(&path) {
            Ok(_) => Some(
                vault::load_sealed(&path)
                    .and_then(|bytes| vault::parse_header(&bytes))
                    .map_err(|e| e.to_string()),
            ),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => Some(Err(format!(
                "cannot stat {}: {e}; refusing to treat it as absent",
                path.display()
            ))),
        }
    })
}

impl App {
    fn new_inner(theme: Theme, render: bool) -> Self {
        let engine = detect_scan_engine();
        // Durable state: privacy toggles, agent grants, quarantine
        // registry and the hash-chained audit log survive restarts.
        // A verification failure keeps the app session-only and
        // says so; it never silently resets the evidence.
        let (state, state_dir, load_note, state_load_failed) = match state_dir() {
            Some(dir) => match PersistedState::load(&dir) {
                Ok(state) => (state, Some(dir), None, false),
                Err(e) => (
                    PersistedState::default(),
                    None,
                    Some(format!(
                        "Saved security state failed verification ({e}); running session-only, nothing overwritten."
                    )),
                    true,
                ),
            },
            None => (
                PersistedState::default(),
                None,
                Some("No state directory found; running session-only.".into()),
                false,
            ),
        };
        let agent_api_enabled = state
            .privacy
            .get("agent-api")
            .map(|t| t.enabled)
            .unwrap_or(false);
        let report = probe_all_with_agent_api(&state.policy, &engine, agent_api_enabled);
        let mut audit = state.audit;
        // Render mode must not mutate durable state: no
        // session-open audit entry, no persist (below).
        let session_audited = render
            || audit.append_local(
                "security.center.opened",
                &report.hostname,
                "session audit started; agent scopes deny-by-default unless granted",
            );
        let vault_header = read_vault_header(state_dir.as_deref());
        let held_count = state
            .quarantine
            .entries
            .iter()
            .filter(|e| e.state == QuarantineState::Held)
            .count();
        let mut app = Self {
            theme,
            accent: AccentChoice::Coral,
            ui_state: UiState::Normal,
            rec_cache: RefCell::new(None),
            locale: Locale::from_env(),
            a11y: SuiteA11y::load(),
            hits: Hits::default(),
            last_announced: String::new(),
            page: Page::Overview,
            report,
            policy: state.policy,
            privacy: state.privacy,
            engine,
            quarantine: state.quarantine,
            audit,
            last_scan: None,
            hover: Point::new(-100.0, -100.0),
            hover_fades: HoverFades::new(crabby_suite_ui::SuiteA11y::load().reduced_motion()),
            status: load_note.unwrap_or_else(|| {
                "Probes are read-only. Nothing was changed on this system.".into()
            }),
            dialog: None,
            state_dir,
            vault_header,
            state_load_failed,
            state_dirty: false,
            generated_password: None,
            generated_password_at: None,
            quarantine_arm: None,
            held_count,
            audit_verify_cache: RefCell::new(None),
            loaded_fingerprint: state.loaded_fingerprint.clone(),
        };
        // Persist the session-open audit entry immediately: a
        // crash before the first mutation must not leave the
        // session unrecorded. Failure is surfaced in the
        // status line by persist() and marks the state dirty
        // (so refresh will not reload over it).
        if !session_audited {
            app.status =
                "The audit log is full: this session could not be recorded, and actions that need an audit entry will be refused.".into();
        }
        if render {
            app.status = "Render mode: real probes shown, nothing audited or saved.".into();
        } else if app.state_dir.is_some() {
            app.persist();
        } else {
            app.state_dirty = true;
        }
        app
    }
    fn clear_generated_password(&mut self) {
        if let Some(mut old) = self.generated_password.take() {
            wipe_string(&mut old);
        }
        self.generated_password_at = None;
    }
    /// Open a dialog: any generated password on screen is
    /// wiped first, so a modal never leaves it displayed
    /// behind/above the dialog.
    fn open_dialog(&mut self, dialog: Dialog) {
        self.clear_generated_password();
        // A modal obscures the quarantine arm warning in the
        // status line; the arm must not survive behind it and
        // become a one-click surprise after it closes.
        self.quarantine_arm = None;
        self.dialog = Some(dialog);
    }
    /// Switch pages: leaving the vault page wipes the generated
    /// password; leaving the scan page disarms quarantine.
    fn set_page(&mut self, page: Page) {
        if page != self.page {
            self.clear_generated_password();
            self.quarantine_arm = None;
            self.page = page;
        }
    }
    fn recount_held(&mut self) {
        self.held_count = self
            .quarantine
            .entries
            .iter()
            .filter(|e| e.state == QuarantineState::Held)
            .count();
    }
    /// Audit chain validity, cached by (len, head hash).
    fn audit_chain_valid(&self) -> bool {
        let len = self.audit.entries().len();
        let head = self
            .audit
            .entries()
            .last()
            .map(|e| e.hash.clone())
            .unwrap_or_else(|| "genesis".into());
        if let Some((cached_len, cached_head, valid)) = &*self.audit_verify_cache.borrow() {
            if *cached_len == len && *cached_head == head {
                return *valid;
            }
        }
        let valid = self.audit.verify().is_ok();
        *self.audit_verify_cache.borrow_mut() = Some((len, head, valid));
        valid
    }
    /// Overview recommendations, cached by a report
    /// fingerprint so per-frame draw never recomputes them.
    fn recommendations_cached(&self) -> Vec<Recommendation> {
        let mut fp: u64 = 1469598103934665603;
        for c in &self.report.checks {
            for b in c.title.bytes().chain(c.detail.bytes()) {
                fp ^= b as u64;
                fp = fp.wrapping_mul(1099511628211);
            }
            fp ^= c.status as u64 + 1;
            fp = fp.wrapping_mul(1099511628211);
        }
        if let Some((cached, recs)) = &*self.rec_cache.borrow() {
            if *cached == fp {
                return recs.clone();
            }
        }
        let recs = self.report.recommendations();
        *self.rec_cache.borrow_mut() = Some((fp, recs.clone()));
        recs
    }
    /// Wipe the generated password 120 seconds after it was
    /// generated, even if the vault page sits untouched.
    fn password_tick(&mut self) -> bool {
        if let Some(at) = self.generated_password_at {
            if now_unix() < at || now_unix() >= at.saturating_add(120) {
                self.clear_generated_password();
                self.status =
                    "Generated password wiped after 120 seconds. Generate a new one if needed."
                        .into();
                return true;
            }
        }
        false
    }
    /// Audit-capacity gate for privilege-increasing or
    /// destructive actions: no room for the entry (count OR
    /// serialized bytes), no action. Checking only the entry
    /// count let a byte-full log drop the entry silently
    /// while the action proceeded unaudited.
    fn audit_ready(&mut self, what: &str) -> bool {
        if self.audit.can_append() {
            return true;
        }
        self.status = format!(
            "The audit log is full, so {what} could not be recorded and was refused; nothing was changed."
        );
        false
    }
    /// Record an action that must proceed even when the log
    /// is full because it only ever reduces privilege or
    /// exposure (revoke, lock, hide): blocking those on a
    /// full log would keep the dangerous state. The failure
    /// is surfaced in the status line, never swallowed.
    /// Call AFTER setting the outcome status.
    fn audit_or_warn(&mut self, action: &str, target: &str, detail: &str) {
        if !self.audit.append_local(action, target, detail) {
            self.status = format!(
                "{} (WARNING: the audit log is full, so this could not be recorded.)",
                self.status.trim_end_matches('.')
            );
        }
    }
    /// Persist privacy/policy/quarantine/audit after a mutation.
    /// Failure is surfaced in the status line, never swallowed.
    /// Returns whether the state is durably saved. Failure is
    /// surfaced in the status line and marks the state dirty.
    fn persist(&mut self) -> bool {
        let Some(dir) = self.state_dir.clone() else {
            self.state_dirty = true;
            if !self.status.to_lowercase().contains("session-only") {
                self.status = format!(
                    "{} (session-only: not saved)",
                    self.status.trim_end_matches('.')
                );
            }
            return false;
        };
        let state = PersistedState {
            privacy: self.privacy.clone(),
            policy: self.policy.clone(),
            quarantine: self.quarantine.clone(),
            audit: self.audit.clone(),
            loaded_fingerprint: self.loaded_fingerprint.clone(),
        };
        match state.save(&dir) {
            Ok(()) => {
                // Adopt the generation just written (covers the
                // legacy first-save case where no fingerprint was
                // loaded) so the next save is stale-checked
                // against it.
                match PersistedState::load(&dir) {
                    Ok(saved) => {
                        self.loaded_fingerprint = saved.loaded_fingerprint;
                        self.state_dirty = false;
                        true
                    }
                    Err(e) => {
                        // Saved but unverifiable (corruption or
                        // another writer): do not present
                        // unqualified success or clear dirty.
                        self.state_dirty = true;
                        self.status = format!(
                            "{} (security state saved but could not be verified: {e})",
                            self.status.trim_end_matches('.')
                        );
                        false
                    }
                }
            }
            Err(e) => {
                self.state_dirty = true;
                // Annotate the outcome, never replace it: the
                // action itself (grant, vault edit, enrollment)
                // may well have happened.
                self.status = format!(
                    "{} (security state not saved: {e})",
                    self.status.trim_end_matches('.')
                );
                false
            }
        }
    }
    fn refresh(&mut self) {
        // Refresh replaces the status line; a generated
        // password must not linger on screen past it.
        self.clear_generated_password();
        // Refresh always disarms quarantine: the armed
        // path/hash warning in the status line is about to be
        // overwritten, and a live arm without its warning is a
        // one-click surprise.
        self.quarantine_arm = None;
        // Reload persisted state (policy/privacy/quarantine/
        // audit/vault header) when clean, so changes saved by
        // another window are picked up instead of being
        // overwritten by this window's stale copy on its next
        // persist. Dirty state (unsaved mutations) is never
        // reloaded over.
        let mut note = None;
        let mut reloaded = false;
        if let Some(dir) = self.state_dir.clone() {
            if !self.state_dirty && self.dialog.is_none() {
                match PersistedState::load(&dir) {
                    Ok(state) => {
                        self.loaded_fingerprint = state.loaded_fingerprint.clone();
                        self.policy = state.policy;
                        self.privacy = state.privacy;
                        self.quarantine = state.quarantine;
                        self.audit = state.audit;
                        self.recount_held();
                        *self.audit_verify_cache.borrow_mut() = None;
                        self.quarantine_arm = None;
                        self.vault_header = read_vault_header(Some(&dir));
                        reloaded = true;
                    }
                    Err(e) => {
                        // Same contract as startup: session-only,
                        // overwrite nothing.
                        self.state_load_failed = true;
                        self.state_dir = None;
                        self.state_dirty = true;
                        note = Some(format!(
                            "Saved security state failed verification on refresh ({e}); running session-only, nothing overwritten."
                        ));
                    }
                }
            }
        }
        self.engine = detect_scan_engine();
        self.report =
            probe_all_with_agent_api(&self.policy, &self.engine, self.agent_api_enabled());
        self.status = note.unwrap_or_else(|| {
            if reloaded {
                "Re-checked and reloaded saved state. Probes are read-only; nothing was changed."
                    .into()
            } else if self.state_dir.is_none() {
                "Re-checked probes only; running session-only, saved state was not reloaded."
                    .into()
            } else {
                "Re-checked probes only; saved state was not reloaded (unsaved changes or a dialog is open), so policy/privacy/quarantine shown may be stale."
                    .into()
            }
        });
    }
    fn agent_api_enabled(&self) -> bool {
        self.privacy
            .get("agent-api")
            .map(|t| t.enabled)
            .unwrap_or(false)
    }
    fn hash_self(&mut self, scan: bool) {
        self.quarantine_arm = None;
        if !self.audit_ready(if scan { "this scan" } else { "this hash check" }) {
            self.last_scan = None;
            return;
        }
        let exe = match std::env::current_exe() {
            Ok(e) => e,
            Err(e) => {
                self.status = format!("Could not locate this app binary: {e}");
                return;
            }
        };
        let result = if scan {
            scan_file(&exe, &self.engine)
        } else {
            hash_file(&exe).map(|hash| ScanResult {
                hash,
                verdict: ScanVerdict::NotScanned {
                    reason: "hash only; no scan was requested".into(),
                },
                scanned_unix: now_unix(),
            })
        };
        match result {
            Ok(r) => {
                let recorded = self.audit.append_local(
                    if scan {
                        "security.scan.file"
                    } else {
                        "security.hash.file"
                    },
                    &r.hash.path.to_string_lossy(),
                    &r.verdict.label(),
                );
                self.status = if recorded {
                    r.verdict.label()
                } else {
                    format!(
                        "{} (WARNING: the audit log filled before this could be recorded.)",
                        r.verdict.label()
                    )
                };
                self.last_scan = Some(r);
                self.persist();
            }
            Err(e) => {
                // A failed check must not leave the previous
                // file armed as the quarantine target.
                self.last_scan = None;
                self.status = e;
            }
        }
    }
    fn scan_dropped(&mut self, path: std::path::PathBuf) {
        self.set_page(Page::Scan);
        self.quarantine_arm = None;
        if !self.audit_ready("this scan") {
            self.last_scan = None;
            return;
        }
        match scan_file(&path, &self.engine) {
            Ok(r) => {
                let recorded = self.audit.append_local(
                    "security.scan.file",
                    &r.hash.path.to_string_lossy(),
                    &r.verdict.label(),
                );
                self.status = if recorded {
                    r.verdict.label()
                } else {
                    format!(
                        "{} (WARNING: the audit log filled before this could be recorded.)",
                        r.verdict.label()
                    )
                };
                self.last_scan = Some(r);
                self.persist();
            }
            Err(e) => {
                self.last_scan = None;
                self.status = e;
            }
        }
    }
    /// Quarantine button: two-step arm (120s, path shown),
    /// re-hash compared against the last scan before any move,
    /// own executable refused. Persist ordering: the intent
    /// audit entry is persisted BEFORE the move (a save failure
    /// refuses the move); after the move the registry+audit
    /// persist is retried once and a failure is surfaced
    /// prominently. Residual: a crash between the move and the
    /// post-move save leaves held bytes in the quarantine
    /// directory with an intent audit entry (path+hash) but no
    /// registry entry — an orphan to recover manually, never
    /// silently deleted.
    fn quarantine_last_scan(&mut self) {
        let Some(r) = &self.last_scan else {
            return;
        };
        let (path, expected_hash, expected_size) =
            (r.hash.path.clone(), r.hash.sha256.clone(), r.hash.size);
        // Never quarantine our own executable (Hash/Scan this
        // app makes it the tempting last_scan target).
        if let Ok(exe) = std::env::current_exe() {
            let same = path == exe
                || std::fs::canonicalize(&path)
                    .ok()
                    .zip(std::fs::canonicalize(&exe).ok())
                    .is_some_and(|(a, b)| a == b);
            if same {
                self.quarantine_arm = None;
                self.open_dialog(Dialog::Info {
                    title: "Quarantine refused".into(),
                    body: "That is this app's own executable; quarantining it would break the Security Center. Drop a different file to quarantine it.".into(),
                });
                return;
            }
        }
        let Some(dir) = self
            .state_dir
            .as_deref()
            .map(PersistedState::quarantine_dir)
        else {
            self.open_dialog(Dialog::Info {
                title: "Quarantine unavailable".into(),
                body: "No private state directory is available, so quarantined files have nowhere safe to be held. Crabby will not use a shared temporary directory for malware bytes.".into(),
            });
            return;
        };
        // Re-hash and compare: the file checked is the file
        // moved, or nothing moves.
        match hash_file(&path) {
            Ok(h) if h.sha256 == expected_hash && h.size == expected_size => {}
            Ok(_) => {
                self.quarantine_arm = None;
                self.last_scan = None;
                self.status = format!(
                    "{} changed since it was checked; nothing was quarantined. Check it again first.",
                    sanitize_display(&path.to_string_lossy(), 256)
                );
                return;
            }
            Err(e) => {
                self.quarantine_arm = None;
                self.status = e;
                return;
            }
        }
        let now = now_unix();
        let armed = self
            .quarantine_arm
            .as_ref()
            .is_some_and(|(p, h, size, expiry, armed_at)| {
                // Minimum arm age: a double-click must not
                // confirm before the path/hash warning can be
                // read (same-second confirm is ignored, arm
                // stays live).
                *p == path
                    && *h == expected_hash
                    && *size == expected_size
                    && now < *expiry
                    && now > *armed_at
            });
        if !armed {
            self.quarantine_arm = Some((
                path.clone(),
                expected_hash.clone(),
                expected_size,
                now + 120,
                now,
            ));
            self.status = format!(
                "Click Confirm quarantine within 120 seconds to quarantine {} (SHA-256 {}).",
                sanitize_display(&path.to_string_lossy(), 256),
                short_hash(&expected_hash)
            );
            return;
        }
        self.quarantine_arm = None;
        // Reserve BOTH entries (intent + outcome) under the
        // count and serialized-byte caps before anything
        // moves. The old count-only check passed a byte-full
        // log, the intent append dropped silently, persist
        // succeeded on the unchanged log, and the file moved
        // unaudited.
        if !self.audit.can_append_n(2) {
            self.open_dialog(Dialog::Info {
                title: "Quarantine refused".into(),
                body: "The audit log is full, so this quarantine could not be recorded; nothing was moved.".into(),
            });
            return;
        }
        if !self.audit.append_local(
            "security.quarantine.intent",
            &path.to_string_lossy(),
            &format!("sha256 {expected_hash} size {expected_size}"),
        ) {
            self.open_dialog(Dialog::Info {
                title: "Quarantine refused".into(),
                body: "The audit log is full, so this quarantine could not be recorded; nothing was moved.".into(),
            });
            return;
        }
        if !self.persist() {
            let why = self.status.clone();
            self.open_dialog(Dialog::Info {
                title: "Quarantine refused".into(),
                body: format!(
                    "Security state could not be saved before the move, so the file was not quarantined. {why}"
                ),
            });
            return;
        }
        match self
            .quarantine
            .quarantine_file(&path, &dir, "quarantined from Security Center")
        {
            Ok(id) => {
                self.recount_held();
                // Reserved up front, so this records; if it
                // somehow does not, say so loudly — the file
                // has moved and only the intent entry stands.
                let recorded = self.audit.append_local(
                    "security.quarantine.add",
                    &path.to_string_lossy(),
                    &format!("entry {id}"),
                );
                self.status = format!(
                    "Quarantined as entry {id} in {}.{}",
                    sanitize_display(&dir.to_string_lossy(), 256),
                    if recorded {
                        ""
                    } else {
                        " WARNING: the audit log filled before the outcome could be recorded; only the intent entry stands."
                    }
                );
                if !self.persist() && !self.persist() {
                    // Registry re-save attempted; surface the
                    // residual prominently (see method doc).
                    let why = self.status.clone();
                    self.status = format!(
                        "WARNING: quarantined as entry {id} but the registry save failed; the file is held in {} and may be orphaned on restart. {why}",
                        sanitize_display(&dir.to_string_lossy(), 256)
                    );
                    self.open_dialog(Dialog::Info {
                        title: "Quarantined, but registry save failed".into(),
                        body: format!(
                            "The file was moved into quarantine as entry {id} ({}), but saving the quarantine registry failed twice, so a restart may not list it. Do not delete the quarantine directory; the intent and hash are in the audit log. {why}",
                            sanitize_display(&dir.to_string_lossy(), 256)
                        ),
                    });
                }
            }
            Err(e) => {
                // Some errors record an entry first (original
                // could not be removed, sync failure): persist
                // whatever registry state resulted.
                self.recount_held();
                let recorded = self.audit.append_local(
                    "security.quarantine.failed",
                    &path.to_string_lossy(),
                    &e,
                );
                self.persist();
                if !recorded {
                    self.status =
                        "WARNING: the audit log filled before the failed quarantine could be recorded; only the intent entry stands."
                            .into();
                }
                self.open_dialog(Dialog::Info {
                    title: "Quarantine refused".into(),
                    body: e,
                });
            }
        }
    }
    fn toggle_privacy(&mut self, id: &'static str) {
        let cur = self.privacy.get(id).map(|t| t.enabled).unwrap_or(false);
        // Turning a toggle ON can widen exposure (agent-api
        // above all): gate it on audit capacity. Turning one
        // OFF only narrows exposure and proceeds regardless,
        // with the unaudited warning below.
        if !cur && !self.audit_ready("turning this setting on") {
            return;
        }
        match self.privacy.set(id, !cur) {
            Ok(_) => {
                let t = self.privacy.get(id).unwrap();
                let (label, source, enabled) = (t.label, t.source, t.enabled);
                let recorded = self.audit.append_local(
                    "security.privacy.set",
                    id,
                    if enabled { "on" } else { "off" },
                );
                if !recorded && enabled {
                    // Gated above, so unreachable in practice;
                    // never leave an unaudited enable standing.
                    let _ = self.privacy.set(id, false);
                    self.status =
                        "The audit log is full, so turning this setting on was refused and rolled back; nothing was changed."
                            .into();
                    self.persist();
                    return;
                }
                self.status = if source == ToggleSource::SystemModel {
                    format!(
                        "\"{}\" recorded as a model only; change it in system settings to apply.",
                        label
                    )
                } else {
                    format!(
                        "\"{}\" is now {}.",
                        label,
                        if enabled { "on" } else { "off" }
                    )
                };
                if !recorded {
                    self.status = format!(
                        "{} (WARNING: the audit log is full, so this could not be recorded.)",
                        self.status.trim_end_matches('.')
                    );
                }
                if id == "agent-api" {
                    self.report = probe_all_with_agent_api(
                        &self.policy,
                        &self.engine,
                        self.agent_api_enabled(),
                    );
                }
                self.persist();
            }
            Err(e) => {
                self.open_dialog(Dialog::Info {
                    title: "Locked setting".into(),
                    body: e,
                });
            }
        }
    }
    fn toggle_scope(&mut self, scope: AgentScope) {
        // Non-delegable scope: explain in the status line; no
        // confirmation dialog for something that can never be
        // granted.
        if !scope.delegable() {
            self.status = format!(
                "{} ({}) can never be delegated to an agent; it stays under your direct control.",
                scope.label(),
                scope.id()
            );
            return;
        }
        let now = now_unix() as i64;
        if self.policy.is_granted_at(scope, now) {
            if let Err(e) = self.policy.set_granted(scope, false) {
                self.status = format!("Could not revoke agent scope {}: {e}", scope.id());
                return;
            }
            self.status = format!("Revoked agent scope {}.", scope.id());
            // Revoke proceeds even on a full log (blocking it
            // would keep the grant); warn if unrecorded.
            self.audit_or_warn("security.permissions.revoke", scope.id(), "revoked by user");
            self.report =
                probe_all_with_agent_api(&self.policy, &self.engine, self.agent_api_enabled());
            self.persist();
        } else if scope.is_write() {
            // Granting (or re-granting an expired) write access
            // always goes through an opaque confirmation dialog
            // first, expiring in 120 seconds.
            self.open_dialog(Dialog::ConfirmGrant(scope, now_unix() + 120, now_unix()));
        } else {
            if !self.audit_ready("granting this agent scope") {
                return;
            }
            match self.policy.set_granted(scope, true) {
                Ok(()) => {
                    if !self.audit.append_local(
                        "security.permissions.grant",
                        scope.id(),
                        "granted by user",
                    ) {
                        let _ = self.policy.set_granted(scope, false);
                        self.status =
                            "The audit log is full, so the grant was refused and rolled back; nothing was granted."
                                .into();
                        self.persist();
                        return;
                    }
                    self.status = format!(
                        "Granted {}. It takes effect only while the Agent API privacy toggle is on.",
                        scope.id()
                    );
                    self.report = probe_all_with_agent_api(
                        &self.policy,
                        &self.engine,
                        self.agent_api_enabled(),
                    );
                    self.persist();
                }
                Err(e) => self.open_dialog(Dialog::Info {
                    title: "Cannot grant".into(),
                    body: e,
                }),
            }
        }
    }
    /// Submit the open TOTP form through the landed core and
    /// report the outcome. Success closes the dialog; failure
    /// keeps it open with the message (secret fields are
    /// already wiped by the form on every outcome). The audit
    /// entry carries only the entry id and a fixed label.
    fn submit_totp_form(&mut self) {
        let mode = match &self.dialog {
            Some(Dialog::Totp(form)) => form.mode(),
            _ => return,
        };
        // Enroll writes a secret; verify consumes a code.
        // Neither proceeds unaudited.
        if !self.audit_ready("this authenticator action") {
            return;
        }
        let Some(Dialog::Totp(form)) = &mut self.dialog else {
            return;
        };
        let message = form.submit(self.state_dir.as_deref(), now_unix());
        let entry_label = message
            .entry_id()
            .map(|id| format!("entry {id}"))
            .unwrap_or_else(|| "entry unknown".into());
        let recorded = self.audit.append_local(
            match mode {
                totp_gui::TotpFormMode::Enroll => "security.totp.enroll",
                totp_gui::TotpFormMode::Verify => "security.totp.verify",
            },
            &entry_label,
            message.audit_label(),
        );
        self.status = totp_message_text(&message);
        if !recorded {
            self.status = format!(
                "{} (WARNING: the audit log filled before this could be recorded.)",
                self.status.trim_end_matches('.')
            );
        }
        self.persist();
        if message.is_success() {
            self.dialog = None;
        }
    }
    /// Submit the open vault create/unlock form. Unlike TOTP,
    /// success keeps the dialog open: it becomes the unlocked
    /// panel (entry summaries, add-entry fields, Lock). The
    /// audit entry carries only a fixed action and the form's
    /// fixed label — never a password, secret, or entry title.
    /// The page header is refreshed after a create (and after
    /// an unlock, which may have re-sealed with upgraded KDF
    /// parameters) so the vault card reflects the file on disk.
    fn submit_vault_form(&mut self) {
        let mode = match &self.dialog {
            Some(Dialog::Vault(form)) => form.mode(),
            _ => return,
        };
        if !self.audit_ready("this vault action") {
            return;
        }
        let Some(Dialog::Vault(form)) = &mut self.dialog else {
            return;
        };
        let message = form.submit(self.state_dir.as_deref(), now_unix());
        let recorded = self.audit.append_local(
            match mode {
                vault_gui::VaultFormMode::Create => "security.vault.create",
                vault_gui::VaultFormMode::Unlock => "security.vault.unlock",
            },
            "vault",
            message.audit_label(),
        );
        self.status = vault_message_text(&message);
        if !recorded {
            self.status = format!(
                "{} (WARNING: the audit log filled before this could be recorded.)",
                self.status.trim_end_matches('.')
            );
        }
        self.persist();
        if message.is_success() {
            self.vault_header = read_vault_header(self.state_dir.as_deref());
        }
    }
    /// Add one entry from the unlocked panel, or save the
    /// in-progress edit when one is loaded into the fields.
    /// Success keeps the panel open with refreshed summaries;
    /// the audit entry names only the entry id and a fixed
    /// label — never a title or secret.
    fn add_vault_entry(&mut self) {
        let editing = match &self.dialog {
            Some(Dialog::Vault(form)) => form.editing_id().is_some(),
            _ => return,
        };
        if !self.audit_ready("this vault change") {
            return;
        }
        let Some(Dialog::Vault(form)) = &mut self.dialog else {
            return;
        };
        let message = if editing {
            form.save_edit(self.state_dir.as_deref(), now_unix())
        } else {
            form.add_entry(self.state_dir.as_deref(), now_unix())
        };
        let target = match &message {
            vault_gui::VaultFormMessage::Added(id) | vault_gui::VaultFormMessage::Edited(id) => {
                format!("entry {id}")
            }
            _ => "vault".into(),
        };
        let recorded = self.audit.append_local(
            if editing {
                "security.vault.edit"
            } else {
                "security.vault.add"
            },
            &target,
            message.audit_label(),
        );
        self.status = vault_message_text(&message);
        if !recorded {
            self.status = format!(
                "{} (WARNING: the audit log filled before this could be recorded.)",
                self.status.trim_end_matches('.')
            );
        }
        self.persist();
        if message.is_success() {
            self.vault_header = read_vault_header(self.state_dir.as_deref());
        }
    }
    /// Reveal or re-mask the selected entry's secret. The
    /// audit entry carries only the entry id and the fixed
    /// revealed/hidden label; the secret itself is rendered
    /// for 15 seconds and never logged or announced.
    fn toggle_vault_reveal(&mut self) {
        let now = now_unix();
        let (id, revealed) = match &self.dialog {
            Some(Dialog::Vault(form)) => match form.selected_id() {
                Some(id) => (id, form.is_revealed(id, now)),
                None => return,
            },
            _ => return,
        };
        // Revealing a secret never proceeds unaudited;
        // hiding one always proceeds (warn if unrecorded).
        if !revealed && !self.audit_ready("revealing this secret") {
            return;
        }
        let Some(Dialog::Vault(form)) = &mut self.dialog else {
            return;
        };
        let message = if revealed {
            form.hide_secret()
        } else {
            Some(form.reveal_entry(id, now))
        };
        if let Some(message) = message {
            self.status = vault_message_text(&message);
            self.audit_or_warn(
                "security.vault.reveal",
                &format!("entry {id}"),
                message.audit_label(),
            );
            self.persist();
        }
    }
    fn begin_edit_vault_entry(&mut self) {
        if let Some(Dialog::Vault(form)) = &mut self.dialog {
            if let Some(id) = form.selected_id() {
                form.begin_edit(id, now_unix());
            }
        }
    }
    fn request_delete_vault_entry(&mut self) {
        if let Some(Dialog::Vault(form)) = &mut self.dialog {
            if let Some(id) = form.selected_id() {
                form.request_delete(id, now_unix());
            }
        }
    }
    /// Confirm the armed deletion. The audit entry names
    /// only the entry id and a fixed label.
    fn confirm_delete_vault_entry(&mut self) {
        let pending = match &self.dialog {
            Some(Dialog::Vault(form)) => form.pending_delete_id(),
            _ => return,
        };
        if !self.audit_ready("deleting this vault entry") {
            return;
        }
        let Some(Dialog::Vault(form)) = &mut self.dialog else {
            return;
        };
        let message = form.confirm_delete(self.state_dir.as_deref(), now_unix());
        let target = pending
            .map(|id| format!("entry {id}"))
            .unwrap_or_else(|| "vault".into());
        self.status = vault_message_text(&message);
        self.audit_or_warn("security.vault.delete", &target, message.audit_label());
        self.persist();
        if message.is_success()
            || !matches!(&self.dialog, Some(Dialog::Vault(f)) if f.is_unlocked())
        {
            self.vault_header = read_vault_header(self.state_dir.as_deref());
        }
    }
    /// Drive vault time-based state on every event-loop wake:
    /// reveal re-mask at 15 seconds and idle auto-lock at
    /// 5 minutes, even if the dialog was left untouched.
    /// Returns whether anything changed (so the frame
    /// redraws). Auto-lock keeps the dialog open as a fresh
    /// unlock form; both events audit fixed labels only.
    fn vault_tick(&mut self) -> bool {
        if let Some(Dialog::Totp(form)) = &mut self.dialog {
            if form.tick(now_unix()) {
                self.status =
                    "Typed authenticator secrets expired after 120 seconds and were wiped.".into();
                return true;
            }
            return false;
        }
        let Some(Dialog::Vault(form)) = &mut self.dialog else {
            return false;
        };
        let Some(message) = form.tick(now_unix()) else {
            return false;
        };
        // Auto-lock / re-mask only reduce exposure: they
        // proceed on a full log, with the warning surfaced.
        let audit_entry = match &message {
            vault_gui::VaultFormMessage::AutoLocked => {
                self.vault_header = read_vault_header(self.state_dir.as_deref());
                Some(("security.vault.auto_lock", "vault".to_string()))
            }
            vault_gui::VaultFormMessage::SecretHidden(id) => {
                Some(("security.vault.reveal", format!("entry {id}")))
            }
            _ => None,
        };
        self.status = vault_message_text(&message);
        if let Some((action, target)) = audit_entry {
            self.audit_or_warn(action, &target, message.audit_label());
        }
        self.persist();
        true
    }
    /// Lock the open vault and close its dialog. Dropping the
    /// form wipes its secret fields; the header refresh makes
    /// the vault card show the sealed file as locked again.
    fn lock_vault(&mut self) {
        let Some(Dialog::Vault(form)) = &mut self.dialog else {
            return;
        };
        let message = form.lock();
        self.status = vault_message_text(&message);
        self.audit_or_warn("security.vault.lock", "vault", message.audit_label());
        self.persist();
        self.dialog = None;
        self.vault_header = read_vault_header(self.state_dir.as_deref());
    }
    /// Expire a stale grant confirmation or quarantine arm
    /// even if the window sits untouched, so neither warning
    /// outlives its 120-second window. Returns whether
    /// anything changed; the event loop swallows the event
    /// that arrived on the expiry wake so it cannot land on
    /// the page behind a just-closed dialog.
    fn stale_confirm_tick_at(&mut self, now: u64) -> bool {
        if let Some(Dialog::ConfirmGrant(scope, expires_at, issued_at)) = &self.dialog {
            if grant_confirmation_expired(*issued_at, *expires_at, now) {
                let scope = *scope;
                self.dialog = None;
                self.status = format!(
                    "Grant confirmation for {} expired after 120 seconds; nothing was granted. Click the scope again to retry.",
                    scope.id()
                );
                return true;
            }
        }
        if let Some((_, _, _, expiry, _)) = &self.quarantine_arm {
            if now >= *expiry {
                self.quarantine_arm = None;
                self.status =
                    "Quarantine confirmation expired after 120 seconds; nothing was moved. Check the file again to retry."
                        .into();
                return true;
            }
        }
        false
    }
    fn confirm_dialog(&mut self) {
        if let Some((scope, expires_at, issued_at)) = take_grant_confirmation(&mut self.dialog) {
            if grant_confirmation_expired(issued_at, expires_at, now_unix()) {
                self.status = format!(
                    "Grant confirmation for {} expired after 120 seconds; nothing was granted. Click the scope again to retry.",
                    scope.id()
                );
                return;
            }
            if !self.audit_ready("granting this write scope") {
                return;
            }
            match self.policy.set_granted(scope, true) {
                Ok(()) => {
                    if !self.audit.append_local(
                        "security.permissions.grant",
                        scope.id(),
                        "write scope granted after confirmation",
                    ) {
                        let _ = self.policy.set_granted(scope, false);
                        self.status =
                            "The audit log is full, so the grant was refused and rolled back; nothing was granted."
                                .into();
                        self.persist();
                        return;
                    }
                    self.status = format!(
                        "Granted write scope {}. Each agent action still needs your confirmation.",
                        scope.id()
                    );
                    self.report = probe_all_with_agent_api(
                        &self.policy,
                        &self.engine,
                        self.agent_api_enabled(),
                    );
                    self.persist();
                }
                Err(e) => self.status = e,
            }
        }
    }
}

impl Drop for App {
    fn drop(&mut self) {
        // Closing the window must not leave the generated
        // password (or a status line naming a quarantine
        // target) in freed heap memory.
        self.clear_generated_password();
        wipe_string(&mut self.status);
        wipe_string(&mut self.last_announced);
    }
}

/// A grant confirmation is live only inside
/// `[issued_at, expires_at)`: a future issued stamp means
/// the clock rolled back after presentation, and the window
/// must not stretch by the rollback amount.
fn grant_confirmation_expired(issued_at: u64, expires_at: u64, now: u64) -> bool {
    now < issued_at || now >= expires_at
}

/// Take a pending grant confirmation out of the dialog slot.
/// An Info dialog is dismissed (its "Got it" button); a
/// TOTP/vault form is put back untouched — confirming must
/// never silently drop a form (closing an unlocked vault
/// without its audited lock, or wiping typed secrets).
fn take_grant_confirmation(dialog: &mut Option<Dialog>) -> Option<(AgentScope, u64, u64)> {
    match dialog.take() {
        Some(Dialog::ConfirmGrant(scope, expires_at, issued_at)) => {
            Some((scope, expires_at, issued_at))
        }
        Some(Dialog::Info { .. }) => None,
        other => {
            *dialog = other;
            None
        }
    }
}

/// Only a grant confirmation has a Cancel button; an Info
/// dialog draws just "Got it", so its cancel slot must not
/// be a live (invisible) hit target.
fn dialog_has_cancel(dialog: &Option<Dialog>) -> bool {
    matches!(dialog, Some(Dialog::ConfirmGrant(_, _, _)))
}

/// Display text for a TOTP form outcome. Detail text stays
/// English like the probe evidence (see `i18n`); it never
/// contains the password, code, or secret.
fn totp_message_text(message: &totp_gui::TotpFormMessage) -> String {
    use totp_gui::TotpFormMessage as M;
    match message {
        M::Enrolled(id) => format!("TOTP verification enrolled for vault entry {id}."),
        M::Accepted(id) => format!("TOTP code accepted for vault entry {id}."),
        M::Rejected(id) => format!("TOTP code rejected for vault entry {id}."),
        M::Replay(id) => {
            format!("TOTP code already used for vault entry {id}; replay refused.")
        }
        M::LockedOut {
            entry_id,
            retry_after_secs,
        } => format!(
            "Too many failed TOTP attempts for vault entry {entry_id}; try again in {retry_after_secs}s."
        ),
        M::InvalidEntryId => "Enter the numeric vault entry ID.".into(),
        M::PasswordRequired => "Enter the master password.".into(),
        M::InvalidCode => "Enter the 6 to 8 digit code from your authenticator.".into(),
        M::NoStateDir => {
            "No private state directory is available, so the vault cannot be opened here.".into()
        }
        M::Failed(e) => format!("TOTP refused: {e}"),
    }
}

/// Display text for a vault form outcome. Detail text stays
/// English like the probe evidence (see `i18n`); it never
/// contains a password, an entry secret, or an entry title.
fn vault_message_text(message: &vault_gui::VaultFormMessage) -> String {
    use vault_gui::VaultFormMessage as M;
    match message {
        M::Created => {
            "Vault created and unlocked. Secrets stay masked unless you reveal one; it auto-locks after 5 minutes idle."
                .into()
        }
        M::Unlocked(count) => format!(
            "Vault unlocked. {} stored; secrets stay masked unless you reveal one, and it auto-locks after 5 minutes idle.",
            if *count == 1 {
                "1 entry".to_string()
            } else {
                format!("{count} entries")
            }
        ),
        M::Added(id) => format!("Entry {id} added and sealed. Its secret is masked."),
        M::Revealed(id) => {
            format!("Secret for entry {id} shown for 15 seconds, then re-masked.")
        }
        M::SecretHidden(id) => format!("Secret for entry {id} hidden again."),
        M::Edited(id) => format!("Entry {id} edited and sealed."),
        M::Deleted(id) => format!("Entry {id} deleted and the vault re-sealed."),
        M::Locked => "Vault locked.".into(),
        M::AutoLocked => {
            "Vault auto-locked after 5 minutes idle. Enter the master password to unlock."
                .into()
        }
        M::PasswordRequired => "Enter the master password.".into(),
        M::PasswordTooShort => "That master password is too short; use a longer passphrase.".into(),
        M::PasswordMismatch => "The two master passwords do not match.".into(),
        M::TitleRequired => "Enter a title for the entry.".into(),
        M::SecretRequired => "Enter the secret for the entry.".into(),
        M::NoStateDir => {
            "No private state directory is available, so the vault cannot be opened here.".into()
        }
        M::AlreadyExists => {
            "A vault already exists here; unlock it instead of creating over it.".into()
        }
        M::LockedElsewhere => {
            "This vault is open in another CrabbyFiles window; nothing was read or changed here. Lock or close it there, then retry."
                .into()
        }
        M::Failed(e) => format!("Vault refused: {e}"),
    }
}

// ---------- layout ----------
struct Layout {
    sidebar: Rect,
    nav: [Rect; 5],
    content: Rect,
    accent_btn: Rect,
    theme_btns: [Rect; 3],
    refresh_btn: Rect,
    about_btn: Rect,
    status_bar: Rect,
}

/// Content caps at 1720 and centres on desktop widths; the
/// navy sidebar is sidebar_token(248) (248 at 100% density).
/// Laptop widths use the full frame.
fn layout_content(w: f32, h: f32) -> Layout {
    let sidebar_w = sidebar_token(248.0);
    let sidebar = Rect::new(0.0, 0.0, sidebar_w, h);
    let mut nav = [Rect::ZERO; 5];
    for (i, r) in nav.iter_mut().enumerate() {
        *r = Rect::new(
            space_token(16.0),
            132.0 + i as f32 * row_pitch::NAV_TALL,
            sidebar_w - space_token(32.0),
            control_token(46.0),
        );
    }
    let avail = (w - sidebar_w - space_token(48.0)).max(320.0);
    let cw = avail.min(content::STANDARD);
    let cx = sidebar_w + space_token(24.0) + (avail - cw) / 2.0;
    let content = Rect::new(cx, 0.0, cw, h);
    let refresh_btn = Rect::new(content.right() - 92.0, 20.0, 92.0, control_token(36.0));
    let tx = refresh_btn.x() - space_token(12.0) - 192.0;
    let theme_btns = [
        Rect::new(tx, 20.0, 64.0, control_token(36.0)),
        Rect::new(tx + 64.0, 20.0, 64.0, control_token(36.0)),
        Rect::new(tx + 128.0, 20.0, 64.0, control_token(36.0)),
    ];
    Layout {
        sidebar,
        nav,
        content,
        accent_btn: Rect::new(tx - 36.0 - space_token(12.0), 20.0, 36.0, 36.0),
        theme_btns,
        refresh_btn,
        about_btn: Rect::new(
            space_token(16.0),
            h - 116.0,
            248.0 - space_token(32.0),
            control_token(40.0),
        ),
        status_bar: Rect::new(content.x(), h - 40.0, content.width(), 28.0),
    }
}

fn status_color(kind: ThemeKind, s: Status) -> Color {
    let (good, warn, danger, grey, _info) = sem(kind);
    match s {
        Status::Protected => good,
        Status::Attention => warn,
        Status::AtRisk => danger,
        Status::Unknown => grey,
        Status::NotAvailable => grey,
    }
}

// ---------- vector icons (no emojis, no icon font) ----------
fn icon_shield(p: &mut Painter, cx: f32, cy: f32, r: f32, color: Color) {
    let pts = [
        Point::new(cx, cy - r),
        Point::new(cx + r * 0.82, cy - r * 0.62),
        Point::new(cx + r * 0.82, cy + r * 0.15),
        Point::new(cx, cy + r),
        Point::new(cx - r * 0.82, cy + r * 0.15),
        Point::new(cx - r * 0.82, cy - r * 0.62),
    ];
    p.polygon(&pts, color);
}
fn icon_check(p: &mut Painter, cx: f32, cy: f32, r: f32, color: Color) {
    p.line(
        Point::new(cx - r * 0.55, cy + r * 0.05),
        Point::new(cx - r * 0.12, cy + r * 0.5),
        stroke::CHECK,
        color,
    );
    p.line(
        Point::new(cx - r * 0.12, cy + r * 0.5),
        Point::new(cx + r * 0.6, cy - r * 0.45),
        stroke::CHECK,
        color,
    );
}
fn icon_warn(p: &mut Painter, cx: f32, cy: f32, r: f32, color: Color) {
    let pts = [
        Point::new(cx, cy - r * 0.85),
        Point::new(cx + r * 0.9, cy + r * 0.7),
        Point::new(cx - r * 0.9, cy + r * 0.7),
    ];
    p.polygon(&pts, color);
    p.line(
        Point::new(cx, cy - r * 0.25),
        Point::new(cx, cy + r * 0.3),
        stroke::CHECK,
        Color::WHITE,
    );
    p.circle(Point::new(cx, cy + r * 0.48), 1.6, Color::WHITE);
}
fn icon_status(kind: ThemeKind, p: &mut Painter, cx: f32, cy: f32, s: Status) {
    let c = status_color(kind, s);
    match s {
        Status::Protected => {
            p.circle(Point::new(cx, cy), 11.0, c);
            icon_check(p, cx, cy, icon_token(8.0), Color::WHITE);
        }
        Status::Attention => icon_warn(p, cx, cy, icon_token(12.0), c),
        Status::AtRisk => {
            p.circle(Point::new(cx, cy), 11.0, c);
            p.line(
                Point::new(cx - 4.5, cy - 4.5),
                Point::new(cx + 4.5, cy + 4.5),
                stroke::GLYPH_HEAVY,
                Color::WHITE,
            );
            p.line(
                Point::new(cx + 4.5, cy - 4.5),
                Point::new(cx - 4.5, cy + 4.5),
                stroke::GLYPH_HEAVY,
                Color::WHITE,
            );
        }
        Status::Unknown | Status::NotAvailable => {
            p.circle_border(Point::new(cx, cy), 10.5, stroke::FOCUS, c);
            p.line(
                Point::new(cx, cy - 4.5),
                Point::new(cx, cy + 1.5),
                stroke::CHECK,
                c,
            );
            p.circle(Point::new(cx, cy + 4.8), 1.6, c);
        }
    }
}
fn icon_category(p: &mut Painter, cat: Category, cx: f32, cy: f32, color: Color) {
    match cat {
        Category::Firewall => {
            // Brick wall.
            for row in 0..3 {
                let y = cy - 9.0 + row as f32 * 7.0;
                let off = if row % 2 == 0 { 0.0 } else { 6.0 };
                for col in 0..3 {
                    let x = cx - 13.0 + off + col as f32 * 9.0;
                    if x + 8.0 <= cx + 14.0 {
                        p.rounded_rect(Rect::new(x, y, 8.0, 5.5), 1.5, color);
                    }
                }
            }
        }
        Category::Updates => {
            // Circular arrow (arc segments + head).
            let mut prev: Option<Point> = None;
            for i in 0..=20 {
                let a = -0.4 + (i as f32 / 20.0) * 4.6;
                let pt = Point::new(cx + a.cos() * 10.0, cy + a.sin() * 10.0);
                if let Some(pr) = prev {
                    p.line(pr, pt, stroke::CHECK, color);
                }
                prev = Some(pt);
            }
            let tip = Point::new(cx + (-0.4f32).cos() * 10.0, cy + (-0.4f32).sin() * 10.0);
            p.polygon(
                &[
                    tip,
                    Point::new(tip.x - 7.0, tip.y - 1.0),
                    Point::new(tip.x - 1.0, tip.y + 7.0),
                ],
                color,
            );
        }
        Category::DiskEncryption => {
            // Padlock.
            p.circle_border(Point::new(cx, cy - 4.0), 6.5, stroke::GLYPH_HEAVY, color);
            p.rounded_rect(Rect::new(cx - 10.0, cy - 4.0, 20.0, 15.0), 3.0, color);
            p.circle(Point::new(cx, cy + 2.5), 2.6, Color::WHITE);
            p.line(
                Point::new(cx, cy + 4.0),
                Point::new(cx, cy + 7.5),
                stroke::GLYPH_HEAVY,
                Color::WHITE,
            );
        }
        Category::Account => {
            p.circle(Point::new(cx, cy - 5.0), 6.0, color);
            p.polygon(
                &[
                    Point::new(cx - 11.0, cy + 11.0),
                    Point::new(cx - 8.0, cy + 2.0),
                    Point::new(cx + 8.0, cy + 2.0),
                    Point::new(cx + 11.0, cy + 11.0),
                ],
                color,
            );
        }
        Category::AppPermissions => {
            for dx in [-11.0, 1.0] {
                for dy in [-11.0, 1.0] {
                    p.rounded_rect(Rect::new(cx + dx, cy + dy, 10.0, 10.0), 2.5, color);
                }
            }
        }
        Category::AgentApi => {
            // Agent head: antenna + rounded rect + eyes.
            p.line(
                Point::new(cx, cy - 8.0),
                Point::new(cx, cy - 14.0),
                stroke::CHECK,
                color,
            );
            p.circle(Point::new(cx, cy - 15.5), 2.6, color);
            p.rounded_rect(
                Rect::new(cx - 12.0, cy - 8.0, 24.0, 19.0),
                radius_token(5.0),
                color,
            );
            p.circle(Point::new(cx - 5.0, cy), 2.2, Color::WHITE);
            p.circle(Point::new(cx + 5.0, cy), 2.2, Color::WHITE);
            p.line(
                Point::new(cx - 5.0, cy + 6.0),
                Point::new(cx + 5.0, cy + 6.0),
                stroke::GLYPH_BOLD,
                Color::WHITE,
            );
        }
        Category::KernelHardening => {
            // CPU chip: body + pins + core.
            for i in -1..=1 {
                let o = i as f32 * 7.0;
                p.line(
                    Point::new(cx + o, cy - 14.0),
                    Point::new(cx + o, cy - 10.0),
                    stroke::GLYPH_BOLD,
                    color,
                );
                p.line(
                    Point::new(cx + o, cy + 10.0),
                    Point::new(cx + o, cy + 14.0),
                    stroke::GLYPH_BOLD,
                    color,
                );
                p.line(
                    Point::new(cx - 14.0, cy + o),
                    Point::new(cx - 10.0, cy + o),
                    stroke::GLYPH_BOLD,
                    color,
                );
                p.line(
                    Point::new(cx + 10.0, cy + o),
                    Point::new(cx + 14.0, cy + o),
                    stroke::GLYPH_BOLD,
                    color,
                );
            }
            p.rounded_rect(Rect::new(cx - 10.0, cy - 10.0, 20.0, 20.0), 3.0, color);
            p.rounded_rect(Rect::new(cx - 4.5, cy - 4.5, 9.0, 9.0), 2.0, Color::WHITE);
        }
        Category::Backup => {
            // Archive box with a restore arrow.
            p.rounded_rect(Rect::new(cx - 12.0, cy - 6.0, 24.0, 17.0), 3.0, color);
            p.rounded_rect(Rect::new(cx - 14.0, cy - 12.0, 28.0, 6.0), 2.0, color);
            p.line(
                Point::new(cx, cy + 7.0),
                Point::new(cx, cy - 1.0),
                stroke::CHECK,
                Color::WHITE,
            );
            p.polygon(
                &[
                    Point::new(cx, cy - 4.0),
                    Point::new(cx - 4.0, cy + 1.0),
                    Point::new(cx + 4.0, cy + 1.0),
                ],
                Color::WHITE,
            );
        }
        Category::MalwareScan => {
            icon_shield(p, cx, cy, icon_token(13.0), color);
            p.circle_border(
                Point::new(cx + 1.0, cy - 1.0),
                4.5,
                stroke::GLYPH_BOLD,
                Color::WHITE,
            );
            p.line(
                Point::new(cx + 4.5, cy + 2.5),
                Point::new(cx + 8.0, cy + 6.0),
                stroke::CHECK,
                Color::WHITE,
            );
        }
    }
}
fn icon_nav(p: &mut Painter, page: Page, cx: f32, cy: f32, color: Color) {
    match page {
        Page::Overview => icon_shield(p, cx, cy, icon_token(11.0), color),
        Page::Scan => icon_category(p, Category::MalwareScan, cx, cy, color),
        Page::Privacy => icon_category(p, Category::DiskEncryption, cx, cy, color),
        Page::Agent => icon_category(p, Category::AgentApi, cx, cy, color),
        Page::Vault => icon_category(p, Category::DiskEncryption, cx, cy, color),
    }
}

// ---------- drawing ----------
fn panel(app: &App, p: &mut Painter, r: Rect, radius: f32) {
    let t = &app.theme;
    let pal = app_palette(t.kind);
    if t.is_glass() {
        p.shadow(
            r,
            radius,
            elevation::CARD.offset(),
            elevation::CARD.blur,
            pal.shadow,
        );
        p.glass_panel(r, radius, pal.card, 6.0);
    } else {
        p.rounded_rect(r, radius, pal.card);
    }
    p.border(r, radius, stroke::HAIRLINE, pal.line);
}

fn pill(text: &Text, p: &mut Painter, label: &str, right: f32, cy: f32, color: Color) -> Rect {
    let w = text.width(label, type_token(12.0)) + space_token(38.0);
    let r = Rect::new(right - w, cy - 13.0, w, control_token(26.0));
    p.rounded_rect(r, radius_token(13.0), color.with_alpha(wash_alpha::PILL));
    p.border(
        r,
        radius_token(13.0),
        stroke::HAIRLINE,
        color.with_alpha(border_alpha::STANDARD),
    );
    p.circle(Point::new(r.x() + 13.0, cy), 4.0, color);
    text.draw(
        p,
        label,
        r.x() + space_token(22.0),
        cy + 4.5,
        type_token(12.0),
        color,
    );
    r
}

fn button(
    app: &App,
    text: &Text,
    p: &mut Painter,
    r: Rect,
    label: &str,
    filled: bool,
    enabled: bool,
) {
    let t = &app.theme;
    let hover = enabled && r.contains(app.hover);
    let pal = suite::palette(t.kind);
    let style = if !enabled {
        suite::Btn::Disabled
    } else if filled {
        suite::Btn::Accent
    } else {
        suite::Btn::Normal
    };
    let (ink, _) = suite::button_surface(
        p,
        r,
        style,
        &pal,
        suite::BtnState {
            hover,
            ..Default::default()
        },
    );
    text.draw_center(
        p,
        label,
        r.center().x,
        r.center().y + 5.0,
        type_token(13.5),
        ink,
    );
}

fn toggle_switch(
    p: &mut Painter,
    right: f32,
    cy: f32,
    on: bool,
    locked: bool,
    accent: Color,
    track_off: Color,
) {
    let r = Rect::new(right - 52.0, cy - 15.0, 52.0, control_token(30.0));
    let track = if on { accent } else { track_off };
    p.rounded_rect(
        r,
        radius_token(15.0),
        track.with_alpha(if locked { wash_alpha::LOCKED } else { 255 }),
    );
    let knob_x = if on { r.right() - 15.0 } else { r.x() + 15.0 };
    p.circle(Point::new(knob_x, cy), 11.0, Color::WHITE);
    if locked {
        // Tiny padlock dot on the knob: locked state is visible.
        p.circle(Point::new(knob_x, cy), 3.2, track_off);
    }
}

/// Register this frame's controls with accessible names/roles/
/// states and sync them into SuiteA11y (Tab order = registration
/// order; nav and theme are roving groups). When a dialog is
/// open only its buttons register, so focus cannot wander behind
/// the modal. Activation reuses `click` at the control centre,
/// so keyboard and pointer can never diverge.
fn register_a11y(app: &mut App, w: f32, h: f32) {
    app.hits.clear();
    if app.dialog.is_some() {
        if let Some(Dialog::Totp(form)) = &app.dialog {
            let d = totp_dialog_rect(form.mode(), w, h);
            for (field, rect) in totp_field_rects(form.mode(), d) {
                let (id, label) = match field {
                    totp_gui::TotpFormField::EntryId => {
                        ("totp:entry-id", tr(app.locale, "totp.entry_id"))
                    }
                    totp_gui::TotpFormField::Password => {
                        ("totp:password", tr(app.locale, "totp.master_password"))
                    }
                    totp_gui::TotpFormField::Code => ("totp:code", tr(app.locale, "totp.code")),
                };
                // Label only: field values (above all the
                // secrets) never enter the accessibility tree.
                app.hits.push_semantic(
                    rect,
                    id,
                    HitMeta::button(label)
                        .role(Role::TextField)
                        .selected(form.focus() == field),
                );
            }
            let (cancel, confirm) = buttons_for(d);
            app.hits.push_semantic(
                cancel,
                "dialog:cancel",
                HitMeta::button(tr(app.locale, "totp.cancel")),
            );
            app.hits.push_semantic(
                confirm,
                "dialog:confirm",
                HitMeta::button(tr(
                    app.locale,
                    match form.mode() {
                        totp_gui::TotpFormMode::Enroll => "totp.enroll",
                        totp_gui::TotpFormMode::Verify => "totp.verify",
                    },
                )),
            );
            app.a11y.sync_hits(&app.hits);
            return;
        }
        if let Some(Dialog::Vault(form)) = &app.dialog {
            let d = vault_dialog_rect(form, w, h);
            for (field, rect) in vault_field_rects(form, d) {
                let id = match field {
                    vault_gui::VaultFormField::Password => "vault:password",
                    vault_gui::VaultFormField::Confirm => "vault:confirm",
                    vault_gui::VaultFormField::Title => "vault:title",
                    vault_gui::VaultFormField::Username => "vault:username",
                    vault_gui::VaultFormField::Secret => "vault:secret",
                };
                // Label only: field values (above all the
                // password and secret) never enter the
                // accessibility tree.
                app.hits.push_semantic(
                    rect,
                    id,
                    HitMeta::button(vault_field_label(app.locale, field))
                        .role(Role::TextField)
                        .selected(form.focus() == field),
                );
            }
            let (cancel, confirm) = buttons_for(d);
            if form.is_unlocked() {
                // Entry rows and actions: labels name entry
                // ids only — never titles, usernames, and
                // above all never a revealed secret.
                for (id, rect) in vault_entry_row_rects(form, d) {
                    app.hits.push_semantic(
                        rect,
                        format!("vault:entry:{id}"),
                        HitMeta::button(format!("Select entry {id}"))
                            .selected(form.selected_id() == Some(id)),
                    );
                }
                let now = now_unix();
                let selected = form.selected_id();
                let (reveal, edit, delete) = vault_action_rects(d);
                let revealed = selected.is_some_and(|id| form.is_revealed(id, now));
                // Labels name the target entry id (never its
                // title/secret) so an assistive activation
                // cannot be a wrong-target confirm.
                let target = selected
                    .map(|id| format!(" entry {id}"))
                    .unwrap_or_default();
                app.hits.push_semantic(
                    reveal,
                    "vault:reveal",
                    HitMeta::button(format!(
                        "{}{target}",
                        tr(
                            app.locale,
                            if revealed {
                                "vault.hide"
                            } else {
                                "vault.reveal"
                            },
                        )
                    ))
                    .disabled(selected.is_none()),
                );
                app.hits.push_semantic(
                    edit,
                    "vault:edit",
                    HitMeta::button(format!("{}{target}", tr(app.locale, "vault.edit")))
                        .disabled(selected.is_none()),
                );
                app.hits.push_semantic(
                    delete,
                    "vault:delete",
                    HitMeta::button(format!("{}{target}", tr(app.locale, "vault.delete")))
                        .disabled(selected.is_none()),
                );
                if let Some(id) = form.pending_delete_id() {
                    let (keep, confirm_delete) = vault_delete_confirm_rects(d);
                    app.hits.push_semantic(
                        keep,
                        "vault:delete-keep",
                        HitMeta::button(format!(
                            "{} entry {id}",
                            tr(app.locale, "vault.keep_entry")
                        )),
                    );
                    app.hits.push_semantic(
                        confirm_delete,
                        "vault:delete-confirm",
                        HitMeta::button(format!(
                            "{} entry {id}",
                            tr(app.locale, "vault.delete_entry")
                        )),
                    );
                }
                app.hits.push_semantic(
                    vault_close_rect(d),
                    "vault:close",
                    HitMeta::button(tr(app.locale, "vault.close")),
                );
                app.hits.push_semantic(
                    cancel,
                    "vault:lock",
                    HitMeta::button(tr(app.locale, "vault.lock")),
                );
                app.hits.push_semantic(
                    confirm,
                    "vault:add",
                    HitMeta::button(tr(
                        app.locale,
                        if form.editing_id().is_some() {
                            "vault.save_entry"
                        } else {
                            "vault.add_entry"
                        },
                    )),
                );
            } else {
                app.hits.push_semantic(
                    cancel,
                    "dialog:cancel",
                    HitMeta::button(tr(app.locale, "totp.cancel")),
                );
                app.hits.push_semantic(
                    confirm,
                    "dialog:confirm",
                    HitMeta::button(tr(
                        app.locale,
                        match form.mode() {
                            vault_gui::VaultFormMode::Create => "vault.create",
                            vault_gui::VaultFormMode::Unlock => "vault.unlock",
                        },
                    )),
                );
            }
            app.a11y.sync_hits(&app.hits);
            return;
        }
        let (cancel, confirm) = dialog_buttons(w, h);
        match &app.dialog {
            Some(Dialog::ConfirmGrant(scope, _, _)) => {
                app.hits.push_semantic(
                    cancel,
                    "dialog:cancel",
                    HitMeta::button(format!("Cancel grant of {}", scope.label())),
                );
                app.hits.push_semantic(
                    confirm,
                    "dialog:confirm",
                    HitMeta::button(format!("Grant {}", scope.label())),
                );
            }
            // Info draws only "Got it": registering a Cancel
            // hit would create an invisible control.
            _ => {
                app.hits
                    .push_semantic(confirm, "dialog:confirm", HitMeta::button("Got it"));
            }
        }
        app.a11y.sync_hits(&app.hits);
        return;
    }
    let l = layout_content(w, h);
    for (i, page) in Page::ALL.into_iter().enumerate() {
        app.hits.push_semantic(
            l.nav[i],
            format!("nav:{}", i),
            HitMeta::button(page.label_in(app.locale))
                .selected(app.page == page)
                .group("nav"),
        );
    }
    for (i, name) in ["Light theme", "Dark theme", "Glass theme"]
        .into_iter()
        .enumerate()
    {
        app.hits.push_semantic(
            l.theme_btns[i],
            format!("theme:{}", i),
            HitMeta::button(name).group("theme"),
        );
    }
    app.hits.push_semantic(
        l.accent_btn,
        "accent",
        HitMeta::button(format!("Accent: {}", app.accent.name())),
    );
    app.hits.push_semantic(
        l.refresh_btn,
        "refresh",
        HitMeta::button(tr(app.locale, "refresh")),
    );
    app.hits.push_semantic(
        l.about_btn,
        "about",
        HitMeta::button(tr(app.locale, "about")),
    );
    match app.page {
        Page::Overview => {}
        Page::Scan => {
            let sl = scan_layout(&l);
            app.hits
                .push_semantic(sl.hash_btn, "scan:hash", HitMeta::button("Hash this app"));
            app.hits.push_semantic(
                sl.scan_btn,
                "scan:scan",
                HitMeta::button("Scan this app").disabled(!app.engine.is_available()),
            );
            let armed = app
                .quarantine_arm
                .as_ref()
                .is_some_and(|(_, _, _, expiry, _)| now_unix() < *expiry);
            app.hits.push_semantic(
                sl.quarantine_btn,
                "scan:quarantine",
                HitMeta::button(if armed {
                    "Confirm quarantine"
                } else {
                    "Quarantine checked file"
                })
                .disabled(app.last_scan.is_none()),
            );
        }
        Page::Privacy => {
            for (i, tog) in app.privacy.toggles().iter().enumerate() {
                app.hits.push_semantic(
                    privacy_row(&l, i),
                    format!("privacy:{}", tog.id),
                    HitMeta::button(tog.label).checked(tog.enabled),
                );
            }
        }
        Page::Agent => {
            // Rows from AgentScope::ALL, expiry-aware checked.
            let now = now_unix() as i64;
            for (i, scope) in AgentScope::ALL.into_iter().enumerate() {
                let perm = app.policy.permission(scope);
                let expired = perm.map(|p| p.is_expired_at(now)).unwrap_or(false);
                app.hits.push_semantic(
                    agent_scope_row(&l, i),
                    format!("scope:{}", scope.id()),
                    HitMeta::button(if expired {
                        format!("{} (expired)", scope.label())
                    } else {
                        scope.label().to_string()
                    })
                    .checked(app.policy.is_granted_at(scope, now)),
                );
            }
        }
        Page::Vault => {
            let vl = vault_layout(&l);
            let vault_unavailable = app.state_load_failed || app.state_dir.is_none();
            app.hits.push_semantic(
                vl.create_btn,
                "vault:create",
                HitMeta::button("Create vault").disabled(vault_unavailable),
            );
            app.hits.push_semantic(
                vl.unlock_btn,
                "vault:unlock",
                HitMeta::button("Unlock vault").disabled(vault_unavailable),
            );
            app.hits.push_semantic(
                vl.totp_enroll_btn,
                "vault:totp-enroll",
                HitMeta::button(tr(app.locale, "totp.enroll")),
            );
            app.hits.push_semantic(
                vl.totp_verify_btn,
                "vault:totp-verify",
                HitMeta::button(tr(app.locale, "totp.verify")),
            );
            app.hits.push_semantic(
                vl.passkey_btn,
                "vault:passkey",
                HitMeta::button("Add passkey"),
            );
            app.hits.push_semantic(
                vl.generate_btn,
                "vault:generate",
                HitMeta::button("Generate password"),
            );
        }
    }
    app.a11y.sync_hits(&app.hits);
}

/// Activate a registered control by id through the same click
/// path the pointer uses.
fn activate_a11y(app: &mut App, id: &str, w: f32, h: f32) {
    let center = app
        .hits
        .entries()
        .find(|(_, hid, _)| *hid == id)
        .map(|(r, _, _)| r.center());
    if let Some(c) = center {
        app.a11y.pointer_focus(id);
        click(app, c.x, c.y, w, h);
    }
}

/// Minimum window size the layout supports. Below it, draw a
/// warning and ignore clicks instead of rendering overlapping
/// controls that can be mis-clicked.
const MIN_WINDOW_W: f32 = breakpoint::MIN_W;
const MIN_WINDOW_H: f32 = breakpoint::MIN_H;

fn draw(app: &mut App, text: &Text, fb: &mut Framebuffer, w: f32, h: f32, scale: f32) {
    draw_clipped(app, text, fb, w, h, scale, None)
}

/// Full frame, optionally clipped to a damage rect (hover
/// repaint into the retained framebuffer).
fn draw_clipped(
    app: &mut App,
    text: &Text,
    fb: &mut Framebuffer,
    w: f32,
    h: f32,
    scale: f32,
    clip: Option<Rect>,
) {
    let pal = app_palette(app.theme.kind);
    if w < MIN_WINDOW_W || h < MIN_WINDOW_H {
        app.hits.clear();
        app.a11y.sync_hits(&app.hits);
        let mut p = Painter::new(fb);
        p.set_scale(scale);
        if let Some(c) = clip {
            p.push_clip(c);
        }
        p.rounded_rect_gradient(Rect::new(0.0, 0.0, w, h), 0.0, pal.bg_top, pal.bg_bottom);
        text.draw_center(
            &mut p,
            "Window too small — enlarge it to use Crabby Security Center safely.",
            w / 2.0,
            h / 2.0,
            type_token(15.0),
            pal.ink,
        );
        return;
    }
    register_a11y(app, w, h);
    let t = &app.theme;
    let l = layout_content(w, h);
    let (accent_fill, accent_ink) = app.accent.tokens(&pal);
    let mut p = Painter::new(fb);
    p.set_scale(scale);
    if let Some(c) = clip {
        p.push_clip(c);
    }
    p.rounded_rect_gradient(Rect::new(0.0, 0.0, w, h), 0.0, pal.bg_top, pal.bg_bottom);

    // Deep navy sidebar in every theme (shared sidebar token):
    // small 18px crab mark, no tile, coral-active nav.
    p.rounded_rect_gradient(l.sidebar, 0.0, pal.chrome, pal.chrome_bottom);
    suite::crab_mark(&mut p, Point::new(34.0, 36.0), icon_token(9.0), accent_fill);
    text.draw(
        &mut p,
        tr(app.locale, "title"),
        54.0,
        42.0,
        type_token(17.0),
        Color::WHITE,
    );
    text.draw(
        &mut p,
        tr(app.locale, "not_antivirus"),
        28.0,
        78.0,
        type_token(12.5),
        Color::WHITE.with_alpha(ink_alpha::SIDEBAR_BRIGHT),
    );
    text.draw(
        &mut p,
        tr(app.locale, "verified_note"),
        28.0,
        96.0,
        type_token(12.5),
        Color::WHITE.with_alpha(ink_alpha::SIDEBAR_BRIGHT),
    );
    for (i, page) in Page::ALL.into_iter().enumerate() {
        let r = l.nav[i];
        let active = app.page == page;
        let fade = app.hover_fades.fade(
            (0, i),
            !active && r.contains(app.hover) && app.dialog.is_none(),
        );
        if active {
            p.rounded_rect(r, radius_token(12.0), accent_fill);
        } else if fade > 0.001 {
            p.rounded_rect(r, radius_token(12.0), hover_fill(pal.teal_soft, fade));
        }
        let col = if active {
            pal.on_accent
        } else {
            Color::WHITE.with_alpha(ink_alpha::NAV)
        };
        icon_nav(&mut p, page, r.x() + 26.0, r.center().y, col);
        text.draw(
            &mut p,
            page.label_in(app.locale),
            r.x() + 50.0,
            r.center().y + 5.0,
            type_token(14.0),
            if active { pal.on_accent } else { Color::WHITE },
        );
        if page == Page::Overview {
            let sc = app.report.score;
            pill(
                text,
                &mut p,
                &format!("{}", sc.value),
                r.right() - space_token(10.0),
                r.center().y,
                status_color(
                    t.kind,
                    if sc.at_risk > 0 {
                        Status::AtRisk
                    } else if sc.attention > 0 {
                        Status::Attention
                    } else if sc.unverified > 0 || sc.missing_categories > 0 || sc.total == 0 {
                        Status::Unknown
                    } else {
                        Status::Protected
                    },
                ),
            );
        }
    }
    // Rail foot: host card + About.
    let foot = Rect::new(
        space_token(16.0),
        h - 168.0,
        248.0 - space_token(32.0),
        44.0,
    );
    p.rounded_rect(foot, radius_token(12.0), pal.teal_soft);
    text.draw(
        &mut p,
        &text.fit(
            &sanitize_display(&app.report.hostname, 256),
            type_token(12.5),
            188.0,
        ),
        28.0,
        foot.y() + 20.0,
        type_token(12.5),
        Color::WHITE,
    );
    text.draw(
        &mut p,
        &text.fit(
            &format!(
                "{} · {}",
                sanitize_display(&app.report.os, 128),
                tr(app.locale, "read_only_probes")
            ),
            type_token(11.5),
            188.0,
        ),
        28.0,
        foot.y() + 37.0,
        type_token(11.5),
        Color::WHITE.with_alpha(ink_alpha::SIDEBAR_BRIGHT),
    );
    button(
        app,
        text,
        &mut p,
        l.about_btn,
        tr(app.locale, "about"),
        false,
        true,
    );

    // Title + subtitle, command pill (accent | themes | Refresh).
    text.draw(
        &mut p,
        app.page.label_in(app.locale),
        l.content.x(),
        44.0,
        type_token(26.0),
        pal.ink,
    );
    text.draw(
        &mut p,
        &text.fit(
            tr(app.locale, app.page.subtitle_key()),
            type_token(13.0),
            (l.accent_btn.x() - l.content.x() - space_token(24.0)).max(80.0),
        ),
        l.content.x(),
        66.0,
        type_token(13.0),
        pal.muted,
    );
    draw_command_bar(app, text, &mut p, &l);

    if app.ui_state == UiState::Loading {
        draw_state(app, text, &mut p, &l);
    } else {
        match app.page {
            Page::Overview => draw_overview(app, text, &mut p, &l),
            Page::Scan => draw_scan(app, text, &mut p, &l),
            Page::Privacy => draw_privacy(app, text, &mut p, &l),
            Page::Agent => draw_agent(app, text, &mut p, &l),
            Page::Vault => draw_vault(app, text, &mut p, &l),
        }
        if app.ui_state != UiState::Normal {
            draw_state(app, text, &mut p, &l);
        }
    }
    let _ = accent_ink;
    // Footer status pill.
    let fr = Rect::new(
        l.status_bar.x(),
        l.status_bar.y() - 2.0,
        l.status_bar.width(),
        control_token(32.0),
    );
    p.rounded_rect(fr, radius_token(16.0), pal.card);
    p.border(fr, radius_token(16.0), stroke::HAIRLINE, pal.line);
    p.circle(Point::new(fr.x() + 18.0, fr.center().y), 4.0, accent_fill);
    text.draw(
        &mut p,
        &text.fit(
            &sanitize_display(&app.status, 512),
            type_token(12.5),
            fr.width() - space_token(44.0),
        ),
        fr.x() + 30.0,
        fr.center().y + 4.0,
        type_token(12.5),
        pal.muted,
    );
    if app.dialog.is_some() {
        draw_dialog(app, text, &mut p, w, h);
    }
    let suite_pal = suite::palette(t.kind);
    app.a11y.draw_focus_ring(&mut p, &suite_pal);
    if app.status != app.last_announced {
        let at_ms = now_unix().saturating_mul(1000);
        app.a11y.announce(
            sanitize_display(&app.status, 512),
            LiveRegion::Polite,
            at_ms,
        );
        app.last_announced = app.status.clone();
    }
}

fn draw_command_bar(app: &App, text: &Text, p: &mut Painter, l: &Layout) {
    let pal = app_palette_with_accent(app.theme.kind, app.accent);
    let accent_fill = pal.accent;
    let pill_r = Rect::new(
        l.accent_btn.x() - space_token(8.0),
        16.0,
        l.refresh_btn.right() - l.accent_btn.x() + space_token(16.0),
        control_token(44.0),
    );
    p.rounded_rect(pill_r, radius_token(22.0), pal.card);
    p.border(pill_r, radius_token(22.0), stroke::HAIRLINE, pal.line);
    p.circle(l.accent_btn.center(), 10.0, accent_fill);
    p.circle_border(l.accent_btn.center(), 10.0, stroke::RING, pal.line);
    for (i, name) in ["Light", "Dark", "Glass"].into_iter().enumerate() {
        let r = l.theme_btns[i];
        let active = app.theme.kind == [ThemeKind::Light, ThemeKind::Dark, ThemeKind::Glass][i];
        let fade = app.hover_fades.fade(
            (1, i),
            !active && r.contains(app.hover) && app.dialog.is_none(),
        );
        if active {
            p.rounded_rect(r, r.height() / 2.0, accent_fill);
        } else if fade > 0.001 {
            p.rounded_rect(r, r.height() / 2.0, hover_fill(pal.teal_soft, fade));
        }
        text.draw_center(
            p,
            name,
            r.center().x,
            r.center().y + 5.0,
            type_token(13.0),
            if active { pal.on_accent } else { pal.ink },
        );
    }
    let r = l.refresh_btn;
    let fade = app
        .hover_fades
        .fade((1, 16), r.contains(app.hover) && app.dialog.is_none());
    if fade > 0.001 {
        p.rounded_rect(r, r.height() / 2.0, hover_fill(pal.teal_soft, fade));
    }
    text.draw_center(
        p,
        tr(app.locale, "refresh"),
        r.center().x,
        r.center().y + 5.0,
        type_token(13.0),
        pal.ink,
    );
}

/// Empty/error/loading overlay card (render/demo forced;
/// error Refresh is the real refresh click target).
fn draw_state(app: &App, text: &Text, p: &mut Painter, l: &Layout) {
    let pal = app_palette_with_accent(app.theme.kind, app.accent);
    let accent_fill = pal.accent;
    let card = Rect::new(
        l.content.center().x - panel_size::STATE_W / 2.0,
        220.0,
        panel_size::STATE_W,
        panel_size::STATE_H,
    );
    panel(app, p, card, radius_token(18.0));
    icon_shield(
        p,
        card.center().x,
        card.y() + 58.0,
        icon_token(26.0),
        accent_fill,
    );
    let (title, body) = match app.ui_state {
        UiState::Empty => (
            "Nothing to show yet",
            "No verified checks are available for this page yet. Refresh re-runs the read-only probes.",
        ),
        UiState::Error => (
            "Probes could not be read",
            "Saved state was left untouched. Refresh retries the read-only probes; nothing is guessed.",
        ),
        UiState::Loading => (
            "Checking this system…",
            "Read-only probes are running. Nothing on this system is being changed.",
        ),
        UiState::Normal => return,
    };
    text.draw_center(
        p,
        title,
        card.center().x,
        card.y() + 112.0,
        type_token(19.0),
        pal.ink,
    );
    for (i, line) in text
        .wrap(body, type_token(13.0), 500.0, 2)
        .iter()
        .enumerate()
    {
        text.draw_center(
            p,
            line,
            card.center().x,
            card.y() + 140.0 + i as f32 * 19.0,
            type_token(13.0),
            pal.muted,
        );
    }
    if app.ui_state == UiState::Loading {
        for i in 0..3 {
            p.circle(
                Point::new(
                    card.center().x - 24.0 + i as f32 * 24.0,
                    card.bottom() - 34.0,
                ),
                5.0,
                if i == 1 { accent_fill } else { pal.line },
            );
        }
    }
}

fn score_ring(p: &mut Painter, cx: f32, cy: f32, r: f32, value: u32, color: Color, track: Color) {
    let steps = 72;
    let frac = value as f32 / 100.0;
    for i in 0..steps {
        let a0 = -std::f32::consts::FRAC_PI_2 + (i as f32 / steps as f32) * std::f32::consts::TAU;
        let a1 =
            -std::f32::consts::FRAC_PI_2 + ((i + 1) as f32 / steps as f32) * std::f32::consts::TAU;
        let c = if (i as f32 / steps as f32) < frac {
            color
        } else {
            track
        };
        p.line(
            Point::new(cx + a0.cos() * r, cy + a0.sin() * r),
            Point::new(cx + a1.cos() * r, cy + a1.sin() * r),
            stroke::ARC,
            c,
        );
    }
}

fn draw_overview(app: &App, text: &Text, p: &mut Painter, l: &Layout) {
    let t = &app.theme;
    let c = l.content;
    let score = app.report.score;
    let top = Rect::new(c.x(), 84.0, c.width(), panel_size::SCORE_CARD_H);
    panel(app, p, top, t.radius_lg);
    let ring_color = if score.at_risk > 0 {
        sem(t.kind).2
    } else if score.attention > 0 {
        sem(t.kind).1
    } else if score.unverified > 0 || score.missing_categories > 0 || score.total == 0 {
        sem(t.kind).3
    } else {
        sem(t.kind).0
    };
    score_ring(
        p,
        top.x() + 86.0,
        top.center().y,
        52.0,
        score.value,
        ring_color,
        t.control_hover,
    );
    text.draw_center(
        p,
        &score.value.to_string(),
        top.x() + 86.0,
        top.center().y + 8.0,
        type_token(34.0),
        t.text,
    );
    text.draw_center(
        p,
        "/ 100 verified",
        top.x() + 86.0,
        top.center().y + 28.0,
        type_token(11.0),
        t.text_faint,
    );

    let tx = top.x() + 172.0;
    text.draw(
        p,
        &format!("Protection: {}", score.grade()),
        tx,
        top.y() + 42.0,
        type_token(21.0),
        t.text,
    );
    for (i, line) in text
        .wrap(&score.summary(), type_token(13.5), 430.0, 2)
        .iter()
        .enumerate()
    {
        text.draw(
            p,
            line,
            tx,
            top.y() + 66.0 + i as f32 * 19.0,
            type_token(13.5),
            t.text_muted,
        );
    }
    text.draw(
        p,
        "Unverified checks neither help nor hurt the score.",
        tx,
        top.bottom() - 18.0,
        type_token(12.0),
        t.text_faint,
    );

    // Top recommendations on the right of the score panel.
    let rx = top.right() - 300.0;
    text.draw(
        p,
        "DO FIRST",
        rx,
        top.y() + 34.0,
        type_token(11.5),
        t.text_faint,
    );
    let recs = app.recommendations_cached();
    if recs.is_empty() {
        text.draw(
            p,
            "Nothing outstanding from verified checks.",
            rx,
            top.y() + 58.0,
            type_token(13.0),
            t.text_muted,
        );
    }
    for (i, rec) in recs.iter().take(3).enumerate() {
        let y = top.y() + 58.0 + i as f32 * row_pitch::RECOMMENDATION;
        let col = if rec.priority == 0 {
            sem(t.kind).2
        } else if rec.priority == 1 {
            sem(t.kind).1
        } else {
            sem(t.kind).3
        };
        p.circle(Point::new(rx + 5.0, y - 4.0), 4.0, col);
        text.draw(
            p,
            &text.fit(
                &format!(
                    "{}: {}",
                    category_label(app.locale, rec.category),
                    sanitize_display(&rec.action, 512)
                ),
                type_token(12.5),
                268.0,
            ),
            rx + 18.0,
            y,
            type_token(12.5),
            t.text,
        );
    }

    // Check rows. Row height compacts as checks are added so the
    // full list always fits above the status_bar (14 checks on Linux).
    let list_y = top.bottom() + space_token(16.0);
    let available = (l.status_bar.y() - space_token(12.0) - list_y - 8.0).max(120.0);
    let row_h = (available / app.report.checks.len().max(1) as f32)
        .clamp(row_pitch::CHECK_MIN, row_pitch::CHECK_MAX);
    let compact = row_h < 52.0;
    let list = Rect::new(
        c.x(),
        list_y,
        c.width(),
        row_h * app.report.checks.len() as f32 + 8.0,
    );
    panel(app, p, list, t.radius_lg);
    for (i, check) in app.report.checks.iter().enumerate() {
        let ry = list.y() + 4.0 + i as f32 * row_h;
        if i > 0 {
            p.line(
                Point::new(list.x() + space_token(18.0), ry),
                Point::new(list.right() - space_token(18.0), ry),
                stroke::HAIRLINE,
                t.border.with_alpha(border_alpha::MEDIUM),
            );
        }
        let cy = ry + row_h / 2.0;
        p.circle(
            Point::new(list.x() + 40.0, cy),
            if compact { 15.0 } else { 21.0 },
            status_color(t.kind, check.status).with_alpha(wash_alpha::STATUS),
        );
        icon_category(
            p,
            check.category,
            list.x() + 40.0,
            cy,
            status_color(t.kind, check.status),
        );
        let tx = list.x() + 76.0;
        let (title_size, detail_size, title_dy, detail_dy) = if row_h < 38.0 {
            (type_token(12.5), type_token(10.5), -3.0, 9.5)
        } else if compact {
            (type_token(13.5), type_token(11.5), -4.0, 11.0)
        } else {
            (type_token(15.0), type_token(12.5), -6.0, 14.0)
        };
        let detail_w = list.width() - 76.0 - 190.0;
        text.draw(
            p,
            // Fitted as well as sanitized: an overlong title
            // must not paint over the status pill.
            &text.fit(&sanitize_display(&check.title, 256), title_size, detail_w),
            tx,
            cy + title_dy,
            title_size,
            t.text,
        );
        text.draw(
            p,
            &text.fit(
                &sanitize_display(&check.detail, 1024),
                detail_size,
                detail_w,
            ),
            tx,
            cy + detail_dy,
            detail_size,
            t.text_muted,
        );
        icon_status(t.kind, p, list.right() - 168.0, cy, check.status);
        pill(
            text,
            p,
            status_label(app.locale, check.status),
            list.right() - space_token(18.0),
            cy,
            status_color(t.kind, check.status),
        );
    }
}

// Scan page rects (shared by draw + click).
struct ScanLayout {
    hash_btn: Rect,
    scan_btn: Rect,
    quarantine_btn: Rect,
}
fn scan_layout(l: &Layout) -> ScanLayout {
    let c = l.content;
    let y = 84.0 + panel_size::ENGINE_CARD_H + space_token(16.0);
    ScanLayout {
        hash_btn: Rect::new(
            c.x() + space_token(20.0),
            y + 118.0,
            196.0,
            control_token(40.0),
        ),
        scan_btn: Rect::new(
            c.x() + space_token(20.0) + 196.0 + space_token(12.0),
            y + 118.0,
            216.0,
            control_token(40.0),
        ),
        quarantine_btn: Rect::new(
            c.x() + space_token(20.0) + 196.0 + space_token(12.0) + 216.0 + space_token(12.0),
            y + 118.0,
            216.0,
            control_token(40.0),
        ),
    }
}

fn draw_scan(app: &App, text: &Text, p: &mut Painter, l: &Layout) {
    let t = &app.theme;
    let c = l.content;
    let sl = scan_layout(l);

    let engine_card = Rect::new(c.x(), 84.0, c.width(), panel_size::ENGINE_CARD_H);
    panel(app, p, engine_card, t.radius_lg);
    icon_category(
        p,
        Category::MalwareScan,
        engine_card.x() + 44.0,
        engine_card.center().y,
        if app.engine.is_available() {
            sem(t.kind).0
        } else {
            sem(t.kind).1
        },
    );
    text.draw(
        p,
        // Version text comes from the engine binary's own
        // output: sanitize and fit like other probe text.
        &text.fit(
            &sanitize_display(&app.engine.label(), 256),
            type_token(19.0),
            engine_card.width() - 120.0,
        ),
        engine_card.x() + 84.0,
        engine_card.y() + 44.0,
        type_token(19.0),
        t.text,
    );
    let body = if app.engine.is_available() {
        "Crabby can run ClamAV on files you choose. A \"no detection\" result means this engine, with its current signatures, found nothing — it is not a guarantee a file is safe."
    } else {
        "Crabby Security Center is not an antivirus and will not pretend otherwise. Without an engine it can identify files by SHA-256 and quarantine them, but it cannot declare anything clean. Install ClamAV for real scanning."
    };
    for (i, line) in text
        .wrap(body, type_token(13.0), engine_card.width() - 120.0, 3)
        .iter()
        .enumerate()
    {
        text.draw(
            p,
            line,
            engine_card.x() + 84.0,
            engine_card.y() + 70.0 + i as f32 * 19.0,
            type_token(13.0),
            t.text_muted,
        );
    }

    let actions = Rect::new(
        c.x(),
        engine_card.bottom() + space_token(16.0),
        c.width(),
        186.0,
    );
    panel(app, p, actions, t.radius_lg);
    text.draw(
        p,
        "Check a file",
        actions.x() + space_token(20.0),
        actions.y() + 34.0,
        type_token(16.0),
        t.text,
    );
    text.draw(
        p,
        "Drop a file anywhere in this window, or try it on this app binary:",
        actions.x() + space_token(20.0),
        actions.y() + 58.0,
        type_token(13.0),
        t.text_muted,
    );
    match &app.last_scan {
        Some(r) => {
            text.draw(
                p,
                &text.fit(
                    &sanitize_display(&r.hash.path.to_string_lossy(), 512),
                    type_token(13.0),
                    actions.width() - space_token(40.0),
                ),
                actions.x() + space_token(20.0),
                actions.y() + 86.0,
                type_token(13.0),
                t.text,
            );
            text.draw(
                p,
                &format!(
                    "SHA-256 {} · {}",
                    short_hash(&r.hash.sha256),
                    human_bytes(r.hash.size)
                ),
                actions.x() + space_token(20.0),
                actions.y() + 106.0,
                type_token(12.5),
                t.text_muted,
            );
        }
        None => {
            text.draw(
                p,
                "No file checked yet this session.",
                actions.x() + space_token(20.0),
                actions.y() + 92.0,
                type_token(13.0),
                t.text_faint,
            );
        }
    }
    button(app, text, p, sl.hash_btn, "Hash this app", false, true);
    button(
        app,
        text,
        p,
        sl.scan_btn,
        "Scan this app",
        true,
        app.engine.is_available(),
    );
    let armed = app
        .quarantine_arm
        .as_ref()
        .is_some_and(|(_, _, _, expiry, _)| now_unix() < *expiry);
    button(
        app,
        text,
        p,
        sl.quarantine_btn,
        if armed {
            "Confirm quarantine"
        } else {
            "Quarantine checked file"
        },
        armed,
        app.last_scan.is_some(),
    );

    let q = Rect::new(
        c.x(),
        actions.bottom() + space_token(16.0),
        c.width(),
        252.0,
    );
    panel(app, p, q, t.radius_lg);
    text.draw(
        p,
        "Quarantine",
        q.x() + space_token(20.0),
        q.y() + 34.0,
        type_token(16.0),
        t.text,
    );
    pill(
        text,
        p,
        &format!("{} held", app.held_count),
        q.right() - space_token(20.0),
        q.y() + 28.0,
        if app.held_count == 0 {
            sem(t.kind).3
        } else {
            sem(t.kind).1
        },
    );
    if app.quarantine.entries.is_empty() {
        text.draw(
            p,
            "Nothing quarantined. Held files are moved out of reach, stripped of",
            q.x() + space_token(20.0),
            q.y() + 66.0,
            type_token(13.0),
            t.text_muted,
        );
        text.draw(
            p,
            "execute permission, and recorded by hash so restore is exact.",
            q.x() + space_token(20.0),
            q.y() + 86.0,
            type_token(13.0),
            t.text_muted,
        );
        text.draw(
            p,
            "System paths are refused: quarantining OS binaries breaks the machine.",
            q.x() + space_token(20.0),
            q.y() + 116.0,
            type_token(12.5),
            t.text_faint,
        );
        text.draw(
            p,
            "HOW IT WORKS",
            q.x() + space_token(20.0),
            q.y() + 156.0,
            type_token(11.5),
            t.text_faint,
        );
        for (i, line) in [
            "1. The file is hashed, then moved under its hash name; the copy is re-hashed before the original is removed.",
            "2. Held files lose execute permission and are owner-only (0600) on unix.",
            "3. Restore puts the exact bytes back and refuses to overwrite an existing file.",
        ]
        .iter()
        .enumerate()
        {
            text.draw(p, &text.fit(line, type_token( 12.5), q.width() - space_token( 40.0)), q.x() + space_token( 20.0), q.y() + 182.0 + i as f32 * 22.0, type_token( 12.5), t.text_muted);
        }
    } else {
        for (i, e) in app.quarantine.entries.iter().take(4).enumerate() {
            let y = q.y() + 68.0 + i as f32 * row_pitch::QUARANTINE;
            icon_status(t.kind, p, q.x() + 32.0, y - 5.0, Status::Attention);
            text.draw(
                p,
                &text.fit(
                    &sanitize_display(
                        &format!(
                            "{} · {} · {}",
                            e.original_path.display(),
                            short_hash(&e.sha256),
                            e.state.label()
                        ),
                        512,
                    ),
                    type_token(13.0),
                    q.width() - space_token(80.0),
                ),
                q.x() + 56.0,
                y,
                type_token(13.0),
                t.text,
            );
        }
    }
}

fn privacy_row(l: &Layout, i: usize) -> Rect {
    Rect::new(
        l.content.x(),
        84.0 + i as f32 * row_pitch::PRIVACY,
        l.content.width(),
        68.0,
    )
}

fn draw_privacy(app: &App, text: &Text, p: &mut Painter, l: &Layout) {
    let t = &app.theme;
    for (i, tog) in app.privacy.toggles().iter().enumerate() {
        let r = privacy_row(l, i);
        panel(app, p, r, t.radius_md);
        text.draw(
            p,
            tog.label,
            r.x() + space_token(20.0),
            r.y() + 28.0,
            type_token(15.0),
            t.text,
        );
        if tog.locked {
            pill(
                text,
                p,
                "Locked promise",
                r.x() + space_token(20.0) + text.width(tog.label, type_token(15.0)) + 150.0,
                r.y() + 22.0,
                sem(t.kind).4,
            );
        } else if tog.source == ToggleSource::SystemModel {
            pill(
                text,
                p,
                "System model only",
                r.x() + space_token(20.0) + text.width(tog.label, type_token(15.0)) + 168.0,
                r.y() + 22.0,
                sem(t.kind).3,
            );
        }
        text.draw(
            p,
            &text.fit(tog.description, type_token(12.5), r.width() - 110.0),
            r.x() + space_token(20.0),
            r.y() + 50.0,
            type_token(12.5),
            t.text_muted,
        );
        toggle_switch(
            p,
            r.right() - space_token(20.0),
            r.center().y,
            tog.enabled,
            tog.locked,
            if t.is_glass() {
                app_palette_with_accent(t.kind, app.accent).accent
            } else {
                t.accent
            },
            if t.is_glass() {
                app_palette(t.kind).sidebar
            } else {
                t.control_hover
            },
        );
    }
}

fn agent_scope_row(l: &Layout, i: usize) -> Rect {
    Rect::new(
        l.content.x(),
        212.0 + i as f32 * row_pitch::AGENT_SCOPE,
        470.0,
        50.0,
    )
}

fn draw_agent(app: &App, text: &Text, p: &mut Painter, l: &Layout) {
    let t = &app.theme;
    let c = l.content;
    let head = Rect::new(c.x(), 84.0, c.width(), 96.0);
    panel(app, p, head, t.radius_lg);
    icon_category(
        p,
        Category::AgentApi,
        head.x() + 42.0,
        head.center().y,
        if app.agent_api_enabled() {
            sem(t.kind).1
        } else {
            sem(t.kind).0
        },
    );
    text.draw(
        p,
        if app.agent_api_enabled() {
            "Agent API is on"
        } else {
            "Agent API is off"
        },
        head.x() + 80.0,
        head.y() + 40.0,
        type_token(18.0),
        t.text,
    );
    let body = if app.agent_api_enabled() {
        "Granted scopes below are live. Read scopes answer immediately; every write still asks you first, and every decision is written to the hash-chained audit log."
    } else {
        "Turn it on in Privacy to let agents use granted scopes. Until then every agent request is denied, whatever is granted below."
    };
    for (i, line) in text
        .wrap(body, type_token(13.0), head.width() - 116.0, 2)
        .iter()
        .enumerate()
    {
        text.draw(
            p,
            line,
            head.x() + 80.0,
            head.y() + 64.0 + i as f32 * 19.0,
            type_token(13.0),
            t.text_muted,
        );
    }

    let now = now_unix() as i64;
    for (i, scope) in AgentScope::ALL.into_iter().enumerate() {
        let r = agent_scope_row(l, i);
        panel(app, p, r, t.radius_md);
        text.draw(
            p,
            scope.label(),
            r.x() + space_token(16.0),
            r.y() + 24.0,
            type_token(14.0),
            t.text,
        );
        let perm = app.policy.permission(scope);
        let expired = perm.map(|p| p.is_expired_at(now)).unwrap_or(false);
        let meta = format!(
            "{}{}",
            scope.id(),
            if !scope.delegable() {
                " · never delegable"
            } else if expired {
                " · expired — click to re-grant"
            } else if scope.is_write() {
                " · write, confirms each time"
            } else {
                " · read-only"
            }
        );
        text.draw(
            p,
            &meta,
            r.x() + space_token(16.0),
            r.y() + 43.0,
            type_token(11.5),
            t.text_faint,
        );
        toggle_switch(
            p,
            r.right() - space_token(16.0),
            r.center().y,
            app.policy.is_granted_at(scope, now),
            !scope.delegable() || expired,
            if t.is_glass() {
                app_palette_with_accent(t.kind, app.accent).accent
            } else {
                t.accent
            },
            if t.is_glass() {
                app_palette(t.kind).sidebar
            } else {
                t.control_hover
            },
        );
    }

    // Audit viewer.
    let ax = c.x() + 486.0;
    let audit = Rect::new(
        ax,
        212.0,
        c.right() - ax,
        row_pitch::AGENT_SCOPE * 7.0 - 8.0,
    );
    panel(app, p, audit, t.radius_md);
    let valid = app.audit_chain_valid();
    pill(
        text,
        p,
        if valid { "Chain valid" } else { "Chain broken" },
        audit.right() - space_token(14.0),
        audit.y() + 24.0,
        if valid { sem(t.kind).0 } else { sem(t.kind).2 },
    );
    text.draw(
        p,
        &format!("{} entries", app.audit.entries().len()),
        audit.x() + space_token(16.0),
        audit.y() + 29.0,
        type_token(13.0),
        t.text_muted,
    );
    let entries: Vec<&AuditEntry> = app.audit.tail(7).iter().rev().collect();
    if entries.is_empty() {
        text.draw(
            p,
            "No agent actions recorded yet.",
            audit.x() + space_token(16.0),
            audit.y() + 64.0,
            type_token(13.0),
            t.text_faint,
        );
    }
    for (i, e) in entries.iter().enumerate() {
        let y = audit.y() + 66.0 + i as f32 * row_pitch::AUDIT;
        if i > 0 {
            p.line(
                Point::new(audit.x() + space_token(16.0), y - 18.0),
                Point::new(audit.right() - space_token(16.0), y - 18.0),
                stroke::HAIRLINE,
                t.border.with_alpha(border_alpha::DIVIDER_STRONG),
            );
        }
        let col = match e.decision.as_str() {
            "allow" => sem(t.kind).0,
            "confirm" => sem(t.kind).1,
            _ => sem(t.kind).2,
        };
        p.circle(Point::new(audit.x() + 22.0, y - 4.0), 4.5, col);
        text.draw(
            p,
            &text.fit(
                &sanitize_display(&format!("#{} {} · {}", e.seq, e.actor, e.action), 256),
                type_token(12.5),
                audit.width() - 60.0,
            ),
            audit.x() + space_token(36.0),
            y,
            type_token(12.5),
            t.text,
        );
        text.draw(
            p,
            &text.fit(
                &sanitize_display(&format!("{} · {}", e.decision, e.detail), 512),
                type_token(11.5),
                audit.width() - 60.0,
            ),
            audit.x() + space_token(36.0),
            y + 17.0,
            type_token(11.5),
            t.text_faint,
        );
    }
    // Section labels last, so panel shadows cannot wash over them.
    text.draw(
        p,
        "SCOPES (click to grant / revoke)",
        c.x() + 2.0,
        202.0,
        type_token(11.5),
        t.text_faint,
    );
    text.draw(
        p,
        "AUDIT LOG (hash-chained)",
        ax + 2.0,
        202.0,
        type_token(11.5),
        t.text_faint,
    );
}

fn dialog_rect(w: f32, h: f32) -> Rect {
    Rect::new(
        w / 2.0 - dialog::STANDARD.width / 2.0,
        h / 2.0 - dialog::STANDARD.height / 2.0,
        dialog::STANDARD.width,
        dialog::STANDARD.height,
    )
}
fn dialog_buttons(w: f32, h: f32) -> (Rect, Rect) {
    buttons_for(dialog_rect(w, h))
}
fn buttons_for(d: Rect) -> (Rect, Rect) {
    (
        Rect::new(
            d.right() - space_token(16.0) - 132.0 - space_token(12.0) - 132.0,
            d.bottom() - space_token(22.0) - 42.0,
            132.0,
            control_token(42.0),
        ),
        Rect::new(
            d.right() - space_token(16.0) - 132.0,
            d.bottom() - space_token(22.0) - 42.0,
            132.0,
            control_token(42.0),
        ),
    )
}

/// TOTP entry dialog geometry: taller than the info dialog to
/// fit labeled fields (entry id, master password, and for
/// verify the code), a message line, and the buttons.
fn totp_dialog_rect(mode: totp_gui::TotpFormMode, w: f32, h: f32) -> Rect {
    let height = match mode {
        totp_gui::TotpFormMode::Enroll => dialog::FORM.height,
        totp_gui::TotpFormMode::Verify => dialog::TOTP_VERIFY.height,
    };
    Rect::new(
        w / 2.0 - dialog::FORM.width / 2.0,
        h / 2.0 - height / 2.0,
        dialog::FORM.width,
        height,
    )
}

fn totp_field_rects(mode: totp_gui::TotpFormMode, d: Rect) -> Vec<(totp_gui::TotpFormField, Rect)> {
    use totp_gui::TotpFormField as F;
    let fields: &[F] = match mode {
        totp_gui::TotpFormMode::Enroll => &[F::EntryId, F::Password],
        totp_gui::TotpFormMode::Verify => &[F::EntryId, F::Password, F::Code],
    };
    fields
        .iter()
        .enumerate()
        .map(|(i, field)| {
            (
                *field,
                Rect::new(
                    d.x() + space_token(28.0),
                    d.y() + 144.0 + i as f32 * 78.0,
                    d.width() - space_token(56.0),
                    control_token(42.0),
                ),
            )
        })
        .collect()
}

/// Vault dialog geometry, mirroring the TOTP dialog: locked
/// create/unlock forms are as tall as their fields need; the
/// unlocked panel is taller and wider to fit the entry
/// summaries above the add-entry fields.
fn vault_dialog_rect(form: &vault_gui::VaultForm, w: f32, h: f32) -> Rect {
    if form.is_unlocked() {
        let height = dialog::VAULT.height.min(h - dialog::EDGE_MARGIN_TIGHT);
        return Rect::new(
            w / 2.0 - dialog::VAULT.width / 2.0,
            h / 2.0 - height / 2.0,
            dialog::VAULT.width,
            height,
        );
    }
    let height = match form.mode() {
        vault_gui::VaultFormMode::Create => dialog::FORM.height,
        vault_gui::VaultFormMode::Unlock => dialog::VAULT_UNLOCK.height,
    };
    Rect::new(
        w / 2.0 - dialog::FORM.width / 2.0,
        h / 2.0 - height / 2.0,
        dialog::FORM.width,
        height,
    )
}

fn vault_field_rects(
    form: &vault_gui::VaultForm,
    d: Rect,
) -> Vec<(vault_gui::VaultFormField, Rect)> {
    use vault_gui::VaultFormField as F;
    if form.is_unlocked() {
        // Below the entry rows and action buttons (see
        // draw_vault_dialog).
        return [F::Title, F::Username, F::Secret]
            .iter()
            .enumerate()
            .map(|(i, field)| {
                (
                    *field,
                    Rect::new(
                        d.x() + space_token(28.0),
                        d.y() + 348.0 + i as f32 * 66.0,
                        d.width() - space_token(56.0),
                        control_token(42.0),
                    ),
                )
            })
            .collect();
    }
    let fields: &[F] = match form.mode() {
        vault_gui::VaultFormMode::Create => &[F::Password, F::Confirm],
        vault_gui::VaultFormMode::Unlock => &[F::Password],
    };
    fields
        .iter()
        .enumerate()
        .map(|(i, field)| {
            (
                *field,
                Rect::new(
                    d.x() + space_token(28.0),
                    d.y() + 144.0 + i as f32 * 78.0,
                    d.width() - space_token(56.0),
                    control_token(42.0),
                ),
            )
        })
        .collect()
}

/// Third button slot on the unlocked panel (Close), opposite
/// the Lock / Add entry pair from `buttons_for`.
fn vault_close_rect(d: Rect) -> Rect {
    Rect::new(
        d.x() + space_token(28.0),
        d.bottom() - space_token(22.0) - 42.0,
        132.0,
        control_token(42.0),
    )
}

/// Visible entry rows on the unlocked panel: at most five,
/// windowed so the selected entry stays visible. Shared by
/// drawing, clicking and accessibility registration so the
/// three can never disagree about which row is which entry.
fn vault_entry_row_rects(form: &vault_gui::VaultForm, d: Rect) -> Vec<(u64, Rect)> {
    let range = form.visible_entry_range(5);
    form.entries()[range]
        .iter()
        .enumerate()
        .map(|(i, entry)| {
            (
                entry.id,
                Rect::new(
                    d.x() + space_token(20.0),
                    d.y() + 140.0 + i as f32 * row_pitch::VAULT_ENTRY,
                    d.width() - space_token(40.0),
                    control_token(24.0),
                ),
            )
        })
        .collect()
}

/// Reveal/Hide, Edit and Delete buttons for the selected
/// entry, under the entry rows.
fn vault_action_rects(d: Rect) -> (Rect, Rect, Rect) {
    let w = (d.width() - space_token(56.0) - space_token(16.0)) / 3.0;
    let y = d.y() + 294.0;
    (
        Rect::new(d.x() + space_token(28.0), y, w, control_token(34.0)),
        Rect::new(
            d.x() + space_token(28.0) + w + space_token(8.0),
            y,
            w,
            control_token(34.0),
        ),
        Rect::new(
            d.x() + space_token(28.0) + 2.0 * w + space_token(16.0),
            y,
            w,
            control_token(34.0),
        ),
    )
}

/// Delete-confirmation bar above the button row, and its
/// Keep / Delete entry buttons. Shown instead of the
/// message line while a deletion is armed.
fn vault_delete_bar_rect(d: Rect) -> Rect {
    Rect::new(
        d.x() + space_token(28.0),
        d.bottom() - space_token(22.0) - 42.0 - space_token(12.0) - 40.0,
        d.width() - space_token(56.0),
        control_token(40.0),
    )
}

fn vault_delete_confirm_rects(d: Rect) -> (Rect, Rect) {
    let bar = vault_delete_bar_rect(d);
    (
        Rect::new(
            bar.right() - space_token(8.0) - 110.0 - space_token(8.0) - 110.0,
            bar.y() + 5.0,
            110.0,
            control_token(30.0),
        ),
        Rect::new(
            bar.right() - space_token(8.0) - 110.0,
            bar.y() + 5.0,
            110.0,
            control_token(30.0),
        ),
    )
}

fn vault_field_label(locale: Locale, field: vault_gui::VaultFormField) -> &'static str {
    tr(
        locale,
        match field {
            vault_gui::VaultFormField::Password => "totp.master_password",
            vault_gui::VaultFormField::Confirm => "vault.confirm_password",
            vault_gui::VaultFormField::Title => "vault.entry_title",
            vault_gui::VaultFormField::Username => "vault.username",
            vault_gui::VaultFormField::Secret => "vault.secret",
        },
    )
}

// ---------- vault & sign-in page ----------

struct VaultLayout {
    vault_card: Rect,
    create_btn: Rect,
    unlock_btn: Rect,
    totp_card: Rect,
    totp_enroll_btn: Rect,
    totp_verify_btn: Rect,
    passkey_card: Rect,
    passkey_btn: Rect,
    generator_card: Rect,
    generate_btn: Rect,
}

fn vault_layout(l: &Layout) -> VaultLayout {
    let c = l.content;
    let vault_card = Rect::new(c.x(), 84.0, c.width(), panel_size::VAULT_CARD_H);
    let half = (c.width() - space_token(16.0)) / 2.0;
    let totp_card = Rect::new(c.x(), 296.0, half, panel_size::TOTP_CARD_H);
    let passkey_card = Rect::new(
        c.x() + half + space_token(16.0),
        296.0,
        half,
        panel_size::TOTP_CARD_H,
    );
    let generator_card = Rect::new(c.x(), 544.0, c.width(), panel_size::GENERATOR_CARD_H);
    VaultLayout {
        create_btn: Rect::new(
            vault_card.x() + space_token(24.0),
            vault_card.bottom() - space_token(20.0) - 44.0,
            196.0,
            control_token(44.0),
        ),
        unlock_btn: Rect::new(
            vault_card.x() + 236.0,
            vault_card.bottom() - space_token(20.0) - 44.0,
            196.0,
            control_token(44.0),
        ),
        passkey_btn: Rect::new(
            passkey_card.x() + space_token(24.0),
            passkey_card.bottom() - space_token(20.0) - 44.0,
            196.0,
            control_token(44.0),
        ),
        generate_btn: Rect::new(
            generator_card.right() - space_token(24.0) - 220.0,
            generator_card.bottom() - space_token(20.0) - 44.0,
            220.0,
            control_token(44.0),
        ),
        totp_enroll_btn: Rect::new(
            totp_card.x() + space_token(24.0),
            totp_card.bottom() - space_token(20.0) - 44.0,
            (half - space_token(48.0) - space_token(12.0)) / 2.0,
            control_token(44.0),
        ),
        totp_verify_btn: Rect::new(
            totp_card.x()
                + space_token(24.0)
                + (half - space_token(48.0) - space_token(12.0)) / 2.0
                + space_token(12.0),
            totp_card.bottom() - space_token(20.0) - 44.0,
            (half - space_token(48.0) - space_token(12.0)) / 2.0,
            control_token(44.0),
        ),
        vault_card,
        totp_card,
        passkey_card,
        generator_card,
    }
}

fn draw_vault(app: &App, text: &Text, p: &mut Painter, l: &Layout) {
    let t = &app.theme;
    let vl = vault_layout(l);
    let accent = if t.is_glass() {
        app_palette_with_accent(t.kind, app.accent).accent
    } else {
        t.accent
    };

    // ---- password vault card ----
    let card = vl.vault_card;
    panel(app, p, card, t.radius_lg);
    icon_category(
        p,
        Category::DiskEncryption,
        card.x() + space_token(40.0),
        card.y() + 40.0,
        accent,
    );
    text.draw(
        p,
        "Password vault",
        card.x() + 72.0,
        card.y() + 36.0,
        type_token(18.0),
        t.text,
    );
    let vault_open = matches!(&app.dialog, Some(Dialog::Vault(form)) if form.is_unlocked());
    // State load failure (or no state directory) is not "no
    // vault yet": the vault may exist in state we could not
    // read, and Create must not be offered over it.
    let vault_unavailable = app.state_load_failed || app.state_dir.is_none();
    let (pill_label, pill_color) = if vault_open {
        ("Unlocked", sem(t.kind).0)
    } else if vault_unavailable {
        ("State unavailable", sem(t.kind).2)
    } else {
        match &app.vault_header {
            Some(Ok(_)) => ("Locked", sem(t.kind).1),
            Some(Err(_)) => ("Unreadable file", sem(t.kind).2),
            None => ("No vault yet", sem(t.kind).3),
        }
    };
    pill(
        text,
        p,
        pill_label,
        card.right() - space_token(24.0),
        card.y() + 32.0,
        pill_color,
    );
    let body = if vault_unavailable {
        "Saved security state could not be loaded (or no state directory is available), so whether a vault exists here is unknown. Creating a vault is disabled until the state problem is resolved; nothing has been overwritten.".to_string()
    } else {
        match &app.vault_header {
        Some(Ok(header)) => format!(
            "A sealed vault file exists in the Security Center state folder ({}). Unlock it here to add, reveal, edit or delete entries; secrets stay masked unless you reveal one for 15 seconds, and there is no export. Key derivation: {}.{}",
            human_bytes(header.file_len as u64),
            header.kdf_label(),
            if header.needs_rehash() {
                " Its work factor is below today's default and will be upgraded after the next unlock."
            } else {
                ""
            }
        ),
        Some(Err(e)) => format!(
            "A vault file exists but its header could not be read ({e}). It was left untouched; investigate before creating a new vault over it."
        ),
            None => "No vault file exists yet. Create one here: entries (logins, secure notes, TOTP secrets, passkey references) are encrypted at rest and unlocked with one master password. There is no plaintext export and no recovery backdoor: lose the master password and the vault stays sealed.".to_string(),
        }
    };
    for (i, line) in text
        .wrap(
            &sanitize_display(&body, 2048),
            type_token(13.0),
            card.width() - 96.0,
            3,
        )
        .iter()
        .enumerate()
    {
        text.draw(
            p,
            line,
            card.x() + 72.0,
            card.y() + 60.0 + i as f32 * 19.0,
            type_token(13.0),
            t.text_muted,
        );
    }
    text.draw(
        p,
        &text.fit(
            "ChaCha20-Poly1305 AEAD  ·  Argon2id, 19 MiB / t=2 / p=1  ·  128-bit salt  ·  fresh nonce per save  ·  auto-locks after 5 minutes idle",
            type_token(
            12.5),
            card.width() - space_token( 48.0),
        ),
        card.x() + space_token( 24.0),
        card.bottom() - 76.0,
        type_token(
        12.5),
        t.text_faint,
    );
    // Emphasise the action that matches the file on disk; both
    // stay enabled so the form itself can refuse honestly
    // (already-exists / no-vault) instead of a dead button.
    let has_vault = matches!(app.vault_header, Some(Ok(_)));
    button(
        app,
        text,
        p,
        vl.create_btn,
        tr(app.locale, "vault.create"),
        !has_vault && !vault_unavailable,
        !vault_unavailable,
    );
    button(
        app,
        text,
        p,
        vl.unlock_btn,
        tr(app.locale, "vault.unlock"),
        has_vault,
        !vault_unavailable,
    );
    text.draw(
        p,
        &text.fit(
            "Masked by default once unlocked; reveal is 15 seconds, no export.",
            type_token(12.5),
            card.right() - space_token(24.0) - (vl.unlock_btn.right() + space_token(20.0)),
        ),
        vl.unlock_btn.right() + space_token(20.0),
        vl.unlock_btn.center().y + 4.5,
        type_token(12.5),
        t.text_faint,
    );

    // ---- TOTP card (live RFC 6238 test vector, labeled) ----
    let card = vl.totp_card;
    panel(app, p, card, t.radius_lg);
    text.draw(
        p,
        "Authenticator codes",
        card.x() + space_token(24.0),
        card.y() + 36.0,
        type_token(17.0),
        t.text,
    );
    pill(
        text,
        p,
        "TOTP · RFC 6238",
        card.right() - space_token(24.0),
        card.y() + 32.0,
        sem(t.kind).4,
    );
    // The RFC 6238 Appendix B SHA-256 test secret, computed live.
    // It is a published test vector, not anyone's account.
    let now = now_unix();
    let code = totp::totp_at(
        b"12345678901234567890123456789012",
        now,
        30,
        8,
        totp::TotpAlgorithm::Sha256,
    )
    .unwrap_or_else(|_| "--------".into());
    let grouped = format!("{} {}", &code[..4], &code[4..]);
    text.draw(
        p,
        &grouped,
        card.x() + space_token(24.0),
        card.y() + 84.0,
        type_token(38.0),
        t.text,
    );
    let remaining = totp::seconds_remaining(now, 30);
    let bar = Rect::new(
        card.x() + space_token(24.0),
        card.y() + 98.0,
        card.width() - space_token(48.0),
        8.0,
    );
    p.rounded_rect(bar, radius_token(4.0), t.control);
    let frac = remaining as f32 / 30.0;
    p.rounded_rect(
        Rect::new(bar.x(), bar.y(), (bar.width() * frac).max(8.0), 8.0),
        radius_token(4.0),
        accent,
    );
    text.draw(
        p,
        &format!("New code in {remaining}s · SHA-256, 8 digits, 30s period"),
        card.x() + space_token(24.0),
        card.y() + 126.0,
        type_token(12.5),
        t.text_muted,
    );
    for (i, line) in text
        .wrap(
            "Demo code from the published RFC 6238 test secret. Enroll a real entry once, then verify here or headlessly.",
            type_token(
            12.5),
            card.width() - space_token( 48.0),
            2,
        )
        .iter()
        .enumerate()
    {
        text.draw(p, line, card.x() + space_token( 24.0), card.y() + 146.0 + i as f32 * 17.0, type_token( 12.5), t.text_faint);
    }
    button(
        app,
        text,
        p,
        vl.totp_enroll_btn,
        tr(app.locale, "totp.enroll"),
        false,
        true,
    );
    button(
        app,
        text,
        p,
        vl.totp_verify_btn,
        tr(app.locale, "totp.verify"),
        true,
        true,
    );

    // ---- passkeys card (honest stub) ----
    let card = vl.passkey_card;
    panel(app, p, card, t.radius_lg);
    icon_category(
        p,
        Category::Account,
        card.x() + space_token(40.0),
        card.y() + 36.0,
        accent,
    );
    text.draw(
        p,
        "Passkeys",
        card.x() + 72.0,
        card.y() + 36.0,
        type_token(17.0),
        t.text,
    );
    pill(
        text,
        p,
        "Not available yet",
        card.right() - space_token(24.0),
        card.y() + 32.0,
        sem(t.kind).3,
    );
    for (i, line) in text
        .wrap(
            "WebAuthn ceremony options, credential registry and cloned-authenticator detection are modeled in crabby-auth. Assertion signature verification (ES256/EdDSA/RS256, COSE key parsing) is implemented in crabby-auth, but there is no authenticator backend in this build (no CTAP2, Windows Hello, Touch ID or Android), so passkey sign-in cannot succeed or be faked here.",
            type_token(
            12.5),
            card.width() - space_token( 48.0),
            5,
        )
        .iter()
        .enumerate()
    {
        text.draw(p, line, card.x() + space_token( 24.0), card.y() + 66.0 + i as f32 * 18.0, type_token( 12.5), t.text_muted);
    }
    text.draw(
        p,
        &text.fit(
            "Planned: ES256 / EdDSA · discoverable · user verification",
            type_token(12.5),
            card.width() - space_token(48.0),
        ),
        card.x() + space_token(24.0),
        card.bottom() - 76.0,
        type_token(12.5),
        t.text_faint,
    );
    button(app, text, p, vl.passkey_btn, "Add a passkey", false, true);

    // ---- generator card (real, OS RNG) ----
    let card = vl.generator_card;
    panel(app, p, card, t.radius_lg);
    text.draw(
        p,
        "Password generator",
        card.x() + space_token(24.0),
        card.y() + 36.0,
        type_token(17.0),
        t.text,
    );
    let opts = vault::GeneratorOptions::default();
    pill(
        text,
        p,
        &format!(
            "~{:.0} bits of entropy",
            vault::generator_entropy_bits(&opts)
        ),
        card.right() - space_token(24.0),
        card.y() + 32.0,
        sem(t.kind).0,
    );
    let field = Rect::new(
        card.x() + space_token(24.0),
        card.y() + 52.0,
        card.width() - space_token(48.0),
        control_token(48.0),
    );
    p.rounded_rect(field, radius_token(10.0), t.control);
    p.border(field, radius_token(10.0), stroke::HAIRLINE, t.border);
    match &app.generated_password {
        Some(password) => {
            // The fitted copy is wiped after drawing so a
            // second plaintext copy does not linger in freed
            // heap memory every frame.
            let mut shown = text.fit(
                password,
                type_token(19.0),
                field.width() - space_token(32.0),
            );
            text.draw(
                p,
                &shown,
                field.x() + space_token(16.0),
                field.center().y + 7.0,
                type_token(19.0),
                t.text,
            );
            wipe_string(&mut shown);
        }
        None => {
            text.draw(
                p,
                "Generate a 20-character password (lower, upper, digits, symbols).",
                field.x() + space_token(16.0),
                field.center().y + 5.0,
                type_token(14.0),
                t.text_faint,
            );
        }
    }
    text.draw(
        p,
        &text.fit(
            "Drawn from the OS random source with rejection sampling. Generated locally, never stored or sent.",
            type_token(
            12.5),
            vl.generate_btn.x() - space_token( 20.0) - (card.x() + space_token( 24.0)),
        ),
        card.x() + space_token( 24.0),
        vl.generate_btn.center().y + 4.5,
        type_token(
        12.5),
        t.text_faint,
    );
    button(
        app,
        text,
        p,
        vl.generate_btn,
        "Generate password",
        true,
        true,
    );
}

/// TOTP entry dialog: labeled masked fields over the same
/// opaque dialog surface. Secret fields render only their
/// mask; the entry id is shown as typed.
fn draw_totp_dialog(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    let Some(Dialog::Totp(form)) = &app.dialog else {
        return;
    };
    let t = &app.theme;
    let accent = if t.is_glass() {
        app_palette_with_accent(t.kind, app.accent).accent
    } else {
        t.accent
    };
    p.fill_rect(
        Rect::new(0.0, 0.0, w, h),
        Color::BLACK.with_alpha(scrim_alpha::MEDIUM),
    );
    let d = totp_dialog_rect(form.mode(), w, h);
    p.shadow(
        d,
        radius_token(16.0),
        elevation::DIALOG_SM.offset(),
        elevation::DIALOG_SM.blur,
        Color::BLACK.with_alpha(shadow_alpha::DIALOG),
    );
    p.rounded_rect(d, radius_token(16.0), t.dialog_surface());
    p.border(d, radius_token(16.0), stroke::HAIRLINE, t.border);
    icon_shield(
        p,
        d.x() + space_token(44.0),
        d.y() + 44.0,
        icon_token(17.0),
        app_palette_with_accent(t.kind, app.accent).accent,
    );
    icon_check(
        p,
        d.x() + 44.0,
        d.y() + 44.0,
        icon_token(10.0),
        Color::WHITE,
    );
    let title = tr(
        app.locale,
        match form.mode() {
            totp_gui::TotpFormMode::Enroll => "totp.enroll",
            totp_gui::TotpFormMode::Verify => "totp.verify",
        },
    );
    text.draw(
        p,
        title,
        d.x() + 76.0,
        d.y() + 51.0,
        type_token(19.0),
        t.text,
    );
    let intro = match form.mode() {
        totp_gui::TotpFormMode::Enroll => {
            "Create replay and throttle protection for a vault entry that already stores a TOTP secret. The vault is unlocked only to read that entry; nothing is re-sealed."
        }
        totp_gui::TotpFormMode::Verify => {
            "Check a code against a vault entry. Accepted codes cannot be replayed, guessing is throttled, and the password and code fields are cleared after every attempt."
        }
    };
    for (i, line) in text
        .wrap(intro, type_token(13.0), d.width() - space_token(56.0), 2)
        .iter()
        .enumerate()
    {
        text.draw(
            p,
            line,
            d.x() + space_token(28.0),
            d.y() + 88.0 + i as f32 * 19.0,
            type_token(13.0),
            t.text_muted,
        );
    }
    for (field, rect) in totp_field_rects(form.mode(), d) {
        let (label, value, placeholder) = match field {
            totp_gui::TotpFormField::EntryId => (
                tr(app.locale, "totp.entry_id"),
                form.entry_id_text().to_string(),
                "1",
            ),
            totp_gui::TotpFormField::Password => (
                tr(app.locale, "totp.master_password"),
                form.masked_password(),
                "",
            ),
            totp_gui::TotpFormField::Code => (tr(app.locale, "totp.code"), form.masked_code(), ""),
        };
        text.draw(
            p,
            label,
            rect.x(),
            rect.y() - 8.0,
            type_token(12.5),
            t.text_muted,
        );
        p.rounded_rect(rect, radius_token(10.0), t.control);
        let focused = form.focus() == field;
        p.border(
            rect,
            radius_token(10.0),
            if focused {
                stroke::FOCUS
            } else {
                stroke::HAIRLINE
            },
            if focused { accent } else { t.border },
        );
        let (shown, color) = if value.is_empty() {
            (placeholder.to_string(), t.text_faint)
        } else {
            (value, t.text)
        };
        text.draw(
            p,
            &text.fit(
                &sanitize_display(&shown, 256),
                type_token(15.0),
                rect.width() - space_token(32.0),
            ),
            rect.x() + space_token(16.0),
            rect.center().y + 5.5,
            type_token(15.0),
            color,
        );
    }
    if let Some(message) = form.message() {
        let color = if message.is_success() {
            sem(t.kind).0
        } else {
            sem(t.kind).2
        };
        for (i, line) in text
            .wrap(
                &totp_message_text(message),
                type_token(12.5),
                d.width() - space_token(56.0),
                2,
            )
            .iter()
            .enumerate()
        {
            text.draw(
                p,
                line,
                d.x() + space_token(28.0),
                d.bottom() - 92.0 + i as f32 * 18.0,
                type_token(12.5),
                color,
            );
        }
    }
    let (cancel, confirm) = buttons_for(d);
    button(
        app,
        text,
        p,
        cancel,
        tr(app.locale, "totp.cancel"),
        false,
        true,
    );
    button(app, text, p, confirm, title, true, true);
}

/// Vault dialog: masked master-password fields for create /
/// unlock; once unlocked, selectable entry rows (id, kind,
/// title, username, masked secret) with Reveal/Edit/Delete
/// for the selected entry above the add/edit fields, plus
/// Lock and Close. A revealed secret shows for 15 seconds
/// in its row and is never exported, logged, or announced.
fn draw_vault_dialog(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    let Some(Dialog::Vault(form)) = &app.dialog else {
        return;
    };
    let t = &app.theme;
    let accent = if t.is_glass() {
        app_palette_with_accent(t.kind, app.accent).accent
    } else {
        t.accent
    };
    p.fill_rect(
        Rect::new(0.0, 0.0, w, h),
        Color::BLACK.with_alpha(scrim_alpha::MEDIUM),
    );
    let d = vault_dialog_rect(form, w, h);
    p.shadow(
        d,
        radius_token(16.0),
        elevation::DIALOG_SM.offset(),
        elevation::DIALOG_SM.blur,
        Color::BLACK.with_alpha(shadow_alpha::DIALOG),
    );
    p.rounded_rect(d, radius_token(16.0), t.dialog_surface());
    p.border(d, radius_token(16.0), stroke::HAIRLINE, t.border);
    icon_shield(
        p,
        d.x() + space_token(44.0),
        d.y() + 44.0,
        icon_token(17.0),
        app_palette_with_accent(t.kind, app.accent).accent,
    );
    icon_check(
        p,
        d.x() + 44.0,
        d.y() + 44.0,
        icon_token(10.0),
        Color::WHITE,
    );
    let unlocked = form.is_unlocked();
    let title = if unlocked {
        tr(app.locale, "vault.unlocked")
    } else {
        match form.mode() {
            vault_gui::VaultFormMode::Create => tr(app.locale, "vault.create"),
            vault_gui::VaultFormMode::Unlock => tr(app.locale, "vault.unlock"),
        }
    };
    text.draw(
        p,
        title,
        d.x() + 76.0,
        d.y() + 51.0,
        type_token(19.0),
        t.text,
    );
    let intro = if unlocked {
        "Select an entry to reveal its secret for 15 seconds, edit it, or delete it. Secrets are masked by default and never exported. Auto-locks after 5 minutes idle."
    } else {
        match form.mode() {
            vault_gui::VaultFormMode::Create => {
                "Choose a master password and confirm it. There is no recovery backdoor: lose it and the vault stays sealed. The password fields are cleared after every attempt."
            }
            vault_gui::VaultFormMode::Unlock => {
                "Enter the master password to unlock. Secrets stay masked unless you reveal one for 15 seconds. The password field is cleared after every attempt."
            }
        }
    };
    for (i, line) in text
        .wrap(intro, type_token(13.0), d.width() - space_token(56.0), 2)
        .iter()
        .enumerate()
    {
        text.draw(
            p,
            line,
            d.x() + space_token(28.0),
            d.y() + 88.0 + i as f32 * 19.0,
            type_token(13.0),
            t.text_muted,
        );
    }
    if unlocked {
        text.draw(
            p,
            "ENTRIES",
            d.x() + space_token(28.0),
            d.y() + 132.0,
            type_token(11.5),
            t.text_faint,
        );
        let entries = form.entries();
        let now = now_unix();
        if entries.is_empty() {
            text.draw(
                p,
                "No entries yet. Add the first one below.",
                d.x() + space_token(28.0),
                d.y() + 160.0,
                type_token(13.0),
                t.text_muted,
            );
        } else {
            // Five selectable rows, windowed around the
            // selection; the hint line counts the rest so
            // nothing is silently dropped.
            let range = form.visible_entry_range(5);
            for (entry, (_, rect)) in entries[range.clone()]
                .iter()
                .zip(vault_entry_row_rects(form, d))
            {
                let selected = form.selected_id() == Some(entry.id);
                if selected {
                    p.rounded_rect(rect, radius_token(8.0), t.control);
                    p.border(rect, radius_token(8.0), stroke::HAIRLINE, accent);
                }
                let row = if entry.username.is_empty() {
                    format!(
                        "#{} \u{b7} {} \u{b7} {}",
                        entry.id,
                        sanitize_display(&entry.kind, 64),
                        sanitize_display(&entry.title, 256)
                    )
                } else {
                    format!(
                        "#{} \u{b7} {} \u{b7} {} \u{b7} {}",
                        entry.id,
                        sanitize_display(&entry.kind, 64),
                        sanitize_display(&entry.title, 256),
                        sanitize_display(&entry.username, 256)
                    )
                };
                text.draw(
                    p,
                    &text.fit(&row, type_token(13.0), rect.width() - 190.0),
                    rect.x() + space_token(8.0),
                    rect.center().y + 4.5,
                    type_token(13.0),
                    t.text,
                );
                // Masked by default; the revealed secret is
                // drawn only inside its 15-second window and
                // fitted to the row (a longer secret is
                // ellipsized here, never exported to read it).
                let (mut secret_shown, secret_color) = match form
                    .revealed_secret(now)
                    .filter(|_| form.is_revealed(entry.id, now))
                {
                    Some(secret) => {
                        // Both plaintext copies (sanitized and
                        // fitted) are wiped, not left in freed
                        // heap memory after the frame.
                        let mut clean = sanitize_display(secret, 256);
                        let shown = text.fit(&clean, type_token(13.0), 170.0);
                        wipe_string(&mut clean);
                        (shown, t.text)
                    }
                    None => ("********".to_string(), t.text_faint),
                };
                text.draw(
                    p,
                    &secret_shown,
                    rect.right() - space_token(8.0) - text.width(&secret_shown, type_token(13.0)),
                    rect.center().y + 4.5,
                    type_token(13.0),
                    secret_color,
                );
                wipe_string(&mut secret_shown);
            }
        }
        let hint = if let Some(id) = form.editing_id() {
            format!(
                "Editing entry #{id} \u{b7} blank secret keeps the current secret \u{b7} Esc cancels"
            )
        } else if entries.len() > 5 {
            let range = form.visible_entry_range(5);
            format!(
                "Showing {}-{} of {} \u{b7} Up/Down select \u{b7} Alt+R reveal \u{b7} Alt+E edit \u{b7} Alt+D delete",
                range.start + 1,
                range.end,
                entries.len()
            )
        } else {
            "Up/Down select \u{b7} Alt+R reveal/hide \u{b7} Alt+E edit \u{b7} Alt+D delete"
                .to_string()
        };
        text.draw(
            p,
            &text.fit(&hint, type_token(12.0), d.width() - space_token(56.0)),
            d.x() + space_token(28.0),
            d.y() + 286.0,
            type_token(12.0),
            t.text_faint,
        );
        let (reveal, edit, delete) = vault_action_rects(d);
        let selected = form.selected_id();
        let revealed = selected.is_some_and(|id| form.is_revealed(id, now));
        button(
            app,
            text,
            p,
            reveal,
            tr(
                app.locale,
                if revealed {
                    "vault.hide"
                } else {
                    "vault.reveal"
                },
            ),
            false,
            selected.is_some(),
        );
        button(
            app,
            text,
            p,
            edit,
            tr(app.locale, "vault.edit"),
            false,
            selected.is_some(),
        );
        button(
            app,
            text,
            p,
            delete,
            tr(app.locale, "vault.delete"),
            false,
            selected.is_some(),
        );
    }
    for (field, rect) in vault_field_rects(form, d) {
        let (value, placeholder) = match field {
            vault_gui::VaultFormField::Password => (form.masked_password(), ""),
            vault_gui::VaultFormField::Confirm => (form.masked_confirm(), ""),
            vault_gui::VaultFormField::Title => (form.title().to_string(), "Entry title"),
            vault_gui::VaultFormField::Username => {
                (form.username().to_string(), "Username (optional)")
            }
            vault_gui::VaultFormField::Secret => (
                form.masked_secret(),
                if form.editing_id().is_some() {
                    "Leave blank to keep the current secret"
                } else {
                    ""
                },
            ),
        };
        text.draw(
            p,
            vault_field_label(app.locale, field),
            rect.x(),
            rect.y() - 8.0,
            type_token(12.5),
            t.text_muted,
        );
        p.rounded_rect(rect, radius_token(10.0), t.control);
        let focused = form.focus() == field;
        p.border(
            rect,
            radius_token(10.0),
            if focused {
                stroke::FOCUS
            } else {
                stroke::HAIRLINE
            },
            if focused { accent } else { t.border },
        );
        let (shown, color) = if value.is_empty() {
            (placeholder.to_string(), t.text_faint)
        } else {
            (value, t.text)
        };
        text.draw(
            p,
            &text.fit(
                &sanitize_display(&shown, 256),
                type_token(15.0),
                rect.width() - space_token(32.0),
            ),
            rect.x() + space_token(16.0),
            rect.center().y + 5.5,
            type_token(15.0),
            color,
        );
    }
    if let Some(id) = form.pending_delete_id() {
        // Explicit confirmation, naming only the entry id.
        let bar = vault_delete_bar_rect(d);
        p.rounded_rect(bar, radius_token(10.0), t.control);
        p.border(bar, radius_token(10.0), stroke::HAIRLINE, sem(t.kind).2);
        text.draw(
            p,
            &text.fit(
                &format!("Delete entry #{id}? This cannot be undone."),
                type_token(13.0),
                bar.width() - 260.0,
            ),
            bar.x() + space_token(14.0),
            bar.center().y + 4.5,
            type_token(13.0),
            t.text,
        );
        let (keep, confirm_delete) = vault_delete_confirm_rects(d);
        button(
            app,
            text,
            p,
            keep,
            tr(app.locale, "vault.keep_entry"),
            false,
            true,
        );
        button(
            app,
            text,
            p,
            confirm_delete,
            tr(app.locale, "vault.delete_entry"),
            true,
            true,
        );
    } else if let Some(message) = form.message() {
        let color = if message.is_success() {
            sem(t.kind).0
        } else {
            sem(t.kind).2
        };
        for (i, line) in text
            .wrap(
                &vault_message_text(message),
                type_token(12.5),
                d.width() - space_token(56.0),
                2,
            )
            .iter()
            .enumerate()
        {
            text.draw(
                p,
                line,
                d.x() + space_token(28.0),
                d.bottom() - 92.0 + i as f32 * 18.0,
                type_token(12.5),
                color,
            );
        }
    }
    let (cancel, confirm) = buttons_for(d);
    if unlocked {
        button(
            app,
            text,
            p,
            vault_close_rect(d),
            tr(app.locale, "vault.close"),
            false,
            true,
        );
        button(
            app,
            text,
            p,
            cancel,
            tr(app.locale, "vault.lock"),
            false,
            true,
        );
        button(
            app,
            text,
            p,
            confirm,
            tr(
                app.locale,
                if form.editing_id().is_some() {
                    "vault.save_entry"
                } else {
                    "vault.add_entry"
                },
            ),
            true,
            true,
        );
    } else {
        button(
            app,
            text,
            p,
            cancel,
            tr(app.locale, "totp.cancel"),
            false,
            true,
        );
        button(app, text, p, confirm, title, true, true);
    }
}

fn draw_dialog(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    if matches!(app.dialog, Some(Dialog::Totp(_))) {
        draw_totp_dialog(app, text, p, w, h);
        return;
    }
    if matches!(app.dialog, Some(Dialog::Vault(_))) {
        draw_vault_dialog(app, text, p, w, h);
        return;
    }
    let t = &app.theme;
    // Scrim + fully opaque dialog (never glass-translucent: text
    // over a busy page must stay readable).
    p.fill_rect(
        Rect::new(0.0, 0.0, w, h),
        Color::BLACK.with_alpha(scrim_alpha::MEDIUM),
    );
    let d = dialog_rect(w, h);
    p.shadow(
        d,
        radius_token(16.0),
        elevation::DIALOG_SM.offset(),
        elevation::DIALOG_SM.blur,
        Color::BLACK.with_alpha(shadow_alpha::DIALOG),
    );
    p.rounded_rect(d, radius_token(16.0), t.dialog_surface());
    p.border(d, radius_token(16.0), stroke::HAIRLINE, t.border);
    let (title, body, confirm_label) = match &app.dialog {
        Some(Dialog::Info { title, body }) => (title.clone(), body.clone(), "Got it"),
        Some(Dialog::ConfirmGrant(scope, _expires_at, _issued_at)) => (
            format!("Grant {}?", scope.label()),
            format!(
                "This is a write scope ({}). Agents will still need your confirmation for every single action, and each decision is audit-logged. You can revoke it here at any time. This confirmation expires in 120 seconds.",
                scope.id()
            ),
            "Grant scope",
        ),
        Some(Dialog::Totp(_)) => return, // drawn by draw_totp_dialog
        Some(Dialog::Vault(_)) => return, // drawn by draw_vault_dialog
        None => return,
    };
    icon_shield(
        p,
        d.x() + space_token(44.0),
        d.y() + 44.0,
        icon_token(17.0),
        app_palette_with_accent(t.kind, app.accent).accent,
    );
    icon_check(
        p,
        d.x() + 44.0,
        d.y() + 44.0,
        icon_token(10.0),
        Color::WHITE,
    );
    text.draw(
        p,
        &text.fit(
            &sanitize_display(&title, 256),
            type_token(19.0),
            d.width() - 110.0,
        ),
        d.x() + 76.0,
        d.y() + 51.0,
        type_token(19.0),
        t.text,
    );
    for (i, line) in text
        .wrap(
            &sanitize_display(&body, 2048),
            type_token(14.0),
            d.width() - space_token(56.0),
            7,
        )
        .iter()
        .enumerate()
    {
        text.draw(
            p,
            line,
            d.x() + space_token(28.0),
            d.y() + 96.0 + i as f32 * 21.0,
            type_token(14.0),
            t.text_muted,
        );
    }
    let (cancel, confirm) = dialog_buttons(w, h);
    if matches!(app.dialog, Some(Dialog::ConfirmGrant(_, _, _))) {
        button(app, text, p, cancel, "Cancel", false, true);
    }
    button(app, text, p, confirm, confirm_label, true, true);
}

// ---------- input ----------
fn click(app: &mut App, x: f32, y: f32, w: f32, h: f32) {
    if w < MIN_WINDOW_W || h < MIN_WINDOW_H {
        return;
    }
    let pt = Point::new(x, y);
    if app.dialog.is_some() {
        if let Some(Dialog::Totp(form)) = &app.dialog {
            let d = totp_dialog_rect(form.mode(), w, h);
            let (cancel, confirm) = buttons_for(d);
            if confirm.contains(pt) {
                app.submit_totp_form();
            } else if cancel.contains(pt) || !d.contains(pt) {
                // Dropping the form wipes its secret fields.
                app.dialog = None;
            } else {
                for (field, rect) in totp_field_rects(form.mode(), d) {
                    if rect.contains(pt) {
                        if let Some(Dialog::Totp(form)) = &mut app.dialog {
                            form.set_focus(field);
                        }
                        break;
                    }
                }
            }
            return;
        }
        if let Some(Dialog::Vault(form)) = &app.dialog {
            let d = vault_dialog_rect(form, w, h);
            let unlocked = form.is_unlocked();
            let pending_delete = form.pending_delete_id().is_some();
            let (cancel, confirm) = buttons_for(d);
            let (reveal, edit, delete) = vault_action_rects(d);
            let (keep, confirm_delete) = vault_delete_confirm_rects(d);
            let rows = vault_entry_row_rects(form, d);
            let fields = vault_field_rects(form, d);
            // Any click in the dialog is activity for the
            // 5-minute idle auto-lock.
            if let Some(Dialog::Vault(form)) = &mut app.dialog {
                form.note_activity(now_unix());
            }
            if pending_delete {
                // The confirmation is modal inside the dialog:
                // only Keep / Delete entry (or closing the
                // whole panel) act; other clicks do nothing.
                if confirm_delete.contains(pt) {
                    app.confirm_delete_vault_entry();
                } else if keep.contains(pt) {
                    if let Some(Dialog::Vault(form)) = &mut app.dialog {
                        form.cancel_delete();
                    }
                    app.status = "Deletion cancelled; the entry was kept.".into();
                } else if !d.contains(pt) {
                    // Outside click during pending delete locks
                    // (audited), it does not silently vanish.
                    app.lock_vault();
                }
            } else if confirm.contains(pt) {
                if unlocked {
                    app.add_vault_entry();
                } else {
                    app.submit_vault_form();
                }
            } else if cancel.contains(pt) {
                if unlocked {
                    app.lock_vault();
                } else {
                    // Dropping the form wipes its secret fields.
                    app.dialog = None;
                }
            } else if (unlocked && vault_close_rect(d).contains(pt)) || !d.contains(pt) {
                // Close/outside goes through lock_vault so the
                // lock is audited and the status stops claiming
                // the vault is unlocked.
                if unlocked {
                    app.lock_vault();
                } else {
                    app.dialog = None;
                }
            } else if unlocked && reveal.contains(pt) {
                app.toggle_vault_reveal();
            } else if unlocked && edit.contains(pt) {
                app.begin_edit_vault_entry();
            } else if unlocked && delete.contains(pt) {
                app.request_delete_vault_entry();
            } else if unlocked && rows.iter().any(|(_, rect)| rect.contains(pt)) {
                let id = rows
                    .iter()
                    .find(|(_, rect)| rect.contains(pt))
                    .map(|(id, _)| *id);
                if let (Some(id), Some(Dialog::Vault(form))) = (id, &mut app.dialog) {
                    form.select_entry(id, now_unix());
                }
            } else {
                for (field, rect) in fields {
                    if rect.contains(pt) {
                        if let Some(Dialog::Vault(form)) = &mut app.dialog {
                            form.focus_field_at(field, now_unix());
                        }
                        break;
                    }
                }
            }
            return;
        }
        let (cancel, confirm) = dialog_buttons(w, h);
        if confirm.contains(pt) {
            app.confirm_dialog();
        } else if (dialog_has_cancel(&app.dialog) && cancel.contains(pt))
            || !dialog_rect(w, h).contains(pt)
        {
            app.dialog = None;
        }
        return;
    }
    let l = layout_content(w, h);
    if l.accent_btn.contains(pt) {
        app.accent = app.accent.next();
        app.theme = security_theme(app.theme.kind, app.accent);
        app.status = format!("accent: {}", app.accent.name());
        return;
    }
    for (i, kind) in [ThemeKind::Light, ThemeKind::Dark, ThemeKind::Glass]
        .into_iter()
        .enumerate()
    {
        if l.theme_btns[i].contains(pt) {
            app.theme = security_theme(kind, app.accent);
            return;
        }
    }
    if l.refresh_btn.contains(pt) {
        app.refresh();
        return;
    }
    for (i, page) in Page::ALL.into_iter().enumerate() {
        if l.nav[i].contains(pt) {
            app.set_page(page);
            return;
        }
    }
    if l.about_btn.contains(pt) {
        app.open_dialog(Dialog::Info {
            title: "What this tool does".into(),
            body: "Crabby Security Center reports protection status from read-only probes and labels anything it cannot verify as \"not verified\" instead of guessing. It hashes and quarantines files, runs ClamAV only when it is installed, and gates AI-agent access behind scopes you grant, with a tamper-evident audit log. It is not an antivirus, it does not change system settings, and it sends no telemetry.".into(),
        });
        return;
    }
    match app.page {
        Page::Overview => {}
        Page::Scan => {
            let sl = scan_layout(&l);
            if sl.hash_btn.contains(pt) {
                app.hash_self(false);
            } else if sl.scan_btn.contains(pt) {
                if app.engine.is_available() {
                    app.hash_self(true);
                } else {
                    app.open_dialog(Dialog::Info {
                        title: "No scan engine".into(),
                        body: "ClamAV was not found on this system, so there is nothing honest to run. Crabby will not simulate a scan or call a file clean. Install ClamAV (or your platform antivirus) and re-check; hashing and quarantine work without it.".into(),
                    });
                }
            } else if sl.quarantine_btn.contains(pt) {
                app.quarantine_last_scan();
            }
        }
        Page::Privacy => {
            for (i, tog) in app.privacy.toggles().iter().enumerate() {
                if privacy_row(&l, i).contains(pt) {
                    let id = tog.id;
                    app.toggle_privacy(id);
                    return;
                }
            }
        }
        Page::Agent => {
            for (i, scope) in AgentScope::ALL.into_iter().enumerate() {
                if agent_scope_row(&l, i).contains(pt) {
                    app.toggle_scope(scope);
                    return;
                }
            }
        }
        Page::Vault => {
            let vl = vault_layout(&l);
            if vl.generate_btn.contains(pt) {
                let opts = vault::GeneratorOptions::default();
                match vault::generate_password(&opts, &mut vault::OsRandom) {
                    Ok(password) => {
                        app.clear_generated_password();
                        app.generated_password = Some(password);
                        app.generated_password_at = Some(now_unix());
                        app.status =
                            "Generated locally from the OS random source. Not stored anywhere; wiped after 120 seconds or when you leave this page."
                                .into();
                    }
                    Err(e) => {
                        app.open_dialog(Dialog::Info {
                            title: "Generator unavailable".into(),
                            body: format!(
                                "The OS random source could not be read ({e}), so no password was generated. Crabby will not fall back to a predictable generator."
                            ),
                        });
                    }
                }
            } else if vl.create_btn.contains(pt) {
                if app.state_load_failed || app.state_dir.is_none() {
                    app.status = "Vault creation is disabled: saved security state could not be loaded, so whether a vault exists is unknown.".into();
                } else {
                    app.open_dialog(Dialog::Vault(vault_gui::VaultForm::new(
                        vault_gui::VaultFormMode::Create,
                    )));
                }
            } else if vl.unlock_btn.contains(pt) {
                if app.state_load_failed || app.state_dir.is_none() {
                    app.status =
                        "Vault unlock is disabled: saved security state could not be loaded."
                            .into();
                } else {
                    app.open_dialog(Dialog::Vault(vault_gui::VaultForm::new(
                        vault_gui::VaultFormMode::Unlock,
                    )));
                }
            } else if vl.totp_enroll_btn.contains(pt) {
                app.open_dialog(Dialog::Totp(totp_gui::TotpEntryForm::new(
                    totp_gui::TotpFormMode::Enroll,
                )));
            } else if vl.totp_verify_btn.contains(pt) {
                app.open_dialog(Dialog::Totp(totp_gui::TotpEntryForm::new(
                    totp_gui::TotpFormMode::Verify,
                )));
            } else if vl.passkey_btn.contains(pt) {
                app.open_dialog(Dialog::Info {
                    title: "Passkeys not available yet".into(),
                    body: "The WebAuthn ceremony model, credential registry, clone detection and assertion signature verification (ES256/EdDSA/RS256) are implemented in crabby-auth, but there is no authenticator backend in this build (no CTAP2, Windows Hello, Touch ID or Android integration) to create or use a credential. Adding a passkey is therefore not offered yet; nothing here can fake a successful sign-in.".into(),
                });
            }
        }
    }
}

fn theme_from(choice: ThemeChoice) -> Theme {
    security_theme(
        match choice {
            ThemeChoice::Light => ThemeKind::Light,
            ThemeChoice::Dark => ThemeKind::Dark,
            ThemeChoice::Glass => ThemeKind::Glass,
        },
        AccentChoice::Coral,
    )
}

/// Single-line, control/bidi-stripped text for terminal
/// output: paths, evidence, and errors are attacker-influenced
/// strings and must not inject escape sequences or extra lines
/// into a terminal or log.
fn term(text: &str) -> String {
    sanitize_display(text, 1024)
}

/// Load persisted policy+privacy for headless modes. Failure
/// is an honest error: fabricating an empty policy would
/// report "no scopes granted, agent API off" for a system
/// where the real state could not be read.
fn load_persisted_for_cli() -> Result<PersistedState, String> {
    let dir = state_dir().ok_or_else(|| {
        "no state directory found; refusing to report a fabricated empty policy".to_string()
    })?;
    PersistedState::load(&dir).map_err(|e| format!("saved security state failed verification: {e}"))
}

fn print_once() -> i32 {
    let state = match load_persisted_for_cli() {
        Ok(state) => state,
        Err(e) => {
            eprintln!("crabby-security: {}", term(&e.to_string()));
            return 1;
        }
    };
    let engine = detect_scan_engine();
    let agent_api_enabled = state
        .privacy
        .get("agent-api")
        .map(|t| t.enabled)
        .unwrap_or(false);
    let report = probe_all_with_agent_api(&state.policy, &engine, agent_api_enabled);
    outln!(
        "Crabby Security Center — {} ({}) · score {}/100 ({})",
        term(&report.hostname),
        term(&report.os),
        report.score.value,
        report.score.grade()
    );
    outln!("{}", term(&report.score.summary()));
    outln!(
        "Scan engine: {} · this tool is not an antivirus",
        term(&engine.label())
    );
    for c in &report.checks {
        outln!("\n[{}] {}", c.status.label(), term(&c.title));
        outln!("  {}", term(&c.detail));
        outln!("  evidence: {}", term(&c.evidence));
        if let Some(r) = &c.recommendation {
            outln!("  next: {}", term(r));
        }
    }
    let recs = report.recommendations();
    if !recs.is_empty() {
        outln!("\nRecommendations (worst first):");
        for r in recs {
            outln!("  - {}: {}", r.category.label(), term(&r.action));
        }
    }
    // Documented exit codes: 0 all verified protected,
    // 2 at-risk/attention findings, 3 unverified/incomplete.
    if report.score.at_risk > 0 || report.score.attention > 0 {
        2
    } else if report.score.unverified > 0
        || report.score.missing_categories > 0
        || report.score.total == 0
    {
        3
    } else {
        0
    }
}

/// `--json`: one JSON document wrapping status/checks/actions,
/// with the persisted policy and the real agent-api toggle.
fn print_json() -> i32 {
    let state = match load_persisted_for_cli() {
        Ok(state) => state,
        Err(e) => {
            eprintln!("crabby-security: {}", term(&e.to_string()));
            return 1;
        }
    };
    let engine = detect_scan_engine();
    let agent_api_enabled = state
        .privacy
        .get("agent-api")
        .map(|t| t.enabled)
        .unwrap_or(false);
    let report = probe_all_with_agent_api(&state.policy, &engine, agent_api_enabled);
    outln!(
        "{{\"status\":{},\"checks\":{},\"actions\":{}}}",
        api_status(&report, &state.policy, &engine),
        api_list_checks(&report),
        api_list_actions(&state.policy, agent_api_enabled)
    );
    if report.score.at_risk > 0 || report.score.attention > 0 {
        2
    } else if report.score.unverified > 0
        || report.score.missing_categories > 0
        || report.score.total == 0
    {
        3
    } else {
        0
    }
}

fn parse_render_size(v: &str) -> Option<(u32, u32)> {
    // Strict WxH digits only (no sign, spaces, or padding
    // tricks), length-capped before parsing.
    if v.len() > 32 || !v.bytes().all(|b| b.is_ascii_digit() || b == b'x') {
        return None;
    }
    let (a, b) = v.split_once('x')?;
    if a.is_empty() || b.is_empty() || b.contains('x') {
        return None;
    }
    let w: u32 = a.parse().ok()?;
    let h: u32 = b.parse().ok()?;
    if (1000..=3840).contains(&w) && (720..=2160).contains(&h) {
        Some((w, h))
    } else {
        None
    }
}

/// Parse an optional env choice strictly: unset is `None`,
/// set-but-invalid (including empty and non-UTF-8) is an
/// error the caller turns into a usage exit *before* the app
/// is constructed, so a bad value cannot first persist a
/// session-open audit entry.
fn parse_env_choice<T>(
    value: Option<std::ffi::OsString>,
    parse: impl Fn(&str) -> Option<T>,
) -> Result<Option<T>, ()> {
    match value {
        None => Ok(None),
        Some(v) => v.to_str().and_then(parse).map(Some).ok_or(()),
    }
}

/// Collect argv with a count cap: `parse_args` caps each
/// argument, but an unbounded argument count must not be
/// collected (and UTF-8 converted) first.
fn collect_args_limited<I: Iterator<Item = std::ffi::OsString>>(
    args: I,
) -> Result<Vec<String>, String> {
    let collected = utf8_args(args.take(65))?;
    if collected.len() > 64 {
        return Err("too many arguments".into());
    }
    Ok(collected)
}

fn render_png(app: &mut App, text: &Text, path: &str, size: (u32, u32)) {
    // Render never scans, hashes, audits, or persists: it
    // draws the probe state App::new_inner(render) collected.
    // The size was validated in main before construction.
    let (w, h) = size;
    let mut fb = Framebuffer::new(w, h);
    draw(app, text, &mut fb, w as f32, h as f32, 1.0);
    let png = encode_png_argb(fb.pixels(), w, h);
    if png.is_empty() {
        eprintln!("crabby-security: render encoding failed; nothing written");
        std::process::exit(1);
    }
    // Never panic on a render path; never follow a symlink
    // (destination or any parent component).
    if let Err(e) = write_render_png(path, &png) {
        eprintln!("crabby-security: {}", term(&e.to_string()));
        std::process::exit(1);
    }
    outln!("rendered {} ({w}x{h})", term(path));
}

// ---------- headless TOTP enroll/verify (see totp_verify) ----------

/// Read one bounded line from stdin for a secret (master
/// password or code). Secrets come from stdin only — never
/// argv or the environment, which other local processes can
/// read — and are never printed back. Only the line ending is
/// stripped; interior/leading spaces in a password survive.
/// Honest limit: terminal echo is not disabled (no terminal
/// backend in this crate yet), so use a trusted terminal or
/// pipe from a password manager.
fn read_secret_line(reader: &mut impl std::io::Read, what: &str) -> Result<String, String> {
    // Byte-at-a-time, never read past the newline: a buffered
    // reader can read ahead and retain the *next* secret
    // (password + TOTP code) in an unwiped heap buffer.
    // Reserve the full bounded capacity upfront so the secret
    // never reallocates (leaving copies in freed heap blocks).
    let mut bytes: Vec<u8> = Vec::with_capacity(4098);
    loop {
        let mut byte = [0u8; 1];
        match reader.read(&mut byte) {
            Ok(0) => break,
            Ok(_) => {
                if byte[0] == b'\n' {
                    break;
                }
                bytes.push(byte[0]);
                if bytes.len() > 4098 {
                    wipe_bytes(&mut bytes);
                    return Err(format!("{what} on stdin is oversized"));
                }
            }
            Err(e) => {
                wipe_bytes(&mut bytes);
                return Err(format!("cannot read {what} from stdin: {e}"));
            }
        }
    }
    if bytes.last() == Some(&b'\r') {
        bytes.pop();
    }
    if bytes.is_empty() {
        // `\r\n` is an empty line, same as `\n`.
        return Err(format!("{what} missing on stdin"));
    }
    if bytes.len() > 4096 {
        wipe_bytes(&mut bytes);
        return Err(format!("{what} on stdin is oversized"));
    }
    match String::from_utf8(bytes) {
        Ok(line) => Ok(line),
        Err(e) => {
            let mut bytes = e.into_bytes();
            wipe_bytes(&mut bytes);
            Err(format!("{what} on stdin is not valid UTF-8"))
        }
    }
}

fn wipe_bytes(bytes: &mut Vec<u8>) {
    for b in bytes.iter_mut() {
        // SAFETY: valid, uniquely borrowed memory.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    for slot in bytes.spare_capacity_mut() {
        // SAFETY: valid, uniquely borrowed memory.
        unsafe { std::ptr::write_volatile(slot.as_mut_ptr(), 0) };
    }
    bytes.clear();
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

/// Wipe a secret string's whole allocation (capacity, not
/// just length: popped/reserved bytes can hold secret
/// remnants) with volatile writes the compiler cannot elide.
fn wipe_string(s: &mut String) {
    let cap = s.capacity();
    unsafe {
        for i in 0..cap {
            std::ptr::write_volatile(s.as_mut_ptr().add(i), 0);
        }
    }
    s.clear();
}

/// Code shape accepted by the CLI: 6-8 ASCII digits, exactly
/// the range the GUI form enforces (`totp_gui`) before it
/// calls the core. Checking shape here keeps a malformed code
/// (a typo, a pasted password, grouped digits with spaces)
/// from reaching the verifier and counting toward its
/// persisted throttle; a well-formed but wrong code still
/// goes to the core and counts, exactly as in the GUI.
fn totp_code_shape_ok(code: &str) -> bool {
    (6..=8).contains(&code.len()) && code.bytes().all(|b| b.is_ascii_digit())
}

/// Secret reader over the raw stdin descriptor, never
/// `StdinLock`: its internal buffer reads ahead and would
/// retain the next secret (password + TOTP code) in an
/// unwiped heap buffer, defeating read_secret_line's
/// byte-at-a-time design. Unix dups fd 0; other platforms
/// fall back to the buffered handle (documented limit).
#[cfg(unix)]
fn secret_stdin() -> Result<std::fs::File, String> {
    use std::os::unix::io::FromRawFd;
    extern "C" {
        fn dup(fd: i32) -> i32;
    }
    // SAFETY: dup(0) duplicates the stdin descriptor; the
    // returned fd is owned by the File and closed on drop.
    let fd = unsafe { dup(0) };
    if fd < 0 {
        return Err("cannot open stdin for secret input".into());
    }
    // SAFETY: fd is a fresh owned descriptor from dup.
    Ok(unsafe { std::fs::File::from_raw_fd(fd) })
}
#[cfg(not(unix))]
fn secret_stdin() -> Result<std::io::Stdin, String> {
    Ok(std::io::stdin())
}

fn run_totp_enroll(entry_id: u64) -> i32 {
    let Some(dir) = state_dir() else {
        eprintln!("crabby-security: no state directory found; cannot enroll TOTP");
        return 1;
    };
    let mut reader = match secret_stdin() {
        Ok(r) => r,
        Err(e) => {
            eprintln!("crabby-security: {}", term(&e.to_string()));
            return 2;
        }
    };
    let mut password = match read_secret_line(&mut reader, "master password") {
        Ok(p) => p,
        Err(e) => {
            eprintln!("crabby-security: {}", term(&e.to_string()));
            return 2;
        }
    };
    let result = totp_verify::enroll_from_vault(&dir, password.as_bytes(), entry_id, now_unix());
    wipe_string(&mut password);
    match result {
        Ok(()) => {
            outln!("TOTP verification enrolled for vault entry {entry_id}.");
            0
        }
        Err(e) => {
            eprintln!("crabby-security: {}", term(&e.to_string()));
            1
        }
    }
}

fn run_totp_verify(entry_id: u64) -> i32 {
    let Some(dir) = state_dir() else {
        eprintln!("crabby-security: no state directory found; cannot verify TOTP");
        return 1;
    };
    let mut reader = match secret_stdin() {
        Ok(r) => r,
        Err(e) => {
            eprintln!("crabby-security: {}", term(&e.to_string()));
            return 2;
        }
    };
    let mut password = match read_secret_line(&mut reader, "master password") {
        Ok(p) => p,
        Err(e) => {
            eprintln!("crabby-security: {}", term(&e.to_string()));
            return 2;
        }
    };
    let mut code = match read_secret_line(&mut reader, "TOTP code") {
        Ok(c) => c,
        Err(e) => {
            wipe_string(&mut password);
            eprintln!("crabby-security: {}", term(&e.to_string()));
            return 2;
        }
    };
    if !totp_code_shape_ok(code.trim()) {
        // Malformed shape: refuse locally without unlocking
        // the vault or consuming a throttled attempt. The
        // code itself is never echoed.
        wipe_string(&mut password);
        wipe_string(&mut code);
        eprintln!("crabby-security: TOTP code must be 6-8 digits.");
        return 2;
    }
    let result = totp_verify::verify_from_vault(
        &dir,
        password.as_bytes(),
        entry_id,
        code.trim(),
        now_unix(),
    );
    wipe_string(&mut password);
    wipe_string(&mut code);
    match result {
        Ok(totp_verify::TotpVerifyOutcome::Accepted) => {
            outln!("TOTP code accepted for vault entry {entry_id}.");
            0
        }
        Ok(totp_verify::TotpVerifyOutcome::Rejected) => {
            eprintln!("crabby-security: TOTP code rejected for vault entry {entry_id}.");
            3
        }
        Ok(totp_verify::TotpVerifyOutcome::Replay) => {
            eprintln!(
                "crabby-security: TOTP code already used for vault entry {entry_id}; replay refused."
            );
            3
        }
        Ok(totp_verify::TotpVerifyOutcome::LockedOut { retry_after_secs }) => {
            eprintln!(
                "crabby-security: too many failed TOTP attempts for vault entry {entry_id}; try again in {retry_after_secs}s."
            );
            4
        }
        Err(e) => {
            eprintln!("crabby-security: {}", term(&e.to_string()));
            1
        }
    }
}

/// `--scan` exit codes: only a real no-detection verdict is
/// 0; detected 3, not scanned 4, scan error 5 (hash/IO error
/// is 1, usage error 2). "Not scanned" must never read as
/// success to a script.
fn scan_exit_code(verdict: &ScanVerdict) -> i32 {
    match verdict {
        ScanVerdict::NoDetection { .. } => 0,
        ScanVerdict::Detected { .. } => 3,
        ScanVerdict::NotScanned { .. } => 4,
        ScanVerdict::Error { .. } => 5,
    }
}

/// Pending redraw request that survives across loop
/// iterations until a present actually happens. Hoisting
/// this (like `damage`/`pacer`) fixes a lost full redraw:
/// a click/key coalescing with hover damage inside one
/// frame interval used to have its `full` flag discarded
/// when the pacer was not due, so the next present was
/// clipped hover-only and could hide a dialog.
#[derive(Default)]
struct PendingRedraw {
    dirty: bool,
    full: bool,
}

impl PendingRedraw {
    /// Hover damage only: clipped present is enough.
    fn invalidate_region(&mut self) {
        self.dirty = true;
    }
    /// State changed: next present must be a full frame.
    fn request_full(&mut self) {
        self.dirty = true;
        self.full = true;
    }
    fn clear_after_present(&mut self) {
        self.dirty = false;
        self.full = false;
    }
}

fn main() {
    let argv = match collect_args_limited(std::env::args_os().skip(1)) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("crabby-security: {}", term(&e.to_string()));
            std::process::exit(2);
        }
    };
    let args = match parse_args(argv.into_iter()) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("crabby-security: {}", term(&e.to_string()));
            std::process::exit(2);
        }
    };
    if args.help {
        out!("{HELP}");
        return;
    }
    if let Some(entry_id) = args.totp_enroll {
        std::process::exit(run_totp_enroll(entry_id));
    }
    if let Some(entry_id) = args.totp_verify {
        std::process::exit(run_totp_verify(entry_id));
    }
    if let Some(file) = &args.hash {
        match hash_file(std::path::Path::new(file)) {
            Ok(h) => outln!(
                "{}  {}  ({})",
                h.sha256,
                term(&h.path.to_string_lossy()),
                human_bytes(h.size)
            ),
            Err(e) => {
                eprintln!("crabby-security: {}", term(&e.to_string()));
                std::process::exit(1);
            }
        }
        return;
    }
    if let Some(file) = &args.scan {
        let engine = detect_scan_engine();
        match scan_file(std::path::Path::new(file), &engine) {
            Ok(r) => {
                outln!(
                    "{}  {}",
                    r.hash.sha256,
                    term(&r.hash.path.to_string_lossy())
                );
                outln!("{}", term(&r.verdict.label()));
                let code = scan_exit_code(&r.verdict);
                if code != 0 {
                    std::process::exit(code);
                }
            }
            Err(e) => {
                eprintln!("crabby-security: {}", term(&e.to_string()));
                std::process::exit(1);
            }
        }
        return;
    }
    if args.once {
        std::process::exit(print_once());
    }
    if args.json {
        std::process::exit(print_json());
    }

    let choice = match args.theme {
        Some(theme) => theme,
        None => match std::env::var_os("CRABBY_SEC_THEME") {
            Some(v) if !v.is_empty() => match v.to_str().and_then(|v| {
                // Set-but-whitespace is invalid, like any other
                // bad value — never silently Glass.
                if v.trim().is_empty() || v.trim() != v {
                    None
                } else {
                    parse_theme(v)
                }
            }) {
                Some(theme) => theme,
                None => {
                    eprintln!(
                        "crabby-security: CRABBY_SEC_THEME is set but invalid (light|dark|glass)"
                    );
                    std::process::exit(2);
                }
            },
            _ => ThemeChoice::Glass,
        },
    };
    // Decide render mode before constructing the app, so a
    // render never appends audit entries or persists state.
    // An empty CRABBY_SEC_RENDER is not a render request.
    let render_path = args.render.clone().or_else(|| {
        match std::env::var_os("CRABBY_SEC_RENDER") {
            None => None,
            Some(v) if v.is_empty() => None,
            Some(v) => match v.to_str() {
                // Whitespace-only or padded paths are invalid,
                // not a GUI launch or a trimmed different file.
                Some(v) if v.trim().is_empty() || v.trim() != v => {
                    eprintln!("crabby-security: CRABBY_SEC_RENDER is set but whitespace-padded");
                    std::process::exit(2);
                }
                // Same per-argument cap argv render paths get.
                Some(v) if v.len() > 8192 => {
                    eprintln!("crabby-security: CRABBY_SEC_RENDER is oversized");
                    std::process::exit(2);
                }
                Some(v) => Some(v.to_string()),
                // Non-UTF-8 render request must not silently
                // launch the GUI (which persists audit state).
                None => {
                    eprintln!("crabby-security: CRABBY_SEC_RENDER is not valid UTF-8");
                    std::process::exit(2);
                }
            },
        }
    });
    // Validate every remaining env knob BEFORE constructing
    // the app: construction persists a session-open audit
    // entry, and a usage error must not leave that side
    // effect behind.
    let render_size = if render_path.is_some() {
        match parse_env_choice(
            std::env::var_os("CRABBY_SEC_RENDER_SIZE"),
            parse_render_size,
        ) {
            Ok(sz) => sz.unwrap_or((1180, 800)),
            Err(()) => {
                eprintln!("crabby-security: CRABBY_SEC_RENDER_SIZE must be WxH within 1000x720..3840x2160");
                std::process::exit(2);
            }
        }
    } else {
        (1180, 800)
    };
    let accent_env = match parse_env_choice(
        std::env::var_os("CRABBY_SEC_ACCENT"),
        AccentChoice::from_name,
    ) {
        Ok(a) => a,
        Err(()) => {
            eprintln!("crabby-security: CRABBY_SEC_ACCENT must be coral|teal|navy");
            std::process::exit(2);
        }
    };
    let ui_state_env =
        match parse_env_choice(std::env::var_os("CRABBY_SEC_STATE"), UiState::from_name) {
            Ok(st) => st,
            Err(()) => {
                eprintln!("crabby-security: CRABBY_SEC_STATE must be empty|error|loading");
                std::process::exit(2);
            }
        };
    if ui_state_env.is_some() && render_path.is_none() {
        eprintln!("crabby-security: CRABBY_SEC_STATE is render/demo only");
        std::process::exit(2);
    }
    let dialog_env = match std::env::var_os("CRABBY_SEC_DIALOG") {
        None => false,
        Some(v) if render_path.is_some() && v.to_str() == Some("info") => true,
        Some(_) => {
            eprintln!("crabby-security: CRABBY_SEC_DIALOG=info is render-only");
            std::process::exit(2);
        }
    };
    let mut app = App::new_inner(theme_from(choice), render_path.is_some());
    if let Some(locale) = &args.locale {
        app.locale = Locale::from_tag(locale);
    }
    if let Some(page) = &args.page {
        app.set_page(Page::from_id(page));
    }
    // Shared appearance.accent seeds; per-app env wins below.
    app.accent = load_shared_accent();
    app.theme = security_theme(app.theme.kind, app.accent);
    if let Some(a) = accent_env {
        app.accent = a;
        app.theme = security_theme(app.theme.kind, a);
    }
    if let Some(st) = ui_state_env {
        app.ui_state = st;
    }
    if dialog_env {
        app.open_dialog(Dialog::Info {
            title: "What this tool does".into(),
            body: "Crabby Security Center reports protection status from read-only probes and labels anything it cannot verify instead of guessing. It is not an antivirus.".into(),
        });
    }
    let text = Text::load();

    if let Some(path) = render_path {
        render_png(&mut app, &text, &path, render_size);
        return;
    }

    let config = WindowConfig {
        title: "Crabby Security Center".into(),
        width: 1180,
        height: 800,
    };
    let mut window = match create_window(&config) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("crabby-security: {}", term(&e.to_string()));
            std::process::exit(1);
        }
    };
    let (mut w, mut h) = window.size();
    // Shared frame pacing + damage: hover moves repaint/present
    // only the damaged region into a retained framebuffer;
    // everything else is a full frame.
    let mut pacer = suite::motion::frame_pacer();
    pacer.request_redraw();
    let mut damage = DamageSet::new();
    let mut pending = PendingRedraw::default();
    let mut retained: Option<Framebuffer> = None;
    let mut last_tick = Instant::now();
    let mut hover_last_tick = Instant::now();
    let mut hover_prev = app.hover;
    loop {
        let hover_dt = hover_last_tick.elapsed();
        hover_last_tick = Instant::now();
        if app.hover_fades.tick(hover_dt.as_secs_f32()) {
            for pt in [hover_prev, app.hover] {
                damage.add_rect(DamageRect::new(
                    (pt.x - 260.0) as i32,
                    (pt.y - 48.0) as i32,
                    520,
                    96,
                ));
            }
            pending.invalidate_region();
            pacer.request_redraw();
        }
        let mut wait = pacer
            .wait_duration(Instant::now())
            .unwrap_or(TICK_WAKEUP_CAP)
            .min(TICK_WAKEUP_CAP);
        if app.hover_fades.animating() {
            wait = wait.min(suite::motion::FRAME_INTERVAL);
        }
        let mut dirty = false;
        let mut full = false;
        let event = window.next_event(wait);
        // Expiries run before dispatch, and the event that
        // arrives on the deadline wake is swallowed: the first
        // key/click after idle auto-lock must not be routed
        // into the freshly locked form (typed into the master
        // password field, Enter submitting an empty unlock).
        let vault_ticked = app.vault_tick();
        let password_ticked = app.password_tick();
        let stale_ticked = app.stale_confirm_tick_at(now_unix());
        if vault_ticked || password_ticked || stale_ticked {
            dirty = true;
            full = true;
        }
        if event.is_some() {
            dirty = true;
            full = true;
        }
        match event {
            Some(Event::Key { pressed: true, .. }) if vault_ticked || stale_ticked => {}
            Some(Event::MouseDown { .. }) if vault_ticked || stale_ticked => {}
            Some(Event::DropFiles { .. }) if vault_ticked || stale_ticked => {}
            Some(Event::Close) => break,
            Some(Event::Resize { width, height }) => {
                w = width;
                h = height;
                retained = None;
            }
            Some(Event::MouseMove { x, y, .. }) => {
                let old = app.hover;
                hover_prev = old;
                app.hover = Point::new(x as f32, y as f32);
                if app.dialog.is_none() && !vault_ticked && !password_ticked && !stale_ticked {
                    // Hover-only clipped damage. Never downgrade
                    // a same-iteration auto-lock/password tick:
                    // the locked form must present full-frame,
                    // not clipped to the hover rect.
                    full = false;
                    for pt in [old, app.hover] {
                        damage.add_rect(DamageRect::new(
                            (pt.x - 260.0) as i32,
                            (pt.y - 48.0) as i32,
                            520,
                            96,
                        ));
                    }
                }
            }
            Some(Event::MouseDown {
                x,
                y,
                button: MouseButton::Left,
                ..
            }) => {
                let pt = Point::new(x as f32, y as f32);
                if let Some((_, id, _)) = app.hits.entries().find(|(r, _, _)| r.contains(pt)) {
                    let id = id.to_string();
                    app.a11y.pointer_focus(&id);
                }
                click(&mut app, x as f32, y as f32, w as f32, h as f32)
            }
            Some(Event::DropFiles { paths, .. }) => {
                if app.dialog.is_some() {
                    // Modal: dropped files are ignored while a
                    // dialog is open, never scanned behind it.
                    app.status =
                        "Dropped file ignored while a dialog is open; close it and drop again."
                            .into();
                } else {
                    let extra = paths.len().saturating_sub(1);
                    if let Some(first) = paths.into_iter().next() {
                        app.scan_dropped(first);
                        if extra > 0 {
                            app.status = format!(
                                "{} ({extra} extra dropped file(s) ignored; drop them one at a time)",
                                app.status
                            );
                        }
                    }
                }
            }
            Some(Event::Key {
                key,
                pressed: true,
                modifiers,
                ..
            }) => {
                // Below minimum window size controls are
                // invisible; keyboard must not confirm blind.
                // Escape (cancel/close) still works.
                if (w < MIN_WINDOW_W as u32 || h < MIN_WINDOW_H as u32) && key != Key::Escape {
                    dirty = false;
                } else if matches!(app.dialog, Some(Dialog::Totp(_))) {
                    match key {
                        Key::Escape => app.dialog = None,
                        Key::Enter if !modifiers.ctrl && !modifiers.alt && !modifiers.meta => {
                            app.submit_totp_form()
                        }
                        Key::Tab => {
                            if let Some(Dialog::Totp(form)) = &mut app.dialog {
                                if modifiers.shift {
                                    form.focus_prev();
                                } else {
                                    form.focus_next();
                                }
                            }
                        }
                        Key::Backspace => {
                            if let Some(Dialog::Totp(form)) = &mut app.dialog {
                                form.backspace();
                            }
                        }
                        Key::Space => {
                            if let Some(Dialog::Totp(form)) = &mut app.dialog {
                                form.push_char(' ');
                            }
                        }
                        Key::Char(c) if !modifiers.ctrl && !modifiers.alt && !modifiers.meta => {
                            if let Some(Dialog::Totp(form)) = &mut app.dialog {
                                form.push_char(c);
                            }
                        }
                        _ => {}
                    }
                } else if matches!(app.dialog, Some(Dialog::Vault(_))) {
                    // Vault dialog owns the keyboard while open,
                    // same contract as TOTP: typing goes to the
                    // focused field, Tab/Shift+Tab cycle fields,
                    // Enter submits (adds, or saves the edit,
                    // or confirms an armed deletion). Up/Down
                    // select an entry; Alt+R reveals/re-masks,
                    // Alt+E edits, Alt+D arms deletion. Escape
                    // peels one layer — revealed secret, pending
                    // deletion, in-progress edit — and only then
                    // closes and wipes, so it never leaves a
                    // secret on screen. Any key is activity for
                    // the 5-minute idle auto-lock.
                    if let Some(Dialog::Vault(form)) = &mut app.dialog {
                        form.note_activity(now_unix());
                    }
                    match key {
                        Key::Escape => {
                            let revealed_id = match &app.dialog {
                                Some(Dialog::Vault(form)) => form.selected_id(),
                                _ => None,
                            };
                            let outcome = match &mut app.dialog {
                                Some(Dialog::Vault(form)) => form.escape(now_unix()),
                                _ => vault_gui::VaultEscape::CloseDialog,
                            };
                            match outcome {
                                vault_gui::VaultEscape::CloseDialog => app.lock_vault(),
                                vault_gui::VaultEscape::HidSecret => {
                                    app.status = "Secret hidden again.".into();
                                    if let Some(id) = revealed_id {
                                        app.audit_or_warn(
                                            "security.vault.reveal",
                                            &format!("entry {id}"),
                                            "hidden",
                                        );
                                        app.persist();
                                    }
                                }
                                vault_gui::VaultEscape::CancelledDelete => {
                                    app.status = "Deletion cancelled; the entry was kept.".into();
                                }
                                vault_gui::VaultEscape::CancelledEdit => {
                                    app.status = "Edit cancelled.".into();
                                }
                            }
                        }
                        Key::Enter if !modifiers.ctrl && !modifiers.alt && !modifiers.meta => {
                            let (unlocked, pending_delete) = match &app.dialog {
                                Some(Dialog::Vault(form)) => {
                                    (form.is_unlocked(), form.pending_delete_id().is_some())
                                }
                                _ => (false, false),
                            };
                            if pending_delete {
                                app.confirm_delete_vault_entry();
                            } else if unlocked {
                                app.add_vault_entry();
                            } else {
                                app.submit_vault_form();
                            }
                        }
                        Key::Tab if !matches!(&app.dialog, Some(Dialog::Vault(f)) if f.pending_delete_id().is_some()) => {
                            if let Some(Dialog::Vault(form)) = &mut app.dialog {
                                if modifiers.shift {
                                    form.focus_prev_at(now_unix());
                                } else {
                                    form.focus_next_at(now_unix());
                                }
                            }
                        }
                        Key::Up if !matches!(&app.dialog, Some(Dialog::Vault(f)) if f.pending_delete_id().is_some()) => {
                            if let Some(Dialog::Vault(form)) = &mut app.dialog {
                                form.select_prev(now_unix());
                            }
                        }
                        Key::Down if !matches!(&app.dialog, Some(Dialog::Vault(f)) if f.pending_delete_id().is_some()) => {
                            if let Some(Dialog::Vault(form)) = &mut app.dialog {
                                form.select_next(now_unix());
                            }
                        }
                        Key::Char(c)
                            if modifiers.alt
                                && !modifiers.ctrl
                                && !modifiers.meta
                                && !matches!(&app.dialog, Some(Dialog::Vault(f)) if f.pending_delete_id().is_some()) =>
                        {
                            match c.to_ascii_lowercase() {
                                'r' => app.toggle_vault_reveal(),
                                'e' => app.begin_edit_vault_entry(),
                                'd' => app.request_delete_vault_entry(),
                                _ => {}
                            }
                        }
                        Key::Backspace if !matches!(&app.dialog, Some(Dialog::Vault(f)) if f.pending_delete_id().is_some()) => {
                            if let Some(Dialog::Vault(form)) = &mut app.dialog {
                                form.backspace_at(now_unix());
                            }
                        }
                        Key::Space if !matches!(&app.dialog, Some(Dialog::Vault(f)) if f.pending_delete_id().is_some()) => {
                            if let Some(Dialog::Vault(form)) = &mut app.dialog {
                                form.type_char_at(' ', now_unix());
                            }
                        }
                        Key::Char(c)
                            if !modifiers.ctrl
                                && !modifiers.alt
                                && !modifiers.meta
                                && !matches!(&app.dialog, Some(Dialog::Vault(f)) if f.pending_delete_id().is_some()) =>
                        {
                            if let Some(Dialog::Vault(form)) = &mut app.dialog {
                                form.type_char_at(c, now_unix());
                            }
                        }
                        _ => {}
                    }
                } else if app.dialog.is_some() {
                    // Info/ConfirmGrant modal: page shortcuts
                    // (1-5, r) are ignored while it is open;
                    // Escape cancels, Enter confirms.
                    match key {
                        Key::Escape => app.dialog = None,
                        // Tab/arrows move focus between Cancel
                        // and Confirm; Enter/Space then activate
                        // the focused button, so a keyboard user
                        // who focused Cancel is never confirmed
                        // anyway. With no dialog button focused,
                        // Enter keeps its confirm default.
                        Key::Tab => {
                            let _ = app.a11y.handle_key(if modifiers.shift {
                                A11yKey::ShiftTab
                            } else {
                                A11yKey::Tab
                            });
                        }
                        Key::Left => {
                            let _ = app.a11y.handle_key(A11yKey::Left);
                        }
                        Key::Right => {
                            let _ = app.a11y.handle_key(A11yKey::Right);
                        }
                        Key::Enter | Key::Space
                            if !modifiers.ctrl && !modifiers.alt && !modifiers.meta =>
                        {
                            match app.a11y.focused_id() {
                                Some(id @ ("dialog:cancel" | "dialog:confirm")) => {
                                    let id = id.to_string();
                                    activate_a11y(&mut app, &id, w as f32, h as f32);
                                }
                                _ if key == Key::Enter => app.confirm_dialog(),
                                _ => dirty = false,
                            }
                        }
                        _ => dirty = false,
                    }
                } else {
                    // Accessibility keyboard first: Tab/arrows move
                    // focus, Enter/Space activate the focused control
                    // through the pointer click path.
                    let a11y_key = match key {
                        Key::Tab if modifiers.shift => Some(A11yKey::ShiftTab),
                        Key::Tab => Some(A11yKey::Tab),
                        Key::Left => Some(A11yKey::Left),
                        Key::Right => Some(A11yKey::Right),
                        Key::Up => Some(A11yKey::Up),
                        Key::Down => Some(A11yKey::Down),
                        Key::Home => Some(A11yKey::Home),
                        Key::End => Some(A11yKey::End),
                        Key::Enter => Some(A11yKey::Enter),
                        Key::Space => Some(A11yKey::Space),
                        Key::Char(c) if modifiers.alt => Some(A11yKey::AccessKey(c)),
                        _ => None,
                    };
                    let mut handled = false;
                    if let Some(k) = a11y_key {
                        match app.a11y.handle_key(k) {
                            A11yKeyOutcome::Activate(id) => {
                                activate_a11y(&mut app, &id, w as f32, h as f32);
                                handled = true;
                            }
                            A11yKeyOutcome::Focused(_) | A11yKeyOutcome::Trapped => handled = true,
                            A11yKeyOutcome::Unhandled => {}
                        }
                    }
                    if !handled {
                        match key {
                            Key::Escape => app.dialog = None,
                            // Modified keys belong to the OS/WM:
                            // Ctrl/Alt/Meta+digit or +R must not
                            // switch page or refresh (refresh
                            // disarms a pending quarantine).
                            Key::Char('1')
                                if !modifiers.ctrl && !modifiers.alt && !modifiers.meta =>
                            {
                                app.set_page(Page::Overview)
                            }
                            Key::Char('2')
                                if !modifiers.ctrl && !modifiers.alt && !modifiers.meta =>
                            {
                                app.set_page(Page::Scan)
                            }
                            Key::Char('3')
                                if !modifiers.ctrl && !modifiers.alt && !modifiers.meta =>
                            {
                                app.set_page(Page::Privacy)
                            }
                            Key::Char('4')
                                if !modifiers.ctrl && !modifiers.alt && !modifiers.meta =>
                            {
                                app.set_page(Page::Agent)
                            }
                            Key::Char('5')
                                if !modifiers.ctrl && !modifiers.alt && !modifiers.meta =>
                            {
                                app.set_page(Page::Vault)
                            }
                            Key::Char('r') | Key::F(5)
                                if !modifiers.ctrl && !modifiers.alt && !modifiers.meta =>
                            {
                                app.refresh()
                            }
                            _ => dirty = false,
                        }
                    }
                }
            }
            _ => dirty = false,
        }
        if last_tick.elapsed() >= Duration::from_secs(1) {
            last_tick = Instant::now();
            dirty = true;
            full = true;
        }
        if dirty {
            if full {
                pending.request_full();
            } else {
                pending.invalidate_region();
            }
            pacer.request_redraw();
        }
        if pacer.take_due(Instant::now()) {
            let scale = window.scale_factor();
            let scale = if scale.is_finite() {
                scale.clamp(0.25, 4.0)
            } else {
                1.0
            };
            let (pw, ph) = (
                ((w as f32 * scale) as u32).clamp(1, 8192),
                ((h as f32 * scale) as u32).clamp(1, 8192),
            );
            let fb = retained.get_or_insert_with(|| Framebuffer::new(pw.max(1), ph.max(1)));
            if fb.width() != pw || fb.height() != ph {
                *fb = Framebuffer::new(pw.max(1), ph.max(1));
                pending.request_full();
            }
            if pending.full || damage.is_empty() {
                draw(&mut app, &text, fb, w as f32, h as f32, scale);
                window.present(fb.pixels(), pw, ph);
            } else if let Some(b) = damage.bounding_rect() {
                let clip = Rect::new(
                    b.x.max(0) as f32,
                    b.y.max(0) as f32,
                    b.w.max(0) as f32,
                    b.h.max(0) as f32,
                );
                draw_clipped(&mut app, &text, fb, w as f32, h as f32, scale, Some(clip));
                let region = DamageRect::new(
                    (b.x as f32 * scale) as i32,
                    (b.y as f32 * scale) as i32,
                    (b.w as f32 * scale).ceil() as i32,
                    (b.h as f32 * scale).ceil() as i32,
                );
                match region.to_present_region(pw, ph) {
                    Some(r) => window.present_region(fb.pixels(), pw, ph, r),
                    None => window.present(fb.pixels(), pw, ph),
                }
            }
            damage.clear();
            pending.clear_after_present();
        }
    }
}

#[cfg(test)]
mod pending_redraw_tests {
    use super::PendingRedraw;

    #[test]
    fn full_redraw_survives_coalesced_hover_damage() {
        let mut pending = PendingRedraw::default();
        // Hover first: clipped present would be enough.
        pending.invalidate_region();
        assert!(pending.dirty && !pending.full);
        // Click coalesces before the pacer is due: full must
        // stick across iterations until a present happens.
        pending.request_full();
        assert!(pending.dirty && pending.full);
        // A later hover must not downgrade the pending full.
        pending.invalidate_region();
        assert!(pending.full);
        pending.clear_after_present();
        assert!(!pending.dirty && !pending.full);
        // Hover alone is clipped again after the present.
        pending.invalidate_region();
        assert!(pending.dirty && !pending.full);
    }
}

#[cfg(test)]
mod totp_cli_tests {
    use super::*;

    #[test]
    fn totp_code_shape_matches_gui_range() {
        for ok in ["123456", "1234567", "12345678", "000000"] {
            assert!(totp_code_shape_ok(ok), "{ok}");
        }
        // Malformed shapes are refused before the core, so
        // they cannot count toward the persisted throttle.
        for bad in [
            "",
            "12345",
            "123456789",
            "12345a",
            "123 456",
            "123-456",
            "１２３４５６",
        ] {
            assert!(!totp_code_shape_ok(bad), "{bad:?}");
        }
    }

    #[test]
    fn secret_line_accepts_max_password_plus_line_ending() {
        let read = |bytes: Vec<u8>| {
            let mut cursor = std::io::Cursor::new(bytes);
            read_secret_line(&mut cursor, "master password")
        };
        // A maximal 4096-byte password plus its terminator
        // (LF or CRLF) is within bounds; the terminator is
        // not part of the password.
        let max = "a".repeat(4096);
        assert_eq!(read(format!("{max}\n").into_bytes()).unwrap(), max);
        assert_eq!(read(format!("{max}\r\n").into_bytes()).unwrap(), max);
        assert_eq!(read(max.clone().into_bytes()).unwrap(), max);
        // One byte over, with or without a terminator, is
        // still oversized.
        let over = "a".repeat(4097);
        assert!(read(format!("{over}\n").into_bytes()).is_err());
        assert!(read(over.into_bytes()).is_err());
        // Interior/leading/trailing spaces in a password
        // survive; only the line ending is stripped.
        assert_eq!(read(b" pass word \n".to_vec()).unwrap(), " pass word ");
        assert!(read(Vec::new()).is_err(), "missing line is an error");
    }
    #[test]
    fn terminal_text_is_single_line_and_escape_free() {
        // Paths/evidence are attacker-influenced: newlines,
        // ANSI escapes, and bidi overrides must not reach the
        // terminal.
        let out = term("/tmp/a\nb\x1b[31mred\u{202e}evil\u{2028}x");
        assert!(!out.contains('\n') && !out.contains('\x1b'));
        assert!(!out.contains('\u{202e}') && !out.contains('\u{2028}'));
        assert!(out.contains("/tmp/a"));
        assert!(term(&"x".repeat(5000)).chars().count() <= 1024);
    }

    #[test]
    fn scan_exit_codes_distinguish_not_scanned_and_error() {
        assert_eq!(
            scan_exit_code(&ScanVerdict::NoDetection {
                engine: "ClamAV".into()
            }),
            0
        );
        assert_eq!(
            scan_exit_code(&ScanVerdict::Detected {
                engine: "ClamAV".into(),
                signature: "Eicar".into()
            }),
            3
        );
        assert_eq!(
            scan_exit_code(&ScanVerdict::NotScanned {
                reason: "no engine".into()
            }),
            4
        );
        assert_eq!(
            scan_exit_code(&ScanVerdict::Error {
                message: "boom".into()
            }),
            5
        );
    }

    #[test]
    fn wipe_string_zeroes_capacity_and_clears() {
        let mut secret = String::with_capacity(64);
        secret.push_str("hunter2");
        secret.pop();
        wipe_string(&mut secret);
        assert!(secret.is_empty());
        // Capacity bytes were volatile-zeroed: re-extending
        // the length (test-only) shows no secret remnants.
        unsafe {
            secret.as_mut_vec().set_len(64);
        }
        assert!(secret.bytes().all(|b| b == 0));
    }
}

#[cfg(test)]
mod security5_tests {
    use super::*;

    #[test]
    fn secret_reader_does_not_read_ahead() {
        let mut cursor = std::io::Cursor::new(b"password-one\n123456\n".to_vec());
        assert_eq!(
            read_secret_line(&mut cursor, "master password").unwrap(),
            "password-one"
        );
        // The next secret is still in the stream, not buffered
        // inside the first reader.
        assert_eq!(
            read_secret_line(&mut cursor, "TOTP code").unwrap(),
            "123456"
        );
    }

    #[test]
    fn wrap_fits_long_words_and_marks_truncation() {
        let text = Text::load();
        let lines = text.wrap(&"x".repeat(200), type_token(13.0), 100.0, 2);
        assert!(
            lines
                .iter()
                .all(|l| text.width(l, type_token(13.0)) <= 100.0),
            "{lines:?}"
        );
        let lines = text.wrap(
            "one two three four five six seven eight",
            type_token(13.0),
            60.0,
            1,
        );
        assert_eq!(lines.len(), 1);
        assert!(lines[0].ends_with('\u{2026}'), "{lines:?}");
    }
}

#[cfg(test)]
mod security6_tests {
    use super::*;
    #[test]
    fn empty_crlf_secret_line_is_missing() {
        assert!(read_secret_line(&mut &b"\r\n"[..], "password").is_err());
        assert!(read_secret_line(&mut &b"\n"[..], "password").is_err());
        assert_eq!(
            read_secret_line(&mut &b"pw\r\n"[..], "password").unwrap(),
            "pw"
        );
    }
}

#[cfg(test)]
mod security7_tests {
    use super::*;
    #[test]
    fn stdout_broken_pipe_tolerated() {
        stdout_write(Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe)));
        stdout_write(Ok(()));
    }
}

#[cfg(test)]
mod security8_tests {
    use super::*;

    #[test]
    fn grant_confirmation_window_is_half_open_and_rollback_safe() {
        assert!(!grant_confirmation_expired(100, 220, 100));
        assert!(!grant_confirmation_expired(100, 220, 219));
        assert!(grant_confirmation_expired(100, 220, 220));
        // Clock rolled back before the dialog was issued.
        assert!(grant_confirmation_expired(100, 220, 99));
    }

    #[test]
    fn confirm_never_drops_totp_or_vault_forms() {
        let mut dialog = Some(Dialog::Info {
            title: "t".into(),
            body: "b".into(),
        });
        assert!(!dialog_has_cancel(&dialog));
        assert!(take_grant_confirmation(&mut dialog).is_none());
        assert!(dialog.is_none(), "Info is dismissed by Got it");

        let mut dialog = Some(Dialog::Totp(totp_gui::TotpEntryForm::new(
            totp_gui::TotpFormMode::Verify,
        )));
        assert!(take_grant_confirmation(&mut dialog).is_none());
        assert!(
            matches!(dialog, Some(Dialog::Totp(_))),
            "form is restored untouched"
        );

        let mut dialog = Some(Dialog::ConfirmGrant(AgentScope::RunScan, 220, 100));
        assert!(dialog_has_cancel(&dialog));
        assert_eq!(
            take_grant_confirmation(&mut dialog),
            Some((AgentScope::RunScan, 220, 100))
        );
        assert!(dialog.is_none());
        assert!(!dialog_has_cancel(&None));
    }

    #[test]
    fn render_size_is_strict_digits_only() {
        assert_eq!(parse_render_size("1180x800"), Some((1180, 800)));
        for bad in [
            "+1180x800",
            "1180x+800",
            " 1180x800",
            "1180x800 ",
            "1180X800",
            "1180xx800",
            "1180x",
            "x800",
            "999x800",
            "1180x2161",
            "1180x800\n",
        ] {
            assert_eq!(parse_render_size(bad), None, "{bad:?}");
        }
        assert_eq!(parse_render_size(&"1".repeat(100)), None);
    }

    #[test]
    fn env_choice_unset_vs_set_invalid() {
        let parse = |v: &str| match v {
            "coral" => Some(1),
            _ => None,
        };
        assert_eq!(parse_env_choice(None, parse), Ok(None));
        assert_eq!(
            parse_env_choice(Some(std::ffi::OsString::from("coral")), parse),
            Ok(Some(1))
        );
        // Set-but-empty/invalid is an error, never a default.
        assert_eq!(
            parse_env_choice(Some(std::ffi::OsString::from("")), parse),
            Err(())
        );
        assert_eq!(
            parse_env_choice(Some(std::ffi::OsString::from(" coral")), parse),
            Err(())
        );
    }

    #[test]
    fn argv_count_is_capped_before_parse() {
        let few = (0..64).map(|i| std::ffi::OsString::from(format!("--x{i}")));
        assert_eq!(collect_args_limited(few).map(|v| v.len()), Ok(64));
        let many = (0..500).map(|i| std::ffi::OsString::from(format!("--x{i}")));
        assert!(collect_args_limited(many).is_err());
    }

    #[test]
    fn fit_and_wrap_bound_hostile_text_work() {
        let text = Text::load();
        let fitted = text.fit(&"x".repeat(100_000), type_token(13.0), 100.0);
        assert!(text.width(&fitted, type_token(13.0)) <= 100.0, "{fitted:?}");
        assert!(fitted.ends_with('\u{2026}'));
        assert!(fitted.chars().count() < 100);
        // One huge word and a flood of tiny words both wrap
        // to the line cap with a truncation mark.
        for hostile in ["x".repeat(100_000), "a ".repeat(50_000)] {
            let lines = text.wrap(&hostile, type_token(13.0), 100.0, 2);
            assert!(lines.len() <= 2, "{lines:?}");
            assert!(
                lines
                    .iter()
                    .all(|l| text.width(l, type_token(13.0)) <= 100.0),
                "{lines:?}"
            );
            assert!(
                lines.last().is_some_and(|l| l.ends_with('\u{2026}')),
                "{lines:?}"
            );
        }
    }
}

#[cfg(test)]
mod security_ui_tests {
    use super::*;
    #[test]
    fn palette_text_contrast_meets_aa() {
        fn lum(c: Color) -> f64 {
            let f = |v: u8| {
                let v = v as f64 / 255.0;
                if v <= 0.03928 {
                    v / 12.92
                } else {
                    ((v + 0.055) / 1.055).powf(2.4)
                }
            };
            0.2126 * f(c.r) + 0.7152 * f(c.g) + 0.0722 * f(c.b)
        }
        fn ratio(a: Color, b: Color) -> f64 {
            let (x, y) = (lum(a), lum(b));
            (x.max(y) + 0.05) / (x.min(y) + 0.05)
        }
        for kind in [ThemeKind::Light, ThemeKind::Dark, ThemeKind::Glass] {
            let pal = app_palette(kind);
            for bg in [pal.bg_bottom, pal.content] {
                assert!(ratio(pal.ink, bg) >= 4.5, "{kind:?} ink {bg:?}");
                assert!(ratio(pal.muted, bg) >= 4.5, "{kind:?} muted {bg:?}");
            }
            // Rail text is white on the navy chrome/sidebar.
            assert!(ratio(Color::WHITE, pal.sidebar) >= 4.5, "{kind:?} rail");
            assert!(ratio(Color::WHITE, pal.chrome) >= 4.5, "{kind:?} chrome");
            for accent in [AccentChoice::Coral, AccentChoice::Teal, AccentChoice::Navy] {
                let (_, ink) = accent.tokens(&pal);
                assert!(
                    ratio(ink, pal.bg_bottom) >= 3.0,
                    "{kind:?} {accent:?} accent ink"
                );
            }
        }
    }

    #[test]
    fn accent_and_state_names_strict() {
        assert_eq!(AccentChoice::from_name("coral"), Some(AccentChoice::Coral));
        assert_eq!(AccentChoice::from_name("teal"), Some(AccentChoice::Teal));
        assert_eq!(AccentChoice::from_name("amber"), None);
        assert_eq!(
            AccentChoice::Coral.next().next().next(),
            AccentChoice::Coral
        );
        assert_eq!(UiState::from_name("loading"), Some(UiState::Loading));
        assert_eq!(UiState::from_name("normal"), None);
    }
    #[test]
    fn shared_palette_drives_theme() {
        for kind in [ThemeKind::Light, ThemeKind::Dark, ThemeKind::Glass] {
            let pal = app_palette(kind);
            let t = security_theme(kind, AccentChoice::Coral);
            assert_eq!(t.text, pal.ink);
            assert_eq!(t.content, pal.card);
            assert_eq!(t.border, pal.line);
            assert_eq!(t.accent, pal.accent_ink);
            let teal = security_theme(kind, AccentChoice::Teal);
            assert_eq!(teal.accent, pal.teal);
        }
    }
    #[test]
    fn layout_fits_laptop_and_caps_desktop() {
        let lap = layout_content(1366.0, 768.0);
        assert!(lap.content.right() <= 1366.0 - 24.0 + 0.5);
        assert!(lap.accent_btn.x() > lap.content.x());
        let desk = layout_content(2560.0, 1440.0);
        assert_eq!(desk.content.width(), 1720.0);
        assert!(desk.content.x() > 272.0);
        assert!(desk.refresh_btn.right() <= desk.content.right() + 0.5);
    }
    #[test]
    fn render_size_bounds() {
        assert_eq!(parse_render_size("2560x1440"), Some((2560, 1440)));
        assert_eq!(parse_render_size("1366x768"), Some((1366, 768)));
        assert_eq!(parse_render_size("800x600"), None);
        assert_eq!(parse_render_size("2560"), None);
        assert_eq!(parse_render_size("9999x1440"), None);
    }
    #[test]
    fn hover_fade_fill_scales_alpha_and_map_ticks() {
        let color = Color::WHITE.with_alpha(200);
        assert_eq!(hover_fill(color, 0.0).a, 0);
        assert_eq!(hover_fill(color, 0.5).a, 100);
        assert_eq!(hover_fill(color, 1.0), color);
        let fades = HoverFades::new(false);
        assert_eq!(fades.fade((0, 0), true), 0.0);
        assert!(fades.tick(0.05));
        let value = fades.value((0, 0));
        assert!(value > 0.0 && value < 1.0, "mid-fade value {value}");
        let reduced = HoverFades::new(true);
        assert_eq!(reduced.fade((1, 16), true), 1.0);
        assert!(!reduced.animating());
    }
    #[test]
    fn shadow_alpha_levels_pinned() {
        assert_eq!(shadow_alpha::DIALOG, 140);
    }

    #[test]
    fn scrim_wash_alpha_levels_pinned() {
        assert_eq!(wash_alpha::PILL, 34);
        assert_eq!(wash_alpha::LOCKED, 140);
        assert_eq!(wash_alpha::STATUS, 30);
        assert_eq!(scrim_alpha::MEDIUM, 120);
    }

    #[test]
    fn type_token_offset_preserves_nominal() {
        use crabby_suite_ui::type_scale as ts;
        // Pixel-identical to the literals at every density:
        // type_token returns the nominal size (density scaling
        // happens inside Text::width/draw).
        for nominal in [
            11.0, 12.0, 13.0, 13.5, 14.0, 15.0, 16.0, 17.0, 26.0, 32.0, 40.0,
        ] {
            assert_eq!(type_token(nominal), nominal);
        }
        // Exact token sizes resolve to the shared tokens.
        assert_eq!(type_token(11.0), ts::MICRO);
        assert_eq!(type_token(12.0), ts::CAPTION);
        assert_eq!(type_token(13.5), ts::BODY_SM);
        assert_eq!(type_token(14.0), ts::BODY);
        assert_eq!(type_token(16.0), ts::TITLE);
        assert_eq!(type_token(32.0), ts::DISPLAY);
        // Invalid sizes fail closed to zero.
        assert_eq!(type_token(f32::NAN), 0.0);
        assert_eq!(type_token(f32::INFINITY), 0.0);
        assert_eq!(type_token(0.0), 0.0);
        assert_eq!(type_token(-13.0), 0.0);
    }

    #[test]
    fn space_token_offset_preserves_nominal_and_scales() {
        // Padding slider clamps at 60..=160, so build the
        // 200%/50% equivalents by scaling the space tokens
        // of the default metrics directly.
        let at = |factor: f32| {
            let mut m = crabby_suite_ui::UiDensity::default().metrics();
            m.space_xs *= factor;
            m.space_sm *= factor;
            m.space_md *= factor;
            m.space_lg *= factor;
            m.space_xl *= factor;
            m
        };
        // Default density: pixel-identical to the literals.
        for nominal in [8.0, 12.0, 16.0, 18.0, 24.0, 28.0, 48.0] {
            assert_eq!(crabby_suite_ui::space_token_with(at(1.0), nominal), nominal);
        }
        // Padding-200 equivalent doubles, 50 halves, token
        // and offset together.
        assert_eq!(crabby_suite_ui::space_token_with(at(2.0), 18.0), 36.0);
        assert_eq!(crabby_suite_ui::space_token_with(at(2.0), 48.0), 96.0);
        assert_eq!(crabby_suite_ui::space_token_with(at(0.5), 18.0), 9.0);
        assert_eq!(crabby_suite_ui::space_token_with(at(0.5), 48.0), 24.0);
        assert_eq!(crabby_suite_ui::space_token_with(at(1.0), 0.0), 0.0);
        assert_eq!(crabby_suite_ui::space_token_with(at(1.0), -8.0), 0.0);
        assert_eq!(crabby_suite_ui::space_token_with(at(1.0), f32::NAN), 0.0);
    }

    #[test]
    fn border_ink_alpha_levels_pinned() {
        assert_eq!(border_alpha::STANDARD, 160);
        assert_eq!(ink_alpha::SIDEBAR_BRIGHT, 225);
        assert_eq!(ink_alpha::NAV, 235);
        assert_eq!(border_alpha::MEDIUM, 140);
        assert_eq!(border_alpha::DIVIDER_STRONG, 130);
    }

    #[test]
    fn radius_token_offset_preserves_nominal_and_scales() {
        let at = |radius_pct: u16| {
            crabby_suite_ui::UiDensity {
                radius_pct,
                ..Default::default()
            }
            .metrics()
        };
        // Default density: pixel-identical to the literals.
        for nominal in [4.0, 8.0, 10.0, 12.0, 16.0, 18.0, 22.0, 26.0] {
            assert_eq!(
                crabby_suite_ui::radius_token_with(at(100), nominal),
                nominal
            );
        }
        // Radius slider scales token and offset together.
        assert_eq!(crabby_suite_ui::radius_token_with(at(200), 16.0), 32.0);
        assert_eq!(crabby_suite_ui::radius_token_with(at(50), 16.0), 8.0);
        assert_eq!(crabby_suite_ui::radius_token_with(at(0), 16.0), 0.0);
        assert_eq!(crabby_suite_ui::radius_token_with(at(100), f32::NAN), 0.0);
    }
}

#[cfg(test)]
mod elevation_token_tests {
    use super::elevation;

    #[test]
    fn elevation_levels_preserve_shadow_pairs() {
        // Shared elevation.* levels pin the exact nominal
        // (offset, blur) pairs this app drew before adoption;
        // the painter applies UI scale downstream.
        for (level, offset_y, blur) in [
            (elevation::CARD, 6.0, 18.0),
            (elevation::DIALOG_SM, 10.0, 24.0),
        ] {
            assert_eq!(level.offset_y, offset_y);
            assert_eq!(level.blur, blur);
            assert_eq!(level.offset(), super::Point::new(0.0, offset_y));
        }
    }
}

#[cfg(test)]
mod icon_token_tests {
    #[test]
    fn icon_token_preserves_nominal_sizes_and_scales() {
        // Shared icon.* tokens pin the exact nominal sizes
        // this app drew before adoption; pixel-identical at
        // default density, icon slider scales token+offset.
        let at = |icon_scale_pct: u16| {
            crabby_suite_ui::UiDensity {
                icon_scale_pct,
                ..Default::default()
            }
            .metrics()
        };
        for nominal in [8.0, 9.0, 10.0, 11.0, 12.0, 13.0, 17.0, 26.0] {
            assert_eq!(crabby_suite_ui::icon_token_with(at(100), nominal), nominal);
            assert_eq!(
                crabby_suite_ui::icon_token_with(at(200), nominal),
                nominal * 2.0
            );
        }
        assert_eq!(crabby_suite_ui::icon_token_with(at(100), f32::NAN), 0.0);
    }
}

#[cfg(test)]
mod stroke_token_tests {
    use super::stroke;

    #[test]
    fn stroke_width_levels_pinned() {
        // Shared stroke.width.* levels pin the exact nominal
        // widths this app drew before adoption; the painter
        // applies UI scale downstream.
        assert_eq!(stroke::HAIRLINE, 1.0);
        assert_eq!(stroke::RING, 1.5);
        assert_eq!(stroke::FOCUS, 2.0);
        assert_eq!(stroke::GLYPH_BOLD, 2.2);
        assert_eq!(stroke::CHECK, 2.4);
        assert_eq!(stroke::GLYPH_HEAVY, 2.6);
        assert_eq!(stroke::ARC, 9.0);
    }
}

#[cfg(test)]
mod content_token_tests {
    use super::content;

    #[test]
    fn content_max_width_level_pinned() {
        // Shared layout.content.max-width.* level pins the
        // exact nominal cap this app used before adoption;
        // density does not scale a readability measure.
        assert_eq!(content::STANDARD, 1720.0);
    }
}

#[cfg(test)]
mod breakpoint_token_tests {
    use super::breakpoint;

    #[test]
    fn breakpoint_levels_pinned() {
        // Shared layout.breakpoint.* levels pin the exact
        // thresholds this app compared against before
        // adoption; nominal logical pixels.
        assert_eq!(breakpoint::MIN_W, 1000.0);
        assert_eq!(breakpoint::MIN_H, 720.0);
    }
}

#[cfg(test)]
mod dialog_token_tests {
    use super::dialog;

    #[test]
    fn dialog_size_levels_pinned() {
        // Shared layout.dialog.size.* levels pin the exact
        // nominal card sizes this app drew before adoption;
        // density does not scale dialog sizes.
        assert_eq!(dialog::STANDARD.width, 560.0);
        assert_eq!(dialog::STANDARD.height, 300.0);
        assert_eq!(dialog::FORM.height, 396.0);
        assert_eq!(dialog::TOTP_VERIFY.height, 474.0);
        assert_eq!(dialog::VAULT.width, 600.0);
        assert_eq!(dialog::VAULT.height, 664.0);
        assert_eq!(dialog::VAULT_UNLOCK.height, 318.0);
        assert_eq!(dialog::EDGE_MARGIN_TIGHT, 32.0);
    }
}

#[cfg(test)]
mod panel_token_tests {
    use crabby_suite_ui::panel_size;

    #[test]
    fn panel_levels_pinned() {
        // layout.panel.size.* levels pin the exact fixed
        // panel/card dimensions this app drew before
        // adoption; nominal, not density-scaled.
        assert_eq!(panel_size::SCORE_CARD_H, 150.0);
        assert_eq!(panel_size::ENGINE_CARD_H, 132.0);
        assert_eq!(panel_size::VAULT_CARD_H, 196.0);
        assert_eq!(panel_size::TOTP_CARD_H, 232.0);
        assert_eq!(panel_size::GENERATOR_CARD_H, 168.0);
        assert_eq!(panel_size::STATE_W, 600.0);
    }
}

#[cfg(test)]
mod row_pitch_token_tests {
    use crabby_suite_ui::row_pitch;

    #[test]
    fn row_pitch_levels_pinned() {
        // layout.row.pitch.* levels pin the exact nominal
        // repeated-row strides this app drew before
        // adoption (density-scaled rows resolve through
        // row_pitch_token, fixed rows use the level).
        assert_eq!(row_pitch::NAV_TALL, 52.0);
        assert_eq!(row_pitch::RECOMMENDATION, 30.0);
        assert_eq!(row_pitch::QUARANTINE, 30.0);
        assert_eq!(row_pitch::PRIVACY, 76.0);
        assert_eq!(row_pitch::AGENT_SCOPE, 58.0);
        assert_eq!(row_pitch::AUDIT, 50.0);
        assert_eq!(row_pitch::CHECK_MIN, 30.0);
        assert_eq!(row_pitch::CHECK_MAX, 88.0);
        assert_eq!(row_pitch::VAULT_ENTRY, 26.0);
    }
}

#[cfg(test)]
mod sidebar_token_tests {
    #[test]
    fn sidebar_token_preserves_nominal_widths_and_scales() {
        // Shared sidebar.width.* tokens pin the exact nominal
        // widths this app drew before adoption; pixel-identical
        // at default density, sidebar slider scales token+offset.
        let at = |sidebar_pct: u16| {
            crabby_suite_ui::UiDensity {
                sidebar_pct,
                ..Default::default()
            }
            .metrics()
        };
        for nominal in [248.0] {
            assert_eq!(
                crabby_suite_ui::sidebar_token_with(at(100), nominal),
                nominal
            );
            assert_eq!(
                crabby_suite_ui::sidebar_token_with(at(150), nominal),
                nominal * 1.5
            );
        }
        assert_eq!(crabby_suite_ui::sidebar_token_with(at(100), f32::NAN), 0.0);
    }
}

#[cfg(test)]
mod control_token_tests {
    #[test]
    fn control_heights_preserve_nominal_and_scale() {
        // Shared control.height.* bands pin the exact
        // heights this app drew before adoption:
        // pixel-identical at default density, scaling
        // with the UI slider instead of freezing literals.
        let at = |ui_scale_pct: u16| {
            crabby_suite_ui::UiDensity {
                ui_scale_pct,
                ..Default::default()
            }
            .metrics()
        };
        for nominal in [
            24.0, 26.0, 30.0, 32.0, 34.0, 36.0, 40.0, 42.0, 44.0, 46.0, 48.0,
        ] {
            assert_eq!(
                crabby_suite_ui::control_token_with(at(100), nominal),
                nominal
            );
            assert_eq!(
                crabby_suite_ui::control_token_with(at(200), nominal),
                nominal * 2.0
            );
        }
    }
}
