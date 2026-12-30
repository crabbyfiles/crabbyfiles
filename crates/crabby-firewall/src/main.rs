//! Crabby Firewall — standalone app on the Crabby UI engine (own
//! platform/render/text/theme crates, no frameworks, no new deps).
//! Status, profiles (Home/Public), searchable rules table, and gated
//! create/delete: every mutation shows the exact backend command in an
//! opaque confirmation dialog before anything runs, and privilege is
//! escalated through the OS (pkexec) or explained, never assumed.
//!
//!   crabby-firewall [--theme light|dark|glass] [--demo]
//!   crabby-firewall --render out.png   (headless screenshot)
//!   crabby-firewall --once [--json]    (text/JSON snapshot, then exit)
//! CRABBY_FW_RENDER_SIZE=2560x1440|1366x768 sizes the frame;
//! CRABBY_FW_STATE=empty|error|loading|unavailable forces that
//! state in-frame (render/demo only); CRABBY_FW_ACCENT=
//! coral|teal|navy|amber picks the accent token (command-pill
//! dot cycles it live).

use std::cell::RefCell;
use std::collections::HashMap;
use std::time::{Duration, Instant};

use crabby_firewall::*;
use crabby_suite_ui::chrome as suite;
use crabby_suite_ui::{
    border_alpha, breakpoint, content, control_token, dialog, elevation, hover_fill, icon_token,
    ink_alpha, panel_size, radius_token, row_pitch, row_pitch_token, scrim_alpha, shadow_alpha,
    sidebar_token, space_token, stroke, type_token, wash_alpha, HoverFades,
};
use crabby_text::{AlphaBitmap, Font};
use foundation::{Color, Point, Rect};
use platform::{create_window, Event, Key, Modifiers, MouseButton, WindowConfig};
use render::framebuffer::{DamageRect, DamageSet};
use render::{Framebuffer, Painter};
use ui::{Theme, ThemeKind};

// ---------- design tokens (unified Crabby: navy / coral / teal) ----------
// Thin field mapping over the shared suite-ui palette
// (`app_palette` + chrome `Pal`); no per-app colour copy.
// Shared density/FramePacer/DamageSet are picked up, not forked.
/// `motion.*` adoption: sidebar/command-bar hover fades
/// via the shared suite-ui `HoverFades` / `hover_fill`
/// helper (`motion.hover-in` 120ms / `motion.hover-out`
/// 180ms; reduced motion snaps; slot category 0 =
/// sidebar profile buttons, 1 = command-bar elements —
/// theme buttons 0..2, refresh 16), ticked by the event
/// loop, which caps its wait at the frame interval
/// while a fade animates. The event-loop sleep cap
/// below remains a wakeup bound — how long the loop
/// may sleep before rechecking tick/expiry state with
/// no following event — not a transition duration, so
/// it stays a named local constant rather than
/// borrowing a motion token with the wrong meaning.
const TICK_WAKEUP_CAP: Duration = Duration::from_millis(250);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum AccentChoice {
    Coral,
    Teal,
    Navy,
    Amber,
}
impl AccentChoice {
    fn parse(v: &str) -> Option<Self> {
        match v {
            "coral" => Some(Self::Coral),
            "teal" => Some(Self::Teal),
            "navy" => Some(Self::Navy),
            "amber" => Some(Self::Amber),
            _ => None,
        }
    }
    fn next(self) -> Self {
        match self {
            Self::Coral => Self::Teal,
            Self::Teal => Self::Navy,
            Self::Navy => Self::Amber,
            Self::Amber => Self::Coral,
        }
    }
    fn name(self) -> &'static str {
        match self {
            Self::Coral => "coral",
            Self::Teal => "teal",
            Self::Navy => "navy",
            Self::Amber => "amber",
        }
    }
    /// Shared `appearance.accent` family this choice maps to;
    /// Amber is this app's extra cycle stop with no shared
    /// accent family, so it resolves through the shared
    /// semantic warn token (`Pal::warn`) instead.
    fn shared(self) -> Option<crabby_suite_ui::AccentChoice> {
        match self {
            Self::Coral => Some(crabby_suite_ui::AccentChoice::Coral),
            Self::Teal => Some(crabby_suite_ui::AccentChoice::Teal),
            Self::Navy => Some(crabby_suite_ui::AccentChoice::Navy),
            Self::Amber => None,
        }
    }
    fn from_shared(shared: crabby_suite_ui::AccentChoice) -> Self {
        match shared {
            crabby_suite_ui::AccentChoice::Coral => Self::Coral,
            crabby_suite_ui::AccentChoice::Teal => Self::Teal,
            crabby_suite_ui::AccentChoice::Navy => Self::Navy,
        }
    }
}
#[derive(Clone, Copy)]
struct Tokens {
    bg_top: Color,
    bg_bottom: Color,
    sidebar: Color,
    sidebar_ink: Color,
    sidebar_muted: Color,
    panel: Color,
    panel2: Color,
    ink: Color,
    muted: Color,
    faint: Color,
    border: Color,
    accent: Color,
    accent_ink: Color,
    accent_soft: Color,
    on_accent: Color, // ink on accent fill; on-warn when Amber
    teal: Color,
    navy: Color,
    warn: Color,
    danger: Color,
    good: Color,
    track: Color,
}
fn tokens(kind: ThemeKind, accent: AccentChoice) -> Tokens {
    // Shared suite-ui palette is the single owner: surfaces/ink/
    // teal from `app_palette`, semantic/faint/track tokens from
    // the chrome `Pal` it derives from. No per-app hex copy.
    // The sidebar is the shared sidebar (dark navy-teal in every
    // theme), so sidebar labels are white, not content ink tokens.
    let app = crabby_suite_ui::app_palette(kind);
    let pal = suite::palette(kind);
    // Coral/teal/navy resolve through the shared
    // app_palette_with_accent; Amber (no shared accent
    // family) resolves through the shared semantic warn
    // token for fill, ink, soft wash and on-fill ink alike
    // — no local amber hex, and no teal wash under warn
    // ink. The wash keeps the teal-soft alpha so its
    // weight is unchanged. Dark/Glass warn is a pale
    // amber: white ink on it fails AA, so its on-fill ink
    // is contrast-picked (on_fill), as app_palette_with_accent
    // does for the shared families' on_accent.
    let (a_fill, a_ink, a_soft, a_on) = match accent.shared() {
        Some(shared) => {
            let accented = crabby_suite_ui::app_palette_with_accent(kind, shared);
            (
                accented.accent,
                accented.accent_ink,
                app.teal_soft,
                accented.on_accent,
            )
        }
        None => (
            pal.warn,
            pal.warn,
            pal.warn.with_alpha(app.teal_soft.a),
            on_fill(pal.warn),
        ),
    };
    Tokens {
        bg_top: app.bg_top,
        bg_bottom: app.bg_bottom,
        sidebar: app.sidebar,
        sidebar_ink: Color::WHITE,
        sidebar_muted: Color::WHITE.with_alpha(ink_alpha::SIDEBAR_MUTED),
        panel: app.card,
        panel2: app.content,
        ink: app.ink,
        muted: app.muted,
        faint: pal.faint,
        border: app.line,
        accent: a_fill,
        accent_ink: a_ink,
        accent_soft: a_soft,
        on_accent: a_on,
        teal: app.teal,
        navy: app.chrome_bottom,
        warn: pal.warn,
        danger: pal.danger,
        good: pal.good,
        track: pal.chip,
    }
}
/// Ink on a filled token: white/black whichever contrasts
/// more (the rule `app_palette_with_accent` uses for
/// `on_accent`). Pale Dark/Glass semantic fills (warn,
/// danger, good) take black; deep fills keep white.
fn on_fill(fill: Color) -> Color {
    if Color::WHITE.contrast_ratio(fill) >= Color::BLACK.contrast_ratio(fill) {
        Color::WHITE
    } else {
        Color::BLACK
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum UiState {
    Ready,
    Loading,
    Empty,
    Error,
}
fn parse_render_size(v: &str) -> Option<(u32, u32)> {
    // Strict decimal only: "+900", "0900" and embedded junk are
    // usage errors, not alternate spellings of a frame size.
    let (a, b) = v.split_once('x')?;
    let parse_dim = |s: &str| -> Option<u32> {
        if s.is_empty()
            || s.len() > 4
            || !s.bytes().all(|c| c.is_ascii_digit())
            || (s.len() > 1 && s.starts_with('0'))
        {
            return None;
        }
        s.parse().ok()
    };
    let (w, h) = (parse_dim(a)?, parse_dim(b)?);
    if (900..=3840).contains(&w) && (600..=2160).contains(&h) {
        Some((w, h))
    } else {
        None
    }
}
/// Honest capture-age label: 0 means "unknown" in the snapshot
/// contract and a future stamp is clock skew, neither is "0s ago"
/// (or, for 0, billions of seconds ago).
fn captured_label(now: i64, captured_at: i64) -> String {
    if captured_at <= 0 {
        "capture time unknown".into()
    } else if captured_at > now {
        "capture time in the future (clock skew)".into()
    } else {
        format!("captured {}s ago", now - captured_at)
    }
}
/// Cached visible-rule indices + direction counts for the
/// current query/profile. Snapshot-wide action counts and the
/// analysis finding count live in `SnapshotStats`, invalidated
/// only with the snapshot: typing in search must not re-run
/// `analyze_rules` over thousands of rules per keystroke.
#[derive(Default)]
struct ViewCache {
    visible_idx: Vec<usize>,
    inbound: usize,
    outbound: usize,
}
#[derive(Default, Clone, Copy)]
struct SnapshotStats {
    allow: usize,
    block: usize,
    limit: usize,
    log: usize,
    disabled: usize,
    findings: usize,
}
/// Density-scaled (was const 36.0 at 100%).
fn row_h() -> f32 {
    row_pitch_token(row_pitch::RULE)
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
        if !size.is_finite() || size <= 0.0 {
            return 0.0;
        }
        let size = size * crabby_suite_ui::current_density().text();
        if !size.is_finite() || size <= 0.0 {
            return 0.0;
        }
        let w = self
            .font
            .as_ref()
            .map(|f| f.measure(s, size))
            .unwrap_or(s.len() as f32 * size * 0.55);
        if w.is_finite() {
            w.max(0.0)
        } else {
            f32::MAX
        }
    }
    fn draw(&self, p: &mut Painter, s: &str, x: f32, baseline: f32, size: f32, color: Color) {
        let size = size * crabby_suite_ui::current_density().text();
        let Some(font) = &self.font else { return };
        let k = p.scale();
        let ds = size * k;
        let mut pen = x;
        // Callers fit/wrap first; this cap is the last line of
        // defence so one hostile label cannot make a frame
        // rasterize an unbounded glyph run.
        for ch in s.chars().take(8192) {
            let key = (ch, (ds * 16.0).round() as u32);
            let mut cache = self.cache.borrow_mut();
            if cache.len() > 8192 && !cache.contains_key(&key) {
                cache.clear(); // bounded glyph cache
            }
            if !cache.contains_key(&key) {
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
    fn draw_right(
        &self,
        p: &mut Painter,
        s: &str,
        right: f32,
        baseline: f32,
        size: f32,
        color: Color,
    ) {
        self.draw(p, s, right - self.width(s, size), baseline, size, color);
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
    fn fit_tail(&self, s: &str, size: f32, max: f32) -> String {
        // Input fields: the typed tail must stay visible.
        // Binary search over char boundaries (the old loop
        // re-measured the whole candidate per char: O(n^2) on
        // a hostile 1k field, every frame). Only the last
        // 4096 chars are ever examined.
        if !max.is_finite() || max <= 0.0 {
            return String::new();
        }
        if s.len() <= 16384 && self.width(s, size) <= max {
            return s.into();
        }
        let ell = self.width("…", size);
        if ell > max {
            return String::new();
        }
        let tail_start = s
            .char_indices()
            .rev()
            .nth(4095)
            .map(|(i, _)| i)
            .unwrap_or(0);
        let tail = &s[tail_start..];
        let bounds: Vec<usize> = tail.char_indices().map(|(i, _)| i).collect();
        // Largest suffix (by char count) that fits with ellipsis.
        let (mut lo, mut hi) = (0usize, bounds.len());
        while lo < hi {
            let mid = (lo + hi).div_ceil(2);
            let start = bounds[bounds.len() - mid];
            if self.width(&tail[start..], size) + ell <= max {
                lo = mid;
            } else {
                hi = mid - 1;
            }
        }
        if lo == 0 {
            return "…".into();
        }
        format!("…{}", &tail[bounds[bounds.len() - lo]..])
    }
    fn fit(&self, s: &str, size: f32, max: f32) -> String {
        if !max.is_finite() || max <= 0.0 {
            return String::new();
        }
        if s.len() <= 16384 && self.width(s, size) <= max {
            return s.into();
        }
        let ell = self.width("…", size);
        if ell > max {
            return String::new();
        }
        // Only the first 4096 chars are examined; anything
        // longer is truncated with the ellipsis regardless.
        let head_end = s
            .char_indices()
            .nth(4096)
            .map(|(i, _)| i)
            .unwrap_or(s.len());
        let head = &s[..head_end];
        let bounds: Vec<usize> = head
            .char_indices()
            .map(|(i, _)| i)
            .chain([head.len()])
            .collect();
        let (mut lo, mut hi) = (0usize, bounds.len() - 1);
        while lo < hi {
            let mid = (lo + hi).div_ceil(2);
            if self.width(&head[..bounds[mid]], size) + ell <= max {
                lo = mid;
            } else {
                hi = mid - 1;
            }
        }
        format!("{}…", &head[..bounds[lo]])
    }
    fn wrap(&self, s: &str, size: f32, max: f32) -> Vec<String> {
        if !max.is_finite() || max <= 0.0 {
            return vec!["…[truncated — no room to show text]".into()];
        }
        // Bounded examination: wrap is called per frame on
        // backend text, so cap the input before any replace /
        // split / measure work and mark the truncation.
        let mut truncated = false;
        let bounded: &str = match s.char_indices().nth(8192) {
            Some((i, _)) => {
                truncated = true;
                &s[..i]
            }
            None => s,
        };
        // Preserve whitespace evidence visibly: tabs/newlines in
        // an exact command must not collapse silently.
        let visible = bounded
            .replace('\t', "\\t")
            .replace('\r', "\\r")
            .replace('\n', "\\n");
        // Break over-wide tokens (long paths/names) so exact
        // command text is never clipped invisibly in dialogs.
        // Chunk widths accumulate per char instead of
        // re-measuring the growing chunk (O(n^2) before).
        let mut words: Vec<(String, f32)> = Vec::new();
        for word in visible.split(' ') {
            if words.len() > 512 {
                truncated = true;
                break;
            }
            if word.is_empty() {
                words.push(("␣".into(), self.width("␣", size)));
                continue;
            }
            let word_w = self.width(word, size);
            if word_w <= max {
                words.push((word.to_string(), word_w));
            } else {
                let mut chunk = String::new();
                let mut chunk_w = 0.0f32;
                for ch in word.chars() {
                    let mut buf = [0u8; 4];
                    let ch_w = self.width(ch.encode_utf8(&mut buf), size);
                    if !chunk.is_empty() && chunk_w + ch_w > max * 0.9 {
                        words.push((std::mem::take(&mut chunk), chunk_w));
                        chunk_w = 0.0;
                        if words.len() > 512 {
                            truncated = true;
                            break;
                        }
                    }
                    chunk.push(ch);
                    chunk_w += ch_w;
                }
                if !chunk.is_empty() && words.len() <= 512 {
                    words.push((chunk, chunk_w));
                }
            }
        }
        let space_w = self.width(" ", size);
        let mut lines: Vec<String> = Vec::new();
        let mut cur = String::new();
        let mut cur_w = 0.0f32;
        for (word, word_w) in words {
            if cur.is_empty() {
                cur = word;
                cur_w = word_w;
            } else if cur_w + space_w + word_w > max {
                lines.push(std::mem::take(&mut cur));
                cur = word;
                cur_w = word_w;
            } else {
                cur.push(' ');
                cur.push_str(&word);
                cur_w += space_w + word_w;
            }
        }
        if !cur.is_empty() {
            lines.push(cur);
        }
        if truncated {
            lines.push("…[truncated — text too long to show in full]".into());
        }
        lines
    }
}

// ---------- app state ----------
enum Dialog {
    Confirm {
        title: String,
        plan: PlannedCommand,
        /// Screenshot-preview plans (CRABBY_FW_DIALOG) and any
        /// demo plan are display-only: confirm_dialog refuses
        /// them unconditionally, so a preview can never execute
        /// against the real backend.
        preview_only: bool,
        /// Fingerprint of the snapshot state the plan was made
        /// against; re-detected and compared at confirm time so
        /// external changes (renumbered/replaced rule, flipped
        /// enabled state) cancel instead of executing stale.
        /// A hash, not a concatenated copy of every rule: the
        /// old String fingerprint allocated proportional to the
        /// whole ruleset (raw lines included) on open + confirm.
        fingerprint: String,
        /// When the confirmation was opened; it expires after
        /// CONFIRM_TTL so a stale dialog cannot be confirmed
        /// against a firewall state that has since changed.
        created: Instant,
    },
    NewRule(Form),
}

/// A confirmation is only valid for two minutes.
const CONFIRM_TTL: Duration = Duration::from_secs(120);
/// Minimum dwell before Confirm arms. The click/keypress that
/// opened the dialog (or its double-click twin) must never be
/// able to confirm it in the same gesture; the user gets a
/// beat to actually read the exact command.
const CONFIRM_DWELL: Duration = Duration::from_millis(700);
fn confirm_ready_elapsed(elapsed: Duration) -> bool {
    elapsed >= CONFIRM_DWELL && elapsed <= CONFIRM_TTL
}
/// Manual refreshes re-detect the backend (subprocesses); key
/// auto-repeat / click spam must not hammer it.
const MANUAL_REFRESH_MIN_INTERVAL: Duration = Duration::from_millis(300);

struct Form {
    name: String,
    target: String, // port / range, or app path when app_mode
    remote: String,
    app_mode: bool,
    action: Action,
    direction: Direction,
    protocol: Protocol,
    profile: Profile,
    focus: usize, // 0 name, 1 target, 2 remote
    error: String,
}

impl Default for Form {
    fn default() -> Self {
        Form {
            name: String::new(),
            target: String::new(),
            remote: String::new(),
            app_mode: false,
            action: Action::Allow,
            direction: Direction::Inbound,
            protocol: Protocol::Tcp,
            profile: Profile::Home,
            focus: 0,
            error: String::new(),
        }
    }
}

impl Form {
    fn to_rule(&self, backend: Backend) -> Result<Rule, String> {
        let mut rule = if self.app_mode {
            Rule::new_app(
                &self.name,
                self.action,
                self.direction,
                &self.target,
                self.profile,
                backend,
            )
        } else {
            // Strict shared parser: "+80" / "080" / "0" / backwards
            // ranges are errors, never silently normalised.
            let ports = crabby_firewall::analysis::parse_port_spec(&self.target)
                .map_err(|e| format!("port: {e} (like 8080 or 8000-8010)"))?;
            Rule::new_port(
                &self.name,
                self.action,
                self.direction,
                self.protocol,
                ports,
                self.profile,
                backend,
            )
        };
        if !self.remote.trim().is_empty() {
            rule.remote = Some(self.remote.trim().to_string());
        }
        rule.validate().map_err(|e| e.join("; "))?;
        Ok(rule)
    }
    fn field_mut(&mut self) -> &mut String {
        match self.focus {
            0 => &mut self.name,
            1 => &mut self.target,
            _ => &mut self.remote,
        }
    }
}

struct App {
    theme: Theme,
    snap: Snapshot,
    demo: bool,
    query: String,
    profile_filter: Profile, // All = no filter
    selected: Option<String>,
    scroll: usize,
    hover: Point,
    /// Per-element sidebar/command-bar hover fades via
    /// the shared suite-ui `HoverFades` (`motion.hover-in`
    /// 120ms / `motion.hover-out` 180ms; reduced motion
    /// snaps).
    hover_fades: HoverFades,
    status: String,
    dialog: Option<Dialog>,
    locale: bundle::Locale,
    /// Hash-chained audit of confirmed actions, persisted across
    /// runs (loaded on start, saved on action; demo never touches it).
    audit: AgentSession,
    audit_load_failed: bool,
    /// Why mutations are blocked because the audit trail cannot
    /// be trusted/persisted (no audit path, load failure, or
    /// prefs/audit sharing one path). Checked when a mutation is
    /// requested and again at confirm time.
    audit_block: Option<String>,
    /// No UI font loaded: every label would be invisible, so
    /// mutations (blind confirmation) are blocked and render
    /// fails instead of writing a textless screenshot.
    font_missing: bool,
    accent: AccentChoice,
    ui_state: UiState,
    cache: RefCell<Option<ViewCache>>,
    stats: RefCell<Option<SnapshotStats>>,
    last_manual_refresh: Option<Instant>,
}

impl App {
    fn new(theme: Theme, demo: bool) -> Self {
        let mut app = App {
            theme,
            snap: Snapshot::default(),
            demo,
            query: String::new(),
            profile_filter: Profile::All,
            selected: None,
            scroll: 0,
            hover: Point::new(-100.0, -100.0),
            hover_fades: HoverFades::new(crabby_suite_ui::SuiteA11y::load().reduced_motion()),
            status: String::new(),
            dialog: None,
            locale: bundle::Locale::En,
            audit: AgentSession::new(
                "local user",
                [
                    Permission::Read,
                    Permission::CreateRule,
                    Permission::DeleteRule,
                    Permission::ToggleFirewall,
                ],
            ),
            audit_load_failed: false,
            audit_block: None,
            font_missing: false,
            accent: AccentChoice::Coral,
            ui_state: UiState::Ready,
            cache: RefCell::new(None),
            stats: RefCell::new(None),
            last_manual_refresh: None,
        };
        if !demo {
            // Mutations are blocked when the audit trail cannot
            // be persisted: no audit path at all, prefs and audit
            // configured onto the same file (each save would
            // clobber the other), or an existing log that fails
            // verification (never clobber that evidence).
            match bundle::audit_path() {
                None => {
                    app.audit_block = Some(
                        "Audit log unavailable (no config directory): changes are disabled".into(),
                    );
                }
                Some(path)
                    if bundle::Prefs::path()
                        .as_ref()
                        .is_some_and(|p| same_file(p, &path)) =>
                {
                    app.audit_block = Some(format!(
                        "Preferences and audit log share one path ({}): changes are disabled",
                        clean(&path.display().to_string())
                    ));
                }
                Some(path) => {
                    if path.exists() {
                        match bundle::load_audit_checkpoint(&path)
                            .and_then(|(e, d, s, h)| app.audit.restore_audit(e, d, s, h))
                        {
                            Ok(()) => {}
                            Err(e) => {
                                app.audit_load_failed = true;
                                app.audit_block = Some(format!(
                                    "Audit log not loaded ({}); changes are disabled",
                                    clean(&e)
                                ));
                            }
                        }
                    }
                }
            }
            if let Some(block) = &app.audit_block {
                app.status = block.clone();
            }
        }
        app.refresh();
        app
    }
    fn tk(&self) -> Tokens {
        tokens(self.theme.kind, self.accent)
    }
    fn invalidate_cache(&self) {
        *self.cache.borrow_mut() = None;
    }
    fn invalidate_stats(&self) {
        *self.stats.borrow_mut() = None;
    }
    /// Snapshot-wide counts + analysis findings. Depends only
    /// on the snapshot, so query/profile changes (every search
    /// keystroke) never recompute it.
    fn snapshot_stats(&self) -> SnapshotStats {
        if let Some(stats) = *self.stats.borrow() {
            return stats;
        }
        let mut stats = SnapshotStats {
            findings: crabby_firewall::analysis::analyze_rules(&self.snap.rules).len(),
            ..Default::default()
        };
        for r in &self.snap.rules {
            if !r.enabled {
                stats.disabled += 1;
            } else {
                match r.action {
                    Action::Allow => stats.allow += 1,
                    Action::Block => stats.block += 1,
                    Action::Limit => stats.limit += 1,
                    Action::Log => stats.log += 1,
                }
            }
        }
        *self.stats.borrow_mut() = Some(stats);
        stats
    }
    fn view_cache(&self) -> std::cell::Ref<'_, ViewCache> {
        if self.cache.borrow().is_none() {
            let visible_idx: Vec<usize> = self
                .snap
                .rules
                .iter()
                .enumerate()
                .filter(|(_, r)| {
                    r.matches(&self.query)
                        && (self.profile_filter == Profile::All
                            || r.profile == self.profile_filter
                            || r.profile == Profile::All)
                })
                .map(|(i, _)| i)
                .collect();
            let mut c = ViewCache {
                visible_idx,
                ..Default::default()
            };
            for &i in &c.visible_idx {
                match self.snap.rules[i].direction {
                    Direction::Inbound => c.inbound += 1,
                    Direction::Outbound => c.outbound += 1,
                    _ => {}
                }
            }
            *self.cache.borrow_mut() = Some(c);
        }
        std::cell::Ref::map(self.cache.borrow(), |c| c.as_ref().unwrap())
    }
    /// Clamp scroll to the last full page for `page` rows.
    /// Resize/refresh used to leave scroll past the end,
    /// stranding the table on a partial page with the
    /// scrollbar thumb drawn beyond its track.
    fn clamp_scroll(&mut self, page: usize) {
        let n = self.view_cache().visible_idx.len();
        self.scroll = self.scroll.min(n.saturating_sub(page.max(1)));
    }
    /// User-requested refresh, throttled against key repeat /
    /// click spam. Returns false (with an honest status) when
    /// throttled; the post-mutation refresh bypasses this.
    fn manual_refresh(&mut self) -> bool {
        if let Some(last) = self.last_manual_refresh {
            if last.elapsed() < MANUAL_REFRESH_MIN_INTERVAL {
                self.status = "Refresh already running — wait a moment".into();
                return false;
            }
        }
        self.last_manual_refresh = Some(Instant::now());
        let had_dialog = self.dialog.is_some();
        self.refresh();
        if !had_dialog {
            self.status = self.refreshed_status();
        }
        true
    }
    fn refreshed_status(&self) -> String {
        if let Some(block) = &self.audit_block {
            return block.clone();
        }
        if !self.snap.status.available {
            "Refreshed — backend unavailable (see status)".into()
        } else if !self.snap.warnings.is_empty() {
            format!(
                "Refreshed — partial snapshot ({} warning(s))",
                self.snap.warnings.len()
            )
        } else {
            "Refreshed".into()
        }
    }
    fn refresh(&mut self) {
        let snap = if self.demo {
            demo_snapshot()
        } else {
            detect_snapshot()
        };
        self.replace_snapshot(snap);
    }
    /// Install a fresh snapshot. An open confirmation was made
    /// against the old state (rule numbers/handles may now name
    /// different rules), so replacing the snapshot cancels it.
    fn replace_snapshot(&mut self, snap: Snapshot) {
        if matches!(self.dialog, Some(Dialog::Confirm { .. })) {
            self.dialog = None;
            self.status =
                "Confirmation cancelled — firewall data was refreshed; review and retry".into();
        } else if matches!(self.dialog, Some(Dialog::NewRule(_))) {
            // The form was opened under the previous backend
            // label; submitting against a silently swapped
            // backend is stale-state confusion.
            self.dialog = None;
            self.status =
                "New-rule form cancelled — firewall data was refreshed; review and retry".into();
        }
        self.snap = snap;
        self.invalidate_cache();
        self.invalidate_stats();
        let n = self.visible().len();
        if self.scroll >= n {
            self.scroll = n.saturating_sub(1);
        }
        if let Some(id) = &self.selected {
            // Selected must be visible under current query/filter:
            // Delete must never target a hidden rule.
            if !self.visible().iter().any(|r| &r.id == id) {
                self.selected = None;
            }
        }
        if self.selected.is_none() {
            self.selected = self.visible().first().map(|r| r.id.clone());
        }
    }
    /// Cancel an expired confirmation, visibly. Called from the
    /// event loop and again at confirm time.
    fn expire_confirmation(&mut self) {
        if let Some(Dialog::Confirm { created, .. }) = &self.dialog {
            if created.elapsed() > CONFIRM_TTL {
                self.dialog = None;
                self.status =
                    "Confirmation expired (120s) — nothing was changed; review and retry".into();
            }
        }
    }
    fn snapshot_fingerprint(snap: &Snapshot) -> String {
        // One fingerprint system: the lib SHA-256 basis the
        // agent path uses, not a second u64 hash that can be
        // fixed in one path and missed in the other.
        crabby_firewall::snapshot_fingerprint(snap)
    }
    fn open_confirm(&mut self, title: String, plan: PlannedCommand) {
        // Blind confirmation refusal: if summary/command/
        // warnings cannot be shown *exactly* and in full in
        // the fixed dialog, do not offer Confirm at all.
        // clean() strips control/format chars and truncates
        // at 1024 chars, so any field it would alter is not
        // the exact command the user would be confirming;
        // the wrapped-line estimate keeps the text inside
        // the 340px dialog instead of under the buttons.
        let display = plan.display();
        let fields = std::iter::once(title.as_str())
            .chain(std::iter::once(plan.summary()))
            .chain(std::iter::once(display.as_str()))
            .chain(plan.warnings().iter().map(|w| w.as_str()));
        let exact = fields.clone().all(|f| clean(f) == f);
        let lines = |f: &str, per: usize| f.chars().count().div_ceil(per).max(1);
        let est_lines = lines(plan.summary(), 62)
            + lines(&display, 58)
            + plan.warnings().iter().map(|w| lines(w, 62)).sum::<usize>()
            + 4; // labels + privilege/preview/audit/dwell-expiry reserve
        if !exact || est_lines > 10 || plan.warnings().len() > 6 {
            self.status =
                "Confirmation refused: command/warnings cannot be shown exactly and in full; nothing was changed"
                    .into();
            // Submitted from the form, the status bar is behind
            // the modal: surface the refusal in the form too,
            // or the click appears to do nothing.
            if let Some(Dialog::NewRule(form)) = &mut self.dialog {
                form.error = self.status.clone();
            }
            return;
        }
        let fingerprint = Self::snapshot_fingerprint(&self.snap);
        self.dialog = Some(Dialog::Confirm {
            title,
            plan,
            fingerprint,
            // Demo plans are preview-only even if one is somehow
            // constructed; request_* refuse demo earlier too.
            preview_only: self.demo,
            created: Instant::now(),
        });
    }
    /// Shared mutation gate: demo, audit availability, and a
    /// backend that is actually readable/drivable right now.
    /// Returns the status message to show when blocked.
    fn mutation_block(&self) -> Option<String> {
        if self.font_missing {
            return Some(
                "No UI font could be loaded: labels would be invisible, so changes are disabled"
                    .into(),
            );
        }
        if self.demo {
            return Some("Demo data: changes are disabled".into());
        }
        if let Some(block) = &self.audit_block {
            return Some(block.clone());
        }
        if !self.snap.status.available {
            return Some("No backend available: fix detection first (see status above)".into());
        }
        // Partial netsh evidence must not basis a mutation:
        // delete/set act by name and a refused same-name
        // record would be hit unseen.
        if self.snap.status.backend == Backend::WindowsDefender
            && self
                .snap
                .warnings
                .iter()
                .any(|w| w.contains("(partial)") || w.contains("is partial"))
        {
            return Some(
                "netsh evidence is partial (refused/unread records or profile dump); changes are disabled until a complete read"
                    .into(),
            );
        }
        if self.snap.status.backend == Backend::None || !self.snap.status.backend.drivable_here() {
            return Some(format!(
                "Backend {} cannot be driven on this machine; changes are disabled",
                self.snap.status.backend.label()
            ));
        }
        None
    }
    fn visible(&self) -> Vec<&Rule> {
        self.view_cache()
            .visible_idx
            .iter()
            .map(|&i| &self.snap.rules[i])
            .collect()
    }
    /// Selection must stay visible under query/profile:
    /// typing a search that hides the selected rule clears
    /// it instead of leaving Delete armed on a hidden row.
    fn revalidate_selection(&mut self) {
        if let Some(id) = &self.selected {
            if !self.visible().iter().any(|r| &r.id == id) {
                self.selected = self.visible().first().map(|r| r.id.clone());
            }
        }
    }
    fn selected_rule(&self) -> Option<&Rule> {
        self.selected.as_deref().and_then(|id| self.snap.get(id))
    }
    fn move_selection(&mut self, delta: i32, page: usize) {
        let vis = self.visible();
        if vis.is_empty() {
            return;
        }
        let cur = self
            .selected
            .as_deref()
            .and_then(|id| vis.iter().position(|r| r.id == id))
            .unwrap_or(0) as i32;
        let next = (cur + delta).clamp(0, vis.len() as i32 - 1) as usize;
        self.selected = Some(vis[next].id.clone());
        if next < self.scroll {
            self.scroll = next;
        } else if next >= self.scroll + page {
            self.scroll = next + 1 - page;
        }
    }
    fn save_prefs(&mut self) {
        if self.demo {
            return;
        }
        // Prefs and audit on one path would clobber each other;
        // refuse the prefs save instead of destroying the log.
        if let (Some(prefs), Some(audit)) = (bundle::Prefs::path(), bundle::audit_path()) {
            if same_file(&prefs, &audit) {
                self.status = format!(
                    "Preferences NOT saved: prefs and audit log share one path ({})",
                    clean(&prefs.display().to_string())
                );
                return;
            }
        }
        let theme = match self.theme.kind {
            ThemeKind::Light => "light",
            ThemeKind::Dark => "dark",
            ThemeKind::Glass => "glass",
        };
        // A failed prefs save must be visible, not silently
        // dropped: the user just changed a setting.
        if let Err(e) = (bundle::Prefs {
            theme: theme.into(),
            profile: self.profile_filter,
            locale: self.locale,
        })
        .save()
        {
            self.status = format!("Preferences NOT saved: {}", clean(&e));
        }
    }
    fn request_delete(&mut self) {
        if let Some(block) = self.mutation_block() {
            self.status = block;
            return;
        }
        let Some(rule) = self.selected_rule().cloned() else {
            self.status = "Select a rule first".into();
            return;
        };
        // Selection identity is the rule id: with duplicate
        // ids the resolved row may not be the clicked row.
        if self.snap.rules.iter().filter(|r| r.id == rule.id).count() > 1 {
            self.status =
                "Selected rule id is duplicated in this snapshot; refresh before deleting".into();
            return;
        }
        // netsh delete acts on every rule with this name.
        if rule.backend == Backend::WindowsDefender
            && self
                .snap
                .rules
                .iter()
                .filter(|r| r.name.eq_ignore_ascii_case(&rule.name))
                .count()
                > 1
        {
            self.status =
                "Multiple netsh rules share this name; delete would hit all of them, resolve duplicates first"
                    .into();
            return;
        }
        if !self.visible().iter().any(|r| r.id == rule.id) {
            self.status =
                "Selected rule is not visible under the current filter; nothing deleted".into();
            self.selected = None;
            return;
        }
        // Recheck availability/identity at request time: the
        // rule must belong to the backend the snapshot reports.
        if rule.backend != self.snap.status.backend {
            self.status =
                "Selected rule is from a different backend than the current status; refresh first"
                    .into();
            return;
        }
        match plan_delete(&rule) {
            Ok(plan) => self.open_confirm("Delete this rule?".into(), plan),
            Err(e) => self.status = e,
        }
    }
    /// Toggle eligibility, shared by the button's enabled state
    /// and request_toggle: backend available and drivable, a
    /// backend with a real on/off switch, and a known current
    /// state. Unknown (None) is never guessed into "turn on".
    fn toggle_target(&self) -> Result<bool, String> {
        if let Some(block) = self.mutation_block() {
            return Err(block);
        }
        let st = &self.snap.status;
        if !matches!(
            st.backend,
            Backend::Ufw | Backend::WindowsDefender | Backend::MacPf
        ) {
            return Err(format!(
                "{} has no single on/off switch; rules and chain policies are the state",
                st.backend.label()
            ));
        }
        match st.enabled {
            Some(true) => Ok(false),
            Some(false) => Ok(true),
            None => Err(
                "Firewall on/off state is unknown; refresh before toggling (refusing to guess)"
                    .into(),
            ),
        }
    }
    fn request_toggle(&mut self) {
        let enabled = match self.toggle_target() {
            Ok(enabled) => enabled,
            Err(e) => {
                self.status = e;
                return;
            }
        };
        match plan_set_enabled(self.snap.status.backend, enabled) {
            Ok(plan) => self.open_confirm(
                if enabled {
                    "Turn firewall on?".into()
                } else {
                    "Turn firewall OFF?".into()
                },
                plan,
            ),
            Err(e) => self.status = e,
        }
    }
    fn submit_form(&mut self) {
        let Some(Dialog::NewRule(form)) = &self.dialog else {
            return;
        };
        // Recheck availability at submit time, not just when
        // the form was opened.
        if let Some(block) = self.mutation_block() {
            self.status = block;
            if let Some(Dialog::NewRule(form)) = &mut self.dialog {
                form.error = self.status.clone();
            }
            return;
        }
        let backend = self.snap.status.backend;
        let planned = form.to_rule(backend).and_then(|r| {
            let mut plan = plan_create(&r, backend)?;
            if self.snap.rules.len() >= crabby_firewall::analysis::MAX_ANALYZE_RULES {
                plan.push_warning(
                    "too many existing rules: duplicate/conflict analysis was skipped".into(),
                );
            }
            if self.snap.rules.len() < crabby_firewall::analysis::MAX_ANALYZE_RULES {
                let mut all = self.snap.rules.clone();
                all.push(r);
                for f in crabby_firewall::analysis::analyze_rules(&all) {
                    if f.later == self.snap.rules.len() {
                        plan.push_warning(f.message);
                    }
                }
            }
            Ok(plan)
        });
        match planned {
            Ok(plan) => self.open_confirm("Create this rule?".into(), plan),
            Err(e) => {
                if let Some(Dialog::NewRule(form)) = &mut self.dialog {
                    form.error = e;
                }
            }
        }
    }
    fn confirm_dialog(&mut self) {
        // Expiry first: a confirmation older than CONFIRM_TTL is
        // cancelled, never executed against changed state.
        self.expire_confirmation();
        // Dwell: a confirm inside CONFIRM_DWELL of opening is
        // the opening gesture's twin, not a read decision.
        // Keep the dialog open; do not execute, do not close.
        if let Some(Dialog::Confirm { created, .. }) = &self.dialog {
            if !confirm_ready_elapsed(created.elapsed()) {
                self.status = "Read the exact command first — Confirm arms after a moment".into();
                return;
            }
        }
        let Some(Dialog::Confirm {
            plan,
            preview_only,
            fingerprint,
            ..
        }) = self.dialog.take()
        else {
            return;
        };
        // Re-detect and compare state before executing: the
        // displayed command may now name a different rule.
        if !preview_only && !self.demo {
            let fresh = detect_snapshot();
            if Self::snapshot_fingerprint(&fresh) != fingerprint {
                self.replace_snapshot(fresh);
                self.status =
                    "Firewall state changed since confirmation was opened — nothing was changed; review and retry"
                        .into();
                return;
            }
            self.snap = fresh;
            self.invalidate_cache();
            self.invalidate_stats();
        }
        // Preview/demo plans are non-executable, full stop, and
        // the audit gate is rechecked at confirm time.
        if preview_only || self.demo {
            self.status = "Preview only — nothing was changed".into();
            return;
        }
        if let Some(block) = self.mutation_block() {
            self.status = format!("{block} — nothing was changed");
            return;
        }
        // Audit path revalidation immediately before execution:
        // deleted/replaced/aliased since startup fails closed.
        match bundle::audit_path() {
            None => {
                self.status = "Audit log unavailable — nothing was changed".into();
                return;
            }
            Some(path) => {
                if let Some(prefs) = bundle::Prefs::path() {
                    if same_file(&prefs, &path) {
                        self.status =
                            "Preferences and audit log share one file — nothing was changed".into();
                        return;
                    }
                }
                let (anchor_seq, anchor_hash) = self.audit.audit_anchor();
                if let Err(e) = bundle::audit_preflight(
                    &path,
                    self.audit.audit_log(),
                    self.audit.audit_dropped(),
                    anchor_seq,
                    anchor_hash,
                ) {
                    self.audit_block = Some(clean(&e));
                    self.status = format!("{} — nothing was changed", clean(&e));
                    return;
                }
            }
        }
        let result = execute_plan(&plan, true);
        let mut audit_save_error: Option<String> = None;
        if !self.demo {
            let (outcome, detail) = match &result {
                Ok(msg) => ("executed", msg.as_str()),
                Err(e) => ("failed", e.as_str()),
            };
            self.audit
                .record_external("firewall.execute_plan", plan.summary(), outcome, detail);
            if self.audit_load_failed {
                audit_save_error = Some("audit log failed to load".into());
            } else if bundle::audit_path().is_none() {
                audit_save_error = Some("no audit log path".into());
            } else if let Some(path) = bundle::audit_path() {
                let (anchor_seq, anchor_hash) = self.audit.audit_anchor();
                // A failed audit save must be visible: the
                // change happened, but its record did not
                // persist, and silence would claim otherwise.
                if let Err(e) = bundle::save_audit_checkpoint(
                    &path,
                    self.audit.audit_log(),
                    self.audit.audit_dropped(),
                    anchor_seq,
                    anchor_hash,
                ) {
                    audit_save_error = Some(e);
                }
            }
        }
        self.status = match result {
            Ok(msg) => msg,
            Err(e) => e,
        };
        if let Some(e) = audit_save_error {
            // Block further mutations: executing without a
            // persistable audit trail must not repeat.
            self.audit_block = Some(format!(
                "Audit log NOT saved ({}); further changes are disabled until restart",
                clean(&e)
            ));
            self.status = format!("{} (audit log NOT saved: {})", self.status, clean(&e));
        }
        self.refresh();
    }
}

// ---------- layout_content (shared by draw + click) ----------
// Deep navy sidebar (brand + profile nav + backend) | content
// column capped at 1720 and centred in the remaining width, so
// 2560 desktop frames do not stretch cards edge to edge while
// laptop frames stay full-bleed. Command pill top-right:
// accent dot | Light/Dark/Glass | Refresh.
struct Layout {
    sidebar: Rect,
    sidebar_btns: [Rect; 3], // All / Home / Public
    content: Rect,
    accent_btn: Rect,
    theme_btns: [Rect; 3],
    refresh_btn: Rect,
    hero: Rect,
    cards: [Rect; 2], // profile, rules
    profile_btns: [Rect; 3],
    toggle_btn: Rect,
    search: Rect,
    table: Rect,
    table_header: Rect,
    rows_area: Rect,
    status_bar: Rect,
    new_btn: Rect,
    delete_btn: Rect,
}

fn layout_content(w: f32, h: f32) -> Layout {
    // Hostile/degenerate window sizes must not manufacture
    // negative-width rects whose hit areas invert.
    let w = if w.is_finite() { w.max(0.0) } else { 0.0 };
    let h = if h.is_finite() { h.max(0.0) } else { 0.0 };
    let sidebar_w = if w >= breakpoint::SIDEBAR_WIDE_W {
        sidebar_token(236.0)
    } else {
        sidebar_token(204.0)
    };
    let sidebar = Rect::new(0.0, 0.0, sidebar_w, h);
    let sidebar_btns = [
        Rect::new(
            space_token(16.0),
            132.0,
            sidebar_w - space_token(32.0),
            control_token(40.0),
        ),
        Rect::new(
            space_token(16.0),
            178.0,
            sidebar_w - space_token(32.0),
            control_token(40.0),
        ),
        Rect::new(
            space_token(16.0),
            224.0,
            sidebar_w - space_token(32.0),
            control_token(40.0),
        ),
    ];
    let avail = w - sidebar_w;
    let content_w = avail.min(content::STANDARD);
    let cx = sidebar_w + (avail - content_w) / 2.0;
    let pad = space_token(28.0);
    let content = Rect::new(cx + pad, 0.0, (content_w - pad * 2.0).max(0.0), h);
    // Command pill segments.
    let refresh_btn = Rect::new(
        content.right() - space_token(8.0) - 88.0,
        24.0,
        88.0,
        control_token(36.0),
    );
    let tx = refresh_btn.x() - space_token(8.0) - 62.0 * 3.0;
    let theme_btns = [
        Rect::new(tx, 24.0, 62.0, control_token(36.0)),
        Rect::new(tx + 62.0, 24.0, 62.0, control_token(36.0)),
        Rect::new(tx + 124.0, 24.0, 62.0, control_token(36.0)),
    ];
    let accent_btn = Rect::new(tx - space_token(8.0) - 36.0, 24.0, 36.0, 36.0);
    let hero = Rect::new(content.x(), 86.0, content.width(), panel_size::HERO_H);
    let card_y = hero.bottom() + space_token(16.0);
    let card_h = panel_size::PROFILE_CARD_H;
    let card_w = ((content.width() - space_token(16.0)) / 2.0).max(0.0);
    let cards = [
        Rect::new(content.x(), card_y, card_w, card_h),
        Rect::new(
            content.x() + card_w + space_token(16.0),
            card_y,
            card_w,
            card_h,
        ),
    ];
    let seg_w = ((cards[0].width() - space_token(32.0)) / 3.0).max(0.0);
    let profile_btns = [
        Rect::new(
            cards[0].x() + space_token(16.0),
            cards[0].y() + 44.0,
            seg_w,
            control_token(32.0),
        ),
        Rect::new(
            cards[0].x() + space_token(16.0) + seg_w,
            cards[0].y() + 44.0,
            seg_w,
            control_token(32.0),
        ),
        Rect::new(
            cards[0].x() + space_token(16.0) + seg_w * 2.0,
            cards[0].y() + 44.0,
            seg_w,
            control_token(32.0),
        ),
    ];
    let toggle_btn = Rect::new(
        hero.right() - space_token(24.0) - 124.0,
        hero.center().y - 20.0,
        124.0,
        control_token(40.0),
    );
    let search = Rect::new(
        content.x(),
        card_y + card_h + space_token(16.0),
        420.0f32.min(content.width()),
        control_token(40.0),
    );
    let status_bar_h = 76.0;
    let table_y = (search.bottom() + space_token(14.0)).min(h - status_bar_h - space_token(12.0));
    let table = Rect::new(
        content.x(),
        table_y,
        content.width(),
        // No minimum height: a forced 120px table overlapped
        // the status bar on short windows, leaving rows
        // clickable under an opaque panel.
        (h - table_y - status_bar_h - space_token(12.0)).max(0.0),
    );
    let table_header = Rect::new(table.x(), table.y(), table.width(), control_token(34.0));
    let rows_area = Rect::new(
        table.x(),
        table.y() + 34.0,
        table.width(),
        (table.height() - 34.0).max(0.0),
    );
    let status_bar = Rect::new(
        content.x(),
        h - status_bar_h - space_token(12.0),
        content.width(),
        status_bar_h,
    );
    let delete_btn = Rect::new(
        status_bar.right() - space_token(16.0) - 124.0,
        status_bar.bottom() - space_token(12.0) - 40.0,
        124.0,
        control_token(40.0),
    );
    let new_btn = Rect::new(
        delete_btn.x() - space_token(12.0) - 140.0,
        status_bar.bottom() - space_token(12.0) - 40.0,
        140.0,
        control_token(40.0),
    );
    Layout {
        sidebar,
        sidebar_btns,
        content,
        accent_btn,
        theme_btns,
        refresh_btn,
        hero,
        cards,
        profile_btns,
        toggle_btn,
        search,
        table,
        table_header,
        rows_area,
        status_bar,
        new_btn,
        delete_btn,
    }
}

fn visible_count(l: &Layout) -> usize {
    let rh = row_h();
    if !rh.is_finite() || rh <= 0.0 || l.rows_area.height() < rh {
        return 0;
    }
    (l.rows_area.height() / rh).floor() as usize
}

/// Exact drawn row card for visible-row slot `i` (shared by
/// draw + hit test, so gaps and the scrollbar strip are not
/// secretly part of a row).
fn row_rect(l: &Layout, i: usize) -> Rect {
    Rect::new(
        l.table.x(),
        l.rows_area.y() + 2.0 + i as f32 * row_h(),
        (l.table.width() - space_token(12.0)).max(0.0),
        (row_h() - 6.0).max(0.0),
    )
}

fn rect_fully_in(r: Rect, w: f32, h: f32) -> bool {
    r.width() > 0.0
        && r.height() > 0.0
        && r.x() >= 0.0
        && r.y() >= 0.0
        && r.right() <= w
        && r.bottom() <= h
}

fn rects_overlap(a: Rect, b: Rect) -> bool {
    a.x() < b.right() && b.x() < a.right() && a.y() < b.bottom() && b.y() < a.bottom()
}

/// Dialog geometry (opaque modal, centered).
fn dialog_rect(w: f32, h: f32, tall: bool) -> Rect {
    let w = if w.is_finite() { w.max(0.0) } else { 0.0 };
    let h = if h.is_finite() { h.max(0.0) } else { 0.0 };
    let dw = dialog::CONFIRM_TALL
        .width
        .min(w - space_token(dialog::EDGE_MARGIN))
        .max(0.0);
    let dh = (if tall {
        dialog::FORM_TALL.height
    } else {
        dialog::CONFIRM_TALL.height
    })
    .min(h - space_token(dialog::EDGE_MARGIN))
    .max(0.0);
    Rect::new((w - dw) / 2.0, (h - dh) / 2.0, dw, dh)
}

/// True only when the dialog gets its full nominal size. A
/// clipped dialog must never offer Confirm/Create: the exact
/// command (or form fields) would be partly invisible while
/// the button stayed clickable.
fn dialog_nominal_fits(w: f32, h: f32, tall: bool) -> bool {
    let d = dialog_rect(w, h, tall);
    let want_h = if tall {
        dialog::FORM_TALL.height
    } else {
        dialog::CONFIRM_TALL.height
    };
    d.width() >= dialog::CONFIRM_TALL.width && d.height() >= want_h
}

// ---------- drawing ----------
fn panel(app: &App, p: &mut Painter, r: Rect, radius: f32) {
    let tk = app.tk();
    if app.theme.is_glass() {
        p.shadow(
            r,
            radius,
            elevation::CARD.offset(),
            elevation::CARD.blur,
            Color::BLACK.with_alpha(shadow_alpha::CARD_STRONG),
        );
        p.glass_panel(r, radius, tk.panel, 6.0);
    } else {
        p.rounded_rect(r, radius, tk.panel);
    }
    p.border(r, radius, stroke::HAIRLINE, tk.border);
}

/// Vector shield icon (no emoji, no glyph font dependency).
fn shield(p: &mut Painter, cx: f32, cy: f32, s: f32, fill: Color, mark: Color, ok: bool) {
    let pts = [
        Point::new(cx, cy - s),
        Point::new(cx + s * 0.82, cy - s * 0.62),
        Point::new(cx + s * 0.82, cy + s * 0.18),
        Point::new(cx, cy + s),
        Point::new(cx - s * 0.82, cy + s * 0.18),
        Point::new(cx - s * 0.82, cy - s * 0.62),
    ];
    p.polygon(&pts, fill);
    if ok {
        p.line(
            Point::new(cx - s * 0.38, cy + s * 0.02),
            Point::new(cx - s * 0.10, cy + s * 0.34),
            s * 0.16,
            mark,
        );
        p.line(
            Point::new(cx - s * 0.10, cy + s * 0.34),
            Point::new(cx + s * 0.42, cy - s * 0.30),
            s * 0.16,
            mark,
        );
    } else {
        p.line(
            Point::new(cx - s * 0.34, cy - s * 0.34),
            Point::new(cx + s * 0.34, cy + s * 0.34),
            s * 0.16,
            mark,
        );
        p.line(
            Point::new(cx + s * 0.34, cy - s * 0.34),
            Point::new(cx - s * 0.34, cy + s * 0.34),
            s * 0.16,
            mark,
        );
    }
}

fn button(app: &App, text: &Text, p: &mut Painter, r: Rect, label: &str, kind: u8) {
    // kind: 0 normal, 1 primary/accent, 2 danger outline, 3 disabled
    let tk = app.tk();
    let hover = r.contains(app.hover) && kind != 3;
    let (fill, ink) = match kind {
        // Pale warn fill when Amber needs black ink.
        1 => (tk.accent, tk.on_accent),
        2 => (tk.danger.with_alpha(wash_alpha::CHIP), tk.danger),
        3 => (tk.track, tk.faint),
        _ => (tk.panel2, tk.ink),
    };
    p.rounded_rect(r, r.height() / 2.0, fill);
    if kind != 1 {
        p.border(r, r.height() / 2.0, stroke::HAIRLINE, tk.border);
    }
    if hover && kind == 0 {
        p.rounded_rect(r, r.height() / 2.0, tk.accent_soft);
    }
    text.draw_center(
        p,
        &text.fit(label, type_token(14.0), r.width() - space_token(16.0)),
        r.center().x,
        r.center().y + 5.0,
        type_token(14.0),
        ink,
    );
}

fn action_color(app: &App, a: Action) -> Color {
    let tk = app.tk();
    match a {
        Action::Allow => tk.good,
        Action::Block => tk.danger,
        Action::Limit => tk.warn,
        Action::Log => tk.teal,
    }
}

fn draw_sidebar(app: &App, text: &Text, p: &mut Painter, l: &Layout) {
    let tk = app.tk();
    p.fill_rect(l.sidebar, tk.sidebar);
    // Coral edge hairline where sidebar meets content.
    p.fill_rect(
        Rect::new(l.sidebar.right() - 2.0, 0.0, 2.0, l.sidebar.height()),
        tk.accent,
    );
    // Small 18px crab mark, no tile.
    suite::crab_mark(p, Point::new(34.0, 36.0), icon_token(9.0), tk.accent);
    text.draw(
        p,
        "Firewall",
        space_token(52.0),
        42.0,
        type_token(19.0),
        tk.sidebar_ink,
    );
    text.draw(
        p,
        "CRABBY SUITE",
        space_token(52.0),
        60.0,
        type_token(10.5),
        tk.sidebar_muted,
    );
    text.draw(
        p,
        "PROFILES",
        space_token(20.0),
        112.0,
        type_token(11.0),
        tk.sidebar_muted,
    );
    for (i, (label, prof)) in [
        (bundle::t(app.locale, "all"), Profile::All),
        (bundle::t(app.locale, "home"), Profile::Home),
        (bundle::t(app.locale, "public"), Profile::Public),
    ]
    .iter()
    .enumerate()
    {
        let b = l.sidebar_btns[i];
        let active = app.profile_filter == *prof;
        let fade = app.hover_fades.fade(
            (0, i),
            !active && b.contains(app.hover) && app.dialog.is_none(),
        );
        if active {
            p.rounded_rect(b, radius_token(12.0), tk.accent);
        } else if fade > 0.001 {
            p.rounded_rect(
                b,
                radius_token(12.0),
                hover_fill(Color::WHITE.with_alpha(wash_alpha::HOVER_FAINT), fade),
            );
        }
        shield(
            p,
            b.x() + 22.0,
            b.center().y,
            icon_token(8.0),
            if active { tk.on_accent } else { tk.teal },
            // Mark contrasts the shield fill: navy on the
            // usual white shield, accent on a black one.
            if active && tk.on_accent != Color::WHITE {
                tk.accent
            } else {
                tk.sidebar
            },
            true,
        );
        text.draw(
            p,
            &text.fit(label, type_token(14.0), b.width() - space_token(48.0)),
            b.x() + space_token(40.0),
            b.center().y + 5.0,
            type_token(14.0),
            if active { tk.on_accent } else { tk.sidebar_ink },
        );
    }
    // Backend card pinned to sidebar foot — only when it does
    // not cover the profile buttons on a short window (they
    // would stay clickable under the card).
    let st = &app.snap.status;
    let card = Rect::new(
        space_token(16.0),
        l.sidebar.bottom() - space_token(20.0) - 112.0,
        l.sidebar.width() - space_token(32.0),
        112.0,
    );
    if card.y() < l.sidebar_btns[2].bottom() + space_token(12.0) {
        return;
    }
    p.rounded_rect(
        card,
        radius_token(14.0),
        Color::WHITE.with_alpha(wash_alpha::FAINT),
    );
    p.border(
        card,
        radius_token(14.0),
        stroke::HAIRLINE,
        Color::WHITE.with_alpha(border_alpha::FAINT),
    );
    text.draw(
        p,
        "BACKEND",
        card.x() + space_token(14.0),
        card.y() + 24.0,
        type_token(10.5),
        tk.sidebar_muted,
    );
    text.draw(
        p,
        &text.fit(
            st.backend.label(),
            type_token(15.0),
            card.width() - space_token(28.0),
        ),
        card.x() + space_token(14.0),
        card.y() + 48.0,
        type_token(15.0),
        tk.sidebar_ink,
    );
    let (dot, label) = match (st.available, st.enabled) {
        (true, Some(true)) => (tk.good, "Protecting"),
        (true, Some(false)) => (tk.danger, "Turned off"),
        (true, None) => (tk.warn, "Present"),
        _ => (tk.warn, "Unavailable"),
    };
    p.circle(Point::new(card.x() + 20.0, card.y() + 72.0), 5.0, dot);
    text.draw(
        p,
        &text.fit(label, type_token(13.0), card.width() - space_token(44.0)),
        card.x() + space_token(32.0),
        card.y() + 77.0,
        type_token(13.0),
        tk.sidebar_ink,
    );
    text.draw(
        p,
        &text.fit(
            if st.privileged {
                "Elevated"
            } else {
                "Asks before changes"
            },
            type_token(11.5),
            card.width() - space_token(28.0),
        ),
        card.x() + space_token(14.0),
        card.y() + 98.0,
        type_token(11.5),
        tk.sidebar_muted,
    );
}

fn draw_command_bar(app: &App, text: &Text, p: &mut Painter, l: &Layout) {
    let tk = app.tk();
    let pill = Rect::new(
        l.accent_btn.x() - space_token(8.0),
        16.0,
        l.refresh_btn.right() - l.accent_btn.x() + space_token(16.0),
        52.0,
    );
    panel(app, p, pill, pill.height() / 2.0);
    // Accent dot (cycles coral/teal/navy/amber).
    p.circle(l.accent_btn.center(), 10.0, tk.accent);
    p.circle_border(l.accent_btn.center(), 10.0, stroke::RING, tk.border);
    for (i, (label, kind)) in [
        ("Light", ThemeKind::Light),
        ("Dark", ThemeKind::Dark),
        ("Glass", ThemeKind::Glass),
    ]
    .iter()
    .enumerate()
    {
        let b = l.theme_btns[i];
        let fade = app.hover_fades.fade(
            (1, i),
            app.theme.kind != *kind && b.contains(app.hover) && app.dialog.is_none(),
        );
        if app.theme.kind == *kind {
            p.rounded_rect(
                Rect::new(b.x() + 2.0, b.y() + 2.0, b.width() - 4.0, b.height() - 4.0),
                radius_token(16.0),
                tk.accent,
            );
        } else if fade > 0.001 {
            p.rounded_rect(
                Rect::new(b.x() + 2.0, b.y() + 2.0, b.width() - 4.0, b.height() - 4.0),
                radius_token(16.0),
                hover_fill(tk.accent_soft, fade),
            );
        }
        text.draw_center(
            p,
            &text.fit(label, type_token(13.0), b.width() - space_token(12.0)),
            b.center().x,
            b.center().y + 5.0,
            type_token(13.0),
            if app.theme.kind == *kind {
                tk.on_accent
            } else {
                tk.muted
            },
        );
    }
    let r = l.refresh_btn;
    let fade = app
        .hover_fades
        .fade((1, 16), r.contains(app.hover) && app.dialog.is_none());
    if fade > 0.001 {
        p.rounded_rect(
            Rect::new(r.x() + 2.0, r.y() + 2.0, r.width() - 4.0, r.height() - 4.0),
            radius_token(16.0),
            hover_fill(tk.accent_soft, fade),
        );
    }
    text.draw_center(
        p,
        "Refresh",
        r.center().x,
        r.center().y + 5.0,
        type_token(13.0),
        tk.ink,
    );
}

fn draw(app: &App, text: &Text, fb: &mut Framebuffer, w: f32, h: f32, scale: f32) {
    draw_clipped(app, text, fb, w, h, scale, None)
}
fn draw_clipped(
    app: &App,
    text: &Text,
    fb: &mut Framebuffer,
    w: f32,
    h: f32,
    scale: f32,
    clip: Option<Rect>,
) {
    let tk = app.tk();
    let l = layout_content(w, h);
    let mut p = Painter::new(fb);
    p.set_scale(scale);
    if let Some(c) = clip {
        p.push_clip(c);
    }
    p.rounded_rect_gradient(Rect::new(0.0, 0.0, w, h), 0.0, tk.bg_top, tk.bg_bottom);
    draw_sidebar(app, text, &mut p, &l);

    let stats = app.snapshot_stats();
    let issue_note = if stats.findings == 0 {
        if app.snap.rules.len() > crabby_firewall::analysis::MAX_ANALYZE_RULES {
            format!(
                " · analysis capped at first {} of {} rules",
                crabby_firewall::analysis::MAX_ANALYZE_RULES,
                app.snap.rules.len()
            )
        } else {
            String::new()
        }
    } else {
        format!(
            " · {} rule issue{} (duplicate/redundant/shadowed/conflicting, analysis only{})",
            stats.findings,
            if stats.findings == 1 { "" } else { "s" },
            if app.snap.rules.len() > crabby_firewall::analysis::MAX_ANALYZE_RULES {
                format!(
                    ", first {} of {} rules",
                    crabby_firewall::analysis::MAX_ANALYZE_RULES,
                    app.snap.rules.len()
                )
            } else {
                String::new()
            }
        )
    };
    let warn_note = if app.snap.warnings.is_empty() {
        String::new()
    } else {
        format!(
            " · ⚠ {} warning(s): {}",
            app.snap.warnings.len(),
            clean(&app.snap.warnings[0])
        )
    };
    let sub = if app.demo {
        format!(
            "{} — {}{issue_note}",
            bundle::t(app.locale, "demo"),
            bundle::announcement(&app.snap, app.locale)
        )
    } else {
        format!(
            "{} · {} · {}{}{}",
            app.snap.status.backend.label(),
            clean(&app.snap.status.detail),
            captured_label(crabby_firewall::now_unix_secs(), app.snap.captured_at),
            issue_note,
            warn_note
        )
    };
    text.draw(
        &mut p,
        &text.fit(
            "Crabby Firewall",
            type_token(26.0),
            l.accent_btn.x() - l.content.x() - space_token(24.0),
        ),
        l.content.x(),
        44.0,
        type_token(26.0),
        tk.ink,
    );
    text.draw(
        &mut p,
        &text.fit(
            &sub,
            type_token(13.0),
            l.accent_btn.x() - l.content.x() - space_token(24.0),
        ),
        l.content.x(),
        66.0,
        type_token(13.0),
        tk.muted,
    );
    draw_command_bar(app, text, &mut p, &l);

    if app.ui_state == UiState::Loading {
        draw_state(app, text, &mut p, &l);
        draw_status_bar(app, text, &mut p, &l);
        if let Some(dialog) = &app.dialog {
            draw_dialog(app, text, &mut p, w, h, dialog);
        }
        return;
    }

    draw_hero(app, text, &mut p, &l);
    draw_cards(app, text, &mut p, &l);

    // Search pill.
    let s = l.search;
    panel(app, &mut p, s, s.height() / 2.0);
    p.circle_border(
        Point::new(s.x() + 22.0, s.center().y - 2.0),
        6.0,
        stroke::EMPHASIS,
        tk.faint,
    );
    p.line(
        Point::new(s.x() + 26.5, s.center().y + 2.5),
        Point::new(s.x() + 31.0, s.center().y + 7.0),
        stroke::EMPHASIS,
        tk.faint,
    );
    if app.query.is_empty() {
        text.draw(
            &mut p,
            &text.fit(
                "Search name, port, app, action…",
                type_token(14.0),
                s.width() - space_token(56.0),
            ),
            s.x() + space_token(40.0),
            s.center().y + 5.0,
            type_token(14.0),
            tk.faint,
        );
    } else {
        text.draw(
            &mut p,
            &text.fit_tail(
                &clean(&app.query),
                type_token(14.0),
                s.width() - space_token(56.0),
            ),
            s.x() + space_token(40.0),
            s.center().y + 5.0,
            type_token(14.0),
            tk.ink,
        );
    }
    let vis = app.visible();
    let count_label = format!("{} of {} rules", vis.len(), app.snap.rules.len());
    let count_label = text.fit(
        &count_label,
        type_token(13.0),
        (l.table.right() - s.right() - space_token(16.0)).max(0.0),
    );
    text.draw_right(
        &mut p,
        &count_label,
        l.table.right(),
        s.center().y + 5.0,
        type_token(13.0),
        tk.accent_ink,
    );

    draw_table(app, text, &mut p, &l, &vis);
    draw_status_bar(app, text, &mut p, &l);

    if let Some(dialog) = &app.dialog {
        draw_dialog(app, text, &mut p, w, h, dialog);
    }
}

fn draw_state(app: &App, text: &Text, p: &mut Painter, l: &Layout) {
    // Loading state (render/demo forced; refresh is synchronous
    // in the live app, so this never claims async progress).
    let tk = app.tk();
    let r = Rect::new(
        l.content.x(),
        86.0,
        l.content.width(),
        420.0f32.min((l.status_bar.y() - 102.0).max(0.0)),
    );
    panel(app, p, r, radius_token(20.0));
    let cx = r.center().x;
    let cy = r.y() + 150.0;
    shield(p, cx, cy, icon_token(44.0), tk.teal, on_fill(tk.teal), true);
    text.draw_center(
        p,
        &text.fit(
            "Reading firewall state…",
            type_token(20.0),
            r.width() - space_token(32.0),
        ),
        cx,
        cy + 92.0,
        type_token(20.0),
        tk.ink,
    );
    text.draw_center(
        p,
        &text.fit(
            "Rules appear only when a backend actually answers.",
            type_token(13.0),
            r.width() - space_token(32.0),
        ),
        cx,
        cy + 120.0,
        type_token(13.0),
        tk.muted,
    );
    for i in 0..3 {
        p.circle(
            Point::new(cx - 28.0 + i as f32 * 28.0, cy + 158.0),
            6.0,
            if i == 1 { tk.accent } else { tk.track },
        );
    }
}

fn draw_hero(app: &App, text: &Text, p: &mut Painter, l: &Layout) {
    let tk = app.tk();
    let st = &app.snap.status;
    let r = l.hero;
    panel(app, p, r, radius_token(20.0));
    // Coral status strip clipped to the hero's left edge.
    p.rounded_rect(
        Rect::new(r.x(), r.y(), 8.0, r.height()),
        radius_token(4.0),
        tk.accent,
    );
    let (fill, ok) = match (st.available, st.enabled) {
        (true, Some(true)) => (tk.good, true),
        (true, Some(false)) => (tk.danger, false),
        _ => (tk.warn, false),
    };
    // Shield medallion.
    p.circle(Point::new(r.x() + 72.0, r.center().y), 44.0, tk.accent_soft);
    p.circle_border(
        Point::new(r.x() + 72.0, r.center().y),
        44.0,
        stroke::RING,
        tk.navy,
    );
    shield(
        p,
        r.x() + 72.0,
        r.center().y,
        icon_token(30.0),
        fill,
        on_fill(fill),
        ok,
    );
    text.draw(
        p,
        "SHIELD STATUS",
        r.x() + space_token(140.0),
        r.y() + 36.0,
        type_token(11.0),
        tk.faint,
    );
    let headline = if st.available && st.enabled == Some(true) {
        "Firewall is on"
    } else if st.available && st.enabled == Some(false) {
        "Firewall is OFF"
    } else if st.available {
        "Firewall present"
    } else {
        "Status unavailable"
    };
    text.draw(
        p,
        &text.fit(
            headline,
            type_token(28.0),
            l.toggle_btn.x() - r.x() - space_token(164.0),
        ),
        r.x() + space_token(140.0),
        r.y() + 70.0,
        type_token(28.0),
        tk.ink,
    );
    let defaults = format!(
        "{} · in: {} · out: {} · profile {}",
        st.backend.label(),
        st.default_inbound.map(|a| a.label()).unwrap_or("unknown"),
        st.default_outbound.map(|a| a.label()).unwrap_or("unknown"),
        st.profile.label()
    );
    text.draw(
        p,
        &text.fit(
            &defaults,
            type_token(13.0),
            l.toggle_btn.x() - r.x() - space_token(164.0),
        ),
        r.x() + space_token(140.0),
        r.y() + 96.0,
        type_token(13.0),
        tk.muted,
    );
    let can_toggle = app.toggle_target().is_ok();
    button(
        app,
        text,
        p,
        l.toggle_btn,
        match st.enabled {
            Some(true) => "Turn off",
            Some(false) => "Turn on",
            None => "Unknown",
        },
        if can_toggle { 1 } else { 3 },
    );
}

fn draw_cards(app: &App, text: &Text, p: &mut Painter, l: &Layout) {
    let tk = app.tk();
    let st = &app.snap.status;

    // Profile card.
    let r = l.cards[0];
    panel(app, p, r, radius_token(18.0));
    text.draw(
        p,
        "PROFILE",
        r.x() + space_token(16.0),
        r.y() + 26.0,
        type_token(11.0),
        tk.faint,
    );
    let seg = Rect::new(
        l.profile_btns[0].x(),
        l.profile_btns[0].y(),
        r.width() - space_token(32.0),
        control_token(32.0),
    );
    p.rounded_rect(seg, radius_token(16.0), tk.panel2);
    p.border(seg, radius_token(16.0), stroke::HAIRLINE, tk.border);
    for (i, (label, prof)) in [
        (bundle::t(app.locale, "all"), Profile::All),
        (bundle::t(app.locale, "home"), Profile::Home),
        (bundle::t(app.locale, "public"), Profile::Public),
    ]
    .iter()
    .enumerate()
    {
        let b = l.profile_btns[i];
        if app.profile_filter == *prof {
            p.rounded_rect(
                Rect::new(b.x() + 3.0, b.y() + 3.0, b.width() - 6.0, b.height() - 6.0),
                radius_token(13.0),
                tk.accent,
            );
        }
        text.draw_center(
            p,
            label,
            b.center().x,
            b.center().y + 5.0,
            type_token(13.0),
            if app.profile_filter == *prof {
                tk.on_accent
            } else {
                tk.muted
            },
        );
    }
    let desc = match app.profile_filter {
        Profile::All => "Showing rules for every profile",
        Profile::Home => Profile::Home.description(),
        Profile::Public => Profile::Public.description(),
    };
    let desc_lines = text.wrap(desc, type_token(12.0), r.width() - space_token(32.0));
    for (i, line) in desc_lines.iter().take(2).enumerate() {
        let line = if i == 1 && desc_lines.len() > 2 {
            text.fit(
                &format!("{line} …"),
                type_token(12.0),
                r.width() - space_token(32.0),
            )
        } else {
            line.clone()
        };
        text.draw(
            p,
            &line,
            r.x() + space_token(16.0),
            r.y() + 96.0 + i as f32 * 16.0,
            type_token(12.0),
            tk.muted,
        );
    }

    // Rules card (counts from the snapshot stats cache).
    let r = l.cards[1];
    panel(app, p, r, radius_token(18.0));
    text.draw(
        p,
        "RULES",
        r.x() + space_token(16.0),
        r.y() + 26.0,
        type_token(11.0),
        tk.faint,
    );
    let stats = app.snapshot_stats();
    let (allow, block, disabled) = (stats.allow, stats.block, stats.disabled);
    let total = app.snap.rules.len();
    text.draw(
        p,
        &total.to_string(),
        r.x() + space_token(16.0),
        r.y() + 68.0,
        type_token(34.0),
        tk.ink,
    );
    let bx = r.x()
        + space_token(16.0)
        + text.width(&total.to_string(), type_token(34.0))
        + space_token(22.0);
    p.circle(Point::new(bx, r.y() + 52.0), 5.0, tk.good);
    text.draw(
        p,
        &text.fit(
            &format!("{allow} allow"),
            type_token(13.0),
            r.right() - bx - space_token(28.0),
        ),
        bx + space_token(12.0),
        r.y() + 57.0,
        type_token(13.0),
        tk.ink,
    );
    p.circle(Point::new(bx, r.y() + 76.0), 5.0, tk.danger);
    // Limit/Log are real enabled actions: omitting them made
    // allow+block+disabled silently disagree with the total.
    let mut block_label = format!("{block} block");
    if stats.limit > 0 {
        block_label.push_str(&format!(" · {} limit", stats.limit));
    }
    if stats.log > 0 {
        block_label.push_str(&format!(" · {} log", stats.log));
    }
    if disabled > 0 {
        block_label.push_str(&format!(" · {disabled} disabled"));
    }
    text.draw(
        p,
        &text.fit(
            &block_label,
            type_token(13.0),
            r.right() - bx - space_token(28.0),
        ),
        bx + space_token(12.0),
        r.y() + 81.0,
        type_token(13.0),
        tk.ink,
    );
    // Allow/block proportion bar.
    let bar = Rect::new(
        r.x() + space_token(16.0),
        r.bottom() - space_token(18.0) - 8.0,
        r.width() - space_token(32.0),
        8.0,
    );
    p.rounded_rect(bar, radius_token(4.0), tk.track);
    let denom = (allow + block + stats.limit + stats.log).max(1) as f32;
    let aw = bar.width() * allow as f32 / denom;
    if aw > 0.0 {
        p.rounded_rect(
            Rect::new(bar.x(), bar.y(), aw, bar.height()),
            radius_token(4.0),
            tk.teal,
        );
    }
    let priv_label = if st.privileged {
        "Running with root/admin rights"
    } else {
        "Not elevated: changes ask for root/admin"
    };
    text.draw_right(
        p,
        &text.fit(priv_label, type_token(11.5), r.width() / 2.0),
        r.right() - space_token(16.0),
        r.y() + 26.0,
        type_token(11.5),
        tk.faint,
    );
}

fn draw_table(app: &App, text: &Text, p: &mut Painter, l: &Layout, vis: &[&Rule]) {
    let tk = app.tk();
    let cols = columns(l.table);
    for (label, x, w) in [
        ("ACTION", cols.action_x, cols.action_w),
        ("NAME", cols.name_x, cols.name_w),
        ("DIRECTION", cols.dir_x, cols.dir_w),
        ("TARGET", cols.target_x, cols.target_w),
        ("PROFILE", cols.profile_x, cols.profile_w),
        ("SOURCE / REMOTE", cols.remote_x, cols.remote_w),
    ] {
        text.draw(
            p,
            &text.fit(label, type_token(11.0), w - space_token(6.0)),
            x,
            l.table_header.y() + 22.0,
            type_token(11.0),
            tk.faint,
        );
    }
    if vis.is_empty() {
        panel(
            app,
            p,
            Rect::new(
                l.table.x(),
                l.rows_area.y(),
                l.table.width(),
                l.rows_area.height(),
            ),
            radius_token(18.0),
        );
        draw_empty(app, text, p, l);
        return;
    }
    let page = visible_count(l);
    for (i, rule) in vis.iter().skip(app.scroll).take(page).enumerate() {
        let row = row_rect(l, i);
        let y = row.y();
        let selected = app.selected.as_deref() == Some(rule.id.as_str());
        // Rule card: panel fill, coral edge + soft tint selected.
        if app.theme.is_glass() {
            p.glass_panel(row, radius_token(14.0), tk.panel, 4.0);
        } else {
            p.rounded_rect(row, radius_token(14.0), tk.panel);
        }
        if selected {
            p.rounded_rect(row, radius_token(14.0), tk.accent_soft);
            p.rounded_rect(
                Rect::new(row.x(), row.y() + 6.0, 5.0, row.height() - 12.0),
                2.5,
                tk.accent,
            );
        } else if row.contains(app.hover) && app.dialog.is_none() {
            p.rounded_rect(
                row,
                radius_token(14.0),
                tk.panel2.with_alpha(wash_alpha::PANEL_HOVER),
            );
        }
        p.border(
            row,
            radius_token(14.0),
            stroke::HAIRLINE,
            if selected { tk.accent } else { tk.border },
        );
        let base = y + row_h() / 2.0 + 3.0;
        let pill = Rect::new(
            cols.action_x,
            y + 4.0,
            68.0f32.min((cols.action_w - 8.0).max(0.0)),
            control_token(22.0),
        );
        p.rounded_rect(
            pill,
            radius_token(11.0),
            action_color(app, rule.action).with_alpha(wash_alpha::TINT),
        );
        p.circle(
            Point::new(pill.x() + 13.0, pill.center().y),
            4.0,
            action_color(app, rule.action),
        );
        text.draw(
            p,
            &text.fit(
                rule.action.label(),
                type_token(12.0),
                pill.width() - space_token(26.0),
            ),
            pill.x() + space_token(22.0),
            base,
            type_token(12.0),
            tk.ink,
        );
        let display_name = if rule.enabled {
            clean(&rule.name)
        } else {
            format!("{} (disabled)", clean(&rule.name))
        };
        text.draw(
            p,
            &text.fit(&display_name, type_token(14.0), cols.name_w),
            cols.name_x,
            base,
            type_token(14.0),
            tk.ink,
        );
        text.draw(
            p,
            &text.fit(
                rule.direction.label(),
                type_token(13.0),
                cols.dir_w - space_token(6.0),
            ),
            cols.dir_x,
            base,
            type_token(13.0),
            tk.muted,
        );
        text.draw(
            p,
            &text.fit(
                &clean(&rule.target_label()),
                type_token(13.0),
                cols.target_w,
            ),
            cols.target_x,
            base,
            type_token(13.0),
            tk.ink,
        );
        text.draw(
            p,
            &text.fit(
                rule.profile.label(),
                type_token(13.0),
                cols.profile_w - space_token(6.0),
            ),
            cols.profile_x,
            base,
            type_token(13.0),
            tk.muted,
        );
        let remote = rule.remote.as_deref().unwrap_or("Anywhere");
        text.draw(
            p,
            &text.fit(&clean(remote), type_token(13.0), cols.remote_w),
            cols.remote_x,
            base,
            type_token(13.0),
            tk.muted,
        );
    }
    // Summary strip under short rule lists.
    let shown = vis.len().saturating_sub(app.scroll).min(page);
    let used_h = 2.0 + shown as f32 * row_h();
    if l.rows_area.height() - used_h > 40.0 {
        let cache = app.view_cache();
        let (inbound, outbound) = (cache.inbound, cache.outbound);
        drop(cache);
        let other_dir = vis.len() - inbound - outbound;
        let sy = l.table.bottom() - 18.0;
        text.draw(
            p,
            &text.fit(
                &format!(
                    "{} inbound  ·  {} outbound{}  ·  changes ask for root/admin before anything runs",
                    inbound,
                    outbound,
                    if other_dir > 0 {
                        format!("  ·  {other_dir} other")
                    } else {
                        String::new()
                    }
                ),
                type_token(12.5),
                l.table.width() - space_token(32.0),
            ),
            l.table.x() + space_token(16.0),
            sy,
            type_token(12.5),
            tk.muted,
        );
    }
    if vis.len() > page {
        let track = Rect::new(
            l.table.right() - space_token(8.0),
            l.rows_area.y() + 6.0,
            4.0,
            l.rows_area.height() - space_token(12.0),
        );
        let thumb_h = (track.height() * page as f32 / vis.len() as f32)
            .clamp(0.0, track.height().max(0.0))
            .max(28.0f32.min(track.height().max(0.0)));
        let ratio = (app.scroll as f32 / (vis.len() - page).max(1) as f32).clamp(0.0, 1.0);
        let thumb_y = track.y() + (track.height() - thumb_h).max(0.0) * ratio;
        p.rounded_rect(
            Rect::new(track.x(), thumb_y, 4.0, thumb_h),
            2.0,
            tk.faint.with_alpha(140),
        );
    }
}

struct Cols {
    action_x: f32,
    action_w: f32,
    name_x: f32,
    name_w: f32,
    dir_x: f32,
    dir_w: f32,
    target_x: f32,
    target_w: f32,
    profile_x: f32,
    profile_w: f32,
    remote_x: f32,
    remote_w: f32,
}

fn columns(table: Rect) -> Cols {
    // Responsive: the old fixed offsets ran backwards on a
    // narrow table (direction column left of the name column,
    // text drawn over text). Segments scale down together so
    // x order and positive widths always hold; labels fit to
    // their segment instead of overlapping the next column.
    let avail = (table.width() - space_token(32.0)).max(0.0);
    // Desired segment widths at full size (name flexible).
    let fixed = 84.0 + 104.0 + 228.0 + 102.0 + 190.0;
    let (action_w, name_w, dir_w, target_w, profile_w, remote_w) = if avail >= fixed + 80.0 {
        (84.0, avail - fixed, 104.0, 228.0, 102.0, 190.0)
    } else {
        let f = if fixed + 80.0 > 0.0 {
            avail / (fixed + 80.0)
        } else {
            0.0
        };
        (
            84.0 * f,
            80.0 * f,
            104.0 * f,
            228.0 * f,
            102.0 * f,
            190.0 * f,
        )
    };
    let action_x = table.x() + space_token(16.0);
    let name_x = action_x + action_w;
    let dir_x = name_x + name_w;
    let target_x = dir_x + dir_w;
    let profile_x = target_x + target_w;
    let remote_x = profile_x + profile_w;
    Cols {
        action_x,
        action_w,
        name_x,
        name_w: (name_w - space_token(12.0)).max(0.0),
        dir_x,
        dir_w,
        target_x,
        target_w: (target_w - space_token(12.0)).max(0.0),
        profile_x,
        profile_w,
        remote_x,
        remote_w,
    }
}

/// Shared error-state layout (draw + hit test). Detail /
/// warning lines are capped to the rows area and the Refresh
/// button is pinned inside it: the old unbounded wrap pushed
/// the button under the status bar (drawn over it) while it
/// stayed first in click priority, intercepting New/Delete.
struct ErrorLayout {
    /// (line, is_warning) in draw order, truncation marked.
    lines: Vec<(String, bool)>,
    btn: Option<Rect>,
    heading_y: f32,
    lines_y: f32,
    shield_cy: f32,
    shield_r: f32,
    show_note: bool,
}

fn error_layout(app: &App, text: &Text, l: &Layout) -> ErrorLayout {
    let cx = l.table.center().x;
    // Compact on short rows areas (default 720p leaves only
    // ~168px): shield/heading shrink so detail lines and the
    // Refresh button all fit instead of overflowing.
    let compact = l.rows_area.height() < 300.0;
    let (shield_cy, shield_r, heading_y, lines_y) = if compact {
        (
            l.rows_area.y() + 18.0,
            icon_token(14.0),
            l.rows_area.y() + 48.0,
            l.rows_area.y() + 70.0,
        )
    } else {
        let cy = l.rows_area.y() + 58.0;
        (cy, icon_token(30.0), cy + 50.0, cy + 72.0)
    };
    let wrap_w = 640.0f32.min((l.table.width() - space_token(32.0)).max(0.0));
    let mut all: Vec<(String, bool)> = Vec::new();
    for line in text.wrap(&clean(&app.snap.status.detail), type_token(13.0), wrap_w) {
        all.push((line, false));
    }
    for warn in app.snap.warnings.iter().take(3) {
        if warn == &app.snap.status.detail {
            continue;
        }
        for line in text.wrap(&clean(warn), type_token(12.0), wrap_w) {
            all.push((line, true));
        }
    }
    if app.snap.warnings.len() > 3 {
        all.push((
            format!(
                "…[{} more warning(s) not shown]",
                app.snap.warnings.len() - 3
            ),
            true,
        ));
    }
    // Button pinned to the rows-area foot; text gets what is
    // left between the heading and the note above the button.
    let btn_h = control_token(36.0);
    let btn_y = l.rows_area.bottom() - space_token(12.0) - btn_h;
    let btn = if btn_y > lines_y && l.table.width() >= 172.0 {
        Some(Rect::new(cx - 70.0, btn_y, 140.0, btn_h))
    } else {
        None
    };
    let show_note = !compact && btn.is_some();
    let lines_bottom = match btn {
        Some(b) => b.y() - if show_note { 28.0 } else { 8.0 },
        None => l.rows_area.bottom() - 8.0,
    };
    let slots = ((lines_bottom - lines_y) / 19.0).floor().max(0.0) as usize;
    let lines = if all.len() > slots {
        let keep = slots.saturating_sub(1);
        let mut kept: Vec<(String, bool)> = all.into_iter().take(keep).collect();
        if slots > 0 {
            kept.push((
                "…[truncated — resize or refresh for full detail]".into(),
                true,
            ));
        }
        kept
    } else {
        all
    };
    ErrorLayout {
        lines,
        btn,
        heading_y,
        lines_y,
        shield_cy,
        shield_r,
        show_note,
    }
}

fn draw_empty(app: &App, text: &Text, p: &mut Painter, l: &Layout) {
    let tk = app.tk();
    let cx = l.table.center().x;
    let cy = l.rows_area.y() + 58.0;
    let fit_w = (l.table.width() - space_token(32.0)).max(0.0);
    if !app.snap.status.available || app.ui_state == UiState::Error {
        let layout = error_layout(app, text, l);
        shield(
            p,
            cx,
            layout.shield_cy,
            layout.shield_r,
            tk.warn,
            on_fill(tk.warn),
            false,
        );
        text.draw_center(
            p,
            &text.fit(
                "No firewall could be read on this machine",
                type_token(17.0),
                fit_w,
            ),
            cx,
            layout.heading_y,
            type_token(17.0),
            tk.ink,
        );
        let mut y = layout.lines_y;
        for (line, is_warn) in &layout.lines {
            let (size, color, step) = if *is_warn {
                (type_token(12.0), tk.faint, 18.0)
            } else {
                (type_token(13.0), tk.muted, 20.0)
            };
            text.draw_center(p, line, cx, y, size, color);
            y += step;
        }
        if let Some(btn) = layout.btn {
            if layout.show_note {
                text.draw_center(
                    p,
                    &text.fit(
                        "Nothing is invented: rules appear only when a backend actually answers.",
                        type_token(12.0),
                        fit_w,
                    ),
                    cx,
                    btn.y() - 14.0,
                    type_token(12.0),
                    tk.faint,
                );
            }
            button(app, text, p, btn, "Refresh", 1);
        }
    } else if app.snap.rules.is_empty() && !app.snap.warnings.is_empty() {
        let compact_shield = l.rows_area.height() < 300.0;
        shield(
            p,
            cx,
            if compact_shield {
                l.rows_area.y() + 18.0
            } else {
                cy
            },
            if compact_shield {
                icon_token(14.0)
            } else {
                icon_token(30.0)
            },
            tk.warn,
            on_fill(tk.warn),
            false,
        );
        let compact = l.rows_area.height() < 300.0;
        let (heading_y, lines_y) = if compact {
            (l.rows_area.y() + 48.0, l.rows_area.y() + 70.0)
        } else {
            (cy + 62.0, cy + 90.0)
        };
        text.draw_center(
            p,
            &text.fit(
                "No rules could be read (partial snapshot)",
                type_token(17.0),
                fit_w,
            ),
            cx,
            heading_y,
            type_token(17.0),
            tk.ink,
        );
        let wrap_w = 640.0f32.min(fit_w);
        let mut lines: Vec<String> = Vec::new();
        for warn in app.snap.warnings.iter().take(3) {
            lines.extend(text.wrap(&clean(warn), type_token(12.0), wrap_w));
        }
        if app.snap.warnings.len() > 3 {
            lines.push(format!(
                "…[{} more warning(s) not shown]",
                app.snap.warnings.len() - 3
            ));
        }
        let slots = ((l.rows_area.bottom() - 8.0 - lines_y) / 18.0)
            .floor()
            .max(0.0) as usize;
        if lines.len() > slots {
            lines.truncate(slots.saturating_sub(1));
            if slots > 0 {
                lines.push("…[truncated — resize or refresh for full detail]".into());
            }
        }
        let mut y = lines_y;
        for line in &lines {
            text.draw_center(p, line, cx, y, type_token(12.0), tk.muted);
            y += 18.0;
        }
    } else if app.snap.rules.is_empty() {
        shield(p, cx, cy, icon_token(30.0), tk.teal, on_fill(tk.teal), true);
        text.draw_center(
            p,
            &text.fit("The firewall has no rules yet", type_token(17.0), fit_w),
            cx,
            cy + 62.0,
            type_token(17.0),
            tk.ink,
        );
        text.draw_center(
            p,
            &text.fit(
                "Use New rule to allow or block a port or app.",
                type_token(13.0),
                fit_w,
            ),
            cx,
            cy + 90.0,
            type_token(13.0),
            tk.muted,
        );
    } else {
        text.draw_center(
            p,
            &text.fit(
                if app.query.is_empty() {
                    "No rules in this profile"
                } else {
                    "No rules match your search"
                },
                type_token(16.0),
                fit_w,
            ),
            cx,
            cy + 40.0,
            type_token(16.0),
            tk.ink,
        );
        text.draw_center(
            p,
            &text.fit(
                "Try a port number, an action like \"block\", or clear the search.",
                type_token(13.0),
                fit_w,
            ),
            cx,
            cy + 68.0,
            type_token(13.0),
            tk.muted,
        );
    }
}

/// Error-state Refresh button geometry (shared draw + click).
fn error_refresh_btn(app: &App, text: &Text, l: &Layout) -> Option<Rect> {
    if app.visible().is_empty() && (!app.snap.status.available || app.ui_state == UiState::Error) {
        error_layout(app, text, l).btn
    } else {
        None
    }
}

fn draw_status_bar(app: &App, text: &Text, p: &mut Painter, l: &Layout) {
    let tk = app.tk();
    let f = l.status_bar;
    panel(app, p, f, radius_token(20.0));
    let detail = match app.selected_rule() {
        Some(r) => {
            let raw = if r.raw.is_empty() {
                r.target_label()
            } else {
                r.raw.clone()
            };
            format!(
                "{} · {} {} · {}",
                clean(&r.name),
                r.action.label(),
                r.direction.label().to_ascii_lowercase(),
                clean(&raw)
            )
        }
        None => "Select a rule to see its exact backend line.".to_string(),
    };
    text.draw(
        p,
        &text.fit(
            &detail,
            type_token(13.0),
            l.new_btn.x() - f.x() - space_token(32.0),
        ),
        f.x() + space_token(18.0),
        f.y() + 28.0,
        type_token(13.0),
        tk.muted,
    );
    let hint = if app.status.is_empty() {
        "Type to search · Up/Down select · Ctrl+N new rule · Delete removes (asks first) · F5 refresh"
            .to_string()
    } else {
        clean(&app.status)
    };
    text.draw(
        p,
        &text.fit(
            &hint,
            type_token(12.5),
            l.new_btn.x() - f.x() - space_token(32.0),
        ),
        f.x() + space_token(18.0),
        f.bottom() - 18.0,
        type_token(12.5),
        if app.status.is_empty() {
            tk.faint
        } else {
            tk.ink
        },
    );
    let can_mutate = app.mutation_block().is_none();
    button(
        app,
        text,
        p,
        l.new_btn,
        &format!("+  {}", bundle::t(app.locale, "new_rule")),
        if can_mutate { 1 } else { 3 },
    );
    button(
        app,
        text,
        p,
        l.delete_btn,
        bundle::t(app.locale, "delete_rule"),
        if can_mutate && app.selected.is_some() {
            2
        } else {
            3
        },
    );
}

// ---------- dialogs (always opaque, even in Glass) ----------
struct FormLayout {
    fields: [Rect; 3],
    mode_btns: [Rect; 2],   // Port / App
    action_btns: [Rect; 2], // Allow / Block
    dir_btns: [Rect; 2],    // Inbound / Outbound
    proto_btns: [Rect; 2],  // TCP / UDP
    profile_btns: [Rect; 3],
    cancel_btn: Rect,
    create_btn: Rect,
}

fn form_layout(d: Rect) -> FormLayout {
    let x = d.x() + space_token(28.0);
    let w = d.width() - space_token(56.0);
    let field = |y: f32| Rect::new(x, y, w, control_token(40.0));
    let pair = |y: f32| {
        let bw = (w - space_token(10.0)) / 2.0;
        [
            Rect::new(x, y, bw, control_token(36.0)),
            Rect::new(x + bw + space_token(10.0), y, bw, control_token(36.0)),
        ]
    };
    let seg_w = w / 3.0;
    FormLayout {
        fields: [
            field(d.y() + 88.0),
            field(d.y() + 196.0),
            field(d.y() + 392.0),
        ],
        mode_btns: pair(d.y() + 140.0),
        action_btns: pair(d.y() + 248.0),
        dir_btns: pair(d.y() + 292.0),
        proto_btns: pair(d.y() + 336.0),
        profile_btns: [
            Rect::new(x, d.y() + 444.0, seg_w, control_token(32.0)),
            Rect::new(x + seg_w, d.y() + 444.0, seg_w, control_token(32.0)),
            Rect::new(x + seg_w * 2.0, d.y() + 444.0, seg_w, control_token(32.0)),
        ],
        cancel_btn: Rect::new(
            d.right() - space_token(28.0) - 110.0 - space_token(10.0) - 116.0,
            d.bottom() - space_token(20.0) - 38.0,
            110.0,
            control_token(38.0),
        ),
        create_btn: Rect::new(
            d.right() - space_token(28.0) - 116.0,
            d.bottom() - space_token(20.0) - 38.0,
            116.0,
            control_token(38.0),
        ),
    }
}

fn confirm_layout(d: Rect) -> (Rect, Rect) {
    (
        Rect::new(
            d.right() - space_token(28.0) - 110.0 - space_token(10.0) - 116.0,
            d.bottom() - space_token(20.0) - 38.0,
            110.0,
            control_token(38.0),
        ),
        Rect::new(
            d.right() - space_token(28.0) - 116.0,
            d.bottom() - space_token(20.0) - 38.0,
            116.0,
            control_token(38.0),
        ),
    )
}

fn seg_button(app: &App, text: &Text, p: &mut Painter, r: Rect, label: &str, active: bool) {
    let tk = app.tk();
    // Dialog surfaces are opaque; segment base is the shared
    // card surface over the shared content dialog surface.
    let base = tk.panel;
    p.rounded_rect(r, radius_token(9.0), if active { tk.accent } else { base });
    if !active {
        p.border(
            r,
            radius_token(9.0),
            stroke::HAIRLINE,
            tk.border.with_alpha(255),
        );
    }
    text.draw_center(
        p,
        &text.fit(label, type_token(13.0), r.width() - space_token(12.0)),
        r.center().x,
        r.center().y + 5.0,
        type_token(13.0),
        if active { tk.on_accent } else { tk.ink },
    );
}

fn privilege_note(app: &App, plan: &PlannedCommand) -> Option<&'static str> {
    if plan.requires_privilege() && !app.snap.status.privileged {
        Some(match app.snap.status.backend {
            Backend::WindowsDefender => {
                "Needs administrator rights: Windows will prompt for elevation."
            }
            Backend::MacPf => "Needs admin rights: macOS will ask for your password.",
            _ => "Needs root/admin: the OS will ask for your password (pkexec).",
        })
    } else {
        None
    }
}

/// Actual wrapped-content fit for a confirmation at this
/// window size / text density. `open_confirm`'s char estimate
/// cannot know either: a shrunk window or large text density
/// used to push warnings under the buttons while Confirm
/// stayed live — a blind confirmation.
fn confirm_content_fits(
    app: &App,
    text: &Text,
    w: f32,
    h: f32,
    plan: &PlannedCommand,
    preview_only: bool,
) -> bool {
    if !dialog_nominal_fits(w, h, false) {
        return false;
    }
    let d = dialog_rect(w, h, false);
    let inner = d.width() - space_token(56.0);
    let mut y = d.y() + 88.0;
    y += text
        .wrap(&clean(plan.summary()), type_token(14.0), inner)
        .len() as f32
        * 21.0;
    y += 6.0 + space_token(10.0);
    let cmd_lines = text
        .wrap(
            &clean(&plan.display()),
            type_token(13.0),
            d.width() - space_token(80.0),
        )
        .len();
    y += cmd_lines as f32 * 20.0 + 20.0 + space_token(26.0);
    for warn in plan.warnings() {
        y += text.wrap(&clean(warn), type_token(13.0), inner).len() as f32 * 19.0;
    }
    if preview_only || app.demo {
        y += 20.0;
    }
    if let Some(block) = &app.audit_block {
        y += text.wrap(block, type_token(12.0), inner).len() as f32 * 18.0;
    }
    if let Some(note) = privilege_note(app, plan) {
        y += text.wrap(note, type_token(12.0), inner).len() as f32 * 18.0;
    }
    y += 20.0; // dwell/expiry line
    let (cancel, _) = confirm_layout(d);
    y <= cancel.y() - 6.0
}

fn draw_dialog_refusal(
    app: &App,
    text: &Text,
    p: &mut Painter,
    d: Rect,
    title: &str,
    message: &str,
    second_label: &str,
) {
    let tk = app.tk();
    text.draw(
        p,
        &text.fit(title, type_token(19.0), d.width() - space_token(56.0)),
        d.x() + space_token(28.0),
        d.y() + 50.0,
        type_token(19.0),
        tk.ink,
    );
    let (cancel, second) = confirm_layout(d);
    let mut y = d.y() + 88.0;
    for line in text.wrap(message, type_token(13.0), d.width() - space_token(56.0)) {
        if y > cancel.y() - 12.0 {
            break;
        }
        text.draw(
            p,
            &line,
            d.x() + space_token(28.0),
            y,
            type_token(13.0),
            tk.warn,
        );
        y += 20.0;
    }
    button(app, text, p, cancel, "Cancel", 0);
    button(app, text, p, second, second_label, 3);
}

fn draw_dialog(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32, dialog: &Dialog) {
    let tk = app.tk();
    // Dim backdrop, then a fully opaque card: table text must never
    // bleed through a confirmation that changes the firewall.
    p.fill_rect(
        Rect::new(0.0, 0.0, w, h),
        Color::BLACK.with_alpha(scrim_alpha::MEDIUM),
    );
    let tall = matches!(dialog, Dialog::NewRule(_));
    let d = dialog_rect(w, h, tall);
    p.shadow(
        d,
        radius_token(16.0),
        elevation::DIALOG.offset(),
        elevation::DIALOG.blur,
        Color::BLACK.with_alpha(shadow_alpha::DIALOG),
    );
    // Opaque shared content surface (Glass content is
    // translucent in the palette; dialogs never are).
    p.rounded_rect(d, radius_token(16.0), tk.panel2.with_alpha(255));
    p.rounded_rect(
        Rect::new(
            d.x() + space_token(20.0),
            d.y(),
            d.width() - space_token(40.0),
            5.0,
        ),
        2.5,
        tk.accent,
    );
    p.border(
        d,
        radius_token(16.0),
        stroke::HAIRLINE,
        tk.border.with_alpha(255),
    );
    if !dialog_nominal_fits(w, h, tall) {
        // Clipped modal: fields/command would be partly
        // invisible while buttons stayed clickable. Only
        // Cancel is offered until the window is big enough.
        let (title, second) = match dialog {
            Dialog::Confirm { title, .. } => (title.as_str(), "Confirm"),
            Dialog::NewRule(_) => ("New firewall rule", "Review…"),
        };
        draw_dialog_refusal(
            app,
            text,
            p,
            d,
            title,
            "Window too small to show this dialog in full. Resize the window or cancel — nothing was changed.",
            second,
        );
        return;
    }

    match dialog {
        Dialog::Confirm {
            title,
            plan,
            preview_only,
            created,
            ..
        } => {
            if !confirm_content_fits(app, text, w, h, plan, *preview_only) {
                draw_dialog_refusal(
                    app,
                    text,
                    p,
                    d,
                    title,
                    "This command and its warnings do not fit the dialog at the current text size, so Confirm is disabled. Cancel — nothing was changed.",
                    if *preview_only || app.demo {
                        "Preview"
                    } else {
                        "Confirm"
                    },
                );
                return;
            }
            let shield_fill = if plan.destructive() {
                tk.danger
            } else {
                tk.accent
            };
            shield(
                p,
                d.x() + 44.0,
                d.y() + 44.0,
                icon_token(16.0),
                shield_fill,
                on_fill(shield_fill),
                !plan.destructive(),
            );
            text.draw(
                p,
                &text.fit(title, type_token(19.0), d.width() - space_token(100.0)),
                d.x() + space_token(72.0),
                d.y() + 50.0,
                type_token(19.0),
                tk.ink,
            );
            let mut y = d.y() + 88.0;
            for line in text.wrap(
                &clean(plan.summary()),
                type_token(14.0),
                d.width() - space_token(56.0),
            ) {
                text.draw(
                    p,
                    &line,
                    d.x() + space_token(28.0),
                    y,
                    type_token(14.0),
                    tk.ink,
                );
                y += 21.0;
            }
            y += 6.0;
            text.draw(
                p,
                "Exact command that will run:",
                d.x() + space_token(28.0),
                y,
                type_token(12.0),
                tk.muted,
            );
            y += space_token(10.0);
            let cmd_lines = text.wrap(
                &clean(&plan.display()),
                type_token(13.0),
                d.width() - space_token(80.0),
            );
            let box_h = cmd_lines.len() as f32 * 20.0 + 20.0;
            let code = Rect::new(
                d.x() + space_token(28.0),
                y,
                d.width() - space_token(56.0),
                box_h,
            );
            p.rounded_rect(code, radius_token(10.0), tk.bg_bottom.with_alpha(255));
            p.border(
                code,
                radius_token(10.0),
                stroke::HAIRLINE,
                tk.border.with_alpha(255),
            );
            for (i, line) in cmd_lines.iter().enumerate() {
                text.draw(
                    p,
                    line,
                    code.x() + space_token(14.0),
                    code.y() + 26.0 + i as f32 * 20.0,
                    type_token(13.0),
                    tk.ink,
                );
            }
            y += box_h + space_token(26.0);
            for warn in plan.warnings() {
                for line in text.wrap(
                    &clean(warn),
                    type_token(13.0),
                    d.width() - space_token(56.0),
                ) {
                    text.draw(
                        p,
                        &line,
                        d.x() + space_token(28.0),
                        y,
                        type_token(13.0),
                        tk.warn,
                    );
                    y += 19.0;
                }
            }
            if *preview_only || app.demo {
                text.draw(
                    p,
                    &text.fit(
                        "Preview only — this dialog cannot run anything.",
                        type_token(12.0),
                        d.width() - space_token(56.0),
                    ),
                    d.x() + space_token(28.0),
                    y + 2.0,
                    type_token(12.0),
                    tk.warn,
                );
                y += 20.0;
            }
            if let Some(block) = &app.audit_block {
                for line in text.wrap(block, type_token(12.0), d.width() - space_token(56.0)) {
                    text.draw(
                        p,
                        &line,
                        d.x() + space_token(28.0),
                        y + 2.0,
                        type_token(12.0),
                        tk.warn,
                    );
                    y += 18.0;
                }
            }
            if let Some(note) = privilege_note(app, plan) {
                for line in text.wrap(note, type_token(12.0), d.width() - space_token(56.0)) {
                    text.draw(
                        p,
                        &line,
                        d.x() + space_token(28.0),
                        y + 2.0,
                        type_token(12.0),
                        tk.muted,
                    );
                    y += 18.0;
                }
            }
            // Dwell + expiry are visible, not a surprise: the
            // dialog arms after a beat and self-cancels at TTL.
            let elapsed = created.elapsed();
            let remaining = CONFIRM_TTL.saturating_sub(elapsed).as_secs();
            let expiry = if confirm_ready_elapsed(elapsed) {
                format!("Confirmation expires in {remaining}s.")
            } else {
                format!(
                    "Read the exact command — Confirm arms in a moment · expires in {remaining}s."
                )
            };
            text.draw(
                p,
                &text.fit(&expiry, type_token(12.0), d.width() - space_token(56.0)),
                d.x() + space_token(28.0),
                y + 2.0,
                type_token(12.0),
                tk.faint,
            );
            let (cancel, confirm) = confirm_layout(d);
            button(app, text, p, cancel, "Cancel", 0);
            button(
                app,
                text,
                p,
                confirm,
                if *preview_only || app.demo {
                    "Preview"
                } else {
                    "Confirm"
                },
                if *preview_only
                    || app.demo
                    || app.audit_block.is_some()
                    || !confirm_ready_elapsed(created.elapsed())
                {
                    3
                } else if plan.destructive() {
                    2
                } else {
                    1
                },
            );
        }
        Dialog::NewRule(form) => {
            let fl = form_layout(d);
            text.draw(
                p,
                &text.fit(
                    "New firewall rule",
                    type_token(19.0),
                    d.width() - space_token(56.0),
                ),
                d.x() + space_token(28.0),
                d.y() + 42.0,
                type_token(19.0),
                tk.ink,
            );
            text.draw(
                p,
                &text.fit(
                    &format!(
                        "Backend: {} · you will confirm the exact command next",
                        app.snap.status.backend.label()
                    ),
                    type_token(12.0),
                    d.width() - space_token(56.0),
                ),
                d.x() + space_token(28.0),
                d.y() + 66.0,
                type_token(12.0),
                tk.muted,
            );
            let labels = [
                "Name",
                if form.app_mode {
                    "Application path"
                } else {
                    "Port (or range, e.g. 8000-8010)"
                },
                "Only from / to (optional IP or CIDR)",
            ];
            let values = [&form.name, &form.target, &form.remote];
            let hints = [
                "e.g. Web dev server",
                if form.app_mode {
                    "e.g. /usr/bin/myapp"
                } else {
                    "e.g. 8080"
                },
                "e.g. 192.168.1.0/24 — blank means anywhere",
            ];
            for i in 0..3 {
                let f = fl.fields[i];
                text.draw(
                    p,
                    &text.fit(labels[i], type_token(12.0), f.width()),
                    f.x(),
                    f.y() - 8.0,
                    type_token(12.0),
                    tk.muted,
                );
                let fill = tk.panel;
                p.rounded_rect(f, radius_token(10.0), fill);
                p.border(
                    f,
                    radius_token(10.0),
                    if form.focus == i {
                        stroke::FOCUS
                    } else {
                        stroke::HAIRLINE
                    },
                    if form.focus == i {
                        tk.accent
                    } else {
                        tk.border.with_alpha(255)
                    },
                );
                if values[i].is_empty() {
                    text.draw(
                        p,
                        &text.fit(hints[i], type_token(13.0), f.width() - space_token(28.0)),
                        f.x() + space_token(14.0),
                        f.center().y + 5.0,
                        type_token(13.0),
                        tk.faint,
                    );
                } else {
                    text.draw(
                        p,
                        &text.fit_tail(values[i], type_token(14.0), f.width() - space_token(28.0)),
                        f.x() + space_token(14.0),
                        f.center().y + 5.0,
                        type_token(14.0),
                        tk.ink,
                    );
                }
            }
            seg_button(app, text, p, fl.mode_btns[0], "Port rule", !form.app_mode);
            seg_button(app, text, p, fl.mode_btns[1], "App rule", form.app_mode);
            seg_button(
                app,
                text,
                p,
                fl.action_btns[0],
                "Allow",
                form.action == Action::Allow,
            );
            seg_button(
                app,
                text,
                p,
                fl.action_btns[1],
                "Block",
                form.action == Action::Block,
            );
            seg_button(
                app,
                text,
                p,
                fl.dir_btns[0],
                "Inbound",
                form.direction == Direction::Inbound,
            );
            seg_button(
                app,
                text,
                p,
                fl.dir_btns[1],
                "Outbound",
                form.direction == Direction::Outbound,
            );
            seg_button(
                app,
                text,
                p,
                fl.proto_btns[0],
                "TCP",
                form.protocol == Protocol::Tcp,
            );
            seg_button(
                app,
                text,
                p,
                fl.proto_btns[1],
                "UDP",
                form.protocol == Protocol::Udp,
            );
            for (i, (label, prof)) in [
                ("All profiles", Profile::All),
                ("Home", Profile::Home),
                ("Public", Profile::Public),
            ]
            .iter()
            .enumerate()
            {
                seg_button(
                    app,
                    text,
                    p,
                    fl.profile_btns[i],
                    label,
                    form.profile == *prof,
                );
            }
            if !form.error.is_empty() {
                // One line only: the gap between the profile
                // segments and the buttons fits exactly one
                // baseline; a second line drew under the buttons.
                let lines = text.wrap(
                    &clean(&form.error),
                    type_token(12.0),
                    d.width() - space_token(56.0),
                );
                let mut line = lines.first().cloned().unwrap_or_default();
                if lines.len() > 1 {
                    line = text.fit(
                        &format!("{line} …[truncated]"),
                        type_token(12.0),
                        d.width() - space_token(56.0),
                    );
                }
                text.draw(
                    p,
                    &line,
                    d.x() + space_token(28.0),
                    d.bottom() - 68.0,
                    type_token(12.0),
                    tk.danger,
                );
            }
            button(app, text, p, fl.cancel_btn, "Cancel", 0);
            button(app, text, p, fl.create_btn, "Review…", 1);
        }
    }
}

// ---------- input ----------
/// A pressable target, identified at press time and required
/// to match at release time. Activation used to happen on
/// MouseDown: press-drag-release could not cancel, a press
/// that opened a dialog could be followed by its release /
/// double-click twin landing on Confirm, and focus clicks
/// acted immediately. Now press and release must agree on
/// the exact target (for Confirm, the exact dialog instance;
/// for a row, the exact rule id).
#[derive(Clone, PartialEq, Debug)]
enum Hit {
    None,
    DialogCancel,
    DialogConfirm(Instant),
    FormField(usize),
    FormMode(bool),   // app_mode
    FormAction(bool), // allow
    FormDir(bool),    // inbound
    FormProto(bool),  // tcp
    FormProfile(usize),
    FormCancel,
    FormCreate,
    Accent,
    ErrorRefresh,
    Theme(usize),
    Refresh,
    Profile(usize),
    Toggle,
    NewRule,
    DeleteRule,
    Row(String),
}

fn hit_target(app: &App, text: &Text, x: f32, y: f32, w: f32, h: f32) -> Hit {
    if !x.is_finite() || !y.is_finite() {
        return Hit::None;
    }
    let pt = Point::new(x, y);
    // Dialogs capture all clicks (modal).
    if let Some(dialog) = &app.dialog {
        let tall = matches!(dialog, Dialog::NewRule(_));
        let d = dialog_rect(w, h, tall);
        if !dialog_nominal_fits(w, h, tall) {
            // Clipped modal: only Cancel is live.
            let (cancel, _) = confirm_layout(d);
            return if cancel.contains(pt) && rect_fully_in(cancel, w, h) {
                Hit::DialogCancel
            } else {
                Hit::None
            };
        }
        return match dialog {
            Dialog::Confirm {
                plan,
                preview_only,
                created,
                ..
            } => {
                let (cancel, confirm) = confirm_layout(d);
                if cancel.contains(pt) {
                    Hit::DialogCancel
                } else if confirm.contains(pt)
                    && !*preview_only
                    && !app.demo
                    && app.audit_block.is_none()
                    && confirm_ready_elapsed(created.elapsed())
                    && confirm_content_fits(app, text, w, h, plan, *preview_only)
                {
                    // Disabled-looking Confirm (preview / audit
                    // block / dwell / overflow) is really
                    // disabled: clicking it used to close the
                    // dialog via confirm_dialog's refusal path.
                    Hit::DialogConfirm(*created)
                } else {
                    Hit::None
                }
            }
            Dialog::NewRule(_) => {
                let fl = form_layout(d);
                for i in 0..3 {
                    if fl.fields[i].contains(pt) {
                        return Hit::FormField(i);
                    }
                }
                if fl.mode_btns[0].contains(pt) {
                    Hit::FormMode(false)
                } else if fl.mode_btns[1].contains(pt) {
                    Hit::FormMode(true)
                } else if fl.action_btns[0].contains(pt) {
                    Hit::FormAction(true)
                } else if fl.action_btns[1].contains(pt) {
                    Hit::FormAction(false)
                } else if fl.dir_btns[0].contains(pt) {
                    Hit::FormDir(true)
                } else if fl.dir_btns[1].contains(pt) {
                    Hit::FormDir(false)
                } else if fl.proto_btns[0].contains(pt) {
                    Hit::FormProto(true)
                } else if fl.proto_btns[1].contains(pt) {
                    Hit::FormProto(false)
                } else if fl.profile_btns[0].contains(pt) {
                    Hit::FormProfile(0)
                } else if fl.profile_btns[1].contains(pt) {
                    Hit::FormProfile(1)
                } else if fl.profile_btns[2].contains(pt) {
                    Hit::FormProfile(2)
                } else if fl.cancel_btn.contains(pt) {
                    Hit::FormCancel
                } else if fl.create_btn.contains(pt) {
                    Hit::FormCreate
                } else {
                    Hit::None
                }
            }
        };
    }

    let l = layout_content(w, h);
    // Loading draws only sidebar + command bar + status bar:
    // hero/card/table controls under the loading panel must
    // not stay clickable while invisible.
    let loading = app.ui_state == UiState::Loading;
    let live = |r: Rect, under_status: bool| {
        r.contains(pt)
            && rect_fully_in(r, w, h)
            && !(under_status && rects_overlap(r, l.status_bar))
    };
    if live(l.accent_btn, false) {
        return Hit::Accent;
    }
    if !loading {
        if let Some(btn) = error_refresh_btn(app, text, &l) {
            if live(btn, true) {
                return Hit::ErrorRefresh;
            }
        }
    }
    for i in 0..3 {
        if live(l.theme_btns[i], false) {
            return Hit::Theme(i);
        }
    }
    if live(l.refresh_btn, false) {
        return Hit::Refresh;
    }
    for i in 0..3 {
        if live(l.sidebar_btns[i], false) || (!loading && live(l.profile_btns[i], true)) {
            return Hit::Profile(i);
        }
    }
    if loading {
        return Hit::None;
    }
    if live(l.toggle_btn, true) {
        return Hit::Toggle;
    }
    // Delete is drawn after New, so where they overlap on a
    // narrow window the topmost (Delete) wins the hit.
    if live(l.delete_btn, false) {
        return Hit::DeleteRule;
    }
    if live(l.new_btn, false) {
        return Hit::NewRule;
    }
    if l.rows_area.contains(pt) {
        let page = visible_count(&l);
        for i in 0..page {
            let row = row_rect(&l, i);
            if row.contains(pt)
                && row.bottom() <= l.rows_area.bottom()
                && !rects_overlap(row, l.status_bar)
            {
                let vis = app.visible();
                if let Some(rule) = vis.get(app.scroll + i) {
                    return Hit::Row(rule.id.clone());
                }
                return Hit::None;
            }
        }
    }
    Hit::None
}

fn activate_hit(app: &mut App, hit: Hit) {
    match hit {
        Hit::None => {}
        Hit::DialogCancel => {
            app.dialog = None;
            app.status = "Cancelled — nothing was changed".into();
        }
        Hit::DialogConfirm(created) => {
            // The exact dialog instance pressed is the one
            // confirmed; a replacement dialog never inherits
            // a press aimed at its predecessor.
            if matches!(&app.dialog, Some(Dialog::Confirm { created: c, .. }) if *c == created) {
                app.confirm_dialog();
            }
        }
        Hit::FormField(i) => {
            if let Some(Dialog::NewRule(form)) = &mut app.dialog {
                form.focus = i;
            }
        }
        Hit::FormMode(app_mode) => {
            if let Some(Dialog::NewRule(form)) = &mut app.dialog {
                form.app_mode = app_mode;
                form.error.clear();
            }
        }
        Hit::FormAction(allow) => {
            if let Some(Dialog::NewRule(form)) = &mut app.dialog {
                form.action = if allow { Action::Allow } else { Action::Block };
                form.error.clear();
            }
        }
        Hit::FormDir(inbound) => {
            if let Some(Dialog::NewRule(form)) = &mut app.dialog {
                form.direction = if inbound {
                    Direction::Inbound
                } else {
                    Direction::Outbound
                };
                form.error.clear();
            }
        }
        Hit::FormProto(tcp) => {
            if let Some(Dialog::NewRule(form)) = &mut app.dialog {
                form.protocol = if tcp { Protocol::Tcp } else { Protocol::Udp };
                form.error.clear();
            }
        }
        Hit::FormProfile(i) => {
            if let Some(Dialog::NewRule(form)) = &mut app.dialog {
                form.profile = [Profile::All, Profile::Home, Profile::Public][i];
                form.error.clear();
            }
        }
        Hit::FormCancel => {
            app.dialog = None;
            app.status = "New-rule form cancelled — nothing was changed".into();
        }
        Hit::FormCreate => app.submit_form(),
        Hit::Accent => {
            app.accent = app.accent.next();
            app.status = format!("accent: {}", app.accent.name());
        }
        Hit::ErrorRefresh => {
            if app.manual_refresh() {
                app.ui_state = UiState::Ready;
            }
        }
        Hit::Theme(i) => {
            let kind = [ThemeKind::Light, ThemeKind::Dark, ThemeKind::Glass][i];
            if app.theme.kind != kind {
                app.theme = suite::theme_for(kind);
                app.save_prefs();
            }
        }
        Hit::Refresh => {
            app.manual_refresh();
        }
        Hit::Profile(i) => {
            let prof = [Profile::All, Profile::Home, Profile::Public][i];
            if app.profile_filter != prof {
                app.profile_filter = prof;
                app.invalidate_cache();
                app.scroll = 0;
                app.revalidate_selection();
                app.save_prefs();
            }
        }
        Hit::Toggle => app.request_toggle(),
        Hit::NewRule => click_new_rule(app),
        Hit::DeleteRule => app.request_delete(),
        Hit::Row(id) => {
            if app.visible().iter().any(|r| r.id == id) {
                app.selected = Some(id);
            }
        }
    }
}

/// Immediate activation (tests / non-pointer callers). The
/// live event loop goes through press/release matching.
fn click(app: &mut App, text: &Text, x: f32, y: f32, w: f32, h: f32) {
    let hit = hit_target(app, text, x, y, w, h);
    activate_hit(app, hit);
}

fn theme_from(choice: ThemeChoice) -> Theme {
    match choice {
        ThemeChoice::Light => suite::theme_for(ThemeKind::Light),
        ThemeChoice::Dark => suite::theme_for(ThemeKind::Dark),
        ThemeChoice::Glass => suite::theme_for(ThemeKind::Glass),
    }
}

/// Bidi/format characters that can disguise untrusted text in a
/// terminal (same set the lib refuses in rule identities; it is
/// crate-private there, so the binary keeps its own copy).
fn is_format_char(c: char) -> bool {
    (c as u32 & 0xffff) >= 0xfffe
        // Non-ASCII space separators render as ordinary spaces
        // but are not shell separators: in an exact command
        // they disguise argument boundaries.
        || matches!(c, '\u{00a0}' | '\u{00ad}' | '\u{034f}' | '\u{061c}'
            | '\u{115f}'..='\u{1160}' | '\u{1680}' | '\u{2000}'..='\u{200a}'
            | '\u{202f}' | '\u{205f}' | '\u{3000}'
            | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}'
            | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
            | '\u{fff9}'..='\u{fffc}' | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e007f}'
            | '\u{e0100}'..='\u{e01ef}' | '\u{13430}'..='\u{1343f}'
            | '\u{fdd0}'..='\u{fdef}' | '\u{fff0}'..='\u{fff8}')
}

/// Strip control (incl. ESC/newlines) and bidi/format characters
/// from untrusted backend text before terminal output, and cap
/// the result so one hostile field cannot flood the output.
/// Examination is bounded too: a megabyte of control chars
/// must not be rescanned on every frame just to keep 1024.
fn clean(s: &str) -> String {
    clean_capped(s, 1024)
}

fn clean_capped(s: &str, max_chars: usize) -> String {
    // Redact before cap (bundle parity): display text is
    // untrusted backend/rule text and may carry a credential;
    // capping first leaked its prefix. Confirmation exactness
    // (`clean(f) == f`) then refuses secret-shaped plans
    // instead of showing a redacted command and running the
    // exact one.
    // Preserve the bounded-scan marker: redaction strips
    // control/format chars, so a hostile flood would otherwise
    // collapse to "" with no sign anything was withheld.
    let mut truncated = s.chars().take(16385).count() > 16384;
    let redacted = crabby_firewall::bundle::redact_before_cap(s, max_chars);
    let s = redacted.as_str();
    let mut out = String::new();
    let mut kept = 0usize;
    let mut examined = 0usize;
    for c in s.chars() {
        examined += 1;
        if examined > 16384 {
            truncated = true;
            break;
        }
        if c.is_control() || is_format_char(c) {
            continue;
        }
        if kept >= max_chars {
            truncated = true;
            break;
        }
        out.push(c);
        kept += 1;
    }
    if truncated {
        out.push_str("…[truncated]");
    }
    out
}

/// Truncate to `max` chars with a visible marker (the
/// `--once` table used format precision, which cut names and
/// targets silently).
fn truncate_marked(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.into();
    }
    let mut out: String = s.chars().take(max.saturating_sub(1)).collect();
    out.push('…');
    out
}

/// A path for diagnostics: cleaned, then debug-quoted so spaces,
/// quotes and escapes in it cannot forge extra output lines.
fn escape_path(s: &str) -> String {
    format!("{:?}", clean(s))
}

const MAX_ONCE_WARNINGS: usize = 20;
const MAX_ONCE_RULES: usize = 200;

fn print_once(snap: &Snapshot, json: bool) {
    if json {
        // Cap and clean a copy: the JSON must not carry an
        // unbounded rules/warnings list or raw bidi/control
        // text, and truncation is marked, never silent.
        let mut out = snap.clone();
        // Caps sit below snapshot_to_json's own sanitize limits
        // (512, remote 128) so our truncation marker survives it.
        out.status.detail = clean_capped(&out.status.detail, 480);
        let total_warnings = out.warnings.len();
        let total_rules = out.rules.len();
        out.warnings = out.warnings.iter().map(|w| clean_capped(w, 480)).collect();
        if total_rules > MAX_ONCE_RULES {
            out.rules.truncate(MAX_ONCE_RULES);
            out.warnings.push(format!(
                "truncated: showing {MAX_ONCE_RULES} of {total_rules} rules"
            ));
        }
        if out.warnings.len() > MAX_ONCE_WARNINGS {
            // Reserve slots for BOTH truncation markers so the
            // rules-truncation notice is never evicted.
            let rules_marker = (total_rules > MAX_ONCE_RULES)
                .then(|| format!("truncated: showing {MAX_ONCE_RULES} of {total_rules} rules"));
            let shown = MAX_ONCE_WARNINGS - 1 - usize::from(rules_marker.is_some());
            out.warnings.truncate(shown);
            out.warnings.push(format!(
                "truncated: showing {shown} of {total_warnings} warnings"
            ));
            if let Some(m) = rules_marker {
                out.warnings.push(m);
            }
        }
        for r in &mut out.rules {
            r.id = clean_capped(&r.id, 480);
            r.name = clean_capped(&r.name, 480);
            if let Some(app) = &mut r.app {
                *app = clean_capped(app, 480);
            }
            if let Some(remote) = &mut r.remote {
                *remote = clean_capped(remote, 96);
            }
            r.raw = clean_capped(&r.raw, 480);
        }
        println!("{}", snapshot_to_json(&out));
        return;
    }
    println!("Crabby Firewall — {}", clean(&snap.status.headline()));
    println!("{}", clean(&snap.status.detail));
    println!(
        "backend={} available={} enabled={:?} profile={} default-in={:?} default-out={:?} privileged={}",
        clean(snap.status.backend.label()),
        snap.status.available,
        snap.status.enabled,
        snap.status.profile.label(),
        snap.status.default_inbound,
        snap.status.default_outbound,
        snap.status.privileged
    );
    for warn in snap.warnings.iter().take(MAX_ONCE_WARNINGS) {
        println!("warning: {}", clean(warn));
    }
    if snap.warnings.len() > MAX_ONCE_WARNINGS {
        println!(
            "warning: …[truncated: showing {MAX_ONCE_WARNINGS} of {} warnings]",
            snap.warnings.len()
        );
    }
    println!(
        "{:<7} {:<24} {:<9} {:<28} {:<12} {}",
        "ACTION", "NAME", "DIR", "TARGET", "PROFILE", "REMOTE"
    );
    for r in snap.rules.iter().take(MAX_ONCE_RULES) {
        println!(
            "{:<7} {:<24} {:<9} {:<28} {:<12} {}",
            r.action.label(),
            truncate_marked(&clean(&r.name), 24),
            r.direction.label(),
            truncate_marked(&clean(&r.target_label()), 28),
            r.profile.label(),
            clean_capped(r.remote.as_deref().unwrap_or("Anywhere"), 256)
        );
    }
    if snap.rules.len() > MAX_ONCE_RULES {
        println!(
            "…[truncated: showing {MAX_ONCE_RULES} of {} rules]",
            snap.rules.len()
        );
    }
    println!("{} rules", snap.rules.len());
}

/// Redraw requests pending the next pacer-due present.
///
/// Lives outside the event loop: `damage`/`pacer` persist
/// across iterations, so these flags must too. Reinitialising
/// them per iteration lost a full redraw when a click/key
/// coalesced with pending hover damage inside one frame
/// interval — the pacer then presented only the clipped hover
/// region and the click's effect (e.g. an opened confirmation
/// dialog) stayed invisible until the 1s tick (Glint review
/// on #1396). Cleared only after a present.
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
    /// State changed: next present must be a full frame, even
    /// if hover damage is already pending and the pacer is
    /// not due yet this iteration.
    fn request_full(&mut self) {
        self.dirty = true;
        self.full = true;
    }
    fn clear_after_present(&mut self) {
        self.dirty = false;
        self.full = false;
    }
}

/// Env values are capped like argv values (8192 bytes): a
/// megabyte CRABBY_FW_RENDER path or theme string is a usage
/// error, not something to allocate/compare/echo.
const MAX_ENV_VALUE_BYTES: usize = 8192;
fn env_value_ok(v: &str) -> bool {
    v.len() <= MAX_ENV_VALUE_BYTES
}

/// A render with a dialog/state preview is a synthetic
/// screenshot: it runs on demo data so real rules, backend
/// detail and audit status never leak into a preview frame
/// (the loading preview used to show the real snapshot).
fn preview_effective_demo(demo: bool, render: bool, dialog: bool, state: bool) -> bool {
    demo || (render && (dialog || state))
}

/// No Ctrl/Alt/Meta (Shift allowed where the caller says so).
fn plain_chord(m: Modifiers) -> bool {
    !m.ctrl && !m.alt && !m.meta
}
/// Exactly one primary modifier, no Alt/Shift: Ctrl+Alt+R and
/// Ctrl+Meta+R are not the refresh shortcut.
fn primary_chord(m: Modifiers) -> bool {
    (m.ctrl ^ m.meta) && !m.alt && !m.shift
}

/// Wheel lines -> row step, capped to one page per event and
/// accumulating fractional trackpad deltas instead of
/// rounding each small event away. Non-finite deltas and
/// modifier-wheel (zoom chords) never scroll.
fn wheel_step(delta_y: f32, page: usize, acc: &mut f32) -> i32 {
    if !delta_y.is_finite() {
        *acc = 0.0;
        return 0;
    }
    *acc += delta_y * 3.0;
    let step = acc.trunc();
    *acc -= step;
    let cap = page.max(1) as f32;
    step.clamp(-cap, cap) as i32
}

/// Device-pixel framebuffer size for a logical window at
/// `scale`, capped per axis and by total pixels: an 8192x8192
/// clamp alone allowed a 256MB retained framebuffer.
fn framebuffer_size(w: u32, h: u32, scale: f32) -> (u32, u32, f32) {
    const MAX_AXIS: f32 = 8192.0;
    const MAX_PIXELS: f32 = 33_554_432.0;
    let mut scale = if scale.is_finite() {
        scale.clamp(0.25, 4.0)
    } else {
        1.0
    };
    let (wf, hf) = (w.max(1) as f32, h.max(1) as f32);
    scale = scale.min(MAX_AXIS / wf).min(MAX_AXIS / hf);
    let pixels = wf * hf * scale * scale;
    if pixels > MAX_PIXELS {
        scale *= (MAX_PIXELS / pixels).sqrt();
    }
    let pw = ((wf * scale) as u32).clamp(1, 8192);
    let ph = ((hf * scale) as u32).clamp(1, 8192);
    (pw, ph, scale)
}

/// Damage rect for a hover point, or None when the point is
/// over nothing hover-sensitive (no repaint needed). Rows
/// damage their full width: the old fixed 440px rect left
/// stale highlight on the rest of a wide row.
fn hover_damage(app: &App, l: &Layout, pt: Point) -> Option<DamageRect> {
    let around = |pt: Point| DamageRect::new((pt.x - 220.0) as i32, (pt.y - 40.0) as i32, 440, 80);
    if app.dialog.is_some() {
        return Some(around(pt));
    }
    if l.rows_area.contains(pt) {
        return Some(DamageRect::new(
            l.table.x() as i32,
            (pt.y - row_h() / 2.0 - 4.0) as i32,
            l.table.width().ceil() as i32,
            (row_h() + 8.0).ceil() as i32,
        ));
    }
    for r in l
        .sidebar_btns
        .iter()
        .chain(l.theme_btns.iter())
        .chain([&l.refresh_btn])
    {
        if r.contains(pt) {
            return Some(DamageRect::new(
                (r.x() - 4.0) as i32,
                (r.y() - 4.0) as i32,
                (r.width() + 8.0).ceil() as i32,
                (r.height() + 8.0).ceil() as i32,
            ));
        }
    }
    None
}

fn main() {
    let argv = match utf8_args(std::env::args_os().skip(1)) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("crabby-firewall: {}", clean(&e.to_string()));
            std::process::exit(2);
        }
    };
    let args = match parse_args(argv.into_iter()) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("crabby-firewall: {}", clean(&e));
            std::process::exit(2);
        }
    };
    if args.help {
        print!("{HELP}");
        return;
    }
    // Mode resolution is strict: an env var that is present but
    // unrecognised, or two modes that contradict each other, is
    // a usage error (exit 2) — never silently reinterpreted,
    // because demo/preview/once confusion around a firewall is
    // how a screenshot becomes a real deletion.
    let fail = |msg: &str| -> ! {
        eprintln!("crabby-firewall: {}", clean(msg));
        std::process::exit(2);
    };
    let env_string = |key: &str| -> Option<String> {
        match std::env::var(key) {
            Ok(v) => {
                if !env_value_ok(&v) {
                    fail(&format!("{key} value is oversized"));
                }
                Some(v)
            }
            Err(std::env::VarError::NotPresent) => None,
            Err(std::env::VarError::NotUnicode(_)) => fail(&format!("{key} is not valid UTF-8")),
        }
    };
    let demo_env = match env_string("CRABBY_FW_DEMO").as_deref() {
        None => None,
        Some("1" | "true" | "yes") => Some(true),
        Some("0" | "false" | "no") => Some(false),
        Some(_) => fail("CRABBY_FW_DEMO must be 1/true/yes or 0/false/no"),
    };
    if args.demo && demo_env == Some(false) {
        fail("--demo conflicts with CRABBY_FW_DEMO=0/false/no");
    }
    let demo = args.demo || demo_env == Some(true);
    let render_env = env_string("CRABBY_FW_RENDER");
    if render_env.as_deref() == Some("") {
        fail("CRABBY_FW_RENDER must not be empty");
    }
    let render_path = match (args.render.clone(), render_env) {
        (Some(_), Some(_)) => fail("--render conflicts with CRABBY_FW_RENDER; give one"),
        (Some(path), None) => Some(path),
        (None, env) => env,
    };
    let dialog_env = env_string("CRABBY_FW_DIALOG");
    if let Some(v) = &dialog_env {
        if v != "new" && v != "delete" {
            fail("CRABBY_FW_DIALOG must be new or delete");
        }
        // Dialog previews exist only for headless screenshots.
        // In a live window a preview delete confirmation would
        // be one click from executing against real rules.
        if render_path.is_none() {
            fail("CRABBY_FW_DIALOG is a screenshot preview and requires --render");
        }
    }
    let state_env = env_string("CRABBY_FW_STATE");
    if let Some(v) = &state_env {
        if !matches!(v.as_str(), "empty" | "error" | "loading" | "unavailable") {
            fail("CRABBY_FW_STATE must be empty, error, loading or unavailable");
        }
        if render_path.is_none() && !demo {
            fail("CRABBY_FW_STATE is a preview state and requires --render or --demo");
        }
    }
    if args.once && render_path.is_some() {
        fail("--once conflicts with --render");
    }
    if args.once && demo {
        fail("--once refuses demo data; drop --demo/CRABBY_FW_DEMO for a real snapshot");
    }
    if args.json && !args.once {
        fail("--json only works with --once");
    }
    if args.json && args.log.is_some() {
        fail("--json conflicts with --log (log output is not JSON)");
    }
    if args.log.is_some() && !args.once {
        fail("--log only works with --once");
    }
    // Recognised env vars validated in every mode, including
    // --once: present-but-invalid must not be silently ignored.
    let theme_env = env_string("CRABBY_FW_THEME");
    if let Some(v) = &theme_env {
        if parse_theme(v).is_none() {
            fail("CRABBY_FW_THEME must be light, dark or glass");
        }
    }
    let locale_env = env_string("CRABBY_FW_LOCALE");
    if let Some(v) = &locale_env {
        if bundle::Locale::parse(v).is_none() {
            fail("CRABBY_FW_LOCALE is not a recognised locale");
        }
    }
    let accent_env = env_string("CRABBY_FW_ACCENT");
    if let Some(v) = &accent_env {
        if AccentChoice::parse(v).is_none() {
            fail("CRABBY_FW_ACCENT must be coral, teal, navy or amber");
        }
    }
    let render_size_env = env_string("CRABBY_FW_RENDER_SIZE");
    if let Some(v) = &render_size_env {
        if parse_render_size(v).is_none() {
            fail("CRABBY_FW_RENDER_SIZE must be WxH within 900x600..3840x2160");
        }
        if render_path.is_none() {
            fail("CRABBY_FW_RENDER_SIZE requires --render");
        }
    }
    if args.once {
        let snap = detect_snapshot();
        // Read the log first: printing a seemingly complete
        // snapshot and only then failing misleads consumers.
        let log_text = match &args.log {
            Some(path) => {
                match bundle::read_text_bounded(std::path::Path::new(path), 16 * 1024 * 1024) {
                    Ok(t) => Some(t),
                    Err(e) => {
                        eprintln!(
                            "crabby-firewall: cannot read log {}: {}",
                            escape_path(path),
                            clean(&e)
                        );
                        std::process::exit(1);
                    }
                }
            }
            None => None,
        };
        print_once(&snap, args.json);
        if let (Some(path), Some(text)) = (&args.log, &log_text) {
            let (ev, truncated) = bundle::parse_log_detailed(text);
            println!(
                "log {}: {}",
                escape_path(path),
                clean(&bundle::log_summary_detailed(&ev, truncated))
            );
            for e in ev.iter().take(20) {
                println!(
                    "  {} {} {} -> {} dpt={:?}",
                    clean_capped(&e.action, 256),
                    clean_capped(&e.direction, 256),
                    clean_capped(e.src.as_deref().unwrap_or("?"), 256),
                    clean_capped(e.dst.as_deref().unwrap_or("?"), 256),
                    e.dpt
                );
            }
            if ev.len() > 20 {
                println!("  …[truncated: showing 20 of {} log events]", ev.len());
            }
        }
        // Exit semantics: unavailable or partial (warnings) is
        // not process success for automation.
        if !snap.status.available || !snap.warnings.is_empty() {
            std::process::exit(1);
        }
        return;
    }
    let demo = preview_effective_demo(
        demo,
        render_path.is_some(),
        dialog_env.is_some(),
        state_env.is_some(),
    );
    // Demo/render runs are hermetic: real prefs never leak into them.
    let (prefs, prefs_load_error) = if demo || render_path.is_some() {
        (bundle::Prefs::default(), None)
    } else {
        match bundle::Prefs::load_checked() {
            Ok(p) => (p, None),
            Err(e) => (bundle::Prefs::default(), Some(e)),
        }
    };
    let choice = args
        .theme
        .or_else(|| theme_env.as_deref().and_then(parse_theme))
        .or_else(|| {
            if demo || render_path.is_some() {
                None
            } else {
                parse_theme(&prefs.theme)
            }
        })
        .unwrap_or(ThemeChoice::Glass);
    let mut app = App::new(theme_from(choice), demo);
    if let Some(e) = &prefs_load_error {
        app.status = format!(
            "Preferences not loaded ({}); defaults shown, file left unchanged",
            clean(e)
        );
    }
    app.locale = args.locale.unwrap_or_else(|| {
        if let Some(v) = &locale_env {
            bundle::Locale::parse(v).unwrap_or(bundle::Locale::En)
        } else if demo || render_path.is_some() {
            bundle::Locale::En
        } else {
            prefs.locale
        }
    });
    if !demo && render_path.is_none() {
        app.profile_filter = prefs.profile;
        app.invalidate_cache();
    }
    // Shared appearance.accent seeds; per-app env wins
    // (validated strict above).
    app.accent = accent_env
        .as_deref()
        .and_then(AccentChoice::parse)
        .unwrap_or_else(|| AccentChoice::from_shared(crabby_suite_ui::load_shared_accent()));
    match state_env.as_deref() {
        Some("loading") => app.ui_state = UiState::Loading,
        Some("empty") => {
            app.ui_state = UiState::Empty;
            let mut snap = demo_snapshot();
            snap.rules.clear();
            app.replace_snapshot(snap);
        }
        Some("error" | "unavailable") => {
            app.ui_state = UiState::Error;
            let mut snap = Snapshot::default();
            snap.status.detail =
                "No firewall backend could be read on this machine (demo of the unavailable state)."
                    .into();
            snap.warnings = vec![snap.status.detail.clone()];
            app.replace_snapshot(snap);
        }
        _ => {}
    }
    // Dialog preview for screenshots (render-only, enforced
    // above): the delete preview is built from a synthetic demo
    // rule, never by retargeting a selected real rule, and the
    // confirmation is preview-only so it cannot execute.
    match dialog_env.as_deref() {
        Some("new") => {
            let mut form = Form::default();
            form.name = "Web dev server".into();
            form.target = "8080".into();
            form.remote = "192.168.1.0/24".into();
            form.focus = 1;
            app.dialog = Some(Dialog::NewRule(form));
        }
        Some("delete") => {
            let Some(mut rule) = demo_snapshot().rules.into_iter().next() else {
                eprintln!("crabby-firewall: dialog preview unavailable (no demo rule)");
                std::process::exit(1);
            };
            rule.id = "ufw:1".into();
            rule.number = Some(1);
            rule.number = Some(1);
            match plan_delete(&rule) {
                Ok(plan) => {
                    app.dialog = Some(Dialog::Confirm {
                        title: "Delete this rule?".into(),
                        plan,
                        preview_only: true,
                        fingerprint: String::new(),
                        created: Instant::now(),
                    });
                }
                Err(e) => {
                    eprintln!("crabby-firewall: dialog preview failed: {}", clean(&e));
                    std::process::exit(1);
                }
            }
        }
        _ => {}
    }
    let text = Text::load();
    if text.font.is_none() {
        app.font_missing = true;
        app.status =
            "No UI font could be loaded: labels are invisible and changes are disabled".into();
        if render_path.is_some() {
            eprintln!("crabby-firewall: no UI font could be loaded; render would be textless");
            std::process::exit(1);
        }
    }

    if let Some(path) = &render_path {
        let (w, h) = render_size_env
            .as_deref()
            .and_then(parse_render_size)
            .unwrap_or((1180, 760));
        let mut fb = Framebuffer::new(w, h);
        draw(&app, &text, &mut fb, w as f32, h as f32, 1.0);
        let png = encode_png_argb(fb.pixels(), w, h);
        if let Err(e) = write_render_png(path, &png) {
            eprintln!("crabby-firewall: {}", clean(&e));
            std::process::exit(1);
        }
        println!("rendered {} ({w}x{h})", escape_path(path));
        return;
    }

    let config = WindowConfig {
        title: "Crabby Firewall".into(),
        width: 1100,
        height: 720,
    };
    let mut window = match create_window(&config) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("crabby-firewall: {}", clean(&e.to_string()));
            std::process::exit(1);
        }
    };
    let (mut w, mut h) = window.size();
    // Shared frame pacing + damage: hover moves repaint/present
    // only the damaged region into a retained framebuffer;
    // everything else is a full frame. A 1s tick keeps the
    // "captured Ns ago" subtitle and confirm-TTL expiry honest
    // without repainting on every timeout.
    let mut pending = PendingRedraw::default();
    let mut pacer = suite::motion::frame_pacer();
    pacer.request_redraw();
    pending.request_full();
    let mut damage = DamageSet::new();
    let mut retained: Option<Framebuffer> = None;
    let mut last_tick = Instant::now();
    let mut hover_last_tick = Instant::now();
    let mut hover_prev = app.hover;
    // Press/release activation state + focus: a press only
    // acts when released on the same target, and losing
    // focus cancels any in-flight press and stale hover.
    let mut press: Option<Hit> = None;
    let mut focused = true;
    let mut wheel_acc = 0.0f32;
    loop {
        let hover_dt = hover_last_tick.elapsed();
        hover_last_tick = Instant::now();
        if app.hover_fades.tick(hover_dt.as_secs_f32()) {
            let l = layout_content(w as f32, h as f32);
            for pt in [hover_prev, app.hover] {
                if let Some(r) = hover_damage(&app, &l, pt) {
                    damage.add_rect(r);
                } else {
                    damage.add_rect(DamageRect::new(
                        (pt.x - 220.0) as i32,
                        (pt.y - 40.0) as i32,
                        440,
                        80,
                    ));
                }
            }
            pending.invalidate_region();
        }
        let mut wait = pacer
            .wait_duration(Instant::now())
            .unwrap_or(TICK_WAKEUP_CAP)
            .min(TICK_WAKEUP_CAP);
        if app.hover_fades.animating() {
            wait = wait.min(suite::motion::FRAME_INTERVAL);
        }
        // Wake promptly when Confirm arms (dwell) or expires.
        if let Some(Dialog::Confirm { created, .. }) = &app.dialog {
            let elapsed = created.elapsed();
            if elapsed < CONFIRM_DWELL {
                wait = wait.min(CONFIRM_DWELL - elapsed + Duration::from_millis(5));
            }
            if elapsed < CONFIRM_TTL {
                wait = wait.min(CONFIRM_TTL - elapsed + Duration::from_millis(5));
            }
        }
        match window.next_event(wait) {
            Some(Event::Close) => break,
            Some(Event::Resize { width, height }) => {
                w = width;
                h = height;
                retained = None;
                press = None;
                pending.request_full();
            }
            Some(Event::ScaleChanged { .. }) => {
                retained = None;
                press = None;
                pending.request_full();
            }
            Some(Event::Focus(now_focused)) => {
                focused = now_focused;
                if !focused {
                    press = None;
                    app.hover = Point::new(-100.0, -100.0);
                    hover_prev = app.hover;
                }
                pending.request_full();
            }
            Some(Event::MouseMove { x, y, .. }) => {
                let old = app.hover;
                hover_prev = old;
                app.hover = Point::new(x as f32, y as f32);
                let l = layout_content(w as f32, h as f32);
                let mut damaged = false;
                for pt in [old, app.hover] {
                    if let Some(r) = hover_damage(&app, &l, pt) {
                        damage.add_rect(r);
                        damaged = true;
                    }
                }
                if damaged {
                    pending.invalidate_region();
                }
            }
            Some(Event::MouseDown {
                x,
                y,
                button: MouseButton::Left,
                modifiers,
            }) => {
                // Chorded clicks (Ctrl/Alt/Meta/Shift+click)
                // never activate: they are not the plain
                // gesture the buttons advertise.
                press = if modifiers == Modifiers::NONE {
                    Some(hit_target(
                        &app, &text, x as f32, y as f32, w as f32, h as f32,
                    ))
                } else {
                    None
                };
            }
            Some(Event::MouseDown { .. }) => {
                press = None;
            }
            Some(Event::MouseUp {
                x,
                y,
                button: MouseButton::Left,
                modifiers,
            }) => {
                if modifiers == Modifiers::NONE {
                    if let Some(pressed) = press.take() {
                        let released =
                            hit_target(&app, &text, x as f32, y as f32, w as f32, h as f32);
                        if pressed != Hit::None && pressed == released {
                            activate_hit(&mut app, pressed);
                            pending.request_full();
                        }
                    }
                } else {
                    press = None;
                }
            }
            Some(Event::MouseUp { .. }) => {
                press = None;
            }
            Some(Event::Wheel {
                x,
                y,
                delta_y,
                modifiers,
                ..
            }) => {
                let l = layout_content(w as f32, h as f32);
                let pt = Point::new(x as f32, y as f32);
                if app.dialog.is_none()
                    && plain_chord(modifiers)
                    && !modifiers.shift
                    && l.rows_area.contains(pt)
                {
                    let page = visible_count(&l);
                    let step = wheel_step(delta_y, page, &mut wheel_acc);
                    if step != 0 && page > 0 {
                        let n = app.visible().len();
                        let max_scroll = n.saturating_sub(page);
                        app.scroll =
                            (app.scroll as i32 + step).clamp(0, max_scroll as i32) as usize;
                        pending.request_full();
                    }
                }
            }
            Some(Event::Text(s)) => {
                if !s.is_empty() {
                    // Over-cap or control/format input is rejected
                    // whole and visibly: silently truncating a paste
                    // would leave a different rule/search than typed.
                    let bad_input = s.chars().any(|c| c.is_control() || is_format_char(c));
                    if let Some(Dialog::NewRule(form)) = &mut app.dialog {
                        pending.request_full();
                        if bad_input {
                            form.error =
                                "Input rejected: control/format characters are not allowed; field unchanged"
                                    .into();
                        } else if form.field_mut().len() + s.len() > 1024 {
                            form.error =
                                "Input rejected: field limit is 1024 bytes; field unchanged".into();
                        } else {
                            form.field_mut().push_str(&s);
                            form.error.clear();
                        }
                    } else if app.dialog.is_none() {
                        pending.request_full();
                        // Plain typing always searches (including
                        // a leading "n": "nginx" must be
                        // searchable). New rule is Ctrl+N.
                        if bad_input {
                            app.status =
                                "Search input rejected: control/format characters are not allowed; search unchanged"
                                    .into();
                        } else if app.query.len() + s.len() > 512 {
                            app.status =
                                "Search input rejected: limit is 512 bytes; search unchanged"
                                    .into();
                        } else {
                            app.query.push_str(&s);
                            app.invalidate_cache();
                            app.scroll = 0;
                            app.revalidate_selection();
                            if app.status.starts_with("Search input rejected") {
                                app.status.clear();
                            }
                        }
                    }
                }
            }
            Some(Event::Key {
                key,
                pressed: true,
                modifiers,
            }) => {
                let page = visible_count(&layout_content(w as f32, h as f32)).max(1);
                let plain = plain_chord(modifiers);
                let handled = match key {
                    Key::Escape if plain => {
                        if app.dialog.is_some() {
                            app.dialog = None;
                            app.status = "Cancelled — nothing was changed".into();
                            true
                        } else if !app.query.is_empty() {
                            app.query.clear();
                            app.invalidate_cache();
                            app.scroll = 0;
                            app.revalidate_selection();
                            true
                        } else {
                            false
                        }
                    }
                    Key::Backspace if plain => {
                        if let Some(Dialog::NewRule(form)) = &mut app.dialog {
                            let popped = form.field_mut().pop().is_some();
                            if popped {
                                form.error.clear();
                            }
                            popped
                        } else if app.dialog.is_none() && !app.query.is_empty() {
                            app.query.pop();
                            app.invalidate_cache();
                            app.scroll = 0;
                            app.revalidate_selection();
                            true
                        } else {
                            false
                        }
                    }
                    Key::Tab if plain => {
                        if let Some(Dialog::NewRule(form)) = &mut app.dialog {
                            // Shift+Tab goes backwards.
                            form.focus = if modifiers.shift {
                                (form.focus + 2) % 3
                            } else {
                                (form.focus + 1) % 3
                            };
                            true
                        } else {
                            false
                        }
                    }
                    Key::Enter if plain && !modifiers.shift => {
                        if matches!(app.dialog, Some(Dialog::NewRule(_))) {
                            app.submit_form();
                            true
                        } else {
                            // Confirm dialogs deliberately require
                            // a press+release click: Enter must
                            // never delete a firewall rule.
                            false
                        }
                    }
                    Key::Down if plain && app.dialog.is_none() => {
                        app.move_selection(1, page);
                        true
                    }
                    Key::Up if plain && app.dialog.is_none() => {
                        app.move_selection(-1, page);
                        true
                    }
                    Key::PageDown if plain && app.dialog.is_none() => {
                        app.move_selection(page as i32, page);
                        true
                    }
                    Key::PageUp if plain && app.dialog.is_none() => {
                        app.move_selection(-(page as i32), page);
                        true
                    }
                    Key::Home if plain && app.dialog.is_none() => {
                        app.move_selection(i32::MIN / 2, page);
                        true
                    }
                    Key::End if plain && app.dialog.is_none() => {
                        app.move_selection(i32::MAX / 2, page);
                        true
                    }
                    Key::Delete if plain && !modifiers.shift && app.dialog.is_none() => {
                        if app.query.is_empty() {
                            app.request_delete();
                        } else {
                            // While searching, Delete is a text
                            // editing key first: never arm rule
                            // deletion from inside a search.
                            app.status =
                                "Clear the search (Esc) before Delete removes a rule".into();
                        }
                        true
                    }
                    Key::F(5) if plain && !modifiers.shift => {
                        refresh_shortcut(&mut app);
                        true
                    }
                    Key::Char('r') if primary_chord(modifiers) => {
                        refresh_shortcut(&mut app);
                        true
                    }
                    Key::Char('n') if primary_chord(modifiers) && app.dialog.is_none() => {
                        click_new_rule(&mut app);
                        true
                    }
                    _ => false,
                };
                if handled {
                    pending.request_full();
                }
            }
            _ => {}
        }
        // A confirmation left open past its TTL cancels itself
        // visibly, even without further input. Dwell arming
        // also needs a repaint so the button enables on time.
        let had_dialog = app.dialog.is_some();
        app.expire_confirmation();
        if had_dialog && app.dialog.is_none() {
            pending.request_full();
        }
        if let Some(Dialog::Confirm { created, .. }) = &app.dialog {
            if confirm_ready_elapsed(created.elapsed())
                && created.elapsed() < CONFIRM_DWELL + Duration::from_millis(300)
            {
                pending.request_full();
            }
        }
        if last_tick.elapsed() >= Duration::from_secs(1) {
            last_tick = Instant::now();
            // 1s tick: capture-age subtitle / confirm countdown.
            // No repaint for a form (nothing time-based shown)
            // or while unfocused (redrawn on focus regain).
            if focused && !matches!(app.dialog, Some(Dialog::NewRule(_))) {
                pending.request_full();
            }
        }
        app.clamp_scroll(visible_count(&layout_content(w as f32, h as f32)).max(1));
        if pending.dirty {
            pacer.request_redraw();
        }
        if pacer.take_due(Instant::now()) {
            let (pw, ph, scale) = framebuffer_size(w, h, window.scale_factor());
            let fb = retained.get_or_insert_with(|| Framebuffer::new(pw, ph));
            if fb.width() != pw || fb.height() != ph {
                *fb = Framebuffer::new(pw, ph);
                pending.request_full();
            }
            if pending.full || damage.is_empty() {
                draw(&app, &text, fb, w as f32, h as f32, scale);
                window.present(fb.pixels(), pw, ph);
            } else if let Some(b) = damage.bounding_rect() {
                let clip = Rect::new(
                    b.x.max(0) as f32,
                    b.y.max(0) as f32,
                    b.w.max(0) as f32,
                    b.h.max(0) as f32,
                );
                draw_clipped(&app, &text, fb, w as f32, h as f32, scale, Some(clip));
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

/// Same-file check beyond exact path equality: canonicalized
/// paths and (unix) device/inode identity catch symlink,
/// hard-link and relative/absolute aliases.
fn same_file(a: &std::path::Path, b: &std::path::Path) -> bool {
    if a == b {
        return true;
    }
    // Lexical normalization catches `dir/../audit` aliases of
    // not-yet-existing files; canonical parent catches symlinked
    // parent aliases.
    fn normalized(p: &std::path::Path) -> std::path::PathBuf {
        let mut out = std::path::PathBuf::new();
        for c in p.components() {
            match c {
                std::path::Component::ParentDir => {
                    out.pop();
                }
                std::path::Component::CurDir => {}
                other => out.push(other.as_os_str()),
            }
        }
        out
    }
    if normalized(a) == normalized(b) {
        return true;
    }
    // Relative paths have an empty parent meaning "."; without
    // this, `audit` vs `/abs/dir/audit` aliases slipped past.
    let parent = |p: &std::path::Path| match p.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
        _ => std::path::PathBuf::from("."),
    };
    if let (Ok(ca), Ok(cb)) = (
        std::fs::canonicalize(parent(a)),
        std::fs::canonicalize(parent(b)),
    ) {
        // Case-insensitive filesystems: `Audit` and `audit`
        // in one directory are one file on macOS/Windows.
        #[cfg(any(target_os = "macos", windows))]
        let names_match = match (a.file_name(), b.file_name()) {
            (Some(x), Some(y)) => x
                .to_string_lossy()
                .eq_ignore_ascii_case(&y.to_string_lossy()),
            _ => false,
        };
        #[cfg(not(any(target_os = "macos", windows)))]
        let names_match = a.file_name() == b.file_name();
        if ca == cb && names_match {
            return true;
        }
    }
    if let (Ok(ca), Ok(cb)) = (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        if ca == cb {
            return true;
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if let (Ok(ma), Ok(mb)) = (std::fs::metadata(a), std::fs::metadata(b)) {
            if ma.dev() == mb.dev() && ma.ino() == mb.ino() {
                return true;
            }
        }
    }
    false
}

/// F5 / Ctrl+R: refresh cancels an open confirmation (stale
/// state), but must not silently discard a half-typed form.
fn refresh_shortcut(app: &mut App) {
    if let Some(Dialog::NewRule(form)) = &mut app.dialog {
        form.error = "Close this form before refreshing — typed input is kept".into();
        return;
    }
    app.manual_refresh();
}

fn click_new_rule(app: &mut App) {
    if let Some(block) = app.mutation_block() {
        app.status = block;
    } else {
        app.dialog = Some(Dialog::NewRule(Form::default()));
    }
}

#[cfg(test)]
mod firewall_ui_tests {
    use super::*;

    #[test]
    fn font_missing_blocks_mutation() {
        let mut app = App::new(Theme::light(), true);
        app.font_missing = true;
        assert!(app.mutation_block().is_some());
    }

    #[test]
    fn confirm_refuses_truncated_or_altered_command() {
        // A plan whose display clean() would truncate/alter
        // must not open a blind confirmation. Build via a
        // delete plan on a rule with a very long name if the
        // planner accepts it; otherwise the refusal is the
        // planner's and this test only checks no dialog.
        let mut app = App::new(Theme::light(), true);
        let mut rule = demo_snapshot().rules.into_iter().next().unwrap();
        rule.name = "x".repeat(1500);
        if let Ok(plan) = plan_delete(&rule) {
            app.open_confirm("Delete?".into(), plan);
            assert!(app.dialog.is_none(), "oversized confirm must refuse");
        }
    }

    #[test]
    fn fingerprint_distinguishes_none_from_empty() {
        let mut snap = demo_snapshot();
        let a = App::snapshot_fingerprint(&snap);
        snap.rules[0].app = Some(String::new());
        let b = App::snapshot_fingerprint(&snap);
        assert_ne!(a, b);
    }

    #[test]
    fn tokens_accent_and_render_size() {
        for kind in [ThemeKind::Light, ThemeKind::Dark, ThemeKind::Glass] {
            let tk = tokens(kind, AccentChoice::Coral);
            assert_ne!(tk.accent, tk.teal);
            assert_ne!(tk.panel, tk.ink);
            // Tokens are the shared suite-ui palette, not a local
            // copy: surfaces/ink/teal from `app_palette`,
            // semantic/faint/track from the chrome `Pal`, sidebar
            // from the shared sidebar with white labels.
            let app = crabby_suite_ui::app_palette(kind);
            let pal = suite::palette(kind);
            assert_eq!(tk.bg_top, app.bg_top);
            assert_eq!(tk.bg_bottom, app.bg_bottom);
            assert_eq!(tk.sidebar, app.sidebar);
            assert_eq!(tk.sidebar_ink, Color::WHITE);
            assert_eq!(
                tk.sidebar_muted,
                Color::WHITE.with_alpha(ink_alpha::SIDEBAR_MUTED)
            );
            assert_eq!(tk.panel, app.card);
            assert_eq!(tk.panel2, app.content);
            assert_eq!(tk.ink, app.ink);
            assert_eq!(tk.muted, app.muted);
            assert_eq!(tk.faint, pal.faint);
            assert_eq!(tk.border, app.line);
            assert_eq!(tk.accent, app.accent);
            assert_eq!(tk.accent_ink, app.accent_ink);
            assert_eq!(tk.accent_soft, app.teal_soft);
            assert_eq!(tk.on_accent, app.on_accent);
            assert_eq!(tk.teal, app.teal);
            assert_eq!(tk.navy, app.chrome_bottom);
            assert_eq!(tk.warn, pal.warn);
            assert_eq!(tk.danger, pal.danger);
            assert_eq!(tk.good, pal.good);
            assert_eq!(tk.track, pal.chip);
            // Accent choice maps onto shared tokens only.
            let teal = tokens(kind, AccentChoice::Teal);
            assert_eq!(teal.accent, app.teal);
            assert_eq!(teal.accent_ink, app.teal);
            let navy = tokens(kind, AccentChoice::Navy);
            // Navy is the shared family: sidebar fill, palette
            // ink (never the sidebar colour as ink).
            assert_eq!(navy.accent, app.sidebar);
            assert_eq!(navy.accent_ink, app.ink);
            assert_eq!(
                AccentChoice::from_shared(crabby_suite_ui::AccentChoice::Teal),
                AccentChoice::Teal
            );
            assert_eq!(AccentChoice::Amber.shared(), None);
            // Amber is the shared semantic warn token end to
            // end: fill, ink and soft wash, no local hex and
            // no teal wash under warn ink.
            let amber = tokens(kind, AccentChoice::Amber);
            assert_eq!(amber.warn, pal.warn, "{kind:?} warn");
            assert_eq!(amber.accent, pal.warn, "{kind:?} amber fill");
            assert_eq!(amber.accent_ink, pal.warn, "{kind:?} amber ink");
            assert_eq!(
                amber.accent_soft,
                pal.warn.with_alpha(app.teal_soft.a),
                "{kind:?} amber soft"
            );
            assert_ne!(amber.accent_soft, app.teal_soft, "{kind:?} not teal");
            // On-accent ink when Amber is the on-warn ink and
            // meets AA on the warn fill in every theme
            // (white fails on Dark/Glass pale amber).
            assert_eq!(amber.on_accent, on_fill(pal.warn), "{kind:?} on-warn");
            assert!(
                amber.on_accent.contrast_ratio(pal.warn) >= 4.5,
                "{kind:?} on-warn contrast {}",
                amber.on_accent.contrast_ratio(pal.warn)
            );
            // Every accent family's on-fill ink meets AA on
            // its fill, as does the shield-mark rule
            // (on_fill) on the semantic fills it carries.
            for choice in [
                AccentChoice::Coral,
                AccentChoice::Teal,
                AccentChoice::Navy,
                AccentChoice::Amber,
            ] {
                let tk = tokens(kind, choice);
                assert!(
                    tk.on_accent.contrast_ratio(tk.accent) >= 4.5,
                    "{kind:?} {choice:?} on_accent contrast {}",
                    tk.on_accent.contrast_ratio(tk.accent)
                );
            }
            for fill in [pal.warn, pal.danger, pal.good, app.teal] {
                assert!(
                    on_fill(fill).contrast_ratio(fill) >= 4.5,
                    "{kind:?} on_fill"
                );
            }
        }
        assert_eq!(AccentChoice::parse("teal"), Some(AccentChoice::Teal));
        assert_eq!(AccentChoice::parse("amber"), Some(AccentChoice::Amber));
        assert_eq!(AccentChoice::parse("pink"), None);
        assert_eq!(parse_render_size("2560x1440"), Some((2560, 1440)));
        assert_eq!(parse_render_size("1366x768"), Some((1366, 768)));
        assert_eq!(parse_render_size("10x10"), None);
        assert_eq!(parse_render_size("2560"), None);
    }

    #[test]
    fn layout_fits_laptop_and_desktop() {
        for (w, h) in [(1366.0, 768.0), (2560.0, 1440.0), (1100.0, 720.0)] {
            let l = layout_content(w, h);
            assert!(l.sidebar.right() <= l.content.x());
            assert!(l.content.right() <= w);
            assert!(l.hero.bottom() < l.cards[0].y());
            assert!(l.search.bottom() < l.table.y());
            assert!(l.table.bottom() <= l.status_bar.y() + 1.0);
            assert!(l.status_bar.bottom() <= h);
            assert!(l.accent_btn.x() > l.content.x());
            assert!(visible_count(&l) >= 3);
        }
        // Desktop content is capped, not stretched edge to edge.
        assert!(layout_content(2560.0, 1440.0).content.width() <= 1720.0);
    }

    #[test]
    fn full_redraw_survives_coalesced_hover_damage() {
        // Glint #1396: hover damage pending, pacer not due;
        // a click in the same frame interval requests full;
        // pacer still not due. The flags must persist across
        // iterations so the eventual present is full, not
        // clipped to the hover rect.
        let mut pending = PendingRedraw::default();
        pending.invalidate_region(); // MouseMove, not due: no clear
        assert!(pending.dirty && !pending.full);
        pending.request_full(); // click, not due: no clear
        assert!(pending.dirty && pending.full);
        // Pacer due: full wins over pending hover damage.
        assert!(pending.full);
        pending.clear_after_present();
        assert!(!pending.dirty && !pending.full);
        // After a present, hover alone is clipped again.
        pending.invalidate_region();
        assert!(pending.dirty && !pending.full);
        pending.clear_after_present();
        // Full alone (key/wheel/tick) also persists.
        pending.request_full();
        assert!(pending.dirty && pending.full);
    }

    #[test]
    fn view_cache_invalidates_on_query_and_profile() {
        let mut app = App::new(Theme::light(), true);
        let all = app.visible().len();
        assert!(all > 0);
        app.query = "ssh".into();
        app.invalidate_cache();
        assert!(app.visible().len() < all);
        app.query.clear();
        app.invalidate_cache();
        assert_eq!(app.visible().len(), all);
        app.profile_filter = Profile::Public;
        app.invalidate_cache();
        assert!(app.visible().iter().all(|r| r.profile != Profile::Home));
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
        assert_eq!(shadow_alpha::CARD_STRONG, 90);
        assert_eq!(shadow_alpha::DIALOG, 140);
    }

    #[test]
    fn scrim_wash_alpha_levels_pinned() {
        assert_eq!(wash_alpha::CHIP, 28);
        assert_eq!(wash_alpha::HOVER_FAINT, 18);
        assert_eq!(wash_alpha::FAINT, 14);
        assert_eq!(wash_alpha::PANEL_HOVER, 160);
        assert_eq!(wash_alpha::TINT, 36);
        assert_eq!(scrim_alpha::MEDIUM, 120);
    }

    #[test]
    fn type_token_offset_preserves_nominal() {
        use crabby_suite_ui::type_scale as ts;
        // Pixel-identical to the nominal literals at every
        // density (scaling happens downstream in Text).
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
        // Invalid sizes collapse to zero, never NaN/negative.
        assert_eq!(type_token(f32::NAN), 0.0);
        assert_eq!(type_token(0.0), 0.0);
        assert_eq!(type_token(-12.0), 0.0);
    }

    #[test]
    fn space_token_offset_preserves_nominal_and_scales() {
        // Call sites resolve through the current density.
        assert_eq!(
            super::space_token(16.0),
            crabby_suite_ui::space_token_with(crabby_suite_ui::density_metrics(), 16.0)
        );
        // Padding slider clamps to 60..=160, so build the
        // 200%/50% equivalents by scaling the space fields
        // of the default (100%) metrics directly.
        let at = |scale: f32| {
            let mut m = crabby_suite_ui::UiDensity::default().metrics();
            m.space_xs *= scale;
            m.space_sm *= scale;
            m.space_md *= scale;
            m.space_lg *= scale;
            m.space_xl *= scale;
            m
        };
        // Default density: pixel-identical to the literals.
        for nominal in [8.0, 12.0, 16.0, 18.0, 24.0, 28.0, 48.0] {
            assert_eq!(crabby_suite_ui::space_token_with(at(1.0), nominal), nominal);
            assert_eq!(
                crabby_suite_ui::space_token_with(at(2.0), nominal),
                nominal * 2.0
            );
            assert_eq!(
                crabby_suite_ui::space_token_with(at(0.5), nominal),
                nominal / 2.0
            );
        }
        assert_eq!(crabby_suite_ui::space_token_with(at(1.0), f32::NAN), 0.0);
        assert_eq!(crabby_suite_ui::space_token_with(at(1.0), 0.0), 0.0);
        assert_eq!(crabby_suite_ui::space_token_with(at(1.0), -8.0), 0.0);
    }

    #[test]
    fn border_ink_alpha_levels_pinned() {
        assert_eq!(ink_alpha::SIDEBAR_MUTED, 172);
        assert_eq!(border_alpha::FAINT, 36);
    }

    #[test]
    fn radius_token_offset_preserves_nominal_and_scales() {
        // Firewall call sites resolve to the shared suite-ui helper.
        assert_eq!(
            super::radius_token(16.0),
            crabby_suite_ui::radius_token(16.0)
        );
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

    fn test_text() -> Text {
        Text {
            font: None,
            cache: RefCell::new(HashMap::new()),
        }
    }

    #[test]
    fn confirm_dwell_and_expiry_window() {
        assert!(!confirm_ready_elapsed(Duration::ZERO));
        assert!(!confirm_ready_elapsed(
            CONFIRM_DWELL - Duration::from_millis(1)
        ));
        assert!(confirm_ready_elapsed(CONFIRM_DWELL));
        assert!(confirm_ready_elapsed(CONFIRM_TTL));
        assert!(!confirm_ready_elapsed(CONFIRM_TTL + Duration::from_secs(1)));
    }

    #[test]
    fn clipped_dialog_only_cancel_is_live() {
        let mut app = App::new(Theme::light(), true);
        app.dialog = Some(Dialog::NewRule(Form::default()));
        let text = test_text();
        let d = dialog_rect(500.0, 500.0, true);
        let fl = form_layout(d);
        let create = fl.create_btn.center();
        assert_eq!(
            hit_target(&app, &text, create.x, create.y, 500.0, 500.0),
            Hit::None,
            "clipped form Create must not be clickable"
        );
        let cancel = fl.cancel_btn.center();
        assert_eq!(
            hit_target(&app, &text, cancel.x, cancel.y, 500.0, 500.0),
            Hit::DialogCancel
        );
        assert!(!dialog_nominal_fits(500.0, 500.0, true));
        assert!(dialog_nominal_fits(1100.0, 720.0, true));
        assert!(dialog_nominal_fits(1100.0, 720.0, false));
    }

    #[test]
    fn preview_confirm_is_not_a_hit_target() {
        let mut app = App::new(Theme::light(), true);
        let mut rule = demo_snapshot().rules.into_iter().next().unwrap();
        rule.id = "ufw:1".into();
        rule.number = Some(1);
        let plan = plan_delete(&rule).unwrap();
        app.dialog = Some(Dialog::Confirm {
            title: "Delete this rule?".into(),
            plan,
            preview_only: true,
            fingerprint: String::new(),
            created: Instant::now(),
        });
        let text = test_text();
        let d = dialog_rect(1100.0, 720.0, false);
        let (_, confirm) = confirm_layout(d);
        let c = confirm.center();
        assert_eq!(
            hit_target(&app, &text, c.x, c.y, 1100.0, 720.0),
            Hit::None,
            "disabled Preview button must not close/execute"
        );
    }

    #[test]
    fn error_refresh_btn_stays_inside_rows_area() {
        let mut app = App::new(Theme::light(), true);
        app.snap.rules.clear();
        app.snap.status.available = false;
        app.snap.status.detail = "backend detail ".repeat(80);
        app.snap.warnings = vec!["warning ".repeat(80); 5];
        app.invalidate_cache();
        app.invalidate_stats();
        let text = test_text();
        let l = layout_content(1100.0, 720.0);
        let btn = error_refresh_btn(&app, &text, &l).expect("error refresh button");
        assert!(btn.bottom() <= l.rows_area.bottom());
        assert!(!rects_overlap(btn, l.status_bar));
        let layout = error_layout(&app, &text, &l);
        assert!(
            layout
                .lines
                .iter()
                .any(|(line, _)| line.contains("truncated")),
            "capped error text must be marked: {:?}",
            layout.lines
        );
    }

    #[test]
    fn row_hit_is_exact_card_not_gap_or_scrollbar() {
        let app = App::new(Theme::light(), true);
        let text = test_text();
        let l = layout_content(1100.0, 720.0);
        let row = row_rect(&l, 0);
        assert!(matches!(
            hit_target(
                &app,
                &text,
                l.table.x() + 50.0,
                row.center().y,
                1100.0,
                720.0
            ),
            Hit::Row(_)
        ));
        assert_eq!(
            hit_target(
                &app,
                &text,
                l.table.x() + 50.0,
                row.bottom() + 3.0,
                1100.0,
                720.0
            ),
            Hit::None,
            "gap between row cards is not a row"
        );
        assert_eq!(
            hit_target(
                &app,
                &text,
                l.table.right() - 4.0,
                row.center().y,
                1100.0,
                720.0
            ),
            Hit::None,
            "scrollbar strip is not a row"
        );
    }

    #[test]
    fn loading_state_hides_invisible_controls() {
        let mut app = App::new(Theme::light(), true);
        app.ui_state = UiState::Loading;
        let text = test_text();
        let l = layout_content(1100.0, 720.0);
        for r in [l.toggle_btn, l.new_btn, l.delete_btn, l.profile_btns[0]] {
            let c = r.center();
            assert_eq!(
                hit_target(&app, &text, c.x, c.y, 1100.0, 720.0),
                Hit::None,
                "invisible control under loading panel: {r:?}"
            );
        }
        let c = l.refresh_btn.center();
        assert_eq!(
            hit_target(&app, &text, c.x, c.y, 1100.0, 720.0),
            Hit::Refresh
        );
    }

    #[test]
    fn columns_stay_ordered_on_narrow_tables() {
        for w in [320.0, 640.0, 840.0, 1600.0] {
            let cols = columns(Rect::new(0.0, 0.0, w, 400.0));
            assert!(cols.action_x < cols.name_x, "w={w}");
            assert!(cols.name_x <= cols.dir_x, "w={w}");
            assert!(cols.dir_x <= cols.target_x, "w={w}");
            assert!(cols.target_x <= cols.profile_x, "w={w}");
            assert!(cols.profile_x <= cols.remote_x, "w={w}");
            assert!(cols.name_w >= 0.0 && cols.target_w >= 0.0 && cols.remote_w >= 0.0);
            assert!(cols.remote_x + cols.remote_w <= w - 15.0, "w={w}");
        }
    }

    #[test]
    fn clean_strips_unicode_spaces_and_bounds_scan() {
        assert_eq!(clean("a\u{00a0}b\u{2003}c"), "abc");
        let hostile = "\u{0001}".repeat(50_000);
        let out = clean(&hostile);
        assert!(out.contains("truncated"), "{out:?}");
        assert!(out.len() < 64);
        assert_eq!(truncate_marked("abcdef", 4), "abc…");
        assert_eq!(truncate_marked("abc", 4), "abc");
    }

    #[test]
    fn fit_and_wrap_degenerate_widths() {
        let text = test_text();
        assert_eq!(text.fit("hello", 13.0, 0.0), "");
        assert_eq!(text.fit_tail("hello", 13.0, -10.0), "");
        let lines = text.wrap("hello world", 13.0, 0.0);
        assert_eq!(lines.len(), 1);
        assert!(lines[0].contains("truncated"));
        let lines = text.wrap(&"x".repeat(50_000), 13.0, 200.0);
        assert!(lines.len() <= 514);
        assert!(lines.last().unwrap().contains("truncated"));
    }

    #[test]
    fn stats_count_limit_log_and_survive_query_changes() {
        let mut app = App::new(Theme::light(), true);
        assert!(app.snap.rules.len() >= 2);
        app.snap.rules[0].action = Action::Limit;
        app.snap.rules[0].enabled = true;
        app.snap.rules[1].action = Action::Log;
        app.snap.rules[1].enabled = true;
        app.invalidate_stats();
        let stats = app.snapshot_stats();
        assert!(stats.limit >= 1 && stats.log >= 1);
        assert_eq!(
            stats.allow + stats.block + stats.limit + stats.log + stats.disabled,
            app.snap.rules.len()
        );
        app.query = "ssh".into();
        app.invalidate_cache();
        assert_eq!(app.snapshot_stats().findings, stats.findings);
    }

    #[test]
    fn chords_wheel_framebuffer_env_and_preview_gates() {
        let ctrl = Modifiers {
            ctrl: true,
            ..Default::default()
        };
        let ctrl_alt = Modifiers {
            ctrl: true,
            alt: true,
            ..Default::default()
        };
        let shift = Modifiers {
            shift: true,
            ..Default::default()
        };
        assert!(primary_chord(ctrl));
        assert!(!primary_chord(ctrl_alt));
        assert!(!plain_chord(ctrl));
        assert!(plain_chord(shift));

        let mut acc = 0.0;
        assert_eq!(wheel_step(0.1, 10, &mut acc), 0);
        assert_eq!(wheel_step(0.1, 10, &mut acc), 0);
        assert_eq!(wheel_step(0.1, 10, &mut acc), 0);
        assert_eq!(wheel_step(0.1, 10, &mut acc), 1);
        assert_eq!(wheel_step(1_000.0, 7, &mut acc), 7);
        assert_eq!(wheel_step(f32::NAN, 7, &mut acc), 0);
        assert_eq!(wheel_step(f32::INFINITY, 7, &mut acc), 0);

        let (pw, ph, _) = framebuffer_size(8192, 8192, 4.0);
        assert!(pw <= 8192 && ph <= 8192);
        assert!((pw as u64) * (ph as u64) <= 33_554_432);
        assert!(env_value_ok(&"x".repeat(MAX_ENV_VALUE_BYTES)));
        assert!(!env_value_ok(&"x".repeat(MAX_ENV_VALUE_BYTES + 1)));
        assert!(preview_effective_demo(false, true, true, false));
        assert!(preview_effective_demo(false, true, false, true));
        assert!(!preview_effective_demo(false, true, false, false));
        assert!(!preview_effective_demo(false, false, true, true));
    }

    #[test]
    fn captured_label_and_render_size_are_strict() {
        assert_eq!(captured_label(1_000, 0), "capture time unknown");
        assert!(captured_label(1_000, 2_000).contains("future"));
        assert_eq!(captured_label(1_000, 940), "captured 60s ago");
        assert_eq!(parse_render_size("+900x600"), None);
        assert_eq!(parse_render_size("0900x600"), None);
        assert_eq!(parse_render_size("900x600"), Some((900, 600)));
    }

    #[test]
    fn short_window_table_never_overlaps_status_and_scroll_clamps() {
        let l = layout_content(1100.0, 500.0);
        assert!(l.table.bottom() <= l.status_bar.y() + 1.0);
        let mut app = App::new(Theme::light(), true);
        app.scroll = 999;
        app.clamp_scroll(3);
        assert!(app.scroll <= app.visible().len().saturating_sub(3));
    }

    #[test]
    fn manual_refresh_is_throttled() {
        let mut app = App::new(Theme::light(), true);
        assert!(app.manual_refresh());
        assert!(!app.manual_refresh());
        assert!(app.status.contains("Refresh already"));
    }

    #[test]
    fn confirm_refusal_surfaces_inside_form() {
        let mut app = App::new(Theme::light(), true);
        app.dialog = Some(Dialog::NewRule(Form::default()));
        let mut rule = demo_snapshot().rules.into_iter().next().unwrap();
        rule.name = "x".repeat(1500);
        if let Ok(plan) = plan_delete(&rule) {
            app.open_confirm("Delete?".into(), plan);
            match &app.dialog {
                Some(Dialog::NewRule(form)) => {
                    assert!(!form.error.is_empty(), "refusal must be visible in form")
                }
                other => panic!("form should stay open, got {}", other.is_some()),
            }
        }
    }

    #[test]
    fn click_wrapper_activates_hit_target() {
        let mut app = App::new(Theme::light(), true);
        let text = test_text();
        let l = layout_content(1100.0, 720.0);
        let c = l.accent_btn.center();
        let before = app.accent;
        click(&mut app, &text, c.x, c.y, 1100.0, 720.0);
        assert_ne!(app.accent, before);
    }

    #[test]
    fn hover_damage_covers_full_row_width() {
        let app = App::new(Theme::light(), true);
        let l = layout_content(1600.0, 900.0);
        let pt = Point::new(l.table.center().x, l.rows_area.y() + 20.0);
        let damage = hover_damage(&app, &l, pt).expect("row hover damage");
        assert!(damage.w as f32 >= l.table.width() - 1.0);
        assert_eq!(
            hover_damage(&app, &l, Point::new(l.content.x() + 5.0, 70.0)),
            None
        );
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
            (elevation::DIALOG, 10.0, 28.0),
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
        for nominal in [8.0, 9.0, 16.0, 30.0, 44.0] {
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
        assert_eq!(stroke::EMPHASIS, 1.8);
        assert_eq!(stroke::FOCUS, 2.0);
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
        assert_eq!(breakpoint::SIDEBAR_WIDE_W, 1500.0);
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
        assert_eq!(dialog::CONFIRM_TALL.width, 560.0);
        assert_eq!(dialog::CONFIRM_TALL.height, 340.0);
        assert_eq!(dialog::FORM_TALL.height, 560.0);
        assert_eq!(dialog::EDGE_MARGIN, 48.0);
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
        assert_eq!(panel_size::HERO_H, 132.0);
        assert_eq!(panel_size::PROFILE_CARD_H, 118.0);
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
        assert_eq!(row_pitch::RULE, 36.0);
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
        for nominal in [204.0, 236.0] {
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
        for nominal in [22.0, 32.0, 34.0, 36.0, 38.0, 40.0] {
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

#[cfg(test)]
mod remy_mustfix_main_tests {
    use super::*;

    #[test]
    fn clean_redacts_before_cap() {
        let secret = ["hunter", "2secret", "value"].concat();
        let out = clean(&format!("token={secret}"));
        assert!(!out.contains(&secret), "{out:?}");
        assert!(out.contains("[redacted]"), "{out:?}");
        for pad in (0..=96).step_by(8) {
            let out = clean_capped(&format!("{} token={secret}", "x".repeat(pad)), 64);
            assert!(!out.contains(&secret), "pad {pad}: {out:?}");
            assert!(!out.contains(&secret[..8]), "pad {pad}: {out:?}");
        }
    }
}
