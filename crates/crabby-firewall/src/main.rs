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
    breakpoint, content, control_token, dialog, elevation, hover_fill, icon_token, panel_size,
    radius_token, row_pitch, row_pitch_token, scrim_alpha, shadow_alpha, sidebar_token, stroke,
    wash_alpha, HoverFades,
};
use crabby_text::{AlphaBitmap, Font};
use foundation::{Color, Point, Rect};
use platform::{create_window, Event, Key, MouseButton, WindowConfig};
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
        sidebar_muted: Color::WHITE.with_alpha(172),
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
    let (a, b) = v.split_once('x')?;
    let (w, h): (u32, u32) = (a.parse().ok()?, b.parse().ok()?);
    if (900..=3840).contains(&w) && (600..=2160).contains(&h) {
        Some((w, h))
    } else {
        None
    }
}
/// Cached derived view data: visible-rule indices, action /
/// direction counts and the analysis finding count. Recomputed
/// only when the snapshot, query or profile filter changes
/// (see `invalidate_cache`), never per frame — `analyze_rules`
/// and the rule scans used to run on every repaint.
#[derive(Default)]
struct ViewCache {
    visible_idx: Vec<usize>,
    allow: usize,
    block: usize,
    disabled: usize,
    inbound: usize,
    outbound: usize,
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
        if self.width(s, size) <= max {
            return s.into();
        }
        let mut out = String::new();
        for ch in s.chars().rev() {
            if self.width(&out, size) + self.width("…", size) > max {
                break;
            }
            out.insert(0, ch);
        }
        format!("…{out}")
    }
    fn fit(&self, s: &str, size: f32, max: f32) -> String {
        if self.width(s, size) <= max {
            return s.into();
        }
        let mut out = String::new();
        for ch in s.chars() {
            if self.width(&out, size) + self.width("…", size) > max {
                break;
            }
            out.push(ch);
        }
        out.push('…');
        out
    }
    fn wrap(&self, s: &str, size: f32, max: f32) -> Vec<String> {
        let mut lines = Vec::new();
        let mut cur = String::new();
        // Break over-wide tokens (long paths/names) so exact
        // command text is never clipped invisibly in dialogs.
        let mut words: Vec<String> = Vec::new();
        let mut truncated = false;
        // Preserve whitespace evidence visibly: tabs/newlines in
        // an exact command must not collapse silently.
        let visible = s
            .replace('\t', "\\t")
            .replace('\r', "\\r")
            .replace('\n', "\\n");
        for word in visible.split(' ') {
            if word.is_empty() {
                words.push("␣".into());
                continue;
            }
            if self.width(word, size) <= max {
                words.push(word.to_string());
            } else {
                let mut chunk = String::new();
                for ch in word.chars() {
                    if !chunk.is_empty() && self.width(&chunk, size) > max * 0.9 {
                        words.push(std::mem::take(&mut chunk));
                    }
                    chunk.push(ch);
                    if words.len() > 512 {
                        truncated = true;
                        break;
                    }
                }
                if !chunk.is_empty() {
                    words.push(chunk);
                }
            }
            if words.len() > 512 {
                truncated = true;
                break;
            }
        }
        for word in &words {
            let word = word.as_str();
            let cand = if cur.is_empty() {
                word.to_string()
            } else {
                format!("{cur} {word}")
            };
            if self.width(&cand, size) > max && !cur.is_empty() {
                lines.push(cur);
                cur = word.to_string();
            } else {
                cur = cand;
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
    fn view_cache(&self) -> std::cell::Ref<'_, ViewCache> {
        if self.cache.borrow().is_none() {
            let visible_idx = self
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
                findings: crabby_firewall::analysis::analyze_rules(&self.snap.rules).len(),
                ..Default::default()
            };
            for r in &self.snap.rules {
                if !r.enabled {
                    c.disabled += 1;
                } else if r.action == Action::Allow {
                    c.allow += 1;
                } else if r.action == Action::Block {
                    c.block += 1;
                }
            }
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
        // Length-prefixed every security-relevant field: crafted
        // separators in ids/names cannot collide, and name/
        // profile/protocol/number/handle/raw/warnings/defaults
        // changes cancel a stale confirmation.
        fn push(f: &mut String, v: &str) {
            f.push_str(&v.len().to_string());
            f.push(':');
            f.push_str(v);
            f.push(';');
        }
        let mut f = String::new();
        push(&mut f, &format!("{:?}", snap.status.backend));
        push(&mut f, &format!("{:?}", snap.status.enabled));
        push(&mut f, &snap.status.available.to_string());
        push(&mut f, &format!("{:?}", snap.status.profile));
        push(&mut f, &format!("{:?}", snap.status.default_inbound));
        push(&mut f, &format!("{:?}", snap.status.default_outbound));
        push(&mut f, &snap.status.detail);
        push(&mut f, &snap.status.privileged.to_string());
        for w in &snap.warnings {
            push(&mut f, w);
        }
        push(&mut f, "rules");
        for r in &snap.rules {
            push(&mut f, &r.id);
            push(&mut f, &r.name);
            push(&mut f, &format!("{:?}", r.action));
            push(&mut f, &format!("{:?}", r.direction));
            push(&mut f, &format!("{:?}", r.protocol));
            push(&mut f, &format!("{:?}", r.ports));
            // Option discriminant first: None and Some("")
            // must not fingerprint identically.
            push(&mut f, if r.app.is_some() { "app" } else { "noapp" });
            push(&mut f, r.app.as_deref().unwrap_or(""));
            push(
                &mut f,
                if r.remote.is_some() {
                    "remote"
                } else {
                    "noremote"
                },
            );
            push(&mut f, r.remote.as_deref().unwrap_or(""));
            push(&mut f, &format!("{:?}", r.profile));
            push(&mut f, &format!("{:?}", r.backend));
            push(&mut f, &format!("{:?}", r.handle));
            push(&mut f, &format!("{:?}", r.number));
            push(&mut f, &r.enabled.to_string());
            push(&mut f, &r.raw);
        }
        f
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
            + 3; // labels + privilege/preview/audit reserve
        if !exact || est_lines > 10 || plan.warnings().len() > 6 {
            self.status =
                "Confirmation refused: command/warnings cannot be shown exactly and in full; nothing was changed"
                    .into();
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
    let sidebar_w = if w >= breakpoint::SIDEBAR_WIDE_W {
        sidebar_token(236.0)
    } else {
        sidebar_token(204.0)
    };
    let sidebar = Rect::new(0.0, 0.0, sidebar_w, h);
    let sidebar_btns = [
        Rect::new(16.0, 132.0, sidebar_w - 32.0, control_token(40.0)),
        Rect::new(16.0, 178.0, sidebar_w - 32.0, control_token(40.0)),
        Rect::new(16.0, 224.0, sidebar_w - 32.0, control_token(40.0)),
    ];
    let avail = w - sidebar_w;
    let content_w = avail.min(content::STANDARD);
    let cx = sidebar_w + (avail - content_w) / 2.0;
    let pad = 28.0;
    let content = Rect::new(cx + pad, 0.0, content_w - pad * 2.0, h);
    // Command pill segments.
    let refresh_btn = Rect::new(content.right() - 96.0, 24.0, 88.0, control_token(36.0));
    let tx = refresh_btn.x() - 8.0 - 62.0 * 3.0;
    let theme_btns = [
        Rect::new(tx, 24.0, 62.0, control_token(36.0)),
        Rect::new(tx + 62.0, 24.0, 62.0, control_token(36.0)),
        Rect::new(tx + 124.0, 24.0, 62.0, control_token(36.0)),
    ];
    let accent_btn = Rect::new(tx - 8.0 - 36.0, 24.0, 36.0, 36.0);
    let hero = Rect::new(content.x(), 86.0, content.width(), panel_size::HERO_H);
    let card_y = hero.bottom() + 16.0;
    let card_h = panel_size::PROFILE_CARD_H;
    let card_w = (content.width() - 16.0) / 2.0;
    let cards = [
        Rect::new(content.x(), card_y, card_w, card_h),
        Rect::new(content.x() + card_w + 16.0, card_y, card_w, card_h),
    ];
    let seg_w = (cards[0].width() - 32.0) / 3.0;
    let profile_btns = [
        Rect::new(
            cards[0].x() + 16.0,
            cards[0].y() + 44.0,
            seg_w,
            control_token(32.0),
        ),
        Rect::new(
            cards[0].x() + 16.0 + seg_w,
            cards[0].y() + 44.0,
            seg_w,
            control_token(32.0),
        ),
        Rect::new(
            cards[0].x() + 16.0 + seg_w * 2.0,
            cards[0].y() + 44.0,
            seg_w,
            control_token(32.0),
        ),
    ];
    let toggle_btn = Rect::new(
        hero.right() - 148.0,
        hero.center().y - 20.0,
        124.0,
        control_token(40.0),
    );
    let search = Rect::new(
        content.x(),
        card_y + card_h + 16.0,
        420.0,
        control_token(40.0),
    );
    let status_bar_h = 76.0;
    let table_y = search.bottom() + 14.0;
    let table = Rect::new(
        content.x(),
        table_y,
        content.width(),
        (h - table_y - status_bar_h - 20.0).max(120.0),
    );
    let table_header = Rect::new(table.x(), table.y(), table.width(), control_token(34.0));
    let rows_area = Rect::new(
        table.x(),
        table.y() + 34.0,
        table.width(),
        table.height() - 34.0,
    );
    let status_bar = Rect::new(
        content.x(),
        h - status_bar_h - 12.0,
        content.width(),
        status_bar_h,
    );
    let delete_btn = Rect::new(
        status_bar.right() - 140.0,
        status_bar.bottom() - 52.0,
        124.0,
        control_token(40.0),
    );
    let new_btn = Rect::new(
        delete_btn.x() - 12.0 - 140.0,
        status_bar.bottom() - 52.0,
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
    ((l.rows_area.height() / row_h()).floor() as usize).max(1)
}

/// Dialog geometry (opaque modal, centered).
fn dialog_rect(w: f32, h: f32, tall: bool) -> Rect {
    let dw = dialog::CONFIRM_TALL.width.min(w - dialog::EDGE_MARGIN);
    let dh = (if tall {
        dialog::FORM_TALL.height
    } else {
        dialog::CONFIRM_TALL.height
    })
    .min(h - dialog::EDGE_MARGIN);
    Rect::new((w - dw) / 2.0, (h - dh) / 2.0, dw, dh)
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
    text.draw_center(p, label, r.center().x, r.center().y + 5.0, 14.0, ink);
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
    text.draw(p, "Firewall", 52.0, 42.0, 19.0, tk.sidebar_ink);
    text.draw(p, "CRABBY SUITE", 52.0, 60.0, 10.5, tk.sidebar_muted);
    text.draw(p, "PROFILES", 20.0, 112.0, 11.0, tk.sidebar_muted);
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
            label,
            b.x() + 40.0,
            b.center().y + 5.0,
            14.0,
            if active { tk.on_accent } else { tk.sidebar_ink },
        );
    }
    // Backend card pinned to sidebar foot.
    let st = &app.snap.status;
    let card = Rect::new(
        16.0,
        l.sidebar.bottom() - 132.0,
        l.sidebar.width() - 32.0,
        112.0,
    );
    p.rounded_rect(
        card,
        radius_token(14.0),
        Color::WHITE.with_alpha(wash_alpha::FAINT),
    );
    p.border(
        card,
        radius_token(14.0),
        stroke::HAIRLINE,
        Color::WHITE.with_alpha(36),
    );
    text.draw(
        p,
        "BACKEND",
        card.x() + 14.0,
        card.y() + 24.0,
        10.5,
        tk.sidebar_muted,
    );
    text.draw(
        p,
        &text.fit(st.backend.label(), 15.0, card.width() - 28.0),
        card.x() + 14.0,
        card.y() + 48.0,
        15.0,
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
        label,
        card.x() + 32.0,
        card.y() + 77.0,
        13.0,
        tk.sidebar_ink,
    );
    text.draw(
        p,
        if st.privileged {
            "Elevated"
        } else {
            "Asks before changes"
        },
        card.x() + 14.0,
        card.y() + 98.0,
        11.5,
        tk.sidebar_muted,
    );
}

fn draw_command_bar(app: &App, text: &Text, p: &mut Painter, l: &Layout) {
    let tk = app.tk();
    let pill = Rect::new(
        l.accent_btn.x() - 8.0,
        16.0,
        l.refresh_btn.right() - l.accent_btn.x() + 16.0,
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
            label,
            b.center().x,
            b.center().y + 5.0,
            13.0,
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
    text.draw_center(p, "Refresh", r.center().x, r.center().y + 5.0, 13.0, tk.ink);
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

    let cache = app.view_cache();
    let issue_note = if cache.findings == 0 {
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
            cache.findings,
            if cache.findings == 1 { "" } else { "s" },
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
    drop(cache);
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
            "{} · {} · captured {}s ago{}{}",
            app.snap.status.backend.label(),
            clean(&app.snap.status.detail),
            crabby_firewall::now_unix_secs().saturating_sub(app.snap.captured_at),
            issue_note,
            warn_note
        )
    };
    text.draw(&mut p, "Crabby Firewall", l.content.x(), 44.0, 26.0, tk.ink);
    text.draw(
        &mut p,
        &text.fit(&sub, 13.0, l.accent_btn.x() - l.content.x() - 24.0),
        l.content.x(),
        66.0,
        13.0,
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
            "Search name, port, app, action…",
            s.x() + 40.0,
            s.center().y + 5.0,
            14.0,
            tk.faint,
        );
    } else {
        text.draw(
            &mut p,
            &text.fit_tail(&clean(&app.query), 14.0, s.width() - 56.0),
            s.x() + 40.0,
            s.center().y + 5.0,
            14.0,
            tk.ink,
        );
    }
    let vis = app.visible();
    let count_label = format!("{} of {} rules", vis.len(), app.snap.rules.len());
    text.draw_right(
        &mut p,
        &count_label,
        l.table.right(),
        s.center().y + 5.0,
        13.0,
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
    let r = Rect::new(l.content.x(), 86.0, l.content.width(), 420.0);
    panel(app, p, r, radius_token(20.0));
    let cx = r.center().x;
    let cy = r.y() + 150.0;
    shield(p, cx, cy, icon_token(44.0), tk.teal, on_fill(tk.teal), true);
    text.draw_center(p, "Reading firewall state…", cx, cy + 92.0, 20.0, tk.ink);
    text.draw_center(
        p,
        "Rules appear only when a backend actually answers.",
        cx,
        cy + 120.0,
        13.0,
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
        r.x() + 140.0,
        r.y() + 36.0,
        11.0,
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
    text.draw(p, headline, r.x() + 140.0, r.y() + 70.0, 28.0, tk.ink);
    let defaults = format!(
        "{} · in: {} · out: {} · profile {}",
        st.backend.label(),
        st.default_inbound.map(|a| a.label()).unwrap_or("unknown"),
        st.default_outbound.map(|a| a.label()).unwrap_or("unknown"),
        st.profile.label()
    );
    text.draw(
        p,
        &text.fit(&defaults, 13.0, l.toggle_btn.x() - r.x() - 164.0),
        r.x() + 140.0,
        r.y() + 96.0,
        13.0,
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
    text.draw(p, "PROFILE", r.x() + 16.0, r.y() + 26.0, 11.0, tk.faint);
    let seg = Rect::new(
        l.profile_btns[0].x(),
        l.profile_btns[0].y(),
        r.width() - 32.0,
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
            13.0,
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
    for (i, line) in text
        .wrap(desc, 12.0, r.width() - 32.0)
        .iter()
        .take(2)
        .enumerate()
    {
        text.draw(
            p,
            line,
            r.x() + 16.0,
            r.y() + 96.0 + i as f32 * 16.0,
            12.0,
            tk.muted,
        );
    }

    // Rules card (counts from the view cache).
    let r = l.cards[1];
    panel(app, p, r, radius_token(18.0));
    text.draw(p, "RULES", r.x() + 16.0, r.y() + 26.0, 11.0, tk.faint);
    let cache = app.view_cache();
    let (allow, block, disabled) = (cache.allow, cache.block, cache.disabled);
    drop(cache);
    let total = app.snap.rules.len();
    text.draw(
        p,
        &total.to_string(),
        r.x() + 16.0,
        r.y() + 68.0,
        34.0,
        tk.ink,
    );
    let bx = r.x() + 16.0 + text.width(&total.to_string(), 34.0) + 22.0;
    p.circle(Point::new(bx, r.y() + 52.0), 5.0, tk.good);
    text.draw(
        p,
        &format!("{allow} allow"),
        bx + 12.0,
        r.y() + 57.0,
        13.0,
        tk.ink,
    );
    p.circle(Point::new(bx, r.y() + 76.0), 5.0, tk.danger);
    text.draw(
        p,
        &format!(
            "{block} block{}",
            if disabled > 0 {
                format!(" · {disabled} disabled")
            } else {
                String::new()
            }
        ),
        bx + 12.0,
        r.y() + 81.0,
        13.0,
        tk.ink,
    );
    // Allow/block proportion bar.
    let bar = Rect::new(r.x() + 16.0, r.bottom() - 26.0, r.width() - 32.0, 8.0);
    p.rounded_rect(bar, radius_token(4.0), tk.track);
    let denom = (allow + block).max(1) as f32;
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
        &text.fit(priv_label, 11.5, r.width() / 2.0),
        r.right() - 16.0,
        r.y() + 26.0,
        11.5,
        tk.faint,
    );
}

fn draw_table(app: &App, text: &Text, p: &mut Painter, l: &Layout, vis: &[&Rule]) {
    let tk = app.tk();
    let cols = columns(l.table);
    for (label, x) in [
        ("ACTION", cols.action_x),
        ("NAME", cols.name_x),
        ("DIRECTION", cols.dir_x),
        ("TARGET", cols.target_x),
        ("PROFILE", cols.profile_x),
        ("SOURCE / REMOTE", cols.remote_x),
    ] {
        text.draw(p, label, x, l.table_header.y() + 22.0, 11.0, tk.faint);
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
        let y = l.rows_area.y() + 2.0 + i as f32 * row_h();
        let row = Rect::new(l.table.x(), y, l.table.width() - 12.0, row_h() - 6.0);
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
        let pill = Rect::new(cols.action_x, y + 4.0, 68.0, control_token(22.0));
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
        text.draw(p, rule.action.label(), pill.x() + 22.0, base, 12.0, tk.ink);
        let display_name = if rule.enabled {
            clean(&rule.name)
        } else {
            format!("{} (disabled)", clean(&rule.name))
        };
        text.draw(
            p,
            &text.fit(&display_name, 14.0, cols.name_w),
            cols.name_x,
            base,
            14.0,
            tk.ink,
        );
        text.draw(p, rule.direction.label(), cols.dir_x, base, 13.0, tk.muted);
        text.draw(
            p,
            &text.fit(&clean(&rule.target_label()), 13.0, cols.target_w),
            cols.target_x,
            base,
            13.0,
            tk.ink,
        );
        text.draw(
            p,
            rule.profile.label(),
            cols.profile_x,
            base,
            13.0,
            tk.muted,
        );
        let remote = rule.remote.as_deref().unwrap_or("Anywhere");
        text.draw(
            p,
            &text.fit(&clean(remote), 13.0, cols.remote_w),
            cols.remote_x,
            base,
            13.0,
            tk.muted,
        );
    }
    // Summary strip under short rule lists.
    let shown = vis.len().min(page);
    let used_h = 2.0 + shown as f32 * row_h();
    if l.rows_area.height() - used_h > 40.0 {
        let cache = app.view_cache();
        let (inbound, outbound) = (cache.inbound, cache.outbound);
        drop(cache);
        let other_dir = vis.len() - inbound - outbound;
        let sy = l.table.bottom() - 18.0;
        text.draw(
            p,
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
            l.table.x() + 16.0,
            sy,
            12.5,
            tk.muted,
        );
    }
    if vis.len() > page {
        let track = Rect::new(
            l.table.right() - 8.0,
            l.rows_area.y() + 6.0,
            4.0,
            l.rows_area.height() - 12.0,
        );
        let thumb_h = (track.height() * page as f32 / vis.len() as f32).max(28.0);
        let thumb_y = track.y()
            + (track.height() - thumb_h) * app.scroll as f32 / (vis.len() - page).max(1) as f32;
        p.rounded_rect(
            Rect::new(track.x(), thumb_y, 4.0, thumb_h),
            2.0,
            tk.faint.with_alpha(140),
        );
    }
}

struct Cols {
    action_x: f32,
    name_x: f32,
    name_w: f32,
    dir_x: f32,
    target_x: f32,
    target_w: f32,
    profile_x: f32,
    remote_x: f32,
    remote_w: f32,
}

fn columns(table: Rect) -> Cols {
    let action_x = table.x() + 16.0;
    let name_x = action_x + 84.0;
    let remote_w = 190.0;
    let remote_x = table.right() - 16.0 - remote_w;
    let profile_x = remote_x - 110.0;
    let target_x = profile_x - 240.0;
    let dir_x = target_x - 110.0;
    Cols {
        action_x,
        name_x,
        name_w: (dir_x - name_x - 12.0).max(80.0),
        dir_x,
        target_x,
        target_w: 228.0,
        profile_x,
        remote_x,
        remote_w,
    }
}

fn draw_empty(app: &App, text: &Text, p: &mut Painter, l: &Layout) {
    let tk = app.tk();
    let cx = l.table.center().x;
    let cy = l.rows_area.y() + 58.0;
    if !app.snap.status.available || app.ui_state == UiState::Error {
        shield(
            p,
            cx,
            cy,
            icon_token(30.0),
            tk.warn,
            on_fill(tk.warn),
            false,
        );
        text.draw_center(
            p,
            "No firewall could be read on this machine",
            cx,
            cy + 50.0,
            17.0,
            tk.ink,
        );
        let mut y = cy + 72.0;
        for line in text.wrap(&clean(&app.snap.status.detail), 13.0, 640.0) {
            text.draw_center(p, &line, cx, y, 13.0, tk.muted);
            y += 20.0;
        }
        y += 8.0;
        for warn in app.snap.warnings.iter().take(3) {
            if warn == &app.snap.status.detail {
                continue;
            }
            for line in text.wrap(&clean(warn), 12.0, 640.0) {
                text.draw_center(p, &line, cx, y, 12.0, tk.faint);
                y += 18.0;
            }
        }
        text.draw_center(
            p,
            "Nothing is invented: rules appear only when a backend actually answers.",
            cx,
            y + 14.0,
            12.0,
            tk.faint,
        );
        // Working Refresh in the error state.
        let btn = Rect::new(cx - 70.0, y + 20.0, 140.0, control_token(36.0));
        button(app, text, p, btn, "Refresh", 1);
    } else if app.snap.rules.is_empty() && !app.snap.warnings.is_empty() {
        shield(
            p,
            cx,
            cy,
            icon_token(30.0),
            tk.warn,
            on_fill(tk.warn),
            false,
        );
        text.draw_center(
            p,
            "No rules could be read (partial snapshot)",
            cx,
            cy + 62.0,
            17.0,
            tk.ink,
        );
        let mut y = cy + 90.0;
        for warn in app.snap.warnings.iter().take(3) {
            for line in text.wrap(&clean(warn), 12.0, 640.0) {
                text.draw_center(p, &line, cx, y, 12.0, tk.muted);
                y += 18.0;
            }
        }
    } else if app.snap.rules.is_empty() {
        shield(p, cx, cy, icon_token(30.0), tk.teal, on_fill(tk.teal), true);
        text.draw_center(
            p,
            "The firewall has no rules yet",
            cx,
            cy + 62.0,
            17.0,
            tk.ink,
        );
        text.draw_center(
            p,
            "Use New rule to allow or block a port or app.",
            cx,
            cy + 90.0,
            13.0,
            tk.muted,
        );
    } else {
        text.draw_center(
            p,
            if app.query.is_empty() {
                "No rules in this profile"
            } else {
                "No rules match your search"
            },
            cx,
            cy + 40.0,
            16.0,
            tk.ink,
        );
        text.draw_center(
            p,
            "Try a port number, an action like \"block\", or clear the search.",
            cx,
            cy + 68.0,
            13.0,
            tk.muted,
        );
    }
}

/// Error-state Refresh button geometry (shared draw + click).
fn error_refresh_btn(app: &App, text: &Text, l: &Layout) -> Option<Rect> {
    if app.visible().is_empty() && (!app.snap.status.available || app.ui_state == UiState::Error) {
        let cx = l.table.center().x;
        let cy = l.rows_area.y() + 58.0;
        let mut y = cy + 72.0;
        y += text
            .wrap(&clean(&app.snap.status.detail), 13.0, 640.0)
            .len() as f32
            * 20.0;
        y += 8.0;
        for warn in app.snap.warnings.iter().take(3) {
            if warn == &app.snap.status.detail {
                continue;
            }
            y += text.wrap(&clean(warn), 12.0, 640.0).len() as f32 * 18.0;
        }
        Some(Rect::new(cx - 70.0, y + 20.0, 140.0, control_token(36.0)))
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
        &text.fit(&detail, 13.0, l.new_btn.x() - f.x() - 32.0),
        f.x() + 18.0,
        f.y() + 28.0,
        13.0,
        tk.muted,
    );
    let hint = if app.status.is_empty() {
        "Type to search · Up/Down select · N new rule · Delete removes (asks first) · F5 refresh"
            .to_string()
    } else {
        app.status.clone()
    };
    text.draw(
        p,
        &text.fit(&hint, 12.5, l.new_btn.x() - f.x() - 32.0),
        f.x() + 18.0,
        f.bottom() - 18.0,
        12.5,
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
    let x = d.x() + 28.0;
    let w = d.width() - 56.0;
    let field = |y: f32| Rect::new(x, y, w, control_token(40.0));
    let pair = |y: f32| {
        let bw = (w - 10.0) / 2.0;
        [
            Rect::new(x, y, bw, control_token(36.0)),
            Rect::new(x + bw + 10.0, y, bw, control_token(36.0)),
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
            d.right() - 28.0 - 236.0,
            d.bottom() - 58.0,
            110.0,
            control_token(38.0),
        ),
        create_btn: Rect::new(
            d.right() - 28.0 - 116.0,
            d.bottom() - 58.0,
            116.0,
            control_token(38.0),
        ),
    }
}

fn confirm_layout(d: Rect) -> (Rect, Rect) {
    (
        Rect::new(
            d.right() - 28.0 - 236.0,
            d.bottom() - 58.0,
            110.0,
            control_token(38.0),
        ),
        Rect::new(
            d.right() - 28.0 - 116.0,
            d.bottom() - 58.0,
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
        label,
        r.center().x,
        r.center().y + 5.0,
        13.0,
        if active { tk.on_accent } else { tk.ink },
    );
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
        Rect::new(d.x() + 20.0, d.y(), d.width() - 40.0, 5.0),
        2.5,
        tk.accent,
    );
    p.border(
        d,
        radius_token(16.0),
        stroke::HAIRLINE,
        tk.border.with_alpha(255),
    );

    match dialog {
        Dialog::Confirm {
            title,
            plan,
            preview_only,
            ..
        } => {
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
            text.draw(p, title, d.x() + 72.0, d.y() + 50.0, 19.0, tk.ink);
            let mut y = d.y() + 88.0;
            for line in text.wrap(&clean(plan.summary()), 14.0, d.width() - 56.0) {
                text.draw(p, &line, d.x() + 28.0, y, 14.0, tk.ink);
                y += 21.0;
            }
            y += 6.0;
            text.draw(
                p,
                "Exact command that will run:",
                d.x() + 28.0,
                y,
                12.0,
                tk.muted,
            );
            y += 10.0;
            let cmd_lines = text.wrap(&clean(&plan.display()), 13.0, d.width() - 80.0);
            let box_h = cmd_lines.len() as f32 * 20.0 + 20.0;
            let code = Rect::new(d.x() + 28.0, y, d.width() - 56.0, box_h);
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
                    code.x() + 14.0,
                    code.y() + 26.0 + i as f32 * 20.0,
                    13.0,
                    tk.ink,
                );
            }
            y += box_h + 26.0;
            for warn in plan.warnings() {
                for line in text.wrap(&clean(warn), 13.0, d.width() - 56.0) {
                    text.draw(p, &line, d.x() + 28.0, y, 13.0, tk.warn);
                    y += 19.0;
                }
            }
            if *preview_only || app.demo {
                text.draw(
                    p,
                    "Preview only — this dialog cannot run anything.",
                    d.x() + 28.0,
                    y + 2.0,
                    12.0,
                    tk.warn,
                );
                y += 20.0;
            }
            if let Some(block) = &app.audit_block {
                for line in text.wrap(block, 12.0, d.width() - 56.0) {
                    text.draw(p, &line, d.x() + 28.0, y + 2.0, 12.0, tk.warn);
                    y += 18.0;
                }
            }
            if plan.requires_privilege() && !app.snap.status.privileged {
                text.draw(
                    p,
                    match app.snap.status.backend {
                        Backend::WindowsDefender => {
                            "Needs administrator rights: Windows will prompt for elevation."
                        }
                        Backend::MacPf => "Needs admin rights: macOS will ask for your password.",
                        _ => "Needs root/admin: the OS will ask for your password (pkexec).",
                    },
                    d.x() + 28.0,
                    y + 2.0,
                    12.0,
                    tk.muted,
                );
            }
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
                if *preview_only || app.demo || app.audit_block.is_some() {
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
                "New firewall rule",
                d.x() + 28.0,
                d.y() + 42.0,
                19.0,
                tk.ink,
            );
            text.draw(
                p,
                &format!(
                    "Backend: {} · you will confirm the exact command next",
                    app.snap.status.backend.label()
                ),
                d.x() + 28.0,
                d.y() + 66.0,
                12.0,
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
                text.draw(p, labels[i], f.x(), f.y() - 8.0, 12.0, tk.muted);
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
                        hints[i],
                        f.x() + 14.0,
                        f.center().y + 5.0,
                        13.0,
                        tk.faint,
                    );
                } else {
                    text.draw(
                        p,
                        &text.fit_tail(values[i], 14.0, f.width() - 28.0),
                        f.x() + 14.0,
                        f.center().y + 5.0,
                        14.0,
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
                let mut lines = text.wrap(&clean(&form.error), 12.0, d.width() - 56.0);
                if lines.len() > 2 {
                    lines.truncate(2);
                    lines[1].push_str(" …[truncated]");
                }
                for (i, line) in lines.iter().enumerate() {
                    text.draw(
                        p,
                        line,
                        d.x() + 28.0,
                        d.bottom() - 70.0 + i as f32 * 16.0,
                        12.0,
                        tk.danger,
                    );
                }
            }
            button(app, text, p, fl.cancel_btn, "Cancel", 0);
            button(app, text, p, fl.create_btn, "Review…", 1);
        }
    }
}

// ---------- input ----------
fn click(app: &mut App, text: &Text, x: f32, y: f32, w: f32, h: f32) {
    let pt = Point::new(x, y);
    // Dialogs capture all clicks.
    if app.dialog.is_some() {
        let tall = matches!(app.dialog, Some(Dialog::NewRule(_)));
        let d = dialog_rect(w, h, tall);
        match &mut app.dialog {
            Some(Dialog::Confirm { .. }) => {
                let (cancel, confirm) = confirm_layout(d);
                if cancel.contains(pt) {
                    app.dialog = None;
                    app.status = "Cancelled — nothing was changed".into();
                } else if confirm.contains(pt) {
                    app.confirm_dialog();
                }
            }
            Some(Dialog::NewRule(form)) => {
                let fl = form_layout(d);
                for i in 0..3 {
                    if fl.fields[i].contains(pt) {
                        form.focus = i;
                        return;
                    }
                }
                if fl.mode_btns[0].contains(pt) {
                    form.app_mode = false;
                } else if fl.mode_btns[1].contains(pt) {
                    form.app_mode = true;
                } else if fl.action_btns[0].contains(pt) {
                    form.action = Action::Allow;
                } else if fl.action_btns[1].contains(pt) {
                    form.action = Action::Block;
                } else if fl.dir_btns[0].contains(pt) {
                    form.direction = Direction::Inbound;
                } else if fl.dir_btns[1].contains(pt) {
                    form.direction = Direction::Outbound;
                } else if fl.proto_btns[0].contains(pt) {
                    form.protocol = Protocol::Tcp;
                } else if fl.proto_btns[1].contains(pt) {
                    form.protocol = Protocol::Udp;
                } else if fl.profile_btns[0].contains(pt) {
                    form.profile = Profile::All;
                } else if fl.profile_btns[1].contains(pt) {
                    form.profile = Profile::Home;
                } else if fl.profile_btns[2].contains(pt) {
                    form.profile = Profile::Public;
                } else if fl.cancel_btn.contains(pt) {
                    app.dialog = None;
                } else if fl.create_btn.contains(pt) {
                    app.submit_form();
                }
            }
            None => {}
        }
        return;
    }

    let l = layout_content(w, h);
    if l.accent_btn.contains(pt) {
        app.accent = app.accent.next();
        app.status = format!("accent: {}", app.accent.name());
        return;
    }
    if let Some(btn) = error_refresh_btn(app, text, &l) {
        if btn.contains(pt) {
            app.ui_state = UiState::Ready;
            app.refresh();
            app.status = app.refreshed_status();
            return;
        }
    }
    for (i, kind) in [ThemeKind::Light, ThemeKind::Dark, ThemeKind::Glass]
        .iter()
        .enumerate()
    {
        if l.theme_btns[i].contains(pt) {
            app.theme = match kind {
                ThemeKind::Light => suite::theme_for(ThemeKind::Light),
                ThemeKind::Dark => suite::theme_for(ThemeKind::Dark),
                ThemeKind::Glass => suite::theme_for(ThemeKind::Glass),
            };
            app.save_prefs();
            return;
        }
    }
    if l.refresh_btn.contains(pt) {
        let had_confirm = matches!(app.dialog, Some(Dialog::Confirm { .. }));
        app.refresh();
        if !had_confirm {
            app.status = app.refreshed_status();
        }
        return;
    }
    for (i, prof) in [Profile::All, Profile::Home, Profile::Public]
        .iter()
        .enumerate()
    {
        if l.profile_btns[i].contains(pt) || l.sidebar_btns[i].contains(pt) {
            app.profile_filter = *prof;
            app.invalidate_cache();
            app.scroll = 0;
            if app
                .selected
                .as_ref()
                .is_some_and(|id| !app.visible().iter().any(|r| &r.id == id))
            {
                app.selected = app.visible().first().map(|r| r.id.clone());
            }
            app.save_prefs();
            return;
        }
    }
    if l.toggle_btn.contains(pt) {
        app.request_toggle();
        return;
    }
    if l.new_btn.contains(pt) {
        click_new_rule(app);
        return;
    }
    if l.delete_btn.contains(pt) {
        app.request_delete();
        return;
    }
    if l.rows_area.contains(pt) {
        let row = ((y - l.rows_area.y() - 4.0) / row_h()).floor();
        let page = visible_count(&l);
        if row >= 0.0 && (row as usize) < page {
            let idx = app.scroll + row as usize;
            let vis = app.visible();
            if let Some(rule) = vis.get(idx) {
                app.selected = Some(rule.id.clone());
            }
        }
    }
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
        || matches!(c, '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{115f}'..='\u{1160}'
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
fn clean(s: &str) -> String {
    const MAX_CLEAN_CHARS: usize = 1024;
    let mut out = String::new();
    let mut kept = 0usize;
    let mut truncated = false;
    for c in s.chars() {
        if c.is_control() || is_format_char(c) {
            continue;
        }
        if kept >= MAX_CLEAN_CHARS {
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
        out.status.detail = clean(&out.status.detail);
        let total_warnings = out.warnings.len();
        let total_rules = out.rules.len();
        out.warnings = out.warnings.iter().map(|w| clean(w)).collect();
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
            r.id = clean(&r.id);
            r.name = clean(&r.name);
            if let Some(app) = &mut r.app {
                *app = clean(app);
            }
            if let Some(remote) = &mut r.remote {
                *remote = clean(remote);
            }
            r.raw = clean(&r.raw);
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
            "{:<7} {:<24.24} {:<9} {:<28.28} {:<12} {}",
            r.action.label(),
            clean(&r.name),
            r.direction.label(),
            clean(&r.target_label()),
            r.profile.label(),
            clean(r.remote.as_deref().unwrap_or("Anywhere"))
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
            Ok(v) => Some(v),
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
    if let Some(v) = env_string("CRABBY_FW_THEME") {
        if parse_theme(&v).is_none() {
            fail("CRABBY_FW_THEME must be light, dark or glass");
        }
    }
    if let Some(v) = env_string("CRABBY_FW_LOCALE") {
        if bundle::Locale::parse(&v).is_none() {
            fail("CRABBY_FW_LOCALE is not a recognised locale");
        }
    }
    if let Some(v) = env_string("CRABBY_FW_ACCENT") {
        if AccentChoice::parse(&v).is_none() {
            fail("CRABBY_FW_ACCENT must be coral, teal, navy or amber");
        }
    }
    if let Some(v) = env_string("CRABBY_FW_RENDER_SIZE") {
        if parse_render_size(&v).is_none() {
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
                    clean(&e.action),
                    clean(&e.direction),
                    clean(e.src.as_deref().unwrap_or("?")),
                    clean(e.dst.as_deref().unwrap_or("?")),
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
    // Demo/render runs are hermetic: real prefs never leak into them.
    let (prefs, prefs_load_error) = if demo || render_path.is_some() {
        (bundle::Prefs::default(), None)
    } else {
        match bundle::Prefs::load_checked() {
            Ok(p) => (p, None),
            Err(e) => (bundle::Prefs::default(), Some(e)),
        }
    };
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
    app.accent = env_string("CRABBY_FW_ACCENT")
        .and_then(|v| AccentChoice::parse(&v))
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
        let (w, h) = env_string("CRABBY_FW_RENDER_SIZE")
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
                    (pt.x - 220.0) as i32,
                    (pt.y - 40.0) as i32,
                    440,
                    80,
                ));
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
        match window.next_event(wait) {
            Some(Event::Close) => break,
            Some(Event::Resize { width, height }) => {
                w = width;
                h = height;
                retained = None;
                pending.request_full();
            }
            Some(Event::MouseMove { x, y, .. }) => {
                let old = app.hover;
                hover_prev = old;
                app.hover = Point::new(x as f32, y as f32);
                if app.dialog.is_none() {
                    for pt in [old, app.hover] {
                        damage.add_rect(DamageRect::new(
                            (pt.x - 220.0) as i32,
                            (pt.y - 40.0) as i32,
                            440,
                            80,
                        ));
                    }
                    pending.invalidate_region();
                }
            }
            Some(Event::MouseDown {
                x,
                y,
                button: MouseButton::Left,
                ..
            }) => {
                click(&mut app, &text, x as f32, y as f32, w as f32, h as f32);
                pending.request_full();
            }
            Some(Event::Wheel { delta_y, .. }) => {
                pending.request_full();
                if app.dialog.is_none() {
                    let page = visible_count(&layout_content(w as f32, h as f32));
                    let n = app.visible().len();
                    let max_scroll = n.saturating_sub(page);
                    let step = (delta_y * 3.0).round() as i32;
                    app.scroll = (app.scroll as i32 + step).clamp(0, max_scroll as i32) as usize;
                }
            }
            Some(Event::Text(s)) => {
                pending.request_full();
                // Over-cap or control/format input is rejected
                // whole and visibly: silently truncating a paste
                // would leave a different rule/search than typed.
                let bad_input = s.chars().any(|c| c.is_control() || is_format_char(c));
                if let Some(Dialog::NewRule(form)) = &mut app.dialog {
                    if bad_input {
                        form.error =
                            "Input rejected: control/format characters are not allowed; field unchanged"
                                .into();
                    } else if form.field_mut().len() + s.len() > 1024 {
                        form.error =
                            "Input rejected: field limit is 1024 bytes; field unchanged".into();
                    } else {
                        form.field_mut().push_str(&s);
                    }
                } else if app.dialog.is_none() {
                    // 'n' opens the new-rule form only from an empty search,
                    // so searching for "nginx" still works.
                    if s == "n" && app.query.is_empty() {
                        click_new_rule(&mut app);
                    } else if bad_input {
                        app.status =
                            "Search input rejected: control/format characters are not allowed; search unchanged"
                                .into();
                    } else if app.query.len() + s.len() > 512 {
                        app.status =
                            "Search input rejected: limit is 512 bytes; search unchanged".into();
                    } else {
                        app.query.push_str(&s);
                        app.invalidate_cache();
                        app.scroll = 0;
                        app.revalidate_selection();
                    }
                }
            }
            Some(Event::Key {
                key,
                pressed: true,
                modifiers,
            }) => {
                pending.request_full();
                let page = visible_count(&layout_content(w as f32, h as f32));
                match key {
                    Key::Escape => {
                        if app.dialog.is_some() {
                            app.dialog = None;
                            app.status = "Cancelled — nothing was changed".into();
                        } else {
                            app.query.clear();
                            app.invalidate_cache();
                            app.scroll = 0;
                            app.revalidate_selection();
                        }
                    }
                    Key::Backspace => {
                        if let Some(Dialog::NewRule(form)) = &mut app.dialog {
                            form.field_mut().pop();
                        } else if app.dialog.is_none() {
                            app.query.pop();
                            app.invalidate_cache();
                            app.scroll = 0;
                            app.revalidate_selection();
                        }
                    }
                    Key::Tab => {
                        if let Some(Dialog::NewRule(form)) = &mut app.dialog {
                            form.focus = (form.focus + 1) % 3;
                        }
                    }
                    Key::Enter if !modifiers.ctrl && !modifiers.alt && !modifiers.meta => {
                        if matches!(app.dialog, Some(Dialog::NewRule(_))) {
                            app.submit_form();
                        }
                        // Confirm dialogs deliberately require a click:
                        // Enter must never delete a firewall rule, so
                        // Enter auto-repeat cannot confirm either.
                    }
                    Key::Down if app.dialog.is_none() => app.move_selection(1, page),
                    Key::Up if app.dialog.is_none() => app.move_selection(-1, page),
                    Key::PageDown if app.dialog.is_none() => app.move_selection(page as i32, page),
                    Key::PageUp if app.dialog.is_none() => app.move_selection(-(page as i32), page),
                    Key::Delete
                        if app.dialog.is_none()
                            && !modifiers.ctrl
                            && !modifiers.alt
                            && !modifiers.meta =>
                    {
                        app.request_delete()
                    }
                    Key::F(5) if !modifiers.ctrl && !modifiers.alt && !modifiers.meta => {
                        // Refresh cancels an open confirmation
                        // (see replace_snapshot); keep that
                        // status instead of overwriting it.
                        let had_confirm = matches!(app.dialog, Some(Dialog::Confirm { .. }));
                        app.refresh();
                        if !had_confirm {
                            app.status = app.refreshed_status();
                        }
                    }
                    Key::Char('r') if modifiers.primary() => {
                        let had_confirm = matches!(app.dialog, Some(Dialog::Confirm { .. }));
                        app.refresh();
                        if !had_confirm {
                            app.status = app.refreshed_status();
                        }
                    }
                    _ => {}
                }
            }
            _ => {}
        }
        // A confirmation left open past its TTL cancels itself
        // visibly, even without further input.
        let had_dialog = app.dialog.is_some();
        app.expire_confirmation();
        if had_dialog && app.dialog.is_none() {
            pending.request_full();
        }
        if last_tick.elapsed() >= Duration::from_secs(1) {
            last_tick = Instant::now();
            pending.request_full();
        }
        if pending.dirty {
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
    if let (Some(pa), Some(pb)) = (a.parent(), b.parent()) {
        if let (Ok(ca), Ok(cb)) = (std::fs::canonicalize(pa), std::fs::canonicalize(pb)) {
            if ca == cb && a.file_name() == b.file_name() {
                return true;
            }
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
            assert_eq!(tk.sidebar_muted, Color::WHITE.with_alpha(172));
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
