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

use std::cell::RefCell;
use std::collections::HashMap;
use std::time::Duration;

use crabby_firewall::*;
use crabby_suite_ui::chrome as suite;
use crabby_text::{AlphaBitmap, Font};
use foundation::{Color, Point, Rect};
use platform::{create_window, Event, Key, MouseButton, WindowConfig};
use render::{Framebuffer, Painter};
use ui::{Theme, ThemeKind};

const BRAND: Color = Color::rgb(0xf0, 0x64, 0x23);
const GREEN: Color = Color::rgb(0x1f, 0x9d, 0x55);
const RED: Color = Color::rgb(0xdc, 0x26, 0x26);
const AMBER: Color = Color::rgb(0xd9, 0x77, 0x06);
/// Density-scaled (was const 36.0 at 100%).
fn row_h() -> f32 {
    36.0 / 40.0 * crabby_suite_ui::density_metrics().row_h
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
        for word in s.split_whitespace() {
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
        lines
    }
}

// ---------- app state ----------
enum Dialog {
    Confirm { title: String, plan: PlannedCommand },
    NewRule(Form),
}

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
    status: String,
    dialog: Option<Dialog>,
    locale: bundle::Locale,
    /// Hash-chained audit of confirmed actions, persisted across
    /// runs (loaded on start, saved on action; demo never touches it).
    audit: AgentSession,
    audit_load_failed: bool,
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
        };
        if !demo {
            if let Some(path) = bundle::audit_path() {
                if path.exists() {
                    match bundle::load_audit_checkpoint(&path)
                        .and_then(|(e, d, s, h)| app.audit.restore_audit(e, d, s, h))
                    {
                        Ok(()) => {}
                        Err(e) => {
                            // Never clobber a log that failed
                            // verification; surface it and skip saves.
                            app.audit_load_failed = true;
                            app.status = format!("Audit log not loaded ({e}); saves disabled");
                        }
                    }
                }
            }
        }
        app.refresh();
        app
    }
    fn refresh(&mut self) {
        self.snap = if self.demo {
            demo_snapshot()
        } else {
            detect_snapshot()
        };
        if let Some(id) = &self.selected {
            if self.snap.get(id).is_none() {
                self.selected = None;
            }
        }
        if self.selected.is_none() {
            self.selected = self.visible().first().map(|r| r.id.clone());
        }
    }
    fn visible(&self) -> Vec<&Rule> {
        self.snap
            .search(&self.query)
            .into_iter()
            .filter(|r| {
                self.profile_filter == Profile::All
                    || r.profile == self.profile_filter
                    || r.profile == Profile::All
            })
            .collect()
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
    fn save_prefs(&self) {
        if self.demo {
            return;
        }
        let theme = match self.theme.kind {
            ThemeKind::Light => "light",
            ThemeKind::Dark => "dark",
            ThemeKind::Glass => "glass",
        };
        let _ = bundle::Prefs {
            theme: theme.into(),
            profile: self.profile_filter,
            locale: self.locale,
        }
        .save();
    }
    fn request_delete(&mut self) {
        let Some(rule) = self.selected_rule().cloned() else {
            self.status = "Select a rule first".into();
            return;
        };
        if self.demo {
            self.status = "Demo data: deletion is disabled".into();
            return;
        }
        match plan_delete(&rule) {
            Ok(plan) => {
                self.dialog = Some(Dialog::Confirm {
                    title: "Delete this rule?".into(),
                    plan,
                });
            }
            Err(e) => self.status = e,
        }
    }
    fn request_toggle(&mut self) {
        if self.demo {
            self.status = "Demo data: toggling is disabled".into();
            return;
        }
        let enabled = self.snap.status.enabled != Some(true);
        match plan_set_enabled(self.snap.status.backend, enabled) {
            Ok(plan) => {
                self.dialog = Some(Dialog::Confirm {
                    title: if enabled {
                        "Turn firewall on?".into()
                    } else {
                        "Turn firewall OFF?".into()
                    },
                    plan,
                });
            }
            Err(e) => self.status = e,
        }
    }
    fn submit_form(&mut self) {
        let Some(Dialog::NewRule(form)) = &self.dialog else {
            return;
        };
        if self.demo {
            self.status = "Demo data: rule creation is disabled".into();
            return;
        }
        let backend = self.snap.status.backend;
        let planned = form.to_rule(backend).and_then(|r| {
            let mut plan = plan_create(&r, backend)?;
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
            Ok(plan) => {
                self.dialog = Some(Dialog::Confirm {
                    title: "Create this rule?".into(),
                    plan,
                });
            }
            Err(e) => {
                if let Some(Dialog::NewRule(form)) = &mut self.dialog {
                    form.error = e;
                }
            }
        }
    }
    fn confirm_dialog(&mut self) {
        let Some(Dialog::Confirm { plan, .. }) = self.dialog.take() else {
            return;
        };
        let result = execute_plan(&plan, true);
        let mut audit_save_error: Option<String> = None;
        if !self.demo {
            let (outcome, detail) = match &result {
                Ok(msg) => ("executed", msg.as_str()),
                Err(e) => ("failed", e.as_str()),
            };
            self.audit
                .record_external("firewall.execute_plan", plan.summary(), outcome, detail);
            if !self.audit_load_failed {
                if let Some(path) = bundle::audit_path() {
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
        }
        self.status = match result {
            Ok(msg) => msg,
            Err(e) => e,
        };
        if let Some(e) = audit_save_error {
            self.status = format!("{} (audit log NOT saved: {e})", self.status);
        }
        self.refresh();
    }
}

// ---------- layout (shared by draw + click) ----------
struct Layout {
    theme_btns: [Rect; 3],
    refresh_btn: Rect,
    cards: [Rect; 3],
    profile_btns: [Rect; 3], // All / Home / Public inside card 2
    toggle_btn: Rect,
    search: Rect,
    table: Rect,
    header: Rect,
    rows_area: Rect,
    footer: Rect,
    new_btn: Rect,
    delete_btn: Rect,
}

fn layout(w: f32, h: f32) -> Layout {
    let pad = 24.0;
    let refresh_btn = Rect::new(w - pad - 92.0, 20.0, 92.0, 36.0);
    let tx = refresh_btn.x() - 12.0 - 64.0 * 3.0;
    let theme_btns = [
        Rect::new(tx, 20.0, 64.0, 36.0),
        Rect::new(tx + 64.0, 20.0, 64.0, 36.0),
        Rect::new(tx + 128.0, 20.0, 64.0, 36.0),
    ];
    let card_y = 84.0;
    let card_h = 118.0;
    let card_w = (w - pad * 2.0 - 24.0) / 3.0;
    let cards = [
        Rect::new(pad, card_y, card_w, card_h),
        Rect::new(pad + card_w + 12.0, card_y, card_w, card_h),
        Rect::new(pad + (card_w + 12.0) * 2.0, card_y, card_w, card_h),
    ];
    let seg_w = (cards[1].width() - 32.0) / 3.0;
    let profile_btns = [
        Rect::new(cards[1].x() + 16.0, cards[1].y() + 44.0, seg_w, 32.0),
        Rect::new(
            cards[1].x() + 16.0 + seg_w,
            cards[1].y() + 44.0,
            seg_w,
            32.0,
        ),
        Rect::new(
            cards[1].x() + 16.0 + seg_w * 2.0,
            cards[1].y() + 44.0,
            seg_w,
            32.0,
        ),
    ];
    let toggle_btn = Rect::new(
        cards[0].right() - 116.0,
        cards[0].bottom() - 48.0,
        100.0,
        34.0,
    );
    let search = Rect::new(pad, card_y + card_h + 16.0, 380.0, 38.0);
    let footer_h = 84.0;
    let table_y = search.bottom() + 14.0;
    let table = Rect::new(pad, table_y, w - pad * 2.0, h - table_y - footer_h - 16.0);
    let header = Rect::new(table.x(), table.y(), table.width(), 34.0);
    let rows_area = Rect::new(
        table.x(),
        table.y() + 34.0,
        table.width(),
        table.height() - 34.0,
    );
    let footer = Rect::new(pad, h - footer_h - 8.0, w - pad * 2.0, footer_h);
    let delete_btn = Rect::new(footer.right() - 132.0, footer.bottom() - 42.0, 132.0, 38.0);
    let new_btn = Rect::new(
        delete_btn.x() - 12.0 - 132.0,
        footer.bottom() - 42.0,
        132.0,
        38.0,
    );
    Layout {
        theme_btns,
        refresh_btn,
        cards,
        profile_btns,
        toggle_btn,
        search,
        table,
        header,
        rows_area,
        footer,
        new_btn,
        delete_btn,
    }
}

fn visible_count(l: &Layout) -> usize {
    ((l.rows_area.height() / row_h()).floor() as usize).max(1)
}

/// Dialog geometry (opaque modal, centered).
fn dialog_rect(w: f32, h: f32, tall: bool) -> Rect {
    let dw = 560.0_f32.min(w - 48.0);
    let dh = (if tall { 560.0f32 } else { 340.0f32 }).min(h - 48.0);
    Rect::new((w - dw) / 2.0, (h - dh) / 2.0, dw, dh)
}

// ---------- drawing ----------
fn panel(app: &App, p: &mut Painter, r: Rect, radius: f32) {
    let t = &app.theme;
    if t.is_glass() {
        p.shadow(
            r,
            radius,
            Point::new(0.0, 6.0),
            18.0,
            Color::BLACK.with_alpha(90),
        );
        p.glass_panel(r, radius, t.content, 6.0);
    } else {
        p.rounded_rect(r, radius, t.content);
    }
    p.border(r, radius, 1.0, t.border);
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
    // kind: 0 normal, 1 primary/brand, 2 danger outline, 3 disabled
    let t = &app.theme;
    let hover = r.contains(app.hover) && kind != 3;
    let pal = suite::palette(t.kind);
    let style = match kind {
        1 => suite::Btn::Accent,
        2 => suite::Btn::Danger,
        3 => suite::Btn::Disabled,
        _ => suite::Btn::Normal,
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
    text.draw_center(p, label, r.center().x, r.center().y + 5.0, 14.0, ink);
}

fn action_color(a: Action) -> Color {
    match a {
        Action::Allow => GREEN,
        Action::Block => RED,
        Action::Limit => AMBER,
        Action::Log => Color::rgb(0x6b, 0x72, 0x80),
    }
}

fn draw(app: &App, text: &Text, fb: &mut Framebuffer, w: f32, h: f32, scale: f32) {
    let t = &app.theme;
    let l = layout(w, h);
    let mut p = Painter::new(fb);
    p.set_scale(scale);

    suite::draw_background(&mut p, w, h, t.kind, &suite::palette(t.kind));

    // OS header band (shared suite chrome) drawn after subtitle below.
    let findings = crabby_firewall::analysis::analyze_rules(&app.snap.rules);
    let issue_note = if findings.is_empty() {
        String::new()
    } else {
        format!(
            " · {} rule issue{} (shadowed/conflicting, analysis only)",
            findings.len(),
            if findings.len() == 1 { "" } else { "s" }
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
            "{} · {}{}",
            app.snap.status.backend.label(),
            app.snap.status.detail,
            issue_note
        )
    };

    suite::draw_os_header(
        &mut p,
        w,
        "Crabby Firewall",
        &sub,
        t.kind,
        &suite::palette(t.kind),
        l.theme_btns,
        l.refresh_btn,
        l.refresh_btn.contains(app.hover),
        &|p, s, x, y, size, c| text.draw(p, s, x, y, size, c),
        &|s, size| text.width(s, size),
    );

    draw_cards(app, text, &mut p, &l);

    // Search.
    let s = l.search;
    suite::field_surface(&mut p, s, &suite::palette(t.kind), false);
    p.circle_border(
        Point::new(s.x() + 20.0, s.center().y - 2.0),
        6.0,
        1.8,
        t.text_faint,
    );
    p.line(
        Point::new(s.x() + 24.5, s.center().y + 2.5),
        Point::new(s.x() + 29.0, s.center().y + 7.0),
        1.8,
        t.text_faint,
    );
    if app.query.is_empty() {
        text.draw(
            &mut p,
            "Search name, port, app, action…",
            s.x() + 38.0,
            s.center().y + 5.0,
            14.0,
            t.text_faint,
        );
    } else {
        text.draw(
            &mut p,
            &text.fit(&app.query, 14.0, s.width() - 52.0),
            s.x() + 38.0,
            s.center().y + 5.0,
            14.0,
            t.text,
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
        t.text_muted,
    );

    draw_table(app, text, &mut p, &l, &vis);
    draw_footer(app, text, &mut p, &l);

    if let Some(dialog) = &app.dialog {
        draw_dialog(app, text, &mut p, w, h, dialog);
    }
}

fn draw_cards(app: &App, text: &Text, p: &mut Painter, l: &Layout) {
    let t = &app.theme;
    let st = &app.snap.status;

    // Status card.
    let r = l.cards[0];
    panel(app, p, r, t.radius_lg);
    text.draw(p, "STATUS", r.x() + 16.0, r.y() + 26.0, 12.0, t.text_muted);
    let (fill, ok) = match (st.available, st.enabled) {
        (true, Some(true)) => (GREEN, true),
        (true, Some(false)) => (RED, false),
        _ => (AMBER, false),
    };
    shield(p, r.x() + 34.0, r.y() + 62.0, 17.0, fill, Color::WHITE, ok);
    let headline = if st.available && st.enabled == Some(true) {
        "Firewall is on"
    } else if st.available && st.enabled == Some(false) {
        "Firewall is OFF"
    } else if st.available {
        "Firewall present"
    } else {
        "Status unavailable"
    };
    text.draw(p, headline, r.x() + 62.0, r.y() + 58.0, 19.0, t.text);
    let defaults = format!(
        "in: {} · out: {}",
        st.default_inbound.map(|a| a.label()).unwrap_or("unknown"),
        st.default_outbound.map(|a| a.label()).unwrap_or("unknown")
    );
    text.draw(
        p,
        &text.fit(&defaults, 12.0, r.width() - 78.0),
        r.x() + 62.0,
        r.y() + 78.0,
        12.0,
        t.text_muted,
    );
    let can_toggle = st.available
        && matches!(
            st.backend,
            Backend::Ufw | Backend::WindowsDefender | Backend::MacPf
        );
    button(
        app,
        text,
        p,
        l.toggle_btn,
        if st.enabled == Some(true) {
            "Turn off"
        } else {
            "Turn on"
        },
        if can_toggle { 0 } else { 3 },
    );
    text.draw(
        p,
        &text.fit(st.backend.label(), 12.0, l.toggle_btn.x() - r.x() - 24.0),
        r.x() + 16.0,
        r.bottom() - 18.0,
        12.0,
        t.text_faint,
    );

    // Profile card.
    let r = l.cards[1];
    panel(app, p, r, t.radius_lg);
    text.draw(p, "PROFILE", r.x() + 16.0, r.y() + 26.0, 12.0, t.text_muted);
    let seg = Rect::new(
        l.profile_btns[0].x(),
        l.profile_btns[0].y(),
        r.width() - 32.0,
        32.0,
    );
    p.rounded_rect(seg, 9.0, t.control);
    p.border(seg, 9.0, 1.0, t.border);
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
                7.0,
                if t.is_glass() { BRAND } else { t.accent },
            );
        }
        let col = if app.profile_filter == *prof {
            Color::WHITE
        } else {
            t.text_muted
        };
        text.draw_center(p, label, b.center().x, b.center().y + 5.0, 13.0, col);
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
            t.text_muted,
        );
    }

    // Rules card.
    let r = l.cards[2];
    panel(app, p, r, t.radius_lg);
    text.draw(p, "RULES", r.x() + 16.0, r.y() + 26.0, 12.0, t.text_muted);
    let (total, allow, block) = app.snap.counts();
    text.draw(
        p,
        &total.to_string(),
        r.x() + 16.0,
        r.y() + 66.0,
        32.0,
        t.text,
    );
    let bx = r.x() + 16.0 + text.width(&total.to_string(), 32.0) + 18.0;
    p.circle(Point::new(bx, r.y() + 52.0), 5.0, GREEN);
    text.draw(
        p,
        &format!("{allow} allow"),
        bx + 12.0,
        r.y() + 57.0,
        13.0,
        t.text,
    );
    p.circle(Point::new(bx, r.y() + 76.0), 5.0, RED);
    text.draw(
        p,
        &format!("{block} block"),
        bx + 12.0,
        r.y() + 81.0,
        13.0,
        t.text,
    );
    let priv_label = if st.privileged {
        "Running with root/admin rights"
    } else {
        "Not elevated: changes ask for root/admin"
    };
    text.draw(
        p,
        &text.fit(priv_label, 12.0, r.width() - 32.0),
        r.x() + 16.0,
        r.bottom() - 14.0,
        12.0,
        t.text_faint,
    );
}

fn draw_table(app: &App, text: &Text, p: &mut Painter, l: &Layout, vis: &[&Rule]) {
    let t = &app.theme;
    panel(app, p, l.table, t.radius_lg);
    // Header.
    let cols = columns(l.table);
    for (label, x) in [
        ("ACTION", cols.action_x),
        ("NAME", cols.name_x),
        ("DIRECTION", cols.dir_x),
        ("TARGET", cols.target_x),
        ("PROFILE", cols.profile_x),
        ("SOURCE / REMOTE", cols.remote_x),
    ] {
        text.draw(p, label, x, l.header.y() + 22.0, 11.0, t.text_faint);
    }
    p.line(
        Point::new(l.table.x() + 12.0, l.header.bottom()),
        Point::new(l.table.right() - 12.0, l.header.bottom()),
        1.0,
        t.border,
    );

    if vis.is_empty() {
        draw_empty(app, text, p, l);
        return;
    }
    let page = visible_count(l);
    for (i, rule) in vis.iter().skip(app.scroll).take(page).enumerate() {
        let y = l.rows_area.y() + 4.0 + i as f32 * row_h();
        let row = Rect::new(l.table.x() + 8.0, y, l.table.width() - 16.0, row_h() - 4.0);
        let selected = app.selected.as_deref() == Some(rule.id.as_str());
        suite::list_row(
            p,
            row,
            &suite::palette(t.kind),
            row.contains(app.hover) && app.dialog.is_none(),
            selected,
        );
        let base = y + row_h() / 2.0 + 4.0;
        // Action pill.
        let pill = Rect::new(cols.action_x, y + 5.0, 64.0, 22.0);
        p.rounded_rect(
            pill,
            11.0,
            action_color(rule.action).with_alpha(if t.is_dark() { 64 } else { 36 }),
        );
        p.circle(
            Point::new(pill.x() + 13.0, pill.center().y),
            4.0,
            action_color(rule.action),
        );
        text.draw(p, rule.action.label(), pill.x() + 22.0, base, 12.0, t.text);
        text.draw(
            p,
            &text.fit(&rule.name, 14.0, cols.name_w),
            cols.name_x,
            base,
            14.0,
            t.text,
        );
        text.draw(
            p,
            rule.direction.label(),
            cols.dir_x,
            base,
            13.0,
            t.text_muted,
        );
        text.draw(
            p,
            &text.fit(&rule.target_label(), 13.0, cols.target_w),
            cols.target_x,
            base,
            13.0,
            t.text,
        );
        text.draw(
            p,
            rule.profile.label(),
            cols.profile_x,
            base,
            13.0,
            t.text_muted,
        );
        let remote = rule.remote.as_deref().unwrap_or("Anywhere");
        text.draw(
            p,
            &text.fit(remote, 13.0, cols.remote_w),
            cols.remote_x,
            base,
            13.0,
            t.text_muted,
        );
    }
    // Summary strip in the unused table space (short rule lists
    // otherwise leave a large blank panel): direction/profile
    // counts for the visible rules, pinned to the table foot.
    let shown = vis.len().min(page);
    let used_h = 4.0 + shown as f32 * row_h();
    if l.rows_area.height() - used_h > 36.0 {
        let inbound = vis
            .iter()
            .filter(|r| r.direction.label() == "Inbound")
            .count();
        let outbound = vis.len() - inbound;
        let sy = l.table.bottom() - 46.0;
        p.line(
            Point::new(l.table.x() + 12.0, sy - 18.0),
            Point::new(l.table.right() - 12.0, sy - 18.0),
            1.0,
            t.border,
        );
        text.draw(
            p,
            &format!(
                "{} inbound  ·  {} outbound  ·  changes ask for root/admin before anything runs",
                inbound, outbound
            ),
            l.table.x() + 16.0,
            sy,
            12.5,
            t.text_muted,
        );
    }
    // Scrollbar thumb.
    if vis.len() > page {
        let track = Rect::new(
            l.table.right() - 10.0,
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
            t.text_faint.with_alpha(140),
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
    let name_x = action_x + 80.0;
    let remote_w = 180.0;
    let remote_x = table.right() - 16.0 - remote_w;
    let profile_x = remote_x - 110.0;
    let target_x = profile_x - 230.0;
    let dir_x = target_x - 110.0;
    Cols {
        action_x,
        name_x,
        name_w: (dir_x - name_x - 12.0).max(80.0),
        dir_x,
        target_x,
        target_w: 218.0,
        profile_x,
        remote_x,
        remote_w,
    }
}

fn draw_empty(app: &App, text: &Text, p: &mut Painter, l: &Layout) {
    let t = &app.theme;
    let cx = l.table.center().x;
    let cy = l.rows_area.y() + 92.0;
    if !app.snap.status.available {
        shield(p, cx, cy, 30.0, AMBER, Color::WHITE, false);
        text.draw_center(
            p,
            "No firewall could be read on this machine",
            cx,
            cy + 62.0,
            17.0,
            t.text,
        );
        let mut y = cy + 90.0;
        for line in text.wrap(&app.snap.status.detail, 13.0, 640.0) {
            text.draw_center(p, &line, cx, y, 13.0, t.text_muted);
            y += 20.0;
        }
        y += 8.0;
        for warn in app.snap.warnings.iter().take(3) {
            if warn == &app.snap.status.detail {
                continue;
            }
            for line in text.wrap(warn, 12.0, 640.0) {
                text.draw_center(p, &line, cx, y, 12.0, t.text_faint);
                y += 18.0;
            }
        }
        text.draw_center(
            p,
            "Nothing is invented: rules appear only when a backend actually answers.",
            cx,
            y + 14.0,
            12.0,
            t.text_faint,
        );
    } else if app.snap.rules.is_empty() {
        shield(p, cx, cy, 30.0, AMBER, Color::WHITE, true);
        text.draw_center(
            p,
            "The firewall has no rules yet",
            cx,
            cy + 62.0,
            17.0,
            t.text,
        );
        text.draw_center(
            p,
            "Use New rule to allow or block a port or app.",
            cx,
            cy + 90.0,
            13.0,
            t.text_muted,
        );
    } else {
        text.draw_center(p, "No rules match your search", cx, cy + 40.0, 16.0, t.text);
        text.draw_center(
            p,
            "Try a port number, an action like \"block\", or clear the search.",
            cx,
            cy + 68.0,
            13.0,
            t.text_muted,
        );
    }
}

fn draw_footer(app: &App, text: &Text, p: &mut Painter, l: &Layout) {
    let t = &app.theme;
    let f = l.footer;
    let detail = match app.selected_rule() {
        Some(r) => {
            let raw = if r.raw.is_empty() {
                r.target_label()
            } else {
                r.raw.clone()
            };
            format!(
                "{} · {} {} · {}",
                r.name,
                r.action.label(),
                r.direction.label().to_ascii_lowercase(),
                raw
            )
        }
        None => "Select a rule to see its exact backend line.".to_string(),
    };
    text.draw(
        p,
        &text.fit(&detail, 13.0, f.width()),
        f.x(),
        f.y() + 18.0,
        13.0,
        t.text_muted,
    );
    let hint = if app.status.is_empty() {
        "Type to search · Up/Down select · N new rule · Delete removes (asks first) · F5 refresh"
            .to_string()
    } else {
        app.status.clone()
    };
    text.draw(
        p,
        &text.fit(&hint, 13.0, l.new_btn.x() - f.x() - 16.0),
        f.x(),
        f.bottom() - 18.0,
        13.0,
        if app.status.is_empty() {
            t.text_faint
        } else {
            t.text
        },
    );
    button(
        app,
        text,
        p,
        l.new_btn,
        &format!("+  {}", bundle::t(app.locale, "new_rule")),
        1,
    );
    button(
        app,
        text,
        p,
        l.delete_btn,
        bundle::t(app.locale, "delete_rule"),
        if app.selected.is_some() { 2 } else { 3 },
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
    let field = |y: f32| Rect::new(x, y, w, 40.0);
    let pair = |y: f32| {
        let bw = (w - 10.0) / 2.0;
        [
            Rect::new(x, y, bw, 36.0),
            Rect::new(x + bw + 10.0, y, bw, 36.0),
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
            Rect::new(x, d.y() + 444.0, seg_w, 32.0),
            Rect::new(x + seg_w, d.y() + 444.0, seg_w, 32.0),
            Rect::new(x + seg_w * 2.0, d.y() + 444.0, seg_w, 32.0),
        ],
        cancel_btn: Rect::new(d.right() - 28.0 - 236.0, d.bottom() - 58.0, 110.0, 38.0),
        create_btn: Rect::new(d.right() - 28.0 - 116.0, d.bottom() - 58.0, 116.0, 38.0),
    }
}

fn confirm_layout(d: Rect) -> (Rect, Rect) {
    (
        Rect::new(d.right() - 28.0 - 236.0, d.bottom() - 58.0, 110.0, 38.0),
        Rect::new(d.right() - 28.0 - 116.0, d.bottom() - 58.0, 116.0, 38.0),
    )
}

fn seg_button(app: &App, text: &Text, p: &mut Painter, r: Rect, label: &str, active: bool) {
    let t = &app.theme;
    // Dialog surfaces are opaque; use solid fills derived from theme.
    let base = if t.is_dark() {
        Color::rgb(0x2d, 0x2d, 0x2d)
    } else {
        Color::rgb(0xf0, 0xf0, 0xf0)
    };
    p.rounded_rect(r, 9.0, if active { BRAND } else { base });
    if !active {
        p.border(r, 9.0, 1.0, t.border.with_alpha(255));
    }
    text.draw_center(
        p,
        label,
        r.center().x,
        r.center().y + 5.0,
        13.0,
        if active { Color::WHITE } else { t.text },
    );
}

fn draw_dialog(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32, dialog: &Dialog) {
    let t = &app.theme;
    // Dim backdrop, then a fully opaque card: table text must never
    // bleed through a confirmation that changes the firewall.
    p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::BLACK.with_alpha(120));
    let tall = matches!(dialog, Dialog::NewRule(_));
    let d = dialog_rect(w, h, tall);
    p.shadow(
        d,
        16.0,
        Point::new(0.0, 10.0),
        28.0,
        Color::BLACK.with_alpha(140),
    );
    p.rounded_rect(d, 16.0, t.dialog_surface());
    p.border(d, 16.0, 1.0, t.border.with_alpha(255));

    match dialog {
        Dialog::Confirm { title, plan } => {
            shield(
                p,
                d.x() + 44.0,
                d.y() + 44.0,
                16.0,
                if plan.destructive() { RED } else { BRAND },
                Color::WHITE,
                !plan.destructive(),
            );
            text.draw(p, title, d.x() + 72.0, d.y() + 50.0, 19.0, t.text);
            let mut y = d.y() + 88.0;
            for line in text.wrap(plan.summary(), 14.0, d.width() - 56.0) {
                text.draw(p, &line, d.x() + 28.0, y, 14.0, t.text);
                y += 21.0;
            }
            y += 6.0;
            text.draw(
                p,
                "Exact command that will run:",
                d.x() + 28.0,
                y,
                12.0,
                t.text_muted,
            );
            y += 10.0;
            let cmd_lines = text.wrap(&plan.display(), 13.0, d.width() - 80.0);
            let box_h = cmd_lines.len() as f32 * 20.0 + 20.0;
            let code = Rect::new(d.x() + 28.0, y, d.width() - 56.0, box_h);
            p.rounded_rect(
                code,
                10.0,
                if t.is_dark() {
                    Color::rgb(0x14, 0x14, 0x14)
                } else {
                    Color::rgb(0xee, 0xee, 0xee)
                },
            );
            p.border(code, 10.0, 1.0, t.border.with_alpha(255));
            for (i, line) in cmd_lines.iter().enumerate() {
                text.draw(
                    p,
                    line,
                    code.x() + 14.0,
                    code.y() + 26.0 + i as f32 * 20.0,
                    13.0,
                    t.text,
                );
            }
            y += box_h + 26.0;
            for warn in plan.warnings() {
                for line in text.wrap(warn, 13.0, d.width() - 56.0) {
                    text.draw(p, &line, d.x() + 28.0, y, 13.0, AMBER);
                    y += 19.0;
                }
            }
            if plan.requires_privilege() && !app.snap.status.privileged {
                text.draw(
                    p,
                    "Needs root/admin: the OS will ask for your password (pkexec).",
                    d.x() + 28.0,
                    y + 2.0,
                    12.0,
                    t.text_muted,
                );
            }
            let (cancel, confirm) = confirm_layout(d);
            button(app, text, p, cancel, "Cancel", 0);
            button(
                app,
                text,
                p,
                confirm,
                "Confirm",
                if plan.destructive() { 2 } else { 1 },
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
                t.text,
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
                t.text_muted,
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
                text.draw(p, labels[i], f.x(), f.y() - 8.0, 12.0, t.text_muted);
                let fill = if t.is_dark() {
                    Color::rgb(0x22, 0x22, 0x22)
                } else {
                    Color::WHITE
                };
                p.rounded_rect(f, 10.0, fill);
                p.border(
                    f,
                    10.0,
                    if form.focus == i { 2.0 } else { 1.0 },
                    if form.focus == i {
                        BRAND
                    } else {
                        t.border.with_alpha(255)
                    },
                );
                if values[i].is_empty() {
                    text.draw(
                        p,
                        hints[i],
                        f.x() + 14.0,
                        f.center().y + 5.0,
                        13.0,
                        t.text_faint,
                    );
                } else {
                    text.draw(
                        p,
                        &text.fit(values[i], 14.0, f.width() - 28.0),
                        f.x() + 14.0,
                        f.center().y + 5.0,
                        14.0,
                        t.text,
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
                let lines = text.wrap(&form.error, 12.0, d.width() - 56.0);
                for (i, line) in lines.iter().take(2).enumerate() {
                    text.draw(
                        p,
                        line,
                        d.x() + 28.0,
                        d.bottom() - 70.0 + i as f32 * 16.0,
                        12.0,
                        RED,
                    );
                }
            }
            button(app, text, p, fl.cancel_btn, "Cancel", 0);
            button(app, text, p, fl.create_btn, "Review…", 1);
        }
    }
}

// ---------- input ----------
fn click(app: &mut App, x: f32, y: f32, w: f32, h: f32) {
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

    let l = layout(w, h);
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
        app.refresh();
        app.status = "Refreshed".into();
        return;
    }
    for (i, prof) in [Profile::All, Profile::Home, Profile::Public]
        .iter()
        .enumerate()
    {
        if l.profile_btns[i].contains(pt) {
            app.profile_filter = *prof;
            app.scroll = 0;
            app.save_prefs();
            return;
        }
    }
    if l.toggle_btn.contains(pt) {
        app.request_toggle();
        return;
    }
    if l.new_btn.contains(pt) {
        if app.demo {
            app.status = "Demo data: rule creation is disabled".into();
        } else if !app.snap.status.available {
            app.status = "No backend available: fix detection first (see status above)".into();
        } else {
            app.dialog = Some(Dialog::NewRule(Form::default()));
        }
        return;
    }
    if l.delete_btn.contains(pt) {
        app.request_delete();
        return;
    }
    if l.rows_area.contains(pt) {
        let idx = app.scroll + ((y - l.rows_area.y() - 4.0) / row_h()).floor().max(0.0) as usize;
        let vis = app.visible();
        if let Some(rule) = vis.get(idx) {
            app.selected = Some(rule.id.clone());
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

/// Strip control characters (incl. ESC/newlines) from untrusted
/// backend text before terminal output.
fn clean(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).collect()
}

fn print_once(snap: &Snapshot, json: bool) {
    if json {
        println!("{}", snapshot_to_json(snap));
        return;
    }
    println!("Crabby Firewall — {}", snap.status.headline());
    println!("{}", clean(&snap.status.detail));
    println!(
        "backend={} available={} enabled={:?} profile={} default-in={:?} default-out={:?} privileged={}",
        snap.status.backend.label(),
        snap.status.available,
        snap.status.enabled,
        snap.status.profile.label(),
        snap.status.default_inbound,
        snap.status.default_outbound,
        snap.status.privileged
    );
    for warn in &snap.warnings {
        println!("warning: {}", clean(warn));
    }
    println!(
        "{:<7} {:<24} {:<9} {:<28} {:<12} {}",
        "ACTION", "NAME", "DIR", "TARGET", "PROFILE", "REMOTE"
    );
    for r in &snap.rules {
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
    println!("{} rules", snap.rules.len());
}

fn main() {
    let argv = match utf8_args(std::env::args_os().skip(1)) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("crabby-firewall: {e}");
            std::process::exit(2);
        }
    };
    let args = match parse_args(argv.into_iter()) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("crabby-firewall: {e}");
            std::process::exit(2);
        }
    };
    if args.help {
        print!("{HELP}");
        return;
    }
    let demo = args.demo || std::env::var("CRABBY_FW_DEMO").is_ok();
    if args.once {
        let snap = if demo {
            demo_snapshot()
        } else {
            detect_snapshot()
        };
        print_once(&snap, args.json);
        if let Some(path) = &args.log {
            match bundle::read_text_bounded(std::path::Path::new(path), 16 * 1024 * 1024) {
                Ok(text) => {
                    let ev = bundle::parse_log(&text);
                    println!("log {}: {}", path, bundle::log_summary(&ev));
                    for e in ev.iter().take(20) {
                        println!(
                            "  {} {} {} -> {} dpt={:?}",
                            e.action,
                            e.direction,
                            e.src.as_deref().unwrap_or("?"),
                            e.dst.as_deref().unwrap_or("?"),
                            e.dpt
                        );
                    }
                }
                Err(e) => {
                    eprintln!("crabby-firewall: cannot read log {path}: {e}");
                    std::process::exit(1);
                }
            }
        }
        return;
    }
    if args.log.is_some() {
        eprintln!("crabby-firewall: --log only works with --once");
        std::process::exit(2);
    }
    // Demo/render runs are hermetic: real prefs never leak into them.
    let prefs = if demo {
        bundle::Prefs::default()
    } else {
        bundle::Prefs::load()
    };
    let choice = args
        .theme
        .or_else(|| {
            std::env::var("CRABBY_FW_THEME")
                .ok()
                .and_then(|v| parse_theme(&v))
        })
        .or_else(|| {
            if demo {
                None
            } else {
                parse_theme(&prefs.theme)
            }
        })
        .unwrap_or(ThemeChoice::Glass);
    let mut app = App::new(theme_from(choice), demo);
    app.locale = args.locale.unwrap_or_else(|| {
        if std::env::var("CRABBY_FW_LOCALE").is_ok() {
            bundle::Locale::from_env()
        } else if demo {
            bundle::Locale::En
        } else {
            prefs.locale
        }
    });
    if !demo {
        app.profile_filter = prefs.profile;
    }
    if std::env::var("CRABBY_FW_STATE").as_deref() == Ok("unavailable") {
        app.snap = Snapshot::default();
        app.snap.status.detail =
            "No firewall backend could be read on this machine (demo of the unavailable state)."
                .into();
        app.snap.warnings = vec![app.snap.status.detail.clone()];
        app.selected = None;
    }
    // Optional dialog preview for screenshots: CRABBY_FW_DIALOG=new|delete
    match std::env::var("CRABBY_FW_DIALOG").as_deref() {
        Ok("new") => {
            let mut form = Form::default();
            form.name = "Web dev server".into();
            form.target = "8080".into();
            form.remote = "192.168.1.0/24".into();
            form.focus = 1;
            app.dialog = Some(Dialog::NewRule(form));
        }
        Ok("delete") => {
            if let Some(rule) = app.selected_rule().cloned() {
                let mut rule = rule;
                rule.number = Some(3);
                if let Ok(plan) = plan_delete(&rule) {
                    app.dialog = Some(Dialog::Confirm {
                        title: "Delete this rule?".into(),
                        plan,
                    });
                }
            }
        }
        _ => {}
    }
    let text = Text::load();

    if let Some(path) = args
        .render
        .clone()
        .or_else(|| std::env::var("CRABBY_FW_RENDER").ok())
    {
        let (w, h) = (1180u32, 760u32);
        let mut fb = Framebuffer::new(w, h);
        draw(&app, &text, &mut fb, w as f32, h as f32, 1.0);
        let png = encode_png_argb(fb.pixels(), w, h);
        if let Err(e) = write_render_png(&path, &png) {
            eprintln!("crabby-firewall: {e}");
            std::process::exit(1);
        }
        println!("rendered {path} ({w}x{h})");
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
            eprintln!("crabby-firewall: {e}");
            std::process::exit(1);
        }
    };
    let (mut w, mut h) = window.size();
    loop {
        let mut dirty = true;
        match window.next_event(Duration::from_millis(250)) {
            Some(Event::Close) => break,
            Some(Event::Resize { width, height }) => {
                w = width;
                h = height;
            }
            Some(Event::MouseMove { x, y, .. }) => app.hover = Point::new(x as f32, y as f32),
            Some(Event::MouseDown {
                x,
                y,
                button: MouseButton::Left,
                ..
            }) => click(&mut app, x as f32, y as f32, w as f32, h as f32),
            Some(Event::Wheel { delta_y, .. }) => {
                if app.dialog.is_none() {
                    let page = visible_count(&layout(w as f32, h as f32));
                    let n = app.visible().len();
                    let max_scroll = n.saturating_sub(page);
                    let step = (delta_y * 3.0).round() as i32;
                    app.scroll = (app.scroll as i32 + step).clamp(0, max_scroll as i32) as usize;
                }
            }
            Some(Event::Text(s)) => {
                if let Some(Dialog::NewRule(form)) = &mut app.dialog {
                    let field = form.field_mut();
                    for c in s.chars() {
                        if field.len() < 1024 {
                            field.push(c);
                        }
                    }
                } else if app.dialog.is_none() {
                    // 'n' opens the new-rule form only from an empty search,
                    // so searching for "nginx" still works.
                    if s == "n" && app.query.is_empty() {
                        click_new_rule(&mut app);
                    } else {
                        for c in s.chars() {
                            if app.query.len() < 512 {
                                app.query.push(c);
                            }
                        }
                        app.scroll = 0;
                    }
                }
            }
            Some(Event::Key {
                key,
                pressed: true,
                modifiers,
            }) => {
                let page = visible_count(&layout(w as f32, h as f32));
                match key {
                    Key::Escape => {
                        if app.dialog.is_some() {
                            app.dialog = None;
                            app.status = "Cancelled — nothing was changed".into();
                        } else {
                            app.query.clear();
                            app.scroll = 0;
                        }
                    }
                    Key::Backspace => {
                        if let Some(Dialog::NewRule(form)) = &mut app.dialog {
                            form.field_mut().pop();
                        } else if app.dialog.is_none() {
                            app.query.pop();
                            app.scroll = 0;
                        }
                    }
                    Key::Tab => {
                        if let Some(Dialog::NewRule(form)) = &mut app.dialog {
                            form.focus = (form.focus + 1) % 3;
                        }
                    }
                    Key::Enter => {
                        if matches!(app.dialog, Some(Dialog::NewRule(_))) {
                            app.submit_form();
                        }
                        // Confirm dialogs deliberately require a click:
                        // Enter must never delete a firewall rule.
                    }
                    Key::Down if app.dialog.is_none() => app.move_selection(1, page),
                    Key::Up if app.dialog.is_none() => app.move_selection(-1, page),
                    Key::PageDown if app.dialog.is_none() => app.move_selection(page as i32, page),
                    Key::PageUp if app.dialog.is_none() => app.move_selection(-(page as i32), page),
                    Key::Delete if app.dialog.is_none() => app.request_delete(),
                    Key::F(5) => {
                        app.refresh();
                        app.status = "Refreshed".into();
                    }
                    Key::Char('r') if modifiers.primary() => app.refresh(),
                    _ => dirty = false,
                }
            }
            _ => {}
        }
        if dirty {
            let scale = window.scale_factor();
            let (pw, ph) = ((w as f32 * scale) as u32, (h as f32 * scale) as u32);
            let mut fb = Framebuffer::new(pw.max(1), ph.max(1));
            draw(&app, &text, &mut fb, w as f32, h as f32, scale);
            window.present(fb.pixels(), pw, ph);
        }
    }
}

fn click_new_rule(app: &mut App) {
    if app.demo {
        app.status = "Demo data: rule creation is disabled".into();
    } else if !app.snap.status.available {
        app.status = "No backend available: fix detection first (see status above)".into();
    } else {
        app.dialog = Some(Dialog::NewRule(Form::default()));
    }
}
