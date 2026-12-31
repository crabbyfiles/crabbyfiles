//! Persistent page session for rendered mode: one loaded page
//! whose DOM, JS globals, listeners and timers stay alive
//! between shell interactions, so JS-driven UI actually
//! updates. Load runs the bounded mobile JS slice (inline +
//! shell-supplied external classic scripts, no JS network /
//! storage / cookies / navigation); every later interaction
//! dispatches into the retained runtime and returns a fresh
//! CBDL1 display list rendered from the mutated DOM.
//!
//! [`PageSession`] is the pure Rust core (unit-testable
//! without JNI). [`SessionHost`] owns one session on a
//! dedicated 32 MiB-stack thread -- the JS runtime is
//! `Rc`-based and layout recurses with DOM depth, so the
//! session must neither move between threads nor run on an
//! unknown-size JNI stack. The JNI entrypoints in `lib.rs`
//! are thin byte-protocol wrappers over `SessionHost`.
//!
//! Frame protocol (`CBSS1`, all integers big-endian):
//! `magic "CBSS1" | u32 header_len | header | CBDL1 bytes`.
//! The header is UTF-8 `key\tvalue\n` lines; values are
//! sanitized (control characters become spaces) and capped,
//! so page-controlled text cannot inject header rows. Keys:
//! `session`, `repaint` (0/1; when 0 the CBDL1 tail is
//! empty and the shell keeps painting the previous list),
//! `title`, `url`, `next_timer_ms` (-1 = no timer pending;
//! otherwise schedule a tick in that many ms), `pending_timers`,
//! `listeners`, `default_prevented` (0/1, click/dispatch
//! frames), `scripts` (`ran,failed,skipped`, load frame
//! only, else empty), `hit_kind` / `hit_path` (comma-joined
//! child-index DOM path) / `hit_href` / `hit_value` /
//! `hit_checked` / `hit_disabled` / `hit_tag` / `hit_id`
//! (the element a click/dispatch/set-input landed on;
//! `hit_href` is set only for a link click that was not
//! `preventDefault`-ed, for shell navigation), `focus_path`
//! / `focus_kind` / `focus_value` (currently focused control,
//! for opening the keyboard), and repeated `console` /
//! `error` lines produced by this interaction.
//!
//! Honest limits: hit-testing uses layout control/link boxes
//! plus block-element rects, so a click on an inline element
//! without its own rect targets its nearest laid-out block
//! ancestor (listeners on the inline element itself do not
//! fire; ancestor listeners do, via bubbling from that
//! ancestor). Form submission, select popups, file/color
//! pickers and range dragging are shell UI: the session
//! reports the hit and dispatches the events, it does not
//! navigate or submit. DOM paths are child-index paths and
//! can go stale after script tree surgery; re-hit-test from
//! the latest frame instead of caching paths across loads.

use crate::display_list::{layout_to_cbdl1, measure_text, Viewport};
use crabby_browser::engine::{
    layout_document, parse_html, ControlKind, Document, Element, Layout, Node,
};
use crabby_browser::js::{
    dispatch_page_event, run_document_scripts_mobile_with_runtime, run_due_timers, DispatchOutcome,
    ElementScrollMetrics, MobileExternalScript, MobileScriptLimits, PageRuntime,
};
use std::sync::mpsc::{channel, Sender};
use std::time::{Duration, Instant};

/// DOM bounds mirrored from `display_list` (layout recursion
/// vs stack): refuse to script/layout past these; the shell
/// falls back to reader mode for such pages.
const MAX_DOM_DEPTH: usize = 512;
const MAX_DOM_NODES: usize = 150_000;
/// External stylesheet fetch budget at load, mirroring the
/// one-shot rendered-mode pipeline.
const CSS_DEADLINE: Duration = Duration::from_secs(8);
/// Cap on a shell-supplied input value.
pub const MAX_INPUT_VALUE_BYTES: usize = 256 * 1024;
/// Element metrics synced into the runtime per render
/// (`getBoundingClientRect`/`offset*` backing store).
const MAX_SYNCED_RECTS: usize = 20_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HitKind {
    None,
    Element,
    Link,
    Button,
    Text,
    TextArea,
    Checkbox,
    Radio,
    Select,
    Range,
    File,
    Color,
    Progress,
    Meter,
}

impl HitKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            HitKind::None => "none",
            HitKind::Element => "element",
            HitKind::Link => "link",
            HitKind::Button => "button",
            HitKind::Text => "text",
            HitKind::TextArea => "textarea",
            HitKind::Checkbox => "checkbox",
            HitKind::Radio => "radio",
            HitKind::Select => "select",
            HitKind::Range => "range",
            HitKind::File => "file",
            HitKind::Color => "color",
            HitKind::Progress => "progress",
            HitKind::Meter => "meter",
        }
    }
    fn is_focusable(&self) -> bool {
        !matches!(
            self,
            HitKind::None | HitKind::Element | HitKind::Progress | HitKind::Meter
        )
    }
    fn is_text_entry(&self) -> bool {
        matches!(self, HitKind::Text | HitKind::TextArea)
    }
}

/// The element an interaction landed on.
#[derive(Clone, Debug, PartialEq)]
pub struct HitInfo {
    pub kind: HitKind,
    /// Child-index DOM path (dispatch target identity).
    pub path: Vec<usize>,
    /// Resolved link target; set only when a link click was
    /// not prevented, so the shell may navigate.
    pub href: Option<String>,
    /// Current control value after the interaction.
    pub value: String,
    pub checked: bool,
    pub disabled: bool,
    pub tag: String,
    pub id: String,
}

/// Which events `set_input` dispatches after syncing the
/// value into the DOM. Typing sends `Input` per edit and
/// `Change` (or `InputChange`) on commit, like browsers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InputMode {
    None,
    Input,
    Change,
    InputChange,
}

/// One interaction result: a fresh display list (when
/// `repaint`) plus everything the shell needs to react.
#[derive(Clone, Debug, Default)]
pub struct SessionFrame {
    /// CBDL1 bytes; empty when `repaint` is false.
    pub display_list: Vec<u8>,
    pub repaint: bool,
    pub title: String,
    pub url: String,
    /// Schedule the next tick in this many ms; `None` when
    /// no timer is pending.
    pub next_timer_due_ms: Option<u64>,
    pub pending_timers: usize,
    pub listeners: usize,
    /// Console lines produced by this interaction only.
    pub console: Vec<String>,
    pub errors: Vec<String>,
    pub default_prevented: bool,
    pub hit: Option<HitInfo>,
    pub focused_path: Option<Vec<usize>>,
    pub focused_kind: Option<HitKind>,
    pub focused_value: String,
    /// `(ran, failed, skipped)` on the load frame only.
    pub scripts: Option<(usize, usize, usize)>,
}

impl SessionFrame {
    fn error(message: &str) -> SessionFrame {
        SessionFrame {
            errors: vec![message.to_string()],
            ..Default::default()
        }
    }

    /// Encode as `CBSS1` (see module docs).
    pub fn encode(&self, session_id: u64) -> Vec<u8> {
        let mut header = String::new();
        let mut line = |key: &str, value: &str| {
            header.push_str(key);
            header.push('\t');
            header.push_str(&sanitize(value, 4096));
            header.push('\n');
        };
        line("session", &session_id.to_string());
        line("repaint", if self.repaint { "1" } else { "0" });
        line("title", &self.title);
        line("url", &self.url);
        line(
            "next_timer_ms",
            &self
                .next_timer_due_ms
                .map(|ms| ms.to_string())
                .unwrap_or_else(|| "-1".to_string()),
        );
        line("pending_timers", &self.pending_timers.to_string());
        line("listeners", &self.listeners.to_string());
        line(
            "default_prevented",
            if self.default_prevented { "1" } else { "0" },
        );
        line(
            "scripts",
            &self
                .scripts
                .map(|(ran, failed, skipped)| format!("{ran},{failed},{skipped}"))
                .unwrap_or_default(),
        );
        let hit = self.hit.as_ref();
        line("hit_kind", hit.map(|h| h.kind.as_str()).unwrap_or("none"));
        line(
            "hit_path",
            &hit.map(|h| path_csv(&h.path)).unwrap_or_default(),
        );
        line(
            "hit_href",
            hit.and_then(|h| h.href.as_deref()).unwrap_or(""),
        );
        line("hit_value", hit.map(|h| h.value.as_str()).unwrap_or(""));
        line(
            "hit_checked",
            if hit.map(|h| h.checked).unwrap_or(false) {
                "1"
            } else {
                "0"
            },
        );
        line(
            "hit_disabled",
            if hit.map(|h| h.disabled).unwrap_or(false) {
                "1"
            } else {
                "0"
            },
        );
        line("hit_tag", hit.map(|h| h.tag.as_str()).unwrap_or(""));
        line("hit_id", hit.map(|h| h.id.as_str()).unwrap_or(""));
        line(
            "focus_path",
            &self
                .focused_path
                .as_ref()
                .map(|p| path_csv(p))
                .unwrap_or_default(),
        );
        line(
            "focus_kind",
            self.focused_kind.map(|k| k.as_str()).unwrap_or("none"),
        );
        line("focus_value", &self.focused_value);
        for entry in self.console.iter().take(50) {
            line("console", entry);
        }
        for entry in self.errors.iter().take(50) {
            line("error", entry);
        }
        let mut out = Vec::with_capacity(9 + header.len() + self.display_list.len());
        out.extend_from_slice(b"CBSS1");
        out.extend_from_slice(&(header.len() as u32).to_be_bytes());
        out.extend_from_slice(header.as_bytes());
        if self.repaint {
            out.extend_from_slice(&self.display_list);
        }
        out
    }
}

fn sanitize(s: &str, max_chars: usize) -> String {
    s.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(max_chars)
        .collect()
}

fn path_csv(path: &[usize]) -> String {
    path.iter()
        .map(|i| i.to_string())
        .collect::<Vec<_>>()
        .join(",")
}

/// Parse a comma-joined DOM path from the shell. Empty means
/// "no path" (global target / focused control, per call).
pub fn parse_path_csv(text: &str) -> Option<Option<Vec<usize>>> {
    let text = text.trim();
    if text.is_empty() {
        return Some(None);
    }
    let mut path = Vec::new();
    for part in text.split(',') {
        if path.len() >= MAX_DOM_DEPTH {
            return None;
        }
        let index: usize = part.trim().parse().ok()?;
        if index > 1_000_000 {
            return None;
        }
        path.push(index);
    }
    Some(Some(path))
}

fn element_at<'a>(root: &'a Element, path: &[usize]) -> Option<&'a Element> {
    let mut current = root;
    for &index in path {
        match current.children.get(index) {
            Some(Node::Element(el)) => current = el,
            _ => return None,
        }
    }
    Some(current)
}

fn element_at_mut<'a>(root: &'a mut Element, path: &[usize]) -> Option<&'a mut Element> {
    let mut current = root;
    for &index in path {
        match current.children.get_mut(index) {
            Some(Node::Element(el)) => current = el,
            _ => return None,
        }
    }
    Some(current)
}

fn set_attr(el: &mut Element, name: &str, value: &str) {
    if let Some(slot) = el.attrs.iter_mut().find(|(k, _)| k == name) {
        slot.1 = value.to_string();
    } else {
        el.attrs.push((name.to_string(), value.to_string()));
    }
}

fn remove_attr(el: &mut Element, name: &str) {
    el.attrs.retain(|(k, _)| k != name);
}

fn dom_within_bounds(doc: &Document) -> bool {
    let mut nodes = 0usize;
    let mut stack: Vec<(&Node, usize)> = doc.root.children.iter().map(|c| (c, 1usize)).collect();
    while let Some((node, depth)) = stack.pop() {
        if depth > MAX_DOM_DEPTH {
            return false;
        }
        nodes += 1;
        if nodes > MAX_DOM_NODES {
            return false;
        }
        if let Node::Element(el) = node {
            for child in &el.children {
                stack.push((child, depth + 1));
            }
        }
    }
    true
}

/// One persistent loaded page. Not `Send`: the retained JS
/// runtime is `Rc`-based; use [`SessionHost`] from JNI.
pub struct PageSession {
    doc: Document,
    runtime: Option<PageRuntime>,
    url: String,
    viewport: Viewport,
    layout: Option<Layout>,
    focused: Option<Vec<usize>>,
    /// Set when load refused scripting/layout (DOM bounds);
    /// interactions then return error frames and the shell
    /// shows reader mode.
    refused: bool,
}

impl PageSession {
    /// Parse, apply response security headers, fetch external
    /// CSS (production; tests pass `fetch_external_css=false`),
    /// run inline + supplied external classic scripts in the
    /// mobile sandbox, and render the first frame. Timers due
    /// at load (delay 0) fire in the load drain; later timers
    /// stay pending for [`PageSession::tick`].
    pub fn load(
        html: &str,
        url: &str,
        headers: &[(String, String)],
        external: &[MobileExternalScript],
        viewport: Viewport,
        fetch_external_css: bool,
    ) -> (PageSession, SessionFrame) {
        let mut doc = parse_html(html, url);
        doc.apply_response_security_headers(headers);
        let mut session = PageSession {
            doc,
            runtime: None,
            url: url.to_string(),
            viewport,
            layout: None,
            focused: None,
            refused: false,
        };
        if !dom_within_bounds(&session.doc) {
            session.refused = true;
            let mut frame = session.base_frame();
            frame
                .errors
                .push("document exceeds rendered-mode DOM bounds".to_string());
            return (session, frame);
        }
        let lower = url.to_ascii_lowercase();
        if fetch_external_css && (lower.starts_with("https://") || lower.starts_with("http://")) {
            session.doc.subresource_deadline = Some(Instant::now() + CSS_DEADLINE);
            session.doc.load_external_stylesheets();
            session.doc.subresource_deadline = None;
        }
        let (report, mut runtime) = run_document_scripts_mobile_with_runtime(
            &mut session.doc,
            external,
            MobileScriptLimits::default(),
        );
        // The report already carries load-time console; drain
        // the runtime copy so later frames report deltas only.
        let _ = runtime.take_console();
        session.runtime = Some(runtime);
        let mut frame = session.render_frame();
        frame.scripts = Some((report.ran, report.failed, report.skipped));
        frame.console = report.console;
        frame.errors.extend(report.errors);
        (session, frame)
    }

    pub fn url(&self) -> &str {
        &self.url
    }

    pub fn title(&self) -> &str {
        &self.doc.title
    }

    /// Plain text of the current DOM (diagnostics/tests).
    pub fn document_text(&self) -> String {
        self.doc.plain_text()
    }

    /// DOM path of the first element with this `id`.
    pub fn path_of_id(&self, id: &str) -> Option<Vec<usize>> {
        fn walk(el: &Element, id: &str, path: &mut Vec<usize>) -> Option<Vec<usize>> {
            if el.attr("id") == Some(id) {
                return Some(path.clone());
            }
            for (i, child) in el.children.iter().enumerate() {
                if let Node::Element(child_el) = child {
                    path.push(i);
                    if let Some(found) = walk(child_el, id, path) {
                        return Some(found);
                    }
                    path.pop();
                }
            }
            None
        }
        walk(&self.doc.root, id, &mut Vec::new())
    }

    /// Laid-out border-box rect of an element from the most
    /// recent render, in document CSS px.
    pub fn element_rect(&self, path: &[usize]) -> Option<(f32, f32, f32, f32)> {
        let layout = self.layout.as_ref()?;
        if let Some(control) = layout.controls.iter().find(|c| c.path == path) {
            return Some((control.x, control.y, control.w, control.h));
        }
        if let Some(link) = layout.links.iter().find(|l| l.path == path) {
            return Some((link.x, link.y, link.w, link.h));
        }
        layout.element_rect(path).map(|r| (r.x, r.y, r.w, r.h))
    }

    fn base_frame(&self) -> SessionFrame {
        let (next_timer_due_ms, pending_timers, listeners) = match &self.runtime {
            Some(runtime) => (
                runtime.next_timer_due_in_ms(),
                runtime.pending_timer_count(),
                runtime.listener_count(),
            ),
            None => (None, 0, 0),
        };
        let (focused_kind, focused_value) = match &self.focused {
            Some(path) => {
                let info = self.hit_info_for_path(path);
                (
                    info.as_ref().map(|h| h.kind),
                    info.map(|h| h.value).unwrap_or_default(),
                )
            }
            None => (None, String::new()),
        };
        SessionFrame {
            title: self.doc.title.trim().to_string(),
            url: self.url.clone(),
            next_timer_due_ms,
            pending_timers,
            listeners,
            focused_path: self.focused.clone(),
            focused_kind,
            focused_value,
            ..Default::default()
        }
    }

    /// Re-layout the current DOM and build a repaint frame.
    /// Scripts may have inserted/mutated `<style>`, so inline
    /// sheets refresh first (external sheets are preserved).
    fn render_frame(&mut self) -> SessionFrame {
        let mut frame = self.base_frame();
        if self.refused || !dom_within_bounds(&self.doc) {
            frame
                .errors
                .push("document exceeds rendered-mode DOM bounds".to_string());
            return frame;
        }
        self.doc.refresh_inline_stylesheets();
        self.doc.set_media_env(
            self.viewport.css_width,
            self.viewport.css_width * 1.9,
            self.viewport.dark,
        );
        self.doc.set_media_resolution(self.viewport.dpr);
        let layout = layout_document(
            &self.doc,
            self.viewport.css_width,
            1.0,
            &|text: &str, size: f32, bold: bool, _webfont| measure_text(text, size, bold),
        );
        // Sync layout metrics so JS geometry reads
        // (getBoundingClientRect/offset*/client*) see this
        // layout on the next dispatch.
        if let Some(runtime) = &mut self.runtime {
            for (path, rect) in layout.element_rects.iter().take(MAX_SYNCED_RECTS) {
                runtime.set_element_scroll_metrics(
                    path,
                    ElementScrollMetrics {
                        client_width: rect.client_w as f64,
                        client_height: rect.client_h as f64,
                        scroll_width: rect.scroll_w as f64,
                        scroll_height: rect.scroll_h as f64,
                        rect_x: rect.x as f64,
                        rect_y: rect.y as f64,
                        rect_w: rect.w as f64,
                        rect_h: rect.h as f64,
                    },
                );
            }
        }
        let title = if self.doc.title.trim().is_empty() {
            self.url.clone()
        } else {
            self.doc.title.trim().to_string()
        };
        match layout_to_cbdl1(&layout, &title, &self.url, self.viewport) {
            Some(list) => {
                frame.display_list = list;
                frame.repaint = true;
            }
            None => {
                frame
                    .errors
                    .push("nothing to paint; reader mode fallback".to_string());
            }
        }
        self.layout = Some(layout);
        // Metadata (focused value, title, timers) was read
        // before this layout existed; refresh it so control
        // values reflect the render just produced.
        let fresh = self.base_frame();
        frame.title = fresh.title;
        frame.next_timer_due_ms = fresh.next_timer_due_ms;
        frame.pending_timers = fresh.pending_timers;
        frame.listeners = fresh.listeners;
        frame.focused_path = fresh.focused_path;
        frame.focused_kind = fresh.focused_kind;
        frame.focused_value = fresh.focused_value;
        // Focus may have been removed from the DOM by script.
        if let Some(path) = &self.focused {
            if element_at(&self.doc.root, path).is_none() {
                self.focused = None;
                frame.focused_path = None;
                frame.focused_kind = None;
                frame.focused_value = String::new();
            }
        }
        frame
    }

    /// Re-render at a new viewport (rotation/resize/dark).
    pub fn resize(&mut self, viewport: Viewport) -> SessionFrame {
        self.viewport = viewport;
        self.render_frame()
    }

    /// Re-render the current DOM unchanged.
    pub fn render(&mut self) -> SessionFrame {
        self.render_frame()
    }

    fn hit_info_for_path(&self, path: &[usize]) -> Option<HitInfo> {
        let el = element_at(&self.doc.root, path)?;
        let (kind, value, checked, disabled) = match &self.layout {
            Some(layout) => match layout.controls.iter().find(|c| c.path == path) {
                Some(control) => (
                    control_kind(&control.kind),
                    control.value.clone(),
                    control.checked,
                    control.disabled,
                ),
                None => dom_control_state(el),
            },
            None => dom_control_state(el),
        };
        Some(HitInfo {
            kind,
            path: path.to_vec(),
            href: None,
            value,
            checked,
            disabled,
            tag: el.tag.clone(),
            id: el.attr("id").unwrap_or("").to_string(),
        })
    }

    /// Topmost hit at document CSS-px `(x, y)`: form
    /// controls first, then links, then the smallest
    /// laid-out block element containing the point.
    pub fn hit_at(&self, x: f32, y: f32) -> Option<HitInfo> {
        let layout = self.layout.as_ref()?;
        if !x.is_finite() || !y.is_finite() {
            return None;
        }
        if let Some(control) = layout.control_at(x, y) {
            let mut info = self.hit_info_for_path(&control.path)?;
            info.kind = control_kind(&control.kind);
            info.value = control.value.clone();
            info.checked = control.checked;
            info.disabled = control.disabled;
            return Some(info);
        }
        if let Some(link) = layout.links.iter().rev().find(|l| l.contains(x, y)) {
            let mut info = self.hit_info_for_path(&link.path)?;
            info.kind = HitKind::Link;
            info.href = Some(link.url.clone());
            return Some(info);
        }
        let mut best: Option<(&Vec<usize>, f32)> = None;
        for (path, rect) in &layout.element_rects {
            if x >= rect.x && x < rect.x + rect.w && y >= rect.y && y < rect.y + rect.h {
                let area = rect.w * rect.h;
                let better = match best {
                    None => true,
                    Some((best_path, best_area)) => {
                        area < best_area || (area == best_area && path.len() > best_path.len())
                    }
                };
                if better {
                    best = Some((path, area));
                }
            }
        }
        let (path, _) = best?;
        self.hit_info_for_path(path)
    }

    /// Dispatch one event into the retained runtime,
    /// collecting outcome + console delta.
    fn dispatch(
        &mut self,
        path: Option<&[usize]>,
        event: &str,
        key: Option<&str>,
        value: Option<&str>,
        errors: &mut Vec<String>,
        console: &mut Vec<String>,
    ) -> DispatchOutcome {
        let Some(runtime) = self.runtime.take() else {
            return DispatchOutcome::default();
        };
        let (outcome, mut runtime) =
            dispatch_page_event(&mut self.doc, runtime, path, event, key, value);
        console.extend(runtime.take_console());
        errors.extend(outcome.errors.iter().cloned());
        self.runtime = Some(runtime);
        outcome
    }

    fn move_focus(
        &mut self,
        next: Option<Vec<usize>>,
        errors: &mut Vec<String>,
        console: &mut Vec<String>,
    ) {
        if self.focused == next {
            return;
        }
        if let Some(old) = self.focused.take() {
            if element_at(&self.doc.root, &old).is_some() {
                self.dispatch(Some(&old), "blur", None, None, errors, console);
                self.dispatch(Some(&old), "focusout", None, None, errors, console);
            }
        }
        self.focused = next;
        if let Some(path) = self.focused.clone() {
            self.dispatch(Some(&path), "focus", None, None, errors, console);
            self.dispatch(Some(&path), "focusin", None, None, errors, console);
        }
    }

    /// Tap/click at document CSS-px `(x, y)`: focus moves,
    /// `mousedown`/`mouseup`/`click` dispatch (bubbling,
    /// inline handlers, `preventDefault`), checkbox/radio
    /// pre-toggle with revert on prevent, then `input` +
    /// `change` for toggles. A link click that is not
    /// prevented returns `hit.href` for shell navigation;
    /// the session itself never navigates.
    pub fn click_at(&mut self, x: f32, y: f32) -> SessionFrame {
        if self.layout.is_none() {
            let _ = self.render_frame();
        }
        match self.hit_at(x, y) {
            Some(hit) => self.click_hit(hit),
            None => {
                let mut errors = Vec::new();
                let mut console = Vec::new();
                self.move_focus(None, &mut errors, &mut console);
                let mut frame = self.base_frame();
                frame.errors = errors;
                frame.console = console;
                frame
            }
        }
    }

    /// Click a known element path (from a previous frame's
    /// hit/focus path, or `path_of_id`).
    pub fn click_path(&mut self, path: &[usize]) -> SessionFrame {
        match self.hit_info_for_path(path) {
            Some(hit) => self.click_hit(hit),
            None => {
                let mut frame = self.base_frame();
                frame
                    .errors
                    .push("click target not in document".to_string());
                frame
            }
        }
    }

    fn click_hit(&mut self, hit: HitInfo) -> SessionFrame {
        let mut errors = Vec::new();
        let mut console = Vec::new();
        if hit.disabled {
            let mut frame = self.base_frame();
            frame.hit = Some(hit);
            return frame;
        }
        let path = hit.path.clone();
        // Focus: controls/links take focus; plain elements
        // blur the current control (unless tabindex says
        // otherwise, which the layout does not model yet).
        let focusable = hit.kind.is_focusable()
            || element_at(&self.doc.root, &path)
                .map(|el| el.attr("tabindex").is_some())
                .unwrap_or(false);
        self.move_focus(
            if focusable { Some(path.clone()) } else { None },
            &mut errors,
            &mut console,
        );

        // Checkbox/radio pre-toggle (handlers observe the new
        // state; preventDefault reverts it, as in browsers).
        let toggle_snapshot = match hit.kind {
            HitKind::Checkbox | HitKind::Radio => Some(self.pre_toggle(&path, hit.kind)),
            _ => None,
        };

        let value = if hit.kind.is_text_entry() || hit.kind == HitKind::Select {
            Some(hit.value.clone())
        } else {
            None
        };
        self.dispatch(
            Some(&path),
            "mousedown",
            None,
            value.as_deref(),
            &mut errors,
            &mut console,
        );
        self.dispatch(
            Some(&path),
            "mouseup",
            None,
            value.as_deref(),
            &mut errors,
            &mut console,
        );
        let click = self.dispatch(
            Some(&path),
            "click",
            None,
            value.as_deref(),
            &mut errors,
            &mut console,
        );

        if let Some(snapshot) = toggle_snapshot {
            if click.default_prevented {
                self.restore_toggle(&snapshot);
            } else {
                self.dispatch(Some(&path), "input", None, None, &mut errors, &mut console);
                self.dispatch(Some(&path), "change", None, None, &mut errors, &mut console);
            }
        }
        // Submit buttons fire `submit` on their form so JS
        // can handle/prevent it; actual submission is shell
        // policy and does not happen here.
        if hit.kind == HitKind::Button && !click.default_prevented {
            if let Some(form_path) = self.form_ancestor(&path) {
                let is_submit = element_at(&self.doc.root, &path)
                    .map(|el| {
                        let ty = el.attr("type").unwrap_or("submit").to_ascii_lowercase();
                        el.tag == "button" && ty == "submit"
                            || el.tag == "input" && (ty == "submit" || ty == "image")
                    })
                    .unwrap_or(false);
                if is_submit {
                    self.dispatch(
                        Some(&form_path),
                        "submit",
                        None,
                        None,
                        &mut errors,
                        &mut console,
                    );
                }
            }
        }

        let mut frame = self.render_frame();
        frame.errors.extend(errors);
        frame.console = console;
        frame.default_prevented = click.default_prevented;
        // Refresh hit state from the post-click DOM/layout;
        // keep the href only for an unprevented link click.
        let mut refreshed = self.hit_info_for_path(&path).unwrap_or(hit.clone());
        refreshed.kind = hit.kind;
        if hit.kind == HitKind::Link && !click.default_prevented {
            refreshed.href = hit.href.clone();
        }
        frame.hit = Some(refreshed);
        frame
    }

    fn form_ancestor(&self, path: &[usize]) -> Option<Vec<usize>> {
        for len in (0..path.len()).rev() {
            let ancestor = &path[..len];
            if let Some(el) = element_at(&self.doc.root, ancestor) {
                if el.tag == "form" {
                    return Some(ancestor.to_vec());
                }
            }
        }
        None
    }

    /// Toggle checkbox / select radio, returning a snapshot
    /// of `(path, was_checked)` for every element changed.
    fn pre_toggle(&mut self, path: &[usize], kind: HitKind) -> Vec<(Vec<usize>, bool)> {
        let mut snapshot = Vec::new();
        let name =
            element_at(&self.doc.root, path).and_then(|el| el.attr("name").map(|n| n.to_string()));
        if kind == HitKind::Radio {
            if let Some(name) = &name {
                let mut group = Vec::new();
                collect_radio_group(&self.doc.root, name, &mut Vec::new(), &mut group);
                for member in group {
                    if member != path {
                        if let Some(el) = element_at_mut(&mut self.doc.root, &member) {
                            snapshot.push((member.clone(), el.attr("checked").is_some()));
                            remove_attr(el, "checked");
                        }
                    }
                }
            }
        }
        if let Some(el) = element_at_mut(&mut self.doc.root, path) {
            let was = el.attr("checked").is_some();
            snapshot.push((path.to_vec(), was));
            if kind == HitKind::Radio || !was {
                set_attr(el, "checked", "");
            } else {
                remove_attr(el, "checked");
            }
        }
        snapshot
    }

    fn restore_toggle(&mut self, snapshot: &[(Vec<usize>, bool)]) {
        for (path, was_checked) in snapshot {
            if let Some(el) = element_at_mut(&mut self.doc.root, path) {
                if *was_checked {
                    set_attr(el, "checked", "");
                } else {
                    remove_attr(el, "checked");
                }
            }
        }
    }

    /// Sync a control's value into the DOM and dispatch the
    /// requested events. `path=None` targets the focused
    /// control (the keyboard path).
    pub fn set_input(
        &mut self,
        path: Option<&[usize]>,
        value: &str,
        mode: InputMode,
    ) -> SessionFrame {
        let mut frame_errors = Vec::new();
        if value.len() > MAX_INPUT_VALUE_BYTES {
            frame_errors.push("input value over session cap".to_string());
            let mut frame = self.base_frame();
            frame.errors = frame_errors;
            return frame;
        }
        let target = match path {
            Some(path) => Some(path.to_vec()),
            None => self.focused.clone(),
        };
        let Some(target) = target else {
            let mut frame = self.base_frame();
            frame
                .errors
                .push("set_input with no target and no focused control".to_string());
            return frame;
        };
        if element_at(&self.doc.root, &target).is_none() {
            let mut frame = self.base_frame();
            frame
                .errors
                .push("set_input target not in document".to_string());
            return frame;
        }
        let mut errors = Vec::new();
        let mut console = Vec::new();
        let mut default_prevented = false;
        match mode {
            InputMode::None => {
                // Direct DOM sync without events.
                if let Some(el) = element_at_mut(&mut self.doc.root, &target) {
                    if el.tag == "textarea" {
                        el.children = vec![Node::Text(value.to_string())];
                    } else {
                        set_attr(el, "value", value);
                    }
                }
            }
            InputMode::Input | InputMode::Change | InputMode::InputChange => {
                if matches!(mode, InputMode::Input | InputMode::InputChange) {
                    let outcome = self.dispatch(
                        Some(&target),
                        "input",
                        None,
                        Some(value),
                        &mut errors,
                        &mut console,
                    );
                    default_prevented |= outcome.default_prevented;
                }
                if matches!(mode, InputMode::Change | InputMode::InputChange) {
                    let outcome = self.dispatch(
                        Some(&target),
                        "change",
                        None,
                        Some(value),
                        &mut errors,
                        &mut console,
                    );
                    default_prevented |= outcome.default_prevented;
                }
            }
        }
        if self
            .hit_info_for_path(&target)
            .map(|h| h.kind.is_text_entry())
            .unwrap_or(false)
        {
            self.focused = Some(target.clone());
        }
        let mut frame = self.render_frame();
        frame.errors.extend(errors);
        frame.console = console;
        frame.default_prevented = default_prevented;
        frame.hit = self.hit_info_for_path(&target);
        frame
    }

    /// Generic shell event dispatch (keydown/keyup/submit/
    /// custom types): `path=None` targets document/window.
    /// `value`, when present, syncs a control's value into
    /// the DOM before handlers run.
    pub fn dispatch_event(
        &mut self,
        path: Option<&[usize]>,
        event: &str,
        key: Option<&str>,
        value: Option<&str>,
    ) -> SessionFrame {
        let mut errors = Vec::new();
        let mut console = Vec::new();
        let outcome = self.dispatch(path, event, key, value, &mut errors, &mut console);
        let mut frame = self.render_frame();
        frame.errors.extend(errors);
        frame.console = console;
        frame.default_prevented = outcome.default_prevented;
        frame.hit = path.and_then(|p| self.hit_info_for_path(p));
        frame
    }

    /// Run due timers (and microtask/scroll checkpoints).
    /// When nothing ran, the frame has `repaint=false` and
    /// no display list, so the shell can tick cheaply.
    pub fn tick(&mut self) -> SessionFrame {
        let Some(runtime) = self.runtime.take() else {
            return self.base_frame();
        };
        let pending_microtasks = runtime.pending_microtask_count();
        let (outcome, mut runtime) = run_due_timers(&mut self.doc, runtime);
        let console = runtime.take_console();
        self.runtime = Some(runtime);
        if outcome.fired == 0
            && pending_microtasks == 0
            && outcome.errors.is_empty()
            && console.is_empty()
        {
            let mut frame = self.base_frame();
            frame.next_timer_due_ms = outcome.next_due_in_ms;
            frame.pending_timers = outcome.pending;
            return frame;
        }
        let mut frame = self.render_frame();
        frame.errors.extend(outcome.errors);
        frame.console = console;
        frame
    }
}

fn control_kind(kind: &ControlKind) -> HitKind {
    match kind {
        ControlKind::Text { .. } => HitKind::Text,
        ControlKind::TextArea { .. } => HitKind::TextArea,
        ControlKind::Select { .. } => HitKind::Select,
        ControlKind::Checkbox => HitKind::Checkbox,
        ControlKind::Radio => HitKind::Radio,
        ControlKind::Range { .. } => HitKind::Range,
        ControlKind::Progress { .. } => HitKind::Progress,
        ControlKind::Meter { .. } => HitKind::Meter,
        ControlKind::Button { .. } => HitKind::Button,
        ControlKind::File { .. } => HitKind::File,
        ControlKind::Color => HitKind::Color,
    }
}

/// Control state straight from the DOM, for paths the layout
/// has no control box for (not yet rendered, display:none).
fn dom_control_state(el: &Element) -> (HitKind, String, bool, bool) {
    let disabled = el.attr("disabled").is_some();
    let checked = el.attr("checked").is_some();
    let value = if el.tag == "textarea" {
        el.text_content()
    } else {
        el.attr("value").unwrap_or("").to_string()
    };
    let kind = match el.tag.as_str() {
        "textarea" => HitKind::TextArea,
        "select" => HitKind::Select,
        "button" => HitKind::Button,
        "a" => HitKind::Link,
        "input" => match el
            .attr("type")
            .unwrap_or("text")
            .to_ascii_lowercase()
            .as_str()
        {
            "checkbox" => HitKind::Checkbox,
            "radio" => HitKind::Radio,
            "submit" | "button" | "reset" | "image" => HitKind::Button,
            "range" => HitKind::Range,
            "file" => HitKind::File,
            "color" => HitKind::Color,
            "hidden" => HitKind::Element,
            _ => HitKind::Text,
        },
        _ => HitKind::Element,
    };
    (kind, value, checked, disabled)
}

fn collect_radio_group(el: &Element, name: &str, path: &mut Vec<usize>, out: &mut Vec<Vec<usize>>) {
    if el.tag == "input"
        && el
            .attr("type")
            .map(|t| t.eq_ignore_ascii_case("radio"))
            .unwrap_or(false)
        && el.attr("name") == Some(name)
    {
        out.push(path.clone());
    }
    for (i, child) in el.children.iter().enumerate() {
        if let Node::Element(child_el) = child {
            path.push(i);
            collect_radio_group(child_el, name, path, out);
            path.pop();
        }
    }
}

// ---------------------------------------------------------- host thread

enum Command {
    Render(Viewport, Sender<SessionFrame>),
    ClickAt(f32, f32, Sender<SessionFrame>),
    Dispatch {
        path: Option<Vec<usize>>,
        event: String,
        key: Option<String>,
        value: Option<String>,
        reply: Sender<SessionFrame>,
    },
    SetInput {
        path: Option<Vec<usize>>,
        value: String,
        mode: InputMode,
        reply: Sender<SessionFrame>,
    },
    Tick(Sender<SessionFrame>),
    Close,
}

/// A [`PageSession`] owned by a dedicated big-stack thread.
/// All methods block until the session thread replies; a
/// panicking page interaction kills the session (error
/// frame, then `None` from later calls) instead of unwinding
/// across JNI or leaving half-mutated state in service.
pub struct SessionHost {
    tx: Sender<Command>,
    join: Option<std::thread::JoinHandle<()>>,
}

impl SessionHost {
    pub fn load(
        html: String,
        url: String,
        headers: Vec<(String, String)>,
        external: Vec<MobileExternalScript>,
        viewport: Viewport,
        fetch_external_css: bool,
    ) -> Option<(SessionHost, SessionFrame)> {
        let (tx, rx) = channel::<Command>();
        let (ready_tx, ready_rx) = channel::<SessionFrame>();
        let join = std::thread::Builder::new()
            .name("crabby-session".into())
            .stack_size(32 * 1024 * 1024)
            .spawn(move || {
                let loaded = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    PageSession::load(
                        &html,
                        &url,
                        &headers,
                        &external,
                        viewport,
                        fetch_external_css,
                    )
                }));
                let (mut session, frame) = match loaded {
                    Ok(pair) => pair,
                    Err(_) => {
                        let _ = ready_tx.send(SessionFrame::error(
                            "page load failed in engine; session closed",
                        ));
                        return;
                    }
                };
                if ready_tx.send(frame).is_err() {
                    return;
                }
                while let Ok(command) = rx.recv() {
                    let (reply, result) = match command {
                        Command::Close => break,
                        Command::Render(viewport, reply) => {
                            (reply, catch(|| session.resize(viewport)))
                        }
                        Command::ClickAt(x, y, reply) => (reply, catch(|| session.click_at(x, y))),
                        Command::Dispatch {
                            path,
                            event,
                            key,
                            value,
                            reply,
                        } => (
                            reply,
                            catch(|| {
                                session.dispatch_event(
                                    path.as_deref(),
                                    &event,
                                    key.as_deref(),
                                    value.as_deref(),
                                )
                            }),
                        ),
                        Command::SetInput {
                            path,
                            value,
                            mode,
                            reply,
                        } => (
                            reply,
                            catch(|| session.set_input(path.as_deref(), &value, mode)),
                        ),
                        Command::Tick(reply) => (reply, catch(|| session.tick())),
                    };
                    match result {
                        Ok(frame) => {
                            if reply.send(frame).is_err() {
                                break;
                            }
                        }
                        Err(_) => {
                            let _ = reply.send(SessionFrame::error(
                                "page interaction failed in engine; session closed",
                            ));
                            break;
                        }
                    }
                }
            })
            .ok()?;
        let frame = ready_rx.recv().ok()?;
        Some((
            SessionHost {
                tx,
                join: Some(join),
            },
            frame,
        ))
    }

    fn call(&self, make: impl FnOnce(Sender<SessionFrame>) -> Command) -> Option<SessionFrame> {
        let (reply_tx, reply_rx) = channel();
        self.tx.send(make(reply_tx)).ok()?;
        reply_rx.recv().ok()
    }

    pub fn render(&self, viewport: Viewport) -> Option<SessionFrame> {
        self.call(|reply| Command::Render(viewport, reply))
    }

    pub fn click_at(&self, x: f32, y: f32) -> Option<SessionFrame> {
        self.call(|reply| Command::ClickAt(x, y, reply))
    }

    pub fn dispatch(
        &self,
        path: Option<Vec<usize>>,
        event: String,
        key: Option<String>,
        value: Option<String>,
    ) -> Option<SessionFrame> {
        self.call(|reply| Command::Dispatch {
            path,
            event,
            key,
            value,
            reply,
        })
    }

    pub fn set_input(
        &self,
        path: Option<Vec<usize>>,
        value: String,
        mode: InputMode,
    ) -> Option<SessionFrame> {
        self.call(|reply| Command::SetInput {
            path,
            value,
            mode,
            reply,
        })
    }

    pub fn tick(&self) -> Option<SessionFrame> {
        self.call(Command::Tick)
    }

    pub fn close(mut self) {
        let _ = self.tx.send(Command::Close);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

impl Drop for SessionHost {
    fn drop(&mut self) {
        let _ = self.tx.send(Command::Close);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

fn catch(f: impl FnOnce() -> SessionFrame) -> Result<SessionFrame, Box<dyn std::any::Any + Send>> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn viewport() -> Viewport {
        Viewport::new(390.0, 2.0, false).unwrap()
    }

    fn load(html: &str) -> (PageSession, SessionFrame) {
        PageSession::load(
            html,
            "https://example.com/page",
            &[],
            &[],
            viewport(),
            false,
        )
    }

    fn display_contains(frame: &SessionFrame, text: &str) -> bool {
        frame
            .display_list
            .windows(text.len())
            .any(|w| w == text.as_bytes())
    }

    fn click_id(session: &mut PageSession, id: &str) -> SessionFrame {
        let path = session.path_of_id(id).unwrap_or_else(|| panic!("no #{id}"));
        let (x, y, w, h) = session
            .element_rect(&path)
            .unwrap_or_else(|| panic!("no rect for #{id}"));
        session.click_at(x + w / 2.0, y + h / 2.0)
    }

    #[test]
    fn counter_button_click_increments_and_repaints() {
        let html = r#"<html><head><title>Counter</title></head><body>
            <p id="count">Count: 0</p>
            <button id="inc">Increment</button>
            <script>
              let n = 0;
              document.getElementById('inc').addEventListener('click', () => {
                n += 1;
                document.getElementById('count').textContent = 'Count: ' + n;
              });
            </script></body></html>"#;
        let (mut session, frame) = load(html);
        assert!(frame.repaint);
        assert_eq!(frame.scripts, Some((1, 0, 0)));
        assert!(display_contains(&frame, "Count: 0"));
        let frame = click_id(&mut session, "inc");
        assert!(frame.repaint, "{:?}", frame.errors);
        assert_eq!(frame.hit.as_ref().unwrap().kind, HitKind::Button);
        assert!(
            display_contains(&frame, "Count: 1"),
            "click mutation painted"
        );
        assert!(!display_contains(&frame, "Count: 0"));
        let frame = click_id(&mut session, "inc");
        assert!(display_contains(&frame, "Count: 2"), "globals retained");
    }

    #[test]
    fn list_render_append_and_inner_html() {
        let html = r#"<body><ul id="list"></ul><div id="box"></div>
            <button id="add">Add</button>
            <script>
              const items = ['alpha', 'beta', 'gamma'];
              const list = document.getElementById('list');
              items.forEach((item) => {
                const li = document.createElement('li');
                li.textContent = item;
                list.appendChild(li);
              });
              document.querySelector('#box').innerHTML = '<p>from innerHTML</p>';
              let extra = 0;
              document.getElementById('add').addEventListener('click', () => {
                extra += 1;
                const li = document.createElement('li');
                li.textContent = 'extra ' + extra;
                list.appendChild(li);
              });
            </script></body>"#;
        let (mut session, frame) = load(html);
        for text in ["alpha", "beta", "gamma", "from innerHTML"] {
            assert!(display_contains(&frame, text), "missing {text}");
        }
        let frame = click_id(&mut session, "add");
        assert!(display_contains(&frame, "extra 1"));
    }

    #[test]
    fn style_change_and_class_toggle_paint() {
        let html = r#"<head><style>.hot { background-color: rgb(255, 0, 0); }</style></head>
            <body><div id="panel">Panel text</div>
            <button id="paint">Paint</button>
            <script>
              document.getElementById('paint').addEventListener('click', () => {
                const panel = document.getElementById('panel');
                panel.classList.toggle('hot');
                panel.style.color = 'rgb(0, 0, 255)';
              });
            </script></body>"#;
        let (mut session, frame) = load(html);
        let red_fill = [0xFF, 0xFF, 0x00, 0x00];
        let red_count = |frame: &SessionFrame| {
            frame
                .display_list
                .windows(4)
                .filter(|w| *w == red_fill)
                .count()
        };
        let before = red_count(&frame);
        let frame = click_id(&mut session, "paint");
        assert!(
            red_count(&frame) > before,
            "class toggle background painted"
        );
        let frame = click_id(&mut session, "paint");
        assert_eq!(red_count(&frame), before, "toggle off removes background");
    }

    #[test]
    fn input_echo_and_change() {
        let html = r#"<body>
            <input id="name" type="text" placeholder="Name">
            <p id="echo">waiting</p><p id="committed">not committed</p>
            <script>
              const input = document.getElementById('name');
              input.addEventListener('input', () => {
                document.getElementById('echo').textContent = 'echo: ' + input.value;
              });
              input.addEventListener('change', () => {
                document.getElementById('committed').textContent = 'committed: ' + input.value;
              });
            </script></body>"#;
        let (mut session, _frame) = load(html);
        // Tap the field: focus reported for the keyboard.
        let frame = click_id(&mut session, "name");
        assert_eq!(frame.hit.as_ref().unwrap().kind, HitKind::Text);
        assert_eq!(frame.focused_kind, Some(HitKind::Text));
        // Typing targets the focused control.
        let frame = session.set_input(None, "Ada", InputMode::Input);
        assert!(display_contains(&frame, "echo: Ada"), "{:?}", frame.errors);
        assert!(display_contains(&frame, "not committed"));
        assert_eq!(frame.focused_value, "Ada");
        let frame = session.set_input(None, "Ada Lovelace", InputMode::Change);
        assert!(display_contains(&frame, "committed: Ada Lovelace"));
    }

    #[test]
    fn tab_switch_shows_one_panel() {
        let html = r#"<head><style>.panel { display: none; } .panel.active { display: block; }</style></head>
            <body>
            <button id="tab1">One</button><button id="tab2">Two</button>
            <div id="p1" class="panel active">First panel</div>
            <div id="p2" class="panel">Second panel</div>
            <script>
              function show(which) {
                document.getElementById('p1').classList.toggle('active', which === 1);
                document.getElementById('p2').classList.toggle('active', which === 2);
              }
              document.getElementById('tab1').addEventListener('click', () => show(1));
              document.getElementById('tab2').addEventListener('click', () => show(2));
            </script></body>"#;
        let (mut session, frame) = load(html);
        assert!(display_contains(&frame, "First panel"));
        assert!(!display_contains(&frame, "Second panel"));
        let frame = click_id(&mut session, "tab2");
        assert!(!display_contains(&frame, "First panel"));
        assert!(display_contains(&frame, "Second panel"));
        let frame = click_id(&mut session, "tab1");
        assert!(display_contains(&frame, "First panel"));
        assert!(!display_contains(&frame, "Second panel"));
    }

    #[test]
    fn timers_fire_when_due_not_at_load() {
        let html = r#"<body><p id="out">pending</p><p id="ticks">ticks 0</p>
            <script>
              setTimeout(() => {
                document.getElementById('out').textContent = 'timer fired';
              }, 40);
              let ticks = 0;
              const iv = setInterval(() => {
                ticks += 1;
                document.getElementById('ticks').textContent = 'ticks ' + ticks;
                if (ticks >= 2) clearInterval(iv);
              }, 25);
              const cancelled = setTimeout(() => {
                document.getElementById('out').textContent = 'cancelled fired';
              }, 10);
              clearTimeout(cancelled);
            </script></body>"#;
        let (mut session, frame) = load(html);
        assert!(
            display_contains(&frame, "pending"),
            "delayed timer not fired at load"
        );
        assert_eq!(
            frame.pending_timers, 2,
            "timeout + interval; cancelled removed"
        );
        assert!(frame.next_timer_due_ms.is_some());
        // Immediate tick: nothing due yet, no repaint.
        let frame = session.tick();
        assert!(!frame.repaint);
        assert!(frame.display_list.is_empty());
        std::thread::sleep(Duration::from_millis(70));
        let frame = session.tick();
        assert!(frame.repaint, "{:?}", frame.errors);
        assert!(display_contains(&frame, "timer fired"));
        assert!(!display_contains(&frame, "cancelled fired"));
        // Interval keeps firing on later ticks until cleared.
        for _ in 0..10 {
            if session.document_text().contains("ticks 2") {
                break;
            }
            std::thread::sleep(Duration::from_millis(30));
            session.tick();
        }
        assert!(session.document_text().contains("ticks 2"));
        let frame = session.tick();
        assert_eq!(frame.pending_timers, 0, "interval cleared itself");
        assert_eq!(frame.next_timer_due_ms, None);
    }

    #[test]
    fn checkbox_toggle_and_link_prevent_default() {
        let html = r#"<body>
            <input id="agree" type="checkbox"><span id="state">off</span>
            <a id="go" href="/next">Go next</a>
            <a id="stay" href="/stay">Stay</a>
            <script>
              document.getElementById('agree').addEventListener('change', (e) => {
                document.getElementById('state').textContent = e.target.checked ? 'on' : 'off';
              });
              document.getElementById('stay').addEventListener('click', (e) => {
                e.preventDefault();
              });
            </script></body>"#;
        let (mut session, _frame) = load(html);
        let frame = click_id(&mut session, "agree");
        let hit = frame.hit.as_ref().unwrap();
        assert_eq!(hit.kind, HitKind::Checkbox);
        assert!(hit.checked);
        assert!(display_contains(&frame, "on"));
        let frame = click_id(&mut session, "agree");
        assert!(!frame.hit.as_ref().unwrap().checked);
        assert!(display_contains(&frame, "off"));

        let frame = click_id(&mut session, "go");
        let hit = frame.hit.as_ref().unwrap();
        assert_eq!(hit.kind, HitKind::Link);
        assert_eq!(hit.href.as_deref(), Some("https://example.com/next"));
        assert!(!frame.default_prevented);

        let frame = click_id(&mut session, "stay");
        assert!(frame.default_prevented);
        assert_eq!(frame.hit.as_ref().unwrap().href, None);
    }

    #[test]
    fn sandbox_holds_on_later_dispatch() {
        let html = r#"<body><p id="out">idle</p><button id="b">Try</button>
            <script>
              document.getElementById('b').addEventListener('click', () => {
                fetch('https://evil.example/').catch(() => {
                  document.getElementById('out').textContent = 'fetch blocked';
                });
                try {
                  localStorage.setItem('k', 'v');
                  document.getElementById('out').textContent = 'storage allowed';
                } catch (e) {
                  // expected: no storage in the mobile sandbox
                }
              });
            </script></body>"#;
        let (mut session, _frame) = load(html);
        let frame = click_id(&mut session, "b");
        assert!(
            display_contains(&frame, "fetch blocked"),
            "{:?}",
            frame.errors
        );
        assert!(!display_contains(&frame, "storage allowed"));
    }

    #[test]
    fn external_script_and_frame_encoding() {
        let html = r#"<head><script src="/lib.js"></script></head>
            <body><p id="out">before</p>
            <script>document.getElementById('out').textContent = window.__lib;</script>
            </body>"#;
        let external = vec![MobileExternalScript {
            index: 0,
            final_url: "https://example.com/lib.js".into(),
            bytes: b"window.__lib = 'from external';".to_vec(),
            error: None,
            headers: vec![("content-type".into(), "text/javascript".into())],
        }];
        let (_session, frame) = PageSession::load(
            html,
            "https://example.com/page",
            &[],
            &external,
            viewport(),
            false,
        );
        assert!(display_contains(&frame, "from external"));
        let encoded = frame.encode(42);
        assert_eq!(&encoded[..5], b"CBSS1");
        let header_len =
            u32::from_be_bytes([encoded[5], encoded[6], encoded[7], encoded[8]]) as usize;
        let header = std::str::from_utf8(&encoded[9..9 + header_len]).unwrap();
        assert!(header.contains("session\t42\n"), "{header}");
        assert!(header.contains("repaint\t1\n"), "{header}");
        assert_eq!(&encoded[9 + header_len..9 + header_len + 5], b"CBDL1");
    }

    #[test]
    fn host_thread_roundtrip() {
        let html = r#"<body><p id="n">0</p><button id="b">+</button>
            <script>
              let n = 0;
              document.getElementById('b').addEventListener('click', () => {
                n += 1;
                document.getElementById('n').textContent = String(n);
              });
            </script></body>"#;
        let (host, frame) = SessionHost::load(
            html.to_string(),
            "https://example.com/".to_string(),
            Vec::new(),
            Vec::new(),
            viewport(),
            false,
        )
        .expect("host");
        assert!(frame.repaint);
        // Click by dispatching on the button path is not
        // known here; click near the top-left where the
        // button lays out after the paragraph, via tick +
        // render sanity, then close cleanly.
        let frame = host.tick().expect("tick");
        assert!(!frame.repaint);
        let frame = host.render(viewport()).expect("render");
        assert!(frame.repaint);
        host.close();
    }
}
